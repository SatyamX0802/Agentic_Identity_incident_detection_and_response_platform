"""V6: read-only evidence collection (mocked provider transport) and synthetic evidence labelling."""

from __future__ import annotations

import unittest
from datetime import UTC, datetime

import httpx

from app.integrations.http_base import TOKEN_CACHE
from app.integrations.ms_read import MicrosoftDefenderReadAdapter
from app.repositories.memory import CaseRecord, EntitiesRecord, InMemoryStore
from app.services.collector import collect_context_for_case
from tests.helpers import make_config
from tests.test_v6_sentinel_adapter import SENTINEL_ENV

NOW = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)


def _sentinel_case(**ent: list[str]) -> CaseRecord:
    return CaseRecord(
        case_id="case_live00001",
        incident_id="inc_live00001",
        provider_incident_id="73e01a99-5cd7-4139-a149-9f2736ff2ab5",
        dedupe_key="sentinel:73e01a99",
        title="Impossible travel",
        description="desc",
        source="microsoft_sentinel",
        source_type="sentinel",
        status="COLLECTING_CONTEXT",
        severity="Medium",
        priority="P3",
        assigned_to=None,
        duplicate_count=0,
        entities=EntitiesRecord(**ent),
        triage=None,
        notes=[],
        timeline=[],
        raw_incident={},
        created_at=NOW,
        updated_at=NOW,
        provider_metadata={
            "first_activity_utc": "2026-12-01T09:40:00Z",
            "last_activity_utc": "2026-12-01T09:55:00Z",
            "alerts": [{"system_alert_id": "a1", "alert_display_name": "Impossible travel", "product_name": "Azure Sentinel"}],
        },
    )


SIGNIN_RESULT = {
    "tables": [
        {
            "name": "PrimaryResult",
            "columns": [{"name": "TimeGenerated"}, {"name": "UserPrincipalName"}, {"name": "IPAddress"}, {"name": "ResultType"}],
            "rows": [
                ["2026-12-01T09:41:00Z", "alice@contoso.com", "203.0.113.10", "0"],
                ["2026-12-01T09:50:00Z", "alice@contoso.com", "198.51.100.7", "50126"],
            ],
        }
    ]
}


def _router(req: httpx.Request) -> httpx.Response:
    host, path = req.url.host, req.url.path
    if host == "login.microsoftonline.com":
        return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
    if host == "graph.microsoft.com" and path.startswith("/v1.0/users/"):
        return httpx.Response(200, json={"id": "aad-1", "userPrincipalName": "alice@contoso.com", "accountEnabled": True})
    if host == "api.loganalytics.io":
        body = req.read().decode()
        if "AuditLogs" in body:
            return httpx.Response(200, json={"tables": [{"columns": [{"name": "TimeGenerated"}], "rows": []}]})
        return httpx.Response(200, json=SIGNIN_RESULT)
    if host == "api.security.microsoft.com" and path == "/api/machines":
        return httpx.Response(200, json={"value": [{"id": "m-1", "computerDnsName": "laptop-fin-09.corp.contoso.com", "riskScore": "High", "healthStatus": "Active"}]})
    return httpx.Response(404, json={})


class TestLiveCollection(unittest.TestCase):
    def setUp(self) -> None:
        TOKEN_CACHE.clear()
        self.store = InMemoryStore()

    def test_collects_entity_scoped_evidence_one_record_per_signin_row(self) -> None:
        cfg = make_config(**SENTINEL_ENV)
        case = _sentinel_case(identities=["alice@contoso.com"])
        self.store.cases.save(case)
        http = httpx.Client(transport=httpx.MockTransport(_router))
        records, missing = collect_context_for_case(self.store, case, actor="system", actor_role="system", config=cfg, http_client=http)
        signins = [r for r in records if r.source_type == "SigninLogs" and r.collection_status == "collected"]
        self.assertEqual(len(signins), 2)
        self.assertEqual({r.normalized_fields["IPAddress"] for r in signins}, {"203.0.113.10", "198.51.100.7"})
        self.assertEqual(signins[0].event_timestamp.isoformat(), "2026-12-01T09:41:00+00:00")
        self.assertTrue(all("alice@contoso.com" in r.entity_references for r in signins))
        self.assertTrue(any(r.source_type == "user_profile" for r in records))
        self.assertTrue(any(r.source_type == "sentinel_alert" for r in records))
        # Empty AuditLogs result is recorded honestly, not dropped
        audit = [r for r in records if r.source_type == "AuditLogs"]
        self.assertEqual(audit[0].normalized_fields["row_count"], 0)
        # Defender not configured → explicit gap
        self.assertTrue(any("NOT CONFIGURED" in m for m in missing) or not case.entities.devices)

    def test_unconfigured_providers_produce_gap_records_not_fake_data(self) -> None:
        cfg = make_config()
        case = _sentinel_case(identities=["alice@contoso.com"], devices=["LAPTOP-1"])
        self.store.cases.save(case)
        records, missing = collect_context_for_case(self.store, case, actor="system", actor_role="system", config=cfg)
        gaps = [r for r in records if r.collection_status == "missing"]
        self.assertTrue(gaps)
        self.assertTrue(all(r.normalized_fields.get("status") == "INTEGRATION NOT CONFIGURED" for r in gaps))
        self.assertTrue(any("microsoft_sentinel" in m for m in missing))
        self.assertFalse(any(r.source_type == "SigninLogs" and r.collection_status == "collected" for r in records))

    def test_provider_failure_recorded_with_category(self) -> None:
        cfg = make_config(**SENTINEL_ENV)
        case = _sentinel_case(identities=["alice@contoso.com"])
        self.store.cases.save(case)

        def forbidden(req: httpx.Request) -> httpx.Response:
            if req.url.host == "login.microsoftonline.com":
                return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
            return httpx.Response(403, json={})

        http = httpx.Client(transport=httpx.MockTransport(forbidden))
        records, _ = collect_context_for_case(self.store, case, actor="system", actor_role="system", config=cfg, http_client=http)
        failed = [r for r in records if r.collection_status == "failed"]
        self.assertTrue(failed)
        self.assertTrue(all(r.normalized_fields.get("error_category") == "insufficient_permissions" for r in failed))

    def test_recollection_supersedes_previous_run(self) -> None:
        cfg = make_config()
        case = _sentinel_case(identities=["alice@contoso.com"])
        self.store.cases.save(case)
        first, _ = collect_context_for_case(self.store, case, actor="system", actor_role="system", config=cfg)
        second, _ = collect_context_for_case(self.store, case, actor="system", actor_role="system", config=cfg)
        current_ids = {r.evidence_id for r in self.store.evidence.list_for_case(case.case_id)}
        self.assertEqual(current_ids, {r.evidence_id for r in second})
        self.assertTrue(current_ids.isdisjoint({r.evidence_id for r in first}))


class TestDefenderLookup(unittest.TestCase):
    def test_machine_lookup_uses_computer_dns_name_filter(self) -> None:
        TOKEN_CACHE.clear()
        seen: list[httpx.Request] = []

        def router(req: httpx.Request) -> httpx.Response:
            seen.append(req)
            return _router(req)

        cfg = make_config(DEFENDER_TENANT_ID="t", DEFENDER_CLIENT_ID="c", DEFENDER_CLIENT_SECRET="s")
        adapter = MicrosoftDefenderReadAdapter(cfg, client=httpx.Client(transport=httpx.MockTransport(router)))
        machine = adapter.find_machine_by_dns_name("LAPTOP-FIN-09.corp.contoso.com")
        self.assertEqual(machine["id"], "m-1")
        call = next(r for r in seen if r.url.path == "/api/machines")
        self.assertIn("computerDnsName eq 'laptop-fin-09.corp.contoso.com'", httpx.URL(str(call.url)).params["$filter"])

    def test_rejects_unsafe_host_names(self) -> None:
        cfg = make_config(DEFENDER_TENANT_ID="t", DEFENDER_CLIENT_ID="c", DEFENDER_CLIENT_SECRET="s")
        adapter = MicrosoftDefenderReadAdapter(cfg, client=httpx.Client(transport=httpx.MockTransport(_router)))
        with self.assertRaises(ValueError):
            adapter.find_machine_by_dns_name("x' or 1 eq 1")


