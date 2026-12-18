"""v15: Defender advanced hunting through Graph runHuntingQuery (code-owned templates, validated parameters)."""

from __future__ import annotations

import json
import unittest

import httpx

from app.integrations.http_base import TOKEN_CACHE
from app.integrations.hunting import HUNTING_TEMPLATES, HuntingClient, build_hunting_query
from app.integrations.sentinel import KqlParameterError
from tests.helpers import make_config
from tests.test_v6_sentinel_adapter import SENTINEL_ENV

START, END = "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z"
OID = "11111111-2222-3333-4444-555555555555"


class TestTemplates(unittest.TestCase):
    def test_every_template_is_bounded_and_time_filtered(self) -> None:
        for name in HUNTING_TEMPLATES:
            params = {"upn": "a@b.com", "object_id": OID, "ip": "8.8.8.8", "device": "pc-1.contoso.com", "sha256": "a" * 64}
            q = build_hunting_query(name, start=START, end=END, **params)
            self.assertIn("take 50", q, name)
            self.assertIn(f"Timestamp between (datetime({START}) .. datetime({END}))", q, name)

    def test_injection_is_rejected(self) -> None:
        with self.assertRaises(KqlParameterError):
            build_hunting_query("identity_logons_by_upn", start=START, end=END, upn="a@b.com' or 1==1 //")
        with self.assertRaises(KqlParameterError):
            build_hunting_query("network_by_remote_ip", start=START, end=END, ip="8.8.8.8\" | take 1")

    def test_unknown_template_is_rejected(self) -> None:
        with self.assertRaises(KqlParameterError):
            build_hunting_query("DeviceProcessEvents", start=START, end=END)


class TestClient(unittest.TestCase):
    def setUp(self) -> None:
        TOKEN_CACHE.clear()
        self.sent: list[dict] = []

        def handler(req: httpx.Request) -> httpx.Response:
            if req.url.host == "login.microsoftonline.com":
                return httpx.Response(200, json={"access_token": "t", "expires_in": 3600})
            self.sent.append(json.loads(req.read()))
            return httpx.Response(200, json={"schema": [{"name": "AccountUpn", "type": "String"}],
                                             "results": [{"accountUpn": "a@b.com", "ActionType": "LogonFailed"}]})
        self.client = HuntingClient(make_config(**SENTINEL_ENV), client=httpx.Client(transport=httpx.MockTransport(handler)))

    def test_rows_use_schema_names_whatever_the_casing(self) -> None:
        rows = self.client.run("identity_logons_by_upn", start=START, end=END, upn="a@b.com")
        self.assertEqual(rows, [{"AccountUpn": "a@b.com", "ActionType": "LogonFailed"}])

    def test_timespan_is_the_evidence_window(self) -> None:
        self.client.run("identity_logons_by_upn", start=START, end=END, upn="a@b.com")
        self.assertEqual(self.sent[0]["Timespan"], f"{START}/{END}")
        self.assertIn("IdentityLogonEvents", self.sent[0]["Query"])


class TestCollection(unittest.TestCase):
    def collect(self, hunting: httpx.Response) -> list:
        from app.repositories.memory import InMemoryStore
        from app.services.collector import collect_context_for_case
        from tests.test_v6_collector import _sentinel_case
        from tests.test_v8_evidence import provider
        self.queries: list[str] = []

        def handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/v1.0/security/runHuntingQuery":
                self.queries.append(json.loads(req.read())["Query"])
                return hunting
            return provider(req)
        TOKEN_CACHE.clear()
        store = InMemoryStore()
        case = _sentinel_case(identities=["alice@contoso.com"], ip_addresses=["8.8.8.8"])
        store.cases.save(case)
        records, _ = collect_context_for_case(store, case, actor="s", actor_role="system", config=make_config(**SENTINEL_ENV),
                                              http_client=httpx.Client(transport=httpx.MockTransport(handler)))
        return records

    def test_rows_become_evidence_per_table(self) -> None:
        rows = httpx.Response(200, json={"schema": [{"name": "Timestamp"}, {"name": "Title"}, {"name": "ServiceSource"}],
                                         "results": [{"Timestamp": "2026-12-01T09:40:00Z", "Title": "Suspicious inbox rule",
                                                      "ServiceSource": "Microsoft Defender for Office 365"}]})
        records = self.collect(rows)
        alert = next(r for r in records if r.source_type == "AlertEvidence")
        self.assertEqual(alert.source_provider, "microsoft_defender_xdr")
        self.assertEqual(alert.normalized_fields["Title"], "Suspicious inbox rule")
        self.assertEqual(alert.event_timestamp.isoformat(), "2026-12-01T09:40:00+00:00")
        self.assertEqual(len(self.queries), 4)  # identity logons, email, alert evidence for the user; network for the IP

    def test_missing_permission_is_one_gap_and_stops_hunting(self) -> None:
        records = self.collect(httpx.Response(403, json={"error": {"code": "Forbidden", "message": "no"}}))
        gaps = [r for r in records if r.source_provider == "microsoft_defender_xdr"]
        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0].normalized_fields["error_category"], "insufficient_permissions")
        self.assertEqual(len(self.queries), 1)


class TestTimeline(unittest.TestCase):
    def test_hunting_events_join_the_timeline_and_alerts_count_once(self) -> None:
        from app.services.timeline import build_timeline
        from tests.test_v12_graph_behaviour import event
        sentinel = event("sentinel_alert", "2026-12-01T09:40:00Z", alert_display_name="Suspicious inbox rule")
        first = event("AlertEvidence", "2026-12-01T09:40:00Z", AlertId="da-1", Title="Suspicious inbox rule",
                      Severity="High", ServiceSource="Microsoft Defender for Office 365", EntityType="User")
        second = event("AlertEvidence", "2026-12-01T09:40:00Z", AlertId="da-1", Title="Suspicious inbox rule",
                       Severity="High", ServiceSource="Microsoft Defender for Office 365", EntityType="Mailbox")
        logon = event("IdentityLogonEvents", "2026-12-01T09:00:00Z", ActionType="LogonFailed", Application="Active Directory",
                      IPAddress="8.8.8.8", FailureReason="WrongPassword")
        mail = event("EmailEvents", "2026-12-01T08:00:00Z", SenderFromAddress="x@evil.test", ThreatTypes="Phish",
                     DeliveryAction="Delivered")
        timeline = build_timeline([sentinel, first, second, logon, mail])
        self.assertEqual([(t["domain"], t["summary"], t["duplicate_of"]) for t in timeline], [
            ("email", "Email from x@evil.test: Phish (Delivered)", None),
            ("authentication", "LogonFailed to Active Directory from 8.8.8.8 (WrongPassword)", None),
            ("alert", "Sentinel alert: Suspicious inbox rule", None),
            ("alert", "Microsoft Defender for Office 365 alert: Suspicious inbox rule (High)", sentinel.evidence_id),
            ("alert", "Microsoft Defender for Office 365 alert: Suspicious inbox rule (High)", sentinel.evidence_id),
        ])
