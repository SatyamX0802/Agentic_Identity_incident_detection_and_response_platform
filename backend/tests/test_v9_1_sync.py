"""v9.1: newest Sentinel incidents first, fast incremental sync, and incident status mirrored from Sentinel."""

from __future__ import annotations

import copy
import unittest
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlparse

import httpx
from fastapi.testclient import TestClient

from app.integrations.http_base import TOKEN_CACHE
from app.main import create_app
from app.repositories.memory import ApprovalRecord, InMemoryStore
from app.services import lifecycle as lc
from app.services.sentinel_ingest import sync_sentinel_incidents
from tests.helpers import login, make_config
from tests.test_v6_sentinel_adapter import ARM_INCIDENT, ENTITIES, SENTINEL_ENV


def stamp(hours_ago: float) -> str:
    return (datetime.now(UTC) - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def incident(name: str, hours_ago: float, status: str = "New", **props) -> dict:
    item = copy.deepcopy(ARM_INCIDENT)
    item["name"] = name
    item["properties"].update(
        title=f"Incident {name}", status=status, createdTimeUtc=stamp(hours_ago), lastModifiedTimeUtc=stamp(hours_ago), **props)
    return item


class FakeWorkspace:
    """Sentinel incidents API: filters on lastModifiedTimeUtc, orders, pages with $top and nextLink."""

    def __init__(self, incidents: list[dict]) -> None:
        self.incidents = incidents
        self.calls: list[httpx.Request] = []

    def modified(self, item: dict) -> str:
        return item["properties"]["lastModifiedTimeUtc"]

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append(req)
        if req.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        if req.url.path.endswith("/entities"):
            return httpx.Response(200, json=ENTITIES)
        if req.url.path.endswith("/alerts"):
            return httpx.Response(200, json={"value": []})
        qs = {k: v[0] for k, v in parse_qs(urlparse(str(req.url)).query).items()}
        items = list(self.incidents)
        for clause in qs.get("$filter", "").split(" and "):
            if " ge " in clause:
                items = [i for i in items if self.modified(i) >= clause.split(" ge ")[1]]
            elif " le " in clause:
                items = [i for i in items if self.modified(i) <= clause.split(" le ")[1]]
        items.sort(key=self.modified, reverse=qs.get("$orderby", "").endswith("desc"))
        skip = int(qs.get("skip", 0))
        top = int(qs.get("$top", 50))
        body: dict = {"value": items[skip:skip + top]}
        if skip + top < len(items):
            nxt = dict(qs, skip=str(skip + top))
            body["nextLink"] = str(req.url.copy_with(params=nxt))
        return httpx.Response(200, json=body)

    def enrichment_calls(self) -> int:
        return sum(c.url.path.endswith(("/entities", "/alerts")) for c in self.calls)


class SyncBase(unittest.TestCase):
    max_per_sync = 50

    def setUp(self) -> None:
        TOKEN_CACHE.clear()
        self.store = InMemoryStore()
        self.config = make_config(**SENTINEL_ENV, SENTINEL_MAX_INCIDENTS_PER_SYNC=str(self.max_per_sync),
                                  SENTINEL_POLL_INTERVAL_SECONDS="0")
        self.workspace = FakeWorkspace([])
        self.submitted: list[str] = []

    def sync(self) -> dict:
        return sync_sentinel_incidents(
            self.store, self.config, actor="system.sentinel_poller", actor_role="system", submit=self.submitted.append,
            http_client=httpx.Client(transport=httpx.MockTransport(self.workspace)))

    def case(self, name: str):
        return next(c for c in self.store.cases.list_all() if c.provider_incident_id == name)

    def names(self) -> set[str]:
        return {c.provider_incident_id for c in self.store.cases.list_all()}


class TestNewestFirst(SyncBase):
    max_per_sync = 2

    def test_the_newest_incidents_arrive_first_and_older_ones_on_the_next_sync(self) -> None:
        self.workspace.incidents = [incident("old", 200), incident("mid", 30), incident("new", 1)]
        self.sync()
        self.assertEqual(self.names(), {"new", "mid"})
        listing = next(c for c in self.workspace.calls if c.url.path.endswith("/incidents"))
        self.assertEqual(parse_qs(urlparse(str(listing.url)).query)["$orderby"], ["properties/lastModifiedTimeUtc desc"])
        self.sync()
        self.assertEqual(self.names(), {"new", "mid", "old"})

    def test_known_incidents_are_not_enriched_again(self) -> None:
        self.workspace.incidents = [incident("a", 2)]
        self.sync()
        before = self.workspace.enrichment_calls()
        self.workspace.incidents[0]["properties"]["lastModifiedTimeUtc"] = stamp(0.5)
        self.workspace.incidents[0]["properties"]["severity"] = "High"
        self.sync()
        self.assertEqual(self.workspace.enrichment_calls(), before)
        self.assertEqual(self.case("a").provider_metadata["provider_severity"], "High")
        self.assertEqual(self.case("a").provider_metadata["entities_retrieved"], True)


class TestStatusFromSentinel(SyncBase):
    def test_an_incident_closed_in_sentinel_is_resolved_here(self) -> None:
        self.workspace.incidents = [incident("a", 2)]
        self.sync()
        case = self.case("a")
        now = datetime.now(UTC)
        self.store.approvals.save(ApprovalRecord(
            approval_id="apr_1", case_id=case.case_id, action_id="disable_entra_user", target_id="u", parameters={},
            risk="High", policy_version="v8", action_fingerprint="f", requester="system.pipeline", approver=None,
            requested_at=now, expires_at=now + timedelta(hours=1), decided_at=None, status="pending", decision_reason=None))
        self.workspace.incidents[0]["properties"].update(
            status="Closed", classification="TruePositive", classificationReason="SuspiciousActivity",
            classificationComment="Contained by the SOC", lastModifiedTimeUtc=stamp(0.2))
        self.sync()
        self.assertEqual(case.status, lc.RESOLVED)
        self.assertEqual(case.resolution["resolved_by"], "Microsoft Sentinel")
        self.assertEqual(case.resolution["classification"], "TruePositive")
        self.assertEqual(case.resolution["reason"], "Contained by the SOC")
        self.assertEqual(self.store.approvals.get_by_id("apr_1").status, "invalidated")

    def test_an_incident_already_closed_arrives_resolved_and_is_not_investigated(self) -> None:
        self.workspace.incidents = [incident("done", 3, status="Closed", classification="FalsePositive")]
        self.sync()
        self.assertEqual(self.case("done").status, lc.RESOLVED)
        self.assertEqual(self.submitted, [])

    def test_reopened_in_sentinel_returns_to_review(self) -> None:
        self.workspace.incidents = [incident("a", 3, status="Closed")]
        self.sync()
        self.workspace.incidents[0]["properties"].update(status="Active", lastModifiedTimeUtc=stamp(0.1))
        self.sync()
        self.assertEqual(self.case("a").status, lc.PENDING_ANALYST_REVIEW)

    def test_a_case_resolved_only_here_is_not_reopened_by_an_open_sentinel_incident(self) -> None:
        self.workspace.incidents = [incident("a", 3)]
        self.sync()
        case = self.case("a")
        for state in (lc.TRIAGING, lc.CONTEXT_COLLECTION_PENDING, lc.COLLECTING_CONTEXT, lc.INVESTIGATION_PENDING,
                      lc.INVESTIGATING, lc.INVESTIGATION_VALIDATION, lc.RISK_ASSESSMENT, lc.POLICY_EVALUATION,
                      lc.INCONCLUSIVE, lc.RESOLVED):
            lc.transition(self.store, case, state, actor="analyst1", actor_role="analyst", reason="test")
        self.workspace.incidents[0]["properties"]["lastModifiedTimeUtc"] = stamp(0.1)
        self.sync()
        self.assertEqual(case.status, lc.RESOLVED)

    def test_a_case_being_investigated_is_resolved_once_the_run_ends(self) -> None:
        self.workspace.incidents = [incident("a", 3)]
        self.sync()
        case = self.case("a")
        lc.transition(self.store, case, lc.TRIAGING, actor="system.pipeline", reason="run")
        self.workspace.incidents[0]["properties"].update(status="Closed", lastModifiedTimeUtc=stamp(0.1))
        self.sync()
        self.assertEqual(case.status, lc.TRIAGING)
        for state in (lc.CONTEXT_COLLECTION_PENDING, lc.COLLECTING_CONTEXT, lc.INVESTIGATION_PENDING, lc.INVESTIGATING,
                      lc.INVESTIGATION_VALIDATION, lc.RISK_ASSESSMENT, lc.POLICY_EVALUATION, lc.RECOMMENDATION_READY):
            lc.transition(self.store, case, state, actor="system.pipeline", reason="run")
        self.sync()
        self.assertEqual(case.status, lc.RESOLVED)


class TestIncidentList(SyncBase):
    def test_incidents_are_listed_newest_first_and_filtered_by_when_they_happened(self) -> None:
        self.workspace.incidents = [incident("week", 24 * 6), incident("hour", 1), incident("month", 24 * 20)]
        self.sync()
        http = TestClient(create_app(config=self.config, store=self.store))
        login(http)
        listed = http.get("/api/v1/cases").json()["items"]
        self.assertEqual([c["provider_incident_id"] for c in listed], ["hour", "week", "month"])
        day = http.get("/api/v1/cases", params={"created_within": "24h"}).json()["items"]
        self.assertEqual([c["provider_incident_id"] for c in day], ["hour"])
        week = http.get("/api/v1/cases", params={"created_within": "7d"}).json()["items"]
        self.assertEqual([c["provider_incident_id"] for c in week], ["hour", "week"])
