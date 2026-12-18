"""An analyst re-run re-reads the incident's entities and alerts from Sentinel, which may have arrived late."""

from __future__ import annotations

import httpx

from tests.test_v6_sentinel_adapter import ENTITIES, SENTINEL_ENV
from tests.test_v8_gate import LIVE
from tests.test_v8_workflow import WorkflowBase, no_roles

LATE_IP = "203.0.113.10"


class SentinelNow:
    """What Sentinel returns for the incident's entities at the time of the re-run."""

    entities: dict | None = None

    @classmethod
    def handler(cls, req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if req.url.host == "management.azure.com" and path.endswith("/entities"):
            return httpx.Response(200, json=cls.entities) if cls.entities else httpx.Response(503, json={})
        if req.url.host == "management.azure.com" and path.endswith("/alerts"):
            return httpx.Response(200, json={"value": []})
        return no_roles(req)


class TestRerunRefreshesFromSentinel(WorkflowBase):
    env = {**SENTINEL_ENV, **LIVE, "VERTEX_AI_ENABLED": "true"}
    handler = staticmethod(SentinelNow.handler)

    def setUp(self) -> None:
        super().setUp()
        SentinelNow.entities = None
        self.case = self.run_incident("Inconclusive")  # arrived with only the account entity
        self.assertEqual(self.case["status"], "INCONCLUSIVE")
        self.assertNotIn(LATE_IP, self.case["entities"]["ip_addresses"])
        self.before = len(self.states(self.case["case_id"]))

    def rerun(self, action: str) -> dict:
        res = self.client.post(f"/api/v1/cases/{self.case['case_id']}/lifecycle", headers=self.h(),
                               json={"action": action, "reason": "Entities arrived late."})
        self.assertEqual(res.status_code, 200, res.text)
        return self.client.get(f"/api/v1/cases/{self.case['case_id']}").json()

    def new_states(self) -> list[str]:
        return self.states(self.case["case_id"])[self.before:]

    def test_reinvestigate_picks_up_late_entities_and_collects_evidence_for_them(self) -> None:
        SentinelNow.entities = ENTITIES
        case = self.rerun("reinvestigate")
        self.assertIn(LATE_IP, case["entities"]["ip_addresses"])
        self.assertIn(LATE_IP, case["triage"]["extracted_facts"]["ip_addresses"])
        self.assertEqual(self.new_states()[:3], ["INVESTIGATION_PENDING", "CONTEXT_COLLECTION_PENDING", "COLLECTING_CONTEXT"])
        self.assertTrue(any(LATE_IP in e["summary"] and e["stage"] == "sentinel_refresh" for e in case["timeline"]))

    def test_recollect_picks_up_late_entities(self) -> None:
        SentinelNow.entities = ENTITIES
        case = self.rerun("recollect")
        self.assertIn(LATE_IP, case["entities"]["ip_addresses"])
        self.assertEqual(case["provider_metadata"]["ip_locations"][LATE_IP]["city"], "Amsterdam")

    def test_unchanged_entities_reinvestigate_without_collecting_again(self) -> None:
        SentinelNow.entities = {"entities": [e for e in ENTITIES["entities"] if e["kind"] == "Account"]}
        case = self.rerun("reinvestigate")
        self.assertEqual(self.new_states()[:2], ["INVESTIGATION_PENDING", "INVESTIGATING"])
        self.assertTrue(any("no new entities" in e["summary"] for e in case["timeline"] if e["stage"] == "sentinel_refresh"))

    def test_sentinel_read_failure_is_shown_and_the_rerun_continues(self) -> None:
        case = self.rerun("reinvestigate")  # /entities answers 503
        self.assertEqual(case["status"], "INCONCLUSIVE")
        self.assertTrue(any("Could not re-read" in e["summary"] for e in case["timeline"] if e["stage"] == "sentinel_refresh"))


class TestListShowsAssessment(WorkflowBase):
    env = TestRerunRefreshesFromSentinel.env
    def test_incident_list_shows_sentinel_severity_and_assessed_result(self) -> None:
        case = self.run_incident("Suspicious")
        item = next(i for i in self.client.get("/api/v1/cases", headers=self.h()).json()["items"] if i["case_id"] == case["case_id"])
        self.assertEqual((item["severity"], item["assessed_severity"], item["verdict"]), (case["severity"], "High", "Suspicious"))

    def test_incident_without_completed_investigation_has_no_assessment(self) -> None:
        from tests.helpers import sentinel_incident
        case = sentinel_incident(self.client, "fresh-1", title="Unfamiliar sign-in")
        item = next(i for i in self.client.get("/api/v1/cases", headers=self.h()).json()["items"] if i["case_id"] == case["case_id"])
        self.assertNotEqual(item["investigation_status"], "completed")
        self.assertIsNone(item["assessed_severity"])
        self.assertIsNone(item["verdict"])
