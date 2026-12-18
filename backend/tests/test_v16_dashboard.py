"""v16: Overview analytics come from backend state (no client-side estimates)."""

from __future__ import annotations

from tests.helpers import sentinel_incident
from tests.test_v6_sentinel_adapter import SENTINEL_ENV
from tests.test_v8_gate import LIVE
from tests.test_v8_workflow import WorkflowBase

SERVICE_PRINCIPAL = [{"kind": "Account", "properties": {"accountName": "payroll-sync",
                                                        "aadUserId": "55555555-5555-5555-5555-555555555555"}}]


class Overview(WorkflowBase):
    env = {**SENTINEL_ENV, **LIVE, "VERTEX_AI_ENABLED": "true"}

    def setUp(self) -> None:
        super().setUp()
        self.investigated = self.run_incident("Likely malicious")  # revoke_signin_sessions runs and is verified
        self.other = sentinel_incident(self.client, "inc-sp", created="2026-12-02T08:00:00Z", entities=SERVICE_PRINCIPAL)
        self.resolved = sentinel_incident(self.client, "inc-closed", created="2026-12-02T09:00:00Z", entities=[])
        res = self.client.post(f"/api/v1/cases/{self.resolved['case_id']}/lifecycle", headers=self.h(),
                               json={"action": "resolve", "reason": "Checked.", "classification": "FalsePositive"})
        self.assertEqual(res.status_code, 200, res.text)


class TestOverviewAnalytics(Overview):
    def test_trend_counts_every_incident_once_per_day(self) -> None:
        d = self.client.get("/api/v1/dashboard").json()
        self.assertEqual(d["total_cases"], 3)
        self.assertEqual(d["incident_trend"], [{"date": "2026-12-01", "count": 1}, {"date": "2026-12-02", "count": 2}])

    def test_categories_identity_kinds_and_outcomes_match_the_store(self) -> None:
        d = self.client.get("/api/v1/dashboard").json()
        self.assertEqual(sum(d["incident_categories"].values()), sum(1 for c in self.store.cases.list_all() if c.triage))
        self.assertEqual(d["identity_kinds"], {"human": 1, "non_human": 1, "none_named": 1})
        self.assertEqual(d["response_outcomes"], {"verified": 1})
        self.assertEqual(d["verified_contained"], 1)


class TestQueueFields(Overview):
    def test_summary_names_identities_and_category_and_open_only_hides_resolved(self) -> None:
        items = {c["case_id"]: c for c in self.client.get("/api/v1/cases?limit=100").json()["items"]}
        self.assertEqual(items[self.investigated["case_id"]]["identities"], ["alice@contoso.com"])
        self.assertEqual(items[self.other["case_id"]]["non_human_identities"], ["55555555-5555-5555-5555-555555555555"])
        self.assertEqual(items[self.investigated["case_id"]]["incident_type"],
                         self.store.cases.get_by_id(self.investigated["case_id"]).triage.incident_type)
        open_items = self.client.get("/api/v1/cases?limit=100&open_only=true").json()
        self.assertEqual({c["case_id"] for c in open_items["items"]}, {self.investigated["case_id"], self.other["case_id"]})


class TestUebaAndMalwareIndicators(Overview):
    def test_indicators_come_from_the_latest_completed_investigation(self) -> None:
        d = self.client.get("/api/v1/dashboard").json()
        self.assertEqual((d["behavior_anomaly_count"], d["malware_identity_count"]), (0, 0))
        analysis = self.store.investigations.latest_for_case(self.investigated["case_id"]).report["analysis"]
        analysis["behavior"] = [{"anomalies": [{"significance": "high"}]}]
        analysis["malware"] = {"findings": [{"category": "suspicious_endpoint_activity"}]}
        d = self.client.get("/api/v1/dashboard").json()
        self.assertEqual([c["case_id"] for c in d["behavior_anomaly_incidents"]], [self.investigated["case_id"]])
        self.assertEqual(d["malware_identity_count"], 0)  # suspicious activity alone is not identity-linked
        analysis["malware"]["findings"].append({"category": "potential_identity_association"})
        self.assertEqual(self.client.get("/api/v1/dashboard").json()["malware_identity_count"], 1)
