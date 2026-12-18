"""The whole workflow on a real-type Sentinel incident, from webhook to verified response (Microsoft and Vertex AI mocked)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from app.integrations.write_adapters import IsolatedWriteAdapter
from app.services import lifecycle as lc
from app.services.vertex_ai import VertexAIService
from tests.helpers import create_analyst, login
from tests.test_v6_pipeline_e2e import Base
from tests.test_v6_sentinel_adapter import ARM_INCIDENT, ENTITIES, SENTINEL_ENV
from tests.test_v6_vertex_investigation import _response
from tests.test_v8_evidence import provider
from tests.test_v8_executor import FakeTenant
from tests.test_v8_gate import LIVE

USER_ENTITY = [e for e in ENTITIES["entities"] if e["kind"] == "Account"]
SECRET_HEADER = {"X-Webhook-Secret": "sentinel-webhook-secret-token-value"}


def no_roles(req: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"value": []}) if req.url.path.endswith("/transitiveMemberOf") else provider(req)


class FakeGemini:
    """Plays both agents using only what is in the prompt."""

    def __init__(self, verdict: str, checks: tuple[str, ...] = ()) -> None:
        self.verdict = verdict
        self.checks = list(checks)
        self.investigations = 0

    def generate_content(self, *, model, contents, config):
        data = json.loads(contents.split("<UNTRUSTED_TELEMETRY_DATA>")[1].split("</UNTRUSTED_TELEMETRY_DATA>")[0])
        package = data.get("package", data)
        cited = [e["evidence_id"] for e in package["evidence"] if e["source_type"] in {"AADUserRiskEvents", "AzureActivity"}]
        user = package["incident"]["entities"]["identities"][0]
        if "package" in data:
            actions = [{"catalog_action_id": a, "target": user, "rationale": "Contain the account.", "evidence_ids": cited}
                       for a in ("revoke_signin_sessions", "disable_entra_user")]
            return _response(json.dumps({
                "recommended_containment_actions": actions if self.verdict == "Likely malicious" else [], "recommended_next_steps": [],
                "eradication_and_recovery_steps": [], "analyst_decision_requirements": []}))
        self.investigations += 1
        empty = {k: [] for k in (
            "affected_devices", "ip_addresses_and_locations", "suspicious_signin_activity", "authentication_findings",
            "privilege_and_role_findings", "defender_xdr_findings", "sentinel_findings", "gcp_findings", "azure_activity_findings",
            "contradicting_evidence", "timeline", "indicators_of_compromise", "missing_evidence", "limitations")}
        return _response(json.dumps({
            **empty, "verdict": self.verdict, "assessed_severity": "High", "incident_classification": "Token theft",
            "executive_summary": f"Risk detection and an Azure role change for {user}.",
            "affected_identities": [{"value": user, "role": "account", "evidence_ids": cited}],
            "supporting_evidence": [{"evidence_id": i, "explanation": "Threat activity."} for i in cited],
            "blast_radius": {"summary": "Azure role assignments.", "potentially_affected": [user], "evidence_ids": cited},
            "false_positive_assessment": {"likelihood": "low", "rationale": "Independent sources agree.", "evidence_ids": cited},
            "risk_assessment": {"level": "High", "rationale": "Privileged change.", "evidence_ids": cited},
            "hypotheses": [
                {"statement": "The account is being used by an attacker.", "explanation_type": "malicious",
                 "status": "unresolved" if self.checks or not cited else "supported", "supporting_evidence_ids": cited,
                 "contradicting_evidence_ids": [], "checks_needed": self.checks},
                {"statement": "An administrator made a planned change.", "explanation_type": "benign",
                 "status": "refuted" if cited else "unresolved", "supporting_evidence_ids": [],
                 "contradicting_evidence_ids": cited, "checks_needed": []}]}))


class WorkflowBase(Base):
    handler = staticmethod(no_roles)

    def run_incident(self, verdict: str, checks: tuple[str, ...] = ()) -> dict:
        self.tenant, self.gemini = FakeTenant(), FakeGemini(verdict, checks)
        adapter = IsolatedWriteAdapter(self.config, client=httpx.Client(transport=httpx.MockTransport(self.tenant)), poll_seconds=0)
        self.app.state.pipeline.vertex_service = VertexAIService(
            self.config, client_factory=lambda: SimpleNamespace(models=self.gemini))
        incident = {**ARM_INCIDENT, "properties": {**ARM_INCIDENT["properties"], "relatedEntities": USER_ENTITY}}
        with patch("app.services.executor.IsolatedWriteAdapter", return_value=adapter):
            res = self.client.post("/api/v1/incidents/sentinel-webhook", headers=SECRET_HEADER, json={"object": incident})
        return self.client.get(f"/api/v1/cases/{res.json()['case']['case_id']}").json()


class TestLiveWorkflow(WorkflowBase):
    env = {**SENTINEL_ENV, **LIVE, "VERTEX_AI_ENABLED": "true"}

    def test_real_incident_flows_through_every_stage(self) -> None:
        case = self.run_incident("Likely malicious")
        self.assertEqual({a["action_id"]: a["lane"] for a in case["disposition"]["actions"]},
                         {"revoke_signin_sessions": "auto_execute", "disable_entra_user": "human_approval"})
        executed = self.client.get("/api/v1/actions").json()["items"]
        self.assertEqual([(x["action_id"], x["verification_status"]) for x in executed],
                         [("revoke_signin_sessions", "verified_by_provider")])
        self.assertTrue(self.tenant.user["accountEnabled"])  # the high-impact action has not run
        self.assertEqual(case["status"], "PENDING_APPROVAL")
        self.assertNotIn("RESOLVED", self.states(case["case_id"]))
        self.assertEqual(self.client.get(f"/api/v1/cases/{case['case_id']}/report.pdf").status_code, 200)

    def test_weak_evidence_is_collected_again_once_with_a_wider_window(self) -> None:
        case = self.run_incident("Inconclusive")
        self.assertEqual(self.gemini.investigations, 2)
        self.assertEqual(self.states(case["case_id"]).count("COLLECTING_CONTEXT"), 2)
        self.assertEqual(case["status"], "INCONCLUSIVE")
        starts = {json.loads(r.content)["timespan"].split("/")[0] for r in self.transport.calls
                  if r.url.host == "api.loganalytics.io"  # baselines and UEBA profiles have their own look-backs
                  and not any(t in json.loads(r.content)["query"] for t in ("summarize SignIns", "Success=countif",
                                                                           "IdentityInfo", "UserPeerAnalytics"))}
        self.assertEqual(len(starts), 2)




class TestPipelineRouting(WorkflowBase):
    env = {**SENTINEL_ENV, **LIVE, "VERTEX_AI_ENABLED": "true"}

    def test_kill_switch_stops_automatic_and_approved_actions(self) -> None:
        self.client.patch("/api/v1/policy/config", headers=self.h(), json={"kill_switch": True})
        case = self.run_incident("Likely malicious")
        self.assertEqual({a["lane"] for a in case["disposition"]["actions"]}, {"deny"})
        self.assertEqual(self.client.get("/api/v1/actions").json()["total"], 0)
        self.assertEqual(case["status"], "PENDING_ANALYST_REVIEW")

    def test_failed_automatic_action_still_reaches_the_human_lane(self) -> None:
        def reject(store, config, *, case_id, **_):
            case = store.cases.get_by_id(case_id)
            lc.transition(store, case, lc.RESPONSE_PENDING, actor="t", reason="t")
            lc.transition(store, case, lc.FAILED, actor="t", reason="t")

        with patch("app.services.pipeline.execute_controlled_action", side_effect=reject):
            case = self.run_incident("Likely malicious")
        self.assertEqual(case["status"], "PENDING_APPROVAL")

    def _second_approval(self, case_id: str) -> str:
        res = self.client.post("/api/v1/approvals", headers=self.h(), json={
            "case_id": case_id, "action_id": "mark_user_compromised", "target_id": "alice@contoso.com",
            "parameters": {"user_id": "aad-1"}})
        self.assertEqual(res.status_code, 201, res.text)
        return res.json()["approval"]["approval_id"]

    def test_second_request_does_not_cancel_the_first_approval(self) -> None:
        case = self.run_incident("Likely malicious")
        self._second_approval(case["case_id"])
        self.assertEqual([a["status"] for a in self.client.get("/api/v1/approvals").json()["items"]], ["pending", "pending"])

    def test_rejecting_one_action_keeps_another_approved_action_runnable(self) -> None:
        case = self.run_incident("Likely malicious")
        first = self.client.get("/api/v1/approvals").json()["items"][0]["approval_id"]
        second = self._second_approval(case["case_id"])
        for approval_id, decision in ((first, "approved"), (second, "rejected")):
            res = self.client.post(f"/api/v1/approvals/{approval_id}/decide", headers=self.h(),
                                   json={"decision": decision, "reason": "checked"})
            self.assertEqual(res.status_code, 200, res.text)
        self.assertEqual(self.client.get(f"/api/v1/cases/{case['case_id']}").json()["status"], "APPROVED")

    def test_waiting_case_can_be_returned_to_review(self) -> None:
        self.assertIn("return_to_review", self.run_incident("Likely malicious")["analyst_actions"])

    def test_person_cannot_use_the_automatic_lane(self) -> None:
        case = self.run_incident("Likely malicious")
        self.store.executions.__init__(self.store.lock)
        rec = case["disposition"]["actions"][0]
        res = self.client.post("/api/v1/actions/execute", headers=self.h(), json={
            "case_id": case["case_id"], **{k: rec[k] for k in ("action_id", "target_id", "parameters")}})
        self.assertEqual(res.status_code, 403)

    def test_action_on_a_protected_target_needs_an_admin_approver(self) -> None:
        self.client.patch("/api/v1/policy/config", headers=self.h(), json={"protected_targets": ["alice@contoso.com"]})
        case = self.run_incident("Likely malicious")
        approval = self.client.get(f"/api/v1/approvals?case_id={case['case_id']}").json()["items"][0]
        self.assertEqual(approval["action_risk"], "Critical")
        create_analyst(self.client, self.csrf, "analyst1")
        analyst = TestClient(self.app)
        headers = {"X-CSRF-Token": login(analyst, "analyst1", "AnalystPass123!")}
        url, decision = f"/api/v1/approvals/{approval['approval_id']}/decide", {"decision": "approved", "reason": "verified"}
        self.assertEqual(analyst.post(url, headers=headers, json=decision).status_code, 403)
        self.assertEqual(self.client.post(url, headers=self.h(), json=decision).status_code, 200)


class TestApprovalWorkflow(WorkflowBase):
    env = {**SENTINEL_ENV, **LIVE, "VERTEX_AI_ENABLED": "true"}

    def setUp(self) -> None:
        super().setUp()
        create_analyst(self.client, self.csrf, "analyst1")
        self.case_id = self.run_incident("Likely malicious")["case_id"]
        self.rec = self.client.get(f"/api/v1/cases/{self.case_id}/report").json()["recommendations"][1]  # disable_entra_user
        # Clear the pipeline's own approval request so these tests exercise the human-requested path.
        self.store.approvals.__init__(self.store.lock)

    def _request(self, params=None) -> dict:
        res = self.client.post("/api/v1/approvals", headers=self.h(), json={
            "case_id": self.case_id, "action_id": self.rec["action_id"], "target_id": self.rec["target_id"],
            "parameters": params or self.rec["parameters"],
        })
        self.assertEqual(res.status_code, 201, res.text)
        return res.json()["approval"]

    def _as_analyst(self) -> TestClient:
        c = TestClient(self.app)
        self.analyst_csrf = login(c, "analyst1", "AnalystPass123!")
        return c

    def test_request_appears_in_queue_with_details_and_case_moves_to_pending_approval(self) -> None:
        ap = self._request()
        queue = self.client.get("/api/v1/approvals?status=pending").json()
        self.assertEqual(queue["total"], 1)
        item = queue["items"][0]
        self.assertEqual(item["approval_id"], ap["approval_id"])
        self.assertEqual(item["case_title"], self.client.get(f"/api/v1/cases/{self.case_id}").json()["title"])
        self.assertTrue(item["supporting_evidence_ids"])
        self.assertEqual(self.client.get(f"/api/v1/cases/{self.case_id}").json()["status"], "PENDING_APPROVAL")
        self.assertEqual(self.client.get("/api/v1/dashboard").json()["pending_approvals"], 1)

    def test_other_user_can_approve_and_case_becomes_approved(self) -> None:
        ap = self._request()
        analyst = self._as_analyst()
        res = analyst.post(f"/api/v1/approvals/{ap['approval_id']}/decide", headers={"X-CSRF-Token": self.analyst_csrf}, json={"decision": "approved", "reason": "Evidence verified."})
        self.assertEqual(res.status_code, 200, res.text)
        self.assertEqual(self.client.get(f"/api/v1/cases/{self.case_id}").json()["status"], "APPROVED")

    def test_reject_returns_case_to_rejected(self) -> None:
        ap = self._request()
        analyst = self._as_analyst()
        analyst.post(f"/api/v1/approvals/{ap['approval_id']}/decide", headers={"X-CSRF-Token": self.analyst_csrf}, json={"decision": "rejected", "reason": "Not justified."})
        self.assertEqual(self.client.get(f"/api/v1/cases/{self.case_id}").json()["status"], "REJECTED")

    def test_self_approval_blocked(self) -> None:
        ap = self._request()
        res = self.client.post(f"/api/v1/approvals/{ap['approval_id']}/decide", headers=self.h(), json={"decision": "approved", "reason": "self approve"})
        self.assertEqual(res.status_code, 403)

    def test_modified_parameters_are_refused_and_the_approval_stays(self) -> None:
        ap = self._request()
        res = self.client.post("/api/v1/approvals", headers=self.h(), json={
            "case_id": self.case_id, "action_id": self.rec["action_id"], "target_id": self.rec["target_id"],
            "parameters": {**self.rec["parameters"], "extra": "changed"}})
        self.assertEqual(res.status_code, 403)
        self.assertEqual(self.store.approvals.get_by_id(ap["approval_id"]).status, "pending")

    def test_expired_approval_cannot_be_approved(self) -> None:
        ap = self._request()
        rec = self.store.approvals.get_by_id(ap["approval_id"])
        rec.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        analyst = self._as_analyst()
        res = analyst.post(f"/api/v1/approvals/{ap['approval_id']}/decide", headers={"X-CSRF-Token": self.analyst_csrf}, json={"decision": "approved", "reason": "late"})
        self.assertEqual(res.status_code, 409)
        self.assertEqual(self.store.approvals.get_by_id(ap["approval_id"]).status, "expired")

    def test_approved_action_runs_against_the_provider_and_returns_to_review(self) -> None:
        ap = self._request()
        analyst = self._as_analyst()
        analyst.post(f"/api/v1/approvals/{ap['approval_id']}/decide", headers={"X-CSRF-Token": self.analyst_csrf},
                     json={"decision": "approved", "reason": "Evidence verified."})
        with patch("app.services.executor.IsolatedWriteAdapter", return_value=IsolatedWriteAdapter(
                self.config, client=httpx.Client(transport=httpx.MockTransport(self.tenant)), poll_seconds=0)):
            res = self.client.post("/api/v1/actions/execute", headers=self.h(), json={
                "case_id": self.case_id, "action_id": self.rec["action_id"], "target_id": self.rec["target_id"],
                "parameters": self.rec["parameters"], "approval_id": ap["approval_id"],
            })
        self.assertEqual(res.status_code, 201, res.text)
        self.assertEqual(res.json()["execution"]["verification_status"], "verified_by_provider")
        self.assertFalse(self.tenant.user["accountEnabled"])
        self.assertEqual(self.states(self.case_id)[-3:], ["RESPONSE_PENDING", "VERIFYING", "PENDING_ANALYST_REVIEW"])


class TestGovernance(WorkflowBase):
    """Approval binding, idempotency, recovery and the circuit breaker on a live Sentinel incident."""

    env = {**SENTINEL_ENV, **LIVE, "VERTEX_AI_ENABLED": "true"}

    def setUp(self) -> None:
        super().setUp()
        create_analyst(self.client, self.csrf, "analyst1")
        self.analyst = TestClient(self.app)
        self.analyst_h = {"X-CSRF-Token": login(self.analyst, "analyst1", "AnalystPass123!")}
        self.case_id = self.run_incident("Likely malicious")["case_id"]
        self.approval = self.client.get(f"/api/v1/approvals?case_id={self.case_id}").json()["items"][0]
        self.analyst.post(f"/api/v1/approvals/{self.approval['approval_id']}/decide", headers=self.analyst_h,
                          json={"decision": "approved", "reason": "Evidence verified."})

    def execute(self, **overrides) -> httpx.Response:
        a = self.approval
        body = {"case_id": self.case_id, "action_id": a["action_id"], "target_id": a["target_id"],
                "parameters": a["parameters"], "approval_id": a["approval_id"], **overrides}
        with patch("app.services.executor.IsolatedWriteAdapter", return_value=IsolatedWriteAdapter(
                self.config, client=httpx.Client(transport=httpx.MockTransport(self.tenant)), poll_seconds=0)):
            return self.client.post("/api/v1/actions/execute", headers=self.h(), json=body)

    def test_changed_parameters_cannot_use_the_approval(self) -> None:
        res = self.execute(parameters={**self.approval["parameters"], "user_id": "someone-else"})
        self.assertEqual(res.status_code, 403)
        self.assertEqual(self.store.executions.list_for_case(self.case_id)[1:], [])

    def test_repeat_is_an_idempotent_replay(self) -> None:
        first, again = self.execute(), self.execute()
        self.assertEqual((first.status_code, again.status_code), (201, 201))
        self.assertEqual((first.json()["idempotent_replay"], again.json()["idempotent_replay"]), (False, True))

    def test_recovery_needs_acknowledgement_and_is_not_claimed_verified(self) -> None:
        ex_id = self.execute().json()["execution"]["execution_id"]
        url = f"/api/v1/actions/{ex_id}/recover"
        self.assertEqual(self.client.post(url, headers=self.h(), json={"reason": "Restore", "confirm_risk_acknowledged": False}).status_code, 400)
        res = self.client.post(url, headers=self.h(), json={"reason": "Account re-enabled by owner.", "confirm_risk_acknowledged": True})
        self.assertEqual(res.json()["recovery_status"], "recovery_recorded_not_verified")

    def test_circuit_breaker_after_the_hourly_cap(self) -> None:
        self.execute()
        self.client.patch("/api/v1/policy/config", headers=self.h(), json={"hourly_action_cap": 1})
        a = self.approval
        pol = self.client.post(f"/api/v1/cases/{self.case_id}/policy/evaluate", headers=self.h(), json={
            "action_id": a["action_id"], "target_id": a["target_id"], "parameters": a["parameters"]}).json()
        self.assertEqual((pol["decision"], pol["eligible_for_execution"]), ("denied_circuit_breaker", False))

    def test_analyst_can_return_recollect_and_resolve_with_a_report(self) -> None:
        self.client.post(f"/api/v1/cases/{self.case_id}/lifecycle", headers=self.h(),
                         json={"action": "return_to_review", "reason": "Need fresh evidence."})
        self.assertEqual(self.client.get(f"/api/v1/cases/{self.case_id}").json()["status"], "PENDING_ANALYST_REVIEW")
        res = self.client.post(f"/api/v1/cases/{self.case_id}/lifecycle", headers=self.h(),
                               json={"action": "resolve", "reason": "Contained.", "classification": "TruePositive"})
        self.assertEqual(res.json()["status"], "RESOLVED")
        self.assertEqual(self.client.get(f"/api/v1/cases/{self.case_id}/report.pdf").status_code, 200)
