"""V6 end-to-end: ingestion → lifecycle pipeline → investigation → disposition → approvals (API level).

External providers are MOCKED (httpx MockTransport / fake Vertex SDK client). Each test states which
behaviour it proves. None of these is a live-tenant or live-Vertex test.
"""

from __future__ import annotations

import json
import unittest
from types import SimpleNamespace

import httpx
from fastapi.testclient import TestClient

from app.integrations.http_base import TOKEN_CACHE
from app.main import create_app
from app.repositories.memory import InMemoryStore
from app.services.incident_policy import evaluate_disposition
from app.services.vertex_ai import VertexAIService
from tests.helpers import login, make_config, sentinel_incident
from tests.test_v6_sentinel_adapter import ARM_INCIDENT, ENTITIES, SENTINEL_ENV
from tests.test_v6_vertex_investigation import FakeModels, _response

FULL_PIPELINE = [
    "RECEIVED", "NORMALIZING", "TRIAGE_PENDING", "TRIAGING", "CONTEXT_COLLECTION_PENDING", "COLLECTING_CONTEXT",
    "INVESTIGATION_PENDING", "INVESTIGATING", "INVESTIGATION_VALIDATION", "RISK_ASSESSMENT", "POLICY_EVALUATION",
    "RECOMMENDATION_READY",
]


class RecordingTransport:
    def __init__(self, handler=None) -> None:
        self.calls: list[httpx.Request] = []
        self.handler = handler

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if self.handler:
            return self.handler(request)
        return httpx.Response(599, json={})


class Base(unittest.TestCase):
    env: dict[str, str] = {}

    def setUp(self) -> None:
        TOKEN_CACHE.clear()
        self.config = make_config(**self.env)
        self.store = InMemoryStore()
        self.app = create_app(config=self.config, store=self.store)
        self.transport = RecordingTransport(getattr(self, "handler", None))
        self.app.state.graph_http_client = httpx.Client(transport=httpx.MockTransport(self.transport))
        self.client = TestClient(self.app)
        self.csrf = login(self.client)

    def h(self) -> dict[str, str]:
        return {"X-CSRF-Token": self.csrf}

    def states(self, case_id: str) -> list[str]:
        body = self.client.get(f"/api/v1/cases/{case_id}/lifecycle").json()
        return [e["new_state"] for e in body["events"]]


class TestDispositionPolicyUnit(unittest.TestCase):
    def _run(self, source_type: str, *, verdict="Likely benign", risk="Low", gaps=0, contradicting=1, supporting=0, recs=0):
        case = SimpleNamespace(source_type=source_type, severity="Low", case_id="c")
        inv = SimpleNamespace(
            status="completed", verdict=verdict, risk_level=risk, report={"recommendations": [{}] * recs},
            supporting_evidence_ids=["s"] * supporting, contradicting_evidence_ids=["c"] * contradicting,
        )
        evidence = [SimpleNamespace(collection_status="missing", normalized_fields={})] * gaps
        return evaluate_disposition(case, evidence, inv)

    def test_incidents_are_never_resolved_automatically(self) -> None:
        self.assertEqual(self._run("sentinel")["decision"], "analyst_review")
        self.assertEqual(self._run("sentinel", verdict="Likely malicious", risk="High", recs=1)["decision"], "analyst_review")
        self.assertEqual(self._run("sentinel", verdict="Inconclusive")["decision"], "inconclusive")

    def test_sentinel_high_risk_flags_approval_workflow(self) -> None:
        self.assertTrue(self._run("sentinel", verdict="Likely malicious", risk="High", supporting=1, contradicting=0)["approval_workflow_required"])


class TestSentinelWebhookLifecycle(Base):
    def _webhook(self) -> dict:
        payload = {"object": {**ARM_INCIDENT, "properties": {**ARM_INCIDENT["properties"], "relatedEntities": ENTITIES["entities"]}}}
        res = self.client.post("/api/v1/incidents/sentinel-webhook", headers={"X-Webhook-Secret": "sentinel-webhook-secret-token-value"}, json=payload)
        self.assertEqual(res.status_code, 201, res.text)
        return res.json()["case"]

    def test_sentinel_incident_with_vertex_disabled_fails_visibly_and_is_never_resolved(self) -> None:
        case = self._webhook()
        self.assertEqual(case["source_type"], "sentinel")
        self.assertEqual(case["provider_incident_id"], ARM_INCIDENT["name"])
        detail = self.client.get(f"/api/v1/cases/{case['case_id']}").json()
        self.assertEqual(detail["status"], "FAILED")
        self.assertEqual(detail["last_error"]["category"], "vertex_ai_disabled")
        self.assertEqual(detail["identities"] if "identities" in detail else detail["entities"]["identities"], ["alice@contoso.com"])
        inv = self.client.get(f"/api/v1/cases/{case['case_id']}/investigations").json()["items"][0]
        self.assertEqual(inv["status"], "failed")
        self.assertIsNone(inv["report"])

    def test_duplicate_webhook_is_deduplicated_and_refreshes_metadata_without_reprocessing(self) -> None:
        first = self._webhook()
        events_before = len(self.states(first["case_id"]))
        second = self._webhook()
        self.assertEqual(first["case_id"], second["case_id"])
        self.assertEqual(len(self.states(first["case_id"])), events_before)
        detail = self.client.get(f"/api/v1/cases/{first['case_id']}").json()
        self.assertEqual(detail["duplicate_count"], 1)

    def test_analyst_can_resolve_failed_sentinel_case_with_reason(self) -> None:
        case = self._webhook()
        res = self.client.post(f"/api/v1/cases/{case['case_id']}/lifecycle", headers=self.h(), json={"action": "resolve", "reason": "Confirmed user travel with manager."})
        self.assertEqual(res.status_code, 200, res.text)
        self.assertEqual(res.json()["status"], "RESOLVED")
        self.assertEqual(res.json()["resolution"]["resolved_by"], "admin")
        self.assertFalse(res.json()["resolution"]["automatic"])

    def test_resolve_requires_reason(self) -> None:
        case = self._webhook()
        res = self.client.post(f"/api/v1/cases/{case['case_id']}/lifecycle", headers=self.h(), json={"action": "resolve", "reason": ""})
        self.assertEqual(res.status_code, 422)

    def test_status_cannot_be_patched_directly(self) -> None:
        case = self._webhook()
        res = self.client.patch(f"/api/v1/cases/{case['case_id']}", headers=self.h(), json={"status": "RESOLVED"})
        self.assertEqual(res.status_code, 422)


class TestSentinelWithVertex(Base):
    env = {"VERTEX_AI_ENABLED": "true"}

    def _fake_vertex(self, body_factory) -> FakeModels:
        models = FakeModels([])
        store = self.store

        class _Models:
            def generate_content(self_inner, *, model, contents, config):
                models.calls.append({"contents": contents})
                return _response(json.dumps(body_factory(contents, store)))

        self.app.state.pipeline.vertex_service = VertexAIService(self.config, client_factory=lambda: SimpleNamespace(models=_Models()))
        return models

    def test_low_risk_benign_sentinel_incident_stays_in_analyst_review(self) -> None:
        def benign(contents: str, store: InMemoryStore) -> dict:
            pkg = json.loads(contents.split("<UNTRUSTED_TELEMETRY_DATA>")[1].split("</UNTRUSTED_TELEMETRY_DATA>")[0])
            alert = next(e for e in pkg["evidence"] if e["source_type"] == "incident")
            eid = alert["evidence_id"]
            return {
                "verdict": "Likely benign", "assessed_severity": "Low", "incident_classification": "benign",
                "executive_summary": "Benign test.", "affected_identities": [], "affected_devices": [],
                "ip_addresses_and_locations": [], "suspicious_signin_activity": [], "authentication_findings": [],
                "privilege_and_role_findings": [], "defender_xdr_findings": [], "sentinel_findings": [], "gcp_findings": [], "azure_activity_findings": [],
                "supporting_evidence": [], "contradicting_evidence": [{"evidence_id": eid, "explanation": "x"}],
                "timeline": [], "blast_radius": {"summary": "none", "potentially_affected": [], "evidence_ids": []},
                "indicators_of_compromise": [], "false_positive_assessment": {"likelihood": "high", "rationale": "x", "evidence_ids": [eid]},
                "missing_evidence": [], "limitations": [], "risk_assessment": {"level": "Low", "rationale": "x", "evidence_ids": [eid]},
                "recommended_next_steps": [], "recommended_containment_actions": [], "eradication_and_recovery_steps": [],
                "analyst_decision_requirements": ["Confirm and close."],
                "hypotheses": [
                    {"statement": "Attack", "explanation_type": "malicious", "status": "refuted", "supporting_evidence_ids": [],
                     "contradicting_evidence_ids": [eid], "checks_needed": []},
                    {"statement": "Expected activity", "explanation_type": "benign", "status": "supported",
                     "supporting_evidence_ids": [eid], "contradicting_evidence_ids": [], "checks_needed": []}],
            }

        models = self._fake_vertex(benign)
        payload = {"object": {**ARM_INCIDENT, "properties": {**ARM_INCIDENT["properties"], "severity": "Low"}}}
        res = self.client.post("/api/v1/incidents/sentinel-webhook", headers={"X-Webhook-Secret": "sentinel-webhook-secret-token-value"}, json=payload)
        cid = res.json()["case"]["case_id"]
        detail = self.client.get(f"/api/v1/cases/{cid}").json()
        self.assertEqual(len(models.calls), 2)  # investigation agent, response planner
        self.assertEqual(detail["status"], "PENDING_ANALYST_REVIEW")
        self.assertNotIn("RESOLVED", self.states(cid))
        self.assertEqual(detail["disposition"]["decision"], "analyst_review")
        report = self.client.get(f"/api/v1/cases/{cid}/report").json()
        self.assertEqual(report["llm"]["verdict"], "Likely benign")
        self.assertEqual(report["model_information"]["provider"], "google_vertex_ai")


def _sentinel_handler(fail_status: int | None = None):
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        if fail_status and req.url.host == "management.azure.com":
            return httpx.Response(fail_status, json={})
        if req.url.path.endswith("/incidents"):
            return httpx.Response(200, json={"value": [ARM_INCIDENT]})
        if req.url.path.endswith("/entities"):
            return httpx.Response(200, json=ENTITIES)
        if req.url.path.endswith("/alerts"):
            return httpx.Response(200, json={"value": [{"name": "a1", "properties": {"alertDisplayName": "Impossible travel", "productName": "Azure Sentinel", "systemAlertId": "a1"}}]})
        return httpx.Response(404, json={})
    return handler


class TestSentinelSync(Base):
    env = SENTINEL_ENV
    handler = staticmethod(_sentinel_handler())

    def test_sync_ingests_real_incident_with_entities_then_deduplicates(self) -> None:
        res = self.client.post("/api/v1/sentinel/sync", headers=self.h())
        self.assertEqual(res.status_code, 200, res.text)
        body = res.json()
        self.assertEqual(body["fetched"], 1)
        self.assertEqual(body["new_cases"], 1)
        case = self.client.get(f"/api/v1/cases/{body['case_ids'][0]}").json()
        self.assertEqual(case["source_type"], "sentinel")
        self.assertEqual(case["provider_metadata"]["incident_number"], 3177)
        self.assertEqual(case["entities"]["identities"], ["alice@contoso.com"])
        self.assertEqual(case["provider_metadata"]["alerts"][0]["alert_display_name"], "Impossible travel")
        again = self.client.post("/api/v1/sentinel/sync", headers=self.h()).json()
        self.assertEqual(again["new_cases"], 0)
        self.assertEqual(again["deduplicated"], 1)
        status = self.client.get("/api/v1/sentinel/status").json()
        self.assertEqual(status["last_result"], "success")
        self.assertIsNotNone(status["last_success_at"])
        self.assertEqual(status["cursor_last_modified_utc"], "2026-12-01T10:05:00Z")

    def test_no_incidents_is_reported_distinctly(self) -> None:
        self.transport.handler = lambda r: (
            httpx.Response(200, json={"access_token": "tok", "expires_in": 3600}) if r.url.host == "login.microsoftonline.com" else httpx.Response(200, json={"value": []})
        )
        body = self.client.post("/api/v1/sentinel/sync", headers=self.h()).json()
        self.assertEqual(body["result"], "no_incidents")


class TestSentinelSyncFailures(Base):
    env = SENTINEL_ENV
    handler = staticmethod(_sentinel_handler(fail_status=403))

    def test_permission_failure_is_displayed_accurately_and_no_synthetic_substitute(self) -> None:
        res = self.client.post("/api/v1/sentinel/sync", headers=self.h())
        self.assertEqual(res.status_code, 502)
        self.assertEqual(res.json()["detail"]["category"], "insufficient_permissions")
        status = self.client.get("/api/v1/sentinel/status").json()
        self.assertEqual(status["last_error_category"], "insufficient_permissions")
        self.assertEqual(self.client.get("/api/v1/cases").json()["total"], 0)
        integ = {p["key"]: p for p in self.client.get("/api/v1/integrations/health").json()["providers"]}
        self.assertEqual(integ["microsoft_sentinel"]["status"], "ERROR")

    def test_auth_failure_category(self) -> None:
        self.transport.handler = lambda r: httpx.Response(401, json={"error": "invalid_client"})
        res = self.client.post("/api/v1/sentinel/sync", headers=self.h())
        self.assertEqual(res.json()["detail"]["category"], "auth_failure")


class TestSentinelNotConfigured(Base):
    def test_not_configured_returns_503_with_category(self) -> None:
        res = self.client.post("/api/v1/sentinel/sync", headers=self.h())
        self.assertEqual(res.status_code, 503)
        self.assertEqual(res.json()["detail"]["category"], "not_configured")


class TestIntegrationHealthHonesty(Base):
    env = SENTINEL_ENV

    def test_configured_but_untested_is_not_verified_never_connected(self) -> None:
        providers = self.client.get("/api/v1/integrations/health").json()["providers"]
        by_key = {p["key"]: p for p in providers}
        self.assertEqual(by_key["microsoft_sentinel"]["status"], "NOT VERIFIED")
        self.assertEqual(by_key["vertex_ai"]["status"], "NOT CONFIGURED")
        self.assertFalse(any(p["status"] == "CONNECTED" for p in providers))


class TestExecutionNeedsApproval(Base):
    def test_a_person_cannot_run_an_action_without_an_approval(self) -> None:
        payload = {"object": {**ARM_INCIDENT, "properties": {**ARM_INCIDENT["properties"], "relatedEntities": ENTITIES["entities"]}}}
        cid = self.client.post("/api/v1/incidents/sentinel-webhook", headers={"X-Webhook-Secret": "sentinel-webhook-secret-token-value"}, json=payload).json()["case"]["case_id"]
        res = self.client.post("/api/v1/actions/execute", headers=self.h(), json={
            "case_id": cid, "action_id": "revoke_signin_sessions", "target_id": "alice@contoso.com",
            "parameters": {"user_id": "alice@contoso.com"},
        })
        self.assertIn(res.status_code, {403, 409})
        self.assertEqual(self.store.executions.list_for_case(cid), [])


class TestDashboard(Base):
    def test_counts_by_state(self) -> None:
        for name in ("inc-a", "inc-b"):
            sentinel_incident(self.client, name)
        d = self.client.get("/api/v1/dashboard").json()
        self.assertEqual((d["total_cases"], d["resolved_incidents"]), (2, 0))
        self.assertEqual(d["failed_investigations"], 2)  # Vertex AI disabled: investigations fail visibly
        self.assertIn("integrations", d)
