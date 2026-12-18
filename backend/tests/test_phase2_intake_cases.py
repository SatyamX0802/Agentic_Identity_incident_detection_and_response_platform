"""Phase 2 tests: Sentinel intake (webhook, JSON, manual), deduplication, lifecycle, triage, 10 Demo scenarios & Dashboard."""

from __future__ import annotations

import unittest

from fastapi.testclient import TestClient

from app.config import AppConfig
from app.core.security import hash_password
from app.main import create_app
from app.repositories.memory import InMemoryStore


def _make_config(**overrides: str) -> AppConfig:
    env = {
        "APP_ENV": "development",
        "PIPELINE_EXECUTION": "inline",
        "AUTO_INVESTIGATE": "true",
        "VERTEX_AI_ENABLED": "false",
        "APP_SESSION_SECRET": "k" * 48,
        "BOOTSTRAP_ADMIN_USER": "admin@local.invalid",
        "BOOTSTRAP_ADMIN_PASSWORD_HASH": hash_password("AdminPass123!"),
        "WEBHOOK_SHARED_SECRET": "sentinel-webhook-secret-token-value",
    }
    env.update(overrides)
    return AppConfig.from_env(env)


class TestPhase2IntakeCasesTriageDemo(unittest.TestCase):
    def setUp(self) -> None:
        self.config = _make_config()
        self.store = InMemoryStore()
        self.app = create_app(config=self.config, store=self.store)
        self.client = TestClient(self.app)
        login_res = self.client.post(
            "/api/v1/auth/login",
            json={"identifier": "admin@local.invalid", "password": "AdminPass123!"},
        )
        self.assertEqual(login_res.status_code, 200)
        self.csrf = login_res.json()["csrf_token"]

    def _headers(self) -> dict[str, str]:
        return {"X-CSRF-Token": self.csrf}

    def test_sentinel_webhook_auth_deduplication_and_dashboard_visibility(self) -> None:
        sentinel_payload = {
            "properties": {
                "incidentNumber": 4401,
                "title": "Sentinel: Impossible travel sign-in for finance user",
                "description": "User alice.wong@corp.invalid signed in from 203.0.113.10 on LAPTOP-FIN-09.",
                "severity": "High",
            }
        }
        # Missing or wrong webhook secret must be rejected
        unauth = self.client.post("/api/v1/incidents/sentinel-webhook", json=sentinel_payload)
        self.assertEqual(unauth.status_code, 401)
        wrong = self.client.post(
            "/api/v1/incidents/sentinel-webhook",
            headers={"X-Webhook-Secret": "wrong-secret"},
            json=sentinel_payload,
        )
        self.assertEqual(wrong.status_code, 401)

        # Valid webhook ingests Sentinel incident and triages automatically
        ok = self.client.post(
            "/api/v1/incidents/sentinel-webhook",
            headers={"X-Webhook-Secret": "sentinel-webhook-secret-token-value"},
            json=sentinel_payload,
        )
        self.assertEqual(ok.status_code, 201)
        body = ok.json()
        self.assertFalse(body["deduplicated"])
        case = body["case"]
        self.assertEqual(case["source"], "microsoft_sentinel")
        self.assertEqual(case["source_type"], "sentinel")
        # v6: payload without an ARM resource name is keyed by its incident number
        self.assertEqual(case["provider_incident_id"], "number-4401")
        # v6: pipeline ran triage → collection → investigation; Vertex AI is disabled in tests → FAILED (visible)
        self.assertEqual(case["status"], "FAILED")
        self.assertEqual(case["last_error"]["category"], "vertex_ai_disabled")
        self.assertIn("alice.wong@corp.invalid", case["entities"]["identities"])
        self.assertIn("203.0.113.10", case["entities"]["ip_addresses"])
        self.assertIn("LAPTOP-FIN-09", case["entities"]["devices"])
        self.assertFalse(case["triage"]["can_authorize_action"])

        # Replaying same Sentinel incident deduplicates cleanly
        dup = self.client.post(
            "/api/v1/incidents/sentinel-webhook",
            headers={"X-Webhook-Secret": "sentinel-webhook-secret-token-value"},
            json=sentinel_payload,
        )
        self.assertEqual(dup.status_code, 201)
        self.assertTrue(dup.json()["deduplicated"])
        self.assertEqual(dup.json()["case"]["case_id"], case["case_id"])
        self.assertEqual(dup.json()["case"]["duplicate_count"], 1)

        # Dashboard immediately reflects the Sentinel incident
        dash = self.client.get("/api/v1/dashboard")
        self.assertEqual(dash.status_code, 200)
        d = dash.json()
        self.assertEqual(d["total_cases"], 1)
        self.assertEqual(d["active_cases"], 1)
        self.assertEqual(d["recent_incidents"][0]["provider_incident_id"], "number-4401")

    def test_sentinel_webhook_returns_503_when_secret_unconfigured(self) -> None:
        cfg = _make_config(WEBHOOK_SHARED_SECRET="")
        app = create_app(config=cfg, store=InMemoryStore())
        c = TestClient(app)
        res = c.post("/api/v1/incidents/sentinel-webhook", json={"title": "Test"})
        self.assertEqual(res.status_code, 503)

    def test_case_lifecycle_transitions_notes_and_search_filter_pagination(self) -> None:
        created = self.client.post(
            "/api/v1/incidents/sentinel-webhook",
            headers={"X-Webhook-Secret": "sentinel-webhook-secret-token-value"},
            json={"properties": {
                "incidentNumber": 5501,
                "title": "Sentinel: Global Admin role assignment anomaly",
                "description": "adm.root@corp.invalid activated Global Admin from 203.0.113.5",
                "severity": "Medium",
            }},
        )
        self.assertEqual(created.status_code, 201)
        case_id = created.json()["case"]["case_id"]
        # Privileged identity triage escalates Medium -> High automatically
        self.assertEqual(created.json()["case"]["severity"], "High")

        # v6: lifecycle state is not PATCH-able; analyst decisions go through /lifecycle
        invalid = self.client.patch(f"/api/v1/cases/{case_id}", headers=self._headers(), json={"status": "RESOLVED"})
        self.assertEqual(invalid.status_code, 422)
        self.assertEqual(self.client.get(f"/api/v1/cases/{case_id}").json()["status"], "FAILED")
        not_allowed = self.client.post(
            f"/api/v1/cases/{case_id}/lifecycle", headers=self._headers(),
            json={"action": "return_to_review", "reason": "Reviewing manually"},
        )
        self.assertEqual(not_allowed.status_code, 200)
        self.assertEqual(not_allowed.json()["status"], "PENDING_ANALYST_REVIEW")
        bad = self.client.post(
            f"/api/v1/cases/{case_id}/lifecycle", headers=self._headers(),
            json={"action": "return_to_review", "reason": "again"},
        )
        self.assertEqual(bad.status_code, 409)
        resolved = self.client.post(
            f"/api/v1/cases/{case_id}/lifecycle", headers=self._headers(),
            json={"action": "resolve", "reason": "Verified with identity owner", "classification": "BenignPositive"},
        )
        self.assertEqual(resolved.json()["status"], "RESOLVED")
        assigned = self.client.patch(f"/api/v1/cases/{case_id}", headers=self._headers(), json={"assigned_to": "admin"})
        self.assertEqual(assigned.json()["assigned_to"], "admin")

        # Add note
        note = self.client.post(
            f"/api/v1/cases/{case_id}/notes",
            headers=self._headers(),
            json={"content": "Verified with identity owner; investigating sign-in logs."},
        )
        self.assertEqual(note.status_code, 201)

        # Search, filter & paginate
        listing = self.client.get(
            "/api/v1/cases?q=Global+Admin&severity=High&limit=10&offset=0"
        )
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(listing.json()["total"], 1)
        self.assertEqual(listing.json()["items"][0]["case_id"], case_id)

if __name__ == "__main__":
    unittest.main()
