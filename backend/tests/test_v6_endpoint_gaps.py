"""V6: endpoints that had no dedicated test — catalog, legacy poll alias, admin connectivity check (mocked)."""

from __future__ import annotations

import httpx

from tests.helpers import create_analyst, login
from tests.test_v6_pipeline_e2e import Base, _sentinel_handler
from tests.test_v6_sentinel_adapter import SENTINEL_ENV


class TestCatalogAndLegacyAlias(Base):
    env = SENTINEL_ENV
    handler = staticmethod(_sentinel_handler())

    def test_action_catalog_lists_the_fixed_actions(self) -> None:
        items = self.client.get("/api/v1/actions/catalog").json()["items"]
        self.assertEqual(len(items), 9)
        self.assertIn("revoke_signin_sessions", {i["action_id"] for i in items})

    def test_legacy_poll_alias_behaves_like_sync(self) -> None:
        res = self.client.post("/api/v1/incidents/poll-sentinel", headers=self.h())
        self.assertEqual(res.status_code, 200, res.text)
        self.assertEqual(res.json()["new_cases"], 1)


class TestConnectivityCheck(Base):
    env = SENTINEL_ENV

    def setUp(self) -> None:
        super().setUp()

        def handler(req: httpx.Request) -> httpx.Response:
            if req.url.host == "login.microsoftonline.com":
                return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
            if req.url.host == "management.azure.com":
                return httpx.Response(200, json={"value": []})
            if req.url.host == "api.loganalytics.io":
                return httpx.Response(403, json={})
            if req.url.host == "graph.microsoft.com":
                return httpx.Response(200, json={"value": []})
            return httpx.Response(503, json={})

        self.transport.handler = handler

    def test_admin_check_records_real_outcomes(self) -> None:
        res = self.client.post("/api/v1/integrations/check", headers=self.h())
        self.assertEqual(res.status_code, 200, res.text)
        by_key = {r["key"]: r for r in res.json()["results"]}
        self.assertEqual(by_key["microsoft_sentinel"]["status"], "CONNECTED")
        self.assertEqual(by_key["log_analytics"]["status"], "ERROR")
        self.assertEqual(by_key["log_analytics"]["category"], "insufficient_permissions")
        self.assertEqual(by_key["microsoft_entra_graph"]["status"], "CONNECTED")
        self.assertEqual(by_key["microsoft_defender_xdr"]["status"], "NOT CONFIGURED")
        self.assertEqual(by_key["vertex_ai"]["status"], "NOT CONFIGURED")
        health = {p["key"]: p for p in self.client.get("/api/v1/integrations/health").json()["providers"]}
        self.assertEqual(health["microsoft_sentinel"]["status"], "CONNECTED")
        self.assertIsNotNone(health["microsoft_sentinel"]["last_success_at"])
        self.assertEqual(health["log_analytics"]["last_error_category"], "insufficient_permissions")

    def test_analyst_cannot_run_connectivity_check(self) -> None:
        create_analyst(self.client, self.csrf, "analyst2")
        from fastapi.testclient import TestClient

        analyst = TestClient(self.app)
        csrf = login(analyst, "analyst2", "AnalystPass123!")
        res = analyst.post("/api/v1/integrations/check", headers={"X-CSRF-Token": csrf})
        self.assertEqual(res.status_code, 403)
