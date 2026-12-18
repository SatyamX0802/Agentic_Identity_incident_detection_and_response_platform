"""Write access check: which response actions each Entra app may run, read from its token permissions."""

from __future__ import annotations

import base64
import json
from urllib.parse import parse_qs

import httpx

from app.services.write_access import check_write_access
from tests.helpers import make_config
from tests.test_v6_pipeline_e2e import Base
from tests.test_v8_gate import LIVE

READER, EXECUTOR = "22222222-2222-2222-2222-222222222222", "executor-app"
READ_ONLY = {"TENANT_ID": "t", "CLIENT_ID": READER, "CLIENT_SECRET": "s"}


def token(roles: list[str]) -> str:
    payload = base64.urlsafe_b64encode(json.dumps({"roles": roles}).encode()).decode().rstrip("=")
    return f"header.{payload}.signature"


def tenant(grants: dict[tuple[str, str], list[str]]):
    """Token endpoint that grants roles per (client_id, resource)."""
    def handler(req: httpx.Request) -> httpx.Response:
        form = parse_qs(req.read().decode())
        resource = "defender" if "securitycenter" in form["scope"][0] else "graph"
        roles = grants.get((form["client_id"][0], resource))
        if roles is None:
            return httpx.Response(400, json={"error": "unauthorized_client"})
        return httpx.Response(200, json={"access_token": token(roles), "expires_in": 3600})
    return httpx.Client(transport=httpx.MockTransport(handler))


EXECUTOR_GRANTS = {
    (EXECUTOR, "graph"): ["User.RevokeSessions.All", "User.Read.All"],
    (EXECUTOR, "defender"): ["Machine.Isolate", "Machine.Read.All"],
    (READER, "graph"): ["User.Read.All", "Directory.Read.All"],
    (READER, "defender"): ["Machine.Read.All"],
}


def actions(result: dict) -> dict[str, dict]:
    return {a["action_id"]: a for a in result["executor"]["actions"]}


class TestWriteAccess(Base):
    def check(self, grants, **env) -> dict:
        return check_write_access(make_config(**READ_ONLY, **env), http_client=tenant(grants))

    def test_each_action_shows_whether_the_executor_may_run_it(self) -> None:
        result = actions(self.check(EXECUTOR_GRANTS, **LIVE))
        self.assertTrue(result["revoke_signin_sessions"]["allowed"])
        self.assertTrue(result["isolate_device"]["allowed"])
        self.assertEqual(result["disable_entra_user"]["missing"], ["User.EnableDisableAccount.All"])
        self.assertEqual(result["block_ip_indicator"]["missing"], ["Ti.ReadWrite.All"])
        self.assertNotIn("disable_gcp_sa_key", result)

    def test_broader_permissions_also_count(self) -> None:
        grants = {**EXECUTOR_GRANTS, (EXECUTOR, "graph"): ["Directory.ReadWrite.All"]}
        self.assertTrue(actions(self.check(grants, **LIVE))["disable_entra_user"]["allowed"])

    def test_write_permissions_on_the_read_only_app_are_reported(self) -> None:
        grants = {(READER, "graph"): ["User.Read.All", "User.RevokeSessions.All"], (READER, "defender"): ["Ti.ReadWrite.All"]}
        result = self.check(grants)
        self.assertFalse(result["executor"]["configured"])
        self.assertEqual(result["read_only_apps_with_write_permissions"],
                         [{"setting": "CLIENT_ID", "client_id": READER, "permissions": ["Ti.ReadWrite.All", "User.RevokeSessions.All"]}])
        self.assertIn("EXECUTOR_TENANT_ID", result["next_steps"][0])

    def test_token_failure_is_shown_not_hidden(self) -> None:
        grants = {k: v for k, v in EXECUTOR_GRANTS.items() if k != (EXECUTOR, "defender")}
        result = self.check(grants, **LIVE)
        self.assertIn("defender", result["executor"]["errors"])
        self.assertIsNone(actions(result)["isolate_device"]["allowed"])
        self.assertTrue(any("sign in to Defender" in step for step in result["next_steps"]))
        self.assertFalse(any("isolate device" in step for step in result["next_steps"]))

    def test_secret_rotation_also_needs_the_google_executor_account(self) -> None:
        grants = {**EXECUTOR_GRANTS, (EXECUTOR, "graph"): ["Application.ReadWrite.All"]}
        self.assertEqual(actions(self.check(grants, **LIVE))["rotate_app_secret"]["missing"], ["EXECUTOR_GCP_SERVICE_ACCOUNT"])
        self.assertIn("For rotate app secret, set EXECUTOR_GCP_SERVICE_ACCOUNT", " ".join(self.check(grants, **LIVE)["next_steps"]))

    def test_connection_check_includes_write_access_for_admins(self) -> None:
        body = self.client.post("/api/v1/integrations/check", headers=self.h()).json()
        self.assertFalse(body["write_access"]["executor"]["configured"])
        self.assertEqual({c["status"] for c in body["read_capabilities"]}, {"not_configured"})
