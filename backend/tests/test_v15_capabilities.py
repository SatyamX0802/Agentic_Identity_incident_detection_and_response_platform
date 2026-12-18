"""v15: permission table checked against Microsoft Learn, and read capability diagnostics."""

from __future__ import annotations

import unittest

import httpx

from app.integrations.http_base import TOKEN_CACHE
from app.services.capabilities import check_read_capabilities
from app.services.write_access import REQUIREMENTS, check_write_access
from tests.helpers import make_config
from tests.test_v6_sentinel_adapter import SENTINEL_ENV
from tests.test_v8_4_write_access import EXECUTOR, EXECUTOR_GRANTS, READ_ONLY, actions, tenant
from tests.test_v8_executor import jwt
from tests.test_v8_gate import LIVE

ENV = {**SENTINEL_ENV, "DEFENDER_TENANT_ID": "t", "DEFENDER_CLIENT_ID": "sentinel-app", "DEFENDER_CLIENT_SECRET": "s"}


class TestWriteTable(unittest.TestCase):
    def check(self, grants, **env) -> dict:
        return check_write_access(make_config(**READ_ONLY, **env), http_client=tenant(grants))

    def test_session_revocation_has_no_broader_alternative(self) -> None:
        self.assertEqual(REQUIREMENTS["revoke_signin_sessions"][0][1], ("User.RevokeSessions.All",))
        grants = {**EXECUTOR_GRANTS, (EXECUTOR, "graph"): ["User.Read.All", "User.ReadWrite.All", "Directory.ReadWrite.All"]}
        self.assertEqual(actions(self.check(grants, **LIVE))["revoke_signin_sessions"]["missing"], ["User.RevokeSessions.All"])

    def test_directory_write_covers_secret_rotation(self) -> None:
        self.assertIn("Directory.ReadWrite.All", REQUIREMENTS["rotate_app_secret"][0][1])


class FakeTenant:
    def __init__(self, roles: dict[str, list[str]]) -> None:
        self.roles = roles
        self.status: dict[str, int] = {}
        self.bodies: dict[str, dict] = {}

    def __call__(self, req: httpx.Request) -> httpx.Response:
        if req.url.host == "login.microsoftonline.com":
            form = req.read().decode()
            resource = "defender" if "securitycenter" in form else "graph"
            return httpx.Response(200, json={"access_token": jwt(self.roles.get(resource, [])), "expires_in": 3600})
        for prefix, status in self.status.items():
            if req.url.path.startswith(prefix):
                return httpx.Response(status, json={"error": {"code": "x", "message": "refused"}})
        for prefix, body in self.bodies.items():
            if req.url.path.startswith(prefix):
                return httpx.Response(200, json=body)
        return httpx.Response(200, json={"value": [], "results": [], "schema": []})


class TestReadCapabilities(unittest.TestCase):
    def check(self, roles: dict[str, list[str]], status: dict[str, int] | None = None) -> dict[str, dict]:
        TOKEN_CACHE.clear()
        self.tenant = FakeTenant(roles)
        self.tenant.status.update(status or {})
        result = check_read_capabilities(make_config(**ENV), http_client=httpx.Client(transport=httpx.MockTransport(self.tenant)))
        return {c["id"]: c for c in result}

    def test_missing_permission_is_named(self) -> None:
        caps = self.check({"graph": ["User.Read.All"], "defender": []})
        self.assertEqual(caps["advanced_hunting"]["status"], "missing_permission")
        self.assertEqual(caps["advanced_hunting"]["missing"], ["ThreatHunting.Read.All"])
        self.assertEqual(caps["federated_credentials"]["missing"], ["Application.Read.All"])

    def test_granted_and_empty_is_successful_empty(self) -> None:
        caps = self.check({"graph": ["ThreatHunting.Read.All", "RoleManagement.Read.All"], "defender": []})
        self.assertEqual(caps["advanced_hunting"]["status"], "available_empty")
        self.assertEqual(caps["pim_eligible_roles"]["status"], "available_empty")

    def test_refused_despite_permission_is_licence_or_feature(self) -> None:
        caps = self.check({"graph": ["RoleManagement.Read.All"], "defender": []},
                          {"/v1.0/roleManagement/directory/roleEligibilityScheduleInstances": 403})
        self.assertEqual(caps["pim_eligible_roles"]["status"], "licence_or_feature_unavailable")
        self.assertIn("Microsoft Entra ID P2", caps["pim_eligible_roles"]["detail"])

    def test_server_error_is_api_error(self) -> None:
        caps = self.check({"graph": ["ThreatHunting.Read.All"], "defender": []}, {"/v1.0/security/runHuntingQuery": 500})
        self.assertEqual(caps["advanced_hunting"]["status"], "api_error")

    def test_azure_rbac_refused_names_the_role(self) -> None:
        caps = self.check({"graph": [], "defender": []}, {"/subscriptions": 403})
        self.assertEqual(caps["azure_rbac"]["status"], "missing_permission")
        self.assertEqual(caps["azure_rbac"]["missing"], ["Reader (Azure role) on the subscription"])

    def test_threat_intel_without_key_is_not_configured(self) -> None:
        caps = self.check({"graph": [], "defender": []})
        self.assertEqual(caps["gti"]["status"], "not_configured")
