"""v9: service principal disable, Sentinel incident close, permission checks with required access, one shared identity."""

from __future__ import annotations

from unittest.mock import patch

import httpx

from app.config import ConfigurationError
from app.integrations.write_adapters import IsolatedWriteAdapter
from app.services.response_planner import resolve_parameters
from app.services.write_access import check_write_access, required_access
from tests.helpers import make_config
from tests.test_v6_sentinel_adapter import ARM_INCIDENT, SENTINEL_ENV
from tests.test_v8_evidence import SP_ID, record
from tests.test_v8_executor import AdapterBase, LiveBase
from tests.test_v8_gate import LIVE
from tests.test_v8_workflow import WorkflowBase

ONE_PRINCIPAL = {"TENANT_ID": "t", "CLIENT_ID": "sentinel-and-defender-app", "CLIENT_SECRET": "s"}


def names(access: list[dict]) -> list[str]:
    return [a["name"] for a in access]


class TestDisableServicePrincipal(AdapterBase):
    def test_parameters_come_from_the_sign_in_evidence(self) -> None:
        signin = record("ServicePrincipalSignIn", ServicePrincipalId=SP_ID, AppId="app-1")
        self.assertEqual(resolve_parameters("disable_service_principal", SP_ID, [signin]), ({"service_principal_id": SP_ID}, None))
        self.assertEqual(resolve_parameters("disable_service_principal", SP_ID, [])[0], {"service_principal_id": ""})

    def test_the_principal_is_disabled_and_read_back(self) -> None:
        params = {"service_principal_id": "sp-object-1"}
        before = self.adapter.read_state("disable_service_principal", params)
        receipt = self.adapter.execute_containment("disable_service_principal", params)
        self.assertIs(self.adapter.verify("disable_service_principal", params, before, receipt)[0], True)
        self.assertFalse(self.tenant.service_principal["accountEnabled"])


class TestRequiredAccess(LiveBase):
    def test_missing_permission_stops_the_action_before_any_change(self) -> None:
        self.tenant.roles = {"graph": ["User.Read.All"]}
        result, _ = self.execute()
        self.assertEqual(result.status, "failed")
        self.assertEqual(self.writes(), 0)
        access = result.observed_state["required_access"]
        self.assertEqual(names(access), ["User.RevokeSessions.All"])
        self.assertEqual(access[0]["type"], "Microsoft Graph application permission")
        self.assertEqual(result.observed_state["identity"], "executor-app")

    def test_permission_granted_after_the_token_was_cached_is_picked_up(self) -> None:
        self.tenant.roles = {"graph": ["User.Read.All"]}
        self.assertEqual(self.adapter.missing_permissions("revoke_signin_sessions"), ["User.RevokeSessions.All"])
        self.tenant.roles = {"graph": ["User.Read.All", "User.RevokeSessions.All"]}
        self.assertEqual(self.adapter.missing_permissions("revoke_signin_sessions"), [])
        self.assertEqual(self.execute()[0].status, "verified")

    def test_tokens_without_readable_permissions_go_ahead(self) -> None:
        self.assertIsNone(self.adapter.missing_permissions("revoke_signin_sessions"))

    def test_provider_refusal_also_reports_the_required_access(self) -> None:
        self.tenant.fail[("POST", "/revokeSignInSessions")] = 403
        result, _ = self.execute()
        self.assertEqual(result.status, "failed")
        self.assertEqual(names(result.observed_state["required_access"])[0], "User.RevokeSessions.All")

    def test_disabling_an_admin_names_the_entra_role(self) -> None:
        self.assertIn("Privileged Authentication Administrator", names(required_access("disable_entra_user")))


class TestCloseInSentinel(WorkflowBase):
    env = {**SENTINEL_ENV, **LIVE, "VERTEX_AI_ENABLED": "true"}

    def resolve(self, case_id: str, **extra):
        return self.client.post(f"/api/v1/cases/{case_id}/lifecycle", headers=self.h(), json={
            "action": "resolve", "reason": "Confirmed attack, contained", "classification": "TruePositive", **extra})

    def live_case(self) -> str:
        case = self.run_incident("Inconclusive")
        return case["case_id"]

    def close(self, case_id: str):
        with patch("app.services.executor.IsolatedWriteAdapter", return_value=self.adapter()):
            return self.resolve(case_id, close_in_sentinel=True)

    def adapter(self) -> IsolatedWriteAdapter:
        return IsolatedWriteAdapter(self.config, client=httpx.Client(transport=httpx.MockTransport(self.tenant)), poll_seconds=0)

    def test_resolving_closes_the_sentinel_incident_with_its_classification(self) -> None:
        res = self.close(self.live_case())
        self.assertEqual(res.status_code, 200, res.text)
        self.assertEqual(res.json()["status"], "RESOLVED")
        self.assertEqual(res.json()["resolution"]["sentinel_close"]["status"], "closed")
        sent = self.tenant.incident_puts[0]
        self.assertEqual(sent["etag"], '"e1"')
        self.assertEqual({k: sent["properties"][k] for k in ("status", "classification", "classificationReason")},
                         {"status": "Closed", "classification": "TruePositive", "classificationReason": "SuspiciousActivity"})
        self.assertEqual(sent["properties"]["labels"], [{"labelName": "vip"}])

    def test_refused_close_keeps_the_case_resolved_and_reports_the_role(self) -> None:
        case_id = self.live_case()
        self.tenant.fail[("PUT", "/incidents/" + self.tenant_incident_name())] = 403
        body = self.close(case_id).json()
        self.assertEqual(body["status"], "RESOLVED")
        self.assertEqual(body["resolution"]["sentinel_close"]["status"], "failed")
        self.assertIn("Microsoft Sentinel Responder", names(body["resolution"]["sentinel_close"]["required_access"]))

    def tenant_incident_name(self) -> str:
        return ARM_INCIDENT["name"]


class TestOneServicePrincipal(AdapterBase):
    def test_one_principal_can_read_and_write_when_allowed(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "EXECUTOR_CLIENT_ID"):
            make_config(**ONE_PRINCIPAL, EXECUTOR_TENANT_ID="t", EXECUTOR_CLIENT_ID="sentinel-and-defender-app",
                        EXECUTOR_CLIENT_SECRET="s").validate()
        config = make_config(**ONE_PRINCIPAL, ALLOW_SHARED_EXECUTOR_IDENTITY="true")
        config.validate()
        self.assertEqual((config.executor_client_id, config.executor_client_secret), ("sentinel-and-defender-app", "s"))

    def test_write_access_check_accepts_the_shared_principal(self) -> None:
        config = make_config(**ONE_PRINCIPAL, ALLOW_SHARED_EXECUTOR_IDENTITY="true")
        self.tenant.roles = {"graph": ["User.Read.All", "User.RevokeSessions.All"], "defender": []}
        result = check_write_access(config, http_client=httpx.Client(transport=httpx.MockTransport(self.tenant)))
        self.assertTrue(result["executor"]["configured"])
        self.assertTrue(result["executor"]["shared_with_reader"])
        self.assertFalse(any("separate app" in step for step in result["next_steps"]))


class TestSignInFailure(LiveBase):
    def test_a_rejected_sign_in_is_not_reported_as_missing_access(self) -> None:
        self.tenant.fail[("POST", "/revokeSignInSessions")] = 401
        result, _ = self.execute()
        self.assertEqual(result.status, "failed")
        self.assertNotIn("required_access", result.observed_state)
