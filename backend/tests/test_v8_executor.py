"""Stages 5-6: provider writes, read-back verification and failure handling (providers mocked)."""

from __future__ import annotations

import base64
import json
import unittest
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import patch

import httpx

from app.integrations.http_base import (
    FEDERATED_CREDENTIAL,
    TOKEN_CACHE,
    ProviderIntegrationError,
    acquire_entra_token,
)
from app.integrations.write_adapters import IsolatedWriteAdapter
from app.repositories.memory import InMemoryStore
from app.services import lifecycle as lc
from app.services.executor import execute_controlled_action
from tests.helpers import make_config
from tests.test_v6_collector import _sentinel_case
from tests.test_v6_sentinel_adapter import SENTINEL_ENV
from tests.test_v8_evidence import APP_ID, KEY_ID
from tests.test_v8_gate import LIVE, USER, investigation, profile_record


class FakeTenant:
    """Minimal stateful stand-in for Graph, Defender, Google Cloud and Sentinel."""

    def __init__(self) -> None:
        self.user = {"accountEnabled": True, "signInSessionsValidFromDateTime": "2026-01-01T00:00:00Z"}
        self.risk = {"riskState": "atRisk"}
        self.grant = True
        self.keys = [KEY_ID]
        self.indicators: list[dict] = []
        self.gcp_key_disabled = False
        self.isolation = "Succeeded"
        self.fail: dict[tuple[str, str], object] = {}
        self.ignore_writes = False
        self.calls: list[tuple[str, str]] = []
        self.service_principal = {"accountEnabled": True}
        self.incident = {"etag": '"e1"', "properties": {"title": "Failed logons", "severity": "High", "status": "New",
                                                       "labels": [{"labelName": "vip"}], "incidentNumber": 8100}}
        self.incident_puts: list[dict] = []
        # Application permissions put in issued tokens, by resource; None issues a token without readable claims.
        self.roles: dict[str, list[str]] | None = None

    def __call__(self, req: httpx.Request) -> httpx.Response:
        method, path = req.method, req.url.path
        if req.url.host == "login.microsoftonline.com":
            if self.roles is None:
                return httpx.Response(200, json={"access_token": "tok"})
            resource = "defender" if "securitycenter" in req.read().decode() else "graph"
            return httpx.Response(200, json={"access_token": jwt(self.roles.get(resource, [])), "expires_in": 3600})
        self.calls.append((method, path))
        for (m, suffix), outcome in self.fail.items():
            if m == method and path.endswith(suffix):
                if isinstance(outcome, Exception):
                    raise outcome
                return httpx.Response(outcome, json={})
        body = json.loads(req.read() or b"{}")
        if method != "GET" and self.ignore_writes:
            return httpx.Response(200, json={})
        if "/incidents/" in path and "/comments/" not in path:
            if method == "PUT":
                self.incident_puts.append(body)
                self.incident = {"etag": '"e2"', "properties": body["properties"]}
            return httpx.Response(200, json=self.incident)
        if path.startswith("/v1.0/servicePrincipals/"):
            if method == "PATCH":
                self.service_principal.update(body)
                return httpx.Response(204)
            return httpx.Response(200, json=self.service_principal)
        if path.endswith("/revokeSignInSessions"):
            self.user["signInSessionsValidFromDateTime"] = datetime.now(UTC).isoformat()
        elif path.endswith("/confirmCompromised"):
            self.risk = {"riskState": "confirmedCompromised"}
            return httpx.Response(204)
        elif "/riskyUsers/" in path:
            return httpx.Response(200, json=self.risk)
        elif path.startswith("/v1.0/users/"):
            if method == "PATCH":
                self.user.update(body)
                return httpx.Response(204)
            return httpx.Response(200, json=self.user)
        elif "/oauth2PermissionGrants/" in path:
            if method == "DELETE":
                self.grant = False
                return httpx.Response(204)
            return httpx.Response(200 if self.grant else 404, json={})
        elif path.endswith("/addPassword"):
            self.keys.append("new-key")
            return httpx.Response(200, json={"keyId": "new-key", "secretText": "generated-secret"})
        elif path.endswith("/removePassword"):
            self.keys.remove(body["keyId"])
            return httpx.Response(204)
        elif "/applications(" in path:
            return httpx.Response(200, json={"passwordCredentials": [{"keyId": k} for k in self.keys]})
        elif path.endswith("/isolate"):
            return httpx.Response(201, json={"id": "ma-1", "status": "Pending"})
        elif path == "/api/machineactions/ma-1":
            return httpx.Response(200, json={"status": self.isolation})
        elif path == "/api/indicators":
            if method == "POST":
                self.indicators.append(body)
            return httpx.Response(200, json={"value": self.indicators})
        elif path.endswith(":disable"):
            self.gcp_key_disabled = True
        elif "/serviceAccounts/" in path:
            return httpx.Response(200, json={"disabled": self.gcp_key_disabled})
        return httpx.Response(200, json={"healthStatus": "Active"})


def jwt(roles: list[str]) -> str:
    claims = base64.urlsafe_b64encode(json.dumps({"roles": roles}).encode()).decode().rstrip("=")
    return f"header.{claims}.signature"


ACTIONS = {
    "revoke_signin_sessions": {"user_id": "aad-1"},
    "mark_user_compromised": {"user_id": "aad-1"},
    "disable_entra_user": {"user_id": "aad-1"},
    "revoke_oauth_grants": {"grant_id": "grant-1"},
    "rotate_app_secret": {"app_id": APP_ID, "key_id": KEY_ID},
    "isolate_device": {"device_id": "m-1", "isolation_type": "Selective"},
    "block_ip_indicator": {"ip_address": "8.8.8.8"},
    "disable_service_principal": {"service_principal_id": "sp-object-1"},
    "disable_gcp_sa_key": {"service_account": "svc@p.iam.gserviceaccount.com", "key_id": "k1"},
}


class AdapterBase(unittest.TestCase):
    def setUp(self) -> None:
        TOKEN_CACHE.clear()
        self.tenant = FakeTenant()
        self.config = make_config(**LIVE, **{k: v for k, v in SENTINEL_ENV.items() if k not in LIVE})
        self.adapter = IsolatedWriteAdapter(
            self.config, client=httpx.Client(transport=httpx.MockTransport(self.tenant)), gcp_token_provider=lambda: "gcp", poll_seconds=0)


class TestWriteAdapter(AdapterBase):
    def run_action(self, action_id: str) -> bool | None:
        params = ACTIONS[action_id]
        before = self.adapter.read_state(action_id, params)
        receipt = self.adapter.execute_containment(action_id, params)
        return self.adapter.verify(action_id, params, before, receipt)[0]

    def test_every_catalog_action_is_written_and_read_back(self) -> None:
        for action_id in ACTIONS:
            with self.subTest(action_id):
                self.assertIs(self.run_action(action_id), True)

    def test_write_that_changed_nothing_is_not_verified(self) -> None:
        self.tenant.ignore_writes = True
        self.assertIs(self.run_action("revoke_signin_sessions"), False)

    def test_pending_isolation_is_not_called_contained(self) -> None:
        self.tenant.isolation = "Pending"
        self.assertIsNone(self.run_action("isolate_device"))

    def test_rotation_keeps_the_old_secret_if_the_new_one_cannot_be_stored(self) -> None:
        self.tenant.fail[("POST", ":addVersion")] = 403
        with self.assertRaises(ProviderIntegrationError):
            self.adapter.execute_containment("rotate_app_secret", ACTIONS["rotate_app_secret"])
        self.assertEqual(self.tenant.keys, [KEY_ID])

    def test_rotation_receipt_never_contains_the_secret(self) -> None:
        receipt = self.adapter.execute_containment("rotate_app_secret", ACTIONS["rotate_app_secret"])
        self.assertNotIn("generated-secret", json.dumps(receipt))

    def test_only_public_ip_addresses_reach_defender(self) -> None:
        for value in ("10.0.0.5", "8.8.8.8' or true"):
            with self.subTest(value), self.assertRaises(ProviderIntegrationError):
                self.adapter.read_state("block_ip_indicator", {"ip_address": value})

    def test_no_executor_credentials_means_no_write(self) -> None:
        with self.assertRaises(ProviderIntegrationError):
            IsolatedWriteAdapter(make_config()).execute_containment("revoke_signin_sessions", {"user_id": "x"})


class LiveBase(AdapterBase):
    def setUp(self) -> None:
        super().setUp()
        self.store = InMemoryStore()
        self.case = _sentinel_case(identities=[USER])
        self.case.status = lc.RECOMMENDATION_READY
        self.case.provider_metadata["incident_name"] = "73e01a99"
        self.store.cases.save(self.case)
        profile = profile_record([])
        profile.case_id = self.case.case_id
        self.store.evidence.save(profile)
        self.store.investigations.save(SimpleNamespace(case_id=self.case.case_id, **vars(investigation())))

    def execute(self):
        return execute_controlled_action(
            self.store, self.config, case_id=self.case.case_id, action_id="revoke_signin_sessions", target_id=USER,
            parameters={"user_id": "aad-1"}, approval_id=None, actor="system.pipeline", actor_role="system", write_adapter=self.adapter)

    def writes(self) -> int:
        return sum(path.endswith("/revokeSignInSessions") for _, path in self.tenant.calls)


class TestLiveExecution(LiveBase):
    def test_verified_by_provider_state_and_commented_on_the_incident(self) -> None:
        result, _ = self.execute()
        self.assertEqual((result.status, result.verification_status), ("verified", "verified_by_provider"))
        self.assertTrue(any(m == "PUT" and "/incidents/73e01a99/comments/" in p for m, p in self.tenant.calls))
        self.assertEqual(self.case.status, lc.PENDING_ANALYST_REVIEW)

    def test_repeat_is_idempotent(self) -> None:
        self.execute()
        self.assertTrue(self.execute()[1])
        self.assertEqual(self.writes(), 1)

    def test_timed_out_write_is_unknown_and_not_retried(self) -> None:
        self.tenant.fail[("POST", "/revokeSignInSessions")] = httpx.ReadTimeout("slow")
        self.assertEqual(self.execute()[0].status, "unknown")
        self.assertTrue(self.execute()[1])  # a later automatic run does not send it again either
        self.assertEqual(self.writes(), 1)

    def test_unexpected_error_during_a_write_is_recorded_as_unknown(self) -> None:
        with patch.object(IsolatedWriteAdapter, "execute_containment", side_effect=KeyError("secretText")):
            self.assertEqual(self.execute()[0].status, "unknown")
        self.assertEqual(self.case.status, lc.PENDING_ANALYST_REVIEW)

    def test_rejected_write_fails(self) -> None:
        self.tenant.fail[("POST", "/revokeSignInSessions")] = 403
        self.assertEqual(self.execute()[0].status, "failed")
        self.assertEqual(self.case.status, lc.FAILED)

    def test_nothing_is_written_when_state_cannot_be_read_first(self) -> None:
        self.tenant.fail[("GET", "/users/aad-1")] = 403
        self.assertEqual(self.execute()[0].status, "failed")
        self.assertEqual(self.writes(), 0)

    def test_comment_failure_does_not_change_the_result(self) -> None:
        with patch.object(IsolatedWriteAdapter, "comment_incident", side_effect=ProviderIntegrationError("no", status_code=403)):
            result, _ = self.execute()
        self.assertEqual(result.status, "verified")
        self.assertEqual(result.observed_state["sentinel_comment"], "insufficient_permissions")

    def test_unexpected_comment_error_does_not_strand_the_case(self) -> None:
        with patch.object(IsolatedWriteAdapter, "comment_incident", side_effect=ValueError("bad JSON")):
            self.assertEqual(self.execute()[0].status, "verified")
        self.assertEqual(self.case.status, lc.PENDING_ANALYST_REVIEW)


class TestWorkloadIdentityFederation(unittest.TestCase):
    def test_google_identity_token_replaces_the_client_secret(self) -> None:
        TOKEN_CACHE.clear()
        sent: list[str] = []

        def handler(req: httpx.Request) -> httpx.Response:
            sent.append(req.read().decode())
            return httpx.Response(200, json={"access_token": "tok"})

        with patch("app.integrations.http_base.fetch_google_assertion", return_value="google-jwt"):
            acquire_entra_token(httpx.Client(transport=httpx.MockTransport(handler)), tenant_id="t", client_id="c",
                                client_secret=FEDERATED_CREDENTIAL, scope="s")
        self.assertIn("client_assertion=google-jwt", sent[0])
        self.assertNotIn("client_secret", sent[0])
