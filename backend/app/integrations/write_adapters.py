"""Scoped write adapter for the controlled executor: the only module that changes provider state.

- Uses the executor identity (EXECUTOR_*), never the read-only one. Google Cloud writes impersonate
  EXECUTOR_GCP_SERVICE_ACCOUNT.
- Writes are sent once. A timed-out write may have taken effect, so it is never repeated automatically.
- `read_state` runs before a write and `verify` reads the provider back after it.

Application permissions for the executor identity (grant only those for the actions you use):
  revoke_signin_sessions  User.RevokeSessions.All, User.Read.All
  mark_user_compromised   IdentityRiskyUser.ReadWrite.All
  disable_entra_user      User.EnableDisableAccount.All, User.Read.All (plus an Entra role to disable admins)
  revoke_oauth_grants     DelegatedPermissionGrant.ReadWrite.All
  disable_service_principal  Application.ReadWrite.All
  rotate_app_secret       Application.ReadWrite.All; Google: Secret Manager Admin
  isolate_device          WindowsDefenderATP Machine.Isolate, Machine.Read.All
  block_ip_indicator      WindowsDefenderATP Ti.ReadWrite.All
  disable_gcp_sa_key      Google: Service Account Key Admin
  incident comments and closing  Azure RBAC Microsoft Sentinel Responder
The full list per action, with alternatives, is `REQUIREMENTS` in `app/services/write_access.py`.
"""

from __future__ import annotations

import base64
import ipaddress
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

import httpx

from app.config import AppConfig
from app.integrations.http_base import (
    CATEGORY_BAD_REQUEST,
    CATEGORY_NOT_CONFIGURED,
    CATEGORY_NOT_FOUND,
    TOKEN_CACHE,
    ProviderIntegrationError,
    acquire_entra_token,
    request_with_bounded_retry,
    token_roles,
)
from app.services.write_access import REQUIREMENTS, SCOPES

GRAPH = "https://graph.microsoft.com/v1.0"
SECRET_MANAGER = "https://secretmanager.googleapis.com/v1"
IP_BLOCK_DURATION = timedelta(hours=24)
VERIFY_ATTEMPTS = 3
ARM_SCOPE = "https://management.azure.com/.default"
# Incident fields sent back unchanged when closing, so the update does not clear them.
INCIDENT_WRITABLE = frozenset({"title", "description", "severity", "owner", "labels", "firstActivityTimeUtc", "lastActivityTimeUtc"})
CLASSIFICATION_REASONS = {
    "TruePositive": "SuspiciousActivity",
    "BenignPositive": "SuspiciousButExpected",
    "FalsePositive": "IncorrectAlertLogic",
}


def _segment(value: Any) -> str:
    return quote(str(value), safe="")


def _public_ip(value: Any) -> str:
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError as exc:
        raise ProviderIntegrationError("Not a valid IP address.", category=CATEGORY_BAD_REQUEST) from exc
    if not address.is_global:
        raise ProviderIntegrationError("Only public IP addresses can be blocked.", category=CATEGORY_BAD_REQUEST)
    return str(address)


class IsolatedWriteAdapter:
    def __init__(
        self,
        config: AppConfig,
        client: httpx.Client | None = None,
        *,
        gcp_token_provider: Callable[[], str] | None = None,
        poll_seconds: float = 3.0,
    ) -> None:
        self._config = config
        self._client = client or httpx.Client(timeout=20.0)
        self._gcp_token = gcp_token_provider or self._impersonated_gcp_token
        self._poll_seconds = poll_seconds

    # --- transport -----------------------------------------------------------------------------
    def _impersonated_gcp_token(self) -> str:
        if not self._config.executor_gcp_service_account:
            raise ProviderIntegrationError("EXECUTOR_GCP_SERVICE_ACCOUNT is NOT CONFIGURED.", category=CATEGORY_NOT_CONFIGURED)
        import google.auth
        from google.auth import exceptions, impersonated_credentials
        from google.auth.transport.requests import Request

        scopes = ["https://www.googleapis.com/auth/cloud-platform"]
        try:
            source, _ = google.auth.default(scopes=scopes)
            credentials = impersonated_credentials.Credentials(
                source, target_principal=self._config.executor_gcp_service_account, target_scopes=scopes, lifetime=300)
            credentials.refresh(Request())
        except exceptions.GoogleAuthError as exc:
            raise ProviderIntegrationError(
                f"Executor service account unavailable ({type(exc).__name__}).", category="auth_failure") from exc
        return str(credentials.token)

    def _send(self, method: str, url: str, token: str, body: dict[str, Any] | None = None,
              params: dict[str, str] | None = None) -> dict[str, Any]:
        resp = request_with_bounded_retry(
            self._client, method, url, headers={"Authorization": f"Bearer {token}"}, json_body=body, params=params,
            max_retries=2 if method == "GET" else 0,
        )
        return resp.json() if resp.content else {}

    def _microsoft(self, scope: str, method: str, url: str, body: dict[str, Any] | None = None,
                   params: dict[str, str] | None = None) -> dict[str, Any]:
        return self._send(method, url, self._token(scope), body, params)

    def _token(self, scope: str) -> str:
        c = self._config
        if not (c.executor_tenant_id and c.executor_client_id and c.executor_client_secret):
            raise ProviderIntegrationError("Executor identity (EXECUTOR_*) is NOT CONFIGURED.", category=CATEGORY_NOT_CONFIGURED)
        return acquire_entra_token(self._client, tenant_id=c.executor_tenant_id, client_id=c.executor_client_id,
                                   client_secret=c.executor_client_secret, scope=scope)

    @property
    def identity(self) -> str:
        return self._config.executor_client_id

    def missing_permissions(self, action_id: str) -> list[str] | None:
        """Token permissions the action needs but the executor lacks. None when the token shows no permissions.

        A token issued before an admin granted a permission lacks it, so a shortfall is re-checked with a new token.
        """
        missing: list[str] = []
        for resource, options in REQUIREMENTS.get(action_id, []):
            scope = SCOPES[resource]
            roles = token_roles(self._token(scope))
            if roles is not None and not roles & set(options):
                c = self._config
                TOKEN_CACHE.discard((c.executor_tenant_id, c.executor_client_id, scope))
                roles = token_roles(self._token(scope))
            if roles is None:
                return None
            if not roles & set(options):
                missing.append(options[0])
        return missing

    def _graph(self, method: str, path: str, body: dict[str, Any] | None = None, params: dict[str, str] | None = None) -> dict[str, Any]:
        return self._microsoft("https://graph.microsoft.com/.default", method, GRAPH + path, body, params)

    def _defender(self, method: str, path: str, body: dict[str, Any] | None = None, params: dict[str, str] | None = None) -> dict[str, Any]:
        return self._microsoft("https://api.securitycenter.microsoft.com/.default", method,
                               self._config.defender_api_base_url + path, body, params)

    def _gcp_key_url(self, p: dict[str, Any]) -> str:
        return f"https://iam.googleapis.com/v1/projects/-/serviceAccounts/{_segment(p['service_account'])}/keys/{_segment(p['key_id'])}"

    # --- stage 5: write ------------------------------------------------------------------------
    def execute_containment(self, action_id: str, p: dict[str, Any]) -> dict[str, Any]:
        """Send one write and return a receipt that contains no secrets."""
        match action_id:
            case "revoke_signin_sessions":
                self._graph("POST", f"/users/{_segment(p['user_id'])}/revokeSignInSessions")
            case "mark_user_compromised":
                self._graph("POST", "/identityProtection/riskyUsers/confirmCompromised", {"userIds": [p["user_id"]]})
            case "disable_entra_user":
                self._graph("PATCH", f"/users/{_segment(p['user_id'])}", {"accountEnabled": False})
            case "revoke_oauth_grants":
                self._graph("DELETE", f"/oauth2PermissionGrants/{_segment(p['grant_id'])}")
            case "rotate_app_secret":
                return self._rotate_app_secret(p)
            case "isolate_device":
                action = self._defender("POST", f"/api/machines/{_segment(p['device_id'])}/isolate",
                                        {"Comment": "Approved AIIR response", "IsolationType": p["isolation_type"]})
                return {"machine_action_id": action.get("id")}
            case "block_ip_indicator":
                self._defender("POST", "/api/indicators", {
                    "indicatorValue": _public_ip(p["ip_address"]), "indicatorType": "IpAddress", "action": "Block", "severity": "High",
                    "title": "AIIR approved IP block", "description": "Blocked by an approved AIIR response.",
                    "expirationTime": (datetime.now(UTC) + IP_BLOCK_DURATION).strftime("%Y-%m-%dT%H:%M:%SZ")})
            case "disable_service_principal":
                self._graph("PATCH", f"/servicePrincipals/{_segment(p['service_principal_id'])}", {"accountEnabled": False})
            case "disable_gcp_sa_key":
                self._send("POST", self._gcp_key_url(p) + ":disable", self._gcp_token(), {})
            case _:
                raise ProviderIntegrationError(f"No write is implemented for '{action_id}'.", category=CATEGORY_BAD_REQUEST)
        return {}

    def _rotate_app_secret(self, p: dict[str, Any]) -> dict[str, Any]:
        """Add a secret, store it, then remove the compromised one. The old secret survives any earlier failure."""
        app = f"/applications(appId='{_segment(p['app_id'])}')"
        parent = f"projects/{self._config.gcp_project_name}"
        secret_id = f"rotated-app-{p['app_id']}"
        token = self._gcp_token()
        try:
            self._send("POST", f"{SECRET_MANAGER}/{parent}/secrets", token, {"replication": {"automatic": {}}}, {"secretId": secret_id})
        except ProviderIntegrationError as exc:
            if exc.status_code != 409:  # 409: the secret already exists
                raise
        new = self._graph("POST", f"{app}/addPassword", {"passwordCredential": {"displayName": "Rotated by AIIR"}})
        try:
            payload = base64.b64encode(new["secretText"].encode()).decode()
            self._send("POST", f"{SECRET_MANAGER}/{parent}/secrets/{secret_id}:addVersion", token, {"payload": {"data": payload}})
        except ProviderIntegrationError:
            self._graph("POST", f"{app}/removePassword", {"keyId": new["keyId"]})
            raise
        self._graph("POST", f"{app}/removePassword", {"keyId": p["key_id"]})
        return {"new_key_id": new["keyId"], "secret_name": f"{parent}/secrets/{secret_id}"}

    # --- stage 6: read back --------------------------------------------------------------------
    def read_state(self, action_id: str, p: dict[str, Any]) -> dict[str, Any]:
        """Current provider state of the target, including a service health field where the provider has one."""
        match action_id:
            case "revoke_signin_sessions" | "disable_entra_user":
                user = self._graph("GET", f"/users/{_segment(p['user_id'])}",
                                   params={"$select": "accountEnabled,signInSessionsValidFromDateTime"})
                return {k: user.get(k) for k in ("accountEnabled", "signInSessionsValidFromDateTime")}
            case "mark_user_compromised":
                try:
                    return {"riskState": self._graph("GET", f"/identityProtection/riskyUsers/{_segment(p['user_id'])}").get("riskState")}
                except ProviderIntegrationError as exc:
                    if exc.category != CATEGORY_NOT_FOUND:
                        raise
                    return {"riskState": "none"}
            case "revoke_oauth_grants":
                try:
                    self._graph("GET", f"/oauth2PermissionGrants/{_segment(p['grant_id'])}")
                    return {"grant_exists": True}
                except ProviderIntegrationError as exc:
                    if exc.category != CATEGORY_NOT_FOUND:
                        raise
                    return {"grant_exists": False}
            case "rotate_app_secret":
                app = self._graph("GET", f"/applications(appId='{_segment(p['app_id'])}')", params={"$select": "passwordCredentials"})
                return {"key_ids": [c["keyId"] for c in app.get("passwordCredentials") or []]}
            case "isolate_device":
                return {"healthStatus": self._defender("GET", f"/api/machines/{_segment(p['device_id'])}").get("healthStatus")}
            case "block_ip_indicator":
                found = self._defender("GET", "/api/indicators", params={"$filter": f"indicatorValue eq '{_public_ip(p['ip_address'])}'"})
                return {"blocked": any(i.get("action") == "Block" for i in found.get("value") or [])}
            case "disable_service_principal":
                principal = self._graph("GET", f"/servicePrincipals/{_segment(p['service_principal_id'])}",
                                        params={"$select": "accountEnabled"})
                return {"accountEnabled": principal.get("accountEnabled")}
            case "disable_gcp_sa_key":
                return {"disabled": self._send("GET", self._gcp_key_url(p), self._gcp_token()).get("disabled", False)}
        return {}

    def _contained(self, action_id: str, p: dict[str, Any], before: dict[str, Any], after: dict[str, Any]) -> bool | None:
        match action_id:
            case "revoke_signin_sessions":
                field = "signInSessionsValidFromDateTime"
                return bool(after[field]) and after[field] != before[field]
            case "mark_user_compromised":
                return after["riskState"] == "confirmedCompromised"
            case "disable_entra_user":
                return after["accountEnabled"] is False
            case "revoke_oauth_grants":
                return not after["grant_exists"]
            case "rotate_app_secret":
                return p["key_id"] not in after["key_ids"] and after["new_key_id"] in after["key_ids"]
            case "isolate_device":
                return {"Succeeded": True, "Failed": False, "TimeOut": False, "Cancelled": False}.get(after["machine_action_status"])
            case "block_ip_indicator":
                return after["blocked"]
            case "disable_service_principal":
                return after["accountEnabled"] is False
            case "disable_gcp_sa_key":
                return after["disabled"]
        return None

    def verify(self, action_id: str, p: dict[str, Any], before: dict[str, Any], receipt: dict[str, Any]) -> tuple[bool | None, dict[str, Any]]:
        """Return (contained, observed state). None means the provider has not finished yet."""
        contained, after = None, {}
        for attempt in range(VERIFY_ATTEMPTS):
            if attempt:
                time.sleep(self._poll_seconds)
            after = self.read_state(action_id, p) | receipt
            if action_id == "isolate_device":
                after["machine_action_status"] = self._defender(
                    "GET", f"/api/machineactions/{_segment(receipt['machine_action_id'])}").get("status")
            contained = self._contained(action_id, p, before, after)
            if contained:
                break
        return contained, after

    def _incident_url(self, incident_name: str) -> str:
        c = self._config
        return (
            f"https://management.azure.com/subscriptions/{c.subscription_id}/resourceGroups/{c.resource_group}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{c.workspace_name}/providers/Microsoft.SecurityInsights"
            f"/incidents/{_segment(incident_name)}"
        )

    def _arm(self, method: str, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._microsoft(ARM_SCOPE, method, url, body, {"api-version": self._config.sentinel_api_version})

    def comment_incident(self, incident_name: str, message: str) -> None:
        self._arm("PUT", f"{self._incident_url(incident_name)}/comments/{uuid.uuid4()}", {"properties": {"message": message}})

    def close_incident(self, incident_name: str, classification: str, comment: str) -> bool:
        """Close a Sentinel incident, keeping its other settings, and read back whether it is closed."""
        url = self._incident_url(incident_name)
        current = self._arm("GET", url)
        kept = {k: v for k, v in (current.get("properties") or {}).items() if k in INCIDENT_WRITABLE}
        closing = {"status": "Closed", "classification": classification, "classificationComment": comment[:1000]}
        if reason := CLASSIFICATION_REASONS.get(classification):
            closing["classificationReason"] = reason
        self._arm("PUT", url, {"etag": current.get("etag"), "properties": kept | closing})
        return (self._arm("GET", url).get("properties") or {}).get("status") == "Closed"
