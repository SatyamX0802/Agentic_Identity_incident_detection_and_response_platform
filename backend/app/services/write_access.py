"""Which response actions each Entra app may run, read from the permissions in its access tokens.

Requesting a token changes nothing in the tenant. The `roles` claim of a client-credentials token lists the application
permissions that have admin consent. Azure RBAC roles (Microsoft Sentinel Responder, for incident comments) are not in
tokens and are only confirmed on first use.
"""

from __future__ import annotations

from typing import Any

import httpx

from app.config import AppConfig
from app.integrations.http_base import ProviderIntegrationError, acquire_entra_token, token_roles

SCOPES = {
    "graph": "https://graph.microsoft.com/.default",
    "defender": "https://api.securitycenter.microsoft.com/.default",
}
_READ_USERS = ("User.Read.All", "User.ReadWrite.All", "Directory.Read.All", "Directory.ReadWrite.All")
# Per action: requirements as (resource, permissions). Any one permission meets a requirement; the first is the
# least-privileged choice and is the one suggested when it is missing.
REQUIREMENTS: dict[str, list[tuple[str, tuple[str, ...]]]] = {
    "revoke_signin_sessions": [
        # Microsoft Learn: no higher-privileged application permission exists for revokeSignInSessions.
        ("graph", ("User.RevokeSessions.All",)),
        ("graph", _READ_USERS),
    ],
    "mark_user_compromised": [("graph", ("IdentityRiskyUser.ReadWrite.All",))],
    "disable_entra_user": [
        ("graph", ("User.EnableDisableAccount.All", "User.ReadWrite.All", "Directory.ReadWrite.All")),
        ("graph", _READ_USERS),
    ],
    "revoke_oauth_grants": [("graph", ("DelegatedPermissionGrant.ReadWrite.All", "Directory.ReadWrite.All"))],
    "rotate_app_secret": [("graph", ("Application.ReadWrite.All", "Application.ReadWrite.OwnedBy", "Directory.ReadWrite.All"))],
    "disable_service_principal": [("graph", ("Application.ReadWrite.All", "Application.ReadWrite.OwnedBy", "Directory.ReadWrite.All"))],
    "isolate_device": [("defender", ("Machine.Isolate",)), ("defender", ("Machine.Read.All", "Machine.ReadWrite.All"))],
    "block_ip_indicator": [("defender", ("Ti.ReadWrite.All", "Ti.ReadWrite"))],
}
ACCESS_TYPES = {"graph": "Microsoft Graph application permission", "defender": "Defender for Endpoint API application permission"}
SENTINEL_RESPONDER = {"type": "Azure role", "name": "Microsoft Sentinel Responder", "alternatives": [],
                      "note": "Assign it on the Sentinel workspace or its resource group."}
# Access that tokens cannot show; reported when the provider refuses.
OTHER_ACCESS: dict[str, list[dict[str, Any]]] = {
    "disable_entra_user": [{"type": "Microsoft Entra role", "name": "Privileged Authentication Administrator", "alternatives": [],
                            "note": "Only needed when the account is an administrator."}],
    "rotate_app_secret": [{"type": "Google Cloud setting", "name": "EXECUTOR_GCP_SERVICE_ACCOUNT", "alternatives": [],
                           "note": "A service account with the Secret Manager Admin role, to store the new secret."}],
    "disable_gcp_sa_key": [{"type": "Google Cloud role", "name": "Service Account Key Admin", "alternatives": [],
                            "note": "On the service account in EXECUTOR_GCP_SERVICE_ACCOUNT."}],
    "close_sentinel_incident": [SENTINEL_RESPONDER],
    "comment_sentinel_incident": [SENTINEL_RESPONDER],
}


def required_access(action_id: str, missing: list[str] | None = None) -> list[dict[str, Any]]:
    """Access an action needs: everything, or only the token permissions named in `missing`."""
    access = [
        {"type": ACCESS_TYPES[resource], "name": options[0], "alternatives": list(options[1:])}
        for resource, options in REQUIREMENTS.get(action_id, [])
        if missing is None or options[0] in missing
    ]
    return access if missing is not None else access + OTHER_ACCESS.get(action_id, [])


# The first requirement of each action is the change itself.
WRITE_PERMISSIONS = frozenset(p for requirements in REQUIREMENTS.values() for p in requirements[0][1])


def _granted(client: httpx.Client, tenant_id: str, client_id: str, secret: str) -> tuple[dict[str, set[str]], dict[str, str]]:
    """Permissions per resource, and token errors per resource."""
    granted: dict[str, set[str]] = {}
    errors: dict[str, str] = {}
    for resource, scope in SCOPES.items():
        try:
            token = acquire_entra_token(client, tenant_id=tenant_id, client_id=client_id, client_secret=secret,
                                        scope=scope, use_cache=False)
            granted[resource] = token_roles(token) or set()
        except ProviderIntegrationError as exc:
            errors[resource] = str(exc)
    return granted, errors


def check_write_access(config: AppConfig, *, http_client: httpx.Client | None = None) -> dict[str, Any]:
    client = http_client or httpx.Client(timeout=15.0)
    c = config
    executor_configured = bool(c.executor_tenant_id and c.executor_client_id and c.executor_client_secret)
    shared = executor_configured and c.executor_client_id in {c.client_id, c.defender_client_id} - {""}
    # One service principal for reading and writing, allowed explicitly by ALLOW_SHARED_EXECUTOR_IDENTITY.
    shared_blocked = shared and not c.allow_shared_executor_identity

    actions: list[dict[str, Any]] = []
    errors: dict[str, str] = {}
    if executor_configured:
        granted, errors = _granted(client, c.executor_tenant_id, c.executor_client_id, c.executor_client_secret)
        for action_id, requirements in REQUIREMENTS.items():
            if any(resource in errors for resource, _ in requirements):
                # The app could not sign in to this API, so its permissions are unknown.
                actions.append({"action_id": action_id, "allowed": None, "missing": []})
                continue
            missing = [options[0] for resource, options in requirements if not granted[resource] & set(options)]
            if action_id == "rotate_app_secret" and not c.executor_gcp_service_account:
                missing.append("EXECUTOR_GCP_SERVICE_ACCOUNT")
            actions.append({"action_id": action_id, "allowed": not missing, "missing": missing})

    readers = []
    for setting, tenant_id, client_id, secret in (
        ("CLIENT_ID", c.tenant_id, c.client_id, c.client_secret),
        ("DEFENDER_CLIENT_ID", c.defender_tenant_id, c.defender_client_id, c.defender_client_secret),
    ):
        if tenant_id and client_id and secret and client_id != c.executor_client_id:
            held = set().union(*_granted(client, tenant_id, client_id, secret)[0].values()) & WRITE_PERMISSIONS
            if held and client_id not in {r["client_id"] for r in readers}:
                readers.append({"setting": setting, "client_id": client_id, "permissions": sorted(held)})

    steps = []
    if not executor_configured:
        steps.append("Set EXECUTOR_TENANT_ID, EXECUTOR_CLIENT_ID and EXECUTOR_CLIENT_SECRET to a separate app registration "
                     "that holds the write permissions.")
    elif shared_blocked:
        steps.append("EXECUTOR_CLIENT_ID is the read-only app. Use a separate app registration for writes, or set "
                     "ALLOW_SHARED_EXECUTOR_IDENTITY=true to use one service principal for both.")
    for resource in errors:
        steps.append(f"The executor app could not sign in to {'Microsoft Graph' if resource == 'graph' else 'Defender'}; "
                     "check EXECUTOR_TENANT_ID, EXECUTOR_CLIENT_ID and EXECUTOR_CLIENT_SECRET.")
    for action in actions:
        name = action["action_id"].replace("_", " ")
        permissions = [m for m in action["missing"] if m != "EXECUTOR_GCP_SERVICE_ACCOUNT"]
        if permissions:
            steps.append(f"For {name}, grant the executor app {', '.join(permissions)} and give admin consent.")
        if "EXECUTOR_GCP_SERVICE_ACCOUNT" in action["missing"]:
            steps.append(f"For {name}, set EXECUTOR_GCP_SERVICE_ACCOUNT (docs/TESTING_AND_DEPLOYMENT.md section 7).")
    for reader in readers:
        steps.append(f"Remove {', '.join(reader['permissions'])} from the read-only app ({reader['setting']}); "
                     "the executor app should hold them instead.")
    return {
        "executor": {"configured": executor_configured, "client_id": c.executor_client_id, "shared_with_reader": shared,
                     "errors": errors, "actions": actions},
        "read_only_apps_with_write_permissions": readers,
        "next_steps": steps,
        "note": "Incident comments need the Microsoft Sentinel Responder role, which is confirmed on first use.",
    }
