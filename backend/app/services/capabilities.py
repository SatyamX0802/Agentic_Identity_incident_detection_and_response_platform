"""Read capability registry and diagnostics (read-only).

For each investigation capability: which permission it needs (from Microsoft Learn), whether the reader identity's
token holds it, and, for capabilities that also depend on licensing or telemetry, one cheap probe call. The status
separates a missing permission, a licence or feature the tenant lacks, an API error and a successful empty answer.
"""

from __future__ import annotations

from typing import Any

import httpx

from app.config import AppConfig
from app.integrations.http_base import (
    ProviderIntegrationError,
    acquire_entra_token,
    request_with_bounded_retry,
    token_roles,
)

GRAPH = "https://graph.microsoft.com"
DEFENDER = "https://api.securitycenter.microsoft.com"
ARM = "https://management.azure.com"
RBAC_READER = "Reader (Azure role) on the subscription"

# id, used for, resource, permissions (any one; first is least privileged), licence or prerequisite, probe
CAPABILITIES: list[tuple[str, str, str, tuple[str, ...], str, tuple[str, str, dict | None] | None]] = [
    ("users", "User profiles", "graph", ("User.Read.All", "Directory.Read.All"), "", None),
    ("groups", "Nested group memberships", "graph", ("GroupMember.Read.All", "Group.Read.All", "Directory.Read.All"), "", None),
    ("directory_roles", "Active directory roles and role definitions", "graph",
     ("RoleManagement.Read.Directory", "RoleManagement.Read.All", "RoleManagement.ReadWrite.Directory"), "", None),
    ("pim_eligible_roles", "Eligible (PIM) roles", "graph",
     ("RoleManagement.Read.Directory", "RoleManagement.Read.All", "RoleManagement.ReadWrite.Directory"), "Microsoft Entra ID P2",
     ("GET", "/v1.0/roleManagement/directory/roleEligibilityScheduleInstances", None)),
    ("pim_active_roles", "Time-bound active (PIM) roles", "graph",
     ("RoleAssignmentSchedule.Read.Directory", "RoleManagement.Read.All", "RoleManagement.Read.Directory",
      "RoleManagement.ReadWrite.Directory"), "Microsoft Entra ID P2",
     ("GET", "/v1.0/roleManagement/directory/roleAssignmentScheduleInstances", None)),
    ("auth_methods", "Authentication methods", "graph", ("UserAuthenticationMethod.Read.All",), "", None),
    ("service_principals", "Service principals, owners, app permissions, reverse ownership", "graph",
     ("Application.Read.All", "Directory.Read.All"), "", None),
    ("federated_credentials", "Federated identity credentials", "graph",
     ("Application.Read.All", "Application.ReadWrite.OwnedBy", "Application.ReadWrite.All"), "", None),
    ("advanced_hunting", "Defender advanced hunting (identity, email, cloud app, alert, network)", "graph",
     ("ThreatHunting.Read.All",), "Microsoft Defender XDR",
     ("POST", "/v1.0/security/runHuntingQuery", {"Query": "AlertEvidence | take 1", "Timespan": "P1D"})),
    ("defender_machines", "Defender device profiles", "defender", ("Machine.Read.All", "Machine.ReadWrite.All"), "", None),
    ("defender_alerts", "Defender device alerts", "defender", ("Alert.Read.All", "Alert.ReadWrite.All"), "", None),
    ("device_vulnerabilities", "Device vulnerabilities", "defender", ("Vulnerability.Read.All",),
     "Defender Vulnerability Management", None),
    ("device_software", "Device software inventory", "defender", ("Software.Read.All",), "Defender Vulnerability Management", None),
    ("azure_rbac", "Azure role assignments, role definitions, deny assignments, resources", "arm", (RBAC_READER,), "",
     ("GET", "/subscriptions/{subscription}", {"api-version": "2022-12-01"})),
]
LICENCE_REFUSALS = {400, 403}


def _token(client: httpx.Client, config: AppConfig, resource: str) -> str:
    c = config
    tenant, client_id, secret = (
        (c.defender_tenant_id, c.defender_client_id, c.defender_client_secret)
        if resource == "defender" and c.defender_client_id else (c.tenant_id, c.client_id, c.client_secret)
    )
    scope = {"graph": GRAPH, "defender": DEFENDER, "arm": ARM}[resource] + "/.default"
    return acquire_entra_token(client, tenant_id=tenant, client_id=client_id, client_secret=secret, scope=scope, use_cache=False)


def _probe(client: httpx.Client, token: str, config: AppConfig, method: str, path: str, extra: dict | None) -> str:
    base = ARM if path.startswith("/subscriptions") else GRAPH
    url = base + path.replace("{subscription}", config.subscription_id)
    body = request_with_bounded_retry(
        client, method, url, headers={"Authorization": f"Bearer {token}"},
        json_body=extra if method == "POST" else None, params=None if method == "POST" else extra, backoff_seconds=0.2,
    ).json()
    return "available_empty" if body.get("value") == [] or body.get("results") == [] else "available"


def check_read_capabilities(config: AppConfig, *, http_client: httpx.Client | None = None) -> list[dict[str, Any]]:
    client = http_client or httpx.Client(timeout=20.0)
    roles: dict[str, set[str] | None] = {}
    tokens: dict[str, str] = {}
    sign_in_errors: dict[str, str] = {}
    configured = bool(config.tenant_id and config.client_id and config.client_secret)
    for resource in ("graph", "defender", "arm") if configured else ():
        try:
            tokens[resource] = _token(client, config, resource)
            roles[resource] = token_roles(tokens[resource])
        except ProviderIntegrationError as exc:
            sign_in_errors[resource] = str(exc)

    results: list[dict[str, Any]] = []
    for cap_id, used_for, resource, permissions, licence, probe in CAPABILITIES:
        item: dict[str, Any] = {"id": cap_id, "used_for": used_for, "resource": resource, "requires": list(permissions),
                                "licence": licence or None, "missing": [], "status": "available", "detail": ""}
        results.append(item)
        if not configured:
            item["status"] = "not_configured"
            continue
        if resource in sign_in_errors:
            item.update(status="api_error", detail=f"Sign-in failed: {sign_in_errors[resource]}")
            continue
        granted = roles.get(resource)
        if resource != "arm" and granted is not None and not granted & set(permissions):
            item.update(status="missing_permission", missing=[permissions[0]])
            continue
        if probe:
            try:
                item["status"] = _probe(client, tokens[resource], config, *probe)
            except ProviderIntegrationError as exc:
                if resource == "arm" and exc.status_code in {401, 403, 404}:
                    item.update(status="missing_permission", missing=[RBAC_READER], detail=str(exc))
                elif exc.status_code in LICENCE_REFUSALS:
                    item.update(status="licence_or_feature_unavailable",
                                detail=f"The permission is granted but the provider refused; check {licence}. {exc}")
                else:
                    item.update(status="api_error", detail=str(exc))
        elif granted is None:
            item.update(status="unknown", detail="The token did not list its permissions.")

    for cap_id, key, used_for in (("gti", "gti_api_key", "Google Threat Intelligence IP reputation"),
                                  ("abuseipdb", "abuseipdb_api_key", "AbuseIPDB IP abuse reports"),
                                  ("ipinfo", "ipinfo_token", "IPinfo IP country and network")):
        results.append({"id": cap_id, "used_for": used_for, "resource": "threat_intel",
                        "requires": [key.upper()], "licence": None, "missing": [] if getattr(config, key) else [key.upper()],
                        "status": "available" if getattr(config, key) else "not_configured", "detail": ""})
    return results
