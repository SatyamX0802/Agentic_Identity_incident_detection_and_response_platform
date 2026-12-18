"""Read-only Azure RBAC role assignments for a principal (Azure Resource Manager).

Verified against Microsoft Learn (2026-12-15):
- GET https://management.azure.com/subscriptions/{sub}/providers/Microsoft.Authorization/roleAssignments
      ?api-version=2022-04-01&$filter=principalId eq '{id}'  — assignments at, above or below the subscription
- GET https://management.azure.com{roleDefinitionId}?api-version=2022-04-01 — role name (properties.roleName)
- GET .../providers/Microsoft.Authorization/denyAssignments?api-version=2022-04-01&$filter=principalId eq '{id}'
- GET {resourceGroupScope}/resources?api-version=2021-04-01&$top=50&$expand=createdTime,changedTime
Needs Microsoft.Authorization/roleAssignments/read, roleDefinitions/read, denyAssignments/read and resource read
(Reader on the subscription).
The filter returns assignments made to the principal itself; group assignments are read per group by the caller.
"""

from __future__ import annotations

import re
from fnmatch import fnmatchcase
from typing import Any

import httpx

from app.config import AppConfig
from app.integrations.http_base import (
    CATEGORY_NOT_CONFIGURED,
    ProviderIntegrationError,
    acquire_entra_token,
    request_with_bounded_retry,
)
from app.integrations.ms_read import MAX_PAGES, OBJECT_ID_RE
from app.rules import AZURE_PRIVILEGED_OPERATIONS

ARM = "https://management.azure.com"
API_VERSION = "2022-04-01"
RESOURCES_API_VERSION = "2021-04-01"
MAX_RESOURCES = 50
RESOURCE_GROUP_SCOPE_RE = re.compile(r"^/subscriptions/[A-Za-z0-9-]{1,64}/resourceGroups/[-\w._()]{1,90}$")


def azure_role_is_privileged(permissions: list[dict[str, Any]]) -> bool:
    """True when the definition's actions, minus its notActions, cover a privileged operation (case-insensitive)."""
    for block in permissions:
        actions = [a.lower() for a in block.get("actions") or []]
        not_actions = [a.lower() for a in block.get("notActions") or []]
        for op in AZURE_PRIVILEGED_OPERATIONS:
            if any(fnmatchcase(op, a) for a in actions) and not any(fnmatchcase(op, n) for n in not_actions):
                return True
    return False


class AzureRbacReadAdapter:
    def __init__(self, config: AppConfig, client: httpx.Client | None = None) -> None:
        self._config = config
        self._client = client
        self._roles: dict[str, tuple[str, bool | None]] = {}

    def _get(self, url: str, params: dict[str, str] | None) -> dict[str, Any]:
        c = self._config
        if not (c.tenant_id and c.client_id and c.client_secret and c.subscription_id):
            raise ProviderIntegrationError("Azure RBAC reads are NOT CONFIGURED (TENANT_ID, CLIENT_ID, CLIENT_SECRET, "
                                           "SUBSCRIPTION_ID).", category=CATEGORY_NOT_CONFIGURED)
        client = self._client or httpx.Client(timeout=15.0)
        try:
            token = acquire_entra_token(client, tenant_id=c.tenant_id, client_id=c.client_id,
                                        client_secret=c.client_secret, scope=f"{ARM}/.default")
            return request_with_bounded_retry(
                client, "GET", url, headers={"Authorization": f"Bearer {token}"}, params=params).json()
        finally:
            if self._client is None:
                client.close()

    def _role(self, role_definition_id: str) -> tuple[str, bool | None]:
        """Role name, and whether its definition grants a privileged operation (None: no permissions returned)."""
        if role_definition_id not in self._roles:
            props = self._get(f"{ARM}{role_definition_id}", {"api-version": API_VERSION}).get("properties") or {}
            perms = props.get("permissions")
            self._roles[role_definition_id] = (str(props.get("roleName") or role_definition_id),
                                               azure_role_is_privileged(perms) if perms else None)
        return self._roles[role_definition_id]

    def _pages(self, url: str, params: dict[str, str]) -> list[dict[str, Any]]:
        body = self._get(url, params)
        rows = list(body.get("value") or [])
        for _ in range(MAX_PAGES - 1):
            if not body.get("nextLink"):
                break
            body = self._get(str(body["nextLink"]), None)
            rows += body.get("value") or []
        return rows

    def _for_principal(self, kind: str, principal_id: str) -> list[dict[str, Any]]:
        if not OBJECT_ID_RE.fullmatch(principal_id or ""):
            raise ValueError("Expected a directory object ID.")
        return [r.get("properties") or {} for r in self._pages(
            f"{ARM}/subscriptions/{self._config.subscription_id}/providers/Microsoft.Authorization/{kind}",
            {"api-version": API_VERSION, "$filter": f"principalId eq '{principal_id}'"})]

    def list_for_principal(self, principal_id: str, inherited_from: str | None = None) -> list[dict[str, Any]]:
        rows = []
        for p in self._for_principal("roleAssignments", principal_id):
            role, privileged = self._role(str(p.get("roleDefinitionId")))
            rows.append({"role": role, "privileged": privileged, "scope": p.get("scope"),
                         "principal_type": p.get("principalType"), "condition": p.get("condition"),
                         "created_on": p.get("createdOn"), "inherited_from": inherited_from})
        return rows

    def list_deny_assignments(self, principal_id: str) -> list[dict[str, Any]]:
        rows = []
        for p in self._for_principal("denyAssignments", principal_id):
            perms = p.get("permissions") or []
            rows.append({"name": p.get("denyAssignmentName"), "scope": p.get("scope"),
                         "actions": [a for b in perms for a in b.get("actions") or []],
                         "not_actions": [a for b in perms for a in b.get("notActions") or []],
                         "data_actions": [a for b in perms for a in b.get("dataActions") or []],
                         "applies_to_children": not p.get("doNotApplyToChildScopes"),
                         "system_protected": bool(p.get("isSystemProtected"))})
        return rows

    def list_resources(self, scope: str) -> list[dict[str, Any]]:
        """At most MAX_RESOURCES resources in a resource group scope (one page; not every resource)."""
        if not RESOURCE_GROUP_SCOPE_RE.fullmatch(scope or ""):
            raise ValueError("Expected a resource group scope.")
        body = self._get(f"{ARM}{scope}/resources", {"api-version": RESOURCES_API_VERSION, "$top": str(MAX_RESOURCES),
                                                     "$expand": "createdTime,changedTime"})
        return [{k: r.get(k) for k in ("id", "name", "type", "location", "createdTime", "changedTime")}
                for r in body.get("value") or []]
