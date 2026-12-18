"""Read-only Microsoft Entra ID / Graph and Microsoft Defender for Endpoint adapters.

Sentinel incident and Log Analytics access lives in `app/integrations/sentinel.py`.

Verified against Microsoft Learn (2026-12-03):
- Graph user:        GET https://graph.microsoft.com/v1.0/users/{id | userPrincipalName}   (User.Read.All)
- Graph probe:       GET https://graph.microsoft.com/v1.0/security/incidents?$top=1       (SecurityIncident.Read.All)
- Graph roles:       GET /users/{id}/transitiveMemberOf                                (Directory.Read.All)
- Graph app grants:  GET /oauth2PermissionGrants?$filter=principalId eq '…'             (Directory.Read.All)
- Role assignments:  GET /roleManagement/directory/roleAssignments?$filter=principalId eq '…' (RoleManagement.Read.Directory)
- Eligible roles:    GET /roleManagement/directory/roleEligibilityScheduleInstances?$filter=principalId eq '…'
                     (RoleManagement.Read.Directory; Microsoft Entra ID P2)
- Role names:        GET /roleManagement/directory/roleDefinitions                      (RoleManagement.Read.Directory)
- Auth methods:      GET /users/{id}/authentication/methods                             (UserAuthenticationMethod.Read.All)
- Service principal: GET /servicePrincipals/{id}, /owners, /appRoleAssignments          (Application.Read.All)
- App registration:  GET /applications(appId='{appId}'), /applications/{id}/federatedIdentityCredentials (Application.Read.All)
- Permission names:  GET /servicePrincipals/{resourceId} → appRoles[].value             (Application.Read.All)
- /users/{id}/ownedObjects does not support application permissions, so user-owned apps are not read.
- MDE alerts:        GET /api/machines/{id}/alerts                                      (Alert.Read.All)
- MDE list machines: GET https://api.security.microsoft.com/api/machines?$filter=computerDnsName eq '…'
                     (application permission Machine.Read.All; $filter supported on computerDnsName)

These adapters NEVER hold write/remediation credentials (read-only App registration only).
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

import httpx

from app.config import AppConfig
from app.integrations.http_base import (
    CATEGORY_NOT_CONFIGURED,
    ProviderIntegrationError,
    acquire_entra_token,
    request_with_bounded_retry,
)

UPN_RE = re.compile(r"^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,253}$")
# Directory object IDs are GUIDs; this also keeps quotes and slashes out of paths and $filter values.
OBJECT_ID_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
MAX_PAGES = 5
MAX_OWNERSHIP_PAGES = 10
MAX_DEVICE_EXPOSURE = 20
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9-]{1,63})*$")


class MicrosoftGraphReadAdapter:
    """Read-only Microsoft Entra ID & Graph adapter (App 1)."""

    REQUIRED_PERMISSIONS = (
        "User.Read.All (application) — user profile context",
        "Directory.Read.All (application) — directory roles and app grants",
        "SecurityIncident.Read.All (application) — connectivity probe only",
    )

    def __init__(self, config: AppConfig, client: httpx.Client | None = None) -> None:
        self._config = config
        self._client = client
        self._roles: dict[str, dict[str, Any]] | None = None
        self._resource_roles: dict[str, dict[str, str]] = {}

    def is_configured(self) -> bool:
        return bool(self._config.tenant_id and self._config.client_id and self._config.client_secret)

    def _get_client(self) -> tuple[httpx.Client, bool]:
        if self._client is not None:
            return self._client, False
        return httpx.Client(timeout=15.0), True

    def _headers(self, client: httpx.Client) -> dict[str, str]:
        token = acquire_entra_token(
            client,
            tenant_id=self._config.tenant_id,
            client_id=self._config.client_id,
            client_secret=self._config.client_secret,
            scope="https://graph.microsoft.com/.default",
        )
        return {"Authorization": f"Bearer {token}", "Accept": "application/json"}

    def _require(self) -> None:
        if not self.is_configured():
            raise ProviderIntegrationError(
                "Microsoft Graph read-only credentials are NOT CONFIGURED.", category=CATEGORY_NOT_CONFIGURED
            )

    def probe(self) -> None:
        """Genuine read-only connectivity probe."""
        self._require()
        client, should_close = self._get_client()
        try:
            request_with_bounded_retry(
                client,
                "GET",
                "https://graph.microsoft.com/v1.0/security/incidents",
                headers=self._headers(client),
                params={"$top": "1"},
            )
        finally:
            if should_close:
                client.close()

    def _get(self, path: str, params: dict[str, str] | None) -> dict[str, Any]:
        self._require()
        client, should_close = self._get_client()
        url = path if path.startswith("https://") else f"https://graph.microsoft.com/v1.0{path}"
        try:
            return request_with_bounded_retry(client, "GET", url, headers=self._headers(client), params=params).json()
        finally:
            if should_close:
                client.close()

    def _list(self, path: str, params: dict[str, str] | None = None) -> list[dict[str, Any]]:
        """All items of a collection, following @odata.nextLink up to MAX_PAGES."""
        body = self._get(path, params)
        items = list(body.get("value") or [])
        for _ in range(MAX_PAGES - 1):
            if not body.get("@odata.nextLink"):
                return items
            body = self._get(str(body["@odata.nextLink"]), None)
            items += body.get("value") or []
        if body.get("@odata.nextLink"):
            raise ProviderIntegrationError(f"More than {MAX_PAGES} pages for {path}.", category="incomplete")
        return items

    def get_user(self, user_principal_name: str) -> dict[str, Any]:
        """Read-only Entra ID user profile."""
        upn = (user_principal_name or "").strip()
        if not UPN_RE.fullmatch(upn):
            raise ValueError("Invalid user principal name.")
        return self._get(
            f"/users/{quote(upn, safe='@')}",
            {
                "$select": "id,userPrincipalName,displayName,accountEnabled,jobTitle,department,"
                "userType,createdDateTime,usageLocation"
            },
        )

    def list_directory_roles(self, user_id: str) -> list[str]:
        """Active directory roles, including those inherited from groups."""
        body = self._get(f"/users/{quote(user_id, safe='')}/transitiveMemberOf", {"$top": "999"})
        if body.get("@odata.nextLink"):
            raise ProviderIntegrationError("User has too many memberships to confirm directory roles.", category="incomplete")
        # Graph hides the name when the app may not read roles; an unnamed role is treated as an admin role.
        return [
            str(m.get("displayName") or "Unnamed admin role")
            for m in body.get("value") or []
            if m.get("@odata.type") == "#microsoft.graph.directoryRole"
        ]

    def list_app_grants(self, user_id: str) -> list[dict[str, Any]]:
        """Delegated permissions this user has granted to applications."""
        return self._get("/oauth2PermissionGrants", {"$filter": f"principalId eq '{user_id}'"}).get("value") or []

    def list_groups(self, user_id: str) -> list[dict[str, Any]]:
        """Groups the user belongs to, directly or through nested groups."""
        return [
            {k: m.get(k) for k in ("id", "displayName", "securityEnabled", "isAssignableToRole")}
            for m in self._list(f"/users/{_object_id(user_id)}/transitiveMemberOf")
            if m.get("@odata.type") == "#microsoft.graph.group"
        ]

    def _role(self, role_definition_id: str) -> dict[str, Any]:
        """Role name and the tenant's own flags (isPrivileged is null when the tenant does not say)."""
        if self._roles is None:
            self._roles = {
                str(d.get("id")): {"role": str(d.get("displayName")), "is_privileged": d.get("isPrivileged"),
                                   "is_built_in": d.get("isBuiltIn")}
                for d in self._list("/roleManagement/directory/roleDefinitions",
                                    {"$select": "id,displayName,isPrivileged,isBuiltIn"})
            }
        return self._roles.get(role_definition_id,
                               {"role": f"Unknown role {role_definition_id}", "is_privileged": None, "is_built_in": None})

    def list_role_assignments(self, principal_id: str) -> list[dict[str, Any]]:
        """Active directory role assignments made directly to the principal."""
        return [
            self._role(str(a.get("roleDefinitionId"))) | {"directory_scope_id": a.get("directoryScopeId"),
                                                          "role_definition_id": a.get("roleDefinitionId")}
            for a in self._list("/roleManagement/directory/roleAssignments",
                                {"$filter": f"principalId eq '{_object_id(principal_id)}'"})
        ]

    def list_eligible_roles(self, principal_id: str) -> list[dict[str, Any]]:
        """Roles the principal can activate through Privileged Identity Management."""
        return [
            self._role(str(e.get("roleDefinitionId"))) | {
                "directory_scope_id": e.get("directoryScopeId"), "start": e.get("startDateTime"),
                "end": e.get("endDateTime"), "member_type": e.get("memberType")}
            for e in self._list("/roleManagement/directory/roleEligibilityScheduleInstances",
                                {"$filter": f"principalId eq '{_object_id(principal_id)}'"})
        ]

    def list_active_role_schedules(self, principal_id: str) -> list[dict[str, Any]]:
        """Active role assignments with their PIM type and time bounds. Microsoft documents no principalId filter
        for this list, so the tenant's instances (up to MAX_PAGES pages) are filtered here."""
        pid = _object_id(principal_id)
        return [
            {"role": self._role(str(i.get("roleDefinitionId")))["role"], "role_definition_id": i.get("roleDefinitionId"),
             "directory_scope_id": i.get("directoryScopeId"), "assignment_type": i.get("assignmentType"),
             "member_type": i.get("memberType"), "start": i.get("startDateTime"), "end": i.get("endDateTime")}
            for i in self._list("/roleManagement/directory/roleAssignmentScheduleInstances")
            if i.get("principalId") == pid
        ]

    def list_owned_service_principals(self, user_id: str) -> dict[str, Any]:
        """Service principals the user owns. /users/{id}/ownedObjects does not support application permissions, so
        the tenant's service principals are paged with their owners (up to MAX_OWNERSHIP_PAGES pages of 100)."""
        uid = _object_id(user_id)
        body = self._get("/servicePrincipals", {"$select": "id,appId,displayName,servicePrincipalType",
                                                "$expand": "owners($select=id)", "$top": "100"})
        owned, pages = [], 1
        while True:
            owned += [{k: sp.get(k) for k in ("id", "appId", "displayName", "servicePrincipalType")}
                      for sp in body.get("value") or [] if any(o.get("id") == uid for o in sp.get("owners") or [])]
            if not body.get("@odata.nextLink") or pages >= MAX_OWNERSHIP_PAGES:
                break
            body = self._get(str(body["@odata.nextLink"]), None)
            pages += 1
        return {"owned": owned, "pages_read": pages, "complete": not body.get("@odata.nextLink")}

    def list_auth_methods(self, user_id: str) -> list[dict[str, Any]]:
        """Registered authentication methods (metadata only)."""
        return [
            {"id": m.get("id"), "type": str(m.get("@odata.type", "")).rsplit(".", 1)[-1],
             "display_name": m.get("displayName"), "created": m.get("createdDateTime") or m.get("creationDateTime")}
            for m in self._list(f"/users/{_object_id(user_id)}/authentication/methods")
        ]

    def get_service_principal(self, sp: str) -> dict[str, Any]:
        """Service principal by object ID, or by appId when no object has that ID."""
        try:
            body = self._get(f"/servicePrincipals/{_object_id(sp)}", None)
        except ProviderIntegrationError as exc:
            if exc.category != "not_found":
                raise
            body = self._get(f"/servicePrincipals(appId='{_object_id(sp)}')", None)
        fields = ("id", "appId", "displayName", "servicePrincipalType", "accountEnabled", "appOwnerOrganizationId")
        return {k: body.get(k) for k in fields} | {"credentials": _credentials(body)}

    def list_sp_owners(self, sp_id: str) -> list[dict[str, Any]]:
        return [
            {"id": o.get("id"), "type": str(o.get("@odata.type", "")).rsplit(".", 1)[-1],
             "displayName": o.get("displayName"), "userPrincipalName": o.get("userPrincipalName")}
            for o in self._list(f"/servicePrincipals/{_object_id(sp_id)}/owners")
        ]

    def list_sp_app_roles(self, sp_id: str) -> list[dict[str, Any]]:
        """Application permissions (app roles) granted to the service principal, with the permission name."""
        return [
            {k: a.get(k) for k in ("appRoleId", "resourceDisplayName", "resourceId", "createdDateTime")}
            | {"permission": self._permission(str(a.get("resourceId")), str(a.get("appRoleId")))}
            for a in self._list(f"/servicePrincipals/{_object_id(sp_id)}/appRoleAssignments")
        ]

    def _permission(self, resource_id: str, app_role_id: str) -> str | None:
        if resource_id not in self._resource_roles:
            resource = self._get(f"/servicePrincipals/{_object_id(resource_id)}", None)
            self._resource_roles[resource_id] = {str(r.get("id")): str(r.get("value")) for r in resource.get("appRoles") or []}
        return self._resource_roles[resource_id].get(app_role_id)

    def get_application(self, app_id: str) -> dict[str, Any]:
        body = self._get(f"/applications(appId='{_object_id(app_id)}')", None)
        federated = self._list(f"/applications/{_object_id(str(body.get('id')))}/federatedIdentityCredentials")
        return {k: body.get(k) for k in ("id", "appId", "displayName")} | {
            "credentials": _credentials(body),
            "federated_credentials": [{k: f.get(k) for k in ("name", "issuer", "subject", "audiences")} for f in federated],
        }


def _object_id(value: str) -> str:
    if not OBJECT_ID_RE.fullmatch(value or ""):
        raise ValueError("Expected a directory object ID.")
    return value


def _credentials(body: dict[str, Any]) -> list[dict[str, Any]]:
    """Credential metadata only: secret values and hints are never copied."""
    return [
        {"type": kind, "key_id": c.get("keyId"), "display_name": c.get("displayName"),
         "start": c.get("startDateTime"), "end": c.get("endDateTime")}
        for kind, field in (("password", "passwordCredentials"), ("certificate", "keyCredentials"))
        for c in body.get(field) or []
    ]


class MicrosoftDefenderReadAdapter:
    """Read-only Microsoft Defender for Endpoint adapter (machine profile and alerts)."""

    REQUIRED_PERMISSIONS = ("Machine.Read.All and Alert.Read.All (application, WindowsDefenderATP API)",)

    def __init__(
        self,
        config: AppConfig,
        *,
        base_url: str | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self._config = config
        self._base_url = (base_url or config.defender_api_base_url).rstrip("/")
        self._client = client

    def is_configured(self) -> bool:
        return bool(
            self._config.defender_tenant_id
            and self._config.defender_client_id
            and self._config.defender_client_secret
        )

    def _require(self) -> None:
        if not self.is_configured():
            raise ProviderIntegrationError(
                "Microsoft Defender XDR credentials are NOT CONFIGURED.", category=CATEGORY_NOT_CONFIGURED
            )

    def _get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._require()
        client = self._client or httpx.Client(timeout=15.0)
        should_close = self._client is None
        try:
            token = acquire_entra_token(
                client,
                tenant_id=self._config.defender_tenant_id,
                client_id=self._config.defender_client_id,
                client_secret=self._config.defender_client_secret,
                scope="https://api.securitycenter.microsoft.com/.default",
            )
            resp = request_with_bounded_retry(
                client,
                "GET",
                f"{self._base_url}{path}",
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                params=params,
            )
            return resp.json()
        finally:
            if should_close:
                client.close()

    def find_machine_by_dns_name(self, dns_name: str) -> dict[str, Any] | None:
        """Look up a machine by computerDnsName (case-normalised). Returns None when not found."""
        name = (dns_name or "").strip().lower()
        if not HOSTNAME_RE.fullmatch(name):
            raise ValueError("Invalid device host name.")
        body = self._get("/api/machines", {"$filter": f"computerDnsName eq '{name}'", "$top": "5"})
        values = body.get("value") or []
        return values[0] if values else None

    def list_machine_alerts(self, machine_id: str) -> list[dict[str, Any]]:
        return self._get(f"/api/machines/{quote(machine_id, safe='')}/alerts").get("value") or []

    def list_machine_vulnerabilities(self, machine_id: str) -> dict[str, Any]:
        """Most exploitable first (exploit kit, public exploit, CVSS v3); MAX_DEVICE_EXPOSURE kept. Vulnerability.Read.All."""
        values = self._get(f"/api/machines/{quote(machine_id, safe='')}/vulnerabilities").get("value") or []
        ranked = sorted(values, key=lambda v: (bool(v.get("exploitInKit")), bool(v.get("publicExploit")),
                                               v.get("cvssV3") or 0), reverse=True)
        keys = ("id", "name", "severity", "cvssV3", "publicExploit", "exploitInKit")
        return {"items": [{k: v.get(k) for k in keys} for v in ranked[:MAX_DEVICE_EXPOSURE]], "total": len(values)}

    def list_machine_software(self, machine_id: str) -> dict[str, Any]:
        """Software with public exploits and most weaknesses first; MAX_DEVICE_EXPOSURE kept. Software.Read.All."""
        values = self._get(f"/api/machines/{quote(machine_id, safe='')}/software").get("value") or []
        ranked = sorted(values, key=lambda s: (bool(s.get("publicExploit")), s.get("weaknesses") or 0), reverse=True)
        keys = ("id", "name", "vendor", "weaknesses", "publicExploit", "activeAlert", "exposedMachines", "impactScore")
        return {"items": [{k: s.get(k) for k in keys} for s in ranked[:MAX_DEVICE_EXPOSURE]], "total": len(values)}

    def probe(self) -> None:
        self._get("/api/machines", {"$top": "1"})
