"""v10 stage 1: Entra identity depth and Azure RBAC evidence (providers mocked)."""

from __future__ import annotations

import unittest

import httpx

from app.integrations.http_base import TOKEN_CACHE
from app.repositories.memory import InMemoryStore
from app.services.collector import collect_context_for_case
from tests.helpers import make_config
from tests.test_v6_collector import _sentinel_case
from tests.test_v6_sentinel_adapter import SENTINEL_ENV
from tests.test_v8_evidence import APP_ID, SP_ID, provider

GA = "62e90394-69f5-4237-9190-012177145e10"
GRAPH = "/v1.0"
SECRET = "Xy7~super-secret-value"


class FakeTenant:
    def __init__(self) -> None:
        self.status: dict[str, int] = {}
        self.routes = {
            f"{GRAPH}/users/aad-1/transitiveMemberOf": {"value": [
                {"@odata.type": "#microsoft.graph.group", "id": "g-1", "displayName": "Finance admins",
                 "securityEnabled": True, "isAssignableToRole": False},
                {"@odata.type": "#microsoft.graph.directoryRole", "displayName": "Global Administrator"}]},
            f"{GRAPH}/roleManagement/directory/roleDefinitions": {"value": [
                {"id": GA, "displayName": "Global Administrator"}, {"id": "rd-2", "displayName": "Security Reader"}]},
            f"{GRAPH}/roleManagement/directory/roleAssignments": {"value": [{"roleDefinitionId": GA, "directoryScopeId": "/"}]},
            f"{GRAPH}/roleManagement/directory/roleEligibilityScheduleInstances": {"value": [
                {"roleDefinitionId": "rd-2", "directoryScopeId": "/", "startDateTime": "2026-11-01T00:00:00Z",
                 "endDateTime": None, "memberType": "Direct"}]},
            f"{GRAPH}/users/aad-1/authentication/methods": {"value": [
                {"@odata.type": "#microsoft.graph.passwordAuthenticationMethod", "id": "m-1", "createdDateTime": None},
                {"@odata.type": "#microsoft.graph.fido2AuthenticationMethod", "id": "m-2", "displayName": "Red key",
                 "creationDateTime": "2026-12-01T08:00:00Z"}]},
            f"{GRAPH}/servicePrincipals/{SP_ID}": {
                "id": SP_ID, "appId": APP_ID, "displayName": "Payroll sync", "servicePrincipalType": "Application",
                "accountEnabled": True, "appOwnerOrganizationId": "tenant-1",
                "passwordCredentials": [{"keyId": "k-1", "displayName": "ci", "startDateTime": "2026-12-01T09:00:00Z",
                                         "endDateTime": "2027-12-01T09:00:00Z", "hint": "Xy7", "secretText": SECRET}],
                "keyCredentials": []},
            f"{GRAPH}/servicePrincipals/{SP_ID}/owners": {"value": [
                {"@odata.type": "#microsoft.graph.user", "id": "aad-9", "displayName": "Bob", "userPrincipalName": "bob@contoso.com"}]},
            f"{GRAPH}/servicePrincipals/{SP_ID}/appRoleAssignments": {"value": [
                {"appRoleId": "role-1", "resourceDisplayName": "Microsoft Graph", "resourceId": "res-1",
                 "createdDateTime": "2026-12-01T09:05:00Z"}]},
            f"{GRAPH}/applications(appId='{APP_ID}')": {
                "id": "app-obj-1", "appId": APP_ID, "displayName": "Payroll sync",
                "passwordCredentials": [{"keyId": "k-1", "hint": "Xy7", "secretText": SECRET,
                                         "startDateTime": "2026-12-01T09:00:00Z", "endDateTime": "2027-12-01T09:00:00Z"}],
                "keyCredentials": [{"keyId": "c-1", "displayName": "cert", "startDateTime": "2026-01-01T00:00:00Z",
                                    "endDateTime": "2027-01-01T00:00:00Z", "type": "AsymmetricX509Cert"}]},
        }

    def __call__(self, req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if path in self.status:
            return httpx.Response(self.status[path], json={"error": {"code": "x"}})
        if path in self.routes:
            return httpx.Response(200, json=self.routes[path])
        return provider(req)


class IdentityBase(unittest.TestCase):
    def collect(self) -> dict:
        TOKEN_CACHE.clear()
        store = InMemoryStore()
        case = _sentinel_case(identities=["alice@contoso.com"], service_principals=[SP_ID])
        store.cases.save(case)
        self.records, _ = collect_context_for_case(
            store, case, actor="s", actor_role="system", config=make_config(**SENTINEL_ENV),
            http_client=httpx.Client(transport=httpx.MockTransport(self.tenant)))
        return {r.source_type: r for r in self.records}

    def setUp(self) -> None:
        self.tenant = FakeTenant()


class TestUserDepth(IdentityBase):
    def test_user_identity_depth(self) -> None:
        found = self.collect()
        self.assertEqual(found["group_memberships"].normalized_fields["groups"],
                         [{"id": "g-1", "displayName": "Finance admins", "securityEnabled": True, "isAssignableToRole": False}])
        self.assertEqual(found["directory_role_assignments"].normalized_fields["active_roles"],
                         [{"role": "Global Administrator", "is_privileged": None, "is_built_in": None,
                           "directory_scope_id": "/", "role_definition_id": GA}])
        self.assertEqual(found["eligible_roles"].normalized_fields["eligible_roles"][0]["role"], "Security Reader")
        methods = found["authentication_methods"].normalized_fields["methods"]
        self.assertEqual([(m["type"], m["created"]) for m in methods],
                         [("passwordAuthenticationMethod", None), ("fido2AuthenticationMethod", "2026-12-01T08:00:00Z")])

    def test_eligible_roles_refused_keeps_the_rest(self) -> None:
        self.tenant.status[f"{GRAPH}/roleManagement/directory/roleEligibilityScheduleInstances"] = 403
        found = self.collect()
        self.assertEqual(found["user_profile"].collection_status, "collected")
        self.assertEqual(found["directory_role_assignments"].collection_status, "collected")
        self.assertEqual(found["eligible_roles"].normalized_fields["error_category"], "insufficient_permissions")


class TestServicePrincipalDepth(IdentityBase):
    def test_service_principal_credentials_hold_no_secret(self) -> None:
        found = self.collect()
        profile = found["service_principal_profile"].normalized_fields
        self.assertEqual(profile["credentials"], [{"type": "password", "key_id": "k-1", "display_name": "ci",
                                                   "start": "2026-12-01T09:00:00Z", "end": "2027-12-01T09:00:00Z"}])
        self.assertEqual(found["service_principal_owners"].normalized_fields["owners"][0]["userPrincipalName"], "bob@contoso.com")
        self.assertEqual(found["service_principal_app_roles"].normalized_fields["app_roles"][0]["resourceDisplayName"],
                         "Microsoft Graph")
        self.assertEqual(len(found["application_credentials"].normalized_fields["credentials"]), 2)
        dumped = repr([r.normalized_fields for r in self.records])
        self.assertNotIn(SECRET, dumped)
        self.assertNotIn("Xy7", dumped)

    def test_application_from_another_tenant(self) -> None:
        self.tenant.status[f"{GRAPH}/applications(appId='{APP_ID}')"] = 404
        found = self.collect()
        self.assertEqual(found["application_credentials"].normalized_fields["reason"], "App registration is not in this tenant.")


OWNER = "/subscriptions/33333333-3333-3333-3333-333333333333/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
READER = "/subscriptions/33333333-3333-3333-3333-333333333333/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7"


class TestAzureRbac(IdentityBase):
    def setUp(self) -> None:
        super().setUp()
        graph_routes = self.tenant

        def route(req: httpx.Request) -> httpx.Response:
            if req.url.host != "management.azure.com" or "roleAssignments" not in req.url.path and "roleDefinitions" not in req.url.path:
                return graph_routes(req)
            if req.url.path in self.arm_status:
                return httpx.Response(self.arm_status[req.url.path], json={"error": {"code": "AuthorizationFailed"}})
            if "roleDefinitions" in req.url.path:
                name = "Owner" if req.url.path == OWNER else "Reader"
                return httpx.Response(200, json={"properties": {"roleName": name}})
            principal = req.url.params["$filter"].split("'")[1]
            rows = {"aad-1": [(OWNER, "/subscriptions/33333333-3333-3333-3333-333333333333/resourceGroups/rg-fin", "User")],
                    "g-1": [(READER, "/subscriptions/33333333-3333-3333-3333-333333333333", "Group")]}.get(principal, [])
            return httpx.Response(200, json={"value": [
                {"properties": {"roleDefinitionId": rd, "principalId": principal, "principalType": kind, "scope": scope,
                                "condition": None, "createdOn": "2026-12-01T09:10:00Z"}} for rd, scope, kind in rows]})

        self.arm_status: dict[str, int] = {}
        self.tenant = route

    def test_direct_and_group_rbac(self) -> None:
        rbac = self.collect()["azure_rbac_assignments"].normalized_fields
        self.assertEqual(rbac["assignments"], [
            {"role": "Owner", "privileged": None,
             "scope": "/subscriptions/33333333-3333-3333-3333-333333333333/resourceGroups/rg-fin", "principal_type": "User",
             "condition": None, "created_on": "2026-12-01T09:10:00Z", "inherited_from": None},
            {"role": "Reader", "privileged": None,
             "scope": "/subscriptions/33333333-3333-3333-3333-333333333333", "principal_type": "Group",
             "condition": None, "created_on": "2026-12-01T09:10:00Z", "inherited_from": "Finance admins"}])
        self.assertEqual(rbac["groups_not_checked"], 0)

    def test_rbac_refused_is_a_gap(self) -> None:
        self.arm_status["/subscriptions/33333333-3333-3333-3333-333333333333/providers/Microsoft.Authorization/roleAssignments"] = 403
        found = self.collect()
        self.assertEqual(found["azure_rbac_assignments"].normalized_fields["error_category"], "insufficient_permissions")
