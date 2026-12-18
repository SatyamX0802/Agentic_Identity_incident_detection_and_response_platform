"""v15: privilege from the tenant (role flags, role definition actions), PIM activations, deny assignments, resources."""

from __future__ import annotations

import unittest

import httpx

from app.integrations.azure_rbac import AzureRbacReadAdapter, azure_role_is_privileged
from app.integrations.http_base import TOKEN_CACHE
from app.integrations.ms_read import MicrosoftGraphReadAdapter
from app.services.identity_analysis import summarize_permissions
from tests.helpers import make_config
from tests.test_v6_sentinel_adapter import SENTINEL_ENV
from tests.test_v11_identity_analysis import AZURE_OWNER, rec

OID = "11111111-2222-3333-4444-555555555555"
RG = "/subscriptions/sub-1/resourceGroups/rg-fin"


class TestAzureDefinitionPrivilege(unittest.TestCase):
    def test_owner_contributor_and_access_admins_are_privileged(self) -> None:
        self.assertTrue(azure_role_is_privileged([{"actions": ["*"], "notActions": []}]))
        self.assertTrue(azure_role_is_privileged([{"actions": ["*"], "notActions": [
            "Microsoft.Authorization/*/Delete", "Microsoft.Authorization/*/Write"]}]))
        self.assertTrue(azure_role_is_privileged([{"actions": ["Microsoft.Authorization/*"], "notActions": []}]))

    def test_reader_and_narrow_roles_are_not(self) -> None:
        self.assertFalse(azure_role_is_privileged([{"actions": ["*/read"], "notActions": []}]))
        self.assertFalse(azure_role_is_privileged([{"actions": ["Microsoft.Compute/virtualMachines/start/action"]}]))


class FakeArm:
    def __init__(self) -> None:
        self.calls: list[httpx.Request] = []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append(req)
        path = req.url.path
        if req.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "t", "expires_in": 3600})
        if path.endswith("/roleDefinitions/rd-reader"):
            return httpx.Response(200, json={"properties": {"roleName": "Reader", "permissions": [{"actions": ["*/read"]}]}})
        if path.endswith("/roleDefinitions/rd-custom"):
            return httpx.Response(200, json={"properties": {"roleName": "Fin ops", "permissions": [
                {"actions": ["Microsoft.Authorization/roleAssignments/write"]}]}})
        if path.endswith("/roleAssignments"):
            return httpx.Response(200, json={"value": [
                {"properties": {"roleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/rd-reader", "scope": RG}},
                {"properties": {"roleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/rd-custom", "scope": RG}}]})
        if path.endswith("/denyAssignments"):
            return httpx.Response(200, json={"value": [{"properties": {
                "denyAssignmentName": "Managed app lock", "scope": RG, "isSystemProtected": True,
                "doNotApplyToChildScopes": False, "permissions": [{"actions": ["*/write"], "notActions": []}]}}]})
        if path.endswith("/resources"):
            return httpx.Response(200, json={"value": [{"id": f"{RG}/providers/Microsoft.KeyVault/vaults/kv-fin",
                                                        "name": "kv-fin", "type": "Microsoft.KeyVault/vaults",
                                                        "location": "westeurope", "createdTime": "2026-01-01T00:00:00Z"}]})
        return httpx.Response(404, json={})


class TestAzureReads(unittest.TestCase):
    def setUp(self) -> None:
        TOKEN_CACHE.clear()
        self.arm = FakeArm()
        self.rbac = AzureRbacReadAdapter(make_config(**SENTINEL_ENV), client=httpx.Client(transport=httpx.MockTransport(self.arm)))

    def test_assignments_carry_privilege_from_the_definition(self) -> None:
        rows = self.rbac.list_for_principal(OID)
        self.assertEqual([(r["role"], r["privileged"]) for r in rows], [("Reader", False), ("Fin ops", True)])

    def test_deny_assignments_for_the_principal(self) -> None:
        [deny] = self.rbac.list_deny_assignments(OID)
        self.assertEqual(deny, {"name": "Managed app lock", "scope": RG, "actions": ["*/write"], "not_actions": [],
                                "data_actions": [], "applies_to_children": True, "system_protected": True})
        self.assertEqual(self.arm.calls[-1].url.params["$filter"], f"principalId eq '{OID}'")

    def test_resources_in_a_resource_group_scope(self) -> None:
        [res] = self.rbac.list_resources(RG)
        self.assertEqual(res["name"], "kv-fin")
        self.assertEqual(self.arm.calls[-1].url.params["$top"], "50")
        with self.assertRaises(ValueError):
            self.rbac.list_resources("/subscriptions/sub-1")


class TestGraphReads(unittest.TestCase):
    def setUp(self) -> None:
        TOKEN_CACHE.clear()

        def handler(req: httpx.Request) -> httpx.Response:
            path = req.url.path
            if req.url.host == "login.microsoftonline.com":
                return httpx.Response(200, json={"access_token": "t", "expires_in": 3600})
            if path.endswith("/roleDefinitions"):
                assert "isPrivileged" in req.url.params["$select"]
                return httpx.Response(200, json={"value": [
                    {"id": "rd-1", "displayName": "Custom helpdesk", "isPrivileged": True, "isBuiltIn": False},
                    {"id": "rd-2", "displayName": "Global Reader", "isPrivileged": None, "isBuiltIn": True}]})
            if path.endswith("/roleAssignments"):
                return httpx.Response(200, json={"value": [{"roleDefinitionId": "rd-1", "directoryScopeId": "/"}]})
            if path.endswith("/roleAssignmentScheduleInstances"):
                return httpx.Response(200, json={"value": [
                    {"principalId": OID, "roleDefinitionId": "rd-1", "directoryScopeId": "/", "assignmentType": "Activated",
                     "memberType": "Direct", "startDateTime": "2026-12-15T08:00:00Z", "endDateTime": "2026-12-15T16:00:00Z"},
                    {"principalId": "someone-else", "roleDefinitionId": "rd-2", "assignmentType": "Assigned"}]})
            return httpx.Response(404, json={})
        self.graph = MicrosoftGraphReadAdapter(make_config(**SENTINEL_ENV), client=httpx.Client(transport=httpx.MockTransport(handler)))

    def test_role_flags_come_from_the_tenant(self) -> None:
        [role] = self.graph.list_role_assignments(OID)
        self.assertEqual((role["role"], role["is_privileged"], role["is_built_in"]), ("Custom helpdesk", True, False))

    def test_active_schedules_are_filtered_to_the_principal(self) -> None:
        [active] = self.graph.list_active_role_schedules(OID)
        self.assertEqual(active, {"role": "Custom helpdesk", "role_definition_id": "rd-1", "directory_scope_id": "/",
                                  "assignment_type": "Activated", "member_type": "Direct",
                                  "start": "2026-12-15T08:00:00Z", "end": "2026-12-15T16:00:00Z"})


class TestSummary(unittest.TestCase):
    def test_tenant_flag_wins_over_the_rules_file(self) -> None:
        evidence = [rec("directory_role_assignments", {"active_roles": [
            {"role": "Custom helpdesk", "directory_scope_id": "/", "role_definition_id": "rd-1", "is_privileged": True},
            {"role": "Global Administrator", "directory_scope_id": "/", "role_definition_id": "ga", "is_privileged": None}]})]
        [s] = summarize_permissions(evidence)
        self.assertEqual([(v["name"], v["privileged"]) for v in s["verified"]],
                         [("Custom helpdesk", True), ("Global Administrator", True)])

    def test_azure_privilege_comes_from_the_definition(self) -> None:
        reader = AZURE_OWNER | {"role": "Fin ops", "privileged": True, "inherited_from": None}
        [s] = summarize_permissions([rec("azure_rbac_assignments", {"assignments": [reader], "groups_not_checked": 0})])
        self.assertTrue(s["verified"][0]["privileged"])

    def test_pim_activation_window_is_shown(self) -> None:
        evidence = [
            rec("directory_role_assignments", {"active_roles": [{"role": "Custom helpdesk", "role_definition_id": "rd-1",
                                                                  "directory_scope_id": "/", "is_privileged": True}]}),
            rec("active_role_schedules", {"active_schedules": [{"role": "Custom helpdesk", "role_definition_id": "rd-1",
                                                                "directory_scope_id": "/", "assignment_type": "Activated",
                                                                "end": "2026-12-15T16:00:00Z"}]}),
        ]
        [s] = summarize_permissions(evidence)
        self.assertEqual(s["verified"][0]["activated_until"], "2026-12-15T16:00:00Z")

    def test_deny_assignments_are_restrictions(self) -> None:
        deny = {"name": "Managed app lock", "scope": RG, "actions": ["*/write"], "not_actions": [], "data_actions": [],
                "applies_to_children": True, "system_protected": True}
        evidence = [rec("azure_rbac_assignments", {"assignments": [], "groups_not_checked": 0}),
                    rec("azure_deny_assignments", {"deny_assignments": [deny]})]
        [s] = summarize_permissions(evidence)
        self.assertEqual(s["restrictions"], [{"name": "Managed app lock", "scope": RG, "actions": ["*/write"],
                                              "evidence_id": evidence[1].evidence_id}])
        self.assertEqual(s["unknown"], [])


class TestCollection(unittest.TestCase):
    def test_schedules_deny_assignments_and_resources_are_collected(self) -> None:
        from tests.test_v10_identity_depth import FakeTenant, IdentityBase
        rg = "/subscriptions/33333333-3333-3333-3333-333333333333/resourceGroups/rg-fin"
        graph = FakeTenant()
        graph.routes["/v1.0/roleManagement/directory/roleAssignmentScheduleInstances"] = {"value": []}
        arm = FakeArm()

        def route(req: httpx.Request) -> httpx.Response:
            if req.url.host != "management.azure.com":
                return graph(req)
            if req.url.path.endswith("/roleAssignments"):
                principal = req.url.params["$filter"].split("'")[1]
                return httpx.Response(200, json={"value": [{"properties": {
                    "roleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/rd-custom", "scope": rg}}]
                    if principal == "aad-1" else []})
            return arm(req)
        base = IdentityBase()
        base.tenant = route
        found = base.collect()
        self.assertEqual(found["active_role_schedules"].normalized_fields["active_schedules"], [])
        self.assertEqual(found["azure_deny_assignments"].normalized_fields["deny_assignments"][0]["name"], "Managed app lock")
        resources = found["azure_scope_resources"].normalized_fields
        self.assertEqual(resources["scopes"], [{"scope": rg, "resources": [{
            "id": f"{RG}/providers/Microsoft.KeyVault/vaults/kv-fin", "name": "kv-fin", "type": "Microsoft.KeyVault/vaults",
            "location": "westeurope", "createdTime": "2026-01-01T00:00:00Z", "changedTime": None}]}])
        self.assertEqual(resources["scopes_not_listed"], [])


class TestBlastRadius(unittest.TestCase):
    def test_resources_under_a_privileged_scope_are_potentially_exposed(self) -> None:
        from app.services.blast_radius import blast_levels
        from tests.test_v6_collector import _sentinel_case
        owner = AZURE_OWNER | {"scope": RG, "inherited_from": None, "privileged": True}
        reader = AZURE_OWNER | {"role": "Reader", "scope": RG + "-ro", "inherited_from": None, "privileged": False}
        rbac = rec("azure_rbac_assignments", {"assignments": [owner, reader], "groups_not_checked": 0})
        resources = rec("azure_scope_resources", {"scopes": [
            {"scope": RG, "resources": [{"id": f"{RG}/providers/Microsoft.KeyVault/vaults/kv-fin", "name": "kv-fin"}]},
            {"scope": RG + "-ro", "resources": [{"id": f"{RG}-ro/providers/Microsoft.Web/sites/app", "name": "app"}]}],
            "scopes_not_listed": []})
        levels = blast_levels(_sentinel_case(identities=["alice@contoso.com"]), [rbac, resources])
        exposed = {p["entity"]: p for p in levels["potentially_exposed"]}
        self.assertIn(f"{RG}/providers/Microsoft.KeyVault/vaults/kv-fin", exposed)
        self.assertNotIn(f"{RG}-ro/providers/Microsoft.Web/sites/app", exposed)
        self.assertEqual(exposed[f"{RG}/providers/Microsoft.KeyVault/vaults/kv-fin"]["evidence_ids"],
                         [rbac.evidence_id, resources.evidence_id])


from tests import test_v14_workspace as v14  # noqa: E402


class TestPdf(v14.WorkflowBase):
    env = v14.TestPdfSections.env
    pdf_text = v14.TestPdfSections.pdf_text

    def test_deny_assignment_and_activation_in_pdf(self) -> None:
        import copy
        analysis = copy.deepcopy(v14.FIXTURE)
        p = analysis["permissions"][0]
        p["verified"][0]["activated_until"] = "2026-12-15T16:00:00Z"
        p["restrictions"] = [{"name": "Managed app lock", "scope": RG, "actions": ["*/write"], "evidence_id": "ev_1"}]
        text = self.pdf_text(analysis)
        self.assertIn("activated until 2026-12-15T16:00:00Z", text)
        self.assertIn("Managed app lock: denies */write", text)
