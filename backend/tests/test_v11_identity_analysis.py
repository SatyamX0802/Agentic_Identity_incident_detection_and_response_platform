"""v11 stage 2: permission names, permission summary, persistence changes, non-human identity findings."""

from __future__ import annotations

import json
import unittest
from datetime import UTC, datetime

import httpx

from app.integrations.http_base import TOKEN_CACHE
from app.integrations.ms_read import MicrosoftGraphReadAdapter
from app.repositories.memory import EvidenceRecord
from app.services.correlation import correlate
from app.services.evidence import build_evidence_record
from app.services.identity_analysis import (
    assess_non_human,
    find_persistence_changes,
    summarize_permissions,
)
from app.services.investigation_package import build_investigation_package
from tests.helpers import make_config
from tests.test_v6_collector import _sentinel_case
from tests.test_v6_sentinel_adapter import SENTINEL_ENV
from tests.test_v8_evidence import APP_ID, SP_ID
from tests.test_v10_identity_depth import GRAPH, FakeTenant


class TestGraphReads(unittest.TestCase):
    def setUp(self) -> None:
        TOKEN_CACHE.clear()
        self.tenant = FakeTenant()
        self.tenant.routes[f"{GRAPH}/servicePrincipals/res-1"] = {
            "id": "res-1", "appRoles": [{"id": "role-1", "value": "Directory.ReadWrite.All", "displayName": "x"}]}
        self.tenant.routes[f"{GRAPH}/applications/app-obj-1/federatedIdentityCredentials"] = {"value": [
            {"id": "f-1", "name": "deploy", "issuer": "https://token.actions.githubusercontent.com",
             "subject": "repo:contoso/payroll:ref:refs/heads/main", "audiences": ["api://AzureADTokenExchange"]}]}
        self.graph = MicrosoftGraphReadAdapter(make_config(**SENTINEL_ENV),
                                               client=httpx.Client(transport=httpx.MockTransport(self.tenant)))

    def test_app_role_names_are_resolved(self) -> None:
        self.assertEqual(self.graph.list_sp_app_roles(SP_ID)[0]["permission"], "Directory.ReadWrite.All")

    def test_unknown_app_role_keeps_id(self) -> None:
        self.tenant.routes[f"{GRAPH}/servicePrincipals/{SP_ID}/appRoleAssignments"]["value"][0]["appRoleId"] = "role-x"
        role = self.graph.list_sp_app_roles(SP_ID)[0]
        self.assertEqual((role["appRoleId"], role["permission"]), ("role-x", None))

    def test_federated_credentials_are_listed(self) -> None:
        app = self.graph.get_application(APP_ID)
        self.assertEqual(app["federated_credentials"], [{
            "name": "deploy", "issuer": "https://token.actions.githubusercontent.com",
            "subject": "repo:contoso/payroll:ref:refs/heads/main", "audiences": ["api://AzureADTokenExchange"]}])


def rec(source_type: str, fields: dict, *, entity: str = "alice@contoso.com", status: str = "collected",
        when: str = "2026-12-15T10:00:00Z") -> EvidenceRecord:
    principal = {} if status != "collected" else {"principal": entity}
    return build_evidence_record(
        case_id="case_x", source_provider="microsoft_entra_id", source_type=source_type, source_record_id=source_type,
        event_timestamp=when, entity_references=[entity], evidence_category="identity",
        normalized_fields=principal | fields, raw_content={}, collection_status=status)


def gap(source_type: str, category: str, entity: str = "alice@contoso.com") -> EvidenceRecord:
    return rec(source_type, {"status": "SOURCE FAILED", "error_category": category}, entity=entity, status="failed")


AZURE_OWNER = {"role": "Owner", "scope": "/subscriptions/s/resourceGroups/rg-fin", "principal_type": "Group",
               "condition": None, "created_on": None, "inherited_from": "Finance admins"}


class TestPermissions(unittest.TestCase):
    def test_verified_and_potential_are_separate(self) -> None:
        evidence = [
            rec("directory_role_assignments", {"active_roles": [{"role": "Global Administrator", "directory_scope_id": "/"}]}),
            rec("eligible_roles", {"eligible_roles": [{"role": "Security Reader", "directory_scope_id": "/"}]}),
            rec("azure_rbac_assignments", {"assignments": [AZURE_OWNER], "groups_not_checked": 0}),
        ]
        [summary] = summarize_permissions(evidence)
        self.assertEqual(summary["principal"], "alice@contoso.com")
        self.assertEqual([(v["kind"], v["name"], v["privileged"], v["via"]) for v in summary["verified"]], [
            ("directory_role", "Global Administrator", True, None),
            ("azure_role", "Owner", True, "Finance admins")])
        self.assertEqual([(p["kind"], p["name"], p["privileged"]) for p in summary["potential"]],
                         [("eligible_directory_role", "Security Reader", False)])
        self.assertEqual(summary["verified"][0]["evidence_id"], evidence[0].evidence_id)

    def test_failed_reads_are_unknown(self) -> None:
        [summary] = summarize_permissions([gap("azure_rbac_assignments", "insufficient_permissions")])
        self.assertEqual(summary["unknown"], ["azure_rbac_assignments: insufficient_permissions",
                                              "Deny assignments were not read."])

    def test_conditional_azure_role_is_marked(self) -> None:
        conditional = AZURE_OWNER | {"condition": "@Resource[...]", "inherited_from": None}
        [summary] = summarize_permissions([rec("azure_rbac_assignments", {"assignments": [conditional], "groups_not_checked": 0})])
        self.assertEqual(summary["verified"][0]["name"], "Owner (conditional)")

    def test_unchecked_groups_are_unknown(self) -> None:
        [summary] = summarize_permissions([rec("azure_rbac_assignments", {"assignments": [], "groups_not_checked": 3})])
        self.assertIn("3 groups not checked for Azure roles.", summary["unknown"])

    def test_app_permissions_and_delegated_grants(self) -> None:
        evidence = [
            rec("service_principal_app_roles", {"app_roles": [{"permission": "Directory.ReadWrite.All", "appRoleId": "r",
                                                               "resourceDisplayName": "Microsoft Graph"}]}, entity="sp-1"),
            build_evidence_record(case_id="case_x", source_provider="microsoft_entra_id", source_type="oauth_grant",
                                  source_record_id="g", event_timestamp=None, entity_references=["alice@contoso.com"],
                                  evidence_category="privilege", raw_content={},
                                  normalized_fields={"clientId": "c-1", "consentType": "Principal", "scope": "Mail.Read offline_access"}),
        ]
        by_principal = {s["principal"]: s for s in summarize_permissions(evidence)}
        self.assertEqual([(v["kind"], v["name"], v["scope"], v["privileged"]) for v in by_principal["sp-1"]["verified"]],
                         [("app_permission", "Directory.ReadWrite.All", "Microsoft Graph", True)])
        self.assertEqual([(v["kind"], v["name"]) for v in by_principal["alice@contoso.com"]["verified"]],
                         [("delegated_grant", "Mail.Read"), ("delegated_grant", "offline_access")])


SINCE = datetime(2026, 12, 14, 0, 0, tzinfo=UTC)


def audit(operation: str, *, result: str = "success", initiated: dict | None = None, targets: str = "[]",
          when: str = "2026-12-15T09:00:00Z") -> EvidenceRecord:
    return build_evidence_record(
        case_id="case_x", source_provider="microsoft_sentinel", source_type="AuditLogs", source_record_id=operation,
        event_timestamp=when, entity_references=["alice@contoso.com"], evidence_category="audit", raw_content={},
        normalized_fields={"OperationName": operation, "Result": result, "TargetResources": targets,
                           "InitiatedBy": json.dumps(initiated or {"user": {"userPrincipalName": "admin@contoso.com"}})})


class TestPersistence(unittest.TestCase):
    def test_audit_operations_are_classified(self) -> None:
        expected = {
            "Admin registered security info": "auth_method", "User deleted security info": "auth_method",
            "Add member to role": "role_assignment", "Add member to role completed (PIM activation)": "role_assignment",
            "Add member to group": "group_membership",
            "Update application - Certificates and secrets management": "app_credential",
            "Add owner to service principal": "owner", "Add delegated permission grant": "consent",
            "Update Conditional Access policy": "conditional_access", "Set federation settings on domain": "domain_federation",
        }
        changes = find_persistence_changes([audit(op) for op in expected] + [audit("Add member to role", result="failure"),
                                                                              audit("Update user")], SINCE)
        self.assertEqual({c["operation"]: c["category"] for c in changes}, expected)
        self.assertEqual({c["status"] for c in changes}, {"unreviewed"})

    def test_initiator_is_read(self) -> None:
        [by_user] = find_persistence_changes([audit("Add member to role")], SINCE)
        [by_app] = find_persistence_changes([audit("Add member to role", initiated={"app": {"displayName": "Sync app"}})], SINCE)
        self.assertEqual((by_user["initiated_by"], by_app["initiated_by"]), ("admin@contoso.com", "Sync app"))

    def test_new_method_and_credential_since_window(self) -> None:
        methods = rec("authentication_methods", {"methods": [
            {"type": "fido2AuthenticationMethod", "created": "2026-12-15T08:00:00Z"},
            {"type": "phoneAuthenticationMethod", "created": "2026-11-01T08:00:00Z"},
            {"type": "passwordAuthenticationMethod", "created": None}]})
        changes = find_persistence_changes([methods], SINCE)
        self.assertEqual([(c["category"], c["operation"], c["time"]) for c in changes],
                         [("auth_method", "fido2AuthenticationMethod registered", "2026-12-15T08:00:00Z")])

    def test_same_credential_is_one_change(self) -> None:
        profile = rec("service_principal_profile", {"credentials": [
            {"type": "password", "key_id": "k-1", "display_name": "ci", "start": "2026-12-15T08:59:00Z", "end": None}]}, entity="sp-1")
        log = audit("Add service principal credentials", targets='[{"modifiedProperties":[{"newValue":"KeyIdentifier=k-1"}]}]')
        [change] = find_persistence_changes([profile, log], SINCE)
        self.assertEqual(change["category"], "app_credential")
        self.assertEqual(set(change["evidence_ids"]), {profile.evidence_id, log.evidence_id})

    def test_federated_credentials_are_reported_present(self) -> None:
        app = rec("application_credentials", {"credentials": [], "federated_credentials": [
            {"name": "deploy", "issuer": "https://token.actions.githubusercontent.com", "subject": "repo:x", "audiences": []}]},
            entity="sp-1")
        [change] = find_persistence_changes([app], SINCE)
        self.assertEqual((change["category"], change["operation"], change["time"]),
                         ("federated_credential", "present: deploy (https://token.actions.githubusercontent.com)", None))


NOW = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)


def sp_evidence(kind: str = "Application", owner_tenant: str = "tenant-1", owners: list | None = None,
                permission: str = "Directory.ReadWrite.All") -> list[EvidenceRecord]:
    return [
        rec("service_principal_profile", {"id": "sp-1", "displayName": "Payroll sync", "servicePrincipalType": kind,
                                          "appOwnerOrganizationId": owner_tenant, "credentials": [
            {"type": "password", "key_id": "k-1", "start": "2026-12-15T08:00:00Z", "end": "2029-12-15T08:00:00Z"},
            {"type": "certificate", "key_id": "c-1", "start": "2024-01-01T00:00:00Z", "end": "2025-01-01T00:00:00Z"}]},
            entity="sp-1"),
        rec("service_principal_owners", {"owners": owners or []}, entity="sp-1"),
        rec("service_principal_app_roles", {"app_roles": [{"permission": permission}]}, entity="sp-1"),
    ]


class TestNonHuman(unittest.TestCase):
    def test_application_findings(self) -> None:
        [sp] = assess_non_human(sp_evidence(), "tenant-1", NOW, SINCE)
        self.assertEqual((sp["identity_kind"], sp["multi_tenant"], sp["high_impact_permissions"]),
                         ("application", False, ["Directory.ReadWrite.All"]))
        self.assertEqual(sp["credentials"], {"total": 2, "expired": 1, "long_lived": 1, "added_since": 1})
        self.assertEqual(sp["findings"], [
            "No owners recorded.", "High-impact application permissions: Directory.ReadWrite.All.",
            "1 credential added in the investigation window.", "1 credential valid for more than 2 years.",
            "1 expired credential still registered."])
        self.assertEqual(len(sp["evidence_ids"]), 3)

    def test_multi_tenant_flag(self) -> None:
        [sp] = assess_non_human(sp_evidence(owner_tenant="other"), "tenant-1", NOW, SINCE)
        self.assertTrue(sp["multi_tenant"])
        self.assertIn("Registered in another tenant (multi-tenant application).", sp["findings"])

    def test_managed_identity_has_no_app_registration_finding(self) -> None:
        evidence = sp_evidence(kind="ManagedIdentity", owners=[{"id": "u"}]) + [
            gap("application_credentials", "not_found", entity="sp-1")]
        [sp] = assess_non_human(evidence, "tenant-1", NOW, SINCE)
        self.assertEqual(sp["identity_kind"], "managed identity")
        self.assertFalse(any("another tenant" in f or "owners" in f for f in sp["findings"]))


class TestSignalsAndPackage(unittest.TestCase):
    def test_persistence_signals(self) -> None:
        rows = [audit(op) for op in ("Admin registered security info", "Add member to role", "Update Conditional Access policy",
                                     "Add owner to service principal", "Set domain authentication", "Consent to application")]
        signals = {s["signal"]: s["strength"] for s in correlate(rows)}
        self.assertEqual(signals, {"security_info_change": "moderate", "role_assignment_change": "moderate",
                                   "conditional_access_change": "moderate", "owner_added": "moderate",
                                   "domain_federation_change": "strong", "app_consent": "moderate"})

    def test_privileged_role_add_is_strong(self) -> None:
        row = audit("Add member to role", targets='[{"displayName":"Global Administrator"}]')
        self.assertEqual(correlate([row])[0]["strength"], "strong")

    def test_package_carries_identity_analysis(self) -> None:
        case = _sentinel_case(identities=["alice@contoso.com"])
        evidence = [rec("directory_role_assignments", {"active_roles": [{"role": "Global Administrator"}]}),
                    audit("Add member to role")] + sp_evidence()
        payload = json.loads(build_investigation_package(case, evidence, integration_status={}).corpus)
        analysis = payload["identity_analysis"]
        self.assertTrue({"permissions", "persistence", "non_human"} <= set(analysis))
        cited = {i for name in ("permissions", "persistence", "non_human") for item in analysis[name]
                 for i in item.get("evidence_ids", [item.get("evidence_id")] + [v["evidence_id"] for v in item.get("verified", [])])}
        self.assertTrue(cited - {None} <= {r["evidence_id"] for r in payload["evidence"]})
        self.assertEqual(analysis["non_human"][0]["identity_kind"], "application")
