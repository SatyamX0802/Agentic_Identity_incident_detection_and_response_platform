"""v12 stage 3: identity graph, attack paths, sign-in baseline, timeline, blast radius levels."""

from __future__ import annotations

import json
import unittest

from app.repositories.memory import EvidenceRecord
from app.services.behavior import compare_behavior
from app.services.blast_radius import blast_levels
from app.services.correlation import assess_confidence
from app.services.evidence import build_evidence_record
from app.services.identity_graph import attack_paths, build_graph
from app.services.investigation_package import build_investigation_package
from app.services.timeline import build_timeline
from tests.test_v6_collector import _sentinel_case
from tests.test_v11_identity_analysis import AZURE_OWNER, rec

ALICE = "alice@contoso.com"


def groups(*names: str):
    return rec("group_memberships", {"groups": [{"id": f"g-{n}", "displayName": n, "securityEnabled": True} for n in names]})


class TestGraph(unittest.TestCase):
    def paths(self, evidence, sps=()):
        return attack_paths(build_graph(evidence, [ALICE], list(sps)), [ALICE])

    def test_group_inherited_owner_is_a_path(self) -> None:
        member = groups("Finance admins")
        rbac = rec("azure_rbac_assignments", {"assignments": [AZURE_OWNER | {"scope": "/subscriptions/s"}]})
        [path] = self.paths([member, rbac])
        self.assertEqual([(s["kind"], s["to"], s["evidence_id"]) for s in path["steps"]], [
            ("member_of", "group:Finance admins", member.evidence_id),
            ("azure_role", "azure_scope:/subscriptions/s", rbac.evidence_id)])
        self.assertFalse(path["potential"])
        self.assertEqual(path["statement"], "Potential path: shows reachable access, not an executed attack.")

    def test_eligible_role_path_is_potential(self) -> None:
        [path] = self.paths([rec("eligible_roles", {"eligible_roles": [{"role": "Global Administrator"}]})])
        self.assertEqual((path["target"], path["potential"]), ("directory_role:Global Administrator", True))

    def test_owned_service_principal_with_high_impact_permission(self) -> None:
        owners = rec("service_principal_owners", {"owners": [{"userPrincipalName": ALICE}]}, entity="sp-1")
        perms = rec("service_principal_app_roles", {"app_roles": [
            {"permission": "Directory.ReadWrite.All", "resourceDisplayName": "Microsoft Graph"},
            {"permission": "User.Read.All", "resourceDisplayName": "Microsoft Graph"}]}, entity="sp-1")
        [path] = self.paths([owners, perms], sps=["sp-1"])
        self.assertEqual([s["kind"] for s in path["steps"]], ["owns", "app_permission"])
        self.assertEqual(path["steps"][1]["detail"], "Directory.ReadWrite.All")

    def test_cycle_terminates(self) -> None:
        loop = rec("group_memberships", {"groups": [{"id": "g", "displayName": "Loop", "securityEnabled": True}]}, entity="Loop")
        self.assertEqual(self.paths([groups("Loop"), loop]), [])

    def test_no_data_no_paths(self) -> None:
        self.assertEqual(self.paths([]), [])


def signin(country: str, app: str, hour: int, user: str = ALICE) -> EvidenceRecord:
    return build_evidence_record(
        case_id="case_x", source_provider="microsoft_sentinel", source_type="SigninLogs", source_record_id=f"{country}{hour}",
        event_timestamp=f"2026-12-15T{hour:02d}:10:00Z", entity_references=[user], evidence_category="authentication",
        raw_content={}, normalized_fields={"UserPrincipalName": user, "ResultType": "0", "AppDisplayName": app,
                                           "LocationDetails": json.dumps({"countryOrRegion": country}), "IPAddress": "8.8.8.8"})


def baseline(rows: list[tuple[str, str, int, int]]) -> EvidenceRecord:
    return build_evidence_record(
        case_id="case_x", source_provider="microsoft_sentinel", source_type="signin_baseline", source_record_id="b",
        event_timestamp="2026-12-14T00:00:00Z", entity_references=[ALICE], evidence_category="authentication",
        raw_content={}, normalized_fields={"entity": ALICE, "rows": [
            {"Country": c, "AppDisplayName": a, "Hour": h, "SignIns": n} for c, a, h, n in rows]})


class TestBehaviour(unittest.TestCase):
    def test_new_country_app_and_hour(self) -> None:
        base = baseline([("IN", "Outlook", 9, 30), ("IN", "Teams", 10, 12)])
        [result] = compare_behavior([base, signin("IN", "Outlook", 9), signin("NL", "Azure Portal", 3)])
        self.assertEqual((result["status"], result["baseline_signins"]), ("compared", 42))
        self.assertEqual((result["new_countries"], result["new_apps"], result["unusual_hours"]), (["NL"], ["Azure Portal"], [3]))
        self.assertEqual(len(result["evidence_ids"]), 2)

    def test_insufficient_baseline(self) -> None:
        [result] = compare_behavior([baseline([("IN", "Outlook", 9, 9)]), signin("NL", "Azure Portal", 3)])
        self.assertEqual((result["status"], result["new_countries"]), ("insufficient baseline", []))

    def test_failed_baseline_is_not_available(self) -> None:
        failed = rec("signin_baseline", {"status": "SOURCE FAILED", "error_category": "unavailable"}, status="failed")
        [result] = compare_behavior([failed, signin("NL", "Azure Portal", 3)])
        self.assertEqual(result["status"], "baseline not available")


def event(source_type: str, when: str, **fields) -> EvidenceRecord:
    return build_evidence_record(
        case_id="case_x", source_provider="p", source_type=source_type, source_record_id=source_type + when,
        event_timestamp=when, entity_references=[ALICE], evidence_category="x", raw_content={}, normalized_fields=fields)


class TestTimeline(unittest.TestCase):
    def test_timeline_is_ordered_by_domain(self) -> None:
        evidence = [
            event("AuditLogs", "2026-12-15T09:05:00Z", OperationName="Add member to role", Result="success"),
            event("SigninLogs", "2026-12-15T09:00:00Z", UserPrincipalName=ALICE, ResultType="0", IPAddress="8.8.8.8",
                  AppDisplayName="Azure Portal"),
            event("SigninLogs", "2026-12-15T08:00:00Z", result="NO MATCHING RECORDS"),
            event("device_alert", "2026-12-15T09:20:00Z", title="Suspicious PowerShell", severity="High"),
            event("AzureActivity", "2026-12-15T09:10:00Z", OperationNameValue="MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE",
                  ActivityStatusValue="Success", ResourceId="/subscriptions/s"),
        ]
        timeline = build_timeline(evidence)
        self.assertEqual([(t["domain"], t["summary"]) for t in timeline], [
            ("authentication", f"Sign-in succeeded: {ALICE} from 8.8.8.8 to Azure Portal"),
            ("identity_change", "Add member to role (success)"),
            ("cloud_resource", "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE (Success) on /subscriptions/s"),
            ("endpoint", "Defender alert: Suspicious PowerShell (High)")])

    def test_duplicate_alert_counts_once(self) -> None:
        sentinel = event("sentinel_alert", "2026-12-15T09:20:00Z", alert_display_name="Suspicious PowerShell")
        defender = event("device_alert", "2026-12-15T09:20:00Z", title="Suspicious PowerShell", severity="High")
        timeline = build_timeline([sentinel, defender])
        self.assertEqual(timeline[1]["duplicate_of"], sentinel.evidence_id)
        result = assess_confidence("Suspicious", [defender.evidence_id], [sentinel, defender], [])
        self.assertEqual(result["independent_sources"], [])


class TestBlastLevels(unittest.TestCase):
    def setUp(self) -> None:
        self.case = _sentinel_case(identities=[ALICE])
        self.member = groups("Finance admins")
        self.rbac = rec("azure_rbac_assignments", {"assignments": [AZURE_OWNER | {"scope": "/subscriptions/s"}]})
        self.risky = event("SigninLogs", "2026-12-15T09:00:00Z", UserPrincipalName=ALICE, ResultType="0",
                           IPAddress="8.8.8.8", AppDisplayName="Azure Portal", RiskLevelDuringSignIn="high", RiskState="atRisk")
        self.change = event("AzureActivity", "2026-12-15T09:10:00Z", OperationNameValue="MICROSOFT.KEYVAULT/VAULTS/WRITE",
                            ActivityStatusValue="Success", ResourceId="/subscriptions/s/resourceGroups/rg/vaults/kv1")
        self.gap = rec("eligible_roles", {"status": "SOURCE FAILED", "reason": "403", "error_category": "insufficient_permissions"},
                       status="failed")

    def test_reachable_is_not_confirmed(self) -> None:
        levels = blast_levels(self.case, [self.member, self.rbac, self.risky, self.change, self.gap])
        self.assertEqual([c["entity"] for c in levels["confirmed"]], [ALICE])
        self.assertEqual([p["entity"] for p in levels["potentially_exposed"]], ["/subscriptions/s"])
        self.assertNotIn("/subscriptions/s", [c["entity"] for c in levels["confirmed"]])
        self.assertEqual({o["entity"] for o in levels["observed"]},
                         {"Azure Portal", "/subscriptions/s/resourceGroups/rg/vaults/kv1"})
        self.assertIn("eligible_roles", levels["unknown"][0]["entity"])

    def test_levels_carry_evidence(self) -> None:
        levels = blast_levels(self.case, [self.member, self.rbac, self.risky, self.change])
        self.assertEqual(levels["confirmed"][0]["evidence_ids"], [self.risky.evidence_id])
        self.assertEqual(set(levels["potentially_exposed"][0]["evidence_ids"]), {self.member.evidence_id, self.rbac.evidence_id})

    def test_remediation_dependencies(self) -> None:
        owners = rec("service_principal_owners", {"owners": [{"userPrincipalName": ALICE}]}, entity="sp-1")
        levels = blast_levels(self.case, [owners])
        self.assertEqual(levels["remediation_dependencies"], [{
            "entity": "sp-1", "reason": f"Owned by {ALICE}; disabling or resetting that user affects who can manage it.",
            "evidence_ids": [owners.evidence_id]}])

    def test_package_has_stage3_sections(self) -> None:
        payload = json.loads(build_investigation_package(self.case, [self.member, self.rbac, self.risky],
                                                         integration_status={}).corpus)
        analysis = payload["identity_analysis"]
        self.assertTrue({"attack_paths", "behavior", "blast_levels"} <= set(analysis))
        self.assertEqual(len(analysis["attack_paths"]), 1)
