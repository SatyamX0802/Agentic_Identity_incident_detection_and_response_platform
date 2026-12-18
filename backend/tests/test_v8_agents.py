"""Stage 3: stricter grounding for the investigation agent, the propose-only planner and parameter resolution."""

from __future__ import annotations

import copy
import json
import unittest

from app.repositories.memory import InMemoryStore
from app.services.evidence import build_evidence_record
from app.services.investigation_package import build_investigation_package
from app.services.investigator import run_investigation
from app.services.report_validator import validate_report
from app.services.response_planner import resolve_parameters, validate_plan
from tests.helpers import make_config
from tests.test_v6_vertex_investigation import _case, _evidence, _response, _service, _valid_body
from tests.test_v8_evidence import APP_ID, KEY_ID, SP_ID, record


def risk_event(case_id: str):
    return build_evidence_record(
        case_id=case_id, source_provider="microsoft_sentinel", source_type="AADUserRiskEvents", source_record_id="r",
        event_timestamp="2026-12-01T09:45:00Z", entity_references=["alice@contoso.com"], evidence_category="identity_risk",
        normalized_fields={"RiskLevel": "high", "RiskState": "atRisk", "RiskEventType": "anomalousToken"}, raw_content={},
    )


class AgentBase(unittest.TestCase):
    def setUp(self) -> None:
        self.case = _case()
        self.ev = [*_evidence(self.case.case_id), risk_event(self.case.case_id)]
        self.pkg = build_investigation_package(self.case, self.ev, integration_status={})
        self.user = self.pkg.pmap.token_for("USER", "alice@contoso.com")
        self.body = _valid_body(self.ev, self.user, self.pkg.pmap.token_for("IP", "203.0.113.10"),
                                self.pkg.pmap.token_for("IP", "198.51.100.7"))
        self.body["supporting_evidence"].append({"evidence_id": self.ev[3].evidence_id, "explanation": "risk detection"})


class TestGrounding(AgentBase):
    def errors(self) -> str:
        return " ".join(validate_report(self.body, self.pkg, all_evidence_ids=set()).errors)

    def test_baseline_is_valid(self) -> None:
        self.assertEqual(self.errors(), "")

    def test_invented_values_in_free_text_are_rejected(self) -> None:
        for invented in ("192.0.2.77", "USER_042", "mallory@evil.example"):
            with self.subTest(invented):
                original, self.body["executive_summary"] = self.body["executive_summary"], f"Activity linked to {invented}."
                self.assertIn(invented, self.errors())
                self.body["executive_summary"] = original

    def test_identifier_followed_by_a_description_is_accepted(self) -> None:
        ip = self.pkg.pmap.token_for("IP", "203.0.113.10")
        self.body["ip_addresses_and_locations"][0]["value"] = f"{ip} (Mumbai, IN)"
        self.body["affected_identities"][0]["value"] = f"{self.user} - targeted account"
        outcome = validate_report(self.body, self.pkg, all_evidence_ids=set())
        self.assertEqual(outcome.errors, [])
        self.assertEqual(outcome.report.ip_addresses_and_locations[0].value, ip)
        self.assertIn("Mumbai, IN", outcome.report.ip_addresses_and_locations[0].role)

    def test_description_does_not_hide_an_invented_identifier(self) -> None:
        self.body["affected_identities"][0]["value"] = "USER_042 (targeted account)"
        self.assertIn("USER_042", self.errors())

    def test_attack_technique_ids_are_a_classification_not_case_data(self) -> None:
        self.body["incident_classification"] = "Brute force (T1110.001)"
        self.assertEqual(self.errors(), "")

    def test_strong_signal_cannot_be_ignored(self) -> None:
        self.body["supporting_evidence"].pop()
        self.assertIn("entra_risk_detection", self.errors())

    def test_a_collection_gap_is_not_evidence(self) -> None:
        self.body["contradicting_evidence"] = [{"evidence_id": self.ev[2].evidence_id, "explanation": "no alerts seen"}]
        self.assertIn("collection gap", self.errors())


    def test_the_alert_alone_cannot_prove_malicious(self) -> None:
        for e in self.pkg.payload["evidence"]:
            if e["collection_status"] == "collected":
                e["source_type"] = "sentinel_alert"
        self.body["verdict"] = "Likely malicious"
        self.assertIn("beyond the alert", self.errors())


class TestPlanner(AgentBase):
    def plan(self, **changes) -> dict:
        keys = ("recommended_next_steps", "recommended_containment_actions", "eradication_and_recovery_steps", "analyst_decision_requirements")
        return {**{k: copy.deepcopy(self.body[k]) for k in keys}, **changes}

    def test_grounded_plan_is_accepted(self) -> None:
        plan, errors = validate_plan(self.plan(), self.pkg, verdict="Suspicious")
        self.assertEqual(errors, [])
        self.assertEqual(plan.recommended_containment_actions[0].target, self.user)

    def test_target_followed_by_a_description_is_accepted(self) -> None:
        plan = self.plan()
        plan["recommended_containment_actions"][0]["target"] = f"{self.user} (compromised account)"
        result, errors = validate_plan(plan, self.pkg, verdict="Suspicious")
        self.assertEqual(errors, [])
        self.assertEqual(result.recommended_containment_actions[0].target, self.user)

    def test_containment_needs_a_threat_verdict_and_a_known_target(self) -> None:
        self.assertIn("Likely benign", " ".join(validate_plan(self.plan(), self.pkg, verdict="Likely benign")[1]))
        plan = self.plan()
        plan["recommended_containment_actions"][0]["target"] = "USER_099"
        self.assertIn("USER_099", " ".join(validate_plan(plan, self.pkg, verdict="Suspicious")[1]))

    def _run(self, outcomes):
        store = InMemoryStore()
        store.cases.save(self.case)
        for e in self.ev:
            store.evidence.save(e)
        service, models = _service(outcomes)
        return run_investigation(store, make_config(VERTEX_AI_ENABLED="true"), self.case, actor="s", vertex_service=service), models

    def test_planner_runs_as_a_second_call_and_confidence_is_computed(self) -> None:
        rec, models = self._run([_response(json.dumps(self.body)), _response(json.dumps(self.plan()))])
        self.assertEqual(len(models.calls), 2)
        self.assertNotIn("alice@contoso.com", models.calls[1]["contents"])
        self.assertEqual(rec.report["response_plan_status"], "completed")
        self.assertEqual(rec.confidence, rec.report["confidence"]["score"] / 100)
        self.assertEqual(rec.report["recommendations"][0]["target_id"], "alice@contoso.com")

    def test_two_corrections_are_allowed(self) -> None:
        bad = json.dumps({**self.body, "executive_summary": "Linked to USER_042."})
        rec, _ = self._run([_response(bad), _response(bad), _response(json.dumps(self.body)), _response(json.dumps(self.plan()))])
        self.assertEqual(rec.status, "completed")

    def test_failed_plan_keeps_the_validated_report_and_proposes_nothing(self) -> None:
        rec, _ = self._run([_response(json.dumps(self.body)), _response("{}"), _response("{}")])
        self.assertEqual(rec.status, "completed")
        self.assertEqual(rec.report["response_plan_status"], "failed")
        self.assertEqual(rec.report["recommendations"], [])


class TestParameterResolution(unittest.TestCase):
    """Parameters come from evidence, never from the model."""

    def profile(self, **fields):
        rec = record("user_profile", userPrincipalName="alice@contoso.com", **fields)
        rec.source_record_id = "aad-1"
        return rec

    def test_user_actions_use_the_directory_object_id(self) -> None:
        self.assertEqual(resolve_parameters("mark_user_compromised", "Alice@contoso.com", [self.profile()])[0], {"user_id": "aad-1"})

    def test_unknown_user_is_unresolved(self) -> None:
        params, problem = resolve_parameters("disable_entra_user", "bob@contoso.com", [self.profile()])
        self.assertEqual(params, {"user_id": ""})
        self.assertIn("profile", problem)

    def test_guest_sessions_cannot_be_revoked(self) -> None:
        params, problem = resolve_parameters("revoke_signin_sessions", "alice@contoso.com", [self.profile(userType="Guest")])
        self.assertEqual(params, {"user_id": ""})
        self.assertIn("guest", problem.lower())

    def test_secret_rotation_targets_the_credential_that_was_used(self) -> None:
        signin = record("ServicePrincipalSignIn", ServicePrincipalId=SP_ID, AppId=APP_ID, ServicePrincipalCredentialKeyId=KEY_ID)
        self.assertEqual(resolve_parameters("rotate_app_secret", SP_ID, [signin])[0], {"app_id": APP_ID, "key_id": KEY_ID})

    def test_managed_identity_has_no_secret_to_rotate(self) -> None:
        signin = record("ServicePrincipalSignIn", ServicePrincipalId=SP_ID, AppId=APP_ID)
        params, problem = resolve_parameters("rotate_app_secret", SP_ID, [signin])
        self.assertEqual(params["key_id"], "")
        self.assertIn("exactly one", problem)

    def test_device_isolation_uses_the_defender_machine_id(self) -> None:
        machine = record("machine_profile", id="m-1")
        machine.entity_references = ["LAPTOP-1"]
        self.assertEqual(resolve_parameters("isolate_device", "laptop-1", [machine])[0], {"device_id": "m-1", "isolation_type": "Selective"})
