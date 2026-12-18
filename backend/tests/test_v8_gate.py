"""Stage 4: the four-way gate, kill switch and how the pipeline routes each lane."""

from __future__ import annotations

import unittest
from types import SimpleNamespace

from app.config import ConfigurationError
from app.repositories.memory import InMemoryStore
from app.services.incident_policy import evaluate_disposition
from app.services.policy import evaluate_policy
from tests.helpers import make_config
from tests.test_v6_collector import _sentinel_case
from tests.test_v8_evidence import record

LIVE = {
    "EXECUTOR_TENANT_ID": "t",
    "EXECUTOR_CLIENT_ID": "executor-app", "EXECUTOR_CLIENT_SECRET": "s",
}
USER = "alice@contoso.com"


def investigation(action_id: str = "revoke_signin_sessions", verdict: str = "Likely malicious", confidence: float = 0.95):
    rec = {"action_id": action_id, "target_id": USER, "parameters": {"user_id": "aad-1"}}
    return SimpleNamespace(verdict=verdict, confidence=confidence, risk_level="High", contradicting_evidence_ids=[],
                           supporting_evidence_ids=["e"], status="completed", report={"recommendations": [rec]})


def profile_record(roles: list[str]):
    rec = record("user_profile", userPrincipalName=USER, privileged_roles=roles)
    rec.source_record_id = "aad-1"
    return rec


class TestActionGate(unittest.TestCase):
    def gate(self, *, roles=(), profile=True, source="sentinel", action="revoke_signin_sessions", target=USER, user_id="aad-1", **inv):
        store = InMemoryStore()
        case = _sentinel_case(identities=[USER])
        case.severity, case.source_type = "High", source
        evidence = [profile_record(list(roles))] if profile else []
        return evaluate_policy(store, make_config(**LIVE), case=case, action_id=action, target_id=target,
                               parameters={"user_id": user_id}, evidence=evidence, investigation=investigation(action, **inv))

    def test_high_risk_incident_with_low_impact_action_auto_executes(self) -> None:
        result = self.gate()
        self.assertEqual(result["lane"], "auto_execute")
        self.assertEqual((result["risk_assessment"]["final_policy_risk"], result["action_risk"]), ("High", "Low"))

    def test_every_weakened_condition_goes_to_a_human(self) -> None:
        for change in ({"roles": ["Security Administrator"]}, {"source": "manual"}, {"confidence": 0.74},
                       {"verdict": "Suspicious"}, {"action": "disable_entra_user"}):
            with self.subTest(change):
                self.assertEqual(self.gate(**change)["lane"], "human_approval")

    def test_parameters_that_do_not_match_the_target_are_denied(self) -> None:
        for change in ({"user_id": "someone-else"}, {"target": "bob@contoso.com"}, {"profile": False}):
            with self.subTest(change):
                self.assertEqual(self.gate(**change)["lane"], "deny")

    def test_protected_target_makes_the_action_critical(self) -> None:
        self.assertEqual(self.gate(roles=["Security Administrator"])["action_risk"], "Critical")

    def test_unknown_action_is_denied(self) -> None:
        self.assertEqual(self.gate(action="format_disk")["lane"], "deny")


class TestCaseLane(unittest.TestCase):
    def test_weak_or_inconclusive_results_ask_for_more_evidence(self) -> None:
        case = _sentinel_case()
        for inv in (investigation(verdict="Inconclusive"), investigation(confidence=0.49)):
            self.assertTrue(evaluate_disposition(case, [], inv)["needs_more_evidence"])
        self.assertFalse(evaluate_disposition(case, [], investigation())["needs_more_evidence"])


class TestConfigSeparation(unittest.TestCase):
    def test_live_mode_rejects_a_shared_read_and_write_identity(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "EXECUTOR_CLIENT_ID"):
            make_config(**LIVE, CLIENT_ID="executor-app").validate()
        make_config(**LIVE, CLIENT_ID="reader-app").validate()
