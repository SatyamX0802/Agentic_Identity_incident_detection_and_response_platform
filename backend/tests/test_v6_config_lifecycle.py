"""V6: configuration names from the upgrade spec and the central lifecycle state machine."""

from __future__ import annotations

import unittest
from datetime import UTC, datetime

from app.config import AppConfig, ConfigurationError
from app.repositories.memory import CaseRecord, EntitiesRecord, InMemoryStore
from app.services import lifecycle as lc
from tests.helpers import make_config


def _case(source_type: str = "sentinel", state: str = lc.RECEIVED) -> CaseRecord:
    now = datetime.now(UTC)
    return CaseRecord(
        case_id="case_test0001",
        incident_id="inc_test0001",
        provider_incident_id="p-1",
        dedupe_key="sentinel:p-1",
        title="t",
        description="d",
        source="microsoft_sentinel" if source_type == "sentinel" else "synthetic",
        source_type=source_type,
        status=state,
        severity="Low",
        priority="P4",
        assigned_to=None,
        duplicate_count=0,
        entities=EntitiesRecord(),
        triage=None,
        notes=[],
        timeline=[],
        raw_incident={},
        created_at=now,
        updated_at=now,
    )


class TestSpecConfigNames(unittest.TestCase):
    def test_spec_names_take_precedence_over_legacy_names(self) -> None:
        cfg = AppConfig.from_env(
            {
                "GOOGLE_CLOUD_PROJECT": "proj-new",
                "GCP_PROJECT_NAME": "proj-legacy",
                "GOOGLE_CLOUD_LOCATION": "europe-west4",
                "VERTEX_AI_MODEL": "gemini-x",
                "VERTEX_AI_ENABLED": "true",
            }
        )
        self.assertEqual(cfg.gcp_project_name, "proj-new")
        self.assertEqual(cfg.vertex_ai_location, "europe-west4")
        self.assertEqual(cfg.vertex_ai_model, "gemini-x")
        self.assertTrue(cfg.vertex_ai_enabled)

    def test_legacy_names_still_work(self) -> None:
        cfg = AppConfig.from_env({"GCP_PROJECT_NAME": "proj-legacy", "VERTEX_AI_LOCATION": "asia-south1"})
        self.assertEqual(cfg.gcp_project_name, "proj-legacy")
        self.assertEqual(cfg.vertex_ai_location, "asia-south1")

    def test_defaults(self) -> None:
        cfg = AppConfig.from_env({})
        self.assertTrue(cfg.vertex_ai_enabled)
        self.assertEqual(cfg.gcp_project_name, "poc-y-in2505067")
        self.assertEqual(cfg.vertex_ai_location, "us-central1")
        self.assertEqual(cfg.sentinel_api_version, "2025-09-01")
        self.assertEqual(cfg.pipeline_execution, "background")
        self.assertFalse(cfg.auto_investigate)

    def test_rejects_non_allowlisted_defender_base_url(self) -> None:
        cfg = make_config(DEFENDER_API_BASE_URL="https://evil.example.com")
        with self.assertRaises(ConfigurationError):
            cfg.validate(require_auth_secrets=True)

    def test_accepts_regional_defender_base_url(self) -> None:
        cfg = make_config(DEFENDER_API_BASE_URL="https://eu.api.security.microsoft.com")
        cfg.validate(require_auth_secrets=True)


class TestLifecycleStateMachine(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InMemoryStore()

    def test_transition_records_previous_and_new_state_with_actor_reason_reference(self) -> None:
        case = _case()
        self.store.cases.save(case)
        lc.transition(self.store, case, lc.NORMALIZING, actor="system.intake", reason="normalize", reference="ref-1")
        self.assertEqual(case.status, lc.NORMALIZING)
        ev = case.lifecycle_events[-1]
        self.assertEqual(ev.previous_state, lc.RECEIVED)
        self.assertEqual(ev.new_state, lc.NORMALIZING)
        self.assertEqual(ev.actor, "system.intake")
        self.assertEqual(ev.reason, "normalize")
        self.assertEqual(ev.reference, "ref-1")
        self.assertIsNone(ev.error)

    def test_illegal_transition_rejected(self) -> None:
        case = _case()
        with self.assertRaises(lc.InvalidTransitionError):
            lc.transition(self.store, case, lc.RESOLVED, actor="system.pipeline", reason="skip")
        self.assertEqual(case.status, lc.RECEIVED)
        self.assertEqual(case.lifecycle_events, [])

    def test_system_can_never_resolve_a_sentinel_incident(self) -> None:
        case = _case(source_type="sentinel", state=lc.RECOMMENDATION_READY)
        with self.assertRaises(lc.LifecycleGuardError):
            lc.transition(self.store, case, lc.RESOLVED, actor="system.policy", reason="auto")
        self.assertEqual(case.status, lc.RECOMMENDATION_READY)

    def test_manual_source_is_treated_like_sentinel_for_auto_resolution(self) -> None:
        case = _case(source_type="manual", state=lc.RECOMMENDATION_READY)
        with self.assertRaises(lc.LifecycleGuardError):
            lc.transition(self.store, case, lc.RESOLVED, actor="system.policy", reason="auto")

    def test_analyst_can_resolve_sentinel_incident_from_review(self) -> None:
        case = _case(source_type="sentinel", state=lc.PENDING_ANALYST_REVIEW)
        lc.transition(self.store, case, lc.RESOLVED, actor="analyst1", actor_role="analyst", reason="benign")
        self.assertEqual(case.status, lc.RESOLVED)

    def test_failure_transition_records_error(self) -> None:
        case = _case(state=lc.INVESTIGATING)
        lc.transition(
            self.store, case, lc.FAILED, actor="system.investigator", reason="Vertex AI failed", error="timeout"
        )
        self.assertEqual(case.lifecycle_events[-1].error, "timeout")

    def test_analyst_actions_listed_per_state(self) -> None:
        self.assertIn("resolve", lc.analyst_actions_for(_case(state=lc.PENDING_ANALYST_REVIEW)))
        self.assertIn("reinvestigate", lc.analyst_actions_for(_case(state=lc.FAILED)))
        self.assertEqual(lc.analyst_actions_for(_case(state=lc.INVESTIGATING)), [])

    def test_every_spec_state_is_defined(self) -> None:
        expected = {
            "RECEIVED", "NORMALIZING", "TRIAGE_PENDING", "TRIAGING", "CONTEXT_COLLECTION_PENDING",
            "COLLECTING_CONTEXT", "INVESTIGATION_PENDING", "INVESTIGATING", "INVESTIGATION_VALIDATION",
            "RISK_ASSESSMENT", "POLICY_EVALUATION", "RECOMMENDATION_READY", "PENDING_ANALYST_REVIEW",
            "PENDING_APPROVAL", "APPROVED", "REJECTED", "RESPONSE_PENDING", "VERIFYING", "RESOLVED",
            "FAILED", "INCONCLUSIVE",
        }
        self.assertEqual(set(lc.TRANSITIONS.keys()), expected)
