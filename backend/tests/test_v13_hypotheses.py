"""v13 stage 4: competing hypotheses, follow-up checks within budgets, and the bounded loop."""

from __future__ import annotations

import copy
import json
import unittest
from datetime import timedelta
from unittest.mock import patch

import httpx

from app.integrations.http_base import TOKEN_CACHE
from app.integrations.sentinel import build_kql
from app.repositories.memory import InMemoryStore
from app.services.collector import collect_follow_up
from app.services.evidence import build_evidence_record, normalize_utc_timestamp
from app.services.follow_up import requested_checks
from app.services.report_validator import validate_report
from tests.helpers import make_config
from tests.test_v6_collector import _sentinel_case
from tests.test_v6_sentinel_adapter import SENTINEL_ENV
from tests.test_v8_agents import AgentBase
from tests.test_v8_evidence import provider
from tests.test_v8_gate import LIVE
from tests.test_v8_workflow import WorkflowBase


class TestHypothesisRules(AgentBase):
    def errors(self, change) -> str:
        body = copy.deepcopy(self.body)
        change(body["hypotheses"])
        return " ".join(validate_report(body, self.pkg, all_evidence_ids=set()).errors)

    def test_baseline_hypotheses_are_valid(self) -> None:
        self.assertEqual(self.errors(lambda h: None), "")

    def test_both_kinds_are_required(self) -> None:
        self.assertIn("at least one malicious and one benign hypothesis", self.errors(lambda h: h.pop(1)))

    def test_supported_needs_supporting_ids(self) -> None:
        self.assertIn("hypotheses[0] is supported but cites no supporting evidence",
                      self.errors(lambda h: h[0].update(supporting_evidence_ids=[])))

    def test_refuted_needs_contradicting_ids(self) -> None:
        self.assertIn("hypotheses[1] is refuted but cites no contradicting evidence",
                      self.errors(lambda h: h[1].update(status="refuted")))

    def test_unknown_ids_are_rejected(self) -> None:
        self.assertIn("ev_invented", self.errors(lambda h: h[0]["supporting_evidence_ids"].append("ev_invented")))

    def test_unknown_check_is_a_schema_error(self) -> None:
        self.assertIn("Schema: hypotheses.0.checks_needed.0",
                      self.errors(lambda h: h[0]["checks_needed"].append("run_any_kql")))


def hypo(kind: str, status: str, checks: list[str]) -> dict:
    return {"statement": "x", "explanation_type": kind, "status": status, "supporting_evidence_ids": [],
            "contradicting_evidence_ids": [], "checks_needed": checks}


class FollowUpBase(unittest.TestCase):
    def setUp(self) -> None:
        TOKEN_CACHE.clear()
        self.store = InMemoryStore()
        self.case = _sentinel_case(identities=["alice@contoso.com", "bob@contoso.com"], ip_addresses=["8.8.8.8"])
        self.store.cases.save(self.case)
        self.queries: list[dict] = []

        def route(req: httpx.Request) -> httpx.Response:
            if req.url.host == "api.loganalytics.io":
                self.queries.append(json.loads(req.content))
                return httpx.Response(200, json={"tables": [{"columns": [{"name": "TimeGenerated"}, {"name": "OperationName"}],
                                                             "rows": [["2026-11-20T10:00:00Z", "Add member to role"]]}]})
            return provider(req)

        self.client = httpx.Client(transport=httpx.MockTransport(route))
        self.config = make_config(**SENTINEL_ENV)

    def follow_up(self, checks: list[str]) -> dict:
        return collect_follow_up(self.store, self.case, checks, config=self.config, http_client=self.client)


class TestFollowUp(FollowUpBase):
    def test_only_unresolved_hypotheses_request_checks(self) -> None:
        report = {"hypotheses": [hypo("malicious", "unresolved", ["user_changes_30d", "risk_history_90d"]),
                                 hypo("benign", "supported", ["signin_failures_30d"]),
                                 hypo("benign", "unresolved", ["user_changes_30d"])]}
        self.assertEqual(requested_checks(report), ["user_changes_30d", "risk_history_90d"])

    def test_checks_run_on_case_entities_with_their_window(self) -> None:
        result = self.follow_up(["risk_history_90d", "risk_history_90d"])
        self.assertEqual((result["checks_run"], result["queries"]), (["risk_history_90d"], 2))
        start, end = self.queries[0]["timespan"].split("/")
        self.assertEqual(normalize_utc_timestamp(end) - normalize_utc_timestamp(start), timedelta(days=90))
        self.assertTrue(all("AADUserRiskEvents" in q["query"] for q in self.queries))
        records = self.store.evidence.list_for_case(self.case.case_id)
        self.assertEqual({r.provenance.split(":")[0] for r in records}, {"follow_up"})

    def test_query_budget_skips_the_rest(self) -> None:
        with patch("app.services.follow_up.MAX_FOLLOW_UP_QUERIES", 3):
            result = self.follow_up(["risk_history_90d", "user_changes_30d", "azure_activity_from_ip"])
        self.assertEqual(result["checks_run"], ["risk_history_90d"])
        self.assertEqual(result["skipped"], [{"check": "user_changes_30d", "reason": "budget"},
                                             {"check": "azure_activity_from_ip", "reason": "budget"}])

    def test_earlier_evidence_stays_current(self) -> None:
        earlier = build_evidence_record(case_id=self.case.case_id, source_provider="p", source_type="SigninLogs",
                                        source_record_id="s", event_timestamp=None, entity_references=[],
                                        evidence_category="x", normalized_fields={}, raw_content={})
        self.store.evidence.save(earlier)
        self.follow_up(["azure_activity_from_ip"])
        ids = {r.evidence_id for r in self.store.evidence.list_for_case(self.case.case_id)}
        self.assertIn(earlier.evidence_id, ids)
        self.assertGreater(len(ids), 1)

    def test_new_templates_are_bounded(self) -> None:
        kql = build_kql("signin_failures_by_user", start="2026-11-15T00:00:00Z", end="2026-12-15T00:00:00Z",
                        upn="alice@contoso.com")
        self.assertIn('| where ResultType != "0" | summarize Failures=count()', kql)
        self.assertTrue(kql.endswith("| take 100"))
        self.assertIn('| where CallerIpAddress == "8.8.8.8"',
                      build_kql("activity_by_ip", start="2026-11-15T00:00:00Z", end="2026-12-15T00:00:00Z", ip="8.8.8.8"))


class TestLoop(WorkflowBase):
    env = {**SENTINEL_ENV, **LIVE, "VERTEX_AI_ENABLED": "true"}

    def run_with_checks(self, *checks: str) -> dict:
        return self.run_incident("Likely malicious", checks=checks)

    def test_unresolved_hypothesis_triggers_one_follow_up_round(self) -> None:
        case = self.run_with_checks("user_changes_30d")
        self.assertEqual(case["follow_up"]["rounds"], 1)
        self.assertEqual(case["follow_up"]["history"][0]["checks_run"], ["user_changes_30d"])
        self.assertIn("COLLECTING_CONTEXT", self.states(case["case_id"])[3:])
        self.assertGreaterEqual(self.gemini.investigations, 2)

    def test_follow_up_runs_at_most_once(self) -> None:
        case = self.run_with_checks("user_changes_30d", "risk_history_90d")
        self.assertEqual(case["follow_up"]["rounds"], 1)
        self.assertLessEqual(self.gemini.investigations, 3)

    def test_no_checks_no_follow_up(self) -> None:
        case = self.run_incident("Likely malicious")
        self.assertIsNone(case["follow_up"])


class TestFailedFollowUp(FollowUpBase):
    def test_failed_follow_up_is_a_gap(self) -> None:
        self.client = httpx.Client(transport=httpx.MockTransport(
            lambda req: httpx.Response(403, json={"error": {"code": "Forbidden"}}) if req.url.host == "api.loganalytics.io"
            else provider(req)))
        result = self.follow_up(["azure_activity_from_ip"])
        self.assertEqual(result["checks_run"], ["azure_activity_from_ip"])
        [gap] = self.store.evidence.list_for_case(self.case.case_id)
        self.assertEqual((gap.collection_status, gap.normalized_fields["error_category"]), ("failed", "insufficient_permissions"))
