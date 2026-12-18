"""v8.3: log queries without WORKSPACE_ID, repeated failed sign-ins, and analyst actions on inconclusive incidents."""

from __future__ import annotations

import json
import unittest

import httpx

from app.integrations.http_base import TOKEN_CACHE
from app.integrations.sentinel import WORKSPACE_GUIDS, SentinelClient
from app.services.correlation import correlate
from tests.helpers import make_config
from tests.test_v6_sentinel_adapter import SENTINEL_ENV
from tests.test_v8_evidence import record
from tests.test_v8_workflow import WorkflowBase, no_roles

CUSTOMER_ID = "55555555-6666-7777-8888-999999999999"
NO_WORKSPACE_ID = {k: v for k, v in SENTINEL_ENV.items() if k != "WORKSPACE_ID"}


def with_workspace(req: httpx.Request) -> httpx.Response:
    if req.url.host == "management.azure.com" and req.url.path.endswith("/workspaces/ws-sec"):
        return httpx.Response(200, json={"name": "ws-sec", "properties": {"customerId": CUSTOMER_ID}})
    return no_roles(req)


class TestWorkspaceLookup(unittest.TestCase):
    def setUp(self) -> None:
        TOKEN_CACHE.clear()
        WORKSPACE_GUIDS.clear()
        self.calls: list[httpx.Request] = []

        def handler(req: httpx.Request) -> httpx.Response:
            self.calls.append(req)
            return with_workspace(req)

        self.client = SentinelClient(make_config(**NO_WORKSPACE_ID), retry_backoff_seconds=0, client=httpx.Client(transport=httpx.MockTransport(handler)))

    def test_log_queries_work_with_only_the_workspace_name(self) -> None:
        self.assertTrue(self.client.log_analytics_configured())
        for _ in range(2):
            self.client.run_query("connectivity_probe", start="2026-12-10T00:00:00Z", end="2026-12-10T01:00:00Z")
        queries = [r.url.path for r in self.calls if r.url.host == "api.loganalytics.io"]
        self.assertEqual(queries, [f"/v1/workspaces/{CUSTOMER_ID}/query"] * 2)
        self.assertEqual(sum(r.url.host == "management.azure.com" for r in self.calls), 1)

    def test_integration_status_counts_the_workspace_name(self) -> None:
        self.assertEqual(make_config(**NO_WORKSPACE_ID).integration_config_status()["log_analytics"], "CONFIGURED")


class TestRepeatedFailures(unittest.TestCase):
    def signins(self, results: list[str]) -> list:
        return [record("SigninLogs", f"2026-12-10T07:0{i}:00Z", ResultType=r, UserPrincipalName="a@b.com", IPAddress="167.103.187.115")
                for i, r in enumerate(results)]

    def test_repeated_failures_without_success_are_a_moderate_signal(self) -> None:
        signals = {s["signal"]: s for s in correlate(self.signins(["50126"] * 5))}
        self.assertEqual(signals["repeated_failed_signins"]["strength"], "moderate")
        self.assertEqual(len(signals["repeated_failed_signins"]["evidence_ids"]), 5)

    def test_a_success_after_the_failures_is_the_stronger_signal_only(self) -> None:
        names = {s["signal"] for s in correlate(self.signins(["50126"] * 5 + ["0"]))}
        self.assertEqual(names, {"failed_then_successful_signin"})

    def test_four_failures_are_not_a_signal(self) -> None:
        self.assertEqual(correlate(self.signins(["50126"] * 4)), [])


class TestInconclusiveRealIncident(WorkflowBase):
    env = {**NO_WORKSPACE_ID, "VERTEX_AI_ENABLED": "true"}
    handler = staticmethod(with_workspace)

    def setUp(self) -> None:
        WORKSPACE_GUIDS.clear()
        super().setUp()

    def test_log_queries_run_and_the_case_can_be_sent_back_for_more_evidence(self) -> None:
        case = self.run_incident("Inconclusive")
        self.assertEqual(case["status"], "INCONCLUSIVE")
        self.assertTrue(any(r.url.host == "api.loganalytics.io" for r in self.transport.calls))
        gaps = self.client.get(f"/api/v1/cases/{case['case_id']}/evidence").json()
        self.assertNotIn("NOT CONFIGURED", json.dumps(gaps))
        self.assertLessEqual({"resolve", "reinvestigate", "recollect"}, set(case["analyst_actions"]))

        res = self.client.post(f"/api/v1/cases/{case['case_id']}/lifecycle", headers=self.h(),
                               json={"action": "recollect", "reason": "Collect again after the fix"})
        self.assertEqual(res.status_code, 200, res.text)
        self.assertGreater(self.states(case["case_id"]).count("COLLECTING_CONTEXT"), 2)
