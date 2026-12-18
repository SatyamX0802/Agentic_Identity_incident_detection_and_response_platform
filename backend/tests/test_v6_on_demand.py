"""V6.1: on-demand investigation, Vertex AI on by default, automatic Sentinel sync, time-window filters."""

from __future__ import annotations

import unittest
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from app.config import AppConfig
from app.main import create_app, sentinel_autosync_enabled
from app.repositories.memory import InMemoryStore
from tests.helpers import login, make_config
from tests.test_v6_sentinel_adapter import ARM_INCIDENT, SENTINEL_ENV

WEBHOOK = {"X-Webhook-Secret": "sentinel-webhook-secret-token-value"}


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class TestDefaults(unittest.TestCase):
    def test_vertex_on_and_investigation_on_demand_by_default(self) -> None:
        cfg = AppConfig.from_env({})
        self.assertTrue(cfg.vertex_ai_enabled)
        self.assertFalse(cfg.auto_investigate)
        self.assertEqual(cfg.sentinel_poll_interval_seconds, 300)
        self.assertEqual(cfg.sentinel_initial_lookback_hours, 720)

    def test_autosync_only_when_sentinel_configured_and_interval_set(self) -> None:
        self.assertFalse(sentinel_autosync_enabled(make_config()))
        self.assertTrue(sentinel_autosync_enabled(make_config(**SENTINEL_ENV)))
        self.assertFalse(sentinel_autosync_enabled(make_config(SENTINEL_POLL_INTERVAL_SECONDS="0", **SENTINEL_ENV)))


class OnDemandBase(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InMemoryStore()
        self.app = create_app(config=make_config(AUTO_INVESTIGATE="false"), store=self.store)
        self.client = TestClient(self.app)
        self.h = {"X-CSRF-Token": login(self.client)}

    def case(self, cid: str) -> dict:
        return self.client.get(f"/api/v1/cases/{cid}").json()


class TestOnDemandInvestigation(OnDemandBase):
    def test_sentinel_webhook_incident_is_not_investigated_until_requested(self) -> None:
        cid = self.client.post("/api/v1/incidents/sentinel-webhook", headers=WEBHOOK, json={"object": ARM_INCIDENT}).json()["case"]["case_id"]
        self.assertEqual(self.case(cid)["status"], "TRIAGE_PENDING")
        self.client.post(f"/api/v1/cases/{cid}/investigate", headers=self.h)
        self.assertEqual(self.case(cid)["status"], "FAILED")  # Vertex disabled in tests → visible failure

    def test_sentinel_webhook_incident_waits_with_investigate_offered(self) -> None:
        cid = self.client.post("/api/v1/incidents/sentinel-webhook", headers=WEBHOOK, json={"object": ARM_INCIDENT}).json()["case"]["case_id"]
        detail = self.case(cid)
        self.assertEqual(detail["investigation_status"], "not_started")
        self.assertIn("investigate", detail["analyst_actions"])
        self.assertEqual(self.client.get(f"/api/v1/cases/{cid}/investigations").json()["total"], 0)

    def test_requested_investigation_is_attributed_and_can_be_rerun(self) -> None:
        cid = self.client.post("/api/v1/incidents/sentinel-webhook", headers=WEBHOOK, json={"object": ARM_INCIDENT}).json()["case"]["case_id"]
        self.client.post(f"/api/v1/cases/{cid}/investigate", headers=self.h)
        start = next(e for e in self.case(cid)["lifecycle_events"] if e["new_state"] == "TRIAGING")
        self.assertEqual(start["actor"], "admin")
        self.assertIn("requested", start["reason"].lower())
        self.assertEqual(self.client.post(f"/api/v1/cases/{cid}/investigate", headers=self.h).status_code, 200)
        self.assertEqual(self.client.get(f"/api/v1/cases/{cid}/investigations").json()["total"], 2)

    def test_dashboard_counts_not_yet_investigated(self) -> None:
        for name in ("n-1", "n-2"):
            self.client.post("/api/v1/incidents/sentinel-webhook", headers=WEBHOOK, json={"object": {**ARM_INCIDENT, "name": name}})
        self.assertEqual(self.client.get("/api/v1/dashboard").json()["not_investigated"], 2)


class TestTimeWindows(OnDemandBase):
    def _sentinel(self, name: str, days_ago: float) -> str:
        created = datetime.now(UTC) - timedelta(days=days_ago)
        obj = {**ARM_INCIDENT, "name": name, "properties": {**ARM_INCIDENT["properties"], "createdTimeUtc": _iso(created)}}
        return self.client.post("/api/v1/incidents/sentinel-webhook", headers=WEBHOOK, json={"object": obj}).json()["case"]["case_id"]

    def test_cases_filter_by_incident_creation_window(self) -> None:
        recent = self._sentinel("recent-1", 0.5)
        week = self._sentinel("week-1", 5)
        month = self._sentinel("month-1", 20)
        self._sentinel("old-1", 45)

        def ids(window: str) -> set[str]:
            return {c["case_id"] for c in self.client.get(f"/api/v1/cases?created_within={window}&limit=100").json()["items"]}

        self.assertEqual(ids("24h"), {recent})
        self.assertEqual(ids("7d"), {recent, week})
        self.assertEqual(ids("15d"), {recent, week})
        self.assertEqual(ids("30d"), {recent, week, month})

    def test_dashboard_window_applies_to_sentinel_counts(self) -> None:
        self._sentinel("recent-2", 0.2)
        self._sentinel("old-2", 10)
        self.assertEqual(self.client.get("/api/v1/dashboard?window=24h").json()["total_cases"], 1)
        self.assertEqual(self.client.get("/api/v1/dashboard?window=15d").json()["total_cases"], 2)
        self.assertEqual(self.client.get("/api/v1/dashboard?window=15d").json()["window"], "15d")

    def test_invalid_window_rejected(self) -> None:
        self.assertEqual(self.client.get("/api/v1/cases?created_within=3y").status_code, 422)
        self.assertEqual(self.client.get("/api/v1/dashboard?window=1y").status_code, 422)
