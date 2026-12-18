"""v15: adaptive sign-in baseline (30 days, widened to 90 when thin), day coverage, truncation and ASN."""

from __future__ import annotations

import json
import unittest

import httpx

from app.integrations.http_base import TOKEN_CACHE
from app.integrations.sentinel import build_kql
from app.services.behavior import compare_behavior
from app.services.evidence import build_evidence_record
from tests.helpers import make_config
from tests.test_v6_sentinel_adapter import SENTINEL_ENV
from tests.test_v12_graph_behaviour import ALICE, signin


def baseline(rows: list[dict], **fields) -> object:
    return build_evidence_record(
        case_id="case_x", source_provider="microsoft_sentinel", source_type="signin_baseline", source_record_id="b",
        event_timestamp="2026-12-14T00:00:00Z", entity_references=[ALICE], evidence_category="authentication",
        raw_content={}, normalized_fields={"entity": ALICE, "rows": rows, "window_days": 30, **fields})


def row(country: str, app: str, hour: int, n: int, days: list[str], asn: str = "13335") -> dict:
    return {"Country": country, "AppDisplayName": app, "Hour": hour, "ASN": asn, "SignIns": n, "Days": json.dumps(days)}


class TestQuery(unittest.TestCase):
    def test_baseline_has_asn_days_and_a_truncation_row(self) -> None:
        kql = build_kql("signin_baseline_by_user", start="2026-11-15T00:00:00Z", end="2026-12-14T00:00:00Z", upn=ALICE)
        self.assertIn("ASN=tostring(AutonomousSystemNumber)", kql)
        self.assertIn("Days=make_set(format_datetime(startofday(TimeGenerated), 'yyyy-MM-dd'), 100)", kql)
        self.assertTrue(kql.endswith("| order by SignIns desc | take 201"))

    def test_signin_rows_carry_the_asn(self) -> None:
        kql = build_kql("signin_by_user", start="2026-11-15T00:00:00Z", end="2026-12-14T00:00:00Z", upn=ALICE)
        self.assertIn("AutonomousSystemNumber", kql)


class TestCompare(unittest.TestCase):
    def test_new_asn_and_coverage(self) -> None:
        days = [f"2026-12-0{d}" for d in range(1, 7)]
        base = baseline([row("IN", "Outlook", 10, 30, days)])
        s = signin("IN", "Outlook", 10)
        s.normalized_fields["AutonomousSystemNumber"] = "9009"
        [result] = compare_behavior([base, s])
        self.assertEqual(result["status"], "compared")
        self.assertEqual(result["new_asns"], ["9009"])
        self.assertEqual((result["days_with_signins"], result["window_days"], result["coverage"]), (6, 30, 0.2))

    def test_too_few_days_is_insufficient(self) -> None:
        [result] = compare_behavior([baseline([row("IN", "Outlook", 10, 50, ["2026-12-01", "2026-12-02"])]),
                                     signin("NL", "Azure Portal", 3)])
        self.assertEqual(result["status"], "insufficient baseline")

    def test_truncated_baseline_is_said(self) -> None:
        days = [f"2026-12-0{d}" for d in range(1, 7)]
        [result] = compare_behavior([baseline([row("IN", "Outlook", 10, 30, days)], truncated=True)])
        self.assertTrue(result["truncated"])


class TestCollection(unittest.TestCase):
    def test_thin_30_day_baseline_is_widened_to_90(self) -> None:
        from app.repositories.memory import InMemoryStore
        from app.services.collector import collect_context_for_case
        from tests.test_v6_collector import _sentinel_case
        from tests.test_v8_evidence import provider
        windows: list[tuple[str, str]] = []

        def route(req: httpx.Request) -> httpx.Response:
            if req.url.host == "api.loganalytics.io":
                query = json.loads(req.read())["query"]
                if "make_set" in query:
                    windows.append((query.split("datetime(")[1].split(")")[0], query.split("datetime(")[2].split(")")[0]))
                    n = 3 if len(windows) == 1 else 40
                    return httpx.Response(200, json={"tables": [{"columns": [{"name": c} for c in (
                        "Country", "AppDisplayName", "Hour", "ASN", "SignIns", "Days")], "rows": [
                        ["IN", "Outlook", 9, "13335", n, json.dumps(["2026-10-01", "2026-11-01", "2026-12-01"])]]}]})
            return provider(req)
        TOKEN_CACHE.clear()
        store = InMemoryStore()
        case = _sentinel_case(identities=[ALICE])
        store.cases.save(case)
        records, _ = collect_context_for_case(store, case, actor="s", actor_role="system", config=make_config(**SENTINEL_ENV),
                                              http_client=httpx.Client(transport=httpx.MockTransport(route)))
        [base] = [r for r in records if r.source_type == "signin_baseline"]
        self.assertEqual(len(windows), 2)
        self.assertEqual(base.normalized_fields["window_days"], 90)
        self.assertEqual(base.normalized_fields["rows"][0]["SignIns"], 40)
        self.assertFalse(base.normalized_fields["truncated"])
