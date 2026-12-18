"""v14 stage 5: analysis stored on the investigation, PDF sections and the workspace data."""

from __future__ import annotations

import io
import json
import unittest
from pathlib import Path

from pypdf import PdfReader

from app.services.identity_analysis import summarize_threat_intel
from app.services.investigation_package import build_investigation_package
from tests.test_v6_sentinel_adapter import SENTINEL_ENV
from tests.test_v8_gate import LIVE
from tests.test_v8_workflow import WorkflowBase
from tests.test_v10_threat_intel import ti_record
from tests.test_v12_graph_behaviour import TestBlastLevels


class TestThreatIntelSummary(unittest.TestCase):
    def status(self, *records) -> str:
        return summarize_threat_intel(list(records))[0]["status"]

    def test_threat_intel_status(self) -> None:
        self.assertEqual(self.status(ti_record("gti_ip_report", verdict="VERDICT_MALICIOUS")), "malicious")
        self.assertEqual(self.status(ti_record("abuseipdb_ip_check", abuse_confidence_score=60)), "suspicious")
        self.assertEqual(self.status(ti_record("gti_ip_report", verdict="VERDICT_HARMLESS"),
                                     ti_record("abuseipdb_ip_check", abuse_confidence_score=0)), "no reputation finding")
        failed = ti_record("gti_ip_report")
        failed.collection_status = "failed"
        [entry] = summarize_threat_intel([failed, ti_record("ipinfo_ip", asn="AS15169", as_name="Google LLC", country="US")])
        self.assertEqual((entry["status"], entry["unavailable"], entry["network"]["asn"]),
                         ("unknown", ["gti_ip_report"], "AS15169"))


class TestPayload(TestBlastLevels):
    def test_model_payload_has_no_graph_or_timeline(self) -> None:
        payload = json.loads(build_investigation_package(self.case, [self.member, self.rbac], integration_status={}).corpus)
        self.assertFalse({"graph", "timeline"} & set(payload["identity_analysis"]))


class TestStoredAnalysis(WorkflowBase):
    env = {**SENTINEL_ENV, **LIVE, "VERTEX_AI_ENABLED": "true"}

    def test_report_keeps_the_analysis(self) -> None:
        case = self.run_incident("Likely malicious")
        run = self.client.get(f"/api/v1/cases/{case['case_id']}/investigations").json()["items"][0]
        analysis = run["report"]["analysis"]
        self.assertTrue({"permissions", "persistence", "non_human", "attack_paths", "behavior", "blast_levels", "graph",
                         "timeline", "threat_intel", "follow_up"} <= set(analysis))
        self.assertNotIn("USER_001", json.dumps(analysis))
        self.assertTrue(analysis["timeline"])


FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "analysis_fixture.json").read_text())


class TestPdfSections(WorkflowBase):
    env = TestStoredAnalysis.env

    def pdf_text(self, analysis: dict | None, hostile: str | None = None) -> str:
        case_id = self.run_incident("Likely malicious")["case_id"]
        run = self.app.state.store.investigations.list_for_case(case_id)[-1]
        if analysis is None:
            run.report.pop("analysis", None)
        else:
            run.report["analysis"] = analysis
        if hostile:
            run.report["llm"]["hypotheses"][0]["statement"] = hostile
        res = self.client.get(f"/api/v1/cases/{case_id}/report.pdf")
        self.assertEqual(res.status_code, 200)
        return " ".join(" ".join(p.extract_text() for p in PdfReader(io.BytesIO(res.content)).pages).split())

    def test_pdf_has_analysis_sections(self) -> None:
        text = self.pdf_text(FIXTURE)
        for heading in ("Hypotheses", "Threat intelligence", "Permissions and privileged access", "Potential attack paths",
                        "Identity and configuration changes", "Applications and service principals", "Sign-in behaviour",
                        "Impact", "Follow-up checks"):
            self.assertIn(heading, text)
        self.assertIn("not an executed attack", text)
        self.assertIn("Security Administrator (eligible, not active)", text)

    def test_old_report_pdf_still_renders(self) -> None:
        text = self.pdf_text(None)
        self.assertNotIn("Potential attack paths", text)
        self.assertIn("Hypotheses", text)

    def test_log_text_is_escaped(self) -> None:
        self.assertIn("<b>x</b>&", self.pdf_text(FIXTURE, hostile="<b>x</b>& injected"))
