"""PDF report: complete, built from case data only, and safe with hostile text."""

from __future__ import annotations

import io

from pypdf import PdfReader

from tests.helpers import sentinel_incident
from tests.test_v6_sentinel_adapter import SENTINEL_ENV
from tests.test_v8_gate import LIVE
from tests.test_v8_workflow import WorkflowBase


class TestPdfReport(WorkflowBase):
    env = {**SENTINEL_ENV, **LIVE, "VERTEX_AI_ENABLED": "true"}

    def text(self, case_id: str) -> str:
        res = self.client.get(f"/api/v1/cases/{case_id}/report.pdf")
        self.assertEqual(res.status_code, 200, res.text[:300])
        self.assertEqual(res.headers["content-type"], "application/pdf")
        self.assertIn("attachment", res.headers["content-disposition"])
        return " ".join(" ".join(p.extract_text() for p in PdfReader(io.BytesIO(res.content)).pages).split())

    def test_contains_every_stage_of_the_case(self) -> None:
        text = self.text(self.run_incident("Likely malicious")["case_id"])
        for expected in ("Likely malicious", "Executive summary", "Why this confidence", "Correlated signals", "Timeline",
                         "Blast radius", "Response decisions", "Executed actions", "Evidence register", "Audit trail",
                         "alice@contoso.com"):
            self.assertIn(expected, text)

    def test_hostile_and_unicode_text_is_printed_literally(self) -> None:
        case_id = self.run_incident("Likely malicious")["case_id"]
        self.store.cases.get_by_id(case_id).title = "<b>Überfall</b> & <img src='file:///etc/passwd'/> Łódź"
        text = self.text(case_id)
        self.assertIn("<b>Überfall</b>", text)
        self.assertIn("Łódź", text)

    def test_long_model_text_is_complete(self) -> None:
        case_id = self.run_incident("Likely malicious")["case_id"]
        self.store.investigations.latest_for_case(case_id).report["llm"]["executive_summary"] = "word " * 3000 + "SUMMARYEND"
        self.assertIn("SUMMARYEND", self.text(case_id))

    def test_no_report_means_no_pdf(self) -> None:
        case_id = sentinel_incident(self.client, "inc-no-report")["case_id"]
        self.store.investigations.__init__(self.store.lock)
        self.assertEqual(self.client.get(f"/api/v1/cases/{case_id}/report.pdf").status_code, 404)

    def test_sign_in_is_required(self) -> None:
        case_id = self.run_incident("Likely malicious")["case_id"]
        self.client.cookies.clear()
        self.assertEqual(self.client.get(f"/api/v1/cases/{case_id}/report.pdf").status_code, 401)
