# Secure Agentic ITDR Implementation Plan

**Goal:** implement `../specs/2026-12-07-secure-agentic-itdr-design.md`. **Execution:** inline, test-first.

| # | Deliverable | Files | Tests |
|---|---|---|---|
| 1 | Evidence and correlation | `integrations/sentinel.py`, `integrations/ms_read.py`, `services/collector.py`, `services/correlation.py` | `test_v8_evidence.py` |
| 2 | Agents and confidence | `services/investigator.py`, `services/response_planner.py`, `services/report_validator.py` | `test_v8_agents.py` |
| 3 | Gate | `services/policy.py`, `services/incident_policy.py`, `services/pipeline.py` | `test_v8_gate.py` |
| 4 | Executor and verification | `integrations/write_adapters.py`, `services/executor.py` | `test_v8_executor.py` |
| 5 | PDF | `services/pdf_report.py`, `GET /cases/{id}/report.pdf` | `test_v8_pdf.py` |
| 6 | UI | `WorkflowRail`, gate panel, kill switch, PDF download | `tsc`, browser walkthrough |

**Review focus:** guest users (session revocation does not apply); a write that times out must not be retried or called
failed; a managed identity has no secret to rotate; an expired approval must not strand a case; hostile markup in an
incident title must not break the PDF.
