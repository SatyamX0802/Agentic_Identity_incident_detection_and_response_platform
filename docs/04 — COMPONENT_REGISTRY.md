# 04 — COMPONENT_REGISTRY.md (v0.19.0)

One responsibility per module. "New" = added in v6; "Changed" = rewritten or materially changed; "Kept" = unchanged
behaviour (style-only lint fixes possible).

## Backend — services

| Module | Status | Responsibility |
|---|---|---|
| `services/lifecycle.py` | New | Single owner of case state: 21 states, transition table, source guard, transition log, analyst actions |
| `services/pipeline.py` | New | Orchestrates triage → collection → investigation → risk → policy → disposition (background or inline) |
| `services/vertex_ai.py` | New | Only LLM caller (google-genai, ADC); error taxonomy |
| `services/investigation_package.py` | New | Pseudonymized, size-bounded evidence package + SHA-256 |
| `services/report_validator.py` | New | Deterministic grounding validation of the model report (replaces `validator.py`) |
| `services/incident_policy.py` | New | Deterministic incident risk + source-aware disposition (auto-resolve only for synthetic) |
| `services/sentinel_ingest.py` | New | Sentinel normalization (ARM + Logic App shapes) and incremental sync |
| `services/integration_health.py` | New | Honest provider status from real call outcomes; admin connectivity probes |
| `services/investigator.py` | Changed | Investigation run: Vertex call, one correction retry, report assembly, de-pseudonymization; labelled synthetic analyzer |
| `services/collector.py` | Changed | Entity/time-scoped read-only evidence; explicit gap records; evidence runs; synthetic labelling |
| `services/cases.py` | Changed | Intake through lifecycle with `source_type`; dedupe with provider-metadata refresh; metadata updates only |
| `services/approvals.py` | Changed | Fingerprint-bound approvals, invalidation on change, lifecycle transitions |
| `services/executor.py` | Changed | Approval or automatic lane; synthetic = simulated; real = write once and read back |
| `services/evidence.py` | Changed | Pseudonymization gained exact-entity seeding and unmasking |
| `services/policy.py`, `triage.py`, `blast_radius.py`, `action_catalog.py` | Changed (policy, catalog) | Per-action gate and lanes, triage, blast radius, fixed catalog |
| `services/correlation.py` | New in v8 | Signals from evidence; evidence-based confidence |
| `services/response_planner.py` | New in v8 | Planner agent, plan validation, parameters from evidence |
| `services/pdf_report.py` | New in v8 | Incident report PDF from stored case data |
| `services/validator.py` | **Removed** | Superseded by `report_validator.py`; nothing imported it after the investigator rewrite |

## Backend — integrations, models, API, core

| Module | Status | Responsibility |
|---|---|---|
| `integrations/sentinel.py` | New | ARM incidents/entities/alerts, Log Analytics, code-owned validated KQL templates |
| `integrations/http_base.py` | Changed | SSRF allow-list (+ regional MDE, loganalytics.azure.com), retry, error categories, Entra token cache |
| `integrations/ms_read.py` | Changed | Graph user profile; MDE lookup by `computerDnsName` (Sentinel adapter moved out) |
| `integrations/gcp_read.py`, `write_adapters.py` | Kept | GCP read adapter; write adapter with eight actions and read-back (rewritten in v8) |
| `models/investigation_report.py` | New | Pydantic report schema (also the Vertex `response_schema`) |
| `models/schemas.py` | Changed | Source type, lifecycle, dashboard, health, synthetic intake contracts |
| `repositories/memory.py` | Changed | Lifecycle events, evidence runs, runtime integration registry, Sentinel sync state |
| `api/cases.py` | Changed | Intake (manual, import, webhook, synthetic), cases, lifecycle actions, dashboard |
| `api/integrations.py` | Changed | `/sentinel/sync`, `/sentinel/status`, legacy poll alias, `/integrations/check` |
| `api/investigation.py` | Changed | Evidence explorer, report, investigation runs, analyst re-collect/re-investigate |
| `api/governance.py` | Changed | Enriched approvals listing; lifecycle-aware errors |
| `api/system.py` | Changed | Health/readiness; integration health from runtime registry |
| `main.py`, `config.py` | Changed | Pipeline + optional Sentinel poller wiring; spec config names and validation |

## Frontend

| Module | Status | Responsibility |
|---|---|---|
| `components/ui.tsx` | New | Badges, state labels, notices, polling loader |
| `components/WorkflowRail.tsx`, `LifecycleHistory.tsx` | New in v8 | Six-stage workflow with gate decision; timing and transition history |
| `components/ReportView.tsx` | New | 26-section report with clickable evidence references |
| `pages/CaseDetailPage.tsx` | Changed | Report, evidence, lifecycle, analyst decisions, policy checks, approval requests, execution, notes |
| `pages/CasesPage.tsx` | Changed | Queue with source/state filters; Sentinel sync; synthetic, manual and JSON intake |
| `pages/ApprovalsPage.tsx` | Changed | Waiting/history, full approval context, approve/reject with reason |
| `pages/IntegrationsPage.tsx` | Changed | Honest statuses, last success/error, sync status, admin connectivity check |
| Other pages, `App.tsx`, `Layout.tsx`, `lib/api.ts`, `types/*` | Changed | New design tokens, hash routing, typed v6 contract |

## Deployment

| File | Status | Responsibility |
|---|---|---|
| `deploy/Dockerfile` | Changed | `npm ci`, Python 3.12, non-root, proxy headers |
| `deploy/deploy.sh` | New | Cloud Shell end-to-end deploy (APIs, AR, SA/IAM, secrets check, Cloud Build, Cloud Run) |
| `.env.example`, `requirements*.txt`, `pyproject.toml` | Changed | v6 settings; `google-genai`; ruff config |
