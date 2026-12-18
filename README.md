# AIIR — Agentic Identity Incident Response Platform (v0.19.0)

AI-assisted investigation of identity incidents from **Microsoft Sentinel**, using **Google Vertex AI (Gemini)**,
with a deterministic, auditable lifecycle and human decisions for every real incident.

- Sentinel incidents are pulled automatically (every 5 minutes) and shown on the Overview with 24 h / 7 d / 15 d / 30 d
  views. Investigation runs on demand — when an analyst opens an incident or presses Investigate.
- Real Sentinel incidents are pulled from your workspace (ARM incidents API) or pushed by a Logic App, enriched with
  read-only, entity-scoped evidence (Sentinel SigninLogs/AuditLogs, Entra ID, Defender for Endpoint, GCP), and
  investigated by Vertex AI, which writes a validated report. **An analyst closes every real incident.**
- Synthetic test incidents run the same lifecycle, are visibly labelled, and resolve automatically only when a
  deterministic low-risk policy passes — changing application state only, never calling a provider.
- Six-stage workflow: threat, telemetry, read-only AI agents, policy gate, controlled executor, verify and close.
- The gate sends each proposed action to one lane: denied, automatic or human approval. On real incidents only session
  revocation can be automatic, and nothing is written until live remediation is enabled.
- Every case with a validated report can be downloaded as a PDF.

> **State is in process memory** (no database): one Cloud Run instance, one worker; restarts lose cases and audit.
> Live remediation is disabled by default. This is not a production-ready claim — see `docs/05 — QUALITY_GATES.md`.

## Quick start (local)

```bash
cd backend && python3.12 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt && pytest -q
cp ../.env.example ../.env                                  # fill APP_SESSION_SECRET and the admin hash (single-quoted)
uvicorn app.main:create_app --factory --reload --port 8080
cd ../frontend && npm ci && npm run dev                     # http://localhost:5173
```
Sign in with the bootstrap admin (default `soctest@techmahindra.com`). Incidents come only from Microsoft Sentinel and
investigations need Vertex AI, so configure both (docs below). Response is always live: approved actions change Microsoft.

## Deploy (Google Cloud Run, project `poc-y-in2505067`, `us-central1`)

Create secrets (docs/TESTING_AND_DEPLOYMENT.md §4), then **RUN IN GOOGLE CLOUD SHELL**: `bash deploy/deploy.sh` and
`bash deploy/enable_vertex_ai.sh` (enables Vertex AI and proves the model answers).

## Documentation

| Document | Contents |
|---|---|
| `docs/UPGRADE_ASSESSMENT.md` | What v5 did, what was wrong, what changed |
| `docs/01 — PROJECT_MASTER.md` | Scope, mandatory rules, stack, configuration |
| `docs/02 — ARCHITECTURE.md` | v8 workflow, lifecycle and component boundaries |
| `docs/03 — IMPLEMENTATION_TRACKER.md` | Phases, decisions, open items |
| `docs/04 — COMPONENT_REGISTRY.md` | Every module and its responsibility |
| `docs/05 — QUALITY_GATES.md` | Gates with actual results |
| `docs/API_ENDPOINT_REGISTRY.md` | All routes, auth, UI consumer, tests |
| `docs/VERTEX_AI_CONFIGURATION.md` | SDK, model, IAM, failure categories, live checks |
| `docs/SENTINEL_INTEGRATION.md` | APIs, permissions, dedupe, evidence, errors |
| `docs/TESTING_AND_DEPLOYMENT.md` | Test results, local run, secrets, deploy, rollback, live checklist |
| `docs/SECURITY_AND_RELIABILITY_REVIEW.md` | Security controls |

## Layout

```
backend/app/   api/ (routers) · services/ (lifecycle, pipeline, investigator, vertex_ai, policies, collector…)
               integrations/ (sentinel, ms_read, gcp_read, write_adapters, http_base) · models/ · repositories/
backend/tests/ pytest suites (v8 = the workflow)
frontend/src/  pages/ · components/ (WorkflowRail, ReportView, ui) · lib/api.ts · types/
deploy/        Dockerfile · deploy.sh
```
