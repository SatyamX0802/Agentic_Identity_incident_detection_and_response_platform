# UPGRADE_ASSESSMENT.md — AIIR Platform v5 → v6 (Master Upgrade Prompt V3)

Assessment date: 2026-12-03. Input: `aiir-platform-v5.zip` (87 files, ~12.6k lines).
Method: every backend module, API router, integration adapter, frontend page and test file was read; the
existing test suite and frontend build were executed before any change.

## 1. Baseline (before any modification)

| Check | Command | Actual result |
|---|---|---|
| Backend tests | `pytest -q` (Python 3.13 venv) | **37 passed**, 29 deprecation warnings |
| Backend lint | `ruff check app` | **357 findings** (98 × B008 FastAPI `Depends` false positives, 207 × E501 line length, rest auto-fixable style) |
| Frontend build | `npm install && npm run build` | **Success** (tsc + vite, 201 kB JS) |
| Docker build | not run in baseline (no Docker daemon in the assessment sandbox) | NOT VERIFIED |

## 2. Architecture as found

- FastAPI app factory (`app/main.py`), signed-cookie sessions + CSRF, local admin/analyst RBAC, scrypt hashes.
- `InMemoryStore` (thread-safe `RLock`, no database) with repositories for users, sessions, audit, cases,
  evidence, investigations, approvals, executions. Cloud Run `max-instances=1`, `--workers 1`.
- Case "status" is a 9-value analyst status (`new … closed`) mutated directly from many services and from a
  hardcoded frontend transition map.
- Ingestion: manual form, JSON import, Sentinel Logic App webhook, "poll Sentinel" (Graph security incidents
  **and** Sentinel ARM incidents), 10 synthetic demo scenarios.
- Evidence: `collector.py` (demo synthetic evidence vs. live read adapters), `evidence.py` (normalization,
  per-case pseudonymization).
- AI: `investigator.py` with `VertexAIProposalBackend` (raw REST `generateContent` via HTTPX + google-auth) and
  `DemoDeterministicAnalyzer`; `validator.py` checks evidence IDs and a fixed 11-key JSON object.
- Governance: deterministic action policy (`policy.py`), fingerprint-bound approvals, simulated executor,
  guided recovery, PIR export.

## 3. Component assessment

| Component | Existing Implementation | Problem | Required Change | Verification |
|---|---|---|---|---|
| Incident source model | `source` = provider name; `is_demo` flag. Demo scenarios use `source="microsoft_sentinel"` and Sentinel-looking IDs (`SENT-DEMO-1001`) | **Synthetic incidents are labelled as Sentinel**; dashboard `sentinel_cases` counts demo cases; manual/JSON-import cases can claim `microsoft_sentinel` without coming from Sentinel | Add explicit `source_type ∈ {sentinel, synthetic, manual}`; only provider-pulled or authenticated-webhook incidents are `sentinel`; synthetic incidents get `source="synthetic"` and `SYN-` IDs | Unit tests on ingestion paths; dashboard counts by `source_type` |
| Sentinel polling | `POST /incidents/poll-sentinel` merges Graph `/security/incidents` + ARM `Microsoft.SecurityInsights/incidents` | Graph returns **Defender XDR unified incidents** with a different ID space → the same incident can be ingested twice; Graph incidents are not workspace-scoped; no entity retrieval (ARM incident body has no entities) so identities/IPs/hosts are empty; no incremental cursor; errors are collapsed into one string; `api-version` hardcoded | Sentinel ingestion uses the workspace ARM API only; per-incident `POST …/entities` and `…/alerts`; dedupe on ARM incident `name` (GUID); incremental `lastModifiedTimeUtc` cursor with fallback; categorised errors (auth / permission / not found / rate limit / unavailable / partial); sync status persisted for the UI | Mocked-transport tests for pagination, dedupe, entity mapping, each error category. **Live tenant: NOT VERIFIED** (no credentials in sandbox) |
| Sentinel evidence KQL | Two templates: `SigninLogs … take 50`, `GCPAuditLogs … take 50` | Queries are **not scoped to the incident's entities or time window** — they return arbitrary tenant rows that are then fed to the LLM as "evidence" for this incident | Entity- and time-scoped code-owned templates (sign-ins by UPN, by IP, AuditLogs by UPN); strict literal validation before interpolation; one evidence record per returned row (capped) | Tests assert generated KQL contains only validated literals; injection attempts rejected |
| Defender XDR adapter | `GET /api/machines/{device_name}` | MDE expects the **machine ID**, not the host name → always 404 for names from incidents | Look up via `GET /api/machines?$filter=computerDnsName eq '<fqdn>'` (documented filter) with validated host names; region base URL configurable but allow-listed | Mocked tests; live NOT VERIFIED |
| Vertex AI investigation | REST call built by hand; JSON parsed from free text; only for non-demo cases | Works only if the hand-built request is right; no schema enforcement at the model; errors collapsed into one `ai_unavailable` string; output is a 11-field summary, **not the 26-section report** the spec requires; no model/token metadata; unconfigured AI silently returns "ai_unavailable" status that the UI shows like a result | Central `VertexAIService` on the official `google-genai` SDK (`Client(vertexai=True, project, location)`, `response_schema`), error taxonomy (disabled, auth, permission, quota/rate limit, timeout, unavailable, safety block, empty, invalid output), Pydantic `InvestigationReport` schema covering all 26 sections, evidence-ID / entity / timestamp grounding validation, one controlled correction retry | Unit tests with a fake SDK client for every error category, schema and grounding validation. **Live Vertex call: NOT VERIFIED** in sandbox (no ADC); verification steps documented |
| Demo deterministic analyzer | Rule-based verdicts for demo cases | Acceptable only if clearly labelled; it was the *only* path that ever produced verdicts in practice | Kept for **synthetic incidents only when `VERTEX_AI_ENABLED=false`**, labelled `deterministic_synthetic_analyzer`; never used for Sentinel/manual incidents | Test that a Sentinel case with Vertex disabled ends `FAILED / vertex_ai_disabled` |
| Lifecycle | 9 analyst statuses; transitions spread across `cases.py`, `collector.py`, `approvals.py`, `executor.py`, frontend `NEXT_STATUSES` | No central state machine, no previous/new state record, no reason/evidence reference per transition; frontend allows transitions the backend logic does not model; no `FAILED`/`INCONCLUSIVE` | `LifecycleService` with the 20 spec states, transition table, append-only `lifecycle_events` (prev, new, timestamp, actor, reason, reference, error); all services transition through it; frontend asks the backend which analyst transitions are allowed | Transition-table tests; integration test asserts the exact event sequence |
| Pipeline orchestration | Analyst must click "Collect" then "Investigate"; triage runs inside intake | Real Sentinel incidents are never investigated unless someone clicks; no automatic lifecycle | `IncidentPipeline` runs triage → collection → Vertex investigation → validation → risk → policy → disposition; background worker in production, inline in tests | End-to-end tests (Sentinel and synthetic) |
| Incident disposition policy | Only an *action* policy exists | No source-aware rule; no auto-resolution; nothing prevents a future change from closing a Sentinel incident | Deterministic `incident_policy.evaluate_disposition`: only `synthetic` + deterministic risk `Low` + validated `Likely benign` + no gaps/conflicts + contradicting evidence cited + no containment recommendation → `RESOLVED`; everything else → analyst review; unknown source fails closed | Policy matrix tests incl. "Sentinel Low never resolves" |
| Approvals | Fingerprint-bound, self-approval blocked, TTL | **No UI path creates an approval** (no frontend consumer for `POST /approvals`), so the queue is always empty; invalidation only for same action id | "Request approval" from each validated recommendation on the case page; approvals list shows evidence, parameters, expiry, history; invalidation on any changed `(action, target, parameters)` for the case | API + frontend build; test 13–15 scenarios |
| Executor | Simulated execution; client chooses `simulate_outcome` | In `lab` mode a **real** (non-demo) case could be "executed" with a simulated `verified` result → fake success | Simulation only for synthetic cases (labelled `simulated`); real cases only via the isolated write adapter in `live` mode with `LIVE_REMEDIATION_ENABLED=true`, result `submitted` + `NOT VERIFIED` unless the provider state is re-read | Tests: real case never gets simulated success |
| Integration health | `/integrations/health` shows CONFIGURED from env presence; `/integrations/check` only probes Graph | Sentinel/Defender/GCP shown as CONFIGURED without any call; Vertex AI not shown at all; no last-success time | Runtime health registry updated by every real call; admin check probes Graph, Sentinel ARM, Log Analytics, Defender, GCP ADC, Vertex AI | Tests that env presence alone never yields CONNECTED |
| Frontend | 10 pages; case page shows a short AI summary | No report view, no lifecycle timeline, no approval request, no source badge, dashboard lacks required counts, statuses hardcoded | Rebuilt case detail (report sections, evidence refs, lifecycle timeline, approvals, analyst decisions), dashboard counts, queue columns, integrations page with live checks | `npm run build` (tsc strict) |
| Storage | In-memory, `max-instances=1` | Restart loses state; background work needs CPU outside requests | Keep (no silent DB introduction). Document data loss, add `--no-cpu-throttling`, keep max-instances 1 | Documented in `02 — ARCHITECTURE.md` |
| Config | `GCP_PROJECT_NAME`, `VERTEX_AI_LOCATION`, `VERTEX_AI_MODEL` | Spec names `GOOGLE_CLOUD_PROJECT`, `GOOGLE_CLOUD_LOCATION`, `VERTEX_AI_ENABLED` | Accept spec names (legacy names still read as fallback); add `VERTEX_AI_ENABLED`, `SENTINEL_API_VERSION`, `DEFENDER_API_BASE_URL`, `AUTO_INVESTIGATE`, `SENTINEL_POLL_INTERVAL_SECONDS` | `test_config.py` |
| Dependencies | `requests`, `google-auth`, HTTPX | No Vertex SDK | Add `google-genai` (verified 3.7.0 API surface) | Import check in tests |
| Docker | Multi-stage, non-root, healthcheck, `npm install` | Fine structurally; `npm install` not reproducible; `.dockerignore` excludes tests | Use `npm ci` with lockfile; keep non-root; no keys in image | `docker build` if a daemon is available, otherwise NOT VERIFIED |
| Lint | 357 findings | B008 is a FastAPI idiom | Configure ruff to ignore B008/E501, fix the rest | `ruff check` clean |
| Docs | Governance 01–05 describe Phase 0 only in parts (README "Current Phase: Phase 0") | Out of date with code | Update all governance docs + create the five new docs | Manual review against code |

## 4. Answers to the ten inspection questions

1. **Works:** auth/session/CSRF/RBAC, in-memory repositories, deterministic triage, evidence normalization and
   pseudonymization, approval fingerprinting, PIR export, demo scenario ingestion, frontend build.
2. **Partially implemented:** Sentinel polling, live evidence collection, Vertex AI call, integration health,
   approval workflow (backend only), executor (simulation only).
3. **Incorrectly implemented:** Defender machine lookup by name; unscoped KQL evidence; Graph+ARM double ingest;
   synthetic incidents labelled Sentinel; simulated success possible for real cases.
4. **Missing:** detailed 26-section report, central lifecycle, automatic pipeline, source-aware disposition
   policy, synthetic auto-resolution, approval creation UI, Vertex status, sync status.
5. **Duplicated:** Entra token acquisition is shared (fine); entity regexes exist in both `triage.py` and
   `evidence.py` (kept, documented).
6. **Disconnected from frontend:** `POST /approvals`, `POST /actions/execute`, `POST /cases/{id}/policy/evaluate`,
   `POST /integrations/check`, `GET /cases/{id}/blast-radius`, `POST /cases/{id}/triage`, `GET /cases/{id}/pir`.
7. **Non-functional endpoints:** none return fake success, but `/incidents/poll-sentinel` can create duplicate and
   entity-less cases.
8. **Mock/hardcoded data:** demo scenario evidence (legitimately synthetic but mislabelled), demo analyzer verdicts,
   policy default protected targets/allowlist (demo identities).
9. **Is Vertex AI genuinely used?** The code path exists and would call Vertex for non-demo cases, but it was only
   reachable after two manual clicks, produced a minimal summary, and has never been verified live.
10. **Are Sentinel incidents genuinely retrieved and processed?** Retrieved: yes (if credentials exist). Processed:
    only titles/severity — no entities, so downstream evidence collection and investigation had nothing to work with.
