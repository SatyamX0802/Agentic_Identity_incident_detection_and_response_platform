# 03 — IMPLEMENTATION_TRACKER.md

**Project:** Agentic Identity Incident Response (AIIR) Platform
**Release:** v0.19.0 — UEBA and contextual malware investigation; v0.18.0: Analyst-first incident page; v0.17.2: App-wide loading skeletons and status charts; v0.17.1: Re-runs re-read late Sentinel entities; v0.17.0: Live-only response, Sentinel-only incidents, verified threat-intel connectivity, dark navigation, loading skeletons
**Last updated:** 2026-12-10
**Overall status:** Implemented and automatically tested; **live provider verification outstanding** (see §3).

The v5 phase history (Phases 0–6 of the original build, 2026-12-01) is preserved in git history of this file.

## 1. Upgrade phases

| Phase | Scope | Status | Gate evidence |
|---|---|---|---|
| 0 | Codebase assessment | **Complete** | `UPGRADE_ASSESSMENT.md`; baseline 37 tests passing, build OK, 357 lint findings |
| 1 | Source separation, Sentinel ARM ingestion, adapters, config | **Complete** | `test_v6_sentinel_adapter` 21, `test_v6_collector` 7, `test_v6_config_lifecycle` 14 |
| 2 | Vertex AI service, report schema, grounding validation, failure handling | **Complete** | `test_v6_vertex_investigation` 24; real SDK auth-failure path observed |
| 3 | Central lifecycle, pipeline, source-aware disposition, synthetic auto-resolve | **Complete** | `test_v6_pipeline_e2e` 30 |
| 4 | API + frontend integration (approvals, report, lifecycle, integrations) | **Complete** | `API_ENDPOINT_REGISTRY.md`; `test_v6_endpoint_gaps` 4; `npm run build`; UI walkthrough screenshots |
| 5 | Docker, deployment, security | **Complete with exception** | Dockerfile replay passed; **docker build NOT VERIFIED** (no daemon) |
| 6 | Final validation and handover | **Complete** | 131/131 tests on Python 3.12 and 3.13; ruff clean; docs updated |

## 2. Decisions

| # | Decision | Reason |
|---|---|---|
| D-1 | Keep in-memory storage; no database | Spec §10 forbids silent storage change. Consequences documented (single instance/worker, restart loss, `--no-cpu-throttling`). |
| D-2 | Replace `status` values with the 21 lifecycle states instead of adding a second state field | One source of truth; v5 analyst statuses could not express FAILED/INCONCLUSIVE or the pipeline. |
| D-3 | Remove Graph `/security/incidents` from Sentinel polling | It returns Defender XDR unified incidents with a different ID space (duplicates) and is not workspace-scoped. Graph is still used for user profiles. |
| D-4 | Manual and imported incidents are `source_type=manual`, treated like Sentinel by policy | Unverified provenance must never be presented as Sentinel data, and must never auto-resolve. |
| D-5 | Deterministic analyzer kept only for synthetic incidents with Vertex disabled, clearly labelled | Lets the synthetic lifecycle be exercised offline without ever substituting for AI on real incidents. |
| D-6 | Every execution requires an approval (stricter than v5's "low-risk without approval") | Spec: real incidents never auto-remediated; one rule is simpler to audit. |
| D-7 | Default model `gemini-3.5-flash` | `gemini-2.5-flash` retired 2026-10-20 per Google lifecycle page. |
| D-9 | v0.9: Sentinel incidents close only when the analyst ticks it on resolve, never automatically | Closing is a provider write; real incidents are never auto-resolved. |
| D-10 | v0.9: one service principal may read and write only with `ALLOW_SHARED_EXECUTOR_IDENTITY=true` | Owner uses one service principal; the default still keeps reader and writer apart. |
| D-11 | v0.9.1: a Sentinel close is mirrored as a resolution with role `provider` | Owner wants the platform to match Sentinel; the person who closed it in Sentinel made the decision, not the platform. |
| D-12 | v0.10: one service principal for reads and writes kept, against the master prompt's separate-credential rule | Owner decision 2026-12-15; accepted risk. |
| D-13 | v0.10: baselines and drift come from Sentinel history, not stored snapshots | In-memory state decision; no database. |
| D-14 | v0.15: privilege from the tenant first; `app/rules/risk_rules.json` only as fallback | Owner asked for no hardcoded privilege lists. |
| D-15 | v0.15: `revoke_signin_sessions` needs `User.RevokeSessions.All` only | Microsoft Learn lists no higher application permission; v0.8.4–v0.14 wrongly accepted `User.ReadWrite.All` / `Directory.ReadWrite.All`. |
| D-17 | v0.16: Approvals and Response actions grouped under "Response" in navigation rather than merged into one page | Avoids a new page and duplicate headings; both pages unchanged. |
| D-16 | v0.15: security baselines, network access reports, analysed emails and PIM for Groups not read | Email and cloud-app context comes from hunting; the rest deferred to keep scope reviewable. Remediation adapters are the next release. |
| D-8 | Fonts not self-hosted | `npm install` of font packages was blocked by the Semgrep Guardian hook in the build workspace; CSS names Atkinson Hyperlegible / JetBrains Mono with system fallbacks. |

## 2b. v6.1 changes (2026-12-03, user change request)

| Change | Implementation | Verification |
|---|---|---|
| Sign-in page text and image | Original SVG flow illustration + three explanatory points | Screenshot reviewed |
| No striped backgrounds | `.hatch-synthetic` removed; demo areas use a solid amber wash with a left rule (`.demo-surface`), badge label "Demo" | `grep hatch` = 0; screenshots |
| Overview shows current incidents; no manual Sentinel sync; Add demo incidents | Overview incident list; automatic Sentinel sync (startup + every `SENTINEL_POLL_INTERVAL_SECONDS`, default 300) when configured; manual sync only as admin "Sync now" on Integrations | `test_v6_on_demand.TestDefaults`; screenshots |
| On-demand investigation | `AUTO_INVESTIGATE=false` default; `POST /cases/{id}/investigate` starts the full pipeline from `TRIAGE_PENDING` (requester recorded on the TRIAGING transition); opening the incident page starts it once; Investigate buttons | `TestOnDemandInvestigation` (6) |
| 24h / 7d / 15d / 30d filters | `created_within` on `/cases`, `window` on `/dashboard`, by Sentinel `createdTimeUtc` (else receipt time); first sync looks back 30 days | `TestTimeWindows` (3) |
| Demo low-risk auto-resolve with full lifecycle and times | Unchanged policy; UI timing summary (received / started / finished / resolved) and per-step elapsed time | API test + screenshot |
| Vertex AI enabled | `VERTEX_AI_ENABLED=true` default; `deploy/enable_vertex_ai.sh` enables the API, grants `roles/aiplatform.user`, makes a test call | Script syntax-checked; **running it in your project is NOT VERIFIED** (no GCP credentials here) |

## 2c. v8 changes (2026-12-07, secure agentic ITDR workflow)

Spec and plan: `superpowers/`. Supersedes D-6: the automatic lane may run `revoke_signin_sessions` without approval.

| Change | Verification |
|---|---|
| New evidence sources, correlated signals; queries keep the newest rows (v7 kept the oldest 25) | `test_v8_evidence` |
| Investigation and planner agents, stricter grounding, computed confidence, evidence-derived parameters | `test_v8_agents` |
| Per-action gate, automatic lane, kill switch, admin approval for critical actions | `test_v8_gate` |
| Eight live actions with read-back, workload identity federation, separate executor identity enforced | `test_v8_executor` |
| Whole workflow on a real-type incident, one wider reinvestigation, shadow mode writes nothing | `test_v8_workflow` |
| PDF report; post-incident review removed (canned text) | `test_v8_pdf` |

## 2d. v8.2 fixes (2026-12-10, from a live Sentinel run)

| Problem seen | Cause | Fix | Test |
|---|---|---|---|
| `invalid_model_output` on real incidents | Validator rejected identifiers with descriptions and ATT&CK IDs; one correction only; token-limit cut-offs looked like bad JSON | Identifier fields are reduced before checking; ATT&CK IDs not checked; two corrections; `output_truncated` category; limit 32768 | `test_v8_agents`, `TestTruncation` |
| No approvals after an investigation | Shadow mode made actions ineligible, and approvals were requested only for eligible actions | Human-lane actions always reach Approvals; in shadow mode approving records the decision and returns the case to an analyst | `test_shadow_mode_asks_for_approval_but_writes_nothing` |

## 2e. v8.3 fixes (2026-12-10)

| Problem seen | Cause | Fix | Test |
|---|---|---|---|
| Sentinel log queries NOT CONFIGURED | Queries required `WORKSPACE_ID` | GUID read from Azure when it is empty | `test_v8_3_fixes` |
| Investigations Inconclusive | No log evidence (above); no signal for failed sign-ins without a success | Log queries work; new `repeated_failed_signins` signal | `TestRepeatedFailures` |
| Gate buttons did nothing | Gate decision chips looked like buttons but were labels | Labels are plain text; a next-step bar has working buttons | Chrome walkthrough |

## 2f. v8.4 write access check (2026-12-10)

**Run connectivity check** also reports which response actions the executor app may run, read from the `roles` claim of
its Graph and Defender tokens (nothing is changed), and flags write permissions held by the read-only app.
Tested in `test_v8_4_write_access`.

## 2g. v0.15 permission-aware investigation (2026-12-15)

Plan: `docs/superpowers/plans/2026-12-15-v15-permission-aware-investigation.md`. Tests: `test_v15_capabilities`,
`test_v15_hunting`, `test_v15_privilege`, `test_v15_ownership_devices`, `test_v15_baseline`. Permission request for the
administrator: `docs/PERMISSIONS_REQUEST.md`.

## 2h. v0.16 analyst experience (2026-12-15)

- Backend additions only (backward compatible): `/dashboard` gains `incident_trend`, `incident_categories`, `identity_kinds`,
  `response_outcomes`, `verified_contained` and a `source_type` filter; case summaries gain `incident_type`, `identities`,
  `non_human_identities`; `/cases` gains `open_only`. Tests: `test_v16_dashboard`.
- Frontend: theme tokens (indigo accent in `sentinel`), `Layout` (grouped, collapsible, shadow/live mode badge, Sentinel sync),
  `DashboardPage` (KPIs, priority queue, activity, approvals and response, integration health, charts in `components/charts.tsx`),
  `CasesPage` (identity, category, severity filter), `CaseDetailPage` (sticky header, Summary / Identity, intel and exposure /
  Evidence / History tabs), `EvidenceExplorer` (search, filters, detail drawer), timeline event-type filter.
- Default administrator email `soctest@techmahindra.com` (`deploy/deploy.sh`, `.env.example`).
- Not built (no backing API or deferred): Identity Explorer, graph zoom/pan and entity-type filter, per-action required
  permission shown in approvals, investigation stage durations beyond the existing workflow rail.

## 2i. v0.17 live-only, Sentinel-only (2026-12-15)

- Owner decisions: response is always live with approvals and the kill switch kept; only `revoke_signin_sessions` runs
  without a person; incidents come only from Sentinel (sync or webhook).
- Removed: `APP_MODE`, `LIVE_REMEDIATION_ENABLED`, `DEMO_MODE`, lab allowlist, demo scenarios, manual/JSON/synthetic intake
  endpoints, synthetic evidence, the deterministic analyzer, simulated execution, automatic synthetic resolution,
  `runs_when_approved`, dashboard source counters and source filters. Protected targets now default to empty (set them
  with `PATCH /api/v1/policy/config`).
- Added: connectivity probes for GTI, AbuseIPDB and IPinfo (one lookup of `8.8.8.8`) and the executor sign-in, run at
  startup and on demand, so a configured integration shows CONNECTED only after a real call (`test_v17_connectivity`).
- UI: dark sidebar and sign-in panel, skeleton rows and a top progress bar while incidents load or Sentinel syncs,
  Overview charts (trend area, severity ring) above the priority queue, decision panel beside the investigation from 1024 px.
- Tests that used demo incidents now use live Sentinel incidents with mocked Microsoft and Gemini.

## 2j. v0.17.1 late Sentinel entities (2026-12-16)

- Analyst re-runs (Investigate, Run investigation again, Collect evidence again) first re-read the incident's entities and
  alerts from Sentinel (`refresh_from_sentinel` in `sentinel_ingest.py`). Entities are only added; the result is a
  `sentinel_refresh` timeline entry. New entities re-run triage, and a reinvestigation then collects evidence before
  Vertex AI (`INVESTIGATION_PENDING → CONTEXT_COLLECTION_PENDING`). A failed read is shown and the run continues.
- Automatic runs and the scheduled sync are unchanged: sync still refreshes only status fields of known incidents.
  Tests: `test_v18_sentinel_refresh`.

## 2k. v0.17.2 loading skeletons and status charts (2026-12-16, frontend only)

- Skeletons replace every "Loading…" text: the whole application while the session is checked (`AppSkeleton`), Overview
  and Integrations (`PageSkeleton`), the incident page, and the Approvals, Actions, Evidence, Users and Audit tables.
- While a Sentinel sync runs (Sync button, or the background sync reported by the dashboard), the incident table shows
  placeholder rows above the current incidents (`SkeletonRows`, `SentinelSyncing` context in `Layout`).
- Graphics from data the pages already load: Integrations connection-status ring, Response actions verification-outcome
  bars, and an illustration on empty states. No API or backend change.

## 2l. v0.18.0 analyst-first incident page (2026-12-17)

- Summary tab leads with verdict, Sentinel → assessed severity, classification, confidence, executive summary,
  recommended next steps, decisions needed, explanations ranked most likely first (`rankHypotheses`) and IP reputation
  (Google TI verdict and score, AbuseIPDB score and reports, IPinfo network). Details follow.
- Removed: the "Original incident" section (activity window and tactics moved to the header), "Recommended containment"
  (duplicated the Recommended actions panel), empty finding sections; the workflow rail moved to "Workflow and history".
- Evidence ratings (`lib/evidenceRisk.ts`): Critical = strong threat signal or malicious IP; High = moderate threat signal
  or suspicious IP; Medium = cited as supporting the threat; Low = cited against it; otherwise "Not assessed". Evidence
  table is coloured, sorted and filterable by rating.
- Case summaries carry `verdict` and `assessed_severity` from the latest completed investigation; the incident list and
  Overview queue show "Sentinel → Assessed".
- Prompt v13.1: hypotheses listed best supported first; benign positive (named legitimate activity) preferred over
  "false positive" unless the evidence shows the detection was wrong.

## 2m. v0.19.0 UEBA and contextual malware investigation (2026-12-17)

- Native UEBA (`ueba_behavior_by_user`, `identity_info_by_user`, `peers_by_user`; columns checked against Microsoft
  Learn): prioritised activities with ActivityInsights flags, identity profile, peers. Missing tables are gaps
  ("unavailable", reduced coverage), never "normal". Correlation adds one `native_ueba_high_priority` signal (priority >= 7).
- Adaptive baselines (`behavior.py`): human, privileged (from verified privileged permissions), service principal and
  managed identity models (`sp_signin_baseline`). Windows and minimum sample are configurable (`UEBA_BASELINE_DAYS`,
  `UEBA_MIN_SIGNINS`, `UEBA_MIN_DAYS`); baselines end where the evidence window starts. Values never seen or below 2%
  of baseline sign-ins are anomalies with observed, expected, reason, significance, evidence, data quality and
  limitations. Daily success/failure volume uses the modified z-score (median/MAD, 3.5); a flat history needs at least
  twice the busiest baseline day.
- Contextual malware (`malware.py`): runs only when the incident names a device, has tactic Execution or
  CredentialAccess, or an email threat or endpoint detection involves the identity (`malware_scope` records why).
  Hunting templates `alert_files_by_upn`, `alert_evidence_by_device`, `device_logons_by_device`,
  `email_attachments_to_user`, `processes_by_sha256`; up to 5 hashes go to GTI `GET /files/{hash}` (no upload).
  Findings: confirmed_malware_detection, suspicious_endpoint_activity, potential_identity_association,
  unconfirmed_credential_theft, insufficient_evidence. Reputation alone never establishes compromise.
- Package, prompt v13.2 rule 15 and planner rule 5 (isolate only with a confirmed detection on that device).
- UI: Summary shows behavioural anomalies and malware findings when present; workspace tabs "Endpoint and malware" and
  "Behaviour (UEBA)"; timeline covers logons, processes, attachments and UEBA; Overview indicators with drill-down.



## 3. Blockers / open items (require your environment)

| Item | What is needed |
|---|---|
| Live Sentinel, Log Analytics, Graph, Defender verification | Secrets + RBAC per `SENTINEL_INTEGRATION.md` §6, then the checklist in `TESTING_AND_DEPLOYMENT.md` §6 |
| Live Vertex AI verification and model availability in `us-central1` | Deploy, run connectivity check (`VERTEX_AI_CONFIGURATION.md` §6) |
| Docker image build | Run `docker build -f deploy/Dockerfile .` or `bash deploy/deploy.sh` (Cloud Build) |
| Live remediation | Create the executor app registration, then test each action on a lab account (`TESTING_AND_DEPLOYMENT.md` §7) |
