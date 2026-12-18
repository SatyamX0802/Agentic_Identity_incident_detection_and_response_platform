# API_ENDPOINT_REGISTRY.md — AIIR Platform v6

Generated from the running application's route table (45 routes) on 2026-12-03 and cross-checked against
`frontend/src/lib/api.ts` and the test suite. All `/api/v1` routes return errors as
`{detail, request_id, correlation_id}`; provider failures use `detail: {category, message}`.

**Authentication column:** `session` = signed HttpOnly session cookie; `+ CSRF` = `X-CSRF-Token` header required;
`admin` = administrator role enforced in the backend (not only hidden in the UI).

**Test status:** test modules that call the route (path-based grep of `backend/tests`; all are automated tests with
mocked external providers). `NOT LIVE VERIFIED` applies to every route that reaches Microsoft or Google APIs.

| Method | Endpoint | Purpose | Authentication | Frontend Consumer | Expected Response | Test Status |
|---|---|---|---|---|---|---|
| GET | `/healthz` | liveness | public | Cloud Run / Docker healthcheck | `{status, service, phase}` | Tested: phase1_auth_rbac |
| GET | `/readyz` | readiness | public | Ops / deploy script | `{status, storage_mode, integrations}` | Tested: phase1_auth_rbac |
| GET | `/api/v1/integrations/health` | integration health | session | Integrations page, Overview | `IntegrationHealthResponse` (status from real calls only) | Tested: phase1_auth_rbac, v6_pipeline_e2e |
| GET | `/api/v1/audit` | list audit events | admin | Audit log page | `{items, total, durability_notice}` | Tested: phase1_auth_rbac |
| POST | `/api/v1/auth/login` | login | public | Sign-in page | `AuthSessionResponse` + HttpOnly cookie; 401/429 | Tested: phase1_auth_rbac, phase2_intake_cases, phase4_governance, phase6_security_hardening |
| GET | `/api/v1/auth/me` | get me | session | App shell (session restore) | `AuthSessionResponse`; 401 | Tested: phase1_auth_rbac |
| POST | `/api/v1/auth/logout` | logout | session + CSRF | Sidebar sign out | 204 | Tested: phase1_auth_rbac |
| GET | `/api/v1/users` | list users | admin | Users page | `{items,total}` / created `UserPublic` 201; 409 duplicate | Tested: phase1_auth_rbac, phase4_governance, phase6_security_hardening |
| POST | `/api/v1/users` | create user | admin + CSRF | Users page | `{items,total}` / created `UserPublic` 201; 409 duplicate | Tested: phase1_auth_rbac, phase4_governance, phase6_security_hardening |
| PATCH | `/api/v1/users/{user_id}` | update user | admin + CSRF | Users page (role / active toggle) | `UserPublic`; 404 | Tested: phase1_auth_rbac |
| POST | `/api/v1/incidents/sentinel-webhook` | sentinel logic app webhook | X-Webhook-Secret | Sentinel Logic App (not the UI) | 201 `IntakeResponse` (source_type=sentinel); 401 bad secret; 503 unconfigured | Tested: phase2_intake_cases, v6_pipeline_e2e |
| GET | `/api/v1/cases` | list cases | session | Incidents queue | `CaseListResponse` (filters: source_type, status, q, severity, paging) | Tested: phase2_intake_cases, phase3_evidence_ai_blast, phase4_governance, phase6_security_hardening, v6_pipeline_e2e |
| GET | `/api/v1/cases/{case_id}` | get case | session | Incident page | GET `CaseDetailPublic` / PATCH severity, priority, assignee (status → 422) | Tested: phase2_intake_cases, phase3_evidence_ai_blast, phase4_governance, phase6_security_hardening, v6_pipeline_e2e |
| PATCH | `/api/v1/cases/{case_id}` | patch case | session + CSRF | Incident page | GET `CaseDetailPublic` / PATCH severity, priority, assignee (status → 422) | Tested: phase2_intake_cases, phase3_evidence_ai_blast, phase4_governance, phase6_security_hardening, v6_pipeline_e2e |
| GET | `/api/v1/cases/{case_id}/lifecycle` | get case lifecycle | session | Incident page → Your decision | GET events + allowed actions / POST action → `CaseDetailPublic`; 409 not allowed | Tested: phase2_intake_cases, phase6_security_hardening, v6_pipeline_e2e |
| POST | `/api/v1/cases/{case_id}/lifecycle` | apply lifecycle action | session + CSRF | Incident page → Your decision | GET events + allowed actions / POST action → `CaseDetailPublic`; 409 not allowed | Tested: phase2_intake_cases, phase6_security_hardening, v6_pipeline_e2e |
| POST | `/api/v1/cases/{case_id}/notes` | post case note | session + CSRF | Incident page → Notes | 201 `CaseNotePublic` | Tested: phase2_intake_cases |
| GET | `/api/v1/dashboard` | get dashboard summary | session | Overview, sidebar counts | `DashboardSummaryResponse` | Tested: phase2_intake_cases, v6_pipeline_e2e |
| POST | `/api/v1/cases/{case_id}/collect` | collect case context | session + CSRF | Incident page → Collect evidence again | `CollectContextResponse`; 409 wrong state / in flight | Tested: phase6_security_hardening |
| GET | `/api/v1/evidence` | explore evidence | session | Evidence page, Incident page | `EvidenceListResponse` | Tested: phase3_evidence_ai_blast |
| POST | `/api/v1/cases/{case_id}/investigate` | run case investigation | session + CSRF | Incident page → Run investigation again | `InvestigationPublic` or null; 409 | Tested: phase4_governance |
| GET | `/api/v1/cases/{case_id}/report` | get case report | session | Incident page → Investigation report | validated report; 404 when none exists (never a placeholder) | Tested: v6_pipeline_e2e |
| GET | `/api/v1/cases/{case_id}/investigations` | list case investigations | session | Incident page → Investigation runs | `InvestigationListResponse` incl. error_category | Tested: phase6_security_hardening |
| GET | `/api/v1/cases/{case_id}/blast-radius` | get case blast radius | session | API only (report shows LLM blast radius) | deterministic blast radius | Tested: phase3_evidence_ai_blast |
| GET | `/api/v1/actions/catalog` | get action catalog | session | API only | 7 catalog actions | Tested: v6_endpoint_gaps |
| GET | `/api/v1/policy/config` | get policy config | session | Response actions page (kill switch, rate limit) | policy settings | Tested: phase4_governance |
| PATCH | `/api/v1/policy/config` | update policy config | admin + CSRF | Response actions page (kill switch, rate limit) | policy settings | Tested: phase4_governance |
| POST | `/api/v1/cases/{case_id}/policy/evaluate` | evaluate case policy | session + CSRF | API only | action policy decision (read-only) | Tested: phase4_governance |
| GET | `/api/v1/approvals` | list approvals | session | Approvals page, Incident page → Request approval | GET `{items,total}` enriched / POST 201 `{approval, policy}`; 409 wrong state; 403 policy denied | Tested: phase4_governance, phase6_security_hardening, v6_pipeline_e2e |
| POST | `/api/v1/approvals` | create approval request | session + CSRF | Approvals page, Incident page → Request approval | GET `{items,total}` enriched / POST 201 `{approval, policy}`; 409 wrong state; 403 policy denied | Tested: phase4_governance, phase6_security_hardening, v6_pipeline_e2e |
| POST | `/api/v1/approvals/{approval_id}/decide` | decide approval request | session + CSRF | Approvals page → Approve / Reject | `ApprovalItem`; 403 self-approval; 409 expired/decided | Tested: phase4_governance, phase6_security_hardening |
| GET | `/api/v1/actions` | list action history | session | Response actions page, Incident page | `{items,total}` | Tested: phase4_governance, phase6_security_hardening, v6_pipeline_e2e |
| POST | `/api/v1/actions/execute` | execute action endpoint | session + CSRF | Incident page → Run approved response | 201 `{execution}`; 403 real case without live mode, no approval, mismatch | Tested: phase4_governance, phase6_security_hardening, v6_pipeline_e2e |
| POST | `/api/v1/actions/{execution_id}/recover` | recover action endpoint | session + CSRF | Response actions page → Record recovery | `ActionExecution`; 400 irreversible / unacknowledged | Tested: phase4_governance, phase6_security_hardening |
| GET | `/api/v1/cases/{case_id}/report.pdf` | download case report | session | Incident page → Download PDF report | `application/pdf` attachment; 404 without a validated report; audited | Tested: v8_pdf, v8_workflow |
| POST | `/api/v1/sentinel/sync` | sentinel sync | session + CSRF | Incidents → Sync from Sentinel | `SentinelSyncResponse`; 503 not_configured; 502 `{category}`; 409 in progress | Tested: v6_pipeline_e2e |
| POST | `/api/v1/incidents/poll-sentinel` | poll sentinel incidents legacy | session + CSRF | Deprecated alias (v5 clients) | same as /sentinel/sync | Tested: v6_endpoint_gaps |
| GET | `/api/v1/sentinel/status` | sentinel status | session | API (UI reads it via integrations/health) | sync cursor, last result, last error | Tested: v6_pipeline_e2e |
| POST | `/api/v1/integrations/check` | check provider connectivity | admin + CSRF | Integrations → Run connectivity check (admin) | `{results, health}`; 403 analyst | Tested: v6_endpoint_gaps |

## v6.1 additions

- `GET /api/v1/cases?created_within=24h|7d|15d|30d` and `GET /api/v1/dashboard?window=24h|7d|15d|30d` filter by incident time (Sentinel `createdTimeUtc`, else receipt). Invalid values → 422.
- `POST /api/v1/cases/{id}/investigate` now also **starts** the investigation of a `TRIAGE_PENDING` incident (on-demand mode); from review states it re-runs it. 409 if already running.
- Case summaries include `incident_time`; the dashboard includes `not_investigated` and `window`.
- Tests: `tests/test_v6_on_demand.py`.

## Removed in v6

| Endpoint | Reason |
|---|---|
| `POST /api/v1/cases/{id}/triage` | Triage is a pipeline stage (`TRIAGING`); re-running it outside the lifecycle bypassed state tracking. Use `reinvestigate`/`recollect`. |
| `PATCH /api/v1/cases/{id}` with `status` | Lifecycle state is owned by `services/lifecycle.py`; analysts use `POST /cases/{id}/lifecycle`. The field is now rejected (422). |

## Behaviour changes

- `POST /api/v1/incidents/poll-sentinel` no longer calls Microsoft Graph `/security/incidents` (Defender XDR unified incidents with a different ID space caused duplicates); it is an alias of `/sentinel/sync` (ARM Sentinel incidents only).
- `POST /api/v1/cases/{id}/collect` and `/investigate` are analyst re-run actions and only work in review states.
- Every response execution requires an approved approval, except `revoke_signin_sessions` on the automatic lane; response is always live (v0.17).
