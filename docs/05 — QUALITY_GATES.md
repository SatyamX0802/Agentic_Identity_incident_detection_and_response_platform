# 05 — QUALITY_GATES.md (v0.16.0, recorded 2026-12-15)

| Gate | Requirement | Actual result | Status |
|---|---|---|---|
| G1 Backend tests | All pass | 377 passed on Python 3.12 and 3.13 | **Pass** |
| G2 Lint | `ruff check .` clean | clean (B008/E501 ignored by config, documented) | **Pass** |
| G3 Frontend types/build | `tsc --noEmit` + `vite build` | pass; 289 kB JS / 26 kB CSS | **Pass** |
| G4 Frontend lint | configured linter | none configured | **N/A — not configured** |
| G5 No fake success | No placeholder success in production paths | Failed Vertex → `FAILED` + no report; Sentinel errors surfaced by category; integrations never CONNECTED from config; simulated execution impossible for real cases | **Pass** (tests + manual run) |
| G6 Source separation | Synthetic never counted/labelled as Sentinel | Dashboard/queue/API tests | **Pass** |
| G7 Real incidents never auto-resolved; only session revocation can be automatic | Policy + lifecycle guard | `test_system_can_never_resolve_a_sentinel_incident`, `test_low_risk_benign_sentinel_incident_stays_in_analyst_review`, `TestRealCaseNeverSimulated`, `test_v8_gate`, `test_v8_workflow` | **Pass** |
| G8 Synthetic auto-resolve without provider writes | zero HTTP calls, write adapter untouched | `TestSyntheticLifecycle` | **Pass** |
| G9 Report grounding | invented/cross-case IDs, fabricated entities/timestamps rejected | `TestValidator` | **Pass** |
| G10 Approval binding | expired/modified/self approvals rejected | `TestApprovalWorkflow` | **Pass** |
| G11 Every endpoint tested | 45 routes | every route called by ≥1 test (`API_ENDPOINT_REGISTRY.md`) | **Pass** |
| G12 Docker build | image builds | Docker daemon unavailable; stage-by-stage replay passed | **NOT VERIFIED** |
| G13 Live Sentinel | real incident synced | no tenant access | **NOT VERIFIED** |
| G14 Live Vertex AI | real report generated | no ADC in sandbox; real SDK reached auth boundary and failed correctly | **NOT VERIFIED** |
| G16 Live response actions | each action verified on a lab account | providers mocked | **NOT VERIFIED** |
| G17 Live v0.15 reads | hunting, PIM, deny assignments, ownership, device exposure on the tenant | providers mocked; endpoints checked against Microsoft Learn | **NOT VERIFIED** |
| G15 Production readiness | — | In-memory state, single instance, live remediation unverified | **Not claimed** |

Live column (fill in after deployment): G12 ____ · G13 ____ · G14 ____ · G16 ____
