# Security & Reliability Hardening Review (Phase 6)

**Project:** Agentic Identity Incident Response (AIIR) Platform  
**Review Date:** 2026-12-01

---

## 1. Security Control Verification Matrix

| Control Area | Implemented Mechanism | Verification Status |
|---|---|---|
| **Authentication & Passwords** | `hashlib.scrypt` (N=16384, r=8, p=1, 16-byte random salt, `hmac.compare_digest`); safe bootstrap admin (never resets existing admin) | **Verified** (`test_phase1_auth_rbac.py`) |
| **Sessions & Cookies** | HMAC-SHA256 signed `aiir_session`, `HttpOnly`, `SameSite=Lax`, `Secure` enforced in `production`, TTL expiry, logout & deactivation invalidation | **Verified** (`test_phase1_auth_rbac.py`) |
| **RBAC** | Backend FastAPI dependencies (`get_current_auth`, `require_admin`, `require_admin_csrf`); admin self-lockout prevention | **Verified** (`test_phase1_auth_rbac.py`) |
| **CSRF & Rate Limiting** | `X-CSRF-Token` constant-time check on all mutating routes; sliding-window login rate limiter (`429`) per IP & identifier | **Verified** (`test_phase1_auth_rbac.py`) |
| **XSS & Security Headers** | React JSX escaping (zero `dangerouslySetInnerHTML`), escaped text in the PDF report, `CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` | **Verified** (`test_phase6_security_hardening.py`) |
| **API & Payload Limits** | 1 MiB request size guard (`413`), Pydantic validation, pagination caps (`limit<=100`/`200`), safe 500 error responses without stack traces | **Verified** (`test_phase1_auth_rbac.py`, `test_phase6_security_hardening.py`) |
| **Prompt Injection & AI Boundary** | `<UNTRUSTED_TELEMETRY_DATA>` framing, per-case PII pseudonymization, fixed internal read-only `EvidenceToolkit` (`MAX_TOOL_CALLS=6`), zero write credentials, Deterministic Validator (`MAX_RETRIES=1`, rejects fabricated/cross-case IDs & shell commands) | **Verified** (`test_phase3_evidence_ai_blast.py`) |
| **Policy & Approval Integrity** | Fail-closed Policy Engine, deterministic protected targets, Lab Allowlist, hourly/per-target circuit breaker, SHA-256 `action_fingerprint`, non-self-approval, expiry, live pre-execution revalidation, idempotency | **Verified** (`test_phase4_governance_pir.py`) |
| **SSRF & Provider Isolation** | Strict HTTPS host allowlist (`ALLOWED_PROVIDER_HOSTS`), separate App 1 (read) vs App 2 (write `EXECUTOR_*`), code-owned KQL only, live writes off by default, unverified eradication gated | **Verified** (`test_phase5_integrations.py`) |
| **Secrets & Container** | Zero secrets in repo/images/logs/frontend; `.gitignore` & `.dockerignore` block `.env`/keys; non-root UID 10001 container user; Secret Manager runtime bindings | **Verified** (secret scan 0 hits; Docker build not executed in offline sandbox) |

## 2. Reliability & Operational Review
- **Probes:** Separate `/healthz` (liveness) and `/readyz` (readiness with non-secret integration config status).
- **Concurrency:** Shared `threading.RLock` across all in-memory stores; concurrent investigation lock per case; idempotency keys on intake & action execution.
- **Degraded Modes:** AI unavailable -> `ai_unavailable_analyst_package` (no invented verdict, no action); Provider unconfigured -> `503 NOT CONFIGURED` / `collection_status="missing"`; Circuit breaker tripped -> fail-closed alert-only mode.
- **Explicit Prototype Limitations:** Ephemeral in-memory state (lost on Cloud Run restart/redeploy), non-durable audit log, single-instance cap (`max-instances=1`), offline sandbox prevents running `npm run build`, `docker build`, and live tenant/GCP API calls.


---

## V6 addendum (2026-12-03)

| Control | Mechanism | Verification |
|---|---|---|
| Real incidents never auto-resolved | Disposition policy + lifecycle guard rejecting system → `RESOLVED` for non-synthetic | Unit + API tests |
| No simulated success for real incidents | Executor refuses simulation and non-live execution for `sentinel`/`manual` | `TestRealCaseNeverSimulated` |
| Approval binding | Fingerprint over (case, action, target, parameters, risk, policy version); same-action changes invalidate | API tests |
| Prompt injection | `<UNTRUSTED_TELEMETRY_DATA>` framing, delimiter neutralisation inside data, system rule, output validated as data | Unit tests |
| Fabrication | Evidence IDs, entity values and timeline timestamps must exist in the package | `TestValidator` |
| PII minimisation to the LLM | Exact-entity seeded pseudonymization; mapping kept in memory | Unit tests |
| KQL injection | Code-owned templates only; UPN/IP/timestamp validation before interpolation | `TestKqlSafety` |
| Path injection | Sentinel incident names (`^[A-Za-z0-9-]{1,128}$`), UPN and host-name validation, URL quoting | Unit tests |
| SSRF | Host allow-list extended only with documented Microsoft hosts; Defender base URL validated at startup | Config + phase 5 tests |
| Secrets | No secrets in image, logs, frontend or LLM prompts; Secret Manager mounts; deploy script never reads values | Review |
| Honest status | Integrations show CONNECTED only after a successful real call | API test |
| Residual risks | In-memory state; webhook uses a shared secret (no HMAC signature); Defender/GCP evidence live-unverified; no ESLint | Documented |

## v8 additions

| Control | Implementation | Test |
|---|---|---|
| Read and write identities are separate | Live mode refuses to start if `EXECUTOR_CLIENT_ID` equals a read-only client ID | `TestConfigSeparation` |
| Request cannot name one target and change another | Parameters must match the evidence for the target | `test_parameters_that_do_not_match_the_target_are_denied` |
| Kill switch | Admin toggle, re-checked immediately before every action | `test_kill_switch_stops_automatic_and_approved_actions` |
| No stored Microsoft secrets (optional) | `workload-identity-federation` as the client secret | `TestWorkloadIdentityFederation` |
| Rotated secrets never reach logs, cases or reports | Stored only in Secret Manager | `test_rotation_receipt_never_contains_the_secret` |

Known limits: the audit trail is in process memory; eligible (not active) PIM roles are not detected, so list such accounts as
protected targets; managed identities have no secret to rotate and need a manual role removal.
