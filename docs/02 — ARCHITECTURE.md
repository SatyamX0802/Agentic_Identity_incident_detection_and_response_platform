# 02 — ARCHITECTURE.md

**Project:** Agentic Identity Incident Response (AIIR) Platform  
**Status:** Phase 0 Architecture Specification  
**Last Updated:** 2026-12-01

---

## 00. V8 workflow (supersedes the response path and confidence rules below)

| Stage | What happens | Control |
|---|---|---|
| 1 Threat | Rule-based triage classifies the incident and extracts entities | No AI call |
| 2 Telemetry | SigninLogs, AuditLogs, AADUserRiskEvents, AzureActivity, service principal and managed identity sign-ins, Entra profile, roles and app grants, Defender machine and alerts, GCP audit; deduplicated, then correlated into signals by code | Read-only identity; failures become explicit gaps |
| 3 Agents | Investigation agent writes the report; response planner proposes up to three catalog actions | No write access; every identifier is checked against the evidence package; one correction retry each |
| 4 Gate | Deny, reinvestigate once with a wider window, auto-execute, or human approval | Incident risk and action risk are separate; parameters must match the evidence |
| 5 Executor | Fingerprint, idempotency key, rate limits and kill switch are checked immediately before the write | Separate executor identity; each write is sent once |
| 6 Verify | Provider state is read back, the Sentinel incident gets a comment, an analyst closes the case | Unconfirmed results are `submitted` or `unknown`, never `verified` |

**Automatic lane.** Every condition must hold: pre-approved low-impact action, verified source, unprotected target, directory
roles known, verdict *Likely malicious*, evidence confidence of at least 75, and the action was proposed by this investigation.

**Evidence confidence** (0-100, not a probability): coverage 40, corroboration 30, agreement 30. High is 75 or more, medium 50
or more. *Inconclusive* is always low. The model does not rate itself.

**Approvals.** The system requests approval for human-lane actions, so one person (not the requester) can approve. Critical
actions and protected targets need an administrator.

**Not used, by owner decision:** Cloud Workflows and a durable store. State and the audit trail are in process memory.

---

## 0. V6 Architecture (supersedes §3 data flow and §4 state machines)

```
 Sentinel ARM API ──sync──┐      Logic App webhook ──┐       Analyst (manual/import) ──┐   Synthetic scenarios ──┐
                          ▼                          ▼                                  ▼                         ▼
                 normalize_sentinel_incident (dedupe sentinel:<ARM name>)        ingest_incident(source_type=…)
                          └──────────────────────────────┬──────────────────────────────────────────────────────┘
                                                         ▼
     RECEIVED → NORMALIZING → TRIAGE_PENDING ──(IncidentPipeline, background worker)──────────────────────────┐
     TRIAGING → CONTEXT_COLLECTION_PENDING → COLLECTING_CONTEXT (read-only adapters, entity-scoped KQL)          │
     → INVESTIGATION_PENDING → INVESTIGATING (Vertex AI, pseudonymized package) ⇄ INVESTIGATION_VALIDATION        │
     → RISK_ASSESSMENT (deterministic) → POLICY_EVALUATION (source-aware) → RECOMMENDATION_READY                  │
          ├─ synthetic + all checks → RESOLVED (system.policy; app state only)                                   │
          ├─ otherwise → PENDING_ANALYST_REVIEW ── analyst: resolve / reinvestigate / recollect                    │
          └─ verdict Inconclusive → INCONCLUSIVE                    any failure → FAILED (error category) ◄────────┘
     PENDING_ANALYST_REVIEW → PENDING_APPROVAL → APPROVED | REJECTED
     APPROVED → RESPONSE_PENDING → VERIFYING → PENDING_ANALYST_REVIEW   (synthetic: simulated; real: live mode only)
```

- **Owner of state:** `services/lifecycle.py` (`TRANSITIONS`, `transition()`, guard against system resolution of
  non-synthetic cases, analyst actions). No other module assigns `case.status`.
- **Orchestrator:** `services/pipeline.py` (`IncidentPipeline.submit`, background `ThreadPoolExecutor(2)` or inline).
- **AI boundary:** `services/vertex_ai.py` is the only LLM caller. It receives a pseudonymized package and returns
  text; `services/report_validator.py` decides whether it is accepted.
- **Policy:** `services/incident_policy.py` (incident disposition) and `services/policy.py` (per-action policy for
  approvals/execution).
- **Read vs write identities:** read adapters (`integrations/sentinel.py`, `ms_read.py`, `gcp_read.py`) use the
  read-only app; `integrations/write_adapters.py` uses the separate `EXECUTOR_*` identity, reachable only from the
  executor after approval in live mode. Neither is visible to the LLM.
- **Storage:** unchanged in-memory repositories. Consequences: one Cloud Run instance, one worker, state lost on
  restart/new revision, background work needs `--no-cpu-throttling`. Repository interfaces remain the seam for a
  durable store; v6 deliberately did not introduce a database.

---

## 1. High-Level Three-Zone Architecture

The architecture unifies the three-zone separation from the Reference PDF (§3) and Master Build Prompt V3 (§5). **No AI output can reach any external provider write API without passing deterministic validation, deterministic policy evaluation, and (where required) human approval.**

```text
+=============================================================================+
| ZONE 1 — USER INTERFACE (React + TypeScript + Vite + Tailwind Dark-Slate)   |
|  Login | Dashboard | Intake | Cases | Case Detail | Evidence | Investigation|
|  Blast Radius | Approval Queue | Action History | PIR | Integrations |      |
|  User Admin (admin-only) | Configuration (admin-only) | Audit View          |
|  * Zero provider credentials in browser; HttpOnly cookie + CSRF token *     |
+======================================+======================================+
                                       | HTTPS / REST JSON (/api/v1/*)
                                       v
+=============================================================================+
| ZONE 2 — APPLICATION & INVESTIGATION CORE (Python 3.12 + FastAPI)           |
|                                                                             |
|  [Auth & RBAC Middleware] -> Local scrypt auth, signed cookies, CSRF, RL    |
|                                                                             |
|  --- UNTRUSTED DATA IN / READ-ONLY INVESTIGATION BOUNDARY ---               |
|  1. Intake & Deduplication  -> 2. Case Manager -> 3. Bounded Triage         |
|  4. Context Collector (Code-owned read-only queries; NO LLM-generated KQL)  |
|  5. Evidence Engine (Normalize, Provenance, Pseudonymize, Correlate)        |
|  6. AI Investigator (Vertex AI Gemini, fixed read-only tools, step/tok cap) |
|  7. Blast Radius Analyzer (Evidence-backed relationships only)              |
|                                                                             |
|  --- DETERMINISTIC CONTROL BOUNDARY (ORDINARY PYTHON, FAIL-CLOSED) ---      |
|  8. Deterministic Validator (Schema, existing Evidence IDs, catalog action) |
|  9. Risk Classifier (Deterministic factors kept separate from AI risk)      |
| 10. Policy Decision Engine (Protected targets, allowlist, caps, circuit brk)|
| 11. Human Approval Gateway (Bound fingerprint, expiry, non-self-approval)   |
| 12. Controlled Executor (Catalog-only, idempotency, live disabled default)  |
| 13. Provider State Verifier -> 14. Guided Recovery -> 15. PIR Generator     |
|                                                                             |
|  [Thread-Safe In-Memory Repository (RLock)]  [Append-Only Audit Service]    |
+====================+===================================+====================+
                     | Read-Only Identity (App 1 / RO)   | Separate Write ID
                     v                                   v (App 2 / Disabled)
+=============================================================================+
| ZONE 3 — CONTROLLED PROVIDER ACCESS (Small, Isolated Provider Adapters)     |
|  Read-Only Adapters:                                                        |
|   - Microsoft Graph (incidents, alerts_v2, Entra users/sign-ins/risk/grants)|
|   - Microsoft Sentinel (Log Analytics KQL: SigninLogs, GCPAuditLogs [V])    |
|   - Microsoft Defender XDR / MDE (alerts, devices, hunting [V])             |
|   - GCP (Cloud Audit Logs, IAM policies, Service Accounts & Keys)           |
|  Write / Remediation Adapters (Isolated Executor Boundary, Off by Default): |
|   - Containment: revoke_signin_sessions, mark_user_compromised,             |
|                  isolate_device, disable_gcp_sa_key                         |
|   - Eradication (Human-only, [V]): disable_entra_user, revoke_oauth_grants, |
|                  revoke_gcp_iam_binding                                     |
|  Demo Mode Adapters:                                                        |
|   - Synthetic 10-scenario providers (zero outbound network calls)           |
+=============================================================================+
```

---

## 2. Trust & Security Boundaries

| Boundary | Enforcement Mechanism | Threat Mitigated |
|---|---|---|
| **B1: Browser <-> Backend API** | Signed `HttpOnly`/`SameSite` session cookies, `Secure` in prod, double-submit/header CSRF token on state-changing routes, per-IP/user login rate limiting, backend RBAC (`admin`/`analyst`). | Auth bypass, session theft, CSRF, privilege escalation. |
| **B2: External Telemetry -> AI Investigator** | All alert/log/incident text treated as untrusted data; system instructions segregated from structured evidence payload; PII pseudonymized consistently per case; fixed read-only internal tools only; max steps/tokens/timeout enforced. | OWASP LLM01:2025 Prompt Injection, PII exposure to LLM. |
| **B3: AI Investigator -> Control Zone** | Deterministic Pydantic + code validator verifies schema, case-owned Evidence IDs (rejects fabricated/cross-case IDs), and fixed catalog membership. Max 1 retry; validation failure escalates to human review without action. | Hallucinated evidence, uncatalogued actions, OWASP LLM06:2025 Excessive Agency. |
| **B4: Control Zone -> Policy & Approval** | Deterministic Python policy engine evaluates risk, protected-target list, lab allowlist, caps, circuit breaker, mode, and provider health (fail-closed). Approval binds to SHA-256 fingerprint of `(case_id, action_id, target_id, validated_parameters, risk, policy_version)`. | Unauthorized remediation, attacker-triggered lockouts, approval tampering/reuse. |
| **B5: Collector (Read) <-> Executor (Write)** | Separate adapter interfaces and separate credentials (App 1 read-only vs App 2 write-only). AI Investigator has zero references to provider clients or write credentials. | Compromised AI or collector executing destructive actions. |
| **B6: Demo Mode <-> Live Mode** | Hard mode gate (`DEMO_MODE`, `APP_MODE`, `LIVE_REMEDIATION_ENABLED`). Demo adapters never instantiate HTTP clients to external providers; synthetic cases carry explicit `DEMO DATA — SYNTHETIC INCIDENT` banner/flag. | Accidental live action during demo or confusion of synthetic and real telemetry. |

---

## 3. Data Flow (v5 17-stage lifecycle — SUPERSEDED by §0)

1. **Intake:** Manual form, validated JSON import, Demo Mode loader, or (Phase 5+) authenticated Sentinel Logic App webhook / Graph polling.
2. **Deduplication:** Stable provider incident ID (`source + provider_incident_id`); deterministic fallback hash over normalized `(source, incident_type, primary_entity, time_bucket)` with documented limitations.
3. **Case Creation / Update:** Idempotent case creation or append-update under `RLock`; emits audit event.
4. **Triage:** Bounded extraction of identities, devices, service accounts, IPs, initial severity/priority, malformed input check, duplicate hint, and false-positive indicator — separating extracted facts from inferred fields.
5. **Context Collection (Read-Only):** Code-owned fixed queries with pagination, timeouts, bounded backoff, and explicit collection failure / missing-source recording.
6. **Evidence Normalization:** Canonical `EvidenceRecord` with stable ID, provenance, UTC timestamp normalization, data classification, reliability indicator, and reversible per-case pseudonymization map.
7. **Evidence Correlation:** Deterministic entity linking across Entra, Defender, Sentinel, and GCP records into a unified timeline.
8. **AI Investigation:** Bounded Vertex AI call (or safe degraded fallback when AI is unavailable/unconfigured) returning structured JSON (`verdict`, `risk_level`, `confidence`, `summary`, `supporting_evidence_ids`, `contradicting_evidence_ids`, `missing_evidence`, `blast_radius`, `recommended_action`, `limitations`, `analyst_review_required`).
9. **Blast Radius Analysis:** Evidence-backed entity relationship graph distinguishing `confirmed`, `suspected`, and `unknown` relationships.
10. **Deterministic Validation:** Validates JSON schema, enum values, case-owned evidence IDs, catalog action, and target/parameter schemas (max 1 retry, then human escalation).
11. **Risk Classification:** Combines deterministic security factors (privilege, protected target, device risk, scope, evidence gaps, contradictions) separately from AI risk; unknown/incomplete conditions never downgrade risk.
12. **Deterministic Policy Evaluation:** Evaluates mode (`shadow`/`lab`/`live`), protected targets, lab allowlist, hourly/per-user rate limits, concurrency lock, circuit breaker, and approval requirements. Fails closed.
13. **Controlled Execution:** Isolated Executor revalidates case, target, parameters, approval fingerprint, policy, mode, circuit breaker, and idempotency key immediately before execution. Simulated in Demo/Phase 4; live disabled by default.
14. **Provider State Verification:** Re-reads provider state (or simulated state in Demo) and compares observed vs desired state (`Verified`, `VerificationFailed`, `Unknown`).
15. **Guided Recovery:** Action-specific recovery plan with preconditions, risks, policy check, and human approval (no universal rollback claim; key replacement preferred over re-enabling compromised keys).
16. **Post-Incident Review (PIR):** Evidence-grounded technical report separating confirmed facts, conclusions, hypotheses, AI interpretations, analyst decisions, unknowns, and Sentinel/Defender tuning recommendations (HTML exportable).
17. **Case Closure:** Validated state transition with closure summary and audit record.

---

## 4. Explicit State Machines (v5 — case states SUPERSEDED by §0; approval/execution states still apply)

| Entity | Valid States | Notes |
|---|---|---|
| **Case** | `new` -> `triaged` -> `investigating` -> `pending_approval` / `awaiting_action` -> `contained` -> `recovering` -> `resolved` -> `closed` (reopenable to `investigating` by permitted role) | Invalid transitions rejected with HTTP 409. |
| **Investigation** | `pending` -> `running` -> `completed` / `validation_failed` / `ai_unavailable` / `failed` | Duplicate concurrent runs per case blocked. |
| **Approval** | `pending` -> `approved` / `rejected` / `expired` / `invalidated` -> `executed` | Parameter/target mutation invalidates prior approval; expired approvals cannot execute. |
| **Action Execution** | `requested` -> `validated` -> `authorized` -> `submitted` -> `accepted` -> `completed` -> `verified` (failure/uncertainty: `failed`, `unknown`, `verification_failed`, `cancelled`, `expired`) | HTTP 200/204 alone never equals `verified`. |
| **Integration Status** | `NOT CONFIGURED`, `CONFIGURED`, `CONNECTED`, `ERROR`, `NOT VERIFIED` | Presence of env vars reports `CONFIGURED`, never `CONNECTED`. |

---

## 5. State Model & Repository Boundaries

- **Pattern:** Abstract repository interfaces (`UserRepository`, `SessionRepository`, `CaseRepository`, `EvidenceRepository`, `InvestigationRepository`, `ApprovalRepository`, `ActionRepository`, `PolicyConfigRepository`, `AuditRepository`) backed by thread-safe in-memory implementations guarded by `threading.RLock`.
- **Optional Local Snapshot:** Disabled by default (`LOCAL_SNAPSHOT_ENABLED=false`), prohibited in `APP_ENV=production`. If enabled in local dev, uses atomic temp-file + `os.replace`, file lock, schema validation on load, and excludes all secrets.
- **Future Persistence Path:** Because business services depend only on repository interfaces, a database backend can be added in a future major version without rewriting domain or API logic.

---

## 6. Target GCP Deployment Architecture (Phase 6)

- **Project / Region:** `poc-y-in2505067` / `us-central1`
- **Cloud Run:** Single container serving FastAPI API + built static React frontend (`--max-instances=1`, `--min-instances=0`, dedicated least-privilege runtime service account, `/healthz` liveness and `/readyz` readiness probes).
- **Artifact Registry:** Dedicated Docker repository in `us-central1` with immutable SHA/version tags (never relying solely on `latest`).
- **Secret Manager:** Runtime secret injection via Cloud Run secret bindings ([Cloud Run Secrets docs](https://docs.cloud.google.com/run/docs/configuring/services/secrets)) pinned to explicit versions or verified bindings.
- **Cloud Logging:** Structured JSON logs to `stdout` (`timestamp`, `severity`, `request_id`, `correlation_id`, `case_id`, `component`, `operation`, `result`) with strict secret/PII redaction.
- **Vertex AI:** Accessed via Cloud Run runtime service account IAM (`roles/aiplatform.user` scoped appropriately) — zero static AI API keys.

### Explicit Deployment Limitations
- **Single instance (`max-instances=1`) does not provide durability:** Container restarts, idle scale-to-zero, or new revisions reset in-memory state.
- **No horizontal scaling:** Multiple instances would diverge in memory (split-brain approvals, duplicate executions, inconsistent audit history).
- **Live remediation remains disabled** unless execution-state safety and target tenant permissions are explicitly verified.
