# 01 — PROJECT_MASTER.md

**Project:** Agentic Identity Incident Response (AIIR) Platform  
**Version:** Phase 0 Baseline (Master Build Prompt V3)  
**Status:** Prototype / Controlled Demonstration Platform  
**Last Updated:** 2026-12-01

---

## 0. V6 Upgrade (Master Application Upgrade Prompt V3, 2026-12-03) — read first

V6 supersedes conflicting statements later in this document. Mandatory rules added by the upgrade:

- **Two incident sources, never confused.** `source_type ∈ {sentinel, synthetic, manual}` on every case.
  Only ARM-API sync and the authenticated Logic App webhook create `sentinel`. Manual entry and JSON import are
  `manual` (unverified provenance, treated like Sentinel for policy). Synthetic scenarios are `synthetic`, `SYN-` IDs,
  hatched amber in the UI.
- **v8 owner decision (2026-12-07): on real incidents only `revoke_signin_sessions` may run without approval, and only in live mode.**
- **Real incidents are never auto-closed or auto-resolved.** Enforced twice: the disposition policy
  (`services/incident_policy.py`) and a guard in the lifecycle (`services/lifecycle.py`) that rejects any system
  transition to `RESOLVED` for non-synthetic cases.
- **Synthetic auto-resolution** = application state `RESOLVED` only, when source is synthetic, deterministic risk is
  Low, the validated report says "Likely benign" with contradicting evidence, there are no collection gaps, no
  supporting threat evidence and no containment recommendation. No provider write is ever performed.
- **Vertex AI performs the investigation** of every incident (`services/vertex_ai.py`, `google-genai` SDK, ADC). The
  LLM writes a 26-section report that is validated for grounding; invalid output is retried once then fails. No
  fallback report is ever produced for real incidents.
- **Central lifecycle** with 21 states and an append-only transition log (previous/new state, actor, reason,
  reference, error).
- **Every approval is bound to (case, action, target, parameters)**, and execution always requires one.

See `UPGRADE_ASSESSMENT.md`, `API_ENDPOINT_REGISTRY.md`, `VERTEX_AI_CONFIGURATION.md`, `SENTINEL_INTEGRATION.md`,
`TESTING_AND_DEPLOYMENT.md`.

---

## 1. Objective & Business Mission

Build a minimal, evidence-driven, workflow-governed Security Operations Center (SOC) prototype covering the full identity incident response lifecycle across **Microsoft Entra ID**, **Microsoft Defender XDR / Defender for Endpoint**, **Microsoft Sentinel**, and **Google Cloud Platform (GCP)**.

From the reference architecture (*Agentic Identity Incident Response for Sentinel and Defender XDR — Goal, Design and Architecture*):
- **Problem:** Identity incidents arrive via Defender XDR and Sentinel and require repetitive manual correlation across Entra sign-ins/risk, Defender endpoint alerts, and GCP Cloud Audit Logs, followed by manual response governance and reporting.
- **Goal:** Provide a read-only evidence collection and bounded AI investigation layer paired with a deterministic validation, risk, policy, human approval, controlled execution, state verification, recovery, and post-incident review workflow.
- **Quality Standard:** A well-engineered SOC prototype suitable for demonstration, testing, controlled lab integration, and further development — **not** an unqualified claim of production readiness.

### Measurable Success Criteria (Reference PDF §1)
- **Zero** actions executed outside deterministic policy.
- **Zero** successful prompt-injection cases on the adversarial test set.
- Measurable investigation time per incident compared against a manual baseline.
- Openly reported false-containment rate on benign lookalike cases.
- Complete audit record per case linking evidence, verdict, policy decision, approver, execution, and verification.

---

## 2. Source of Truth & Mandatory Override Resolution

Primary sources:
1. **Master Build Prompt V3** (authoritative where overrides apply).
2. **Reference PDF:** `Agentic_Identity_IR_Sentinel_Defender_Architecture.pdf` (12 pages, sources S1–S32).

### Conflicts Identified & Resolved

| # | Conflict Area | Reference PDF Position | Mandatory Override (Master Build Prompt V3) | Resolution Adopted |
|---|---|---|---|---|
| 1 | **Ticketing / Case System** | Integrates ServiceNow Table API (`POST /api/now/v1/table/incident`), ServiceNow approval tasks, and write-back (PDF §1, §3, §4, §5.4, §5.5, §11). | §2.3: Completely exclude ServiceNow and all external ticketing. | Native in-application case management and native approval gateway are the sole case and approval system. |
| 2 | **Database & Persistence** | Assumes durable case/audit storage and optionally GCP Cloud Workflows callbacks for 12-hour approval waits (PDF §3, §5.4, §8). | §2.1 & §2.4: **No database** (no Cloud SQL, PostgreSQL, MySQL, Firestore, MongoDB, SQLite DB, Redis, ORMs) and no speculative services (no Cloud Workflows). | Minimal thread-safe in-memory repository with explicit repository interfaces; optional atomic local JSON snapshot for local dev only; Cloud Run `max-instances=1`. |
| 3 | **Application Auth & UI** | Headless platform design; relies on Sentinel/ServiceNow UIs without specifying app login. | §2.2, §5, §26: Dark-slate React SOC UI with simple local auth (`scrypt`/`Argon2id`, signed `HttpOnly` cookies, CSRF, login rate limit, `admin`/`analyst` RBAC). No SSO/SAML/OAuth login federation. | Local auth + RBAC enforced on backend APIs and frontend routes. |
| 4 | **Lifecycle & Action Scope** | 6 runtime components; 4 primary containment actions + unresearched disable-user (`[V]`). | §7, §9, §13, §17.2, §20, §22: Explicit 17-stage lifecycle adding bounded Triage, Blast Radius Analysis, 3 human-approved Eradication actions (`disable_entra_user`, `revoke_oauth_grants`, `revoke_gcp_iam_binding`), PIR reporting, and 10 synthetic Demo Mode scenarios. | Full 17-stage deterministic workflow; live remediation disabled by default; unverified actions gated until verified in Phase 5. |
| 5 | **Delivery Phases** | 8 phases (0–7) including Playbook + ServiceNow in Phase 4 (PDF §11). | §34: Strictly **7 phases (Phases 0–6)** with mandatory phase gates and stop-and-wait user approval. | Strictly follow Phases 0–6. |

### Documented Engineering Assumptions (Reversible)
- **A-01 (Password Hashing):** Use Python standard library `hashlib.scrypt` with per-user random salt and constant-time `hmac.compare_digest` (avoids native C-extension build issues while satisfying §2.2 `Argon2id` or `scrypt`).
- **A-02 (Vertex AI Default Model) — SUPERSEDED in v6:** `gemini-2.5-flash` was retired on 2026-10-20 (Google model lifecycle page, read 2026-12-03); v6 defaults to `gemini-3.5-flash` (`VERTEX_AI_MODEL`). Original v5 text: Default to `gemini-2.5-flash` in `us-central1` (verified GA with structured JSON output support in [Google Cloud Gemini 2.5 Flash docs](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/gemini/2-5-flash) and [Structured Output docs](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/capabilities/control-generated-output)); configurable via `VERTEX_AI_MODEL` and verified against `poc-y-in2505067` quotas in Phase 3/5/6.
- **A-03 (Sandbox vs Target Runtime):** Target Docker/Cloud Run runtime is **Python 3.12** ([Cloud Run Python runtime docs](https://docs.cloud.google.com/run/docs/runtimes/python)). The offline build sandbox currently provides Python 3.11.2 without `pytest`/`ruff` or outbound `pip`/`npm` access; Phase 0 config tests run via stdlib `unittest`, and all target Python 3.12 / `pytest` / `npm` commands are documented transparently without fabricating execution.

---

## 3. Non-Goals

- Not a new detection engine (detections remain in Defender XDR, Entra ID Protection, and Sentinel).
- Not a replacement for Entra ID Protection risk policies or Sentinel playbooks.
- Not an open-ended AI chatbot or autonomous remediation agent.
- No database, ORM, message broker, or external ticketing (ServiceNow).
- No SSO, SAML, or OAuth federation for application login.
- Not claiming production readiness, durable persistence, or tamper-proof audit retention while using in-memory storage.
- Not claiming NIST AI 600-1 compliance (used only as risk vocabulary per PDF §8).

---

## 4. Minimal Technology Stack (Justified)

| Layer | Selection | Justification |
|---|---|---|
| **Backend** | Python 3.12, FastAPI, Pydantic v2, HTTPX, stdlib `logging` / `hashlib.scrypt` | Typed REST contracts, async HTTP for provider APIs, zero unnecessary agent frameworks (no LangChain/LangGraph/CrewAI/AutoGen). |
| **Frontend** | React 18, TypeScript (strict), Vite, Tailwind CSS | Light "fog" SOC console (v6) with source-coded colour; no new runtime dependencies. |
| **State** | Thread-safe in-memory repository (`threading.RLock`) + explicit repository interfaces + optional atomic local JSON snapshot | Satisfies §2.1 no-database override while keeping future storage migration clean. |
| **AI** | Vertex AI Gemini (`gemini-3.5-flash` default, `us-central1`) via the `google-genai` SDK and the Cloud Run runtime identity | Least-privilege IAM (`roles/aiplatform.user`), no API keys, structured output with a Pydantic `response_schema`. |
| **Cloud / Deploy** | Docker, Google Cloud Run (`max-instances=1`), Artifact Registry, Secret Manager, Cloud Logging | Minimal GCP footprint scoped to `poc-y-in2505067` / `us-central1`. |
| **Testing** | `pytest` (plus stdlib `unittest` fallback in offline sandbox), `ruff`, `tsc --noEmit`, `vite build` | Lightweight, genuine unit/API/workflow/security testing. |

---

## 5. Secret Inventory & Configuration Policy

> **Rule:** Never place secret values in source code, Git, Docker images, frontend bundles, logs, screenshots, test output, or documentation. Existence, values, and permissions of all external secrets are **NOT VERIFIED** in Phase 0.

| Group | Secret / Env Name | Purpose | Required in Demo Mode? |
|---|---|---|---|
| **App Auth** | `APP_SESSION_SECRET` | HMAC signing key for session cookies (min 32 chars) | Yes (Phase 1+ runtime) |
| **App Auth** | `BOOTSTRAP_ADMIN_USER` | Initial admin username/email | Yes (Phase 1+ runtime) |
| **App Auth** | `BOOTSTRAP_ADMIN_PASSWORD_HASH` | `scrypt` password hash for bootstrap admin | Yes (Phase 1+ runtime) |
| **Entra / Graph / Sentinel (Read)** | `TENANT_ID`, `CLIENT_ID`, `CLIENT_SECRET` | App 1 read-only Microsoft Entra/Graph/Sentinel credentials | No |
| **Azure / Sentinel Workspace** | `SUBSCRIPTION_ID`, `RESOURCE_GROUP`, `WORKSPACE_ID`, `WORKSPACE_NAME` | Log Analytics / Sentinel workspace identifiers | No |
| **Defender XDR / MDE** | `DEFENDER_TENANT_ID`, `DEFENDER_CLIENT_ID`, `DEFENDER_CLIENT_SECRET` | Defender XDR / MDE credentials | No |
| **Separate Write Identity** | `EXECUTOR_TENANT_ID`, `EXECUTOR_CLIENT_ID`, `EXECUTOR_CLIENT_SECRET` | App 2 isolated write credentials (Phase 5 Lab Mode only) | No |
| **Optional Webhook** | `WEBHOOK_SHARED_SECRET` | Shared secret authenticating Sentinel Logic App webhook | No |
| **GCP** | `GOOGLE_CLOUD_PROJECT=poc-y-in2505067`, `GOOGLE_CLOUD_LOCATION=us-central1` (legacy `GCP_PROJECT_NAME`, `VERTEX_AI_LOCATION` still read) | Target GCP project and region (Cloud Run runtime identity) | Defaults provided |
| **Vertex AI (v6)** | `VERTEX_AI_ENABLED`, `VERTEX_AI_MODEL`, `VERTEX_AI_TIMEOUT_SECONDS`, `VERTEX_AI_MAX_OUTPUT_TOKENS` | LLM investigation (not secrets) | `VERTEX_AI_ENABLED=false` → real incidents fail visibly |
| **Pipeline / Sentinel (v6)** | `PIPELINE_EXECUTION`, `AUTO_INVESTIGATE`, `SENTINEL_API_VERSION`, `SENTINEL_POLL_INTERVAL_SECONDS`, `SENTINEL_INITIAL_LOOKBACK_HOURS`, `SENTINEL_MAX_INCIDENTS_PER_SYNC`, `DEFENDER_API_BASE_URL` | Not secrets | Defaults provided |

---

## 6. Operating Modes & 17-Stage Lifecycle

### Operating Modes
1. **Shadow / Recommendation Mode (Default):** `APP_MODE=shadow`, `LIVE_REMEDIATION_ENABLED=false`. No live provider writes permitted; policy evaluates and records recommendations only.
2. **Lab Mode:** `APP_MODE=lab`. Explicitly allowlisted lab targets only; live execution remains disabled unless explicitly enabled by an administrator after Phase 5 verification.
3. **Live Mode:** Disabled by default; requires explicit admin enablement, verified integrations, verified execution identity permissions, protected-target checks, approvals, state verification, recovery strategy, and verified deployment.
4. **Demo Mode (`DEMO_MODE=true`):** Exercises the real 17-stage workflow using 10 synthetic incidents (`DEMO DATA — SYNTHETIC INCIDENT`) with zero external provider calls.

### 17-Stage Deterministic Incident Response Lifecycle (§7)
1. Intake -> 2. Deduplication -> 3. Case Creation/Update -> 4. Triage -> 5. Context Collection (Read-Only) -> 6. Evidence Normalization -> 7. Evidence Correlation -> 8. AI Investigation -> 9. Blast Radius Analysis -> 10. Deterministic Validation -> 11. Risk Classification -> 12. Deterministic Policy Evaluation -> 13. Controlled Execution -> 14. Provider State Verification -> 15. Guided Recovery -> 16. Post-Incident Review (PIR) -> 17. Case Closure.

---

## 7. Deployment Environment, Constraints & Risks

- **Target GCP Project:** `poc-y-in2505067` | **Region:** `us-central1`
- **Cloud Run Constraint:** `max-instances=1` mandatory while in-memory storage is active.
- **Key Risks & Limitations:**
  1. **Ephemeral State Loss:** Cloud Run restarts or redeploys wipe all in-memory users (except safe bootstrap), cases, evidence, approvals, execution state, and audit logs.
  2. **Non-Durable Audit Trail:** Append-only in-memory audit logs are not durable across restarts and are not tamper-proof against process/infrastructure compromise.
  3. **Unverified Tenant Prerequisites (PDF §12 `[V]`):** Entra ID P2 licensing, Sentinel Defender-portal onboarding (mandatory before March 31, 2027), `GCPAuditLogs` table presence, Defender API base URL region, `revokeSignInSessions` access-token behavior, and eradication permissions (`disable_entra_user`, `revoke_oauth_grants`, `revoke_gcp_iam_binding`) are unverified until Phase 5.
  4. **Prompt Injection Risk (OWASP LLM01:2025):** No fool-proof LLM prompt-injection prevention exists; security relies on strict architectural boundaries (read-only AI, deterministic validation, deterministic policy engine, human approval, separate write identity).
  5. **GCP Cost Control:** Cloud Run, Artifact Registry, Secret Manager, Cloud Logging, and Vertex AI are billable GCP services; no resources are provisioned in Phase 0, and exact cost/resource explanations precede Phase 6 provisioning.
