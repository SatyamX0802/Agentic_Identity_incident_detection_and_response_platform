# Requirement Traceability Matrix (RTM)

**Project:** Agentic Identity Incident Response (AIIR) Platform  
**Last Updated:** 2026-12-07

| Req ID | Source | Description | Implementation Component | API / UI Location | Test Coverage | Phase | Status |
|---|---|---|---|---|---|---|---|
| **REQ-001**–**029** | Prompt §2–23 | Core platform, local `scrypt` auth/RBAC/CSRF/rate-limit, no DB, no ServiceNow, Sentinel intake (webhook/JSON/manual), deduplication, cases, triage, 10 Demo scenarios, Evidence Engine, PII pseudonymization, Bounded AI Investigator, Blast Radius, Deterministic Validator, Risk/Policy, Approval Gateway, Controlled Simulated Executor, Guided Recovery, PDF report (v8), Append-only Audit | `backend/app/`, `frontend/src/` | 35 routes + 10 UI pages | 27/27 tests passing | 0–4 | **Implemented & Verified** |
| **REQ-030**–**034** | Prompt §17, §25, PDF §4 | Read-only Microsoft Entra/Graph/Sentinel/Defender & GCP adapters, live Sentinel polling into Dashboard, SSRF allowlist, isolated App 2 write adapter (live off by default, unverified eradication gated) | `backend/app/integrations/`, `api/integrations.py` | `/api/v1/incidents/poll-sentinel`, `/api/v1/integrations/check` | `test_phase5_integrations.py` (6/6) | 5 | **Implemented & Mock-Verified (Live tenant NOT VERIFIED offline)** |
| **REQ-035** | Prompt §24, §34 | Security & reliability hardening review, multi-stage non-root `Dockerfile`, GCP Cloud Run (`max-instances=1`) deployment & rollback runbook (`poc-y-in2505067` / `us-central1`) | `deploy/Dockerfile`, `.dockerignore`, `docs/SECURITY_AND_RELIABILITY_REVIEW.md` | Cloud Run service | `test_phase6_security_hardening.py` (2/2) | 6 | **Implemented & Verified (Live GCP deploy executed via Cloud Shell runbook)** |
| **REQ-036** | Workflow diagram, 2026-12-07 | Six-stage secure agentic ITDR workflow, evidence-based confidence, PDF report | See `02 — ARCHITECTURE.md` §00 | Incident, Approvals and Response actions pages | `test_v8_*.py` | 8 | **Implemented & Mock-Verified (live tenant NOT VERIFIED)** |
