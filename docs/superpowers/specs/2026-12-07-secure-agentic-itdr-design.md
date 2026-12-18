# Secure Agentic ITDR workflow — design (approved 2026-12-07)

**Intent.** Run the six-stage "Secure Agentic ITDR Workflow" diagram end to end, with investigation results a SOC can
trust and a professional PDF report.

**Owner decisions**
- Real incidents: only `revoke_signin_sessions` may run without a human. Everything else needs approval.
- State stays in memory; orchestration stays in the app (no Firestore, no Cloud Workflows).
- Shadow mode stays the default. No provider write happens until `APP_MODE=live` and `LIVE_REMEDIATION_ENABLED=true`.

**Design**
1. Triage stays rule-based code. There is no triage agent.
2. Evidence adds AzureActivity/RBAC, service principal and managed identity sign-ins, Entra risk events, directory
   roles, OAuth grants and Defender device alerts. Code (not AI) correlates it into signals.
3. Two AI agents, both without write access: an investigation agent and a propose-only response planner. Code derives
   action parameters from evidence. Confidence is computed from coverage, corroboration and signal agreement.
4. Gate: deny, reinvestigate (one automatic wider pass), auto-execute, human approval. Incident risk and action risk are
   separate.
5. Executor: separate identity, idempotency, rate limits, kill switch. No automatic retry of a write.
6. Verify by reading provider state back; comment on the Sentinel incident. Analysts close real incidents.
7. PDF built on the server from stored case data only. It replaces the post-incident review, which had canned text.

**Approaches considered.** Extend the current app (chosen); rebuild on an agent framework (rejected: the owner's rule is
no agent frameworks, and it would weaken the deterministic gate); Cloud Workflows with Firestore (declined by the owner).

**Non-goals.** SSO, ticketing, closing Sentinel incidents automatically.
