# Advanced ITDR investigation — design (approved 2026-12-15)

Source: owner's "Advanced ITDR Investigation & Intelligence Enhancement" master prompt, plus the owner's answers below.

## Intent
Turn the existing investigation into an identity-centric one. It should report:
- what the affected identities can reach;
- what changed around them;
- whether their behaviour or network is unusual;
- what is confirmed, as opposed to only possible.

Every conclusion must cite evidence. Missing data must be shown as missing.

## Owner decisions
- Keep the existing login (local users). No Entra ID sign-in.
- One Entra service principal (`TENANT_ID`/`CLIENT_ID`/`CLIENT_SECRET`) for reads and writes, as deployed today with `ALLOW_SHARED_EXECUTOR_IDENTITY=true`. The prompt's "disable writes without separate credentials" rule is deliberately not applied. It is recorded as an accepted risk.
- Threat-intel keys already exist in Secret Manager as `GTI_API_KEY`, `ABUSEIPDB_API_KEY`, `IPINFO_TOKEN`.
- State stays in memory. Baselines and drift come from Sentinel history (SigninLogs, AuditLogs, AzureActivity over the evidence window or up to 30 days), not from stored snapshots.
- Delivered in stages. Each stage is tested and delivered before the next.

## Goals
1. **Threat intel.** GTI, AbuseIPDB and IPinfo Lite, for incident IPs only. Responses are cached, with timeouts, bounded retries and rate-limit handling. A missing or failed provider is shown as "not available", never as "clean".
2. **Identity depth.** For each affected user, collect:
   - transitive groups;
   - active and eligible directory roles (PIM);
   - authentication methods;
   - owned applications and service principals;
   - Azure RBAC assignments.

   For each affected app or service principal, collect owners, credential metadata (dates, never values), app-role assignments and consent grants.
3. **Analysis.** All analysis is deterministic code. It covers:
   - permission summary: verified versus potential;
   - persistence and drift from audit history: new methods, roles, credentials, consents, owners, federated credentials;
   - relationship graph and bounded attack paths (NetworkX);
   - robust behaviour baselines: new country, ASN, app, hour;
   - four-level impact: confirmed, observed, potentially exposed, unknown.
4. **Agentic loop.** The agent writes competing hypotheses. Code runs the approved tools those hypotheses ask for, then the agent evaluates them. The loop is bounded to 2 rounds, a query budget and a timeout. Unresolved hypotheses go to an analyst.
5. **Portal.** The investigation workspace adds:
   - identity profile, permissions, threat intel and graph;
   - timeline;
   - hypotheses;
   - an evidence explorer;
   - limitations.

   Each item is visibly marked confirmed, suspicious, potential or unknown.

## Non-goals
- No Entra login.
- No new database.
- No ML model unless the data supports one; Isolation Forest is not built now.
- No LLM-written queries.
- No retrieval of secret values.
- No production remediation in tests.

## Anti-goals
- A potential attack path presented as an executed attack.
- An unavailable provider presented as a clean result.
- The same event from two products counted as two corroborations.
- Fabricated fixtures shown as production data.

## Constraints
- Reuse `acquire_entra_token`, `request_with_bounded_retry`, the evidence model, the gate, approvals and the executor.
- Every new Graph and ARM read is documented with its permission and licence:
  - PIM and risk detections need Entra ID P2;
  - workload identity risk needs Workload ID Premium;
  - Azure RBAC reads need Reader on the subscription.
- External content (logs, threat-intel responses) is data only. It never reaches tool selection except through validated enums.

## Approaches considered
- **A: one LLM agent per capability.** Rejected. It is costly, harder to ground, and the prompt asks for deterministic engines.
- **B: deterministic collectors and engines plus the existing two agents, extended with a hypothesis step.** Chosen. It reuses the pipeline, stays testable and keeps the model on reasoning only.
- **C: a graph database or persisted snapshots.** Rejected. It conflicts with the in-memory decision, and Sentinel history already carries the needed timeline.

## Stages
1. Threat-intel clients and identity-depth collection, as new evidence types the existing agents and PDF already cite.
2. Permission, non-human identity and persistence/drift engines.
3. Graph and attack paths, behaviour baselines, cross-domain timeline, four-level blast radius.
4. Hypothesis-driven loop with budgets.
5. Investigation workspace UI and report sections, then hardening.

## Left to the builder
Exact module boundaries, cache TTLs and table layouts, within the conventions in `CLAUDE.md`.
