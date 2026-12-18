# Stage 3: identity graph, behaviour baseline, timeline, blast radius, implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Build a verified identity graph, potential attack paths, a 30-day sign-in baseline, a unified timeline and a five-part blast radius from collected evidence.

**Architecture:**
- The work is split into three new modules: `identity_graph.py` (NetworkX), `behavior.py` and `timeline.py`.
- `blast_radius.py` gains `levels`. The existing fields stay, because the report, the PDF and the API already use them.
- The investigation package gains `attack_paths`, `behavior` and `blast_levels` under `identity_analysis`.
- One new read-only KQL template supplies the baseline.

**Tech Stack:** Python 3.12, NetworkX ≥3.3,<4.0 (new runtime dependency, approved in the design), unittest.

**Spec:** `docs/superpowers/specs/2026-12-15-advanced-itdr-investigation-design.md` (stage 3)

## Global Constraints
- Every graph edge comes from one collected evidence record (`evidence_id` on the edge). Edges that rest only on eligibility are marked `potential`.
- Every attack path is labelled "Potential path: shows reachable access, not an executed attack."
- Bounds:
  - path length 4 edges;
  - 20 paths;
  - 200 baseline rows.
- Behaviour anomalies are supporting observations only. They are not correlation signals.
- Below 10 baseline sign-ins, behaviour comparison reports "insufficient baseline" and no anomalies.
- The same detection reported by Sentinel and Defender (same alert title) counts once for corroboration.

## Review Focus
1. A user with no graph data gets no paths and no error. Test in Task 1.
2. A cycle (a group nested in itself) still terminates within the bounds. Test in Task 1.
3. A baseline query that fails becomes a gap, and behaviour reports "baseline not available". Test in Task 2.
4. A device alert duplicating a Sentinel alert doesn't raise `independent_sources`. Test in Task 3.
5. Reachable resources never appear in `confirmed`. Test in Task 4.

---

### Task 1: Identity graph and attack paths
**Files:**
- Create: `backend/app/services/identity_graph.py`
- Modify: `backend/requirements.txt`
- Test: `backend/tests/test_v12_graph_behaviour.py`

**Interfaces:**
- `build_graph(evidence, identities: list[str], service_principals: list[str]) -> nx.MultiDiGraph`.
  - Node IDs are `"<type>:<label>"`. Types are `user`, `group`, `directory_role`, `azure_scope`, `service_principal`, `api` and `ip`.
  - Edge attributes are `kind`, `evidence_id`, `potential: bool` and `role` (for Azure).
  - Edge kinds:
    - `member_of` (group_memberships)
    - `has_role` / `eligible_for` (directory_role_assignments / eligible_roles)
    - `azure_role` (azure_rbac_assignments; from the group node when `inherited_from` is set)
    - `owns` (service_principal_owners, owner UPN to SP)
    - `app_permission` (service_principal_app_roles, SP to `api:<resourceDisplayName>`)
    - `signed_in_from` (successful SigninLogs)
  - Node attribute `critical` is True for:
    - directory roles in `PRIVILEGED_DIRECTORY_ROLES`;
    - Azure scopes reached by a `PRIVILEGED_AZURE_ROLES` edge;
    - `api` nodes reached by a `HIGH_IMPACT_APP_PERMISSIONS` edge.
- `attack_paths(graph, sources: list[str]) -> list[dict]`. Each path is `{source, target, steps: [{from, to, kind, detail, evidence_id}], potential: bool, statement}`. Paths are sorted by length and capped at 20.
- `graph_summary(graph) -> dict` returns `{nodes: [{id, type, label, critical}], edges: [{from, to, kind, evidence_id, potential}]}`.

- [x] **Step 1: Failing tests.**
  - `test_group_inherited_owner_is_a_path`: alice → Finance admins → `/subscriptions/s` (Owner). The path has two steps, each with its evidence ID, and `potential` is False.
  - `test_eligible_role_path_is_potential`.
  - `test_owned_service_principal_with_high_impact_permission`: alice → owns → sp → app_permission (Directory.ReadWrite.All) → api.
  - `test_cycle_terminates`.
  - `test_no_data_no_paths`.
- [x] **Step 2:** Run. Expect FAIL.
- [x] **Step 3:** Implement with `nx.all_simple_edge_paths(graph, source, targets, cutoff=4)`, stopping at 20 paths.
- [x] **Step 4:** Run. Expect PASS.
- [x] **Step 5:** Commit.

### Task 2: Sign-in baseline and behaviour comparison
**Files:**
- Modify: `backend/app/integrations/sentinel.py` (template `signin_baseline_by_user`)
- Modify: `backend/app/services/collector.py`
- Create: `backend/app/services/behavior.py`
- Test: `backend/tests/test_v12_graph_behaviour.py`

**Interfaces:**
- The KQL template `signin_baseline_by_user` takes `upn` and covers `[start, end]`. Its body:
  `SigninLogs | where TimeGenerated between (...) | where UserPrincipalName =~ "{upn}" | where ResultType == "0" | summarize SignIns=count() by Country=tostring(LocationDetails.countryOrRegion), AppDisplayName, Hour=hourofday(TimeGenerated) | take 200`
- The collector runs it for each identity over `[first_activity − 30 days, first_activity − 24 h]`. The source type is `signin_baseline`, with one record holding `{"rows": [...], "window_start", "window_end"}`.
- `compare_behavior(evidence) -> list[dict]` returns one entry per user: `{user, baseline_signins, status, new_countries, new_apps, unusual_hours, evidence_ids}`.
  - `status` is one of `compared`, `insufficient baseline` or `baseline not available`.
  - An hour counts as unusual if it never occurred in the baseline.
  - Incident sign-ins are the collected successful `SigninLogs` for that user.

- [x] **Step 1: Failing tests.**
  - `test_new_country_app_and_hour`
  - `test_insufficient_baseline` (9 sign-ins)
  - `test_failed_baseline_is_not_available`
  - `test_baseline_query_is_bounded`: the rendered KQL contains `summarize` and `take 200`.
- [x] **Step 2:** Run. Expect FAIL.
- [x] **Step 3:** Implement.
- [x] **Step 4:** Run. Expect PASS. Run the suite.
- [x] **Step 5:** Commit.

### Task 3: Timeline and duplicate detections
**Files:**
- Create: `backend/app/services/timeline.py`
- Modify: `backend/app/services/correlation.py`
- Test: same file

**Interfaces:**
- `build_timeline(evidence) -> list[dict]` returns `{time, domain, summary, evidence_ids, duplicate_of}`.
  - Domains:
    - `authentication`: SigninLogs, ServicePrincipalSignIn
    - `identity_change`: AuditLogs
    - `cloud_resource`: AzureActivity, gcp_*
    - `risk`: AADUserRiskEvents
    - `endpoint`: device_alert
    - `alert`: sentinel_alert, incident
  - Entries are sorted by time. Records without an event time are left out.
- `duplicate_detections(evidence) -> set[str]` returns the evidence IDs of `device_alert` records whose `title` equals a `sentinel_alert` `AlertName`/`title`.
- `assess_confidence` ignores those IDs when counting independent sources.

- [x] **Step 1: Failing tests.**
  - `test_timeline_is_ordered_by_domain`
  - `test_duplicate_alert_counts_once`
- [x] **Step 2:** Run. Expect FAIL.
- [x] **Step 3:** Implement.
- [x] **Step 4:** Run. Expect PASS.
- [x] **Step 5:** Commit.

### Task 4: Blast radius levels and package
**Files:**
- Modify: `backend/app/services/blast_radius.py`
- Modify: `backend/app/services/investigation_package.py`
- Test: same file

**Interfaces:**
- `blast_levels(case, evidence) -> dict` returns `{confirmed, observed, potentially_exposed, unknown, remediation_dependencies}`. Each item is `{entity, reason, evidence_ids}`.
  - **confirmed**: entities named in the evidence of a strong threat signal.
  - **observed**: apps, resources and targets that incident identities accessed or changed (SigninLogs `AppDisplayName`, AzureActivity `ResourceId`, AuditLogs targets).
  - **potentially_exposed**: attack-path targets not already confirmed.
  - **unknown**: collection gaps and permission `unknown` entries.
  - **remediation_dependencies**: service principals owned by incident users, and the APIs an incident service principal holds permissions on.
- `analyze_blast_radius` adds `levels`.
- The package `identity_analysis` gains `attack_paths`, `behavior` and `blast_levels`.

- [x] **Step 1: Failing tests.**
  - `test_reachable_is_not_confirmed`
  - `test_levels_carry_evidence`
  - `test_package_has_stage3_sections`
- [x] **Step 2:** Run. Expect FAIL.
- [x] **Step 3:** Implement.
- [x] **Step 4:** Run. Expect PASS. Run the full suite on both Pythons, then ruff.
- [x] **Step 5:** Commit.

### Task 5: Docs, version 0.12.0, checks, package
- [x] Update the docs (SENTINEL_INTEGRATION: the baseline query and its Log Analytics retention), CLAUDE.md, the tracker and the gates. Run every check and the Chrome demo, then package `aiir-platform-v12.zip`.
