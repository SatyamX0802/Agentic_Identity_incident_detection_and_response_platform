# Stage 4: hypothesis-driven investigation loop, implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** The investigation agent states competing hypotheses (at least one malicious, at least one benign), evaluates each against cited evidence, and may ask for follow-up checks from a fixed catalogue. Code runs those checks within budgets, then the agent evaluates again once. Anything still unresolved goes to an analyst.

**Architecture:**
- `InvestigationReportLLM` gains `hypotheses`, each with `checks_needed`, an enum of check IDs.
- `services/follow_up.py` holds the catalogue and the budgets.
- `collector.collect_follow_up` runs the requested checks as code-owned KQL against the case's own entities. It adds evidence without superseding the earlier run.
- `pipeline.run` performs at most one follow-up round before the existing widen step. The investigation runs at most 3 times per pipeline: initial, follow-up, widened.

**Tech Stack:** Python 3.12, Pydantic, unittest.

**Spec:** `docs/superpowers/specs/2026-12-15-advanced-itdr-investigation-design.md` (stage 4)

## Global Constraints
- The model never supplies query text or parameters. It picks check IDs from a `Literal` enum. Parameters always come from case entities, capped at 3 per kind.
- Budgets: `MAX_FOLLOW_UP_ROUNDS = 1`, `MAX_FOLLOW_UP_QUERIES = 12`, `FOLLOW_UP_DEADLINE_SECONDS = 90`.
- Synthetic cases never run follow-ups.
- Hypothesis rules, enforced by the validator:
  - at least one malicious and one benign hypothesis;
  - `supported` needs supporting evidence IDs;
  - `refuted` needs contradicting evidence IDs;
  - every ID must exist in the package.

## Follow-up catalogue
| check_id | KQL template | Window | Entity |
|---|---|---|---|
| `risk_history_90d` | `risk_by_user` | 90 days to evidence end | identities |
| `user_changes_30d` | `audit_by_user` | 30 days | identities |
| `signin_failures_30d` | `signin_failures_by_user` (new; summarised by ResultType and IP; take 100) | 30 days | identities |
| `azure_activity_from_ip` | `activity_by_ip` (new; `CallerIpAddress == "{ip}"`) | evidence window | IPs |

Defender advanced hunting was considered and not added. It needs a new permission (ThreatHunting.Read.All), and the checks above already answer the questions the hypotheses ask, using the access already granted.

## Review Focus
1. A model that asks for a check twice in one round runs it once. Test in Task 2.
2. When the query budget runs out partway through, the remaining checks are recorded as skipped (`budget`), not silently dropped. Test in Task 2.
3. A follow-up that fails becomes a gap, and the second investigation still runs. Test in Task 3.
4. Earlier evidence is still current after follow-up collection. Test in Task 2.
5. A report with only malicious hypotheses fails validation and is retried. Test in Task 1.

---

### Task 1: Hypotheses in the report and validator
**Files:** `models/investigation_report.py`, `services/report_validator.py`, `services/investigator.py` (prompt rule 13, deterministic report); test `tests/test_v13_hypotheses.py`.

**Interfaces:**
- `FollowUpCheck = Literal["risk_history_90d", "user_changes_30d", "signin_failures_30d", "azure_activity_from_ip"]`.
- `Hypothesis` has these fields: `statement`, `explanation_type: Literal["malicious","benign"]`, `status: Literal["supported","refuted","unresolved"]`, `supporting_evidence_ids`, `contradicting_evidence_ids`, `checks_needed: list[FollowUpCheck]`.
- `InvestigationReportLLM.hypotheses: list[Hypothesis]`.
- The deterministic synthetic report states two hypotheses (malicious, benign) from its own support and contradict sets.

- [x] Write failing tests:
  - `test_both_kinds_are_required`
  - `test_supported_needs_supporting_ids`
  - `test_refuted_needs_contradicting_ids`
  - `test_unknown_ids_are_rejected`
  - `test_synthetic_report_has_hypotheses`
- [x] Run them and watch them fail.
- [x] Implement.
- [x] Run them and watch them pass. Run the suite.
- [x] Commit.

### Task 2: Follow-up catalogue and collection
**Files:** `services/follow_up.py`, `integrations/sentinel.py` (two templates), `services/collector.py` (`_run_kql` helper shared by collection and follow-up, plus `collect_follow_up`).

**Interfaces:**
- `requested_checks(report: dict) -> list[str]`: the unique `checks_needed` of unresolved hypotheses, in first-seen order.
- `collect_follow_up(store, case, checks, *, config, http_client, correlation_id) -> dict` returns `{"checks_run": [...], "skipped": [{"check", "reason"}], "queries": int, "records": int}`.
  - Evidence gets provenance `follow_up:<check_id>:<template>:<entity>`.
  - No earlier evidence is superseded.
- `case.follow_up: dict | None` records the rounds and their results. It is shown in the case detail.

- [x] Write failing tests:
  - `test_only_unresolved_hypotheses_request_checks`
  - `test_checks_run_on_case_entities_with_their_window`: the 90-day timespan is asserted.
  - `test_query_budget_skips_the_rest`
  - `test_earlier_evidence_stays_current`
  - `test_new_templates_are_bounded`
- [x] Run, implement, run, commit.

### Task 3: Pipeline loop
**Files:** `services/pipeline.py`; test with the existing `WorkflowBase` and FakeGemini.

**Interfaces:**
- After the disposition, for a non-synthetic case with Log Analytics configured:
  - **Condition:** `requested_checks(inv.report)` is not empty and `case.follow_up` has fewer than 1 round.
  - **Transitions:** CONTEXT_COLLECTION_PENDING ("Hypotheses need follow-up checks: …"), then COLLECTING_CONTEXT, then INVESTIGATION_PENDING.
  - **Next:** `self.run(case_id, start_from="investigate", widen=widen)`.
- The existing widen step runs only when no follow-up was performed in this pass.

- [x] Write failing tests:
  - `test_unresolved_hypothesis_triggers_one_follow_up_round`: two investigations, and the follow-up KQL was called.
  - `test_follow_up_runs_at_most_once`: the model keeps asking, and investigations stay ≤ 3.
  - `test_failed_follow_up_still_reinvestigates`
- [x] Run, implement, run, commit.

### Task 4: Docs, version 0.13.0, checks, package.
