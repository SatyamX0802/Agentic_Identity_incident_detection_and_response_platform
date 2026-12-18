"""Incident pipeline: drives a case through the lifecycle from triage to disposition.

TRIAGE_PENDING → TRIAGING → CONTEXT_COLLECTION_PENDING → COLLECTING_CONTEXT → INVESTIGATION_PENDING
→ (investigator) INVESTIGATING ↔ INVESTIGATION_VALIDATION → RISK_ASSESSMENT → POLICY_EVALUATION
→ RECOMMENDATION_READY → automatic lane (executor) → PENDING_APPROVAL (human lane) | PENDING_ANALYST_REVIEW
POLICY_EVALUATION → CONTEXT_COLLECTION_PENDING once, with a wider evidence window, when the evidence is too weak
                  → INCONCLUSIVE
Any unexpected exception → FAILED with `pipeline_error` (the incident stays visible and recoverable).

Execution modes (PIPELINE_EXECUTION):
- background: a small worker pool processes submissions. On Cloud Run this needs CPU allocated outside
  requests (`--no-cpu-throttling`) and a single instance (state is in process memory).
- inline: runs synchronously inside the request (tests, local debugging).
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any

import httpx

from app.config import AppConfig
from app.core.logging import log_event
from app.integrations.sentinel import SentinelClient
from app.repositories.memory import (
    CaseRecord,
    EvidenceRecord,
    InMemoryStore,
    InvestigationRecord,
    TriageRecord,
)
from app.services import lifecycle as lc
from app.services.approvals import request_approval
from app.services.collector import collect_context_for_case, collect_follow_up
from app.services.executor import compute_idempotency_key, execute_controlled_action
from app.services.follow_up import MAX_FOLLOW_UP_ROUNDS, requested_checks
from app.services.incident_policy import assess_incident_risk, evaluate_disposition
from app.services.investigator import run_investigation
from app.services.policy import evaluate_policy
from app.services.sentinel_ingest import refresh_from_sentinel
from app.services.triage import run_bounded_triage
from app.services.vertex_ai import VertexAIService

logger = logging.getLogger("aiir.pipeline")
STAGES = ("triage", "collect", "investigate")
SYSTEM = "system.pipeline"


class IncidentPipeline:
    def __init__(
        self,
        store: InMemoryStore,
        config: AppConfig,
        *,
        vertex_service: VertexAIService | None = None,
        http_client_provider: Callable[[], httpx.Client | None] = lambda: None,
    ) -> None:
        self.store = store
        self.config = config
        self.vertex_service = vertex_service or VertexAIService(config)
        self.http_client_provider = http_client_provider
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="aiir-pipeline")
        self._inflight: set[str] = set()
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ submission
    def submit(
        self,
        case_id: str,
        *,
        start_from: str = "triage",
        correlation_id: str | None = None,
        requested_by: tuple[str, str] | None = None,
        refresh: bool = False,
    ) -> bool:
        """Queue (or run inline) the pipeline for a case. Returns False if it is already in flight.

        refresh=True re-reads the incident's entities and alerts from Sentinel first (analyst-requested runs).
        """
        if start_from not in STAGES:
            raise ValueError(f"Unknown pipeline stage '{start_from}'.")
        with self._lock:
            if case_id in self._inflight:
                return False
            self._inflight.add(case_id)
        case = self.store.cases.get_by_id(case_id)
        if case is not None:
            case.investigation_status = "queued"
        if self.config.pipeline_execution == "inline":
            self._run_guarded(case_id, start_from, correlation_id, requested_by, refresh)
        else:
            self._executor.submit(self._run_guarded, case_id, start_from, correlation_id, requested_by, refresh)
        return True

    def is_inflight(self, case_id: str) -> bool:
        with self._lock:
            return case_id in self._inflight

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)

    def _run_guarded(
        self, case_id: str, start_from: str, correlation_id: str | None, requested_by: tuple[str, str] | None = None,
        refresh: bool = False,
    ) -> None:
        try:
            self.run(case_id, start_from=start_from, correlation_id=correlation_id, requested_by=requested_by,
                     refresh=refresh)
        finally:
            with self._lock:
                self._inflight.discard(case_id)

    # ------------------------------------------------------------------ execution
    def _t(self, case: Any, state: str, reason: str, **kw: Any) -> None:
        lc.transition(self.store, case, state, actor=kw.pop("actor", SYSTEM), reason=reason, **kw)

    def _apply_triage(self, case: CaseRecord, triage: TriageRecord) -> None:
        with self.store.lock:
            case.triage = triage
            case.entities = triage.extracted_facts
            case.severity = triage.initial_severity
            case.priority = triage.initial_priority

    def run(
        self,
        case_id: str,
        *,
        start_from: str = "triage",
        correlation_id: str | None = None,
        requested_by: tuple[str, str] | None = None,
        widen: bool = False,
        refresh: bool = False,
    ) -> None:
        case = self.store.cases.get_by_id(case_id)
        if case is None:
            return
        stage = "start"
        try:
            if refresh:
                stage = "sentinel_refresh"
                added = refresh_from_sentinel(self.store, self.config, case, actor=SYSTEM,
                                              http_client=self.http_client_provider())
                if added and start_from != "triage":
                    self._apply_triage(case, run_bounded_triage(case))
                    if start_from == "investigate":
                        self._t(case, lc.CONTEXT_COLLECTION_PENDING,
                                "Sentinel has new entities; collecting evidence for them before investigating.",
                                correlation_id=correlation_id)
                        start_from = "collect"
            if start_from == "triage":
                stage = "triage"
                if requested_by:
                    self._t(case, lc.TRIAGING, f"Investigation requested by {requested_by[0]}; triage started.",
                            actor=requested_by[0], actor_role=requested_by[1], correlation_id=correlation_id)
                else:
                    self._t(case, lc.TRIAGING, "Automatic investigation; triage started.", correlation_id=correlation_id)
                triage = run_bounded_triage(case)
                self._apply_triage(case, triage)
                self._t(case, lc.CONTEXT_COLLECTION_PENDING,
                        f"Triage complete: type={triage.incident_type}, severity={triage.initial_severity}.",
                        reference=triage.triage_id, correlation_id=correlation_id)
            if start_from in {"triage", "collect"}:
                stage = "collect"
                self._t(case, lc.COLLECTING_CONTEXT, "Read-only evidence collection started.", correlation_id=correlation_id)
                records, gaps = collect_context_for_case(
                    self.store, case, actor=SYSTEM, actor_role="system", config=self.config,
                    http_client=self.http_client_provider(), correlation_id=correlation_id, widen=widen,
                )
                self._t(case, lc.INVESTIGATION_PENDING,
                        f"Collected {len(records)} evidence record(s); {len(gaps)} gap(s).",
                        reference=records[0].collection_run_id if records else None, correlation_id=correlation_id)

            stage = "investigate"
            inv = run_investigation(self.store, self.config, case, actor="system.investigator",
                                    vertex_service=self.vertex_service, correlation_id=correlation_id)
            if inv.status != "completed":
                return  # investigator already moved the case to FAILED with the error category

            stage = "risk"
            evidence = self.store.evidence.list_for_case(case.case_id)
            self._t(case, lc.RISK_ASSESSMENT, f"Validated report {inv.investigation_id} accepted (verdict={inv.verdict}).",
                    reference=inv.investigation_id, correlation_id=correlation_id)
            risk = assess_incident_risk(case, evidence, inv)

            stage = "policy"
            self._t(case, lc.POLICY_EVALUATION, f"Deterministic risk={risk['deterministic_risk']}.",
                    correlation_id=correlation_id)
            disposition = evaluate_disposition(case, evidence, inv, risk)
            disposition["investigation_id"] = inv.investigation_id
            disposition["evaluated_at"] = datetime.now(UTC).isoformat()
            disposition["actions"] = self._gate_actions(case, evidence, inv)
            with self.store.lock:
                case.disposition = disposition
            self.store.record_audit(actor="system.policy", role="system", case_id=case.case_id,
                                    operation="disposition_evaluated", target=disposition["policy_version"],
                                    result=disposition["decision"], reason="; ".join(disposition["reasons"])[:500],
                                    correlation_id=correlation_id)

            can_widen = SentinelClient(self.config).log_analytics_configured()
            checks = requested_checks((inv.report or {}).get("llm"))
            rounds = (case.follow_up or {}).get("rounds", 0)
            if checks and can_widen and rounds < MAX_FOLLOW_UP_ROUNDS:
                stage = "follow_up"
                self._t(case, lc.CONTEXT_COLLECTION_PENDING, f"Hypotheses need follow-up checks: {', '.join(checks)}.",
                        reference=inv.investigation_id, correlation_id=correlation_id)
                self._t(case, lc.COLLECTING_CONTEXT, "Follow-up collection started (read-only, budgeted).",
                        correlation_id=correlation_id)
                outcome = collect_follow_up(self.store, case, checks, config=self.config,
                                            http_client=self.http_client_provider(), correlation_id=correlation_id)
                with self.store.lock:
                    history = (case.follow_up or {}).get("history", [])
                    case.follow_up = {"rounds": rounds + 1, "history": [
                        *history, {"investigation_id": inv.investigation_id, "requested": checks, **outcome}]}
                self._t(case, lc.INVESTIGATION_PENDING,
                        f"Follow-up ran {len(outcome['checks_run'])} check(s), {outcome['queries']} quer(ies), "
                        f"{outcome['records']} record(s); {len(outcome['skipped'])} skipped.", correlation_id=correlation_id)
                self.run(case_id, start_from="investigate", correlation_id=correlation_id, widen=widen)
                return
            if disposition["needs_more_evidence"] and can_widen and not widen:
                self._t(case, lc.CONTEXT_COLLECTION_PENDING, "Evidence is too weak; collecting again with a wider window.",
                        reference=inv.investigation_id, correlation_id=correlation_id)
                self.run(case_id, start_from="collect", correlation_id=correlation_id, widen=True)
                return
            if disposition["decision"] == "inconclusive":
                self._t(case, lc.INCONCLUSIVE, "Investigation inconclusive; analyst decision required.",
                        reference=inv.investigation_id, correlation_id=correlation_id)
                return
            self._t(case, lc.RECOMMENDATION_READY,
                    f"{len((inv.report or {}).get('recommendations') or [])} recommendation(s) ready.",
                    reference=inv.investigation_id, correlation_id=correlation_id)
            stage = "respond"
            self._run_automatic_actions(case, disposition["actions"], correlation_id)
            if case.status != lc.PENDING_ANALYST_REVIEW:
                self._t(case, lc.PENDING_ANALYST_REVIEW, "; ".join(disposition["reasons"]) or "Analyst review required.",
                        reference=inv.investigation_id, correlation_id=correlation_id)
            self._request_human_approvals(case, disposition["actions"], correlation_id)
        except Exception as exc:  # noqa: BLE001 - every failure must leave the case visible and recoverable
            log_event(logger, logging.ERROR, "Pipeline stage failed", operation=f"pipeline:{stage}",
                      result="error", error_type=type(exc).__name__)
            with self.store.lock:
                case.last_error = {"stage": stage, "category": "pipeline_error", "detail": f"{type(exc).__name__}: {str(exc)[:200]}",
                                   "at": datetime.now(UTC).isoformat()}
                if case.investigation_status in {"queued", "running"}:
                    case.investigation_status = "failed"
            if lc.can_transition(case, lc.FAILED):
                self._t(case, lc.FAILED, f"Pipeline stage '{stage}' failed.", error="pipeline_error",
                        correlation_id=correlation_id)

    # ------------------------------------------------------------------ gate and response
    def _gate_actions(self, case: CaseRecord, evidence: list[EvidenceRecord], inv: InvestigationRecord) -> list[dict[str, Any]]:
        """Evaluate every proposed action separately."""
        gated = []
        for rec in (inv.report or {}).get("recommendations") or []:
            result = evaluate_policy(
                self.store, self.config, case=case, action_id=rec["action_id"], target_id=rec["target_id"],
                parameters=rec["parameters"], evidence=evidence, investigation=inv,
            )
            gated.append({
                **{k: rec[k] for k in ("action_id", "target_id", "parameters")},
                **{k: result[k] for k in ("lane", "decision", "action_risk", "eligible_for_execution", "automatic_checks")},
                "reasons": [rec["problem"]] if rec["problem"] else result["reasons"],
            })
        return gated

    def _run_automatic_actions(self, case: CaseRecord, actions: list[dict[str, Any]], correlation_id: str | None) -> None:
        for action in actions:
            if action["lane"] != "auto_execute" or not action["eligible_for_execution"]:
                continue
            try:
                execute_controlled_action(
                    self.store, self.config, case_id=case.case_id, action_id=action["action_id"], target_id=action["target_id"],
                    parameters=action["parameters"], approval_id=None, actor=SYSTEM, actor_role="system",
                    correlation_id=correlation_id,
                )
            except PermissionError as exc:  # the gate closed in the meantime; the denial is already audited
                action["reasons"] = [str(exc)]
            if case.status == lc.FAILED:
                self._t(case, lc.PENDING_ANALYST_REVIEW, "Automatic response failed; analyst review.", correlation_id=correlation_id)

    def _request_human_approvals(self, case: CaseRecord, actions: list[dict[str, Any]], correlation_id: str | None) -> None:
        for action in actions:
            request = {k: action[k] for k in ("action_id", "target_id", "parameters")}
            done = self.store.executions.get_by_idempotency_key(compute_idempotency_key(case.case_id, *request.values()))
            if action["lane"] == "human_approval" and done is None:
                request_approval(self.store, self.config, case=case, **request, requester="system.response_planner",
                                 requester_role="system", correlation_id=correlation_id)
