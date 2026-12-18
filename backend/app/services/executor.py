"""Controlled executor and verification (stages 5 and 6 of the workflow).

- Immediately before execution it re-evaluates the gate (catalog, parameters, protected targets, kill switch, rate
  limits), the approval and its fingerprint, and the idempotency key.
- Authorization is either a matching human approval or, for the system actor only, the gate's automatic lane.
- Every action goes through `IsolatedWriteAdapter`, which reads provider state before and after the write.
- Recovery is guided, not automatic: it records what a person did.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from app.config import AppConfig
from app.integrations.http_base import (
    CATEGORY_PERMISSION,
    CATEGORY_TRANSPORT,
    CATEGORY_UNAVAILABLE,
    ProviderIntegrationError,
)
from app.integrations.write_adapters import IsolatedWriteAdapter
from app.repositories.memory import (
    ActionExecutionRecord,
    ApprovalRecord,
    CaseRecord,
    InMemoryStore,
    TimelineEventRecord,
)
from app.services import lifecycle as lc
from app.services.action_catalog import ACTION_CATALOG
from app.services.policy import evaluate_policy
from app.services.write_access import required_access

# Provider result -> (status, verification_status). None: accepted, still in progress.
VERIFICATION_RESULT = {
    True: ("verified", "verified_by_provider"),
    False: ("verification_failed", "mismatch"),
    None: ("submitted", "pending"),
}
EXECUTABLE_STATES = frozenset({lc.APPROVED, lc.PENDING_APPROVAL, lc.PENDING_ANALYST_REVIEW})


def compute_idempotency_key(case_id: str, action_id: str, target_id: str, parameters: dict[str, Any]) -> str:
    material = json.dumps(
        {"case_id": case_id, "action_id": action_id, "target_id": target_id.strip(), "parameters": parameters},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


def _check_approval(
    store: InMemoryStore, approval: ApprovalRecord | None, case_id: str, fingerprint: str, now: datetime
) -> None:
    if approval is None or approval.case_id != case_id:
        raise PermissionError("Approval ID not found for this case.")
    if approval.status != "approved":
        raise PermissionError(f"Approval is not approved (current status: '{approval.status}').")
    if approval.expires_at <= now:
        approval.status = "expired"
        store.approvals.save(approval)
        raise PermissionError("Approval has expired and cannot authorize execution.")
    if approval.action_fingerprint != fingerprint:
        raise PermissionError("Approval fingerprint mismatch: action, target, parameters, or risk changed after approval.")


def _execute_live(
    adapter: IsolatedWriteAdapter, action_id: str, parameters: dict[str, Any]
) -> tuple[str, str, dict[str, Any], dict[str, Any]]:
    """Read state, write once, read back. Returns (status, verification, prior state, observed state)."""
    prior: dict[str, Any] = {}

    def refused(exc: Exception) -> dict[str, Any]:
        """Error details; a permission refusal also names the access to grant."""
        if getattr(exc, "category", None) != CATEGORY_PERMISSION:
            return {}
        return {"required_access": required_access(action_id), "identity": adapter.identity}

    try:
        missing = adapter.missing_permissions(action_id)
        if missing:
            return "failed", "not_run", prior, {
                "error": f"The executor app lacks {', '.join(missing)}, so nothing was changed.",
                "required_access": required_access(action_id, missing), "identity": adapter.identity,
            }
        prior = adapter.read_state(action_id, parameters)
    except Exception as exc:  # noqa: BLE001 - nothing was written
        return "failed", "not_run", prior, {"error": f"State could not be read, so nothing was changed: {exc}", **refused(exc)}
    try:
        receipt = adapter.execute_containment(action_id, parameters)
    except Exception as exc:  # noqa: BLE001 - the outcome must always be recorded
        # After a timeout, dropped connection, 5xx or unexpected error the write may still have taken effect.
        uncertain = getattr(exc, "category", CATEGORY_UNAVAILABLE) in {CATEGORY_TRANSPORT, CATEGORY_UNAVAILABLE}
        return ("unknown" if uncertain else "failed", "unknown" if uncertain else "not_run", prior,
                {"error": str(exc), **refused(exc)})
    try:
        contained, observed = adapter.verify(action_id, parameters, prior, receipt)
    except Exception as exc:  # noqa: BLE001 - the write was accepted
        return "submitted", "unknown", prior, {"error": f"Write accepted, read-back failed: {exc}", **receipt}
    return *VERIFICATION_RESULT[contained], prior, observed


def execute_controlled_action(
    store: InMemoryStore,
    config: AppConfig,
    *,
    case_id: str,
    action_id: str,
    target_id: str,
    parameters: dict[str, Any],
    approval_id: str | None,
    actor: str,
    actor_role: str,
    correlation_id: str | None = None,
    write_adapter: Any = None,
) -> tuple[ActionExecutionRecord, bool]:
    """Execute one authorized catalog action and verify it.

    Lifecycle: → RESPONSE_PENDING → VERIFYING → PENDING_APPROVAL (other requests waiting) or PENDING_ANALYST_REVIEW,
    or FAILED when the provider rejected the action.
    """
    now = datetime.now(UTC)
    with store.lock:
        case = store.cases.get_by_id(case_id)
        if case is None:
            raise KeyError("Case not found.")
        evidence = store.evidence.list_for_case(case_id)
        latest_inv = store.investigations.latest_for_case(case_id)
        policy = evaluate_policy(store, config, case=case, action_id=action_id, target_id=target_id,
                                 parameters=parameters, evidence=evidence, investigation=latest_inv)
        if not policy["eligible_for_execution"]:
            store.record_audit(actor=actor, role=actor_role, case_id=case_id, operation="action_execution_denied",
                               target=f"{action_id}:{target_id}", result="denied",
                               reason="; ".join(policy["reasons"]), correlation_id=correlation_id)
            raise PermissionError("Policy denied execution: " + "; ".join(policy["reasons"]))

        idem_key = compute_idempotency_key(case_id, action_id, target_id, parameters)
        existing_exec = store.executions.get_by_idempotency_key(idem_key)
        # Only a person may repeat an action whose outcome is uncertain.
        settled = {"verified", "submitted"} if approval_id else {"verified", "submitted", "verification_failed", "unknown"}
        if existing_exec is not None and existing_exec.status in settled:
            return existing_exec, True

        approval = store.approvals.get_by_id(approval_id) if approval_id else None
        if approval_id is None:
            if policy["lane"] != "auto_execute" or actor_role != "system":
                raise PermissionError("An approved approval is required before executing this action.")
            allowed_states = frozenset({lc.RECOMMENDATION_READY, lc.PENDING_ANALYST_REVIEW})
        else:
            _check_approval(store, approval, case_id, policy["action_fingerprint"], now)
            allowed_states = EXECUTABLE_STATES
        if case.status not in allowed_states:
            raise ValueError(f"The case cannot run a response while it is {case.status}.")

        spec = ACTION_CATALOG[action_id]
        exec_id = f"act_{uuid.uuid4().hex[:10]}"
        lc.transition(store, case, lc.RESPONSE_PENDING, actor=actor, actor_role=actor_role,
                      reason=f"Executing {action_id} on {target_id}.",
                      reference=approval_id or policy["policy_version"], correlation_id=correlation_id)

    # Provider call (outside the lock).
    state_history = ["requested", "validated", "authorized", "submitted"]
    adapter = write_adapter or IsolatedWriteAdapter(config)
    final_status, verification_status, prior_state, observed_state = _execute_live(adapter, action_id, parameters)
    state_history.append(final_status)
    incident_name = case.provider_metadata.get("incident_name")
    if incident_name:
        message = (f"AIIR response {exec_id}: {action_id} on {target_id}. Result: {final_status}, "
                   f"verification: {verification_status}. Authorized by: {approval.approver if approval else 'automatic policy lane'}.")
        try:
            adapter.comment_incident(incident_name, message)
            observed_state["sentinel_comment"] = "added"
        except Exception as exc:  # noqa: BLE001 - a failed comment never changes the recorded result
            observed_state["sentinel_comment"] = getattr(exc, "category", type(exc).__name__)

    with store.lock:
        record = ActionExecutionRecord(
            execution_id=exec_id, case_id=case_id, action_id=action_id, target_id=target_id.strip(),
            parameters=dict(parameters), idempotency_key=idem_key, approval_id=approval_id,
            action_fingerprint=policy["action_fingerprint"], status=final_status, state_history=state_history,
            verification_status=verification_status, prior_state=prior_state, observed_state=observed_state,
            executed_by=actor, reversible=spec.reversible, recovery_notes=spec.recovery_notes,
            recovery_status=None, created_at=now, updated_at=datetime.now(UTC),
        )
        store.executions.save(record)
        if approval and final_status != "failed":
            approval.status = "executed"
            store.approvals.save(approval)
        store.record_audit(actor=actor, role=actor_role, case_id=case_id,
                           operation="action_executed_live",
                           target=exec_id, result=final_status,
                           reason=f"action={action_id}, target={target_id}, verification={verification_status}",
                           correlation_id=correlation_id)
        if final_status == "failed":
            lc.transition(store, case, lc.FAILED, actor="system.executor", reason=f"Response {exec_id} failed.",
                          reference=exec_id, error="response_failed", correlation_id=correlation_id)
        else:
            lc.transition(store, case, lc.VERIFYING, actor="system.verifier",
                          reason=f"Verifying {action_id}: {verification_status}.", reference=exec_id,
                          correlation_id=correlation_id)
            waiting = any(a.status == "pending" for a in store.approvals.list_for_case(case_id))
            lc.transition(store, case, lc.PENDING_APPROVAL if waiting else lc.PENDING_ANALYST_REVIEW, actor="system.verifier",
                          reason=f"Response recorded ({final_status}, verification={verification_status}).",
                          reference=exec_id, correlation_id=correlation_id)
        return record, False


def execute_guided_recovery(
    store: InMemoryStore,
    *,
    execution_id: str,
    reason: str,
    confirm_risk_acknowledged: bool,
    actor: str,
    actor_role: str,
    correlation_id: str | None = None,
) -> ActionExecutionRecord:
    """Action-specific Guided Recovery with reversibility and safety checks."""
    now = datetime.now(UTC)
    with store.lock:
        rec = store.executions.get_by_id(execution_id)
        if rec is None:
            raise KeyError("Action execution record not found.")

        if rec.reversible == "no":
            raise ValueError(
                f"Action '{rec.action_id}' is not reversible ({rec.recovery_notes}). No universal rollback exists."
            )

        if not confirm_risk_acknowledged:
            raise ValueError(
                f"Recovery preconditions & risk must be explicitly acknowledged: {rec.recovery_notes}"
            )

        if rec.status not in {"verified", "submitted"}:
            raise ValueError(f"Recovery is only supported for verified actions (current status: '{rec.status}').")

        if rec.recovery_status == "recovery_recorded_not_verified":
            return rec

        rec.recovery_status = "recovery_recorded_not_verified"
        rec.updated_at = now
        store.executions.save(rec)

        case = store.cases.get_by_id(rec.case_id)
        if case is not None:
            case.updated_at = now
            case.timeline.append(
                TimelineEventRecord(
                    event_id=f"tl_rec_{len(case.timeline)+1:03d}",
                    timestamp=now,
                    stage="guided_recovery",
                    actor=actor,
                    summary=(
                        f"Guided recovery {rec.recovery_status} for {rec.action_id} ({rec.execution_id}): "
                        f"{reason.strip()}"
                    ),
                )
            )
            store.cases.save(case)

        store.record_audit(
            actor=actor,
            role=actor_role,
            case_id=rec.case_id,
            operation="guided_recovery_executed",
            target=rec.execution_id,
            result=rec.recovery_status,
            reason=reason.strip(),
            correlation_id=correlation_id,
        )
        return rec


def close_sentinel_incident(
    store: InMemoryStore,
    config: AppConfig,
    case: CaseRecord,
    *,
    classification: str,
    comment: str,
    actor: str,
    actor_role: str,
    correlation_id: str | None = None,
    write_adapter: IsolatedWriteAdapter | None = None,
) -> dict[str, Any]:
    """Close the case's Sentinel incident with the analyst's classification, then read it back."""
    adapter = write_adapter or IsolatedWriteAdapter(config)
    try:
        closed = adapter.close_incident(case.provider_metadata["incident_name"], classification, comment)
        outcome: dict[str, Any] = {"status": "closed" if closed else "unknown"}
    except ProviderIntegrationError as exc:
        uncertain = exc.category in {CATEGORY_TRANSPORT, CATEGORY_UNAVAILABLE}
        outcome = {"status": "unknown" if uncertain else "failed", "error": str(exc)}
        if exc.category == CATEGORY_PERMISSION:
            outcome |= {"required_access": required_access("close_sentinel_incident"), "identity": adapter.identity}
    store.record_audit(actor=actor, role=actor_role, case_id=case.case_id, operation="sentinel_incident_close",
                       target=case.provider_incident_id or case.case_id, result=outcome["status"],
                       reason=outcome.get("error", classification)[:500], correlation_id=correlation_id)
    return outcome
