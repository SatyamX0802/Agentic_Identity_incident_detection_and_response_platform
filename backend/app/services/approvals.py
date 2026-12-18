"""Human Approval Gateway (Stage 12/13 governance boundary).

Integrity rules:
- Approval binds strictly to SHA-256 `action_fingerprint` over `(case_id, action_id, target_id, parameters, risk, policy_version)`.
- Non-self-approval enforced (`approver != requester`).
- Critical actions and protected targets need an administrator (`action_risk`).
- Expired, rejected, invalidated, or already-executed approvals cannot authorize execution.
- Duplicate pending requests for the same fingerprint are handled idempotently.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from app.config import AppConfig
from app.repositories.memory import (
    ApprovalRecord,
    CaseRecord,
    InMemoryStore,
    TimelineEventRecord,
)
from app.services import lifecycle as lc
from app.services.policy import POLICY_VERSION, evaluate_policy

DEFAULT_APPROVAL_TTL_MINUTES = 240
# Lifecycle states from which an analyst may request approval for a recommendation.
REQUESTABLE_STATES = frozenset(
    {lc.PENDING_ANALYST_REVIEW, lc.INCONCLUSIVE, lc.PENDING_APPROVAL, lc.APPROVED, lc.REJECTED}
)


def request_approval(
    store: InMemoryStore,
    config: AppConfig,
    *,
    case: CaseRecord,
    action_id: str,
    target_id: str,
    parameters: dict[str, Any],
    requester: str,
    requester_role: str,
    ttl_minutes: int = DEFAULT_APPROVAL_TTL_MINUTES,
    correlation_id: str | None = None,
) -> tuple[ApprovalRecord, dict[str, Any], bool]:
    """Create (or return existing pending) approval bound to exact action fingerprint."""
    if case.status not in REQUESTABLE_STATES:
        raise ValueError(
            f"Approval cannot be requested while the case is in {case.status}; "
            f"allowed states: {sorted(REQUESTABLE_STATES)}."
        )
    evidence = store.evidence.list_for_case(case.case_id)
    latest_inv = store.investigations.latest_for_case(case.case_id)
    policy_res = evaluate_policy(
        store,
        config,
        case=case,
        action_id=action_id,
        target_id=target_id,
        parameters=parameters,
        evidence=evidence,
        investigation=latest_inv,
    )
    if policy_res["lane"] == "deny":
        raise ValueError("Policy denied approval request: " + "; ".join(policy_res["reasons"]))

    fingerprint = policy_res["action_fingerprint"]
    risk = policy_res["risk_assessment"]["final_policy_risk"]
    now = datetime.now(UTC)

    with store.lock:
        # Binding: an approval is valid only for the exact (case, action, target, parameters) fingerprint.
        # Changing the parameters for the same action and target invalidates the earlier approval.
        for existing in store.approvals.list_for_case(case.case_id):
            if existing.status not in {"pending", "approved"}:
                continue
            if existing.status == "pending" and existing.expires_at <= now:
                existing.status = "expired"
                store.approvals.save(existing)
                continue
            if existing.action_fingerprint == fingerprint and existing.status == "pending":
                if case.status != lc.PENDING_APPROVAL:
                    lc.transition(
                        store, case, lc.PENDING_APPROVAL, actor=requester, actor_role=requester_role,
                        reason=f"Approval {existing.approval_id} is still waiting for a decision.",
                        reference=existing.approval_id, correlation_id=correlation_id,
                    )
                return existing, policy_res, True
            if (existing.action_id, existing.target_id) == (action_id, target_id.strip()) and existing.action_fingerprint != fingerprint:
                existing.status = "invalidated"
                existing.decision_reason = "Superseded: parameters or risk changed."
                store.approvals.save(existing)
                store.record_audit(
                    actor=requester, role=requester_role, case_id=case.case_id, operation="approval_invalidated",
                    target=existing.approval_id, result="invalidated",
                    reason="Parameters or risk changed for the same action and target.", correlation_id=correlation_id,
                )

        approval = ApprovalRecord(
            approval_id=f"apr_{uuid.uuid4().hex[:10]}",
            case_id=case.case_id,
            action_id=action_id,
            target_id=target_id.strip(),
            parameters=dict(parameters),
            risk=risk,
            policy_version=POLICY_VERSION,
            action_fingerprint=fingerprint,
            requester=requester,
            approver=None,
            requested_at=now,
            expires_at=now + timedelta(minutes=ttl_minutes),
            decided_at=None,
            status="pending",
            decision_reason=None,
            action_risk=policy_res["action_risk"],
        )
        store.approvals.save(approval)

        case.timeline.append(
            TimelineEventRecord(
                event_id=f"tl_apr_{len(case.timeline)+1:03d}",
                timestamp=now,
                stage="approval_requested",
                actor=requester,
                summary=f"Requested human approval ({approval.approval_id}) for {action_id} on {target_id}.",
            )
        )
        store.cases.save(case)
        if case.status != lc.PENDING_APPROVAL:
            lc.transition(
                store, case, lc.PENDING_APPROVAL, actor=requester, actor_role=requester_role,
                reason=f"Approval {approval.approval_id} requested for {action_id} on {target_id}.",
                reference=approval.approval_id, correlation_id=correlation_id,
            )
        store.record_audit(
            actor=requester,
            role=requester_role,
            case_id=case.case_id,
            operation="approval_requested",
            target=approval.approval_id,
            result="pending",
            reason=f"action={action_id}, target={target_id}, risk={risk}",
            correlation_id=correlation_id,
        )
        return approval, policy_res, False


def decide_approval(
    store: InMemoryStore,
    *,
    approval_id: str,
    decision: str,  # "approved" | "rejected"
    reason: str,
    approver: str,
    approver_role: str,
    correlation_id: str | None = None,
) -> ApprovalRecord:
    """Approve or reject a pending approval with expiry and non-self-approval checks."""
    if decision not in {"approved", "rejected"}:
        raise ValueError("Decision must be 'approved' or 'rejected'.")

    now = datetime.now(UTC)
    with store.lock:
        approval = store.approvals.get_by_id(approval_id)
        if approval is None:
            raise KeyError("Approval request not found.")

        if approval.status != "pending":
            raise ValueError(f"Approval is already in terminal/non-pending state '{approval.status}'.")

        if approval.expires_at <= now:
            approval.status = "expired"
            approval.decision_reason = "Approval expired prior to decision."
            store.approvals.save(approval)
            store.record_audit(
                actor=approver,
                role=approver_role,
                case_id=approval.case_id,
                operation="approval_expired",
                target=approval.approval_id,
                result="expired",
                correlation_id=correlation_id,
            )
            raise ValueError("Approval request has expired and cannot be approved.")

        if decision == "approved" and approver.strip().lower() == approval.requester.strip().lower():
            store.record_audit(
                actor=approver,
                role=approver_role,
                case_id=approval.case_id,
                operation="approval_self_approve_blocked",
                target=approval.approval_id,
                result="denied",
                reason="Self-approval is prohibited by policy.",
                correlation_id=correlation_id,
            )
            raise PermissionError("Self-approval is prohibited: a different reviewer must approve this action.")

        if decision == "approved" and approval.action_risk == "Critical" and approver_role != "admin":
            raise PermissionError("Only an administrator can approve a critical action or an action on a protected target.")

        approval.status = decision
        approval.approver = approver
        approval.decided_at = now
        approval.decision_reason = reason.strip()
        store.approvals.save(approval)

        case = store.cases.get_by_id(approval.case_id)
        if case is not None:
            case.timeline.append(
                TimelineEventRecord(
                    event_id=f"tl_dec_{len(case.timeline)+1:03d}",
                    timestamp=now,
                    stage=f"approval_{decision}",
                    actor=approver,
                    summary=f"Approval {approval.approval_id} {decision} by {approver}: {reason.strip()}",
                )
            )
            store.cases.save(case)
            statuses = {a.status for a in store.approvals.list_for_case(case.case_id)}
            if case.status == lc.PENDING_APPROVAL and "pending" not in statuses:
                lc.transition(
                    store, case, lc.APPROVED if "approved" in statuses else lc.REJECTED,
                    actor=approver, actor_role=approver_role,
                    reason=f"Approval {approval.approval_id} {decision}: {reason.strip()}",
                    reference=approval.approval_id, correlation_id=correlation_id,
                )

        store.record_audit(
            actor=approver,
            role=approver_role,
            case_id=approval.case_id,
            operation=f"approval_{decision}",
            target=approval.approval_id,
            result=decision,
            reason=reason.strip(),
            correlation_id=correlation_id,
        )
        return approval
