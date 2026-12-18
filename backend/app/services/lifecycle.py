"""Central incident lifecycle state machine (single owner of `CaseRecord.status`).

Every state change in the application goes through `transition()`, which:
- validates the transition against `TRANSITIONS`,
- enforces the guard that the system never resolves an incident (only a person, or a mirrored Sentinel close),
- appends an immutable `LifecycleEventRecord` (previous/new state, actor, reason, reference, error),
- mirrors the event into the case timeline and the audit log.

No other module assigns `case.status` directly.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from app.repositories.memory import (
    CaseRecord,
    InMemoryStore,
    LifecycleEventRecord,
    TimelineEventRecord,
)

RECEIVED = "RECEIVED"
NORMALIZING = "NORMALIZING"
TRIAGE_PENDING = "TRIAGE_PENDING"
TRIAGING = "TRIAGING"
CONTEXT_COLLECTION_PENDING = "CONTEXT_COLLECTION_PENDING"
COLLECTING_CONTEXT = "COLLECTING_CONTEXT"
INVESTIGATION_PENDING = "INVESTIGATION_PENDING"
INVESTIGATING = "INVESTIGATING"
INVESTIGATION_VALIDATION = "INVESTIGATION_VALIDATION"
RISK_ASSESSMENT = "RISK_ASSESSMENT"
POLICY_EVALUATION = "POLICY_EVALUATION"
RECOMMENDATION_READY = "RECOMMENDATION_READY"
PENDING_ANALYST_REVIEW = "PENDING_ANALYST_REVIEW"
PENDING_APPROVAL = "PENDING_APPROVAL"
APPROVED = "APPROVED"
REJECTED = "REJECTED"
RESPONSE_PENDING = "RESPONSE_PENDING"
VERIFYING = "VERIFYING"
RESOLVED = "RESOLVED"
FAILED = "FAILED"
INCONCLUSIVE = "INCONCLUSIVE"

TRANSITIONS: dict[str, frozenset[str]] = {
    RECEIVED: frozenset({NORMALIZING, FAILED}),
    NORMALIZING: frozenset({TRIAGE_PENDING, FAILED}),
    TRIAGE_PENDING: frozenset({TRIAGING, FAILED}),
    TRIAGING: frozenset({CONTEXT_COLLECTION_PENDING, FAILED}),
    CONTEXT_COLLECTION_PENDING: frozenset({COLLECTING_CONTEXT, FAILED}),
    COLLECTING_CONTEXT: frozenset({INVESTIGATION_PENDING, FAILED}),
    # CONTEXT_COLLECTION_PENDING = a reinvestigation found new Sentinel entities, so evidence is collected for them first.
    INVESTIGATION_PENDING: frozenset({INVESTIGATING, CONTEXT_COLLECTION_PENDING, FAILED}),
    INVESTIGATING: frozenset({INVESTIGATION_VALIDATION, FAILED}),
    # INVESTIGATING again = the single controlled correction retry after a validation failure.
    INVESTIGATION_VALIDATION: frozenset({RISK_ASSESSMENT, INVESTIGATING, FAILED}),
    RISK_ASSESSMENT: frozenset({POLICY_EVALUATION, FAILED}),
    # CONTEXT_COLLECTION_PENDING = the single automatic reinvestigation with a wider evidence window.
    POLICY_EVALUATION: frozenset({RECOMMENDATION_READY, INCONCLUSIVE, CONTEXT_COLLECTION_PENDING, FAILED}),
    # RESPONSE_PENDING directly = the automatic lane for pre-approved low-impact actions.
    RECOMMENDATION_READY: frozenset({PENDING_ANALYST_REVIEW, RESOLVED, RESPONSE_PENDING}),
    PENDING_ANALYST_REVIEW: frozenset(
        {PENDING_APPROVAL, RESOLVED, INVESTIGATION_PENDING, CONTEXT_COLLECTION_PENDING, RESPONSE_PENDING}
    ),
    INCONCLUSIVE: frozenset({PENDING_APPROVAL, RESOLVED, INVESTIGATION_PENDING, CONTEXT_COLLECTION_PENDING}),
    FAILED: frozenset(
        {TRIAGE_PENDING, CONTEXT_COLLECTION_PENDING, INVESTIGATION_PENDING, PENDING_ANALYST_REVIEW, RESOLVED}
    ),
    PENDING_APPROVAL: frozenset({APPROVED, REJECTED, RESPONSE_PENDING, PENDING_ANALYST_REVIEW}),
    APPROVED: frozenset({RESPONSE_PENDING, PENDING_APPROVAL, PENDING_ANALYST_REVIEW}),
    REJECTED: frozenset({PENDING_APPROVAL, PENDING_ANALYST_REVIEW, RESOLVED}),
    RESPONSE_PENDING: frozenset({VERIFYING, FAILED}),
    VERIFYING: frozenset({PENDING_ANALYST_REVIEW, PENDING_APPROVAL, FAILED}),
    RESOLVED: frozenset({PENDING_ANALYST_REVIEW, INVESTIGATION_PENDING}),
}

TERMINAL_STATES = frozenset({RESOLVED})
ACTIVE_PIPELINE_STATES = frozenset(
    {
        RECEIVED,
        NORMALIZING,
        TRIAGE_PENDING,
        TRIAGING,
        CONTEXT_COLLECTION_PENDING,
        COLLECTING_CONTEXT,
        INVESTIGATION_PENDING,
        INVESTIGATING,
        INVESTIGATION_VALIDATION,
        RISK_ASSESSMENT,
        POLICY_EVALUATION,
    }
)
REVIEW_STATES = frozenset({PENDING_ANALYST_REVIEW, INCONCLUSIVE, FAILED, REJECTED})
HUMAN_ROLES = frozenset({"admin", "analyst"})
# Mirrors a status a person set in Microsoft Sentinel; never a decision the platform makes.
PROVIDER_ROLE = "provider"
# States where an automated step is running; a Sentinel status change waits until it ends.
BUSY_STATES = (ACTIVE_PIPELINE_STATES - {TRIAGE_PENDING}) | {RESPONSE_PENDING, VERIFYING}

# Analyst-facing actions → target state, allowed source states.
ANALYST_ACTIONS: dict[str, tuple[str, frozenset[str]]] = {
    # Start the on-demand investigation of a newly received incident (pipeline performs the transition).
    "investigate": (TRIAGING, frozenset({TRIAGE_PENDING})),
    "resolve": (RESOLVED, frozenset({PENDING_ANALYST_REVIEW, INCONCLUSIVE, FAILED, REJECTED})),
    "reinvestigate": (INVESTIGATION_PENDING, frozenset({PENDING_ANALYST_REVIEW, INCONCLUSIVE, FAILED, RESOLVED})),
    "recollect": (CONTEXT_COLLECTION_PENDING, frozenset({PENDING_ANALYST_REVIEW, INCONCLUSIVE, FAILED})),
    "return_to_review": (
        PENDING_ANALYST_REVIEW,
        frozenset({FAILED, REJECTED, APPROVED, PENDING_APPROVAL, RESOLVED}),
    ),
}


class InvalidTransitionError(ValueError):
    """Requested state change is not in the transition table."""


class LifecycleGuardError(PermissionError):
    """Requested state change violates a source/actor safety guard."""


def _is_human(actor_role: str) -> bool:
    return actor_role in HUMAN_ROLES


def can_transition(case: CaseRecord, new_state: str) -> bool:
    return new_state in TRANSITIONS.get(case.status, frozenset())


def transition(
    store: InMemoryStore,
    case: CaseRecord,
    new_state: str,
    *,
    actor: str,
    reason: str,
    actor_role: str = "system",
    reference: str | None = None,
    error: str | None = None,
    correlation_id: str | None = None,
) -> LifecycleEventRecord:
    """Validate and apply one lifecycle transition, recording it everywhere it must appear."""
    if new_state not in TRANSITIONS:
        raise InvalidTransitionError(f"Unknown lifecycle state '{new_state}'.")
    with store.lock:
        previous = case.status
        mirrored_closure = (
            actor_role == PROVIDER_ROLE and new_state == RESOLVED and case.source_type == "sentinel"
            and previous not in BUSY_STATES | TERMINAL_STATES
        )
        if not (mirrored_closure or can_transition(case, new_state)):
            raise InvalidTransitionError(
                f"Invalid lifecycle transition {previous} -> {new_state}. "
                f"Allowed: {sorted(TRANSITIONS.get(previous, frozenset()))}."
            )
        if new_state == RESOLVED and not _is_human(actor_role) and not mirrored_closure:
            # Defence in depth: the system never resolves an incident.
            raise LifecycleGuardError(
                f"System actor '{actor}' may not resolve a '{case.source_type}' incident; analyst decision required."
            )
        if new_state == RESOLVED and _is_human(actor_role) and not reason.strip():
            raise InvalidTransitionError("A resolution reason is required.")

        now = datetime.now(UTC)
        event = LifecycleEventRecord(
            event_id=f"lce_{uuid.uuid4().hex[:12]}",
            timestamp=now,
            previous_state=previous,
            new_state=new_state,
            actor=actor,
            actor_role=actor_role,
            reason=reason,
            reference=reference,
            error=error,
        )
        case.status = new_state
        case.updated_at = now
        case.lifecycle_events.append(event)
        case.timeline.append(
            TimelineEventRecord(
                event_id=f"tl_{event.event_id[4:]}",
                timestamp=now,
                stage="lifecycle",
                actor=actor,
                summary=f"{previous} → {new_state}: {reason}" + (f" (error: {error})" if error else ""),
            )
        )
        store.cases.save(case)
        store.record_audit(
            actor=actor,
            role=actor_role,
            case_id=case.case_id,
            operation="lifecycle_transition",
            target=f"{previous}->{new_state}",
            result="error" if error else "success",
            reason=(reason + (f" | error={error}" if error else ""))[:500],
            correlation_id=correlation_id,
        )
        return event


def record_initial_state(store: InMemoryStore, case: CaseRecord, *, actor: str, actor_role: str, reason: str) -> None:
    """Record the creation event (previous_state=None → RECEIVED)."""
    now = datetime.now(UTC)
    with store.lock:
        case.status = RECEIVED
        case.lifecycle_events.append(
            LifecycleEventRecord(
                event_id=f"lce_{uuid.uuid4().hex[:12]}",
                timestamp=now,
                previous_state=None,
                new_state=RECEIVED,
                actor=actor,
                actor_role=actor_role,
                reason=reason,
            )
        )


def analyst_actions_for(case: CaseRecord) -> list[str]:
    return [
        name
        for name, (target, sources) in ANALYST_ACTIONS.items()
        if case.status in sources and target in TRANSITIONS.get(case.status, frozenset())
    ]
