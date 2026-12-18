"""Thread-safe in-memory repository interfaces and implementations (No Database)."""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol


@dataclass
class UserRecord:
    user_id: str
    username: str
    email: str
    password_hash: str
    role: str
    is_active: bool
    created_at: datetime


@dataclass
class SessionRecord:
    session_id: str
    user_id: str
    csrf_token: str
    created_at: datetime
    expires_at: datetime


@dataclass(frozen=True)
class AuditRecord:
    event_id: str
    timestamp: datetime
    actor: str
    role: str
    case_id: str | None
    operation: str
    target: str
    result: str
    reason: str | None
    correlation_id: str | None


@dataclass
class EntitiesRecord:
    identities: list[str] = field(default_factory=list)
    devices: list[str] = field(default_factory=list)
    service_accounts: list[str] = field(default_factory=list)
    ip_addresses: list[str] = field(default_factory=list)
    resources: list[str] = field(default_factory=list)
    service_principals: list[str] = field(default_factory=list)


@dataclass
class TriageRecord:
    triage_id: str
    triaged_at: datetime
    incident_type: str
    initial_severity: str
    initial_priority: str
    extracted_facts: EntitiesRecord
    classifications: list[str]
    uncertain_attributes: list[str]
    missing_information: list[str]
    potential_false_positive: bool
    duplicate_hint: str | None = None
    malformed_warnings: list[str] = field(default_factory=list)


@dataclass
class CaseNoteRecord:
    note_id: str
    author: str
    role: str
    content: str
    created_at: datetime


@dataclass
class TimelineEventRecord:
    event_id: str
    timestamp: datetime
    stage: str
    actor: str
    summary: str


@dataclass
class LifecycleEventRecord:
    """One recorded lifecycle state transition (append-only)."""

    event_id: str
    timestamp: datetime
    previous_state: str | None
    new_state: str
    actor: str
    actor_role: str
    reason: str
    reference: str | None = None
    error: str | None = None


@dataclass
class CaseRecord:
    case_id: str
    incident_id: str
    provider_incident_id: str | None
    dedupe_key: str
    title: str
    description: str
    source: str
    status: str
    severity: str
    priority: str
    assigned_to: str | None
    duplicate_count: int
    entities: EntitiesRecord
    triage: TriageRecord | None
    notes: list[CaseNoteRecord]
    timeline: list[TimelineEventRecord]
    raw_incident: dict[str, Any]
    created_at: datetime
    updated_at: datetime
    # V6 additions
    source_type: str = "sentinel"  # incidents come only from Microsoft Sentinel
    lifecycle_events: list[LifecycleEventRecord] = field(default_factory=list)
    provider_metadata: dict[str, Any] = field(default_factory=dict)
    disposition: dict[str, Any] | None = None
    resolution: dict[str, Any] | None = None
    # Hypothesis follow-up rounds: {"rounds": n, "history": [{investigation_id, requested, checks_run, skipped, ...}]}
    follow_up: dict[str, Any] | None = None
    last_error: dict[str, Any] | None = None
    investigation_status: str = "not_started"  # not_started|queued|running|completed|failed


@dataclass
class EvidenceRecord:
    evidence_id: str
    case_id: str
    source_provider: str
    source_type: str
    source_record_id: str
    event_timestamp: datetime
    collection_timestamp: datetime
    entity_references: list[str]
    evidence_category: str
    normalized_fields: dict[str, Any]
    raw_content: dict[str, Any]
    data_classification: str
    collection_status: str
    reliability: str
    provenance: str
    collection_run_id: str = ""
    superseded: bool = False


@dataclass
class InvestigationRecord:
    investigation_id: str
    case_id: str
    status: str
    provider_used: str
    model_name: str
    started_at: datetime
    completed_at: datetime
    verdict: str | None
    risk_level: str | None
    confidence: float | None
    confidence_note: str
    summary: str
    supporting_evidence_ids: list[str]
    contradicting_evidence_ids: list[str]
    missing_evidence: list[str]
    blast_radius: dict[str, Any]
    recommended_action: dict[str, Any] | None
    limitations: list[str]
    analyst_review_required: bool
    validation_errors: list[str]
    tool_calls_used: int
    retry_count: int
    # V6 additions
    report: dict[str, Any] | None = None
    error_category: str | None = None
    error_detail: str | None = None
    evidence_package_sha256: str = ""
    prompt_version: str = ""
    model_information: dict[str, Any] = field(default_factory=dict)
    attempts: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class ApprovalRecord:
    approval_id: str
    case_id: str
    action_id: str
    target_id: str
    parameters: dict[str, Any]
    risk: str
    policy_version: str
    action_fingerprint: str
    requester: str
    approver: str | None
    requested_at: datetime
    expires_at: datetime
    decided_at: datetime | None
    status: str  # "pending" | "approved" | "rejected" | "expired" | "invalidated" | "executed"
    decision_reason: str | None
    action_risk: str = "High"


@dataclass
class ActionExecutionRecord:
    execution_id: str
    case_id: str
    action_id: str
    target_id: str
    parameters: dict[str, Any]
    idempotency_key: str
    approval_id: str | None
    action_fingerprint: str
    status: str
    state_history: list[str]
    verification_status: str
    prior_state: dict[str, Any]
    observed_state: dict[str, Any]
    executed_by: str
    reversible: str
    recovery_notes: str
    recovery_status: str | None
    created_at: datetime
    updated_at: datetime


class UserRepository(Protocol):
    def count(self) -> int: ...
    def list_all(self) -> list[UserRecord]: ...
    def get_by_id(self, user_id: str) -> UserRecord | None: ...
    def get_by_identifier(self, identifier: str) -> UserRecord | None: ...
    def create(self, user: UserRecord) -> UserRecord: ...
    def update(self, user_id: str, *, role: str | None = None, is_active: bool | None = None) -> UserRecord | None: ...


class InMemoryUserRepository:
    def __init__(self, lock: threading.RLock) -> None:
        self._lock = lock
        self._users: dict[str, UserRecord] = {}

    def count(self) -> int:
        with self._lock:
            return len(self._users)

    def list_all(self) -> list[UserRecord]:
        with self._lock:
            return sorted(self._users.values(), key=lambda u: u.created_at)

    def get_by_id(self, user_id: str) -> UserRecord | None:
        with self._lock:
            return self._users.get(user_id)

    def get_by_identifier(self, identifier: str) -> UserRecord | None:
        needle = identifier.strip().lower()
        with self._lock:
            for user in self._users.values():
                if user.username.lower() == needle or user.email.lower() == needle:
                    return user
            return None

    def create(self, user: UserRecord) -> UserRecord:
        with self._lock:
            u_lower = user.username.lower()
            e_lower = user.email.lower()
            for existing in self._users.values():
                if existing.username.lower() == u_lower:
                    raise ValueError("Username already exists.")
                if existing.email.lower() == e_lower:
                    raise ValueError("Email already exists.")
            self._users[user.user_id] = user
            return user

    def update(self, user_id: str, *, role: str | None = None, is_active: bool | None = None) -> UserRecord | None:
        with self._lock:
            existing = self._users.get(user_id)
            if existing is None:
                return None
            if role is not None:
                existing.role = role
            if is_active is not None:
                existing.is_active = is_active
            return existing


class InMemorySessionRepository:
    def __init__(self, lock: threading.RLock) -> None:
        self._lock = lock
        self._sessions: dict[str, SessionRecord] = {}

    def create(self, session: SessionRecord) -> SessionRecord:
        with self._lock:
            self._sessions[session.session_id] = session
            return session

    def get(self, session_id: str) -> SessionRecord | None:
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return None
            if session.expires_at <= datetime.now(UTC):
                self._sessions.pop(session_id, None)
                return None
            return session

    def delete(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def delete_for_user(self, user_id: str) -> int:
        with self._lock:
            to_remove = [sid for sid, s in self._sessions.items() if s.user_id == user_id]
            for sid in to_remove:
                del self._sessions[sid]
            return len(to_remove)


class InMemoryAuditRepository:
    def __init__(self, lock: threading.RLock) -> None:
        self._lock = lock
        self._events: list[AuditRecord] = []

    def append(self, event: AuditRecord) -> AuditRecord:
        with self._lock:
            self._events.append(event)
            return event

    def list_recent(self, *, limit: int = 100, offset: int = 0) -> tuple[list[AuditRecord], int]:
        with self._lock:
            total = len(self._events)
            ordered = list(reversed(self._events))
            return ordered[offset : offset + limit], total


class InMemoryCaseRepository:
    def __init__(self, lock: threading.RLock) -> None:
        self._lock = lock
        self._cases: dict[str, CaseRecord] = {}
        self._dedupe_index: dict[str, str] = {}

    def list_all(self) -> list[CaseRecord]:
        with self._lock:
            return list(self._cases.values())

    def get_by_id(self, case_id: str) -> CaseRecord | None:
        with self._lock:
            return self._cases.get(case_id)

    def get_by_dedupe_key(self, dedupe_key: str) -> CaseRecord | None:
        with self._lock:
            case_id = self._dedupe_index.get(dedupe_key)
            return self._cases.get(case_id) if case_id else None

    def save(self, case: CaseRecord) -> CaseRecord:
        with self._lock:
            self._cases[case.case_id] = case
            self._dedupe_index[case.dedupe_key] = case.case_id
            return case


class InMemoryEvidenceRepository:
    def __init__(self, lock: threading.RLock) -> None:
        self._lock = lock
        self._items: dict[str, EvidenceRecord] = {}

    def save(self, record: EvidenceRecord) -> EvidenceRecord:
        with self._lock:
            self._items[record.evidence_id] = record
            return record

    def list_all(self, *, include_superseded: bool = True) -> list[EvidenceRecord]:
        with self._lock:
            return sorted(
                (r for r in self._items.values() if include_superseded or not r.superseded),
                key=lambda r: r.event_timestamp,
                reverse=True,
            )

    def list_for_case(self, case_id: str, *, include_superseded: bool = False) -> list[EvidenceRecord]:
        with self._lock:
            return sorted(
                (
                    r
                    for r in self._items.values()
                    if r.case_id == case_id and (include_superseded or not r.superseded)
                ),
                key=lambda r: r.event_timestamp,
            )

    def supersede_case(self, case_id: str) -> int:
        """Mark the current evidence run for a case as superseded (records are kept for audit)."""
        with self._lock:
            count = 0
            for r in self._items.values():
                if r.case_id == case_id and not r.superseded:
                    r.superseded = True
                    count += 1
            return count

    def get_by_id(self, evidence_id: str) -> EvidenceRecord | None:
        with self._lock:
            return self._items.get(evidence_id)


class InMemoryInvestigationRepository:
    def __init__(self, lock: threading.RLock) -> None:
        self._lock = lock
        self._by_case: dict[str, list[InvestigationRecord]] = {}
        self._active_cases: set[str] = set()

    def try_acquire_run(self, case_id: str) -> bool:
        with self._lock:
            if case_id in self._active_cases:
                return False
            self._active_cases.add(case_id)
            return True

    def release_run(self, case_id: str) -> None:
        with self._lock:
            self._active_cases.discard(case_id)

    def save(self, record: InvestigationRecord) -> InvestigationRecord:
        with self._lock:
            self._by_case.setdefault(record.case_id, []).append(record)
            return record

    def list_for_case(self, case_id: str) -> list[InvestigationRecord]:
        with self._lock:
            return list(reversed(self._by_case.get(case_id, [])))

    def latest_for_case(self, case_id: str) -> InvestigationRecord | None:
        with self._lock:
            runs = self._by_case.get(case_id, [])
            return runs[-1] if runs else None


class InMemoryApprovalRepository:
    def __init__(self, lock: threading.RLock) -> None:
        self._lock = lock
        self._items: dict[str, ApprovalRecord] = {}

    def save(self, record: ApprovalRecord) -> ApprovalRecord:
        with self._lock:
            self._items[record.approval_id] = record
            return record

    def get_by_id(self, approval_id: str) -> ApprovalRecord | None:
        with self._lock:
            return self._items.get(approval_id)

    def list_all(self) -> list[ApprovalRecord]:
        with self._lock:
            return sorted(self._items.values(), key=lambda a: a.requested_at, reverse=True)

    def list_for_case(self, case_id: str) -> list[ApprovalRecord]:
        with self._lock:
            return sorted(
                (a for a in self._items.values() if a.case_id == case_id),
                key=lambda a: a.requested_at,
                reverse=True,
            )


class InMemoryExecutionRepository:
    def __init__(self, lock: threading.RLock) -> None:
        self._lock = lock
        self._items: dict[str, ActionExecutionRecord] = {}
        self._by_idem: dict[str, str] = {}

    def save(self, record: ActionExecutionRecord) -> ActionExecutionRecord:
        with self._lock:
            self._items[record.execution_id] = record
            self._by_idem[record.idempotency_key] = record.execution_id
            return record

    def get_by_id(self, execution_id: str) -> ActionExecutionRecord | None:
        with self._lock:
            return self._items.get(execution_id)

    def get_by_idempotency_key(self, key: str) -> ActionExecutionRecord | None:
        with self._lock:
            ex_id = self._by_idem.get(key)
            return self._items.get(ex_id) if ex_id else None

    def list_all(self) -> list[ActionExecutionRecord]:
        with self._lock:
            return sorted(self._items.values(), key=lambda x: x.created_at, reverse=True)

    def list_for_case(self, case_id: str) -> list[ActionExecutionRecord]:
        with self._lock:
            return sorted(
                (x for x in self._items.values() if x.case_id == case_id),
                key=lambda x: x.created_at,
                reverse=True,
            )


@dataclass
class SentinelSyncState:
    last_attempt_at: datetime | None = None
    last_success_at: datetime | None = None
    last_result: str = "never_run"
    last_error: str | None = None
    last_error_category: str | None = None
    cursor_last_modified_utc: str | None = None
    # Older changes not yet read because a sync hit its limit: (from, to) lastModifiedTimeUtc.
    backfill_window: tuple[str, str] | None = None
    last_counts: dict[str, int] = field(default_factory=dict)
    in_progress: bool = False


class IntegrationRuntimeRegistry:
    """Records the outcome of real provider calls (never inferred from configuration)."""

    def __init__(self, lock: threading.RLock) -> None:
        self._lock = lock
        self._items: dict[str, dict[str, Any]] = {}

    def record_success(self, provider: str, detail: str | None = None) -> None:
        now = datetime.now(UTC)
        with self._lock:
            item = self._items.setdefault(provider, {})
            item.update(
                {"status": "CONNECTED", "last_checked_at": now, "last_success_at": now, "detail": detail}
            )

    def record_failure(self, provider: str, category: str, message: str) -> None:
        now = datetime.now(UTC)
        with self._lock:
            item = self._items.setdefault(provider, {})
            status = "UNAVAILABLE" if category in {"provider_unavailable", "timeout", "unavailable"} else "ERROR"
            item.update(
                {
                    "status": status,
                    "last_checked_at": now,
                    "last_error": message[:300],
                    "last_error_category": category,
                    "last_error_at": now,
                }
            )

    def get(self, provider: str) -> dict[str, Any]:
        with self._lock:
            return dict(self._items.get(provider, {}))


class InMemoryStore:
    """Aggregates all thread-safe in-memory repositories under a shared lock."""

    def __init__(self) -> None:
        from app.services.policy import PolicySettings

        self.lock = threading.RLock()
        self.users = InMemoryUserRepository(self.lock)
        self.sessions = InMemorySessionRepository(self.lock)
        self.audit = InMemoryAuditRepository(self.lock)
        self.cases = InMemoryCaseRepository(self.lock)
        self.evidence = InMemoryEvidenceRepository(self.lock)
        self.investigations = InMemoryInvestigationRepository(self.lock)
        self.approvals = InMemoryApprovalRepository(self.lock)
        self.executions = InMemoryExecutionRepository(self.lock)
        self.policy_settings = PolicySettings()
        self.integration_runtime = IntegrationRuntimeRegistry(self.lock)
        self.sentinel_sync = SentinelSyncState()

    def record_audit(
        self,
        *,
        actor: str,
        role: str,
        operation: str,
        target: str,
        result: str,
        reason: str | None = None,
        case_id: str | None = None,
        correlation_id: str | None = None,
    ) -> AuditRecord:
        event = AuditRecord(
            event_id=f"aud_{uuid.uuid4().hex[:12]}",
            timestamp=datetime.now(UTC),
            actor=actor,
            role=role,
            case_id=case_id,
            operation=operation,
            target=target,
            result=result,
            reason=reason,
            correlation_id=correlation_id,
        )
        return self.audit.append(event)
