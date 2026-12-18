"""Pydantic request/response schemas for Phase 1 and Phase 2 API contracts."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

Role = Literal["admin", "analyst"]
IncidentSource = Literal[
    "microsoft_sentinel",
    "microsoft_defender_xdr",
    "microsoft_entra_id",
    "gcp_audit_logs",
]
SourceType = Literal["sentinel"]
Severity = Literal["Low", "Medium", "High", "Critical"]
Priority = Literal["P1", "P2", "P3", "P4"]
# Lifecycle states are defined in app/services/lifecycle.py (single source of truth).
CaseStatus = str


class ErrorResponse(BaseModel):
    detail: str
    request_id: str | None = None
    correlation_id: str | None = None


class HealthResponse(BaseModel):
    status: Literal["ok"]
    service: str
    phase: str


class ReadinessResponse(BaseModel):
    status: Literal["ready", "not_ready"]
    app_env: str
    storage_mode: Literal["in_memory_ephemeral"]
    integrations: dict[str, str]


class LoginRequest(BaseModel):
    identifier: str = Field(..., min_length=3, max_length=128)
    password: str = Field(..., min_length=1, max_length=256)


class UserPublic(BaseModel):
    user_id: str
    username: str
    email: str
    role: Role
    is_active: bool
    created_at: datetime


class AuthSessionResponse(BaseModel):
    user: UserPublic
    csrf_token: str
    expires_at: datetime


class CreateUserRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    email: str = Field(..., min_length=5, max_length=128)
    password: str = Field(..., min_length=8, max_length=256)
    role: Role = "analyst"


class UpdateUserRequest(BaseModel):
    role: Role | None = None
    is_active: bool | None = None


class UserListResponse(BaseModel):
    items: list[UserPublic]
    total: int


class IntegrationHealthItem(BaseModel):
    key: str
    provider: str
    status: Literal["NOT CONFIGURED", "NOT VERIFIED", "CONNECTED", "ERROR", "UNAVAILABLE"]
    mode_note: str
    last_checked_at: datetime | None = None
    last_success_at: datetime | None = None
    last_error: str | None = None
    last_error_category: str | None = None


class IntegrationHealthResponse(BaseModel):
    vertex_ai_model: str
    vertex_ai_location: str
    gcp_project: str
    pipeline_execution: str
    providers: list[IntegrationHealthItem]
    sentinel_sync: dict[str, Any]


class AuditEventPublic(BaseModel):
    event_id: str
    timestamp: datetime
    actor: str
    role: str
    case_id: str | None = None
    operation: str
    target: str
    result: str
    reason: str | None = None
    correlation_id: str | None = None


class AuditListResponse(BaseModel):
    items: list[AuditEventPublic]
    total: int
    durability_notice: str


# --- Phase 2: Incident Intake, Triage, Case Management & Dashboard ---


class ExtractedEntities(BaseModel):
    identities: list[str] = Field(default_factory=list)
    devices: list[str] = Field(default_factory=list)
    service_accounts: list[str] = Field(default_factory=list)
    ip_addresses: list[str] = Field(default_factory=list)
    resources: list[str] = Field(default_factory=list)
    service_principals: list[str] = Field(default_factory=list)


class TriageResultPublic(BaseModel):
    triage_id: str
    triaged_at: datetime
    incident_type: str
    initial_severity: Severity
    initial_priority: Priority
    extracted_facts: ExtractedEntities
    classifications: list[str]
    uncertain_attributes: list[str]
    missing_information: list[str]
    potential_false_positive: bool
    duplicate_hint: str | None = None
    malformed_warnings: list[str] = Field(default_factory=list)
    can_authorize_action: Literal[False] = False


class CaseNotePublic(BaseModel):
    note_id: str
    author: str
    role: str
    content: str
    created_at: datetime


class TimelineEventPublic(BaseModel):
    event_id: str
    timestamp: datetime
    stage: str
    actor: str
    summary: str


class CaseSummaryPublic(BaseModel):
    case_id: str
    incident_id: str
    provider_incident_id: str | None = None
    incident_number: int | None = None
    dedupe_key: str
    title: str
    source: IncidentSource
    source_type: SourceType
    status: CaseStatus
    investigation_status: str
    incident_time: datetime | None = None
    disposition_decision: str | None = None
    severity: Severity
    priority: Priority
    assigned_to: str | None = None
    duplicate_count: int
    created_at: datetime
    updated_at: datetime
    incident_type: str | None = None  # triage classification
    identities: list[str] = []  # first 3 user identities named in the incident
    non_human_identities: list[str] = []  # first 3 service principals / service accounts
    verdict: str | None = None  # from the latest investigation, when it completed
    assessed_severity: Severity | None = None  # severity after investigation; `severity` stays the Sentinel rating


class LifecycleEventPublic(BaseModel):
    event_id: str
    timestamp: datetime
    previous_state: str | None = None
    new_state: str
    actor: str
    actor_role: str
    reason: str
    reference: str | None = None
    error: str | None = None


class CaseDetailPublic(CaseSummaryPublic):
    description: str
    entities: ExtractedEntities
    triage: TriageResultPublic | None = None
    notes: list[CaseNotePublic]
    timeline: list[TimelineEventPublic]
    raw_incident: dict[str, Any]
    provider_metadata: dict[str, Any]
    disposition: dict[str, Any] | None = None
    resolution: dict[str, Any] | None = None
    follow_up: dict[str, Any] | None = None
    last_error: dict[str, Any] | None = None
    analyst_actions: list[str]
    lifecycle_events: list[LifecycleEventPublic]


class LifecycleResponse(BaseModel):
    case_id: str
    status: str
    events: list[LifecycleEventPublic]
    analyst_actions: list[str]


class LifecycleActionRequest(BaseModel):
    model_config = {"extra": "forbid"}
    action: Literal["resolve", "reinvestigate", "recollect", "return_to_review"]
    reason: str = Field(..., min_length=3, max_length=1000)
    classification: Literal["TruePositive", "BenignPositive", "FalsePositive", "Undetermined"] | None = None
    # Resolve only: also close the Sentinel incident (live response, Sentinel cases).
    close_in_sentinel: bool = False


class IntakeResponse(BaseModel):
    case: CaseDetailPublic
    deduplicated: bool
    message: str


class CaseListResponse(BaseModel):
    items: list[CaseSummaryPublic]
    total: int
    limit: int
    offset: int


class UpdateCaseRequest(BaseModel):
    """Metadata only. Lifecycle state changes go through POST /cases/{id}/lifecycle."""

    model_config = {"extra": "forbid"}
    severity: Severity | None = None
    priority: Priority | None = None
    assigned_to: str | None = Field(default=None, max_length=64)


class AddCaseNoteRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=4000)


class DashboardSummaryResponse(BaseModel):
    total_cases: int
    active_cases: int
    open_incidents: int
    investigating_incidents: int
    pending_review: int
    pending_approvals: int
    resolved_incidents: int
    failed_investigations: int
    inconclusive_incidents: int
    not_investigated: int = 0
    window: str | None = None
    severity_distribution: dict[str, int]
    status_distribution: dict[str, int]
    recent_incidents: list[CaseSummaryPublic]
    recent_activity: list[AuditEventPublic]
    integrations: IntegrationHealthResponse
    # v0.16 Overview analytics, computed from the same incidents as the counts above.
    incident_trend: list[dict[str, Any]] = []  # [{"date": "YYYY-MM-DD" (UTC, incident time), "count": n}]
    incident_categories: dict[str, int] = {}  # triage incident_type -> incidents
    identity_kinds: dict[str, int] = {}  # incidents naming human / non-human identities (one incident can be both)
    response_outcomes: dict[str, int] = {}  # response execution status -> executions
    verified_contained: int = 0  # incidents with at least one verified response action
    # From each incident's latest completed investigation: a high-significance behaviour anomaly or UEBA priority >= 7,
    # and a malware finding linked to an identity (potential association or unconfirmed credential theft).
    behavior_anomaly_count: int = 0
    behavior_anomaly_incidents: list[CaseSummaryPublic] = []  # newest 10
    malware_identity_count: int = 0
    malware_identity_incidents: list[CaseSummaryPublic] = []  # newest 10
