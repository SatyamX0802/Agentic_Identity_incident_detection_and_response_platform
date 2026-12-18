"""Incident intake (Sentinel webhook), cases, lifecycle and dashboard API."""

from __future__ import annotations

import hmac
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.config import AppConfig
from app.core.auth import AuthContext, get_config, get_current_auth, get_store, verify_csrf
from app.models.schemas import (
    AddCaseNoteRequest,
    AuditEventPublic,
    CaseDetailPublic,
    CaseListResponse,
    CaseNotePublic,
    CaseSummaryPublic,
    DashboardSummaryResponse,
    ExtractedEntities,
    IntakeResponse,
    LifecycleActionRequest,
    LifecycleEventPublic,
    LifecycleResponse,
    TimelineEventPublic,
    TriageResultPublic,
    UpdateCaseRequest,
)
from app.repositories.memory import CaseRecord, InMemoryStore, InvestigationRecord
from app.services import lifecycle as lc
from app.services.behavior import UEBA_HIGH_PRIORITY
from app.services.cases import (
    add_case_note,
    update_case,
)
from app.services.executor import close_sentinel_incident
from app.services.integration_health import build_integration_health
from app.services.sentinel_ingest import ingest_normalized_sentinel, normalize_sentinel_incident

router = APIRouter(prefix="/api/v1", tags=["incidents-and-cases"])

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
TimeWindow = Literal["24h", "7d", "15d", "30d"]
WINDOW_DELTA = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "15d": timedelta(days=15), "30d": timedelta(days=30)}


def incident_time(case: CaseRecord) -> datetime:
    """When the incident happened at its source: Sentinel createdTimeUtc, otherwise when it was received."""
    created = (case.provider_metadata or {}).get("created_utc")
    if created:
        try:
            dt = datetime.fromisoformat(str(created).replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
        except ValueError:
            pass
    return case.created_at


def within_window(cases: list[CaseRecord], window: str | None) -> list[CaseRecord]:
    if not window:
        return cases
    cutoff = datetime.now(UTC) - WINDOW_DELTA[window]
    return [c for c in cases if incident_time(c) >= cutoff]
PRIORITY_RANK = {"P1": 4, "P2": 3, "P3": 2, "P4": 1}


def _submit(request: Request, case: CaseRecord, start_from: str = "triage") -> None:
    config: AppConfig = request.app.state.config
    if config.auto_investigate:
        request.app.state.pipeline.submit(
            case.case_id, start_from=start_from, correlation_id=getattr(request.state, "correlation_id", None)
        )


def to_case_summary(case: CaseRecord, latest: InvestigationRecord | None = None) -> CaseSummaryPublic:
    report = latest.report if latest and latest.status == "completed" else None
    return CaseSummaryPublic(
        case_id=case.case_id,
        incident_id=case.incident_id,
        provider_incident_id=case.provider_incident_id,
        incident_number=(case.provider_metadata or {}).get("incident_number"),
        dedupe_key=case.dedupe_key,
        title=case.title,
        source=case.source,  # type: ignore[arg-type]
        source_type=case.source_type,  # type: ignore[arg-type]
        status=case.status,
        investigation_status=case.investigation_status,
        incident_time=incident_time(case),
        disposition_decision=(case.disposition or {}).get("decision"),
        severity=case.severity,  # type: ignore[arg-type]
        priority=case.priority,  # type: ignore[arg-type]
        assigned_to=case.assigned_to,
        duplicate_count=case.duplicate_count,
        created_at=case.created_at,
        updated_at=case.updated_at,
        incident_type=case.triage.incident_type if case.triage else None,
        identities=case.entities.identities[:3],
        non_human_identities=(case.entities.service_principals + case.entities.service_accounts)[:3],
        verdict=latest.verdict if report else None,
        assessed_severity=(report or {}).get("assessed_severity"),
    )


def _events(case: CaseRecord) -> list[LifecycleEventPublic]:
    return [
        LifecycleEventPublic(
            event_id=e.event_id, timestamp=e.timestamp, previous_state=e.previous_state, new_state=e.new_state,
            actor=e.actor, actor_role=e.actor_role, reason=e.reason, reference=e.reference, error=e.error,
        )
        for e in case.lifecycle_events
    ]


def to_case_detail(case: CaseRecord) -> CaseDetailPublic:
    triage_pub: TriageResultPublic | None = None
    if case.triage is not None:
        t = case.triage
        triage_pub = TriageResultPublic(
            triage_id=t.triage_id,
            triaged_at=t.triaged_at,
            incident_type=t.incident_type,
            initial_severity=t.initial_severity,  # type: ignore[arg-type]
            initial_priority=t.initial_priority,  # type: ignore[arg-type]
            extracted_facts=ExtractedEntities(**vars(t.extracted_facts)),
            classifications=t.classifications,
            uncertain_attributes=t.uncertain_attributes,
            missing_information=t.missing_information,
            potential_false_positive=t.potential_false_positive,
            duplicate_hint=t.duplicate_hint,
            malformed_warnings=t.malformed_warnings,
            can_authorize_action=False,
        )
    return CaseDetailPublic(
        **to_case_summary(case).model_dump(),
        description=case.description,
        entities=ExtractedEntities(**vars(case.entities)),
        triage=triage_pub,
        notes=[
            CaseNotePublic(note_id=n.note_id, author=n.author, role=n.role, content=n.content, created_at=n.created_at)
            for n in case.notes
        ],
        timeline=[
            TimelineEventPublic(event_id=e.event_id, timestamp=e.timestamp, stage=e.stage, actor=e.actor, summary=e.summary)
            for e in case.timeline
        ],
        raw_incident=case.raw_incident,
        provider_metadata=case.provider_metadata,
        disposition=case.disposition,
        resolution=case.resolution,
        follow_up=case.follow_up,
        last_error=case.last_error,
        analyst_actions=lc.analyst_actions_for(case),
        lifecycle_events=_events(case),
    )


def _get_case_or_404(store: InMemoryStore, case_id: str) -> CaseRecord:
    case = store.cases.get_by_id(case_id)
    if case is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
    return case


# ------------------------------------------------------------------------------------------------ intake
@router.post("/incidents/sentinel-webhook", response_model=IntakeResponse, status_code=status.HTTP_201_CREATED)
def sentinel_logic_app_webhook(
    payload: dict[str, Any],
    request: Request,
    config: AppConfig = Depends(get_config),
    store: InMemoryStore = Depends(get_store),
) -> IntakeResponse:
    """Authenticated Microsoft Sentinel Logic App webhook (X-Webhook-Secret). Creates source_type=sentinel."""
    correlation_id = getattr(request.state, "correlation_id", None)
    if not config.webhook_shared_secret:
        raise HTTPException(status_code=503, detail="Sentinel webhook is not configured (WEBHOOK_SHARED_SECRET is unset).")
    provided = request.headers.get("X-Webhook-Secret", "")
    if not provided or not hmac.compare_digest(provided, config.webhook_shared_secret):
        store.record_audit(actor="sentinel_webhook", role="webhook", operation="sentinel_webhook_auth_failed",
                           target="/api/v1/incidents/sentinel-webhook", result="denied",
                           reason="Missing or invalid X-Webhook-Secret header.", correlation_id=correlation_id)
        raise HTTPException(status_code=401, detail="Invalid webhook authentication.")
    try:
        normalized = normalize_sentinel_incident(payload, None, alerts=[])
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    store.integration_runtime.record_success("sentinel_webhook", "authenticated delivery")
    case, deduplicated = ingest_normalized_sentinel(
        store, normalized, actor="sentinel_webhook", actor_role="webhook", correlation_id=correlation_id
    )
    if not deduplicated:
        _submit(request, case)
    return IntakeResponse(
        case=to_case_detail(case),
        deduplicated=deduplicated,
        message="Duplicate Sentinel incident; provider metadata refreshed." if deduplicated else "Sentinel incident received and queued.",
    )



# ------------------------------------------------------------------------------------------------ cases
@router.get("/cases", response_model=CaseListResponse)
def list_cases(
    q: str | None = Query(default=None, max_length=128),
    case_status: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    source: str | None = Query(default=None),
    created_within: TimeWindow | None = Query(default=None, description="Incident time window: 24h, 7d, 15d, 30d"),
    assigned_to: str | None = Query(default=None),
    open_only: bool = Query(default=False, description="Leave out resolved incidents"),
    sort_by: Literal["incident_time", "created_at", "updated_at", "severity", "priority"] = Query(default="incident_time"),
    sort_dir: Literal["asc", "desc"] = Query(default="desc"),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    _auth: AuthContext = Depends(get_current_auth),
    store: InMemoryStore = Depends(get_store),
) -> CaseListResponse:
    cases = within_window(store.cases.list_all(), created_within)
    if q:
        needle = q.strip().lower()
        cases = [
            c for c in cases
            if needle in c.title.lower() or needle in c.description.lower() or needle in c.case_id.lower()
            or (c.provider_incident_id and needle in c.provider_incident_id.lower())
            or any(needle in e.lower() for e in c.entities.identities + c.entities.service_accounts)
        ]
    if case_status:
        cases = [c for c in cases if c.status == case_status]
    if severity:
        cases = [c for c in cases if c.severity == severity]
    if source:
        cases = [c for c in cases if c.source == source]
    if assigned_to:
        cases = [c for c in cases if (c.assigned_to or "") == assigned_to]
    if open_only:
        cases = [c for c in cases if c.status != lc.RESOLVED]
    reverse = sort_dir == "desc"
    if sort_by == "severity":
        cases.sort(key=lambda c: SEVERITY_RANK.get(c.severity, 0), reverse=reverse)
    elif sort_by == "priority":
        cases.sort(key=lambda c: PRIORITY_RANK.get(c.priority, 0), reverse=reverse)
    elif sort_by == "created_at":
        cases.sort(key=lambda c: c.created_at, reverse=reverse)
    elif sort_by == "incident_time":
        cases.sort(key=incident_time, reverse=reverse)
    else:
        cases.sort(key=lambda c: c.updated_at, reverse=reverse)
    total = len(cases)
    return CaseListResponse(items=[to_case_summary(c, store.investigations.latest_for_case(c.case_id)) for c in cases[offset : offset + limit]], total=total, limit=limit, offset=offset)


@router.get("/cases/{case_id}", response_model=CaseDetailPublic)
def get_case(case_id: str, _auth: AuthContext = Depends(get_current_auth), store: InMemoryStore = Depends(get_store)) -> CaseDetailPublic:
    return to_case_detail(_get_case_or_404(store, case_id))


@router.patch("/cases/{case_id}", response_model=CaseDetailPublic)
def patch_case(
    case_id: str,
    payload: UpdateCaseRequest,
    request: Request,
    auth: AuthContext = Depends(verify_csrf),
    store: InMemoryStore = Depends(get_store),
) -> CaseDetailPublic:
    """Update severity, priority or assignment. Lifecycle state is changed only via /lifecycle."""
    try:
        updated = update_case(store, case_id, severity=payload.severity, priority=payload.priority,
                              assigned_to=payload.assigned_to, actor=auth.user.username, actor_role=auth.user.role,
                              correlation_id=getattr(request.state, "correlation_id", None))
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return to_case_detail(updated)


@router.get("/cases/{case_id}/lifecycle", response_model=LifecycleResponse)
def get_case_lifecycle(case_id: str, _auth: AuthContext = Depends(get_current_auth), store: InMemoryStore = Depends(get_store)) -> LifecycleResponse:
    case = _get_case_or_404(store, case_id)
    return LifecycleResponse(case_id=case.case_id, status=case.status, events=_events(case), analyst_actions=lc.analyst_actions_for(case))


@router.post("/cases/{case_id}/lifecycle", response_model=CaseDetailPublic)
def apply_lifecycle_action(
    case_id: str,
    payload: LifecycleActionRequest,
    request: Request,
    auth: AuthContext = Depends(verify_csrf),
    store: InMemoryStore = Depends(get_store),
    config: AppConfig = Depends(get_config),
) -> CaseDetailPublic:
    """Analyst decisions: resolve, reinvestigate, recollect evidence, return to review."""
    case = _get_case_or_404(store, case_id)
    if request.app.state.pipeline.is_inflight(case_id):
        raise HTTPException(status_code=409, detail="The pipeline is currently processing this case.")
    if payload.action not in lc.analyst_actions_for(case):
        raise HTTPException(
            status_code=409,
            detail=f"Action '{payload.action}' is not allowed in state {case.status}. Allowed: {lc.analyst_actions_for(case)}.",
        )
    target, _ = lc.ANALYST_ACTIONS[payload.action]
    correlation_id = getattr(request.state, "correlation_id", None)
    reason = payload.reason.strip()
    if payload.close_in_sentinel:
        _check_sentinel_close(case, payload.action, config, store)
    if payload.action == "resolve":
        with store.lock:
            case.resolution = {
                "resolved_by": auth.user.username,
                "role": auth.user.role,
                "automatic": False,
                "reason": reason,
                "classification": payload.classification or "Undetermined",
                "resolved_at": datetime.now(UTC).isoformat(),
                "provider_write_performed": False,
                "note": "Resolved in this application only; the Sentinel incident itself is not modified.",
            }
    elif payload.action in {"reinvestigate", "recollect"}:
        with store.lock:
            case.resolution = None if case.status == lc.RESOLVED else case.resolution
    try:
        lc.transition(store, case, target, actor=auth.user.username, actor_role=auth.user.role,
                      reason=f"Analyst action '{payload.action}': {reason}", correlation_id=correlation_id)
    except (lc.InvalidTransitionError, lc.LifecycleGuardError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if payload.action == "reinvestigate":
        request.app.state.pipeline.submit(case.case_id, start_from="investigate", correlation_id=correlation_id, refresh=True)
    elif payload.action == "recollect":
        request.app.state.pipeline.submit(case.case_id, start_from="collect", correlation_id=correlation_id, refresh=True)
    if payload.close_in_sentinel:
        outcome = close_sentinel_incident(
            store, config, case, classification=payload.classification or "Undetermined",
            comment=f"Closed from AIIR by {auth.user.username}: {reason}", actor=auth.user.username,
            actor_role=auth.user.role, correlation_id=correlation_id)
        with store.lock:
            case.resolution = {**(case.resolution or {}), "sentinel_close": outcome,
                               "provider_write_performed": outcome["status"] != "failed"}
            if outcome["status"] == "closed":
                case.resolution["note"] = "Resolved here and closed in Microsoft Sentinel."
    return to_case_detail(case)


def _check_sentinel_close(case: CaseRecord, action: str, config: AppConfig, store: InMemoryStore) -> None:
    """Closing in Sentinel is a provider write: refuse before changing anything unless every condition holds."""
    problem = None
    if action != "resolve":
        problem = "Only resolving a case can close its Sentinel incident."
    elif case.source_type != "sentinel" or not case.provider_metadata.get("incident_name"):
        problem = "This case did not come from a Microsoft Sentinel incident."
    elif store.policy_settings.kill_switch:
        problem = "The kill switch is on, so nothing is written to Sentinel."
    if problem:
        raise HTTPException(status_code=409, detail=problem)


@router.post("/cases/{case_id}/notes", response_model=CaseNotePublic, status_code=status.HTTP_201_CREATED)
def post_case_note(
    case_id: str,
    payload: AddCaseNoteRequest,
    request: Request,
    auth: AuthContext = Depends(verify_csrf),
    store: InMemoryStore = Depends(get_store),
) -> CaseNotePublic:
    try:
        note = add_case_note(store, case_id, content=payload.content, actor=auth.user.username,
                             actor_role=auth.user.role, correlation_id=getattr(request.state, "correlation_id", None))
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return CaseNotePublic(note_id=note.note_id, author=note.author, role=note.role, content=note.content, created_at=note.created_at)


# ------------------------------------------------------------------------------------------------ dashboard
@router.get("/dashboard", response_model=DashboardSummaryResponse)
def get_dashboard_summary(
    window: TimeWindow | None = Query(default=None, description="Limit counts and lists to incidents in this window"),
    _auth: AuthContext = Depends(get_current_auth),
    config: AppConfig = Depends(get_config),
    store: InMemoryStore = Depends(get_store),
) -> DashboardSummaryResponse:
    """Dashboard metrics derived only from backend state."""
    cases = sorted(within_window(store.cases.list_all(), window), key=lambda c: c.updated_at, reverse=True)
    case_ids = {c.case_id for c in cases}
    executions = [e for e in store.executions.list_all() if e.case_id in case_ids]
    trend: dict[str, int] = {}
    categories: dict[str, int] = {}
    for c in cases:
        day = incident_time(c).astimezone(UTC).date().isoformat()
        trend[day] = trend.get(day, 0) + 1
        if c.triage:
            categories[c.triage.incident_type] = categories.get(c.triage.incident_type, 0) + 1
    outcomes: dict[str, int] = {}
    for e in executions:
        outcomes[e.status] = outcomes.get(e.status, 0) + 1
    severity_dist = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    status_dist: dict[str, int] = {}
    for c in cases:
        severity_dist[c.severity] = severity_dist.get(c.severity, 0) + 1
        status_dist[c.status] = status_dist.get(c.status, 0) + 1
    failed_inv_cases = {
        c.case_id for c in cases
        if c.investigation_status == "failed" or (c.status == lc.FAILED)
    }
    behavior_cases, malware_cases = [], []
    for c in cases:
        latest = store.investigations.latest_for_case(c.case_id)
        analysis = ((latest.report or {}).get("analysis") or {}) if latest and latest.status == "completed" else {}
        if any(a["significance"] == "high" for b in analysis.get("behavior") or [] for a in b.get("anomalies") or []) or any(
                (u.get("max_priority") or 0) >= UEBA_HIGH_PRIORITY for u in analysis.get("ueba_native") or []):
            behavior_cases.append(to_case_summary(c, latest))
        if any(f["category"] in {"potential_identity_association", "unconfirmed_credential_theft"}
               for f in (analysis.get("malware") or {}).get("findings") or []):
            malware_cases.append(to_case_summary(c, latest))
    recent_audit, _ = store.audit.list_recent(limit=10, offset=0)
    open_count = sum(1 for c in cases if c.status != lc.RESOLVED)
    return DashboardSummaryResponse(
        total_cases=len(cases),
        active_cases=open_count,
        open_incidents=open_count,
        investigating_incidents=sum(1 for c in cases if c.status in lc.ACTIVE_PIPELINE_STATES),
        pending_review=sum(1 for c in cases if c.status in {lc.PENDING_ANALYST_REVIEW, lc.INCONCLUSIVE, lc.REJECTED}),
        pending_approvals=sum(1 for a in store.approvals.list_all() if a.status == "pending" and a.expires_at > datetime.now(UTC)),
        resolved_incidents=sum(1 for c in cases if c.status == lc.RESOLVED),
        failed_investigations=len(failed_inv_cases),
        inconclusive_incidents=sum(1 for c in cases if c.status == lc.INCONCLUSIVE),
        not_investigated=sum(1 for c in cases if c.status == lc.TRIAGE_PENDING and c.investigation_status == "not_started"),
        window=window,
        severity_distribution=severity_dist,
        status_distribution=status_dist,
        recent_incidents=[to_case_summary(c, store.investigations.latest_for_case(c.case_id)) for c in cases[:15]],
        recent_activity=[
            AuditEventPublic(event_id=r.event_id, timestamp=r.timestamp, actor=r.actor, role=r.role, case_id=r.case_id,
                             operation=r.operation, target=r.target, result=r.result, reason=r.reason,
                             correlation_id=r.correlation_id)
            for r in recent_audit
        ],
        integrations=build_integration_health(config, store),
        incident_trend=[{"date": d, "count": n} for d, n in sorted(trend.items())],
        incident_categories=categories,
        identity_kinds={
            "human": sum(1 for c in cases if c.entities.identities),
            "non_human": sum(1 for c in cases if c.entities.service_principals or c.entities.service_accounts),
            "none_named": sum(1 for c in cases if not (c.entities.identities or c.entities.service_principals
                                                       or c.entities.service_accounts)),
        },
        response_outcomes=outcomes,
        behavior_anomaly_count=len(behavior_cases),
        behavior_anomaly_incidents=behavior_cases[:10],
        malware_identity_count=len(malware_cases),
        malware_identity_incidents=malware_cases[:10],
        verified_contained=len({e.case_id for e in executions if e.status == "verified"}),
    )
