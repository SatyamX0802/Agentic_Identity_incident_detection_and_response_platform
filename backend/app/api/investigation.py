"""Phase 3 REST API: Context Collection, Evidence Explorer, Bounded AI Investigation & Blast Radius."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from pydantic import BaseModel

from app.core.auth import (
    AuthContext,
    get_current_auth,
    get_store,
    verify_csrf,
)
from app.repositories.memory import CaseRecord, EvidenceRecord, InMemoryStore, InvestigationRecord
from app.services import lifecycle as lc
from app.services.blast_radius import analyze_blast_radius
from app.services.pdf_report import render_case_pdf

router = APIRouter(prefix="/api/v1", tags=["evidence-and-investigation"])


class EvidencePublic(BaseModel):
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


class CollectContextResponse(BaseModel):
    case_id: str
    collected_count: int
    missing_sources: list[str]
    items: list[EvidencePublic]


class EvidenceListResponse(BaseModel):
    items: list[EvidencePublic]
    total: int
    limit: int
    offset: int


class InvestigationPublic(BaseModel):
    investigation_id: str
    case_id: str
    status: str
    provider_used: str
    model_name: str
    started_at: datetime
    completed_at: datetime
    verdict: str | None = None
    risk_level: str | None = None
    confidence: float | None = None
    confidence_note: str
    summary: str
    supporting_evidence_ids: list[str]
    contradicting_evidence_ids: list[str]
    missing_evidence: list[str]
    blast_radius: dict[str, Any]
    recommended_action: dict[str, Any] | None = None
    limitations: list[str]
    analyst_review_required: bool
    validation_errors: list[str]
    tool_calls_used: int
    retry_count: int
    report: dict[str, Any] | None = None
    error_category: str | None = None
    error_detail: str | None = None
    model_information: dict[str, Any] = {}
    prompt_version: str = ""
    evidence_package_sha256: str = ""
    attempts: list[dict[str, Any]] = []


class InvestigationListResponse(BaseModel):
    items: list[InvestigationPublic]
    total: int


def _to_ev_public(r: EvidenceRecord) -> EvidencePublic:
    return EvidencePublic(
        evidence_id=r.evidence_id,
        case_id=r.case_id,
        source_provider=r.source_provider,
        source_type=r.source_type,
        source_record_id=r.source_record_id,
        event_timestamp=r.event_timestamp,
        collection_timestamp=r.collection_timestamp,
        entity_references=r.entity_references,
        evidence_category=r.evidence_category,
        normalized_fields=r.normalized_fields,
        raw_content=r.raw_content,
        data_classification=r.data_classification,
        collection_status=r.collection_status,
        reliability=r.reliability,
        provenance=r.provenance,
        collection_run_id=r.collection_run_id,
        superseded=r.superseded,
    )


def _to_inv_public(r: InvestigationRecord) -> InvestigationPublic:
    return InvestigationPublic(
        investigation_id=r.investigation_id,
        case_id=r.case_id,
        status=r.status,
        provider_used=r.provider_used,
        model_name=r.model_name,
        started_at=r.started_at,
        completed_at=r.completed_at,
        verdict=r.verdict,
        risk_level=r.risk_level,
        confidence=r.confidence,
        confidence_note=r.confidence_note,
        summary=r.summary,
        supporting_evidence_ids=r.supporting_evidence_ids,
        contradicting_evidence_ids=r.contradicting_evidence_ids,
        missing_evidence=r.missing_evidence,
        blast_radius=r.blast_radius,
        recommended_action=r.recommended_action,
        limitations=r.limitations,
        analyst_review_required=r.analyst_review_required,
        validation_errors=r.validation_errors,
        tool_calls_used=r.tool_calls_used,
        retry_count=r.retry_count,
        report=r.report,
        error_category=r.error_category,
        error_detail=r.error_detail,
        model_information=r.model_information,
        prompt_version=r.prompt_version,
        evidence_package_sha256=r.evidence_package_sha256,
        attempts=r.attempts,
    )


def _analyst_rerun(request: Request, auth: AuthContext, store: InMemoryStore, case_id: str, action: str) -> CaseRecord:
    case = store.cases.get_by_id(case_id)
    if case is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
    pipeline = request.app.state.pipeline
    if pipeline.is_inflight(case_id):
        raise HTTPException(status_code=409, detail="The pipeline is currently processing this case.")
    if action not in lc.analyst_actions_for(case):
        raise HTTPException(status_code=409, detail=f"'{action}' is not allowed while the case is {case.status}.")
    target, _ = lc.ANALYST_ACTIONS[action]
    correlation_id = getattr(request.state, "correlation_id", None)
    lc.transition(store, case, target, actor=auth.user.username, actor_role=auth.user.role,
                  reason=f"Analyst requested {action}.", correlation_id=correlation_id)
    pipeline.submit(case_id, start_from="collect" if action == "recollect" else "investigate",
                    correlation_id=correlation_id, refresh=True)
    return case


@router.post("/cases/{case_id}/collect", response_model=CollectContextResponse)
def collect_case_context(
    case_id: str,
    request: Request,
    auth: AuthContext = Depends(verify_csrf),
    store: InMemoryStore = Depends(get_store),
) -> CollectContextResponse:
    """Re-collect read-only evidence and re-run the pipeline from collection (analyst review states only)."""
    _analyst_rerun(request, auth, store, case_id, "recollect")
    records = store.evidence.list_for_case(case_id)
    missing = [f"{r.source_provider}:{r.source_type}" for r in records if r.collection_status in {"missing", "failed"}]
    return CollectContextResponse(case_id=case_id, collected_count=len(records), missing_sources=missing,
                                  items=[_to_ev_public(r) for r in records])


@router.get("/evidence", response_model=EvidenceListResponse)
def explore_evidence(
    case_id: str | None = Query(default=None),
    source_provider: str | None = Query(default=None),
    category: str | None = Query(default=None),
    entity: str | None = Query(default=None),
    collection_status: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=128),
    include_superseded: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _auth: AuthContext = Depends(get_current_auth),
    store: InMemoryStore = Depends(get_store),
) -> EvidenceListResponse:
    """Search and filter normalized evidence records across cases."""
    items = (
        store.evidence.list_for_case(case_id, include_superseded=include_superseded)
        if case_id
        else store.evidence.list_all(include_superseded=include_superseded)
    )
    if source_provider:
        items = [r for r in items if r.source_provider == source_provider]
    if category:
        items = [r for r in items if r.evidence_category == category]
    if collection_status:
        items = [r for r in items if r.collection_status == collection_status]
    if entity:
        ent_low = entity.strip().lower()
        items = [
            r for r in items if any(ent_low in ref.lower() for ref in r.entity_references)
        ]
    if q:
        needle = q.strip().lower()
        items = [
            r
            for r in items
            if needle in r.evidence_id.lower()
            or needle in r.provenance.lower()
            or needle in str(r.normalized_fields).lower()
        ]

    total = len(items)
    page = items[offset : offset + limit]
    return EvidenceListResponse(
        items=[_to_ev_public(r) for r in page],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post("/cases/{case_id}/investigate", response_model=InvestigationPublic | None)
def run_case_investigation(
    case_id: str,
    request: Request,
    auth: AuthContext = Depends(verify_csrf),
    store: InMemoryStore = Depends(get_store),
) -> InvestigationPublic | None:
    """Start (new incident) or re-run (review states) the investigation lifecycle on demand.

    For a TRIAGE_PENDING incident the full pipeline runs: triage → collection → Vertex AI → validation → risk →
    policy → disposition. Returns the latest investigation if it has already finished (inline mode).
    """
    case = store.cases.get_by_id(case_id)
    if case is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
    pipeline = request.app.state.pipeline
    if case.status == lc.TRIAGE_PENDING:
        if not pipeline.submit(case_id, start_from="triage", requested_by=(auth.user.username, auth.user.role),
                               correlation_id=getattr(request.state, "correlation_id", None), refresh=True):
            raise HTTPException(status_code=409, detail="The investigation is already running for this case.")
    else:
        _analyst_rerun(request, auth, store, case_id, "reinvestigate")
    latest = store.investigations.latest_for_case(case_id)
    return _to_inv_public(latest) if latest else None


def _latest_report(store: InMemoryStore, case_id: str) -> tuple[CaseRecord, InvestigationRecord]:
    case = store.cases.get_by_id(case_id)
    if case is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
    run = next((r for r in store.investigations.list_for_case(case_id) if r.status == "completed" and r.report), None)
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No validated investigation report exists for this case.")
    return case, run


@router.get("/cases/{case_id}/report")
def get_case_report(
    case_id: str,
    _auth: AuthContext = Depends(get_current_auth),
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    """Latest validated investigation report for a case (404 if no successful investigation exists)."""
    _, run = _latest_report(store, case_id)
    return {**run.report, "investigation_id": run.investigation_id}


@router.get("/cases/{case_id}/report.pdf", response_class=Response)
def download_case_report(
    case_id: str,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    store: InMemoryStore = Depends(get_store),
) -> Response:
    """The complete case as a PDF. The download is audited because it contains identities."""
    case, run = _latest_report(store, case_id)
    content = render_case_pdf(
        case, run, evidence=store.evidence.list_for_case(case_id), approvals=store.approvals.list_for_case(case_id),
        executions=store.executions.list_for_case(case_id),
    )
    store.record_audit(actor=auth.user.username, role=auth.user.role, case_id=case_id, operation="report_downloaded",
                       target=run.investigation_id, result="success", correlation_id=getattr(request.state, "correlation_id", None))
    return Response(content, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="incident-report-{case.case_id}.pdf"'})


@router.get("/cases/{case_id}/investigations", response_model=InvestigationListResponse)
def list_case_investigations(
    case_id: str,
    _auth: AuthContext = Depends(get_current_auth),
    store: InMemoryStore = Depends(get_store),
) -> InvestigationListResponse:
    """List investigation history for a case."""
    if store.cases.get_by_id(case_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
    runs = store.investigations.list_for_case(case_id)
    return InvestigationListResponse(items=[_to_inv_public(r) for r in runs], total=len(runs))


@router.get("/cases/{case_id}/blast-radius")
def get_case_blast_radius(
    case_id: str,
    _auth: AuthContext = Depends(get_current_auth),
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    """Return evidence-backed blast radius analysis for a case."""
    case = store.cases.get_by_id(case_id)
    if case is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
    evidence = store.evidence.list_for_case(case_id)
    return analyze_blast_radius(case, evidence)
