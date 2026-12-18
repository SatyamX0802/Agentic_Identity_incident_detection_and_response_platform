"""REST API: policy gate, action catalog, approvals, controlled executor and recovery."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from app.config import AppConfig
from app.core.auth import (
    AuthContext,
    get_config,
    get_current_auth,
    get_store,
    require_admin_csrf,
    verify_csrf,
)
from app.repositories.memory import ActionExecutionRecord, ApprovalRecord, InMemoryStore
from app.services.action_catalog import ACTION_CATALOG
from app.services.approvals import decide_approval, request_approval
from app.services.executor import execute_controlled_action, execute_guided_recovery
from app.services.policy import evaluate_policy

router = APIRouter(prefix="/api/v1", tags=["governance-and-response"])


class PolicyEvalRequest(BaseModel):
    action_id: str
    target_id: str = Field(..., min_length=1, max_length=256)
    parameters: dict[str, Any] = Field(default_factory=dict)


class PolicyConfigUpdateRequest(BaseModel):
    protected_targets: list[str] | None = None
    hourly_action_cap: int | None = Field(default=None, ge=1, le=500)
    per_target_hourly_cap: int | None = Field(default=None, ge=1, le=100)
    reset_circuit_breaker: bool = False
    kill_switch: bool | None = None


class ApprovalCreateRequest(BaseModel):
    case_id: str
    action_id: str
    target_id: str = Field(..., min_length=1, max_length=256)
    parameters: dict[str, Any] = Field(default_factory=dict)
    ttl_minutes: int = Field(default=240, ge=1, le=1440)


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    reason: str = Field(..., min_length=3, max_length=500)


class ExecuteActionRequest(BaseModel):
    case_id: str
    action_id: str
    target_id: str = Field(..., min_length=1, max_length=256)
    parameters: dict[str, Any] = Field(default_factory=dict)
    approval_id: str | None = None


class RecoveryRequest(BaseModel):
    reason: str = Field(..., min_length=3, max_length=500)
    confirm_risk_acknowledged: bool = False


def _approval_dict(a: ApprovalRecord, store: InMemoryStore | None = None) -> dict[str, Any]:
    extra: dict[str, Any] = {}
    if store is not None:
        case = store.cases.get_by_id(a.case_id)
        inv = store.investigations.latest_for_case(a.case_id)
        rec = None
        if inv and inv.report:
            rec = next(
                (r for r in inv.report.get("recommendations", [])
                 if r["action_id"] == a.action_id and r["target_id"] == a.target_id),
                None,
            )
        spec = ACTION_CATALOG.get(a.action_id)
        extra = {
            "case_title": case.title if case else None,
            "case_status": case.status if case else None,
            "source_type": case.source_type if case else None,
            "case_severity": case.severity if case else None,
            "action_description": spec.description if spec else None,
            "action_category": spec.category if spec else None,
            "reversible": spec.reversible if spec else None,
            "recommendation_rationale": rec.get("rationale") if rec else None,
            "supporting_evidence_ids": (rec.get("evidence_ids") if rec else None)
            or (inv.supporting_evidence_ids if inv else []),
            "investigation_id": inv.investigation_id if inv else None,
            "verdict": inv.verdict if inv else None,
            "is_expired": a.status == "pending" and a.expires_at <= datetime.now(UTC),
        }
    return {
        **extra,
        "approval_id": a.approval_id,
        "case_id": a.case_id,
        "action_id": a.action_id,
        "target_id": a.target_id,
        "parameters": a.parameters,
        "risk": a.risk,
        "action_risk": a.action_risk,
        "policy_version": a.policy_version,
        "action_fingerprint": a.action_fingerprint,
        "requester": a.requester,
        "approver": a.approver,
        "requested_at": a.requested_at.isoformat(),
        "expires_at": a.expires_at.isoformat(),
        "decided_at": a.decided_at.isoformat() if a.decided_at else None,
        "status": a.status,
        "decision_reason": a.decision_reason,
    }


def _execution_dict(ex: ActionExecutionRecord) -> dict[str, Any]:
    return {
        "execution_id": ex.execution_id,
        "case_id": ex.case_id,
        "action_id": ex.action_id,
        "target_id": ex.target_id,
        "parameters": ex.parameters,
        "idempotency_key": ex.idempotency_key,
        "approval_id": ex.approval_id,
        "action_fingerprint": ex.action_fingerprint,
        "status": ex.status,
        "state_history": ex.state_history,
        "verification_status": ex.verification_status,
        "prior_state": ex.prior_state,
        "observed_state": ex.observed_state,
        "executed_by": ex.executed_by,
        "reversible": ex.reversible,
        "recovery_notes": ex.recovery_notes,
        "recovery_status": ex.recovery_status,
        "created_at": ex.created_at.isoformat(),
        "updated_at": ex.updated_at.isoformat(),
    }


@router.get("/actions/catalog")
def get_action_catalog(_auth: AuthContext = Depends(get_current_auth)) -> dict[str, Any]:
    return {
        "items": [
            {
                "action_id": spec.action_id,
                "category": spec.category,
                "provider": spec.provider,
                "target_type": spec.target_type,
                "risk_tier": spec.risk_tier,
                "requires_human_approval": spec.requires_human_approval,
                "required_params": list(spec.required_params),
                "description": spec.description,
                "reversible": spec.reversible,
                "recovery_notes": spec.recovery_notes,
            }
            for spec in ACTION_CATALOG.values()
        ]
    }


@router.get("/policy/config")
def get_policy_config(
    _auth: AuthContext = Depends(get_current_auth),
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    s = store.policy_settings
    return {
        "protected_targets": s.protected_targets,
        "hourly_action_cap": s.hourly_action_cap,
        "per_target_hourly_cap": s.per_target_hourly_cap,
        "kill_switch": s.kill_switch,
        "circuit_breaker_open": s.circuit_breaker_open,
        "circuit_breaker_reason": s.circuit_breaker_reason,
    }


@router.patch("/policy/config")
def update_policy_config(
    payload: PolicyConfigUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin_csrf),
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    with store.lock:
        s = store.policy_settings
        if payload.protected_targets is not None:
            s.protected_targets = [x.strip() for x in payload.protected_targets if x.strip()]
        if payload.hourly_action_cap is not None:
            s.hourly_action_cap = payload.hourly_action_cap
        if payload.per_target_hourly_cap is not None:
            s.per_target_hourly_cap = payload.per_target_hourly_cap
        if payload.kill_switch is not None:
            s.kill_switch = payload.kill_switch
        if payload.reset_circuit_breaker:
            s.circuit_breaker_open = False
            s.circuit_breaker_reason = None
        store.record_audit(
            actor=auth.user.username,
            role=auth.user.role,
            operation="policy_config_updated",
            target="policy_settings",
            result="success",
            reason=payload.model_dump_json(exclude_unset=True)[:500],
            correlation_id=getattr(request.state, "correlation_id", None),
        )
    return get_policy_config(auth, store)


@router.post("/cases/{case_id}/policy/evaluate")
def evaluate_case_policy(
    case_id: str,
    payload: PolicyEvalRequest,
    request: Request,
    auth: AuthContext = Depends(verify_csrf),
    config: AppConfig = Depends(get_config),
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    case = store.cases.get_by_id(case_id)
    if case is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
    evidence = store.evidence.list_for_case(case_id)
    latest_inv = store.investigations.latest_for_case(case_id)
    res = evaluate_policy(
        store,
        config,
        case=case,
        action_id=payload.action_id,
        target_id=payload.target_id,
        parameters=payload.parameters,
        evidence=evidence,
        investigation=latest_inv,
    )
    store.record_audit(
        actor=auth.user.username,
        role=auth.user.role,
        case_id=case_id,
        operation="policy_evaluated",
        target=f"{payload.action_id}:{payload.target_id}",
        result=res["decision"],
        correlation_id=getattr(request.state, "correlation_id", None),
    )
    return res


@router.get("/approvals")
def list_approvals(
    approval_status: str | None = Query(default=None, alias="status"),
    case_id: str | None = Query(default=None),
    _auth: AuthContext = Depends(get_current_auth),
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    items = store.approvals.list_for_case(case_id) if case_id else store.approvals.list_all()
    now = datetime.now(UTC)
    with store.lock:
        for a in items:
            if a.status == "pending" and a.expires_at <= now:
                a.status = "expired"
                a.decision_reason = "Expired before a decision was made."
                store.approvals.save(a)
    if approval_status:
        items = [a for a in items if a.status == approval_status]
    return {"items": [_approval_dict(a, store) for a in items], "total": len(items)}


@router.post("/approvals", status_code=status.HTTP_201_CREATED)
def create_approval_request(
    payload: ApprovalCreateRequest,
    request: Request,
    auth: AuthContext = Depends(verify_csrf),
    config: AppConfig = Depends(get_config),
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    case = store.cases.get_by_id(payload.case_id)
    if case is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
    try:
        approval, policy_res, deduplicated = request_approval(
            store,
            config,
            case=case,
            action_id=payload.action_id,
            target_id=payload.target_id,
            parameters=payload.parameters,
            requester=auth.user.username,
            requester_role=auth.user.role,
            ttl_minutes=payload.ttl_minutes,
            correlation_id=getattr(request.state, "correlation_id", None),
        )
    except ValueError as exc:
        code = 409 if "cannot be requested while" in str(exc) else status.HTTP_403_FORBIDDEN
        raise HTTPException(status_code=code, detail=str(exc)) from exc
    return {
        "approval": _approval_dict(approval, store),
        "policy": policy_res,
        "deduplicated": deduplicated,
    }


@router.post("/approvals/{approval_id}/decide")
def decide_approval_request(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    request: Request,
    auth: AuthContext = Depends(verify_csrf),
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    try:
        updated = decide_approval(
            store,
            approval_id=approval_id,
            decision=payload.decision,
            reason=payload.reason,
            approver=auth.user.username,
            approver_role=auth.user.role,
            correlation_id=getattr(request.state, "correlation_id", None),
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return _approval_dict(updated, store)


@router.get("/actions")
def list_action_history(
    case_id: str | None = Query(default=None),
    _auth: AuthContext = Depends(get_current_auth),
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    items = store.executions.list_for_case(case_id) if case_id else store.executions.list_all()
    return {"items": [_execution_dict(ex) for ex in items], "total": len(items)}


@router.post("/actions/execute", status_code=status.HTTP_201_CREATED)
def execute_action_endpoint(
    payload: ExecuteActionRequest,
    request: Request,
    auth: AuthContext = Depends(verify_csrf),
    config: AppConfig = Depends(get_config),
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    try:
        record, deduplicated = execute_controlled_action(
            store,
            config,
            case_id=payload.case_id,
            action_id=payload.action_id,
            target_id=payload.target_id,
            parameters=payload.parameters,
            approval_id=payload.approval_id,
            actor=auth.user.username,
            actor_role=auth.user.role,
            correlation_id=getattr(request.state, "correlation_id", None),
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return {"execution": _execution_dict(record), "idempotent_replay": deduplicated}


@router.post("/actions/{execution_id}/recover")
def recover_action_endpoint(
    execution_id: str,
    payload: RecoveryRequest,
    request: Request,
    auth: AuthContext = Depends(verify_csrf),
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    try:
        rec = execute_guided_recovery(
            store,
            execution_id=execution_id,
            reason=payload.reason,
            confirm_risk_acknowledged=payload.confirm_risk_acknowledged,
            actor=auth.user.username,
            actor_role=auth.user.role,
            correlation_id=getattr(request.state, "correlation_id", None),
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return _execution_dict(rec)
