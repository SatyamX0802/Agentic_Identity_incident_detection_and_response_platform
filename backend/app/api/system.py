"""Health, readiness, integration health, and append-only audit endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from app.config import AppConfig
from app.core.auth import (
    AuthContext,
    get_config,
    get_current_auth,
    get_store,
    require_admin,
)
from app.models.schemas import (
    AuditEventPublic,
    AuditListResponse,
    HealthResponse,
    IntegrationHealthResponse,
    ReadinessResponse,
)
from app.repositories.memory import InMemoryStore
from app.services.integration_health import build_integration_health

router = APIRouter(tags=["system"])

@router.get("/healthz", response_model=HealthResponse)
def liveness() -> HealthResponse:
    """Liveness probe — confirms process is responding without exposing configuration."""
    return HealthResponse(status="ok", service="aiir-platform", phase="v6")


@router.get("/readyz", response_model=ReadinessResponse)
def readiness(
    config: AppConfig = Depends(get_config),
    store: InMemoryStore = Depends(get_store),
) -> ReadinessResponse:
    """Readiness probe — confirms configuration and in-memory store are initialized."""
    ready = store.users.count() > 0
    return ReadinessResponse(
        status="ready" if ready else "not_ready",
        app_env=config.app_env,
        storage_mode="in_memory_ephemeral",
        integrations=config.integration_config_status(),
    )


@router.get("/api/v1/integrations/health", response_model=IntegrationHealthResponse)
def integration_health(
    _auth: AuthContext = Depends(get_current_auth),
    config: AppConfig = Depends(get_config),
    store: InMemoryStore = Depends(get_store),
) -> IntegrationHealthResponse:
    """Provider status from real call outcomes (never CONNECTED from configuration alone)."""
    return build_integration_health(config, store)


@router.get("/api/v1/audit", response_model=AuditListResponse)
def list_audit_events(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _auth: AuthContext = Depends(require_admin),
    store: InMemoryStore = Depends(get_store),
) -> AuditListResponse:
    """Return append-only application audit events (admin only)."""
    records, total = store.audit.list_recent(limit=limit, offset=offset)
    return AuditListResponse(
        items=[
            AuditEventPublic(
                event_id=r.event_id,
                timestamp=r.timestamp,
                actor=r.actor,
                role=r.role,
                case_id=r.case_id,
                operation=r.operation,
                target=r.target,
                result=r.result,
                reason=r.reason,
                correlation_id=r.correlation_id,
            )
            for r in records
        ],
        total=total,
        durability_notice=(
            "In-memory append-only audit log: non-durable across restarts and not "
            "a substitute for a production tamper-proof audit platform."
        ),
    )
