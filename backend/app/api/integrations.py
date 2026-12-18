"""Microsoft Sentinel synchronization, sync status, and admin connectivity checks."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.config import AppConfig
from app.core.auth import (
    AuthContext,
    get_config,
    get_current_auth,
    get_store,
    require_admin_csrf,
    verify_csrf,
)
from app.repositories.memory import InMemoryStore
from app.services.capabilities import check_read_capabilities
from app.services.integration_health import build_integration_health, run_connectivity_checks
from app.services.sentinel_ingest import SentinelSyncError, sync_sentinel_incidents
from app.services.write_access import check_write_access

router = APIRouter(prefix="/api/v1", tags=["integrations"])


def _sync(request: Request, auth: AuthContext, config: AppConfig, store: InMemoryStore) -> dict[str, Any]:
    pipeline = request.app.state.pipeline
    correlation_id = getattr(request.state, "correlation_id", None)
    try:
        return sync_sentinel_incidents(
            store,
            config,
            actor=auth.user.username,
            actor_role=auth.user.role,
            submit=lambda cid: pipeline.submit(cid, correlation_id=correlation_id) if config.auto_investigate else None,
            http_client=getattr(request.app.state, "graph_http_client", None),
            correlation_id=correlation_id,
        )
    except SentinelSyncError as exc:
        code = {
            "not_configured": status.HTTP_503_SERVICE_UNAVAILABLE,
            "sync_in_progress": status.HTTP_409_CONFLICT,
        }.get(exc.category, status.HTTP_502_BAD_GATEWAY)
        raise HTTPException(status_code=code, detail={"category": exc.category, "message": exc.message}) from exc


@router.post("/sentinel/sync")
def sentinel_sync(
    request: Request,
    auth: AuthContext = Depends(verify_csrf),
    config: AppConfig = Depends(get_config),
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    """Pull new/updated incidents from the configured Sentinel workspace (incremental cursor)."""
    return _sync(request, auth, config, store)


@router.post("/incidents/poll-sentinel", deprecated=True)
def poll_sentinel_incidents_legacy(
    request: Request,
    auth: AuthContext = Depends(verify_csrf),
    config: AppConfig = Depends(get_config),
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    """Deprecated alias of POST /api/v1/sentinel/sync (kept for v5 clients)."""
    return _sync(request, auth, config, store)


@router.get("/sentinel/status")
def sentinel_status(
    _auth: AuthContext = Depends(get_current_auth),
    config: AppConfig = Depends(get_config),
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    return build_integration_health(config, store).sentinel_sync


@router.post("/integrations/check")
def check_provider_connectivity(
    request: Request,
    auth: AuthContext = Depends(require_admin_csrf),
    config: AppConfig = Depends(get_config),
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    """Admin-only read-only probes of every provider, plus which response actions the executor app may run."""
    results = run_connectivity_checks(
        config,
        store,
        http_client=getattr(request.app.state, "graph_http_client", None),
        vertex_service=request.app.state.pipeline.vertex_service,
    )
    store.record_audit(actor=auth.user.username, role=auth.user.role, operation="integration_connectivity_checked",
                       target="all_providers", result="completed",
                       reason=", ".join(f"{r['key']}={r['status']}" for r in results)[:500],
                       correlation_id=getattr(request.state, "correlation_id", None))
    write_access = check_write_access(config, http_client=getattr(request.app.state, "graph_http_client", None))
    capabilities = check_read_capabilities(config, http_client=getattr(request.app.state, "graph_http_client", None))
    return {"results": results, "write_access": write_access, "read_capabilities": capabilities,
            "health": build_integration_health(config, store).model_dump(mode="json")}
