"""FastAPI application entrypoint and security middleware for the AIIR Platform."""

from __future__ import annotations

import logging
import os
import threading
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api import auth as auth_router
from app.api import cases as cases_router
from app.api import governance as governance_router
from app.api import integrations as integrations_router
from app.api import investigation as investigation_router
from app.api import system as system_router
from app.api import users as users_router
from app.config import AppConfig
from app.core.auth import bootstrap_admin_if_empty
from app.core.logging import configure_logging, log_event
from app.core.security import SlidingWindowRateLimiter
from app.repositories.memory import InMemoryStore
from app.services.pipeline import IncidentPipeline
from app.services.sentinel_ingest import SentinelSyncError, sync_sentinel_incidents

MAX_REQUEST_BODY_BYTES = 1_048_576  # 1 MiB
logger = logging.getLogger("aiir.app")


def create_app(
    config: AppConfig | None = None,
    store: InMemoryStore | None = None,
) -> FastAPI:
    """Create and validate the FastAPI application instance."""
    resolved_config = AppConfig.from_env() if config is None else config
    resolved_config.validate(require_auth_secrets=True)
    configure_logging(resolved_config.log_level)

    resolved_store = InMemoryStore() if store is None else store
    bootstrap_admin_if_empty(resolved_store, resolved_config)

    stop_event = threading.Event()

    @asynccontextmanager
    async def lifespan(app_: FastAPI):
        # Run startup connectivity probe in background thread so all configured
        # providers (Microsoft, GCP, Vertex AI, threat intelligence, executor sign-in)
        # reflect CONNECTED on initial load without requiring a manual click.
        def _startup_probe() -> None:
            try:
                from app.services.integration_health import run_connectivity_checks

                run_connectivity_checks(
                    app_.state.config,
                    app_.state.store,
                    http_client=getattr(app_.state, "graph_http_client", None),
                    vertex_service=app_.state.pipeline.vertex_service,
                )
            except Exception as e:
                log_event(logger, logging.WARNING, "Startup integration connectivity probe error",
                          operation="startup_probe", result="warning", error_type=type(e).__name__)

        probe_thread = threading.Thread(target=_startup_probe, name="aiir-startup-probe", daemon=True)
        probe_thread.start()

        poller = None
        if sentinel_autosync_enabled(resolved_config):
            poller = threading.Thread(
                target=_sentinel_poll_loop, args=(app_, stop_event), name="aiir-sentinel-poller", daemon=True
            )
            poller.start()
        yield
        stop_event.set()
        app_.state.pipeline.shutdown()

    app = FastAPI(
        title="Agentic Identity Incident Response (AIIR) Platform",
        version="0.19.0",
        description="AI-assisted identity incident investigation for Microsoft Sentinel with Vertex AI.",
        lifespan=lifespan,
    )
    app.state.config = resolved_config
    app.state.store = resolved_store
    app.state.graph_http_client = None
    app.state.pipeline = IncidentPipeline(
        resolved_store,
        resolved_config,
        http_client_provider=lambda: getattr(app.state, "graph_http_client", None),
    )
    app.state.login_rate_limiter = SlidingWindowRateLimiter(
        max_requests=resolved_config.login_rate_limit_per_minute,
        window_seconds=60,
    )

    if resolved_config.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(resolved_config.cors_origins),
            allow_credentials=True,
            allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
            allow_headers=["Content-Type", "X-CSRF-Token", "X-Correlation-ID"],
        )

    @app.middleware("http")
    async def request_context_and_security_headers(request: Request, call_next):
        request_id = f"req_{uuid.uuid4().hex[:12]}"
        correlation_id = request.headers.get("X-Correlation-ID") or f"cor_{uuid.uuid4().hex[:12]}"
        request.state.request_id = request_id
        request.state.correlation_id = correlation_id

        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > MAX_REQUEST_BODY_BYTES:
                    return JSONResponse(
                        status_code=413,
                        content={
                            "detail": "Request payload exceeds maximum allowed size.",
                            "request_id": request_id,
                            "correlation_id": correlation_id,
                        },
                    )
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={
                        "detail": "Invalid Content-Length header.",
                        "request_id": request_id,
                        "correlation_id": correlation_id,
                    },
                )

        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Correlation-ID"] = correlation_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; object-src 'none'"
        )
        return response

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "detail": exc.detail,
                "request_id": getattr(request.state, "request_id", None),
                "correlation_id": getattr(request.state, "correlation_id", None),
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        log_event(
            logger,
            logging.ERROR,
            "Unhandled application error",
            request_id=getattr(request.state, "request_id", None),
            correlation_id=getattr(request.state, "correlation_id", None),
            operation=request.url.path,
            result="error",
            error_type=type(exc).__name__,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "detail": "An internal error occurred.",
                "request_id": getattr(request.state, "request_id", None),
                "correlation_id": getattr(request.state, "correlation_id", None),
            },
        )

    app.include_router(system_router.router)
    app.include_router(auth_router.router)
    app.include_router(users_router.router)
    app.include_router(cases_router.router)
    app.include_router(investigation_router.router)
    app.include_router(governance_router.router)
    app.include_router(integrations_router.router)

    static_dir = Path(os.environ.get("STATIC_DIR", "static"))
    if static_dir.is_dir() and (static_dir / "index.html").is_file():
        app.mount("/", StaticFiles(directory=str(static_dir), html=True), name="spa")

    return app


def sentinel_autosync_enabled(config: AppConfig) -> bool:
    """Automatic sync runs when Sentinel is configured and SENTINEL_POLL_INTERVAL_SECONDS > 0."""
    from app.integrations.sentinel import SentinelClient

    return config.sentinel_poll_interval_seconds > 0 and SentinelClient(config).arm_configured()


def _sentinel_poll_loop(app: FastAPI, stop_event: threading.Event) -> None:
    """Automatic Sentinel sync: once shortly after startup, then every SENTINEL_POLL_INTERVAL_SECONDS."""
    config: AppConfig = app.state.config
    store: InMemoryStore = app.state.store
    delay = 5.0
    while not stop_event.wait(delay):
        delay = float(config.sentinel_poll_interval_seconds)
        try:
            sync_sentinel_incidents(
                store,
                config,
                actor="system.sentinel_poller",
                actor_role="system",
                submit=lambda cid: app.state.pipeline.submit(cid) if config.auto_investigate else None,
                http_client=getattr(app.state, "graph_http_client", None),
            )
        except SentinelSyncError as exc:
            log_event(logger, logging.WARNING, "Scheduled Sentinel sync failed",
                      operation="sentinel_sync", result="error", error_category=exc.category)
        except Exception as exc:  # noqa: BLE001 - keep the poller alive
            log_event(logger, logging.ERROR, "Scheduled Sentinel sync crashed",
                      operation="sentinel_sync", result="error", error_type=type(exc).__name__)
