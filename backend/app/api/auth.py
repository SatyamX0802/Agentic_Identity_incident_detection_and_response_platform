"""Local authentication endpoints (login, logout, current session)."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from app.config import AppConfig
from app.core.auth import (
    SESSION_COOKIE_NAME,
    AuthContext,
    create_user_session,
    get_config,
    get_current_auth,
    get_store,
    verify_csrf,
)
from app.core.logging import log_event
from app.core.security import verify_password
from app.models.schemas import AuthSessionResponse, LoginRequest, UserPublic
from app.repositories.memory import InMemoryStore, UserRecord

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
logger = logging.getLogger("aiir.auth")


def _to_public_user(user: UserRecord) -> UserPublic:
    return UserPublic(
        user_id=user.user_id,
        username=user.username,
        email=user.email,
        role=user.role,  # type: ignore[arg-type]
        is_active=user.is_active,
        created_at=user.created_at,
    )


@router.post("/login", response_model=AuthSessionResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    config: AppConfig = Depends(get_config),
    store: InMemoryStore = Depends(get_store),
) -> AuthSessionResponse:
    """Authenticate local user with scrypt verification, rate limiting, and signed HttpOnly cookie."""
    client_ip = request.client.host if request.client else "unknown"
    identifier_key = payload.identifier.strip().lower()
    correlation_id = getattr(request.state, "correlation_id", None)
    request_id = getattr(request.state, "request_id", None)

    rate_limiter = request.app.state.login_rate_limiter
    if not rate_limiter.allow(f"ip:{client_ip}") or not rate_limiter.allow(
        f"user:{identifier_key}"
    ):
        store.record_audit(
            actor=identifier_key,
            role="anonymous",
            operation="auth_login_rate_limited",
            target=client_ip,
            result="denied",
            reason="Login rate limit exceeded.",
            correlation_id=correlation_id,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Please wait and try again.",
        )

    user = store.users.get_by_identifier(payload.identifier)
    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        store.record_audit(
            actor=identifier_key,
            role="anonymous",
            operation="auth_login_failed",
            target=identifier_key,
            result="denied",
            reason="Invalid credentials or inactive account.",
            correlation_id=correlation_id,
        )
        log_event(
            logger,
            logging.WARNING,
            "Login attempt failed",
            request_id=request_id,
            correlation_id=correlation_id,
            operation="auth_login",
            result="denied",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password.",
        )

    session, signed_cookie = create_user_session(store, config, user)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=signed_cookie,
        max_age=config.session_ttl_seconds,
        httponly=True,
        secure=config.cookie_secure,
        samesite="lax",
        path="/",
    )

    store.record_audit(
        actor=user.username,
        role=user.role,
        operation="auth_login_succeeded",
        target=user.user_id,
        result="success",
        correlation_id=correlation_id,
    )
    log_event(
        logger,
        logging.INFO,
        "User logged in",
        request_id=request_id,
        correlation_id=correlation_id,
        operation="auth_login",
        result="success",
        actor=user.username,
        role=user.role,
    )

    return AuthSessionResponse(
        user=_to_public_user(user),
        csrf_token=session.csrf_token,
        expires_at=session.expires_at,
    )


@router.get("/me", response_model=AuthSessionResponse)
def get_me(
    auth: AuthContext = Depends(get_current_auth),
    config: AppConfig = Depends(get_config),
) -> AuthSessionResponse:
    """Return the authenticated user's profile and active session CSRF token."""
    return AuthSessionResponse(
        user=_to_public_user(auth.user),
        csrf_token=auth.session.csrf_token,
        expires_at=auth.session.expires_at,
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(verify_csrf),
    config: AppConfig = Depends(get_config),
    store: InMemoryStore = Depends(get_store),
) -> Response:
    """Invalidate the current server-side session and clear the session cookie."""
    store.sessions.delete(auth.session.session_id)
    store.record_audit(
        actor=auth.user.username,
        role=auth.user.role,
        operation="auth_logout",
        target=auth.user.user_id,
        result="success",
        correlation_id=getattr(request.state, "correlation_id", None),
    )
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        httponly=True,
        secure=config.cookie_secure,
        samesite="lax",
        path="/",
    )
    response.status_code = status.HTTP_204_NO_CONTENT
    return response
