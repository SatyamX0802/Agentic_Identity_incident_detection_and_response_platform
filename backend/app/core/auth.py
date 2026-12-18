"""Authentication, session management, CSRF validation, and RBAC dependencies."""

from __future__ import annotations

import hmac
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from fastapi import Depends, HTTPException, Request, status

from app.config import AppConfig
from app.core.security import generate_token, sign_token, verify_signed_token
from app.repositories.memory import InMemoryStore, SessionRecord, UserRecord

SESSION_COOKIE_NAME = "aiir_session"
CSRF_HEADER_NAME = "X-CSRF-Token"


@dataclass(frozen=True)
class AuthContext:
    user: UserRecord
    session: SessionRecord


def bootstrap_admin_if_empty(store: InMemoryStore, config: AppConfig) -> bool:
    """Initialize the bootstrap administrator ONLY when the in-memory user store is empty.

    Never overwrites or resets an existing administrator password.
    Never logs bootstrap credentials.
    """
    with store.lock:
        if store.users.count() > 0:
            return False
        if not config.bootstrap_admin_user or not config.bootstrap_admin_password_hash:
            return False

        identifier = config.bootstrap_admin_user.strip()
        if "@" in identifier:
            email = identifier
            username = identifier.split("@", 1)[0]
        else:
            username = identifier
            email = f"{identifier}@local.invalid"

        admin_user = UserRecord(
            user_id=f"usr_{uuid.uuid4().hex[:12]}",
            username=username,
            email=email,
            password_hash=config.bootstrap_admin_password_hash,
            role="admin",
            is_active=True,
            created_at=datetime.now(UTC),
        )
        store.users.create(admin_user)
        store.record_audit(
            actor="system",
            role="system",
            operation="bootstrap_admin_initialized",
            target=admin_user.user_id,
            result="success",
            reason="In-memory user store was empty at startup.",
        )
        return True


def create_user_session(
    store: InMemoryStore,
    config: AppConfig,
    user: UserRecord,
) -> tuple[SessionRecord, str]:
    """Create a new server-side session and return (session, signed_cookie_value)."""
    now = datetime.now(UTC)
    session = SessionRecord(
        session_id=generate_token(32),
        user_id=user.user_id,
        csrf_token=generate_token(32),
        created_at=now,
        expires_at=now + timedelta(seconds=config.session_ttl_seconds),
    )
    store.sessions.create(session)
    signed_cookie = sign_token(session.session_id, config.app_session_secret)
    return session, signed_cookie


def get_config(request: Request) -> AppConfig:
    return request.app.state.config


def get_store(request: Request) -> InMemoryStore:
    return request.app.state.store


def get_current_auth(
    request: Request,
    config: AppConfig = Depends(get_config),
    store: InMemoryStore = Depends(get_store),
) -> AuthContext:
    """Resolve and validate the signed HttpOnly session cookie."""
    raw_cookie = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_cookie:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    session_id = verify_signed_token(raw_cookie, config.app_session_secret)
    if not session_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session signature.",
        )

    session = store.sessions.get(session_id)
    if session is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired or invalid.",
        )

    user = store.users.get_by_id(session.user_id)
    if user is None or not user.is_active:
        store.sessions.delete(session_id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or unavailable.",
        )

    return AuthContext(user=user, session=session)


def verify_csrf(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    store: InMemoryStore = Depends(get_store),
) -> AuthContext:
    """Enforce CSRF token header validation on state-changing requests."""
    provided = request.headers.get(CSRF_HEADER_NAME, "")
    if not provided or not hmac.compare_digest(provided, auth.session.csrf_token):
        store.record_audit(
            actor=auth.user.username,
            role=auth.user.role,
            operation="csrf_validation_failed",
            target=request.url.path,
            result="denied",
            reason="Missing or invalid X-CSRF-Token header.",
            correlation_id=getattr(request.state, "correlation_id", None),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token.",
        )
    return auth


def require_admin(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    store: InMemoryStore = Depends(get_store),
) -> AuthContext:
    """Enforce administrator role on backend routes."""
    if auth.user.role != "admin":
        store.record_audit(
            actor=auth.user.username,
            role=auth.user.role,
            operation="authorization_denied",
            target=request.url.path,
            result="denied",
            reason="Administrator role required.",
            correlation_id=getattr(request.state, "correlation_id", None),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator role required.",
        )
    return auth


def require_admin_csrf(
    request: Request,
    auth: AuthContext = Depends(verify_csrf),
    store: InMemoryStore = Depends(get_store),
) -> AuthContext:
    """Enforce both valid CSRF token and administrator role for mutating admin routes."""
    if auth.user.role != "admin":
        store.record_audit(
            actor=auth.user.username,
            role=auth.user.role,
            operation="authorization_denied",
            target=request.url.path,
            result="denied",
            reason="Administrator role required.",
            correlation_id=getattr(request.state, "correlation_id", None),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator role required.",
        )
    return auth
