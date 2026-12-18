"""Administrator-only local user management endpoints."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.core.auth import AuthContext, get_store, require_admin, require_admin_csrf
from app.core.security import hash_password
from app.models.schemas import (
    CreateUserRequest,
    UpdateUserRequest,
    UserListResponse,
    UserPublic,
)
from app.repositories.memory import InMemoryStore, UserRecord

router = APIRouter(prefix="/api/v1/users", tags=["users"])


def _to_public_user(user: UserRecord) -> UserPublic:
    return UserPublic(
        user_id=user.user_id,
        username=user.username,
        email=user.email,
        role=user.role,  # type: ignore[arg-type]
        is_active=user.is_active,
        created_at=user.created_at,
    )


@router.get("", response_model=UserListResponse)
def list_users(
    _auth: AuthContext = Depends(require_admin),
    store: InMemoryStore = Depends(get_store),
) -> UserListResponse:
    """List all local application users (admin only)."""
    users = store.users.list_all()
    return UserListResponse(
        items=[_to_public_user(u) for u in users],
        total=len(users),
    )


@router.post("", response_model=UserPublic, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: CreateUserRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin_csrf),
    store: InMemoryStore = Depends(get_store),
) -> UserPublic:
    """Create a new local application user with scrypt-hashed password (admin only)."""
    if "@" not in payload.email:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Email must be a valid address format.",
        )

    new_user = UserRecord(
        user_id=f"usr_{uuid.uuid4().hex[:12]}",
        username=payload.username.strip(),
        email=payload.email.strip().lower(),
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
        created_at=datetime.now(UTC),
    )
    try:
        created = store.users.create(new_user)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    store.record_audit(
        actor=auth.user.username,
        role=auth.user.role,
        operation="user_created",
        target=created.user_id,
        result="success",
        reason=f"role={created.role}",
        correlation_id=getattr(request.state, "correlation_id", None),
    )
    return _to_public_user(created)


@router.patch("/{user_id}", response_model=UserPublic)
def update_user(
    user_id: str,
    payload: UpdateUserRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin_csrf),
    store: InMemoryStore = Depends(get_store),
) -> UserPublic:
    """Activate/deactivate a user or update role (admin only). Invalidates sessions on deactivation."""
    if payload.role is None and payload.is_active is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="At least one of 'role' or 'is_active' must be provided.",
        )

    if user_id == auth.user.user_id and payload.is_active is False:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot deactivate their own active account.",
        )

    if user_id == auth.user.user_id and payload.role is not None and payload.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot demote their own active account.",
        )

    updated = store.users.update(user_id, role=payload.role, is_active=payload.is_active)
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found.",
        )

    if payload.is_active is False:
        store.sessions.delete_for_user(user_id)

    store.record_audit(
        actor=auth.user.username,
        role=auth.user.role,
        operation="user_updated",
        target=updated.user_id,
        result="success",
        reason=f"role={updated.role}, is_active={updated.is_active}",
        correlation_id=getattr(request.state, "correlation_id", None),
    )
    return _to_public_user(updated)
