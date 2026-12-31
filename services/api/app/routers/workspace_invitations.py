"""Issue and redeem expiring invitation credentials; no public registration."""
from datetime import datetime, timedelta, timezone
import secrets
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from app.core.database import get_db
from app.core.rate_limit import RateLimiter, get_rate_limiter, peer_address
from app.core.security import (
    TenantContext, create_user_session, hash_password, hash_session_token,
    require_organization_admin, valid_bcrypt_password, verify_password,
)
from app.core.workspace import active_role, lock_manager, lock_workspace, may_invite
from app.models import OrganizationMembership, OrganizationRole, User, UserStatus, WorkspaceInvitation
from app.routers.auth import _set_session_cookie, _utc

router = APIRouter(prefix="/api", tags=["Workspace invitations"])
INVALID = "Invitation is invalid, expired or no longer available."


class IssueInvitation(BaseModel):
    email: EmailStr
    role: OrganizationRole = OrganizationRole.VIEWER
    expiresInHours: int = Field(default=48, ge=1, le=168)


class AcceptInvitation(BaseModel):
    token: str = Field(pattern=r"^[a-f0-9]{64}$")
    email: EmailStr
    password: str = Field(min_length=1, max_length=72)

    _bcrypt_bytes = field_validator("password")(valid_bcrypt_password)


def _status(row: WorkspaceInvitation, now: datetime) -> str:
    if row.acceptedAt is not None:
        return "ACCEPTED"
    if row.revokedAt is not None:
        return "REVOKED"
    return "EXPIRED" if _utc(row.expiresAt) <= now else "PENDING"


def _summary(row: WorkspaceInvitation, now: datetime) -> dict:
    return {
        "id": row.id, "email": row.email, "role": row.role.value,
        "status": _status(row, now), "createdAt": _utc(row.createdAt),
        "expiresAt": _utc(row.expiresAt),
    }


def _membership(db: DbSession, org_id: str, user_id: str):
    return db.scalar(select(OrganizationMembership).where(
        OrganizationMembership.organizationId == org_id,
        OrganizationMembership.userId == user_id,
    ))


@router.post("/workspace/invitations", status_code=201)
def issue_invitation(
    payload: IssueInvitation,
    tenant: Annotated[TenantContext, Depends(require_organization_admin)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict:
    org_id = tenant.organization.id
    role = lock_manager(db, org_id, tenant.user.id)
    if not may_invite(role, payload.role):
        raise HTTPException(403, "You cannot invite a member with this role.")
    email = payload.email.strip().lower()
    now = datetime.now(timezone.utc)
    member = db.scalar(select(OrganizationMembership.id).join(
        User, User.id == OrganizationMembership.userId
    ).where(OrganizationMembership.organizationId == org_id, User.email == email))
    if member:
        raise HTTPException(409, "This email is already a workspace member.")
    pending = db.scalar(select(WorkspaceInvitation.id).where(
        WorkspaceInvitation.organizationId == org_id, WorkspaceInvitation.email == email,
        WorkspaceInvitation.acceptedAt.is_(None), WorkspaceInvitation.revokedAt.is_(None),
        WorkspaceInvitation.expiresAt > now,
    ).limit(1))
    if pending:
        raise HTTPException(409, "A pending invitation already exists for this email.")
    raw = secrets.token_hex(32)
    row = WorkspaceInvitation(
        id=secrets.token_hex(16), organizationId=org_id, email=email,
        role=payload.role, issuedById=tenant.user.id, tokenHash=hash_session_token(raw),
        createdAt=now, expiresAt=now + timedelta(hours=payload.expiresInHours),
    )
    db.add(row)
    db.commit()
    return {"invitation": _summary(row, now), "token": raw}


@router.get("/workspace/invitations")
def list_invitations(
    tenant: Annotated[TenantContext, Depends(require_organization_admin)],
    db: Annotated[DbSession, Depends(get_db)],
    page: Annotated[int, Query(ge=1, le=100000)] = 1,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
) -> dict:
    scope = WorkspaceInvitation.organizationId == tenant.organization.id
    total = db.scalar(select(func.count()).select_from(WorkspaceInvitation).where(scope)) or 0
    rows = db.scalars(select(WorkspaceInvitation).where(scope).order_by(
        WorkspaceInvitation.createdAt.desc(), WorkspaceInvitation.id.desc()
    ).offset((page - 1) * limit).limit(limit)).all()
    now = datetime.now(timezone.utc)
    return {"invitations": [_summary(row, now) for row in rows], "total": total, "page": page, "limit": limit}


@router.delete("/workspace/invitations/{invitation_id}")
def revoke_invitation(
    invitation_id: str,
    tenant: Annotated[TenantContext, Depends(require_organization_admin)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict:
    org_id = tenant.organization.id
    role = lock_manager(db, org_id, tenant.user.id)
    row = db.scalar(select(WorkspaceInvitation).where(
        WorkspaceInvitation.id == invitation_id, WorkspaceInvitation.organizationId == org_id,
    ))
    if row is None:
        raise HTTPException(404, "Invitation not found.")
    if not may_invite(role, row.role):
        raise HTTPException(403, "You cannot revoke an invitation for this role.")
    now = datetime.now(timezone.utc)
    if _status(row, now) != "PENDING":
        raise HTTPException(409, "Only a pending invitation can be revoked.")
    row.revokedAt = now
    db.commit()
    return {"invitation": _summary(row, now)}


@router.post("/auth/invitations/accept")
def accept_invitation(
    payload: AcceptInvitation, request: Request, response: Response,
    limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    db: Annotated[DbSession, Depends(get_db)],
    user_agent: Annotated[str | None, Header(alias="User-Agent")] = None,
) -> dict:
    # Acceptance authenticates an existing user or sets a new user's password.
    # Share the same IP/account budget as login; token retries can't bypass it.
    email = payload.email.strip().lower()
    limiter.login(email, peer_address(request))
    token_hash = hash_session_token(payload.token)
    org_id = db.scalar(select(WorkspaceInvitation.organizationId).where(
        WorkspaceInvitation.tokenHash == token_hash
    ))
    if org_id is None:
        raise HTTPException(400, INVALID)
    try:
        org = lock_workspace(db, org_id)
    except HTTPException:
        raise HTTPException(400, INVALID) from None
    # Read again under the workspace lock, including current expiry and issuer role.
    row = db.scalar(select(WorkspaceInvitation).where(WorkspaceInvitation.tokenHash == token_hash))
    now = datetime.now(timezone.utc)
    if (row is None or row.email != email or _status(row, now) != "PENDING"
            or not may_invite(active_role(db, org_id, row.issuedById), row.role)):
        raise HTTPException(400, INVALID)
    # Serialize creation for the same normalized email across distinct workspaces.
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(126121, hashtext(current_schema()::text || ':' || :email))"),
                   {"email": email})
    user = db.scalar(select(User).where(User.email == email))
    if user is not None:
        if user.status != UserStatus.ACTIVE or not verify_password(payload.password, user.passwordHash):
            raise HTTPException(401, "Invalid email or password.")
        if _membership(db, org_id, user.id):
            raise HTTPException(409, "You are already a workspace member.")
    else:
        if len(payload.password) < 12:
            raise HTTPException(422, "New accounts require a password of at least 12 characters.")
        user = User(id=secrets.token_hex(16), email=email, passwordHash=hash_password(payload.password),
                    status=UserStatus.ACTIVE)
        db.add(user)
    # Recheck time after lock waits and password hashing.
    now = datetime.now(timezone.utc)
    if _utc(row.expiresAt) <= now:
        raise HTTPException(400, INVALID)
    try:
        db.flush()
        db.add(OrganizationMembership(id=secrets.token_hex(16), userId=user.id,
                                      organizationId=org_id, role=row.role))
        row.acceptedAt = now
        token, expires_at = create_user_session(db, user.id, user_agent)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Workspace membership could not be created. Try again.") from None
    _set_session_cookie(response, token, expires_at)
    return {"user": {"id": user.id, "email": user.email},
            "organization": {"id": org.id, "name": org.name, "slug": org.slug, "role": row.role.value}}
