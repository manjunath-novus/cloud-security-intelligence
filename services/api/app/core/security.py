from datetime import datetime, timedelta, timezone
import hashlib
import secrets
from typing import Annotated
from fastapi import Cookie, Depends, Header, HTTPException, status
from passlib.context import CryptContext
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession
from app.core.config import settings
from app.core.database import get_db
from app.models import (
    Organization,
    OrganizationMembership,
    OrganizationRole,
    OrganizationStatus,
    Session,
    User,
    UserStatus,
)

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(plain_password: str) -> str:
    return pwd_context.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    return pwd_context.verify(plain_password, password_hash)


def hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_user_session(db: DbSession, user_id: str, user_agent: str | None = None) -> tuple[str, datetime]:
    raw_token = secrets.token_hex(32)
    expires_at = datetime.now(timezone.utc) + timedelta(hours=settings.session_ttl_hours)
    session_row = Session(
        id=secrets.token_hex(16),
        userId=user_id,
        tokenHash=hash_session_token(raw_token),
        expiresAt=expires_at,
        userAgent=user_agent,
    )
    db.add(session_row)
    db.commit()
    return raw_token, expires_at


def get_current_user(
    db: Annotated[DbSession, Depends(get_db)],
    session_token: Annotated[str | None, Cookie(alias=settings.session_cookie_name)] = None,
) -> User:
    if not session_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")

    token_hash = hash_session_token(session_token)
    now = datetime.now(timezone.utc)

    stmt = (
        select(Session)
        .where(
            Session.tokenHash == token_hash,
            Session.revokedAt.is_(None),
            Session.expiresAt > now,
        )
    )
    session_row = db.scalar(stmt)
    if not session_row:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired session.")

    user = db.get(User, session_row.userId)
    if not user or user.status != UserStatus.ACTIVE:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account is inactive.")

    return user


class TenantContext:
    def __init__(self, user: User, organization: Organization, role: OrganizationRole) -> None:
        self.user = user
        self.organization = organization
        self.role = role


def require_organization(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[DbSession, Depends(get_db)],
    x_organization_id: Annotated[str | None, Header(alias="X-Organization-Id")] = None,
) -> TenantContext:
    if not x_organization_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="X-Organization-Id header is required.",
        )

    stmt = select(OrganizationMembership).where(
        OrganizationMembership.userId == current_user.id,
        OrganizationMembership.organizationId == x_organization_id,
    )
    membership = db.scalar(stmt)
    if not membership:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied for the requested organization.",
        )

    organization = db.get(Organization, x_organization_id)
    if not organization or organization.status != OrganizationStatus.ACTIVE:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Organization is inactive or unavailable.",
        )

    return TenantContext(user=current_user, organization=organization, role=membership.role)


def require_organization_admin(
    tenant: Annotated[TenantContext, Depends(require_organization)],
) -> TenantContext:
    if tenant.role not in (OrganizationRole.OWNER, OrganizationRole.ADMIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator or owner role required.",
        )
    return tenant