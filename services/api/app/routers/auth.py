from datetime import datetime, timezone
import hashlib
import hmac
import re
import secrets
from typing import Annotated

from fastapi import APIRouter, Cookie, Depends, Header, HTTPException, Request, Response, status
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy import func, select, text, update
from sqlalchemy.orm import Session as DbSession

from app.core.config import settings
from app.core.database import get_db
from app.core.rate_limit import RateLimiter, get_rate_limiter, peer_address
from app.core.security import (
    create_user_session,
    get_current_user,
    hash_password,
    hash_session_token,
    verify_password,
    valid_bcrypt_password,
)
from app.models import (
    Organization,
    OrganizationMembership,
    OrganizationRole,
    OrganizationStatus,
    Session,
    User,
    UserStatus,
)

router = APIRouter(prefix="/api", tags=["Authentication"])


class BootstrapRequest(BaseModel):
    setupKey: str = Field(min_length=32, max_length=512)
    email: EmailStr
    password: str = Field(min_length=12, max_length=72)
    organizationName: str = Field(min_length=2, max_length=100)

    _bcrypt_bytes = field_validator("password")(valid_bcrypt_password)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=72)

    _bcrypt_bytes = field_validator("password")(valid_bcrypt_password)


# Public dummy hash with the same bcrypt work factor as new credentials.
DUMMY_PASSWORD_HASH = "$2b$12$1dvM./sQWShLhAtiIYlmB.2qlsO1.MumhsXp578PaEzAqZBmPxq76"


def _set_session_cookie(response: Response, token: str, expires_at: datetime) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=token,
        httponly=True,
        secure=settings.environment == "production",
        samesite="lax",
        path="/",
        expires=expires_at,
    )


@router.post("/bootstrap/initial-owner", status_code=status.HTTP_201_CREATED)
def bootstrap_initial_owner(
    payload: BootstrapRequest,
    response: Response,
    request: Request,
    limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    db: Annotated[DbSession, Depends(get_db)],
    user_agent: Annotated[str | None, Header(alias="User-Agent")] = None,
) -> dict:
    limiter.bootstrap(peer_address(request))
    expected_key = settings.initial_owner_setup_key
    if not expected_key or len(expected_key) < 32:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Initial owner setup is not configured.",
        )

    supplied_digest = hashlib.sha256(payload.setupKey.encode("utf-8")).digest()
    expected_digest = hashlib.sha256(expected_key.encode("utf-8")).digest()
    if not hmac.compare_digest(supplied_digest, expected_digest):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid setup key.")

    # All PostgreSQL workers serialize the initial-owner check within this schema.
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(126120, hashtext(current_schema()::text))"))
    existing_count = db.scalar(select(func.count()).select_from(User)) or 0
    if existing_count > 0:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Initial owner setup has already been completed.",
        )

    normalized_email = payload.email.strip().lower()
    slug_base = re.sub(r"[^a-z0-9]+", "-", payload.organizationName.strip().lower()).strip("-")
    slug = f"{slug_base}-{secrets.token_hex(4)}"
    now = datetime.now(timezone.utc)

    user = User(
        id=secrets.token_hex(16),
        email=normalized_email,
        passwordHash=hash_password(payload.password),
        status=UserStatus.ACTIVE,
        createdAt=now,
        updatedAt=now,
    )
    organization = Organization(
        id=secrets.token_hex(16),
        name=payload.organizationName.strip(),
        slug=slug,
        createdAt=now,
        updatedAt=now,
    )
    membership = OrganizationMembership(
        id=secrets.token_hex(16),
        userId=user.id,
        organizationId=organization.id,
        role=OrganizationRole.OWNER,
        createdAt=now,
        updatedAt=now,
    )

    db.add_all([user, organization, membership])
    db.flush()
    token, expires_at = create_user_session(db, user.id, user_agent)
    db.commit()
    _set_session_cookie(response, token, expires_at)

    return {
        "message": "Initial owner created successfully.",
        "user": {"id": user.id, "email": user.email},
        "organization": {
            "id": organization.id,
            "name": organization.name,
            "slug": organization.slug,
        },
    }


@router.post("/auth/register", status_code=status.HTTP_403_FORBIDDEN)
def register_disabled() -> dict[str, str]:
    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Registration is not available yet.")


@router.post("/auth/login")
def login(
    payload: LoginRequest,
    response: Response,
    request: Request,
    limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    db: Annotated[DbSession, Depends(get_db)],
    user_agent: Annotated[str | None, Header(alias="User-Agent")] = None,
) -> dict:
    limiter.login(payload.email, peer_address(request))
    user = db.scalar(select(User).where(User.email == payload.email.strip().lower()))
    active = user is not None and user.status == UserStatus.ACTIVE
    verified = verify_password(payload.password, user.passwordHash if active else DUMMY_PASSWORD_HASH)
    if not active or not verified:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")

    token, expires_at = create_user_session(db, user.id, user_agent)
    db.commit()
    _set_session_cookie(response, token, expires_at)

    return {
        "message": "Login successful.",
        "user": {"id": user.id, "email": user.email},
    }


@router.post("/auth/logout")
def logout(
    response: Response,
    db: Annotated[DbSession, Depends(get_db)],
    session_token: Annotated[str | None, Cookie(alias=settings.session_cookie_name)] = None,
) -> dict[str, str]:
    if session_token and len(session_token) <= 256:
        session_row = db.scalar(
            select(Session).where(Session.tokenHash == hash_session_token(session_token))
        )
        if session_row and session_row.revokedAt is None:
            session_row.revokedAt = datetime.now(timezone.utc)
            db.commit()

    response.delete_cookie(key=settings.session_cookie_name, path="/", httponly=True,
                           secure=settings.environment == "production", samesite="lax")
    return {"message": "Logout successful."}


@router.get("/auth/me")
def get_me(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict:
    memberships = db.execute(
        select(Organization, OrganizationMembership.role)
        .join(OrganizationMembership, OrganizationMembership.organizationId == Organization.id)
        .where(
            OrganizationMembership.userId == current_user.id,
            Organization.status == OrganizationStatus.ACTIVE,
        )
        .order_by(Organization.name, Organization.id)
    )
    return {
        "user": {"id": current_user.id, "email": current_user.email},
        "organizations": [
            {"id": org.id, "name": org.name, "slug": org.slug, "role": role.value}
            for org, role in memberships
        ],
    }


def _active_sessions(user_id: str, now: datetime):
    return (
        Session.userId == user_id,
        Session.revokedAt.is_(None),
        Session.expiresAt > now,
    )


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


@router.get("/auth/sessions")
def list_sessions(
    request: Request,
    response: Response,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict:
    response.headers["Cache-Control"] = "no-store"
    current = hash_session_token(request.cookies[settings.session_cookie_name])
    rows = db.scalars(
        select(Session)
        .where(*_active_sessions(current_user.id, datetime.now(timezone.utc)))
        .order_by(Session.createdAt.desc(), Session.id.desc())
    )
    return {"sessions": [
        {
            "id": row.id,
            "current": row.tokenHash == current,
            "userAgent": (row.userAgent or "")[:250],
            "createdAt": _utc(row.createdAt),
            "expiresAt": _utc(row.expiresAt),
        }
        for row in rows
    ]}


def _revoke_other_sessions(
    request: Request, db: DbSession, user_id: str, session_id: str | None = None
) -> dict:
    current = hash_session_token(request.cookies[settings.session_cookie_name])
    now = datetime.now(timezone.utc)
    stmt = update(Session).where(*_active_sessions(user_id, now), Session.tokenHash != current)
    if session_id is not None:
        stmt = stmt.where(Session.id == session_id)
    result = db.execute(stmt.values(revokedAt=now).execution_options(synchronize_session=False))
    if session_id is not None and not result.rowcount:
        raise HTTPException(404, "No matching active session on another device.")
    db.commit()
    return {"revoked": result.rowcount}


@router.delete("/auth/sessions/{session_id}")
def revoke_session(
    session_id: str,
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict:
    return _revoke_other_sessions(request, db, current_user.id, session_id)


@router.post("/auth/sessions/revoke-others")
def revoke_others(
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict:
    return _revoke_other_sessions(request, db, current_user.id)
