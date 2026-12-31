"""Tenant-scoped member administration, with serialized ownership checks."""
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session as DbSession

from app.core.database import get_db
from app.core.security import TenantContext, require_organization_admin
from app.core.workspace import LOWER_ROLES, lock_manager, may_invite
from app.models import OrganizationMembership, OrganizationRole, User, UserStatus, WorkspaceInvitation
from app.routers.auth import _utc

router = APIRouter(prefix="/api/workspace/members", tags=["Workspace members"])


class ChangeRole(BaseModel):
    role: OrganizationRole


def _representation(member: OrganizationMembership, user: User) -> dict:
    return {
        "id": member.id, "userId": user.id, "email": user.email,
        "role": member.role.value, "userStatus": user.status.value,
        "createdAt": _utc(member.createdAt),
    }


def _target(db: DbSession, org_id: str, membership_id: str):
    row = db.execute(select(OrganizationMembership, User).join(
        User, User.id == OrganizationMembership.userId
    ).where(
        OrganizationMembership.id == membership_id,
        OrganizationMembership.organizationId == org_id,
    ).execution_options(populate_existing=True)).one_or_none()
    if row is None:
        raise HTTPException(404, "Member not found.")
    return row


def _authorize_change(actor: OrganizationRole, current: OrganizationRole, new: OrganizationRole | None):
    if actor == OrganizationRole.OWNER:
        return
    if current not in LOWER_ROLES or (new is not None and new not in LOWER_ROLES):
        raise HTTPException(403, "Administrators can only manage analysts and viewers.")


def _protect_last_owner(db: DbSession, org_id: str, member: OrganizationMembership, user: User):
    if member.role != OrganizationRole.OWNER or user.status != UserStatus.ACTIVE:
        return
    active_owners = db.scalar(select(func.count()).select_from(OrganizationMembership).join(
        User, User.id == OrganizationMembership.userId
    ).where(
        OrganizationMembership.organizationId == org_id,
        OrganizationMembership.role == OrganizationRole.OWNER,
        User.status == UserStatus.ACTIVE,
    ))
    if active_owners <= 1:
        raise HTTPException(409, "The workspace must retain at least one active owner.")


def _revoke_ineligible_invites(db: DbSession, org_id: str, user_id: str, role: OrganizationRole | None):
    disallowed = [r for r in OrganizationRole if not may_invite(role, r)]
    now = datetime.now(timezone.utc)
    db.execute(update(WorkspaceInvitation).where(
        WorkspaceInvitation.organizationId == org_id,
        WorkspaceInvitation.issuedById == user_id,
        WorkspaceInvitation.role.in_(disallowed),
        WorkspaceInvitation.acceptedAt.is_(None),
        WorkspaceInvitation.revokedAt.is_(None),
        WorkspaceInvitation.expiresAt > now,
    ).values(revokedAt=now))


@router.get("")
def list_members(
    tenant: Annotated[TenantContext, Depends(require_organization_admin)],
    db: Annotated[DbSession, Depends(get_db)],
    page: Annotated[int, Query(ge=1, le=100000)] = 1,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
) -> dict:
    scope = OrganizationMembership.organizationId == tenant.organization.id
    total = db.scalar(select(func.count()).select_from(OrganizationMembership).where(scope)) or 0
    rows = db.execute(select(OrganizationMembership, User).join(
        User, User.id == OrganizationMembership.userId
    ).where(scope).order_by(User.email, OrganizationMembership.id)
        .offset((page - 1) * limit).limit(limit)).all()
    return {"members": [_representation(member, user) for member, user in rows],
            "total": total, "page": page, "limit": limit}


@router.patch("/{membership_id}")
def change_member_role(
    membership_id: str, payload: ChangeRole,
    tenant: Annotated[TenantContext, Depends(require_organization_admin)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict:
    org_id = tenant.organization.id
    actor = lock_manager(db, org_id, tenant.user.id)
    member, user = _target(db, org_id, membership_id)
    _authorize_change(actor, member.role, payload.role)
    if member.role == payload.role:
        return {"member": _representation(member, user)}
    if payload.role == OrganizationRole.OWNER and user.status != UserStatus.ACTIVE:
        raise HTTPException(409, "A disabled account cannot become an owner.")
    if payload.role != OrganizationRole.OWNER:
        _protect_last_owner(db, org_id, member, user)
    member.role = payload.role
    _revoke_ineligible_invites(db, org_id, user.id, payload.role)
    db.commit()
    return {"member": _representation(member, user)}


@router.delete("/{membership_id}")
def remove_member(
    membership_id: str,
    tenant: Annotated[TenantContext, Depends(require_organization_admin)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict:
    org_id = tenant.organization.id
    actor = lock_manager(db, org_id, tenant.user.id)
    member, user = _target(db, org_id, membership_id)
    _authorize_change(actor, member.role, None)
    _protect_last_owner(db, org_id, member, user)
    _revoke_ineligible_invites(db, org_id, user.id, None)
    db.delete(member)
    db.commit()
    return {"removed": True}
