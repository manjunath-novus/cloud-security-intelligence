"""Serialize membership and invitation mutations on the workspace row."""
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Organization, OrganizationMembership, OrganizationRole, OrganizationStatus, User, UserStatus

MANAGERS = {OrganizationRole.OWNER, OrganizationRole.ADMIN}
LOWER_ROLES = {OrganizationRole.SECURITY_ANALYST, OrganizationRole.VIEWER}


def lock_workspace(db: Session, organization_id: str) -> Organization:
    org = db.scalar(select(Organization).where(
        Organization.id == organization_id
    ).with_for_update().execution_options(populate_existing=True))
    if org is None or org.status != OrganizationStatus.ACTIVE:
        raise HTTPException(403, "Organization is inactive or unavailable.")
    return org


def active_role(db: Session, organization_id: str, user_id: str) -> OrganizationRole | None:
    return db.scalar(select(OrganizationMembership.role).join(
        User, User.id == OrganizationMembership.userId
    ).where(
        OrganizationMembership.organizationId == organization_id,
        OrganizationMembership.userId == user_id,
        User.status == UserStatus.ACTIVE,
    ))


def lock_manager(db: Session, organization_id: str, user_id: str) -> OrganizationRole:
    lock_workspace(db, organization_id)
    role = active_role(db, organization_id, user_id)
    if role not in MANAGERS:
        raise HTTPException(403, "Administrator or owner role required.")
    return role


def may_invite(actor: OrganizationRole | None, target: OrganizationRole) -> bool:
    return target in LOWER_ROLES and actor in MANAGERS or (
        actor == OrganizationRole.OWNER and target == OrganizationRole.ADMIN
    )
