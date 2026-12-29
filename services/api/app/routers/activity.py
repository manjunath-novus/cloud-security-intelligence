"""Workspace history of recorded finding lifecycle events."""
from datetime import timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import TenantContext, require_organization
from app.models import CloudAccount, CloudResource, SecurityFinding, SecurityFindingEvent

router = APIRouter(prefix="/api/security", tags=["Finding activity"])


@router.get("/activity")
def activity(
    tenant: Annotated[TenantContext, Depends(require_organization)],
    db: Annotated[Session, Depends(get_db)],
    eventType: Literal["ACKNOWLEDGED", "RESOLVED", "REOPENED"] | None = None,
    search: str = Query("", max_length=120),
    before: str | None = Query(None, min_length=1, max_length=150),
    limit: int = Query(20, ge=1, le=100),
) -> dict:
    event = SecurityFindingEvent
    query = (
        select(event, SecurityFinding.ruleId, SecurityFinding.title, CloudResource.name, CloudAccount.name)
        .select_from(event)
        .join(SecurityFinding, SecurityFinding.id == event.securityFindingId)
        .join(CloudResource, CloudResource.id == SecurityFinding.cloudResourceId)
        .join(CloudAccount, CloudAccount.id == CloudResource.cloudAccountId)
        .where(CloudAccount.organizationId == tenant.organization.id)
    )
    if eventType:
        query = query.where(event.eventType == eventType)
    if search.strip():
        fields = (SecurityFinding.ruleId, SecurityFinding.title, CloudAccount.name, CloudResource.name)
        query = query.where(or_(*(c.icontains(search.strip(), autoescape=True) for c in fields)))
    if before:
        # Resolve the cursor inside the same workspace and filters. Timestamps can tie.
        stamp = db.scalar(query.with_only_columns(event.createdAt).where(event.id == before))
        if stamp is None:
            raise HTTPException(400, "Invalid activity cursor. Refresh the activity feed.")
        query = query.where(or_(
            event.createdAt < stamp, and_(event.createdAt == stamp, event.id < before)
        ))
    rows = db.execute(query.order_by(event.createdAt.desc(), event.id.desc()).limit(limit + 1)).all()
    return {
        "nextCursor": rows[limit - 1][0].id if len(rows) > limit else None,
        "events": [
            {
                "id": item.id, "findingId": item.securityFindingId, "ruleId": rule, "title": title,
                "resource": resource, "account": account, "eventType": item.eventType,
                "actorType": item.actorType, "note": item.note,
                "createdAt": item.createdAt if item.createdAt.tzinfo else item.createdAt.replace(tzinfo=timezone.utc),
            }
            for item, rule, title, resource, account in rows[:limit]
        ],
    }
