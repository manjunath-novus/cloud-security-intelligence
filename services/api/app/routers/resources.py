from typing import Annotated

from fastapi import APIRouter, Depends, Header, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.core.database import get_db
from app.core.security import get_current_user
from app.models import CloudResource, User

router = APIRouter(prefix="/api", tags=["Resources"])


@router.get("/resources")
def list_resources(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[DbSession, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    x_organization_id: Annotated[str | None, Header(alias="X-Organization-Id")] = None,
) -> dict:
    stmt = select(CloudResource)
    count_stmt = select(func.count()).select_from(CloudResource)

    # Filter by organization if CloudResource has an organizationId column
    org_col = getattr(CloudResource, "organizationId", None) or getattr(
        CloudResource, "organization_id", None
    )
    if x_organization_id and org_col is not None:
        stmt = stmt.where(org_col == x_organization_id)
        count_stmt = count_stmt.where(org_col == x_organization_id)

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(stmt.offset((page - 1) * limit).limit(limit)).all()

    items = []
    for row in rows:
        items.append(
            {
                "id": getattr(row, "id", None),
                "name": getattr(row, "name", None),
                "type": getattr(row, "type", None) or getattr(row, "resourceType", None),
                "region": getattr(row, "region", None),
                "provider": getattr(row, "provider", None),
                "cloudAccountId": getattr(row, "cloudAccountId", None)
                or getattr(row, "cloud_account_id", None),
            }
        )

    return {
        "items": items,
        "total": total,
        "page": page,
        "limit": limit,
        "count": len(items),
        "resources": items,
    }