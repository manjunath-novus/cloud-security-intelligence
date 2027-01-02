from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Annotated, Any, Literal

from fastapi import Request, APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.security import (
    TenantContext,
    require_organization, get_current_user, require_organization_admin,
)
from app.core.database import get_db
from app.reconciliation import utc
from app.core.rate_limit import require_scan_budget
from app.core.config import settings
from app.discovery.azure import AzureAdapter
from app.discovery.base import DiscoveryError, Scope, collect
from app.discovery.fixtures import FixtureAdapter
from app.models import CloudAccount, CloudResource

router = APIRouter(prefix="/api/resources", tags=["resources"])


def _serialize_resource(resource: CloudResource, account: CloudAccount | None = None) -> dict[str, Any]:
    return {
        "id": resource.id,
        "cloudAccountId": resource.cloudAccountId,
        "provider": account.provider.value if account and getattr(account.provider, "value", None) else (account.provider if account else None),
        "accountName": account.name if account else None,
        "providerResourceId": resource.providerResourceId,
        "name": resource.name,
        "resourceType": resource.resourceType,
        "region": resource.region,
        "discoverySource": resource.discoverySource.upper(),
        "metadata": resource.metadata_,
        "observedAt": utc(resource.observedAt).isoformat() if resource.observedAt else None,
        "lastEvaluation": resource.lastEvaluation,
        "createdAt": resource.createdAt.isoformat() if getattr(resource, "createdAt", None) else None,
        "updatedAt": resource.updatedAt.isoformat() if getattr(resource, "updatedAt", None) else None,
    }


@router.get("")
def list_resources(
    tenant: Annotated[TenantContext, Depends(require_organization)],
    db: Annotated[Session, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    search: str | None = Query(default=None),
    provider: str | None = Query(default=None),
    resourceType: str | None = Query(default=None),
    cloudAccountId: str | None = Query(default=None),
    discoverySource: str | None = Query(default=None),
) -> dict[str, Any]:
    org_id = tenant.organization.id

    stmt = (
        select(CloudResource, CloudAccount)
        .join(CloudAccount, CloudResource.cloudAccountId == CloudAccount.id)
        .where(CloudAccount.organizationId == org_id)
    )

    if cloudAccountId and cloudAccountId != "all":
        stmt = stmt.where(CloudResource.cloudAccountId == cloudAccountId)

    if resourceType and resourceType != "all":
        stmt = stmt.where(CloudResource.resourceType == resourceType)

    if provider and provider != "all":
        stmt = stmt.where(CloudAccount.provider == provider.upper())

    if discoverySource and discoverySource.lower() != "all":
        stmt = stmt.where(func.upper(CloudResource.discoverySource) == discoverySource.upper())

    if search and search.strip():
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                CloudResource.name.ilike(pattern),
                CloudResource.providerResourceId.ilike(pattern),
                CloudResource.resourceType.ilike(pattern),
                CloudResource.region.ilike(pattern),
            )
        )

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    total_pages = max(1, (total + limit - 1) // limit) if total > 0 else 1
    offset = (page - 1) * limit

    rows = db.execute(
        stmt.order_by(CloudResource.name.asc()).offset(offset).limit(limit)
    ).all()

    return {
        "items": [_serialize_resource(res, acc) for res, acc in rows],
        "pagination": {
            "page": page,
            "limit": limit,
            "total": total,
            "totalPages": total_pages,
        },
    }


@router.get("/{resource_id}")
def get_resource(
    resource_id: str,
    tenant: Annotated[TenantContext, Depends(require_organization)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    row = db.execute(
        select(CloudResource, CloudAccount)
        .join(CloudAccount, CloudResource.cloudAccountId == CloudAccount.id)
        .where(
            CloudResource.id == resource_id,
            CloudAccount.organizationId == tenant.organization.id,
        )
    ).first()

    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found.")

    res, acc = row
    return {"resource": _serialize_resource(res, acc)}


@router.post("/discover/{account_id}")
def discover_resources(
    account_id: str, request: Request,
    tenant: Annotated[TenantContext, Depends(require_scan_budget)],
    db: Annotated[Session, Depends(get_db)],
    mode: Literal["simulated", "azure"] = "simulated",
) -> dict[str, Any]:
    org_id = tenant.organization.id
    account = db.scalar(
        select(CloudAccount).where(
            CloudAccount.id == account_id,
            CloudAccount.organizationId == org_id,
        ).with_for_update()
    )
    if not account:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cloud account not found.")

    if not account.isActive:
        raise HTTPException(409, "Choose an active account for discovery.")

    scope = Scope(account.id, org_id, account.provider, account.accountId)
    adapter = AzureAdapter() if mode == "azure" else FixtureAdapter()
    if mode == "azure":
        # Do not hold a database transaction or row lock during network I/O.
        db.rollback()
    try:
        observations = collect(adapter, scope)
    except DiscoveryError as exc:
        raise HTTPException(exc.status, str(exc)) from None

    if mode == "azure":
        user = get_current_user(db, request.cookies.get(settings.session_cookie_name))
        require_organization_admin(require_organization(user, db, org_id))
        account = db.scalar(select(CloudAccount).where(
            CloudAccount.id == account_id, CloudAccount.organizationId == org_id,
        ).with_for_update().execution_options(populate_existing=True))
        if (not account or not account.isActive or
                Scope(account.id, org_id, account.provider, account.accountId) != scope):
            raise HTTPException(409, "Cloud account changed during discovery. Retry.")
    now = datetime.now(timezone.utc)
    resource_key = func.lower(CloudResource.providerResourceId) if mode == "azure" else CloudResource.providerResourceId
    matches = db.scalars(select(CloudResource).where(
        CloudResource.cloudAccountId == account.id,
        resource_key.in_([row.providerResourceId for row in observations]),
    )).all()
    existing = {(r.providerResourceId.lower() if mode == "azure" else r.providerResourceId): r for r in matches}
    if len(matches) != len(existing):
        raise HTTPException(409, "Ambiguous provider IDs. Review the existing inventory.")
    if any(row.discoverySource.upper() != adapter.source for row in existing.values()):
        raise HTTPException(409, "Resource ID belongs to a different inventory source.")
    upserted = []
    for item in observations:
        row = existing.get(item.providerResourceId)
        if row is None:
            row = CloudResource(id=secrets.token_hex(16), cloudAccountId=account.id,
                                providerResourceId=item.providerResourceId, provider=account.provider,
                                discoverySource=adapter.source)
            db.add(row)
        row.name = item.name
        row.resourceType = item.resourceType
        row.region = item.region
        row.metadata_ = item.metadataJson.model_dump(exclude_none=True)
        row.updatedAt = now
        row.observedAt = now
        upserted.append(row)

    db.flush()
    result = {
        "cloudAccountId": account.id, "discoverySource": adapter.source,
        "discoveredCount": len(upserted), "created": len(upserted) - len(existing),
        "updated": len(existing), "items": [_serialize_resource(row, account) for row in upserted],
    }
    db.commit()
    return result
