from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.security import (
    TenantContext,
    require_organization,
)
from app.core.database import get_db
from app.core.rate_limit import require_scan_budget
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
        "createdAt": resource.createdAt.isoformat() if getattr(resource, "createdAt", None) else None,
        "updatedAt": resource.updatedAt.isoformat() if getattr(resource, "updatedAt", None) else None,
    }


def _simulated_resources_for_account(account: CloudAccount) -> list[dict[str, Any]]:
    provider = account.provider.value if hasattr(account.provider, "value") else str(account.provider)
    scope = account.accountId or account.id

    if provider == "AZURE":
        return [
            {
                "providerResourceId": f"/subscriptions/{scope}/resourceGroups/rg-sec/providers/Microsoft.Storage/storageAccounts/stpub{account.id[:6]}",
                "name": f"stpub-{account.id[:6]}",
                "resourceType": "Microsoft.Storage/storageAccounts",
                "region": "eastus",
                "metadataJson": {"allowBlobPublicAccess": True},
            },
            {
                "providerResourceId": f"/subscriptions/{scope}/resourceGroups/rg-sec/providers/Microsoft.Compute/disks/osdisk-{account.id[:6]}",
                "name": f"osdisk-{account.id[:6]}",
                "resourceType": "Microsoft.Compute/disks",
                "region": "eastus",
                "metadataJson": {"encryptionEnabled": False},
            },
            {
                "providerResourceId": f"/subscriptions/{scope}/resourceGroups/rg-sec/providers/Microsoft.Network/networkSecurityGroups/nsg-ssh-{account.id[:6]}",
                "name": f"nsg-ssh-{account.id[:6]}",
                "resourceType": "Microsoft.Network/networkSecurityGroups",
                "region": "eastus",
                "metadataJson": {"openInboundPorts": [22], "sourceAddressPrefix": "0.0.0.0/0"},
            },
            {
                "providerResourceId": f"/subscriptions/{scope}/resourceGroups/rg-sec/providers/Microsoft.KeyVault/vaults/kv-{account.id[:6]}",
                "name": f"kv-{account.id[:6]}",
                "resourceType": "Microsoft.KeyVault/vaults",
                "region": "eastus",
                "metadataJson": {"purgeProtectionEnabled": False},
            },
        ]

    return [
        {
            "providerResourceId": f"{provider.lower()}:{scope}:bucket-{account.id[:6]}",
            "name": f"bucket-{account.id[:6]}",
            "resourceType": "StorageBucket",
            "region": "us-east-1",
            "metadataJson": {"publicAccess": True},
        },
        {
            "providerResourceId": f"{provider.lower()}:{scope}:volume-{account.id[:6]}",
            "name": f"volume-{account.id[:6]}",
            "resourceType": "BlockVolume",
            "region": "us-east-1",
            "metadataJson": {"encryptionEnabled": False},
        },
    ]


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
    account_id: str,
    tenant: Annotated[TenantContext, Depends(require_scan_budget)],
    db: Annotated[Session, Depends(get_db)],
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

    now = datetime.now(timezone.utc)
    templates = _simulated_resources_for_account(account)
    upserted: list[CloudResource] = []

    for item in templates:
        existing = db.scalar(
            select(CloudResource)
            .join(CloudAccount, CloudResource.cloudAccountId == CloudAccount.id)
            .where(
                CloudAccount.organizationId == org_id,
                CloudResource.cloudAccountId == account.id,
                CloudResource.providerResourceId == item["providerResourceId"],
            )
        )
        if existing:
            existing.name = item["name"]
            existing.resourceType = item["resourceType"]
            existing.region = item["region"]
            existing.metadata_ = item["metadataJson"]
            existing.provider = account.provider
            existing.discoverySource = "SIMULATED"
            existing.updatedAt = now
            upserted.append(existing)
        else:
            resource = CloudResource(
                id=secrets.token_hex(16),
                cloudAccountId=account.id,
                providerResourceId=item["providerResourceId"],
                name=item["name"],
                resourceType=item["resourceType"],
                region=item["region"],
                provider=account.provider,
                metadata_=item["metadataJson"],
                discoverySource="SIMULATED",
            )
            db.add(resource)
            upserted.append(resource)

    db.commit()
    for res in upserted:
        db.refresh(res)

    return {
        "cloudAccountId": account.id,
        "discoveredCount": len(upserted),
        "items": [_serialize_resource(res, account) for res in upserted],
    }