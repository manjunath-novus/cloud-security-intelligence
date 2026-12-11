import secrets
from typing import Annotated, Any
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession
from app.core.database import get_db
from app.core.security import TenantContext, require_organization, require_organization_admin
from app.models import CloudAccount, CloudResource

router = APIRouter(prefix="/api/resources", tags=["Cloud Resources"])


@router.get("")
def list_cloud_resources(
    tenant: Annotated[TenantContext, Depends(require_organization)],
    db: Annotated[DbSession, Depends(get_db)],
    cloudAccountId: str | None = Query(default=None),
    provider: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
) -> dict[str, Any]:
    stmt = (
        select(CloudResource, CloudAccount)
        .join(CloudAccount, CloudResource.cloudAccountId == CloudAccount.id)
        .where(CloudAccount.organizationId == tenant.organization.id)
    )
    if cloudAccountId:
        stmt = stmt.where(CloudResource.cloudAccountId == cloudAccountId)
    if provider:
        stmt = stmt.where(CloudAccount.provider == provider)

    rows = db.execute(stmt).all()
    total = len(rows)
    start = (page - 1) * limit
    page_rows = rows[start : start + limit]

    return {
        "resources": [
            {
                "id": res.id,
                "cloudAccountId": res.cloudAccountId,
                "provider": acct.provider.value,
                "providerResourceId": res.providerResourceId,
                "name": res.name,
                "resourceType": res.resourceType,
                "region": res.region,
                "discoverySource": "SIMULATED",
                "metadata": res.metadata_json,
                "cloudAccount": {
                    "id": acct.id,
                    "name": acct.name,
                    "provider": acct.provider.value,
                    "environment": acct.environment,
                },
            }
            for res, acct in page_rows
        ],
        "pagination": {
            "page": page,
            "limit": limit,
            "total": total,
            "totalPages": max((total + limit - 1) // limit, 1),
        },
    }


@router.post("/discover/{account_id}")
def discover_account_resources(
    account_id: str,
    tenant: Annotated[TenantContext, Depends(require_organization_admin)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict[str, Any]:
    account = db.scalar(
        select(CloudAccount).where(
            CloudAccount.id == account_id,
            CloudAccount.organizationId == tenant.organization.id,
        )
    )
    if not account:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Cloud account not found in the active organization.",
        )

    samples = [
        (
            f"/subscriptions/{account.accountId}/resourceGroups/prod-rg/providers/Microsoft.Storage/storageAccounts/prodlogs01",
            "prodlogs01",
            "Microsoft.Storage/storageAccounts",
            "eastus",
            {"allowBlobPublicAccess": True, "supportsHttpsTrafficOnly": False},
        ),
        (
            f"/subscriptions/{account.accountId}/resourceGroups/prod-rg/providers/Microsoft.KeyVault/vaults/core-kv-01",
            "core-kv-01",
            "Microsoft.KeyVault/vaults",
            "eastus",
            {"enableSoftDelete": True, "enablePurgeProtection": False},
        ),
    ]

    created = 0
    updated = 0
    for provider_res_id, name, res_type, region, meta in samples:
        existing = db.scalar(
            select(CloudResource).where(
                CloudResource.cloudAccountId == account.id,
                CloudResource.providerResourceId == provider_res_id,
            )
        )
        if existing:
            existing.metadata_json = meta
            updated += 1
        else:
            db.add(
                CloudResource(
                    id=secrets.token_hex(16),
                    cloudAccountId=account.id,
                    providerResourceId=provider_res_id,
                    name=name,
                    resourceType=res_type,
                    region=region,
                    metadata_json=meta,
                )
            )
            created += 1

    db.commit()
    return {"created": created, "updated": updated}