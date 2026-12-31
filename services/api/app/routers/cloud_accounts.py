import secrets
from typing import Annotated, Literal
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession
from app.core.database import get_db
from app.core.security import TenantContext, require_organization, require_organization_admin
from app.discovery.azure import binding
from app.discovery.base import Scope
from app.models import CloudAccount

router = APIRouter(prefix="/api/cloud-accounts", tags=["Cloud Accounts"])


class CreateCloudAccountRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    provider: Literal["AZURE", "AWS", "GCP"]
    accountId: str = Field(min_length=1, max_length=150)
    environment: Literal["development", "staging", "production"] = "development"
    region: str | None = Field(default=None, min_length=1, max_length=100)


def serialize_account(account: CloudAccount) -> dict:
    return {
        "id": account.id,
        "organizationId": account.organizationId,
        "name": account.name,
        "provider": account.provider,
        "accountId": account.accountId,
        "azureInventoryGroup": binding(Scope(account.id, account.organizationId, account.provider, account.accountId)),
        "environment": account.environment,
        "region": account.region,
        "isActive": account.isActive,
        "createdAt": account.createdAt.isoformat(),
    }


@router.get("")
def list_cloud_accounts(
    tenant: Annotated[TenantContext, Depends(require_organization)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict:
    accounts = db.scalars(
        select(CloudAccount)
        .where(CloudAccount.organizationId == tenant.organization.id)
        .order_by(CloudAccount.createdAt.desc())
    ).all()

    return {
        "count": len(accounts),
        "accounts": [serialize_account(acc) for acc in accounts],
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def create_cloud_account(
    payload: CreateCloudAccountRequest,
    tenant: Annotated[TenantContext, Depends(require_organization_admin)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict:
    lookup = select(CloudAccount.id).where(
        CloudAccount.organizationId == tenant.organization.id,
        CloudAccount.provider == payload.provider,
        CloudAccount.accountId == payload.accountId.strip(),
    )
    conflict = "This cloud account is already registered."
    if db.scalar(lookup) is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=conflict)

    account = CloudAccount(
        id=secrets.token_hex(16),
        organizationId=tenant.organization.id,
        name=payload.name.strip(),
        provider=payload.provider,
        accountId=payload.accountId.strip(),
        environment=payload.environment,
        region=payload.region.strip() if payload.region else None,
        isActive=True,
    )
    db.add(account)
    try:
        db.commit()
    except IntegrityError as exc:
        # Another request can win after the initial lookup. Prisma key names vary.
        db.rollback()
        if db.scalar(lookup) is not None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=conflict) from exc
        raise
    db.refresh(account)

    return {
        "message": "Cloud account registered successfully.",
        "account": serialize_account(account),
    }


@router.patch("/{account_id}/deactivate")
def deactivate_cloud_account(
    account_id: str,
    tenant: Annotated[TenantContext, Depends(require_organization_admin)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict:
    return _set_active(db, tenant, account_id, active=False)


@router.patch("/{account_id}/reactivate")
def reactivate_cloud_account(
    account_id: str,
    tenant: Annotated[TenantContext, Depends(require_organization_admin)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict:
    return _set_active(db, tenant, account_id, active=True)


def _set_active(db: DbSession, tenant: TenantContext, account_id: str, *, active: bool) -> dict:
    # Use the same per-account lock as discovery and scans.
    account = db.scalar(
        select(CloudAccount).where(
            CloudAccount.id == account_id,
            CloudAccount.organizationId == tenant.organization.id,
        ).with_for_update()
    )
    if not account:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cloud account not found.")
    if account.isActive == active:
        state = "active" if active else "inactive"
        raise HTTPException(status_code=409, detail=f"Cloud account is already {state}.")

    account.isActive = active
    db.flush()
    snapshot = serialize_account(account)
    db.commit()
    action = "reactivated" if active else "deactivated"
    return {"message": f"Cloud account {action} successfully.", "account": snapshot}
