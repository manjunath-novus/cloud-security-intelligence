from datetime import datetime, timedelta, timezone
import secrets
from typing import Annotated, Any, Literal
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session as DbSession, selectinload
from app.core.database import get_db
from app.core.rate_limit import require_scan_budget
from app.core.security import TenantContext, require_organization, require_organization_admin
from app.models import (
    CloudAccount,
    CloudIdentity,
    CloudRoleAssignment,
    IamRemediationRequest,
    PrincipalType,
    RemediationStatus,
)

router = APIRouter(prefix="/api/iam", tags=["IAM Risk & Remediation"])


class RoleAssignmentInput(BaseModel):
    roleName: str = Field(min_length=1)
    scope: str = Field(min_length=1)
    permissions: list[Annotated[str, Field(max_length=1024)]] = Field(default_factory=list, max_length=100)


class IdentityScanInput(BaseModel):
    principalId: str = Field(min_length=1)
    displayName: str = Field(min_length=1)
    principalType: PrincipalType = PrincipalType.USER
    isEnabled: bool = True
    mfaEnabled: bool | None = None
    lastSignInAt: datetime | None = None
    assignments: list[RoleAssignmentInput] = Field(default_factory=list, max_length=100)


class IamRiskScanRequest(BaseModel):
    cloudAccountId: str
    identities: list[IdentityScanInput] = Field(min_length=1, max_length=100)


class CreateRemediationRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    cloudIdentityId: str
    ruleId: str = Field(min_length=1)
    proposedAction: str = Field(min_length=5, max_length=500)


class ReviewRemediationRequest(BaseModel):
    decision: Literal["APPROVED", "REJECTED"]
    reviewNotes: str | None = Field(default=None, max_length=500)


def evaluate_identity_risks(identity: IdentityScanInput) -> list[dict[str, Any]]:
    risks: list[dict[str, Any]] = []
    if not identity.isEnabled:
        return risks

    # Rule 1: Human user without MFA
    if identity.principalType == PrincipalType.USER and identity.mfaEnabled is False:
        risks.append(
            {
                "ruleId": "IAM-MFA-001",
                "severity": "HIGH",
                "weight": 20,
                "title": "Privileged or Active User Missing MFA",
                "detail": f"User '{identity.displayName}' is active without Multi-Factor Authentication enforced.",
            }
        )

    # Rule 2: Stale enabled Service Principal (> 90 days inactive)
    if identity.principalType == PrincipalType.SERVICE_PRINCIPAL and identity.lastSignInAt:
        last_seen = (
            identity.lastSignInAt
            if identity.lastSignInAt.tzinfo is not None
            else identity.lastSignInAt.replace(tzinfo=timezone.utc)
        )
        if datetime.now(timezone.utc) - last_seen > timedelta(days=90):
            risks.append(
                {
                    "ruleId": "IAM-STALE-001",
                    "severity": "MEDIUM",
                    "weight": 12,
                    "title": "Stale Enabled Service Principal",
                    "detail": f"Service principal '{identity.displayName}' has been inactive for over 90 days.",
                }
            )

    for assignment in identity.assignments:
        role_lower = assignment.roleName.lower()
        scope_parts = [p for p in assignment.scope.strip("/").split("/") if p]
        is_subscription_or_root = len(scope_parts) <= 2

        # Rule 3: Broad Owner / User Access Administrator at subscription/root scope
        if is_subscription_or_root and role_lower in ("owner", "user access administrator"):
            risks.append(
                {
                    "ruleId": "IAM-PRIV-001",
                    "severity": "CRITICAL",
                    "weight": 30,
                    "title": "Subscription-Wide Privilege Escalation Role",
                    "detail": f"'{identity.displayName}' holds '{assignment.roleName}' at '{assignment.scope}'.",
                }
            )

        # Rule 4: Wildcard '*' permission action
        if "*" in assignment.permissions:
            risks.append(
                {
                    "ruleId": "IAM-WILDCARD-001",
                    "severity": "HIGH",
                    "weight": 20,
                    "title": "Wildcard IAM Action Permission ('*')",
                    "detail": f"Role '{assignment.roleName}' assigned to '{identity.displayName}' grants '*' actions.",
                }
            )

    return risks


@router.get("/snapshot/{account_id}")
def iam_snapshot(
    account_id: str,
    tenant: Annotated[TenantContext, Depends(require_organization)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict[str, Any]:
    account = db.scalar(select(CloudAccount).where(
        CloudAccount.organizationId == tenant.organization.id, CloudAccount.id == account_id
    ))
    if not account:
        raise HTTPException(404, "Cloud account not found.")
    identities = db.scalars(
        select(CloudIdentity).where(CloudIdentity.cloudAccountId == account_id)
        .options(selectinload(CloudIdentity.role_assignments))
        .order_by(CloudIdentity.displayName, CloudIdentity.id)
    ).all()
    risks = []
    records = []
    for identity in identities:
        item = IdentityScanInput(
            principalId=identity.principalId, displayName=identity.displayName,
            principalType=identity.principalType, isEnabled=identity.isEnabled,
            mfaEnabled=identity.mfaEnabled, lastSignInAt=identity.lastSignInAt,
            assignments=[
                RoleAssignmentInput(roleName=a.roleName, scope=a.scope, permissions=a.permissions)
                for a in identity.role_assignments
            ],
        )
        records.append({"id": identity.id, **item.model_dump()})
        for risk in evaluate_identity_risks(item):
            risks.append({"cloudIdentityId": identity.id, "displayName": identity.displayName, **risk})
    requests = db.scalars(
        select(IamRemediationRequest)
        .join(CloudIdentity, CloudIdentity.id == IamRemediationRequest.cloudIdentityId)
        .where(
            CloudIdentity.cloudAccountId == account_id,
            IamRemediationRequest.organizationId == tenant.organization.id,
        )
        .order_by(IamRemediationRequest.createdAt.desc(), IamRemediationRequest.id)
    ).all()
    return {
        "identities": records,
        "risks": risks,
        "iamRiskScore": min(100, sum(r["weight"] for r in risks)),
        "remediations": [
            {
                "id": req.id, "cloudIdentityId": req.cloudIdentityId,
                "ruleId": req.ruleId, "proposedAction": req.proposedAction,
                "status": req.status.value,
            }
            for req in requests
        ],
    }


@router.post("/risk/scan")
def scan_iam_risks(
    payload: IamRiskScanRequest,
    tenant: Annotated[TenantContext, Depends(require_scan_budget)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict[str, Any]:
    account = db.scalar(
        select(CloudAccount).where(
            CloudAccount.id == payload.cloudAccountId,
            CloudAccount.organizationId == tenant.organization.id,
        ).with_for_update()
    )
    if not account:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Cloud account not found in the active organization.",
        )

    if not account.isActive:
        raise HTTPException(409, "Choose an active account.")
    if len({i.principalId for i in payload.identities}) != len(payload.identities):
        raise HTTPException(422, "Each principal may appear only once in a scan.")

    detected_risks: list[dict[str, Any]] = []
    total_weight = 0

    for item in payload.identities:
        identity_row = db.scalar(
            select(CloudIdentity).where(
                CloudIdentity.cloudAccountId == account.id,
                CloudIdentity.principalId == item.principalId,
            )
        )
        replace_grants = "assignments" in item.model_fields_set
        if not identity_row:
            identity_row = CloudIdentity(
                id=secrets.token_hex(16),
                cloudAccountId=account.id,
                principalId=item.principalId,
                displayName=item.displayName,
                principalType=item.principalType,
                isEnabled=item.isEnabled,
                mfaEnabled=item.mfaEnabled,
                lastSignInAt=item.lastSignInAt,
            )
            db.add(identity_row)
            db.flush()

        else:
            identity_row.displayName = item.displayName
            identity_row.principalType = item.principalType
            identity_row.isEnabled = item.isEnabled
            if "mfaEnabled" in item.model_fields_set:
                identity_row.mfaEnabled = item.mfaEnabled
            else:
                item.mfaEnabled = identity_row.mfaEnabled
            identity_row.lastSignInAt = item.lastSignInAt
            # Assignments describe the current state for each submitted principal.
            # Leave existing grants intact when a partial input omits assignments.
            if replace_grants:
                # A repeat scan must preserve grant IDs and legacy provider links.
                existing = sorted((g.roleName, g.scope, g.permissions) for g in identity_row.role_assignments)
                incoming = sorted((g.roleName, g.scope, g.permissions) for g in item.assignments)
                replace_grants = existing != incoming
            if replace_grants:
                db.execute(delete(CloudRoleAssignment).where(
                    CloudRoleAssignment.cloudIdentityId == identity_row.id
                ))
            else:
                item.assignments = [
                    RoleAssignmentInput(roleName=a.roleName, scope=a.scope, permissions=a.permissions)
                    for a in identity_row.role_assignments
                ]

        for assign in item.assignments if replace_grants else []:
            db.add(
                CloudRoleAssignment(
                    id=secrets.token_hex(16),
                    cloudIdentityId=identity_row.id,
                    roleName=assign.roleName,
                    scope=assign.scope,
                    permissions=assign.permissions,
                )
            )

        for risk in evaluate_identity_risks(item):
            total_weight += risk["weight"]
            detected_risks.append(
                {
                    "cloudIdentityId": identity_row.id,
                    "principalId": item.principalId,
                    "displayName": item.displayName,
                    **risk,
                }
            )

    db.commit()
    iam_risk_score = min(total_weight, 100)

    return {
        "cloudAccountId": account.id,
        "identitiesEvaluated": len(payload.identities),
        "risksDetected": len(detected_risks),
        "iamRiskScore": iam_risk_score,
        "risks": detected_risks,
    }


@router.post("/remediations", status_code=status.HTTP_201_CREATED)
def create_remediation_request(
    payload: CreateRemediationRequest,
    tenant: Annotated[TenantContext, Depends(require_organization)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict[str, Any]:
    identity = db.scalar(
        select(CloudIdentity)
        .join(CloudAccount, CloudIdentity.cloudAccountId == CloudAccount.id)
        .where(
            CloudIdentity.id == payload.cloudIdentityId,
            CloudAccount.organizationId == tenant.organization.id,
        )
        .with_for_update(of=CloudIdentity)
    )
    if not identity:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Cloud identity not found in the active organization.",
        )

    # Serialize API requests per identity before checking for existing work.
    active = db.scalar(
        select(IamRemediationRequest.id).where(
            IamRemediationRequest.organizationId == tenant.organization.id,
            IamRemediationRequest.cloudIdentityId == identity.id,
            IamRemediationRequest.ruleId == payload.ruleId,
            IamRemediationRequest.status.in_([
                RemediationStatus.PENDING_APPROVAL, RemediationStatus.APPROVED,
            ]),
        ).limit(1)
    )
    if active is not None:
        raise HTTPException(409, "This identity already has an active request for this rule.")

    remediation = IamRemediationRequest(
        id=secrets.token_hex(16),
        organizationId=tenant.organization.id,
        cloudIdentityId=identity.id,
        ruleId=payload.ruleId,
        proposedAction=payload.proposedAction.strip(),
        status=RemediationStatus.PENDING_APPROVAL,
        requestedByUserId=tenant.user.id,
    )
    db.add(remediation)
    db.flush()
    result = {
        "remediation": {
            "id": remediation.id,
            "cloudIdentityId": remediation.cloudIdentityId,
            "ruleId": remediation.ruleId,
            "proposedAction": remediation.proposedAction,
            "status": remediation.status.value,
        }
    }
    db.commit()
    return result


@router.patch("/remediations/{remediation_id}/review")
def review_remediation_request(
    remediation_id: str,
    payload: ReviewRemediationRequest,
    tenant: Annotated[TenantContext, Depends(require_organization_admin)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict[str, Any]:
    remediation = db.scalar(
        select(IamRemediationRequest).where(
            IamRemediationRequest.id == remediation_id,
            IamRemediationRequest.organizationId == tenant.organization.id,
        ).with_for_update()
    )
    if not remediation:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remediation request not found.")
    if remediation.status != RemediationStatus.PENDING_APPROVAL:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Only pending remediation requests can be reviewed.",
        )

    remediation.status = (
        RemediationStatus.APPROVED if payload.decision == "APPROVED" else RemediationStatus.REJECTED
    )
    remediation.reviewedByUserId = tenant.user.id
    remediation.reviewNotes = payload.reviewNotes
    db.flush()
    result = {
        "remediation": {
            "id": remediation.id,
            "status": remediation.status.value,
            "reviewedByUserId": remediation.reviewedByUserId,
            "reviewNotes": remediation.reviewNotes,
        }
    }
    db.commit()
    return result


@router.post("/remediations/{remediation_id}/verify")
def verify_remediation_request(
    remediation_id: str,
    tenant: Annotated[TenantContext, Depends(require_organization_admin)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict[str, Any]:
    remediation = db.scalar(
        select(IamRemediationRequest).where(
            IamRemediationRequest.id == remediation_id,
            IamRemediationRequest.organizationId == tenant.organization.id,
        ).with_for_update()
    )
    if not remediation:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remediation request not found.")
    if remediation.status != RemediationStatus.APPROVED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Remediation must be APPROVED before verification.",
        )

    remediation.status = RemediationStatus.VERIFIED
    remediation.verifiedAt = datetime.now(timezone.utc)
    db.flush()
    result = {
        "remediation": {
            "id": remediation.id,
            "status": remediation.status.value,
            "verifiedAt": remediation.verifiedAt.isoformat(),
        }
    }
    db.commit()
    return result
