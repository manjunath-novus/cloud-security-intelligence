from datetime import datetime, timezone
import secrets
from typing import Annotated, Any
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session as DbSession
from app.core.database import get_db
from app.core.rate_limit import require_scan_budget
from app.core.payload_limits import MAX_SCAN_RESOURCES
from app.core.security import TenantContext, require_organization, require_organization_admin
from app.models import (
    CloudAccount,
    CloudResource,
    FindingStatus,
    IamRemediationRequest,
    RemediationStatus,
    SecurityFinding,
    SecurityFindingEvent,
    SecuritySeverity,
)

router = APIRouter(prefix="/api/security", tags=["CSPM Scanner & Findings"])

SEVERITY_WEIGHTS: dict[SecuritySeverity, int] = {
    SecuritySeverity.CRITICAL: 25,
    SecuritySeverity.HIGH: 15,
    SecuritySeverity.MEDIUM: 8,
    SecuritySeverity.LOW: 3,
    SecuritySeverity.INFORMATIONAL: 1,
}


class ResourceScanInput(BaseModel):
    providerResourceId: str = Field(min_length=1)
    name: str = Field(min_length=1)
    resourceType: str = Field(min_length=1)
    region: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class EvaluateScanRequest(BaseModel):
    cloudAccountId: str
    resources: list[ResourceScanInput] = Field(min_length=1, max_length=MAX_SCAN_RESOURCES)


def evaluate_azure_cspm_rules(resource: ResourceScanInput) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    rtype = resource.resourceType.lower()
    meta = resource.metadata

    # Rule 1: Publicly accessible Azure Storage Account / Blob Container
    if "storageaccount" in rtype and meta.get("allowBlobPublicAccess") is True:
        findings.append(
            {
                "ruleId": "AZ-STORAGE-001",
                "title": "Public Blob Access Enabled on Storage Account",
                "description": f"Storage account '{resource.name}' permits anonymous public read access to blobs.",
                "severity": SecuritySeverity.CRITICAL,
                "evidence": {"allowBlobPublicAccess": True},
                "remediation": "Set allowBlobPublicAccess=false and restrict network access via private endpoints.",
            }
        )

    # Rule 2: Unencrypted Managed Disk
    if "disk" in rtype and meta.get("encryptionEnabled") is False:
        findings.append(
            {
                "ruleId": "AZ-DISK-001",
                "title": "Managed Disk Encryption Disabled",
                "description": f"Managed disk '{resource.name}' does not have server-side or CMK encryption enabled.",
                "severity": SecuritySeverity.HIGH,
                "evidence": {"encryptionEnabled": False},
                "remediation": "Enable Azure Disk Encryption (ADE) or platform-managed SSE encryption.",
            }
        )

    # Rule 3: Network Security Group exposing SSH (22) or RDP (3389) to 0.0.0.0/0
    if "networksecuritygroup" in rtype:
        open_ports = [
            port for port in meta.get("openInboundPorts", []) if port in (22, 3389)
        ]
        if open_ports and meta.get("sourceAddressPrefix") in ("*", "0.0.0.0/0", "Internet"):
            findings.append(
                {
                    "ruleId": "AZ-NSG-001",
                    "title": "Management Ports Exposed to Internet",
                    "description": f"NSG '{resource.name}' exposes ports {open_ports} to {meta.get('sourceAddressPrefix')}.",
                    "severity": SecuritySeverity.CRITICAL,
                    "evidence": {
                        "openInboundPorts": open_ports,
                        "sourceAddressPrefix": meta.get("sourceAddressPrefix"),
                    },
                    "remediation": "Restrict inbound management traffic to Bastion or corporate VPN CIDR blocks.",
                }
            )

    # Rule 4: Key Vault without Soft Delete or Purge Protection
    if "vault" in rtype and meta.get("purgeProtectionEnabled") is False:
        findings.append(
            {
                "ruleId": "AZ-KV-001",
                "title": "Key Vault Purge Protection Disabled",
                "description": f"Key Vault '{resource.name}' lacks purge protection against permanent secret deletion.",
                "severity": SecuritySeverity.MEDIUM,
                "evidence": {"purgeProtectionEnabled": False},
                "remediation": "Enable soft-delete and purge protection on the Azure Key Vault.",
            }
        )

    return findings


def _scan_account(db: DbSession, account_id: str, organization_id: str) -> CloudAccount:
    # Discovery and both scan entry points serialize writes per account on PostgreSQL.
    account = db.scalar(select(CloudAccount).where(
        CloudAccount.id == account_id, CloudAccount.organizationId == organization_id
    ).with_for_update())
    if not account:
        raise HTTPException(404, "Cloud account not found.")
    if not account.isActive or account.provider != "AZURE":
        raise HTTPException(409, "Choose an active Azure account to run the Azure rules.")
    return account


@router.post("/scan/evaluate")
def evaluate_cloud_posture(
    payload: EvaluateScanRequest,
    tenant: Annotated[TenantContext, Depends(require_scan_budget)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict[str, Any]:
    account = _scan_account(db, payload.cloudAccountId, tenant.organization.id)
    return _evaluate(payload, account, tenant, db)


def _evaluate(
    payload: EvaluateScanRequest, account: CloudAccount, tenant: TenantContext, db: DbSession,
    *, inventory: bool = False,
) -> dict[str, Any]:
    if len({r.providerResourceId for r in payload.resources}) != len(payload.resources):
        raise HTTPException(422, "Each provider resource ID may appear only once per scan.")

    if not inventory and db.scalar(select(CloudResource.id).where(
        CloudResource.cloudAccountId == account.id, CloudResource.discoverySource == "AZURE_ARM",
        CloudResource.providerResourceId.in_([item.providerResourceId.lower() for item in payload.resources]),
    ).limit(1)):
        raise HTTPException(409, "Submitted data cannot replace an Azure observation.")
    detected_findings: list[dict[str, Any]] = []
    raw_risk_score = 0

    for item in payload.resources:
        resource_row = db.scalar(
            select(CloudResource).where(
                CloudResource.cloudAccountId == account.id,
                CloudResource.providerResourceId == item.providerResourceId,
            )
        )
        if not resource_row:
            resource_row = CloudResource(
                id=secrets.token_hex(16),
                cloudAccountId=account.id,
                providerResourceId=item.providerResourceId,
                name=item.name,
                resourceType=item.resourceType,
                provider=account.provider,
                region=item.region,
                metadata_=item.metadata,
                discoverySource="SUBMITTED",
            )
            db.add(resource_row)
            db.flush()

        elif resource_row.discoverySource.upper() == "SIMULATED":
            # Existing clients post the discovery response straight back for evaluation.
            stored = ResourceScanInput(providerResourceId=resource_row.providerResourceId,
                name=resource_row.name, resourceType=resource_row.resourceType,
                region=resource_row.region, metadata=resource_row.metadata_)
            if item != stored:
                raise HTTPException(409, "Submitted data cannot overwrite simulated inventory.")
            item = stored
        elif not inventory:
            if resource_row.discoverySource.upper() not in {"SUBMITTED", "FASTAPI_CSPM_SCANNER"}:
                raise HTTPException(409, "Submitted data cannot overwrite another inventory source.")
            resource_row.name = item.name
            resource_row.resourceType = item.resourceType
            resource_row.region = item.region
            resource_row.metadata_ = item.metadata

        for rule_hit in evaluate_azure_cspm_rules(item):
            raw_risk_score += SEVERITY_WEIGHTS[rule_hit["severity"]]
            existing_finding = db.scalar(
                select(SecurityFinding).where(
                    SecurityFinding.cloudResourceId == resource_row.id,
                    SecurityFinding.ruleId == rule_hit["ruleId"],
                ).with_for_update()
            )
            if not existing_finding:
                existing_finding = SecurityFinding(
                    id=secrets.token_hex(16),
                    cloudResourceId=resource_row.id,
                    ruleId=rule_hit["ruleId"],
                    title=rule_hit["title"],
                    description=rule_hit["description"],
                    severity=rule_hit["severity"],
                    status=FindingStatus.OPEN,
                    evidence=rule_hit["evidence"],
                    remediation=rule_hit["remediation"],
                )
                db.add(existing_finding)
            else:
                existing_finding.lastDetectedAt = datetime.now(timezone.utc)
                existing_finding.description = rule_hit["description"]
                existing_finding.evidence = rule_hit["evidence"]
                if existing_finding.status == FindingStatus.RESOLVED:
                    existing_finding.status = FindingStatus.OPEN
                    existing_finding.resolvedAt = None
                    db.add(SecurityFindingEvent(
                        id=secrets.token_hex(16), securityFindingId=existing_finding.id,
                        eventType="REOPENED", fromStatus=FindingStatus.RESOLVED,
                        toStatus=FindingStatus.OPEN, actorType="SYSTEM",
                        actorUserId=tenant.user.id, createdAt=existing_finding.lastDetectedAt,
                        note="The same rule matched during a subsequent scan.",
                    ))

            detected_findings.append(
                {
                    "id": existing_finding.id,
                    "resourceName": item.name,
                    "ruleId": rule_hit["ruleId"],
                    "title": rule_hit["title"],
                    "severity": rule_hit["severity"].value,
                }
            )

    db.commit()
    capped_score = min(raw_risk_score, 100)
    risk_level = (
        "CRITICAL"
        if capped_score >= 75
        else "HIGH"
        if capped_score >= 50
        else "MEDIUM"
        if capped_score >= 25
        else "LOW"
    )

    return {
        "cloudAccountId": account.id,
        "resourcesEvaluated": len(payload.resources),
        "findingsDetected": len(detected_findings),
        "riskScore": capped_score,
        "riskLevel": risk_level,
        "findings": detected_findings,
    }


@router.post("/scan/inventory/{account_id}")
def scan_inventory(
    account_id: str,
    tenant: Annotated[TenantContext, Depends(require_scan_budget)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict[str, Any]:
    account = _scan_account(db, account_id, tenant.organization.id)
    resources = db.scalars(select(CloudResource).where(
        CloudResource.cloudAccountId == account_id
    ).order_by(CloudResource.id).limit(MAX_SCAN_RESOURCES + 1)).all()
    if len(resources) > MAX_SCAN_RESOURCES:
        raise HTTPException(409, "Inventory exceeds the scan batch limit. Submit smaller evaluation batches.")
    if not resources:
        raise HTTPException(409, "Discover resources in Resource Inventory before scanning.")
    if any(r.discoverySource == "AZURE_ARM" for r in resources):
        raise HTTPException(409, "Azure ARM inventory has no configuration evidence for these rules. No scan performed.")
    payload = EvaluateScanRequest(cloudAccountId=account_id, resources=[
        ResourceScanInput(
            providerResourceId=r.providerResourceId, name=r.name,
            resourceType=r.resourceType, region=r.region, metadata=r.metadata_,
        )
        for r in resources
    ])
    return _evaluate(payload, account, tenant, db, inventory=True)


@router.get("/findings")
def list_security_findings(
    tenant: Annotated[TenantContext, Depends(require_organization)],
    db: Annotated[DbSession, Depends(get_db)],
    page: int = Query(1, ge=1),
    limit: int | None = Query(None, ge=1, le=100),
    cloudAccountId: str | None = None,
    provider: str | None = None,
    severity: SecuritySeverity | None = None,
    finding_status: FindingStatus | None = Query(None, alias="status"),
    resourceType: str | None = None,
    search: str | None = None,
) -> dict[str, Any]:
    stmt = (
        select(SecurityFinding, CloudResource, CloudAccount)
        .join_from(SecurityFinding, CloudResource, SecurityFinding.cloudResourceId == CloudResource.id)
        .join_from(CloudResource, CloudAccount, CloudResource.cloudAccountId == CloudAccount.id)
        .where(CloudAccount.organizationId == tenant.organization.id)
    )
    if cloudAccountId:
        stmt = stmt.where(CloudAccount.id == cloudAccountId)
    if provider:
        stmt = stmt.where(CloudAccount.provider == provider.upper())
    if severity:
        stmt = stmt.where(SecurityFinding.severity == severity)
    if finding_status:
        stmt = stmt.where(SecurityFinding.status == finding_status)
    if resourceType:
        stmt = stmt.where(CloudResource.resourceType == resourceType)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(or_(
            SecurityFinding.title.ilike(pattern), SecurityFinding.ruleId.ilike(pattern),
            CloudResource.name.ilike(pattern), SecurityFinding.description.ilike(pattern),
        ))
    # Apply the same tenant and filter predicates to counts and paginated rows.
    dimensions = (
        SecurityFinding.severity, SecurityFinding.status,
        CloudResource.discoverySource, CloudResource.resourceType,
    )
    groups = db.execute(stmt.with_only_columns(*dimensions, func.count()).group_by(*dimensions))
    by_severity = {value.value: 0 for value in SecuritySeverity}
    by_status = {value.value: 0 for value in FindingStatus}
    by_source = {"SIMULATED": 0, "LIVE": 0, "SUBMITTED": 0, "AZURE_ARM": 0, "OTHER": 0}
    resource_types = set()
    total = 0
    for level, state, source, kind, size in groups:
        total += size
        by_severity[level.value] += size
        by_status[state.value] += size
        source = source.upper()
        by_source[source if source in by_source else "OTHER"] += size
        resource_types.add(kind)

    stmt = stmt.order_by(SecurityFinding.createdAt.desc(), SecurityFinding.id)
    # Existing API clients without pagination expect the full result.
    if limit is not None:
        stmt = stmt.offset((page - 1) * limit).limit(limit)
    else:
        page, limit = 1, max(1, total)
    rows = db.execute(stmt).all()
    return {
        "count": total,
        "summary": {
            "bySeverity": by_severity, "byStatus": by_status,
            "bySource": by_source, "resourceTypes": sorted(resource_types),
        },
        "pagination": {
            "page": page, "limit": limit, "total": total,
            "totalPages": max(1, (total + limit - 1) // limit),
        },
        "findings": [
            {
                "id": f.id, "ruleId": f.ruleId, "title": f.title,
                "severity": f.severity.value, "status": f.status.value,
                "description": f.description, "evidence": f.evidence,
                "remediation": f.remediation, "cloudResourceId": r.id,
                "firstDetectedAt": f.firstDetectedAt, "lastDetectedAt": f.lastDetectedAt,
                "resolvedAt": f.resolvedAt, "createdAt": f.createdAt, "updatedAt": f.updatedAt,
                "cloudResource": {
                    "id": r.id, "name": r.name, "resourceType": r.resourceType,
                    "providerResourceId": r.providerResourceId, "region": r.region,
                    "provider": a.provider, "discoverySource": r.discoverySource,
                    "cloudAccountId": a.id,
                    "cloudAccount": {
                        "id": a.id, "name": a.name, "environment": a.environment,
                        "provider": a.provider, "accountId": a.accountId,
                    },
                },
            }
            for f, r, a in rows
        ],
    }


class FindingTransitionRequest(BaseModel):
    note: str | None = Field(default=None, max_length=500)


def _get_tenant_finding(
    db: DbSession, finding_id: str, organization_id: str, *, lock: bool = False
) -> SecurityFinding:
    stmt = (
        select(SecurityFinding)
        .join(CloudResource, SecurityFinding.cloudResourceId == CloudResource.id)
        .join(CloudAccount, CloudResource.cloudAccountId == CloudAccount.id)
        .where(
            SecurityFinding.id == finding_id,
            CloudAccount.organizationId == organization_id,
        )
    )
    if lock:
        stmt = stmt.with_for_update(of=SecurityFinding)
    finding = db.scalar(stmt)
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Security finding not found.")
    return finding


@router.patch("/findings/{finding_id}/acknowledge")
def acknowledge_finding(
    finding_id: str,
    payload: FindingTransitionRequest,
    tenant: Annotated[TenantContext, Depends(require_organization_admin)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict[str, Any]:
    finding = _get_tenant_finding(db, finding_id, tenant.organization.id, lock=True)
    if finding.status != FindingStatus.OPEN:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot acknowledge finding in '{finding.status.value}' state.",
        )

    prev_status = finding.status
    finding.status = FindingStatus.ACKNOWLEDGED
    event = SecurityFindingEvent(
        id=secrets.token_hex(16),
        securityFindingId=finding.id,
        createdAt=datetime.now(timezone.utc),
        eventType="ACKNOWLEDGED",
        fromStatus=prev_status,
        toStatus=FindingStatus.ACKNOWLEDGED,
        actorId=tenant.user.id,
        actorUserId=tenant.user.id,
        note=payload.note,
    )
    db.add(event)
    db.flush()
    result = {
        "finding": {
            "id": finding.id,
            "ruleId": finding.ruleId,
            "status": finding.status.value,
        }
    }
    db.commit()
    return result


@router.patch("/findings/{finding_id}/resolve")
def resolve_finding(
    finding_id: str,
    payload: FindingTransitionRequest,
    tenant: Annotated[TenantContext, Depends(require_organization_admin)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict[str, Any]:
    finding = _get_tenant_finding(db, finding_id, tenant.organization.id, lock=True)
    if finding.status == FindingStatus.RESOLVED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Security finding is already resolved.",
        )

    prev_status = finding.status
    finding.status = FindingStatus.RESOLVED
    finding.resolvedAt = datetime.now(timezone.utc)
    event = SecurityFindingEvent(
        id=secrets.token_hex(16),
        securityFindingId=finding.id,
        createdAt=datetime.now(timezone.utc),
        eventType="RESOLVED",
        fromStatus=prev_status,
        toStatus=FindingStatus.RESOLVED,
        actorId=tenant.user.id,
        actorUserId=tenant.user.id,
        note=payload.note,
    )
    db.add(event)
    db.flush()
    result = {
        "finding": {
            "id": finding.id,
            "ruleId": finding.ruleId,
            "status": finding.status.value,
            "resolvedAt": finding.resolvedAt.isoformat(),
        }
    }
    db.commit()
    return result


@router.get("/findings/{finding_id}/events")
def list_finding_audit_events(
    finding_id: str,
    tenant: Annotated[TenantContext, Depends(require_organization)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict[str, Any]:
    finding = _get_tenant_finding(db, finding_id, tenant.organization.id)
    events = db.scalars(
        select(SecurityFindingEvent)
        .where(SecurityFindingEvent.securityFindingId == finding.id)
        .order_by(SecurityFindingEvent.createdAt.asc())
    ).all()

    return {
        "findingId": finding.id,
        "count": len(events),
        "events": [
            {
                "id": e.id,
                "eventType": e.eventType,
                "actorUserId": e.actorUserId,
                "actorType": e.actorType,
                "createdAt": e.createdAt,
                "previousStatus": e.fromStatus.value if e.fromStatus else None,
                "newStatus": e.toStatus.value if e.toStatus else None,
                "note": e.note,
            }
            for e in events
        ],
    }


@router.get("/summary")
def get_posture_summary(
    tenant: Annotated[TenantContext, Depends(require_organization)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict[str, Any]:
    org = tenant.organization.id
    account_scope = CloudAccount.organizationId == org
    findings = (
        select(SecurityFinding.status, SecurityFinding.severity)
        .select_from(SecurityFinding)
        .join(CloudResource, SecurityFinding.cloudResourceId == CloudResource.id)
        .join(CloudAccount, CloudResource.cloudAccountId == CloudAccount.id)
        .where(account_scope)
    )
    by_status = {s.value: 0 for s in FindingStatus}
    by_severity = {s.value: 0 for s in SecuritySeverity}
    groups = findings.add_columns(func.count()).group_by(SecurityFinding.status, SecurityFinding.severity)
    for state, level, count in db.execute(groups):
        by_status[state.value] += count
        if state != FindingStatus.RESOLVED:
            by_severity[level.value] += count

    accounts, active = db.execute(
        select(func.count(CloudAccount.id), func.count().filter(CloudAccount.isActive.is_(True)))
        .where(account_scope)
    ).one()
    resources = db.scalar(
        select(func.count(CloudResource.id)).join(CloudAccount).where(account_scope)
    )
    pending = db.scalar(
        select(func.count(IamRemediationRequest.id)).where(
            IamRemediationRequest.organizationId == org,
            IamRemediationRequest.status == RemediationStatus.PENDING_APPROVAL,
        )
    )
    priorities = db.execute(
        findings.add_columns(
            SecurityFinding.id, SecurityFinding.title, CloudResource.name, CloudAccount.name
        )
        .where(SecurityFinding.status != FindingStatus.RESOLVED)
        .order_by(
            case(SEVERITY_WEIGHTS, value=SecurityFinding.severity, else_=0).desc(),
            SecurityFinding.firstDetectedAt, SecurityFinding.id,
        )
        .limit(5)
    )
    return {
        "organizationId": org,
        "totalFindings": sum(by_status.values()),
        "byStatus": by_status,
        "openBySeverity": by_severity,
        "accounts": {"total": accounts, "active": active},
        "resourceCount": resources,
        "pendingApprovals": pending,
        "priorities": [
            {"id": fid, "title": title, "severity": level.value, "status": state.value,
             "resource": resource, "account": account}
            for state, level, fid, title, resource, account in priorities
        ],
    }
