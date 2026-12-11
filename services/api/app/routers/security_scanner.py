from datetime import datetime, timezone
import secrets
from typing import Annotated, Any
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession
from app.core.database import get_db
from app.core.security import TenantContext, require_organization, require_organization_admin
from app.models import (
    CloudAccount,
    CloudResource,
    FindingStatus,
    SecurityFinding,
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
    resources: list[ResourceScanInput] = Field(min_length=1)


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


@router.post("/scan/evaluate")
def evaluate_cloud_posture(
    payload: EvaluateScanRequest,
    tenant: Annotated[TenantContext, Depends(require_organization_admin)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict[str, Any]:
    account = db.scalar(
        select(CloudAccount).where(
            CloudAccount.id == payload.cloudAccountId,
            CloudAccount.organizationId == tenant.organization.id,
        )
    )
    if not account:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Cloud account not found in the active organization.",
        )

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
                discoverySource="FASTAPI_CSPM_SCANNER",
            )
            db.add(resource_row)
            db.flush()

        for rule_hit in evaluate_azure_cspm_rules(item):
            raw_risk_score += SEVERITY_WEIGHTS[rule_hit["severity"]]
            existing_finding = db.scalar(
                select(SecurityFinding).where(
                    SecurityFinding.cloudResourceId == resource_row.id,
                    SecurityFinding.ruleId == rule_hit["ruleId"],
                )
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


@router.get("/findings")
def list_security_findings(
    tenant: Annotated[TenantContext, Depends(require_organization)],
    db: Annotated[DbSession, Depends(get_db)],
) -> dict[str, Any]:
    stmt = (
        select(SecurityFinding)
        .join(CloudResource, SecurityFinding.cloudResourceId == CloudResource.id)
        .join(CloudAccount, CloudResource.cloudAccountId == CloudAccount.id)
        .where(CloudAccount.organizationId == tenant.organization.id)
        .order_by(SecurityFinding.createdAt.desc())
    )
    findings = db.scalars(stmt).all()

    return {
        "count": len(findings),
        "findings": [
            {
                "id": f.id,
                "ruleId": f.ruleId,
                "title": f.title,
                "severity": f.severity.value,
                "status": f.status.value,
                "remediation": f.remediation,
            }
            for f in findings
        ],
    }