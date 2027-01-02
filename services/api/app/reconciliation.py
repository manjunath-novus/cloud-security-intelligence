"""Only complete first-party fixture evidence can clear a simulated finding."""
from datetime import datetime, timedelta, timezone
import secrets

from app.models import CloudResource, FindingStatus, SecurityFinding, SecurityFindingEvent


def utc(value: datetime) -> datetime:
    # SQLite and pre-migration timestamps may lack a UTC offset.
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def can_reconcile(resource: CloudResource, inventory: bool, now: datetime) -> bool:
    # The fixture adapter owns the demo domain only. No live adapter currently
    # attests complete configuration evidence. Never trust request metadata flags.
    return bool(inventory and resource.discoverySource == "SIMULATED"
                and resource.observedAt is not None
                and timedelta(0) <= now - utc(resource.observedAt) <= timedelta(minutes=15))


def resolve_pass(finding: SecurityFinding, observed: datetime, now: datetime,
                 actor: str) -> SecurityFindingEvent | None:
    if finding.status == FindingStatus.RESOLVED or utc(observed) <= utc(finding.lastDetectedAt):
        return None
    previous = finding.status
    finding.status = FindingStatus.RESOLVED
    finding.resolvedAt = now
    note = "Fresh simulated discovery explicitly passed this rule."
    return SecurityFindingEvent(
        id=secrets.token_hex(16), securityFindingId=finding.id,
        eventType="RESOLVED", fromStatus=previous, toStatus=finding.status,
        actorType="SYSTEM", actorUserId=actor, createdAt=now,
        note=f"{note} Observed {utc(observed).isoformat()}.",
    )
