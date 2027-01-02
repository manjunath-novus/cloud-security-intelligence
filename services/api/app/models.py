import enum
from datetime import datetime
from sqlalchemy import Boolean, CheckConstraint, DateTime, Enum, ForeignKey, Index, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base


class UserStatus(str, enum.Enum):
    ACTIVE = "ACTIVE"
    DISABLED = "DISABLED"


class OrganizationStatus(str, enum.Enum):
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"


class OrganizationRole(str, enum.Enum):
    OWNER = "OWNER"
    ADMIN = "ADMIN"
    SECURITY_ANALYST = "SECURITY_ANALYST"
    VIEWER = "VIEWER"


class SecuritySeverity(str, enum.Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class FindingStatus(str, enum.Enum):
    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    RESOLVED = "RESOLVED"


class User(Base):
    __tablename__ = "User"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    email: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    passwordHash: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[UserStatus] = mapped_column(
        Enum(UserStatus, name="UserStatus"),
        default=UserStatus.ACTIVE,
        nullable=False,
    )
    createdAt: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updatedAt: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    memberships: Mapped[list["OrganizationMembership"]] = relationship(back_populates="user")
    sessions: Mapped[list["Session"]] = relationship(back_populates="user")


class Organization(Base):
    __tablename__ = "Organization"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    slug: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    status: Mapped[OrganizationStatus] = mapped_column(
        Enum(OrganizationStatus, name="OrganizationStatus"),
        default=OrganizationStatus.ACTIVE,
        nullable=False,
    )
    createdAt: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updatedAt: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    memberships: Mapped[list["OrganizationMembership"]] = relationship(back_populates="organization")
    cloud_accounts: Mapped[list["CloudAccount"]] = relationship(back_populates="organization")


class OrganizationMembership(Base):
    __tablename__ = "OrganizationMembership"
    __table_args__ = (
        Index("uq_membership_user_org", "userId", "organizationId", unique=True),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True)
    userId: Mapped[str] = mapped_column(String, ForeignKey("User.id", ondelete="CASCADE"), nullable=False)
    organizationId: Mapped[str] = mapped_column(
        String, ForeignKey("Organization.id", ondelete="CASCADE"), nullable=False
    )
    role: Mapped[OrganizationRole] = mapped_column(
        Enum(OrganizationRole, name="OrganizationRole"),
        default=OrganizationRole.VIEWER,
        nullable=False,
    )
    createdAt: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updatedAt: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    user: Mapped["User"] = relationship(back_populates="memberships")
    organization: Mapped["Organization"] = relationship(back_populates="memberships")


class WorkspaceInvitation(Base):
    # Deliberately separate from retired Prisma OrganizationInvitation records.
    __tablename__ = "WorkspaceInvitation"
    __table_args__ = (
        Index("ix_invitation_org_email", "organizationId", "email"),
        Index("ix_invitation_org_created", "organizationId", "createdAt", "id"),
        CheckConstraint("role <> 'OWNER'", name="ck_invitation_no_owner"),
        CheckConstraint('"acceptedAt" IS NULL OR "revokedAt" IS NULL', name="ck_invitation_terminal_state"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True)
    organizationId: Mapped[str] = mapped_column(String, ForeignKey("Organization.id", ondelete="CASCADE"), nullable=False)
    email: Mapped[str] = mapped_column(String, nullable=False)
    role: Mapped[OrganizationRole] = mapped_column(Enum(OrganizationRole, name="OrganizationRole"), nullable=False)
    tokenHash: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    issuedById: Mapped[str] = mapped_column(String, ForeignKey("User.id", ondelete="RESTRICT"), nullable=False)
    createdAt: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expiresAt: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    acceptedAt: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revokedAt: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Session(Base):
    __tablename__ = "Session"
    __table_args__ = (
        Index("ix_session_user_revoked_expiry", "userId", "revokedAt", "expiresAt"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True)
    userId: Mapped[str] = mapped_column(String, ForeignKey("User.id", ondelete="CASCADE"), nullable=False)
    tokenHash: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    expiresAt: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revokedAt: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lastSeenAt: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    userAgent: Mapped[str | None] = mapped_column(String, nullable=True)
    createdAt: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    user: Mapped["User"] = relationship(back_populates="sessions")


class CloudAccount(Base):
    __tablename__ = "CloudAccount"
    __table_args__ = (
        Index("uq_account_org_provider_external", "organizationId", "provider", "accountId", unique=True),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True)
    organizationId: Mapped[str] = mapped_column(
        String, ForeignKey("Organization.id", ondelete="RESTRICT"), nullable=False
    )
    name: Mapped[str] = mapped_column(String, nullable=False)
    provider: Mapped[str] = mapped_column(String, nullable=False)
    accountId: Mapped[str] = mapped_column(String, nullable=False)
    environment: Mapped[str] = mapped_column(String, default="development", nullable=False)
    region: Mapped[str | None] = mapped_column(String, nullable=True)
    isActive: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    createdAt: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updatedAt: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    organization: Mapped["Organization"] = relationship(back_populates="cloud_accounts")
    resources: Mapped[list["CloudResource"]] = relationship(back_populates="cloud_account")


class CloudResource(Base):
    __tablename__ = "CloudResource"
    __table_args__ = (
        Index("uq_resource_account_external", "cloudAccountId", "providerResourceId", unique=True),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True)
    cloudAccountId: Mapped[str] = mapped_column(
        String, ForeignKey("CloudAccount.id", ondelete="CASCADE"), nullable=False
    )
    providerResourceId: Mapped[str] = mapped_column(String, nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    resourceType: Mapped[str] = mapped_column(String, nullable=False)
    provider: Mapped[str] = mapped_column(String, nullable=False)
    region: Mapped[str | None] = mapped_column(String, nullable=True)
    metadata_: Mapped[dict] = mapped_column("metadata", JSONB, default=dict, nullable=False)
    discoverySource: Mapped[str] = mapped_column(String, default="SIMULATED", nullable=False)
    observedAt: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lastEvaluation: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    createdAt: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updatedAt: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    cloud_account: Mapped["CloudAccount"] = relationship(back_populates="resources")
    findings: Mapped[list["SecurityFinding"]] = relationship(back_populates="cloud_resource")


class SecurityFinding(Base):
    __tablename__ = "SecurityFinding"
    __table_args__ = (
        Index("uq_finding_resource_rule", "cloudResourceId", "ruleId", unique=True),
        Index("uq_finding_identity_rule", "cloudIdentityId", "ruleId", unique=True),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True)
    cloudResourceId: Mapped[str | None] = mapped_column(
        String, ForeignKey("CloudResource.id", ondelete="CASCADE"), nullable=True
    )
    cloudIdentityId: Mapped[str | None] = mapped_column(String, nullable=True)
    ruleId: Mapped[str] = mapped_column(String, nullable=False)
    title: Mapped[str] = mapped_column(String, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[SecuritySeverity] = mapped_column(
        Enum(SecuritySeverity, name="SecuritySeverity"), nullable=False
    )
    status: Mapped[FindingStatus] = mapped_column(
        Enum(FindingStatus, name="FindingStatus"),
        default=FindingStatus.OPEN,
        nullable=False,
    )
    evidence: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    firstDetectedAt: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    lastDetectedAt: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    resolvedAt: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    createdAt: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updatedAt: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    cloud_resource: Mapped["CloudResource | None"] = relationship(back_populates="findings")
    
class PrincipalType(str, enum.Enum):
    USER = "USER"
    SERVICE_PRINCIPAL = "SERVICE_PRINCIPAL"
    MANAGED_IDENTITY = "MANAGED_IDENTITY"
    GROUP = "GROUP"


class RemediationStatus(str, enum.Enum):
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXECUTED = "EXECUTED"
    VERIFIED = "VERIFIED"


class CloudIdentity(Base):
    __tablename__ = "CloudIdentity"
    __table_args__ = (
        Index("uq_identity_account_principal", "cloudAccountId", "principalId", unique=True),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True)
    cloudAccountId: Mapped[str] = mapped_column(
        String, ForeignKey("CloudAccount.id", ondelete="CASCADE"), nullable=False
    )
    principalId: Mapped[str] = mapped_column(String, nullable=False)
    displayName: Mapped[str] = mapped_column(String, nullable=False)
    principalType: Mapped[PrincipalType] = mapped_column(
        Enum(PrincipalType, name="PrincipalType"),
        default=PrincipalType.USER,
        nullable=False,
    )
    isEnabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    mfaEnabled: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    lastSignInAt: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    createdAt: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    role_assignments: Mapped[list["CloudRoleAssignment"]] = relationship(back_populates="identity")


class CloudRoleAssignment(Base):
    __tablename__ = "CloudRoleAssignment"
    __table_args__ = (
        Index("ix_assignment_identity", "cloudIdentityId"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True)
    cloudIdentityId: Mapped[str] = mapped_column(
        String, ForeignKey("CloudIdentity.id", ondelete="CASCADE"), nullable=False
    )
    roleName: Mapped[str] = mapped_column(String, nullable=False)
    scope: Mapped[str] = mapped_column(String, nullable=False)
    permissions: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    createdAt: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    identity: Mapped["CloudIdentity"] = relationship(back_populates="role_assignments")


class IamRemediationRequest(Base):
    __tablename__ = "IamRemediationRequest"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    organizationId: Mapped[str] = mapped_column(
        String, ForeignKey("Organization.id", ondelete="CASCADE"), nullable=False
    )
    cloudIdentityId: Mapped[str] = mapped_column(
        String, ForeignKey("CloudIdentity.id", ondelete="CASCADE"), nullable=False
    )
    ruleId: Mapped[str] = mapped_column(String, nullable=False)
    proposedAction: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[RemediationStatus] = mapped_column(
        Enum(RemediationStatus, name="RemediationStatus"),
        default=RemediationStatus.PENDING_APPROVAL,
        nullable=False,
    )
    requestedByUserId: Mapped[str] = mapped_column(String, ForeignKey("User.id"), nullable=False)
    reviewedByUserId: Mapped[str | None] = mapped_column(String, ForeignKey("User.id"), nullable=True)
    reviewNotes: Mapped[str | None] = mapped_column(Text, nullable=True)
    verifiedAt: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    createdAt: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

class SecurityFindingEvent(Base):
    __tablename__ = "SecurityFindingEvent"
    __table_args__ = (
        Index("ix_event_finding_created", "findingId", "createdAt"),
        Index("ix_event_cursor", "createdAt", "id"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True)
    securityFindingId: Mapped[str] = mapped_column(
        "findingId", String, ForeignKey("SecurityFinding.id", ondelete="CASCADE"), nullable=False
    )
    eventType: Mapped[str] = mapped_column(String, nullable=False)
    fromStatus: Mapped[FindingStatus | None] = mapped_column(
        Enum(FindingStatus, name="FindingStatus"), nullable=True
    )
    toStatus: Mapped[FindingStatus | None] = mapped_column(
        Enum(FindingStatus, name="FindingStatus"), nullable=True
    )
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    actorType: Mapped[str] = mapped_column(
        String, server_default="USER", nullable=False
    )
    actorId: Mapped[str | None] = mapped_column(String, nullable=True)
    actorUserId: Mapped[str | None] = mapped_column(String, ForeignKey("User.id"), nullable=True)
    createdAt: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())