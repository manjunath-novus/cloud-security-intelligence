-- Frozen PostgreSQL schema at 226e963. Append new revisions instead of editing this file.
CREATE TYPE "UserStatus" AS ENUM ('ACTIVE', 'DISABLED');

CREATE TYPE "OrganizationStatus" AS ENUM ('ACTIVE', 'SUSPENDED');

CREATE TYPE "OrganizationRole" AS ENUM ('OWNER', 'ADMIN', 'SECURITY_ANALYST', 'VIEWER');

CREATE TYPE "SecuritySeverity" AS ENUM ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL');

CREATE TYPE "FindingStatus" AS ENUM ('OPEN', 'ACKNOWLEDGED', 'RESOLVED');

CREATE TYPE "PrincipalType" AS ENUM ('USER', 'SERVICE_PRINCIPAL', 'MANAGED_IDENTITY', 'GROUP');

CREATE TYPE "RemediationStatus" AS ENUM ('PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'EXECUTED', 'VERIFIED');

CREATE TABLE "User" (
    id VARCHAR NOT NULL,
    email VARCHAR NOT NULL,
    "passwordHash" VARCHAR NOT NULL,
    status "UserStatus" NOT NULL,
    "createdAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    "updatedAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    PRIMARY KEY (id),
    UNIQUE (email)
);

CREATE TABLE "Organization" (
    id VARCHAR NOT NULL,
    name VARCHAR NOT NULL,
    slug VARCHAR NOT NULL,
    status "OrganizationStatus" NOT NULL,
    "createdAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    "updatedAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    PRIMARY KEY (id),
    UNIQUE (slug)
);

CREATE TABLE "OrganizationMembership" (
    id VARCHAR NOT NULL,
    "userId" VARCHAR NOT NULL,
    "organizationId" VARCHAR NOT NULL,
    role "OrganizationRole" NOT NULL,
    "createdAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    "updatedAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    PRIMARY KEY (id),
    FOREIGN KEY("userId") REFERENCES "User" (id) ON DELETE CASCADE,
    FOREIGN KEY("organizationId") REFERENCES "Organization" (id) ON DELETE CASCADE
);

CREATE TABLE "Session" (
    id VARCHAR NOT NULL,
    "userId" VARCHAR NOT NULL,
    "tokenHash" VARCHAR NOT NULL,
    "expiresAt" TIMESTAMP WITH TIME ZONE NOT NULL,
    "revokedAt" TIMESTAMP WITH TIME ZONE,
    "lastSeenAt" TIMESTAMP WITH TIME ZONE,
    "userAgent" VARCHAR,
    "createdAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    PRIMARY KEY (id),
    FOREIGN KEY("userId") REFERENCES "User" (id) ON DELETE CASCADE,
    UNIQUE ("tokenHash")
);

CREATE TABLE "CloudAccount" (
    id VARCHAR NOT NULL,
    "organizationId" VARCHAR NOT NULL,
    name VARCHAR NOT NULL,
    provider VARCHAR NOT NULL,
    "accountId" VARCHAR NOT NULL,
    environment VARCHAR NOT NULL,
    region VARCHAR,
    "isActive" BOOLEAN NOT NULL,
    "createdAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    "updatedAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    PRIMARY KEY (id),
    FOREIGN KEY("organizationId") REFERENCES "Organization" (id) ON DELETE RESTRICT
);

CREATE TABLE "CloudResource" (
    id VARCHAR NOT NULL,
    "cloudAccountId" VARCHAR NOT NULL,
    "providerResourceId" VARCHAR NOT NULL,
    name VARCHAR NOT NULL,
    "resourceType" VARCHAR NOT NULL,
    provider VARCHAR NOT NULL,
    region VARCHAR,
    metadata JSONB NOT NULL,
    "discoverySource" VARCHAR NOT NULL,
    "createdAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    "updatedAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    PRIMARY KEY (id),
    FOREIGN KEY("cloudAccountId") REFERENCES "CloudAccount" (id) ON DELETE CASCADE
);

CREATE TABLE "CloudIdentity" (
    id VARCHAR NOT NULL,
    "cloudAccountId" VARCHAR NOT NULL,
    "principalId" VARCHAR NOT NULL,
    "displayName" VARCHAR NOT NULL,
    "principalType" "PrincipalType" NOT NULL,
    "isEnabled" BOOLEAN NOT NULL,
    "mfaEnabled" BOOLEAN,
    "lastSignInAt" TIMESTAMP WITH TIME ZONE,
    "createdAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    PRIMARY KEY (id),
    FOREIGN KEY("cloudAccountId") REFERENCES "CloudAccount" (id) ON DELETE CASCADE
);

CREATE TABLE "SecurityFinding" (
    id VARCHAR NOT NULL,
    "cloudResourceId" VARCHAR,
    "cloudIdentityId" VARCHAR,
    "ruleId" VARCHAR NOT NULL,
    title VARCHAR NOT NULL,
    description TEXT NOT NULL,
    severity "SecuritySeverity" NOT NULL,
    status "FindingStatus" NOT NULL,
    evidence JSONB NOT NULL,
    remediation TEXT NOT NULL,
    "firstDetectedAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    "lastDetectedAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    "resolvedAt" TIMESTAMP WITH TIME ZONE,
    "createdAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    "updatedAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    PRIMARY KEY (id),
    FOREIGN KEY("cloudResourceId") REFERENCES "CloudResource" (id) ON DELETE CASCADE
);

CREATE TABLE "CloudRoleAssignment" (
    id VARCHAR NOT NULL,
    "cloudIdentityId" VARCHAR NOT NULL,
    "roleName" VARCHAR NOT NULL,
    scope VARCHAR NOT NULL,
    permissions JSONB NOT NULL,
    "createdAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    PRIMARY KEY (id),
    FOREIGN KEY("cloudIdentityId") REFERENCES "CloudIdentity" (id) ON DELETE CASCADE
);

CREATE TABLE "IamRemediationRequest" (
    id VARCHAR NOT NULL,
    "organizationId" VARCHAR NOT NULL,
    "cloudIdentityId" VARCHAR NOT NULL,
    "ruleId" VARCHAR NOT NULL,
    "proposedAction" TEXT NOT NULL,
    status "RemediationStatus" NOT NULL,
    "requestedByUserId" VARCHAR NOT NULL,
    "reviewedByUserId" VARCHAR,
    "reviewNotes" TEXT,
    "verifiedAt" TIMESTAMP WITH TIME ZONE,
    "createdAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    PRIMARY KEY (id),
    FOREIGN KEY("organizationId") REFERENCES "Organization" (id) ON DELETE CASCADE,
    FOREIGN KEY("cloudIdentityId") REFERENCES "CloudIdentity" (id) ON DELETE CASCADE,
    FOREIGN KEY("requestedByUserId") REFERENCES "User" (id),
    FOREIGN KEY("reviewedByUserId") REFERENCES "User" (id)
);

CREATE TABLE "SecurityFindingEvent" (
    id VARCHAR NOT NULL,
    "findingId" VARCHAR NOT NULL,
    "eventType" VARCHAR NOT NULL,
    "fromStatus" "FindingStatus",
    "toStatus" "FindingStatus",
    note TEXT,
    "actorType" VARCHAR DEFAULT 'USER' NOT NULL,
    "actorId" VARCHAR,
    "actorUserId" VARCHAR,
    "createdAt" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    PRIMARY KEY (id),
    FOREIGN KEY("findingId") REFERENCES "SecurityFinding" (id) ON DELETE CASCADE,
    FOREIGN KEY("actorUserId") REFERENCES "User" (id)
);
