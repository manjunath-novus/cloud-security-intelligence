-- Keep the retired Prisma OrganizationInvitation table unchanged.
CREATE TABLE IF NOT EXISTS "WorkspaceInvitation" (
    id varchar PRIMARY KEY,
    "organizationId" varchar NOT NULL REFERENCES "Organization"(id) ON DELETE CASCADE,
    email varchar NOT NULL,
    role "OrganizationRole" NOT NULL,
    "tokenHash" varchar NOT NULL UNIQUE,
    "issuedById" varchar NOT NULL REFERENCES "User"(id) ON DELETE RESTRICT,
    "createdAt" timestamptz NOT NULL DEFAULT now(),
    "expiresAt" timestamptz NOT NULL,
    "acceptedAt" timestamptz,
    "revokedAt" timestamptz,
    CONSTRAINT ck_invitation_no_owner CHECK (role <> 'OWNER'),
    CONSTRAINT ck_invitation_terminal_state CHECK ("acceptedAt" IS NULL OR "revokedAt" IS NULL)
);
CREATE INDEX IF NOT EXISTS ix_invitation_org_email ON "WorkspaceInvitation" ("organizationId", email);
CREATE INDEX IF NOT EXISTS ix_invitation_org_created ON "WorkspaceInvitation" ("organizationId", "createdAt", id);
