-- One-time upgrade for the legacy IAM schema. Run with psql -1 -v ON_ERROR_STOP=1.
SET LOCAL lock_timeout = '5s';
LOCK TABLE "CloudIdentity", "CloudRoleAssignment" IN ACCESS EXCLUSIVE MODE;
LOCK TABLE "CloudRoleDefinition" IN SHARE MODE;

-- Validate before mapping Azure-style grants. Never treat exclusions as grants.
DO $check$
BEGIN
    IF EXISTS (
        SELECT 1 FROM "CloudRoleAssignment" a
        LEFT JOIN "CloudIdentity" i ON i.id = a."cloudIdentityId"
        LEFT JOIN "CloudRoleDefinition" d ON d.id = a."cloudRoleDefinitionId"
        WHERE i.id IS NULL OR d.id IS NULL OR i."cloudAccountId" <> a."cloudAccountId"
           OR d."cloudAccountId" <> a."cloudAccountId" OR coalesce(trim(d.name),'') = ''
           OR nullif(trim(a.condition),'') IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'Unmatched, conditional or cross-account grant. Review before migration.';
    END IF;
    IF EXISTS (
        SELECT 1 FROM "CloudRoleDefinition" d
        JOIN "CloudRoleAssignment" a ON a."cloudRoleDefinitionId" = d.id
        WHERE jsonb_typeof(d.permissions->'actions') IS DISTINCT FROM 'array'
           OR (d.permissions - ARRAY['actions','dataActions','notActions','notDataActions']) <> '{}'::jsonb
           OR coalesce(d.permissions->'notActions','[]') <> '[]'
           OR coalesce(d.permissions->'notDataActions','[]') <> '[]'
           OR coalesce(jsonb_typeof(d.permissions->'dataActions'),'array') <> 'array'
           OR EXISTS (
               SELECT FROM jsonb_array_elements((d.permissions->'actions') ||
                        coalesce(d.permissions->'dataActions','[]')) AS x(val)
               WHERE jsonb_typeof(val) <> 'string'
           )
    ) THEN
        RAISE EXCEPTION 'Unsupported permission object or exclusions. Inspect keys and value types.';
    END IF;
    IF EXISTS (SELECT FROM "CloudIdentity" GROUP BY "cloudAccountId", "providerIdentityId" HAVING count(*) > 1)
    THEN RAISE EXCEPTION 'Duplicate provider identities in an account'; END IF;
END
$check$;

ALTER TABLE "CloudIdentity" RENAME COLUMN "providerIdentityId" TO "principalId";
ALTER TABLE "CloudIdentity" RENAME COLUMN "identityType" TO "principalType";
ALTER TABLE "CloudIdentity"
    ALTER COLUMN "principalType" TYPE "PrincipalType" USING "principalType"::text::"PrincipalType",
    ADD COLUMN "mfaEnabled" boolean,
    ADD COLUMN "lastSignInAt" timestamptz;

-- Preserve old definition links and provider IDs. New API grants are inline.
ALTER TABLE "CloudRoleAssignment"
    ADD COLUMN "roleName" varchar,
    ADD COLUMN permissions jsonb;
UPDATE "CloudRoleAssignment" a
SET "roleName" = d.name,
    permissions = (d.permissions->'actions') || coalesce(d.permissions->'dataActions','[]')
FROM "CloudRoleDefinition" d WHERE a."cloudRoleDefinitionId" = d.id;
ALTER TABLE "CloudRoleAssignment"
    ALTER COLUMN "roleName" SET NOT NULL,
    ALTER COLUMN permissions SET NOT NULL,
    ALTER COLUMN "providerAssignmentId" DROP NOT NULL,
    ALTER COLUMN "cloudRoleDefinitionId" DROP NOT NULL,
    ALTER COLUMN "cloudAccountId" DROP NOT NULL,
    ADD CONSTRAINT iam_grant_source CHECK (
        num_nonnulls("providerAssignmentId", "cloudRoleDefinitionId", "cloudAccountId") IN (0,3)
    );
