from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy.exc import DBAPIError

SQL = (Path(__file__).parents[1] / "migrations/001_legacy_iam.sql").read_text()


def test_legacy_iam_conversion(test_engine):
    if test_engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL migration")
    with test_engine.connect() as c:
        run = c.exec_driver_sql
        # All objects are local to this transaction, rolled back on close.
        schema = "upgrade_" + uuid4().hex
        run(f"CREATE SCHEMA {schema}")
        run(f"SET LOCAL search_path TO {schema}")
        run("""
            CREATE TYPE "PrincipalType" AS ENUM ('USER', 'SERVICE_PRINCIPAL');
            CREATE TYPE "CloudIdentityType" AS ENUM ('SERVICE_PRINCIPAL', 'USER');
            CREATE TABLE "CloudIdentity" (
                id text PRIMARY KEY, "cloudAccountId" text NOT NULL,
                "providerIdentityId" text NOT NULL, "identityType" "CloudIdentityType" NOT NULL
            );
            CREATE TABLE "CloudRoleDefinition" (
                id text PRIMARY KEY, "cloudAccountId" text, name text, permissions jsonb
            );
            CREATE TABLE "CloudRoleAssignment" (
                id text PRIMARY KEY, "cloudAccountId" text NOT NULL,
                "providerAssignmentId" text NOT NULL, "cloudIdentityId" text NOT NULL,
                "cloudRoleDefinitionId" text NOT NULL, condition text
            );
            INSERT INTO "CloudIdentity" VALUES ('i','a','p','USER');
            INSERT INTO "CloudRoleDefinition" VALUES ('d','a','Owner','{"unknown":[]}');
            INSERT INTO "CloudRoleAssignment" VALUES ('g','a','provider','i','d',NULL);
        """)
        with pytest.raises(DBAPIError, match="Unsupported permission"):
            with c.begin_nested():
                run(SQL)
        run("""UPDATE "CloudRoleDefinition" SET permissions='{"actions":["*"],"dataActions":["read"]}'""")
        run(SQL)
        assert run('SELECT "principalId", "principalType", "mfaEnabled", "lastSignInAt" FROM "CloudIdentity"').one() == (
            "p", "USER", None, None
        )
        assert run('SELECT id, "cloudRoleDefinitionId", "roleName", permissions FROM "CloudRoleAssignment"').one() == (
            "g", "d", "Owner", ["*", "read"]
        )
        run("""INSERT INTO "CloudRoleAssignment" (id,"cloudIdentityId","roleName",permissions)
               VALUES ('new','i','Reader','[]')""")
