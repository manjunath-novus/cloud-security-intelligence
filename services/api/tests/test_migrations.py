from uuid import uuid4

import pytest
from sqlalchemy import inspect
from sqlalchemy.exc import DBAPIError

from app import migrate
from app.core.database import Base


@pytest.fixture
def sandbox(test_engine):
    if test_engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL transactional DDL")
    with test_engine.connect() as conn:
        schema = "migrate_" + uuid4().hex
        conn.exec_driver_sql(f"CREATE SCHEMA {schema}")
        conn.exec_driver_sql(f"SET LOCAL search_path TO {schema}")
        yield conn  # All DDL is rolled back on connection close.


def test_install_and_repeat(sandbox):
    expected = [revision for revision, _, _ in migrate.revisions()]
    assert migrate.upgrade(sandbox) == expected
    assert migrate.upgrade(sandbox) == []
    schema = sandbox.exec_driver_sql("SELECT current_schema()").scalar_one()
    assert set(inspect(sandbox).get_table_names(schema)) == set(Base.metadata.tables) | {migrate.HISTORY}


def test_adopt_existing_install_preserves_data(sandbox):
    Base.metadata.create_all(sandbox, checkfirst=False)
    run = sandbox.exec_driver_sql
    run("""INSERT INTO "Organization" (id, name, slug, status)
           VALUES ('org', 'Testing', 'testing', 'ACTIVE')""")
    with pytest.raises(migrate.MigrationError, match="Unversioned"):
        migrate.upgrade(sandbox)
    with sandbox.begin_nested() as rehearsal:
        migrate.upgrade(sandbox, adopt=True)
        rehearsal.rollback()
    assert run("SELECT to_regclass('cloudsec_migrations')").scalar_one() is None
    migrate.upgrade(sandbox, adopt=True)
    assert migrate.upgrade(sandbox) == []
    assert run('SELECT id, slug FROM "Organization"').all() == [("org", "testing")]


@pytest.mark.parametrize("statement", [
    'ALTER TABLE "Session" DROP COLUMN "userAgent"',
    'ALTER TABLE "CloudIdentity" ALTER COLUMN "mfaEnabled" SET NOT NULL',
    'ALTER TABLE "CloudResource" ALTER COLUMN metadata TYPE text USING metadata::text',
    'CREATE TABLE unrelated (id int)',
    'DROP TABLE "CloudRoleAssignment"',
    'ALTER TABLE "User" DROP CONSTRAINT "User_email_key"',
])
def test_refuse_incompatible_install_without_stamping(sandbox, statement):
    Base.metadata.create_all(sandbox, checkfirst=False)
    sandbox.exec_driver_sql(statement)
    with pytest.raises(migrate.MigrationError), sandbox.begin_nested():
        migrate.upgrade(sandbox, adopt=True)
    assert sandbox.exec_driver_sql("SELECT to_regclass('cloudsec_migrations')").scalar_one() is None


def test_history_and_schema_drift_are_rejected(sandbox):
    migrate.upgrade(sandbox)
    with pytest.raises(migrate.MigrationError, match="history"), sandbox.begin_nested():
        sandbox.exec_driver_sql("UPDATE cloudsec_migrations SET checksum = 'changed'")
        migrate.upgrade(sandbox)
    sandbox.exec_driver_sql('ALTER TABLE "Session" DROP COLUMN "userAgent"')
    with pytest.raises(migrate.MigrationError, match="Session.userAgent"):
        migrate.upgrade(sandbox)


def test_failed_revision_rolls_back_ddl_and_history(sandbox, monkeypatch):
    steps = list(migrate.revisions())
    broken = ("9999_failed", "fake", "CREATE TABLE sample(id int); SELECT 1/0;")
    monkeypatch.setattr(migrate, "revisions", lambda: [*steps, broken])
    with pytest.raises(DBAPIError, match="division by zero"), sandbox.begin_nested():
        migrate.upgrade(sandbox)
    assert sandbox.exec_driver_sql("SELECT to_regclass('cloudsec_migrations')").scalar_one() is None
    assert sandbox.exec_driver_sql("SELECT to_regclass('sample')").scalar_one() is None


def test_adopt_after_legacy_iam_conversion(sandbox):
    # Recreate the older IAM columns alongside the rest of the API schema.
    run = sandbox.exec_driver_sql
    run(next(migrate.revisions())[2])
    run("""
        CREATE TABLE _prisma_migrations (id text PRIMARY KEY);
        CREATE TABLE "CloudRoleDefinition" (
            id text PRIMARY KEY, "cloudAccountId" text, name text, permissions jsonb
        );
        ALTER TABLE "CloudIdentity" RENAME "principalId" TO "providerIdentityId";
        ALTER TABLE "CloudIdentity" RENAME "principalType" TO "identityType";
        ALTER TABLE "CloudIdentity" DROP COLUMN "mfaEnabled", DROP COLUMN "lastSignInAt";
        ALTER TABLE "CloudRoleAssignment" DROP COLUMN "roleName", DROP COLUMN permissions,
            ADD COLUMN "providerAssignmentId" text NOT NULL, ADD COLUMN "cloudAccountId" text NOT NULL,
            ADD COLUMN "cloudRoleDefinitionId" text NOT NULL, ADD COLUMN condition text;
        INSERT INTO "Organization" (id, name, slug, status) VALUES ('o','Org','org','ACTIVE');
        INSERT INTO "CloudAccount" (id,"organizationId",name,provider,"accountId",environment,"isActive")
            VALUES ('a','o','Demo','AZURE','sub','development',true);
        INSERT INTO "CloudIdentity" (id,"cloudAccountId","providerIdentityId","displayName","identityType","isEnabled")
            VALUES ('i','a','external','Demo','USER',true);
        INSERT INTO "CloudRoleDefinition" VALUES ('d','a','Reader','{"actions":["read"]}');
        INSERT INTO "CloudRoleAssignment" (id,"cloudIdentityId",scope,"providerAssignmentId",
            "cloudAccountId","cloudRoleDefinitionId") VALUES ('g','i','/','grant','a','d');
    """)
    with pytest.raises(migrate.MigrationError), sandbox.begin_nested():
        migrate.upgrade(sandbox, adopt=True)
    run((migrate.VERSIONS.parent / "001_legacy_iam.sql").read_text())
    migrate.upgrade(sandbox, adopt=True)
    assert run('SELECT id, "principalId" FROM "CloudIdentity"').one() == ("i", "external")
    assert run('SELECT id, "cloudRoleDefinitionId", permissions FROM "CloudRoleAssignment"').one() == (
        "g", "d", ["read"]
    )


def test_missing_revision_input_leaves_history_unchanged(sandbox, monkeypatch):
    migrate.upgrade(sandbox)
    steps = list(migrate.revisions())
    broken = ("9999_missing", "fake", "SELECT missing_column FROM \"CloudIdentity\"")
    monkeypatch.setattr(migrate, "revisions", lambda: [*steps, broken])
    with pytest.raises(migrate.MigrationError, match="9999_missing"), sandbox.begin_nested():
        migrate.upgrade(sandbox)
    assert sandbox.exec_driver_sql("SELECT count(*) FROM cloudsec_migrations").scalar_one() == len(steps)


def test_invitation_migration_upgrades_versioned_schema_preserving_legacy(sandbox):
    steps = list(migrate.revisions())
    run = sandbox.exec_driver_sql
    # Install precisely the previous revisions, then mimic the existing legacy invitation table.
    for _, _, sql in steps[:2]:
        run(sql, execution_options={"no_parameters": True})
    run("""CREATE TABLE cloudsec_migrations (revision text PRIMARY KEY, checksum text NOT NULL,
           applied_at timestamptz NOT NULL DEFAULT now())""")
    for revision, checksum, _ in steps[:2]:
        sandbox.execute(migrate.text("INSERT INTO cloudsec_migrations (revision, checksum) VALUES (:r, :c)"),
                        {"r": revision, "c": checksum})
    run("""CREATE TABLE _prisma_migrations (id text PRIMARY KEY);
           CREATE TABLE "OrganizationInvitation" (id text PRIMARY KEY, token text);
           INSERT INTO "OrganizationInvitation" VALUES ('old', 'retired');
           INSERT INTO "Organization" (id,name,slug,status) VALUES ('o','Org','org','ACTIVE')""")
    with sandbox.begin_nested() as rehearsal:
        assert migrate.upgrade(sandbox) == [step[0] for step in steps[2:]]
        rehearsal.rollback()
    assert run("SELECT to_regclass('\"WorkspaceInvitation\"')").scalar_one() is None
    assert migrate.upgrade(sandbox) == [step[0] for step in steps[2:]]
    assert migrate.upgrade(sandbox) == []
    assert run('SELECT id, token FROM "OrganizationInvitation"').one() == ("old", "retired")
    assert run('SELECT count(*) FROM "WorkspaceInvitation"').scalar_one() == 0
    assert run('SELECT id FROM "Organization"').scalar_one() == "o"
