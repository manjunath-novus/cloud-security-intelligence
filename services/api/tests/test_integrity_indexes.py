from pathlib import Path
from threading import Barrier

import pytest
from sqlalchemy import event, func, select
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.models import (
    CloudAccount, CloudIdentity, CloudResource, Organization,
    OrganizationMembership, SecurityFinding,
)

SQL = (Path(__file__).parents[1] / "migrations/versions/0002_integrity_indexes.sql").read_text()


def test_scoped_uniqueness_and_independent_targets(workspace, db_session):
    db = db_session
    member = db.scalar(select(OrganizationMembership))

    def account(org):
        return dict(organizationId=org, name="Demo", provider="AZURE", accountId="demo")

    def resource(account_id):
        return dict(cloudAccountId=account_id, providerResourceId="external",
                    name="Disk", resourceType="disk", provider="AZURE")

    def identity(account_id):
        return dict(cloudAccountId=account_id, principalId="person", displayName="Person")

    def finding(**target):
        return dict(**target, ruleId="rule", severity="HIGH", title="Test",
                    description="Test", remediation="Review")

    def reject(row):
        with pytest.raises(IntegrityError, match="unique|UNIQUE"), db.begin_nested():
            db.add(row)
            db.flush()

    reject(OrganizationMembership(id="copy", organizationId=member.organizationId, userId=member.userId))
    reject(CloudAccount(id="copy", **account(member.organizationId)))
    db.add(Organization(id="other", name="Other", slug="other"))
    db.flush()
    db.add(CloudAccount(id="other-account", **account("other")))
    db.flush()
    for i, aid in enumerate([workspace, "other-account"]):
        db.add(CloudResource(id=f"r{i}", **resource(aid)))
        db.add(CloudIdentity(id=f"i{i}", **identity(aid)))
    db.flush()
    reject(CloudResource(id="copy", **resource(workspace)))
    reject(CloudIdentity(id="copy", **identity(workspace)))
    for i in range(2):
        db.add(SecurityFinding(id=f"rf{i}", **finding(cloudResourceId=f"r{i}")))
        db.add(SecurityFinding(id=f"if{i}", **finding(cloudIdentityId=f"i{i}")))
    db.flush()
    reject(SecurityFinding(id="copy", **finding(cloudResourceId="r0")))
    reject(SecurityFinding(id="copy", **finding(cloudIdentityId="i0")))


def test_registration_race_returns_one_conflict(workspace, race_requests, test_engine, client, db_session):
    # Force both transactions past the existence check before either INSERT.
    gate = Barrier(2, timeout=10)

    def wait_for_peer(conn, cursor, statement, parameters, context, executemany):
        if statement.startswith('INSERT INTO "CloudAccount"'):
            gate.wait()

    def register():
        return client.post("/api/cloud-accounts", json={
            "name": "Race", "provider": "AZURE", "accountId": "concurrent",
        })

    event.listen(test_engine, "before_cursor_execute", wait_for_peer)
    try:
        responses = race_requests(register, register)
    finally:
        event.remove(test_engine, "before_cursor_execute", wait_for_peer)
    assert sorted(r.status_code for r in responses) == [201, 409]
    assert db_session.scalar(select(func.count()).select_from(CloudAccount).where(
        CloudAccount.accountId == "concurrent"
    )) == 1


def test_index_upgrade_refuses_duplicates_and_reuses_legacy_key(test_engine, workspace):
    if test_engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL index migration")
    with test_engine.connect() as conn:
        run = conn.exec_driver_sql
        run("DROP INDEX uq_membership_user_org")
        run("DROP INDEX uq_account_org_provider_external")
        run("""INSERT INTO "CloudAccount" (id, "organizationId", name, provider,
                      "accountId", environment, "isActive")
               SELECT 'copy', "organizationId", name, provider, "accountId", environment, "isActive"
               FROM "CloudAccount" """)
        with pytest.raises(DBAPIError, match="1 duplicate groups on CloudAccount"), conn.begin_nested():
            run(SQL, execution_options={"no_parameters": True})
        assert run("SELECT to_regclass('uq_membership_user_org')").scalar_one() is None
        assert set(run('SELECT id FROM "CloudAccount"').scalars()) == {"copy", workspace}
        # Simulate a reviewed resolution and a differently named Prisma key.
        run("""UPDATE "CloudAccount" SET "accountId"='second' WHERE id='copy' """)
        run('CREATE UNIQUE INDEX legacy_account_key ON "CloudAccount" ("organizationId", provider, "accountId")')
        for _ in range(2):
            run(SQL, execution_options={"no_parameters": True})
        assert run("SELECT to_regclass('uq_account_org_provider_external')").scalar_one() is None
        assert run("SELECT to_regclass('uq_membership_user_org')").scalar_one() is not None
        assert set(run('SELECT id FROM "CloudAccount"').scalars()) == {"copy", workspace}
