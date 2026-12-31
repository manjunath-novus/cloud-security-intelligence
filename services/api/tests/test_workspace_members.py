from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.core.security import hash_password
from app.main import app
from app.models import Organization, OrganizationMembership, OrganizationRole, User, UserStatus, WorkspaceInvitation

MEMBERS = "/api/workspace/members"
INVITES = "/api/workspace/invitations"
PASSWORD = "ExamplePassword123!"


def add_member(db, org_id, role, email, status=UserStatus.ACTIVE):
    user = User(id=uuid4().hex, email=email, passwordHash=hash_password(PASSWORD), status=status)
    db.add(user)
    db.flush()
    member = OrganizationMembership(id=uuid4().hex, userId=user.id, organizationId=org_id, role=role)
    db.add(member)
    db.commit()
    return member.id, user.id


def login_as(client, org, email):
    assert client.post("/api/auth/login", json={"email": email, "password": PASSWORD}).status_code == 200
    client.headers["X-Organization-Id"] = org


def own_member(client, db):
    org = client.headers["X-Organization-Id"]
    owner = db.scalar(select(OrganizationMembership).where(
        OrganizationMembership.organizationId == org, OrganizationMembership.role == OrganizationRole.OWNER,
    ))
    return org, owner.id


def test_owner_can_manage_members_and_role_checks_are_immediate(client, workspace, db_session):
    org, _ = own_member(client, db_session)
    mid, uid = add_member(db_session, org, OrganizationRole.VIEWER, "member@example.org")
    with TestClient(app) as member:
        login_as(member, org, "member@example.org")
        assert member.get(MEMBERS).status_code == 403
        assert member.post(f"/api/resources/discover/{workspace}").status_code == 403
        page = client.get(MEMBERS, params={"page": 1, "limit": 1})
        assert page.json()["total"] == 2 and len(page.json()["members"]) == 1
        assert "passwordHash" not in page.text
        assert page.headers["cache-control"] == "no-store"
        res = client.patch(f"{MEMBERS}/{mid}", json={"role": "ADMIN"})
        assert res.status_code == 200 and res.json()["member"]["role"] == "ADMIN"
        assert member.get(MEMBERS).status_code == 200
        assert member.post(f"/api/resources/discover/{workspace}").status_code == 200
        assert client.patch(f"{MEMBERS}/{mid}", json={"role": "VIEWER"}).status_code == 200
        assert member.post(f"/api/resources/discover/{workspace}").status_code == 403
        assert client.delete(f"{MEMBERS}/{mid}").status_code == 200
        assert member.get("/api/resources").status_code == 403
        assert member.get("/api/auth/me").json()["organizations"] == []
    assert db_session.get(User, uid) is not None


def test_admin_cannot_edit_privileged_members_or_promote(client, workspace, db_session):
    org, owner = own_member(client, db_session)
    admin, _ = add_member(db_session, org, OrganizationRole.ADMIN, "admin@example.org")
    viewer, _ = add_member(db_session, org, OrganizationRole.VIEWER, "viewer@example.org")
    with TestClient(app) as actor:
        login_as(actor, org, "admin@example.org")
        for target in (owner, admin):
            assert actor.patch(f"{MEMBERS}/{target}", json={"role": "VIEWER"}).status_code == 403
            assert actor.delete(f"{MEMBERS}/{target}").status_code == 403
        for role in ("OWNER", "ADMIN"):
            assert actor.patch(f"{MEMBERS}/{viewer}", json={"role": role}).status_code == 403
        assert actor.patch(f"{MEMBERS}/{viewer}", json={"role": "SECURITY_ANALYST"}).status_code == 200
        assert actor.delete(f"{MEMBERS}/{viewer}").status_code == 200


def test_last_active_owner_cannot_demote_or_remove_even_with_disabled_owner(client, workspace, db_session):
    org, owner = own_member(client, db_session)
    add_member(db_session, org, OrganizationRole.OWNER, "disabled@example.org", UserStatus.DISABLED)
    assert client.patch(f"{MEMBERS}/{owner}", json={"role": "ADMIN"}).status_code == 409
    assert client.delete(f"{MEMBERS}/{owner}").status_code == 409
    new, _ = add_member(db_session, org, OrganizationRole.VIEWER, "new@example.org")
    assert client.patch(f"{MEMBERS}/{new}", json={"role": "OWNER"}).status_code == 200
    assert client.patch(f"{MEMBERS}/{owner}", json={"role": "VIEWER"}).status_code == 200
    assert client.get(MEMBERS).status_code == 403
    assert client.get("/api/auth/me").json()["organizations"][0]["role"] == "VIEWER"


def test_cross_workspace_targets_and_other_memberships_preserved(client, workspace, db_session):
    org, _ = own_member(client, db_session)
    mid, uid = add_member(db_session, org, OrganizationRole.VIEWER, "member@example.org")
    other = Organization(id="other", name="Other", slug="other")
    db_session.add(other)
    db_session.flush()
    db_session.add(OrganizationMembership(id="other-member", userId=uid, organizationId=other.id,
                                          role=OrganizationRole.OWNER))
    db_session.commit()
    assert client.patch(f"{MEMBERS}/other-member", json={"role": "VIEWER"}).status_code == 404
    assert client.delete(f"{MEMBERS}/other-member").status_code == 404
    with TestClient(app) as member:
        login_as(member, org, "member@example.org")
        assert client.delete(f"{MEMBERS}/{mid}").status_code == 200
        assert member.get("/api/resources").status_code == 403
        assert member.get("/api/auth/me").json()["organizations"][0]["id"] == "other"
        member.headers["X-Organization-Id"] = "other"
        assert member.get(MEMBERS).status_code == 200
    assert db_session.get(OrganizationMembership, "other-member") is not None


@pytest.mark.parametrize("operation", ["demote", "remove"])
def test_losing_authority_revokes_pending_invites_permanently(client, workspace, db_session, operation):
    org, _ = own_member(client, db_session)
    target, _ = add_member(db_session, org, OrganizationRole.ADMIN, "issuer@example.org")
    with TestClient(app) as issuer:
        login_as(issuer, org, "issuer@example.org")
        invite = issuer.post(INVITES, json={"email": "recipient@example.org", "role": "VIEWER"}).json()
        if operation == "demote":
            assert client.patch(f"{MEMBERS}/{target}", json={"role": "VIEWER"}).status_code == 200
            assert client.patch(f"{MEMBERS}/{target}", json={"role": "ADMIN"}).status_code == 200
        else:
            assert client.delete(f"{MEMBERS}/{target}").status_code == 200
        assert db_session.scalar(select(WorkspaceInvitation)).revokedAt is not None
    with TestClient(app) as recipient:
        assert recipient.post("/api/auth/invitations/accept", json={
            "email": "recipient@example.org", "password": PASSWORD, "token": invite["token"],
        }).status_code == 400


def test_owner_to_admin_keeps_only_lower_role_invites_valid(client, workspace, db_session):
    org, _ = own_member(client, db_session)
    mid, _ = add_member(db_session, org, OrganizationRole.OWNER, "otherowner@example.org")
    with TestClient(app) as issuer:
        login_as(issuer, org, "otherowner@example.org")
        for email, role in (("admininvite@example.org", "ADMIN"), ("viewerinvite@example.org", "VIEWER")):
            assert issuer.post(INVITES, json={"email": email, "role": role}).status_code == 201
        assert client.patch(f"{MEMBERS}/{mid}", json={"role": "ADMIN"}).status_code == 200
        rows = {row.role: row.revokedAt for row in db_session.scalars(select(WorkspaceInvitation))}
        assert rows[OrganizationRole.ADMIN] is not None
        assert rows[OrganizationRole.VIEWER] is None


def test_concurrent_owner_self_demotions_preserve_one_active_owner(client, workspace, db_session, race_requests):
    org, first = own_member(client, db_session)
    second, _ = add_member(db_session, org, OrganizationRole.OWNER, "otherowner@example.org")
    with TestClient(app) as other:
        login_as(other, org, "otherowner@example.org")
        responses = race_requests(
            lambda: client.patch(f"{MEMBERS}/{first}", json={"role": "VIEWER"}),
            lambda: other.patch(f"{MEMBERS}/{second}", json={"role": "VIEWER"}),
        )
    assert sorted(r.status_code for r in responses) == [200, 409]
    assert db_session.scalar(select(func.count()).select_from(OrganizationMembership).where(
        OrganizationMembership.organizationId == org, OrganizationMembership.role == OrganizationRole.OWNER
    )) == 1


def test_concurrent_owners_cannot_remove_each_other(client, workspace, db_session, race_requests):
    org, first = own_member(client, db_session)
    second, _ = add_member(db_session, org, OrganizationRole.OWNER, "otherowner@example.org")
    with TestClient(app) as other:
        login_as(other, org, "otherowner@example.org")
        responses = race_requests(
            lambda: client.delete(f"{MEMBERS}/{second}"),
            lambda: other.delete(f"{MEMBERS}/{first}"),
        )
    assert sorted(r.status_code for r in responses) == [200, 403]
    assert db_session.scalar(select(func.count()).select_from(OrganizationMembership)) == 1


def test_member_mutation_origin_and_payload_limits(client, workspace, db_session):
    org, _ = own_member(client, db_session)
    viewer, _ = add_member(db_session, org, OrganizationRole.VIEWER, "viewer@example.org")
    target = f"{MEMBERS}/{viewer}"
    assert client.patch(target, json={"role": "ADMIN"}, headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.delete(target, headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.patch(target, content=b"x" * 17000).status_code == 413
    assert client.patch(target, json={"role": "INVALID"}).status_code == 422
    assert db_session.get(OrganizationMembership, viewer).role == OrganizationRole.VIEWER
