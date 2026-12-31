from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.core.security import hash_password, hash_session_token
from app.main import app
from app.models import Organization, OrganizationMembership, OrganizationRole, Session, User, UserStatus, WorkspaceInvitation
from app.routers import workspace_invitations

ISSUE = "/api/workspace/invitations"
ACCEPT = "/api/auth/invitations/accept"
PASSWORD = "ExamplePassword123!"
EMAIL = "invitee@example.org"


def issue(client, email=EMAIL, role="VIEWER", **fields):
    res = client.post(ISSUE, json={"email": email, "role": role, **fields})
    assert res.status_code == 201, res.text
    return res.json()


def accept(client, invite, email=EMAIL, password=PASSWORD):
    return client.post(ACCEPT, json={"email": email, "password": password, "token": invite["token"]})


def add_user(db, email=EMAIL, status=UserStatus.ACTIVE):
    user = User(id=uuid4().hex, email=email, passwordHash=hash_password(PASSWORD), status=status)
    db.add(user)
    db.commit()
    return user


def test_invitation_new_user_one_use_and_tenant_access(client, workspace, db_session):
    invite = issue(client, email=EMAIL.upper(), role="SECURITY_ANALYST")
    row = db_session.scalar(select(WorkspaceInvitation))
    assert row.email == EMAIL and row.tokenHash == hash_session_token(invite["token"])
    assert row.tokenHash != invite["token"]
    listed = client.get(ISSUE)
    assert listed.headers["cache-control"] == "no-store"
    assert invite["token"] not in listed.text and row.tokenHash not in listed.text
    assert listed.json()["invitations"][0]["status"] == "PENDING"
    org_id = client.headers["X-Organization-Id"]
    with TestClient(app) as newcomer:
        result = accept(newcomer, invite)
        assert result.status_code == 200
        assert result.headers["cache-control"] == "no-store"
        assert "httponly" in result.headers["set-cookie"].lower()
        me = newcomer.get("/api/auth/me").json()
        assert me["organizations"][0]["id"] == org_id
        assert me["organizations"][0]["role"] == "SECURITY_ANALYST"
        newcomer.headers["X-Organization-Id"] = org_id
        assert newcomer.get("/api/resources").status_code == 200
        assert newcomer.post(ISSUE, json={"email": "other@example.org"}).status_code == 403
        assert accept(newcomer, invite).status_code == 400
    assert client.get(ISSUE).json()["invitations"][0]["status"] == "ACCEPTED"
    assert db_session.scalar(select(func.count()).select_from(OrganizationMembership)) == 2
    assert client.post(ISSUE, json={"email": EMAIL}).status_code == 409


def test_existing_user_must_prove_password_and_keeps_other_membership(client, workspace, db_session):
    user = add_user(db_session)
    org = Organization(id="other", name="Other", slug="other")
    db_session.add(org)
    db_session.flush()
    db_session.add(OrganizationMembership(id="other-member", userId=user.id,
                                          organizationId=org.id, role=OrganizationRole.ADMIN))
    db_session.commit()
    original_hash = user.passwordHash
    invite = issue(client)
    with TestClient(app) as newcomer:
        assert accept(newcomer, invite, password="wrong-password").status_code == 401
        assert accept(newcomer, invite, email="different@example.org").status_code == 400
        assert accept(newcomer, invite).status_code == 200
        assert {m["role"] for m in newcomer.get("/api/auth/me").json()["organizations"]} == {"ADMIN", "VIEWER"}
    db_session.refresh(user)
    assert user.passwordHash == original_hash
    assert db_session.scalar(select(func.count()).select_from(User)) == 2


@pytest.mark.parametrize("state", ["EXPIRED", "REVOKED", "DISABLED_ISSUER", "DEMOTED_ISSUER", "INACTIVE_ORG", "DISABLED_RECIPIENT"])
def test_invalidated_invitation_never_creates_membership(client, workspace, db_session, state):
    invite = issue(client, role="ADMIN")
    row = db_session.scalar(select(WorkspaceInvitation))
    if state == "EXPIRED":
        row.expiresAt = datetime.now(timezone.utc) - timedelta(seconds=1)
    elif state == "REVOKED":
        assert client.delete(f"{ISSUE}/{row.id}").status_code == 200
    elif state == "DISABLED_ISSUER":
        db_session.get(User, row.issuedById).status = UserStatus.DISABLED
    elif state == "DEMOTED_ISSUER":
        db_session.scalar(select(OrganizationMembership)).role = OrganizationRole.ADMIN
    elif state == "INACTIVE_ORG":
        db_session.get(Organization, row.organizationId).status = "SUSPENDED"
    else:
        add_user(db_session, status=UserStatus.DISABLED)
    db_session.commit()
    with TestClient(app) as newcomer:
        assert accept(newcomer, invite).status_code == (401 if state == "DISABLED_RECIPIENT" else 400)
        assert newcomer.get("/api/auth/me").status_code == 401
    assert db_session.scalar(select(func.count()).select_from(OrganizationMembership)) == 1


def test_issuance_hierarchy_duplicate_and_cross_tenant_revoke(client, workspace, db_session):
    invite = issue(client, role="ADMIN")
    res = client.post(ISSUE, json={"email": EMAIL.upper(), "role": "VIEWER"})
    assert res.status_code == 409
    assert client.post(ISSUE, json={"email": "owner2@example.org", "role": "OWNER"}).status_code == 403
    membership = db_session.scalar(select(OrganizationMembership))
    membership.role = OrganizationRole.ADMIN
    db_session.commit()
    assert client.post(ISSUE, json={"email": "admin@example.org", "role": "ADMIN"}).status_code == 403
    assert client.delete(f"{ISSUE}/{invite['invitation']['id']}").status_code == 403
    other = Organization(id="other", name="Other", slug="other")
    db_session.add(other)
    db_session.flush()
    db_session.add(OrganizationMembership(id="other-member", userId=membership.userId,
                                          organizationId=other.id, role=OrganizationRole.OWNER))
    db_session.commit()
    client.headers["X-Organization-Id"] = other.id
    assert client.get(ISSUE).json()["total"] == 0
    assert client.delete(f"{ISSUE}/{invite['invitation']['id']}").status_code == 404
    assert issue(client)["invitation"]["role"] == "VIEWER"


def test_acceptance_validation_no_secret_echo_and_body_limit(client, workspace):
    invite = issue(client)
    data = {"token": invite["token"], "email": EMAIL, "password": "😀" * 19}
    res = client.post(ACCEPT, json=data)
    assert res.status_code == 422
    assert data["password"] not in res.text and invite["token"] not in res.text
    assert client.post(ACCEPT, content=b"x" * 17000).status_code == 413
    assert client.post(ACCEPT, json={**data, "password": PASSWORD},
                       headers={"Origin": "https://evil.example"}).status_code == 403
    assert accept(client, invite, password="short").status_code == 422


def test_acceptance_rolls_back_on_session_failure(client, workspace, db_session, monkeypatch):
    invite = issue(client)
    def fail(*args):
        raise RuntimeError("cannot write session")
    monkeypatch.setattr(workspace_invitations, "create_user_session", fail)
    with pytest.raises(RuntimeError, match="cannot write session"):
        accept(client, invite)
    assert db_session.scalar(select(func.count()).select_from(User)) == 1
    assert db_session.scalar(select(func.count()).select_from(OrganizationMembership)) == 1
    assert db_session.scalar(select(func.count()).select_from(Session)) == 1
    assert db_session.scalar(select(WorkspaceInvitation)).acceptedAt is None


def test_concurrent_acceptance_single_winner(client, workspace, db_session, race_requests):
    invite = issue(client)
    with TestClient(app) as first, TestClient(app) as second:
        results = race_requests(lambda: accept(first, invite), lambda: accept(second, invite))
    assert sorted(r.status_code for r in results) == [200, 400]
    assert db_session.scalar(select(func.count()).select_from(User)) == 2
    assert db_session.scalar(select(func.count()).select_from(OrganizationMembership)) == 2
    assert db_session.scalar(select(func.count()).select_from(Session)) == 2


def test_concurrent_issue_has_one_pending_token(client, workspace, race_requests):
    results = race_requests(
        lambda: client.post(ISSUE, json={"email": EMAIL}),
        lambda: client.post(ISSUE, json={"email": EMAIL}),
    )
    assert sorted(r.status_code for r in results) == [201, 409]


def test_revoke_and_accept_race_is_atomic(client, workspace, db_session, race_requests):
    invite = issue(client)
    with TestClient(app) as newcomer:
        accepted, revoked = race_requests(
            lambda: accept(newcomer, invite),
            lambda: client.delete(f"{ISSUE}/{invite['invitation']['id']}"),
        )
    row = db_session.scalar(select(WorkspaceInvitation))
    assert (accepted.status_code, revoked.status_code) in {(200, 409), (400, 200)}
    assert (row.acceptedAt is not None) != (row.revokedAt is not None)
    count = db_session.scalar(select(func.count()).select_from(OrganizationMembership))
    assert count == (2 if row.acceptedAt else 1)


def test_concurrent_first_join_across_workspaces_uses_one_user(client, workspace, db_session, race_requests):
    first = issue(client)
    owner = db_session.scalar(select(User))
    org = Organization(id="other", name="Other", slug="other")
    db_session.add(org)
    db_session.flush()
    db_session.add(OrganizationMembership(id="other-owner", userId=owner.id,
                                          organizationId=org.id, role=OrganizationRole.OWNER))
    db_session.commit()
    client.headers["X-Organization-Id"] = org.id
    second = issue(client)
    with TestClient(app) as a, TestClient(app) as b:
        results = race_requests(lambda: accept(a, first), lambda: accept(b, second))
    assert [r.status_code for r in results] == [200, 200]
    assert db_session.scalar(select(func.count()).select_from(User).where(User.email == EMAIL)) == 1
    user_id = db_session.scalar(select(User.id).where(User.email == EMAIL))
    assert db_session.scalar(select(func.count()).select_from(OrganizationMembership).where(
        OrganizationMembership.userId == user_id
    )) == 2
