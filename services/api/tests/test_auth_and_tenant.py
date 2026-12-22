from app.core.config import settings
from app.models import OrganizationMembership, OrganizationRole


def test_bootstrap_auth_and_tenant_rbac_flow(client, db_session) -> None:
    settings.initial_owner_setup_key = "s" * 32

    # 1. Bootstrap initial owner + organization
    boot_res = client.post(
        "/api/bootstrap/initial-owner",
        json={
            "setupKey": "s" * 32,
            "email": "owner@acme.io",
            "password": "StrongPassword123!",
            "organizationName": "Acme Security",
        },
    )
    assert boot_res.status_code == 201
    org_id = boot_res.json()["organization"]["id"]

    # 2. Verify /api/auth/me works with HttpOnly session cookie
    me_res = client.get("/api/auth/me")
    assert me_res.status_code == 200
    assert me_res.json()["user"]["email"] == "owner@acme.io"

    # 3. Missing X-Organization-Id returns 400
    missing_org = client.get("/api/cloud-accounts")
    assert missing_org.status_code == 400

    # 4. Create Azure cloud account as OWNER
    create_res = client.post(
        "/api/cloud-accounts",
        headers={"X-Organization-Id": org_id},
        json={
            "name": "Acme Azure Prod",
            "provider": "AZURE",
            "accountId": "sub-acme-001",
            "environment": "production",
        },
    )
    assert create_res.status_code == 201
    assert create_res.json()["account"]["provider"] == "AZURE"

    # 5. Downgrade role to VIEWER and verify write access is blocked with 403
    membership = db_session.query(OrganizationMembership).first()
    assert membership is not None
    membership.role = OrganizationRole.VIEWER
    db_session.commit()

    forbidden_res = client.post(
        "/api/cloud-accounts",
        headers={"X-Organization-Id": org_id},
        json={
            "name": "Unauthorized Account",
            "provider": "AZURE",
            "accountId": "sub-acme-002",
        },
    )
    assert forbidden_res.status_code == 403

def test_session_lists_only_active_memberships_and_survives_relogin(client, db_session, monkeypatch):
    from app.models import Organization, OrganizationStatus

    monkeypatch.setattr(settings, "initial_owner_setup_key", "z" * 32)
    credentials = {"email": "owner@example.org", "password": "ExamplePassword123!"}
    assert client.get("/api/auth/me").status_code == 401
    owner = client.post("/api/bootstrap/initial-owner", json={
        **credentials, "setupKey": "z" * 32, "organizationName": "Acme",
    }).json()
    db_session.add_all([
        Organization(id="other", name="Other", slug="other"),
        Organization(id="second", name="West", slug="west"),
    ])
    db_session.flush()
    db_session.add(OrganizationMembership(
        id="member", organizationId="second", userId=owner["user"]["id"],
        role=OrganizationRole.VIEWER,
    ))
    db_session.commit()
    assert client.post("/api/auth/logout").status_code == 200
    assert client.get("/api/auth/me").status_code == 401
    assert client.post("/api/auth/login", json=credentials).status_code == 200
    orgs = client.get("/api/auth/me").json()["organizations"]
    assert orgs == [
        {**owner["organization"], "role": "OWNER"},
        {"id": "second", "name": "West", "slug": "west", "role": "VIEWER"},
    ]
    db_session.get(Organization, "second").status = OrganizationStatus.SUSPENDED
    db_session.commit()
    assert client.get("/api/auth/me").json()["organizations"] == orgs[:1]
