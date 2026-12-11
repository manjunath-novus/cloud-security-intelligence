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