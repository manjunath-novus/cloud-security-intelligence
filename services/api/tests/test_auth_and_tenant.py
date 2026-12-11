from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from app.core.config import settings
from app.core.database import Base, get_db
from app.main import app
from app.models import OrganizationMembership, OrganizationRole

engine = create_engine(
    "sqlite:///:memory:",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base.metadata.create_all(bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db
client = TestClient(app)


def test_bootstrap_auth_and_tenant_rbac_flow() -> None:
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
    with TestingSessionLocal() as db:
        membership = db.query(OrganizationMembership).first()
        assert membership is not None
        membership.role = OrganizationRole.VIEWER
        db.commit()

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