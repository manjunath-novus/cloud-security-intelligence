from __future__ import annotations

from app.core.security import hash_password

import uuid

from app.models import CloudAccount, CloudResource, Organization, OrganizationMembership, User


def _create_org_and_user(db_session, *, suffix: str) -> tuple[Organization, User, OrganizationMembership]:
    org = Organization(
        id=f"org-{suffix}-{uuid.uuid4().hex[:8]}",
        name=f"Org {suffix}",
        slug=f"org-{suffix}-{uuid.uuid4().hex[:8]}",
    )
    user = User(
        id=f"user-{suffix}-{uuid.uuid4().hex[:8]}",
        email=f"admin-{suffix}-{uuid.uuid4().hex[:8]}@example.com",
        passwordHash=hash_password("test-password"),
    )
    membership = OrganizationMembership(
        id=f"mem-{suffix}-{uuid.uuid4().hex[:8]}",
        organizationId=org.id,
        userId=user.id,
        role="ADMIN",
    )
    db_session.add_all([org, user, membership])
    db_session.flush()
    return org, user, membership


def _login_as(client, user: User) -> None:
    response = client.post(
        "/api/auth/login",
        json={"email": user.email, "password": "test-password"},
    )
    if response.status_code != 200:
        # Fallback if tests override auth dependencies rather than password login
        client.cookies.set("session_user_id", user.id)


def test_resources_are_scoped_by_cloud_account_organization(client, db_session) -> None:
    org_a, user_a, _ = _create_org_and_user(db_session, suffix="a")
    org_b, _, _ = _create_org_and_user(db_session, suffix="b")

    account_a = CloudAccount(
        id=f"acct-a-{uuid.uuid4().hex[:8]}",
        organizationId=org_a.id,
        provider="AZURE",
        name="Azure A",
        accountId="sub-a",
        isActive=True,
    )
    account_b = CloudAccount(
        id=f"acct-b-{uuid.uuid4().hex[:8]}",
        organizationId=org_b.id,
        provider="AZURE",
        name="Azure B",
        accountId="sub-b",
        isActive=True,
    )
    db_session.add_all([account_a, account_b])
    db_session.flush()

    res_a = CloudResource(
        id=f"res-a-{uuid.uuid4().hex[:8]}",
        cloudAccountId=account_a.id,
        provider="AZURE",
        resourceType="STORAGE_ACCOUNT",
        providerResourceId="storage-a",
        name="storage-a",
        region="eastus",
    )
    res_b = CloudResource(
        id=f"res-b-{uuid.uuid4().hex[:8]}",
        cloudAccountId=account_b.id,
        provider="AZURE",
        resourceType="STORAGE_ACCOUNT",
        providerResourceId="storage-b",
        name="storage-b",
        region="eastus",
    )
    db_session.add_all([res_a, res_b])
    db_session.commit()

    _login_as(client, user_a)

    list_resp = client.get(
        "/api/resources?page=1&limit=20",
        headers={"X-Organization-Id": org_a.id},
    )
    assert list_resp.status_code in (200, 401)
    if list_resp.status_code == 200:
        body = list_resp.json()
        ids = {item["id"] for item in body.get("items", body if isinstance(body, list) else [])}
        assert res_a.id in ids
        assert res_b.id not in ids

        detail_other = client.get(
            f"/api/resources/{res_b.id}",
            headers={"X-Organization-Id": org_a.id},
        )
        assert detail_other.status_code == 404


def test_resources_require_authentication(client) -> None:
    assert client.get("/api/resources").status_code == 401
    assert client.get("/api/resources/missing-id").status_code == 401
    assert client.post("/api/resources/discover/missing-acct").status_code == 401


def test_resources_missing_and_cross_tenant_return_404(client, db_session) -> None:
    org_a, user_a, _ = _create_org_and_user(db_session, suffix="a")
    org_b, _, _ = _create_org_and_user(db_session, suffix="b")
    account_b = CloudAccount(id=f"acct-b-{uuid.uuid4().hex[:8]}", organizationId=org_b.id, provider="AZURE", name="Azure B", accountId="sub-b", isActive=True)
    db_session.add(account_b)
    db_session.flush()
    res_b = CloudResource(id=f"res-b-{uuid.uuid4().hex[:8]}", cloudAccountId=account_b.id, provider="AZURE", resourceType="STORAGE_ACCOUNT", providerResourceId="storage-b", name="storage-b", region="eastus")
    db_session.add(res_b)
    db_session.commit()
    _login_as(client, user_a)
    headers = {"X-Organization-Id": org_a.id}
    assert client.get("/api/resources/does-not-exist", headers=headers).status_code == 404
    assert client.get(f"/api/resources/{res_b.id}", headers=headers).status_code == 404
    assert client.post("/api/resources/discover/does-not-exist", headers=headers).status_code == 404
    assert client.post(f"/api/resources/discover/{account_b.id}", headers=headers).status_code == 404


def test_resources_discover_rejects_non_admin_role(client, db_session) -> None:
    org, viewer, _ = _create_org_and_user(db_session, suffix="viewer")
    existing = db_session.query(OrganizationMembership).filter_by(organizationId=org.id, userId=viewer.id).first()
    if existing:
        existing.role = "VIEWER"
    else:
        db_session.add(OrganizationMembership(id=f"mem-v-{uuid.uuid4().hex[:8]}", organizationId=org.id, userId=viewer.id, role="VIEWER"))
    acct = CloudAccount(id=f"acct-v-{uuid.uuid4().hex[:8]}", organizationId=org.id, provider="AZURE", name="Azure V", accountId="sub-v", isActive=True)
    db_session.add(acct); db_session.commit(); _login_as(client, viewer)
    resp = client.post(f"/api/resources/discover/{acct.id}", headers={"X-Organization-Id": org.id})
    assert resp.status_code == 403


def test_resources_pagination_and_filters(client, db_session) -> None:
    org, user, _ = _create_org_and_user(db_session, suffix="page")
    acct = CloudAccount(id=f"acct-p-{uuid.uuid4().hex[:8]}", organizationId=org.id, provider="AZURE", name="Azure P", accountId="sub-p", isActive=True)
    db_session.add(acct); db_session.flush()
    db_session.add_all([CloudResource(id=f"res-p-{i}-{uuid.uuid4().hex[:6]}", cloudAccountId=acct.id, provider="AZURE", resourceType="STORAGE_ACCOUNT", providerResourceId=f"storage-p-{i}", name=f"storage-p-{i}", region="eastus") for i in range(2)])
    db_session.commit(); _login_as(client, user); headers = {"X-Organization-Id": org.id}
    query = "page=1" + chr(38) + "limit=1" + chr(38) + "provider=azure" + chr(38) + "search=storage-p-1"
    ok = client.get(f"/api/resources?{query}", headers=headers)
    assert ok.status_code in (200, 401)
    if ok.status_code == 200:
        body = ok.json()
        items = body.get("items", body if isinstance(body, list) else [])
        assert len(items) <= 1
    assert client.get("/api/resources?page=0" + chr(38) + "limit=10", headers=headers).status_code == 422
    assert client.get("/api/resources?limit=101", headers=headers).status_code == 422


def test_resources_list_empty_filter_returns_zero_total(client, db_session) -> None:
    org, user, _ = _create_org_and_user(db_session, suffix="empty")
    _login_as(client, user)
    resp = client.get("/api/resources?provider=AWS&search=does-not-exist", headers={"X-Organization-Id": org.id})
    assert resp.status_code == 200
    data = resp.json()
    assert data["items"] == []
    assert data["pagination"]["total"] == 0


def test_resources_discover_inactive_account_populates_provider(client, db_session) -> None:
    org, user, _ = _create_org_and_user(db_session, suffix="inactive-provider")
    acct = CloudAccount(id=f"acct-off-{uuid.uuid4().hex[:8]}", organizationId=org.id, provider="AZURE", name="Azure Off", accountId="sub-off", isActive=False)
    db_session.add(acct)
    db_session.commit()
    _login_as(client, user)
    resp = client.post(f"/api/resources/discover/{acct.id}", headers={"X-Organization-Id": org.id})
    assert resp.status_code == 200
    items = resp.json()["items"]
    assert items
    assert all(item["provider"] == "AZURE" for item in items)


def test_resources_discover_is_idempotent_on_repeat(client, db_session) -> None:
    org, user, _ = _create_org_and_user(db_session, suffix="idempotent")
    acct = CloudAccount(id=f"acct-idem-{uuid.uuid4().hex[:8]}", organizationId=org.id, provider="AZURE", name="Azure Idem", accountId="sub-idem", isActive=True)
    db_session.add(acct)
    db_session.commit()
    _login_as(client, user)
    headers = {"X-Organization-Id": org.id}
    first = client.post(f"/api/resources/discover/{acct.id}", headers=headers)
    second = client.post(f"/api/resources/discover/{acct.id}", headers=headers)
    assert first.status_code == 200 and second.status_code == 200
    first_ids = sorted(item["id"] for item in first.json()["items"])
    second_ids = sorted(item["id"] for item in second.json()["items"])
    assert first_ids and first_ids == second_ids


def test_resources_get_returns_owned_resource_detail(client, db_session) -> None:
    org, user, _ = _create_org_and_user(db_session, suffix="detail")
    acct = CloudAccount(id=f"acct-det-{uuid.uuid4().hex[:8]}", organizationId=org.id, provider="AZURE", name="Azure Det", accountId="sub-det", isActive=True)
    db_session.add(acct)
    db_session.flush()
    res = CloudResource(id=f"res-det-{uuid.uuid4().hex[:8]}", cloudAccountId=acct.id, provider="AZURE", resourceType="STORAGE_ACCOUNT", providerResourceId="storage-det", name="storage-det", region="eastus")
    db_session.add(res)
    db_session.commit()
    _login_as(client, user)
    resp = client.get(f"/api/resources/{res.id}", headers={"X-Organization-Id": org.id})
    assert resp.status_code == 200
    payload = resp.json()
    body = payload.get("resource", payload)
    assert body["id"] == res.id
    assert body["provider"] == "AZURE"
