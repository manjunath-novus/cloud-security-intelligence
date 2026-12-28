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
    assert response.status_code == 200, response.text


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
    assert list_resp.status_code == 200
    ids = {item["id"] for item in list_resp.json()["items"]}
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
    assert ok.status_code == 200
    body = ok.json()
    assert body["pagination"]["total"] == 1
    assert len(body["items"]) == 1
    assert body["items"][0]["name"] == "storage-p-1"
    assert client.get("/api/resources?page=0" + chr(38) + "limit=10", headers=headers).status_code == 422
    assert client.get("/api/resources?limit=101", headers=headers).status_code == 422


def test_resources_list_empty_filter_returns_zero_total(client, db_session) -> None:
    org, user, _ = _create_org_and_user(db_session, suffix="empty")
    db_session.commit()
    _login_as(client, user)
    resp = client.get("/api/resources?provider=AWS&search=does-not-exist", headers={"X-Organization-Id": org.id})
    assert resp.status_code == 200
    data = resp.json()
    assert data["items"] == []
    assert data["pagination"]["total"] == 0


def test_discovery_rejects_inactive_account_without_writes(client, db_session) -> None:
    org, user, _ = _create_org_and_user(db_session, suffix="inactive-provider")
    acct = CloudAccount(id=f"acct-off-{uuid.uuid4().hex[:8]}", organizationId=org.id, provider="AZURE", name="Azure Off", accountId="sub-off", isActive=False)
    db_session.add(acct)
    db_session.commit()
    _login_as(client, user)
    resp = client.post(f"/api/resources/discover/{acct.id}", headers={"X-Organization-Id": org.id})
    assert resp.status_code == 409
    assert db_session.query(CloudResource).filter_by(cloudAccountId=acct.id).count() == 0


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
    assert all(item["provider"] == "AZURE" for item in first.json()["items"])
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


def test_discovered_azure_metadata_can_be_scanned(client, db_session) -> None:
    org, user, _ = _create_org_and_user(db_session, suffix="metadata")
    account = CloudAccount(
        id=f"acct-meta-{uuid.uuid4().hex[:8]}",
        organizationId=org.id,
        provider="AZURE",
        name="Metadata demo",
        accountId="sub-meta",
    )
    db_session.add(account)
    db_session.commit()
    _login_as(client, user)
    headers = {"X-Organization-Id": org.id}
    discovered = client.post(f"/api/resources/discover/{account.id}", headers=headers)
    assert discovered.status_code == 200
    items = discovered.json()["items"]
    assert len(items) == 4
    assert all(item["metadata"] for item in items)
    assert all(item["discoverySource"] == "SIMULATED" for item in items)

    scan = client.post(
        "/api/security/scan/evaluate",
        headers=headers,
        json={"cloudAccountId": account.id, "resources": items},
    )
    assert scan.status_code == 200
    assert scan.json()["findingsDetected"] == 4
    assert scan.json()["riskScore"] == 73

    # Rediscovery updates metadata on the existing records instead of inserting duplicates.
    db_session.expire_all()
    row = db_session.get(CloudResource, items[0]["id"])
    assert row is not None
    row.metadata_ = {}
    db_session.commit()
    repeat = client.post(f"/api/resources/discover/{account.id}", headers=headers)
    assert repeat.status_code == 200
    assert {x["id"] for x in repeat.json()["items"]} == {x["id"] for x in items}
    db_session.expire_all()
    assert db_session.get(CloudResource, row.id).metadata_


def test_discovery_source_filter_is_tenant_scoped(client, db_session) -> None:
    org, user, _ = _create_org_and_user(db_session, suffix="source")
    other_org, _, _ = _create_org_and_user(db_session, suffix="other-source")
    accounts = [
        CloudAccount(
            id=uuid.uuid4().hex,
            organizationId=owner.id,
            provider="AZURE",
            name=f"Source {owner.id}",
            accountId=uuid.uuid4().hex,
        )
        for owner in (org, other_org)
    ]
    db_session.add_all(accounts)
    db_session.flush()
    db_session.add_all(
        [
            CloudResource(
                id=uuid.uuid4().hex,
                cloudAccountId=accounts[index].id,
                provider="AZURE",
                providerResourceId=uuid.uuid4().hex,
                name=name,
                resourceType="STORAGE_ACCOUNT",
                discoverySource=source,
            )
            for index, name, source in (
                (0, "owned-simulated", "simulated"),
                (0, "owned-live", "LIVE"),
                (1, "other-live", "LIVE"),
            )
        ]
    )
    db_session.commit()
    _login_as(client, user)
    headers = {"X-Organization-Id": org.id}
    for source, expected in (("SIMULATED", "owned-simulated"), ("LIVE", "owned-live")):
        response = client.get(f"/api/resources?discoverySource={source}", headers=headers)
        assert response.status_code == 200
        assert response.json()["pagination"]["total"] == 1
        assert [item["name"] for item in response.json()["items"]] == [expected]
