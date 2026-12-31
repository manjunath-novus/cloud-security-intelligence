from concurrent.futures import ThreadPoolExecutor
import asyncio
import os
from time import monotonic, sleep
from uuid import uuid4

from fastapi import HTTPException
import pytest
from redis import Redis
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import func, select

from app.core.config import settings
from app.core.payload_limits import AUTH_BODY_LIMIT, PayloadLimits
from app.core.rate_limit import Bucket, RateLimiter, get_rate_limiter
from app.main import app
from app.models import (
    CloudIdentity, CloudResource, CloudRoleAssignment, OrganizationMembership,
    OrganizationRole, SecurityFinding, User,
)

LOGIN = "/api/auth/login"
BOOT = "/api/bootstrap/initial-owner"
BAD_LOGIN = {"email": "missing@example.org", "password": "wrong-password"}


@pytest.fixture
def real_limiter(monkeypatch):
    url = os.getenv("TEST_REDIS_URL")
    if not url:
        pytest.skip("Set TEST_REDIS_URL for Redis integration tests")
    cache = Redis.from_url(url, socket_connect_timeout=1, socket_timeout=1)
    cache.ping()
    namespace = f"cloudsec:test:{uuid4().hex}"
    limiter = RateLimiter(cache, namespace, 60)
    # Exercise the real application dependency wiring and connection factory.
    monkeypatch.setattr(settings, "redis_url", url)
    monkeypatch.setattr(settings, "rate_limit_namespace", namespace)
    monkeypatch.delitem(app.dependency_overrides, get_rate_limiter)
    try:
        yield limiter
    finally:
        for key in cache.scan_iter(match=f"{namespace}:*"):
            cache.delete(key)
        cache.close()


def test_redis_atomically_enforces_fixed_window(real_limiter):
    bucket = Bucket("parallel", ("example",), 4)
    def hit(_):
        try:
            real_limiter.enforce(bucket)
            return 200
        except HTTPException as exc:
            return exc.status_code
    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(hit, range(24)))
    assert results.count(200) == 4
    assert results.count(429) == 20
    [key] = list(real_limiter.client.scan_iter(match=f"{real_limiter.namespace}:*"))
    assert b"example" not in key
    assert int(real_limiter.client.get(key)) == 4
    assert 0 < real_limiter.client.ttl(key) <= 60


def test_ttl_resets_and_rejected_request_does_not_charge_other_bucket(real_limiter):
    real_limiter.window_seconds = 1
    first = Bucket("a", ("subject",), 1)
    second = Bucket("b", ("subject",), 2)
    real_limiter.enforce(first)
    with pytest.raises(HTTPException) as blocked:
        real_limiter.enforce(first, second)
    assert blocked.value.status_code == 429
    assert blocked.value.headers["Retry-After"] == "1"
    assert real_limiter.client.get(real_limiter._key(second)) is None
    # Wait for expiry without depending on a precise sleep duration.
    deadline = monotonic() + 3
    while real_limiter.client.exists(real_limiter._key(first)) and monotonic() < deadline:
        sleep(0.04)
    real_limiter.enforce(first, second)
    assert int(real_limiter.client.get(real_limiter._key(second))) == 1


def test_login_account_and_ip_quota_and_normalization(real_limiter, monkeypatch, client):
    monkeypatch.setattr(settings, "rate_limit_login_ip", 3)
    monkeypatch.setattr(settings, "rate_limit_login_account", 1)
    first = client.post(LOGIN, json=BAD_LOGIN)
    assert first.status_code == 401
    blocked = client.post(LOGIN, json={**BAD_LOGIN, "email": "MISSING@example.org"}, headers={
        "X-Forwarded-For": "203.0.113.11"
    })
    assert blocked.status_code == 429 and int(blocked.headers["Retry-After"]) > 0
    assert blocked.headers["cache-control"] == "no-store"
    for i in range(2):
        assert client.post(LOGIN, json={**BAD_LOGIN, "email": f"user{i}@example.org"}).status_code == 401
    assert client.post(LOGIN, json={**BAD_LOGIN, "email": "new@example.org"}).status_code == 429
    # A blocked account is shared across peer addresses, but another account
    # from a different peer has an independent budget.
    with pytest.raises(HTTPException) as blocked:
        real_limiter.login("missing@example.org", "different-peer")
    assert blocked.value.status_code == 429
    real_limiter.login("fresh@example.org", "different-peer")


def test_bootstrap_is_limited_before_verifying_key(real_limiter, client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "initial_owner_setup_key", "z" * 32)
    monkeypatch.setattr(settings, "rate_limit_bootstrap_ip", 1)
    data = {
        "setupKey": "x" * 32, "email": "owner@example.org",
        "password": "ExamplePassword123!", "organizationName": "Workspace",
    }
    assert client.post(BOOT, json=data).status_code == 403
    assert client.post(BOOT, json={**data, "setupKey": "z" * 32}).status_code == 429
    assert db_session.scalar(select(func.count()).select_from(User)) == 0


def test_scan_budget_shared_across_scan_routes_but_isolated_by_tenant_and_user(
    client, workspace, real_limiter, monkeypatch, db_session
):
    monkeypatch.setattr(settings, "rate_limit_scan_user", 1)
    member = db_session.scalar(select(OrganizationMembership))
    member.role = OrganizationRole.VIEWER
    db_session.commit()
    discovery = f"/api/resources/discover/{workspace}"
    assert client.post(discovery).status_code == 403
    member.role = OrganizationRole.OWNER
    db_session.commit()
    assert client.post(discovery).status_code == 200
    blocked = client.post(f"/api/security/scan/inventory/{workspace}")
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0
    assert client.post("/api/iam/risk/scan", json={
        "cloudAccountId": workspace, "identities": [{"principalId": "p", "displayName": "P"}]
    }).status_code == 429
    assert client.get("/api/resources").status_code == 200
    real_limiter.scan(member.organizationId, "other-user")
    real_limiter.scan("other-organization", member.userId)
    with pytest.raises(HTTPException) as exc:
        real_limiter.scan(member.organizationId, member.userId)
    assert exc.value.status_code == 429


def test_redis_outage_fails_closed_only_for_protected_requests(client, workspace, db_session, monkeypatch):
    class Offline:
        def eval(self, *args):
            raise RedisConnectionError("secret-address")

    limiter = RateLimiter(Offline(), "outage-test", 60)
    monkeypatch.setitem(app.dependency_overrides, get_rate_limiter, lambda: limiter)
    login = client.post(LOGIN, json=BAD_LOGIN)
    assert login.status_code == 503 and login.headers["Retry-After"] == "5"
    assert "secret-address" not in login.text
    assert client.post(f"/api/resources/discover/{workspace}").status_code == 503
    assert db_session.scalar(select(func.count()).select_from(CloudResource)) == 0
    assert client.get("/api/auth/me").status_code == 200
    assert client.get("/api/resources").status_code == 200
    assert client.get("/health").status_code == 200


def test_auth_body_limit_checks_content_length(client):
    result = client.post(LOGIN, content=b"x" * (AUTH_BODY_LIMIT + 1))
    assert result.status_code == 413
    assert result.headers["cache-control"] == "no-store"


def test_streamed_body_limit_without_content_length():
    called = []
    async def inner(scope, receive, send):
        called.append(True)
    chunks = iter([
        {"type": "http.request", "body": b"x" * AUTH_BODY_LIMIT, "more_body": True},
        {"type": "http.request", "body": b"x", "more_body": False},
    ])
    async def receive():
        return next(chunks)
    responses = []
    async def send(message):
        responses.append(message)
    asyncio.run(PayloadLimits(inner)(
        {"type": "http", "method": "POST", "path": LOGIN, "headers": []}, receive, send
    ))
    assert not called
    assert responses[0]["status"] == 413


@pytest.mark.parametrize("path,data", [
    ("/api/security/scan/evaluate", {"resources": [
        {"providerResourceId": str(i), "name": "resource", "resourceType": "disk"} for i in range(251)
    ]}),
    ("/api/iam/risk/scan", {"identities": [
        {"principalId": str(i), "displayName": "person"} for i in range(101)
    ]}),
    ("/api/iam/risk/scan", {"identities": [
        {"principalId": "person", "displayName": "person", "assignments": [
            {"roleName": "Reader", "scope": "/"} for _ in range(101)
        ]}
    ]}),
])
def test_oversized_batches_are_rejected_without_writes(client, workspace, db_session, path, data):
    res = client.post(path, json={"cloudAccountId": workspace, **data})
    assert res.status_code == 422
    for model in (CloudResource, CloudIdentity, CloudRoleAssignment, SecurityFinding):
        assert db_session.scalar(select(func.count()).select_from(model)) == 0


def test_inventory_over_batch_limit_does_not_mutate_findings(client, workspace, db_session):
    db_session.add_all([
        CloudResource(id=f"batch-{i}", cloudAccountId=workspace, providerResourceId=f"external-{i}",
                      name=f"resource-{i}", resourceType="disk", provider="AZURE")
        for i in range(251)
    ])
    db_session.commit()
    result = client.post(f"/api/security/scan/inventory/{workspace}")
    assert result.status_code == 409
    assert "batch limit" in result.json()["detail"]
    assert db_session.scalar(select(func.count()).select_from(SecurityFinding)) == 0
    assert db_session.scalar(select(func.count()).select_from(CloudResource)) == 251


def test_invitation_acceptance_shares_login_budget(client, workspace, real_limiter, monkeypatch):
    monkeypatch.setattr(settings, "rate_limit_login_account", 1)
    assert client.post(LOGIN, json=BAD_LOGIN).status_code == 401
    rejected = client.post("/api/auth/invitations/accept", json={
        **BAD_LOGIN, "token": "a" * 64,
    })
    assert rejected.status_code == 429
    assert int(rejected.headers["Retry-After"]) > 0
