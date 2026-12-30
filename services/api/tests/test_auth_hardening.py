from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import event, func, select

from app.core.config import Settings, settings
from app.main import app
from app.models import Organization, OrganizationMembership, Session, User, UserStatus
from app.routers import auth

BOOT = "/api/bootstrap/initial-owner"
LOGIN = "/api/auth/login"
ME = "/api/auth/me"
DATA = {
    "setupKey": "z" * 32, "organizationName": "Test workspace",
    "email": "owner@example.org", "password": "ExamplePassword123!",
}


@pytest.fixture
def enable_setup(monkeypatch):
    monkeypatch.setattr(settings, "initial_owner_setup_key", DATA["setupKey"])


def test_bootstrap_is_atomic_when_session_creation_fails(client, db_session, enable_setup, monkeypatch):
    def fail(*args):
        raise RuntimeError("session write failed")

    monkeypatch.setattr(auth, "create_user_session", fail)
    with pytest.raises(RuntimeError, match="session write failed"):
        client.post(BOOT, json=DATA)
    for model in (User, Organization, OrganizationMembership, Session):
        assert db_session.scalar(select(func.count()).select_from(model)) == 0


def test_concurrent_initial_owner_has_one_winner(client, db_session, test_engine, race_requests, enable_setup):
    from threading import Barrier
    gate = Barrier(2, timeout=10)

    def synchronize(conn, cursor, statement, parameters, context, executemany):
        if "pg_advisory_xact_lock" in statement:
            gate.wait()

    event.listen(test_engine, "before_cursor_execute", synchronize)
    try:
        responses = race_requests(
            lambda: client.post(BOOT, json=DATA),
            lambda: client.post(BOOT, json={**DATA, "email": "second@example.org"}),
        )
    finally:
        event.remove(test_engine, "before_cursor_execute", synchronize)
    assert sorted(r.status_code for r in responses) == [201, 409]
    for model in (User, Organization, OrganizationMembership, Session):
        assert db_session.scalar(select(func.count()).select_from(model)) == 1


@pytest.mark.parametrize("password", ["a" * 73, "😀" * 19])
def test_oversize_password_has_no_secret_echo(client, db_session, enable_setup, password):
    for route in (BOOT, LOGIN):
        res = client.post(route, json={**DATA, "password": password})
        assert res.status_code == 422
        assert password not in res.text
        assert DATA["setupKey"] not in res.text
        assert all("input" not in item and "ctx" not in item for item in res.json()["detail"])
        assert res.headers["cache-control"] == "no-store"
    assert db_session.scalar(select(func.count()).select_from(User)) == 0


def test_invalid_body_does_not_echo_credentials(client):
    res = client.post(LOGIN, json={"email": "secret-invalid", "password": "private-password"})
    assert res.status_code == 422
    assert "secret-invalid" not in res.text and "private-password" not in res.text


def test_multibyte_password_at_bcrypt_boundary(client, enable_setup):
    data = {**DATA, "password": "😀" * 18}
    assert client.post(BOOT, json=data).status_code == 201
    assert client.post(LOGIN, json=data).status_code == 200


def test_origin_guard_covers_login_bootstrap_and_authenticated_writes(client, db_session, enable_setup):
    for headers in (
        {"Origin": "https://evil.example"},
        {"Origin": "null"},
        {"Origin": "http://localhost:3000.evil.example"},
        {"Sec-Fetch-Site": "cross-site"},
        {"Sec-Fetch-Site": "same-site"},
    ):
        assert client.post(BOOT, json=DATA, headers=headers).status_code == 403
        assert client.post(LOGIN, json=DATA, headers=headers).status_code == 403
    assert client.post(BOOT, json=DATA, headers={"Origin": "http://localhost:3000"}).status_code == 201
    assert client.get(ME).status_code == 200
    assert client.post("/api/auth/logout", headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.post("/api/auth/sessions/revoke-others", headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.get(ME).status_code == 200
    assert client.post("/api/auth/logout", headers={"Origin": "http://testserver"}).status_code == 200
    assert client.get(ME).status_code == 401


def test_origin_guard_rejects_repeated_origin_headers(client, enable_setup):
    assert client.post(BOOT, json=DATA, headers=[
        ("Origin", "http://localhost:3000"), ("Origin", "http://localhost:3000")
    ]).status_code == 403


def test_cookie_flags_expiry_and_revocation(client, db_session, enable_setup):
    res = client.post(BOOT, json=DATA)
    assert res.headers["cache-control"] == "no-store"
    cookie = res.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie and "path=/" in cookie
    assert "secure" not in cookie
    db_session.scalar(select(Session)).expiresAt = datetime.now(timezone.utc) - timedelta(seconds=1)
    db_session.commit()
    assert client.get(ME).status_code == 401
    assert client.post(LOGIN, json=DATA).status_code == 200
    assert client.get(ME).headers["cache-control"] == "no-store"
    user = db_session.scalar(select(User))
    user.status = UserStatus.DISABLED
    db_session.commit()
    assert client.get(ME).status_code == 401
    assert client.post(LOGIN, json=DATA).status_code == 401


def test_production_cookie_flags_for_creation_and_deletion(db_session, client, enable_setup, monkeypatch):
    monkeypatch.setattr(settings, "environment", "production")
    res = client.post(BOOT, json=DATA)
    assert "secure" in res.headers["set-cookie"].lower()
    with TestClient(app, base_url="https://testserver") as secure:
        login = secure.post(LOGIN, json=DATA)
        assert "secure" in login.headers["set-cookie"].lower()
        assert secure.get(ME).status_code == 200
        logout = secure.post("/api/auth/logout")
        assert "secure" in logout.headers["set-cookie"].lower()
        assert "httponly" in logout.headers["set-cookie"].lower()
        assert secure.get(ME).status_code == 401


def test_unknown_user_performs_dummy_verification(client, monkeypatch):
    hashes = []
    def verify(password, password_hash):
        hashes.append(password_hash)
        return True
    monkeypatch.setattr(auth, "verify_password", verify)
    assert client.post(LOGIN, json=DATA).status_code == 401
    assert hashes == [auth.DUMMY_PASSWORD_HASH]


@pytest.mark.parametrize("changes", [
    {"environment": "prod"},
    {"session_ttl_hours": 0},
    {"session_cookie_name": "invalid name"},
    {"cors_origins": ["*"]},
    {"cors_origins": ["https://example.org/path"]},
    {"environment": "production", "cors_origins": ["http://localhost:3000"]},
])
def test_invalid_security_settings_rejected(changes):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **changes)
