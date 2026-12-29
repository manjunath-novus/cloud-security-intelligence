from datetime import datetime, timedelta, timezone

from app.core.config import settings
from app.models import Session, User

URL = "/api/auth/sessions"


def test_session_controls_require_login(client):
    assert client.get(URL).status_code == 401
    assert client.delete(URL + "/anything").status_code == 401
    assert client.post(URL + "/revoke-others").status_code == 401


def test_only_own_other_logins_can_be_revoked(client, workspace, db_session):
    cookie = settings.session_cookie_name
    old = client.cookies.get(cookie)
    me = client.get("/api/auth/me").json()["user"]
    first = client.get(URL).json()["sessions"][0]
    assert first["current"] is True
    credentials = {"email": me["email"], "password": "ExamplePassword123!"}
    for _ in range(2):
        assert client.post("/api/auth/login", json=credentials).is_success

    now = datetime.now(timezone.utc)
    db_session.add(User(id="other", email="other@example.org", passwordHash="unused"))
    db_session.flush()
    for key, owner, expiry in [("foreign", "other", 1), ("expired", me["id"], -1)]:
        db_session.add(Session(id=key, userId=owner, tokenHash=key, expiresAt=now + timedelta(days=expiry)))
    db_session.commit()
    response = client.get(URL)
    assert response.headers["cache-control"] == "no-store"
    sessions = response.json()["sessions"]
    assert len(sessions) == 3
    assert all(set(s) == {"id", "current", "createdAt", "expiresAt", "userAgent"} for s in sessions)
    current, = [s for s in sessions if s["current"]]
    for key in ("foreign", "expired", current["id"]):
        assert client.delete(URL + "/" + key).status_code == 404
    assert client.delete(URL + "/" + first["id"]).json() == {"revoked": 1}
    assert client.delete(URL + "/" + first["id"]).status_code == 404
    assert client.post(URL + "/revoke-others").json() == {"revoked": 1}
    assert client.post(URL + "/revoke-others").json() == {"revoked": 0}
    assert client.get(URL).json()["sessions"] == [current]
    assert db_session.get(Session, "foreign").revokedAt is None
    client.cookies.clear()
    client.cookies.set(cookie, old)
    assert client.get("/api/auth/me").status_code == 401
