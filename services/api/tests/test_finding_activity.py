from datetime import datetime, timezone

from sqlalchemy import update

from app.models import Organization, OrganizationMembership, SecurityFindingEvent

URL = "/api/security/activity"


def test_activity_paging_filters_and_workspace_cursor(client, workspace, db_session):
    assert client.get(URL).json() == {"events": [], "nextCursor": None}
    assert client.post(f"/api/resources/discover/{workspace}").is_success
    scan = f"/api/security/scan/inventory/{workspace}"
    finding = client.post(scan).json()["findings"][0]
    path = "/api/security/findings/" + finding["id"]
    for action in ("acknowledge", "resolve"):
        assert client.patch(path + "/" + action, json={"note": "Review complete"}).is_success
    assert client.post(scan).is_success
    reopened = client.get(URL, params={"eventType": "REOPENED", "search": finding["ruleId"].lower()})
    event, = reopened.json()["events"]
    assert event["actorType"] == "SYSTEM"
    assert event["findingId"] == finding["id"]
    assert not client.get(URL, params={"search": "%"}).json()["events"]
    assert client.get(URL, params={"limit": 101}).status_code == 422

    db_session.execute(update(SecurityFindingEvent).values(createdAt=datetime.now(timezone.utc)))
    db_session.commit()
    page = client.get(URL, params={"limit": 2}).json()
    cursor = page["nextCursor"]
    assert cursor == page["events"][-1]["id"]
    more = client.get(URL, params={"before": cursor, "limit": 2}).json()
    ids = [e["id"] for e in page["events"] + more["events"]]
    assert len(set(ids)) == 3 and ids == sorted(ids, reverse=True)
    assert more["nextCursor"] is None

    user = client.get("/api/auth/me").json()["user"]
    db_session.add(Organization(id="other", name="Other", slug="other"))
    db_session.flush()
    db_session.add(OrganizationMembership(id="m", userId=user["id"], organizationId="other", role="VIEWER"))
    db_session.commit()
    client.headers["X-Organization-Id"] = "other"
    assert client.get(URL).json()["events"] == []
    assert client.get(URL, params={"before": cursor}).status_code == 400
    client.headers["X-Organization-Id"] = "missing"
    assert client.get(URL).status_code == 403
