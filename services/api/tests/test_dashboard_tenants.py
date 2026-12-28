"""A valid membership in one workspace must never authorize another workspace's records."""
from app.models import Organization, OrganizationMembership, OrganizationRole


def test_dashboard_isolation_across_two_active_workspaces(client, workspace, db_session):
    first = client.headers["X-Organization-Id"]
    user_id = client.get("/api/auth/me").json()["user"]["id"]
    db_session.add(Organization(id="west", name="West", slug="west"))
    db_session.flush()
    db_session.add(OrganizationMembership(
        id="west-admin", organizationId="west", userId=user_id, role=OrganizationRole.ADMIN,
    ))
    db_session.commit()

    # Both headers are valid. The selected workspace must determine which rows are visible.
    assert client.post(f"/api/resources/discover/{workspace}").status_code == 200
    data = client.post(f"/api/security/scan/inventory/{workspace}").json()
    finding = "/api/security/findings/" + data["findings"][0]["id"]
    identity = {"principalId": "shared", "displayName": "Demo", "mfaEnabled": False}
    scan = {"cloudAccountId": workspace, "identities": [identity]}
    risk = client.post("/api/iam/risk/scan", json=scan).json()["risks"][0]
    request = {
        "cloudIdentityId": risk["cloudIdentityId"], "ruleId": risk["ruleId"],
        "proposedAction": "Enable MFA",
    }
    review = client.post("/api/iam/remediations", json=request).json()["remediation"]
    path = "/api/iam/remediations/" + review["id"]
    snapshot = "/api/iam/snapshot/" + workspace

    client.headers["X-Organization-Id"] = "west"
    assert client.get("/api/cloud-accounts").json()["count"] == 0
    other = client.post("/api/cloud-accounts", json={
        "name": "West demo", "accountId": "demo", "provider": "AZURE",
    }).json()["account"]["id"]
    own = client.post("/api/iam/risk/scan", json={**scan, "cloudAccountId": other})
    assert own.status_code == 200
    assert own.json()["risks"][0]["cloudIdentityId"] != risk["cloudIdentityId"]
    assert client.get("/api/security/findings").json()["count"] == 0
    assert client.get("/api/security/summary").json()["totalFindings"] == 0
    assert client.get(finding + "/events").status_code == 404
    assert client.patch(finding + "/acknowledge", json={}).status_code == 404
    assert client.patch(finding + "/resolve", json={}).status_code == 404
    assert client.post(f"/api/security/scan/inventory/{workspace}").status_code == 404
    assert client.get(snapshot).status_code == 404
    assert client.post("/api/iam/risk/scan", json=scan).status_code == 404
    assert client.post("/api/iam/remediations", json=request).status_code == 404
    assert client.patch(path + "/review", json={"decision": "APPROVED"}).status_code == 404
    assert client.post(path + "/verify").status_code == 404

    client.headers["X-Organization-Id"] = first
    assert client.get(finding + "/events").json()["events"] == []
    assert client.get("/api/security/summary").json()["byStatus"]["OPEN"] == 4
    assert client.get(snapshot).json()["remediations"] == [review]


def test_viewer_can_inspect_but_cannot_run_or_approve(client, workspace, db_session):
    assert client.post(f"/api/resources/discover/{workspace}").status_code == 200
    results = client.post(f"/api/security/scan/inventory/{workspace}").json()
    finding = "/api/security/findings/" + results["findings"][0]["id"]
    scan = {"cloudAccountId": workspace, "identities": [
        {"principalId": "operator", "displayName": "Operator", "mfaEnabled": False}
    ]}
    risk = client.post("/api/iam/risk/scan", json=scan).json()["risks"][0]
    request = client.post("/api/iam/remediations", json={
        "cloudIdentityId": risk["cloudIdentityId"], "ruleId": risk["ruleId"],
        "proposedAction": "Enable MFA",
    }).json()["remediation"]
    db_session.query(OrganizationMembership).one().role = OrganizationRole.VIEWER
    db_session.commit()
    assert client.get(finding + "/events").status_code == 200
    assert client.get(f"/api/iam/snapshot/{workspace}").status_code == 200
    assert client.post(f"/api/security/scan/inventory/{workspace}").status_code == 403
    assert client.post("/api/iam/risk/scan", json=scan).status_code == 403
    assert client.patch(finding + "/resolve", json={}).status_code == 403
    path = "/api/iam/remediations/" + request["id"]
    assert client.patch(path + "/review", json={"decision": "APPROVED"}).status_code == 403
    assert client.post(path + "/verify").status_code == 403
