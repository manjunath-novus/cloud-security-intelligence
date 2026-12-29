from app.models import Organization, OrganizationMembership


def test_dashboard_counts_and_priorities_follow_workspace_and_lifecycle(client, workspace, db_session):
    def summary():
        result = client.get("/api/security/summary")
        assert result.status_code == 200
        return result.json()

    assert summary()["priorities"] == []
    for account in (workspace, client.post("/api/cloud-accounts", json={
        "provider": "AZURE", "accountId": "second", "name": "Second"
    }).json()["account"]["id"]):
        assert client.post(f"/api/resources/discover/{account}").is_success
        assert client.post(f"/api/security/scan/inventory/{account}").is_success
    risk = client.post("/api/iam/risk/scan", json={
        "cloudAccountId": workspace,
        "identities": [{"principalId": "operator", "displayName": "Operator", "mfaEnabled": False}],
    }).json()["risks"][0]
    assert client.post("/api/iam/remediations", json={
        "cloudIdentityId": risk["cloudIdentityId"], "ruleId": risk["ruleId"],
        "proposedAction": "Enable MFA",
    }).is_success
    result = summary()
    assert result["resourceCount"] == 8
    assert result["pendingApprovals"] == 1
    assert [p["severity"] for p in result["priorities"]] == ["CRITICAL"] * 4 + ["HIGH"]
    first, second = [p["id"] for p in result["priorities"][:2]]
    assert client.patch(f"/api/security/findings/{first}/resolve", json={}).is_success
    assert client.patch(f"/api/security/findings/{second}/acknowledge", json={}).is_success
    assert client.patch(f"/api/cloud-accounts/{workspace}/deactivate").is_success
    result = summary()
    assert result["accounts"] == {"total": 2, "active": 1}
    assert result["byStatus"] == {"OPEN": 6, "ACKNOWLEDGED": 1, "RESOLVED": 1}
    assert result["openBySeverity"]["CRITICAL"] == 3
    assert first not in {p["id"] for p in result["priorities"]}
    assert result["priorities"][0]["id"] == second

    user = client.get("/api/auth/me").json()["user"]
    db_session.add(Organization(id="empty", name="Empty", slug="empty"))
    db_session.flush()
    db_session.add(OrganizationMembership(id="read", userId=user["id"], organizationId="empty", role="VIEWER"))
    db_session.commit()
    client.headers["X-Organization-Id"] = "empty"
    empty = summary()
    assert empty["totalFindings"] == empty["pendingApprovals"] == empty["resourceCount"] == 0
    assert empty["accounts"]["total"] == 0
    assert empty["priorities"] == []
