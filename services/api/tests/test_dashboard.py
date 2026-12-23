import pytest

from app.core.config import settings


@pytest.fixture
def workspace(client, monkeypatch):
    monkeypatch.setattr(settings, "initial_owner_setup_key", "z" * 32)
    boot = client.post("/api/bootstrap/initial-owner", json={
        "setupKey": "z" * 32, "organizationName": "Demo workspace",
        "email": "test@example.org", "password": "ExamplePassword123!",
    })
    assert boot.status_code == 201
    org = client.get("/api/auth/me").json()["organizations"][0]
    client.headers["X-Organization-Id"] = org["id"]
    response = client.post("/api/cloud-accounts", json={
        "name": "Azure Demo", "accountId": "demo", "provider": "AZURE", "region": None,
    })
    assert response.status_code == 201
    account = response.json()["account"]
    assert account["createdAt"]
    return account["id"]


def test_inventory_to_audit_trail(workspace, client):
    scan = f"/api/security/scan/inventory/{workspace}"
    assert client.post(scan).status_code == 409
    assert client.post(f"/api/resources/discover/{workspace}").json()["discoveredCount"] == 4
    result = client.post(scan).json()
    assert result["findingsDetected"] == 4
    assert result["riskScore"] == 73
    assert client.post(scan).json()["findingsDetected"] == 4
    url = "/api/security/findings"
    assert client.get(url).json()["count"] == 4
    assert client.get(url, params={"severity": "LOW"}).json()["count"] == 0
    assert client.get(url, params={"cloudAccountId": "other"}).json()["count"] == 0
    data = client.get(url, params={"severity": "CRITICAL", "limit": 1}).json()
    assert data["pagination"] == {"page": 1, "limit": 1, "total": 2, "totalPages": 2}
    finding, = data["findings"]
    assert finding["cloudResource"]["cloudAccount"]["id"] == workspace
    assert finding["evidence"] and finding["lastDetectedAt"]
    detail = url + "/" + finding["id"]
    assert client.patch(detail + "/acknowledge", json={}).status_code == 200
    assert client.patch(detail + "/resolve", json={"note": "Reviewed"}).status_code == 200
    events = client.get(detail + "/events").json()["events"]
    assert [event["newStatus"] for event in events] == ["ACKNOWLEDGED", "RESOLVED"]
    assert events[-1]["note"] == "Reviewed"
    assert events[-1]["createdAt"] and events[-1]["actorType"] == "USER"
    assert client.get(url, params={"status": "RESOLVED"}).json()["count"] == 1
    assert client.post(scan).status_code == 200
    assert client.get(url, params={"status": "OPEN"}).json()["count"] == 4
    assert client.get(detail + "/events").json()["events"][-1]["eventType"] == "REOPENED"
    client.headers["X-Organization-Id"] = "unrelated"
    assert client.post(scan).status_code == 403
    assert client.get(url).status_code == 403


def test_iam_rescan_updates_identity_without_duplicate_grants(workspace, client):
    url = "/api/iam/snapshot/" + workspace
    assert client.get(url).json()["identities"] == []
    principal = {
        "principalId": "example", "displayName": "Demo", "mfaEnabled": False,
        "assignments": [{"roleName": "Reader", "scope": "/"}],
    }
    body = {"cloudAccountId": workspace, "identities": [principal]}
    for _ in range(2):
        assert client.post("/api/iam/risk/scan", json=body).status_code == 200
    snapshot = client.get(url).json()
    record, = snapshot["identities"]
    assert len(record["assignments"]) == 1
    assert snapshot["iamRiskScore"] == 20
    response = client.post("/api/iam/remediations", json={
        "cloudIdentityId": record["id"], "ruleId": "IAM-MFA-001", "proposedAction": "Enable MFA",
    })
    assert response.status_code == 201
    assert client.get(url).json()["remediations"][0]["id"] == response.json()["remediation"]["id"]
    principal.update(mfaEnabled=True)
    del principal["assignments"]
    assert client.post("/api/iam/risk/scan", json=body).status_code == 200
    snapshot = client.get(url).json()
    assert snapshot["risks"] == []
    assert len(snapshot["identities"][0]["assignments"]) == 1
    principal["assignments"] = []
    assert client.post("/api/iam/risk/scan", json=body).status_code == 200
    assert client.get(url).json()["identities"][0]["assignments"] == []
    client.headers["X-Organization-Id"] = "unrelated"
    assert client.get(url).status_code == 403


def test_unknown_mfa_is_not_a_confirmed_failure(workspace, client):
    url = "/api/iam/snapshot/" + workspace
    body = {"cloudAccountId": workspace, "identities": [
        {"principalId": "legacy", "displayName": "Legacy user", "mfaEnabled": None}
    ]}
    assert client.post("/api/iam/risk/scan", json=body).status_code == 200
    snapshot = client.get(url).json()
    assert snapshot["identities"][0]["mfaEnabled"] is None
    assert snapshot["risks"] == []
