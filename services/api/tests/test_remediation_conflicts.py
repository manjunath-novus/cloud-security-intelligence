import pytest


@pytest.fixture
def proposal(workspace, client):
    response = client.post("/api/iam/risk/scan", json={
        "cloudAccountId": workspace,
        "identities": [{"principalId": "user", "displayName": "User", "mfaEnabled": False}],
    })
    risk = response.json()["risks"][0]
    return {
        "cloudIdentityId": risk["cloudIdentityId"],
        "ruleId": risk["ruleId"],
        "proposedAction": "Enable MFA",
    }


URL = "/api/iam/remediations"


def test_block_duplicate_work_until_closed(client, proposal):
    assert client.post(URL, json={**proposal, "proposedAction": "      "}).status_code == 422
    request = client.post(URL, json=proposal).json()["remediation"]
    path = URL + "/" + request["id"]
    assert client.post(URL, json={**proposal, "ruleId": " IAM-MFA-001 "}).status_code == 409
    assert client.patch(path + "/review", json={"decision": "APPROVED"}).status_code == 200
    assert client.post(URL, json=proposal).status_code == 409
    assert client.post(path + "/verify").status_code == 200
    replacement = client.post(URL, json=proposal).json()["remediation"]
    path = URL + "/" + replacement["id"]
    assert client.patch(path + "/review", json={"decision": "REJECTED"}).status_code == 200
    assert client.post(URL, json=proposal).status_code == 201


def test_concurrent_requests_and_review_have_one_winner(race_requests, client, proposal, workspace):
    def create():
        return client.post(URL, json=proposal)

    requests = race_requests(create, create)
    assert sorted(r.status_code for r in requests) == [201, 409]
    snapshot = "/api/iam/snapshot/" + workspace
    request, = client.get(snapshot).json()["remediations"]
    path = URL + "/" + request["id"] + "/review"
    decisions = race_requests(
        lambda: client.patch(path, json={"decision": "APPROVED"}),
        lambda: client.patch(path, json={"decision": "REJECTED"}),
    )
    assert sorted(r.status_code for r in decisions) == [200, 409]
    winner = next(r.json()["remediation"]["status"] for r in decisions if r.status_code == 200)
    assert client.get(snapshot).json()["remediations"][0]["status"] == winner
