import pytest


@pytest.mark.parametrize("provider", ["AWS", "GCP", "AZURE"])
def test_both_scan_routes_enforce_account_eligibility(client, workspace, provider):
    if provider == "AZURE":
        account = workspace
        assert client.patch(f"/api/cloud-accounts/{account}/deactivate").status_code == 200
    else:
        account = client.post("/api/cloud-accounts", json={
            "provider": provider, "accountId": "test", "name": "Other cloud",
        }).json()["account"]["id"]
    resource = {
        "providerResourceId": "d1", "name": "disk", "resourceType": "Microsoft.Compute/disks",
        "metadata": {"encryptionEnabled": False},
    }
    direct = client.post("/api/security/scan/evaluate", json={
        "cloudAccountId": account, "resources": [resource],
    })
    assert direct.status_code == 409
    inventory = client.post(f"/api/security/scan/inventory/{account}")
    assert inventory.status_code == 409
    assert inventory.json() == direct.json()
    assert client.get("/api/resources").json()["items"] == []
    assert client.get("/api/security/findings").json()["count"] == 0
