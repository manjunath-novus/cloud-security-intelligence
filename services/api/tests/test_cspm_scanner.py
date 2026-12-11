from app.core.config import settings


def test_azure_cspm_posture_evaluation_and_findings(client) -> None:
    settings.initial_owner_setup_key = "k" * 32

    boot = client.post(
        "/api/bootstrap/initial-owner",
        json={
            "setupKey": "k" * 32,
            "email": "secops@acme.io",
            "password": "StrongPassword123!",
            "organizationName": "Acme SecOps",
        },
    )
    assert boot.status_code == 201
    org_id = boot.json()["organization"]["id"]

    account = client.post(
        "/api/cloud-accounts",
        headers={"X-Organization-Id": org_id},
        json={
            "name": "Azure Production",
            "provider": "AZURE",
            "accountId": "sub-prod-999",
            "environment": "production",
        },
    )
    assert account.status_code == 201
    account_id = account.json()["account"]["id"]

    scan_res = client.post(
        "/api/security/scan/evaluate",
        headers={"X-Organization-Id": org_id},
        json={
            "cloudAccountId": account_id,
            "resources": [
                {
                    "providerResourceId": "/subscriptions/sub-prod-999/storageAccounts/publicdata",
                    "name": "publicdata",
                    "resourceType": "Microsoft.Storage/storageAccounts",
                    "region": "eastus",
                    "metadata": {"allowBlobPublicAccess": True},
                },
                {
                    "providerResourceId": "/subscriptions/sub-prod-999/networkSecurityGroups/prod-nsg",
                    "name": "prod-nsg",
                    "resourceType": "Microsoft.Network/networkSecurityGroups",
                    "region": "eastus",
                    "metadata": {
                        "openInboundPorts": [22, 443],
                        "sourceAddressPrefix": "0.0.0.0/0",
                    },
                },
            ],
        },
    )
    assert scan_res.status_code == 200
    payload = scan_res.json()
    assert payload["findingsDetected"] == 2
    assert payload["riskScore"] == 50
    assert payload["riskLevel"] == "HIGH"

    findings_res = client.get(
        "/api/security/findings",
        headers={"X-Organization-Id": org_id},
    )
    assert findings_res.status_code == 200
    assert findings_res.json()["count"] == 2