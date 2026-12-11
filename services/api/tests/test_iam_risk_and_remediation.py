from datetime import datetime, timedelta, timezone
from app.core.config import settings


def test_iam_risk_scan_and_remediation_approval_lifecycle(client) -> None:
    settings.initial_owner_setup_key = "m" * 32

    boot = client.post(
        "/api/bootstrap/initial-owner",
        json={
            "setupKey": "m" * 32,
            "email": "iam-admin@acme.io",
            "password": "StrongPassword123!",
            "organizationName": "Acme IAM Ops",
        },
    )
    assert boot.status_code == 201
    org_id = boot.json()["organization"]["id"]

    account = client.post(
        "/api/cloud-accounts",
        headers={"X-Organization-Id": org_id},
        json={
            "name": "Azure Core IAM",
            "provider": "AZURE",
            "accountId": "sub-iam-101",
            "environment": "production",
        },
    )
    account_id = account.json()["account"]["id"]

    stale_date = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
    scan_res = client.post(
        "/api/iam/risk/scan",
        headers={"X-Organization-Id": org_id},
        json={
            "cloudAccountId": account_id,
            "identities": [
                {
                    "principalId": "sp-deploy-bot",
                    "displayName": "legacy-deploy-bot",
                    "principalType": "SERVICE_PRINCIPAL",
                    "isEnabled": True,
                    "mfaEnabled": True,
                    "lastSignInAt": stale_date,
                    "assignments": [
                        {
                            "roleName": "Owner",
                            "scope": "/subscriptions/sub-iam-101",
                            "permissions": ["*"],
                        }
                    ],
                }
            ],
        },
    )
    assert scan_res.status_code == 200
    data = scan_res.json()
    assert data["risksDetected"] == 3
    assert data["iamRiskScore"] == 62
    identity_id = data["risks"][0]["cloudIdentityId"]

    # Create remediation request
    rem_res = client.post(
        "/api/iam/remediations",
        headers={"X-Organization-Id": org_id},
        json={
            "cloudIdentityId": identity_id,
            "ruleId": "IAM-PRIV-001",
            "proposedAction": "Downgrade legacy-deploy-bot from Owner to Reader on resource group scope.",
        },
    )
    assert rem_res.status_code == 201
    rem_id = rem_res.json()["remediation"]["id"]
    assert rem_res.json()["remediation"]["status"] == "PENDING_APPROVAL"

    # Cannot verify before approval
    early_verify = client.post(
        f"/api/iam/remediations/{rem_id}/verify",
        headers={"X-Organization-Id": org_id},
    )
    assert early_verify.status_code == 409

    # Approve remediation
    approve_res = client.patch(
        f"/api/iam/remediations/{rem_id}/review",
        headers={"X-Organization-Id": org_id},
        json={"decision": "APPROVED", "reviewNotes": "Reviewed least-privilege scope reduction."},
    )
    assert approve_res.status_code == 200
    assert approve_res.json()["remediation"]["status"] == "APPROVED"

    # Verify remediation
    verify_res = client.post(
        f"/api/iam/remediations/{rem_id}/verify",
        headers={"X-Organization-Id": org_id},
    )
    assert verify_res.status_code == 200
    assert verify_res.json()["remediation"]["status"] == "VERIFIED"