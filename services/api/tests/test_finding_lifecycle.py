from app.core.config import settings


def test_finding_lifecycle_audit_trail_and_summary(client) -> None:
    settings.initial_owner_setup_key = "z" * 32

    boot = client.post(
        "/api/bootstrap/initial-owner",
        json={
            "setupKey": "z" * 32,
            "email": "ciso@acme.io",
            "password": "StrongPassword123!",
            "organizationName": "Acme Governance",
        },
    )
    assert boot.status_code == 201
    org_id = boot.json()["organization"]["id"]

    account = client.post(
        "/api/cloud-accounts",
        headers={"X-Organization-Id": org_id},
        json={
            "name": "Azure Governance Prod",
            "provider": "AZURE",
            "accountId": "sub-gov-500",
            "environment": "production",
        },
    )
    account_id = account.json()["account"]["id"]

    scan_res = client.post(
        "/api/security/scan/evaluate",
        headers={"X-Organization-Id": org_id},
        json={
            "cloudAccountId": account_id,
            "resources": [
                {
                    "providerResourceId": "/subscriptions/sub-gov-500/disks/unencrypted-os",
                    "name": "unencrypted-os",
                    "resourceType": "Microsoft.Compute/disks",
                    "region": "eastus",
                    "metadata": {"encryptionEnabled": False},
                }
            ],
        },
    )
    finding_id = scan_res.json()["findings"][0]["id"]

    # 1. Acknowledge finding
    ack_res = client.patch(
        f"/api/security/findings/{finding_id}/acknowledge",
        headers={"X-Organization-Id": org_id},
        json={"note": "Ticket SEC-402 assigned to infrastructure team."},
    )
    assert ack_res.status_code == 200
    assert ack_res.json()["finding"]["status"] == "ACKNOWLEDGED"

    # 2. Duplicate acknowledge fails with 409
    dup_ack = client.patch(
        f"/api/security/findings/{finding_id}/acknowledge",
        headers={"X-Organization-Id": org_id},
        json={},
    )
    assert dup_ack.status_code == 409

    # 3. Resolve finding
    res_out = client.patch(
        f"/api/security/findings/{finding_id}/resolve",
        headers={"X-Organization-Id": org_id},
        json={"note": "Enabled platform-managed SSE disk encryption."},
    )
    assert res_out.status_code == 200
    assert res_out.json()["finding"]["status"] == "RESOLVED"

    # 4. Audit trail records both transitions in chronological order
    events_res = client.get(
        f"/api/security/findings/{finding_id}/events",
        headers={"X-Organization-Id": org_id},
    )
    assert events_res.status_code == 200
    events = events_res.json()["events"]
    assert len(events) == 2
    assert events[0]["previousStatus"] == "OPEN"
    assert events[0]["newStatus"] == "ACKNOWLEDGED"
    assert events[1]["previousStatus"] == "ACKNOWLEDGED"
    assert events[1]["newStatus"] == "RESOLVED"

    # 5. Summary reflects 1 RESOLVED and 0 open HIGH findings
    summary_res = client.get(
        "/api/security/summary",
        headers={"X-Organization-Id": org_id},
    )
    assert summary_res.status_code == 200
    summary = summary_res.json()
    assert summary["totalFindings"] == 1
    assert summary["byStatus"]["RESOLVED"] == 1
    assert summary["openBySeverity"]["HIGH"] == 0