from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.cspm import DISK
from app.models import CloudResource, SecurityFinding


def test_submissions_never_clear_and_failed_batches_roll_back(client, workspace, db_session):
    def submit(meta, extra=None):
        item = {"providerResourceId": "volume", "name": "vol", "resourceType": DISK, "metadata": meta}
        return client.post("/api/security/scan/evaluate", json={
            "cloudAccountId": workspace, "resources": [item] + (extra or [])})

    assert submit({"encryptionEnabled": False}).status_code == 200
    for evidence in ({}, {"encryptionEnabled": True, "authoritative": True}):
        assert submit(evidence).status_code == 200
        assert client.post(f"/api/security/scan/inventory/{workspace}").status_code == 200
        finding = client.get("/api/security/findings").json()["findings"][0]
        assert finding["status"] == "OPEN"
        assert finding["evidence"] == {"encryptionEnabled": False}

    demo = client.post(f"/api/resources/discover/{workspace}").json()["items"][0]
    conflict = {**demo, "name": "modified"}
    assert submit({}, [conflict]).status_code == 409
    row = db_session.scalar(select(CloudResource).where(CloudResource.providerResourceId == "volume"))
    assert row.lastEvaluation["results"][0]["outcome"] == "PASS"
    assert row.lastEvaluation["source"] == "SUBMITTED"
    assert "authoritative" not in str(row.lastEvaluation)
    assert row.observedAt is not None


def test_fresh_simulated_pass_resolves_once_and_failure_reopens(client, workspace, db_session):
    discover = f"/api/resources/discover/{workspace}"
    scan = f"/api/security/scan/inventory/{workspace}"
    assert client.post(discover).status_code == 200
    assert client.post(scan).status_code == 200
    disk = db_session.scalar(select(CloudResource).where(CloudResource.resourceType == DISK))
    finding = db_session.scalar(select(SecurityFinding).where(SecurityFinding.cloudResourceId == disk.id))
    path = f"/api/security/findings/{finding.id}"
    assert client.patch(path + "/acknowledge", json={}).status_code == 200

    for age, data, status in [
        (60, {"encryptionEnabled": True}, "ACKNOWLEDGED"),
        (0, {}, "ACKNOWLEDGED"),
        (0, {"encryptionEnabled": True}, "RESOLVED"),
    ]:
        disk.observedAt = datetime.now(timezone.utc) - timedelta(minutes=age)
        disk.metadata_ = data
        db_session.commit()
        assert client.post(scan).status_code == 200
        db_session.refresh(finding)
        assert finding.status.value == status
    assert client.post(scan).status_code == 200
    assert client.post(discover).status_code == 200
    assert client.post(scan).status_code == 200
    events = client.get(path + "/events").json()["events"]
    assert [event["newStatus"] for event in events] == ["ACKNOWLEDGED", "RESOLVED", "OPEN"]


def test_replay_keeps_original_observation_and_missing_rows_stay_open(client, workspace):
    demo = client.post(f"/api/resources/discover/{workspace}").json()["items"]
    when = {r["id"]: r["observedAt"] for r in demo}
    assert all(when.values())
    for _ in range(2):
        assert client.post(f"/api/security/scan/inventory/{workspace}").status_code == 200
    rows = client.get("/api/resources").json()["items"]
    for row in rows:
        assert row["lastEvaluation"]["observedAt"] == when[row["id"]]
        assert row["lastEvaluation"]["results"]
    assert client.post("/api/security/scan/evaluate", json={
        "cloudAccountId": workspace, "resources": [demo[0]]}).status_code == 200
    findings = client.get("/api/security/findings").json()["findings"]
    assert len(findings) == 4 and all(r["status"] == "OPEN" for r in findings)
