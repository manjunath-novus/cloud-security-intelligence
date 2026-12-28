def test_duplicate_resource_ids_reject_the_whole_batch(client, workspace):
    item = {
        "providerResourceId": "same", "name": "first", "resourceType": "Microsoft.Compute/disks",
        "metadata": {"encryptionEnabled": False},
    }
    result = client.post("/api/security/scan/evaluate", json={
        "cloudAccountId": workspace, "resources": [item, {**item, "name": "conflict"}],
    })
    assert result.status_code == 422
    assert client.get("/api/resources").json()["items"] == []
    assert client.get("/api/security/findings").json()["count"] == 0


def test_parallel_scans_and_transitions_preserve_audit_history(race_requests, client, workspace):
    def discover():
        return client.post(f"/api/resources/discover/{workspace}")

    def scan():
        return client.post(f"/api/security/scan/inventory/{workspace}")

    first, second = race_requests(discover, discover)
    assert first.status_code == second.status_code == 200
    assert {x["id"] for x in first.json()["items"]} == {x["id"] for x in second.json()["items"]}
    assert client.get("/api/resources").json()["pagination"]["total"] == 4
    first, second = race_requests(scan, scan)
    assert first.status_code == second.status_code == 200
    assert {x["id"] for x in first.json()["findings"]} == {x["id"] for x in second.json()["findings"]}
    assert client.get("/api/security/findings").json()["count"] == 4
    url = "/api/security/findings/" + first.json()["findings"][0]["id"]

    def acknowledge():
        return client.patch(url + "/acknowledge", json={})

    def resolve():
        return client.patch(url + "/resolve", json={})

    for transition in (acknowledge, resolve):
        assert sorted(r.status_code for r in race_requests(transition, transition)) == [200, 409]
    assert all(r.status_code == 200 for r in race_requests(scan, scan))
    events = client.get(url + "/events").json()["events"]
    assert [(e["previousStatus"], e["newStatus"]) for e in events] == [
        ("OPEN", "ACKNOWLEDGED"), ("ACKNOWLEDGED", "RESOLVED"), ("RESOLVED", "OPEN")
    ]
