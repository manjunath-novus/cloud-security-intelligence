def test_filtered_totals_do_not_depend_on_visible_page(client, workspace):
    assert client.post(f"/api/resources/discover/{workspace}").status_code == 200
    assert client.post(f"/api/security/scan/inventory/{workspace}").status_code == 200
    url = "/api/security/findings"

    def page(**filters):
        response = client.get(url, params={"limit": 1, **filters})
        assert response.status_code == 200
        return response.json()

    first = page()
    summary = first["summary"]
    assert len(first["findings"]) == 1
    assert page(page=4)["summary"] == summary
    assert len(summary["resourceTypes"]) == 4
    assert summary["bySource"] == {"SIMULATED": 4, "LIVE": 0, "SUBMITTED": 0, "AZURE_ARM": 0, "OTHER": 0}
    assert summary["bySeverity"]["CRITICAL"] == 2
    assert summary["byStatus"]["OPEN"] == 4
    finding = page(severity="CRITICAL")["findings"][0]
    assert client.patch(f'{url}/{finding["id"]}/resolve', json={}).status_code == 200
    filtered = page(severity="CRITICAL", provider="azure", cloudAccountId=workspace)
    assert filtered["count"] == 2
    assert filtered["summary"]["byStatus"] == {"OPEN": 1, "ACKNOWLEDGED": 0, "RESOLVED": 1}
    assert page(status="RESOLVED", search=finding["ruleId"])["count"] == 1
    empty = page(provider="AWS")["summary"]
    assert empty["resourceTypes"] == []
    assert not any(empty["bySeverity"].values())
    assert not any(empty["byStatus"].values())
    assert not any(empty["bySource"].values())
