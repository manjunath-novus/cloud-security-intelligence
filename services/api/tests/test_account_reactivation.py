from app.models import Organization, OrganizationMembership


def test_reactivation_restores_access_and_preserves_history(client, workspace):
    root = f"/api/cloud-accounts/{workspace}"
    discover = f"/api/resources/discover/{workspace}"
    scan = f"/api/security/scan/inventory/{workspace}"
    resources = client.post(discover).json()["items"]
    findings = client.post(scan).json()["findings"]
    detail = "/api/security/findings/" + findings[0]["id"]
    assert client.patch(detail + "/acknowledge", json={"note": "Keep me"}).is_success
    assert client.patch(root + "/deactivate").is_success
    assert client.post(discover).status_code == client.post(scan).status_code == 409
    assert client.patch(root + "/reactivate").json()["account"]["isActive"]
    assert client.patch(root + "/reactivate").status_code == 409
    assert {r["id"] for r in client.post(discover).json()["items"]} == {r["id"] for r in resources}
    assert {f["id"] for f in client.post(scan).json()["findings"]} == {f["id"] for f in findings}
    assert client.get(detail + "/events").json()["events"][0]["note"] == "Keep me"


def test_reactivation_enforces_role_and_workspace(client, workspace, db_session):
    root = f"/api/cloud-accounts/{workspace}"
    assert client.patch(root + "/deactivate").is_success
    member = db_session.query(OrganizationMembership).one()
    member.role = "VIEWER"
    db_session.add(Organization(id="another", name="Other", slug="another"))
    db_session.flush()
    db_session.add(OrganizationMembership(
        id="a", userId=member.userId, organizationId="another", role="ADMIN",
    ))
    db_session.commit()
    assert client.patch(root + "/reactivate").status_code == 403
    assert client.patch(root + "/reactivate", headers={"X-Organization-Id": "another"}).status_code == 404
    assert not client.get("/api/cloud-accounts").json()["accounts"][0]["isActive"]


def test_concurrent_reactivation_changes_state_once(race_requests, client, workspace):
    root = f"/api/cloud-accounts/{workspace}"
    assert client.patch(root + "/deactivate").is_success

    def enable():
        return client.patch(root + "/reactivate")

    assert sorted(r.status_code for r in race_requests(enable, enable)) == [200, 409]
