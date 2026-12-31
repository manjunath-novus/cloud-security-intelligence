import pytest
from app.discovery.base import DiscoveryError, Page, Scope, collect
from app.discovery.fixtures import FixtureAdapter

SCOPE = Scope("demo", "org", "AZURE", "sub")
ITEM = FixtureAdapter().page(SCOPE, None).items[0]


class Pages:
    source = "SIMULATED"

    def __init__(self, pages):
        self.pages = iter(pages)

    def page(self, account, cursor):
        return next(self.pages)


def test_provider_pages():
    pages = Pages([Page([ITEM], "next"), Page([{**ITEM, "providerResourceId": "second"}])])
    assert len(collect(pages, SCOPE)) == 2


@pytest.mark.parametrize("pages", [
    [Page([], "next"), Page([], "next")],
    [Page([], str(i)) for i in range(11)],
    [Page([ITEM] * 251)], [Page([ITEM, ITEM])],
    [Page([{**ITEM, "metadataJson": {"allowBlobPublicAccess": "false"}}])],
])
def test_reject_invalid_batches(pages):
    with pytest.raises(DiscoveryError):
        collect(Pages(pages), SCOPE)


def test_partial_failure_preserves_rows_and_findings(client, workspace, monkeypatch):
    path = f"/api/resources/discover/{workspace}"
    assert client.post(path).json()["created"] == 4
    assert client.post(path).json()["updated"] == 4
    client.post(f"/api/security/scan/inventory/{workspace}")
    before = client.get("/api/resources").json()
    def page(self, account, cursor):
        if cursor:
            raise DiscoveryError("Page unavailable.")
        return Page([ITEM], "next")
    monkeypatch.setattr(FixtureAdapter, "page", page)
    assert client.post(path).status_code == 502
    assert client.get("/api/resources").json() == before
    assert client.get("/api/security/findings").json()["count"] == 4


def test_submitted_cannot_relabel_inventory(client, workspace):
    item = client.post(f"/api/resources/discover/{workspace}").json()["items"][0]
    def submit(key):
        return client.post("/api/security/scan/evaluate", json={"cloudAccountId": workspace,
            "resources": [{**item, "providerResourceId": key, "metadata": {}}]})
    assert submit(item["providerResourceId"]).status_code == 409
    assert submit("manual").status_code == 200
    rows = client.get("/api/resources?discoverySource=SUBMITTED").json()["items"]
    assert [r["providerResourceId"] for r in rows] == ["manual"]
