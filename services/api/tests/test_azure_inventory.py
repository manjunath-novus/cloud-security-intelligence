from dataclasses import replace
import httpx
import pytest
from pydantic import SecretStr, ValidationError

from app.core.config import AzureScope, Settings, settings
from app.discovery.azure import AzureAdapter, MAX_BYTES
from app.discovery.base import DiscoveryError, Scope, collect
from app.models import CloudAccount
from app.routers import resources

SUB = "11111111-1111-4111-8111-111111111111"
ROOT = f"/subscriptions/{SUB}/resourceGroups/rg-app"
URL = "https://management.azure.com" + ROOT + "/resources?api-version=2021-04-01"
NEXT = URL + "&$skiptoken=second"
SCOPE = Scope("local", "org", "AZURE", SUB)
ITEM = {"id": ROOT + "/providers/Microsoft.Compute/disks/D1", "name": "D1",
        "type": "Microsoft.Compute/disks", "location": "eastus",
        "tags": {"private": "omit-me"}, "properties": {"secret": "omit-me"}}


def configure(monkeypatch, scope=SCOPE):
    monkeypatch.setattr(settings, "azure_inventory_enabled", True)
    monkeypatch.setattr(settings, "azure_inventory_token", SecretStr("test-only"))
    monkeypatch.setattr(settings, "azure_inventory_scopes", [AzureScope(
        organization_id=scope.organizationId, account_id=scope.id,
        subscription_id=SUB, resource_group="rg-app")])


def test_azure_read_only_pages(monkeypatch):
    configure(monkeypatch)
    seen = []
    def handler(request):
        assert request.method == "GET"
        assert request.headers["authorization"] == "Bearer test-only"
        seen.append(str(request.url))
        return httpx.Response(200, json={"value": [ITEM], "nextLink": NEXT} if len(seen) == 1 else {"value": []})
    rows = collect(AzureAdapter(httpx.MockTransport(handler)), SCOPE)
    assert seen == [URL, NEXT]
    assert rows[0].metadataJson.model_dump(exclude_none=True) == {"resourceGroup": "rg-app"}
    assert "omit-me" not in repr(rows)


@pytest.mark.parametrize("fields", [{"id": "foreign"}, {"organizationId": "foreign"},
                                    {"provider": "AWS"}, {"provider": "GCP"}, {"accountId": "other"}])
def test_binding_rejects_mismatch_before_network(monkeypatch, fields):
    configure(monkeypatch)
    adapter = AzureAdapter(httpx.MockTransport(lambda _: pytest.fail("unexpected HTTP call")))
    with pytest.raises(DiscoveryError) as failure:
        collect(adapter, replace(SCOPE, **fields))
    assert failure.value.status == 409


@pytest.mark.parametrize("link", [NEXT.replace("https:", "http:"), NEXT.replace("rg-app", "foreign"),
                                  NEXT.replace("azure.com", "azure.com.evil.example"), NEXT + "#fragment",
                                  NEXT.replace("management", "user@management"), NEXT.replace(SUB, "another")])
def test_untrusted_continuations_never_receive_bearer(monkeypatch, link):
    configure(monkeypatch)
    def handler(request):
        assert str(request.url) == URL
        return httpx.Response(200, json={"value": [], "nextLink": link})
    with pytest.raises(DiscoveryError):
        collect(AzureAdapter(httpx.MockTransport(handler)), SCOPE)


@pytest.mark.parametrize("code,status", [(401, 502), (403, 502), (429, 503), (500, 503), (302, 502)])
def test_provider_errors_are_redacted(monkeypatch, code, status):
    configure(monkeypatch)
    def handler(request):
        return httpx.Response(code, text="private upstream detail", headers={"Location": "https://example.org/"})
    with pytest.raises(DiscoveryError) as failure:
        collect(AzureAdapter(httpx.MockTransport(handler)), SCOPE)
    assert failure.value.status == status
    assert "private" not in str(failure.value)


@pytest.mark.parametrize("case", ["timeout", "size", "foreign", "malformed", "encoding"])
def test_reject_unsafe_responses(monkeypatch, case):
    configure(monkeypatch)
    def handler(request):
        if case == "timeout":
            raise httpx.ReadTimeout("private")
        if case == "size":
            return httpx.Response(200, content=b" " * MAX_BYTES + b'{"value":[]}')
        if case == "foreign":
            return httpx.Response(200, json={"value": [{**ITEM, "id": ITEM["id"].replace("rg-app", "other")}]})
        if case == "encoding":
            return httpx.Response(200, headers={"Content-Encoding": "unknown"}, json={"value": []})
        return httpx.Response(200, text="invalid")
    with pytest.raises(DiscoveryError) as failure:
        collect(AzureAdapter(httpx.MockTransport(handler)), SCOPE)
    assert failure.value.status == (504 if case == "timeout" else 502)


def test_scope_validation():
    for group in ("../other", "group?", ".", "x" * 91):
        with pytest.raises(ValidationError):
            AzureScope(organization_id="o", account_id="a", subscription_id=SUB, resource_group=group)
    assert Settings(_env_file=None, azure_inventory_enabled=False).azure_inventory_enabled is False


def test_opt_in_end_to_end(client, workspace, db_session, monkeypatch):
    account = db_session.get(CloudAccount, workspace)
    account.accountId = SUB
    db_session.commit()
    path = f"/api/resources/discover/{workspace}?mode=azure"
    assert client.post(path).status_code == 409
    configure(monkeypatch, Scope(workspace, account.organizationId, "AZURE", SUB))
    monkeypatch.setattr(settings, "azure_inventory_token", SecretStr(""))
    assert client.post(path).status_code == 503
    monkeypatch.setattr(settings, "azure_inventory_token", SecretStr("test-only"))
    assert client.get("/api/cloud-accounts").json()["accounts"][0]["azureInventoryGroup"] == "rg-app"
    def install(handler):
        monkeypatch.setattr(resources, "AzureAdapter", lambda: AzureAdapter(httpx.MockTransport(handler)))
    install(lambda req: httpx.Response(200, json={"value": [ITEM]}))
    result = client.post(path)
    assert result.status_code == 200, result.text
    assert result.json()["created"] == 1
    assert result.json()["items"][0]["discoverySource"] == "AZURE_ARM"
    assert "omit-me" not in result.text and "test-only" not in result.text
    assert client.post(path).json()["updated"] == 1
    before = client.get("/api/resources").json()
    def partial(req):
        if str(req.url) == URL:
            return httpx.Response(200, json={"value": [{**ITEM, "name": "changed"}], "nextLink": NEXT})
        return httpx.Response(503)
    install(partial)
    assert client.post(path).status_code == 503
    install(lambda req: httpx.Response(200, json={"value": []}))
    assert client.post(path).json()["discoveredCount"] == 0
    assert client.get("/api/resources").json() == before
    assert client.post(f"/api/security/scan/inventory/{workspace}").status_code == 409
    assert client.post(f"/api/resources/discover/{workspace}?mode=unknown").status_code == 422


def test_disabled_account_and_viewer_never_call_provider(client, workspace, db_session, monkeypatch):
    from sqlalchemy import select
    from app.models import OrganizationMembership, OrganizationRole
    account = db_session.get(CloudAccount, workspace)
    account.accountId = SUB
    account.isActive = False
    db_session.commit()
    configure(monkeypatch, Scope(workspace, account.organizationId, "AZURE", SUB))
    monkeypatch.setattr(AzureAdapter, "page", lambda *args: pytest.fail("unexpected provider request"))
    path = f"/api/resources/discover/{workspace}?mode=azure"
    assert client.post(path).status_code == 409
    account.isActive = True
    db_session.scalar(select(OrganizationMembership)).role = OrganizationRole.VIEWER
    db_session.commit()
    assert client.post(path).status_code == 403


def test_deactivation_during_import_aborts_commit(client, workspace, db_session, monkeypatch):
    account = db_session.get(CloudAccount, workspace)
    account.accountId = SUB
    db_session.commit()
    configure(monkeypatch, Scope(workspace, account.organizationId, "AZURE", SUB))

    def deactivate(request):
        account.isActive = False
        db_session.commit()
        return httpx.Response(200, json={"value": [ITEM]})

    monkeypatch.setattr(resources, "AzureAdapter", lambda: AzureAdapter(httpx.MockTransport(deactivate)))
    assert client.post(f"/api/resources/discover/{workspace}?mode=azure").status_code == 409
    assert client.get("/api/resources").json()["items"] == []
