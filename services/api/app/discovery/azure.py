"""Read only resource identity fields from a single approved Azure resource group."""
import json
import re
from time import monotonic
from urllib.parse import urlsplit

import httpx

from app.core.config import settings
from app.discovery.base import DiscoveryError, Page, Scope

HOST = "management.azure.com"
VERSION = "2021-04-01"
MAX_BYTES = 1024 * 1024
BAD = "Azure returned an invalid or out-of-scope inventory page."


def binding(scope: Scope) -> str | None:
    if scope.provider != "AZURE" or not settings.azure_inventory_enabled:
        return None
    for item in settings.azure_inventory_scopes:
        if (item.organization_id == scope.organizationId and item.account_id == scope.id
                and str(item.subscription_id) == scope.accountId.lower()):
            return item.resource_group
    return None


class AzureAdapter:
    source = "AZURE_ARM"

    def __init__(self, transport=None):
        self.transport = transport
        self.deadline = monotonic() + 30

    def page(self, account: Scope, cursor: str | None) -> Page:
        group = binding(account)
        if not group:
            raise DiscoveryError("Azure discovery is not enabled for this account.", 409)
        secret = settings.azure_inventory_token.get_secret_value()
        if not secret or not re.fullmatch(r"[A-Za-z0-9._~+/=-]{1,16384}", secret):
            raise DiscoveryError("Azure inventory credentials are unavailable.", 503)
        prefix = f"/subscriptions/{account.accountId.lower()}/resourceGroups/{group}"
        path = prefix + "/resources"
        url = cursor or f"https://{HOST}{path}?api-version={VERSION}"
        # Treat continuation links as untrusted. Rebuild the destination from the binding.
        try:
            parts = urlsplit(url)
        except ValueError:
            raise DiscoveryError(BAD) from None
        if (parts.scheme != "https" or parts.netloc.lower() != HOST or parts.fragment
                or parts.path.lower() != path.lower() or not parts.query
                or any(ord(c) < 33 or ord(c) > 126 for c in url)):
            raise DiscoveryError(BAD)
        data = self._get(f"https://{HOST}{path}?{parts.query}", secret)
        if not isinstance(data, dict) or not isinstance(data.get("value"), list):
            raise DiscoveryError(BAD)
        link = data.get("nextLink")
        if link is not None and not isinstance(link, str):
            raise DiscoveryError(BAD)
        items = []
        for raw in data["value"]:
            if not isinstance(raw, dict):
                raise DiscoveryError(BAD)
            rid = raw.get("id")
            if (not isinstance(rid, str) or not rid.lower().startswith(prefix.lower() + "/providers/")
                    or len(rid.split("/")) < 9 or any(p in ("", ".", "..") for p in rid.split("/")[1:])
                    or any(c in rid for c in ("?", "#", "\\", "%"))):
                raise DiscoveryError(BAD)
            # ARM IDs are case-insensitive. Do not import tags, identities or arbitrary properties.
            items.append({"providerResourceId": rid.lower(), "name": raw.get("name"),
                          "resourceType": raw.get("type"), "region": raw.get("location"),
                          "metadataJson": {"resourceGroup": group}})
        return Page(items, link)

    def _get(self, url: str, secret: str):
        if monotonic() >= self.deadline:
            raise DiscoveryError("Azure inventory timed out.", 504)
        try:
            with httpx.Client(transport=self.transport, trust_env=False, follow_redirects=False,
                              timeout=httpx.Timeout(5, connect=3)) as client:
                with client.stream("GET", url, headers={
                    "Authorization": "Bearer " + secret, "Accept-Encoding": "identity",
                }) as response:
                    if response.status_code in (401, 403):
                        raise DiscoveryError("Azure denied access. Check credential expiry and group permissions.", 502)
                    if response.status_code == 429 or response.status_code >= 500:
                        raise DiscoveryError("Azure inventory temporarily unavailable. Retry later.", 503)
                    if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                        raise DiscoveryError(BAD)
                    body = bytearray()
                    for chunk in response.iter_bytes():
                        if monotonic() >= self.deadline:
                            raise DiscoveryError("Azure inventory timed out.", 504)
                        if len(body) + len(chunk) > MAX_BYTES:
                            raise DiscoveryError("Azure inventory page exceeds 1 MiB.")
                        body.extend(chunk)
                    return json.loads(body)
        except httpx.TimeoutException:
            raise DiscoveryError("Azure inventory timed out.", 504) from None
        except (httpx.HTTPError, httpx.InvalidURL, ValueError, RecursionError):
            raise DiscoveryError("Could not read Azure inventory.") from None
