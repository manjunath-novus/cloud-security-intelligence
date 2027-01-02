"""Collect a complete bounded inventory before exposing any rows to persistence."""
from dataclasses import dataclass
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError

MAX_PAGES = 10
MAX_ITEMS = 250
Source = Literal["SIMULATED", "AZURE_ARM"]


class DiscoveryError(Exception):
    """Only safe, operator-facing messages may cross this boundary."""

    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.status = status


class Metadata(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    publicAccess: bool | None = None
    allowBlobPublicAccess: bool | None = None
    supportsHttpsTrafficOnly: bool | None = None
    allowSharedKeyAccess: bool | None = None
    encryptionEnabled: bool | None = None
    purgeProtectionEnabled: bool | None = None
    openInboundPorts: list[int] | None = Field(None, max_length=64)
    sourceAddressPrefix: str | None = Field(None, max_length=128)
    resourceGroup: str | None = Field(None, max_length=90)


class Observation(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)
    providerResourceId: str = Field(min_length=1, max_length=2048)
    name: str = Field(min_length=1, max_length=512)
    resourceType: str = Field(min_length=1, max_length=256)
    region: str | None = Field(None, max_length=128)
    metadataJson: Metadata


@dataclass(frozen=True)
class Scope:
    id: str
    organizationId: str
    provider: str
    accountId: str


@dataclass(frozen=True)
class Page:
    items: list[dict]
    cursor: str | None = None


class Adapter(Protocol):
    source: Source

    def page(self, account: Scope, cursor: str | None) -> Page: ...


def collect(adapter: Adapter, account: Scope) -> list[Observation]:
    cursor = None
    seen = set()
    ids = set()
    rows = []
    for _ in range(MAX_PAGES):
        page = adapter.page(account, cursor)
        if len(rows) + len(page.items) > MAX_ITEMS:
            raise DiscoveryError("Inventory exceeds 250 resources. Choose a smaller scope.", 409)
        for raw in page.items:
            try:
                row = Observation.model_validate(raw)
            except ValidationError:
                raise DiscoveryError("Invalid provider resource data.") from None
            key = row.providerResourceId.casefold()
            if key in ids:
                raise DiscoveryError("Provider returned duplicate resource IDs.")
            ids.add(key)
            rows.append(row)
        cursor = page.cursor
        if cursor is None:
            return rows
        if not cursor or len(cursor) > 8192 or cursor in seen:
            raise DiscoveryError("Invalid provider pagination.")
        seen.add(cursor)
    raise DiscoveryError("Provider page limit exceeded. Choose a smaller scope.", 409)
