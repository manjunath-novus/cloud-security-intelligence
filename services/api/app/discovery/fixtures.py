from app.discovery.base import Page, Scope


class FixtureAdapter:
    source = "SIMULATED"

    def page(self, account: Scope, cursor: str | None) -> Page:
        return Page(_simulated_resources_for_account(account))


def _simulated_resources_for_account(account: Scope) -> list[dict]:
    provider = account.provider
    scope = account.accountId or account.id

    if provider == "AZURE":
        return [
            {
                "providerResourceId": f"/subscriptions/{scope}/resourceGroups/rg-sec/providers/Microsoft.Storage/storageAccounts/stpub{account.id[:6]}",
                "name": f"stpub-{account.id[:6]}",
                "resourceType": "Microsoft.Storage/storageAccounts",
                "region": "eastus",
                "metadataJson": {"allowBlobPublicAccess": True},
            },
            {
                "providerResourceId": f"/subscriptions/{scope}/resourceGroups/rg-sec/providers/Microsoft.Compute/disks/osdisk-{account.id[:6]}",
                "name": f"osdisk-{account.id[:6]}",
                "resourceType": "Microsoft.Compute/disks",
                "region": "eastus",
                "metadataJson": {"encryptionEnabled": False},
            },
            {
                "providerResourceId": f"/subscriptions/{scope}/resourceGroups/rg-sec/providers/Microsoft.Network/networkSecurityGroups/nsg-ssh-{account.id[:6]}",
                "name": f"nsg-ssh-{account.id[:6]}",
                "resourceType": "Microsoft.Network/networkSecurityGroups",
                "region": "eastus",
                "metadataJson": {"openInboundPorts": [22], "sourceAddressPrefix": "0.0.0.0/0"},
            },
            {
                "providerResourceId": f"/subscriptions/{scope}/resourceGroups/rg-sec/providers/Microsoft.KeyVault/vaults/kv-{account.id[:6]}",
                "name": f"kv-{account.id[:6]}",
                "resourceType": "Microsoft.KeyVault/vaults",
                "region": "eastus",
                "metadataJson": {"purgeProtectionEnabled": False},
            },
        ]

    return [
        {
            "providerResourceId": f"{provider.lower()}:{scope}:bucket-{account.id[:6]}",
            "name": f"bucket-{account.id[:6]}",
            "resourceType": "StorageBucket",
            "region": "us-east-1",
            "metadataJson": {"publicAccess": True},
        },
        {
            "providerResourceId": f"{provider.lower()}:{scope}:volume-{account.id[:6]}",
            "name": f"volume-{account.id[:6]}",
            "resourceType": "BlockVolume",
            "region": "us-east-1",
            "metadataJson": {"encryptionEnabled": False},
        },
    ]
