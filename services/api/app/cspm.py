"""Pure Azure controls. Only well-typed, relevant evidence leaves the evaluator."""
from dataclasses import dataclass
from ipaddress import ip_network

from app.models import SecuritySeverity as Severity


@dataclass(frozen=True)
class Rule:
    id: str
    kind: str
    title: str
    severity: Severity
    remediation: str
    field: str
    unsafe: bool = False


STORAGE = "Microsoft.Storage/storageAccounts"
DISK = "Microsoft.Compute/disks"
NSG = "Microsoft.Network/networkSecurityGroups"
VAULT = "Microsoft.KeyVault/vaults"

CATALOG = (
    Rule("AZ-STORAGE-001", STORAGE, "Public Blob Access Enabled on Storage Account",
         Severity.CRITICAL, "Disable anonymous blob access on the storage account.", "allowBlobPublicAccess", True),
    Rule("AZ-DISK-001", DISK, "Managed Disk Encryption Disabled",
         Severity.HIGH, "Enable encryption for the managed disk.", "encryptionEnabled"),
    Rule("AZ-NSG-001", NSG, "Management Ports Exposed to Internet",
         Severity.CRITICAL, "Restrict SSH and RDP to approved management networks.", "openInboundPorts"),
    Rule("AZ-KV-001", VAULT, "Key Vault Purge Protection Disabled",
         Severity.MEDIUM, "Enable purge protection on the vault.", "purgeProtectionEnabled"),
    Rule("AZ-STORAGE-002", STORAGE, "Insecure Storage Transport Allowed",
         Severity.HIGH, "Require secure transfer for storage requests.", "supportsHttpsTrafficOnly"),
    Rule("AZ-STORAGE-003", STORAGE, "Shared Key Access Permitted",
         Severity.MEDIUM, "Migrate clients to Entra ID and disable shared key access.", "allowSharedKeyAccess", True),
)


def _network(meta: dict) -> tuple[str, dict]:
    ports = meta.get("openInboundPorts")
    source = meta.get("sourceAddressPrefix")
    if (not isinstance(ports, list) or len(ports) > 64
            or any(type(p) is not int or not 1 <= p <= 65535 for p in ports)
            or not isinstance(source, str) or not 0 < len(source) <= 128):
        return "UNKNOWN", {}
    source = source.strip()
    public = source.lower() in {"*", "internet"}
    if not public:
        try:
            network = ip_network(source)
        except ValueError:
            return "UNKNOWN", {}
        public = network.prefixlen == 0
    exposed = sorted({22, 3389}.intersection(ports))
    evidence = {"openInboundPorts": exposed, "sourceAddressPrefix": source}
    return ("FAIL" if public and exposed else "PASS"), evidence


def evaluate(resource_type: str, metadata: dict) -> list[dict]:
    results = []
    for rule in CATALOG:
        if resource_type.casefold() != rule.kind.casefold():
            continue
        if rule.kind == NSG:
            outcome, evidence = _network(metadata)
        else:
            value = metadata.get(rule.field)
            outcome, evidence = "UNKNOWN", {}
            if type(value) is bool:
                outcome = "FAIL" if value is rule.unsafe else "PASS"
                evidence = {rule.field: value}
        results.append({"ruleId": rule.id, "outcome": outcome, "evidence": evidence,
                        "title": rule.title, "severity": rule.severity, "remediation": rule.remediation,
                        "description": f"{rule.title} ({rule.field})."})
    return results
