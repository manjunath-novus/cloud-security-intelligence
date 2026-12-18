"""Build a deterministic report from the CISA Known Exploited Vulnerabilities catalog."""

import argparse
import hashlib
import json
import re
from datetime import date, datetime
from pathlib import Path
from typing import Any

SOURCE = (
    "https://raw.githubusercontent.com/cisagov/kev-data/"
    "refs/heads/develop/known_exploited_vulnerabilities.json"
)
FIELDS = (
    "cveID",
    "vendorProject",
    "product",
    "vulnerabilityName",
    "dateAdded",
    "shortDescription",
    "requiredAction",
    "dueDate",
    "knownRansomwareCampaignUse",
)


def recent_advisories(feed: dict[str, Any], limit: int = 10) -> dict[str, Any]:
    if not isinstance(feed, dict) or limit < 1:
        raise ValueError("Expected a catalog object and a positive limit.")
    version = feed.get("catalogVersion")
    released = feed.get("dateReleased")
    entries = feed.get("vulnerabilities")
    if not isinstance(version, str) or not version.strip():
        raise ValueError("Missing catalog version.")
    if not isinstance(released, str) or not released.strip():
        raise ValueError("Missing catalog release date.")
    if datetime.fromisoformat(released).tzinfo is None:
        raise ValueError("Catalog release date must include a timezone.")
    if not isinstance(entries, list) or not entries or feed.get("count") != len(entries):
        raise ValueError("Expected a nonempty catalog matching its declared count.")

    unique: dict[str, dict[str, str]] = {}
    for entry in entries:
        if not isinstance(entry, dict) or any(
            not isinstance(entry.get(field), str) or not entry[field].strip()
            for field in FIELDS
        ):
            raise ValueError("Invalid vulnerability record.")
        record = {field: entry[field] for field in FIELDS}
        cve = record["cveID"]
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            raise ValueError("Invalid CVE identifier.")
        for field in ("dateAdded", "dueDate"):
            if date.fromisoformat(record[field]).isoformat() != record[field]:
                raise ValueError(f"Expected ISO calendar date in {field}.")

        # Equivalent duplicates are harmless. Resolve conflicting duplicate records
        # deterministically: prefer the newer addition date, then canonical JSON.
        current = unique.get(cve)
        if current is None or (
            record["dateAdded"], json.dumps(record, sort_keys=True)
        ) > (current["dateAdded"], json.dumps(current, sort_keys=True)):
            unique[cve] = record

    ordered = sorted(
        unique.values(),
        key=lambda record: (record["dateAdded"], record["cveID"]),
        reverse=True,
    )
    return {
        "source": SOURCE,
        "catalogVersion": version,
        "dateReleased": released,
        "catalogCount": len(unique),
        "advisories": ordered[:limit],
    }


def report_bytes(feed: dict[str, Any], limit: int = 10) -> bytes:
    report = recent_advisories(feed, limit)
    return (json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--limit", type=int, default=10)
    args = parser.parse_args()

    data = json.loads(args.input.read_text(encoding="utf-8"))
    content = report_bytes(data, args.limit)
    args.output.write_bytes(content)
    # Only a validated hex digest is provided to the workflow.
    print(hashlib.sha256(content).hexdigest())


if __name__ == "__main__":
    main()
