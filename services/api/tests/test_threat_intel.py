import hashlib
from copy import deepcopy

import pytest

from app.threat_intel import recent_advisories, report_bytes


def entry(cve: str, added: str) -> dict[str, str]:
    return {
        "cveID": cve,
        "vendorProject": "Example vendor",
        "product": "Example product",
        "vulnerabilityName": "Synthetic vulnerability",
        "dateAdded": added,
        "shortDescription": "Fictional regression test material.",
        "requiredAction": "Apply vendor guidance.",
        "dueDate": "2026-12-30",
        "knownRansomwareCampaignUse": "Unknown",
    }


@pytest.fixture
def feed() -> dict:
    return {
        "catalogVersion": "2026.12.17",
        "dateReleased": "2026-12-17T20:04:00Z",
        "count": 3,
        "vulnerabilities": [
            entry("CVE-2026-1001", "2026-12-17"),
            entry("CVE-2021-1002", "2021-11-03"),
            entry("CVE-2026-1003", "2026-12-16"),
        ],
    }


def test_recent_advisories_are_sorted_by_date(feed):
    report = recent_advisories(feed, limit=2)
    assert [item["cveID"] for item in report["advisories"]] == [
        "CVE-2026-1001",
        "CVE-2026-1003",
    ]


def test_reordered_catalog_has_identical_report(feed):
    original = report_bytes(feed)
    feed["vulnerabilities"].reverse()
    assert report_bytes(feed) == original


def test_duplicates_are_removed_deterministically(feed):
    feed["vulnerabilities"].append(deepcopy(feed["vulnerabilities"][0]))
    feed["count"] += 1
    report = recent_advisories(feed)
    assert report["catalogCount"] == 3
    assert len(report["advisories"]) == 3


def test_changed_advisory_changes_fingerprint(feed):
    before = hashlib.sha256(report_bytes(feed)).hexdigest()
    feed["vulnerabilities"][0]["requiredAction"] = "Updated vendor guidance."
    assert hashlib.sha256(report_bytes(feed)).hexdigest() != before


@pytest.mark.parametrize("invalid", ["empty", "count", "date", "cve", "missing"])
def test_invalid_feed_is_rejected(feed, invalid):
    if invalid == "empty":
        feed["vulnerabilities"] = []
        feed["count"] = 0
    elif invalid == "count":
        feed["count"] = 999
    elif invalid == "date":
        feed["vulnerabilities"][0]["dateAdded"] = "not-a-date"
    elif invalid == "cve":
        feed["vulnerabilities"][0]["cveID"] = "not-a-cve"
    else:
        del feed["vulnerabilities"][0]["requiredAction"]
    with pytest.raises(ValueError):
        report_bytes(feed)
