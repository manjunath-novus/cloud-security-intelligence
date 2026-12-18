# CISA KEV report

The [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) is mirrored by [cisagov/kev-data](https://github.com/cisagov/kev-data). The importer uses CISA's official mirror.

The scheduled and manually triggered Actions workflow validates the catalog, sorts records by addition date, removes duplicate CVE IDs and selects the ten most recent advisories. The JSON report includes the catalog version, release date and source.

Identical reports have identical SHA-256 fingerprints. Before uploading, the workflow checks repository artifacts for an unexpired report with the same fingerprint. It creates a new artifact only if no identical unexpired report exists; a report may be republished after artifact retention expires or after deletion. Retention is 30 days. There are no automatic repository commits.

## Run locally

Download the JSON catalog from the CISA mirror, then run from the repository root:

```cmd
python services/api/app/threat_intel.py path\to\kev.json kev-report.json
```

The printed value is the report's SHA-256 fingerprint. Invalid catalogs fail rather than producing empty or partial reports.

## Historical reports

The previous workflow generated 20 byte-identical daily files because it selected the last three array elements without sorting the catalog by date. Those redundant copies were consolidated into [one historical example](historical-example.md). The original commits and Actions history are preserved. This example contains old advisory entries and is not a current threat report.

## Review and scope

The report is informational and independent of the application's posture scanner. It does not deploy fixes, scan internet targets or modify cloud accounts. Use official vendor/CISA guidance and your organization's review process for remediation.
