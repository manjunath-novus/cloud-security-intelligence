import pytest
from app.cspm import CATALOG, NSG, STORAGE, evaluate


@pytest.mark.parametrize("rule", CATALOG, ids=lambda r: r.id)
def test_control_table(rule):
    def result(data):
        return next(r for r in evaluate(rule.kind.lower(), data) if r["ruleId"] == rule.id)

    bad = {rule.field: rule.unsafe}
    good = {rule.field: not rule.unsafe}
    if rule.kind == NSG:
        bad = {"openInboundPorts": [3389], "sourceAddressPrefix": "::/0"}
        good = dict(bad, openInboundPorts=[443])
    assert result(good)["outcome"] == "PASS"
    failed = result(dict(bad, secret="private"))
    assert failed["outcome"] == "FAIL"
    assert failed["evidence"] == bad
    for missing in ({}, {rule.field: None}, {rule.field: 1}, {rule.field: "false"}):
        assert result(missing)["outcome"] == "UNKNOWN"
        assert result(missing)["evidence"] == {}


def test_matching_is_exact_and_network_input_is_strict():
    assert evaluate(STORAGE + "/child", {"allowBlobPublicAccess": True}) == []
    for ports, source in [([True], "*"), ([22], "unknown"), ([22, "443"], "*"), (None, "*")]:
        assert evaluate(NSG, {"openInboundPorts": ports, "sourceAddressPrefix": source})[0]["outcome"] == "UNKNOWN"


def test_scan_reports_unknown_without_inflating_score(client, workspace):
    scan = client.post("/api/security/scan/evaluate", json={"cloudAccountId": workspace, "resources": [{
        "providerResourceId": "storage", "resourceType": STORAGE, "name": "one",
        "metadata": {"supportsHttpsTrafficOnly": False, "allowSharedKeyAccess": False},
    }]}).json()
    assert [r["outcome"] for r in scan["outcomes"]] == ["UNKNOWN", "FAIL", "PASS"]
    assert scan["findingsDetected"] == 1
    assert scan["riskScore"] == 15
