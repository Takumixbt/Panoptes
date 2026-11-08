"""Pure-logic tests: no network, no machine scan."""

from __future__ import annotations

from core import triage


def _ghsa(severity="high", fixed="2.31.0", cve="CVE-2023-0001"):
    return {
        "id": "GHSA-test",
        "aliases": [cve],
        "summary": "test",
        "database_specific": {"severity": severity.upper()},
        "affected": [{
            "package": {"ecosystem": "PyPI", "name": "requests"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": fixed}]}],
        }],
    }


def test_severity_reads_database_specific():
    assert triage.severity_of(_ghsa("moderate")) == "medium"  # GitHub's word for medium
    assert triage.severity_of(_ghsa("critical")) == "critical"


def test_fixed_versions_are_per_advisory():
    assert triage.fixed_versions(_ghsa(fixed="2.32.0"), "PyPI", "requests") == ["2.32.0"]
    assert triage.fixed_versions(_ghsa(), "npm", "requests") == []


def test_exposure_labels():
    assert triage.exposure_of({"kind": "container", "name": "nginx"}, []) == "container"
    assert triage.exposure_of({"kind": "python", "name": "flask"},
                              [{"process": "python", "port": "5000"}]) == "local"
    assert triage.exposure_of({"kind": "python", "name": "flask"},
                              [{"process": "flask", "port": "5000"}]) == "reachable"
    assert triage.exposure_of({"kind": "system", "name": "openssl"}, []) == "local"


def test_priority_orders_the_three_axes():
    low = triage.priority("low", False, 0.01, "local")
    high = triage.priority("high", False, 0.2, "local")
    kev = triage.priority("medium", True, 0.9, "reachable")
    assert low < high < kev <= 100


def test_build_findings_sorts_and_merges_feeds():
    assets = [{"name": "requests", "version": "2.19.1", "ecosystem": "PyPI",
               "source": "pip", "kind": "python"}]
    findings = triage.build_findings(
        assets, [[_ghsa()]], {"CVE-2023-0001"}, {"CVE-2023-0001": 0.42}, [])
    assert len(findings) == 1
    f = findings[0]
    assert f["kev"] is True
    assert f["epss"] == 0.42
    assert f["fixed"] == ["2.31.0"]
    assert f["priority"] >= 55
