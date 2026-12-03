"""Tests for remedy clusters: target resolution, unresolved advisories,
transitive parents, major-version crossing, and offline database checks."""

import json
from pathlib import Path
from typing import Any

from analysis_lib.findings.clusters import (
    apply_cluster_recommendations,
    build_remedy_clusters,
    crosses_major,
    upgrade_command,
    verify_clusters_offline,
)
from analysis_lib.findings.vdr_convert import comparable_purl

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURES = (
    REPO_ROOT / "test" / "data" / "scan-directory" / "depscan.findings.json",
    REPO_ROOT / "test" / "data" / "report-vdr" / "depscan.findings.json",
    REPO_ROOT / "test" / "data" / "research-scan-store" / "depscan.findings.json",
)


def _vuln_finding(
    fid: str,
    rule: str,
    comp: str,
    *,
    fixed: list[str] | None = None,
    severity: str = "high",
    grade: str = "moderate",
    triage: dict | None = None,
) -> dict:
    doc: dict[str, Any] = {
        "id": fid,
        "category": "vulnerability",
        "rule": rule,
        "title": f"{rule} affects {comp}",
        "severity": severity,
        "coverage": {"state": "assessed"},
        "producer": {"name": "dep-scan", "version": "7.0.0"},
        "components": [comp],
        "exploitability": {
            "grade": grade,
            "rule": "reached",
            "axes": {
                "presence": "proven",
                "reach": "likely",
                "exposure": "not_assessed",
                "barrier": "not_assessed",
            },
        },
    }
    if fixed is not None:
        doc["fix"] = {"fixed_versions": fixed}
    if triage is not None:
        doc["triage"] = triage
    return doc


def test_one_component_with_three_advisories_and_one_target():
    findings = [
        _vuln_finding("dsf1:" + "1" * 64, "CVE-2024-0001", "pkg:pypi/requests@2.31.0", fixed=["2.32.0"]),
        _vuln_finding("dsf1:" + "2" * 64, "CVE-2024-0002", "pkg:pypi/requests@2.31.0", fixed=["2.32.4"]),
        _vuln_finding("dsf1:" + "3" * 64, "CVE-2026-0003", "pkg:pypi/requests@2.31.0", fixed=["2.33.0"]),
    ]
    clusters = build_remedy_clusters(findings, focus_positions={1: 1})
    assert len(clusters) == 1
    cluster = clusters[0]
    assert cluster["package"] == "pkg:pypi/requests"
    assert cluster["targetVersion"] == "2.33.0"
    assert cluster["crossesMajor"] == "no"
    assert cluster["resolvesCount"] == 3
    assert len(cluster["resolves"]) == 3
    assert cluster["unresolved"] == []
    assert cluster["inFocus"] is True
    assert cluster["bestFocusPosition"] == 1
    assert cluster["upgradeCommand"] == 'pip install "requests>=2.33.0"'

    apply_cluster_recommendations(findings, clusters)
    for finding in findings:
        assert "2.33.0" in finding["fix"]["recommendation"]
        assert "upgrade_path" not in finding["fix"]


def test_component_with_no_single_fixing_version_lists_unresolved():
    findings = [
        _vuln_finding("dsf1:" + "1" * 64, "CVE-2024-1001", "pkg:npm/example@1.0.0", fixed=["1.2.0"]),
        _vuln_finding("dsf1:" + "2" * 64, "CVE-2024-1002", "pkg:npm/example@1.0.0", fixed=["2.0.0"]),
        _vuln_finding("dsf1:" + "3" * 64, "CVE-2024-1003", "pkg:npm/example@1.0.0", fixed=None),
    ]
    # Simulate a split-branch advisory where CVE-2024-1001 still affects 2.0.0.
    vulns = [
        {
            "id": "CVE-2024-1001",
            "affects": [
                {
                    "ref": "pkg:npm/example@1.0.0",
                    "versions": [{"range": "vers:npm/>=1.0.0|<2.5.0", "status": "affected"}],
                }
            ],
        },
        {
            "id": "CVE-2024-1002",
            "affects": [
                {
                    "ref": "pkg:npm/example@1.0.0",
                    "versions": [{"range": "vers:npm/>=1.0.0|<2.0.0", "status": "affected"}],
                }
            ],
        },
    ]
    clusters = build_remedy_clusters(findings, vulns=vulns)
    assert len(clusters) == 1
    cluster = clusters[0]
    assert cluster["targetVersion"] == "2.0.0"
    assert cluster["resolvedRules"] == ["CVE-2024-1002"]
    unresolved_by_rule = {u["rule"]: u["reason"] for u in cluster["unresolved"]}
    assert "CVE-2024-1001" in unresolved_by_rule
    assert "still within affected range" in unresolved_by_rule["CVE-2024-1001"]
    assert unresolved_by_rule["CVE-2024-1003"] == "no fixed version recorded"


def test_transitive_component_names_direct_parent_and_limitation():
    purl = "pkg:npm/jws@0.2.6"
    findings = [
        _vuln_finding("dsf1:" + "a" * 64, "CVE-2016-1000223", purl, fixed=["3.0.0"]),
    ]
    declarations = {
        comparable_purl(purl): [
            {
                "direct": False,
                "dependencyPath": ["pkg:npm/jsonwebtoken@0.4.0", "pkg:npm/jws@0.2.6"],
                "unit": None,
                "handle": "project:js/root",
            }
        ]
    }
    clusters = build_remedy_clusters(findings, declarations_by_comparable=declarations)
    assert len(clusters) == 1
    cluster = clusters[0]
    assert cluster["dependencyType"] == "transitive"
    assert len(cluster["directParents"]) == 1
    assert cluster["directParents"][0]["purl"] == "pkg:npm/jsonwebtoken@0.4.0"
    assert "npm/jsonwebtoken@0.4.0 > npm/jws@0.2.6" in cluster["directParents"][0]["path"]
    assert "registry data" in cluster["transitiveNote"]
    assert "override" in cluster["transitiveNote"]


def test_major_version_crossing_and_ecosystem_commands():
    assert crosses_major(["0.2.6"], "3.0.0", "npm") == "yes"
    assert crosses_major(["2.31.0"], "2.33.0", "pypi") == "no"
    assert crosses_major(["v1.2.0"], "v2.0.0", "golang") == "yes"
    assert crosses_major(["v1.2.0"], "v1.9.1", "golang") == "no"
    assert crosses_major(["1.0.0"], "2.0.0", "generic") == "unknown"
    assert crosses_major(["20260101"], "20260201", "pypi") == "unknown"

    assert upgrade_command("pkg:npm/%40babel/traverse", "7.23.2") == "npm install @babel/traverse@7.23.2"
    assert upgrade_command("pkg:maven/org.lz4/lz4-java", "1.8.0") == (
        "Update org.lz4:lz4-java to 1.8.0 in pom.xml (or build.gradle)"
    )
    assert upgrade_command("pkg:cargo/rustix", "1.1.6") == "cargo update -p rustix --precise 1.1.6"
    assert upgrade_command("pkg:golang/golang.org/x/crypto", "0.31.0") == (
        "go get golang.org/x/crypto@v0.31.0"
    )


def test_offline_target_check_with_stub_and_positive_control():
    findings = [
        _vuln_finding("dsf1:" + "1" * 64, "CVE-2024-47081", "pkg:pypi/requests@2.31.0", fixed=["2.32.4"]),
    ]
    called = []

    def clean_lookup(eco, purl):
        called.append((eco, purl))
        return []

    clusters = build_remedy_clusters(findings, db_lookup=clean_lookup)
    assert clusters[0]["targetCheck"] == "verified"
    assert called == [("pypi", "pkg:pypi/requests@2.32.4")]

    # Positive control: when DB reports the target is still affected, the check
    # flags it and build_remedy_clusters moves the advisory to unresolved.
    def still_vulnerable_lookup(eco, purl):
        return [{"cve_id": "CVE-2024-47081"}]

    bad_clusters = build_remedy_clusters(findings, db_lookup=still_vulnerable_lookup)
    assert bad_clusters[0]["resolves"] == []
    assert bad_clusters[0]["unresolved"][0]["rule"] == "CVE-2024-47081"

    # verify_clusters_offline catches a cluster whose target still matches.
    verify_bad = verify_clusters_offline(clusters, db_lookup=still_vulnerable_lookup)
    assert verify_bad[0]["ok"] is False
    assert verify_bad[0]["stillAffected"] == ["CVE-2024-47081"]


def test_offline_target_check_on_every_cluster_of_every_fixture():
    """Verify every cluster on every committed fixture against the local vdb
    when available."""
    import os

    from vdb.lib import config as vdb_config
    from vdb.lib import db as vdb_db

    vdb_usable = False
    try:
        db_file = os.path.join(vdb_config.DATA_DIR, "data.vdb7")
        if os.path.isfile(db_file) and vdb_db.get() is not None:
            vdb_usable = True
    except Exception:
        vdb_usable = False

    checked_total = 0
    for fixture_path in FIXTURES:
        doc = json.loads(fixture_path.read_text(encoding="utf-8"))
        findings = doc["findings"]
        clusters = build_remedy_clusters(findings)
        assert clusters, f"expected at least one cluster in {fixture_path}"
        if vdb_usable:
            results = verify_clusters_offline(clusters)
            for item in results:
                assert item["ok"], f"target failed offline DB check: {item}"
                checked_total += 1
    if vdb_usable:
        assert checked_total >= 4


def test_multi_branch_component_never_picks_downgrade_or_still_affected_target():
    """Two major lines of one package (ws 7.4.6 and 8.18.0) with merged fixed
    versions ['7.5.11', '8.21.0'] and another advisory fixed at 8.20.1 must
    choose 8.21.0, never 8.20.1."""
    findings = [
        _vuln_finding("dsf1:" + "1" * 64, "CVE-2026-48779", "pkg:npm/ws@7.4.6", fixed=["7.5.11", "8.21.0"]),
        _vuln_finding("dsf1:" + "1" * 64, "CVE-2026-48779", "pkg:npm/ws@8.18.0", fixed=["7.5.11", "8.21.0"]),
        _vuln_finding("dsf1:" + "2" * 64, "CVE-2024-37890", "pkg:npm/ws@7.4.6", fixed=["7.5.10"]),
        _vuln_finding("dsf1:" + "3" * 64, "CVE-2026-45736", "pkg:npm/ws@8.18.0", fixed=["8.20.1"]),
    ]
    vulns = [
        {
            "id": "CVE-2026-48779",
            "affects": [
                {
                    "ref": "pkg:npm/ws@7.4.6",
                    "versions": [{"range": "vers:npm/>=7.0.0|<7.5.11|!=7.5.11", "status": "affected"}],
                },
                {
                    "ref": "pkg:npm/ws@8.18.0",
                    "versions": [{"range": "vers:npm/>=8.0.0|<8.21.0|!=8.21.0", "status": "affected"}],
                },
            ],
        }
    ]
    clusters = build_remedy_clusters(findings, vulns=vulns, verify_with_db=False)
    assert len(clusters) == 1
    assert clusters[0]["targetVersion"] == "8.21.0"
    assert clusters[0]["unresolved"] == []
    assert clusters[0]["resolvesCount"] == 4
