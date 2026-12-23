"""Tests for remedy clusters: target resolution, unresolved advisories,
transitive parents, major-version crossing, and offline database checks."""

import json
from pathlib import Path
from typing import Any

import pytest
from analysis_lib.findings import clusters as clusters_module
from analysis_lib.findings.clusters import (
    apply_cluster_recommendations,
    build_remedy_clusters,
    crosses_major,
    database_status,
    upgrade_command,
    upgrade_instruction,
    verify_clusters_offline,
)
from analysis_lib.purls import comparable_purl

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
        _vuln_finding(
            "dsf1:" + "1" * 64, "CVE-2024-0001", "pkg:pypi/requests@2.31.0", fixed=["2.32.0"]
        ),
        _vuln_finding(
            "dsf1:" + "2" * 64, "CVE-2024-0002", "pkg:pypi/requests@2.31.0", fixed=["2.32.4"]
        ),
        _vuln_finding(
            "dsf1:" + "3" * 64, "CVE-2026-0003", "pkg:pypi/requests@2.31.0", fixed=["2.33.0"]
        ),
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
    assert cluster["upgradeCommand"] == "pip install 'requests>=2.33.0'"

    apply_cluster_recommendations(findings, clusters)
    for finding in findings:
        assert "2.33.0" in finding["fix"]["recommendation"]
        assert "upgrade_path" not in finding["fix"]


def test_component_with_no_single_fixing_version_lists_unresolved():
    findings = [
        _vuln_finding(
            "dsf1:" + "1" * 64, "CVE-2024-1001", "pkg:npm/example@1.0.0", fixed=["1.2.0"]
        ),
        _vuln_finding(
            "dsf1:" + "2" * 64, "CVE-2024-1002", "pkg:npm/example@1.0.0", fixed=["2.0.0"]
        ),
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
    assert unresolved_by_rule["CVE-2024-1003"] == "no fixed version in the database"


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

    assert (
        upgrade_command("pkg:npm/%40babel/traverse", "7.23.2")
        == "npm install @babel/traverse@7.23.2"
    )
    assert upgrade_command("pkg:maven/org.lz4/lz4-java", "1.8.0") is None
    assert upgrade_instruction("pkg:maven/org.lz4/lz4-java", "1.8.0")[1] == (
        "Update org.lz4:lz4-java to 1.8.0 in pom.xml (or build.gradle)."
    )
    assert upgrade_command("pkg:cargo/rustix", "1.1.6") == "cargo update -p rustix --precise 1.1.6"
    assert upgrade_command("pkg:golang/golang.org/x/crypto", "0.31.0") == (
        "go get golang.org/x/crypto@v0.31.0"
    )


def test_offline_target_check_with_stub_and_positive_control():
    findings = [
        _vuln_finding(
            "dsf1:" + "1" * 64, "CVE-2024-47081", "pkg:pypi/requests@2.31.0", fixed=["2.32.4"]
        ),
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
    """Two release lines of one package (ws 7.4.6 and 8.18.0) with merged fixed
    versions ['7.5.11', '8.21.0'] and another advisory fixed at 8.20.1 each
    get the target on their own line: 7.5.11 and 8.21.0, never 8.20.1."""
    findings = [
        _vuln_finding(
            "dsf1:" + "1" * 64, "CVE-2026-48779", "pkg:npm/ws@7.4.6", fixed=["7.5.11", "8.21.0"]
        ),
        _vuln_finding(
            "dsf1:" + "1" * 64, "CVE-2026-48779", "pkg:npm/ws@8.18.0", fixed=["7.5.11", "8.21.0"]
        ),
        _vuln_finding("dsf1:" + "2" * 64, "CVE-2024-37890", "pkg:npm/ws@7.4.6", fixed=["7.5.10"]),
        _vuln_finding("dsf1:" + "3" * 64, "CVE-2026-45736", "pkg:npm/ws@8.18.0", fixed=["8.20.1"]),
    ]
    vulns = [
        {
            "id": "CVE-2026-48779",
            "affects": [
                {
                    "ref": "pkg:npm/ws@7.4.6",
                    "versions": [
                        {"range": "vers:npm/>=7.0.0|<7.5.11|!=7.5.11", "status": "affected"}
                    ],
                },
                {
                    "ref": "pkg:npm/ws@8.18.0",
                    "versions": [
                        {"range": "vers:npm/>=8.0.0|<8.21.0|!=8.21.0", "status": "affected"}
                    ],
                },
            ],
        }
    ]
    clusters = build_remedy_clusters(findings, vulns=vulns, verify_with_db=False)
    assert len(clusters) == 1
    targets = {tuple(t["fromVersions"]): t["targetVersion"] for t in clusters[0]["targets"]}
    assert targets == {("7.4.6",): "7.5.11", ("8.18.0",): "8.21.0"}
    assert clusters[0]["targetVersion"] is None
    assert clusters[0]["unresolved"] == []
    assert clusters[0]["resolvesCount"] == 4


def _ws_rows(purl):
    """Database rows for ws, as find_vulns returns them on the real database."""
    version = purl.rsplit("@", 1)[1]
    rows = []
    if version in ("8.18.0", "8.18.1"):
        rows.append({"cve_id": "CVE-2026-45736", "fix_version": "8.20.1"})
    if version in ("8.18.0", "8.18.1", "8.20.1"):
        rows.append({"cve_id": "CVE-2026-48779", "fix_version": "8.21.0"})
    return rows


def test_database_rows_of_other_advisories_never_move_the_target():
    """Only the cluster's own advisories may move a target; another advisory
    still matching the target is reported, not chased (ws 8.18.0 with only
    CVE-2026-45736 goes to 8.20.1, not 8.21.0)."""
    findings = [
        _vuln_finding("dsf1:" + "1" * 64, "CVE-2026-45736", "pkg:npm/ws@8.18.0", fixed=["8.18.1"]),
    ]
    looked_up = []

    def lookup(eco, purl):
        looked_up.append(purl)
        return _ws_rows(purl)

    cluster = build_remedy_clusters(findings, db_lookup=lookup)[0]
    target = cluster["targets"][0]
    assert target["targetVersion"] == "8.20.1"
    assert target["targetCheck"] == "moved"
    assert target["otherAdvisoriesAtTarget"] == ["CVE-2026-48779"]
    assert cluster["targetCheck"] == "moved"
    assert cluster["resolvesCount"] == 1
    assert looked_up == ["pkg:npm/ws@8.18.1", "pkg:npm/ws@8.20.1"]


def test_semver_target_still_affected_in_database_moves_to_its_fix():
    """CVE-2022-25883 lists 7.5.2 as fixed, but the database says 7.5.2 is
    still affected and fixed in 7.5.3."""
    findings = [
        _vuln_finding(
            "dsf1:" + "1" * 64, "CVE-2022-25883", "pkg:npm/semver@7.3.8", fixed=["7.5.2"]
        ),
    ]

    def lookup(eco, purl):
        if purl.endswith("@7.5.2"):
            return [{"cve_id": "CVE-2022-25883", "fix_version": "7.5.3"}]
        return []

    cluster = build_remedy_clusters(findings, db_lookup=lookup)[0]
    assert cluster["targetVersion"] == "7.5.3"
    assert cluster["targetCheck"] == "moved"


def test_missing_or_empty_database_is_unverified_not_verified(tmp_path, monkeypatch):
    import sqlite3

    from analysis_lib.findings import clusters as clusters_mod
    from vdb.lib import config as vdb_config

    data = tmp_path / "data.vdb7"
    index = tmp_path / "data.index.vdb7"
    monkeypatch.setattr(vdb_config, "VDB_BIN_FILE", str(data))
    monkeypatch.setattr(vdb_config, "VDB_BIN_INDEX", str(index))
    monkeypatch.setattr(vdb_config, "VDB_SHARDS_DIR", str(tmp_path / "shards"))
    assert database_status() == "missing"
    data.write_bytes(b"")
    conn = sqlite3.connect(index)
    conn.execute("CREATE TABLE cve_index (cve_id TEXT)")
    conn.commit()
    assert database_status() == "empty"

    def never(eco, purl):
        raise AssertionError("an empty database must not be searched")

    monkeypatch.setattr(clusters_mod, "_default_db_lookup", never)
    findings = [
        _vuln_finding(
            "dsf1:" + "1" * 64, "CVE-2024-47081", "pkg:pypi/requests@2.31.0", fixed=["2.32.4"]
        ),
    ]
    cluster = build_remedy_clusters(findings, verify_with_db=True)[0]
    assert cluster["targetCheck"] == "unverified"
    assert "empty" in cluster["targets"][0]["targetCheckNote"]
    report = verify_clusters_offline([cluster])
    assert report[0]["ok"] is False
    assert report[0]["state"] == "unverified"

    conn.execute("INSERT INTO cve_index VALUES ('CVE-1')")
    conn.commit()
    conn.close()
    assert database_status() == "ready"


def test_fixed_version_below_current_is_never_a_target():
    findings = [
        _vuln_finding("dsf1:" + "1" * 64, "CVE-1", "pkg:npm/x@3.0.0", fixed=["2.4.6"]),
        _vuln_finding("dsf1:" + "2" * 64, "CVE-2", "pkg:npm/x@3.0.0", fixed=["2.4.6", "2.9.0"]),
    ]
    cluster = build_remedy_clusters(findings)[0]
    assert cluster["targets"] == []
    assert cluster["targetVersion"] is None
    assert cluster["resolvesCount"] == 0
    assert {u["reason"] for u in cluster["unresolved"]} == {"fixed only on an older release line"}
    assert "No upgrade" in cluster["recommendation"]


def test_each_version_in_use_gets_a_target_on_its_own_line():
    findings = [
        _vuln_finding(
            "dsf1:" + "1" * 64, "CVE-1", "pkg:npm/minimatch@3.0.5", fixed=["3.1.4", "10.2.3"]
        ),
        _vuln_finding("dsf1:" + "2" * 64, "CVE-2", "pkg:npm/minimatch@10.2.6", fixed=["11.0.1"]),
        _vuln_finding("dsf1:" + "3" * 64, "CVE-3", "pkg:npm/ws@7.4.6", fixed=["7.5.10"]),
        _vuln_finding("dsf1:" + "4" * 64, "CVE-4", "pkg:npm/ws@8.18.0", fixed=["8.20.1"]),
    ]
    by_pkg = {c["package"]: c for c in build_remedy_clusters(findings)}
    minimatch = by_pkg["pkg:npm/minimatch"]
    lines = {
        tuple(t["fromVersions"]): (t["targetVersion"], t["crossesMajor"])
        for t in minimatch["targets"]
    }
    assert lines == {("3.0.5",): ("3.1.4", "no"), ("10.2.6",): ("11.0.1", "yes")}
    assert minimatch["targetVersion"] is None
    assert minimatch["crossesMajor"] == "yes"
    assert "from 3.0.5 to 3.1.4" in minimatch["recommendation"]
    assert "from 10.2.6 to 11.0.1" in minimatch["recommendation"]
    ws = by_pkg["pkg:npm/ws"]
    assert {t["targetVersion"] for t in ws["targets"]} == {"7.5.10", "8.20.1"}
    assert ws["crossesMajor"] == "no"

    # Each finding gets the recommendation of its own line.
    apply_cluster_recommendations(findings, list(by_pkg.values()))
    assert "7.5.10" in findings[2]["fix"]["recommendation"]
    assert "8.20.1" not in findings[2]["fix"]["recommendation"]


def _decl(direct, path, handle="project:js/root", parents=None):
    doc = {"direct": direct, "dependencyPath": path, "unit": None, "handle": handle}
    if parents is not None:
        doc["directParents"] = [{"purl": p[0], "path": p} for p in parents]
        doc["directParentsTotal"] = len(parents)
    return doc


def test_transitive_npm_component_gets_override_not_install():
    purl = "pkg:npm/jws@0.2.6"
    findings = [_vuln_finding("dsf1:" + "a" * 64, "CVE-2016-1000223", purl, fixed=["3.0.0"])]
    declarations = {comparable_purl(purl): [_decl(False, ["pkg:npm/jsonwebtoken@0.4.0", purl])]}
    cluster = build_remedy_clusters(findings, declarations_by_comparable=declarations)[0]
    target = cluster["targets"][0]
    assert target["upgradeCommand"] is None
    assert cluster["upgradeCommand"] is None
    note = target["upgradeNote"]
    for text in ('"overrides"', '"resolutions"', '"pnpm.overrides"', "jws to 3.0.0"):
        assert text in note
    assert "npm install" not in note
    assert "npm/jsonwebtoken@0.4.0" in target["recommendation"]


def test_component_both_direct_and_transitive_mentions_both():
    direct = "pkg:npm/jsonwebtoken@0.4.0"
    nested = "pkg:npm/jsonwebtoken@0.1.0"
    findings = [
        _vuln_finding("dsf1:" + "1" * 64, "CVE-2015-9235", direct, fixed=["4.2.2"]),
        _vuln_finding("dsf1:" + "2" * 64, "CVE-2015-9235", nested, fixed=["4.2.2"]),
        _vuln_finding("dsf1:" + "3" * 64, "CVE-2022-23539", nested, fixed=["9.0.0"]),
    ]
    declarations = {
        comparable_purl(direct): [_decl(True, [direct])],
        comparable_purl(nested): [_decl(False, ["pkg:npm/express-jwt@0.1.3", nested])],
    }
    cluster = build_remedy_clusters(findings, declarations_by_comparable=declarations)[0]
    assert cluster["dependencyType"] == "both"
    lines = {t["fromVersions"][0]: t for t in cluster["targets"]}
    assert lines["0.4.0"]["upgradeCommand"] == "npm install jsonwebtoken@4.2.2"
    assert lines["0.1.0"]["upgradeCommand"] is None
    assert '"overrides"' in lines["0.1.0"]["upgradeNote"]
    assert "express-jwt@0.1.3" in lines["0.1.0"]["recommendation"]
    assert "express-jwt" not in lines["0.4.0"]["recommendation"]

    # One version that is both direct and transitive gets the install and the override.
    both = {
        comparable_purl(direct): [_decl(True, [direct]), _decl(False, ["pkg:npm/a@1.0.0", direct])]
    }
    cluster = build_remedy_clusters(findings[:1], declarations_by_comparable=both)[0]
    target = cluster["targets"][0]
    assert target["upgradeCommand"] == "npm install jsonwebtoken@4.2.2"
    assert '"overrides"' in target["upgradeNote"] and "npm/a@1.0.0" in target["recommendation"]


def test_upgrade_commands_refuse_unsafe_names_and_versions():
    unsafe = [
        ("pkg:npm/foo%3Bcurl%20x.sh%7Csh", "1.0.1"),
        ("pkg:npm/foo", "$(id)"),
        ("pkg:pypi/foo%22%3Bid", "1.0"),
        ("pkg:cargo/foo%60id%60", "1.0.0"),
        ("pkg:golang/github.com/a/%60id%60", "v1.0.0"),
        ("pkg:nuget/Foo", "1.0;id"),
        ("pkg:composer/a/b", "1 --dev"),
        ("pkg:npm/-rf", "1.0.0"),
    ]
    for purl, version in unsafe:
        command, note = upgrade_instruction(purl, version)
        assert command is None, (purl, version, command)
        assert note is not None and "naming rules" in note
    assert upgrade_command("pkg:composer/a/b", "1.2.0") == "composer require 'a/b:^1.2.0'"
    assert upgrade_command("pkg:pypi/requests", "2.32.4") == "pip install 'requests>=2.32.4'"

    findings = [
        _vuln_finding("dsf1:" + "1" * 64, "CVE-1", "pkg:npm/foo%3Bid@1.0.0", fixed=["1.0.1"])
    ]
    cluster = build_remedy_clusters(findings)[0]
    assert cluster["upgradeCommand"] is None
    assert "naming rules" in cluster["targets"][0]["upgradeNote"]


def test_caret_zero_versions_cross_major_for_npm_and_cargo():
    assert crosses_major(["0.31.1"], "0.35.5", "npm") == "yes"
    assert crosses_major(["0.0.3"], "0.0.4", "cargo") == "yes"
    assert crosses_major(["0.31.1"], "0.31.5", "npm") == "no"
    assert crosses_major(["0.31.1"], "0.35.5", "pypi") == "no"
    assert crosses_major(["1.2.0"], "1.9.0", "cargo") == "no"


def test_go_major_moves_use_the_module_path_and_keep_the_v_prefix():
    command, note = upgrade_instruction("pkg:golang/github.com/a/b", "2.0.0")
    assert command == "go get github.com/a/b/v2@v2.0.0"
    assert note is not None and "+incompatible" in note
    findings = [
        _vuln_finding(
            "dsf1:" + "1" * 64, "CVE-1", "pkg:golang/github.com/a/b/v2@v2.1.0", fixed=["2.2.0"]
        ),
    ]
    cluster = build_remedy_clusters(findings)[0]
    assert cluster["targetVersion"] == "v2.2.0"
    assert cluster["upgradeCommand"] == "go get github.com/a/b/v2@v2.2.0"
    findings = [
        _vuln_finding(
            "dsf1:" + "2" * 64,
            "CVE-2",
            "pkg:golang/golang.org/x/crypto@v0.56.0",
            fixed=["0.58.1-0.20261009181718-2f1f834330b2"],
        ),
    ]
    cluster = build_remedy_clusters(findings)[0]
    assert cluster["targetVersion"] == "v0.58.1-0.20261009181718-2f1f834330b2"


def test_component_without_fix_data_is_listed_as_unresolved():
    findings = [
        _vuln_finding("dsf1:" + "1" * 64, "CVE-1", "pkg:npm/nofix@1.0.0", fixed=None),
        _vuln_finding("dsf1:" + "2" * 64, "CVE-2", "pkg:npm/nofix@1.0.0", fixed=[]),
    ]
    clusters = build_remedy_clusters(findings)
    assert len(clusters) == 1
    cluster = clusters[0]
    assert cluster["targets"] == []
    assert cluster["unresolvedCount"] == 2
    assert {u["reason"] for u in cluster["unresolved"]} == {"no fixed version in the database"}


def test_direct_parents_are_all_listed_per_line_and_project():
    v1 = "pkg:npm/lib@1.0.0"
    v2 = "pkg:npm/lib@2.0.0"
    findings = [
        _vuln_finding("dsf1:" + "1" * 64, "CVE-1", v1, fixed=["1.0.5"]),
        _vuln_finding("dsf1:" + "2" * 64, "CVE-2", v2, fixed=["2.0.5"]),
    ]
    declarations = {
        comparable_purl(v1): [
            _decl(
                False,
                ["pkg:npm/zeta@1.0.0", v1],
                handle="project:js/a",
                parents=[
                    ["pkg:npm/zeta@1.0.0", v1],
                    ["pkg:npm/omega@1.0.0", "pkg:npm/x@1.0.0", v1],
                ],
            ),
        ],
        comparable_purl(v2): [
            _decl(
                False,
                ["pkg:npm/alpha@1.0.0", v2],
                handle="project:js/b",
                parents=[["pkg:npm/alpha@1.0.0", v2]],
            ),
        ],
    }
    cluster = build_remedy_clusters(findings, declarations_by_comparable=declarations)[0]
    assert cluster["directParentsTotal"] == 3
    parents = {p["purl"]: p["projects"] for p in cluster["directParents"]}
    assert parents == {
        "pkg:npm/zeta@1.0.0": ["project:js/a"],
        "pkg:npm/omega@1.0.0": ["project:js/a"],
        "pkg:npm/alpha@1.0.0": ["project:js/b"],
    }
    lines = {t["fromVersions"][0]: t for t in cluster["targets"]}
    assert "alpha" not in lines["1.0.0"]["recommendation"]
    assert (
        "zeta" in lines["1.0.0"]["recommendation"] and "omega" in lines["1.0.0"]["recommendation"]
    )
    assert "alpha" in lines["2.0.0"]["recommendation"]
    assert "zeta" not in lines["2.0.0"]["recommendation"]


def test_finding_with_several_packages_attributes_fixed_versions_per_component():
    finding = _vuln_finding("dsf1:" + "5" * 64, "CVE-5", "pkg:npm/a@1.0.0", fixed=["1.1.0"])
    finding["components"].append("pkg:npm/b@2.0.0")
    clusters = {c["package"]: c for c in build_remedy_clusters([finding])}
    for pkg in ("pkg:npm/a", "pkg:npm/b"):
        assert clusters[pkg]["targets"] == []
        assert "not attributed" in clusters[pkg]["unresolved"][0]["reason"]

    vulns = [
        {
            "id": "CVE-5",
            "affects": [
                {
                    "ref": "pkg:npm/a@1.0.0",
                    "versions": [
                        {"range": "vers:npm/<1.1.0", "status": "affected"},
                        {"version": "1.1.0", "status": "unaffected"},
                    ],
                },
                {
                    "ref": "pkg:npm/b@2.0.0",
                    "versions": [
                        {"range": "vers:npm/<2.3.0", "status": "affected"},
                        {"version": "2.3.0", "status": "unaffected"},
                    ],
                },
            ],
        }
    ]
    clusters = {c["package"]: c for c in build_remedy_clusters([finding], vulns=vulns)}
    assert clusters["pkg:npm/a"]["targetVersion"] == "1.1.0"
    assert clusters["pkg:npm/b"]["targetVersion"] == "2.3.0"


def test_a_recommendation_names_scoped_packages_decoded():
    purl = "pkg:npm/%40scope/child@1.0.0"
    parent = "pkg:npm/%40electron/packager@20.3.0"
    declarations = {
        comparable_purl(purl): [
            {
                "direct": False,
                "dependencyPath": [parent, purl],
                "unit": None,
                "handle": "project:js/root",
            }
        ]
    }
    findings = [_vuln_finding("dsf1:" + "a" * 64, "CVE-2026-1", purl, fixed=["1.0.1"])]
    cluster = build_remedy_clusters(findings, declarations_by_comparable=declarations)[0]
    assert cluster["recommendation"] == (
        "Upgrade direct parent npm/@electron/packager@20.3.0 or override npm/@scope/child "
        "from 1.0.0 to 1.0.1 to resolve 1 finding."
    )
    assert "%40" not in cluster["directParents"][0]["path"]
    # The purls stay encoded.
    assert cluster["directParents"][0]["purl"] == parent


@pytest.mark.parametrize(
    "purl, shown",
    [
        ("pkg:npm/%40electron/get@2.0.0", "npm/@electron/get@2.0.0"),
        ("pkg:npm/%3Cimg%20src=x%3E@1", "npm/%3Cimg%20src=x%3E@1"),
        ("pkg:npm/a%5D(http:%2F%2Fevil)@1", "npm/a%5D(http:%2F%2Fevil)@1"),
        ("pkg:npm/a%0Ab@1", "npm/a%0Ab@1"),
    ],
)
def test_a_displayed_name_is_decoded_only_to_name_characters(purl, shown):
    assert clusters_module._display_purl(purl) == shown
