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


def _id(digit: str) -> str:
    return "dsf1:" + digit * 64


def _database(rows_by_version, looked_up=None):
    """A lookup that answers ``{version: [(advisory, fix), ...]}``; a version
    whose rows are an exception raises it."""

    def lookup(eco, purl):
        if looked_up is not None:
            looked_up.append(purl)
        rows = rows_by_version.get(purl.rsplit("@", 1)[1], [])
        if isinstance(rows, Exception):
            raise rows
        return [{"cve_id": rule, "fix_version": fix} for rule, fix in rows]

    return lookup


def _one_target(purl, fixed, rows_by_version, *, findings=(), **kwargs):
    """The cluster and only target of ``purl``, whose advisory CVE-OWN is
    fixed in ``fixed``."""
    own = _vuln_finding(_id("1"), "CVE-OWN", purl, fixed=[fixed])
    lookup = _database(rows_by_version)
    (cluster,) = build_remedy_clusters([own, *findings], db_lookup=lookup, **kwargs)
    (target,) = cluster["targets"]
    return cluster, target


def test_a_target_moves_past_advisories_the_version_in_use_does_not_have():
    """ws 8.18.0 with only CVE-2026-45736 as a finding goes to 8.20.1 for its
    own advisory. CVE-2026-48779 already affects 8.18.0, so it does not move
    the target; without it at 8.18.0 it is new, and the target is 8.21.0."""
    findings = [
        _vuln_finding(_id("1"), "CVE-2026-45736", "pkg:npm/ws@8.18.0", fixed=["8.18.1"]),
    ]
    cluster = build_remedy_clusters(findings, db_lookup=lambda eco, purl: _ws_rows(purl))[0]
    assert cluster["targetVersion"] == "8.20.1"
    assert cluster["targets"][0]["otherAdvisoriesAtTarget"] == ["CVE-2026-48779"]
    assert cluster["targets"][0]["newAdvisoriesAtTarget"] == []
    assert cluster["targets"][0]["targetWarning"] is None

    looked_up = []

    def lookup(eco, purl):
        looked_up.append(purl)
        return [
            row
            for row in _ws_rows(purl)
            if not (purl.endswith("@8.18.0") and row["cve_id"] == "CVE-2026-48779")
        ]

    cluster = build_remedy_clusters(findings, db_lookup=lookup)[0]
    target = cluster["targets"][0]
    assert target["targetVersion"] == "8.21.0"
    assert target["targetCheck"] == "moved"
    assert target["targetCheckNote"] == (
        "8.18.1 is still affected by CVE-2026-45736; 8.20.1 is affected by CVE-2026-48779"
    )
    assert target["otherAdvisoriesAtTarget"] == []
    assert cluster["resolvesCount"] == 1
    assert looked_up == [
        "pkg:npm/ws@8.18.1",
        "pkg:npm/ws@8.18.0",
        "pkg:npm/ws@8.20.1",
        "pkg:npm/ws@8.21.0",
    ]


def test_tmp_goes_to_the_version_that_fixes_the_fix():
    cluster, target = _one_target(
        "pkg:npm/tmp@0.2.5",
        "0.2.6",
        {"0.2.5": [("CVE-OWN", "0.2.6")], "0.2.6": [("CVE-2026-49982", "0.2.7")]},
    )
    assert target["targetVersion"] == "0.2.7"
    assert target["targetCheck"] == cluster["targetCheck"] == "moved"
    assert cluster["targetCheckNote"] == "0.2.6 is affected by CVE-2026-49982"
    assert cluster["recommendation"] == "Upgrade npm/tmp from 0.2.5 to 0.2.7 to resolve 1 finding."


def test_a_clean_next_major_version_is_an_alternative_and_never_the_target():
    cluster, target = _one_target(
        "pkg:npm/glob@13.0.0",
        "13.0.7",
        {"13.0.0": [("CVE-OWN", "13.0.7")], "13.0.7": [("CVE-2026-137196", "14.0.6")]},
    )
    assert cluster["targetVersion"] == "13.0.7"
    assert cluster["upgradeCommand"] == "npm install glob@13.0.7"
    assert target["targetCheck"] == "verified"
    assert target["newAdvisoriesAtTarget"] == ["CVE-2026-137196"]
    assert target["alternative"] == {
        "version": "14.0.6",
        "newAdvisories": [],
        "hasKnownAdvisories": False,
    }
    assert cluster["recommendation"] == (
        "Upgrade npm/glob from 13.0.0 to 13.0.7 to resolve 1 finding. 13.0.7 is itself "
        "affected by CVE-2026-137196. The next major version, 14.0.6, has no known advisories."
    )


@pytest.mark.parametrize(
    "rows, version, sentence",
    [
        (  # its own advisory has a fix on its line
            {"2.0.0": [("CVE-NEW", "3.0.0")], "3.0.0": [("CVE-B", "3.0.1")]},
            "3.0.1",
            "The next major version, 3.0.1, has no known advisories.",
        ),
        (  # fewer remain, and they are named
            {
                "2.0.0": [("CVE-NEW", "4.0.0"), ("CVE-NEW2", "4.0.0")],
                "4.0.0": [("CVE-B", "")],
            },
            "4.0.0",
            "A later major version, 4.0.0, adds fewer advisories: CVE-B.",
        ),
        (  # the version in use already has what is left
            {
                "1.0.0": [("CVE-OLD", "")],
                "2.0.0": [("CVE-OLD", ""), ("CVE-NEW", "3.0.0")],
                "3.0.0": [("CVE-OLD", "")],
            },
            "3.0.0",
            "The next major version, 3.0.0, adds no advisories to those the version in use "
            "already has.",
        ),
        (  # the nearest line is no better, the one after it is clean
            {
                "2.0.0": [("CVE-NEW", "3.0.0"), ("CVE-NEW2", "5.0.0")],
                "3.0.0": [("CVE-NEW2", "5.0.0"), ("CVE-B", "")],
            },
            "5.0.0",
            "A later major version, 5.0.0, has no known advisories.",
        ),
    ],
)
def test_the_alternative_is_the_nearest_version_that_adds_fewest(rows, version, sentence):
    _cluster, target = _one_target("pkg:npm/x@1.0.0", "2.0.0", rows)
    assert target["targetVersion"] == "2.0.0"
    assert target["alternative"]["version"] == version
    assert target["targetWarning"].endswith(sentence)


@pytest.mark.parametrize(
    "at_alternative",
    [
        [("CVE-B", "")],  # no fewer than the target has
        [("CVE-B", ""), ("CVE-C", "")],
        [("MAL-2026-1", "")],  # malware in place of an advisory
        [("CVE-OWN", "")],  # the advisory the upgrade is for is back
        RuntimeError("database locked"),
    ],
)
def test_an_alternative_that_is_no_better_is_not_suggested(at_alternative):
    _cluster, target = _one_target(
        "pkg:npm/x@1.0.0",
        "2.0.0",
        {"2.0.0": [("CVE-NEW", "3.0.0")], "3.0.0": at_alternative},
    )
    assert target["alternative"] is None
    assert target["targetWarning"] == (
        "2.0.0 is itself affected by CVE-NEW, which is fixed in 3.0.0."
    )


def test_a_later_zero_minor_is_not_called_a_major_version():
    _cluster, target = _one_target(
        "pkg:cargo/x@0.31.1", "0.31.5", {"0.31.5": [("CVE-NEW", "0.35.5")]}
    )
    assert target["targetVersion"] == "0.31.5"
    assert target["targetWarning"].endswith(
        "A version on a later release line, 0.35.5, has no known advisories."
    )


@pytest.mark.parametrize("fix", ["", "99.99.9", "*", None, "3.9.0"])
def test_a_warning_without_a_usable_fix_says_so(fix):
    cluster, target = _one_target(
        "pkg:composer/robrichards/xmlseclibs@3.1.5",
        "4.0.0",
        {"4.0.0": [("GHSA-cw72-f8pq-h4pg", fix)]},
    )
    assert target["targetVersion"] == "4.0.0"
    assert target["alternative"] is None
    assert cluster["recommendation"].endswith(
        " 4.0.0 is itself affected by GHSA-cw72-f8pq-h4pg, and the database names no fixed version."
    )


def test_advisories_the_version_in_use_has_give_no_warning_and_no_alternative():
    """orjson 3.11.4: two leftovers are findings, one is only in the database."""
    purl = "pkg:pypi/orjson@3.11.4"
    left = [("CVE-A", "4.0.0"), ("CVE-B", "3.12.0"), ("CVE-C", "")]
    _cluster, target = _one_target(
        purl,
        "3.11.6",
        {"3.11.4": [("CVE-OWN", "3.11.6"), ("CVE-C", "")], "3.11.6": left},
        findings=[
            _vuln_finding(_id("2"), "CVE-A", purl),
            _vuln_finding(_id("3"), "CVE-B", purl, triage={"state": "not_affected"}),
        ],
    )
    assert target["targetVersion"] == "3.11.6"
    assert target["otherAdvisoriesAtTarget"] == ["CVE-A", "CVE-B", "CVE-C"]
    assert target["newAdvisoriesAtTarget"] == []
    assert target["targetWarning"] is None and target["alternative"] is None


def test_an_advisory_known_under_its_alias_is_not_new():
    purl = "pkg:npm/x@1.0.0"
    _cluster, target = _one_target(
        purl,
        "1.1.0",
        {"1.0.0": RuntimeError("locked"), "1.1.0": [("CVE-A", "1.2.0")]},
        findings=[_vuln_finding(_id("2"), "GHSA-aaaa-bbbb-cccc", purl)],
        alias_map={"ghsa-aaaa-bbbb-cccc": {"ghsa-aaaa-bbbb-cccc", "cve-a"}},
    )
    assert target["targetVersion"] == "1.1.0"
    assert target["newAdvisoriesAtTarget"] == []


@pytest.mark.parametrize(
    "rows",
    [
        # the own advisory comes back with no fix
        {"1.1.0": [("CVE-NEW", "1.2.0")], "1.2.0": [("CVE-OWN", "")]},
        # and with a fix that crosses the major version
        {"1.1.0": [("CVE-NEW", "1.2.0")], "1.2.0": [("CVE-OWN", "2.0.0")]},
        # the next lookup fails
        {"1.1.0": [("CVE-NEW", "1.2.0")], "1.2.0": RuntimeError("locked")},
        # the next version is no better, or worse
        {"1.1.0": [("CVE-NEW", "1.2.0")], "1.2.0": [("CVE-B", "")]},
        {"1.1.0": [("CVE-NEW", "1.2.0")], "1.2.0": [("MAL-2026-1", "")]},
        # fixes name each other
        {"1.1.0": [("CVE-NEW", "1.2.0")], "1.2.0": [("CVE-B", "1.1.0")]},
        # the search for a clean version reaches its bound
        {f"1.{n}.0": [("CVE-NEW", f"1.{n + 1}.0")] for n in range(1, 30)},
    ],
)
def test_the_best_version_seen_is_kept_when_a_later_one_is_no_better(rows):
    cluster, target = _one_target("pkg:npm/x@1.0.0", "1.1.0", rows)
    assert target["targetVersion"] == "1.1.0"
    assert target["targetCheck"] == "verified"
    assert target["targetCheckNote"] is None
    assert cluster["resolvesCount"] == 1
    assert target["targetWarning"] == (
        "1.1.0 is itself affected by CVE-NEW, which is fixed in 1.2.0."
    )


def test_a_move_never_returns_a_finding_to_its_affected_range():
    purl = "pkg:npm/x@1.0.0"
    ranges = [{"range": r, "status": "affected"} for r in ("vers:npm/<1.1.0", "vers:npm/1.2.0")]
    vulns = [{"id": "CVE-OWN", "affects": [{"ref": purl, "versions": ranges}]}]
    cluster, target = _one_target(purl, "1.1.0", {"1.1.0": [("CVE-NEW", "1.2.0")]}, vulns=vulns)
    assert target["targetVersion"] == "1.1.0"
    assert cluster["unresolved"] == []


@pytest.mark.parametrize(
    "purl, first, fix, expected",
    [
        ("pkg:npm/x@1.0.0", "1.1.0", "1.2.0-beta.1", "1.1.0"),
        ("pkg:npm/x@1.0.0", "1.1.0-rc.1", "1.1.0-rc.2", "1.1.0-rc.2"),
        ("pkg:pypi/x@1.0", "1.1", "1.2rc1", "1.1"),
        ("pkg:maven/g/x@1.0", "1.1", "1.2-M1", "1.1"),
        ("pkg:maven/g/x@1.0", "1.1.RELEASE", "1.2.RELEASE", "1.2.RELEASE"),
        ("pkg:golang/example.org/x@v1.0.0", "1.1.0", "1.2.0", "v1.2.0"),
        ("pkg:golang/example.org/x@v1.0.0", "1.1.0", "1.1.1-0.2026010101-abcdef", "v1.1.0"),
        ("pkg:golang/example.org/x@v1.0.0", "1.1.0", "2.0.0", "v1.1.0"),
        ("pkg:deb/debian/x@1:1.0-1", "1:1.0-2", "1:1.0-2+deb12u1", "1:1.0-2+deb12u1"),
        ("pkg:deb/debian/x@1:1.0-1", "1:1.0-2", "2:1.0-1", "1:1.0-2"),
        ("pkg:rpm/redhat/x@1.0-1", "1.0-2", "0:1.0-3", "0:1.0-3"),
        ("pkg:generic/x@1.0", "1.1", "1.2", "1.1"),
    ],
)
def test_a_new_advisory_moves_the_target_only_on_its_own_line(purl, first, fix, expected):
    def lookup(eco, looked_up):
        at_first = looked_up.rsplit("@", 1)[1].removeprefix("v") == first
        return [{"cve_id": "CVE-NEW", "fix_version": fix}] if at_first else []

    findings = [_vuln_finding(_id("1"), "CVE-OWN", purl, fixed=[first])]
    (cluster,) = build_remedy_clusters(findings, db_lookup=lookup)
    assert cluster["targetVersion"] == expected
    assert bool(cluster["targets"][0]["targetWarning"]) == (expected.removeprefix("v") == first)


def test_a_go_alternative_is_also_looked_up_under_its_module_path():
    looked_up = []

    def lookup(eco, purl):
        looked_up.append(purl)
        if purl == "pkg:golang/example.org/x@v1.1.0":
            return [{"cve_id": "CVE-NEW", "fix_version": "2.0.0"}]
        if purl == "pkg:golang/example.org/x/v2@v2.0.0":
            return [{"cve_id": "CVE-V2", "fix_version": ""}]
        return []

    purl = "pkg:golang/example.org/x@v1.0.0"
    findings = [_vuln_finding(_id("1"), "CVE-OWN", purl, fixed=["1.1.0"])]
    (cluster,) = build_remedy_clusters(findings, db_lookup=lookup)
    assert "pkg:golang/example.org/x/v2@v2.0.0" in looked_up
    assert cluster["targets"][0]["alternative"] is None


def test_a_target_two_versions_reach_warns_about_what_one_of_them_lacks():
    """1.1.0 already has CVE-NEW, 1.0.0 does not."""
    findings = [
        _vuln_finding(_id("1"), "CVE-OWN", "pkg:npm/x@1.0.0", fixed=["2.0.0"]),
        _vuln_finding(_id("1"), "CVE-OWN", "pkg:npm/x@1.1.0", fixed=["2.0.0"]),
        _vuln_finding(_id("2"), "CVE-NEW", "pkg:npm/x@1.1.0"),
    ]
    rows = {"2.0.0": [("CVE-NEW", "3.0.0")]}
    for ordered in (findings, findings[::-1]):
        (cluster,) = build_remedy_clusters(ordered, db_lookup=_database(rows))
        (target,) = cluster["targets"]
        assert target["fromVersions"] == ["1.0.0", "1.1.0"]
        assert target["newAdvisoriesAtTarget"] == ["CVE-NEW"]
        assert target["alternative"]["version"] == "3.0.0"
        assert cluster["recommendation"].count("is itself affected by") == 1


def test_a_cluster_with_two_targets_carries_both_warnings_and_true_counts():
    findings = [
        _vuln_finding(_id("1"), "CVE-1", "pkg:npm/x@1.0.0", fixed=["1.1.0"]),
        _vuln_finding(_id("2"), "CVE-2", "pkg:npm/x@2.0.0", fixed=["2.1.0"]),
    ]
    many = [(f"CVE-N{n:02}", "3.0.0" if n == 1 else "") for n in range(14)]
    rows = {"1.1.0": [("CVE-A", "")], "2.1.0": [*many, ("MAL-1", "")], "3.0.0": many + many}
    (cluster,) = build_remedy_clusters(findings, db_lookup=_database(rows))
    assert cluster["recommendation"] == (
        "Upgrade npm/x from 1.0.0 to 1.1.0 and upgrade npm/x from 2.0.0 to 2.1.0 to resolve "
        "2 findings. 1.1.0 is itself affected by CVE-A, and the database names no fixed version. "
        "2.1.0 is itself affected by MAL-1, CVE-N00 and 13 more. "
        "The next major version, 3.0.0, adds fewer advisories: CVE-N00, CVE-N01 and 12 more."
    )
    assert len(cluster["targets"][1]["newAdvisoriesAtTarget"]) == 10


def test_one_advisory_on_two_versions_gives_each_finding_its_own_target():
    findings = [
        _vuln_finding(_id("1"), "CVE-1", "pkg:npm/ws@7.4.6", fixed=["7.5.11"]),
        _vuln_finding(_id("1"), "CVE-1", "pkg:npm/ws@8.18.0", fixed=["8.21.0"]),
    ]
    apply_cluster_recommendations(findings, build_remedy_clusters(findings))
    assert [f["fix"]["recommendation"] for f in findings] == [
        "Upgrade npm/ws from 7.4.6 to 7.5.11 to resolve 1 finding.",
        "Upgrade npm/ws from 8.18.0 to 8.21.0 to resolve 1 finding.",
    ]


def test_a_finding_without_a_fix_says_when_the_database_clears_the_target():
    purl = "pkg:npm/handlebars@4.7.8"
    findings = [
        _vuln_finding(_id("2"), "CVE-2026-106444", purl),
        _vuln_finding(_id("3"), "CVE-STILL", purl),
    ]
    cluster, _target = _one_target(
        purl, "4.7.10", {"4.7.10": [("CVE-STILL", "")]}, findings=findings
    )
    assert {u["rule"]: u["reason"] for u in cluster["unresolved"]} == {
        "CVE-2026-106444": (
            "no fixed version in the database, which lists 4.7.10 as not affected"
        ),
        "CVE-STILL": "no fixed version in the database",
    }
    (unchecked,) = build_remedy_clusters(
        [_vuln_finding(_id("1"), "CVE-OWN", purl, fixed=["4.7.10"]), *findings]
    )
    assert {u["reason"] for u in unchecked["unresolved"]} == {"no fixed version in the database"}


def test_database_answers_are_remembered_until_the_database_changes(tmp_path, monkeypatch):
    from analysis_lib import search
    from vdb.lib import config as vdb_config

    index = tmp_path / "data.index.vdb7"
    index.write_bytes(b"1")
    monkeypatch.setattr(vdb_config, "VDB_BIN_INDEX", str(index))
    asked = []

    def find_vulns(ecosystem, packages, *_args):
        asked.append((packages[0]["purl"], packages[0]["version"]))
        return [], {}, {}

    monkeypatch.setattr(search, "find_vulns", find_vulns)
    findings = [_vuln_finding(_id("1"), "CVE-OWN", "pkg:npm/x@1.0.0", fixed=["1.1.0"])]
    for _ in range(3):
        build_remedy_clusters(findings, verify_with_db=True, db_state="ready")
    assert asked == [("pkg:npm/x@1.1.0", "1.1.0")]
    index.write_bytes(b"22")
    build_remedy_clusters(findings, verify_with_db=True, db_state="ready")
    assert len(asked) == 2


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
