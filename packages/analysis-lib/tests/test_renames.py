"""Tests for the upgrade advice of packages that continue under a new name."""

import copy
import io
import json
import re
from typing import Any, Dict

import pytest
from analysis_lib import Counts, VdrAnalysisKV
from analysis_lib.advisory import get_unaffected, get_version_from_detail
from analysis_lib.findings import clusters as clusters_module
from analysis_lib.findings.clusters import (
    apply_cluster_recommendations,
    build_remedy_clusters,
    record_replacements,
    replacement_details,
    saved_replacements,
    upgrade_instruction,
    verify_clusters_offline,
)
from analysis_lib.findings.decisions import finding_is_fixable, finding_matches_selectors
from analysis_lib.findings.focus_rules import evaluate_focus, load_focus_rules
from analysis_lib.findings.sarif_write import _rule_action
from analysis_lib.merge import dedupe_vdrs
from analysis_lib.output import find_next_steps, generate_console_output
from analysis_lib.prioritize import process_vuln_occ
from analysis_lib.purls import comparable_purl
from analysis_lib.renames import RENAMES, exists_under_name, rename_of
from analysis_lib.suggestions import make_version_suggestions
from analysis_lib.vex.status import _action_statement

OLD = "pkg:npm/%40cyclonedx/cdxgen"
NEW = "pkg:npm/%40cdxgen/cdxgen"
GUIDE = "https://github.com/cdxgen/cdxgen/blob/master/MIGRATING-TO-V13.md"
MOVED = (
    "The package was renamed in 13.0.0, a new major version, so the move can need changes in "
    f"your project (see {GUIDE})."
)
COMMAND = (
    "npm view @cdxgen/cdxgen@13.12.1 version && npm uninstall @cyclonedx/cdxgen "
    "&& npm install @cdxgen/cdxgen@13.12.1"
)
RENAMED = f"The package was renamed to npm/@cdxgen/cdxgen in 13.0.0 (see {GUIDE})"
NO_BETTER = (
    f"{RENAMED}, but the database names no version under the new name that resolves more of "
    "the findings of {}."
)
SHORT = (
    "Replace npm/@cyclonedx/cdxgen with npm/@cdxgen/cdxgen 13.12.1 to resolve {}, because the "
    "package was renamed in 13.0.0."
)

#: (advisory, name, first affected, first not affected, fix, range)
ROWS = [
    ("GHSA-FIXED", OLD, "12.0.0", "12.9.1", "12.9.1", "vers:npm/>=12.0.0|<12.9.1"),
    ("GHSA-FIXED", NEW, "13.0.0", "13.7.0", "13.7.0", "vers:npm/>=13.0.0|<13.7.0"),
    ("GHSA-ALL", OLD, "12.0.0", "12.9.4", "", "vers:npm/>=12.0.0|<=12.9.3"),
    ("GHSA-ALL", NEW, "13.0.0", "13.12.1", "13.12.1", "vers:npm/>=13.0.0|<13.12.1"),
    ("GHSA-LATE", OLD, "12.5.0", "12.9.4", "", "vers:npm/>=12.5.0|<=12.9.3"),
    ("GHSA-LATE", NEW, "13.0.0", "13.9.0", "13.9.0", "vers:npm/>=13.0.0|<13.9.0"),
    ("GHSA-EARLY", OLD, "12.0.0", "12.9.3", "", "vers:npm/>=12.0.0|<=12.9.2"),
    ("GHSA-EARLY", NEW, "13.0.0", "13.8.0", "13.8.0", "vers:npm/>=13.0.0|<13.8.0"),
]


def _key(version):
    return tuple(int(part) for part in version.split("."))


def _lookup(rows=ROWS):
    """The database: every row of a package for a purl without a version, and
    the rows that match for one with a version."""

    def lookup(_eco, purl):
        base, _, version = comparable_purl(purl).partition("/cdxgen")
        version = version.removeprefix("@")
        return [
            {"cve_id": rule, "fix_version": fix, "vers": vers}
            for rule, name, start, end, fix, vers in rows
            if comparable_purl(name) == f"{base}/cdxgen"
            and (not version or _key(start) <= _key(version) < _key(end))
        ]

    return lookup


def _findings(*purls, rows=ROWS):
    lookup = _lookup(rows)
    findings = []
    for purl in purls:
        for row in lookup("npm", purl):
            doc = {
                "id": f"dsf1:{len(findings):064d}",
                "category": "vulnerability",
                "rule": row["cve_id"],
                "components": [purl],
            }
            if row["fix_version"]:
                doc["fix"] = {"fixed_versions": [row["fix_version"]]}
            findings.append(doc)
    return findings


def _cluster(*versions, rows=ROWS, **kwargs):
    findings = _findings(*(f"{OLD}@{v}" for v in versions), rows=rows)
    (cluster,) = build_remedy_clusters(findings, db_lookup=_lookup(rows), **kwargs)
    assert_no_impossible_version(cluster)
    return cluster


def assert_no_impossible_version(document):
    """The old name never goes with a version of the new one."""
    text = document if isinstance(document, str) else json.dumps(document)
    assert not re.search(r"cyclonedx/cdxgen(@| | to )v?1[3-9]\.", text), text


def test_every_rename_is_complete_and_names_two_packages_of_one_ecosystem():
    for rename in RENAMES:
        assert rename.old != rename.new
        assert rename.old == comparable_purl(rename.old)
        assert rename.new == comparable_purl(rename.new)
        assert rename.old.split("/")[0] == rename.new.split("/")[0]
        assert rename.source.startswith("https://")
        # A chain would send a user to a name that ended as well.
        assert rename_of(rename.new) is None


@pytest.mark.parametrize("purl", [OLD, f"{OLD}@12.0.0", "pkg:npm/@cyclonedx/cdxgen@12.0.0"])
def test_a_rename_is_found_with_and_without_a_version(purl):
    rename = rename_of(purl)
    assert rename is not None and rename.new == "pkg:npm/@cdxgen/cdxgen"


@pytest.mark.parametrize(
    "purl",
    [NEW, "pkg:npm/cdxgen@12.0.0", "pkg:npm/%40cyclonedx/cdxgen-plugins-bin", "pkg:npm/", ""],
)
def test_other_packages_have_no_rename(purl):
    assert rename_of(purl) is None
    assert exists_under_name(purl, "13.7.0")


@pytest.mark.parametrize(
    "version, exists",
    [
        ("12.9.3", True),
        ("v12.9.3", True),
        ("12.99.0", True),
        ("13.0.0-beta.1", False),
        ("13.0.0", False),
        ("v13.7.0", False),
        ("14.0.0", False),
    ],
)
def test_the_old_name_ends_before_the_first_version_of_the_new(version, exists):
    assert exists_under_name(f"{OLD}@12.0.0", version) is exists


@pytest.mark.parametrize(
    "version, count, step",
    [
        (
            "12.0.0",
            3,
            " A smaller step under the old name is 12.9.3, which leaves 1 of the 3 findings open "
            "and is also affected by GHSA-LATE.",
        ),
        (
            "12.9.0",
            4,
            " A smaller step under the old name is 12.9.3, which leaves 2 of the 4 findings open.",
        ),
        ("12.9.3", 2, ""),
    ],
)
def test_the_new_name_is_the_target_when_the_old_one_leaves_findings_open(version, count, step):
    cluster = _cluster(version)
    (target,) = cluster["targets"]
    assert target["targetVersion"] == "13.12.1"
    assert target["replacement"]["package"] == "pkg:npm/@cdxgen/cdxgen"
    assert target["replacement"]["source"] == GUIDE
    assert target["targetCheck"] == "verified"
    assert cluster["package"] == "pkg:npm/@cyclonedx/cdxgen"
    # 13.12.1 is no version of the cluster's package.
    assert cluster["targetVersion"] is None
    assert cluster["crossesMajor"] == "yes"
    assert cluster["resolvesCount"] == count and cluster["unresolved"] == []
    assert cluster["upgradeCommand"] == COMMAND
    assert target["targetWarning"] == MOVED + step
    assert cluster["recommendation"] == (
        f"Replace npm/@cyclonedx/cdxgen {version} with npm/@cdxgen/cdxgen 13.12.1 to resolve "
        f"{count} findings. {MOVED}{step}"
    )


def test_todays_advice_stays_when_the_old_name_has_a_version_that_resolves_everything():
    rows = [row for row in ROWS if row[0] == "GHSA-FIXED"]
    cluster = _cluster("12.9.0", rows=rows)
    assert cluster["targetVersion"] == "12.9.1"
    assert cluster["targets"][0].get("replacement") is None
    assert cluster["upgradeCommand"] == "npm install @cyclonedx/cdxgen@12.9.1"
    assert cluster["recommendation"] == (
        "Upgrade npm/@cyclonedx/cdxgen from 12.9.0 to 12.9.1 to resolve 1 finding."
    )


#: An advisory that names a version of the new name as the fix of the old
#: one, in a second range that no version of the old name is in.
MISNAMED = [
    ("GHSA-WRONG", OLD, "12.0.0", "12.9.1", "12.9.1", "vers:npm/>=12.0.0|<12.9.1"),
    ("GHSA-WRONG", OLD, "13.0.0", "13.7.0", "13.7.0", "vers:npm/>=13.0.0|<13.7.0"),
]


def test_a_fix_that_was_never_published_under_the_old_name_is_never_followed():
    findings = _findings(f"{OLD}@12.9.0", rows=MISNAMED)
    findings[0]["fix"]["fixed_versions"] = ["13.7.0", "12.9.1"]
    (cluster,) = build_remedy_clusters(findings, db_lookup=_lookup(MISNAMED))
    assert cluster["targetVersion"] == "12.9.1"
    assert_no_impossible_version(cluster)

    # With the wrong version as the only fix there is no target at all.
    findings[0]["fix"]["fixed_versions"] = ["13.7.0"]
    (cluster,) = build_remedy_clusters(findings, db_lookup=_lookup(MISNAMED[1:]))
    assert cluster["targets"] == [] and cluster["upgradeCommand"] is None
    assert cluster["unresolvedCount"] == 1
    assert_no_impossible_version(cluster)


def test_a_misnamed_fix_is_no_moved_target_no_alternative_and_no_smaller_step():
    # 12.9.1 has a new advisory whose only fix is a version of the new name.
    rows = [
        *MISNAMED,
        ("GHSA-NEXT", OLD, "12.9.1", "12.9.4", "13.7.0", "vers:npm/>=12.9.1|<13.7.0"),
    ]
    cluster = _cluster("12.9.0", rows=rows)
    (target,) = cluster["targets"]
    assert target["targetVersion"] == "12.9.1"
    assert target.get("alternative") is None

    # The same advisories, with one that only the new name fixes.
    cluster = _cluster("12.9.0", rows=[*ROWS, *MISNAMED])
    (step,) = cluster["targets"][0]["replacement"]["smallerSteps"]
    assert step["version"] == "12.9.3"


def test_a_misnamed_fix_reaches_no_text_of_the_vdr():
    entries = _entries(f"{OLD}@12.9.0", rows=MISNAMED)
    # What the advisory readers leave of an advisory whose only fix is 13.7.0,
    # and an entry that still carries that version.
    wrong = {**copy.deepcopy(entries[0]), "id": "GHSA-ONLY", "recommendation": ""}
    wrong["fixed_location"] = "13.7.0"
    vdrs = make_version_suggestions([*entries, wrong], "js", _lookup(MISNAMED))
    assert [v["recommendation"] for v in vdrs] == [
        "Update to version 12.9.1. " + NO_BETTER.format("12.9.0"),
        "No recommendation found for GHSA-ONLY. Updating to version 12.9.1 is recommended "
        "nonetheless in order to address additional vulnerabilities identified for this package. "
        + NO_BETTER.format("12.9.0"),
    ]


def test_the_advisory_readers_drop_a_fix_of_the_new_name():
    row = {"matched_by": f"{OLD}@12.9.0", "fix_version": "13.7.0"}
    assert "13.7.0" not in str(get_unaffected(row))
    detail = "Upgrade to 13.7.0"
    assert get_version_from_detail(detail, "12.9.0", f"{OLD}@12.9.0") in ("", None)


def test_the_target_comes_from_the_database_rows_of_the_new_name():
    rows = [
        (*row[:3], "13.20.0", "13.20.0", "vers:npm/<13.20.0")
        if row[:2] == ("GHSA-ALL", NEW)
        else row
        for row in ROWS
    ]
    assert _cluster("12.9.3", rows=rows)["targets"][0]["targetVersion"] == "13.20.0"


def test_a_target_with_an_advisory_of_its_own_moves_or_warns():
    own = ("GHSA-OWN", NEW, "13.12.1", "13.12.2", "13.12.2", "vers:npm/>=13.12.1|<13.12.2")
    target = _cluster("12.9.3", rows=[*ROWS, own])["targets"][0]
    assert target["targetVersion"] == "13.12.2" and target["targetCheck"] == "moved"
    assert target["targetWarning"] == MOVED

    unfixed = ("GHSA-OWN", NEW, "13.12.1", "14.0.0", "", "vers:npm/>=13.12.1")
    target = _cluster("12.9.3", rows=[*ROWS, unfixed])["targets"][0]
    assert target["targetVersion"] == "13.12.1"
    assert target["newAdvisoriesAtTarget"] == ["GHSA-OWN"]
    assert target["targetWarning"].startswith(MOVED + " 13.12.1 is itself affected by GHSA-OWN")


def test_an_advisory_without_a_row_for_the_new_name_stays_unresolved():
    rows = [row for row in ROWS if row[:2] != ("GHSA-LATE", NEW)]
    cluster = _cluster("12.9.3", rows=rows)
    assert cluster["resolvedRules"] == ["GHSA-ALL"]
    (left,) = cluster["unresolved"]
    assert left["rule"] == "GHSA-LATE"
    assert left["reason"] == (
        "no fixed version in the database, which lists npm/@cdxgen/cdxgen 13.12.1 as not affected"
    )


def test_no_fix_under_the_new_name_gives_a_note_and_no_target():
    rows = [row for row in ROWS if row[1] == OLD]
    cluster = _cluster("12.9.3", rows=rows)
    assert cluster["targets"] == [] and cluster["unresolvedCount"] == 2
    assert cluster["renameNote"] == NO_BETTER.format("12.9.3")
    assert cluster["renameNote"] in cluster["recommendation"]


def test_versions_in_use_share_the_new_target_and_name_where_a_step_starts():
    cluster = _cluster("12.0.0", "12.9.3")
    (target,) = cluster["targets"]
    assert target["fromVersions"] == ["12.0.0", "12.9.3"]
    assert target["resolvesCount"] == 5
    assert "A smaller step from 12.0.0 under the old name is 12.9.3" in target["targetWarning"]


def test_the_old_and_the_new_name_in_one_project_keep_their_own_clusters():
    findings = _findings(f"{OLD}@12.9.3", f"{NEW}@13.8.0")
    clusters = {c["package"]: c for c in build_remedy_clusters(findings, db_lookup=_lookup())}
    assert len(clusters) == 2
    assert clusters["pkg:npm/@cdxgen/cdxgen"]["upgradeCommand"] == (
        "npm install @cdxgen/cdxgen@13.12.1"
    )
    assert clusters["pkg:npm/@cyclonedx/cdxgen"]["upgradeCommand"] == COMMAND


def test_one_finding_that_names_both_packages_is_advised_for_each():
    finding = {
        "id": "dsf1:" + "1" * 64,
        "category": "vulnerability",
        "rule": "GHSA-ALL",
        "components": [f"{OLD}@12.9.3", f"{NEW}@13.8.0"],
        "fix": {"fixed_versions": ["13.12.1"]},
    }
    versions = [{"version": "13.12.1", "status": "unaffected"}]
    vulns = [{"id": "GHSA-ALL", "affects": [{"ref": f"{NEW}@13.8.0", "versions": versions}]}]
    clusters = build_remedy_clusters([finding], vulns=vulns, db_lookup=_lookup())
    assert_no_impossible_version(clusters)
    by_package = {c["package"]: c for c in clusters}
    assert by_package["pkg:npm/@cdxgen/cdxgen"]["targetVersion"] == "13.12.1"
    assert by_package["pkg:npm/@cyclonedx/cdxgen"]["targets"][0]["replacement"]


def _declared(*paths):
    return [
        {
            "direct": len(path) == 1,
            "dependencyPath": path,
            "unit": None,
            "handle": "project:js/root",
        }
        for path in paths
    ]


def test_a_transitive_copy_gets_an_override_alias_and_no_command():
    purl = f"{OLD}@12.9.3"
    declared = {comparable_purl(purl): _declared(["pkg:npm/bom-tool@2.1.0", purl])}
    cluster = _cluster("12.9.3", declarations_by_comparable=declared)
    (target,) = cluster["targets"]
    assert target["upgradeCommand"] is None
    assert target["upgradeNote"] == (
        'Transitive: map "@cyclonedx/cdxgen" to "npm:@cdxgen/cdxgen@13.12.1" (npm "overrides", '
        'yarn "resolutions", pnpm "pnpm.overrides") instead of installing it, '
        "once npm has that version."
    )
    assert cluster["recommendation"].startswith(
        "Override npm/@cyclonedx/cdxgen 12.9.3 with npm/@cdxgen/cdxgen 13.12.1 or upgrade direct "
        "parent npm/bom-tool@2.1.0 to a version that uses it, to resolve 2 findings."
    )


def test_a_direct_and_transitive_copy_gets_the_command_and_the_override():
    purl = f"{OLD}@12.9.3"
    declared = {comparable_purl(purl): _declared([purl], ["pkg:npm/bom-tool@2.1.0", purl])}
    (target,) = _cluster("12.9.3", declarations_by_comparable=declared)["targets"]
    assert target["upgradeCommand"] == COMMAND
    assert '"npm:@cdxgen/cdxgen@13.12.1"' in target["upgradeNote"]
    assert "override the copies under direct parent" in target["recommendation"]


@pytest.mark.parametrize(
    "old, new, version",
    [
        ("pkg:npm/a%3Bid", "pkg:npm/b", "1.0.0"),
        ("pkg:npm/a", "pkg:npm/b%3Bid", "1.0.0"),
        ("pkg:npm/a", "pkg:npm/-rf", "1.0.0"),
        ("pkg:npm/a", "pkg:npm/b", "$(id)"),
    ],
)
@pytest.mark.parametrize("dependency_type", ["direct", "transitive", "both"])
def test_a_replacement_refuses_unsafe_names_and_versions(old, new, version, dependency_type):
    command, note = upgrade_instruction(
        old, version, dependency_type=dependency_type, replaced_by=new
    )
    assert command is None and note is not None and "naming rules" in note


def test_other_ecosystems_get_a_sentence_instead_of_a_command():
    # Without it an entry for one would get a command that installs a version
    # of the new name under the old one.
    assert upgrade_instruction("pkg:pypi/a", "2.0", replaced_by="pkg:pypi/b") == (
        None,
        "Replace a with b 2.0.",
    )


def _raises(_eco, _purl):
    raise OSError("disk")


def test_a_failed_lookup_keeps_the_old_advice_and_says_what_was_not_checked():
    findings = _findings(f"{OLD}@12.9.0")
    (cluster,) = build_remedy_clusters(findings, db_lookup=_raises)
    assert cluster["targetVersion"] == "12.9.1"
    assert cluster["targetCheck"] == "unverified"
    assert cluster["renameNote"] == (
        f"{RENAMED}, but no version under the new name was checked: the database lookup failed."
    )
    assert_no_impossible_version(cluster)


def test_a_missing_database_without_a_saved_answer_says_so(monkeypatch):
    monkeypatch.setattr(clusters_module, "database_status", lambda: "missing")
    findings = _findings(f"{OLD}@12.9.3")
    (cluster,) = build_remedy_clusters(findings, verify_with_db=True)
    assert cluster["targets"] == [] and cluster["unresolvedCount"] == 2
    assert "vulnerability database missing" in cluster["renameNote"]


def _saved(*versions):
    findings = _findings(*(f"{OLD}@{v}" for v in versions))
    clusters = build_remedy_clusters(findings, db_lookup=_lookup())
    apply_cluster_recommendations(findings, clusters)
    return findings, clusters


def test_a_saved_scan_repeats_the_advice_without_a_database(monkeypatch):
    findings, (before,) = _saved("12.0.0", "12.9.3")
    for finding in findings:
        assert finding["fix"]["recommendation"] == (
            "Replace npm/@cyclonedx/cdxgen 12.0.0, 12.9.3 with npm/@cdxgen/cdxgen 13.12.1 to "
            f"resolve {finding['rule']}, because the package was renamed in 13.0.0."
        )
    monkeypatch.setattr(clusters_module, "database_status", lambda: "missing")
    (after,) = build_remedy_clusters(findings, verify_with_db=True)
    assert after["recommendation"] == before["recommendation"]
    assert after["upgradeCommand"] == before["upgradeCommand"]
    assert after["targets"][0]["replacement"] == before["targets"][0]["replacement"]
    assert after["targetCheck"] == "unverified"


@pytest.mark.parametrize(
    "change",
    [
        {"package": "pkg:npm/elsewhere"},
        {"version": "$(id)"},
        {"version": "12.9.3"},
        {"version": 13},
    ],
)
def test_a_saved_answer_that_does_not_fit_the_table_is_ignored(change):
    findings, _ = _saved("12.9.3")
    findings = copy.deepcopy(findings)
    for finding in findings:
        finding["fix"]["replacement"].update(change)
    (cluster,) = build_remedy_clusters(findings)
    assert cluster["targets"] == []


def test_the_offline_check_looks_up_the_new_name():
    looked_up = []

    def lookup(eco, purl):
        looked_up.append(purl)
        return _lookup()(eco, purl)

    cluster = _cluster("12.9.3")
    (row,) = verify_clusters_offline([cluster], db_lookup=lookup)
    assert row["ok"] is True
    assert looked_up == ["pkg:npm/@cdxgen/cdxgen@13.12.1"]


def _entries(*purls, rows=ROWS):
    entries = []
    for purl in purls:
        for row in _lookup(rows)("npm", purl):
            fix = row["fix_version"]
            versions = [{"range": row["vers"], "status": "affected"}]
            if fix:
                versions.append({"version": fix, "status": "unaffected"})
            entries.append(
                {
                    "id": row["cve_id"],
                    "bom-ref": f"{row['cve_id']}/{purl}",
                    "matched_by": purl,
                    "purl_prefix": purl.rsplit("@", 1)[0],
                    "fixed_location": fix,
                    "recommendation": f"Update to version {fix}." if fix else "",
                    "affects": [{"ref": purl, "versions": versions}],
                }
            )
    return entries


@pytest.mark.parametrize("version", ["12.0.0", "12.9.0", "12.9.3"])
def test_the_vdr_gives_the_advice_of_the_cluster(version):
    vdrs = make_version_suggestions(_entries(f"{OLD}@{version}"), "js", _lookup())
    for vdr in vdrs:
        assert vdr["recommendation"] == SHORT.format(vdr["id"])
        # The entry's own fix stays a version of the old name.
        assert not vdr["fixed_location"].startswith("13")


def test_a_failed_lookup_leaves_the_vdr_with_the_old_names_advice():
    vdrs = make_version_suggestions(_entries(f"{OLD}@12.9.0"), "js", _raises)
    assert_no_impossible_version(vdrs)
    note = f"{RENAMED}, but no version under the new name was checked: the database lookup failed."
    assert all(v["recommendation"].endswith(f" {note}") for v in vdrs)
    assert all("cdxgen/cdxgen 13" not in v["recommendation"] for v in vdrs)


def test_a_merged_vdr_entry_names_the_advice_for_both_names():
    entries = _entries(f"{OLD}@12.9.3", f"{NEW}@13.8.0")
    vdrs = dedupe_vdrs(make_version_suggestions(entries, "js", _lookup()))
    (merged,) = [v for v in vdrs if v["id"] == "GHSA-ALL"]
    text = merged["recommendation"]
    assert "For npm/@cyclonedx/cdxgen 12.9.3: Replace npm/@cyclonedx/cdxgen with" in text
    assert "For npm/@cdxgen/cdxgen 13.8.0: Update to version 13.12.1" in text


def test_sarif_and_vex_name_the_replacement_and_not_the_old_names_fix():
    findings, _ = _saved("12.9.0", "12.9.3")
    fixed = next(f for f in findings if f["rule"] == "GHSA-FIXED")
    assert fixed["fix"]["fixed_versions"] == ["12.9.1"]
    assert "Replace npm/@cyclonedx/cdxgen" in _action_statement(fixed)
    other = copy.deepcopy(fixed)
    other["fix"]["recommendation"] += " Other."
    assert "12.9.1" not in _rule_action([fixed, other], None)


@pytest.mark.parametrize("smaller", [5, "x", {"a": 1}, None, [7], [{"fromVersion": 1}]])
def test_smaller_steps_of_a_wrong_type_are_ignored(smaller):
    findings, _ = _saved("12.9.0")
    for finding in findings:
        finding["fix"]["replacement"]["smallerSteps"] = smaller
    (cluster,) = build_remedy_clusters(findings)
    assert cluster["targets"][0]["targetWarning"] == MOVED
    details = replacement_details(findings[0])
    assert details is not None and details["smallerSteps"] == []


@pytest.mark.parametrize(
    "change",
    [
        {"openCount": -1},
        {"openCount": True},
        {"openCount": 5},
        {"openCount": 2.0},
        {"findingsCount": 10**30},
        {"version": "13.7.0"},
        {"version": "$(id)"},
        {"version": None},
    ],
)
def test_a_smaller_step_with_an_impossible_value_is_ignored(change):
    findings, _ = _saved("12.9.0")
    for finding in findings:
        finding["fix"]["replacement"]["smallerSteps"][0].update(change)
    (cluster,) = build_remedy_clusters(findings)
    assert cluster["targets"][0]["targetWarning"] == MOVED


@pytest.mark.parametrize("named", [5, {"a": 1}, ["[x](http://e)\n", 7, "B" * 3000]])
def test_new_advisories_that_are_no_ids_are_ignored(named):
    findings, _ = _saved("12.9.0")
    for finding in findings:
        finding["fix"]["replacement"]["smallerSteps"][0]["newAdvisories"] = named
    (cluster,) = build_remedy_clusters(findings)
    assert cluster["targets"][0]["targetWarning"].endswith("leaves 2 of the 4 findings open.")


def test_an_old_target_names_the_fix_its_own_advisory_has_under_the_new_name():
    rows = [
        ROWS[0],
        ROWS[1],
        ("GHSA-LATE", OLD, "12.9.1", "12.9.4", "", "vers:npm/>=12.9.1|<=12.9.3"),
        ("GHSA-LATE", NEW, "13.0.0", "13.9.0", "13.9.0", "vers:npm/>=13.0.0|<13.9.0"),
    ]
    warning = (
        "12.9.1 is itself affected by GHSA-LATE, which is fixed in npm/@cdxgen/cdxgen 13.9.0. "
        f"The package was renamed in 13.0.0 (see {GUIDE})."
    )
    cluster = _cluster("12.0.0", rows=rows)
    assert cluster["targetVersion"] == "12.9.1"
    assert cluster["targets"][0]["targetWarning"] == warning
    (vdr,) = make_version_suggestions(_entries(f"{OLD}@12.0.0", rows=rows), "js", _lookup(rows))
    assert vdr["recommendation"] == f"Update to version 12.9.1. {warning}"


def test_an_advisory_counted_as_open_is_not_named_as_new_as_well():
    # 12.9.3 keeps GHSA-LATE open for 12.9.0, and adds it for 12.0.0.
    text = _cluster("12.0.0", "12.9.0")["targets"][0]["targetWarning"]
    assert text == (
        f"{MOVED} A smaller step from 12.0.0, 12.9.0 under the old name is 12.9.3, which leaves "
        "3 of the 7 findings open."
    )


def test_a_note_names_the_version_in_use_it_is_about():
    rows = [
        ("GHSA-A", OLD, "12.0.0", "12.5.0", "", "vers:npm/>=12.0.0|<12.5.0"),
        ("GHSA-LATE", OLD, "12.9.0", "12.9.4", "", "vers:npm/>=12.9.0|<=12.9.3"),
        ("GHSA-LATE", NEW, "13.0.0", "13.9.0", "13.9.0", "vers:npm/>=13.0.0|<13.9.0"),
    ]
    cluster = _cluster("12.0.0", "12.9.0", rows=rows)
    note = (
        "The database names no version under the new name that resolves more of the findings of "
        "12.0.0."
    )
    assert cluster["renameNote"] == note
    assert cluster["recommendation"].endswith(f"{MOVED} {note}")
    assert note not in (cluster["targets"][0]["targetWarning"] or "")


def test_the_old_name_stays_when_the_new_one_resolves_only_as_many_findings():
    # Each name fixes one of the two advisories.
    rows = [
        ("GHSA-FIXED", OLD, "12.0.0", "12.9.1", "12.9.1", "vers:npm/>=12.0.0|<12.9.1"),
        ("GHSA-FIXED", NEW, "13.0.0", "14.0.0", "", "vers:npm/>=13.0.0"),
        ("GHSA-LATE", OLD, "12.0.0", "12.9.4", "", "vers:npm/>=12.0.0|<=12.9.3"),
        ("GHSA-LATE", NEW, "13.0.0", "13.9.0", "13.9.0", "vers:npm/>=13.0.0|<13.9.0"),
    ]
    cluster = _cluster("12.0.0", rows=rows)
    assert cluster["targetVersion"] == "12.9.1"
    assert cluster["renameNote"] == NO_BETTER.format("12.0.0")
    vdrs = make_version_suggestions(_entries(f"{OLD}@12.0.0", rows=rows), "js", _lookup(rows))
    assert [v["recommendation"].split(".  ")[0].split(" The package")[0] for v in vdrs] == [
        "Update to version 12.9.1.",
        "No recommendation found for GHSA-LATE. Updating to version 12.9.1 is recommended "
        "nonetheless in order to address additional vulnerabilities identified for this package.",
    ]
    assert all(v["recommendation"].endswith(NO_BETTER.format("12.0.0")) for v in vdrs)


#: GHSA-STAYS has a fix under the new name for one range and still matches the
#: version that fixes the rest.
STAYS = [
    *ROWS,
    ("GHSA-STAYS", OLD, "12.0.0", "12.9.4", "", "vers:npm/>=12.0.0|<=12.9.3"),
    ("GHSA-STAYS", NEW, "13.0.0", "13.2.0", "13.2.0", "vers:npm/>=13.0.0|<13.2.0"),
    ("GHSA-STAYS", NEW, "13.12.0", "14.0.0", "", "vers:npm/>=13.12.0"),
]


def test_an_advisory_still_open_at_the_new_target_is_not_resolved():
    cluster = _cluster("12.9.3", rows=STAYS)
    assert cluster["resolvedRules"] == ["GHSA-ALL", "GHSA-LATE"]
    assert [u["rule"] for u in cluster["unresolved"]] == ["GHSA-STAYS"]
    vdrs = make_version_suggestions(_entries(f"{OLD}@12.9.3", rows=STAYS), "js", _lookup(STAYS))
    assert {v["id"]: v["recommendation"] for v in vdrs} == {
        "GHSA-ALL": SHORT.format("GHSA-ALL"),
        "GHSA-LATE": SHORT.format("GHSA-LATE"),
        "GHSA-STAYS": "No recommendation found for GHSA-STAYS. Replacing npm/@cyclonedx/cdxgen "
        "with npm/@cdxgen/cdxgen 13.12.1 is recommended nonetheless for the other advisories of "
        "this package, because it was renamed in 13.0.0. The database still lists the new "
        "version as affected by GHSA-STAYS.",
    }


def test_a_fix_only_the_old_name_records_counts_when_the_new_target_is_clean():
    rows = [row for row in ROWS if row[:2] != ("GHSA-FIXED", NEW)]
    cluster = _cluster("12.9.0", rows=rows)
    assert "GHSA-FIXED" in cluster["resolvedRules"] and cluster["unresolved"] == []


def test_a_fix_below_the_first_version_of_the_new_name_is_no_target():
    rows = [
        ("GHSA-ALL", OLD, "12.0.0", "12.9.4", "", "vers:npm/>=12.0.0|<=12.9.3"),
        ("GHSA-ALL", NEW, "12.0.0", "12.9.4", "12.9.4", "vers:npm/>=12.0.0|<12.9.4"),
    ]
    assert _cluster("12.9.3", rows=rows)["targets"] == []


def test_the_new_name_can_list_the_advisory_under_an_alias():
    rows = [("CVE-2026-1", *row[1:]) if row[:2] == ("GHSA-ALL", NEW) else row for row in ROWS]
    # Only the row's own id leads to the finding's.
    aliases = {"cve-2026-1": {"ghsa-all"}}
    assert _cluster("12.9.3", rows=rows, alias_map=aliases)["unresolved"] == []
    assert _cluster("12.9.3", rows=rows)["unresolvedCount"] == 1


def _step(rows, *, malware=(), version="12.9.0"):
    """The smaller step for the advisories of ``version``."""

    def lookup(eco, purl):
        return [
            {**row, "is_malware": row["cve_id"] in malware} for row in _lookup(rows)(eco, purl)
        ]

    findings = _findings(f"{OLD}@{version}", rows=rows)
    (cluster,) = build_remedy_clusters(findings, db_lookup=lookup)
    steps = cluster["targets"][0]["replacement"]["smallerSteps"]
    return steps[0] if steps else None


def _step_version(step):
    assert step is not None
    return step["version"]


def test_a_smaller_step_is_never_a_malicious_or_a_prerelease_version():
    assert _step_version(_step(ROWS)) == "12.9.3"
    # 12.9.3 has fewer advisories than 12.9.1 even with the malicious one.
    evil = [
        ("GHSA-EARLY2", OLD, "12.0.0", "12.9.3", "", "vers:npm/>=12.0.0|<=12.9.2"),
        ("GHSA-EARLY2", NEW, "13.0.0", "13.8.0", "13.8.0", "vers:npm/>=13.0.0|<13.8.0"),
        ("GHSA-EVIL", OLD, "12.9.3", "12.9.4", "", "vers:npm/12.9.3"),
    ]
    assert _step_version(_step([*ROWS, *evil])) == "12.9.3"
    assert _step_version(_step([*ROWS, *evil], malware={"GHSA-EVIL"})) == "12.9.1"
    beta = [
        ("GHSA-FIXED", OLD, "12.0.0", "12.9.1", "12.9.1-beta.1", "vers:npm/<12.9.1-beta.1"),
        *ROWS[1:4],
    ]
    findings = _findings(f"{OLD}@12.9.0", rows=beta)

    def lookup(eco, purl):
        # The pre-release resolves GHSA-FIXED and leaves GHSA-ALL open.
        if purl.endswith("@12.9.1-beta.1"):
            return [{"cve_id": "GHSA-ALL", "fix_version": "", "vers": ""}]
        rows = _lookup(beta)(eco, purl)
        return [{**row, "vers": "" if not row["fix_version"] else row["vers"]} for row in rows]

    (cluster,) = build_remedy_clusters(findings, db_lookup=lookup)
    assert cluster["targets"][0]["replacement"]["smallerSteps"] == []


def test_the_best_smaller_step_wins_and_the_lowest_of_two_equal_ones():
    # 12.9.3 has two advisories that 12.9.1 has not.
    extra = [
        (rule, OLD, "12.9.2", "12.9.4", "", "vers:npm/>=12.9.2|<=12.9.3")
        for rule in ("GHSA-X1", "GHSA-X2")
    ]
    assert _step_version(_step([*ROWS, *extra])) == "12.9.1"
    # With one more, 12.9.3 is as good as 12.9.1.
    assert _step_version(_step([*ROWS, extra[0]])) == "12.9.1"


def test_a_finding_that_names_both_packages_keeps_the_replacement():
    finding: Dict[str, Any] = {
        "id": "dsf1:" + "1" * 64,
        "category": "vulnerability",
        "rule": "GHSA-ALL",
        "components": [f"{OLD}@12.9.3", f"{NEW}@13.8.0"],
        "fix": {"fixed_versions": ["13.12.1"]},
    }
    versions = [{"version": "13.12.1", "status": "unaffected"}]
    vulns = [{"id": "GHSA-ALL", "affects": [{"ref": f"{NEW}@13.8.0", "versions": versions}]}]
    clusters = build_remedy_clusters([finding], vulns=vulns, db_lookup=_lookup())
    apply_cluster_recommendations([finding], clusters)
    assert finding["fix"]["replacement"]["version"] == "13.12.1"
    assert finding["fix"]["recommendation"] == (
        "Upgrade npm/@cdxgen/cdxgen from 13.8.0 to 13.12.1 to resolve 1 finding. Replace "
        "npm/@cyclonedx/cdxgen 12.9.3 with npm/@cdxgen/cdxgen 13.12.1 to resolve GHSA-ALL, "
        "because the package was renamed in 13.0.0."
    )


def _focus_rule(finding):
    return evaluate_focus([finding], load_focus_rules()).by_index[0].rule


def test_a_critical_finding_fixed_only_under_the_new_name_is_critical_fixable():
    rows = [row for row in ROWS if row[0] == "GHSA-ALL"]
    (finding,) = _findings(f"{OLD}@12.9.3", rows=rows)
    finding["severity"] = "critical"
    other = {**copy.deepcopy(finding), "components": ["pkg:npm/left-pad@1.0.0"]}
    before = copy.deepcopy(other)
    assert not finding_is_fixable(finding)
    unfixed = _focus_rule(finding)
    record_replacements([finding, other], db_lookup=_lookup(rows))
    assert finding_is_fixable(finding)
    assert "recommendation" not in finding["fix"]
    assert (unfixed, _focus_rule(finding)) == ("no-matching-rule", "critical-fixable")
    # A package outside the table is left as it was.
    assert other == before and not finding_is_fixable(other)


def test_no_replacement_means_no_fix_for_the_focus_rules():
    rows = [ROWS[2]]
    (finding,) = _findings(f"{OLD}@12.9.3", rows=rows)
    record_replacements([finding], db_lookup=_lookup(rows))
    assert not finding_is_fixable(finding)


@pytest.mark.parametrize("rows", [ROWS, STAYS])
@pytest.mark.parametrize("versions", [("12.0.0",), ("12.9.3",), ("12.0.0", "12.9.0", "12.9.3")])
def test_no_entry_repeats_a_sentence(rows, versions):
    purls = [f"{OLD}@{v}" for v in versions] + [f"{NEW}@13.8.0"]
    findings = _findings(*purls, rows=rows)
    clusters = build_remedy_clusters(findings, db_lookup=_lookup(rows))
    apply_cluster_recommendations(findings, clusters)
    vdrs = dedupe_vdrs(make_version_suggestions(_entries(*purls, rows=rows), "js", _lookup(rows)))
    texts = [c["recommendation"] for c in clusters]
    texts += [f["fix"].get("recommendation", "") for f in findings if f.get("fix")]
    texts += [v["recommendation"] for v in vdrs]
    for text in texts:
        sentences = re.split(r"(?<=\.) (?=[A-Z])", text)
        assert len(sentences) == len(set(sentences)), text


def _console_text(renderable):
    from rich.console import Console

    console = Console(width=220, record=True, file=io.StringIO())
    console.print(renderable)
    return console.export_text()


def test_the_console_table_and_the_next_step_name_the_replacement():
    findings, _ = _saved("12.0.0", "12.9.3")
    replacements = saved_replacements(findings)
    assert replacements == {"pkg:npm/@cyclonedx/cdxgen": "npm/@cdxgen/cdxgen 13.12.1"}
    vdrs = []
    for entry in _entries(f"{OLD}@12.0.0"):
        entry["ratings"] = [{"severity": "high", "score": 7.5}]
        entry["insights"] = []
        vdrs.append(entry)
    options = VdrAnalysisKV("js", [], {}, {}, True, {}, False)
    rows, table = generate_console_output(
        vdrs, {}, {v["bom-ref"] for v in vdrs}, options, None, replacements
    )
    text = _console_text(table)
    assert "npm/@cdxgen/cdxgen 13.12.1" in text and "12.9.1" not in text
    assert {row["replacement"] for group in rows.values() for row in group} == {
        "npm/@cdxgen/cdxgen 13.12.1"
    }
    step = find_next_steps(
        OLD, ["GHSA-ALL"], [], "12.9.1", {}, {}, {}, {}, {}, {}, {}, {}, None, "npm/b 2.0"
    )["next_step_str"]
    assert step.startswith("Replace the package with [bold]npm/b 2.0[/bold], its new name")


def _analysed(fix):
    occurrence = {
        "id": "GHSA-FIXED",
        "problem_type": "CWE-20",
        "severity": "HIGH",
        "short_description": "# Title\nText",
        "matched_by": f"{OLD}@12.9.0",
        "package_issue": {
            "affected_location": {"package": "cdxgen", "version": "12.9.0"},
            "fixed_location": fix,
        },
    }
    aliases = {f"cdxgen:{OLD}@12.9.0": f"{OLD}@12.9.0"}
    options = VdrAnalysisKV("js", [], {}, aliases, True, {}, False)
    _counts, _group, vuln = process_vuln_occ({}, {}, [], [], options, {}, [], occurrence, Counts())
    return {key: vuln[key] for key in ("affects", "fixed_location", "recommendation")}


def test_the_vulnerability_analysis_drops_a_fix_of_the_new_name():
    assert "13.7.0" not in json.dumps(_analysed("13.7.0"))
    assert "12.9.1" in json.dumps(_analysed("12.9.1"))


def test_an_old_fix_the_database_still_matches_does_not_count_as_resolved():
    rows = [
        ("GHSA-FIXED", OLD, "12.0.0", "12.9.4", "12.9.1", "vers:npm/>=12.0.0|<12.9.1"),
        ("GHSA-FIXED", NEW, "13.0.0", "13.7.0", "13.7.0", "vers:npm/>=13.0.0|<13.7.0"),
    ]
    assert _cluster("12.9.0", rows=rows)["targets"][0]["targetVersion"] == "13.7.0"
    (vdr,) = make_version_suggestions(_entries(f"{OLD}@12.9.0", rows=rows), "js", _lookup(rows))
    assert vdr["recommendation"] == SHORT.format("GHSA-FIXED").replace("13.12.1", "13.7.0")


def test_a_new_version_that_could_not_be_checked_is_not_recommended():
    def lookup(eco, purl):
        if comparable_purl(purl).startswith("pkg:npm/@cdxgen/cdxgen@"):
            raise OSError("disk")
        return _lookup()(eco, purl)

    (cluster,) = build_remedy_clusters(_findings(f"{OLD}@12.9.3"), db_lookup=lookup)
    assert cluster["targets"] == []
    assert cluster["renameNote"].endswith("was checked: the database lookup failed.")


def test_the_vdr_warns_about_an_advisory_of_the_new_target():
    rows = [*ROWS, ("GHSA-OWN", NEW, "13.12.1", "14.0.0", "", "vers:npm/>=13.12.1")]
    (vdr, *_rest) = make_version_suggestions(
        _entries(f"{OLD}@12.9.3", rows=rows), "js", _lookup(rows)
    )
    assert vdr["recommendation"] == (
        f"{SHORT.format(vdr['id'])} 13.12.1 is itself affected by GHSA-OWN, and the database "
        "names no fixed version."
    )


@pytest.mark.parametrize("suggest", [True, False])
def test_the_scan_hands_the_replacement_to_its_table(monkeypatch, suggest):
    from analysis_lib import vdr as vdr_module

    raw = {
        "cve_id": "GHSA-ALL",
        "matched_by": f"{OLD}@12.9.3",
        "matching_vers": "vers:npm/>=12.0.0|<=12.9.3",
        "purl_prefix": OLD,
        "source_data": {
            "containers": {
                "cna": dict.fromkeys(
                    ("references", "metrics", "descriptions", "problemTypes", "affected")
                )
            }
        },
        "fix_version": "",
        "type": "npm",
    }
    monkeypatch.setattr(vdr_module, "find_vulns", lambda *_a, **_k: ([raw], {}, {}))
    monkeypatch.setattr(clusters_module, "database_status", lambda: "ready")
    monkeypatch.setattr(clusters_module, "_default_db_lookup", _lookup())
    seen = []
    monkeypatch.setattr(
        vdr_module,
        "generate_console_output",
        lambda *args, **_kwargs: seen.append(args[5]) or ({}, None),
    )
    monkeypatch.setattr(vdr_module, "output_priority_suggestions", lambda *_a, **_k: None)
    options = VdrAnalysisKV(
        "js",
        [],
        {},
        {},
        suggest,
        {"required": [], "optional": []},
        False,
        pkg_list=[{"purl": f"{OLD}@12.9.3"}],
        direct_purls={},
        reached_purls={},
        reached_services={},
        endpoint_reached_purls={},
    )
    result = vdr_module.VDRAnalyzer(options).process()
    named = {"pkg:npm/@cyclonedx/cdxgen": "npm/@cdxgen/cdxgen 13.12.1"}
    assert seen == [named if suggest else None]
    assert result.findings is not None
    assert result.findings[0]["fix"]["replacement"]["version"] == "13.12.1"


def test_an_outdated_saved_replacement_is_dropped():
    # The database now names a fix under the old name for one finding, and
    # none at all for the other.
    findings, _ = _saved("12.9.3")
    findings = [f for f in findings if f["rule"] in ("GHSA-ALL", "GHSA-LATE")]
    for finding in findings:
        del finding["fix"]["recommendation"]
    findings[0]["fix"]["fixed_versions"] = ["12.9.4"]
    rows = [
        ("GHSA-ALL", OLD, "12.0.0", "12.9.4", "12.9.4", "vers:npm/>=12.0.0|<12.9.4"),
        ("GHSA-LATE", OLD, "12.5.0", "12.9.5", "", "vers:npm/>=12.5.0|<=12.9.4"),
    ]
    clusters = build_remedy_clusters(findings, db_lookup=_lookup(rows))
    apply_cluster_recommendations(findings, clusters)
    assert "replacement" not in findings[0]["fix"]
    assert findings[0]["fix"]["recommendation"].startswith("Upgrade npm/@cyclonedx/cdxgen")
    assert "fix" not in findings[1]


def test_each_finding_warns_about_an_advisory_of_the_new_target():
    rows = [*ROWS, ("GHSA-OWN", NEW, "13.12.1", "14.0.0", "", "vers:npm/>=13.12.1")]
    findings = _findings(f"{OLD}@12.9.3", rows=rows)
    apply_cluster_recommendations(
        findings, build_remedy_clusters(findings, db_lookup=_lookup(rows))
    )
    for finding in findings:
        assert finding["fix"]["recommendation"].endswith(
            "because the package was renamed in 13.0.0. 13.12.1 is itself affected by GHSA-OWN, "
            "and the database names no fixed version."
        )


def test_the_fixable_selector_counts_a_checked_replacement():
    findings = _findings(f"{OLD}@12.9.3")
    assert not any(finding_matches_selectors(f, {"fixable": True}) for f in findings)
    record_replacements(findings, db_lookup=_lookup())
    assert all(finding_matches_selectors(f, {"fixable": True}) for f in findings)
    assert not any(finding_matches_selectors(f, {"fixable": False}) for f in findings)
