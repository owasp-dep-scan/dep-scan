"""``depscan diff`` and ``api.diff``: two saved scans compared by finding id.

Most tests write both scans with the scan fixture builder, which uses the
writers a scan uses, so the documents the diff reads have the shape a scan
gives them and every fact a test depends on is stated in the test. One test
runs the real pipeline over two commits of a git repository, with only the
database and the matching stubbed, and checks the diff lists exactly the
finding the second commit added and the one it removed.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from analysis_lib.findings.schemas import validate
from depscan import api, cli
from depscan.lib import doctor as doctor_mod
from depscan.lib import pipeline, scan_directory, scan_diff, scan_diff_render, vdb_setup
from depscan.lib import html_report
from test.scan_fixtures import Dep, Project, ScanFixture

LODASH = "pkg:npm/lodash@4.17.20"
LODASH_NEW = "pkg:npm/lodash@4.17.21"
DEBUG_OLD = "pkg:npm/debug@4.3.1"
DEBUG = "pkg:npm/debug@4.3.4"
SEMVER = "pkg:npm/semver@7.5.0"
EXPRESS = "pkg:npm/express@4.18.2"
RUSTIX = "pkg:cargo/rustix@1.1.5"
X_ONE, X_TWO, X_THREE = ("pkg:golang/x/crypto@v0.5%d.0" % n for n in (6, 7, 8))

LODASH_ADV = "CVE-2021-23337"
DEBUG_ADV = "CVE-2017-16137"
SEMVER_ADV = "CVE-2022-25883"
EXPRESS_ADV = "CVE-2024-29041"
RUSTIX_ADV = "RUSTSEC-2024-0001"
CRYPTO_ADV = "GO-2026-5932"

REACHED = {"presence": "proven", "reach": "likely"}


def simple_scan(path, deps, advisories, *, grades=None, decide=None, extra_stages=None, **kwargs):
    """A one-project scan: ``deps`` are the purls the project declares,
    ``advisories`` the (advisory, purl, severity) triples the database gave,
    ``grades`` maps (advisory, purl) to the keyword arguments of
    :meth:`ScanFixture.grade`."""
    fixture = ScanFixture(path, **kwargs)
    fixture.project(
        Project(
            unit=None,
            project_type="js",
            token="app",
            root="app",
            components=[Dep(purl) for purl in deps],
            direct=list(deps),
        )
    )
    # The database reports an advisory for the components the BOM holds.
    for advisory, purl, severity in advisories:
        if purl in deps:
            fixture.advisory(advisory, purl, severity=severity)
    for (advisory, purl), arguments in (grades or {}).items():
        if purl in deps:
            fixture.grade(advisory, purl, **arguments)
    if decide is not None:
        fixture.decide(decide)
    fixture.extra_stages = list(extra_stages or [])
    return fixture.write()


def triage(advisory, purl, state="not_affected"):
    return {
        "advisory": advisory,
        "purl": purl,
        "state": state,
        "justification": "code_not_reachable",
        "detail": "not called",
        "author": "release-team",
        "created": "2026-11-20T00:00:00Z",
    }


GATE = {
    "id": "no-reached-high",
    "description": "No reached finding of grade high or above",
    "action": "fail",
    "grade": "high",
    "reach": "reached",
}


def diff_document(old, new, **options):
    document = api.diff(str(old), str(new)).document(**options)
    validate("depscan-diff", document)
    return document


def by_rule(listing):
    return {row["rule"]: row for row in listing["findings"]}


def rules(listing):
    return [row["rule"] for row in listing["findings"]]


def counts(document):
    summary = document["summary"]
    return {k: summary[k] for k in ("new", "fixed", "changed", "unchanged", "notScanned")}


# --- the lists and their reasons --------------------------------------------------------


@pytest.fixture
def two_commits(tmp_path):
    """The scans of two consecutive commits of a small project: the second
    upgrades debug past its advisory and adds semver, which has one."""
    advisories = [
        (LODASH_ADV, LODASH, "high"),
        (DEBUG_ADV, DEBUG_OLD, "medium"),
        (SEMVER_ADV, SEMVER, "high"),
    ]
    first = simple_scan(
        tmp_path / "first",
        [LODASH, DEBUG_OLD],
        advisories,
    )
    second = simple_scan(
        tmp_path / "second",
        [LODASH, DEBUG, SEMVER],
        advisories,
    )
    return first, second


def test_the_same_scan_twice_is_all_unchanged(two_commits):
    first, _ = two_commits
    document = diff_document(first, first)
    assert counts(document) == {
        "new": 0,
        "fixed": 0,
        "changed": 0,
        "unchanged": 2,
        "notScanned": 0,
    }
    assert document["warnings"] == [] and document["notAssessed"] == []
    assert document["scans"]["old"]["handle"] == document["scans"]["new"]["handle"]
    assert "narrative" not in document


def test_a_commit_that_adds_one_finding_and_fixes_one_lists_exactly_those(two_commits):
    first, second = two_commits
    document = diff_document(first, second)
    assert rules(document["new"]) == [SEMVER_ADV]
    assert rules(document["fixed"]) == [DEBUG_ADV]
    assert document["changed"]["findings"] == []
    assert document["unchanged"]["count"] == 1
    # The unchanged finding is counted and not listed unless asked for.
    assert document["unchanged"]["returned"] == 0
    new = document["new"]["findings"][0]
    assert new["reason"]["code"] == "component-added"
    assert "semver" in new["reason"]["detail"]
    fixed = document["fixed"]["findings"][0]
    assert fixed["reason"]["code"] == "version-changed"
    assert "4.3.1" in fixed["reason"]["detail"] and "4.3.4" in fixed["reason"]["detail"]
    assert fixed["components"] == [DEBUG_OLD]
    summary = document["summary"]
    assert summary["oldFindings"] == summary["fixed"] + summary["changed"] + summary["unchanged"]
    assert summary["newFindings"] == summary["new"] + summary["changed"] + summary["unchanged"]


def test_swapping_the_scans_swaps_new_and_fixed(two_commits):
    first, second = two_commits
    forward = diff_document(first, second)
    backward = diff_document(second, first)
    assert {r["id"] for r in forward["new"]["findings"]} == {
        r["id"] for r in backward["fixed"]["findings"]
    }
    assert {r["id"] for r in forward["fixed"]["findings"]} == {
        r["id"] for r in backward["new"]["findings"]
    }


def test_a_removed_component_and_a_component_at_the_same_version_say_so(tmp_path):
    advisories = [(LODASH_ADV, LODASH, "high"), (EXPRESS_ADV, EXPRESS, "medium")]
    old = simple_scan(tmp_path / "old", [LODASH, EXPRESS], advisories)
    # express is gone; lodash stays but the new scan does not report it, as a
    # newer database that withdrew the advisory would.
    new = simple_scan(
        tmp_path / "new",
        [LODASH],
        [],
        db_created="2026-12-01T00:00:00+00:00",
    )
    document = diff_document(old, new)
    fixed = by_rule(document["fixed"])
    assert fixed[EXPRESS_ADV]["reason"]["code"] == "component-removed"
    assert fixed[LODASH_ADV]["reason"]["code"] == "no-longer-reported"
    assert "database build" in fixed[LODASH_ADV]["reason"]["detail"]
    assert "withdrawn" in fixed[LODASH_ADV]["reason"]["detail"]
    assert [w["kind"] for w in document["warnings"]] == ["database-build"]
    # The other way round, the advisory appears for a component both have.
    backward = diff_document(new, old)
    new_rows = by_rule(backward["new"])
    assert new_rows[LODASH_ADV]["reason"]["code"] == "newly-reported"
    assert new_rows[EXPRESS_ADV]["reason"]["code"] == "component-added"


def test_a_package_upgrade_that_keeps_the_advisory_is_a_changed_component(tmp_path):
    advisories = [(LODASH_ADV, LODASH, "high"), (LODASH_ADV, LODASH_NEW, "high")]
    old = simple_scan(tmp_path / "old", [LODASH], advisories)
    new = simple_scan(tmp_path / "new", [LODASH_NEW], advisories)
    document = diff_document(old, new)
    # The id leaves the version out, so the finding is the same finding.
    assert counts(document)["new"] == counts(document)["fixed"] == 0
    row = document["changed"]["findings"][0]
    assert row["changes"] == [{"field": "components", "old": [LODASH], "new": [LODASH_NEW]}]


def test_findings_that_share_an_id_across_versions_are_paired_by_component(tmp_path):
    """One advisory on two versions of a package is two findings with one id
    in a scan. Identical components pair first, the rest in order, and what is
    left over is new or fixed."""
    advisories = [(CRYPTO_ADV, purl, "high") for purl in (X_ONE, X_TWO, X_THREE)]
    old = simple_scan(tmp_path / "old", [X_ONE, X_TWO], advisories)
    new = simple_scan(tmp_path / "new", [X_TWO, X_THREE], advisories)
    only_two = simple_scan(tmp_path / "only-two", [X_TWO], advisories)
    old_ids = {f["id"] for f in api.load_scan(str(old)).findings}
    assert len(old_ids) == 1, "positive control: two findings share one id"
    assert len(api.load_scan(str(old)).findings) == 2
    document = diff_document(old, new)
    assert counts(document) == {
        "new": 0,
        "fixed": 0,
        "changed": 1,
        "unchanged": 1,
        "notScanned": 0,
    }
    row = document["changed"]["findings"][0]
    assert row["changes"] == [{"field": "components", "old": [X_ONE], "new": [X_THREE]}]
    # The version both scans hold pairs with itself, so the one that is
    # missing from the new scan is fixed, not paired with it.
    document = diff_document(old, only_two)
    assert counts(document) == {
        "new": 0,
        "fixed": 1,
        "changed": 0,
        "unchanged": 1,
        "notScanned": 0,
    }
    assert document["fixed"]["findings"][0]["components"] == [X_ONE]
    assert document["fixed"]["findings"][0]["reason"]["code"] == "version-changed"


def hand_side(label, findings, purls):
    """A side built from finding documents and the purls its BOMs declare."""
    from depscan.lib import placement as placement_lib

    rows = [
        {"purl": purl, "repository": "", "project_type": "js", "token": "app"} for purl in purls
    ]
    return scan_diff.Side(
        label=label,
        source=f"{label}-scan",
        kind=scan_diff.SCAN_DIRECTORY,
        findings=findings,
        placement=placement_lib.from_rows(rows),
    )


def hand_finding(components):
    return {
        "id": "dsf1:" + "cd" * 32,
        "category": "supply-chain",
        "rule": "audit-rule",
        "title": "A finding that names two components",
        "severity": "high",
        "components": components,
    }


A_ONE, A_TWO = "pkg:npm/a@1.0.0", "pkg:npm/a@2.0.0"
B_ONE, B_TWO = "pkg:npm/b@1.0.0", "pkg:npm/b@2.0.0"


@pytest.mark.parametrize(
    "new_purls",
    [
        # a is gone, b changed version
        [B_TWO],
        # a changed version, b is gone
        [A_TWO],
    ],
)
def test_a_fixed_finding_of_two_components_is_explained_by_the_one_that_was_removed(new_purls):
    old = hand_side("old", [hand_finding([A_ONE, B_ONE])], [A_ONE, B_ONE])
    new = hand_side("new", [], new_purls)
    [entry] = scan_diff.compare(old, new).fixed
    assert entry.reason is not None
    assert entry.reason["code"] == "component-removed"
    removed = "npm/a" if new_purls == [B_TWO] else "npm/b"
    assert removed in entry.reason["detail"]


@pytest.mark.parametrize("old_purls", [[B_ONE], [A_ONE]])
def test_a_new_finding_of_two_components_is_explained_by_the_one_that_was_added(old_purls):
    old = hand_side("old", [], old_purls)
    new = hand_side("new", [hand_finding([A_TWO, B_TWO])], [A_TWO, B_TWO])
    [entry] = scan_diff.compare(old, new).new
    assert entry.reason is not None
    assert entry.reason["code"] == "component-added"
    added = "npm/a" if old_purls == [B_ONE] else "npm/b"
    assert added in entry.reason["detail"]


def test_a_finding_that_names_no_component_says_the_components_do_not_explain_it():
    finding = {**hand_finding([]), "components": None}
    old = hand_side("old", [finding], [A_ONE])
    new = hand_side("new", [], [A_ONE])
    [entry] = scan_diff.compare(old, new).fixed
    assert entry.reason is not None
    assert entry.reason["code"] == "no-longer-reported"
    assert "names no component" in entry.reason["detail"]


# --- changed fields ------------------------------------------------------------------------


def test_a_changed_grade_lists_each_field_with_both_values(tmp_path):
    advisories = [(LODASH_ADV, LODASH, "high"), (SEMVER_ADV, SEMVER, "high")]
    old = simple_scan(
        tmp_path / "old",
        [LODASH, SEMVER],
        advisories,
        grades={
            (LODASH_ADV, LODASH): {"grade": "moderate"},
            (SEMVER_ADV, SEMVER): {"grade": "low"},
        },
    )
    new = simple_scan(
        tmp_path / "new",
        [LODASH, SEMVER],
        advisories,
        grades={
            (LODASH_ADV, LODASH): {"grade": "high", "axes": REACHED, "rule": "reached"},
            (SEMVER_ADV, SEMVER): {"grade": "low"},
        },
    )
    document = diff_document(old, new)
    assert counts(document) == {
        "new": 0,
        "fixed": 0,
        "changed": 1,
        "unchanged": 1,
        "notScanned": 0,
    }
    row = document["changed"]["findings"][0]
    assert row["rule"] == LODASH_ADV
    assert row["changes"] == [
        {"field": "grade", "old": "moderate", "new": "high"},
        {"field": "reach", "old": "not_assessed", "new": "likely"},
    ]
    # The row carries the new scan's values.
    assert row["grade"] == "high" and row["reach"] == "likely"
    assert "triaged" not in row


def test_a_changed_severity_and_exposure_are_listed(tmp_path):
    old = simple_scan(
        tmp_path / "old",
        [LODASH],
        [(LODASH_ADV, LODASH, "medium")],
        grades={(LODASH_ADV, LODASH): {"grade": "low"}},
    )
    new = simple_scan(
        tmp_path / "new",
        [LODASH],
        [(LODASH_ADV, LODASH, "critical")],
        grades={
            (LODASH_ADV, LODASH): {
                "grade": "low",
                "axes": {"exposure": "likely"},
            }
        },
    )
    row = diff_document(old, new)["changed"]["findings"][0]
    fields = {c["field"]: (c["old"], c["new"]) for c in row["changes"]}
    assert fields == {
        "severity": ("medium", "critical"),
        "exposure": ("not_assessed", "likely"),
    }
    # The fields come in a fixed order, whatever order they changed in.
    assert [c["field"] for c in row["changes"]] == ["severity", "exposure"]


def test_a_finding_triaged_away_is_reported_as_triaged_not_fixed(tmp_path):
    advisories = [(LODASH_ADV, LODASH, "high"), (SEMVER_ADV, SEMVER, "high")]
    old = simple_scan(tmp_path / "old", [LODASH, SEMVER], advisories)
    new = simple_scan(
        tmp_path / "new",
        [LODASH, SEMVER],
        advisories,
        decide={"triage": [triage(LODASH_ADV, "pkg:npm/lodash")]},
    )
    document = diff_document(old, new)
    # The finding is still in the new scan, with a decision: it is not fixed.
    assert document["fixed"]["count"] == 0
    row = document["changed"]["findings"][0]
    assert row["rule"] == LODASH_ADV and row["triaged"] == "triaged"
    assert row["changes"] == [{"field": "triage", "old": None, "new": "not_affected"}]
    assert document["summary"]["triaged"] == 1 and document["summary"]["reopened"] == 0
    # Taking the decision away again reopens it.
    backward = diff_document(new, old)
    assert backward["changed"]["findings"][0]["triaged"] == "reopened"
    assert backward["summary"]["reopened"] == 1 and backward["summary"]["triaged"] == 0


def test_a_triage_state_that_does_not_suppress_is_a_change_and_not_triaged_away(tmp_path):
    advisories = [(LODASH_ADV, LODASH, "high")]
    old = simple_scan(tmp_path / "old", [LODASH], advisories)
    new = simple_scan(
        tmp_path / "new",
        [LODASH],
        advisories,
        decide={"triage": [triage(LODASH_ADV, "pkg:npm/lodash", state="in_triage")]},
    )
    document = diff_document(old, new)
    row = document["changed"]["findings"][0]
    assert row["changes"] == [{"field": "triage", "old": None, "new": "in_triage"}]
    assert "triaged" not in row and document["summary"]["triaged"] == 0


def test_the_gate_result_of_a_finding_is_compared_when_both_scans_ran_a_gate(tmp_path):
    advisories = [(LODASH_ADV, LODASH, "high")]
    reached = {(LODASH_ADV, LODASH): {"grade": "high", "axes": REACHED, "rule": "reached"}}
    unreached = {(LODASH_ADV, LODASH): {"grade": "low"}}
    old = simple_scan(
        tmp_path / "old", [LODASH], advisories, grades=reached, decide={"expect": [GATE]}
    )
    new = simple_scan(
        tmp_path / "new", [LODASH], advisories, grades=unreached, decide={"expect": [GATE]}
    )
    document = diff_document(old, new)
    fields = {
        c["field"]: (c["old"], c["new"]) for c in document["changed"]["findings"][0]["changes"]
    }
    assert fields["gate"] == ("fail (no-reached-high)", None)
    assert fields["grade"] == ("high", "low")
    assert document["scans"]["old"]["gate"] == {"evaluated": True}
    assert document["notAssessed"] == []


def test_a_gate_result_one_scan_lacks_is_not_compared_and_the_diff_says_so(tmp_path):
    advisories = [(LODASH_ADV, LODASH, "high")]
    reached = {(LODASH_ADV, LODASH): {"grade": "high", "axes": REACHED, "rule": "reached"}}
    old = simple_scan(tmp_path / "old", [LODASH], advisories, grades=reached)
    new = simple_scan(
        tmp_path / "new", [LODASH], advisories, grades=reached, decide={"expect": [GATE]}
    )
    document = diff_document(old, new)
    assert counts(document)["unchanged"] == 1, "no change but the gate, which was not compared"
    assert document["scans"]["old"]["gate"]["evaluated"] is False
    [note] = document["notAssessed"]
    assert note["fact"] == "gate result" and "old scan" in note["reason"]


# --- units ----------------------------------------------------------------------------------


def workspace(
    path,
    *,
    app_commit="a" * 40,
    app_dirty=False,
    tools=True,
    extra=False,
    lib_debug=DEBUG_OLD,
    shared_lodash=None,
):
    """A workspace of up to four units: ``app`` declares lodash, ``lib``
    debug (at ``lib_debug``), ``tools`` rustix and ``extra`` semver. With
    ``shared_lodash`` set, ``lib`` declares lodash too, and that is the grade
    its finding has."""
    units = {
        "app": {"path": "app", "commit": app_commit, "dirty": app_dirty},
        "lib": {"path": "lib", "commit": "b" * 40},
    }
    if tools:
        units["tools"] = {"path": "tools", "commit": "c" * 40}
    if extra:
        units["extra"] = {"path": "extra", "commit": "e" * 40}
    fixture = ScanFixture(path, units=units)
    layout = [("app", [LODASH]), ("lib", [lib_debug] + ([LODASH] if shared_lodash else []))]
    if tools:
        layout.append(("tools", [RUSTIX]))
    if extra:
        layout.append(("extra", [SEMVER]))
    for unit, deps in layout:
        fixture.project(
            Project(
                unit=unit,
                project_type="rust" if unit == "tools" else "js",
                token=unit,
                root=unit,
                components=[Dep(purl) for purl in deps],
                direct=deps,
            )
        )
    for advisory, purl in (
        (LODASH_ADV, LODASH),
        (DEBUG_ADV, DEBUG_OLD),
        (RUSTIX_ADV, RUSTIX),
        (SEMVER_ADV, SEMVER),
    ):
        fixture.advisory(advisory, purl)
    if shared_lodash:
        fixture.grade(LODASH_ADV, LODASH, grade=shared_lodash)
    return fixture.write()


@pytest.fixture
def workspaces(tmp_path):
    """The old scan has app, lib and tools. In the new one app moved to
    another commit and has uncommitted changes, lib upgraded debug past its
    advisory, tools is not scanned and extra is."""
    old = workspace(tmp_path / "old")
    new = workspace(
        tmp_path / "new",
        app_commit="f" * 40,
        app_dirty=True,
        tools=False,
        extra=True,
        lib_debug=DEBUG,
    )
    return old, new


def test_two_workspace_scans_say_which_units_were_added_removed_and_moved(workspaces):
    document = diff_document(*workspaces)
    units = document["units"]
    assert units["differ"] is True
    assert units["added"] == ["extra"] and units["removed"] == ["tools"]
    assert units["moved"] == ["app"] and units["becameDirty"] == ["app"]
    assert units["becameClean"] == [] and units["unchanged"] == 1
    status = {u["unit"]: u["status"] for u in units["byUnit"]}
    assert status == {
        "app": ["moved", "became-dirty"],
        "extra": ["added"],
        "lib": [],
        "tools": ["removed"],
    }
    app = next(u for u in units["byUnit"] if u["unit"] == "app")
    assert app["old"] == {"commit": "a" * 40, "dirty": False}
    assert app["new"] == {"commit": "f" * 40, "dirty": True}
    assert app["handle"] == "unit:app"
    # The unit lists differ, and that is the first thing the diff says.
    assert document["warnings"][0]["kind"] == "units"
    assert "tools" in document["warnings"][0]["message"]
    assert "extra" in document["warnings"][0]["message"]


def test_a_finding_that_is_gone_because_its_unit_was_not_scanned_is_not_fixed(workspaces):
    document = diff_document(*workspaces)
    assert rules(document["notScanned"]) == [RUSTIX_ADV]
    gone = document["notScanned"]["findings"][0]
    assert gone["units"] == ["tools"] and gone["reason"]["code"] == "unit-removed"
    # lib's finding went because debug was upgraded, in a unit both scans
    # cover, so that one is fixed.
    assert rules(document["fixed"]) == [DEBUG_ADV]
    assert document["fixed"]["findings"][0]["units"] == ["lib"]
    # And a finding of the unit only the new scan covers is new for that reason.
    assert rules(document["new"]) == [SEMVER_ADV]
    assert document["new"]["findings"][0]["reason"]["code"] == "unit-added"
    assert document["new"]["findings"][0]["units"] == ["extra"]
    assert counts(document) == {
        "new": 1,
        "fixed": 1,
        "changed": 0,
        "unchanged": 1,
        "notScanned": 1,
    }
    summary = document["summary"]
    assert summary["oldFindings"] == (
        summary["fixed"] + summary["notScanned"] + summary["changed"] + summary["unchanged"]
    )
    assert summary["newFindings"] == summary["new"] + summary["changed"] + summary["unchanged"]


def test_findings_are_counted_for_each_unit_they_live_in(workspaces):
    document = diff_document(*workspaces)
    counts_by_unit = {u["unit"]: u["counts"] for u in document["units"]["byUnit"]}
    assert counts_by_unit["tools"]["notScanned"] == 1
    assert counts_by_unit["extra"]["new"] == 1
    assert counts_by_unit["lib"]["fixed"] == 1
    assert counts_by_unit["app"]["unchanged"] == 1


def test_a_finding_in_two_units_is_listed_under_each_and_counted_once(tmp_path):
    old = workspace(tmp_path / "old", shared_lodash="low", lib_debug=DEBUG)
    new = workspace(tmp_path / "new", shared_lodash="high", lib_debug=DEBUG)
    document = diff_document(old, new)
    [row] = document["changed"]["findings"]
    assert row["units"] == ["app", "lib"]
    assert document["summary"]["changed"] == 1
    by_unit = {u["unit"]: u["counts"]["changed"] for u in document["units"]["byUnit"]}
    assert by_unit == {"app": 1, "lib": 1}
    text = scan_diff_render.render_text(document)
    assert "Changed findings in unit app (1)" in text
    assert "Changed findings in unit lib (1)" in text
    markdown = scan_diff_render.render_markdown(document)
    assert "## Changed findings in unit app (1)" in markdown
    assert "## Changed findings in unit lib (1)" in markdown


def test_a_unit_that_became_clean_is_reported(tmp_path):
    old = workspace(tmp_path / "old", app_dirty=True)
    new = workspace(tmp_path / "new", app_dirty=False)
    units = diff_document(old, new)["units"]
    assert units["becameClean"] == ["app"] and units["becameDirty"] == []
    assert units["differ"] is False


def test_a_workspace_scan_against_a_scan_of_one_repository_says_the_units_cannot_be_compared(
    tmp_path,
):
    old = workspace(tmp_path / "old")
    new = simple_scan(tmp_path / "new", [LODASH], [(LODASH_ADV, LODASH, "high")])
    document = diff_document(old, new)
    assert document["units"] is None
    [warning] = [w for w in document["warnings"] if w["kind"] == "units"]
    assert "old scan is a workspace scan" in warning["message"]
    assert "cannot be told from a fixed or a new one" in warning["message"]


# --- what the two scans looked at differently ----------------------------------------------


def test_two_scans_that_looked_at_the_same_things_have_no_warning(two_commits):
    assert diff_document(*two_commits)["warnings"] == []


def test_a_database_flavor_a_build_and_an_analyzer_that_differ_are_named_first(tmp_path):
    advisories = [(LODASH_ADV, LODASH, "high")]
    old = simple_scan(tmp_path / "old", [LODASH], advisories, flavor="app-only")
    atom_not_assessed = [
        {
            "name": "atom",
            "capability": "reachability",
            "status": "not-assessed",
            "reason": "atom was not found",
        }
    ]
    new = simple_scan(
        tmp_path / "new",
        [LODASH],
        advisories,
        flavor="full",
        db_created="2026-12-01T00:00:00+00:00",
        analyzers={"js": atom_not_assessed},
    )
    document = diff_document(old, new)
    kinds = [w["kind"] for w in document["warnings"]]
    assert kinds == ["database-flavor", "database-build", "analyzers"]
    by_kind = {w["kind"]: w for w in document["warnings"]}
    assert by_kind["database-flavor"]["old"] == "app-only"
    assert by_kind["database-flavor"]["new"] == "full"
    assert by_kind["database-build"]["old"] == "2026-11-01T00:00:00+00:00"
    assert by_kind["database-build"]["new"] == "2026-12-01T00:00:00+00:00"
    assert "completed" in by_kind["analyzers"]["message"]
    assert "not-assessed" in by_kind["analyzers"]["message"]
    # The warnings are the first thing a reader sees.
    text = scan_diff_render.render_text(document)
    assert text.index("Warnings") < text.index("Scans") < text.index("Summary")
    markdown = scan_diff_render.render_markdown(document)
    assert markdown.index("## Warnings") < markdown.index("## Scans")


def test_a_stage_that_completed_in_one_scan_only_is_a_warning(tmp_path):
    advisories = [(LODASH_ADV, LODASH, "high")]
    old = simple_scan(tmp_path / "old", [LODASH], advisories)
    new = simple_scan(
        tmp_path / "new",
        [LODASH],
        advisories,
        extra_stages=[
            {"name": "risk", "status": "failed", "capabilities": [], "projectType": "js"}
        ],
    )
    # Positive control: the extra stage is the only difference, and it is
    # one stage of the new scan the old scan has no entry for, so it is not
    # a difference of status.
    assert diff_document(old, new)["warnings"] == []
    both = simple_scan(
        tmp_path / "both",
        [LODASH],
        advisories,
        extra_stages=[
            {"name": "risk", "status": "completed", "capabilities": [], "projectType": "js"}
        ],
    )
    document = diff_document(both, new)
    [warning] = document["warnings"]
    assert warning["kind"] == "stages"
    assert "risk for js: completed in the old scan, failed in the new scan" in warning["message"]


def test_unit_warnings_come_before_database_warnings(tmp_path):
    old = workspace(tmp_path / "old")
    new_fixture = workspace(tmp_path / "new", tools=False)
    document = diff_document(old, new_fixture)
    # Without the tools unit the new scan runs no Rust project, so rusi and
    # the rust type are coverage the old scan had alone.
    assert [w["kind"] for w in document["warnings"]] == ["units", "analyzers", "project-types"]
    other = simple_scan(
        tmp_path / "other", [LODASH], [(LODASH_ADV, LODASH, "high")], flavor="full"
    )
    document = diff_document(old, other)
    assert [w["kind"] for w in document["warnings"]] == [
        "units",
        "database-flavor",
        "analyzers",
        "project-types",
    ]


# --- findings files and old scans -------------------------------------------------------------


def findings_file(scan_dir, target):
    shutil.copy(Path(scan_dir) / "depscan.findings.json", target)
    return str(target)


def test_two_findings_files_are_compared_on_their_findings_alone(two_commits, tmp_path):
    first, second = two_commits
    old = findings_file(first, tmp_path / "old.json")
    new = findings_file(second, tmp_path / "new.json")
    document = api.diff(old, new).document()
    validate("depscan-diff", document)
    assert rules(document["new"]) == [SEMVER_ADV] and rules(document["fixed"]) == [DEBUG_ADV]
    assert document["scans"]["old"]["kind"] == "findings-file"
    assert document["scans"]["old"]["handle"] is None
    assert document["scans"]["old"]["database"] is None
    assert document["warnings"] == [] and document["units"] is None
    # What the files cannot say is named, and the reasons do not guess.
    facts = [note["fact"] for note in document["notAssessed"]]
    assert any(fact.startswith("coverage") for fact in facts)
    assert "components and units of the old scan" in facts
    assert document["new"]["findings"][0]["reason"]["code"] == "not-determined"
    assert document["fixed"]["findings"][0]["reason"]["code"] == "not-determined"


def test_a_scan_directory_and_a_findings_file_can_be_compared(two_commits, tmp_path):
    first, second = two_commits
    document = api.diff(str(first), findings_file(second, tmp_path / "new.json")).document()
    assert rules(document["new"]) == [SEMVER_ADV]
    assert document["scans"]["old"]["kind"] == "scan-directory"
    assert document["scans"]["new"]["kind"] == "findings-file"
    # The old scan's components are known; the new input's are not.
    assert document["new"]["findings"][0]["reason"]["code"] == "component-added"
    assert document["fixed"]["findings"][0]["reason"]["code"] == "not-determined"


@pytest.mark.parametrize(
    "content,message",
    [
        ("not json", "cannot be read"),
        ('{"schemaVersion": "2.1"}', "no findings array"),
        ("[]", "no findings array"),
    ],
)
def test_a_findings_file_that_is_not_one_is_refused_with_the_reason(tmp_path, content, message):
    bad = tmp_path / "bad.json"
    bad.write_text(content, encoding="utf-8")
    good = tmp_path / "good.json"
    good.write_text('{"schemaVersion": "2.1", "findings": []}', encoding="utf-8")
    with pytest.raises(api.ScanError) as excinfo:
        api.diff(str(bad), str(good))
    assert message in str(excinfo.value) and "old" in str(excinfo.value)
    # A minor version of the major this version reads is fine.
    assert api.diff(str(good), str(good)).document()["summary"]["oldFindings"] == 0


def test_an_entry_with_no_id_is_left_out_and_counted(tmp_path):
    document = {"schemaVersion": "2.1", "findings": [{"rule": "x"}, "text"]}
    path = tmp_path / "f.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    result = api.diff(str(path), str(path)).document()
    assert result["summary"]["oldFindings"] == 0
    assert any("no id" in note["reason"] for note in result["notAssessed"])


def test_a_missing_path_and_a_scan_without_findings_are_refused(tmp_path, two_commits):
    first, _ = two_commits
    with pytest.raises(api.ScanError) as excinfo:
        api.diff(str(first), str(tmp_path / "nothing-here"))
    assert "new input" in str(excinfo.value) and "no such path" in str(excinfo.value)
    broken = tmp_path / "broken"
    shutil.copytree(first, broken)
    os.remove(broken / "depscan.findings.json")
    with pytest.raises(api.ScanError) as excinfo:
        api.diff(str(broken), str(first))
    assert "has no depscan.findings.json" in str(excinfo.value)


def test_a_scan_directory_written_before_handles_is_compared_with_computed_handles(tmp_path):
    committed = Path(__file__).parent / "data" / "scan-directory"
    old = tmp_path / "old"
    shutil.copytree(committed, old)
    document = diff_document(old, committed)
    assert counts(document)["new"] == counts(document)["fixed"] == 0
    assert document["scans"]["old"]["handle"].startswith("sc-")
    assert document["scans"]["old"]["handle"] == document["scans"]["new"]["handle"]
    assert counts(document)["unchanged"] == len(api.load_scan(str(committed)).findings) > 0
    # Compared with a scan written now, it still diffs, and the old scan's
    # missing store is said instead of guessed.
    now = simple_scan(tmp_path / "now", [LODASH], [(LODASH_ADV, LODASH, "high")])
    against = diff_document(committed, now)
    assert against["scans"]["old"]["components"]["known"] is False
    assert any(
        note["fact"] == "components and units of the old scan" for note in against["notAssessed"]
    )


def test_the_diff_reads_only_the_scan_directories(two_commits):
    """A scan copied away from the tree it read still diffs: the source tree
    is not needed."""
    first, second = two_commits
    for scan in (first, second):
        shutil.rmtree(scan.parent / f"{scan.name}-tree")
    document = diff_document(first, second)
    assert rules(document["new"]) == [SEMVER_ADV]


# --- the lists: order, caps and the dataclasses --------------------------------------------------


def test_lists_run_highest_grade_first_and_are_capped_before_the_rows_are_built(tmp_path):
    packages = [(f"pkg:npm/p{n}@1.0.0", f"CVE-2026-{1000 + n}") for n in range(6)]
    old = simple_scan(tmp_path / "old", [], [])
    grades = {
        (advisory, purl): {"grade": ["low", "high", "moderate", "critical", "low", "high"][n]}
        for n, (purl, advisory) in enumerate(packages)
    }
    new = simple_scan(
        tmp_path / "new",
        [purl for purl, _ in packages],
        [(advisory, purl, "high") for purl, advisory in packages],
        grades=grades,
    )
    document = diff_document(old, new)
    assert [row["grade"] for row in document["new"]["findings"]] == [
        "critical",
        "high",
        "high",
        "moderate",
        "low",
        "low",
    ]
    capped = diff_document(old, new, limit=2)
    assert capped["new"]["count"] == 6 and capped["new"]["returned"] == 2
    assert [r["grade"] for r in capped["new"]["findings"]] == ["critical", "high"]
    assert capped["summary"]["new"] == 6
    with pytest.raises(ValueError):
        api.diff(str(old), str(new)).document(limit=0)


def test_the_unchanged_findings_are_listed_only_on_request(two_commits):
    first, _ = two_commits
    quiet = diff_document(first, first)
    assert quiet["unchanged"]["count"] == 2 and quiet["unchanged"]["findings"] == []
    listed = diff_document(first, first, include_unchanged=True)
    assert listed["unchanged"]["returned"] == 2
    assert {r["rule"] for r in listed["unchanged"]["findings"]} == {LODASH_ADV, DEBUG_ADV}
    capped = diff_document(first, first, include_unchanged=True, limit=1)
    assert capped["unchanged"]["count"] == 2 and capped["unchanged"]["returned"] == 1


def test_scan_diff_entries_are_findings_not_vulnerabilities(two_commits):
    first, second = two_commits
    result = api.diff(api.load_scan(str(first)), api.load_scan(str(second)))
    assert isinstance(result, api.ScanDiff)
    [new] = result.new
    assert isinstance(new, api.DiffEntry)
    assert new.old is None and new.new is not None and new.reason is not None
    assert new.new["rule"] == SEMVER_ADV
    assert new.id.startswith("dsf1:") and new.reason["code"] == "component-added"
    [fixed] = result.fixed
    assert fixed.new is None and fixed.old is not None
    assert fixed.old["rule"] == DEBUG_ADV
    [same] = result.unchanged
    assert same.old is not None and same.new is not None
    assert same.old["id"] == same.new["id"] and same.changes == []
    assert result.changed == [] and result.not_scanned == []


def test_a_diff_of_results_paths_and_path_objects_agree(two_commits):
    first, second = two_commits
    from_paths = api.diff(str(first), str(second)).document()
    from_objects = api.diff(Path(first), Path(second)).document()
    from_results = api.diff(api.load_scan(str(first)), api.load_scan(str(second))).document()
    assert from_paths == from_objects == from_results


def test_the_document_is_the_same_on_every_run(workspaces):
    first = diff_document(*workspaces, narrate=True, include_unchanged=True)
    second = diff_document(*workspaces, narrate=True, include_unchanged=True)
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


# --- the summary ------------------------------------------------------------------------------


def test_narrate_gives_the_same_text_on_every_run_and_is_built_from_the_document(two_commits):
    first, second = two_commits
    runs = [diff_document(first, second, narrate=True)["narrative"] for _ in range(3)]
    assert runs[0] == runs[1] == runs[2]
    assert runs[0] == (
        "Compared with the old scan, 1 finding is new, 1 is fixed and 0 have changed; "
        "1 is unchanged. The highest-grade new finding is CVE-2022-25883 on npm/semver@7.5.0 "
        "(grade unassessed, severity high, reach not assessed). "
        "Coverage is the same in both scans: the same database and analyzers."
    )
    # The same text comes from the document alone.
    document = diff_document(first, second)
    assert scan_diff_render.narrative(document) == runs[0]


def test_narrate_names_triage_units_and_coverage(workspaces, tmp_path):
    text = diff_document(*workspaces, narrate=True)["narrative"]
    assert "The highest-grade new finding is CVE-2022-25883" in text
    assert (
        "Of the units, 1 added (extra); 1 removed (tools); 1 moved to another commit (app); 1 became dirty (app)."
        in text
    )
    assert (
        "1 finding of the old scan is not in the new scan because it did not cover it, "
        "and is not counted as fixed."
    ) in text
    assert "the units differ" in text
    advisories = [(LODASH_ADV, LODASH, "high")]
    old = simple_scan(tmp_path / "old", [LODASH], advisories)
    new = simple_scan(
        tmp_path / "new",
        [LODASH],
        advisories,
        flavor="full",
        db_created="2026-12-01T00:00:00+00:00",
        decide={"triage": [triage(LODASH_ADV, "pkg:npm/lodash")]},
    )
    text = diff_document(old, new, narrate=True)["narrative"]
    assert "1 of the changed findings was triaged away" in text and "not a fix" in text
    assert (
        "Coverage changed between the scans: the units differ, the database flavors differ "
        "and the database builds differ." in text
    )
    assert "No finding" not in text


def test_narrate_says_coverage_was_not_compared_when_an_input_has_no_manifest(
    two_commits, tmp_path
):
    first, second = two_commits
    document = api.diff(findings_file(first, tmp_path / "a.json"), str(second)).document(
        narrate=True
    )
    assert document["narrative"].endswith("Coverage was not compared: an input has no manifest.")


# --- the views --------------------------------------------------------------------------------


def test_text_and_markdown_say_what_the_document_says(workspaces):
    document = diff_document(*workspaces, narrate=True)
    text = scan_diff_render.render_text(document)
    markdown = scan_diff_render.render_markdown(document)
    for view in (text, markdown):
        assert SEMVER_ADV in view and DEBUG_ADV in view and RUSTIX_ADV in view
        assert "unit-added" not in view, "the view says it in words, not codes"
        assert document["narrative"] in view
        assert scan_diff_render.GATING_NOTE in view
    assert "Unchanged findings (1)" in text and "not listed; --all lists them" in text
    assert "## Unchanged findings (1)" in markdown and "- not listed; --all lists them" in markdown
    assert "New findings in unit extra (1)" in text
    assert "Findings the new scan did not cover in unit tools (1)" in text
    assert "## New findings in unit extra (1)" in markdown
    assert markdown.startswith("# dep-scan diff")
    assert "| unit | status | old commit | new commit |" in markdown
    # The words and layout the views add are ASCII, so a console of any code
    # page prints them.
    assert text.isascii() and markdown.isascii()


def test_a_changed_finding_shows_each_field_and_marks_triage_in_both_views(tmp_path):
    advisories = [(LODASH_ADV, LODASH, "high")]
    old = simple_scan(tmp_path / "old", [LODASH], advisories)
    new = simple_scan(
        tmp_path / "new",
        [LODASH],
        advisories,
        decide={"triage": [triage(LODASH_ADV, "pkg:npm/lodash")]},
    )
    document = diff_document(old, new)
    for view in (
        scan_diff_render.render_text(document),
        scan_diff_render.render_markdown(document),
    ):
        assert (
            "triage" in view
            and "none" in view
            and "not_affected (triaged away, not fixed)" in view
        )
        assert "Fixed findings" not in view


def test_a_long_list_says_how_many_are_not_shown(tmp_path):
    old = simple_scan(tmp_path / "old", [], [])
    purls = [f"pkg:npm/p{n}@1.0.0" for n in range(4)]
    new = simple_scan(
        tmp_path / "new", purls, [(f"CVE-2026-{n}", purl, "high") for n, purl in enumerate(purls)]
    )
    text = scan_diff_render.render_text(diff_document(old, new, limit=3))
    assert "3 of 4 shown; --limit 0 lists every finding" in text


# --- the verb ---------------------------------------------------------------------------------


def run_main(monkeypatch, argv):
    monkeypatch.setattr(sys, "argv", ["depscan", *argv])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    return excinfo.value.code


def test_the_verb_exits_0_whatever_it_finds_in_all_three_formats(two_commits, monkeypatch, capsys):
    first, second = two_commits
    base = ["diff", str(first), str(second)]
    assert run_main(monkeypatch, [*base, "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    validate("depscan-diff", document)
    assert rules(document["new"]) == [SEMVER_ADV]
    assert run_main(monkeypatch, base) == 0
    text = capsys.readouterr().out
    assert text.startswith("depscan diff") and SEMVER_ADV in text and "1 new, 1 fixed" in text
    assert run_main(monkeypatch, [*base, "--format", "markdown"]) == 0
    markdown = capsys.readouterr().out
    assert markdown.startswith("# dep-scan diff")
    assert "| grade | severity | rule | component | why |" in markdown and SEMVER_ADV in markdown


def test_the_verb_exits_0_for_a_diff_with_new_findings_and_for_an_identical_one(
    two_commits, monkeypatch, capsys
):
    first, second = two_commits
    assert run_main(monkeypatch, ["diff", str(first), str(second)]) == 0
    assert run_main(monkeypatch, ["diff", str(first), str(first)]) == 0
    capsys.readouterr()


def test_the_verb_lists_the_unchanged_with_all_and_caps_with_limit(
    two_commits, monkeypatch, capsys
):
    first, _ = two_commits
    assert (
        run_main(monkeypatch, ["diff", str(first), str(first), "--all", "--format", "json"]) == 0
    )
    assert json.loads(capsys.readouterr().out)["unchanged"]["returned"] == 2
    assert (
        run_main(
            monkeypatch,
            ["diff", str(first), str(first), "--all", "--limit", "1", "--format", "json"],
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["unchanged"]["returned"] == 1
    assert (
        run_main(
            monkeypatch,
            ["diff", str(first), str(first), "--all", "--limit", "0", "--format", "json"],
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["unchanged"]["returned"] == 2


def test_the_verb_refuses_a_negative_limit_and_an_unreadable_input(
    two_commits, monkeypatch, capsys, tmp_path
):
    first, _ = two_commits
    assert run_main(monkeypatch, ["diff", str(first), str(first), "--limit", "-1"]) == 2
    assert "--limit is zero or more" in capsys.readouterr().err
    assert run_main(monkeypatch, ["diff", str(first), str(tmp_path / "nothing")]) == 1
    assert "no such path" in capsys.readouterr().err
    assert (
        run_main(monkeypatch, ["diff", str(first), str(tmp_path / "nothing"), "--format", "json"])
        == 1
    )
    error = json.loads(capsys.readouterr().out)["error"]
    assert (
        error["exitCode"] == 1 and error["verb"] == "diff" and "no such path" in error["message"]
    )


def test_the_verb_narrates_the_same_text_on_two_runs(two_commits, monkeypatch, capsys):
    first, second = two_commits
    outputs = []
    for _ in range(2):
        assert run_main(monkeypatch, ["diff", str(first), str(second), "--narrate"]) == 0
        outputs.append(capsys.readouterr().out)
    assert outputs[0] == outputs[1]
    assert "Compared with the old scan, 1 finding is new" in outputs[0]


def test_the_verb_says_it_does_not_gate(two_commits, monkeypatch, capsys):
    first, second = two_commits
    assert run_main(monkeypatch, ["diff", str(first), str(second)]) == 0
    assert scan_diff_render.GATING_NOTE in capsys.readouterr().out


# --- the constants the schema publishes ------------------------------------------------------------


def test_every_reason_code_and_warning_kind_the_diff_produces_is_in_the_schema(
    workspaces, tmp_path
):
    from analysis_lib.findings.schemas import load_schema

    schema = load_schema("depscan-diff")
    row = schema["properties"]["new"]["properties"]["findings"]["items"]
    assert row["properties"]["reason"]["properties"]["code"]["enum"] == list(
        scan_diff.REASON_CODES
    )
    assert schema["properties"]["warnings"]["items"]["properties"]["kind"]["enum"] == list(
        scan_diff.WARNING_KINDS
    )
    assert row["properties"]["changes"]["items"]["properties"]["field"]["enum"] == list(
        scan_diff.CHANGE_FIELDS
    )
    document = diff_document(*workspaces)
    produced = {
        r["reason"]["code"]
        for key in ("new", "fixed", "notScanned")
        for r in document[key]["findings"]
    }
    assert produced <= set(scan_diff.REASON_CODES)
    assert {w["kind"] for w in document["warnings"]} <= set(scan_diff.WARNING_KINDS)


# --- two real scans of consecutive commits ----------------------------------------------------------

ADVISORY_TABLE = {
    LODASH: (LODASH_ADV, "high"),
    DEBUG_OLD: (DEBUG_ADV, "medium"),
    SEMVER: (SEMVER_ADV, "high"),
}


def lockfile(versions):
    return json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "app"},
                **{f"node_modules/{name}": {"version": v} for name, v in versions.items()},
            },
        },
        indent=2,
    )


def git(cwd, *args):
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.com",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.com",
        },
    ).stdout.strip()


@pytest.fixture
def real_scans(monkeypatch):
    """Run the scan pipeline over a source tree with the database, the
    matching and the BOM generator stubbed. The BOM generator reads the
    tree's own lock file, so what the scan finds follows the commit that is
    checked out. Every stub records its calls."""
    calls = {"bom": [], "matching": []}

    def generate_boms(ctx, scan):
        lock = json.loads(Path(ctx.src_dir, "package-lock.json").read_text(encoding="utf-8"))
        purls = [
            f"pkg:npm/{key.split('/', 1)[1]}@{entry['version']}"
            for key, entry in lock["packages"].items()
            if key
        ]
        calls["bom"].append(sorted(purls))
        path = Path(ctx.reports_dir, "boms", "js", "app", "sbom-js-app.cdx.json")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "metadata": {
                        "component": {"name": "app", "type": "application", "bom-ref": "app"}
                    },
                    "components": [
                        {
                            "type": "library",
                            "name": purl.split("/")[-1].split("@")[0],
                            "version": purl.rsplit("@", 1)[1],
                            "purl": purl,
                            "bom-ref": purl,
                            "scope": "required",
                        }
                        for purl in purls
                    ],
                    "dependencies": [{"ref": "app", "dependsOn": purls}],
                }
            ),
            encoding="utf-8",
        )
        return SimpleNamespace(
            success=True, bom_files=[str(path)], primary=str(path), not_assessed=[]
        )

    def get_pkg_list(bom_file):
        document = json.loads(Path(bom_file).read_text(encoding="utf-8"))
        return (
            [
                {
                    "purl": c["purl"],
                    "name": c["name"],
                    "version": c["version"],
                    "bom-ref": c["bom-ref"],
                }
                for c in document["components"]
            ],
            [],
        )

    class Matching:
        def __init__(self, vdr_options):
            self.options = vdr_options

        def process(self):
            from analysis_lib.findings.exploitability import annotate_exploitability

            calls["matching"].append(sorted(p["purl"] for p in self.options.pkg_list))
            vulns = [
                {
                    "id": ADVISORY_TABLE[pkg["purl"]][0],
                    "bom-ref": f"{ADVISORY_TABLE[pkg['purl']][0]}/{pkg['purl']}",
                    "affects": [{"ref": pkg["purl"]}],
                    "ratings": [
                        {
                            "severity": ADVISORY_TABLE[pkg["purl"]][1],
                            "score": 7.5,
                            "method": "CVSSv31",
                        }
                    ],
                    "fixed_location": "9.9.9",
                }
                for pkg in self.options.pkg_list
                if pkg["purl"] in ADVISORY_TABLE
            ]
            result = SimpleNamespace(
                success=True,
                pkg_vulnerabilities=vulns,
                prioritized_pkg_vuln_trees={},
                exploitability=annotate_exploitability(vulns, self.options.exploitability_inputs),
            )
            return result

    vdb = {
        "present": True,
        "directory": "/tmp/vdb",
        "image": "ghcr.io/appthreat/vdb7-app-only:v7.0.x-xz",
        "flavor": "app-only",
        "shards": {"enabled": False, "present": []},
        "createdUtc": "2026-11-01T00:00:00+00:00",
        "ageHours": 10.0,
        "stale": False,
        "maxAgeHours": 48,
        "cveDataCount": 100,
        "cveIndexCount": 100,
        "extendedMetadataPresent": False,
        "cveMetadataRows": 0,
    }
    monkeypatch.setattr(
        vdb_setup, "resolve_scan_vdb_image", lambda args: ("oras://vdb", False, "app-only")
    )
    monkeypatch.setattr(vdb_setup, "vdb_download_needed", lambda url, directory: (False, ""))
    monkeypatch.setattr(vdb_setup, "configure_vdb_readonly", lambda: None)
    monkeypatch.setattr(vdb_setup, "ensure_vdb_usable", lambda: None)
    monkeypatch.setattr(pipeline, "_generate_boms", generate_boms)
    monkeypatch.setattr(pipeline, "get_pkgs_by_scope", lambda pkg_list: {})
    monkeypatch.setattr(pipeline, "get_pkg_list", get_pkg_list)
    monkeypatch.setattr(html_report, "render_documents", lambda *a, **k: None)
    monkeypatch.setattr(pipeline.console, "save_text", lambda *a, **k: None)
    monkeypatch.setattr(pipeline, "VDRAnalyzer", Matching)
    monkeypatch.setattr(doctor_mod, "_vdb_status", lambda: dict(vdb))
    return calls


def test_two_real_scans_of_consecutive_commits_list_exactly_what_the_commit_changed(
    real_scans, tmp_path
):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "package.json").write_text('{"name": "app"}', encoding="utf-8")
    (repo / "package-lock.json").write_text(
        lockfile({"lodash": "4.17.20", "debug": "4.3.1"}), encoding="utf-8"
    )
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "first")
    first_commit = git(repo, "rev-parse", "HEAD")
    # The second commit upgrades debug past its advisory and adds semver.
    (repo / "package-lock.json").write_text(
        lockfile({"lodash": "4.17.20", "debug": "4.3.4", "semver": "7.5.0"}), encoding="utf-8"
    )
    git(repo, "commit", "-q", "-a", "-m", "second")
    second_commit = git(repo, "rev-parse", "HEAD")
    assert first_commit != second_commit
    results = {}
    for name, commit in (("first", first_commit), ("second", second_commit)):
        git(repo, "checkout", "-q", commit)
        results[name] = api.scan(
            api.scan_options(
                src_dir_image=str(repo),
                project_type=["js"],
                reports_dir=str(tmp_path / f"reports-{name}"),
                no_banner=True,
            ),
            render=False,
        )
    # Positive control: the stubs ran once for each commit, over that
    # commit's own lock file, and the scans recorded different commits.
    assert real_scans["bom"] == [
        ["pkg:npm/debug@4.3.1", "pkg:npm/lodash@4.17.20"],
        ["pkg:npm/debug@4.3.4", "pkg:npm/lodash@4.17.20", "pkg:npm/semver@7.5.0"],
    ]
    assert len(real_scans["matching"]) == 2
    commits = []
    for result in results.values():
        assert result.manifest is not None
        commits.append(result.manifest["inputs"][0].get("git", {}).get("commit"))
    assert commits == [first_commit, second_commit]
    assert sorted(f["rule"] for f in results["first"].findings) == [DEBUG_ADV, LODASH_ADV]
    assert sorted(f["rule"] for f in results["second"].findings) == [LODASH_ADV, SEMVER_ADV]
    document = diff_document(tmp_path / "reports-first", tmp_path / "reports-second")
    assert rules(document["new"]) == [SEMVER_ADV]
    assert rules(document["fixed"]) == [DEBUG_ADV]
    assert counts(document)["changed"] == 0 and counts(document)["unchanged"] == 1
    assert document["new"]["findings"][0]["reason"]["code"] == "component-added"
    assert document["fixed"]["findings"][0]["reason"]["code"] == "version-changed"
    assert document["warnings"] == []
    assert document["scans"]["old"]["handle"] != document["scans"]["new"]["handle"]


# --- coverage the two scans did not share, and inputs of the wrong shape --------------------

CONAN_PKG = "pkg:conan/zlib@1.3.1"
ACTION_PKG = "pkg:github/actions/checkout@v4"
CPP_ADV = "CVE-2022-37434"
ACTION_ADV = "GHSA-aaaa-bbbb-cccc"


def _cpp_scan(path, *, github_project=False):
    """A scan of a cpp project that declares a conan recipe and a GitHub
    component, each with an advisory; with ``github_project`` it is instead
    a scan of a GitHub Actions project that declares the same GitHub
    component version, so the two scans share the purl type pkg:github
    and no project type."""
    fixture = ScanFixture(path)
    if github_project:
        fixture.project(
            Project(None, "github", "wf", "wf", components=[Dep(ACTION_PKG)], direct=[ACTION_PKG])
        )
    else:
        fixture.project(
            Project(
                None,
                "cpp",
                "lib",
                "lib",
                components=[Dep(CONAN_PKG), Dep(ACTION_PKG)],
                direct=[CONAN_PKG, ACTION_PKG],
            )
        )
        fixture.advisory(CPP_ADV, CONAN_PKG)
    fixture.advisory(ACTION_ADV, ACTION_PKG)
    return fixture.write()


def test_a_cpp_project_is_named_once_in_the_project_types_warning(tmp_path):
    """cpp carries four purl types; the warning and its payload still name
    the project type one time."""
    document = diff_document(_cpp_scan(tmp_path / "old"), _two_types(tmp_path / "new"))
    (warning,) = [w for w in document["warnings"] if w["kind"] == "project-types"]
    assert "only the old scan inventoried and matched cpp projects" in warning["message"]
    assert warning["old"] == ["cpp"]
    assert warning["new"] == ["js", "rust"]


def test_a_project_type_that_shares_a_purl_type_is_not_the_same_coverage(tmp_path):
    """A finding on a pkg:github component of the old cpp project is not
    fixed because the new scan has a GitHub Actions project: that project
    type is a different coverage of the same purl type."""
    old = _cpp_scan(tmp_path / "old")
    new = _cpp_scan(tmp_path / "new", github_project=True)
    document = diff_document(old, new)
    assert CPP_ADV not in rules(document["fixed"])
    not_scanned = {row["rule"]: row for row in document["notScanned"]["findings"]}
    assert CPP_ADV in not_scanned
    assert not_scanned[CPP_ADV]["reason"]["code"] == "coverage-removed"
    assert "did not inventory and match cpp projects" in not_scanned[CPP_ADV]["reason"]["detail"]


def _two_types(path, *, rust=True, rust_assessed=True):
    """A scan of a js project with lodash and, unless ``rust`` is false, a
    rust project with rustix, assessed unless ``rust_assessed`` is false."""
    fixture = ScanFixture(path)
    fixture.project(Project(None, "js", "app", "app", components=[Dep(LODASH)], direct=[LODASH]))
    if rust:
        fixture.project(
            Project(
                None,
                "rust",
                "cr",
                "cr",
                components=[Dep(RUSTIX)] if rust_assessed else [],
                direct=[RUSTIX] if rust_assessed else [],
                assessed=rust_assessed,
                reason=None if rust_assessed else "cargo was not found",
            )
        )
    fixture.advisory(LODASH_ADV, LODASH)
    if rust and rust_assessed:
        fixture.advisory(RUSTIX_ADV, RUSTIX)
    return fixture.write()


def test_a_type_the_new_scan_did_not_run_is_not_scanned_never_fixed(tmp_path):
    old = _two_types(tmp_path / "old")
    document = diff_document(old, _two_types(tmp_path / "new", rust=False), narrate=True)
    assert rules(document["fixed"]) == []
    (row,) = document["notScanned"]["findings"]
    assert row["rule"] == RUSTIX_ADV
    assert row["reason"]["code"] == "coverage-removed"
    assert "did not inventory and match rust projects" in row["reason"]["detail"]
    assert "project-types" in [w["kind"] for w in document["warnings"]]
    assert "the project types scanned differ" in document["narrative"]
    # The other way round, the finding is new because the old scan did not
    # look, not because a component was added.
    reverse = diff_document(_two_types(tmp_path / "old2", rust=False), old)
    (new_row,) = reverse["new"]["findings"]
    assert new_row["reason"]["code"] == "coverage-added"


def test_a_project_the_new_scan_did_not_assess_is_not_scanned_never_fixed(tmp_path):
    old = _two_types(tmp_path / "old")
    document = diff_document(old, _two_types(tmp_path / "new", rust_assessed=False), narrate=True)
    assert rules(document["fixed"]) == []
    (row,) = document["notScanned"]["findings"]
    assert row["reason"] == {
        "code": "coverage-removed",
        "detail": "the new scan listed project:rust/cr and did not assess it",
    }
    assert [w["kind"] for w in document["warnings"]] == ["projects"]
    assert "Coverage is the same" not in document["narrative"]


def test_an_analyzer_that_ran_in_one_scan_alone_is_a_warning(tmp_path):
    advisories = [(LODASH_ADV, LODASH, "high")]
    old = simple_scan(tmp_path / "old", [LODASH], advisories)
    new = simple_scan(tmp_path / "new", [LODASH], advisories, analyzers={"js": []})
    document = diff_document(old, new, narrate=True)
    (warning,) = [w for w in document["warnings"] if w["kind"] == "analyzers"]
    assert "not run in the new scan" in warning["message"]
    assert "Coverage is the same" not in document["narrative"]


def test_a_database_build_one_scan_did_not_record_is_not_called_the_same(tmp_path):
    advisories = [(LODASH_ADV, LODASH, "high")]
    old = simple_scan(tmp_path / "old", [LODASH], advisories)
    new = simple_scan(tmp_path / "new", [LODASH], advisories, db_created=None)
    document = diff_document(old, new, narrate=True)
    assert "the same database and" not in document["narrative"]
    assert "did not record its database build" in document["narrative"]


def test_a_scan_directory_without_a_manifest_is_compared_on_its_findings(tmp_path):
    advisories = [(LODASH_ADV, LODASH, "high")]
    old = simple_scan(tmp_path / "old", [LODASH], advisories)
    bare = tmp_path / "bare"
    shutil.copytree(old, bare)
    (bare / "depscan.manifest.json").unlink()
    document = diff_document(old, bare)
    assert counts(document)["unchanged"] == 1 and counts(document)["fixed"] == 0
    reasons = [n["reason"] for n in document["notAssessed"]]
    assert any("a scan directory without a manifest" in r for r in reasons)


@pytest.mark.parametrize(
    "field,value", [("components", 5), ("components", LODASH), ("severity", 3), ("rule", ["x"])]
)
def test_a_findings_file_with_a_wrong_type_one_level_down_still_diffs(tmp_path, field, value):
    advisories = [(LODASH_ADV, LODASH, "high")]
    old = simple_scan(tmp_path / "old", [LODASH], advisories)
    good = findings_file(old, tmp_path / "good.json")
    document = json.loads(Path(good).read_text())
    document["findings"][0][field] = value
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(document))
    result = diff_document(good, str(bad))
    rows = [r for key in ("new", "fixed", "changed") for r in result[key]["findings"]]
    for row in rows:
        assert all(isinstance(c, str) and c.startswith("pkg:") for c in row["components"])


def test_a_baseline_from_before_grading_shows_no_change_from_the_upgrade_alone(tmp_path):
    """A findings file written before the analyzer categories were graded
    (document version 2.1, from the master code of commit 2894c993, see
    test/data/findings-before-grading/README.md) against the same recordings built and
    graded by the current code: the findings gain a grade and their axes,
    and nothing about them changed, so the diff reports every finding
    unchanged. A missing axis reads as not_assessed and a grade the old
    scan never recorded is not a change."""
    from analysis_lib.evidence.adapters import blint as blint_adapter
    from analysis_lib.evidence.adapters import cdx_audit as audit_adapter
    from analysis_lib.findings.exploitability import load_rules

    root = Path(__file__).parent.parent
    baseline = Path(__file__).parent / "data" / "findings-before-grading" / "depscan.findings.json"
    blint_dir = root / "packages" / "analysis-lib" / "tests" / "data" / "blint"

    def load(path):
        return json.loads(Path(path).read_text(encoding="utf-8"))

    records = list(
        blint_adapter.extract(
            load(blint_dir / "findings.json"),
            source="blint/findings.json",
            producer_version="4.0.1",
            reviews_document=load(blint_dir / "reviews.json"),
            reviews_source="blint/reviews.json",
            coverage_document=load(blint_dir / "analysis-coverage.json"),
            coverage_source="blint/analysis-coverage.json",
            bom_components=load(blint_dir / "sbom-blint.json").get("components") or [],
        ).records
    )
    for mode in ("direct", "predictive"):
        records += audit_adapter.extract(
            load(Path(__file__).parent / "data" / "cdx-audit" / f"{mode}-report.json"),
            source=f"cdx-audit/{mode}-report.json",
            producer_version="13.9.0",
            mode=mode,
        ).records
    findings = scan_directory.build_findings(
        [], ["blint", "cdx-audit"], records, grading_rules=load_rules()
    )
    old = load(baseline)
    assert not any(f.get("exploitability") for f in old["findings"])
    assert all(f.get("exploitability") for f in findings)
    current = tmp_path / "current.json"
    current.write_text(json.dumps({"findings": findings}), encoding="utf-8")
    document = api.diff(str(baseline), str(current)).document()
    assert document["summary"]["oldFindings"] == document["summary"]["newFindings"] == 12
    assert document["changed"]["findings"] == []
    assert document["new"]["findings"] == []
    assert document["fixed"]["findings"] == []


def test_a_cpp_project_covers_every_purl_type_its_components_carry():
    """A cpp scan's covered types are the four its manifests arrive as
    (conan, vcpkg, generic, github), so a gap in one is attributed to the
    cpp project and its findings are comparable across two scans; a stage
    that did not complete covers nothing."""
    manifest = {
        "stages": [
            {"name": "inventory", "projectType": "cpp", "status": "completed"},
            {"name": "matching", "projectType": "cpp", "status": "completed"},
        ]
    }
    covered = scan_diff._covered_types(manifest)
    assert covered == {
        "conan": {"cpp"},
        "vcpkg": {"cpp"},
        "generic": {"cpp"},
        "github": {"cpp"},
    }
    manifest["stages"][1]["status"] = "not-assessed"
    assert scan_diff._covered_types(manifest) == {}
    # A project type with no purl-type mapping covers nothing.
    assert (
        scan_diff._covered_types(
            {
                "stages": [
                    {"name": "inventory", "projectType": "unknown-lang", "status": "completed"},
                    {"name": "matching", "projectType": "unknown-lang", "status": "completed"},
                ]
            }
        )
        == {}
    )
