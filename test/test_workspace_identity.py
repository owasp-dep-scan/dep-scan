"""Identity in a workspace scan: what two units that declare the same
vulnerable package at the same relative path get for ids, and how a reader
tells the declarations apart.

The scan is a real pipeline run over two git repositories (the fixtures of
``test_readonly_scan``), with the database and the cdxgen process stubbed and
the matching stage returning one advisory on the package both units declare.
"""

import json
import sqlite3
from pathlib import Path

import pytest

from analysis_lib.findings import handles
from analysis_lib.findings.decisions import load_decisions
from depscan import api
from depscan.lib import decisions as decisions_lib
from depscan.lib import pipeline

from test.test_readonly_scan import readonly_stubs, two_unit_workspace  # noqa: F401

DEP = "pkg:pypi/fakedep@1.0"
ADVISORY = "CVE-2024-4242"


class _Result:
    success = True
    direct_purls: dict = {}
    reached_purls: dict = {}
    reached_services: dict = {}
    endpoint_reached_purls: dict = {}
    prioritized_pkg_vuln_trees: dict = {}

    def __init__(self, vulns, exploitability):
        self.pkg_vulnerabilities = vulns
        self.exploitability = exploitability


@pytest.fixture
def advisory_on_the_shared_package(monkeypatch, readonly_stubs):  # noqa: F811
    """Matching reports one advisory on the package every unit's BOM holds."""

    class Analyzer:
        def __init__(self, vdr_options):
            self.vdr_options = vdr_options

        def process(self):
            from analysis_lib.findings.exploitability import annotate_exploitability

            vulns = [
                {
                    "id": ADVISORY,
                    "bom-ref": f"{ADVISORY}/{DEP}",
                    "affects": [{"ref": DEP}],
                    "ratings": [{"severity": "high", "score": 7.5, "method": "CVSSv31"}],
                    "fixed_location": "1.1",
                }
            ]
            graded = annotate_exploitability(vulns, self.vdr_options.exploitability_inputs)
            return _Result(vulns, graded)

    monkeypatch.setattr(pipeline, "VDRAnalyzer", Analyzer)
    return readonly_stubs


def _scan(workspace, reports, decisions=None):
    options = api.scan_options(
        src_dir_image=str(workspace),
        project_type=["js"],
        reports_dir=str(reports),
        profile="research",
        no_banner=True,
    )
    run = None
    if decisions is not None:
        run = decisions_lib.load_for_target(
            decisions_lib.DecisionOptions(named=load_decisions(str(decisions)))
        )
    return api.scan(options, render=False, decisions=run)


def test_two_units_that_declare_one_package_share_one_finding_and_two_declarations(
    two_unit_workspace,
    advisory_on_the_shared_package,
    tmp_path,  # noqa: F811
):
    reports = tmp_path / "reports"
    result = _scan(two_unit_workspace, reports)

    # Positive control: the stub ran and both units' BOMs hold the package.
    assert advisory_on_the_shared_package["cdxgen"], "the fake cdxgen never ran"
    findings = [f for f in result.findings if f["rule"] == ADVISORY]
    # One finding for both units: the fingerprint of an advisory finding
    # hashes the rule and the component and no file, so the two
    # declarations of the same package are one id.
    assert len(findings) == 1
    assert findings[0]["components"] == [DEP]
    assert findings[0]["component_handles"] == [handles.component_handle(DEP)]

    # The store keeps the two declarations apart: one component row per
    # unit, which is what every verb reads to tell them apart.
    connection = sqlite3.connect(str(reports / "evidence.db"))
    try:
        declared = connection.execute(
            "SELECT repository, project_type, token FROM component WHERE purl = ? "
            "ORDER BY repository",
            (DEP,),
        ).fetchall()
    finally:
        connection.close()
    assert declared == [("app", "js", "app"), ("lib", "js", "lib")]


def _decisions(tmp_path, expect: str) -> Path:
    path = tmp_path / "decisions.toml"
    path.write_text(expect, encoding="utf-8")
    return path


def test_a_gate_entry_on_a_unit_matches_the_merged_finding_through_either_unit(
    two_unit_workspace,
    advisory_on_the_shared_package,
    tmp_path,  # noqa: F811
):
    reports = tmp_path / "reports"
    decisions = _decisions(
        tmp_path,
        '[[expect]]\nid = "in-app"\naction = "fail"\nunit = "app"\n'
        '[[expect]]\nid = "in-lib"\naction = "warn"\nunit = "lib"\n'
        '[[expect]]\nid = "in-neither"\naction = "fail"\nunit = "elsewhere"\n'
        '[[expect]]\nid = "in-app-project-lib"\naction = "fail"\nunit = "app"\nproject = "js/lib"\n',
    )
    result = _scan(two_unit_workspace, reports, decisions)
    assert result.expectations is not None
    gate = {entry["id"]: entry for entry in result.expectations["results"]}
    finding_id = next(f["id"] for f in result.findings if f["rule"] == ADVISORY)
    assert gate["in-app"]["status"] == "fail"
    assert gate["in-app"]["findings"] == [finding_id]
    assert gate["in-lib"]["status"] == "warn"
    assert gate["in-lib"]["findings"] == [finding_id]
    # A unit with no declaration of the package, and a project name that
    # belongs to the other unit, both leave the finding alone.
    assert gate["in-neither"]["status"] == "pass"
    assert gate["in-app-project-lib"]["status"] == "pass"
    assert result.expectations["summary"]["fail"] == 1


def test_the_saved_scan_places_the_finding_in_both_units(
    two_unit_workspace,
    advisory_on_the_shared_package,
    tmp_path,  # noqa: F811
):
    """A saved scan answers the same selectors from its store."""
    from depscan.lib import placement as placement_lib

    reports = tmp_path / "reports"
    result = _scan(two_unit_workspace, reports)
    placement = placement_lib.from_store(str(reports))
    assert placement is not None
    finding = next(f for f in result.findings if f["rule"] == ADVISORY)
    placed = placement.of(finding)
    assert placed.units == {"app", "lib"}
    assert placed.projects == {("app", "js", "app"), ("lib", "js", "lib")}
    # The scan directory's findings document is what a reader sees: it names
    # no unit, which is why the placement exists.
    document = json.loads((reports / "depscan.findings.json").read_text(encoding="utf-8"))
    assert all("unit" not in finding for finding in document["findings"])


def test_report_gates_a_saved_workspace_scan_by_unit_through_the_store(
    two_unit_workspace,
    advisory_on_the_shared_package,
    tmp_path,
    capsys,  # noqa: F811
):
    """``depscan report --fail-on unit=...`` re-evaluates the saved findings
    and places them from the store, so the same selector gates a saved scan
    as gated the running one."""
    from depscan.lib import report as report_lib

    reports = tmp_path / "reports"
    _scan(two_unit_workspace, reports)
    capsys.readouterr()
    out = tmp_path / "gate.json"
    assert (
        report_lib.run_report_command([str(reports), "--fail-on", "unit=lib", "--out", str(out)])
        == 3
    )
    document = json.loads(out.read_text(encoding="utf-8"))
    assert document["results"][0]["status"] == "fail"
    assert len(document["results"][0]["findings"]) == 1
    # A unit the scan does not hold gates nothing: a pass, with the
    # finding counted nowhere.
    assert (
        report_lib.run_report_command(
            [str(reports), "--fail-on", "unit=elsewhere", "--out", str(out)]
        )
        == 0
    )
    assert json.loads(out.read_text(encoding="utf-8"))["results"][0]["findings"] == []
    # Without a store the placement is unknown and the entry says so
    # instead of passing.
    (reports / "evidence.db").unlink()
    assert (
        report_lib.run_report_command([str(reports), "--fail-on", "unit=lib", "--out", str(out)])
        == 0
    )
    result = json.loads(out.read_text(encoding="utf-8"))["results"][0]
    assert result["status"] == "not_evaluated"


def test_a_scan_that_recorded_no_declarations_cannot_place_a_finding():
    """An empty placement would let a unit selector pass without having
    looked at anything, so no declarations means no placement."""
    from depscan.lib import placement as placement_lib

    assert placement_lib.from_rows([], [{"name": "app", "path": "app"}]) is None
    placed = placement_lib.from_rows(
        [{"purl": DEP, "repository": "app", "project_type": "js", "token": "app"}],
        [{"name": "app", "path": "app"}],
    )
    assert placed is not None and placed.unit_names == ["app"]
