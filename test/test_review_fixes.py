"""Regression tests for defects found by reviewing the why, query and MCP work.

Each test reproduces the defect on the shape that showed it on a real scan,
and keeps a control that shows the path it guards still works.
"""

import contextlib
import json
import shutil
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict

import pytest
from analysis_lib.findings import handles
from analysis_lib.findings.decisions import Decisions, evaluate_gate, parse_fail_on
from analysis_lib.findings.schemas import validate

from depscan import api, cli
from test.mcp_client import call, call_error, drive
from test.scan_fixtures import LODASH, LODASH_ADVISORY, workspace_scan


@pytest.fixture(scope="module")
def scan_dir(tmp_path_factory):
    return workspace_scan(tmp_path_factory.mktemp("review").resolve() / "scan")


def run_main(monkeypatch, argv):
    monkeypatch.setattr(sys, "argv", ["depscan", *argv])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    return excinfo.value.code


# --- a findings document with wrong types one level down -------------------------------


@pytest.fixture
def hostile(scan_dir, tmp_path):
    """A copy of the scan whose findings carry wrong types inside: an
    exploitability that is a string, components that are not a list, a triage
    that is a number. A scan never writes these; a hand-edited or corrupted
    file can, and a reader must not crash on it."""
    copy = tmp_path / "hostile"
    shutil.copytree(scan_dir, copy)
    path = copy / "depscan.findings.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    findings = document["findings"]
    assert len(findings) >= 3, "the control is wrong: the fixture has too few findings"
    findings[0]["exploitability"] = "not an object"
    findings[1]["components"] = {"pkg:npm/lodash@4.17.20": True}
    findings[2]["triage"] = 5
    path.write_text(json.dumps(document), encoding="utf-8")
    return copy


@pytest.mark.parametrize(
    "expression",
    ["grade=moderate", "purl=pkg:npm/lodash", "reach=reached", f"rule={LODASH_ADVISORY}"],
)
def test_a_query_and_a_gate_read_wrong_types_without_crashing(hostile, expression):
    result = api.load_scan(str(hostile))
    answer = api.query(result, where=expression)
    validate("depscan-query", answer)
    gate = evaluate_gate(result.findings, [], Decisions(), cli_expects=[parse_fail_on(expression)])
    assert gate.results[0].status in ("pass", "fail")
    # A finding whose components are not a list names no component, so a purl
    # selector never matches it through the dict's keys.
    if expression.startswith("purl="):
        broken = result.findings[1]["id"]
        assert broken not in {row["id"] for row in answer["findings"]}


def test_the_control_finds_the_lodash_finding_in_the_unchanged_scan(scan_dir):
    answer = api.query(api.load_scan(str(scan_dir)), where="purl=pkg:npm/lodash")
    assert answer["total"] >= 1
    assert all(LODASH in row["components"] for row in answer["findings"])


# --- a scan with one BOM and no projects file ------------------------------------------


@pytest.fixture
def single_bom(scan_dir, tmp_path):
    """A scan whose store has components and no project rows, which is what a
    run that is not per project (one BOM for the tree) writes."""
    copy = tmp_path / "single"
    shutil.copytree(scan_dir, copy)
    with contextlib.closing(sqlite3.connect(str(copy / "evidence.db"))) as conn:
        with conn:
            conn.execute("DELETE FROM project")
    return copy


def test_a_project_only_the_components_name_is_explained(single_bom):
    result = api.load_scan(str(single_bom))
    document = api.why(result, "project:app/js/app")
    validate("depscan-why", document)
    assert document["kind"] == "project"
    project = document["project"]
    assert project["assessed"] is True
    assert project["bom"] is not None and project["bom"].endswith(".cdx.json")
    assert [row["projectType"] for row in document["projectTypes"]] == ["js"]
    assert document["projectTypes"][0]["assessed"] == 1
    assert document["executables"]["bomsInScope"] == 1
    # The bare token resolves to it too.
    assert api.resolve(result, "app", kinds=["project"])["total"] == 1


def test_the_control_project_row_wins_when_the_projects_file_lists_it(scan_dir):
    document = api.why(api.load_scan(str(scan_dir)), "project:app/js/app")
    assert document["kind"] == "project"
    assert document["project"]["directory"] == "app"


# --- the MCP purl argument ---------------------------------------------------------------


def test_list_findings_refuses_a_purl_that_looks_like_a_handle_and_is_not_one(scan_dir):
    root = Path(scan_dir).parent
    lodash = handles.component_handle(LODASH)
    digest = lodash[len(handles.COMPONENT_PREFIX) :]

    async def scenario(session):
        out: Dict[str, Any] = {}
        out["short"] = await call_error(
            session, "list_findings", {"scan_dir": str(scan_dir), "purl": "cmp-" + digest[:1]}
        )
        out["exact"] = await call(
            session, "list_findings", {"scan_dir": str(scan_dir), "purl": lodash}
        )
        # A longer handle whose extra digits are wrong names no component.
        out["wrong-tail"] = await call(
            session, "list_findings", {"scan_dir": str(scan_dir), "purl": lodash + "0000"}
        )
        return out

    out = drive(scenario, [root])
    assert "is not a component handle" in out["short"]
    assert out["exact"]["total"] >= 1
    assert all(lodash in finding["component_handles"] for finding in out["exact"]["findings"]), (
        "the control: the exact handle keeps the lodash findings"
    )
    full = handles.COMPONENT_PREFIX + _sha256(LODASH)
    assert full.startswith(lodash) and not full.startswith(lodash + "0000"), (
        "the control is wrong: the extra digits must differ from the digest's"
    )
    assert out["wrong-tail"]["total"] == 0


def _sha256(purl):
    import hashlib

    from analysis_lib.findings.vdr_convert import comparable_purl

    return hashlib.sha256(comparable_purl(purl).encode("utf-8")).hexdigest()


# --- the why limit ------------------------------------------------------------------------


@pytest.mark.parametrize("limit", ["0", "51", "-3"])
def test_why_refuses_a_limit_outside_its_range(scan_dir, monkeypatch, capsys, limit):
    assert run_main(monkeypatch, ["why", LODASH_ADVISORY, str(scan_dir), "--limit", limit]) == 2
    assert "--limit is from 1 to 50" in capsys.readouterr().err


@pytest.mark.parametrize("limit", ["1", "50"])
def test_why_takes_a_limit_at_either_end_of_its_range(scan_dir, monkeypatch, capsys, limit):
    assert run_main(monkeypatch, ["why", LODASH_ADVISORY, str(scan_dir), "--limit", limit]) == 0
    capsys.readouterr()
