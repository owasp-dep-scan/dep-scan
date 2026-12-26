# ruff: noqa: F811 - the imported fixtures are named by the tests that use them
"""The files a saved scan names, and links swapped into it, stay inside the
roots the MCP server was given; VEX expiry dates that cannot be read do not
turn a statement into a permanent one."""

import json
import logging
import os
import shutil
import sys

import pytest
from analysis_lib.findings import decisions as decision_lib

from depscan.lib import decisions as decisions_lib
from depscan.lib import scan_directory
from depscan.mcp_server import confinement
from test.scan_fixtures import DATA_DIR
from test.test_mcp_tools import (  # noqa: F401
    call_document,
    call_error,
    drive,
    open_session,
    scan_stubs,
)

SECRET = "SECRET-FROM-OUTSIDE"

OUTSIDE_DECISIONS = f"""
[[triage]]
advisory = "*"
state = "in_triage"
owner = "{SECRET}"
mitigation = "{SECRET}"
"""


def _scan(tmp_path, decisions_record):
    scan_dir = tmp_path / "root" / "reports"
    shutil.copytree(DATA_DIR / "crypto-rows-scan", scan_dir)
    path = scan_dir / scan_directory.MANIFEST_FILE
    manifest = json.loads(path.read_text(encoding="utf-8"))
    for entry in [decisions_record, *decisions_record.get("vex", [])]:
        if "file" in entry:
            entry.setdefault("sha256", "0" * 64)
    if "file" in decisions_record:
        decisions_record.setdefault("selectedBy", "option")
    if decisions_record:
        manifest["decisions"] = decisions_record
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return scan_dir


def _outside(tmp_path, name, text):
    directory = tmp_path / "outside"
    directory.mkdir(exist_ok=True)
    (directory / name).write_text(text, encoding="utf-8")
    return directory / name


def _crypto_answers(open_session, scan_dir):
    async def scenario(session):
        listed = await call_document(
            session,
            "list_crypto",
            {"scan_dir": str(scan_dir), "limit": 200},
            "depscan-mcp-list_crypto-output",
        )
        plan = await call_document(
            session,
            "crypto_plan",
            {"scan_dir": str(scan_dir), "limit": 200},
            "depscan-mcp-crypto_plan-output",
        )
        return listed, plan

    return drive(open_session, scenario, (scan_dir.parent,))


@pytest.mark.parametrize("exists", [True, False])
@pytest.mark.parametrize("kind", ["file", "vex", "baseline"])
def test_crypto_tools_read_no_decisions_input_outside_the_roots(
    open_session, tmp_path, kind, exists
):
    target = tmp_path / "outside" / "input"
    if exists:
        _outside(tmp_path, "input", OUTSIDE_DECISIONS)
    if kind == "file":
        record = {"file": str(target), "selectedBy": "option"}
    elif kind == "vex":
        record = {"vex": [{"file": str(target)}]}
    else:
        inside = tmp_path / "root" / "decisions.toml"
        inside.parent.mkdir(parents=True)
        inside.write_text(f"[baseline]\nscan = {json.dumps(str(target))}\n", encoding="utf-8")
        record = {"file": str(inside), "selectedBy": "option"}
    scan_dir = _scan(tmp_path, record)
    listed, plan = _crypto_answers(open_session, scan_dir)
    answers = json.dumps([listed, plan])
    assert SECRET not in answers
    reasons = json.dumps(listed["notAssessed"])
    assert confinement.RULE_OUTSIDE in reasons
    assert "cannot be found" not in answers


def test_get_decisions_says_nothing_about_a_recorded_file_outside_the_roots(
    open_session, tmp_path
):
    scan_dir = _scan(tmp_path, {"file": str(tmp_path / "outside" / "no-such.toml")})

    async def scenario(session):
        return await call_error(session, "get_decisions", {"scan_dir": str(scan_dir)})

    message = drive(open_session, scenario, (scan_dir.parent,))
    assert confinement.RULE_OUTSIDE in message
    assert "cannot be found" not in message


def test_the_source_root_outside_the_roots_is_not_offered_for_walking(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    manifest = {"sourceRoot": str(outside)}
    roots = (str(tmp_path / "root"),)
    check = lambda path: confinement.confine(path, roots)  # noqa: E731
    assert decisions_lib.manifest_source_root(manifest, str(tmp_path)) == str(outside)
    with scan_directory.confined_reads(check):
        assert decisions_lib.manifest_source_root(manifest, str(tmp_path)) is None
        with scan_directory.scanning_target():
            assert decisions_lib.manifest_source_root(manifest, str(tmp_path)) == str(outside)


@pytest.mark.parametrize(
    "tool, arguments",
    [("list_findings", {}), ("list_crypto", {}), ("scan_summary", {})],
)
def test_a_link_swapped_in_during_the_walk_is_not_followed(
    open_session, tmp_path, monkeypatch, tool, arguments
):
    scan_dir = _scan(tmp_path, {})
    findings = scan_dir / scan_directory.FINDINGS_FILE
    document = json.loads(findings.read_text(encoding="utf-8"))
    document["findings"][0]["title"] = SECRET
    stolen = _outside(tmp_path, "findings.json", json.dumps(document))
    real_walk = confinement.confine_contents

    def swap_after_the_walk(directory, roots):
        real_walk(directory, roots)
        findings.unlink()
        findings.symlink_to(stolen)

    monkeypatch.setattr(confinement, "confine_contents", swap_after_the_walk)

    async def scenario(session):
        return await call_error(session, tool, {"scan_dir": str(scan_dir), **arguments})

    message = drive(open_session, scenario, (scan_dir.parent,))
    assert confinement.RULE_SYMLINK in message
    assert SECRET not in message


def test_a_resource_read_does_not_follow_a_link_swapped_in(tmp_path, open_session, monkeypatch):
    from depscan.mcp_server import resources

    scan_dir = _scan(tmp_path, {})
    findings = scan_dir / scan_directory.FINDINGS_FILE
    stolen = _outside(tmp_path, "findings.json", json.dumps({"findings": [], "note": SECRET}))
    real_walk = confinement.confine_contents

    def swap_after_the_walk(directory, roots):
        real_walk(directory, roots)
        findings.unlink()
        findings.symlink_to(stolen)

    monkeypatch.setattr(confinement, "confine_contents", swap_after_the_walk)

    async def scenario(session):
        with pytest.raises(Exception) as caught:  # noqa: PT011 - the protocol error
            await session.read_resource(resources.scan_resource_uri(str(scan_dir), "findings"))
        return str(caught.value)

    message = drive(open_session, scenario, (scan_dir.parent,))
    assert confinement.RULE_SYMLINK in message
    assert SECRET not in message


@pytest.mark.skipif(
    sys.platform == "win32", reason="Windows refuses to replace a file that is open"
)
def test_a_file_replaced_between_the_open_and_the_check_is_refused(tmp_path):
    path = tmp_path / "a.json"
    path.write_text("{}", encoding="utf-8")

    def replace_then_allow(checked):
        other = tmp_path / "b.json"
        other.write_text("{}", encoding="utf-8")
        os.replace(other, path)
        return os.path.realpath(checked)

    with scan_directory.confined_reads(replace_then_allow):
        with pytest.raises(scan_directory.FileSwappedError):
            scan_directory.open_confined(str(path))
    with scan_directory.open_confined(str(path)) as handle:
        assert handle.read() == "{}"


def test_a_path_that_names_another_file_after_the_open_is_refused(tmp_path):
    path = tmp_path / "a.json"
    path.write_text("{}", encoding="utf-8")
    other = tmp_path / "b.json"
    other.write_text("{}", encoding="utf-8")

    # The check resolves the path to another allowed file, as it would for a
    # link that was pointed elsewhere after the open.
    with scan_directory.confined_reads(lambda _checked: os.path.realpath(other)):
        with pytest.raises(scan_directory.FileSwappedError):
            scan_directory.open_confined(str(path))
    with scan_directory.confined_reads(os.path.realpath):
        with scan_directory.open_confined(str(path)) as handle:
            assert handle.read() == "{}"


def test_a_directory_that_cannot_be_listed_refuses_the_scan(tmp_path, monkeypatch):
    (tmp_path / "locked").mkdir()
    real_scandir = os.scandir

    def scandir(path="."):
        if os.path.basename(str(path)) == "locked":
            raise PermissionError(13, "Permission denied", str(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir)
    with pytest.raises(confinement.PathOutsideRootsError, match="cannot be listed"):
        confinement.confine_contents(str(tmp_path), (str(tmp_path),))


def _cyclonedx(analysis=None, properties=None):
    entry = {"id": "CVE-2021-23337", "affects": [{"ref": "pkg:npm/lodash@4.17.20"}]}
    if analysis is not None:
        entry["analysis"] = analysis
    if properties:
        entry["properties"] = properties
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "vulnerabilities": [entry]}


def _openvex(**statement):
    return {
        "statements": [
            {
                "vulnerability": {"name": "CVE-2021-23337"},
                "products": [{"@id": "pkg:npm/lodash@4.17.20"}],
                "status": "not_affected",
                **statement,
            }
        ]
    }


BAD = "last quarter of 2024"


@pytest.mark.parametrize(
    "document",
    [
        _cyclonedx({"state": "not_affected", "expires": BAD}),
        _cyclonedx(
            {"state": "not_affected"},
            [{"name": f"{decision_lib.TRIAGE_PROPERTY_PREFIX}expires", "value": BAD}],
        ),
        _cyclonedx(
            properties=[
                {
                    "name": f"{decision_lib.TRIAGE_COMPONENT_PROPERTY}pkg:npm/lodash@4.17.20",
                    "value": json.dumps({"state": "not_affected", "expires": BAD}),
                }
            ]
        ),
        _cyclonedx({"state": "not_affected", "expires": 2024}),
        _openvex(expires=BAD),
    ],
    ids=["analysis", "property", "per-component", "number", "openvex"],
)
def test_a_statement_with_an_unreadable_expiry_is_not_applied(tmp_path, caplog, document):
    path = tmp_path / "vex.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with caplog.at_level(logging.WARNING):
        assert decisions_lib.load_vex_decisions(str(path)) == []
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "1 statement(s) were not applied" in warnings[0]


@pytest.mark.parametrize(
    "document",
    [
        _cyclonedx({"state": "not_affected", "expires": "2026-12-31", "due": BAD}),
        _openvex(expires="2026-12-31", timestamp=BAD),
        _openvex(expires=""),
    ],
    ids=["cyclonedx-due", "openvex-created", "empty"],
)
def test_other_dates_and_a_date_without_a_time_keep_the_statement(tmp_path, document):
    path = tmp_path / "vex.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    [entry] = decisions_lib.load_vex_decisions(str(path))
    assert entry.expires in ("2026-12-31T00:00:00Z", None)
    assert entry.due is None and entry.created is None
    # No justification is asked of a VEX document.
    assert entry.state == "not_affected" and entry.justification is None


@pytest.mark.parametrize("earlier", [False, True], ids=["empty", "earlier scan"])
@pytest.mark.parametrize("named", [True, False], ids=["reports_dir", "default"])
def test_a_reports_link_leaving_the_project_is_refused_by_the_scan(
    open_session, tmp_path, monkeypatch, scan_stubs, named, earlier
):
    """The link stays inside the roots, so only the scan's own check can see
    that it leads out of the project, and it needs the path as it was given."""
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("import requests\n", encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    if earlier:
        (elsewhere / "depscan.manifest.json").write_text("{}", encoding="utf-8")
    before = list(elsewhere.iterdir())
    (project / "reports").symlink_to(elsewhere, target_is_directory=True)
    monkeypatch.chdir(project)
    arguments = {"target": str(project), "execute": True}
    if named:
        arguments["reports_dir"] = str(project / "reports")

    async def scenario(session):
        return await call_document(session, "run_scan", arguments, "depscan-mcp-run_scan-output")

    entry = drive(open_session, scenario, (tmp_path,), allow_scans=True)["entry"]
    assert entry["kind"] is None and "leads out of" in entry["error"]
    assert list(elsewhere.iterdir()) == before
    assert scan_stubs["calls"]["cdxgen"] == []


@pytest.mark.parametrize("execute", [False, True], ids=["dry-run", "execute"])
def test_options_the_parser_refuses_are_a_tool_error(
    open_session, tmp_path, monkeypatch, scan_stubs, execute
):
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    monkeypatch.setenv("DEPSCAN_PROJECT_TYPE", "--bad")

    async def scenario(session):
        arguments = {"target": str(project), "execute": execute}
        first = await call_error(session, "run_scan", arguments)
        # The server still answers.
        return first, await call_error(session, "run_scan", arguments)

    first, second = drive(open_session, scenario, (tmp_path,), allow_scans=True)
    assert "not a project type" in first and first == second
