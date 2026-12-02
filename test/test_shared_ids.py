"""One advisory on two versions of a package is two findings with one id.

A fingerprint leaves the version out, so a scan can hold two findings that
carry the same ``dsf1:`` id and differ in the component they are on. An id
alone cannot choose between them, so nothing that takes one may answer for
the first it finds: ``why`` lists the findings and says how to choose, the
component handle chooses, and the MCP tools refuse the id until it does. The
answers a ``next`` field offers carry the choice.
"""

import json
import sys
from typing import Any, Dict

import pytest
from analysis_lib.findings import handles
from analysis_lib.findings.schemas import validate

from depscan import api, cli
from depscan.mcp_server import followups
from test.mcp_client import call, call_error, drive
from test.scan_fixtures import DEBUG, DEBUG_ADVISORY, DEBUG_OLD, EXPRESS, shared_id_scan
from test.test_mcp_next import run_call, walk

OLD_HANDLE = handles.component_handle(DEBUG_OLD)
NEW_HANDLE = handles.component_handle(DEBUG)


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    root = tmp_path_factory.mktemp("shared").resolve()
    return root, shared_id_scan(root / "scan")


@pytest.fixture(scope="module")
def result(shared):
    return api.load_scan(str(shared[1]))


def _finding_id(result):
    ids = {f["id"] for f in result.findings if f["rule"] == DEBUG_ADVISORY}
    assert len(ids) == 1, "the fixture is wrong: the two findings must share one id"
    return ids.pop()


def test_the_fixture_holds_two_findings_with_one_id(result):
    findings = [f for f in result.findings if f["rule"] == DEBUG_ADVISORY]
    assert len(findings) == 2
    assert {c for f in findings for c in f["components"]} == {DEBUG_OLD, DEBUG}
    assert len({f["id"] for f in findings}) == 1
    grades = {f["components"][0]: f["exploitability"]["grade"] for f in findings}
    assert grades == {DEBUG_OLD: "high", DEBUG: "low"}


def test_resolve_lists_both_findings_and_the_component_that_chooses_each(result):
    answer = api.resolve(result, _finding_id(result), kinds=["finding"])
    assert answer["total"] == 2
    chosen = {c["components"][0]: c["narrowedBy"]["component"] for c in answer["candidates"]}
    assert chosen == {DEBUG_OLD: OLD_HANDLE, DEBUG: NEW_HANDLE}


def test_why_lists_the_findings_instead_of_explaining_the_first(result):
    document = api.why(result, _finding_id(result))
    validate("depscan-why", document)
    assert document["kind"] == "candidates" and document["total"] == 2
    assert "component" in document["reason"]
    assert {c["narrowedBy"]["component"] for c in document["candidates"]} == {
        OLD_HANDLE,
        NEW_HANDLE,
    }


@pytest.mark.parametrize(
    ("component", "purl", "grade"),
    [(OLD_HANDLE, DEBUG_OLD, "high"), (NEW_HANDLE, DEBUG, "low")],
)
def test_the_component_handle_chooses_the_finding_it_names(result, component, purl, grade):
    document = api.why(result, _finding_id(result), component=component)
    validate("depscan-why", document)
    assert document["kind"] == "finding"
    assert document["finding"]["components"] == [purl]
    assert document["grade"]["value"] == grade
    # A longer form of the handle, as far as the digest goes, chooses the same one.
    full = handles.COMPONENT_PREFIX + _full_digest(purl)
    assert api.why(result, _finding_id(result), component=full)["finding"]["components"] == [purl]


def _full_digest(purl):
    import hashlib

    from analysis_lib.findings.vdr_convert import comparable_purl

    return hashlib.sha256(comparable_purl(purl).encode("utf-8")).hexdigest()


def test_a_component_the_findings_are_not_on_is_no_match_and_not_a_guess(result):
    other = handles.component_handle(EXPRESS)
    document = api.why(result, _finding_id(result), component=other)
    validate("depscan-why", document)
    assert document["kind"] == "no-match"
    assert other in document["reason"]


@pytest.mark.parametrize("bad", ["abc", "cmp-abc", "dsf1:" + "0" * 64, "cmp-" + "g" * 12, ""])
def test_a_component_that_is_no_component_handle_is_refused(result, bad):
    with pytest.raises(ValueError, match="cmp- handle"):
        api.why(result, _finding_id(result), component=bad)


def test_a_component_narrows_a_package_name_too(result):
    # The bare name fits both versions; the handle of one keeps that one.
    assert api.why(result, "debug")["kind"] == "candidates"
    document = api.why(result, "debug", component=NEW_HANDLE)
    assert document["kind"] == "component"
    assert document["subject"]["handle"] == NEW_HANDLE


# --- the command ----------------------------------------------------------------------


def run_main(monkeypatch, argv):
    monkeypatch.setattr(sys, "argv", ["depscan", *argv])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    return excinfo.value.code


def test_the_verb_says_how_to_choose_and_then_explains(shared, result, monkeypatch, capsys):
    reports = str(shared[1])
    finding = _finding_id(result)
    assert run_main(monkeypatch, ["why", finding, reports]) == 2
    out = capsys.readouterr().out
    assert "choose with" in out
    assert f"--component {OLD_HANDLE}" in out and f"--component {NEW_HANDLE}" in out
    assert run_main(monkeypatch, ["why", finding, reports, "--component", OLD_HANDLE]) == 0
    text = capsys.readouterr().out
    assert DEBUG_OLD in text and "grade high" in text
    assert (
        run_main(
            monkeypatch,
            ["why", finding, reports, "--component", NEW_HANDLE, "--format", "json"],
        )
        == 0
    )
    document = json.loads(capsys.readouterr().out)
    assert document["kind"] == "finding" and document["finding"]["components"] == [DEBUG]


def test_the_verb_refuses_a_component_that_is_no_handle_before_it_reads_the_scan(
    tmp_path, monkeypatch, capsys
):
    assert run_main(monkeypatch, ["why", "x", str(tmp_path), "--component", "abc"]) == 2
    assert "--component must be a cmp- handle" in capsys.readouterr().err
    assert (
        run_main(
            monkeypatch, ["why", "x", str(tmp_path), "--component", "abc", "--format", "json"]
        )
        == 2
    )
    error = json.loads(capsys.readouterr().out)["error"]
    assert error["exitCode"] == 2 and "cmp- handle" in error["message"]


# --- the tools ------------------------------------------------------------------------


def test_the_tools_refuse_a_shared_id_until_a_component_chooses(shared, result, monkeypatch):
    root, scan = shared
    finding = _finding_id(result)
    # The fixture holds no evidence the explanation could render, so the
    # explanation text is stubbed; the control below shows the real one
    # refuses this scan, which is what the stub stands in for.
    with pytest.raises(api.ScanError, match="no output"):
        api.explain(result)
    monkeypatch.setattr(api, "explain", lambda *args, **kwargs: "the explanation of the scan")

    async def scenario(session):
        out: Dict[Any, Any] = {}
        for tool in ("get_finding", "explain_finding"):
            out[tool, "refused"] = await call_error(
                session, tool, {"scan_dir": str(scan), "finding_id": finding}
            )
            out[tool, "old"] = await call(
                session,
                tool,
                {"scan_dir": str(scan), "finding_id": finding, "component": OLD_HANDLE},
            )
            out[tool, "new"] = await call(
                session,
                tool,
                {"scan_dir": str(scan), "finding_id": finding, "component": NEW_HANDLE},
            )
        out["why", "refused"] = await call(
            session, "why", {"scan_dir": str(scan), "subject": finding}
        )
        out["why", "old"] = await call(
            session, "why", {"scan_dir": str(scan), "subject": finding, "component": OLD_HANDLE}
        )
        out["bad"] = await call_error(
            session,
            "get_finding",
            {"scan_dir": str(scan), "finding_id": finding, "component": "abc"},
        )
        out["other"] = await call_error(
            session,
            "get_finding",
            {
                "scan_dir": str(scan),
                "finding_id": finding,
                "component": handles.component_handle(EXPRESS),
            },
        )
        return out

    out = drive(scenario, [root])
    for tool in ("get_finding", "explain_finding"):
        refused = out[tool, "refused"]
        # The refusal lists what to choose from.
        assert OLD_HANDLE in refused and NEW_HANDLE in refused and "component" in refused
        old, new = out[tool, "old"], out[tool, "new"]
        assert old["finding"]["components"] == [DEBUG_OLD]
        assert new["finding"]["components"] == [DEBUG]
    # explain_finding nests the explanation of the finding it returned.
    assert out["explain_finding", "old"]["why"]["finding"]["components"] == [DEBUG_OLD]
    assert out["explain_finding", "old"]["why"]["grade"]["value"] == "high"
    assert out["explain_finding", "new"]["why"]["grade"]["value"] == "low"
    assert out["why", "refused"]["kind"] == "candidates"
    assert out["why", "old"]["kind"] == "finding"
    assert out["why", "old"]["finding"]["components"] == [DEBUG_OLD]
    # The input schema refuses the value before the tool runs, naming the argument.
    assert "component" in out["bad"] and "'abc'" in out["bad"]
    assert "no finding with id" in out["other"]


def test_an_id_that_names_one_finding_needs_no_component(tmp_path, monkeypatch):
    from test.scan_fixtures import workspace_scan

    root = tmp_path.resolve()
    scan = workspace_scan(root / "scan")
    loaded = api.load_scan(str(scan))
    finding = sorted(loaded.findings, key=lambda f: f["id"])[0]
    assert len([f for f in loaded.findings if f["id"] == finding["id"]]) == 1
    # The explanation text is stubbed, as in the test above.
    with pytest.raises(api.ScanError, match="no output"):
        api.explain(loaded)
    monkeypatch.setattr(api, "explain", lambda *args, **kwargs: "the explanation of the scan")

    async def scenario(session):
        plain = await call(
            session, "get_finding", {"scan_dir": str(scan), "finding_id": finding["id"]}
        )
        explained = await call(
            session, "explain_finding", {"scan_dir": str(scan), "finding_id": finding["id"]}
        )
        return plain, explained

    plain, explained = drive(scenario, [root])
    assert plain["finding"]["id"] == finding["id"]
    assert explained["why"]["kind"] == "finding"


def test_every_call_a_next_names_explains_one_finding_and_not_the_first_of_two(shared, result):
    root, scan = shared

    async def scenario(session):
        starts = [
            ("scan_summary", {}),
            ("list_findings", {}),
            ("get_finding", {"finding_id": _finding_id(result), "component": OLD_HANDLE}),
            ("resolve", {"text": _finding_id(result)}),
            ("get_decisions", {}),
        ]
        ran = []
        for tool, arguments in starts:
            ran += await walk(session, scan, [(tool, arguments)], False)
        return ran

    ran = drive(scenario, [root])
    named = {
        (item["tool"], json.dumps(item["arguments"], sort_keys=True))
        for _tool, _arguments, document in ran
        for item in document["next"]
    }
    explained = []
    for tool, arguments, document in ran:
        key = (tool, json.dumps({k: v for k, v in arguments.items()}, sort_keys=True))
        if tool == "why" and key in named:
            assert document["kind"] not in ("candidates", "no-match"), (arguments, document)
            explained.append((arguments, document))
    # Positive control: a next call explained a finding of the shared id, and
    # carried the component that says which of the two it meant.
    shared_calls = [
        (arguments, document)
        for arguments, document in explained
        if arguments["subject"] == _finding_id(result)
    ]
    assert shared_calls, "no next call named the shared finding"
    for arguments, document in shared_calls:
        assert arguments["component"] in (OLD_HANDLE, NEW_HANDLE)
        assert handles.names_component(
            arguments["component"], document["finding"]["components"][0]
        )
    # No why call of the walk names the shared id without saying which finding.
    for tool, arguments, _document in ran:
        if tool == "why" and arguments.get("subject") == _finding_id(result):
            assert "component" in arguments, arguments


def test_a_page_and_a_list_of_candidates_name_the_component_of_the_finding_they_explain(
    shared, result
):
    root, scan = shared
    finding = _finding_id(result)

    async def scenario(session):
        page = await run_call(session, "list_findings", {}, scan, False)
        candidates = await run_call(session, "resolve", {"text": finding}, scan, False)
        return page, candidates

    page, candidates = drive(scenario, [root])
    # The page lists the high finding first, and the call that explains it
    # says which of the two findings with that id it is.
    first = page["next"][0]
    assert first["tool"] == "why"
    assert first["arguments"]["subject"] == finding
    assert first["arguments"]["component"] == OLD_HANDLE
    # Each candidate is explained with its own component.
    chosen = [
        item["arguments"]["component"] for item in candidates["next"] if item["tool"] == "why"
    ]
    assert sorted(chosen) == sorted([OLD_HANDLE, NEW_HANDLE])


def test_an_id_a_response_names_without_its_finding_is_offered_as_a_resolve(shared, result):
    root, scan = shared
    finding = _finding_id(result)
    unshared = "dsf1:" + "0" * 64
    call = followups.Call(
        tool="get_decisions", args={"scan_dir": str(scan)}, session=False, roots=(str(root),)
    )
    plan = followups._Plan(call, {}, [])
    plan.why(finding, "a response named the id and no component")
    plan.why(finding, "a response named the finding and its component", component=OLD_HANDLE)
    plan.why(unshared, "an id no two findings share")
    offered = [(item["tool"], item["arguments"]) for item in plan.calls]
    scan_dir = plan.scan_dir_text
    assert offered == [
        ("resolve", {"text": finding, "scan_dir": scan_dir}),
        ("why", {"subject": finding, "component": OLD_HANDLE, "scan_dir": scan_dir}),
        # The control: an id that is not shared stays a plain why.
        ("why", {"subject": unshared, "scan_dir": scan_dir}),
    ]
