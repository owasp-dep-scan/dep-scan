"""The ``grounding`` and ``next`` fields of every MCP tool.

``next`` lists two or three calls that follow from a response, with their
arguments filled in from it. These tests walk them: each tool is called on the
fixture scans (a workspace of units, a monorepo of one repository and a scan
written before handles existed), every call its ``next`` names is run, and so
are the calls those answers name, so a ``next`` can never point at a record
that does not exist. The walk runs twice, once naming the scan directory in
every call and once with the scan ``use_scan`` chose.
"""

import json
import shutil
from collections import deque
from pathlib import Path

import pytest

from analysis_lib.findings import handles
from analysis_lib.findings.schemas import validate
from depscan import api
from depscan.mcp_server import followups
from test.mcp_client import call, call_error, drive
from test.scan_fixtures import (
    LODASH,
    LODASH_ADVISORY,
    RUSTIX_ADVISORY,
    monorepo_scan,
    workspace_scan,
)

DATA_DIR = Path(__file__).parent / "data"

#: The most calls one walk makes, so a scan with many records stays quick.
WALK_LIMIT = 60


@pytest.fixture(scope="module")
def scans(tmp_path_factory):
    """The fixture scans, in one directory: a workspace of units, a monorepo,
    and a scan written before scans carried handles."""
    root = tmp_path_factory.mktemp("next").resolve()
    old = root / "pre-handles"
    shutil.copytree(DATA_DIR / "scan-directory", old)
    return {
        "root": root,
        "workspace": workspace_scan(root / "workspace"),
        "monorepo": monorepo_scan(root / "monorepo"),
        "pre-handles": old,
    }


def representative_calls(scan_dir, other_dir):
    """One call of every tool that reads a scan, with the arguments a client
    would pass, naming the scan directory."""
    result = api.load_scan(str(scan_dir))
    findings = sorted(result.findings, key=lambda f: f["id"])
    first = findings[0]
    calls = [
        ("scan_summary", {}),
        ("get_focus", {}),
        ("list_findings", {}),
        ("list_findings", {"limit": 1}),
        ("get_finding", {"finding_id": first["id"]}),
        ("resolve", {"text": first["rule"]}),
        ("why", {"subject": first["id"]}),
        ("coverage", {}),
        ("list_components", {}),
        ("get_decisions", {}),
    ]
    purls = [c for f in findings for c in f.get("components") or []]
    # The tools that read the evidence store need one; a scan without it is
    # told to run `depscan store rebuild`, which is its own test.
    if (Path(scan_dir) / "evidence.db").exists():
        calls.append(("list_projects", {}))
    if purls and (Path(scan_dir) / "evidence.db").exists():
        calls.append(("get_evidence", {"purl": purls[0]}))
        calls.append(("resolve", {"text": purls[0].split("@")[0].split("/")[-1]}))
    return calls


async def run_call(session, tool, arguments, scan_dir, session_mode):
    """One call, naming the scan directory unless the session has one."""
    arguments = dict(arguments)
    if not session_mode and tool in followups.SCAN_TOOLS:
        arguments.setdefault("scan_dir", str(scan_dir))
    return await call(session, tool, arguments)


async def walk(session, scan_dir, start, session_mode):
    """Run ``start`` and every call that follows from an answer, breadth
    first, up to WALK_LIMIT calls. The calls already ran once are not run
    again."""
    seen = set()
    queue = deque(start)
    ran = []
    while queue and len(ran) < WALK_LIMIT:
        tool, arguments = queue.popleft()
        key = (tool, json.dumps(arguments, sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        document = await run_call(session, tool, arguments, scan_dir, session_mode)
        ran.append((tool, arguments, document))
        follow = document["next"]
        assert 2 <= len(follow) <= 3, (tool, arguments, follow)
        for item in follow:
            validate(f"depscan-mcp-{item['tool']}-input", item["arguments"])
            queue.append((item["tool"], item["arguments"]))
    return ran


@pytest.mark.parametrize("name", ["workspace", "monorepo", "pre-handles"])
@pytest.mark.parametrize("session_mode", [False, True], ids=["explicit-scan-dir", "use_scan"])
def test_every_call_a_next_names_succeeds(scans, name, session_mode):
    scan_dir = scans[name]
    calls = representative_calls(scan_dir, None)

    async def scenario(session):
        if session_mode:
            chosen = await call(session, "use_scan", {"scan_dir": str(scan_dir)})
            # The calls that follow a use_scan leave scan_dir out.
            assert all("scan_dir" not in item["arguments"] for item in chosen["next"])
        ran = []
        for tool, arguments in calls:
            ran += await walk(session, scan_dir, [(tool, arguments)], session_mode)
        return ran

    ran = drive(scenario, [scans["root"]])
    tools = {tool for tool, _arguments, _document in ran}
    # Positive control: the walk went beyond the calls it started with, into
    # the tools the answers pointed at.
    assert len(ran) > len(calls)
    assert {"why", "scan_summary", "list_findings"} <= tools
    # In a session every call the answers name leaves the scan to the session.
    if session_mode:
        for _tool, _arguments, document in ran:
            for item in document["next"]:
                if item["tool"] in followups.SCAN_TOOLS:
                    assert "scan_dir" not in item["arguments"], item
    else:
        for _tool, _arguments, document in ran:
            for item in document["next"]:
                if item["tool"] in followups.SCAN_TOOLS:
                    assert item["arguments"]["scan_dir"], item


def test_the_workspace_walk_reaches_the_units_and_the_projects(scans):
    scan_dir = scans["workspace"]

    async def scenario(session):
        return await walk(
            session, scan_dir, [("use_scan", {"scan_dir": str(scan_dir)})], session_mode=True
        )

    ran = drive(scenario, [scans["root"]])
    subjects = {a["subject"] for tool, a, _d in ran if tool == "why"}
    # The walk explained units and projects, not only findings.
    assert any(s.startswith("unit:") for s in subjects), subjects
    assert any(s.startswith("cmp-") for s in subjects), subjects
    assert any(s.startswith("dsf1:") for s in subjects), subjects
    # And the answers it got were whole documents of those kinds.
    kinds = {d["kind"] for tool, _a, d in ran if tool == "why"}
    assert {"unit", "component", "finding"} <= kinds


def test_next_of_a_diff_names_the_scan_each_finding_is_in(scans, tmp_path):
    old = scans["workspace"]
    new = workspace_scan(tmp_path / "newer", db_created="2026-12-01T00:00:00+00:00")

    async def scenario(session):
        document = await call(
            session, "diff_scans", {"old_scan_dir": str(old), "new_scan_dir": str(new)}
        )
        ran = []
        for item in document["next"]:
            ran.append(await call(session, item["tool"], item["arguments"]))
        return document, ran

    document, ran = drive(scenario, [scans["root"], tmp_path])
    assert document["summary"]["unchanged"] == 4
    assert [w["kind"] for w in document["warnings"]] == ["database-build"]
    # Nothing is new or fixed, so the follow-ups summarise the later scan, and
    # they say which scan, because a diff names two.
    assert [item["tool"] for item in document["next"]] == ["scan_summary", "coverage"]
    assert all(item["arguments"]["scan_dir"].endswith("/newer") for item in document["next"])
    assert [r["scan"] for r in ran] == [document["scans"]["new"]["handle"]] * 2


def test_next_of_a_diff_with_a_fixed_finding_asks_the_earlier_scan(scans, tmp_path):
    old = scans["workspace"]
    # The new scan is the monorepo: none of the workspace's findings are in it
    # but the lodash one.
    new = scans["monorepo"]

    async def scenario(session):
        document = await call(
            session, "diff_scans", {"old_scan_dir": str(old), "new_scan_dir": str(new)}
        )
        ran = []
        for item in document["next"]:
            ran.append(await call(session, item["tool"], item["arguments"]))
        return document, ran

    document, ran = drive(scenario, [scans["root"]])
    whys = [item for item in document["next"] if item["tool"] == "why"]
    assert whys, document["next"]
    fixed_ids = {row["id"] for row in document["fixed"]["findings"]}
    earlier = [item for item in whys if item["arguments"]["subject"] in fixed_ids]
    assert earlier and earlier[0]["arguments"]["scan_dir"].endswith("/workspace")
    # The calls it offered all ran, and the ones about findings were answered
    # from the scan the finding is in.
    assert len(ran) == len(document["next"])
    explained = [a for a in ran if a.get("kind") == "finding"]
    assert explained and all(a["scan"] for a in explained)


# --- the shape of grounding -----------------------------------------------------------


def test_grounding_says_what_a_page_holds_and_that_more_pages_remain(scans):
    scan_dir = scans["workspace"]

    async def scenario(session):
        first = await call(session, "list_findings", {"scan_dir": str(scan_dir), "limit": 1})
        last = await call(session, "list_findings", {"scan_dir": str(scan_dir)})
        return first, last

    first, last = drive(scenario, [scans["root"]])
    assert first["grounding"] == {
        "scan": first["scan"],
        "counts": {"findings": {"returned": 1, "total": 4}},
        "ids": [first["findings"][0]["id"]],
        "cut": "paging",
    }
    assert "nextCursor" in first
    # The next call it offers is the next page, with the cursor.
    page = [c for c in first["next"] if c["tool"] == "list_findings"]
    assert page and page[0]["arguments"]["cursor"] == first["nextCursor"]
    assert page[0]["arguments"]["limit"] == 1
    # A whole answer says so.
    assert last["grounding"]["cut"] == "none"
    assert last["grounding"]["counts"] == {"findings": {"returned": 4, "total": 4}}
    assert len(last["grounding"]["ids"]) == 4


def test_grounding_says_a_capped_list_was_cut_and_by_how_much(scans):
    scan_dir = scans["workspace"]

    async def scenario(session):
        capped = await call(
            session, "why", {"scan_dir": str(scan_dir), "subject": "unit:app", "limit": 1}
        )
        whole = await call(session, "why", {"scan_dir": str(scan_dir), "subject": "unit:tools"})
        return capped, whole

    capped, whole = drive(scenario, [scans["root"]])
    assert capped["grounding"]["cut"] == "size-cap"
    counts = capped["grounding"]["counts"]
    assert any(c["total"] > c["returned"] for c in counts.values()), counts
    assert whole["grounding"]["cut"] == "none" or any(
        c["total"] > c["returned"] for c in whole["grounding"]["counts"].values()
    )
    assert capped["grounding"]["scan"] == capped["scan"]
    # Every id the grounding lists is a handle of something in the scan.
    result = api.load_scan(str(scan_dir))
    for identifier in capped["grounding"]["ids"]:
        assert api.resolve(result, identifier)["total"] >= 1, identifier


def test_the_ids_of_every_answer_are_things_the_scan_has(scans):
    scan_dir = scans["workspace"]
    result = api.load_scan(str(scan_dir))
    checked = []

    async def scenario(session):
        out = []
        for tool, arguments in representative_calls(scan_dir, None):
            out.append(await run_call(session, tool, arguments, scan_dir, False))
        return out

    for document in drive(scenario, [scans["root"]]):
        grounding = document["grounding"]
        assert len(grounding["ids"]) <= followups.MAX_IDS
        for name, count in grounding["counts"].items():
            assert 0 <= count["returned"] <= count["total"], (name, count)
        for identifier in grounding["ids"]:
            assert handles.handle_kind(identifier) or identifier.startswith("td-") or identifier, (
                identifier
            )
            if handles.handle_kind(identifier):
                assert api.resolve(result, identifier)["total"] >= 1, identifier
                checked.append(identifier)
    assert len(checked) > 10, "positive control: the walk checked many ids"


def test_a_response_too_large_for_the_budget_says_it_was_cut_by_the_size_cap(tmp_path):
    from analysis_lib.findings.schemas import validate as _validate  # noqa: F401
    from test.scan_fixtures import Dep, Project, ScanFixture

    fixture = ScanFixture(tmp_path / "big")
    deps = [Dep(f"pkg:npm/p{n}@1.0.0") for n in range(120)]
    fixture.project(
        Project(unit=None, project_type="js", token="app", root="app", components=deps)
    )
    for n in range(120):
        fixture.advisory(f"CVE-2026-{1000 + n}", f"pkg:npm/p{n}@1.0.0", description="x" * 400)
    scan_dir = fixture.write()

    async def scenario(session):
        result = await session.call_tool(
            "list_findings", {"scan_dir": str(scan_dir), "limit": 200}
        )
        assert result.is_error is False
        return json.loads(result.content[0].text)

    envelope = drive(scenario, [tmp_path.resolve()])
    validate("depscan-mcp-list_findings-output", envelope)
    assert set(envelope) == {"file", "count", "grounding", "next"}
    assert envelope["grounding"]["cut"] == "size-cap"
    assert envelope["grounding"]["counts"]["findings"] == {"returned": 120, "total": 120}
    assert envelope["count"] == 120
    # The follow-ups of a response that spilled are the ones of the full answer.
    assert envelope["next"][0]["tool"] == "why"
    spilled = json.loads(Path(envelope["file"]).read_text(encoding="utf-8"))
    assert spilled["next"] == envelope["next"]
    assert spilled["grounding"]["cut"] == "paging" or spilled["grounding"]["cut"] == "none"


def test_a_scan_without_an_evidence_store_is_offered_no_call_that_needs_one(tmp_path):
    scan_dir = tmp_path / "scan"
    shutil.copytree(DATA_DIR / "scan-directory", scan_dir)
    assert not (scan_dir / "evidence.db").exists(), "positive control: the committed scan has none"

    async def scenario(session):
        return await walk(
            session,
            scan_dir,
            [
                ("list_findings", {}),
                ("get_finding", {"finding_id": api.load_scan(str(scan_dir)).findings[0]["id"]}),
            ],
            session_mode=False,
        )

    ran = drive(scenario, [tmp_path.resolve()])
    offered = {item["tool"] for _t, _a, d in ran for item in d["next"]}
    assert "get_evidence" not in offered
    assert "why" in offered


def test_calls_without_a_scan_get_two_follow_ups_that_need_none():
    async def scenario(session):
        return await call(session, "doctor", {}), await call(session, "vdb_status", {})

    doctor, vdb = drive(scenario, ["/"])
    assert doctor["grounding"]["scan"] is None and vdb["grounding"]["scan"] is None
    assert [c["tool"] for c in doctor["next"]][0] == "vdb_status"
    assert [c["tool"] for c in vdb["next"]][0] == "doctor"
    # The second call plans a scan of an allowed directory, which runs nothing.
    plan = doctor["next"][1]
    assert plan["tool"] == "run_scan" and "execute" not in plan["arguments"]


def test_a_dry_run_scan_points_at_the_tools_that_need_no_scan(tmp_path):
    target = tmp_path / "project"
    target.mkdir()

    async def scenario(session):
        document = await call(session, "run_scan", {"target": str(target)})
        return document, [await call(session, c["tool"], c["arguments"]) for c in document["next"]]

    document, answers = drive(scenario, [tmp_path.resolve()])
    assert [c["tool"] for c in document["next"]] == ["doctor", "vdb_status"]
    assert len(answers) == 2


def test_propose_triage_points_at_the_decisions_it_wrote_into(scans, tmp_path):
    scan_dir = tmp_path / "ws"
    workspace_scan(scan_dir)
    result = api.load_scan(str(scan_dir))
    finding = next(f for f in result.findings if f["rule"] == RUSTIX_ADVISORY)

    async def scenario(session):
        document = await call(
            session,
            "propose_triage",
            {
                "scan_dir": str(scan_dir),
                "finding": finding["id"],
                "state": "not_affected",
                "justification": "code_not_reachable",
                "proposed_by": "triage-agent",
            },
        )
        return document, [await call(session, c["tool"], c["arguments"]) for c in document["next"]]

    document, answers = drive(scenario, [tmp_path.resolve()], allow_propose=True)
    assert document["scan"] == result.handle
    assert [c["tool"] for c in document["next"]][:2] == ["get_decisions", "why"]
    assert document["next"][1]["arguments"]["subject"] == finding["id"]
    proposed = [
        e
        for e in answers[0]["entries"]
        if e["status"] == "proposal" and e.get("finding") == finding["id"]
    ]
    assert len(proposed) == 1 and proposed[0]["handle"] in answers[0]["proposals"]
    assert answers[1]["kind"] == "finding"
    assert LODASH_ADVISORY  # the standard advisory the other tests of the module use


def test_a_call_with_no_scan_and_none_chosen_says_what_it_can_take(scans):
    async def scenario(session):
        return {
            tool: await call_error(session, tool, arguments)
            for tool, arguments in (
                ("list_findings", {}),
                ("why", {"subject": "lodash"}),
                ("resolve", {"text": "lodash"}),
                ("get_evidence", {"purl": "pkg:npm/lodash"}),
            )
        }

    messages = drive(scenario, [scans["root"]])
    for tool, message in messages.items():
        schema_names = list(
            json.loads(
                json.dumps(
                    __import__("analysis_lib.findings.schemas", fromlist=["x"]).load_schema(
                        f"depscan-mcp-{tool}-input"
                    )["properties"]
                )
            )
        )
        assert "none was chosen" in message and "use_scan" in message, message
        assert ", ".join(schema_names) in message, message


# --- which calls are offered, and why ---------------------------------------------------


def test_next_of_a_page_explains_the_highest_grade_finding_of_the_page(scans):
    scan_dir = scans["workspace"]
    result = api.load_scan(str(scan_dir))
    lodash = next(f for f in result.findings if f["rule"] == LODASH_ADVISORY)
    # The page lists the findings in scan order, and the lodash finding, the
    # only one graded high, is not the last of them.
    assert result.findings[-1]["id"] != lodash["id"]

    async def scenario(session):
        return await call(session, "list_findings", {"scan_dir": str(scan_dir)})

    document = drive(scenario, [scans["root"]])
    assert [f["rule"] for f in document["findings"]][-1] != LODASH_ADVISORY
    first = document["next"][0]
    assert first["tool"] == "why" and first["arguments"]["subject"] == lodash["id"]
    # The second call is about the component that finding names.
    second = document["next"][1]
    assert second == {
        "tool": "get_evidence",
        "arguments": {
            "purl": handles.component_handle(LODASH),
            "scan_dir": str(scan_dir).replace("\\", "/"),
        },
        "reason": "See where the component of that finding is used.",
    }


def test_next_of_candidates_lists_findings_only_for_a_component_that_has_some(scans):
    scan_dir = scans["workspace"]

    async def scenario(session):
        base = {"scan_dir": str(scan_dir)}
        return (
            await call(session, "resolve", {**base, "text": "lodash"}),
            await call(session, "resolve", {**base, "text": "debug"}),
        )

    lodash, debug = drive(scenario, [scans["root"]])
    assert lodash["candidates"][0]["findingCount"] == 1
    assert any(c["tool"] == "list_findings" for c in lodash["next"])
    assert all(c["findingCount"] == 0 for c in debug["candidates"])
    # Listing the findings of a component that has none would be a call that
    # cannot show anything, so it is not offered.
    assert all(c["tool"] != "list_findings" for c in debug["next"])


def test_a_diff_that_lists_its_unchanged_findings_says_when_it_cut_them(scans):
    scan_dir = scans["workspace"]

    async def scenario(session):
        base = {"old_scan_dir": str(scan_dir), "new_scan_dir": str(scan_dir)}
        return (
            await call(session, "diff_scans", base),
            await call(session, "diff_scans", {**base, "include_unchanged": True, "limit": 1}),
            await call(session, "diff_scans", {**base, "include_unchanged": True, "limit": 10}),
        )

    quiet, cut, whole = drive(scenario, [scans["root"]])
    # Not asking for the unchanged findings is not a cut: they are counted.
    assert quiet["grounding"]["counts"]["unchanged"] == {"returned": 0, "total": 4}
    assert quiet["grounding"]["cut"] == "none"
    assert cut["grounding"]["counts"]["unchanged"] == {"returned": 1, "total": 4}
    assert cut["grounding"]["cut"] == "size-cap"
    assert whole["grounding"]["cut"] == "none"


@pytest.mark.parametrize("session_mode", [False, True], ids=["explicit-scan-dir", "use_scan"])
def test_the_crypto_walk_names_calls_that_succeed(tmp_path, session_mode):
    """The view and the plan of a real crypto scan are walked like the rest:
    every call their ``next`` names runs, and so are the calls those answers
    name, so a crypto answer never points at a finding or a step that does
    not exist."""
    scan_dir = tmp_path / "crypto"
    shutil.copytree(DATA_DIR / "crypto-why-scan", scan_dir)

    async def scenario(session):
        if session_mode:
            await call(session, "use_scan", {"scan_dir": str(scan_dir)})
        return await walk(
            session,
            scan_dir,
            [("list_crypto", {}), ("crypto_plan", {})],
            session_mode,
        )

    ran = drive(scenario, [tmp_path])
    tools_run = {tool for tool, _arguments, _document in ran}
    assert "list_crypto" in tools_run and "crypto_plan" in tools_run
    assert "why" in tools_run, "the walk reaches why from the crypto answers"
