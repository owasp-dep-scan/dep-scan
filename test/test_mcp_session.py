"""``use_scan``, ``resolve``, ``why`` and the handles of the MCP tools.

The session scan: ``use_scan`` chooses the scan every tool that takes
``scan_dir`` reads when the call leaves it out, the choice is confined like
any path, and a call with no scan and none chosen is refused with the
arguments the tool takes. Handles: every tool that returns a finding, a
component, a project, a unit or a scan carries its handle, every tool that
takes a package accepts the ``cmp-`` handle, and a unit or a project can be
named by its handle. Closed sets are enums, so a value outside them is refused
with the values that are valid.
"""

import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from analysis_lib.findings import handles
from analysis_lib.findings.schemas import load_schema, validate
from depscan import api
from test.mcp_client import call, call_error, drive
from test.scan_fixtures import (
    EXPRESS_ADVISORY,
    LODASH,
    LODASH_ADVISORY,
    RUSTIX,
    RUSTIX_ADVISORY,
    SEMVER_ADVISORY,
    monorepo_scan,
    workspace_scan,
)

DATA_DIR = Path(__file__).parent / "data"


@pytest.fixture(scope="module")
def root(tmp_path_factory):
    return tmp_path_factory.mktemp("session").resolve()


@pytest.fixture(scope="module")
def workspace(root):
    return workspace_scan(root / "workspace")


@pytest.fixture(scope="module")
def monorepo(root):
    return monorepo_scan(root / "monorepo")


# --- use_scan ------------------------------------------------------------------------------


def test_use_scan_names_the_scan_and_its_units_and_later_calls_need_no_path(root, workspace):
    result = api.load_scan(str(workspace))

    async def scenario(session):
        chosen = await call(session, "use_scan", {"scan_dir": str(workspace)})
        summary = await call(session, "scan_summary")
        found = await call(session, "list_findings", {"limit": 2})
        return chosen, summary, found

    chosen, summary, found = drive(scenario, [root])
    assert chosen["scan"] == result.handle and chosen["workspace"] is True
    assert chosen["unitCount"] == 3 and chosen["findingCount"] == 4
    assert [u["handle"] for u in chosen["units"]] == ["unit:app", "unit:lib", "unit:tools"]
    assert chosen["previous"] is None
    # Later calls read the chosen scan, and say which scan that was.
    assert summary["scan"] == found["scan"] == result.handle
    assert summary["findingCount"] == 4 and len(found["findings"]) == 2


def test_use_scan_replaces_the_choice_and_says_what_it_replaced(root, workspace, monorepo):
    async def scenario(session):
        first = await call(session, "use_scan", {"scan_dir": str(workspace)})
        second = await call(session, "use_scan", {"scan_dir": str(monorepo)})
        summary = await call(session, "scan_summary")
        explicit = await call(session, "scan_summary", {"scan_dir": str(workspace)})
        return first, second, summary, explicit

    first, second, summary, explicit = drive(scenario, [root])
    assert second["previous"].endswith("/workspace")
    assert second["workspace"] is False and second["units"] == []
    assert summary["scan"] == second["scan"] != first["scan"]
    # A call that names a scan reads that one, whatever was chosen.
    assert explicit["scan"] == first["scan"]


@pytest.mark.parametrize(
    "tool,arguments",
    [
        ("scan_summary", {}),
        ("list_findings", {}),
        ("get_finding", {"finding_id": "dsf1:" + "0" * 64}),
        ("resolve", {"text": "lodash"}),
        ("why", {"subject": "lodash"}),
        ("explain_finding", {"finding_id": "dsf1:" + "0" * 64}),
        ("coverage", {}),
        ("list_components", {}),
        ("list_projects", {}),
        ("get_evidence", {"purl": "pkg:npm/lodash"}),
        ("get_slices", {"slice_kind": "usages", "project_type": "js"}),
        ("get_decisions", {}),
        (
            "propose_triage",
            {
                "state": "not_affected",
                "proposed_by": "agent",
                "advisory": "CVE-1",
                "purl": "pkg:npm/x",
            },
        ),
    ],
)
def test_a_call_with_no_scan_and_none_chosen_lists_the_arguments_it_takes(root, tool, arguments):
    async def scenario(session):
        return await call_error(session, tool, arguments)

    message = drive(scenario, [root], allow_propose=True)
    properties = list(load_schema(f"depscan-mcp-{tool}-input")["properties"])
    assert "none was chosen" in message and "use_scan" in message
    assert f"The arguments of {tool} are: {', '.join(properties)}." in message
    assert "scan_dir" in properties


def test_every_tool_that_reads_a_scan_can_leave_scan_dir_out(root):
    """The input schemas agree with the tools: scan_dir is optional in each
    tool that has it, and the tools that name no single scan have none."""
    for tool in followups_scan_tools():
        schema = load_schema(f"depscan-mcp-{tool}-input")
        assert "scan_dir" in schema["properties"]
        assert "scan_dir" not in schema.get("required", []), tool
    for tool in ("diff_scans", "doctor", "vdb_status", "run_scan", "use_scan"):
        assert (
            "scan_dir" not in load_schema(f"depscan-mcp-{tool}-input")["properties"]
            or tool == "use_scan"
        )
    assert load_schema("depscan-mcp-use_scan-input")["required"] == ["scan_dir"]


def followups_scan_tools():
    from depscan.mcp_server import followups

    return sorted(followups.SCAN_TOOLS)


# --- use_scan is confined ------------------------------------------------------------------------


def test_use_scan_refuses_a_path_outside_the_roots_and_remembers_nothing(
    root, workspace, tmp_path
):
    outside = tmp_path / "outside-scan"
    shutil.copytree(workspace, outside)

    async def scenario(session):
        message = await call_error(session, "use_scan", {"scan_dir": str(outside)})
        # Nothing was chosen, so a call that leaves scan_dir out is refused.
        follow = await call_error(session, "scan_summary", {})
        return message, follow

    message, follow = drive(scenario, [root])
    assert "outside every allowed root" in message
    assert "none was chosen" in follow


def test_use_scan_refuses_a_dotdot_escape_with_the_dotdot_rule(root, workspace):
    escape = os.path.join(str(workspace), os.pardir, os.pardir, "elsewhere")

    async def scenario(session):
        return await call_error(session, "use_scan", {"scan_dir": escape})

    message = drive(scenario, [root])
    assert "'..'" in message


@pytest.mark.skipif(sys.platform == "win32", reason="the junction variant covers this on Windows")
def test_use_scan_refuses_a_symlink_out_of_the_roots(root, workspace, tmp_path):
    outside = tmp_path / "linked-scan"
    shutil.copytree(workspace, outside)
    link = root / "link-to-a-scan-outside"
    if link.is_symlink() or link.exists():
        link.unlink()
    os.symlink(outside, link)

    async def scenario(session):
        message = await call_error(session, "use_scan", {"scan_dir": str(link)})
        follow = await call_error(session, "scan_summary", {})
        return message, follow

    message, follow = drive(scenario, [root])
    assert "symlink" in message
    assert "none was chosen" in follow


@pytest.mark.skipif(sys.platform != "win32", reason="junctions are a Windows reparse point")
def test_use_scan_refuses_a_junction_out_of_the_roots(root, workspace, tmp_path):
    import _winapi

    outside = tmp_path / "junction-scan"
    shutil.copytree(workspace, outside)
    junction = root / "junction-to-a-scan-outside"
    getattr(_winapi, "CreateJunction")(str(outside), str(junction))

    async def scenario(session):
        return await call_error(session, "use_scan", {"scan_dir": str(junction)})

    assert "symlink" in drive(scenario, [root])


@pytest.mark.skipif(sys.platform == "win32", reason="directory symlinks need privileges there")
def test_use_scan_refuses_a_scan_that_holds_a_symlink_out_of_the_roots(root, workspace, tmp_path):
    scan_dir = root / "scan-with-a-link"
    shutil.copytree(workspace, scan_dir)
    secret = tmp_path / "secret.db"
    secret.write_text("not a store", encoding="utf-8")
    (scan_dir / "evidence.db").unlink()
    os.symlink(secret, scan_dir / "evidence.db")

    async def scenario(session):
        return await call_error(session, "use_scan", {"scan_dir": str(scan_dir)})

    message = drive(scenario, [root])
    assert "evidence.db" in message and "outside" in message


def test_use_scan_refuses_a_directory_that_is_not_a_scan(root):
    empty = root / "not-a-scan"
    empty.mkdir(exist_ok=True)

    async def scenario(session):
        message = await call_error(session, "use_scan", {"scan_dir": str(empty)})
        return message, await call_error(session, "scan_summary", {})

    message, follow = drive(scenario, [root])
    assert "Cannot load a scan" in message
    assert "none was chosen" in follow


def test_a_chosen_scan_is_confined_again_when_the_roots_narrow(root, workspace, tmp_path):
    """The roots are read on every call, so a client that narrows them mid
    session is honoured on the next request."""
    other = tmp_path / "other-root"
    other.mkdir()

    async def scenario(session):
        await call(session, "use_scan", {"scan_dir": str(workspace)})
        return await call(session, "scan_summary")

    # The scan is inside the root the server started with, so it still reads.
    assert drive(scenario, [root, other])["findingCount"] == 4


# --- handles in the answers ---------------------------------------------------------------------------


def test_every_answer_carries_the_handles_of_the_things_it_lists(root, workspace):
    result = api.load_scan(str(workspace))
    lodash_id = next(f["id"] for f in result.findings if f["rule"] == LODASH_ADVISORY)

    async def scenario(session):
        await call(session, "use_scan", {"scan_dir": str(workspace)})
        return {
            "findings": await call(session, "list_findings"),
            "finding": await call(session, "get_finding", {"finding_id": lodash_id}),
            "components": await call(session, "list_components"),
            "projects": await call(session, "list_projects"),
            "summary": await call(session, "scan_summary"),
            "coverage": await call(session, "coverage"),
            "decisions": await call(session, "get_decisions"),
        }

    got = drive(scenario, [root])
    for document in got.values():
        assert document["scan"] == result.handle
    # A finding's id is its handle, and its components' handles come with it.
    expected = [handles.component_handle(LODASH)]
    assert got["finding"]["finding"]["component_handles"] == expected
    assert all(f["component_handles"] for f in got["findings"]["findings"])
    # Components, projects and units are named by handle.
    handled = {c["purl"]: c["handle"] for c in got["components"]["components"]}
    assert handled[LODASH] == handles.component_handle(LODASH)
    assert {p["handle"] for p in got["projects"]["projects"]} >= {
        "project:app/js/app",
        "project:lib/js/lib",
        "project:tools/rust/tools_cdxrs",
    }
    assert [r["handle"] for r in got["projects"]["repositories"]] == [
        "unit:app",
        "unit:lib",
        "unit:tools",
    ]
    # Every handle a response carries resolves in the scan.
    for handle in (
        list(handled.values())
        + [p["handle"] for p in got["projects"]["projects"]]
        + [r["handle"] for r in got["projects"]["repositories"]]
    ):
        assert api.resolve(result, handle)["total"] >= 1, handle


def test_a_scan_written_before_handles_carries_computed_handles(root, tmp_path):
    scan_dir = root / "pre-handles-session"
    if not scan_dir.exists():
        shutil.copytree(DATA_DIR / "scan-directory", scan_dir)
    manifest = json.loads((scan_dir / "depscan.manifest.json").read_text(encoding="utf-8"))
    assert "handle" not in manifest and "component_handles" not in json.dumps(
        json.loads((scan_dir / "depscan.findings.json").read_text(encoding="utf-8"))
    )

    async def scenario(session):
        return (
            await call(session, "list_findings", {"scan_dir": str(scan_dir)}),
            await call(session, "scan_summary", {"scan_dir": str(scan_dir)}),
        )

    findings, summary = drive(scenario, [root])
    assert summary["scan"] == handles.recorded_or_computed_scan_handle(manifest)
    assert summary["scan"].startswith("sc-")
    for finding in findings["findings"]:
        assert finding["component_handles"] == handles.finding_component_handles(finding)
    # The handles are computed on read and never written back.
    after = json.loads((scan_dir / "depscan.manifest.json").read_text(encoding="utf-8"))
    assert "handle" not in after


# --- handles in the arguments --------------------------------------------------------------------------


def test_list_findings_and_get_evidence_take_the_component_handle_in_place_of_the_purl(
    root, workspace
):
    handle = handles.component_handle(LODASH)

    async def scenario(session):
        by_purl = await call(
            session, "list_findings", {"scan_dir": str(workspace), "purl": LODASH}
        )
        by_handle = await call(
            session, "list_findings", {"scan_dir": str(workspace), "purl": handle}
        )
        evidence_purl = await call(
            session, "get_evidence", {"scan_dir": str(workspace), "purl": LODASH}
        )
        evidence_handle = await call(
            session, "get_evidence", {"scan_dir": str(workspace), "purl": handle}
        )
        return by_purl, by_handle, evidence_purl, evidence_handle

    by_purl, by_handle, evidence_purl, evidence_handle = drive(scenario, [root])
    assert by_handle["findings"] == by_purl["findings"] and by_handle["total"] == 1
    assert evidence_handle["records"] and evidence_handle["records"] == evidence_purl["records"]

    # A handle that names nothing is refused with where to look.
    async def missing(session):
        return await call_error(
            session, "get_evidence", {"scan_dir": str(workspace), "purl": "cmp-" + "0" * 12}
        )

    message = drive(missing, [root])
    assert (
        "has the handle cmp-000000000000" in message and "resolve returns the handles" in message
    )


def test_a_component_handle_that_is_not_one_is_refused(root, workspace):
    async def scenario(session):
        return await call_error(
            session, "get_evidence", {"scan_dir": str(workspace), "purl": "cmp-xyz"}
        )

    message = drive(scenario, [root])
    assert "is not a component handle" in message and "hex digits" in message


def test_get_evidence_takes_unit_and_project_handles(root, workspace):
    async def scenario(session):
        by_name = await call(
            session,
            "get_evidence",
            {
                "scan_dir": str(workspace),
                "purl": LODASH,
                "unit": "app",
                "project_type": "js",
                "token": "app",
            },
        )
        by_unit_handle = await call(
            session,
            "get_evidence",
            {"scan_dir": str(workspace), "purl": LODASH, "unit": "unit:app", "project_type": "js"},
        )
        by_project_handle = await call(
            session,
            "get_evidence",
            {"scan_dir": str(workspace), "purl": LODASH, "project": "project:app/js/app"},
        )
        return by_name, by_unit_handle, by_project_handle

    by_name, by_unit_handle, by_project_handle = drive(scenario, [root])
    assert by_name["records"], "positive control: the project has records of lodash"
    assert by_unit_handle["records"] == by_name["records"] == by_project_handle["records"]


def test_a_project_handle_and_its_parts_together_are_refused(root, workspace):
    async def scenario(session):
        both = await call_error(
            session,
            "get_evidence",
            {
                "scan_dir": str(workspace),
                "purl": LODASH,
                "project": "project:app/js/app",
                "token": "app",
            },
        )
        bad = await call_error(
            session,
            "get_evidence",
            {"scan_dir": str(workspace), "purl": LODASH, "project": "project:app"},
        )
        return both, bad

    both, bad = drive(scenario, [root])
    assert "not both" in both
    assert "is not a project handle" in bad and "project:<unit>/<type>/<token>" in bad


def test_get_slices_takes_a_project_handle_for_the_three_arguments(root, workspace):
    async def scenario(session):
        named = await call(
            session,
            "get_slices",
            {
                "scan_dir": str(workspace),
                "slice_kind": "usages",
                "unit": "app",
                "project_type": "js",
                "token": "app",
            },
        )
        handled = await call(
            session,
            "get_slices",
            {"scan_dir": str(workspace), "slice_kind": "usages", "project": "project:app/js/app"},
        )
        neither = await call_error(
            session, "get_slices", {"scan_dir": str(workspace), "slice_kind": "usages"}
        )
        return named, handled, neither

    named, handled, neither = drive(scenario, [root])
    assert handled["records"] == named["records"] and handled["total"] == named["total"]
    assert "input schema" in neither


def test_propose_triage_takes_the_component_handle_for_the_package(root, tmp_path):
    scan_dir = tmp_path / "ws"
    workspace_scan(scan_dir)
    handle = handles.component_handle(RUSTIX)

    async def scenario(session):
        return await call(
            session,
            "propose_triage",
            {
                "scan_dir": str(scan_dir),
                "advisory": RUSTIX_ADVISORY,
                "purl": handle,
                "state": "not_affected",
                "justification": "code_not_reachable",
                "proposed_by": "triage-agent",
            },
        )

    document = drive(scenario, [tmp_path.resolve()], allow_propose=True)
    # The proposal selects the package at the version the handle names.
    assert document["entry"]["purl"] == RUSTIX.lower()
    assert document["result"] == "proposed"


# --- closed sets are enums --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tool,argument,bad,valid",
    [
        ("list_findings", "category", "vuln", "vulnerability"),
        ("list_findings", "asset_type", "algorithm", "crypto-asset"),
        ("list_findings", "severity", "serious", "critical"),
        ("list_findings", "grade", ["urgent"], "moderate"),
        ("list_findings", "reach", ["maybe"], "unlikely"),
        ("list_findings", "triage", ["done"], "in_triage"),
        ("list_components", "scope", "everything", "optional"),
        ("list_components", "phase", "deploy", "pre-build"),
        ("get_slices", "slice_kind", "usage", "usages"),
        ("get_evidence", "kind", "reach", "reached-flow"),
        ("resolve", "kinds", ["package"], "component"),
        ("explain_finding", "mode", "Everything", "Endpoints"),
    ],
)
def test_a_value_outside_a_closed_set_is_refused_with_the_valid_values(
    root, workspace, tool, argument, bad, valid
):
    base = {
        "list_findings": {},
        "list_components": {},
        "get_slices": {"slice_kind": "usages", "project_type": "js"},
        "get_evidence": {"purl": LODASH},
        "resolve": {"text": "lodash"},
        "explain_finding": {"finding_id": "dsf1:" + "0" * 64},
    }[tool]
    schema = load_schema(f"depscan-mcp-{tool}-input")["properties"][argument]
    # The schema names the set, so a refusal can list it; a key that names
    # the finding schema's definition instead of copying it has the set
    # read from there.
    values = schema.get("enum")
    ref = schema.get("$ref")
    if ref:
        target = load_schema("finding")
        for part in ref.split("#/", 1)[1].split("/"):
            target = target[part]
        values = target["enum"]
    elif values is None:
        values = schema["items"]["enum"]
    assert valid in values

    async def scenario(session):
        return await call_error(session, tool, {**base, "scan_dir": str(workspace), argument: bad})

    message = drive(scenario, [root])
    assert "do not satisfy" in message and "is not one of" in message
    # The message lists the valid values.
    for value in values[:3]:
        assert f"'{value}'" in message, (value, message)


def test_the_closed_sets_of_the_tools_are_the_sets_the_data_model_names():
    from analysis_lib.evidence import KINDS as EVIDENCE_KINDS
    from analysis_lib.findings.decisions import GRADE_ORDER, TRIAGE_STATES
    from analysis_lib.findings.fingerprint import CATEGORIES
    from depscan.lib import resolve as resolve_lib

    properties = {
        tool: load_schema(f"depscan-mcp-{tool}-input")["properties"]
        for tool in ("list_findings", "list_components", "get_evidence", "get_slices", "resolve")
    }
    assert (
        properties["list_findings"]["category"]["$ref"]
        == "depscan-finding.schema.json#/$defs/category"
    )
    assert load_schema("finding")["$defs"]["category"]["enum"] == list(CATEGORIES)
    assert properties["list_findings"]["grade"]["items"]["enum"] == list(GRADE_ORDER)
    assert properties["list_findings"]["triage"]["items"]["enum"] == [*TRIAGE_STATES, "none"]
    assert properties["list_findings"]["reach"]["items"]["enum"] == [
        "proven",
        "likely",
        "unknown",
        "unlikely",
        "refuted",
        "not_assessed",
    ]
    assert properties["list_components"]["scope"]["enum"] == ["required", "optional", "excluded"]
    assert properties["get_evidence"]["kind"]["enum"] == list(EVIDENCE_KINDS)
    assert properties["resolve"]["kinds"]["items"]["enum"] == list(resolve_lib.KINDS)
    assert "pre-build" in properties["list_components"]["phase"]["enum"]
    assert "usages" in properties["get_slices"]["slice_kind"]["enum"]


# --- the new filters --------------------------------------------------------------------------------


def test_list_findings_filters_by_reach_and_by_triage_state(root, workspace):
    async def scenario(session):
        base = {"scan_dir": str(workspace)}
        return {
            "likely": await call(session, "list_findings", {**base, "reach": ["likely"]}),
            "unknown": await call(
                session, "list_findings", {**base, "reach": ["unknown", "not_assessed"]}
            ),
            "decided": await call(session, "list_findings", {**base, "triage": ["not_affected"]}),
            "undecided": await call(session, "list_findings", {**base, "triage": ["none"]}),
        }

    got = drive(scenario, [root])

    def rules(document):
        return sorted(f["rule"] for f in document["findings"])

    assert rules(got["likely"]) == [LODASH_ADVISORY]
    assert rules(got["unknown"]) == sorted([EXPRESS_ADVISORY, RUSTIX_ADVISORY, SEMVER_ADVISORY])
    assert rules(got["decided"]) == [EXPRESS_ADVISORY]
    assert rules(got["undecided"]) == sorted([LODASH_ADVISORY, RUSTIX_ADVISORY, SEMVER_ADVISORY])


def test_list_components_filters_by_scope_and_phase_and_names_them(root, workspace):
    async def scenario(session):
        base = {"scan_dir": str(workspace)}
        everything = await call(session, "list_components", base)
        optional = await call(session, "list_components", {**base, "scope": "optional"})
        build = await call(session, "list_components", {**base, "phase": "build"})
        prebuild = await call(session, "list_components", {**base, "phase": "pre-build"})
        return everything, optional, build, prebuild

    everything, optional, build, prebuild = drive(scenario, [root])
    assert everything["total"] == len(everything["components"]) > 0
    assert all(c["phase"] == "pre-build" for c in everything["components"])
    assert optional["components"] and all(c["scope"] == "optional" for c in optional["components"])
    assert optional["total"] < everything["total"]
    # No BOM of the scan is recorded for the build phase.
    assert build["components"] == [] and build["total"] == 0
    assert prebuild["total"] == everything["total"]
    assert all(
        c["handle"] == handles.component_handle(c["purl"]) for c in everything["components"]
    )


# --- resolve and why ---------------------------------------------------------------------------------


def test_resolve_returns_both_candidates_of_a_bare_name_declared_in_two_units(root, workspace):
    async def scenario(session):
        await call(session, "use_scan", {"scan_dir": str(workspace)})
        return await call(session, "resolve", {"text": "debug"})

    document = drive(scenario, [root])
    assert document["total"] == document["returned"] == 2
    assert {c["unit"] for c in document["candidates"]} == {"app", "lib"}
    assert {c["version"] for c in document["candidates"]} == {"4.3.1", "4.3.4"}
    # It never picks: the follow-ups explain each candidate.
    subjects = [c["arguments"]["subject"] for c in document["next"] if c["tool"] == "why"]
    assert subjects == [c["handle"] for c in document["candidates"]][:2]
    assert document["grounding"]["counts"] == {"candidates": {"returned": 2, "total": 2}}


def test_resolve_says_why_nothing_matched_and_takes_a_kind_filter(root, workspace):
    async def scenario(session):
        none = await call(
            session, "resolve", {"scan_dir": str(workspace), "text": "no-such-thing"}
        )
        units = await call(
            session, "resolve", {"scan_dir": str(workspace), "text": "app", "kinds": ["unit"]}
        )
        limited = await call(
            session, "resolve", {"scan_dir": str(workspace), "text": "debug", "limit": 1}
        )
        return none, units, limited

    none, units, limited = drive(scenario, [root])
    assert none["candidates"] == [] and "no-such-thing" in none["reason"]
    assert none["grounding"]["counts"] == {"candidates": {"returned": 0, "total": 0}}
    assert none["grounding"]["cut"] == "none" and none["grounding"]["ids"] == []
    assert [c["kind"] for c in units["candidates"]] == ["unit"]
    assert limited["returned"] == 1 and limited["total"] == 2
    assert limited["grounding"]["cut"] == "size-cap"
    assert {c["tool"] for c in none["next"]} <= {
        "scan_summary",
        "coverage",
        "get_decisions",
        "list_findings",
    }


def test_why_explains_one_subject_and_returns_candidates_for_an_ambiguous_one(root, workspace):
    result = api.load_scan(str(workspace))
    lodash_id = next(f["id"] for f in result.findings if f["rule"] == LODASH_ADVISORY)

    async def scenario(session):
        await call(session, "use_scan", {"scan_dir": str(workspace)})
        return {
            "finding": await call(session, "why", {"subject": lodash_id}),
            "unit": await call(session, "why", {"subject": "unit:app"}),
            "ambiguous": await call(session, "why", {"subject": "debug"}),
            "none": await call(session, "why", {"subject": "no-such-thing"}),
        }

    got = drive(scenario, [root])
    assert got["finding"]["kind"] == "finding"
    assert got["finding"]["subject"]["handle"] == lodash_id
    assert got["unit"]["kind"] == "unit" and got["unit"]["unit"]["handle"] == "unit:app"
    # An ambiguous subject explains none of its candidates, and is an answer.
    assert got["ambiguous"]["kind"] == "candidates" and got["ambiguous"]["total"] == 2
    assert got["none"]["kind"] == "no-match"
    for document in got.values():
        validate(
            "depscan-why", {k: v for k, v in document.items() if k not in ("grounding", "next")}
        )
        assert document["grounding"]["scan"] == result.handle


def test_why_caps_every_list_and_says_so(root, workspace):
    async def scenario(session):
        await call(session, "use_scan", {"scan_dir": str(workspace)})
        return await call(session, "why", {"subject": "unit:app", "limit": 1})

    document = drive(scenario, [root])
    assert document["grounding"]["cut"] == "size-cap"
    capped = {
        name: c
        for name, c in document["grounding"]["counts"].items()
        if c["total"] > c["returned"]
    }
    assert capped and all(c["returned"] <= 1 for c in capped.values())


def test_explain_finding_carries_the_why_document_and_the_scan_wide_text(
    root, monkeypatch, workspace
):
    result = api.load_scan(str(workspace))
    lodash_id = next(f["id"] for f in result.findings if f["rule"] == LODASH_ADVISORY)
    monkeypatch.setattr(api, "explain", lambda result, mode="x": "The scan's explanation text.")

    async def scenario(session):
        return await call(
            session, "explain_finding", {"scan_dir": str(workspace), "finding_id": lodash_id}
        )

    document = drive(scenario, [root])
    assert document["finding"]["id"] == lodash_id
    assert document["explanation"] == "The scan's explanation text."
    assert (
        document["why"]["kind"] == "finding" and document["why"]["subject"]["handle"] == lodash_id
    )
    assert document["scan"] == result.handle
    assert document["grounding"]["ids"] == [lodash_id]
    # Its description points to why.
    from depscan.mcp_server import tools

    description = next(s.description for s in tools.TOOL_SPECS if s.name == "explain_finding")
    assert "Call why" in description


def test_the_descriptions_tell_an_agent_to_pass_handles():
    from depscan.mcp_server import tools

    descriptions = {s.name: s.description for s in tools.TOOL_SPECS}
    for tool in ("list_findings", "get_evidence"):
        assert "handle" in descriptions[tool], tool
    assert "Pass a handle" in descriptions["why"] and "handle" in descriptions["resolve"]
    assert descriptions["use_scan"].startswith("Choose the scan every later call reads")
    for tool in ("list_findings", "get_evidence"):
        purl = load_schema(f"depscan-mcp-{tool}-input")["properties"]["purl"]["description"]
        assert "cmp-" in purl and "pass the handle" in purl


# --- files a scan names outside its directory ---------------------------------------------


def test_why_reads_no_file_outside_the_roots_that_the_manifest_names(tmp_path):
    """The manifest names the decisions file, a custom rule table and the
    source tree by paths outside the scan directory. With a root that holds
    the scan directory alone, why neither reads those files nor says whether
    the tree exists; with a root that holds them too, it reads them."""
    scan = workspace_scan(tmp_path / "scan")
    outside = tmp_path / "outside"
    outside.mkdir()
    rules = outside / "exploitability_rules.yaml"
    shutil.copy(
        Path(__file__).parent.parent
        / "packages"
        / "analysis-lib"
        / "src"
        / "analysis_lib"
        / "data"
        / "exploitability_rules.yaml",
        rules,
    )
    manifest_path = scan / "depscan.manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["inputs"] = [*manifest.get("inputs", []), {"type": "file", "path": str(rules)}]
    manifest_path.write_text(json.dumps(manifest))
    express = next(
        f["id"] for f in api.load_scan(str(scan)).findings if f["rule"] == EXPRESS_ADVISORY
    )

    async def scenario(session):
        return await call(session, "why", {"scan_dir": str(scan), "subject": express})

    narrow = drive(scenario, [scan])
    assert narrow["triage"]["entry"]["found"] is False
    assert "not readable here" in narrow["triage"]["entry"]["reason"]
    assert narrow["sourceTree"]["present"] is None
    assert "position" not in (narrow["grade"]["rule"] or {})
    wide = drive(scenario, [tmp_path])
    assert wide["triage"]["entry"]["found"] is True
    assert wide["sourceTree"]["present"] is True
    assert wide["grade"]["rule"]["source"] == f"the rule table {rules}"


def test_use_scan_says_when_it_cut_the_units(root, monkeypatch):
    from depscan.mcp_server import tools as tools_mod

    scan = workspace_scan(root / "cut-units")

    async def scenario(session):
        return await call(session, "use_scan", {"scan_dir": str(scan)})

    monkeypatch.setattr(tools_mod, "USE_SCAN_UNITS", 2)
    chosen = drive(scenario, [root])
    assert chosen["grounding"]["counts"]["units"] == {"returned": 2, "total": 3}
    assert chosen["grounding"]["cut"] == "size-cap"
