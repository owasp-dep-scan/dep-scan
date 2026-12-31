"""The MCP tools, driven through the SDK's in-memory client session.

Every call goes over the protocol the way a client drives the server: the
server is built with :func:`depscan.mcp_server.server.build_server`, the
client session initializes over the in-memory transport, and the tool
result is read from the call result's text and validated against the
tool's published output schema. The scan directories are produced the way
``test/test_v7_scan.py`` produces them: a real ``api.scan`` whose database,
matching, supply-chain audit and cdxgen process are stubbed with recorded calls,
so every document a tool reads back was written by the scan pipeline
itself.

On Windows the tmp paths keep their backslashes; every path a document
carries (scanDir, file, target) is compared in the forward-slash form
:func:`depscan.commands.output.json_path` produces, never as escaped JSON
text.
"""

import asyncio
import dataclasses
import base64
import contextlib
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from mcp import ClientSession
from mcp import types as mcp_types
from mcp.client._memory import InMemoryTransport

from analysis_lib.findings import handles
from analysis_lib.findings.schemas import validate
from depscan import api
from depscan.commands.output import json_path
from depscan.lib import bom as bom_mod
from depscan.lib import doctor as doctor_mod
from depscan.lib import pipeline, scan_directory, vdb_setup
from depscan.mcp_server import server as server_mod
from depscan.lib import html_report
from xbom_lib import cdxgen as cdxgen_mod

REPO_ROOT = Path(__file__).parent.parent
DATA_DIR = Path(__file__).parent / "data"

#: The response budget the server is specified to keep, pinned here as the
#: published number rather than imported from the implementation.
TOOL_BUDGET_BYTES = 32 * 1024

#: The tools the later tasks own. None of them may be registered.
FORBIDDEN_TOOLS = ("policy_status", "remediation_plan", "record_triage")

#: The twenty-four tools, in registration order.
TOOL_NAMES = (
    "use_scan",
    "scan_summary",
    "get_focus",
    "list_findings",
    "get_finding",
    "resolve",
    "why",
    "explain_finding",
    "coverage",
    "list_components",
    "list_services",
    "list_ai_components",
    "list_memory_safety",
    "list_crypto",
    "crypto_plan",
    "list_projects",
    "get_evidence",
    "get_slices",
    "diff_scans",
    "doctor",
    "vdb_status",
    "run_scan",
    "get_decisions",
    "propose_triage",
)
BOM_DOCUMENT = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "metadata": {"component": {"name": "app", "type": "application"}},
    "components": [
        {
            "name": "requests",
            "version": "2.32.1",
            "purl": "pkg:pypi/requests@2.32.1",
            "bom-ref": "pkg:pypi/requests@2.32.1",
            "type": "library",
        }
    ],
}

#: What cdxgen 13.10.0 wrote for a tree holding a .mcp.json (the document
#: the AI inventory pass asks for), kept as a test data file.
AI_BOM_DOCUMENT = json.loads(
    (
        Path(__file__).resolve().parents[1]
        / "packages"
        / "analysis-lib"
        / "tests"
        / "data"
        / "cdxgen-13.10-mcp-config.cdx.json"
    ).read_text(encoding="utf-8")
)

VULN_HIGH = {
    "id": "CVE-2024-1111",
    "bom-ref": "CVE-2024-1111/pkg:pypi/requests@2.32.1",
    "affects": [{"ref": "pkg:pypi/requests@2.32.1"}],
    "ratings": [{"severity": "high", "score": 8.1, "method": "CVSSv31"}],
    "fixed_location": "2.32.2",
}

VULN_LOW = {
    "id": "CVE-2024-2222",
    "bom-ref": "CVE-2024-2222/pkg:pypi/requests@2.32.1",
    "affects": [{"ref": "pkg:pypi/requests@2.32.1"}],
    "ratings": [{"severity": "low", "score": 3.7, "method": "CVSSv31"}],
}

VULN_CRITICAL = {
    "id": "CVE-2024-1111",
    "bom-ref": "CVE-2024-1111/pkg:pypi/requests@2.32.1",
    "affects": [{"ref": "pkg:pypi/requests@2.32.1"}],
    "ratings": [{"severity": "critical", "score": 9.8, "method": "CVSSv31"}],
    "fixed_location": "2.32.2",
}

VULN_NEW = {
    "id": "CVE-2024-3333",
    "bom-ref": "CVE-2024-3333/pkg:pypi/requests@2.32.1",
    "affects": [{"ref": "pkg:pypi/requests@2.32.1"}],
    "ratings": [{"severity": "medium", "score": 6.0, "method": "CVSSv31"}],
}

FULL_VDB_DATA = {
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


# --- the fixtures -------------------------------------------------------------------


class _StubVdrResult:
    success = True
    prioritized_pkg_vuln_trees = {}
    exploitability = None

    def __init__(self, pkg_vulnerabilities):
        self.pkg_vulnerabilities = pkg_vulnerabilities


@pytest.fixture
def scan_stubs(monkeypatch):
    """Stub a scan's database, matching, supply-chain audit and cdxgen process.

    The stubs are the ones ``test/test_v7_scan.py`` uses, with two
    additions for this suite: the matching stage returns the vulnerability
    list the test placed in ``state["vulns"]`` just before running a scan,
    and the fake cdxgen records the environment it was handed, so the
    run_scan tests can prove cdxgen ran in secure mode.
    """
    calls = {"matching": [], "database": [], "cdxgen": [], "risk": []}
    state = {"vulns": [dict(VULN_HIGH)]}

    monkeypatch.setattr(
        vdb_setup, "resolve_scan_vdb_image", lambda args: ("oras://vdb", False, "app-only")
    )
    monkeypatch.setattr(vdb_setup, "vdb_download_needed", lambda url, d: (False, ""))
    monkeypatch.setattr(vdb_setup, "configure_vdb_readonly", lambda: None)
    monkeypatch.setattr(vdb_setup, "ensure_vdb_usable", lambda: calls["database"].append(1))
    monkeypatch.setattr(pipeline, "get_pkgs_by_scope", lambda pkg_list: {})
    monkeypatch.setattr(
        pipeline,
        "get_pkg_list",
        lambda f: ([{"purl": "pkg:pypi/requests@2.32.1", "name": "requests"}], []),
    )
    monkeypatch.setattr(html_report, "render_documents", lambda *a, **k: None)
    monkeypatch.setattr(pipeline.console, "save_text", lambda *a, **k: None)
    from test.conftest import fake_cdx_audit

    fake_cdx_audit(monkeypatch, calls)

    def fake_exec_tool(args, *a, **k):
        # The environment the real exec_tool would hand the process: the
        # caller's env dict when it built one, the process environment
        # otherwise. This is what proves cdxgen ran in secure mode.
        calls["cdxgen"].append(
            {"args": [str(arg) for arg in args], "env": dict(k.get("env") or os.environ)}
        )
        if "-o" not in args:
            # A container pull, which no stub models; a machine without
            # docker fails it the same way.
            return cdxgen_mod.BOMResult(success=False, command_output="pull failed")
        bom_file = args[args.index("-o") + 1]
        document = AI_BOM_DOCUMENT if "--type=ai" in map(str, args) else BOM_DOCUMENT
        Path(bom_file).write_text(json.dumps(document), encoding="utf-8")
        return cdxgen_mod.BOMResult(success=True, command_output="BOM saved")

    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(cdxgen_mod, "exec_tool", fake_exec_tool)
    monkeypatch.setattr(bom_mod, "_local_cdxgen_found", lambda logger=None: True)
    # The bundled-cdxgen branch keeps the local CLI generator on every
    # machine, so the real run_scan below exercises the same cdxgen process
    # path whether or not the machine running the suite has docker.
    monkeypatch.setattr(bom_mod, "_has_bundled_cdxgen", lambda: True)

    class StubVDRAnalyzer:
        def __init__(self, vdr_options):
            calls["matching"].append(vdr_options)
            self.vdr_options = vdr_options

        def process(self):
            vulns = [dict(vuln) for vuln in state["vulns"]]
            # The real analyzer grades the exploitability of its entries from
            # the inputs the pipeline hands it; the stub replaces only the
            # vulnerability search, so it runs the same grading step.
            from analysis_lib.findings.exploitability import annotate_exploitability

            graded = annotate_exploitability(vulns, self.vdr_options.exploitability_inputs)
            result = _StubVdrResult(vulns)
            result.exploitability = graded
            return result

    monkeypatch.setattr(pipeline, "VDRAnalyzer", StubVDRAnalyzer)
    monkeypatch.setattr(doctor_mod, "_vdb_status", lambda: dict(FULL_VDB_DATA))
    # The tool probes stay off, so the manifest's tools list and the
    # analyzer reasons do not depend on the machine the suite runs on.
    python_tool = doctor_mod.ToolStatus(name="python", path=sys.executable, source="runtime")
    monkeypatch.setattr(
        doctor_mod, "build_tools", lambda: ([python_tool], {"python": python_tool})
    )
    return {"calls": calls, "state": state}


@pytest.fixture
def make_scan_dir(tmp_path, scan_stubs):
    """Run one stubbed source scan and return its scan directory.

    ``vulns`` replaces what the matching stage returns, ``name`` places the
    scan under its own directory, ``files`` adds files to the source tree,
    ``selected`` sets the internal options a resolved ``--checks`` list sets,
    and ``checks_not_assessed`` records
    ``check-<name>`` stages the way the scan verb does for checks a doctor
    report turned off.
    """

    def make(name, vulns=None, checks_not_assessed=None, files=None, selected=None):
        if vulns is not None:
            scan_stubs["state"]["vulns"] = [dict(vuln) for vuln in vulns]
        src = tmp_path / "src"
        src.mkdir(exist_ok=True)
        (src / "app.py").write_text("import requests\n", encoding="utf-8")
        for file_name, text in (files or {}).items():
            (src / file_name).write_text(text, encoding="utf-8")
        reports = tmp_path / name / "reports"
        options = api.scan_options(
            src_dir_image=str(src),
            project_type=["python"],
            bom_engine="CdxgenGenerator",
            reports_dir=str(reports),
            no_banner=True,
        )
        # The options the resolved checks set (--checks ai,services), which
        # are internal dests rather than command line options.
        for option, value in (selected or {}).items():
            setattr(options, option, value)
        result = api.scan(options, checks_not_assessed=checks_not_assessed)
        scan_stubs["state"]["vulns"] = [dict(VULN_HIGH)]
        return Path(result.reports_dir)

    return make


@pytest.fixture
def open_session():
    """A factory for client sessions over the in-memory transport.

    The factory takes the startup roots, the ``--allow-scans`` flag and the
    roots the client announces.
    """

    @contextlib.asynccontextmanager
    async def open_(startup_roots, allow_scans=False, allow_propose=False, client_roots=None):
        sdk = server_mod.load_mcp_sdk()
        server = server_mod.build_server(
            sdk, tuple(startup_roots), allow_scans=allow_scans, allow_propose=allow_propose
        )

        async def announce_roots(context):
            return mcp_types.ListRootsResult(
                roots=[
                    mcp_types.Root(uri=Path(root).resolve().as_uri())
                    for root in client_roots or []
                ]
            )

        async with InMemoryTransport(server) as (read_stream, write_stream):
            async with ClientSession(
                read_stream, write_stream, list_roots_callback=announce_roots
            ) as session:
                await session.initialize()
                yield session

    return open_


def drive(open_session, scenario, startup_roots, **kwargs):
    """Run one scenario against a fresh session."""
    server_roots = tuple(str(root) for root in startup_roots)

    async def runner():
        async with open_session(server_roots, **kwargs) as session:
            return await scenario(session)

    return asyncio.run(runner())


async def call_document(session, name, arguments, output_schema):
    """One tool call, returning the parsed document validated against the
    tool's published output schema; a failed call fails the test here."""
    result = await session.call_tool(name, arguments)
    assert result.is_error is False, [content.text for content in result.content]
    document = json.loads(result.content[0].text)
    validate(output_schema, document)
    return document


async def call_error(session, name, arguments):
    """One tool call expected to fail; the error text the client sees."""
    result = await session.call_tool(name, arguments)
    assert result.is_error is True, [content.text for content in result.content]
    return result.content[0].text


def expected_path(path) -> str:
    """The document form of a local path: absolute with / separators."""
    document_path = json_path(os.path.realpath(str(path)))
    assert document_path is not None
    return document_path


def canonical_args(arguments):
    """The canonical argument string the spill file name digests."""
    return json.dumps(arguments, sort_keys=True, separators=(",", ":"))


def published_findings(scan_dir: Path):
    """The findings document the fixture scan wrote, as a list."""
    document = json.loads((scan_dir / "depscan.findings.json").read_text(encoding="utf-8"))
    return document["findings"]


# --- registration -------------------------------------------------------------------


async def _list_tools(session):
    listing = await session.list_tools()
    return listing


def test_the_server_lists_exactly_the_twenty_four_tools(open_session, tmp_path):
    listing = drive(open_session, _list_tools, (tmp_path,))
    assert [tool.name for tool in listing.tools] == list(TOOL_NAMES)
    assert not [tool.name for tool in listing.tools if tool.name in FORBIDDEN_TOOLS]


async def _input_schema_failures(session):
    listing = await session.list_tools()
    return [
        tool.name
        for tool in listing.tools
        if (tool.input_schema or {}).get("$id")
        != f"urn:owasp:depscan:schema:mcp-{tool.name}-input:1"
    ]


def test_every_tool_advertises_its_published_input_schema(open_session, tmp_path):
    assert drive(open_session, _input_schema_failures, (tmp_path,)) == []


async def _descriptions(session):
    listing = await session.list_tools()
    return {tool.name: tool.description for tool in listing.tools}


def test_the_explain_finding_description_says_the_text_is_scan_wide(open_session, tmp_path):
    descriptions = drive(open_session, _descriptions, (tmp_path,))
    assert "whole scan" in descriptions["explain_finding"]
    assert "the scan's context around the finding" in descriptions["explain_finding"]


# --- scan_summary -------------------------------------------------------------------


async def _scan_summary(session, scan_dir):
    return await call_document(
        session, "scan_summary", {"scan_dir": str(scan_dir)}, "depscan-mcp-scan_summary-output"
    )


def test_scan_summary_counts_the_findings_by_category_and_severity(
    open_session, make_scan_dir, scan_stubs
):
    scan_dir = make_scan_dir("plain")
    # Positive controls: the stubbed matching and database stages ran, so
    # the counts below come from a scan the fixture really produced.
    assert scan_stubs["calls"]["matching"], "the matching stage never ran"
    assert scan_stubs["calls"]["database"], "the database guard never ran"
    document = drive(open_session, _scan_summary_target(scan_dir), (scan_dir.parent,))
    assert document["scanDir"] == expected_path(scan_dir)
    assert document["findingCount"] == 1
    assert document["countsByCategory"] == {"vulnerability": 1}
    assert document["countsBySeverity"] == {"high": 1}


def _scan_summary_target(scan_dir):
    async def scenario(session):
        return await _scan_summary(session, scan_dir)

    return scenario


def test_scan_summary_reports_the_manifest_summary(open_session, make_scan_dir):
    scan_dir = make_scan_dir("plain")
    document = drive(open_session, _scan_summary_target(scan_dir), (scan_dir.parent,))
    summary = document["manifestSummary"]
    assert summary["layoutVersion"] == scan_directory.LAYOUT_VERSION
    assert summary["projectTypes"] == ["python"]
    assert set(summary["stagesByStatus"]) == {"completed", "skipped"}
    # The crypto stage records itself as skipped when the scan does not
    # ask for the check.
    assert summary["stagesByStatus"] == {"completed": 8, "skipped": 5}
    assert summary["stageCount"] == 13
    assert summary["inputCount"] == 1
    assert summary["fileCount"] == 7, "includes depscan.focus.json and depscan.sarif"
    assert summary["startUtc"]
    assert summary["endUtc"]


def test_scan_summary_refuses_a_directory_that_is_not_a_scan(open_session, tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()

    async def scenario(session):
        return await call_error(session, "scan_summary", {"scan_dir": str(empty)})

    message = drive(open_session, scenario, (tmp_path,))
    assert "Cannot load a scan" in message
    # The error text names the confined path as the platform spells it; the
    # json_path form is for the fields of json documents only.
    assert os.path.realpath(str(empty)) in message


def test_a_corrupted_findings_document_is_a_tool_error(open_session, make_scan_dir):
    """A depscan.findings.json that is not valid JSON must not serve a
    clean summary or an empty findings page: both tools refuse and name
    the file and the parse failure."""
    scan_dir = make_scan_dir("corrupted-findings")
    (scan_dir / "depscan.findings.json").write_text("{not json at all", encoding="utf-8")

    async def scenario(session):
        summary_error = await call_error(session, "scan_summary", {"scan_dir": str(scan_dir)})
        findings_error = await call_error(session, "list_findings", {"scan_dir": str(scan_dir)})
        return summary_error, findings_error

    summary_error, findings_error = drive(open_session, scenario, (scan_dir.parent,))
    for message in (summary_error, findings_error):
        assert "Cannot load a scan" in message
        assert "depscan.findings.json" in message
        assert "not valid JSON" in message


def test_an_oversized_summary_spills_inside_the_scan_directory(open_session, make_scan_dir):
    """A summary over the response budget spills into the scan directory
    and returns the spill envelope, which the summary's output schema
    carries like every other tool's."""
    scan_dir = make_scan_dir("fat-summary")
    fat_type = "python" + "a" * (TOOL_BUDGET_BYTES + 1000)
    manifest_path = scan_dir / "depscan.manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    stage = next(s for s in manifest["stages"] if s["name"] == "inventory")
    stage["projectType"] = fat_type
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    arguments = {"scan_dir": str(scan_dir)}

    async def scenario(session):
        result = await session.call_tool("scan_summary", arguments)
        assert result.is_error is False, [content.text for content in result.content]
        envelope = json.loads(result.content[0].text)
        validate("depscan-mcp-scan_summary-output", envelope)
        return envelope

    envelope = drive(open_session, scenario, (scan_dir.parent,))
    # The envelope carries only the spill shape, never the summary shape.
    assert "scanDir" not in envelope
    assert "findingCount" not in envelope
    assert envelope["count"] == 1
    assert envelope["file"].startswith(expected_path(scan_dir) + "/mcp/")
    spilled = json.loads(Path(envelope["file"]).read_text(encoding="utf-8"))
    assert spilled["findingCount"] == 1
    # The fat type is the inventory stage's; the later stages still carry
    # the plain one, so both are listed, in first-seen order.
    assert spilled["manifestSummary"]["projectTypes"] == [fat_type, "python"]


# --- list_findings ------------------------------------------------------------------


def test_list_findings_returns_the_findings(open_session, make_scan_dir):
    scan_dir = make_scan_dir("plain")

    async def scenario(session):
        return await call_document(
            session,
            "list_findings",
            {"scan_dir": str(scan_dir)},
            "depscan-mcp-list_findings-output",
        )

    document = drive(open_session, scenario, (scan_dir.parent,))
    assert "nextCursor" not in document
    finding = document["findings"][0]
    assert finding["category"] == "vulnerability"
    assert finding["rule"] == "CVE-2024-1111"
    assert finding["severity"] == "high"
    assert finding["components"] == ["pkg:pypi/requests@2.32.1"]
    assert finding["id"].startswith("dsf1:")


def test_list_findings_pages_with_cursor_and_limit(open_session, make_scan_dir):
    scan_dir = make_scan_dir("two", vulns=[VULN_HIGH, VULN_LOW])

    async def scenario(session):
        first = await call_document(
            session,
            "list_findings",
            {"scan_dir": str(scan_dir), "limit": 1},
            "depscan-mcp-list_findings-output",
        )
        second = await call_document(
            session,
            "list_findings",
            {"scan_dir": str(scan_dir), "limit": 1, "cursor": first["nextCursor"]},
            "depscan-mcp-list_findings-output",
        )
        return first, second

    first, second = drive(open_session, scenario, (scan_dir.parent,))
    assert len(first["findings"]) == 1
    assert first["nextCursor"]
    assert len(second["findings"]) == 1
    assert "nextCursor" not in second
    rules = [first["findings"][0]["rule"], second["findings"][0]["rule"]]
    assert rules == ["CVE-2024-1111", "CVE-2024-2222"]


def test_a_page_past_the_end_is_empty_without_a_cursor(open_session, make_scan_dir):
    scan_dir = make_scan_dir("two", vulns=[VULN_HIGH, VULN_LOW])
    # The cursor format is the base64url encoding of {"o": <offset>}; the
    # offset at the end of the list asks for the page past it.
    past_end = base64.urlsafe_b64encode(b'{"o":2}').decode("ascii").rstrip("=")

    async def scenario(session):
        return await call_document(
            session,
            "list_findings",
            {"scan_dir": str(scan_dir), "limit": 1, "cursor": past_end},
            "depscan-mcp-list_findings-output",
        )

    third = drive(open_session, scenario, (scan_dir.parent,))
    assert third["findings"] == []
    assert "nextCursor" not in third


def test_list_findings_serves_an_isolation_finding(open_session, make_scan_dir):
    """An isolation finding, a category nothing produces in this release,
    lists like any other and answers the category filter, so the surfaces
    name no older category list."""
    scan_dir = make_scan_dir("isolation")
    from test.test_isolation_category import ISOLATION_FINDING
    from depscan.lib import scan_directory

    scanned = json.loads((scan_dir / "depscan.findings.json").read_text(encoding="utf-8"))
    scan_directory.write_findings(
        str(scan_dir),
        findings=[dict(ISOLATION_FINDING)] + scanned["findings"],
    )

    async def scenario(session):
        listed = await call_document(
            session,
            "list_findings",
            {"scan_dir": str(scan_dir), "category": "isolation"},
            "depscan-mcp-list_findings-output",
        )
        every = await call_document(
            session,
            "list_findings",
            {"scan_dir": str(scan_dir)},
            "depscan-mcp-list_findings-output",
        )

        async def total(**extra):
            document = await call_document(
                session,
                "list_findings",
                {"scan_dir": str(scan_dir), **extra},
                "depscan-mcp-list_findings-output",
            )
            return document["total"]

        filtered = {
            "boundary": await total(boundary="container-host"),
            "other_boundary": await total(boundary="hardware"),
            "presence": await total(category="isolation", presence="proven"),
            "exposure": await total(category="isolation", exposure="likely"),
            "producer": await total(producer=["dep-scan"]),
            "other_producer": await total(producer=["blint", "atom"]),
            "cwe": await total(cwe=[250, 79]),
        }
        return listed, every, filtered

    listed, every, filtered = drive(open_session, scenario, (scan_dir.parent,))
    assert listed["total"] == 1
    finding = listed["findings"][0]
    assert finding["category"] == "isolation"
    assert finding["rule"] == "ISO-POD-HOST-NAMESPACE"
    assert finding["id"] == ISOLATION_FINDING["id"]
    assert finding["title"] == ISOLATION_FINDING["title"]
    assert finding["isolation"] == ISOLATION_FINDING["isolation"]
    assert finding["exploitability"]["grade"] == "high"
    assert every["total"] == 2
    # The selector arguments match as the gate's evaluator does.
    assert filtered == {
        "boundary": 1,
        "other_boundary": 0,
        "presence": 1,
        "exposure": 1,
        "producer": 2,
        "other_producer": 0,
        "cwe": 1,
    }


def test_list_findings_filters_by_the_finding_fields(open_session, make_scan_dir):
    scan_dir = make_scan_dir("two", vulns=[VULN_HIGH, VULN_LOW])

    async def scenario(session):
        def rules(document):
            return [finding["rule"] for finding in document["findings"]]

        async def page(**extra):
            arguments = {"scan_dir": str(scan_dir), **extra}
            return await call_document(
                session, "list_findings", arguments, "depscan-mcp-list_findings-output"
            )

        return {
            "severity_high": rules(await page(severity="high")),
            "severity_low": rules(await page(severity="low")),
            "category_vulnerability": rules(await page(category="vulnerability")),
            "category_license": rules(await page(category="license")),
            "purl_versionless": rules(await page(purl="pkg:pypi/requests")),
            "purl_versioned": rules(await page(purl="pkg:pypi/requests@2.32.1")),
            "purl_other": rules(await page(purl="pkg:npm/lodash@4.17.21")),
            "cwe": rules(await page(cwe=[79])),
            "rule": rules(await page(rule="CVE-2024-2222")),
        }

    outcomes = drive(open_session, scenario, (scan_dir.parent,))
    assert outcomes["severity_high"] == ["CVE-2024-1111"]
    assert outcomes["severity_low"] == ["CVE-2024-2222"]
    assert outcomes["category_vulnerability"] == ["CVE-2024-1111", "CVE-2024-2222"]
    assert outcomes["category_license"] == []
    assert outcomes["purl_versionless"] == ["CVE-2024-1111", "CVE-2024-2222"]
    assert outcomes["purl_versioned"] == ["CVE-2024-1111", "CVE-2024-2222"]
    assert outcomes["purl_other"] == []
    assert outcomes["cwe"] == []
    assert outcomes["rule"] == ["CVE-2024-2222"]


def test_the_reachable_filter_matches_only_findings_that_record_it(open_session, make_scan_dir):
    scan_dir = make_scan_dir("two", vulns=[VULN_HIGH, VULN_LOW])
    findings_path = scan_dir / "depscan.findings.json"
    document = json.loads(findings_path.read_text(encoding="utf-8"))
    reachable, unrecorded = document["findings"]
    # The reachability a finding records lives on its exploitability reach
    # axis; a finding without a decided axis matches neither value.
    reachable["exploitability"] = {
        "axes": {
            "presence": "proven",
            "reach": "proven",
            "exposure": "unknown",
            "barrier": "unknown",
        }
    }
    unrecorded["exploitability"] = {
        "axes": {
            "presence": "proven",
            "reach": "unknown",
            "exposure": "unknown",
            "barrier": "unknown",
        }
    }
    findings_path.write_text(json.dumps(document), encoding="utf-8")

    async def scenario(session):
        async def page(**extra):
            arguments = {"scan_dir": str(scan_dir), **extra}
            return await call_document(
                session, "list_findings", arguments, "depscan-mcp-list_findings-output"
            )

        return {
            "reachable_true": [
                finding["rule"] for finding in (await page(reachable=True))["findings"]
            ],
            "reachable_false": [
                finding["rule"] for finding in (await page(reachable=False))["findings"]
            ],
        }

    outcomes = drive(open_session, scenario, (scan_dir.parent,))
    assert outcomes["reachable_true"] == [reachable["rule"]]
    assert outcomes["reachable_false"] == []


def test_the_grade_filter_matches_one_or_more_grades(open_session, make_scan_dir):
    scan_dir = make_scan_dir("graded", vulns=[VULN_HIGH, VULN_LOW])
    findings_path = scan_dir / "depscan.findings.json"
    document = json.loads(findings_path.read_text(encoding="utf-8"))
    high, ungraded = document["findings"]
    high["exploitability"] = {
        "axes": {
            "presence": "proven",
            "reach": "likely",
            "exposure": "likely",
            "barrier": "unknown",
        },
        "grade": "high",
        "rule": "anonymous-route-reached",
        "sources": {"reach": ["atom"], "exposure": ["dosai"]},
    }
    ungraded["exploitability"] = {
        "axes": {
            "presence": "likely",
            "reach": "not_assessed",
            "exposure": "not_assessed",
            "barrier": "not_assessed",
        },
        "grade": "unassessed",
        "rule": "unassessed-cap",
    }
    findings_path.write_text(json.dumps(document), encoding="utf-8")

    async def scenario(session):
        async def page(**extra):
            arguments = {"scan_dir": str(scan_dir), **extra}
            return await call_document(
                session, "list_findings", arguments, "depscan-mcp-list_findings-output"
            )

        return {
            "grade_high": [f["rule"] for f in (await page(grade=["high"]))["findings"]],
            "grade_either": [
                f["rule"] for f in (await page(grade=["high", "unassessed"]))["findings"]
            ],
        }

    outcomes = drive(open_session, scenario, (scan_dir.parent,))
    assert outcomes["grade_high"] == [high["rule"]]
    assert outcomes["grade_either"] == [high["rule"], ungraded["rule"]]


def test_the_grade_filter_rejects_bad_input_and_skips_ungraded_findings(
    open_session, make_scan_dir
):
    scan_dir = make_scan_dir("ungraded", vulns=[VULN_HIGH])
    findings_path = scan_dir / "depscan.findings.json"
    document = json.loads(findings_path.read_text(encoding="utf-8"))
    for finding in document["findings"]:
        finding.pop("exploitability", None)
    findings_path.write_text(json.dumps(document), encoding="utf-8")

    async def scenario(session):
        base = {"scan_dir": str(scan_dir)}
        return {
            "string": await call_error(session, "list_findings", {**base, "grade": "high"}),
            "unknown": await call_error(session, "list_findings", {**base, "grade": ["severe"]}),
            "empty": await call_error(session, "list_findings", {**base, "grade": []}),
            "ungraded": await call_document(
                session,
                "list_findings",
                {**base, "grade": ["high", "moderate", "low", "unassessed"]},
                "depscan-mcp-list_findings-output",
            ),
        }

    outcomes = drive(open_session, scenario, (scan_dir.parent,))
    for key in ("string", "unknown", "empty"):
        assert "grade" in outcomes[key], outcomes[key]
    # A finding with no recorded grade matches no grade.
    assert outcomes["ungraded"]["findings"] == []


class _StubReachability:
    """A reachability engine that reports the purls the test hands it."""

    def __init__(self, reached, success=True):
        self.reached = reached
        self.success = success

    def process(self):
        return dataclasses.make_dataclass(
            "StubResult",
            [
                "success",
                "direct_purls",
                "reached_purls",
                "reached_services",
                "endpoint_reached_purls",
                "purls_by_file",
            ],
        )(self.success, {}, dict(self.reached), {}, {}, None)


@pytest.fixture
def reachability_stub(monkeypatch):
    """Make a stubbed scan's reachability stage report a chosen reached set.

    The fake cdxgen also drops an atom ``python-reachables.slices.json`` next
    to the BOM, the file the enrichment stage reads to record that the atom
    analyzer ran, so the scan's findings are written by the real pipeline.
    """
    state = {"reached": {}, "success": True, "slices": True}
    write_bom = cdxgen_mod.exec_tool

    def exec_with_slices(args, *a, **k):
        result = write_bom(args, *a, **k)
        if state["slices"] and "-o" in args:
            bom_file = Path(args[args.index("-o") + 1])
            # The reach axis reads each analyzer's reached purls from its slice
            # file, so the file carries the purls the stubbed engine reports.
            (bom_file.parent / "python-reachables.slices.json").write_text(
                json.dumps([{"flows": [], "purls": sorted(state["reached"])}]), encoding="utf-8"
            )
        return result

    monkeypatch.setattr(cdxgen_mod, "exec_tool", exec_with_slices)
    monkeypatch.setattr(
        pipeline,
        "get_reachability_impl",
        lambda analyzer, options: _StubReachability(state["reached"], state["success"]),
    )
    return state


def _list_reach(open_session, scan_dir, **filters):
    async def scenario(session):
        document = await call_document(
            session,
            "list_findings",
            {"scan_dir": str(scan_dir), **filters},
            "depscan-mcp-list_findings-output",
        )
        return [finding["rule"] for finding in document["findings"]]

    return drive(open_session, scenario, (scan_dir.parent,))


VULN_UNREACHED = {
    "id": "CVE-2024-4444",
    "bom-ref": "CVE-2024-4444/pkg:pypi/urllib3@2.2.0",
    "affects": [{"ref": "pkg:pypi/urllib3@2.2.0"}],
    "ratings": [{"severity": "medium", "score": 5.0, "method": "CVSSv31"}],
}


def test_a_scan_records_reach_so_the_reachable_filter_matches_end_to_end(
    open_session, make_scan_dir, reachability_stub
):
    """The scan, not the test, writes the exploitability reach axis: a purl in
    the reached set of an analyzer that ran is likely, one absent from that
    non-empty set is unknown, and the filter reads both through the tool."""
    reachability_stub["reached"] = {"pkg:pypi/requests@2.32.1": 2}
    scan_dir = make_scan_dir("reach", vulns=[VULN_HIGH, VULN_UNREACHED])
    by_rule = {finding["rule"]: finding for finding in published_findings(scan_dir)}
    reached = by_rule["CVE-2024-1111"]["exploitability"]
    assert reached["axes"]["reach"] == "likely"
    # The analyzer names moved onto sources; the rule names the table row.
    assert reached["rule"] == "reached"
    assert reached["sources"]["reach"] == ["atom"]
    assert reached["grade"] == "moderate"
    absent = by_rule["CVE-2024-4444"]["exploitability"]
    assert absent["axes"]["reach"] == "unknown"
    for finding in by_rule.values():
        validate("finding", finding)
    assert _list_reach(open_session, scan_dir, reachable=True) == ["CVE-2024-1111"]
    # unknown is not "not reachable": the false filter matches neither finding
    assert _list_reach(open_session, scan_dir, reachable=False) == []


@pytest.mark.parametrize(
    "mode",
    ["no-slices", "engine-failed", "nothing-reached"],
)
def test_a_scan_without_usable_reachability_records_not_assessed(
    open_session, make_scan_dir, reachability_stub, mode
):
    if mode == "no-slices":
        reachability_stub["slices"] = False
        reachability_stub["reached"] = {"pkg:pypi/requests@2.32.1": 2}
    elif mode == "engine-failed":
        reachability_stub["success"] = False
    scan_dir = make_scan_dir(mode, vulns=[VULN_HIGH])
    (finding,) = published_findings(scan_dir)
    assert finding["exploitability"]["axes"]["reach"] == "not_assessed"
    # The database match keeps presence assessed, so the fixed rules cap the
    # grade at moderate instead of grading the finding unassessed.
    assert finding["exploitability"]["grade"] == "moderate"
    assert finding["exploitability"]["unassessed"] == ["reach", "exposure", "barrier"]
    assert _list_reach(open_session, scan_dir, reachable=True) == []
    assert _list_reach(open_session, scan_dir, reachable=False) == []


def test_an_unknown_filter_is_a_tool_error(open_session, make_scan_dir):
    scan_dir = make_scan_dir("plain")

    async def scenario(session):
        return await call_error(
            session, "list_findings", {"scan_dir": str(scan_dir), "filename": "x.json"}
        )

    message = drive(open_session, scenario, (scan_dir.parent,))
    assert "input schema" in message


def test_a_limit_over_the_maximum_is_a_tool_error(open_session, make_scan_dir):
    scan_dir = make_scan_dir("plain")

    async def scenario(session):
        return await call_error(
            session, "list_findings", {"scan_dir": str(scan_dir), "limit": 500}
        )

    message = drive(open_session, scenario, (scan_dir.parent,))
    assert "input schema" in message


def test_an_invalid_cursor_is_a_tool_error(open_session, make_scan_dir):
    scan_dir = make_scan_dir("plain")

    async def scenario(session):
        return await call_error(
            session, "list_findings", {"scan_dir": str(scan_dir), "cursor": "not-a-cursor"}
        )

    message = drive(open_session, scenario, (scan_dir.parent,))
    assert "invalid cursor" in message


def test_an_oversized_page_spills_inside_the_scan_directory(open_session, make_scan_dir):
    fat = dict(VULN_HIGH)
    fat["properties"] = [{"name": "depscan:probe", "value": "a" * 20000}]
    fat_low = dict(VULN_LOW)
    fat_low["properties"] = [{"name": "depscan:probe", "value": "b" * 20000}]
    scan_dir = make_scan_dir("fat", vulns=[fat, fat_low])
    arguments = {"scan_dir": str(scan_dir)}

    async def scenario(session):
        result = await session.call_tool("list_findings", arguments)
        assert result.is_error is False, [content.text for content in result.content]
        envelope = json.loads(result.content[0].text)
        validate("depscan-mcp-list_findings-output", envelope)
        return envelope

    envelope = drive(open_session, scenario, (scan_dir.parent,))
    # The envelope carries only the spill shape, never the page shape.
    assert "findings" not in envelope
    assert "nextCursor" not in envelope
    expected_name = f"list_findings-{hashlib.sha256(canonical_args(arguments).encode('utf-8')).hexdigest()}.json"
    assert envelope["file"].endswith("/mcp/" + expected_name)
    assert envelope["file"].startswith(expected_path(scan_dir) + "/mcp/")
    assert envelope["count"] == 2
    spilled_text = Path(envelope["file"]).read_text(encoding="utf-8")
    spilled = json.loads(spilled_text)
    assert spilled_text == json.dumps(spilled, indent=2) + "\n"
    assert [finding["rule"] for finding in spilled["findings"]] == [
        "CVE-2024-1111",
        "CVE-2024-2222",
    ]
    assert len(spilled_text.encode("utf-8")) > TOOL_BUDGET_BYTES


# --- get_finding --------------------------------------------------------------------


def test_get_finding_returns_one_finding(open_session, make_scan_dir):
    scan_dir = make_scan_dir("plain")
    published = published_findings(scan_dir)[0]

    async def scenario(session):
        return await call_document(
            session,
            "get_finding",
            {"scan_dir": str(scan_dir), "finding_id": published["id"]},
            "depscan-mcp-get_finding-output",
        )

    document = drive(open_session, scenario, (scan_dir.parent,))
    assert document["finding"] == published
    assert document["scan"] == api.load_scan(str(scan_dir)).handle
    # The finding carries the handles of its components, and the response
    # says what it holds.
    assert document["finding"]["component_handles"] == [
        handles.component_handle("pkg:pypi/requests@2.32.1")
    ]
    assert document["grounding"]["ids"] == [published["id"]]
    assert document["grounding"]["counts"] == {"findings": {"returned": 1, "total": 1}}


def test_get_finding_refuses_an_unknown_id(open_session, make_scan_dir):
    scan_dir = make_scan_dir("plain")
    missing = "dsf1:" + "0" * 64

    async def scenario(session):
        return await call_error(
            session, "get_finding", {"scan_dir": str(scan_dir), "finding_id": missing}
        )

    message = drive(open_session, scenario, (scan_dir.parent,))
    assert "no finding with id" in message
    assert missing in message


def test_an_oversized_finding_spills_to_a_file(open_session, make_scan_dir):
    """A single finding over the response budget spills into the scan
    directory and returns the spill envelope, validated against the
    get_finding output schema."""
    fat = dict(VULN_HIGH)
    fat["properties"] = [{"name": "depscan:probe", "value": "a" * (TOOL_BUDGET_BYTES + 1000)}]
    scan_dir = make_scan_dir("fat-finding", vulns=[fat])
    published = published_findings(scan_dir)[0]
    arguments = {"scan_dir": str(scan_dir), "finding_id": published["id"]}

    async def scenario(session):
        result = await session.call_tool("get_finding", arguments)
        assert result.is_error is False, [content.text for content in result.content]
        envelope = json.loads(result.content[0].text)
        validate("depscan-mcp-get_finding-output", envelope)
        return envelope

    envelope = drive(open_session, scenario, (scan_dir.parent,))
    # The envelope carries only the spill shape, never the finding itself, and
    # says the answer was cut by the size cap.
    assert "finding" not in envelope
    assert envelope["count"] == 1
    assert envelope["grounding"]["cut"] == "size-cap"
    assert envelope["file"].startswith(expected_path(scan_dir) + "/mcp/")
    spilled = json.loads(Path(envelope["file"]).read_text(encoding="utf-8"))
    assert spilled["finding"] == published


def _plant_reached_evidence(scan_dir):
    """Overwrite the scan's (empty) evidence store with one reached-flow
    record the explanation can render, the way a scan that ran a reachability
    analyzer would have written it."""
    from analysis_lib.evidence import EvidencePathNode, EvidenceProducer
    from analysis_lib.evidence import store as evidence_store
    from analysis_lib.evidence.adapters import build_record

    record = build_record(
        source="python-reachables.slices.json",
        producer=EvidenceProducer(name="atom", version="9.9.9", report_schema_version="4"),
        kind="reached-flow",
        discriminator="atom-src-main",
        purls=("pkg:pypi/requests@2.31.0",),
        # Five distinct rows: the fewest an atom path renders with.
        path=tuple(
            EvidencePathNode(file="app/main.py", line=line, method="main", symbol=symbol)
            for line, symbol in (
                (11, "request.args"),
                (12, "query"),
                (14, "params"),
                (16, "session"),
                (18, "requests.get"),
            )
        ),
    )
    evidence_store.build(str(scan_dir / evidence_store.EVIDENCE_DB_FILE), [record])


# --- explain_finding ----------------------------------------------------------------


def _first_published(scan_dir):
    return published_findings(scan_dir)[0]


def test_explain_finding_returns_the_finding_and_the_scan_text(open_session, make_scan_dir):
    scan_dir = make_scan_dir("plain")
    published = _first_published(scan_dir)
    # The evidence store is what the explanation reads; a scan that ran no
    # reachability analyzer wrote an empty one, so the fixture plants a record.
    _plant_reached_evidence(scan_dir)

    async def scenario(session):
        return await call_document(
            session,
            "explain_finding",
            {"scan_dir": str(scan_dir), "finding_id": published["id"]},
            "depscan-mcp-explain_finding-output",
        )

    document = drive(open_session, scenario, (scan_dir.parent,))
    assert document["finding"] == published
    assert document["explanation"].strip()
    assert "app/main.py" in document["explanation"]
    assert "\x1b" not in document["explanation"]


def test_explain_finding_names_what_is_missing(open_session, make_scan_dir):
    scan_dir = make_scan_dir("plain")
    published = _first_published(scan_dir)

    async def scenario(session):
        return await call_error(
            session,
            "explain_finding",
            {"scan_dir": str(scan_dir), "finding_id": published["id"]},
        )

    message = drive(open_session, scenario, (scan_dir.parent,))
    # The scan wrote the (empty) store, so the message names the gates the
    # records did not meet, not a missing file.
    assert "no evidence record met the rendering gates" in message


def test_an_oversized_explanation_spills_to_a_file(open_session, make_scan_dir):
    """A finding and its explanation over the response budget spill into
    the scan directory and return the spill envelope, validated against
    the explain_finding output schema."""
    fat = dict(VULN_HIGH)
    fat["properties"] = [{"name": "depscan:probe", "value": "a" * (TOOL_BUDGET_BYTES + 1000)}]
    scan_dir = make_scan_dir("fat-explain", vulns=[fat])
    published = published_findings(scan_dir)[0]
    _plant_reached_evidence(scan_dir)
    arguments = {"scan_dir": str(scan_dir), "finding_id": published["id"]}

    async def scenario(session):
        result = await session.call_tool("explain_finding", arguments)
        assert result.is_error is False, [content.text for content in result.content]
        envelope = json.loads(result.content[0].text)
        validate("depscan-mcp-explain_finding-output", envelope)
        return envelope

    envelope = drive(open_session, scenario, (scan_dir.parent,))
    # The envelope carries only the spill shape, never the document.
    assert "finding" not in envelope
    assert "explanation" not in envelope
    assert envelope["count"] == 1
    assert envelope["file"].startswith(expected_path(scan_dir) + "/mcp/")
    spilled = json.loads(Path(envelope["file"]).read_text(encoding="utf-8"))
    assert spilled["finding"] == published
    assert spilled["explanation"].strip()


# --- coverage ------------------------------------------------------------------------


async def _coverage(session, scan_dir):
    return await call_document(
        session, "coverage", {"scan_dir": str(scan_dir)}, "depscan-mcp-coverage-output"
    )


def _coverage_target(scan_dir):
    async def scenario(session):
        return await _coverage(session, scan_dir)

    return scenario


def test_coverage_reports_stages_reasons_and_checks_not_run(open_session, make_scan_dir):
    scan_dir = make_scan_dir(
        "checked",
        checks_not_assessed=[{"name": "license", "reason": "license analysis was turned off"}],
    )
    document = drive(open_session, _coverage_target(scan_dir), (scan_dir.parent,))
    names = {stage["name"] for stage in document["stages"]}
    assert names == {
        "setup",
        "database",
        "inventory",
        "licenses",
        "risk",
        "enrichment",
        "crypto",
        "memory-safety",
        "matching",
        "vdr",
        "explain",
        "render",
        "sarif",
        "check-license",
    }
    assert document["scanDir"] == expected_path(scan_dir)
    atoms = [entry for entry in document["notAssessedReasons"] if entry.get("analyzer") == "atom"]
    assert atoms, "the not-assessed atom entry is missing"
    assert atoms[0]["reason"]
    # The entry is listed once, from the analyzers list, though the
    # enrichment stage's rows restate it.
    assert len(atoms) == 1
    assert atoms[0]["stage"] == "analyzers" and atoms[0]["projectType"] == "python"
    assert {entry["name"] for entry in document["analyzers"]} >= {"atom", "vdb"}
    assert document["checksNotRun"] == [
        {"name": "license", "reason": "license analysis was turned off"}
    ]


def test_coverage_names_the_packages_without_a_purl(open_session, make_scan_dir):
    """They leave the database stage completed, so the stage lines alone
    would not name them."""
    scan_dir = make_scan_dir("local")
    path = scan_dir / "depscan.manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest["database"].setdefault("coverage", {"uncoveredTypes": [], "staleShards": []})[
        "componentsWithoutPurl"
    ] = [{"name": "golang.org/x/text", "reason": "local-source", "replaces": ["a@v1"]}]
    path.write_text(json.dumps(manifest), encoding="utf-8")
    document = drive(open_session, _coverage_target(scan_dir), (scan_dir.parent,))
    (reason,) = [
        entry["reason"]
        for entry in document["notAssessedReasons"]
        if "golang.org/x/text" in entry["reason"]
    ]
    assert "golang.org/x/text (in place of a@v1)" in reason


def test_coverage_of_a_directory_without_a_manifest_is_empty(open_session, make_scan_dir):
    scanned = make_scan_dir("plain")
    bare = scanned.parent.parent / "bare-vdr"
    bare.mkdir()
    (bare / "depscan-universal.vdr.json").write_bytes(
        (scanned / "sbom-python.vdr.json").read_bytes()
    )
    document = drive(open_session, _coverage_target(bare), (bare.parent,))
    assert document["stages"] == []
    assert document["notAssessedReasons"] == []
    assert document["checksNotRun"] == []


def test_an_oversized_coverage_report_spills_inside_the_scan_directory(
    open_session, make_scan_dir
):
    """A coverage report over the response budget spills into the scan
    directory and returns the spill envelope, whose count is the stage
    count, validated against the coverage output schema."""
    scan_dir = make_scan_dir("fat-coverage")
    manifest_path = scan_dir / "depscan.manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    stage = next(s for s in manifest["stages"] if s["name"] == "matching")
    stage["reason"] = "a" * (TOOL_BUDGET_BYTES + 1000)
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    arguments = {"scan_dir": str(scan_dir)}

    async def scenario(session):
        result = await session.call_tool("coverage", arguments)
        assert result.is_error is False, [content.text for content in result.content]
        envelope = json.loads(result.content[0].text)
        validate("depscan-mcp-coverage-output", envelope)
        return envelope

    envelope = drive(open_session, scenario, (scan_dir.parent,))
    # The envelope carries only the spill shape, never the stages.
    assert "stages" not in envelope
    assert envelope["count"] == len(manifest["stages"])
    assert envelope["file"].startswith(expected_path(scan_dir) + "/mcp/")
    spilled = json.loads(Path(envelope["file"]).read_text(encoding="utf-8"))
    assert {s["name"] for s in spilled["stages"]} == {s["name"] for s in manifest["stages"]}


# --- list_components -----------------------------------------------------------------


# --- the evidence tools --------------------------------------------------------------


def _evidence_record(
    record_id,
    *,
    producer="atom",
    kind="usage",
    purls=(),
    locations=(),
    path=(),
    source="slices/js/web/usages.slices.json",
):
    from analysis_lib.evidence import (
        Evidence,
        EvidenceCaveat,
        EvidenceProducer,
        EvidenceSubject,
        EVIDENCE_SCHEMA_VERSION,
    )

    return Evidence(
        schema_version=EVIDENCE_SCHEMA_VERSION,
        id=record_id,
        producer=EvidenceProducer(name=producer, version="1.0", report_schema_version="4"),
        kind=kind,
        polarity="positive",
        subject=EvidenceSubject(purls=list(purls)),
        source=source,
        locations=list(locations),
        caveats=[
            EvidenceCaveat(kind="attributed", detail="dep-scan joined this record to its package")
        ],
        path=list(path),
        discriminator=f"disc-{record_id}",
    )


def _write_evidence(
    scan_dir: Path, records, artifacts=(), projects=(), repositories=(), findings=()
):
    """Overwrite the fixture scan's store with the rows a test asks about.

    The store is derived data, so a test may build the exact rows it wants
    beside the manifest and findings the fixture scan wrote; the tools read
    the store alone."""
    from analysis_lib.evidence import store as evidence_store

    evidence_store.build(
        str(Path(scan_dir) / "evidence.db"),
        records,
        repositories=repositories,
        projects=projects,
        artifacts=artifacts,
        findings=findings,
    )


def _unit_records():
    """One usage record of a project in each of two units, and one record
    with no location, whose id the project names."""
    from analysis_lib.evidence import EvidenceLocation, EvidencePathNode

    located = _evidence_record(
        "ev-located",
        purls=["pkg:npm/semver@7.6.0"],
        locations=[EvidenceLocation(file="lib/version.js", line=12, method="check")],
        path=[
            EvidencePathNode(file="lib/version.js", line=12, method="check", symbol="semver.gt")
        ],
    )
    other_unit = _evidence_record(
        "ev-other",
        purls=["pkg:npm/debug@4.3.4"],
        locations=[EvidenceLocation(file="lib/log.js", line=3, method="enable")],
        source="slices/wt-other/web/usages.slices.json",
    )
    second = _evidence_record(
        "ev-second",
        purls=["pkg:npm/semver@7.6.0"],
        locations=[EvidenceLocation(file="lib/version.js", line=15, method="parse")],
    )
    unlocated = _evidence_record(
        "ev-bare",
        kind="introspection",
        source="boms/cdxgen/js/root/sbom-js-root.cdx.json",
    )
    return located, other_unit, second, unlocated


def _unit_store_rows():
    """The artifact, project and repository rows the unit records sit in."""
    artifacts = [
        {
            "path": "slices/js/web/usages.slices.json",
            "producer": "cdxgen",
            "repository": "cdxgen",
            "project_type": "js",
            "token": "js_web",
            "kind": "slices",
            "slice_kind": "usages",
            "size": 10,
            "sha256": "a" * 64,
        },
        {
            "path": "slices/wt-other/web/usages.slices.json",
            "producer": "cdxgen",
            "repository": "wt-other",
            "project_type": "js",
            "token": "wt-other_web",
            "kind": "slices",
            "slice_kind": "usages",
            "size": 10,
            "sha256": "b" * 64,
        },
        {
            "path": "boms/cdxgen/js/root/sbom-js-root.cdx.json",
            "producer": "cdxgen",
            "repository": "cdxgen",
            "project_type": "js",
            "token": "root",
            "kind": "bom",
            "slice_kind": None,
            "size": 10,
            "sha256": "c" * 64,
        },
    ]
    projects = [
        {
            "repository": "cdxgen",
            "project_type": "js",
            "token": "js_web",
            "name": "js_web",
            "root": "web",
            "bom": "boms/cdxgen/js/js_web/sbom-js-js_web.cdx.json",
            "success": True,
            "reason": None,
        },
        {
            "repository": "cdxgen",
            "project_type": "js",
            "token": "root",
            "name": "root",
            "root": ".",
            "bom": "boms/cdxgen/js/root/sbom-js-root.cdx.json",
            "success": True,
            "reason": None,
        },
        {
            "repository": "wt-other",
            "project_type": "js",
            "token": "wt-other_web",
            "name": "wt-other_web",
            "root": "web",
            "bom": None,
            "success": False,
            "reason": "a fixture project of the repository; not scanned (pass --include-fixtures to scan it)",
        },
    ]
    repositories = [
        {
            "name": "cdxgen",
            "path": "cdxgen",
            "remote": "git@github.com:cdxgen/cdxgen.git",
            "commit": "e" * 40,
            "dirty": False,
        },
        {
            "name": "wt-other",
            "path": "wt-other",
            "remote": "git@github.com:cdxgen/cdxgen.git",
            "commit": "f" * 40,
            "dirty": True,
        },
    ]
    return artifacts, projects, repositories


def _evidence_scan(make_scan_dir, name):
    """A fixture scan directory whose store carries two units' records."""
    scan_dir = make_scan_dir(name)
    located, other, second, unlocated = _unit_records()
    # The unlocated record's id is what apply_scope gives it in a layout
    # with the unit: recomputed here from the same rule the scan applies.
    from analysis_lib.evidence import apply_scope, scoped_id

    apply_scope(
        [unlocated],
        lambda source: ("boms", "cdxgen", "js", "root") if source.startswith("boms/") else None,
    )
    unlocated.id = scoped_id(unlocated, "cdxgen", "js", "root")
    artifacts, projects, repositories = _unit_store_rows()
    _write_evidence(
        scan_dir, [located, other, second, unlocated], artifacts, projects, repositories
    )
    return scan_dir


def test_list_projects_answers_the_projects_and_the_units(open_session, make_scan_dir):
    scan_dir = _evidence_scan(make_scan_dir, "projects")

    async def scenario(session):
        return await call_document(
            session,
            "list_projects",
            {"scan_dir": str(scan_dir)},
            "depscan-mcp-list_projects-output",
        )

    document = drive(open_session, scenario, (scan_dir.parent,))
    # Three store rows, and the fixture scan's python BOM, whose type has
    # no project row.
    assert document["total"] == 4
    by_token = {project["token"]: project for project in document["projects"]}
    assert by_token["js_web"]["unit"] == "cdxgen"
    assert by_token["js_web"]["root"] == "web"
    assert by_token["js_web"]["success"] is True
    fixture = by_token["wt-other_web"]
    assert fixture["success"] is False
    assert "fixture" in fixture["reason"]
    repositories = {repository["name"]: repository for repository in document["repositories"]}
    assert repositories["cdxgen"]["remote"] == "git@github.com:cdxgen/cdxgen.git"
    assert repositories["wt-other"]["dirty"] is True
    assert document["duplicates"] == [] and document["excludedDirectories"] == []


def test_list_projects_pages(open_session, make_scan_dir):
    scan_dir = _evidence_scan(make_scan_dir, "projects-paged")

    async def scenario(session):
        first = await call_document(
            session,
            "list_projects",
            {"scan_dir": str(scan_dir), "limit": 1},
            "depscan-mcp-list_projects-output",
        )
        assert "nextCursor" in first
        return await call_document(
            session,
            "list_projects",
            {"scan_dir": str(scan_dir), "limit": 2, "cursor": first["nextCursor"]},
            "depscan-mcp-list_projects-output",
        )

    document = drive(open_session, scenario, (scan_dir.parent,))
    assert document["total"] == 4
    assert len(document["projects"]) == 2
    assert "nextCursor" in document


def test_get_evidence_answers_by_purl_file_line_and_symbol(open_session, make_scan_dir):
    scan_dir = _evidence_scan(make_scan_dir, "evidence")

    async def scenario(session):
        by_purl = await call_document(
            session,
            "get_evidence",
            {"scan_dir": str(scan_dir), "purl": "pkg:npm/semver"},
            "depscan-mcp-get_evidence-output",
        )
        by_file = await call_document(
            session,
            "get_evidence",
            {"scan_dir": str(scan_dir), "file": "lib/version.js", "line": 12},
            "depscan-mcp-get_evidence-output",
        )
        by_symbol = await call_document(
            session,
            "get_evidence",
            {"scan_dir": str(scan_dir), "symbol": "semver.gt"},
            "depscan-mcp-get_evidence-output",
        )
        return by_purl, by_file, by_symbol

    by_purl, by_file, by_symbol = drive(open_session, scenario, (scan_dir.parent,))
    assert [record["id"] for record in by_purl["records"]] == ["ev-located", "ev-second"]
    assert by_purl["total"] == 2
    record = by_file["records"][0]
    assert record["id"] == "ev-located"
    assert record["locations"][0]["file"] == "lib/version.js"
    assert record["locations"][0]["line"] == 12
    assert record["frames"][0]["symbol"] == "semver.gt"
    assert record["source"] == "slices/js/web/usages.slices.json"
    assert record["artifactUnit"] == "cdxgen"
    assert record["purls"] == ["pkg:npm/semver@7.6.0"]
    assert by_symbol["records"][0]["id"] == "ev-located"


def test_get_evidence_narrows_by_unit_and_project(open_session, make_scan_dir):
    scan_dir = _evidence_scan(make_scan_dir, "evidence-narrow")

    async def scenario(session):
        unit = await call_document(
            session,
            "get_evidence",
            {"scan_dir": str(scan_dir), "purl": "pkg:npm/debug", "unit": "wt-other"},
            "depscan-mcp-get_evidence-output",
        )
        other_unit = await call_document(
            session,
            "get_evidence",
            {"scan_dir": str(scan_dir), "purl": "pkg:npm/debug", "unit": "cdxgen"},
            "depscan-mcp-get_evidence-output",
        )
        return unit, other_unit

    unit, other_unit = drive(open_session, scenario, (scan_dir.parent,))
    assert [record["id"] for record in unit["records"]] == ["ev-other"]
    assert other_unit["records"] == []


def test_get_evidence_refuses_the_arguments_the_schema_refuses(open_session, make_scan_dir):
    scan_dir = _evidence_scan(make_scan_dir, "evidence-refused")

    async def scenario(session):
        without_selector = await call_error(
            session,
            "get_evidence",
            {"scan_dir": str(scan_dir)},
        )
        unknown = await call_error(
            session,
            "get_evidence",
            {"scan_dir": str(scan_dir), "purl": "pkg:npm/x", "colour": "red"},
        )
        return without_selector, unknown

    without_selector, unknown = drive(open_session, scenario, (scan_dir.parent,))
    assert "input schema" in without_selector
    assert "input schema" in unknown


def test_get_evidence_pages(open_session, make_scan_dir):
    scan_dir = _evidence_scan(make_scan_dir, "evidence-paged")

    async def scenario(session):
        first = await call_document(
            session,
            "get_evidence",
            {"scan_dir": str(scan_dir), "file": "lib/version.js", "limit": 1},
            "depscan-mcp-get_evidence-output",
        )
        assert first["total"] == 2
        assert "nextCursor" in first
        return await call_document(
            session,
            "get_evidence",
            {
                "scan_dir": str(scan_dir),
                "file": "lib/version.js",
                "limit": 5,
                "cursor": first["nextCursor"],
            },
            "depscan-mcp-get_evidence-output",
        )

    document = drive(open_session, scenario, (scan_dir.parent,))
    assert [record["id"] for record in document["records"]] == ["ev-second"]
    assert "nextCursor" not in document


def test_get_evidence_spills_when_the_page_exceeds_the_budget(open_session, make_scan_dir):
    from analysis_lib.evidence import EvidenceLocation, EvidencePathNode

    scan_dir = make_scan_dir("evidence-spill")
    records = [
        _evidence_record(
            f"ev-big-{index:03d}",
            purls=["pkg:npm/semver@7.6.0"],
            locations=[EvidenceLocation(file="lib/version.js", line=index + 1)],
            path=[
                EvidencePathNode(file="lib/version.js", line=index + 1, symbol="s" * 200)
                for _ in range(40)
            ],
        )
        for index in range(64)
    ]
    artifacts = [
        {
            "path": "slices/js/web/usages.slices.json",
            "producer": "cdxgen",
            "repository": "cdxgen",
            "project_type": "js",
            "token": "js_web",
            "kind": "slices",
            "slice_kind": "usages",
            "size": 10,
            "sha256": "a" * 64,
        }
    ]
    _write_evidence(scan_dir, records, artifacts)
    spill_path = (
        Path(scan_dir)
        / "mcp"
        / f"get_evidence-{hashlib.sha256(canonical_args({'scan_dir': expected_path(scan_dir), 'file': 'lib/version.js', 'limit': 200}).encode('utf-8')).hexdigest()}.json"
    )

    async def scenario(session):
        result = await session.call_tool(
            "get_evidence",
            {"scan_dir": expected_path(scan_dir), "file": "lib/version.js", "limit": 200},
        )
        assert result.is_error is False
        return json.loads(result.content[0].text), spill_path.read_text(encoding="utf-8")

    envelope, spilled = drive(open_session, scenario, (scan_dir.parent,))
    assert envelope["file"] == expected_path(spill_path)
    assert envelope["count"] == 64
    document = json.loads(spilled)
    assert len(document["records"]) == 64


def test_get_slices_reads_one_kind_of_one_project(open_session, make_scan_dir):
    from analysis_lib.evidence import EvidenceLocation

    scan_dir = make_scan_dir("slices-tool")
    usages = _evidence_record(
        "ev-usage",
        purls=["pkg:npm/semver@7.6.0"],
        locations=[EvidenceLocation(file="lib/version.js", line=12)],
    )
    callsites = _evidence_record(
        "ev-callsite",
        kind="callsite",
        purls=["pkg:npm/debug@4.3.4"],
        locations=[EvidenceLocation(file="lib/log.js", line=3)],
        source="slices/js/web/callsites.slices.json",
    )
    artifacts = [
        {
            "path": "slices/js/web/usages.slices.json",
            "producer": "cdxgen",
            "repository": "cdxgen",
            "project_type": "js",
            "token": "js_web",
            "kind": "slices",
            "slice_kind": "usages",
            "size": 10,
            "sha256": "a" * 64,
        },
        {
            "path": "slices/js/web/callsites.slices.json",
            "producer": "cdxgen",
            "repository": "cdxgen",
            "project_type": "js",
            "token": "js_web",
            "kind": "slices",
            "slice_kind": "callsites",
            "size": 10,
            "sha256": "d" * 64,
        },
    ]
    _write_evidence(scan_dir, [usages, callsites], artifacts)

    async def scenario(session):
        usages_page = await call_document(
            session,
            "get_slices",
            {
                "scan_dir": str(scan_dir),
                "slice_kind": "usages",
                "project_type": "js",
                "token": "js_web",
                "unit": "cdxgen",
            },
            "depscan-mcp-get_slices-output",
        )
        none = await call_document(
            session,
            "get_slices",
            {
                "scan_dir": str(scan_dir),
                "slice_kind": "data-flow",
                "project_type": "js",
                "token": "js_web",
                "unit": "cdxgen",
            },
            "depscan-mcp-get_slices-output",
        )
        return usages_page, none

    usages_page, none = drive(open_session, scenario, (scan_dir.parent,))
    assert usages_page["sliceKind"] == "usages"
    assert usages_page["slicesFile"] == "slices/js/web/usages.slices.json"
    assert usages_page["scanDir"] == expected_path(scan_dir)
    assert "slicesFile" not in none
    assert [record["id"] for record in usages_page["records"]] == ["ev-usage"]
    assert usages_page["records"][0]["source"] == "slices/js/web/usages.slices.json"
    assert none["records"] == []


def _age_store(db_path):
    """Turn a store into the shape an earlier dep-scan wrote: no repository
    table, and no repository or slices columns on the project and artifact
    tables."""
    import sqlite3

    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            DROP TABLE repository;
            CREATE TABLE project_old AS
              SELECT project_type, token, name, root, bom, success, reason FROM project;
            DROP TABLE project;
            ALTER TABLE project_old RENAME TO project;
            ALTER TABLE artifact DROP COLUMN slice_kind;
            ALTER TABLE artifact DROP COLUMN repository;
            """
        )
        conn.commit()
    finally:
        conn.close()


def test_the_evidence_tools_name_the_rebuild_for_an_earlier_store(open_session, make_scan_dir):
    """list_projects, get_evidence and get_slices refuse a store an earlier
    dep-scan wrote with a tool error naming the rebuild, as explain_finding
    does for its own failures, never a raw SQLite error."""
    scan_dir = _evidence_scan(make_scan_dir, "evidence-aged")
    _age_store(scan_dir / "evidence.db")

    async def scenario(session):
        return [
            await call_error(session, "list_projects", {"scan_dir": str(scan_dir)}),
            await call_error(
                session, "get_evidence", {"scan_dir": str(scan_dir), "purl": "pkg:npm/semver"}
            ),
            await call_error(
                session,
                "get_slices",
                {"scan_dir": str(scan_dir), "slice_kind": "usages", "project_type": "js"},
            ),
        ]

    for message in drive(open_session, scenario, (scan_dir.parent,)):
        assert "depscan store rebuild" in message
        assert "OperationalError" not in message


def test_get_slices_and_get_evidence_refuse_a_misspelled_selector(open_session, make_scan_dir):
    scan_dir = _evidence_scan(make_scan_dir, "evidence-misspelled")

    async def scenario(session):
        return (
            await call_error(
                session,
                "get_slices",
                {"scan_dir": str(scan_dir), "slice_kind": "usage", "project_type": "js"},
            ),
            await call_error(
                session,
                "get_slices",
                {"scan_dir": str(scan_dir), "slice_kind": "usages", "project_type": "jss"},
            ),
            await call_error(
                session,
                "get_evidence",
                {"scan_dir": str(scan_dir), "purl": "pkg:npm/semver", "unit": "wt-othr"},
            ),
            await call_error(
                session,
                "get_evidence",
                {"scan_dir": str(scan_dir), "purl": "pkg:npm/semver", "line": 12},
            ),
            await call_error(
                session,
                "get_slices",
                {"scan_dir": str(scan_dir), "sliceKind": "usages", "projectType": "js"},
            ),
        )

    kind, project_type, unit, line, camel = drive(open_session, scenario, (scan_dir.parent,))
    assert "input schema" in kind and "usages" in kind
    assert "jss" in project_type and "js" in project_type.split("are:")[1]
    assert "wt-other" in unit
    assert "input schema" in line and "file" in line
    assert "input schema" in camel


def test_get_evidence_pages_by_record_id_with_a_small_default(open_session, make_scan_dir):
    """The evidence tools page in SQL: the cursor carries the last record id,
    and the default page is ten records."""
    from analysis_lib.evidence import EvidenceLocation

    scan_dir = make_scan_dir("evidence-keyset")
    records = [
        _evidence_record(
            f"ev-k{index:02d}",
            purls=["pkg:npm/semver@7.6.0"],
            locations=[EvidenceLocation(file="lib/version.js", line=index + 1)],
        )
        for index in range(12)
    ]
    _write_evidence(scan_dir, records, _unit_store_rows()[0])

    async def scenario(session):
        first = await call_document(
            session,
            "get_evidence",
            {"scan_dir": str(scan_dir), "purl": "pkg:npm/semver"},
            "depscan-mcp-get_evidence-output",
        )
        second = await call_document(
            session,
            "get_evidence",
            {"scan_dir": str(scan_dir), "purl": "pkg:npm/semver", "cursor": first["nextCursor"]},
            "depscan-mcp-get_evidence-output",
        )
        return first, second

    first, second = drive(open_session, scenario, (scan_dir.parent,))
    assert [r["id"] for r in first["records"]] == [f"ev-k{index:02d}" for index in range(10)]
    assert first["total"] == 12 and first["scanDir"] == expected_path(scan_dir)
    padded = first["nextCursor"] + "=" * (-len(first["nextCursor"]) % 4)
    assert json.loads(base64.urlsafe_b64decode(padded)) == {"a": "ev-k09"}
    assert [r["id"] for r in second["records"]] == ["ev-k10", "ev-k11"]
    assert "nextCursor" not in second


def test_get_evidence_withholds_a_source_outside_the_scan_directory(open_session, make_scan_dir):
    from analysis_lib.evidence import EvidenceLocation

    scan_dir = make_scan_dir("evidence-source")
    record = _evidence_record(
        "ev-escape",
        purls=["pkg:npm/semver@7.6.0"],
        locations=[EvidenceLocation(file="lib/version.js", line=1)],
        source="/etc/passwd",
    )
    _write_evidence(scan_dir, [record])

    async def scenario(session):
        return await call_document(
            session,
            "get_evidence",
            {"scan_dir": str(scan_dir), "purl": "pkg:npm/semver"},
            "depscan-mcp-get_evidence-output",
        )

    document = drive(open_session, scenario, (scan_dir.parent,))
    assert document["records"][0]["source"] is None
    assert "source-outside-scan" in [c["kind"] for c in document["records"][0]["caveats"]]


def test_list_projects_keeps_a_type_that_ran_without_project_rows(open_session, make_scan_dir):
    """The fixture scan's python BOM has no project row while js has
    several; the python BOM is still listed, with the token its place
    names."""
    scan_dir = _evidence_scan(make_scan_dir, "projects-mixed")
    manifest = json.loads((scan_dir / "depscan.manifest.json").read_text(encoding="utf-8"))
    inventory = [
        output["file"]
        for stage in manifest["stages"]
        if stage.get("name") == "inventory" and stage.get("projectType") == "python"
        for output in stage.get("outputs") or []
        if output.get("status") == "completed"
    ]
    assert inventory

    async def scenario(session):
        return await call_document(
            session,
            "list_projects",
            {"scan_dir": str(scan_dir)},
            "depscan-mcp-list_projects-output",
        )

    document = drive(open_session, scenario, (scan_dir.parent,))
    python = [project for project in document["projects"] if project["projectType"] == "python"]
    assert [project["bom"] for project in python] == inventory
    assert document["total"] == 3 + len(inventory)
    keys = [(p["unit"], p["projectType"], p["token"]) for p in document["projects"]]
    assert len(keys) == len(set(keys))


def test_get_evidence_refuses_a_directory_outside_the_roots(open_session, make_scan_dir):
    scan_dir = _evidence_scan(make_scan_dir, "evidence-confined")

    async def scenario(session):
        return await call_error(
            session,
            "get_evidence",
            {"scan_dir": str(scan_dir.parent.parent / "elsewhere"), "purl": "pkg:npm/x"},
        )

    message = drive(open_session, scenario, (scan_dir.parent,))
    assert "outside" in message or "roots" in message


def test_list_components_returns_the_bom_components(open_session, make_scan_dir):
    scan_dir = make_scan_dir("plain")

    async def scenario(session):
        return await call_document(
            session,
            "list_components",
            {"scan_dir": str(scan_dir)},
            "depscan-mcp-list_components-output",
        )

    document = drive(open_session, scenario, (scan_dir.parent,))
    assert "nextCursor" not in document
    component = document["components"][0]
    assert component["name"] == "requests"
    assert component["type"] == "library"
    assert component["version"] == "2.32.1"
    assert component["purl"] == "pkg:pypi/requests@2.32.1"
    assert component["bomRef"] == "pkg:pypi/requests@2.32.1"


def _seed_service_ai_evidence(scan_dir):
    """Write the services and AI inventory of a hand BOM into the scan's
    evidence store, the way the scan pipeline's final build would."""
    from analysis_lib.evidence import store as evidence_store
    from analysis_lib.evidence.adapters.cdxgen import extract as cdxgen_extract

    bom = {
        "components": [
            {
                "type": "machine-learning-model",
                "name": "model",
                "purl": "pkg:huggingface/org/model",
                "properties": [{"name": "cdx:ai:provider", "value": "huggingface"}],
            }
        ],
        "services": [
            {
                "bom-ref": "urn:service:api:1",
                "name": "public-api",
                "endpoints": ["https://api.example.com/orders"],
                "properties": [{"name": "cdx:dosai:authorizationRequired", "value": "false"}],
            }
        ],
    }
    result = cdxgen_extract(bom, source="sbom-python.cdx.json")
    assert result.status == "completed"
    evidence_store.build(str(scan_dir / evidence_store.EVIDENCE_DB_FILE), result.records)


def test_list_services_returns_the_scan_services(open_session, make_scan_dir):
    scan_dir = make_scan_dir("plain")
    _seed_service_ai_evidence(scan_dir)

    async def scenario(session):
        return await call_document(
            session,
            "list_services",
            {"scan_dir": str(scan_dir)},
            "depscan-mcp-list_services-output",
        )

    document = drive(open_session, scenario, (scan_dir.parent,))
    assert document["total"] == 1
    service = document["services"][0]
    assert service["name"] == "public-api"
    assert service["authentication"] == "stated-unauthenticated"
    assert service["source"] == "dosai"
    assert service["findings"] == 0


def test_list_services_pages_in_name_order_across_detectors(open_session, make_scan_dir):
    from analysis_lib.evidence import store as evidence_store
    from analysis_lib.evidence.adapters.cdxgen import extract as cdxgen_extract

    scan_dir = make_scan_dir("plain")
    bom = {
        "services": [
            {
                "name": "zeta",
                "endpoints": ["https://user:pw@zeta.example.com/x?token=abc"],
                "properties": [{"name": "cdx:dosai:authorizationRequired", "value": "true"}],
            },
            {
                "name": "alpha",
                "properties": [
                    {"name": "cdx:mcp:transport", "value": "stdio"},
                    {"name": "cdx:mcp:inventorySource", "value": "config-file"},
                ],
            },
            {
                "name": "mid",
                "properties": [{"name": "cdx:kosi:service:baseUrl", "value": "https://m.test"}],
            },
            {
                "name": "<script>",
                "properties": [{"name": "cdx:dosai:authorizationRequired", "value": "false"}],
            },
        ],
    }
    result = cdxgen_extract(bom, source="sbom-python.cdx.json")
    evidence_store.build(str(scan_dir / evidence_store.EVIDENCE_DB_FILE), result.records)

    async def scenario(session):
        first = await call_document(
            session,
            "list_services",
            {"scan_dir": str(scan_dir), "limit": 3},
            "depscan-mcp-list_services-output",
        )
        second = await call_document(
            session,
            "list_services",
            {"scan_dir": str(scan_dir), "limit": 3, "cursor": first["nextCursor"]},
            "depscan-mcp-list_services-output",
        )
        return first, second

    first, second = drive(open_session, scenario, (scan_dir.parent,))
    names = [row["name"] for row in first["services"] + second["services"]]
    # Name order, whatever detector wrote each service.
    assert names == sorted(names)
    assert names == ["<script>", "alpha", "mid", "zeta"]
    assert first["total"] == second["total"] == 4
    assert "nextCursor" not in second
    by_name = {row["name"]: row for row in first["services"] + second["services"]}
    assert by_name["alpha"]["direction"] == "outbound"
    assert by_name["mid"]["direction"] == "outbound"
    assert by_name["zeta"]["endpoints"] == ["https://zeta.example.com/x?token=***"]


def test_list_ai_components_returns_the_inventory(open_session, make_scan_dir):
    scan_dir = make_scan_dir("plain")
    _seed_service_ai_evidence(scan_dir)

    async def scenario(session):
        return await call_document(
            session,
            "list_ai_components",
            {"scan_dir": str(scan_dir)},
            "depscan-mcp-list_ai_components-output",
        )

    document = drive(open_session, scenario, (scan_dir.parent,))
    assert document["total"] == 1
    component = document["components"][0]
    assert component["kind"] == "model"
    assert component["purl"] == "pkg:huggingface/org/model"
    assert "provider huggingface" in component["detail"]


def test_list_services_on_a_scan_without_services_is_an_empty_page(open_session, make_scan_dir):
    scan_dir = make_scan_dir("plain")

    async def scenario(session):
        return await call_document(
            session,
            "list_services",
            {"scan_dir": str(scan_dir)},
            "depscan-mcp-list_services-output",
        )

    document = drive(open_session, scenario, (scan_dir.parent,))
    assert document["total"] == 0
    assert document["services"] == []


def _seed_memory_safety_evidence(scan_dir):
    """Write blint's recorded memory-safety records and the findings they
    convert to into a stub scan directory, the way a scan that ran the
    binary review would leave them."""
    from analysis_lib.evidence import store as evidence_store
    from analysis_lib.evidence.adapters import blint_memory_safety as blint_adapter
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

    fixture = (
        Path(__file__).parent
        / "data"
        / "blint-memsafe-v7"
        / "libbad-copy001.dylib-memory-safety.json"
    )
    document = json.loads(fixture.read_text(encoding="utf-8"))
    result = blint_adapter.extract(
        document,
        source="analysis/blint/binary/root/libbad.dylib-memory-safety.json",
        source_root="/scan/root",
        bom_components=[
            {"type": "library", "name": "libbad.dylib", "purl": "pkg:generic/libbad@1"}
        ],
    )
    assert result.status == "completed"
    # The facts record beside it: the hardening blocks the run's metadata
    # carried, through dep-scan's facts reader, the way a real scan's
    # binary-facts.json reaches the store.
    from xbom_lib.blint import _binary_facts

    metadata = json.loads(
        (
            Path(__file__).parent / "data" / "blint-memsafe-v7" / "libbad.dylib-metadata.json"
        ).read_text(encoding="utf-8")
    )
    facts = _binary_facts(metadata)
    assert facts is not None
    from analysis_lib.evidence.adapters import blint as blint_facts_adapter

    facts_result = blint_facts_adapter.extract(
        None,
        facts_document={"binaries": [facts]},
        source="analysis/blint/binary/root/binary-facts.json",
        facts_source="analysis/blint/binary/root/binary-facts.json",
        source_root="/scan/root",
    )
    assert facts_result.status == "completed", facts_result.reason
    evidence_store.build(
        str(scan_dir / evidence_store.EVIDENCE_DB_FILE),
        [*result.records, *facts_result.records],
    )
    findings = [
        finding.to_dict() for finding in findings_from_memory_safety_records(result.records)
    ]
    (scan_dir / "depscan.findings.json").write_text(
        json.dumps({"findings": findings}), encoding="utf-8"
    )
    return findings


def _recorded_crypto_scan(tmp_path, name, crypto=None):
    """A copy of the recorded crypto scan of the polyglot fixture, with a
    ``[crypto]`` table in its manifest options when ``crypto`` is given."""
    import shutil

    scan_dir = tmp_path / name / "reports"
    shutil.copytree(DATA_DIR / "crypto-rows-scan", scan_dir)
    if crypto is not None:
        path = scan_dir / "depscan.manifest.json"
        manifest = json.loads(path.read_text(encoding="utf-8"))
        manifest.setdefault("options", {})["crypto"] = crypto
        path.write_text(json.dumps(manifest), encoding="utf-8")
    return scan_dir


def test_list_crypto_returns_the_view_through_the_protocol(open_session, tmp_path):
    scan_dir = _recorded_crypto_scan(tmp_path, "crypto-view", {"owner": "platform-team"})

    async def scenario(session):
        first = await call_document(
            session,
            "list_crypto",
            {"scan_dir": str(scan_dir), "limit": 200},
            "depscan-mcp-list_crypto-output",
        )
        rows = list(first["assets"])
        cursor = first.get("nextCursor")
        while cursor:
            page = await call_document(
                session,
                "list_crypto",
                {"scan_dir": str(scan_dir), "limit": 200, "cursor": cursor},
                "depscan-mcp-list_crypto-output",
            )
            rows.extend(page["assets"])
            cursor = page.get("nextCursor")
        return first, rows

    document, rows = drive(open_session, scenario, (scan_dir.parent,))
    assert document["total"] == len(rows) == 29
    assert document["projectContext"] == {"owner": "platform-team"}
    counts = {action["id"]: action["count"] for action in document["actions"]}
    assert counts["inventory"] == 29 and counts["resign"] == 3
    assert {"SHA-1", "AES-GCM", "tls", "RSA-2048"} <= {row["name"] for row in rows}
    assert {row["owner"] for row in rows} == {"platform-team"}
    assert document["grounding"]["counts"]["assets"]["total"] == 29
    assert len(document["next"]) >= 2


def test_why_states_blints_memory_safety_facts_for_a_binary(make_scan_dir):
    """``depscan why file:<binary>`` reads the blint records the store
    holds and states the hardening verdicts and the coverage counts, the
    schema the why document publishes included."""
    from depscan import api
    from analysis_lib.findings.schemas import validate

    scan_dir = make_scan_dir("why-memsafe")
    _seed_memory_safety_evidence(scan_dir)
    loaded = api.load_scan(str(scan_dir))
    document = api.why(loaded, "file:libbad.dylib", limit=10)
    validate("depscan-why", document)
    memsafe = document["memorySafety"]
    assert memsafe["hardening"].startswith("present:")
    assert memsafe["factsRecord"].startswith("ev-")
    coverage = memsafe["coverage"][0]
    assert coverage["rulesRun"]
    assert coverage["functionsAnalysed"] == 4
    assert coverage["suppressedCount"] == 0
    assert coverage["suppressed"] == []
    assert coverage["rulesNotRunHere"] == []
    # The default rules a run did not select come from the registry, the
    # off-by-default ones (which carry a precision note) first.
    assert coverage["rulesNotRun"]
    assert coverage["rulesNotRun"][0]["precisionNote"]


def test_why_names_a_named_rule_the_run_did_not_run(monkeypatch):
    """A document that names a rule its first slice did not run (a run
    asked for one rule by name, over a fat binary) states that rule with
    its precision note; with the registry unavailable a rule neither the
    document nor the coverage record names is not invented."""
    from depscan.lib import memory_safety_review
    from depscan.lib import why as why_lib

    monkeypatch.setattr(memory_safety_review, "_registered_rules", lambda: None)

    attributes = {
        "documentRules": [
            {
                "id": "BLINT-MS-COPY-001",
                "defaultEnabled": False,
                "precisionNote": "ships disabled",
            },
            {"id": "BLINT-MS-COPY-002", "defaultEnabled": True, "precisionNote": ""},
        ]
    }
    entries = [{"rulesRun": ["BLINT-MS-COPY-002"]}]
    assert why_lib._rules_not_run(attributes, entries) == [
        {"id": "BLINT-MS-COPY-001", "precisionNote": "ships disabled"}
    ]
    entries = [{"rulesRun": ["BLINT-MS-COPY-001", "BLINT-MS-COPY-002"]}]
    assert why_lib._rules_not_run(attributes, entries) == []


def test_list_memory_safety_returns_the_posture(open_session, make_scan_dir):
    scan_dir = make_scan_dir("plain")
    _seed_memory_safety_evidence(scan_dir)

    async def scenario(session):
        return await call_document(
            session,
            "list_memory_safety",
            {"scan_dir": str(scan_dir)},
            "depscan-mcp-list_memory_safety-output",
        )

    document = drive(open_session, scenario, (scan_dir.parent,))
    assert document["total"] == 1
    component = document["components"][0]
    assert component["component"] == "pkg:generic/libbad@1"
    fact = component["facts"][0]
    assert fact["rule"] == "BLINT-MS-COPY-001"
    assert fact["cwe"] == [787]
    assert fact["count"] == 1
    binary = document["binaries"][0]
    assert binary["binary"] == "libbad.dylib"
    assert binary["coverage"]["findingsBelowMinConfidence"] == 2
    assert binary["coverage"]["suppressedCount"] == 0
    assert binary["coverage"]["functionsAnalysed"] == 4
    assert binary["coverage"]["mitigationCoverage"]["ratios"]["canary"]["state"] == "no_candidates"
    issues = {row.get("issue") for row in document["notAssessed"]}
    assert "cdxgen#5000" in issues


def _atom_weakness(index, *, evidence_padding=0):
    """One hand-built atom weakness record for a stub scan: the paging
    tests need hundreds of components and no real scan has that many.
    ``evidence_padding`` lengthens its report path."""
    from analysis_lib.evidence import EvidenceLocation, EvidenceProducer
    from analysis_lib.evidence.adapters import build_record

    return build_record(
        source=f"analysis/memory-safety/c/root/c-root-{index:04d}-memory-safety.json"
        + "x" * evidence_padding,
        producer=EvidenceProducer(name="atom", version="4.0.7", report_schema_version="4"),
        kind="weakness",
        discriminator=f"finding-{index:064d}",
        purls=(f"pkg:generic/comp{index % 300:03d}@1",),
        locations=(EvidenceLocation(file=f"src/comp{index % 300:03d}.c", line=1, method="parse"),),
        attributes={
            "rule": "MS-BOUND-006",
            "cwe": "CWE-121",
            "severity": "high",
            "confidence": "medium",
            "message": "a write overruns a fixed buffer",
            "fingerprint": f"{index:064d}",
            "function": "parse",
        },
    )


def _write_posture_evidence(scan_dir, records):
    from analysis_lib.evidence import store as evidence_store
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

    evidence_store.build(str(scan_dir / evidence_store.EVIDENCE_DB_FILE), records)
    findings = [finding.to_dict() for finding in findings_from_memory_safety_records(records)]
    (scan_dir / "depscan.findings.json").write_text(
        json.dumps({"findings": findings}), encoding="utf-8"
    )
    return findings


def _blint_binaries(count):
    """The coverage and finding records of ``count`` binaries, each the
    real default-run libbad document with its paths moved to its own
    directory (the only change)."""
    import copy

    from analysis_lib.evidence.adapters import blint_memory_safety as blint_adapter

    fixture = (
        Path(__file__).parent / "data" / "blint-memsafe-v7" / "libbad.dylib-memory-safety.json"
    )
    original = json.loads(fixture.read_text(encoding="utf-8"))
    records = []
    for index in range(count):
        document = copy.deepcopy(original)
        moved = f"/scan/root/d{index:03d}/libbad.dylib"
        document["binary"]["path"] = moved
        for entry in document["coverage"]:
            entry["binary"]["path"] = moved
        for finding in document["findings"]:
            finding["binary"]["path"] = moved
        result = blint_adapter.extract(
            document,
            source=f"analysis/blint/binary/root/d{index:03d}-memory-safety.json",
            source_root="/scan/root",
            bom_components=[],
        )
        assert result.status == "completed"
        records.extend(result.records)
    return records


def test_list_memory_safety_cuts_a_page_to_fit_the_budget(open_session, make_scan_dir):
    """Three hundred components at limit 200 would not fit the response
    budget, so the page is cut to fewer rows with a cursor instead of
    spilling; the pages together hold every component once."""
    from depscan.mcp_server.tools import TOOL_BUDGET_BYTES

    scan_dir = make_scan_dir("plain")
    records = [_atom_weakness(index) for index in range(300)]
    findings = _write_posture_evidence(scan_dir, records)
    assert len(findings) == 300

    async def scenario(session):
        pages = []
        cursor = None
        while True:
            arguments = {"scan_dir": str(scan_dir), "limit": 200}
            if cursor:
                arguments["cursor"] = cursor
            page = await call_document(
                session,
                "list_memory_safety",
                arguments,
                "depscan-mcp-list_memory_safety-output",
            )
            pages.append(page)
            cursor = page.get("nextCursor")
            if not cursor:
                return pages

    pages = drive(open_session, scenario, (scan_dir.parent,))
    assert len(pages) > 1
    seen = []
    for page in pages:
        assert "file" not in page  # never the spill envelope
        assert page["total"] == 300
        assert len(json.dumps(page, separators=(",", ":")).encode("utf-8")) <= TOOL_BUDGET_BYTES
        seen.extend(component["component"] for component in page["components"])
    assert len(seen) == 300 and len(set(seen)) == 300


def test_list_memory_safety_pages_binaries_and_not_assessed_rows(open_session, make_scan_dir):
    """A scan with 150 blint binaries: the binary and not-assessed rows are
    paged by the same cursor, no row repeats on a later page, each list
    reports its own total, and every page stays inside the budget."""
    from depscan.mcp_server.tools import TOOL_BUDGET_BYTES

    from analysis_lib.evidence.adapters import boundaries as boundaries_adapter

    scan_dir = make_scan_dir("plain")
    # golem's real report for the Go fixture rides along, so a boundary
    # fact with its confidence and the producer's declared gap pass the
    # published page schema too.
    data = Path(__file__).parent / "data" / "memory-safety"
    boundary = boundaries_adapter.extract(
        [json.loads((data / "go-boundary-bom.json").read_text(encoding="utf-8"))],
        source="boms/go-bom.json",
        golem_reports=[json.loads((data / "go-golem-report.json").read_text(encoding="utf-8"))],
        source_root="/scan/root",
    ).records
    _write_posture_evidence(scan_dir, _blint_binaries(150) + boundary)

    async def scenario(session):
        pages = []
        cursor = None
        while True:
            arguments = {"scan_dir": str(scan_dir), "limit": 50}
            if cursor:
                arguments["cursor"] = cursor
            page = await call_document(
                session,
                "list_memory_safety",
                arguments,
                "depscan-mcp-list_memory_safety-output",
            )
            pages.append(page)
            cursor = page.get("nextCursor")
            if not cursor:
                return pages

    pages = drive(open_session, scenario, (scan_dir.parent,))
    assert len(pages) >= 3
    binaries = [row["binary"] for page in pages for row in page["binaries"]]
    assert len(binaries) == 150 and len(set(binaries)) == 150
    assert {page["totalBinaries"] for page in pages} == {150}
    not_assessed = [
        json.dumps(row, sort_keys=True) for page in pages for row in page["notAssessed"]
    ]
    assert len(not_assessed) == pages[0]["totalNotAssessed"]
    assert len(set(not_assessed)) == len(not_assessed), "a not-assessed row repeated on a page"
    assert pages[0]["notAssessed"] != pages[1]["notAssessed"] or not pages[1]["notAssessed"]
    for page in pages:
        assert len(json.dumps(page, separators=(",", ":")).encode("utf-8")) <= TOOL_BUDGET_BYTES


def test_list_memory_safety_spills_when_one_row_exceeds_the_budget(open_session, make_scan_dir):
    """One component whose evidence paths alone exceed the response budget
    cannot be cut any further, so the answer is the spill envelope, which
    counts every row of the file and stays small."""
    from depscan.mcp_server.tools import TOOL_BUDGET_BYTES

    scan_dir = make_scan_dir("plain")
    records = []
    for index in range(400):
        record = _atom_weakness(index, evidence_padding=120)
        record.subject.purls = ["pkg:generic/huge@1"]
        records.append(record)
    _write_posture_evidence(scan_dir, records)

    async def scenario(session):
        return await call_document(
            session,
            "list_memory_safety",
            {"scan_dir": str(scan_dir)},
            "depscan-mcp-list_memory_safety-output",
        )

    document = drive(open_session, scenario, (scan_dir.parent,))
    assert "components" not in document
    spilled = Path(document["file"])
    assert spilled.is_file()
    payload = json.loads(spilled.read_text(encoding="utf-8"))
    rows = len(payload["components"]) + len(payload["binaries"]) + len(payload["notAssessed"])
    assert document["count"] == rows and rows >= 1
    assert len(json.dumps(document, separators=(",", ":")).encode("utf-8")) <= TOOL_BUDGET_BYTES


def test_a_scan_with_the_ai_and_services_checks_writes_a_manifest_the_tools_load(
    open_session, make_scan_dir, scan_stubs
):
    # A scan of a tree with AI markers under --checks ai,services: the
    # manifest carries the saasbom and aibom run blocks, validates against
    # its schema, and the MCP tools read the scan directory.
    scan_dir = make_scan_dir(
        "ai",
        files={"AGENTS.md": "# agents\n", ".mcp.json": "{}"},
        selected={"ai": True, "services": True, "checks_requested": True},
    )
    manifest = json.loads((scan_dir / "depscan.manifest.json").read_text(encoding="utf-8"))
    validate("depscan-manifest", manifest)
    entries = {entry["name"]: entry for entry in manifest["analyzers"]}
    assert entries["aibom"]["status"] == "completed"
    run = entries["aibom"]["run"]
    assert run["bom"] == "sbom-ai.cdx.json"
    assert run["mcpServers"] == 7
    assert "JavaScript" in run["flowsNotAssessed"]
    assert any(line.startswith("model-unpinned-revision") for line in run["notAssessedRules"])
    assert isinstance(entries["saasbom"]["run"]["services"], int)
    asked = [
        call["args"] for call in scan_stubs["calls"]["cdxgen"] if "sbom-ai" in str(call["args"])
    ]
    assert len(asked) == 1
    assert "--deep" not in asked[0]
    assert not any(str(arg).startswith("--profile") for arg in asked[0])
    # The ai check alone audits the AI inventory BOM with the AI packs, once,
    # and gives the package BOM no run (cdx-audit reads no category list as
    # every pack).
    audits = scan_stubs["calls"]["risk"]
    assert len(audits) == 1
    assert "sbom-ai.cdx.json" in audits[0][audits[0].index("--bom") + 1]
    selected = audits[0][audits[0].index("--categories") + 1].split(",")
    assert sorted(selected) == sorted(pipeline._AUDIT_PACKS["ai"])

    async def scenario(session):
        return await call_document(
            session,
            "list_ai_components",
            {"scan_dir": str(scan_dir)},
            "depscan-mcp-list_ai_components-output",
        )

    document = drive(open_session, scenario, (scan_dir.parent,))
    assert document["total"] >= 7


def test_a_default_scan_of_a_tree_with_agent_files_runs_no_ai_pass(make_scan_dir, scan_stubs):
    scan_dir = make_scan_dir("plain-ai", files={"AGENTS.md": "# agents\n"})
    assert not [call for call in scan_stubs["calls"]["cdxgen"] if "sbom-ai" in str(call["args"])]
    assert not (scan_dir / "sbom-ai.cdx.json").exists()
    manifest = json.loads((scan_dir / "depscan.manifest.json").read_text(encoding="utf-8"))
    assert "aibom" not in {entry["name"] for entry in manifest["analyzers"]}


def test_list_components_refuses_a_scan_without_a_bom(open_session, make_scan_dir):
    scanned = make_scan_dir("plain")
    bare = scanned.parent.parent / "bare-vdr-2"
    bare.mkdir()
    (bare / "depscan-universal.vdr.json").write_bytes(
        (scanned / "sbom-python.vdr.json").read_bytes()
    )

    async def scenario(session):
        return await call_error(session, "list_components", {"scan_dir": str(bare)})

    message = drive(open_session, scenario, (bare.parent,))
    assert "records no BOM" in message


@pytest.mark.parametrize(
    ("content", "expected_in_message"),
    [
        ("{not json at all", "not valid JSON"),
        ("{}", "not a CycloneDX document"),
    ],
    ids=["not-json", "not-cyclonedx"],
)
def test_list_components_refuses_a_corrupted_bom(
    open_session, make_scan_dir, content, expected_in_message
):
    """A BOM file the scan's inventory stage recorded must not silently
    drop out of the component page: a file that does not parse, or parses
    as something else, is a tool error naming the file."""
    scan_dir = make_scan_dir("corrupted-bom")
    (scan_dir / "sbom-python.cdx.json").write_text(content, encoding="utf-8")

    async def scenario(session):
        return await call_error(session, "list_components", {"scan_dir": str(scan_dir)})

    message = drive(open_session, scenario, (scan_dir.parent,))
    assert "sbom-python.cdx.json" in message
    assert expected_in_message in message


# --- diff_scans ----------------------------------------------------------------------


def test_diff_scans_reports_new_fixed_and_changed(open_session, tmp_path, make_scan_dir):
    old_dir = make_scan_dir("old")
    new_dir = make_scan_dir("new", vulns=[VULN_CRITICAL, VULN_NEW])

    async def scenario(session):
        return await call_document(
            session,
            "diff_scans",
            {"old_scan_dir": str(old_dir), "new_scan_dir": str(new_dir)},
            "depscan-mcp-diff_scans-output",
        )

    document = drive(open_session, scenario, (tmp_path,))
    assert [row["rule"] for row in document["new"]["findings"]] == ["CVE-2024-3333"]
    assert document["new"]["findings"][0]["id"].startswith("dsf1:")
    assert document["fixed"]["findings"] == []
    [changed] = document["changed"]["findings"]
    assert changed["rule"] == "CVE-2024-1111"
    assert {"field": "severity", "old": "high", "new": "critical"} in changed["changes"]
    assert document["summary"]["new"] == 1 and document["summary"]["changed"] == 1
    # The unchanged findings are not listed unless asked for.
    assert document["unchanged"]["findings"] == []
    assert document["scans"]["old"]["handle"] != document["scans"]["new"]["handle"]


def test_diff_scans_lists_the_unchanged_and_the_summary_on_request(
    open_session, tmp_path, make_scan_dir
):
    old_dir = make_scan_dir("old")
    new_dir = make_scan_dir("new", vulns=[VULN_CRITICAL, VULN_NEW])

    async def scenario(session):
        return await call_document(
            session,
            "diff_scans",
            {
                "old_scan_dir": str(old_dir),
                "new_scan_dir": str(old_dir),
                "include_unchanged": True,
                "narrate": True,
                "limit": 1,
            },
            "depscan-mcp-diff_scans-output",
        )

    document = drive(open_session, scenario, (tmp_path,))
    assert document["unchanged"]["count"] == 1 and document["unchanged"]["returned"] == 1
    assert document["narrative"].startswith("Compared with the old scan, 0 findings are new")


def test_diff_scans_refuses_a_directory_that_is_not_a_scan(open_session, make_scan_dir):
    scanned = make_scan_dir("plain")
    empty = scanned.parent / "empty-diff"
    empty.mkdir()

    async def scenario(session):
        return await call_error(
            session,
            "diff_scans",
            {"old_scan_dir": str(scanned), "new_scan_dir": str(empty)},
        )

    message = drive(open_session, scenario, (scanned.parent,))
    assert "Cannot load a scan" in message


def test_diff_scans_refuses_a_limit_outside_its_range(open_session, tmp_path, make_scan_dir):
    old_dir = make_scan_dir("old")

    async def scenario(session):
        results = []
        for limit in (0, 51):
            results.append(
                await call_error(
                    session,
                    "diff_scans",
                    {"old_scan_dir": str(old_dir), "new_scan_dir": str(old_dir), "limit": limit},
                )
            )
        return results

    messages = drive(open_session, scenario, (tmp_path,))
    assert len(messages) == 2 and all("limit" in message for message in messages)


def test_an_oversized_diff_spills_into_the_new_scan_directory(
    open_session, tmp_path, make_scan_dir
):
    """A diff whose findings exceed the response budget spills into the
    later scan directory, the one a reader of the diff is moving to, and
    returns the spill envelope, validated against the diff_scans output
    schema."""

    def many(prefix):
        return [
            {
                "id": f"CVE-2024-{prefix}{n:03d}",
                "bom-ref": f"CVE-2024-{prefix}{n:03d}/pkg:pypi/requests@2.32.1",
                "affects": [{"ref": "pkg:pypi/requests@2.32.1"}],
                "ratings": [{"severity": "high", "score": 8.1, "method": "CVSSv31"}],
            }
            for n in range(60)
        ]

    old_dir = make_scan_dir("fat-old", vulns=many("1"))
    new_dir = make_scan_dir("fat-new", vulns=many("2"))
    arguments = {"old_scan_dir": str(old_dir), "new_scan_dir": str(new_dir), "limit": 50}

    async def scenario(session):
        result = await session.call_tool("diff_scans", arguments)
        assert result.is_error is False, [content.text for content in result.content]
        envelope = json.loads(result.content[0].text)
        validate("depscan-mcp-diff_scans-output", envelope)
        return envelope

    envelope = drive(open_session, scenario, (tmp_path,))
    # The envelope carries only the spill shape, never the diff lists.
    assert "new" not in envelope and "fixed" not in envelope and "changed" not in envelope
    # Fifty new and fifty fixed findings are listed, the rest counted.
    assert envelope["count"] == 100
    assert envelope["file"].startswith(expected_path(new_dir) + "/mcp/")
    spilled = json.loads(Path(envelope["file"]).read_text(encoding="utf-8"))
    validate("depscan-diff", spilled)
    assert spilled["new"]["count"] == 60 and spilled["new"]["returned"] == 50
    assert spilled["fixed"]["count"] == 60 and spilled["fixed"]["returned"] == 50


# --- doctor --------------------------------------------------------------------------


@pytest.fixture
def fixed_doctor_report(monkeypatch):
    """The doctor stub of the verb tests: one known report, recorded calls."""
    tools = {
        name: doctor_mod.ToolStatus(name=name, path=f"/bin/{name}", source="path")
        for name in ("cdxgen", "golem", "go", "dosai", "dotnet")
    }
    report = doctor_mod.DoctorReport(
        schema_version="1",
        depscan_version="7.0.0",
        platform={"os": "linux", "arch": "x86_64", "libc": "glibc"},
        tools=list(tools.values()),
        data={"vulnerabilityDatabase": dict(FULL_VDB_DATA)},
        capabilities=doctor_mod._evaluate_capabilities(
            tools,
            {"vulnerabilityDatabase": {"present": True, "cveIndexCount": 100}},
        ),
    )
    calls = []
    monkeypatch.setattr(doctor_mod, "doctor", lambda: calls.append(1) or report)
    return {"report": report, "calls": calls}


async def _doctor(session):
    return await call_document(session, "doctor", {}, "depscan-mcp-doctor-output")


def test_doctor_returns_the_report_document(open_session, fixed_doctor_report):
    document = drive(open_session, _doctor, ("/",))
    assert document["grounding"]["scan"] is None
    report = document["report"]
    assert report["schemaVersion"] == "1"
    assert [tool["name"] for tool in report["tools"]] == [
        "cdxgen",
        "golem",
        "go",
        "dosai",
        "dotnet",
    ]
    # Positive control: the doctor stub produced the document.
    assert fixed_doctor_report["calls"] == [1]


def test_doctor_over_the_budget_is_an_error_without_a_scan_directory(open_session, monkeypatch):
    # A real report, so the oversized result still satisfies the output
    # schema and the budget is what refuses it.
    real = doctor_mod.doctor()
    report = dataclasses.replace(
        real, depscan_version=real.depscan_version + "+" + "a" * (TOOL_BUDGET_BYTES + 1)
    )
    monkeypatch.setattr(doctor_mod, "doctor", lambda: report)

    async def scenario(session):
        return await call_error(session, "doctor", {})

    message = drive(open_session, scenario, ("/",))
    assert str(TOOL_BUDGET_BYTES) in message
    assert "response budget" in message


# --- vdb_status ----------------------------------------------------------------------


@pytest.fixture
def vdb_home(tmp_path, monkeypatch):
    """The vdb home of the verb tests, pointed at a scratch directory."""
    import vdb.lib.config as vdb_config
    from vdb.lib import db as db_lib

    home = tmp_path / "vdb-home"
    home.mkdir()
    monkeypatch.setenv("VDB_HOME", str(home))
    monkeypatch.setattr(vdb_config, "DATA_DIR", str(home))
    monkeypatch.setattr(vdb_config, "VDB_BIN_FILE", str(home / "data.vdb7"))
    monkeypatch.setattr(vdb_config, "VDB_BIN_INDEX", str(home / "data.index.vdb7"))
    monkeypatch.setattr(vdb_config, "VDB_SHARDS_DIR", str(home / "shards"))
    yield home
    db_lib.reset_connections()


def test_vdb_status_returns_the_info_document(open_session, vdb_home, monkeypatch):
    from depscan import vdb_cli

    monkeypatch.setattr(
        vdb_cli.db_lib,
        "get_db_file_metadata",
        lambda: {
            "created_utc": "2026-11-14T10:00:00+00:00",
            "cve_data_count": 100,
            "cve_index_count": 99,
        },
    )
    monkeypatch.setattr(vdb_cli.db_lib, "needs_update", lambda **kw: False)
    monkeypatch.setattr(vdb_cli.db_lib, "metadata_rows_count", lambda: 0)
    monkeypatch.setattr(
        vdb_cli.db_cmd,
        "store_status",
        lambda store_dir=None: {
            "store_dir": str(vdb_home / "shards"),
            "shards": [],
            "coverage": "full",
            "mixed_builds": False,
            "missing_group_shards": [],
        },
    )

    async def scenario(session):
        return await call_document(session, "vdb_status", {}, "depscan-mcp-vdb_status-output")

    document = drive(open_session, scenario, (vdb_home,))
    database = document["database"]
    assert database["vdbHome"] == json_path(str(vdb_home))
    assert database["mainDb"]["dataRows"] == 100
    assert database["mainDb"]["indexRows"] == 99
    assert database["shardStore"]["shards"] == []


def test_vdb_status_over_the_budget_is_an_error_without_a_scan_directory(
    open_session, monkeypatch, vdb_home
):
    from depscan import vdb_cli

    # The real info of the scratch vdb home, with an oversized home path, so
    # the result still satisfies the output schema and the budget refuses it.
    real_collect = vdb_cli._collect_info
    monkeypatch.setattr(
        vdb_cli,
        "_collect_info",
        lambda: {**real_collect(), "vdbHome": "/" + "a" * (TOOL_BUDGET_BYTES + 1)},
    )

    async def scenario(session):
        return await call_error(session, "vdb_status", {})

    message = drive(open_session, scenario, ("/",))
    assert str(TOOL_BUDGET_BYTES) in message


# --- run_scan ------------------------------------------------------------------------


def test_a_run_scan_target_starting_with_a_dash_is_a_tool_error(
    open_session, tmp_path, monkeypatch, scan_stubs
):
    """A dash-leading target that exists under a root is classified as a
    source and reaches the scan verb's parser, where argparse would call
    sys.exit(2); SystemExit is not an Exception, so it must never leave
    the tool: it fails as a tool error and the session keeps serving."""
    monkeypatch.chdir(tmp_path)
    dash_dir = tmp_path / "-dash-dir"
    dash_dir.mkdir()
    good = tmp_path / "project"
    good.mkdir()
    (good / "app.py").write_text("import requests\n", encoding="utf-8")

    async def scenario(session):
        message = await call_error(session, "run_scan", {"target": "-dash-dir"})
        document = await call_document(
            session, "run_scan", {"target": str(good)}, "depscan-mcp-run_scan-output"
        )
        return message, document["argv"]

    message, argv = drive(open_session, scenario, (tmp_path,))
    assert "do not parse as a depscan scan command line" in message
    assert "-dash-dir" in message
    # The session survived the refused call and answers the next one.
    assert argv == ["depscan", "scan", str(good)]
    assert scan_stubs["calls"]["cdxgen"] == []


def test_run_scan_dry_run_returns_the_argv_and_the_effective_options(
    open_session, tmp_path, scan_stubs
):
    target = tmp_path / "project"
    target.mkdir()
    (target / "app.py").write_text("import requests\n", encoding="utf-8")
    reports_dir = tmp_path / "dry-reports"
    arguments = {"target": str(target), "reports_dir": str(reports_dir), "profile": "ci"}

    async def scenario(session):
        return await call_document(session, "run_scan", arguments, "depscan-mcp-run_scan-output")

    document = drive(open_session, scenario, (tmp_path,))
    assert document["argv"] == [
        "depscan",
        "scan",
        str(target),
        "--reports-dir",
        str(reports_dir),
        "--profile",
        "ci",
    ]
    validate("depscan-config-show-output", document["options"])
    assert document["options"]["options"]["reports_dir"]["source"] == "command line"
    # A dry run executes nothing: no cdxgen process and no reports directory.
    assert scan_stubs["calls"]["cdxgen"] == []
    assert not reports_dir.exists()


def test_run_scan_dry_run_checks_and_explain_land_on_the_argv(open_session, tmp_path, scan_stubs):
    target = tmp_path / "project"
    target.mkdir()
    arguments = {
        "target": str(target),
        "checks": ["license", "supply-chain"],
        "reachability_analyzer": "off",
        "explain": True,
    }

    async def scenario(session):
        return await call_document(session, "run_scan", arguments, "depscan-mcp-run_scan-output")

    document = drive(open_session, scenario, (tmp_path,))
    assert document["argv"] == [
        "depscan",
        "scan",
        str(target),
        "--checks",
        "license,supply-chain",
        "--reachability-analyzer",
        "off",
        "--explain",
    ]
    assert scan_stubs["calls"]["cdxgen"] == []


def test_run_scan_execute_without_allow_scans_is_refused(open_session, tmp_path, scan_stubs):
    target = tmp_path / "project"
    target.mkdir()

    async def scenario(session):
        return await call_error(session, "run_scan", {"target": str(target), "execute": True})

    message = drive(open_session, scenario, (tmp_path,), allow_scans=False)
    assert "--allow-scans" in message
    assert scan_stubs["calls"]["cdxgen"] == [], "the refused run scanned anyway"
    assert not (tmp_path / "reports").exists()


def test_run_scan_real_run_with_allow_scans_records_secure_mode(
    open_session, tmp_path, scan_stubs
):
    target = tmp_path / "project"
    target.mkdir()
    (target / "app.py").write_text("import requests\n", encoding="utf-8")
    reports_dir = tmp_path / "real-reports"
    arguments = {"target": str(target), "execute": True, "reports_dir": str(reports_dir)}

    async def scenario(session):
        return await call_document(session, "run_scan", arguments, "depscan-mcp-run_scan-output")

    document = drive(open_session, scenario, (tmp_path,), allow_scans=True)
    entry = document["entry"]
    assert entry["target"] == json_path(os.path.abspath(str(target)))
    assert entry["kind"] == "source"
    assert entry["scanDir"] == expected_path(reports_dir)
    assert entry["manifest"]["layoutVersion"] == scan_directory.LAYOUT_VERSION
    assert len(entry["findings"]) == 1
    # The run names the scan it wrote, and the follow-ups read it.
    assert document["scan"] == api.load_scan(str(reports_dir)).handle
    assert [call["tool"] for call in document["next"]] == ["use_scan", "scan_summary"]
    # Positive controls: the real run executed the stubbed cdxgen once, and
    # cdxgen received CDXGEN_SECURE_MODE=true for the whole run.
    assert len(scan_stubs["calls"]["cdxgen"]) == 1, "the scan never generated a BOM"
    env = scan_stubs["calls"]["cdxgen"][0]["env"]
    assert env.get("CDXGEN_SECURE_MODE") == "true"
    assert (reports_dir / "depscan.manifest.json").is_file()


def test_run_scan_confines_the_files_a_bom_names(open_session, tmp_path, scan_stubs, monkeypatch):
    from depscan.lib import pipeline

    target = tmp_path / "project"
    target.mkdir()
    (target / "app.py").write_text("import requests\n", encoding="utf-8")
    received = []
    create_bom = pipeline.create_bom

    def recording(bom_file, src_dir, options=None):
        received.append((options or {}).get("allowed_paths"))
        return create_bom(bom_file, src_dir, options)

    monkeypatch.setattr(pipeline, "create_bom", recording)
    arguments = {"target": str(target), "execute": True, "reports_dir": str(tmp_path / "out")}

    async def scenario(session):
        return await call_document(session, "run_scan", arguments, "depscan-mcp-run_scan-output")

    drive(open_session, scenario, (tmp_path,), allow_scans=True)
    assert received == [[os.path.realpath(tmp_path)]]


def test_run_scan_dry_run_confines_the_target(open_session, tmp_path, scan_stubs):
    inside = tmp_path / "inside"
    inside.mkdir()
    outside_target = tmp_path / "outside" / "project"
    outside_target.mkdir(parents=True)

    async def scenario(session):
        return await call_error(session, "run_scan", {"target": str(outside_target)})

    message = drive(open_session, scenario, (inside,))
    assert "outside every allowed root" in message
    assert scan_stubs["calls"]["cdxgen"] == []


def test_run_scan_execute_refuses_a_target_that_escapes_the_roots(
    open_session, tmp_path, scan_stubs
):
    inside = tmp_path / "inside"
    inside.mkdir()
    escape = tmp_path / "outside" / "project"
    escape.mkdir(parents=True)

    async def scenario(session):
        return await call_error(
            session,
            "run_scan",
            {
                "target": os.path.join(str(inside), os.pardir, "outside", "project"),
                "execute": True,
            },
        )

    message = drive(open_session, scenario, (inside,), allow_scans=True)
    assert "'..'" in message
    assert scan_stubs["calls"]["cdxgen"] == []


def test_run_scan_confines_container_targets_that_are_paths(open_session, tmp_path, scan_stubs):
    """An existing tar archive and an OCI layout directory are container
    targets and filesystem paths, so both confine like any other path; an
    image reference stays a reference."""
    from depscan.commands.targets import detect_kind

    outside = tmp_path / "outside"
    outside.mkdir(parents=True)
    tar_file = outside / "app.tar"
    tar_file.write_bytes(b"not a real archive")
    oci_dir = outside / "oci-root"
    oci_dir.mkdir(parents=True)
    (oci_dir / "oci-layout").write_text("{}", encoding="utf-8")
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    assert detect_kind(str(tar_file))[0] == "container"
    assert detect_kind(str(oci_dir))[0] == "container"

    async def dry(session):
        return await call_error(session, "run_scan", {"target": str(tar_file)})

    async def execute(session):
        return await call_error(session, "run_scan", {"target": str(oci_dir), "execute": True})

    message = drive(open_session, dry, (allowed,))
    assert "outside every allowed root" in message
    message = drive(open_session, execute, (allowed,), allow_scans=True)
    assert "outside every allowed root" in message
    assert scan_stubs["calls"]["cdxgen"] == []

    async def reference(session):
        return await call_document(
            session, "run_scan", {"target": "alpine:3.2"}, "depscan-mcp-run_scan-output"
        )

    document = drive(open_session, reference, (allowed,))
    assert document["argv"] == ["depscan", "scan", "alpine:3.2"]


def test_run_scan_real_run_confines_the_reports_directory_whether_named_or_defaulted(
    open_session, tmp_path, monkeypatch, scan_stubs
):
    """A real run never writes outside the roots: the reports directory the
    run will write is confined whether the caller named it or the default
    (<cwd>/reports or DEPSCAN_REPORTS_DIR) chose it, and a directory outside
    the roots is refused before the scan runs."""
    allowed = tmp_path / "allowed"
    target = allowed / "project"
    target.mkdir(parents=True)
    (target / "app.py").write_text("import requests\n", encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    scans = []
    real_scan = api.scan

    def counting_scan(options, **kwargs):
        scans.append(1)
        return real_scan(options, **kwargs)

    monkeypatch.setattr(api, "scan", counting_scan)

    # With the working directory inside the roots the default lands there
    # and the run proceeds.
    monkeypatch.chdir(allowed)

    async def defaulted_inside(session):
        return await call_document(
            session,
            "run_scan",
            {"target": str(target), "execute": True},
            "depscan-mcp-run_scan-output",
        )

    document = drive(open_session, defaulted_inside, (allowed,), allow_scans=True)
    assert document["entry"]["scanDir"] == expected_path(allowed / "reports")
    assert (allowed / "reports" / "depscan.manifest.json").is_file()
    assert len(scan_stubs["calls"]["cdxgen"]) == 1

    # With the working directory outside the roots the same default is
    # refused, before any scan work.
    monkeypatch.chdir(elsewhere)
    scans.clear()
    scan_stubs["calls"]["cdxgen"].clear()

    async def defaulted_outside(session):
        return await call_error(session, "run_scan", {"target": str(target), "execute": True})

    message = drive(open_session, defaulted_outside, (allowed,), allow_scans=True)
    assert "outside every allowed root" in message
    assert scans == [], "the scan ran although its reports directory was refused"
    assert scan_stubs["calls"]["cdxgen"] == []
    assert not (elsewhere / "reports").exists()

    # A caller named directory outside the roots is refused the same way.
    async def named(session):
        return await call_error(
            session,
            "run_scan",
            {"target": str(target), "execute": True, "reports_dir": str(elsewhere / "named")},
        )

    message = drive(open_session, named, (allowed,), allow_scans=True)
    assert "outside every allowed root" in message
    assert scans == []


def test_run_scan_real_run_does_not_leak_the_run_flags(
    open_session, tmp_path, monkeypatch, scan_stubs
):
    """The flags of one real run live only for that run: cdxgen runs in
    secure mode and a requested license check turns FETCH_LICENSE on, and
    the server process carries neither flag after the call."""
    monkeypatch.delenv("CDXGEN_SECURE_MODE", raising=False)
    monkeypatch.delenv("FETCH_LICENSE", raising=False)
    target = tmp_path / "project"
    target.mkdir()
    (target / "app.py").write_text("import requests\n", encoding="utf-8")
    reports_dir = tmp_path / "flag-reports"
    monkeypatch.setattr(
        pipeline,
        "get_pkg_list",
        lambda f: (
            [
                {
                    "purl": "pkg:pypi/requests@2.32.1",
                    "name": "requests",
                    "version": "2.32.1",
                    "licenses": ["CC-BY-NC-4.0"],
                }
            ],
            [],
        ),
    )
    during = {}
    real_scan = api.scan

    def recording_scan(options, **kwargs):
        during.update(
            {
                "secure": os.environ.get("CDXGEN_SECURE_MODE"),
                "license": os.environ.get("FETCH_LICENSE"),
            }
        )
        return real_scan(options, **kwargs)

    monkeypatch.setattr(api, "scan", recording_scan)
    arguments = {
        "target": str(target),
        "execute": True,
        "reports_dir": str(reports_dir),
        "checks": ["license"],
    }

    async def scenario(session):
        return await call_document(session, "run_scan", arguments, "depscan-mcp-run_scan-output")

    document = drive(open_session, scenario, (tmp_path,), allow_scans=True)
    # Positive controls: both flags were set for this run's scan, and
    # cdxgen received them in the environment it was handed.
    assert during == {"secure": "true", "license": "true"}, during
    assert len(scan_stubs["calls"]["cdxgen"]) == 1
    assert scan_stubs["calls"]["cdxgen"][0]["env"].get("CDXGEN_SECURE_MODE") == "true"
    assert scan_stubs["calls"]["cdxgen"][0]["env"].get("FETCH_LICENSE") == "true"
    # The server's environment carries neither flag after the call.
    assert os.environ.get("CDXGEN_SECURE_MODE") is None
    assert os.environ.get("FETCH_LICENSE") is None
    # The scan itself completed with the license analysis on.
    assert document["entry"]["kind"] == "source"
    stages = {stage["name"]: stage for stage in document["entry"]["manifest"]["stages"]}
    assert stages["licenses"]["status"] == "completed"


def test_an_oversized_scan_entry_spills_inside_its_scan_directory(
    open_session, tmp_path, scan_stubs
):
    """A real run whose scan entry exceeds the response budget spills the
    entry into the run's scan directory and returns the spill envelope,
    validated against the run_scan output schema."""
    fat = dict(VULN_HIGH)
    fat["properties"] = [{"name": "depscan:probe", "value": "a" * (TOOL_BUDGET_BYTES + 1000)}]
    scan_stubs["state"]["vulns"] = [dict(fat)]
    target = tmp_path / "project"
    target.mkdir()
    (target / "app.py").write_text("import requests\n", encoding="utf-8")
    reports_dir = tmp_path / "spill-reports"
    arguments = {"target": str(target), "execute": True, "reports_dir": str(reports_dir)}

    async def scenario(session):
        result = await session.call_tool("run_scan", arguments)
        assert result.is_error is False, [content.text for content in result.content]
        envelope = json.loads(result.content[0].text)
        validate("depscan-mcp-run_scan-output", envelope)
        return envelope

    envelope = drive(open_session, scenario, (tmp_path,), allow_scans=True)
    # The envelope carries only the spill shape, never the scan entry.
    assert "entry" not in envelope
    assert envelope["count"] == 1
    assert envelope["file"].startswith(expected_path(reports_dir) + "/mcp/")
    spilled = json.loads(Path(envelope["file"]).read_text(encoding="utf-8"))
    assert spilled["entry"]["kind"] == "source"
    assert len(spilled["entry"]["findings"]) == 1
    assert (reports_dir / "depscan.manifest.json").is_file()


# --- confinement through the tools ----------------------------------------------------


def test_a_scan_dir_outside_the_roots_is_refused(open_session, tmp_path, make_scan_dir):
    scan_dir = make_scan_dir("plain")
    allowed = tmp_path / "allowed"
    allowed.mkdir()

    async def scenario(session):
        return await call_error(session, "scan_summary", {"scan_dir": str(scan_dir)})

    message = drive(open_session, scenario, (allowed,))
    assert "outside every allowed root" in message


def test_a_dotdot_escape_is_refused_with_the_dotdot_rule(open_session, make_scan_dir):
    scan_dir = make_scan_dir("plain")
    root = scan_dir.parent
    escape = os.path.join(str(root), "reports", os.pardir, os.pardir, "elsewhere")

    async def scenario(session):
        return await call_error(session, "scan_summary", {"scan_dir": escape})

    message = drive(open_session, scenario, (root,))
    assert "'..'" in message


@pytest.mark.skipif(sys.platform == "win32", reason="the junction variant covers this on Windows")
def test_a_symlink_out_of_the_roots_is_refused(open_session, make_scan_dir):
    scan_dir = make_scan_dir("plain")
    root = scan_dir.parent
    outside = root.parent / "symlink-target"
    outside.mkdir()
    link = root / "link-to-outside"
    os.symlink(outside, link)

    async def scenario(session):
        return await call_error(session, "scan_summary", {"scan_dir": str(link)})

    message = drive(open_session, scenario, (root,))
    assert "symlink" in message


@pytest.mark.skipif(sys.platform != "win32", reason="junctions are a Windows reparse point")
def test_a_junction_out_of_the_roots_is_refused(open_session, make_scan_dir):
    import _winapi

    scan_dir = make_scan_dir("plain")
    root = scan_dir.parent
    outside = root.parent / "junction-target"
    outside.mkdir()
    junction = root / "junction-to-outside"
    getattr(_winapi, "CreateJunction")(str(outside), str(junction))

    async def scenario(session):
        return await call_error(session, "scan_summary", {"scan_dir": str(junction)})

    message = drive(open_session, scenario, (root,))
    assert "symlink" in message


def test_client_roots_add_to_the_startup_roots(open_session, tmp_path, make_scan_dir):
    scan_dir = make_scan_dir("plain")
    startup_root = tmp_path / "startup-root"
    startup_root.mkdir()
    client_root = tmp_path / "client-root"
    client_root.mkdir()

    async def served(session):
        return await _scan_summary(session, scan_dir)

    async def refused(session):
        return await call_error(session, "scan_summary", {"scan_dir": str(scan_dir)})

    # With the scan directory under no startup root, it is refused.
    message = drive(open_session, refused, (startup_root,), client_roots=())
    assert "outside every allowed root" in message
    # Announcing a root that covers the scan directory serves it: the
    # client's roots add to the startup roots.
    document = drive(
        open_session, served, (startup_root,), client_roots=(str(scan_dir.parent.parent),)
    )
    assert document["findingCount"] == 1
    # A client root that does not cover the scan directory serves nothing.
    message = drive(open_session, refused, (startup_root,), client_roots=(str(client_root),))
    assert "outside every allowed root" in message


def test_a_startup_root_is_enough_without_client_roots(open_session, make_scan_dir):
    scan_dir = make_scan_dir("plain")
    document = drive(
        open_session, _scan_summary_target(scan_dir), (scan_dir.parent,), client_roots=()
    )
    assert document["findingCount"] == 1


# --- stdout purity over the real stdio transport ---------------------------------------


def test_stdout_carries_only_jsonrpc_messages(tmp_path):
    """`depscan mcp` over real stdio: every stdout line is a JSON-RPC message."""
    command = [sys.executable, "-c", "from depscan.cli import main; main()"]
    root = tmp_path / "root"
    root.mkdir()
    initialize = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "stdout-purity-test", "version": "0.0.0"},
            },
        }
    )
    tools_list = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    process = subprocess.Popen(
        [*command, "mcp", "--allow-dir", str(root)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=str(REPO_ROOT),
    )
    stdin = process.stdin
    stdout = process.stdout
    stderr = process.stderr
    assert stdin is not None and stdout is not None and stderr is not None
    lines = []
    try:
        # The protocol wants initialize answered before anything else.
        stdin.write(initialize + "\n")
        stdin.flush()
        lines.append(stdout.readline())
        stdin.write(tools_list + "\n")
        stdin.flush()
        lines.append(stdout.readline())
        stdin.close()
        # Whatever else the server writes on stdout before it stops is held
        # to the same bar: protocol messages only.
        while True:
            line = stdout.readline()
            if not line:
                break
            lines.append(line)
        process.wait(timeout=60)
        err_text = stderr.read()
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=30)
    assert process.returncode == 0, err_text[-2000:]
    assert lines and all(lines), "the server wrote nothing on the protocol channel"
    answers = {}
    for line in lines:
        message = json.loads(line)
        assert message["jsonrpc"] == "2.0"
        if "id" in message:
            answers[message["id"]] = message
    assert 1 in answers and 2 in answers
    tools = answers[2]["result"]["tools"]
    assert [tool["name"] for tool in tools] == list(TOOL_NAMES)
    assert not [tool["name"] for tool in tools if tool["name"] in FORBIDDEN_TOOLS]
    for tool in tools:
        assert tool["inputSchema"]["$id"] == f"urn:owasp:depscan:schema:mcp-{tool['name']}-input:1"


# --- documents inside a confined scan directory ------------------------------------


def _outside(tmp_path):
    """A directory next to the scan directories, outside the roots."""
    outside = tmp_path.parent / (tmp_path.name + "-outside")
    outside.mkdir(exist_ok=True)
    return outside


def _point_inventory_at(scan_dir, relative):
    manifest_path = scan_dir / "depscan.manifest.json"
    manifest = json.loads(manifest_path.read_text())
    for stage in manifest["stages"]:
        if stage.get("name") == "inventory":
            for output in stage.get("outputs") or []:
                output["file"] = relative
    manifest_path.write_text(json.dumps(manifest))


def test_a_manifest_output_that_climbs_out_is_refused(open_session, make_scan_dir, tmp_path):
    scan_dir = make_scan_dir("climb")
    secret = _outside(tmp_path) / "secret.cdx.json"
    secret.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [{"name": "SECRET-DOTDOT", "type": "library"}],
            }
        )
    )
    _point_inventory_at(scan_dir, os.path.relpath(secret, scan_dir).replace(os.sep, "/"))

    async def scenario(session):
        return await call_error(session, "list_components", {"scan_dir": str(scan_dir)})

    message = drive(open_session, scenario, (scan_dir.parent,))
    assert "resolves outside the scan directory" in message
    assert "SECRET-DOTDOT" not in message


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_a_symlinked_document_leading_out_refuses_the_scan(open_session, make_scan_dir, tmp_path):
    scan_dir = make_scan_dir("linked")
    findings = scan_dir / "depscan.findings.json"
    copy = _outside(tmp_path) / "findings.json"
    copy.write_text(findings.read_text().replace(VULN_HIGH["id"], "SECRET-LINKED"))
    findings.unlink()
    findings.symlink_to(copy)

    async def tool(session):
        return await call_error(session, "list_findings", {"scan_dir": str(scan_dir)})

    async def resource(session):
        from depscan.mcp_server.resources import scan_resource_uri

        try:
            result = await session.read_resource(scan_resource_uri(str(scan_dir), "findings"))
        except Exception as exc:  # noqa: BLE001 - the refusal is the expected path
            return str(exc)
        return result.contents[0].text

    for scenario in (tool, resource):
        message = drive(open_session, scenario, (scan_dir.parent,))
        assert "a symlink that resolves outside the allowed roots" in message
        assert "SECRET-LINKED" not in message


def test_a_finding_that_breaks_its_schema_is_a_tool_error(open_session, make_scan_dir):
    scan_dir = make_scan_dir("malformed")
    path = scan_dir / "depscan.findings.json"
    document = json.loads(path.read_text())
    document["findings"].append({"id": "x", "junk": 1})
    path.write_text(json.dumps(document))

    async def scenario(session):
        return await call_error(session, "list_findings", {"scan_dir": str(scan_dir)})

    message = drive(open_session, scenario, (scan_dir.parent,))
    assert "does not satisfy the depscan-finding schema" in message


def test_a_manifest_that_breaks_its_schema_is_a_tool_error(open_session, make_scan_dir):
    scan_dir = make_scan_dir("badmanifest")
    path = scan_dir / "depscan.manifest.json"
    manifest = json.loads(path.read_text())
    manifest["startUtc"] = 5
    path.write_text(json.dumps(manifest))

    async def scenario(session):
        return await call_error(session, "coverage", {"scan_dir": str(scan_dir)})

    message = drive(open_session, scenario, (scan_dir.parent,))
    assert "does not satisfy the depscan-manifest schema" in message


def test_the_dry_run_refuses_a_reports_dir_outside_the_roots(open_session, tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    outside = _outside(tmp_path) / "reports"

    async def scenario(session):
        return await call_error(
            session, "run_scan", {"target": str(source), "reports_dir": str(outside)}
        )

    message = drive(open_session, scenario, (tmp_path,))
    assert "an absolute path outside every allowed root" in message


# --- the decisions tools -------------------------------------------------------------


LIVE_ENTRY = "\n".join(
    [
        "[[triage]]",
        'advisory = "CVE-2024-1111"',
        'purl = "pkg:pypi/requests"',
        'state = "in_triage"',
        'author = "alice"',
        "",
    ]
)


def _project_decisions(tmp_path, text=LIVE_ENTRY):
    """Give the project make_scan_dir scans its own decisions file."""
    path = tmp_path / "src" / ".depscan" / "decisions.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _proposal(scan_dir, **extra):
    arguments = {
        "scan_dir": str(scan_dir),
        "advisory": "CVE-2024-2222",
        "purl": "pkg:pypi/requests",
        "state": "not_affected",
        "justification": "code_not_reachable",
        "detail": "The client never calls the affected route",
        "proposed_by": "triage-agent session 8123",
    }
    arguments.update(extra)
    return arguments


def test_get_decisions_returns_the_entries_and_the_gate(open_session, tmp_path, make_scan_dir):
    _project_decisions(tmp_path)
    # api.scan reads the scanned directory's own decisions file, as the
    # scan verb does, and records it relative to the source root.
    scan_dir = make_scan_dir("with-decisions")
    manifest = json.loads((scan_dir / "depscan.manifest.json").read_text(encoding="utf-8"))
    assert manifest["decisions"]["file"] == "../../src/.depscan/decisions.toml"

    async def scenario(session):
        return await call_document(
            session,
            "get_decisions",
            {"scan_dir": str(scan_dir)},
            "depscan-mcp-get_decisions-output",
        )

    document = drive(open_session, scenario, (tmp_path,))
    assert document["decisions"]["selectedBy"] == "default"
    assert len(document["entries"]) == 1
    assert document["entries"][0]["status"] == "live"
    assert document["entries"][0]["handle"].startswith("tr-")
    assert document["entries"][0]["matches"], "the entry matched the finding"
    assert document["gate"] is not None
    assert "warnings" not in document


def test_get_decisions_warns_when_the_recorded_file_is_gone(open_session, tmp_path, make_scan_dir):
    decisions_file = _project_decisions(tmp_path)
    scan_dir = make_scan_dir("gone")
    decisions_file.unlink()

    async def scenario(session):
        return await call_document(
            session,
            "get_decisions",
            {"scan_dir": str(scan_dir)},
            "depscan-mcp-get_decisions-output",
        )

    document = drive(open_session, scenario, (tmp_path,))
    assert document["entries"] == []
    assert "cannot be found" in document["warnings"][0]


def _relative_scan(tmp_path, monkeypatch, scan_stubs):
    """Scan the project as ``src``, relative to the working directory, the
    way a person types it, and return the scan directory and the project's
    decisions file."""
    work = tmp_path / "work"
    src = work / "src"
    (src / ".depscan").mkdir(parents=True)
    (src / "app.py").write_text("import requests\n", encoding="utf-8")
    decisions_file = src / ".depscan" / "decisions.toml"
    decisions_file.write_text(LIVE_ENTRY, encoding="utf-8")
    monkeypatch.chdir(work)
    result = api.scan(
        api.scan_options(
            src_dir_image="src",
            project_type=["python"],
            bom_engine="CdxgenGenerator",
            reports_dir="scan1",
            no_banner=True,
        )
    )
    # Another project in another working directory holds its own policy
    # under the same relative path.
    other = tmp_path / "other"
    (other / "src" / ".depscan").mkdir(parents=True)
    other_file = other / "src" / ".depscan" / "decisions.toml"
    other_file.write_text(LIVE_ENTRY.replace("alice", "mallory"), encoding="utf-8")
    monkeypatch.chdir(other)
    return Path(result.reports_dir).resolve(), decisions_file, other_file


def test_the_decisions_tools_never_resolve_against_the_working_directory(
    open_session, tmp_path, monkeypatch, scan_stubs
):
    scan_dir, decisions_file, other_file = _relative_scan(tmp_path, monkeypatch, scan_stubs)
    other_before = other_file.read_text(encoding="utf-8")

    async def listing(session):
        return await call_document(
            session,
            "get_decisions",
            {"scan_dir": str(scan_dir)},
            "depscan-mcp-get_decisions-output",
        )

    document = drive(open_session, listing, (tmp_path,))
    assert [entry["author"] for entry in document["entries"]] == ["alice"]
    assert "warnings" not in document

    async def propose(session):
        return await call_document(
            session, "propose_triage", _proposal(scan_dir), "depscan-mcp-propose_triage-output"
        )

    document = drive(open_session, propose, (tmp_path,), allow_propose=True)
    assert Path(document["decisionsFile"]).resolve() == decisions_file.resolve()
    assert "triage-agent session 8123" in decisions_file.read_text(encoding="utf-8")
    assert other_file.read_text(encoding="utf-8") == other_before


def test_propose_triage_creates_the_default_file_under_the_recorded_source_root(
    open_session, tmp_path, monkeypatch, scan_stubs
):
    scan_dir, decisions_file, other_file = _relative_scan(tmp_path, monkeypatch, scan_stubs)
    # A scan that read no decisions file: the record is gone with the file.
    decisions_file.unlink()
    manifest_path = scan_dir / "depscan.manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["decisions"] = None
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    other_before = other_file.read_text(encoding="utf-8")

    async def propose(session):
        return await call_document(
            session, "propose_triage", _proposal(scan_dir), "depscan-mcp-propose_triage-output"
        )

    document = drive(open_session, propose, (tmp_path,), allow_propose=True)
    assert Path(document["decisionsFile"]).resolve() == decisions_file.resolve()
    assert decisions_file.is_file()
    assert other_file.read_text(encoding="utf-8") == other_before


def test_propose_triage_without_the_grant_is_refused(open_session, tmp_path, make_scan_dir):
    scan_dir = make_scan_dir("no-grant")

    async def scenario(session):
        return await call_error(
            session,
            "propose_triage",
            {
                "scan_dir": str(scan_dir),
                "advisory": "CVE-2024-1111",
                "purl": "pkg:pypi/requests",
                "state": "in_triage",
                "proposed_by": "triage-agent session 1",
            },
        )

    message = drive(open_session, scenario, (tmp_path,), allow_propose=False)
    assert "--allow-propose" in message


def test_propose_triage_writes_a_proposal_into_the_project_file(
    open_session, tmp_path, make_scan_dir
):
    decisions_file = _project_decisions(tmp_path)
    scan_dir = make_scan_dir("propose-here")

    async def scenario(session):
        return await call_document(
            session, "propose_triage", _proposal(scan_dir), "depscan-mcp-propose_triage-output"
        )

    document = drive(open_session, scenario, (tmp_path,), allow_propose=True)
    assert document["result"] == "proposed"
    assert document["entry"]["status"] == "proposal"
    assert document["entry"]["handle"].startswith("tr-")
    assert document["decisionsFile"].endswith("src/.depscan/decisions.toml")
    text = decisions_file.read_text(encoding="utf-8")
    assert text.startswith(LIVE_ENTRY)
    assert 'proposed_by = "triage-agent session 8123"' in text
    assert 'author = "alice"' not in text.split("[[triage]]")[2], (
        "the proposal never sets an author"
    )


def test_propose_triage_never_changes_a_person_decision(open_session, tmp_path, make_scan_dir):
    decisions_file = _project_decisions(
        tmp_path,
        "\n".join(
            [
                "# reviewed in PR 12",
                "[[triage]]",
                'advisory = "CVE-2024-2222"',
                'purl = "pkg:pypi/requests"',
                'state = "exploitable"',
                'detail = "confirmed exploitable"',
                'author = "alice"',
                'approver = "bob"',
                "",
            ]
        ),
    )
    before = decisions_file.read_text(encoding="utf-8")
    scan_dir = make_scan_dir("person")

    async def scenario(session):
        return await call_document(
            session, "propose_triage", _proposal(scan_dir), "depscan-mcp-propose_triage-output"
        )

    document = drive(open_session, scenario, (tmp_path,), allow_propose=True)
    assert document["result"] == "proposed"
    assert decisions_file.read_text(encoding="utf-8").startswith(before)
    listing = api.triage_entries(file=str(decisions_file))
    assert [entry["status"] for entry in listing["entries"]] == ["live", "proposal"]
    assert listing["entries"][0]["state"] == "exploitable"


def test_propose_triage_creates_only_the_project_decisions_file(
    open_session, tmp_path, make_scan_dir
):
    scan_dir = make_scan_dir("no-file")
    created = tmp_path / "src" / ".depscan" / "decisions.toml"
    assert not created.exists()

    async def scenario(session):
        return await call_document(
            session, "propose_triage", _proposal(scan_dir), "depscan-mcp-propose_triage-output"
        )

    document = drive(open_session, scenario, (tmp_path,), allow_propose=True)
    assert document["result"] == "proposed"
    assert created.is_file()


def test_propose_triage_refuses_to_create_another_file(
    open_session, tmp_path, make_scan_dir, monkeypatch
):
    scan_dir = make_scan_dir("elsewhere")
    target = tmp_path / "src" / "app" / "settings.py"
    monkeypatch.setenv("DEPSCAN_DECISIONS", str(target))

    async def scenario(session):
        return await call_error(session, "propose_triage", _proposal(scan_dir))

    message = drive(open_session, scenario, (tmp_path,), allow_propose=True)
    assert ".toml" in message or "creates no file" in message
    assert not target.exists()
    assert not target.parent.exists()


def test_propose_triage_takes_no_free_file_path(open_session, tmp_path, make_scan_dir):
    scan_dir = make_scan_dir("free-path")

    async def scenario(session):
        return await call_error(
            session,
            "propose_triage",
            _proposal(scan_dir, decisions_file=str(tmp_path / "anything.toml")),
        )

    message = drive(open_session, scenario, (tmp_path,), allow_propose=True)
    assert "decisions_file" in message
    assert not (tmp_path / "anything.toml").exists()


def test_propose_triage_is_confined_to_the_allowed_roots(
    open_session, tmp_path, make_scan_dir, monkeypatch
):
    scan_dir = make_scan_dir("confined")
    outside = tmp_path.parent / f"{tmp_path.name}-outside" / "decisions.toml"
    outside.parent.mkdir(exist_ok=True)
    outside.write_text(LIVE_ENTRY, encoding="utf-8")
    monkeypatch.setenv("DEPSCAN_DECISIONS", str(outside))

    async def scenario(session):
        return await call_error(session, "propose_triage", _proposal(scan_dir))

    message = drive(open_session, scenario, (tmp_path,), allow_propose=True)
    assert "outside" in message or "roots" in message
    assert outside.read_text(encoding="utf-8") == LIVE_ENTRY


def test_list_crypto_lists_the_rows_under_one_action(open_session, tmp_path):
    scan_dir = _recorded_crypto_scan(tmp_path, "crypto-action")

    async def scenario(session):
        whole = await call_document(
            session,
            "list_crypto",
            {"scan_dir": str(scan_dir), "limit": 200},
            "depscan-mcp-list_crypto-output",
        )
        resign = await call_document(
            session,
            "list_crypto",
            {"scan_dir": str(scan_dir), "limit": 200, "action": "resign"},
            "depscan-mcp-list_crypto-output",
        )
        update = await call_document(
            session,
            "list_crypto",
            {"scan_dir": str(scan_dir), "limit": 200, "action": "update"},
            "depscan-mcp-list_crypto-output",
        )
        return whole, resign, update

    whole, resign, update = drive(open_session, scenario, (scan_dir.parent,))
    assert "action" not in whole
    assert resign["action"] == "resign"
    assert resign["total"] == 3 and len(resign["assets"]) == 3
    assert all("resign" in row["actions"] for row in resign["assets"])
    assert resign["actions"] == whole["actions"]
    assert resign["totalNotAssessed"] == whole["totalNotAssessed"]
    assert update["totalDependencies"] == 2
    assert all("update" in row["actions"] for row in update["dependencies"])
    shown = {found["id"] for row in resign["assets"] for found in row["findings"]}
    assert {found["id"] for found in resign["findings"]} == shown


def test_list_crypto_refuses_an_unknown_action(open_session, tmp_path):
    scan_dir = _recorded_crypto_scan(tmp_path, "crypto-bad-action")

    async def scenario(session):
        result = await session.call_tool(
            "list_crypto", {"scan_dir": str(scan_dir), "action": "migrate"}
        )
        return result

    result = drive(open_session, scenario, (scan_dir.parent,))
    assert result.is_error


def test_list_crypto_spills_a_large_project_context(open_session, tmp_path):
    scan_dir = _recorded_crypto_scan(
        tmp_path, "crypto-large-context", {"owner": "a" * (TOOL_BUDGET_BYTES + 1024)}
    )

    async def scenario(session):
        return await call_document(
            session,
            "list_crypto",
            {"scan_dir": str(scan_dir)},
            "depscan-mcp-list_crypto-output",
        )

    document = drive(open_session, scenario, (scan_dir.parent,))
    assert "file" in document
    assert document["count"] >= 1


# --- crypto_plan -----------------------------------------------------------------


def test_crypto_plan_returns_the_verb_plan_through_the_protocol(open_session, tmp_path):
    """The tool answers with the plan `depscan crypto --plan` builds, from
    the same function, and the plan of the recorded why-fixture scan
    carries the setting and re-issue steps with their facts."""
    from depscan import api

    scan_dir = tmp_path / "plan"
    shutil.copytree(DATA_DIR / "crypto-why-scan", scan_dir)

    async def scenario(session):
        pages = []
        args = {"scan_dir": str(scan_dir), "limit": 200}
        document = await call_document(
            session, "crypto_plan", args, "depscan-mcp-crypto_plan-output"
        )
        pages.append(document)
        cursor = document.get("nextCursor")
        while cursor:
            document = await call_document(
                session,
                "crypto_plan",
                {**args, "cursor": cursor},
                "depscan-mcp-crypto_plan-output",
            )
            pages.append(document)
            cursor = document.get("nextCursor")
        return pages

    pages = drive(open_session, scenario, (scan_dir.parent,))
    steps = [step for page in pages for step in page["steps"]]
    outcome = pages[0]["outcome"]
    assert outcome == "steps"
    kinds = [step["kind"] for step in steps]
    assert "change-setting" in kinds and "re-issue" in kinds
    assert all(step["fact"] and step["source"] for step in steps)
    assert pages[0]["totalSteps"] == len(steps) > 0
    assert pages[0]["inventory"]["assets"] > 0
    assert pages[0]["scan"] and pages[0]["project"] == "example.com/whyfixture"

    # The tool's plan is the verb's plan: same ids, same order.
    result = api.load_scan(str(scan_dir))
    verb_plan = api.crypto_plan(result)
    assert [step["id"] for step in steps] == [step["id"] for step in verb_plan["steps"]]

    # A step that closes findings names them by id, so a caller can ask why.
    closing = next(step for step in steps if step.get("resolves"))
    assert all(str(finding).startswith("dsf1:") for finding in closing["resolves"])
    assert pages[0]["grounding"]["counts"]["steps"]["total"] == len(steps)
    assert any(call["tool"] == "why" for call in pages[0]["next"]) or any(
        call["tool"] == "list_crypto" for call in pages[0]["next"]
    )


def test_crypto_plan_refuses_a_workspace_and_an_unknown_policy(open_session, tmp_path):
    workspace = tmp_path / "workspace"
    (workspace / "one").mkdir(parents=True)
    shutil.copytree(DATA_DIR / "crypto-why-scan", workspace / "one" / "scan")
    scan_dir = tmp_path / "plan"
    shutil.copytree(DATA_DIR / "crypto-why-scan", scan_dir)

    async def scenario(session):
        results = []
        results.append(await session.call_tool("crypto_plan", {"scan_dir": str(workspace)}))
        results.append(
            await session.call_tool("crypto_plan", {"scan_dir": str(scan_dir), "policy": "cnsa"})
        )
        return results

    results = drive(open_session, scenario, (tmp_path,))
    assert all(result.is_error for result in results)


def test_the_crypto_answers_stay_under_the_response_budget_on_the_polyglot_scan(
    open_session, tmp_path
):
    """The polyglot fixture is the size-bound fixture: a whole page of the
    view and a page of its plan are each under the 32 KB budget, and what
    does not fit pages with a cursor rather than spilling."""
    scan_dir = tmp_path / "poly"
    shutil.copytree(DATA_DIR / "crypto-rows-scan", scan_dir)

    async def scenario(session):
        view = await call_document(
            session,
            "list_crypto",
            {"scan_dir": str(scan_dir), "limit": 200},
            "depscan-mcp-list_crypto-output",
        )
        plan = await call_document(
            session, "crypto_plan", {"scan_dir": str(scan_dir)}, "depscan-mcp-crypto_plan-output"
        )
        return view, plan

    view, plan = drive(open_session, scenario, (scan_dir.parent,))
    for name, document in (("list_crypto", view), ("crypto_plan", plan)):
        size = len(json.dumps(document, separators=(",", ":")).encode("utf-8"))
        assert size <= TOOL_BUDGET_BYTES, f"{name} page is {size} bytes"
        assert "file" not in document


def test_the_response_schema_follow_up_enum_names_every_registered_tool():
    """A follow-up the server adds must name a tool the response schema's
    enum allows, or the server's own output check withholds the answer. The
    enum is the registered tool list, so a new tool cannot be forgotten."""
    from analysis_lib.findings.schemas import load_schema

    enum = load_schema("depscan-mcp-response")["$defs"]["followUp"]["properties"]["tool"]["enum"]
    assert sorted(enum) == sorted(TOOL_NAMES)


def test_every_tool_that_pages_can_name_itself_as_the_follow_up():
    """Each tool a page-cursor follow-up is built for is in the enum."""
    from analysis_lib.findings.schemas import load_schema
    from depscan.mcp_server import followups

    enum = set(
        load_schema("depscan-mcp-response")["$defs"]["followUp"]["properties"]["tool"]["enum"]
    )
    assert set(followups._NEXT) <= enum


def _page_all(session, args):
    async def run():
        pages = []
        call_args = dict(args)
        while True:
            result = await session.call_tool("crypto_plan", call_args)
            assert result.is_error is False, [c.text for c in result.content]
            document = json.loads(result.content[0].text)
            pages.append(document)
            cursor = document.get("nextCursor")
            if not cursor:
                return pages
            call_args = {**args, "cursor": cursor}

    return run()


@pytest.mark.parametrize("scan", ["crypto-why-scan", "crypto-rows-scan", "crypto-kex-scan"])
@pytest.mark.parametrize("limit", [1, 2, 3])
def test_crypto_plan_pages_to_its_end_on_recorded_scans(open_session, tmp_path, scan, limit):
    """A small limit forces a nextCursor on every page but the last; the
    pages carry every step once, in the CLI verb's order, and each page
    validates under the published output schema with its follow-up."""
    from depscan import api

    scan_dir = tmp_path / "plan"
    shutil.copytree(DATA_DIR / scan, scan_dir)

    async def scenario(session):
        pages = await _page_all(session, {"scan_dir": str(scan_dir), "limit": limit})
        for page in pages:
            validate("depscan-mcp-crypto_plan-output", page)
        return pages

    pages = drive(open_session, scenario, (scan_dir.parent,))
    expected = api.crypto_plan(api.load_scan(str(scan_dir)))
    steps = [step["id"] for page in pages for step in page["steps"]]
    assert steps == [step["id"] for step in expected["steps"]]
    total = max(len(expected["steps"]), len(expected["conflicts"]), len(expected["notAssessed"]))
    if total > limit:
        assert len(pages) > 1
        assert any(call["tool"] == "crypto_plan" for call in pages[0]["next"])
    assert "nextCursor" not in pages[-1]


def test_crypto_plan_pages_on_through_the_budget(open_session, tmp_path, monkeypatch):
    """With the response budget cut down, the default limit shrinks until a
    page fits, the answer still pages with a cursor to the end, and a page
    that cannot fit spills to a file whose follow-up still validates."""
    from depscan import api
    from depscan.mcp_server import tools

    scan_dir = tmp_path / "plan"
    shutil.copytree(DATA_DIR / "crypto-rows-scan", scan_dir)
    expected = api.crypto_plan(api.load_scan(str(scan_dir)))
    assert len(expected["steps"]) >= 3

    full = len(json.dumps(expected["steps"], separators=(",", ":")).encode("utf-8"))
    monkeypatch.setattr(tools, "TOOL_BUDGET_BYTES", tools._MEMORY_SAFETY_MARGIN + full // 2)

    async def scenario(session):
        return await _page_all(session, {"scan_dir": str(scan_dir)})

    pages = drive(open_session, scenario, (scan_dir.parent,))
    assert len(pages) > 1
    for page in pages:
        validate("depscan-mcp-crypto_plan-output", page)
    steps = [step["id"] for page in pages for step in page["steps"]]
    assert steps == [step["id"] for step in expected["steps"]]


def test_crypto_plan_spills_a_page_over_the_budget_and_names_the_next_page(
    open_session, tmp_path, monkeypatch
):
    from depscan.mcp_server import tools

    scan_dir = tmp_path / "plan"
    shutil.copytree(DATA_DIR / "crypto-rows-scan", scan_dir)
    monkeypatch.setattr(tools, "TOOL_BUDGET_BYTES", 1024)

    async def scenario(session):
        result = await session.call_tool("crypto_plan", {"scan_dir": str(scan_dir), "limit": 1})
        assert result.is_error is False, [c.text for c in result.content]
        return json.loads(result.content[0].text)

    envelope = drive(open_session, scenario, (scan_dir.parent,))
    validate("depscan-mcp-crypto_plan-output", envelope)
    assert "file" in envelope
    spilled = json.loads(Path(envelope["file"]).read_text(encoding="utf-8"))
    assert spilled["steps"] and spilled.get("nextCursor")


def test_crypto_plan_on_a_workspace_directory_says_to_plan_each_scan(open_session, tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    shutil.copytree(DATA_DIR / "crypto-why-scan", workspace / "one")

    async def scenario(session):
        return await call_error(session, "crypto_plan", {"scan_dir": str(workspace)})

    message = drive(open_session, scenario, (tmp_path,))
    assert "workspace" in message and "each scan directory" in message


def _cli_plan(scan_dir, policy):
    """The document `depscan crypto --plan --format json` writes for a scan."""
    import argparse
    import contextlib
    import io

    from depscan.commands import crypto as crypto_verb

    parser = argparse.ArgumentParser(prog="depscan")
    crypto_verb.register(parser.add_subparsers(dest="command"))
    args = parser.parse_args(
        ["crypto", str(scan_dir), "--plan", "--policy", policy, "--format", "json"]
    )
    with contextlib.redirect_stdout(io.StringIO()) as out:
        assert crypto_verb.run(args) == 0
    return json.loads(out.getvalue())


def _assert_pages_equal_the_cli_plan(pages, plan):
    for name in ("steps", "conflicts", "notAssessed"):
        assert [row for page in pages for row in page[name]] == (plan.get(name) or []), name
    for page in pages:
        for name in ("outcome", "inventory", "policy", "project", "misuseFindings"):
            assert page[name] == plan[name], name


@pytest.mark.parametrize("policy", ["nist-ir-8547", "cnsa-2.0"])
@pytest.mark.parametrize(
    "scan",
    [
        "crypto-why-scan",
        "crypto-rows-scan",
        "crypto-kex-scan",
        "crypto-progress/baseline",
        "crypto-progress/tls-hybrid",
        "crypto-progress/tls-pqcert",
        "crypto-progress/ecdh-added",
    ],
)
def test_crypto_plan_pages_equal_what_the_verb_prints(open_session, tmp_path, scan, policy):
    """The tool and the verb are two code paths to one plan: every row, in
    order, and the fields each page repeats, for both policy profiles."""
    scan_dir = tmp_path / "plan"
    shutil.copytree(DATA_DIR / scan, scan_dir)

    async def scenario(session):
        return await _page_all(session, {"scan_dir": str(scan_dir), "policy": policy, "limit": 2})

    pages = drive(open_session, scenario, (scan_dir.parent,))
    _assert_pages_equal_the_cli_plan(pages, _cli_plan(scan_dir, policy))


def test_crypto_plan_of_a_scan_without_the_crypto_check_is_not_assessed(
    open_session, make_scan_dir
):
    scan_dir = make_scan_dir("nocrypto")

    async def scenario(session):
        return await _page_all(session, {"scan_dir": str(scan_dir)})

    pages = drive(open_session, scenario, (scan_dir.parent.parent,))
    assert pages[0]["outcome"] == "not-assessed" and not pages[0]["steps"]
    _assert_pages_equal_the_cli_plan(pages, _cli_plan(scan_dir, "nist-ir-8547"))


def _recorded_crypto_scans():
    return sorted(
        path.parent.name
        for path in DATA_DIR.glob("crypto-*/depscan.manifest.json")
        if path.parent.name != "crypto-image-scan"
    ) + ["crypto-image-scan"]


@pytest.mark.parametrize("scan", _recorded_crypto_scans())
def test_every_recorded_crypto_scan_loads_through_the_mcp_tools(open_session, tmp_path, scan):
    """The manifest and findings of each recorded crypto scan satisfy their
    schemas, so list_crypto and crypto_plan read them; a recorded scan only
    the CLI can read would leave the skills' preferred path with an error."""
    scan_dir = tmp_path / "scan"
    shutil.copytree(DATA_DIR / scan, scan_dir)

    async def scenario(session):
        crypto = await call_document(
            session, "list_crypto", {"scan_dir": str(scan_dir)}, "depscan-mcp-list_crypto-output"
        )
        plan = await call_document(
            session, "crypto_plan", {"scan_dir": str(scan_dir)}, "depscan-mcp-crypto_plan-output"
        )
        return crypto, plan

    crypto, plan = drive(open_session, scenario, (scan_dir.parent,))
    assert crypto["scan"] == plan["scan"]
