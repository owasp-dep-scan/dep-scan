"""Tests for the published `depscan mcp` tool schemas.

The forty-nine files pin the twenty-four tools of the `depscan mcp` server:
each tool's arguments and its result document, and the forty-ninth holds the
two fields every result carries. The sample documents here are
built from the tool table and the committed scan-directory fixture, and
validate against the output schemas through the published validation entry
point, which resolves a schema's references to its sibling files.
"""

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest
from jsonschema import Draft202012Validator

from analysis_lib.findings.schemas import load_schema, schema_names, validate

#: The twenty-four tools, in the order the server registers them and the listing
#: carries their schemas: each tool's input schema, then its output schema.
MCP_TOOL_NAMES = (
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
MCP_SCHEMA_NAMES = tuple(
    f"depscan-mcp-{tool}-{direction}"
    for tool in MCP_TOOL_NAMES
    for direction in ("input", "output")
)

_FIXTURE_DIR = Path(__file__).parent.parent.parent.parent / "test" / "data" / "scan-directory"

#: The committed manifest of a real scan directory, the source of the
#: summary, stage and component examples below.
MANIFEST: Dict[str, Any] = json.loads(
    (_FIXTURE_DIR / "depscan.manifest.json").read_text(encoding="utf-8")
)

#: The first finding of the same fixture.
FINDING: Dict[str, Any] = json.loads(
    (_FIXTURE_DIR / "depscan.findings.json").read_text(encoding="utf-8")
)["findings"][0]

#: The fixture's BOM, the source of the component example.
BOM: Dict[str, Any] = json.loads(
    (_FIXTURE_DIR / "django-app.cdx.json").read_text(encoding="utf-8")
)


_SCAN_DIR = "/tmp/scan/depscan-requests"

#: The cursor the examples carry: the base64url encoding of {"o": 1}, which
#: is the page-offset token shape the server documents.
_CURSOR = "eyJvIjogMX0="


_SCAN_HANDLE = "sc-0123456789ab"
#: The two fields every result carries beside its own answer.
RESPONSE: Dict[str, Any] = {
    "grounding": {
        "scan": _SCAN_HANDLE,
        "counts": {"findings": {"returned": 1, "total": 1}},
        "ids": [FINDING["id"]],
        "cut": "none",
    },
    "next": [
        {
            "tool": "scan_summary",
            "arguments": {"scan_dir": _SCAN_DIR},
            "reason": "Summarise the scan.",
        },
        {
            "tool": "coverage",
            "arguments": {"scan_dir": _SCAN_DIR},
            "reason": "See what the scan left unassessed.",
        },
    ],
}


def _out(document: Dict[str, Any], **extras: Any) -> Dict[str, Any]:
    """A result: the tool's own answer with the scan handle and the two fields
    every result carries."""
    return {"scan": _SCAN_HANDLE, **document, **extras, **RESPONSE}


def _valid(name: str, document: Any) -> None:
    validate(name, document)


def _invalid(name: str, document: Any) -> None:
    with pytest.raises(ValueError):
        validate(name, document)


# --- the listing places the twenty names in the tool table order -----------------


def test_the_listing_carries_the_tool_names_in_the_tool_table_order():
    names = schema_names()
    mcp_names = [name for name in names if name.startswith("depscan-mcp-")]
    # The fields every response carries come first, then each tool's schemas.
    assert mcp_names == ["depscan-mcp-response", *MCP_SCHEMA_NAMES]
    # After the verb outputs, before the error schema.
    assert names[names.index("depscan-help-output") + 1] == "depscan-mcp-response"
    assert names[names.index(MCP_SCHEMA_NAMES[-1]) + 1] == "depscan-error"


@pytest.mark.parametrize("name", MCP_SCHEMA_NAMES)
def test_every_mcp_schema_is_valid_2020_12(name):
    Draft202012Validator.check_schema(load_schema(name))


@pytest.mark.parametrize("name", MCP_SCHEMA_NAMES)
def test_every_mcp_schema_carries_the_urn_id(name):
    schema = load_schema(name)
    # scan_summary moved to version 2 when its output gained the grants
    # object; every other MCP schema is at 1.
    # The get_finding response moved to version 2 when it gained the vex
    # block beside the finding; every other MCP schema is at 1.
    versions = {
        "depscan-mcp-scan_summary-output": 2,
        # The coverage output moved to 2 when it gained the analyzers array.
        "depscan-mcp-coverage-output": 2,
        "depscan-mcp-get_finding-output": 2,
    }
    version = versions.get(name, 1)
    assert schema["$id"] == f"urn:owasp:depscan:schema:{name[len('depscan-') :]}:{version}"


@pytest.mark.parametrize("name", MCP_SCHEMA_NAMES)
def test_every_mcp_property_has_a_description(name):
    """Walk the whole schema: every named property carries a description."""

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            for prop_name, prop in (node.get("properties") or {}).items():
                assert isinstance(prop.get("description"), str) and prop["description"], (
                    f"{name}: property {prop_name} has no description"
                )
            for value in node.values():
                _walk(value)
        elif isinstance(node, list):
            for value in node:
                _walk(value)

    _walk(load_schema(name))


# --- the scan_summary examples ---------------------------------------------------


def _stages_by_status(stages: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for stage in stages:
        counts[stage["status"]] = counts.get(stage["status"], 0) + 1
    return counts


def _project_types(stages: List[Dict[str, Any]]) -> List[str]:
    types = []
    for stage in stages:
        project_type = stage.get("projectType")
        if project_type and project_type not in types:
            types.append(project_type)
    return types


def _scan_summary_document() -> Dict[str, Any]:
    return {
        "scanDir": _SCAN_DIR,
        "manifestSummary": {
            "layoutVersion": MANIFEST["layoutVersion"],
            "depscanVersion": MANIFEST["depscanVersion"],
            "startUtc": MANIFEST["startUtc"],
            "endUtc": MANIFEST["endUtc"],
            "projectTypes": _project_types(MANIFEST["stages"]),
            "stageCount": len(MANIFEST["stages"]),
            "stagesByStatus": _stages_by_status(MANIFEST["stages"]),
            "inputCount": len(MANIFEST["inputs"]),
            "fileCount": len(MANIFEST["files"]),
        },
        "grants": {"allowScans": False, "allowPropose": True},
        "findingCount": 1,
        "countsByCategory": {"vulnerability": 1},
        "countsBySeverity": {"high": 1},
        "verdict": {
            "total": 1,
            "candidates": 0,
            "focusCount": 0,
            "excludedTotal": 1,
            "excludedByReason": {"no-matching-rule": 1},
            "notAssessedFindings": 0,
            "notAssessedByReason": {},
            "notAssessedStages": [],
            "notAssessedStagesTotal": 0,
            "gate": {
                "ran": False,
                "status": None,
                "exitCode": None,
                "failed": 0,
                "warned": 0,
                "requireFailed": 0,
            },
            "baseline": {"used": False, "new": 0, "existing": 0},
            "sentence": "0 findings need action out of 1 total (1 excluded). Not assessed: 0 findings, 0 stage/analyzer gaps.",
        },
    }


def test_scan_summary_output_validates():
    _valid("depscan-mcp-scan_summary-output", _out(_scan_summary_document()))


def test_scan_summary_output_validates_without_a_manifest():
    document = _scan_summary_document()
    document["manifestSummary"] = None
    document["findingCount"] = 3
    document["countsByCategory"] = {}
    document["countsBySeverity"] = {"unknown": 3}
    _valid("depscan-mcp-scan_summary-output", _out(document, scan=None))


def test_scan_summary_output_counts_agree_with_the_fixture():
    document = _scan_summary_document()
    summary = document["manifestSummary"]
    statuses = [stage["status"] for stage in MANIFEST["stages"]]
    assert summary["stageCount"] == len(statuses) == 8
    assert summary["stagesByStatus"] == {"completed": 6, "skipped": 2}
    assert summary["projectTypes"] == ["bom"]
    assert summary["inputCount"] == 1 and summary["fileCount"] == 7
    # The finding counts say what the fixture findings carry.
    assert document["findingCount"] == 1
    assert document["countsByCategory"] == {"vulnerability": 1}
    assert document["countsBySeverity"] == {"high": 1}


def test_scan_summary_output_rejects():
    _invalid("depscan-mcp-scan_summary-output", {"scanDir": _SCAN_DIR})
    # The manifestSummary carries the summary, not the manifest itself.
    document = _scan_summary_document()
    document["manifestSummary"] = MANIFEST
    _invalid("depscan-mcp-scan_summary-output", _out(document))
    _invalid("depscan-mcp-scan_summary-output", _out(_scan_summary_document()) | {"extra": True})
    # The two fields every result carries are not optional.
    for missing in ("grounding", "next", "scan"):
        document = _out(_scan_summary_document())
        del document[missing]
        _invalid("depscan-mcp-scan_summary-output", document)


# --- the list_findings envelopes -------------------------------------------------


def test_list_findings_output_validates_as_a_page():
    _valid("depscan-mcp-list_findings-output", _out({"findings": [FINDING], "total": 1}))
    _valid(
        "depscan-mcp-list_findings-output",
        _out({"findings": [], "nextCursor": _CURSOR, "total": 5}),
    )


def test_list_findings_output_validates_as_a_spill():
    _valid(
        "depscan-mcp-list_findings-output",
        {"file": f"{_SCAN_DIR}/mcp/list_findings-3f2ac1bf.json", "count": 240} | RESPONSE,
    )


def test_list_findings_output_rejects_a_mixed_or_incomplete_envelope():
    _invalid(
        "depscan-mcp-list_findings-output",
        _out({"findings": [FINDING], "total": 1, "file": f"{_SCAN_DIR}/mcp/x.json", "count": 1}),
    )
    _invalid(
        "depscan-mcp-list_findings-output",
        _out({"findings": [FINDING], "total": 1, "nextCursor": ""}),
    )
    _invalid("depscan-mcp-list_findings-output", {"file": f"{_SCAN_DIR}/mcp/x.json"})
    # The page carries findings, not the raw manifest.
    _invalid("depscan-mcp-list_findings-output", _out({"findings": [MANIFEST], "total": 1}))


# --- the get_finding result ------------------------------------------------------


VEX = {
    "cyclonedx": {"state": "in_triage", "detail": ""},
    "openvex": {"status": "under_investigation", "fromDecision": False},
}


def test_get_finding_output_validates():
    _valid("depscan-mcp-get_finding-output", _out({"finding": FINDING, "vex": VEX}))
    # A finding carries the handles of its components.
    handles = ["cmp-0123456789ab"]
    _valid(
        "depscan-mcp-get_finding-output",
        _out({"finding": FINDING | {"component_handles": handles}, "vex": VEX}),
    )


def test_get_finding_output_rejects_anything_that_is_not_a_finding():
    _invalid("depscan-mcp-get_finding-output", _out({"findings": [FINDING]}))
    # The finding is no longer the whole answer: it travels under finding,
    # with the generated vex statement beside it.
    _invalid("depscan-mcp-get_finding-output", FINDING | RESPONSE)
    _invalid("depscan-mcp-get_finding-output", _out({"finding": FINDING}))
    partial = dict(FINDING)
    del partial["severity"]
    _invalid("depscan-mcp-get_finding-output", _out({"finding": partial, "vex": VEX}))


# --- the explain_finding result --------------------------------------------------
def _why_finding_document() -> Dict[str, Any]:
    """The why document of kind finding that the production code builds for
    the fixture's first finding (see data/why/finding.json)."""
    document = json.loads(
        (Path(__file__).parent / "data" / "why" / "finding.json").read_text(encoding="utf-8")
    )
    assert document["kind"] == "finding" and document["query"] == FINDING["id"]
    return document


def test_explain_finding_output_validates():
    _valid(
        "depscan-mcp-explain_finding-output",
        _out(
            {
                "finding": FINDING,
                "explanation": "Reachable Flows\n\nThe function handle() is reachable.",
                "why": _why_finding_document(),
            }
        ),
    )


def test_explain_finding_output_rejects_an_empty_or_missing_explanation():
    _invalid("depscan-mcp-explain_finding-output", _out({"finding": FINDING}))
    _invalid(
        "depscan-mcp-explain_finding-output",
        _out({"finding": FINDING, "explanation": "", "why": _why_finding_document()}),
    )
    # The why document is part of the answer.
    _invalid(
        "depscan-mcp-explain_finding-output",
        _out({"finding": FINDING, "explanation": "text"}),
    )


# --- the coverage example --------------------------------------------------------


def _coverage_document() -> Dict[str, Any]:
    not_assessed = []
    for stage in MANIFEST["stages"]:
        for reason in stage.get("notAssessed") or []:
            not_assessed.append({"stage": stage["name"], "reason": reason})
        for analyzer in stage.get("analyzers") or []:
            if analyzer["status"] == "not-assessed":
                not_assessed.append(
                    {
                        "stage": stage["name"],
                        "analyzer": analyzer["name"],
                        "reason": analyzer["reason"],
                    }
                )
    return {
        "scanDir": _SCAN_DIR,
        "stages": MANIFEST["stages"],
        "analyzers": [],
        "notAssessedReasons": not_assessed,
        "checksNotRun": [],
    }


def test_coverage_output_validates():
    _valid("depscan-mcp-coverage-output", _out(_coverage_document()))


def test_coverage_output_validates_with_a_check_not_run():
    document = _coverage_document()
    document["checksNotRun"] = [
        {"name": "license", "reason": "license analysis was not requested"}
    ]
    _valid("depscan-mcp-coverage-output", _out(document))


def test_coverage_output_reasons_come_from_the_fixture_stages():
    document = _coverage_document()
    analyzers = [entry["analyzer"] for entry in document["notAssessedReasons"]]
    # The fixture's enrichment stage recorded five analyzers; only atom's
    # adapter read a report, its reachables slice beside the BOM.
    assert analyzers == ["rusi", "golem", "kosi", "dosai"]
    assert all(entry["stage"] == "enrichment" for entry in document["notAssessedReasons"])


def test_coverage_output_rejects():
    _invalid("depscan-mcp-coverage-output", {"scanDir": _SCAN_DIR, "stages": []})
    document = _coverage_document()
    document["checksNotRun"] = [{"reason": "a check entry without a name"}]
    _invalid("depscan-mcp-coverage-output", _out(document))
    document = _coverage_document()
    document["notAssessedReasons"][0]["severity"] = "unknown field"
    _invalid("depscan-mcp-coverage-output", _out(document))


# --- the list_components envelopes -----------------------------------------------


def _component_projection(component: Dict[str, Any]) -> Dict[str, Any]:
    document: Dict[str, Any] = {"name": component["name"], "type": component["type"]}
    for source, target in (("version", "version"), ("purl", "purl"), ("bom-ref", "bomRef")):
        if component.get(source):
            document[target] = component[source]
    return document


def _components_page() -> Dict[str, Any]:
    components = [_component_projection(c) for c in BOM.get("components") or []]
    return {"components": components, "total": len(components)}


def test_list_components_output_validates_as_a_page():
    _valid("depscan-mcp-list_components-output", _out(_components_page()))
    page = _components_page()
    page["nextCursor"] = _CURSOR
    _valid("depscan-mcp-list_components-output", _out(page))
    # A component carries its handle, scope and phase when the BOM records them.
    page = _components_page()
    page["components"][0] |= {"handle": "cmp-0123456789ab", "scope": "required", "phase": "build"}
    _valid("depscan-mcp-list_components-output", _out(page))


def test_list_components_output_validates_as_a_spill():
    _valid(
        "depscan-mcp-list_components-output",
        {"file": f"{_SCAN_DIR}/mcp/list_components-9b1d0c4e.json", "count": 512} | RESPONSE,
    )


def test_list_components_output_carries_the_identity_fields():
    page = _components_page()
    # The fixture BOM holds one library whose purl and bom-ref are the same.
    assert page["components"] == [
        {
            "name": "requests",
            "type": "library",
            "version": "2.32.1",
            "purl": "pkg:pypi/requests@2.32.1",
            "bomRef": "pkg:pypi/requests@2.32.1",
        }
    ]


def test_list_components_output_rejects():
    _invalid(
        "depscan-mcp-list_components-output",
        _out({"components": [{"name": "requests"}], "total": 1}),
    )
    _invalid(
        "depscan-mcp-list_components-output",
        _out({"components": [{"name": "r", "type": "library"}], "total": 1, "file": "x"}),
    )
    _invalid(
        "depscan-mcp-list_components-output",
        _out(
            {
                "components": [_component_projection(BOM["components"][0]) | {"hashes": []}],
                "total": 1,
            }
        ),
    )
    page = _components_page()
    page["components"][0] |= {"scope": "sometimes"}
    _invalid("depscan-mcp-list_components-output", _out(page))


# --- the diff_scans example ------------------------------------------------------


def _diff_scan(handle: str) -> Dict[str, Any]:
    return {
        "source": "/tmp/scan/" + handle,
        "kind": "scan-directory",
        "handle": handle,
        "startUtc": "2026-12-01T10:00:00Z",
        "depscanVersion": "7.0.0",
        "findings": 2,
        "database": {
            "flavor": "app-only",
            "shards": [],
            "builtUtc": "2026-11-01T00:00:00+00:00",
            "ageHours": 10.0,
        },
        "analyzers": None,
        "gate": {"evaluated": False, "reason": "the scan ran no gate"},
        "units": None,
        "components": {"known": True},
    }


def _diff_row(**extra: Any) -> Dict[str, Any]:
    row = {
        "id": FINDING["id"],
        "category": FINDING["category"],
        "rule": FINDING["rule"],
        "title": FINDING["title"],
        "severity": FINDING["severity"],
        "grade": "high",
        "reach": "likely",
        "exposure": None,
        "triage": None,
        "components": list(FINDING.get("components") or []),
        "componentHandles": [],
        "units": [],
    }
    row.update(extra)
    return row


def _diff_listing(rows: list, count: Any = None) -> Dict[str, Any]:
    return {
        "count": len(rows) if count is None else count,
        "returned": len(rows),
        "findings": rows,
    }


def _diff_document() -> Dict[str, Any]:
    return {
        "schemaVersion": "1",
        "scans": {"old": _diff_scan("sc-0123456789ab"), "new": _diff_scan("sc-ba9876543210")},
        "warnings": [
            {
                "kind": "database-build",
                "message": "The scans used different builds of the database.",
                "old": "2026-11-01T00:00:00+00:00",
                "new": "2026-12-01T00:00:00+00:00",
            }
        ],
        "units": None,
        "summary": {
            "oldFindings": 3,
            "newFindings": 3,
            "new": 1,
            "fixed": 1,
            "changed": 1,
            "unchanged": 1,
            "notScanned": 0,
            "triaged": 0,
            "reopened": 0,
        },
        "new": _diff_listing(
            [_diff_row(reason={"code": "component-added", "detail": "lodash was added"})]
        ),
        "fixed": _diff_listing(
            [_diff_row(reason={"code": "component-removed", "detail": "lodash was removed"})]
        ),
        "changed": _diff_listing(
            [_diff_row(changes=[{"field": "severity", "old": "high", "new": "critical"}])]
        ),
        "unchanged": _diff_listing([], count=1),
        "notScanned": _diff_listing([]),
        "notAssessed": [],
    } | RESPONSE


def test_diff_scans_output_validates():
    _valid("depscan-mcp-diff_scans-output", _diff_document())


def test_diff_scans_output_validates_with_a_summary_and_changes_of_every_kind():
    document = _diff_document()
    document["narrative"] = "Compared with the old scan, 1 finding is new."
    document["changed"] = _diff_listing(
        [
            _diff_row(
                triaged="triaged",
                changes=[
                    {"field": "triage", "old": None, "new": "not_affected"},
                    {"field": "components", "old": ["pkg:npm/a@1"], "new": ["pkg:npm/a@2"]},
                ],
            )
        ]
    )
    _valid("depscan-mcp-diff_scans-output", document)


def test_diff_scans_output_validates_the_spill_envelope():
    _valid(
        "depscan-mcp-diff_scans-output",
        {"file": "/tmp/scan/mcp/diff_scans-ab.json", "count": 2} | RESPONSE,
    )


def test_diff_scans_output_rejects():
    document = _diff_document()
    del document["fixed"]
    _invalid("depscan-mcp-diff_scans-output", document)
    for missing in ("grounding", "next"):
        document = _diff_document()
        del document[missing]
        _invalid("depscan-mcp-diff_scans-output", document)
    document = _diff_document()
    document["new"]["findings"][0]["reason"]["code"] = "withdrawn"
    _invalid("depscan-mcp-diff_scans-output", document)
    document = _diff_document()
    document["changed"]["findings"][0]["changes"][0]["field"] = "title"
    _invalid("depscan-mcp-diff_scans-output", document)
    document = _diff_document()
    document["new"]["count"] = "one"
    _invalid("depscan-mcp-diff_scans-output", document)
    # The two shapes are never mixed.
    document = _diff_document()
    document["file"] = "/tmp/x.json"
    _invalid("depscan-mcp-diff_scans-output", document)


# --- the doctor and vdb_status results -------------------------------------------

#: The smallest document the doctor schema accepts, hand-built from its
#: required fields: one report with no tools and no capabilities, whose
#: database was never downloaded.
MINIMAL_DOCTOR_REPORT = {
    "schemaVersion": "1",
    "depscanVersion": "7.0.0",
    "platform": {"os": "linux", "arch": "x86_64", "libc": None},
    "tools": [],
    "data": {
        "vulnerabilityDatabase": {
            "present": False,
            "directory": None,
            "image": None,
            "flavor": None,
            "shards": {"enabled": False, "present": []},
            "createdUtc": None,
            "ageHours": None,
            "stale": None,
            "maxAgeHours": 72,
            "cveDataCount": None,
            "cveIndexCount": None,
            "extendedMetadataPresent": None,
            "cveMetadataRows": None,
        }
    },
    "capabilities": [],
}


#: The grounding of a result that reads no scan.
_NO_SCAN_GROUNDING: Dict[str, Any] = {"scan": None, "counts": {}, "ids": [], "cut": "none"}


def test_doctor_output_validates():
    _valid(
        "depscan-mcp-doctor-output",
        {
            "report": MINIMAL_DOCTOR_REPORT,
            "grounding": _NO_SCAN_GROUNDING,
            "next": RESPONSE["next"],
        },
    )
    _invalid("depscan-mcp-doctor-output", {"report": {"schemaVersion": "1"}} | RESPONSE)
    # The report travels under report.
    _invalid("depscan-mcp-doctor-output", MINIMAL_DOCTOR_REPORT | RESPONSE)


def _vdb_info_document() -> Dict[str, Any]:
    return {
        "vdbHome": "/tmp/vdb",
        "marker": "ghcr.io/appthreat/vdb7-app-only:main",
        "markerKind": "image",
        "flavor": "app-only",
        "mainDb": {
            "builtUtc": "2026-11-01T00:00:00Z",
            "stale": False,
            "maxAgeHours": 72,
            "completeness": "full",
            "dataRows": 300000,
            "indexRows": 280000,
        },
        "metadataRows": 0,
        "extendedFlavor": False,
        "shardStore": {
            "storeDir": "/tmp/vdb/shards",
            "shards": [],
            "coverage": "full",
            "mixedBuilds": False,
            "missingGroupShards": [],
        },
    }


def test_vdb_status_output_validates():
    _valid(
        "depscan-mcp-vdb_status-output",
        {
            "database": _vdb_info_document(),
            "grounding": _NO_SCAN_GROUNDING,
            "next": RESPONSE["next"],
        },
    )
    _invalid("depscan-mcp-vdb_status-output", {"database": {"vdbHome": "/tmp/vdb"}} | RESPONSE)
    _invalid("depscan-mcp-vdb_status-output", _vdb_info_document() | RESPONSE)


# --- the run_scan results --------------------------------------------------------


def _dry_run_document() -> Dict[str, Any]:
    return {
        "argv": ["depscan", "scan", "--profile", "quick", "/tmp/project/src"],
        "options": {
            "options": {
                "profile": {"value": "quick", "source": "command line"},
                "reachability_analyzer": {"value": "FrameworkReachability", "source": "default"},
                "reports_dir": {"value": None, "source": "default"},
            }
        },
    } | {"grounding": _NO_SCAN_GROUNDING, "next": RESPONSE["next"]}


def _scan_entry() -> Dict[str, Any]:
    return {
        "target": "pkg:pypi/requests@2.31.0",
        "kind": "purl",
        "scanDir": _SCAN_DIR,
        "manifest": MANIFEST,
        "findings": [FINDING],
    }


def test_run_scan_output_validates_as_a_dry_run():
    _valid("depscan-mcp-run_scan-output", _dry_run_document())


def test_run_scan_output_validates_as_a_scanned_entry():
    _valid("depscan-mcp-run_scan-output", _out({"entry": _scan_entry()}))


def test_run_scan_output_validates_as_a_refused_entry():
    _valid(
        "depscan-mcp-run_scan-output",
        _out(
            {
                "entry": {
                    "target": "/tmp/project/missing",
                    "kind": None,
                    "error": "The source target does not exist.",
                }
            },
            scan=None,
        ),
    )


def test_run_scan_output_rejects_a_bare_dry_run_or_a_neither_shape():
    _invalid("depscan-mcp-run_scan-output", {"argv": ["depscan", "scan", "/tmp/project/src"]})
    _invalid("depscan-mcp-run_scan-output", {"options": {"options": {}}})
    _invalid("depscan-mcp-run_scan-output", _out({"entry": {"target": "t", "kind": "bogus-kind"}}))


# --- the input schemas -----------------------------------------------------------


def test_scan_summary_input_validates():
    _valid("depscan-mcp-scan_summary-input", {"scan_dir": _SCAN_DIR})
    # scan_dir may be left out: the scan use_scan chose is read.
    _valid("depscan-mcp-scan_summary-input", {})
    _invalid(
        "depscan-mcp-scan_summary-input", {"scan_dir": _SCAN_DIR, "category": "vulnerability"}
    )


def test_list_findings_input_validates_with_every_filter():
    _valid(
        "depscan-mcp-list_findings-input",
        {
            "scan_dir": _SCAN_DIR,
            "category": "vulnerability",
            "severity": "high",
            "purl": "pkg:pypi/requests@2.32.1",
            "cwe": [400],
            "rule": "CVE-2024-1111",
            "reachable": True,
            "cursor": _CURSOR,
            "limit": 200,
        },
    )
    _valid("depscan-mcp-list_findings-input", {"scan_dir": _SCAN_DIR})


def test_list_findings_input_rejects_a_filter_outside_the_finding_schema():
    _invalid(
        "depscan-mcp-list_findings-input",
        {"scan_dir": _SCAN_DIR, "license": "MIT"},
    )
    _invalid(
        "depscan-mcp-list_findings-input",
        {"scan_dir": _SCAN_DIR, "category": "everything"},
    )


def test_list_findings_input_rejects_a_limit_over_200():
    _invalid("depscan-mcp-list_findings-input", {"scan_dir": _SCAN_DIR, "limit": 201})
    _invalid("depscan-mcp-list_findings-input", {"scan_dir": _SCAN_DIR, "limit": 0})
    _invalid("depscan-mcp-list_findings-input", {"scan_dir": _SCAN_DIR, "cursor": 5})


def test_get_finding_input_validates():
    _valid("depscan-mcp-get_finding-input", {"scan_dir": _SCAN_DIR, "finding_id": FINDING["id"]})
    _invalid("depscan-mcp-get_finding-input", {"scan_dir": _SCAN_DIR})
    _invalid(
        "depscan-mcp-get_finding-input",
        {"scan_dir": _SCAN_DIR, "finding_id": "CVE-2024-1111"},
    )


def test_explain_finding_input_validates():
    arguments = {"scan_dir": _SCAN_DIR, "finding_id": FINDING["id"]}
    _valid("depscan-mcp-explain_finding-input", arguments)
    _valid("depscan-mcp-explain_finding-input", arguments | {"mode": "Endpoints"})
    _valid("depscan-mcp-explain_finding-input", arguments | {"mode": "LLMPrompts"})
    _invalid("depscan-mcp-explain_finding-input", arguments | {"mode": "FlowGraph"})
    _invalid("depscan-mcp-explain_finding-input", {"scan_dir": _SCAN_DIR})


def test_coverage_input_validates():
    _valid("depscan-mcp-coverage-input", {"scan_dir": _SCAN_DIR})
    _valid("depscan-mcp-coverage-input", {})


def test_list_components_input_validates():
    _valid("depscan-mcp-list_components-input", {"scan_dir": _SCAN_DIR, "limit": 50})
    _invalid("depscan-mcp-list_components-input", {"scan_dir": _SCAN_DIR, "limit": 201})
    _invalid("depscan-mcp-list_components-input", {"scan_dir": _SCAN_DIR, "purl": "pkg:pypi/x"})


def test_diff_scans_input_validates():
    _valid(
        "depscan-mcp-diff_scans-input",
        {"old_scan_dir": _SCAN_DIR, "new_scan_dir": "/tmp/scan/new"},
    )
    _valid(
        "depscan-mcp-diff_scans-input",
        {
            "old_scan_dir": _SCAN_DIR,
            "new_scan_dir": "/tmp/scan/new",
            "limit": 50,
            "include_unchanged": True,
            "narrate": False,
        },
    )
    for bad in ({"limit": 0}, {"limit": 51}, {"include_unchanged": "yes"}):
        _invalid(
            "depscan-mcp-diff_scans-input",
            {"old_scan_dir": _SCAN_DIR, "new_scan_dir": "/tmp/scan/new", **bad},
        )
    _invalid("depscan-mcp-diff_scans-input", {"old_scan_dir": _SCAN_DIR})
    _invalid(
        "depscan-mcp-diff_scans-input",
        {"old_scan_dir": _SCAN_DIR, "new_scan_dir": "/tmp/scan/new", "profile": "quick"},
    )


@pytest.mark.parametrize("name", ["depscan-mcp-doctor-input", "depscan-mcp-vdb_status-input"])
def test_the_no_argument_inputs_accept_only_the_empty_object(name):
    _valid(name, {})
    _invalid(name, {"scan_dir": _SCAN_DIR})


def test_run_scan_input_validates():
    _valid("depscan-mcp-run_scan-input", {"target": "/tmp/project/src"})
    _valid(
        "depscan-mcp-run_scan-input",
        {
            "target": "pkg:pypi/requests@2.31.0",
            "execute": True,
            "reports_dir": "/tmp/scan/out",
            "profile": "research",
            "checks": ["reachability", "license"],
            "reachability_analyzer": "SemanticReachability",
            "explain": True,
        },
    )


def test_run_scan_input_rejects_unknown_or_wrong_typed_arguments():
    _invalid("depscan-mcp-run_scan-input", {})
    _invalid("depscan-mcp-run_scan-input", {"target": "/tmp/project/src", "execute": "yes"})
    _invalid(
        "depscan-mcp-run_scan-input",
        {"target": "/tmp/project/src", "checks": ["vulnerabilities", "vulnerabilities"]},
    )
    _invalid(
        "depscan-mcp-run_scan-input",
        {"target": "/tmp/project/src", "checks": ["policy"]},
    )
    _invalid(
        "depscan-mcp-run_scan-input",
        {"target": "/tmp/project/src", "reachability_analyzer": "atom"},
    )
    _invalid(
        "depscan-mcp-run_scan-input",
        {"target": "/tmp/project/src", "profile": "thorough"},
    )
    _invalid(
        "depscan-mcp-run_scan-input",
        {"target": "/tmp/project/src", "profile": "deep"},
    )


# --- the evidence tools --------------------------------------------------------------


def _evidence_record_entry(source: Any = "slices/js/web/usages.slices.json") -> Dict[str, Any]:
    return {
        "id": "ev-1",
        "producer": "atom",
        "producerVersion": "4.0",
        "kind": "usage",
        "polarity": "positive",
        "confidence": None,
        "purls": ["pkg:npm/semver@7.6.0"],
        "locations": [{"file": "lib/version.js", "line": 12, "method": "check"}],
        "frames": [{"file": "lib/version.js", "line": 12, "method": "check", "symbol": "s"}],
        "symbols": ["s"],
        "source": source,
        "artifactUnit": None,
        "artifactProjectType": "js",
        "artifactToken": "web",
        "artifactSliceKind": "usages",
        "caveats": [],
    }


def test_the_evidence_inputs_take_snake_case_arguments():
    _valid(
        "depscan-mcp-get_evidence-input",
        {"scan_dir": "/s", "purl": "pkg:npm/semver", "project_type": "js", "token": "web"},
    )
    _invalid(
        "depscan-mcp-get_evidence-input",
        {"scan_dir": "/s", "purl": "pkg:npm/semver", "projectType": "js"},
    )
    _valid(
        "depscan-mcp-get_slices-input",
        {"scan_dir": "/s", "slice_kind": "usages", "project_type": "js"},
    )
    _invalid(
        "depscan-mcp-get_slices-input",
        {"scan_dir": "/s", "sliceKind": "usages", "projectType": "js"},
    )


def test_get_slices_input_rejects_an_unknown_slices_kind():
    for kind in ("callsites", "data-flow", "deps", "reachables", "semantics", "usages"):
        _valid(
            "depscan-mcp-get_slices-input",
            {"scan_dir": "/s", "slice_kind": kind, "project_type": "js"},
        )
    _invalid(
        "depscan-mcp-get_slices-input",
        {"scan_dir": "/s", "slice_kind": "usage", "project_type": "js"},
    )


def test_get_evidence_input_rejects_a_line_without_a_file():
    _valid("depscan-mcp-get_evidence-input", {"scan_dir": "/s", "file": "a.js", "line": 3})
    _invalid("depscan-mcp-get_evidence-input", {"scan_dir": "/s", "purl": "pkg:npm/x", "line": 3})


def test_list_projects_input_takes_no_filters():
    _valid("depscan-mcp-list_projects-input", {"scan_dir": "/s", "limit": 5})
    _invalid("depscan-mcp-list_projects-input", {"scan_dir": "/s", "project_type": "js"})


def test_the_evidence_outputs_carry_the_scan_directory_and_a_nullable_source():
    for source in ("slices/js/web/usages.slices.json", None):
        _valid(
            "depscan-mcp-get_evidence-output",
            _out({"scanDir": "/s", "records": [_evidence_record_entry(source)], "total": 1}),
        )
        _valid(
            "depscan-mcp-get_slices-output",
            _out(
                {
                    "scanDir": "/s",
                    "records": [_evidence_record_entry(source)],
                    "total": 1,
                    "sliceKind": "usages",
                    "slicesFile": "slices/js/web/usages.slices.json",
                }
            ),
        )
    _invalid("depscan-mcp-get_evidence-output", {"records": [], "total": 0})
    _invalid("depscan-mcp-get_slices-output", {"records": [], "total": 0, "sliceKind": "usages"})
