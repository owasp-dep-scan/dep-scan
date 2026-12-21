"""Tests for the dep-scan finding schema and its validation helpers."""

import json
from dataclasses import fields
from pathlib import Path
from typing import Any, Dict

import pytest
from jsonschema import Draft202012Validator

from analysis_lib.findings.categories import category_enum

from analysis_lib.findings.model import (
    Asset,
    Coverage,
    CoverageReason,
    Exploitability,
    ExploitabilityAxes,
    Finding,
    FindingProperty,
    Fix,
    Isolation,
    Location,
    Producer,
    Reference,
    Triage,
)
from analysis_lib.findings.schemas import (
    load_schema,
    schema_names,
    validate,
)

EXAMPLES_DIR = Path(__file__).parent / "data" / "findings"


def _examples():
    return sorted(EXAMPLES_DIR.glob("*.json"))


def _example(name: str) -> Dict[str, Any]:
    return json.loads((EXAMPLES_DIR / name).read_text(encoding="utf-8"))


def _base_finding() -> Dict[str, Any]:
    """A minimal valid finding that each invalid-document test mutates."""
    return {
        "id": "dsf1:" + "0" * 64,
        "category": "vulnerability",
        "rule": "CVE-2021-23337",
        "title": "Command injection in the lodash template function",
        "severity": "high",
        "coverage": {"state": "assessed"},
        "producer": {"name": "dep-scan", "version": "7.0.0.dev0"},
    }


def test_schema_names():
    assert schema_names() == [
        "depscan-finding",
        "depscan-doctor",
        "depscan-manifest",
        "depscan-evidence",
        "depscan-exploitability-rules",
        "depscan-focus-rules",
        "depscan-focus",
        "depscan-decisions",
        "depscan-expectations",
        "depscan-why",
        "depscan-query",
        "depscan-diff",
        "depscan-crypto",
        "depscan-crypto-plan",
        "depscan-crypto-rollup",
        "depscan-config",
        "depscan-scan-output",
        "depscan-report-output",
        "depscan-triage-output",
        "depscan-vdb-download-output",
        "depscan-vdb-info-output",
        "depscan-vdb-path-output",
        "depscan-doctor-output",
        "depscan-schema-output",
        "depscan-config-show-output",
        "depscan-config-init-output",
        "depscan-config-validate-output",
        "depscan-serve-output",
        "depscan-validate-output",
        "depscan-version-output",
        "depscan-help-output",
        "depscan-mcp-response",
        "depscan-mcp-use_scan-input",
        "depscan-mcp-use_scan-output",
        "depscan-mcp-scan_summary-input",
        "depscan-mcp-scan_summary-output",
        "depscan-mcp-get_focus-input",
        "depscan-mcp-get_focus-output",
        "depscan-mcp-list_findings-input",
        "depscan-mcp-list_findings-output",
        "depscan-mcp-get_finding-input",
        "depscan-mcp-get_finding-output",
        "depscan-mcp-resolve-input",
        "depscan-mcp-resolve-output",
        "depscan-mcp-why-input",
        "depscan-mcp-why-output",
        "depscan-mcp-explain_finding-input",
        "depscan-mcp-explain_finding-output",
        "depscan-mcp-coverage-input",
        "depscan-mcp-coverage-output",
        "depscan-mcp-list_components-input",
        "depscan-mcp-list_components-output",
        "depscan-mcp-list_services-input",
        "depscan-mcp-list_services-output",
        "depscan-mcp-list_ai_components-input",
        "depscan-mcp-list_ai_components-output",
        "depscan-mcp-list_memory_safety-input",
        "depscan-mcp-list_memory_safety-output",
        "depscan-mcp-list_crypto-input",
        "depscan-mcp-list_crypto-output",
        "depscan-mcp-crypto_plan-input",
        "depscan-mcp-crypto_plan-output",
        "depscan-mcp-list_projects-input",
        "depscan-mcp-list_projects-output",
        "depscan-mcp-get_evidence-input",
        "depscan-mcp-get_evidence-output",
        "depscan-mcp-get_slices-input",
        "depscan-mcp-get_slices-output",
        "depscan-mcp-diff_scans-input",
        "depscan-mcp-diff_scans-output",
        "depscan-mcp-doctor-input",
        "depscan-mcp-doctor-output",
        "depscan-mcp-vdb_status-input",
        "depscan-mcp-vdb_status-output",
        "depscan-mcp-run_scan-input",
        "depscan-mcp-run_scan-output",
        "depscan-mcp-get_decisions-input",
        "depscan-mcp-get_decisions-output",
        "depscan-mcp-propose_triage-input",
        "depscan-mcp-propose_triage-output",
        "depscan-error",
    ]


def test_load_schema_metadata():
    schema = load_schema("finding")
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"] == "urn:owasp:depscan:schema:finding:3"
    assert schema["additionalProperties"] is False


def test_load_schema_unknown_name():
    with pytest.raises(ValueError) as excinfo:
        load_schema("measurements")
    assert "measurements" in str(excinfo.value)
    assert "finding" in str(excinfo.value)


def test_schema_is_valid_2020_12():
    Draft202012Validator.check_schema(load_schema("finding"))


def test_every_property_has_a_description():
    schema = load_schema("finding")
    for name, prop in schema["properties"].items():
        assert prop.get("description"), f"property {name} has no description"
    for def_name, definition in schema["$defs"].items():
        for name, prop in definition.get("properties", {}).items():
            assert prop.get("description"), f"$defs/{def_name} property {name} has no description"


def test_schema_and_model_agree():
    """A property must exist in the schema and the dataclass or in neither."""
    schema = load_schema("finding")
    assert set(schema["properties"]) == {field.name for field in fields(Finding)}
    # Every $defs object maps to one dataclass, and every dataclass to a $def.
    mapping = {
        "location": Location,
        "coverage": Coverage,
        "coverage-reason": CoverageReason,
        "exploitability": Exploitability,
        "exploitability-axes": ExploitabilityAxes,
        "asset": Asset,
        "isolation": Isolation,
        "triage": Triage,
        "fix": Fix,
        "producer": Producer,
        "reference": Reference,
        "finding-property": FindingProperty,
    }
    # exploitability-sources is a plain dict field on Exploitability, not
    # its own dataclass; its per-axis keys still have to match the axes.
    object_defs = {
        name for name, definition in schema["$defs"].items() if "properties" in definition
    }
    assert object_defs - {"exploitability-sources"} == set(mapping)
    sources_def = schema["$defs"]["exploitability-sources"]
    assert set(sources_def["properties"]) == set(
        schema["$defs"]["exploitability-axes"]["properties"]
    )
    for def_name, model_class in mapping.items():
        definition = schema["$defs"][def_name]
        assert definition["additionalProperties"] is False, def_name
        assert set(definition["properties"]) == {field.name for field in fields(model_class)}


@pytest.mark.parametrize("path", _examples(), ids=lambda p: p.name)
def test_example_validates(path):
    validate("finding", json.loads(path.read_text(encoding="utf-8")))


@pytest.mark.parametrize(
    "name",
    [p.name for p in _examples()],
)
def test_examples_cover_every_category(name):
    example = _example(name)
    assert example["category"] in load_schema("finding")["$defs"]["category"]["enum"]


def test_examples_have_one_per_category():
    categories = sorted(_example(p.name)["category"] for p in _examples())
    assert categories == [
        "binary-hardening",
        "code",
        "crypto",
        "health",
        "isolation",
        "license",
        "malware",
        "memory-safety",
        "mobile",
        "supply-chain",
        "vulnerability",
    ]


def _rejects(document: Dict[str, Any], *fragments: str) -> None:
    with pytest.raises(ValueError) as excinfo:
        validate("finding", document)
    for fragment in fragments:
        assert fragment in str(excinfo.value), (
            f"expected {fragment!r} in the error for {fragments}, got: {excinfo.value}"
        )


def test_not_assessed_without_reasons_rejected():
    document = _base_finding()
    document["coverage"] = {"state": "not_assessed"}
    _rejects(document, "coverage", "reasons", "required")


def test_not_assessed_with_empty_reasons_rejected():
    document = _base_finding()
    document["coverage"] = {"state": "not_assessed", "reasons": []}
    _rejects(document, "coverage", "reasons", "non-empty")


def test_unknown_category_rejected():
    document = _base_finding()
    document["category"] = "typo"
    _rejects(document, "category", "not one of")


def test_the_isolation_object_belongs_to_the_isolation_category():
    """An isolation finding names its boundary and kind, and no other
    category carries the object."""
    document = _base_finding()
    document["category"] = "isolation"
    _rejects(document, "isolation", "required")
    document["isolation"] = {"boundary": "container-host"}
    _rejects(document, "kind", "required")
    other = _base_finding()
    other["isolation"] = {"boundary": "container-host", "kind": "configuration"}
    _rejects(other, "category", "isolation")


def test_isolation_category_accepted():
    """The isolation category and its boundary object validate, and a
    boundary value outside the enum is refused."""
    document = _base_finding()
    document["category"] = "isolation"
    document["isolation"] = {"boundary": "container-host", "kind": "configuration"}
    validate("finding", document)
    document["isolation"] = {"boundary": "tent-host", "kind": "configuration"}
    _rejects(document, "isolation", "boundary", "not one of")


#: The category names, read from the schema the guard protects.
_CATEGORY_SET = set(category_enum())

#: How many category names one literal list may carry before it reads as a
#: copy of the enum. A list of three is a scope (the categories one
#: analyzer reports); four or more, making up at least three quarters of the
#: list, is a partial copy that will drift. The check names share six words
#: with the categories but are their own list, and stay under the share.
_COPY_THRESHOLD = 4


def _is_copy(values) -> bool:
    values = [value for value in values if isinstance(value, str)]
    hits = len(set(values) & _CATEGORY_SET)
    return hits >= _COPY_THRESHOLD and hits * 4 >= len(set(values)) * 3


#: How many backticked category names one documentation paragraph may carry.
#: The check and capability names share some words with the categories
#: (``license``, ``supply-chain``, ``crypto``), so a paragraph listing the
#: checks names six; a paragraph that names eight is a copy of the enum.
_DOC_COPY_THRESHOLD = 8

_REPO = Path(__file__).parents[3]


def _category_lists(node: Any, path=()):
    """Every list of strings a schema carries in one place: an ``enum``, or
    the ``const`` values of a ``oneOf`` or ``anyOf``, with its path."""
    if isinstance(node, dict):
        enum = node.get("enum")
        if isinstance(enum, list):
            yield path + ("enum",), [value for value in enum if isinstance(value, str)]
        for key in ("oneOf", "anyOf"):
            options = node.get(key)
            if isinstance(options, list):
                consts = [
                    option.get("const")
                    for option in options
                    if isinstance(option, dict) and isinstance(option.get("const"), str)
                ]
                yield path + (key,), consts
        for key, value in node.items():
            yield from _category_lists(value, path + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _category_lists(value, path + (index,))


def _schema_copies(filename: str, schema: Any):
    for path, values in _category_lists(schema):
        if filename == "depscan-finding.schema.json" and path == ("$defs", "category", "enum"):
            continue
        if _is_copy(values):
            yield f"{filename} at {'/'.join(map(str, path))}: {values}"


def test_no_schema_carries_a_literal_category_list():
    """The category enum is published once, as the finding schema's
    ``$defs/category``; every other schema refers to it. A schema that grows
    its own copy, whole or partial, as an enum or as a list of consts,
    fails here."""
    from analysis_lib.findings.schemas import published_files, schema_text

    copies = []
    for filename in published_files():
        copies += _schema_copies(filename, json.loads(schema_text(filename)))
    for filename in ("depscan-corpus.schema.json", "depscan-labels.schema.json"):
        path = _REPO / "contrib" / "corpus" / filename
        copies += _schema_copies(filename, json.loads(path.read_text(encoding="utf-8")))
    assert not copies, copies


def test_the_guard_sees_partial_and_const_copies():
    """The guard's own positive controls: a partial enum and a oneOf of
    consts are both copies."""
    partial = {"properties": {"c": {"enum": ["vulnerability", "malware", "code", "crypto"]}}}
    consts = {"oneOf": [{"const": name} for name in ("code", "crypto", "health", "mobile")]}
    scope = {"enum": ["code", "crypto", "mobile"]}
    checks = {
        "enum": [
            "all",
            "vulnerabilities",
            "reachability",
            "license",
            "supply-chain",
            "binary",
            "memory-safety",
            "mobile",
            "code",
            "crypto",
        ]
    }
    assert not list(_schema_copies("x.json", checks))
    assert list(_schema_copies("x.json", partial))
    assert list(_schema_copies("x.json", consts))
    assert not list(_schema_copies("x.json", scope))
    assert _python_copies("t.py", "X = ('code', 'crypto', 'health', 'mobile')\n")
    assert _python_copies("t.py", "X = {'code': 1, 'crypto': 2, 'health': 3, 'mobile': 4}\n")
    assert not _python_copies("t.py", "X = ('code', 'crypto', 'mobile')\n")
    assert _flow_list_copies("t.ts", 'const c = ["code", "crypto", "health", "mobile"];')
    assert _flow_list_copies("r.yaml", "category: [code, crypto, health, mobile]")
    paragraph = ", ".join(f"`{name}`" for name in sorted(_CATEGORY_SET)[:8])
    assert _doc_copies("d.mdx", f"Intro.\n\nOne of {paragraph}.\n")


def _python_copies(name: str, text: str):
    import ast

    out = []
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            items = node.elts
        elif isinstance(node, ast.Dict):
            items = [key for key in node.keys if key is not None]
        else:
            continue
        names = [
            item.value
            for item in items
            if isinstance(item, ast.Constant) and isinstance(item.value, str)
        ]
        if _is_copy(names):
            out.append(f"{name}:{node.lineno}")
    return out


def _flow_list_copies(name: str, text: str):
    import re

    out = []
    for match in re.finditer(r"\[[^\[\]]*\]", text):
        names = re.findall(r"[A-Za-z][A-Za-z-]*", match.group(0))
        if _is_copy(names):
            out.append(f"{name}:{text[: match.start()].count(chr(10)) + 1}")
    return out


def _doc_copies(name: str, text: str):
    import re

    out = []
    line = 1
    for paragraph in re.split(r"(\n\s*\n)", text):
        names = set(re.findall(r"`([a-z-]+)`", paragraph))
        if len(names & _CATEGORY_SET) >= _DOC_COPY_THRESHOLD:
            out.append(f"{name}:{line}")
        line += paragraph.count("\n")
    return out


def _source_files():
    """The repository's own sources, documentation and agent plugin, when
    the tests run from a checkout; tests and test data are left out, since
    a test that lists categories is checking them."""
    skip_parts = {"tests", "test", "node_modules", "build", "fixtures"}
    skip_prefixes = ("contrib/corpus/results/",)
    roots = [
        _REPO / "depscan",
        _REPO / "contrib",
        _REPO / "agent-plugin",
        _REPO / "documentation" / "docs",
        _REPO / "documentation" / "src",
    ]
    roots += sorted((_REPO / "packages").glob("*/src"))
    for root in roots:
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            relative = path.relative_to(_REPO)
            if (
                path.is_file()
                and not skip_parts & set(relative.parts)
                and not relative.as_posix().startswith(skip_prefixes)
            ):
                yield path
    for name in ("README.md",):
        if (_REPO / name).is_file():
            yield _REPO / name


def test_no_source_or_page_carries_a_literal_category_list():
    """No Python tuple, list, set or dict, no TypeScript, JavaScript or YAML
    list, and no documentation paragraph copies the category enum; code
    reads :func:`analysis_lib.findings.categories.category_enum` and pages
    link to the finding categories page."""
    copies = []
    for path in _source_files():
        name = str(path.relative_to(_REPO))
        suffix = path.suffix
        if suffix not in (".py", ".ts", ".tsx", ".js", ".mjs", ".yaml", ".yml", ".md", ".mdx"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if suffix == ".py":
            copies += _python_copies(name, text)
        elif suffix in (".md", ".mdx"):
            copies += _doc_copies(name, text)
        else:
            copies += _flow_list_copies(name, text)
    assert not copies, copies


def test_the_category_table_names_the_enum():
    """The registry's display table carries one entry per category, no more
    and no fewer, and every category has its section on the finding
    categories page."""
    from analysis_lib.analyzers import CATEGORY_DOCS

    names = [entry.name for entry in CATEGORY_DOCS]
    assert len(names) == len(set(names))
    assert set(names) == set(category_enum())
    page = _REPO / "documentation" / "docs" / "results" / "finding-categories.mdx"
    if page.is_file():
        headings = {
            line[3:].strip().lower()
            for line in page.read_text(encoding="utf-8").splitlines()
            if line.startswith("## ")
        }
        assert set(category_enum()) <= headings


def test_extra_property_rejected():
    document = _base_finding()
    document["notes"] = "an unknown field"
    _rejects(document, "notes", "Additional properties")


def test_extra_nested_property_rejected():
    document = _base_finding()
    document["coverage"] = {"state": "assessed", "note": "nested extension"}
    _rejects(document, "note", "Additional properties")


def test_negative_line_number_rejected():
    document = _base_finding()
    document["locations"] = [{"file": "src/app/main.c", "line": -3}]
    _rejects(document, "line", "minimum")


def test_missing_severity_rejected():
    document = _base_finding()
    del document["severity"]
    _rejects(document, "severity", "required")


def test_bad_id_rejected():
    document = _base_finding()
    document["id"] = "not-a-fingerprint"
    _rejects(document, "id", "does not match")


def test_producer_without_version_rejected():
    document = _base_finding()
    document["producer"] = {"name": "dep-scan"}
    _rejects(document, "version", "required")


def test_unknown_triage_state_rejected():
    document = _base_finding()
    document["triage"] = {"state": "wont_fix"}
    _rejects(document, "triage", "not one of")


def test_unknown_axis_value_rejected():
    document = _base_finding()
    document["exploitability"] = {
        "axes": {
            "presence": "maybe",
            "reach": "unknown",
            "exposure": "unknown",
            "barrier": "unlikely",
        }
    }
    _rejects(document, "presence", "not one of")


def test_pressure_axis_rejected():
    """The schema is at version 2: a finding that still carries Pressure,
    which version 1 shipped, must be rejected rather than read."""
    document = _base_finding()
    document["exploitability"] = {
        "axes": {
            "presence": "likely",
            "reach": "unknown",
            "exposure": "not_assessed",
            "barrier": "not_assessed",
            "pressure": "not_assessed",
        }
    }
    _rejects(document, "pressure", "Additional properties")


def test_error_lists_every_violation():
    document = _base_finding()
    document["category"] = "typo"
    del document["title"]
    with pytest.raises(ValueError) as excinfo:
        validate("finding", document)
    message = str(excinfo.value)
    assert "category" in message and "title" in message
    assert message.count("\n") >= 2


def _base_focus() -> Dict[str, Any]:
    """A minimal valid depscan-focus document that each mutation test changes."""
    digest = "0" * 64
    fid = "dsf1:" + "1" * 64
    cluster = {
        "id": "cl-0123456789ab",
        "package": "pkg:npm/lodash",
        "ecosystem": "npm",
        "componentHandle": "cmp-0123456789",
        "componentHandles": ["cmp-0123456789"],
        "versionsInUse": [],
        "targetVersion": "4.17.21",
        "targets": [{"fromVersions": ["4.17.15"], "targetVersion": "4.17.21", "resolvesCount": 1}],
        "crossesMajor": "no",
        "dependencyType": "direct",
        "directParents": [],
        "directParentsTotal": 0,
        "resolves": [fid],
        "resolvedRules": ["CVE-2021-23337"],
        "resolvesCount": 1,
        "unresolved": [],
        "unresolvedCount": 0,
        "highestGrade": "high",
        "inFocus": True,
        "bestFocusPosition": 1,
        "upgradeCommand": "npm install lodash@4.17.21",
        "recommendation": "Upgrade lodash to 4.17.21.",
        "targetCheck": "verified",
    }
    return {
        "schemaVersion": "1",
        "rules": {"source": "bundled", "path": "focus_rules.yaml", "sha256": digest, "limit": 10},
        "cache": {
            "findingsSha256": None,
            "decisionsSha256": None,
            "expectationsSha256": None,
            "focusRulesSha256": digest,
            "baselineSha256": None,
            "limit": 10,
        },
        "verdict": {
            "total": 2,
            "candidates": 1,
            "focusCount": 1,
            "excludedTotal": 1,
            "excludedByReason": {"below-cap": 1},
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
            "sentence": "1 finding needs action out of 2 total (1 excluded).",
        },
        "items": [
            {
                "position": 1,
                "id": fid,
                "rule": "CVE-2021-23337",
                "category": "vulnerability",
                "title": "Command injection in lodash",
                "severity": "high",
                "components": ["pkg:npm/lodash@4.17.15"],
                "componentHandles": ["cmp-0123456789"],
                "units": [],
                "projects": [],
                "reasons": {
                    "focusRule": "kev-listed",
                    "focusRulePosition": 1,
                    "grade": "high",
                    "gradeRule": None,
                    "reach": None,
                    "witnessIds": [],
                    "exposure": None,
                    "barrier": None,
                    "intelligence": [],
                    "movedByIntelligence": None,
                    "fix": {
                        "fixedVersions": ["4.17.21"],
                        "targetVersion": "4.17.21",
                        "recommendation": None,
                    },
                },
                "clusterId": cluster["id"],
                "next": [{"kind": "why", "label": "Explain", "command": f"depscan why {fid}"}],
            }
        ],
        "excluded": [],
        "clusters": [cluster],
        "clustersTotal": 1,
        "clustersOmitted": 0,
    }


def test_focus_base_document_validates():
    validate("depscan-focus", _base_focus())


def _mutate_excluded_reason(doc):
    doc["verdict"]["excludedByReason"] = {"made-up-reason": 1}


def _mutate_not_assessed_reason(doc):
    doc["verdict"]["notAssessedByReason"] = {"Not A Token <b>": 1}


def _mutate_too_many_clusters(doc):
    doc["clusters"] = [dict(doc["clusters"][0]) for _ in range(13)]


def _mutate_too_many_stages(doc):
    doc["verdict"]["notAssessedStages"] = [{"stage": "s", "reason": "r"} for _ in range(11)]


def _mutate_next_kind(doc):
    doc["items"][0]["next"][0]["kind"] = "run-anything"


def _mutate_severity(doc):
    doc["items"][0]["severity"] = "urgent"


def _mutate_category(doc):
    doc["items"][0]["category"] = "typo"


@pytest.mark.parametrize(
    "mutate",
    [
        _mutate_excluded_reason,
        _mutate_not_assessed_reason,
        _mutate_too_many_clusters,
        _mutate_too_many_stages,
        _mutate_next_kind,
        _mutate_severity,
        _mutate_category,
    ],
    ids=lambda fn: fn.__name__[len("_mutate_") :],
)
def test_focus_schema_rejects_mutated_documents(mutate):
    document = _base_focus()
    mutate(document)
    with pytest.raises(ValueError):
        validate("depscan-focus", document)


def test_focus_schema_caps_match_the_builder():
    """The schema's caps are the builder's caps, so a change to one needs the other."""
    focus_mod = pytest.importorskip("depscan.lib.focus")
    from analysis_lib.findings.focus_rules import EXCLUSION_REASONS, MAX_FOCUS_LIMIT

    schema = load_schema("depscan-focus")
    verdict = schema["$defs"]["verdict"]["properties"]
    # The builder keeps the cluster of every focus item beyond MAX_CLUSTERS.
    assert schema["properties"]["clusters"]["maxItems"] == max(
        focus_mod.MAX_CLUSTERS, MAX_FOCUS_LIMIT
    )
    assert schema["properties"]["items"]["maxItems"] == MAX_FOCUS_LIMIT
    assert verdict["notAssessedStages"]["maxItems"] == focus_mod.MAX_NOT_ASSESSED_STAGES
    assert verdict["excludedByReason"]["propertyNames"]["enum"] == list(EXCLUSION_REASONS)
