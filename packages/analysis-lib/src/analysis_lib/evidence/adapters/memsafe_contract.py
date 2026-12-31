"""The cdxgen plugins' shared memory-safety finding contract -> evidence records.

The plugins rusi (Rust), golem (Go) and kosi (Kotlin and JVM) report their
memory-safety findings in one contract owned by ``scripts/memsafe/`` of the
cdxgen-plugins-bin repository: a camelCase object with the rule id, an
integer CWE, the kind, severity, confidence, message, the file, line and
column, the function, an optional ``purl``, a ``flow`` of steps that each
name a file, line, column, role and note, and a 16-hex-digit ``fingerprint``
that leaves the line numbers out. The contract's schema is published there
(``finding.schema.json``, id ``memsafe-finding-v1``); the copy under
``analysis_lib/evidence/schemas/plugins/`` is that file, taken unchanged
from cdxgen-plugins-bin ``main``.

The plugins reach dep-scan as report documents, and the findings sit at one
of three places: the bare JSON array ``rusi memory-safety --format json``
writes, a rusi report whose ``memory_safety_findings`` the memory-safety
pass attached, and the ``memorySafetyFindings`` key of a golem or kosi
report. :func:`extract` accepts all three, and a document that is none of
them is not assessed with the reason. A finding whose rule id does not name
the plugin that produced the document is dropped and counted, so a report
cannot lend another tool's rules its own producer name.

The producer's values are kept as given, and the fingerprint is the record's
discriminator: it is the contract's own line-free identity, so the records
of one run keep it and a reader can pair dep-scan's finding with the
plugins' SARIF (whose ``memorySafetyFinding/v1`` partial fingerprint is the
same value) without adopting the recipe as dep-scan's.

The files the contract names are relative to the directory the plugin
analysed, which the caller hands in as ``source_root``. A purl the finding
names is the subject; without one, a vendored directory the scan's BOM marks
(``cdx:vendored:path``, ``cdx:cmake:sourceDir``) decides, and a file neither
names is the application's code.

Not every run that writes the findings key ran the passes behind it: kosi's
``syntax`` tier writes an empty array by design, and a rusi whose compiler
backend could not run reports the cause in its report diagnostics (the
skipped-rule list is planned upstream and read here when a rusi names one).
:func:`coverage_gaps` reads those statements out of the report document, so
the caller can state them as not-assessed entries instead of a clean run.
"""

from __future__ import annotations

import json
from importlib import resources
from typing import Any, Dict, Iterable, List, Optional, Tuple

from jsonschema import Draft7Validator

from analysis_lib.evidence import (
    EvidenceCaveat,
    EvidenceLocation,
    EvidencePathNode,
    EvidenceProducer,
)
from analysis_lib.evidence.adapters import (
    STATUS_COMPLETED,
    STATUS_NOT_ASSESSED,
    AdapterResult,
    as_dict,
    as_int_or_none,
    as_line,
    as_list,
    as_str,
    build_record,
    guard_extract,
)
from analysis_lib.purls import bom_spelling, spelling_index

#: The plugins whose reports this contract covers, with the rule id prefix
#: each one's findings carry.
PLUGINS: Dict[str, str] = {"rusi": "RUSI", "golem": "GOLEM", "kosi": "KOSI"}

#: The plugins, in their registry order.
PRODUCER_NAMES = ("rusi", "golem", "kosi")

#: The vendored copy of the plugins' published finding schema, byte for byte.
CONTRACT_SCHEMA = "memsafe-finding-v1.schema.json"

#: The properties every contract finding must carry for the record to build:
#: the fields that name the defect and its place. The published schema also
#: requires the message, the column and the flow; those are checked for their
#: type when present but not required, so a plugin that stops writing one of
#: them does not have its findings dropped whole. A property the schema does
#: not name is ignored, so a newer plugin that writes one more field is read
#: like the one that did not.
CORE_PROPERTIES = (
    "ruleId",
    "cwe",
    "kind",
    "severity",
    "confidence",
    "file",
    "line",
    "function",
    "fingerprint",
)

_VALIDATOR: Optional[Draft7Validator] = None


def _schema() -> Dict[str, Any]:
    """The published finding schema, read from the vendored copy."""
    text = (
        resources.files("analysis_lib.evidence.schemas.plugins")
        .joinpath(CONTRACT_SCHEMA)
        .read_text(encoding="utf-8")
    )
    return json.loads(text)


def _shape_schema() -> Dict[str, Any]:
    """The published schema read by shape: the core properties required,
    unknown properties allowed, every named property typed as published."""
    schema = _schema()

    def relax(node: Any) -> None:
        if isinstance(node, dict):
            node.pop("additionalProperties", None)
            for value in node.values():
                relax(value)
        elif isinstance(node, list):
            for item in node:
                relax(item)

    relax(schema)
    schema["required"] = list(CORE_PROPERTIES)
    return schema


def _validator() -> Draft7Validator:
    global _VALIDATOR
    if _VALIDATOR is None:
        _VALIDATOR = Draft7Validator(_shape_schema())
    return _VALIDATOR


def finding_problem(item: Any) -> Optional[str]:
    """Why one finding cannot be read, or None when it can.

    The finding must be an object with every core property, each of the type
    the published schema gives it; a property the schema names is checked for
    its type when present, and an unknown one is ignored.
    """
    if not isinstance(item, dict):
        return f"a {type(item).__name__}, not the published object"
    errors = sorted(_validator().iter_errors(item), key=lambda error: list(error.path))
    if errors:
        error = errors[0]
        where = ".".join(str(part) for part in error.path) or "the finding"
        return f"{where}: {error.message}"
    return None


def _findings_of(document: Any) -> Tuple[Optional[List[Any]], Optional[str]]:
    """The findings list of one report document, wherever the producer put
    it: the array itself, the ``memory_safety_findings`` key of a rusi
    report, or the ``memorySafetyFindings`` key of a golem or kosi report.

    A report that carries the key with no array is the producer's own
    statement that it wrote none; that is a complete run, not a malformed
    document.
    """
    if isinstance(document, list):
        return document, None
    if isinstance(document, dict):
        for key in ("memory_safety_findings", "memorySafetyFindings"):
            if key in document:
                findings = document[key]
                if isinstance(findings, list):
                    return findings, None
                return None, (
                    f"the report's {key} is a {type(findings).__name__}, expected an array"
                )
        return None, (
            "the report carries no memory-safety findings; the pass behind them did not "
            "run (golem's analyze needs --memory-safety, rusi's pass attaches its "
            "findings to the analyze report)"
        )
    return None, f"the report is a {type(document).__name__}, not the findings array or object"


def _flow_path(flow: Iterable[Any]) -> Tuple[EvidencePathNode, ...]:
    """The finding's flow as the record's witness path, in the contract's
    order, each step's role and note as the node's symbol."""
    nodes = []
    for step in flow:
        step = as_dict(step)
        note = as_str(step.get("note"))
        role = as_str(step.get("role"))
        nodes.append(
            EvidencePathNode(
                file=as_str(step.get("file")) or None,
                line=as_line(step.get("line")),
                symbol=f"{role}: {note}" if role and note else (role or note or None),
            )
        )
    return tuple(nodes)


def _api_names(flow: Iterable[Any]) -> List[str]:
    """The ordered distinct API names the flow's steps name, which the
    finding fingerprint hashes beside the rule and the file."""
    names: List[str] = []
    for step in flow:
        step = as_dict(step)
        name = as_str(step.get("note"))
        if name and name not in names:
            names.append(name)
    return names


@guard_extract("plugin memory-safety")
def extract(
    report,
    *,
    source: str,
    producer: str,
    producer_version: str = "",
    source_root: Optional[str] = None,
    bom_components: Optional[Iterable[dict]] = None,
    extra_components: Optional[Iterable[dict]] = None,
) -> AdapterResult:
    """One plugin's memory-safety report as evidence records.

    ``report`` is the parsed findings array or report document, or its JSON
    text. ``producer`` is the plugin that wrote it (``rusi``, ``golem`` or
    ``kosi``); its findings carry that plugin's rule id prefix, and a finding
    with another prefix is dropped and counted. ``source`` is the
    scan-directory-relative file the document was read from.
    ``producer_version`` is the plugin version the caller knows; the
    document names no version of its own, so a caller without one records
    ``unknown``. ``source_root`` is the directory the plugin analysed, whose
    name the finding files may carry in front. ``bom_components`` (and
    ``extra_components``, the metadata component) feed the vendored-path
    index the attribution falls back on when a finding names no purl.

    A finding that cannot be read is dropped and counted in a
    ``record-skipped`` caveat on the result. A document that cannot be read
    at all, and one whose every finding was dropped, are not assessed, with
    the reason. An empty findings list is a complete run that found nothing,
    and completes with no record; whether the run behind an empty list really
    assessed the code is what :func:`coverage_gaps` reads.
    """
    prefix = PLUGINS.get(producer)
    if prefix is None:
        return AdapterResult(
            status=STATUS_NOT_ASSESSED,
            reason=(
                f"no plugin is named {producer!r}; the contract covers "
                f"{', '.join(sorted(PLUGINS))}"
            ),
        )
    if isinstance(report, (str, bytes)):
        try:
            report = json.loads(report)
        except ValueError as exc:
            return AdapterResult(
                status=STATUS_NOT_ASSESSED,
                reason=f"the {producer} memory-safety findings are not valid JSON: {exc}",
            )
    findings, problem = _findings_of(report)
    if problem:
        return AdapterResult(
            status=STATUS_NOT_ASSESSED,
            reason=f"the {producer} memory-safety findings were not assessed: {problem}",
        )

    from analysis_lib.evidence.adapters.memory_safety import build_vendored_index, vendored_purl

    producer_block = EvidenceProducer(
        name=producer, version=producer_version or "unknown", report_schema_version="1"
    )
    bom_components, extra_components = list(bom_components or []), list(extra_components or [])
    vendored = build_vendored_index(bom_components, extra_components=extra_components)
    listed = [
        as_str(as_dict(component).get("purl")) for component in bom_components + extra_components
    ]
    spellings = spelling_index(purl for purl in listed if purl)
    records = []
    dropped: List[str] = []
    for index, item in enumerate(findings or []):
        problem = finding_problem(item)
        if problem:
            dropped.append(f"finding {index}: {problem}")
            continue
        rule_id = as_str(item.get("ruleId"))
        if not rule_id.startswith(f"{prefix}-MS-"):
            dropped.append(f"finding {index}: the rule id {rule_id} does not name {producer}")
            continue
        file = as_str(item.get("file")).replace("\\", "/")
        function = as_str(item.get("function")) or None
        line = as_line(item.get("line"))
        flow = as_list(item.get("flow"))
        purl = as_str(item.get("purl")) or None
        if purl and purl not in listed:
            purl = bom_spelling(purl, spellings) or purl
        purls = (purl,) if purl else ()
        if not purls and file:
            vpurl = vendored_purl(file, vendored)
            if vpurl:
                purls = (vpurl,)
        locations = [EvidenceLocation(file=file, line=line, method=function)] if file else []
        attributes = {
            "rule": rule_id,
            "cwe": item.get("cwe"),
            "kind": as_str(item.get("kind")),
            "severity": as_str(item.get("severity")),
            "confidence": as_str(item.get("confidence")),
            "message": as_str(item.get("message")),
            "fingerprint": as_str(item.get("fingerprint")),
            "apiNames": _api_names(flow),
            "column": as_int_or_none(item.get("column")),
        }
        if function:
            attributes["function"] = function
        records.append(
            build_record(
                source=source,
                producer=producer_block,
                kind="weakness",
                discriminator=as_str(item.get("fingerprint")) or "",
                purls=purls,
                locations=tuple(locations),
                path=_flow_path(flow),
                confidence=as_str(item.get("confidence")) or None,
                attributes=attributes,
            )
        )
    if dropped and not records:
        return AdapterResult(
            status=STATUS_NOT_ASSESSED,
            reason=(
                f"the {producer} memory-safety findings were not assessed: none of the "
                f"{len(dropped)} finding(s) could be read ({dropped[0]})"
            ),
        )
    caveats: List[EvidenceCaveat] = []
    if dropped:
        caveats.append(
            EvidenceCaveat(
                kind="record-skipped",
                detail=(
                    f"{len(dropped)} of {len(findings or [])} {producer} memory-safety finding(s) "
                    f"could not be read and were dropped; the first: {dropped[0]}"
                ),
            )
        )
    return AdapterResult(status=STATUS_COMPLETED, records=records, caveats=caveats)


#: The rusi diagnostic kinds that say the compiler backend could not run,
#: which leaves the passes that need it unassessed.
_BACKEND_DIAGNOSTIC_KINDS = ("backend-capability", "backend-unsupported")


def coverage_gaps(report) -> List[str]:
    """The not-assessed reasons one report document states about its own
    memory-safety run, as sentences the caller records as not-assessed
    entries.

    kosi's ``syntax`` tier writes its findings key with an empty array by
    design: the native-boundary passes run on the ``resolved`` and
    ``compile`` tiers only. rusi names the cause when its compiler backend
    could not run, in its report diagnostics, and names the rules it skipped
    (``skipped_rules``) when a version carries the list. A report that names
    neither states no gap, and a bare findings array has no report to ask.
    """
    document = report if isinstance(report, dict) else None
    if document is None:
        return []
    gaps: List[str] = []
    tier = as_str(as_dict(document.get("options")).get("backend"))
    if producer_of(document) == "kosi" and tier == "syntax":
        gaps.append(
            "kosi's syntax tier does not run the memory-safety passes; the resolved "
            "tier is needed and was not asked for"
        )
    skipped = document.get("skipped_rules")
    if isinstance(skipped, list):
        for entry in skipped:
            if isinstance(entry, dict):
                rule = as_str(entry.get("rule") or entry.get("ruleId") or entry.get("id"))
                reason = as_str(entry.get("reason") or entry.get("detail"))
                gaps.append(
                    f"{rule} was not assessed: {reason}"
                    if rule and reason
                    else (f"{rule} was not assessed" if rule else reason)
                )
            elif isinstance(entry, str) and entry.strip():
                gaps.append(f"{entry.strip()} was not assessed")
    for diagnostic in as_list(document.get("diagnostics")):
        diagnostic = as_dict(diagnostic)
        if as_str(diagnostic.get("kind")) in _BACKEND_DIAGNOSTIC_KINDS:
            message = as_str(diagnostic.get("message")) or as_str(diagnostic.get("detail"))
            if message:
                gaps.append(f"the rusi compiler backend could not run: {message}")
    return gaps


def producer_of(document: Any) -> Optional[str]:
    """The plugin a report document names in its ``tool`` block, or None.

    A bare findings array names no tool, and a document whose tool block is
    missing or unreadable is nobody's.
    """
    if not isinstance(document, dict):
        return None
    tool = document.get("tool")
    if isinstance(tool, str) and tool.strip().lower() in PLUGINS:
        return tool.strip().lower()
    if isinstance(tool, dict):
        name = as_str(tool.get("name")) or as_str(tool.get("tool"))
        if name.strip().lower() in PLUGINS:
            return name.strip().lower()
    return None


__all__ = [
    "CONTRACT_SCHEMA",
    "CORE_PROPERTIES",
    "PLUGINS",
    "PRODUCER_NAMES",
    "coverage_gaps",
    "extract",
    "finding_problem",
    "producer_of",
]
