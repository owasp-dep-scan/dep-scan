"""atom memory-safety findings -> evidence records.

This module is the only code that knows the JSON output of atom's
``memory-safety`` command: a JSON array of finding objects published as a
JSON Schema at ``specification/schemas/MemorySafetyFinding.json`` in the
atom repository (the copy under ``analysis_lib/evidence/schemas/atom/`` is
that file, taken unchanged from atom at commit ``2ad2d2ff029cb48de5f415aefe056834acaec6b5``,
2026-11-22, atom 4.0.7).

The output is read by shape, one finding at a time, and never by the
version that wrote it. The published schema's types decide each property,
but only the core properties (:data:`CORE_PROPERTIES`) are required, and a
property the schema does not name is ignored, so a newer atom that adds a
field is read like the one that did not. A finding that is not an object,
lacks a core property or carries one of the wrong type is dropped, and the
result names how many were dropped and the first reason in a
``record-skipped`` caveat; the other findings of the run are kept. A
document that is not an array, or whose every finding was dropped, is not
assessed with the reason.

Each finding becomes one ``weakness`` record of producer ``atom``. The
producer's own values are kept as given: the rule id, the CWE string, the
kind, the severity, the confidence, the message, the function, the
fingerprint (SHA-256 hex, line-free, ``atom/memorySafety/v1`` in SARIF) and
the ``instances`` list of the template instances that carry the finding.
The flow becomes the record's witness path in atom's order, one node per
step, with the step's code as the node's symbol; the memory-operation
steps' call names (the leading identifier of the step's code) are kept in
the record's attributes for the finding fingerprint, which hashes the rule,
the function, the file, the component set and those names, and never a line
or column.

atom 4.0.4 or later names a finding's file with the analysed input's
directory name in front of the path inside it (``project/src/a.c``), so the
caller hands the analysed directory in as ``source_root`` and the leading
name is stripped; a finding whose file carries no such prefix (older atom,
or a caller without the directory) keeps the path as given. Files outside
the analysed directory are dropped by atom itself from 4.0.4 unless
``--include-system-headers`` was passed, which dep-scan never passes; a
kept absolute path is not made relative here, and the record says the file
sits outside the analysed tree in a ``location-outside-root`` caveat.

The finding's ``purl`` is atom's own view of the component that owns the
file, kept when present. Without one, the BOM's vendored components decide:
a file under a directory a ``cdx:vendored:path`` or ``cdx:cmake:sourceDir``
property names belongs to that component, and the record carries its purl.
A file neither names stays without purls: it is the application's code, and
the finding the record builds says so by carrying no component.

The parse report ``--parse-report`` writes beside the findings names every
file the frontends left out or only partly read. :func:`parse_gaps` turns
one into the (file, outcome, message) triples the scan turns into
not-assessed entries per file, so a project atom could not parse is never
reported as free of defects. The records the findings built carry one
``coverage-gap`` caveat per outcome with its count, so a reader of the
records alone still sees that the run was incomplete.
"""

from __future__ import annotations

import json
import os
import re
from importlib import resources
from typing import Any, Dict, Iterable, List, Optional, Tuple

from jsonschema import Draft4Validator

from analysis_lib.evidence import (
    EvidenceCaveat,
    EvidenceLocation,
    EvidencePathNode,
    EvidenceProducer,
)
from analysis_lib.evidence.adapters import (
    STATUS_NOT_ASSESSED,
    AdapterResult,
    STATUS_COMPLETED,
    as_dict,
    as_line,
    as_list,
    as_str,
    build_record,
    guard_extract,
)

PRODUCER_NAME = "atom"

#: The vendored copy of atom's published finding schema, byte for byte.
ATOM_FINDING_SCHEMA = "memory-safety-finding.schema.json"

#: The BOM properties that name the directory a vendored component owns,
#: the same two atom reads when ``--bom-file`` marks external code.
VENDORED_PATH_PROPERTIES = ("cdx:vendored:path", "cdx:cmake:sourceDir")

#: The flow-step role that names the memory operation the rule read; the
#: call names of these steps are the finding fingerprint's API names.
_MEMORY_OPERATION_ROLE = "memory-operation"

_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_:.>\\-]*")

_CALL_SHAPE = re.compile(r"([A-Za-z_][A-Za-z0-9_:.>\\-]*)\s*\(")

_OUTCOMES = ("unparsed", "dropped", "partial")


#: The properties every finding must carry, with the types the published
#: schema gives them. The rest of the schema's properties are optional
#: here and checked only when present.
CORE_PROPERTIES = ("rule", "cwe", "kind", "file", "line", "severity", "confidence", "message")


def _schema() -> Dict[str, Any]:
    """The published finding schema, read from the vendored copy."""
    text = (
        resources.files("analysis_lib.evidence.schemas.atom")
        .joinpath(ATOM_FINDING_SCHEMA)
        .read_text(encoding="utf-8")
    )
    return json.loads(text)


def _shape_schema() -> Dict[str, Any]:
    """The published schema read by shape: the core properties required,
    unknown properties allowed, every named property typed as published."""
    schema = _schema()
    definitions = schema.get("definitions") or {}
    for definition in definitions.values():
        if isinstance(definition, dict):
            definition.pop("additionalProperties", None)
    finding = definitions.get("MemorySafetyFinding")
    if isinstance(finding, dict):
        finding["required"] = list(CORE_PROPERTIES)
    return schema


_VALIDATOR: Optional[Draft4Validator] = None


def _validator() -> Draft4Validator:
    global _VALIDATOR
    if _VALIDATOR is None:
        _VALIDATOR = Draft4Validator(_shape_schema())
    return _VALIDATOR


def finding_problem(item: Any) -> Optional[str]:
    """Why one finding cannot be read, or None when it can.

    The finding must be an object with every core property, each of the
    type the published schema gives it; a property the schema names is
    checked for its type when present, and an unknown one is ignored.
    """
    if not isinstance(item, dict):
        return f"a {type(item).__name__}, not the published object"
    if not str(item.get("rule") or "").strip():
        return "no rule id"
    errors = sorted(_validator().iter_errors(item), key=lambda error: list(error.path))
    if errors:
        error = errors[0]
        where = ".".join(str(part) for part in error.path) or "the finding"
        return f"{where}: {error.message}"
    return None


def validate_findings_document(document: Any) -> Optional[str]:
    """The reason ``document`` is not atom's findings output, or None.

    The command writes a JSON array of the published finding objects. A
    value of another kind is a reason; an array is atom's output whatever
    its items hold, and :func:`finding_problem` decides each item.
    """
    if isinstance(document, (str, bytes)):
        return "the findings file is JSON text, not the parsed array"
    if not isinstance(document, list):
        return f"the findings file is a {type(document).__name__}, not the JSON array atom writes"
    return None


def build_vendored_index(
    bom_components: Optional[Iterable[dict]],
    extra_components: Optional[Iterable[dict]] = None,
) -> Dict[str, str]:
    """Build ``vendored directory -> component purl`` from a BOM's
    components.

    Every component that carries a ``cdx:vendored:path`` or
    ``cdx:cmake:sourceDir`` property contributes the directory it names, as
    the property spells it (forward slashes, relative to the analysed
    tree). The first component to name a directory wins, and a directory
    named twice by one component is one entry.
    """
    index: Dict[str, str] = {}
    for component in list(bom_components or []) + list(extra_components or []):
        if not isinstance(component, dict):
            continue
        purl = as_str(component.get("purl"))
        if not purl:
            continue
        for prop in as_list(component.get("properties")):
            prop = as_dict(prop)
            name = as_str(prop.get("name"))
            if name not in VENDORED_PATH_PROPERTIES:
                continue
            value = as_str(prop.get("value")).replace("\\", "/").strip("/")
            if value:
                index.setdefault(value, purl)
    return index


def _vendored_purl(file: str, index: Dict[str, str]) -> Optional[str]:
    """The purl of the vendored component whose directory the file sits in,
    by the longest directory prefix that bounds a path segment."""
    best: Optional[str] = None
    best_len = 0
    for directory, purl in index.items():
        if file == directory or file.startswith(directory + "/"):
            if len(directory) > best_len:
                best = purl
                best_len = len(directory)
    return best


def _call_name(code: str) -> str:
    """The called name of one memory-operation step's code: the leading
    identifier of a call, and the code itself when the step is not a call
    (an array write's ``buf[0]`` renders no call, and its text is what
    names the operation; atom takes these names from the graph, which the
    flow's rendered text stands in for here)."""
    stripped = code.strip()
    match = _CALL_SHAPE.match(stripped)
    if match:
        return match.group(1)
    return stripped


def _strip_input_prefix(path: str, input_name: str) -> str:
    """``path`` without the analysed input's directory name in front of it.

    atom 4.0.4 and later write ``project/src/a.c`` for a file inside the
    input ``project``. The name is stripped once, segment-bounded, so an
    input named ``src`` does not eat a path's own first segment; a path the
    input's name does not lead is kept as given.
    """
    if not input_name:
        return path
    normalised = path.replace("\\", "/")
    prefix = input_name.replace("\\", "/").strip("/") + "/"
    if normalised.startswith(prefix):
        return normalised[len(prefix) :]
    return normalised


def _flow_path(flow: Iterable[Any]) -> Tuple[EvidencePathNode, ...]:
    """The finding's flow as the record's witness path, in atom's order."""
    nodes = []
    for step in flow:
        step = as_dict(step)
        nodes.append(
            EvidencePathNode(
                file=as_str(step.get("file")) or None,
                line=as_line(step.get("line")),
                symbol=as_str(step.get("code")) or None,
            )
        )
    return tuple(nodes)


def _api_names(flow: Iterable[Any]) -> List[str]:
    """The ordered distinct call names of the flow's memory-operation steps."""
    names: List[str] = []
    for step in flow:
        step = as_dict(step)
        if as_str(step.get("role")) != _MEMORY_OPERATION_ROLE:
            continue
        name = _call_name(as_str(step.get("code")) or "")
        if name and name not in names:
            names.append(name)
    return names


def parse_gaps(parse_report: Any) -> Tuple[Tuple[str, str, str], ...]:
    """The (file, outcome, message) triples of one parse report.

    The parse report names every file the frontends left out (``unparsed``),
    dropped (``dropped``) or partly read (``partial``), with the stage and
    the parser's reason. A value of the wrong shape yields nothing: the
    caller reports that the report could not be read rather than a clean
    run.
    """
    report = parse_report if isinstance(parse_report, dict) else None
    if report is None:
        return ()
    gaps: List[Tuple[str, str, str]] = []
    for record in as_list(report.get("records")):
        record = as_dict(record)
        file = as_str(record.get("file"))
        outcome = as_str(record.get("outcome"))
        if not file or outcome not in _OUTCOMES:
            continue
        gaps.append(
            (
                file,
                outcome,
                as_str(record.get("message")) or as_str(record.get("stage")) or "",
            )
        )
    return tuple(gaps)


#: The per-unit settings :func:`parse_units` keeps, each a string. The
#: include directories and forced includes are counted instead: they are
#: paths of the machine that ran atom, which the manifest never carries.
_UNIT_FIELDS = ("frontend", "file", "language", "standard", "macroSource", "macroFingerprint")

#: How many units one run keeps in the manifest before the rest are
#: counted.
UNIT_CAP = 200


def _is_absolute(path: str) -> bool:
    """Whether ``path`` is absolute on any platform atom runs on: a POSIX
    path such as ``/usr/include/stdio.h`` is not absolute to Windows'
    ``os.path.isabs``, yet it names a machine path all the same."""
    return (
        path.startswith(("/", "\\"))
        or os.path.isabs(path)
        or (len(path) > 2 and path[1] == ":" and path[2] in "/\\")
    )


def parse_units(parse_report: Any, cap: int = UNIT_CAP) -> Optional[Dict[str, Any]]:
    """The ``units`` section of one parse report as the manifest keeps it,
    or None when the report has none.

    atom 4.0.4 and later write, per translation unit, the settings the
    front end gave it: the language and standard, where its macros came
    from and their fingerprint, the include directories and the forced
    includes. Each unit keeps its file (relative to the analysed input, as
    atom wrote it) and those settings, with the include directories, the
    forced includes and the owned headers counted rather than listed. The
    counts atom wrote are kept, and units past ``cap`` are counted in
    ``omitted``. A unit whose file is an absolute path is counted, not
    listed.
    """
    report = parse_report if isinstance(parse_report, dict) else None
    units = as_dict(report.get("units")) if report is not None else {}
    if not units:
        return None
    kept: List[Dict[str, Any]] = []
    omitted = 0
    for record in as_list(units.get("records")):
        record = as_dict(record)
        file = as_str(record.get("file")).replace("\\", "/")
        if not file or _is_absolute(file) or len(kept) >= cap:
            omitted += 1
            continue
        unit: Dict[str, Any] = {
            name: as_str(record.get(name)) for name in _UNIT_FIELDS if as_str(record.get(name))
        }
        unit["file"] = file
        for name, key in (
            ("includeDirectories", "includeDirectoryCount"),
            ("forcedIncludes", "forcedIncludeCount"),
            ("ownedHeaders", "ownedHeaderCount"),
        ):
            values = record.get(name)
            if isinstance(values, list):
                unit[key] = len(values)
        kept.append(unit)
    section: Dict[str, Any] = {"records": kept}
    total = units.get("total")
    if isinstance(total, int) and not isinstance(total, bool):
        section["total"] = total
    counts = units.get("counts")
    if isinstance(counts, dict):
        section["counts"] = counts
    if omitted:
        section["omitted"] = omitted
    return section


def _gap_caveats(gaps: Tuple[Tuple[str, str, str], ...]) -> List[EvidenceCaveat]:
    """One coverage caveat per outcome, with the files it counted."""
    caveats = []
    for outcome in _OUTCOMES:
        files = [file for file, gap_outcome, _ in gaps if gap_outcome == outcome]
        if not files:
            continue
        shown = ", ".join(files[:5])
        more = f" and {len(files) - 5} more" if len(files) > 5 else ""
        caveats.append(
            EvidenceCaveat(
                kind="coverage-gap",
                detail=(
                    f"atom's parse report lists {len(files)} file(s) {outcome}: {shown}{more}"
                ),
            )
        )
    return caveats


@guard_extract(PRODUCER_NAME)
def extract(
    report,
    *,
    source: str,
    producer_version: str = "",
    source_root: Optional[str] = None,
    bom_components: Optional[Iterable[dict]] = None,
    extra_components: Optional[Iterable[dict]] = None,
    parse_report: Any = None,
    attribution_purl: Optional[str] = None,
) -> AdapterResult:
    """One atom memory-safety findings document as evidence records.

    ``report`` is the parsed findings array, or its JSON text. ``source``
    is the scan-directory-relative file the findings were read from.
    ``producer_version`` is the atom version the caller knows; the
    document's ``atom`` paths name no version, so a caller without one
    records ``unknown``. ``source_root`` is the analysed directory atom
    was started on, whose name the finding files carry in front from atom
    4.0.4. ``bom_components`` (and ``extra_components``, the metadata
    component) feed the vendored-path index the attribution falls back on
    when a finding names no purl. ``attribution_purl`` is the purl every
    finding of this document belongs to when the caller already knows it,
    as a per-package run of a dependency directory does; it fills in only
    when atom named no purl and the vendored paths name none, so atom's
    own attribution never loses to the caller's. ``parse_report`` is the
    parsed parse report of the same run; its files become coverage caveats
    on every record, and :func:`parse_gaps` gives them to the caller for
    the not-assessed entries.

    A finding that cannot be read is dropped and counted in a
    ``record-skipped`` caveat on the result. A document that is not an
    array, JSON text that does not parse, and a document whose every
    finding was dropped are not assessed, with the reason. An empty array
    is a complete run that found nothing, and completes with no record.
    """
    if isinstance(report, (str, bytes)):
        try:
            report = json.loads(report)
        except ValueError as exc:
            return AdapterResult(
                status=STATUS_NOT_ASSESSED,
                reason=f"the atom memory-safety findings are not valid JSON: {exc}",
            )
    problem = validate_findings_document(report)
    if problem:
        return AdapterResult(
            status=STATUS_NOT_ASSESSED,
            reason=f"the atom memory-safety findings were not assessed: {problem}",
        )

    producer = EvidenceProducer(
        name=PRODUCER_NAME, version=producer_version or "unknown", report_schema_version="1"
    )
    input_name = os.path.basename(os.path.abspath(source_root)) if source_root else ""
    vendored = build_vendored_index(bom_components, extra_components=extra_components)
    gaps = parse_gaps(parse_report)
    caveats: List[EvidenceCaveat] = _gap_caveats(gaps)

    records = []
    dropped: List[str] = []
    for index, item in enumerate(report):
        problem = finding_problem(item)
        if problem:
            dropped.append(f"finding {index}: {problem}")
            continue
        file = _strip_input_prefix(as_str(item.get("file")), input_name)
        outside = bool(file) and os.path.isabs(file.replace("\\", "/"))
        function = as_str(item.get("function")) or None
        line = as_line(item.get("line"))
        flow = as_list(item.get("flow"))
        purl = as_str(item.get("purl")) or None
        purls = (purl,) if purl else ()
        if not purls and file and not outside:
            vpurl = _vendored_purl(file, vendored)
            if vpurl:
                purls = (vpurl,)
        if not purls and attribution_purl:
            purls = (attribution_purl,)
        locations = [EvidenceLocation(file=file, line=line, method=function)] if file else []
        attributes = {
            "rule": as_str(item.get("rule")),
            "cwe": as_str(item.get("cwe")),
            "kind": as_str(item.get("kind")),
            "severity": as_str(item.get("severity")),
            "confidence": as_str(item.get("confidence")),
            "message": as_str(item.get("message")),
            "fingerprint": as_str(item.get("fingerprint")),
            "apiNames": _api_names(flow),
        }
        if function:
            attributes["function"] = function
        instances = [as_str(value) for value in as_list(item.get("instances")) if as_str(value)]
        if instances:
            attributes["instances"] = instances
        record_caveats = list(caveats)
        if outside:
            record_caveats.append(
                EvidenceCaveat(
                    kind="location-outside-root",
                    detail=(
                        f"the finding sits in {file}, outside the analysed directory, which "
                        "atom kept because the run passed --include-system-headers or runs a "
                        "version that does not drop it"
                    ),
                )
            )
        records.append(
            build_record(
                source=source,
                producer=producer,
                kind="weakness",
                discriminator=as_str(item.get("fingerprint")) or "",
                purls=purls,
                locations=tuple(locations),
                path=_flow_path(flow),
                confidence=as_str(item.get("confidence")) or None,
                attributes=attributes,
                caveats=tuple(record_caveats),
            )
        )
    if dropped and not records:
        return AdapterResult(
            status=STATUS_NOT_ASSESSED,
            reason=(
                f"the atom memory-safety findings were not assessed: none of the "
                f"{len(dropped)} finding(s) could be read ({dropped[0]})"
            ),
        )
    if dropped:
        caveats.append(
            EvidenceCaveat(
                kind="record-skipped",
                detail=(
                    f"{len(dropped)} of {len(report)} atom memory-safety finding(s) could not "
                    f"be read and were dropped; the first: {dropped[0]}"
                ),
            )
        )
    return AdapterResult(status=STATUS_COMPLETED, records=records, caveats=caveats)


__all__ = [
    "ATOM_FINDING_SCHEMA",
    "CORE_PROPERTIES",
    "PRODUCER_NAME",
    "VENDORED_PATH_PROPERTIES",
    "build_vendored_index",
    "extract",
    "finding_problem",
    "parse_gaps",
    "parse_units",
    "validate_findings_document",
]
