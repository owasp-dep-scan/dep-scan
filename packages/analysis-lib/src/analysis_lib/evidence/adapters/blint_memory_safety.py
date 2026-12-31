"""blint's per-binary memory-safety documents -> evidence records.

This module is the only code that knows the ``<name>-memory-safety.json``
documents blint's memory-safety pipeline writes beside the review's other
reports. One document belongs to one binary: the binary it analysed (path,
digest, format, architecture), the rules that ran, the findings (the rule
id, an integer CWE, the severity and confidence, blint's own ``finding_id``
and 16-hex-digit ``fingerprint``, the function's name and stable identity,
the instruction address, the source position the debug info names and the
trace of the place the rule flagged), and one coverage record per binary
(the functions known and analysed, the budget spent, the mitigation ratios
and the ``not_assessed`` entries that name what was left out with the
per-reason counts). The findings the safe-language gate held back
(``suppressed[]``) are no findings: they are counted, with the entries
themselves beside the count, on the coverage record, so a binary with a
suppressed finding never reads as a clean one.

The findings become ``weakness`` records of producer ``blint``, one per
finding, with blint's fingerprint as the record's discriminator: it is
blint's own line-free identity, so the records of one run keep it and a
reader can pair dep-scan's finding with blint's document without adopting
its recipe as dep-scan's. The record's location is the binary, the trace
is the record's witness path, and the function's identity rides in the
attributes for the source-to-binary join and the finding fingerprint.

Subject purls come from the installed package whose directory contains the
binary, the same resolution the review records use: the caller's install
index maps the installed package directories of the scan's BOM to their
purls, and the binary's name match answers only when no install path names
it. A binary that matches nothing reconciles to no subject and its
location carries it.

The coverage record's statements are what :func:`coverage_gaps` reads, as
sentences the result carries as ``coverage-gap`` caveats, on itself and
on every record: a binary whose coverage names no rule that ran had no
memory-safety rule to assess it (a run with an empty rule registry writes
exactly that), and each ``not_assessed`` entry (a binary the instruction
models do not cover, the functions a budget cut off) states its reason.
The statements are capped per document, so a large binary states its gaps
without flooding the scan; a result with no record and a gap caveat is a
binary that was not assessed, never a clean one.

Each document also becomes one ``annotation`` coverage record (marked
:data:`COVERAGE_MARKER`), findings or not, carrying the rules block, the
count of findings the confidence threshold dropped and one coverage
summary per binary or slice: the rules that ran, the functions known and
analysed, whether the record is complete and the not-assessed counts by
reason. The facts are stated once there and not repeated on the weakness
records, which carry the binary's digest and slice that name the coverage
entry they belong to; a binary blint assessed and found nothing in is
stated in the evidence store exactly as one it could not assess is. A
finding's own binary block
wins over the document's, so a universal binary's slices keep their own
architecture and slice index; a function blint names only by its
synthetic ``sub_`` address name carries no function name, only its
``shape:`` identity.

The document is read by shape, never by the version it states: a
document without a usable binary block, or whose findings cannot be read,
is not assessed with the reason, never partly read.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from analysis_lib.evidence import (
    EvidenceCaveat,
    EvidenceLocation,
    EvidencePathNode,
    EvidenceProducer,
)
from analysis_lib.evidence.adapters import (
    STATUS_NOT_ASSESSED,
    AdapterResult,
    SourcePaths,
    add_caveat,
    as_dict,
    as_int_or_none,
    as_list,
    as_str,
    build_record,
    guard_extract,
    not_assessed,
)

PRODUCER_NAME = "blint"

#: The suffix of the document's file name, which the review directory
#: holds one of per binary.
MEMSAFE_SUFFIX = "-memory-safety.json"

#: How many of a coverage record's ``not_assessed`` entries become
#: sentences before the rest are counted by reason.
_MAX_NOT_ASSESSED_STATEMENTS = 5

#: How many of the document's ``suppressed`` entries are kept whole on the
#: coverage record before the rest are counted.
_MAX_SUPPRESSED_SHOWN = 10

#: The attribute marker the per-document coverage record carries, so a
#: reader can tell it from another producer's annotation.
COVERAGE_MARKER = "memory-safety-coverage"

#: The name blint gives a function it found no symbol for: ``sub_`` and the
#: function's start address in hex. It names the place in one build, never
#: the function, so it is not a function name a join may use. A function
#: really named ``sub_add`` or ``sub_cafe`` also reads as ``sub_`` and hex
#: digits; only the name that spells the function's own start address is
#: the synthetic one.
_SYNTHETIC_NAME_RE = re.compile(r"sub_([0-9a-f]+)", re.IGNORECASE)


def _address_value(value: Any) -> Optional[int]:
    """A hex address blint writes (``0x3b8``) as a number, or None."""
    text = as_str(value)
    if text is None:
        return None
    try:
        return int(text, 16)
    except ValueError:
        return None


def _real_name(value: Any, start: Any = None) -> Optional[str]:
    """A function name blint states, or None for the synthetic ``sub_``
    name it gives an unnamed function (``sub_`` plus the function's own
    ``start`` address) and for a missing or null name."""
    name = as_str(value)
    if name is None:
        return None
    synthetic = _SYNTHETIC_NAME_RE.fullmatch(name)
    if synthetic is None:
        return name
    address = _address_value(start)
    # A finding with no readable start address cannot say which name is its
    # own address, so the ``sub_`` spelling stays synthetic there.
    if address is None or int(synthetic.group(1), 16) == address:
        return None
    return name


def _parse_document(document: Any) -> Tuple[Optional[Any], Optional[str]]:
    """A report as a parsed value, accepting JSON text as well as an
    already-parsed object."""
    if isinstance(document, (str, bytes)):
        try:
            return json.loads(document), None
        except RecursionError:
            return None, "the report nests its values deeper than this adapter reads"
        except ValueError as e:
            return None, f"the report is not valid JSON: {e}"
    return document, None


def finding_problem(item: Any) -> Optional[str]:
    """Why one finding cannot be read, or None when it can.

    The finding must be an object that names the rule, the CWE, the
    fingerprint, the instruction address and the function: the fields the
    record and the finding converter need. The CWE is the integer blint
    writes (the ``CWE-<number>`` spelling is accepted with it), the
    address is the hex or decimal string blint writes or an integer, and in
    an unlinked COFF object, where nothing has an address, the section and
    offset take its place. The
    title, the finding id, the source position and the trace are checked
    for their type when present but not required, so a blint that stops
    writing one of them does not have its findings dropped whole.
    """
    if not isinstance(item, dict):
        return f"a {type(item).__name__}, not the finding object"
    for key in ("rule_id", "severity", "confidence", "fingerprint"):
        if not as_str(item.get(key)):
            return f"the finding carries no readable {key}"
    cwe = item.get("cwe")
    if not isinstance(cwe, int) or isinstance(cwe, bool):
        text = str(cwe or "").strip().upper()
        if not (text.startswith("CWE-") and text[4:].isdigit()):
            return "the finding carries no readable cwe"
    if _offset_of(item.get("address")) is None and _section_place(item) is None:
        return "the finding carries no readable address"
    function = item.get("function")
    if not isinstance(function, dict) or not (
        _real_name(function.get("name"), function.get("start")) or as_str(function.get("identity"))
    ):
        return "the finding names no function"
    return None


def _section_place(item: dict) -> Optional[str]:
    """The place a ``section_location`` names in a COFF object, spelled as
    blint does: ``.text[1]+0x13`` is the section, its number and the offset.
    The address blint makes up for its own listing is left out."""
    place = as_dict(item.get("section_location"))
    if not isinstance(place, dict):
        return None
    section = as_str(place.get("section"))
    offset = as_int_or_none(place.get("section_offset"))
    if not section or offset is None or offset < 0:
        return None
    number = as_int_or_none(place.get("section_index"))
    return f"{section}{'' if number is None else f'[{number}]'}+{offset:#x}"


def _function_of(item: dict) -> dict:
    function = item.get("function")
    return function if isinstance(function, dict) else {}


def _identity_of(item: dict) -> Optional[str]:
    """The function's stable identity blint states (``sym:consume``, or a
    ``shape:`` digest for a function with no symbol), or its real name
    when the document gives no identity. The synthetic ``sub_`` name of an
    unnamed function is never an identity."""
    function = _function_of(item)
    return as_str(function.get("identity")) or _real_name(
        function.get("name"), function.get("start")
    )


def _binary_of(item: dict, document_binary: dict) -> dict:
    """The binary block one finding belongs to: its own ``binary`` when the
    document writes one (a universal Mach-O finding names its slice
    there), else the document's binary block."""
    binary = as_dict(item.get("binary"))
    return binary if isinstance(binary, dict) and binary else document_binary


def _slice_of(binary_block: dict) -> Tuple[Optional[int], Optional[str]]:
    """The slice index and architecture of a binary block, or (None, None)
    for a single-architecture file, whose slice blint writes as null."""
    slice_block = as_dict(binary_block.get("slice"))
    if not isinstance(slice_block, dict):
        return None, None
    index = slice_block.get("index")
    return (
        index if isinstance(index, int) and not isinstance(index, bool) else None,
        as_str(slice_block.get("architecture")),
    )


def _document_rules(document: dict) -> List[Dict[str, Any]]:
    """The document's ``rules`` block as record attributes: the rules that
    ran, each with the CWEs it claims, whether it is on by default and the
    note that says why it is off when it is."""
    rules: List[Dict[str, Any]] = []
    for entry in as_list(document.get("rules")):
        if not isinstance(entry, dict):
            continue
        rule_id = as_str(entry.get("id"))
        if not rule_id:
            continue
        cwes = entry.get("cwe")
        rules.append(
            {
                "id": rule_id,
                "cwe": [cwe for cwe in cwes if isinstance(cwe, int) and not isinstance(cwe, bool)]
                if isinstance(cwes, list)
                else [],
                "defaultEnabled": entry.get("default_enabled") is True,
                "precisionNote": as_str(entry.get("precision_note")) or "",
            }
        )
    return rules


def _review_rule_ids(document: dict) -> Set[str]:
    """The ids of the rules the document's rules block titles as reviews.

    blint's API-001 and API-002 report that a binary calls a function that
    has no safe form, not that a call overflows; the block says so in the
    title (``... (review)``) and the finding's severity is ``info``. A
    finding of such a rule states a fact, and is never read as a defect."""
    ids: Set[str] = set()
    for entry in as_list(document.get("rules")):
        if not isinstance(entry, dict):
            continue
        rule_id = as_str(entry.get("id"))
        title = as_str(entry.get("title")) or ""
        if rule_id and "(review)" in title.lower():
            ids.add(rule_id)
    return ids


def _coverage_records(document: dict) -> List[Dict[str, Any]]:
    """The document's coverage records, reduced to the facts a reader
    needs: the slice each belongs to, the rules that ran over it, the
    functions known and analysed, whether it is complete, the
    not-assessed counts by reason and the mitigation ratios, exactly as
    blint wrote them."""
    records: List[Dict[str, Any]] = []
    coverage = document.get("coverage")
    if not isinstance(coverage, list):
        return records
    for record in coverage:
        if not isinstance(record, dict):
            continue
        binary = as_dict(record.get("binary"))
        binary = binary if isinstance(binary, dict) else {}
        index, slice_arch = _slice_of(binary)
        counts = record.get("not_assessed_counts")
        budget = as_dict(record.get("budget"))
        entries = [
            entry for entry in as_list(record.get("not_assessed")) if isinstance(entry, dict)
        ]
        rule_entries = [entry for entry in entries if entry.get("scope") == "rule"]
        counts = _counts_without(counts, rule_entries)
        # A rule that did not run over the binary (an architecture or
        # platform blint does not claim for it) leaves every function
        # assessed by the rules that did run, so alone it is no gap in the
        # coverage; it is stated as the rule that did not run.
        complete = record.get("complete") is True or (
            bool(entries) and len(rule_entries) == len(entries)
        )
        records.append(
            {
                "slice": index,
                "architecture": as_str(binary.get("architecture")) or slice_arch,
                "sha256": as_str(binary.get("sha256")),
                "rulesRun": [
                    rule for rule in as_list(record.get("rules_run")) if isinstance(rule, str)
                ]
                if isinstance(record.get("rules_run"), list)
                else None,
                "functionsKnown": record.get("functions_known")
                if isinstance(record.get("functions_known"), int)
                else None,
                "functionsAnalysed": record.get("functions_analysed")
                if isinstance(record.get("functions_analysed"), int)
                else None,
                "complete": complete,
                "notAssessedCounts": counts if isinstance(counts, dict) else {},
                "rulesNotRunHere": [
                    {
                        key: value
                        for key, value in (
                            ("ruleId", as_str(entry.get("name"))),
                            ("reason", as_str(entry.get("reason"))),
                            ("detail", as_str(entry.get("detail"))),
                        )
                        if value
                    }
                    for entry in rule_entries
                ],
                "budgetUsed": (budget or {}).get("binary_instructions_used")
                if isinstance(budget, dict)
                else None,
                "mitigationCoverage": record.get("mitigation_coverage")
                if isinstance(record.get("mitigation_coverage"), dict)
                else None,
            }
        )
    return records


def _counts_without(counts: Any, rule_entries: List[Dict[str, Any]]) -> Any:
    """blint's not-assessed counts by reason without the rule-scope
    entries, which are stated as rules that did not run instead."""
    if not isinstance(counts, dict) or not rule_entries:
        return counts
    remaining = dict(counts)
    for entry in rule_entries:
        reason = as_str(entry.get("reason"))
        if reason in remaining and isinstance(remaining[reason], int):
            remaining[reason] -= 1
            if remaining[reason] <= 0:
                del remaining[reason]
    return remaining


def _suppressed(document: dict) -> Tuple[int, List[Dict[str, Any]]]:
    """The findings blint's safe-language gate held back, as
    ``(count, shown)``: the whole count and up to
    :data:`_MAX_SUPPRESSED_SHOWN` entries read by shape. An entry that
    names no rule, place and function is counted and never shown: a hollow
    entry would state less than the count already does."""
    entries = document.get("suppressed")
    entries = [entry for entry in as_list(entries) if isinstance(entry, dict)]
    if not entries:
        return 0, []
    shown = []
    for entry in entries:
        rule_id = as_str(entry.get("rule_id"))
        address = as_str(entry.get("address")) or _section_place(entry)
        function = as_str(entry.get("function"))
        if not (rule_id and address and function):
            continue
        item: Dict[str, Any] = {
            "ruleId": rule_id,
            "address": address,
            "function": function,
        }
        if isinstance(entry.get("cwe"), int) and not isinstance(entry.get("cwe"), bool):
            item["cwe"] = entry["cwe"]
        if as_str(entry.get("language")):
            item["language"] = as_str(entry.get("language"))
        if as_str(entry.get("reason")):
            item["reason"] = as_str(entry.get("reason"))
        shown.append(item)
        if len(shown) >= _MAX_SUPPRESSED_SHOWN:
            break
    return len(entries), shown


def _trace_path(trace: Iterable[Any]) -> Tuple[EvidencePathNode, ...]:
    """The finding's trace as the record's witness path, in blint's order,
    each step's role and instruction as the node's symbol."""
    nodes = []
    for step in trace:
        step = as_dict(step)
        if not isinstance(step, dict):
            continue
        role = as_str(step.get("role"))
        instruction = as_str(step.get("instruction"))
        name = as_str(step.get("function_name")) or None
        nodes.append(
            EvidencePathNode(
                method=name,
                symbol=f"{role}: {instruction}" if role and instruction else (role or instruction),
            )
        )
    return tuple(nodes)


def _offset_of(address: Any) -> Optional[int]:
    """The instruction address as the byte offset the finding location
    names: blint writes hex (``0x1ec0``) and decimal alike."""
    text = as_str(address)
    if text is not None:
        try:
            return int(text, 16) if text.lower().startswith("0x") else int(text, 10)
        except ValueError:
            return None
    if isinstance(address, int) and not isinstance(address, bool):
        return address
    return None


@guard_extract("blint memory-safety")
def extract(
    report,
    *,
    source: str,
    producer_version: str = "",
    source_root: Optional[str] = None,
    bom_components: Optional[Iterable[dict]] = None,
    extra_components: Optional[Iterable[dict]] = None,
    install_index: Optional[Dict[str, str]] = None,
) -> AdapterResult:
    """One binary's memory-safety document as evidence records.

    ``report`` is the parsed document or its JSON text. ``source`` is the
    scan-directory-relative file the document was read from.
    ``producer_version`` is the blint version the caller knows; the
    document's own ``blint_version`` names the run that wrote it and wins.
    ``source_root`` is the directory blint analysed, whose path the
    document names in front. ``bom_components`` (and ``extra_components``,
    the metadata component) and ``install_index`` are the subject
    resolution's inputs, the same ones the review records read.

    A finding that cannot be read is dropped and counted in a
    ``record-skipped`` caveat on the result, and findings that were dropped
    but nothing else is a not-assessed result. A document whose binary
    block is unusable is not assessed with the reason.
    """
    document, problem = _parse_document(report)
    if problem:
        return not_assessed(f"the blint memory-safety document was not assessed: {problem}")
    if not isinstance(document, dict):
        return not_assessed(
            "the blint memory-safety document was not assessed: it holds a "
            f"{type(document).__name__}, not the document object"
        )
    binary_block = as_dict(document.get("binary"))
    binary_path = as_str(binary_block.get("path")) if isinstance(binary_block, dict) else None
    if not binary_path:
        return not_assessed(
            "the blint memory-safety document was not assessed: it names no binary path"
        )
    paths = SourcePaths([source_root])
    binary_relative = paths.relative(binary_path)
    if binary_relative is None:
        return not_assessed(
            "the blint memory-safety document was not assessed: its binary path "
            f"{binary_path} is not a file under the source root"
        )
    findings = document.get("findings")
    if findings is not None and not isinstance(findings, list):
        return not_assessed(
            "the blint memory-safety document was not assessed: its findings value is a "
            f"{type(findings).__name__}, expected an array"
        )

    from analysis_lib.evidence.adapters.blint import binary_subject

    # The BOM's components and the components nested under its root, where
    # a binary scan's SBOM lists the scanned binaries, as the review
    # records read them.
    components = [
        component
        for component in (*(bom_components or []), *(extra_components or []))
        if isinstance(component, dict)
    ]
    producer_block = EvidenceProducer(
        name=PRODUCER_NAME,
        version=as_str(document.get("blint_version")) or producer_version or "unknown",
        report_schema_version=as_str(document.get("format_version")) or "unknown",
    )
    purls, component_ref = binary_subject(
        binary_relative, components, binary_path=binary_relative, install_index=install_index
    )
    # The facts the document states about its own run (the rules block, the
    # threshold, the count it dropped and the coverage counts) are stated
    # once, on the document's coverage annotation record. A weakness record
    # carries only the digest and slice that name the coverage entry it
    # belongs to, so a document with thousands of findings does not repeat
    # them on each.
    document_rules = _document_rules(document)
    coverage_records = _coverage_records(document)
    review_rules = _review_rule_ids(document)
    below = document.get("findings_below_min_confidence")
    suppressed_count, suppressed_shown = _suppressed(document)
    document_facts: Dict[str, Any] = {
        "documentRules": document_rules,
        "minConfidence": as_str(document.get("min_confidence")),
        "findingsBelowMinConfidence": below
        if isinstance(below, int) and not isinstance(below, bool)
        else None,
        "suppressedCount": suppressed_count,
    }
    if suppressed_shown:
        document_facts["suppressed"] = suppressed_shown
    # One binary is one build, so at most one component ships it. When the
    # name match (no install path names the binary) finds several, the
    # records are attributed to all of them for the review's evidence, and
    # say so; a join that needs the one owner (an advisory's corroboration)
    # reads that and takes none.
    owner_caveats: Tuple[EvidenceCaveat, ...] = ()
    if len(purls) > 1:
        owner_caveats = (
            EvidenceCaveat(
                kind="attributed",
                detail=(
                    f"the binary {binary_relative} matches {len(purls)} components by name "
                    f"({', '.join(sorted(purls))}) and no install path names its owner; its "
                    "findings belong to one of them and corroborate no advisory"
                ),
            ),
        )

    records = []
    dropped: List[str] = []
    for index, item in enumerate(findings or []):
        problem = finding_problem(item)
        if problem:
            dropped.append(f"finding {index}: {problem}")
            continue
        function = _function_of(item)
        name = _real_name(function.get("name"), function.get("start"))
        offset = _offset_of(item.get("address"))
        rule_id = as_str(item.get("rule_id")) or ""
        finding_binary = _binary_of(item, binary_block)
        slice_index, slice_arch = _slice_of(finding_binary)
        attributes: Dict[str, Any] = {
            "rule": rule_id,
            "cwe": item.get("cwe"),
            "severity": as_str(item.get("severity")),
            "confidence": as_str(item.get("confidence")),
            "title": as_str(item.get("title")),
            "fingerprint": as_str(item.get("fingerprint")),
            "findingId": as_str(item.get("finding_id")),
            "address": as_str(item.get("address")) or item.get("address") or _section_place(item),
            "offset": offset,
            "functionIdentity": _identity_of(item),
            "functionStart": as_str(function.get("start")),
            "architecture": as_str(finding_binary.get("architecture")) or slice_arch,
            "sha256": as_str(finding_binary.get("sha256")),
            "slice": slice_index,
        }
        if len(purls) > 1:
            attributes["ownerAmbiguous"] = True
        if rule_id in review_rules:
            attributes["review"] = True
        if name:
            attributes["function"] = name
        source_block = item.get("source")
        if isinstance(source_block, dict):
            source_file = as_str(source_block.get("file"))
            if source_file:
                attributes["sourceFile"] = paths.redact(source_file)
                attributes["sourceLine"] = as_int_or_none(source_block.get("line"))
                attributes["sourceColumn"] = as_int_or_none(source_block.get("column"))
        trace = as_list(item.get("trace"))
        roles = [
            role for step in trace if isinstance(step, dict) and (role := as_str(step.get("role")))
        ]
        if roles:
            attributes["traceRoles"] = roles
        record = build_record(
            source=source,
            producer=producer_block,
            kind="weakness",
            discriminator=as_str(item.get("fingerprint")) or "",
            purls=tuple(purls),
            component_ref=component_ref,
            locations=(EvidenceLocation(file=binary_relative, method=name),),
            path=_trace_path(trace),
            confidence=as_str(item.get("confidence")) or None,
            attributes=attributes,
            caveats=owner_caveats,
        )
        records.append(record)
    caveats: List[EvidenceCaveat] = []
    total = len(findings or [])
    if dropped:
        caveats.append(
            EvidenceCaveat(
                kind="record-skipped",
                detail=(
                    f"{len(dropped)} of {total} blint memory-safety finding(s) could not be "
                    f"read and were dropped; the first: {dropped[0]}"
                ),
            )
        )
    if dropped and not records:
        return AdapterResult(
            status=STATUS_NOT_ASSESSED,
            reason=(
                "the blint memory-safety findings were not assessed: none of the "
                f"{total} finding(s) could be read ({dropped[0]})"
            ),
            caveats=caveats,
        )
    # One coverage record per document, findings or not: a binary blint
    # assessed and found nothing in still states which rules ran over it
    # and what it counted, and a binary it did not assess states that too.
    # Without it the evidence store would hold nothing about a clean or
    # unassessed binary, and no reader could tell the two apart.
    slice_indexes = ",".join(
        str(entry.get("slice")) for entry in coverage_records if entry.get("slice") is not None
    )
    records.append(
        build_record(
            source=source,
            producer=producer_block,
            kind="annotation",
            discriminator=(
                f"{as_str(binary_block.get('sha256')) or binary_relative}:{slice_indexes}"
            ),
            purls=tuple(purls),
            component_ref=component_ref,
            locations=(EvidenceLocation(file=binary_relative),),
            attributes={
                "inventory": COVERAGE_MARKER,
                "binary": binary_relative,
                "sha256": as_str(binary_block.get("sha256")),
                "architecture": as_str(binary_block.get("architecture")),
                "coverage": coverage_records,
                **document_facts,
            },
        )
    )
    # What the document says it left out rides on the result, for the
    # analyzer entry, and on every record, so a finding of a run that was
    # cut short never reads as the whole story.
    for gap in coverage_gaps(document, source_root):
        detail = f"blint memory-safety: {gap}"
        caveats.append(EvidenceCaveat(kind="coverage-gap", detail=detail))
        for record in records:
            add_caveat(record, "coverage-gap", detail)
    return AdapterResult(status="completed", records=records, caveats=caveats)


def _binary_label(record: Any, paths: SourcePaths) -> str:
    """The name a coverage record's binary is stated by: its path relative
    to the source root, or its file name when no relative form exists."""
    binary = as_dict(record.get("binary")) if isinstance(record, dict) else {}
    path = as_str(binary.get("path")) if isinstance(binary, dict) else None
    relative = paths.relative(path) if path else None
    return relative or (path.rsplit("/", 1)[-1] if path else "the binary")


def coverage_gaps(report, source_root: Optional[str] = None) -> List[str]:
    """The not-assessed reasons one memory-safety document states about its
    own run, as sentences the caller records as not-assessed entries.

    A binary whose coverage names no rule that ran had no memory-safety
    rule to assess it: that is the statement, whatever the findings say,
    and a run with an empty rule registry writes it for every binary it
    parsed. Each ``not_assessed`` entry of the coverage record states its
    own reason (a binary the instruction models do not cover, the
    functions a budget cut off); the entries past the cap are counted by
    reason with the counts blint already gives, so a large binary states
    its gaps without flooding the scan.
    """
    document = report if isinstance(report, dict) else None
    if document is None:
        return []
    paths = SourcePaths([source_root])
    gaps: List[str] = []
    coverage = document.get("coverage")
    records = (
        [record for record in coverage if isinstance(record, dict)]
        if isinstance(coverage, list)
        else []
    )
    if not records:
        # Without a coverage record nothing says which rules ran or which
        # functions were read, so an empty findings list is no clean run.
        binary = as_dict(document.get("binary"))
        name = (as_str(binary.get("path")) or "the binary").replace("\\", "/").rsplit("/", 1)[-1]
        gaps.append(
            f"the document carries no coverage record for {name}; its memory safety "
            "is not assessed"
        )
    for record in records:
        label = _binary_label(record, paths)
        rules_run = record.get("rules_run")
        if not isinstance(rules_run, list):
            gaps.append(
                f"the coverage record of {label} names no rules that ran; its memory "
                "safety is not assessed"
            )
        elif not rules_run:
            gaps.append(
                f"no memory-safety rule ran over {label}; the binary's memory safety "
                "is not assessed"
            )
        entries = [entry for entry in record.get("not_assessed") or [] if isinstance(entry, dict)]
        for entry in entries[:_MAX_NOT_ASSESSED_STATEMENTS]:
            reason = as_str(entry.get("reason")) or "not assessed"
            detail = as_str(entry.get("detail"))
            name = as_str(entry.get("name"))
            if entry.get("scope") == "rule":
                # The rule did not run over this binary; every function the
                # other rules cover was still read.
                sentence = f"rule {name or 'unnamed'} did not run over {label}: {reason}"
                if detail:
                    sentence = f"{sentence} ({detail})"
                gaps.append(sentence)
                continue
            where = f"function {name}" if name and entry.get("scope") == "function" else label
            sentence = f"{where} was not assessed: {reason}"
            if detail:
                sentence = f"{sentence} ({detail})"
            gaps.append(sentence)
        rest = entries[_MAX_NOT_ASSESSED_STATEMENTS:]
        if rest:
            reasons = sorted({as_str(entry.get("reason")) or "not assessed" for entry in rest})
            gaps.append(
                f"{len(rest)} more place(s) in {label} were not assessed ({', '.join(reasons)})"
            )
    return gaps


__all__ = [
    "COVERAGE_MARKER",
    "MEMSAFE_SUFFIX",
    "PRODUCER_NAME",
    "coverage_gaps",
    "extract",
    "finding_problem",
]
