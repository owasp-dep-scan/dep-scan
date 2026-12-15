"""Conversion of memory-safety evidence records into dep-scan findings.

Five producers feed this converter, and they become two shapes of finding.

The weakness records (one per finding of the producer's memory-safety
analysis) become defect findings of the ``memory-safety`` category: the rule
id, the CWE as the integer it names, the severity and confidence the
producer reported, the message as the title, the finding's place (the file
and line for the source analyzers, the binary and instruction offset for
blint) with the function it sits in, and the flow or trace as the record's
witness path. The id is the ``dsf1`` fingerprint over the category, the
rule, the component set, the place, the function and the API or function
names the adapter kept in the record's attributes; the producer's own
line-free fingerprint rides beside it in the finding's evidence as
``<producer>/memorySafety/v1=<fingerprint>``, so a reader can pair the
finding back to the producer's SARIF without adopting its recipe as
dep-scan's. Two distinct producer findings can agree on every one of those
inputs (two frees of one pointer in one function); the producer tells them
apart with its own fingerprint, and the second and later ones add an
``occurrence/<n>`` symbol to their ``dsf1`` inputs, counted in the
producer's output order, so every finding keeps its own id. The first keeps
the id it had without the symbol, and no other category's ids change. A
finding the instances of one C++ template share carries the instance list
as an ``atom:instances`` property; dep-scan never groups or splits what a
producer grouped.

The unsafe-boundary inventory records (:mod:`analysis_lib.evidence.adapters.boundaries`)
become one informational finding per component and producer: the
producer's boundary rule id, severity ``info``, an id over the category,
the rule and the purl alone, the kinds, counts, golem call sites and the
not-assessed cgo category in the properties, and the locations the
producer gave. A record the ``unsafe-boundary`` marker does not name is
another producer's annotation and stays out.

Every finding's coverage is ``assessed``: the analysis ran and reported.
The coverage caveats the records carry (files atom's parse report left out,
a budget a run hit) become coverage reasons, so a finding never reads as
the whole story when the run behind it was incomplete.
"""

from typing import Any, Dict, Iterable, List, Mapping, Optional

from analysis_lib.evidence import Evidence
from analysis_lib.findings.exploitability import (
    BINARY_SYMBOLS_EVIDENCE_PREFIX,
    is_binary_facts_record,
)
from analysis_lib.findings.fingerprint import finding_fingerprint
from analysis_lib.findings.model import (
    Coverage,
    CoverageReason,
    Finding,
    FindingProperty,
    Location,
    Producer,
)
from analysis_lib.purls import comparable_purl

#: The capability a memory-safety finding's coverage names, as the doctor
#: names it.
MEMORY_SAFETY_CAPABILITY = "memory-safety"

#: The record caveat kinds that mean the run behind the finding did not
#: cover everything it was asked to.
_COVERAGE_CAVEAT_KINDS = ("coverage-gap", "budget", "timeout")

_SEVERITIES = ("critical", "high", "medium", "low", "info")
_CONFIDENCES = ("high", "medium", "low")

_ATOM_EVIDENCE_PREFIX = "atom/memorySafety/v1="

#: The producers whose findings the shared contract carries; their evidence
#: strings spell the recipe with the producer's own name.
CONTRACT_PRODUCERS = ("rusi", "golem", "kosi")

#: The attribute the boundary records carry, and the rule id prefix each
#: producer's inventory findings use.
_BOUNDARY_MARKER = "unsafe-boundary"
_BOUNDARY_RULES = {
    "golem": "MS-BOUNDARY-GOLEM",
    "rusi": "MS-BOUNDARY-RUSI",
    "kosi": "MS-BOUNDARY-KOSI",
}


def _coverage(record: Evidence) -> Coverage:
    """The finding's coverage from the record's caveats: ``assessed``, with
    one reason per caveat that names a gap the run hit."""
    reasons = [
        CoverageReason(
            capability=MEMORY_SAFETY_CAPABILITY, reason=caveat.kind, detail=caveat.detail
        )
        for caveat in record.caveats or []
        if caveat.kind in _COVERAGE_CAVEAT_KINDS
    ]
    return Coverage(state="assessed", reasons=reasons or None)


def _cwe_int(value) -> Optional[int]:
    """The integer CWE the record carries: the number the shared contract
    and blint write as given, or the number of the ``CWE-<number>`` string
    atom writes. A dropped CWE is a defect in the record, not a reason to
    drop the finding: the rule id still identifies it."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = str(value or "").strip().upper()
    if text.startswith("CWE-") and text[4:].isdigit():
        return int(text[4:])
    return None


def _weakness_symbols(record: Evidence, occurrence: int = 0) -> List[str]:
    """The ``dsf1`` symbols of one weakness record: the API names the
    adapter kept, and for the second and later finding that shares every
    other input, its ``occurrence/<n>`` ordinal."""
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    api_names = attributes.get("apiNames")
    symbols = [str(name) for name in api_names] if isinstance(api_names, list) else []
    if occurrence:
        symbols.append(f"occurrence/{occurrence}")
    return symbols


def _evidence_prefix(producer_name: str) -> Optional[str]:
    """The evidence string prefix that names the producer's own fingerprint
    recipe, or None for a producer this converter does not handle."""
    if producer_name == "atom":
        return _ATOM_EVIDENCE_PREFIX
    if producer_name == "blint":
        return "blint/memorySafety/v1="
    if producer_name in CONTRACT_PRODUCERS:
        return f"{producer_name}/memorySafety/v1="
    return None


def _weakness_finding(record: Evidence, occurrence: int = 0) -> Optional[Finding]:
    """The defect finding of one weakness record; ``occurrence`` is
    its ordinal among the distinct findings that share its other
    fingerprint inputs."""
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    producer_name = record.producer.name
    prefix = _evidence_prefix(producer_name)
    if prefix is None:
        return None
    rule = str(attributes.get("rule") or "").strip()
    if not rule:
        return None
    file = record.locations[0].file if record.locations else ""
    function = str(attributes.get("function") or "")
    components = sorted(record.subject.purls)
    column = attributes.get("column")
    if producer_name == "blint":
        # The binary is the place the finding applies to, at the
        # instruction offset the record kept, not a source position.
        offset = attributes.get("offset")
        location = Location(
            binary=file,
            offset=offset if isinstance(offset, int) and not isinstance(offset, bool) else None,
            function=function or None,
        )
    else:
        location = Location(
            file=file,
            line=record.locations[0].line,
            column=column if isinstance(column, int) and not isinstance(column, bool) else None,
            function=function or None,
        )
    properties = []
    kind = attributes.get("kind")
    if kind:
        kind_name = "atom:kind" if producer_name == "atom" else f"{producer_name}:kind"
        properties.append(FindingProperty(name=kind_name, value=str(kind)))
    coverage_reasons = None
    if producer_name == "blint":
        # The trace roles blint proved the defect with, the function's
        # stable identity and the slice the finding sits in ride as
        # properties: the location names the binary and the offset, and
        # none of dsf1's inputs change for carrying them.
        roles = attributes.get("traceRoles")
        if isinstance(roles, list) and roles:
            properties.append(
                FindingProperty(name="blint:trace", value=" > ".join(str(r) for r in roles))
            )
        identity = attributes.get("functionIdentity")
        if identity:
            properties.append(FindingProperty(name="blint:functionIdentity", value=str(identity)))
        slice_index = attributes.get("slice")
        if isinstance(slice_index, int) and not isinstance(slice_index, bool):
            properties.append(FindingProperty(name="blint:slice", value=str(slice_index)))
        # When blint's debug information named the source position, the
        # finding carries it as a property beside the binary place, so a
        # path join can use the file and line. When it named none (a
        # stripped binary), the finding says its reach join can use the
        # function name only, instead of leaving the absence silent.
        source_file = attributes.get("sourceFile")
        if source_file:
            source_text = str(source_file)
            if isinstance(attributes.get("sourceLine"), int):
                source_text += f":{attributes['sourceLine']}"
                if isinstance(attributes.get("sourceColumn"), int):
                    source_text += f":{attributes['sourceColumn']}"
            properties.append(FindingProperty(name="blint:source", value=source_text))
        else:
            coverage_reasons = [
                CoverageReason(
                    capability=MEMORY_SAFETY_CAPABILITY,
                    reason="coverage-gap",
                    detail=(
                        "blint named no source position for this finding; a reach "
                        "join for it can use the function name only"
                    ),
                )
            ]
    if producer_name == "atom" and attributes.get("instances"):
        properties.append(
            FindingProperty(
                name="atom:instances",
                value=", ".join(str(v) for v in attributes.get("instances", [])),
            )
        )
    coverage = _coverage(record)
    if coverage_reasons:
        coverage = Coverage(
            state=coverage.state, reasons=list(coverage.reasons or []) + coverage_reasons
        )
    finding = Finding(
        id=finding_fingerprint(
            "memory-safety",
            rule,
            components,
            file=file,
            function=function,
            symbols=_weakness_symbols(record, occurrence),
        ),
        category="memory-safety",
        rule=rule,
        title=str(attributes.get("message") or attributes.get("title") or "") or rule,
        severity=attributes.get("severity")
        if attributes.get("severity") in _SEVERITIES
        else "unknown",
        coverage=coverage,
        producer=Producer(name=producer_name, version=record.producer.version),
        confidence=attributes.get("confidence")
        if attributes.get("confidence") in _CONFIDENCES
        else None,
        cwes=[cwe] if (cwe := _cwe_int(attributes.get("cwe"))) else None,
        components=components or None,
        locations=[location] if file else None,
        evidence=[f"{prefix}{attributes.get('fingerprint')}"]
        if attributes.get("fingerprint")
        else None,
        properties=properties or None,
    )
    return finding


def _symbol_hit(names: Iterable[Any], function: str) -> bool:
    """Whether the function's symbol is among the binary's symbol names:
    the exact name, or either spelling before the first parenthesis of a
    demangled signature, each also with the one leading underscore the
    Mach-O format puts on every C symbol (``_zcalloc`` for a function
    ``zcalloc``). A mangled name that carries none of these spellings is
    no hit: the join never guesses through an encoding it cannot read.
    """
    want = str(function).strip()
    base = want.split("(", 1)[0].strip()
    for name in names or []:
        name = str(name or "").strip()
        if not name:
            continue
        head = name.split("(", 1)[0].strip()
        for spelling in (want, base):
            if not spelling:
                continue
            # Mach-O adds one underscore in front of the C name; a name that
            # already starts with one (``_helper``) is ``__helper`` there,
            # and the symbol ``helper`` is a different function.
            bare = "_" + spelling
            if name == spelling or head == spelling or name == bare or head == bare:
                return True
    return False


def _facts_by_purl(records: Iterable[Evidence]) -> Dict[str, List[Evidence]]:
    """The per-binary facts records blint wrote, by the comparable purl
    each one speaks for. A facts record of a component no finding names is
    kept too: the join looks up by purl, not by the finding's order."""
    index: Dict[str, List[Evidence]] = {}
    for record in records or []:
        if not is_binary_facts_record(record):
            continue
        for purl in record.subject.purls:
            index.setdefault(comparable_purl(purl), []).append(record)
    return index


def _link_shipped_binary(
    record: Evidence, finding: Finding, facts_index: Dict[str, List[Evidence]]
) -> Finding:
    """The finding of an atom weakness record, with the binary the same
    component ships as linked in when the record's function is one the
    binary's symbol names carry.

    A hit adds the binary's digest as the finding's evidence
    (``blint/binarySymbols/v1=<sha256>``) and the binary's path as a
    ``blint:binary`` property: the path, the digest and the names are
    blint's, and the match is the exact function name, its spelling
    before the first parenthesis of a demangled name, or either with
    the leading underscore the Mach-O format adds. A binary whose
    symbol table is stripped or cut short cannot tell whether the function
    is in it, which becomes a coverage reason on the finding instead, and
    the finding's presence stays what atom's record gave.
    """
    attributes = record.attributes if isinstance(record.attributes, Mapping) else {}
    function = str(attributes.get("function") or "").strip()
    if not function or not record.subject.purls:
        return finding
    linked: List[Evidence] = []
    seen_purls = set()
    for purl in record.subject.purls:
        key = comparable_purl(purl)
        if key in seen_purls:
            continue
        seen_purls.add(key)
        linked.extend(facts for facts in facts_index.get(key, []) if facts not in linked)
    if not linked:
        return finding
    evidence = list(finding.evidence or [])
    properties = list(finding.properties or [])
    reasons = list(finding.coverage.reasons or [])
    for facts in linked:
        facts_attributes = facts.attributes if isinstance(facts.attributes, Mapping) else {}
        symbols = facts_attributes.get("symbols")
        symbols = symbols if isinstance(symbols, Mapping) else {}
        binary = facts.locations[0].file if facts.locations else ""
        names = symbols.get("names") if isinstance(symbols.get("names"), list) else []
        if _symbol_hit(names or [], function):
            digest = facts_attributes.get("sha256")
            if digest:
                marker = f"{BINARY_SYMBOLS_EVIDENCE_PREFIX}{digest}"
                if marker not in evidence:
                    evidence.append(marker)
            if binary and not any(
                p.name == "blint:binary" and p.value == binary for p in properties
            ):
                properties.append(FindingProperty(name="blint:binary", value=binary))
            continue
        stripped = symbols.get("stripped") is True
        complete = symbols.get("complete") is False
        if not stripped and not complete:
            continue
        causes = []
        if stripped:
            causes.append("is stripped")
        if complete:
            causes.append("its symbol list is not the whole table")
        detail = (
            f"the binary {binary or 'the component ships as'} {' and '.join(causes)}; "
            f"whether the function {function} is in it is not assessed"
        )
        reason = CoverageReason(
            capability=MEMORY_SAFETY_CAPABILITY, reason="coverage-gap", detail=detail
        )
        if reason not in reasons:
            reasons.append(reason)
    if evidence and finding.evidence != evidence:
        finding.evidence = evidence
    if properties and finding.properties != properties:
        finding.properties = properties
    if reasons:
        finding.coverage = Coverage(state=finding.coverage.state, reasons=reasons)
    return finding


def _call_site_text(site: dict) -> str:
    """One golem call-site record as text: the place, the C symbol, golem's
    confidence and each argument's shape, owner and pinned state, for
    example ``nativedep/shim.go:31 C.consume (high): arg0 shape=untyped
    owner=go``."""
    text = str(site.get("file") or "")
    if site.get("line"):
        text += f":{site['line']}"
    if site.get("symbol"):
        text += f" {site['symbol']}"
    if site.get("confidence"):
        text += f" ({site['confidence']})"
    parts = []
    for argument in site.get("arguments") or []:
        if not isinstance(argument, dict):
            continue
        words = [f"arg{argument['index']}" if "index" in argument else "arg"]
        for key in ("shape", "owner"):
            if argument.get(key):
                words.append(f"{key}={argument[key]}")
        if isinstance(argument.get("pinned"), bool):
            words.append(f"pinned={'true' if argument['pinned'] else 'false'}")
        parts.append(" ".join(words))
    if parts:
        text += ": " + "; ".join(parts)
    return text


def _boundary_finding(record: Evidence) -> Optional[Finding]:
    """The informational inventory finding of one boundary record.

    The id is the ``dsf1`` fingerprint over the category, the producer's
    rule and the component's purl, and nothing else: a component has one
    inventory finding per producer, whichever site the producer names
    first. golem's call-site confidence (``textual`` or ``high``) is not one
    of the finding schema's confidence values, so it stays in the
    ``boundary:confidence`` property and the finding states no confidence.
    """
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    producer_name = record.producer.name
    rule = _BOUNDARY_RULES.get(producer_name)
    if not rule:
        return None
    components = sorted(record.subject.purls)
    locations = [
        Location(file=location.file, line=location.line, function=location.method)
        for location in record.locations or []
        if location.file
    ]
    properties = []
    kinds = attributes.get("kinds")
    if isinstance(kinds, list) and kinds:
        properties.append(FindingProperty(name="boundary:kinds", value=", ".join(kinds)))
    counts = attributes.get("counts")
    if isinstance(counts, dict):
        for name in sorted(counts):
            properties.append(
                FindingProperty(name=f"boundary:count:{name}", value=str(counts[name]))
            )
    for name, key in (
        ("boundary:confidence", "confidence"),
        ("boundary:cgoBuildInputs", "cgoBuildInputs"),
        ("boundary:notAssessed", "notAssessed"),
        ("boundary:sitesOmitted", "sitesOmitted"),
    ):
        value = attributes.get(key)
        if value:
            properties.append(
                FindingProperty(
                    name=name,
                    value=", ".join(str(v) for v in value)
                    if isinstance(value, list)
                    else str(value),
                )
            )
    for site in attributes.get("callSites") or []:
        if isinstance(site, dict) and site.get("file"):
            properties.append(
                FindingProperty(name="boundary:callSite", value=_call_site_text(site))
            )
    finding = Finding(
        id=finding_fingerprint("memory-safety", rule, components),
        category="memory-safety",
        rule=rule,
        title=str(attributes.get("title") or "") or rule,
        severity="info",
        coverage=_coverage(record),
        producer=Producer(name=producer_name, version=record.producer.version),
        components=components or None,
        locations=locations or None,
        properties=properties or None,
    )
    return finding


def findings_from_memory_safety_records(records: Optional[Iterable[Evidence]]) -> List[Finding]:
    """The findings of the memory-safety records the evidence adapters made.

    The weakness records of the source analyzers (atom, and the rusi, golem
    and kosi plugins through the shared contract) become the defect
    findings; the boundary inventory records (the ones carrying the
    ``unsafe-boundary`` marker) become the informational per-component
    findings. An atom weakness record whose component ships as a binary
    the blint facts carry, and whose function is one the binary's symbol
    names carry, is linked to that binary: the finding cites the binary's
    digest as its evidence, and a binary that cannot tell (stripped, or a
    cut symbol list) becomes a coverage reason. A record of another kind
    is not this converter's to say, and a weakness record whose attributes
    carry no rule id is counted as a defect in the record, not silently
    dropped: it is skipped, and the count of the skipped ones is what the
    caller's analyzer entry states.
    """
    findings: List[Finding] = []
    seen = set()
    #: The findings already converted, by their producer's own identity, so
    #: a record that arrives twice is one finding.
    weakness_seen = set()
    #: How many distinct findings each base id was given so far, per
    #: producer, since two producers can spell the same rule id.
    occurrences: Dict[str, int] = {}
    all_records = list(records or [])
    facts_index = _facts_by_purl(all_records)
    for record in all_records:
        if record.kind == "weakness" and _evidence_prefix(record.producer.name):
            identity = _weakness_identity(record)
            if identity in weakness_seen:
                continue
            weakness_seen.add(identity)
            finding = _weakness_finding(record)
            if finding is not None:
                occurrence = occurrences.get(finding.id, 0)
                occurrences[finding.id] = occurrence + 1
                if occurrence:
                    finding = _weakness_finding(record, occurrence)
            if finding is not None and record.producer.name == "atom":
                finding = _link_shipped_binary(record, finding, facts_index)
        elif (
            record.kind == "annotation"
            and record.producer.name in _BOUNDARY_RULES
            and isinstance(record.attributes, dict)
            and record.attributes.get("inventory") == _BOUNDARY_MARKER
        ):
            finding = _boundary_finding(record)
        else:
            continue
        if finding is None or finding.id in seen:
            continue
        seen.add(finding.id)
        findings.append(finding)
    return findings


def _weakness_identity(record: Evidence):
    """What makes one weakness finding itself: the producer's fingerprint,
    the components and the file, and for every producer but atom (whose
    fingerprint counts the findings that share its other inputs) the line
    and the binary offset as well. A record without the producer's
    fingerprint falls back to its own id."""
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    fingerprint = str(attributes.get("fingerprint") or "")
    if not fingerprint:
        return ("record", record.id)
    file = record.locations[0].file if record.locations else ""
    if record.producer.name == "atom":
        return ("atom", fingerprint, tuple(sorted(record.subject.purls)), file)
    # The other producers' fingerprints leave the position out and do not
    # count findings that share their other inputs (two calls to one API in
    # one function), so the line, or the instruction offset of a binary
    # finding, keeps those apart; a record read twice agrees on both.
    line = record.locations[0].line if record.locations else None
    offset = attributes.get("offset")
    return (
        record.producer.name,
        fingerprint,
        tuple(sorted(record.subject.purls)),
        file,
        line,
        offset if isinstance(offset, int) and not isinstance(offset, bool) else None,
    )
