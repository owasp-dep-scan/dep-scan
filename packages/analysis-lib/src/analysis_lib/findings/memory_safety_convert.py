"""Conversion of memory-safety evidence records into dep-scan findings.

Two producers feed this converter, and they become two shapes of finding.

atom's ``weakness`` records (one per finding of the ``memory-safety``
command) become defect findings of the ``memory-safety`` category: the rule
id, the CWE as the integer the ``CWE-<number>`` string names, the severity
and confidence atom reported, the message as the title, the finding's file
and line with the function it sits in, and the flow as the record's witness
path. The id is the ``dsf1`` fingerprint over the category, the rule, the
component set, the file, the function and the memory-operation call names
the adapter kept in the record's attributes; atom's own line-free
fingerprint rides beside it in the finding's evidence as
``atom/memorySafety/v1=<fingerprint>``, so a reader can match the finding
back to atom's SARIF without adopting atom's recipe as dep-scan's. Two
distinct atom findings can agree on every one of those inputs (two frees of
one pointer in one function); atom tells them apart with its own
fingerprint, and the second and later ones add an ``occurrence/<n>`` symbol
to their ``dsf1`` inputs, counted in atom's output order, so every atom
finding keeps its own id. The first keeps the id it had without the
symbol, and no other category's ids change. A
finding the instances of one C++ template share carries the instance list
as an ``atom:instances`` property; dep-scan never groups or splits what
atom grouped.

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

from typing import Dict, Iterable, List, Optional

from analysis_lib.evidence import Evidence
from analysis_lib.findings.fingerprint import finding_fingerprint
from analysis_lib.findings.model import (
    Coverage,
    CoverageReason,
    Finding,
    FindingProperty,
    Location,
    Producer,
)

#: The capability a memory-safety finding's coverage names, as the doctor
#: names it.
MEMORY_SAFETY_CAPABILITY = "memory-safety"

#: The record caveat kinds that mean the run behind the finding did not
#: cover everything it was asked to.
_COVERAGE_CAVEAT_KINDS = ("coverage-gap", "budget", "timeout")

_SEVERITIES = ("critical", "high", "medium", "low", "info")
_CONFIDENCES = ("high", "medium", "low")

_ATOM_EVIDENCE_PREFIX = "atom/memorySafety/v1="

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
        CoverageReason(capability=MEMORY_SAFETY_CAPABILITY, reason=caveat.kind, detail=caveat.detail)
        for caveat in record.caveats or []
        if caveat.kind in _COVERAGE_CAVEAT_KINDS
    ]
    return Coverage(state="assessed", reasons=reasons or None)


def _cwe_int(value) -> Optional[int]:
    """The integer of atom's ``CWE-<number>`` string, or None when the
    string does not name one. A dropped CWE is a defect in the record, not
    a reason to drop the finding: the rule id still identifies it."""
    text = str(value or "").strip().upper()
    if text.startswith("CWE-") and text[4:].isdigit():
        return int(text[4:])
    return None


def _atom_symbols(record: Evidence, occurrence: int = 0) -> List[str]:
    """The ``dsf1`` symbols of one atom record: the memory-operation call
    names, and for the second and later finding that shares every other
    input, its ``occurrence/<n>`` ordinal."""
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    api_names = attributes.get("apiNames")
    symbols = [str(name) for name in api_names] if isinstance(api_names, list) else []
    if occurrence:
        symbols.append(f"occurrence/{occurrence}")
    return symbols


def _atom_finding(record: Evidence, occurrence: int = 0) -> Optional[Finding]:
    """The defect finding of one atom weakness record; ``occurrence`` is
    its ordinal among the distinct findings that share its other
    fingerprint inputs."""
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    rule = str(attributes.get("rule") or "").strip()
    if not rule:
        return None
    file = record.locations[0].file if record.locations else ""
    function = str(attributes.get("function") or "")
    components = sorted(record.subject.purls)
    finding = Finding(
        id=finding_fingerprint(
            "memory-safety",
            rule,
            components,
            file=file,
            function=function,
            symbols=_atom_symbols(record, occurrence),
        ),
        category="memory-safety",
        rule=rule,
        title=str(attributes.get("message") or "") or rule,
        severity=attributes.get("severity")
        if attributes.get("severity") in _SEVERITIES
        else "unknown",
        coverage=_coverage(record),
        producer=Producer(name="atom", version=record.producer.version),
        confidence=attributes.get("confidence")
        if attributes.get("confidence") in _CONFIDENCES
        else None,
        cwes=[cwe] if (cwe := _cwe_int(attributes.get("cwe"))) else None,
        components=components or None,
        locations=[
            Location(file=file, line=record.locations[0].line, function=function or None)
        ]
        if file
        else None,
        evidence=[f"{_ATOM_EVIDENCE_PREFIX}{attributes.get('fingerprint')}"]
        if attributes.get("fingerprint")
        else None,
        properties=(
            [
                FindingProperty(name="atom:kind", value=str(attributes.get("kind"))),
                *(
                    [
                        FindingProperty(
                            name="atom:instances",
                            value=", ".join(str(v) for v in attributes.get("instances", [])),
                        )
                    ]
                    if attributes.get("instances")
                    else []
                ),
            ]
            or None
        ),
    )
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

    atom's weakness records become the defect findings; the boundary
    inventory records (the ones carrying the ``unsafe-boundary`` marker)
    become the informational per-component findings. A record of another
    kind or producer is not this converter's to say, and a weakness record
    whose attributes carry no rule id is counted as a defect in the record,
    not silently dropped: it is skipped, and the count of the skipped ones
    is what the caller's analyzer entry states.
    """
    findings: List[Finding] = []
    seen = set()
    #: The atom findings already converted, by atom's own identity, so a
    #: record that arrives twice is one finding.
    atom_seen = set()
    #: How many distinct atom findings each base id was given so far.
    atom_occurrences: Dict[str, int] = {}
    for record in records or []:
        if record.kind == "weakness" and record.producer.name == "atom":
            identity = _atom_identity(record)
            if identity in atom_seen:
                continue
            atom_seen.add(identity)
            finding = _atom_finding(record)
            if finding is not None:
                occurrence = atom_occurrences.get(finding.id, 0)
                atom_occurrences[finding.id] = occurrence + 1
                if occurrence:
                    finding = _atom_finding(record, occurrence)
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


def _atom_identity(record: Evidence):
    """What makes one atom finding itself: atom's fingerprint (which counts
    the findings that share its other inputs), the components and the
    file. A record without atom's fingerprint falls back to its own id."""
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    fingerprint = str(attributes.get("fingerprint") or "")
    if not fingerprint:
        return ("record", record.id)
    file = record.locations[0].file if record.locations else ""
    return ("atom", fingerprint, tuple(sorted(record.subject.purls)), file)
