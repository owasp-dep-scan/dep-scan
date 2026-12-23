"""The memory-safety posture view: facts per component and per binary.

The document :func:`posture` builds is a table of facts with the producer
of each fact and the evidence path it rests on, plus an explicit
not-assessed list. It is never a score, a percentage of safe code or a
ranking of components: counts of one producer's findings sit beside the
counts of another's, and what no producer reported is listed as not
assessed, naming the upstream issue that would carry the fact.

Facts available today: defect findings by producer, rule, CWE and
confidence (blint's API reviews shown apart as reviews, the way blint
counts them apart from precision), the unsafe-boundary inventory counts
with the gaps the producer declared, blint's per-binary coverage (the
rules that ran, the functions analysed of the functions known, the
not-assessed reasons and counts, the findings the confidence threshold
dropped, and the rules that did not run with the precision note for
each), and blint's hardening and sanitizer facts per binary, where a
property blint omitted is not assessed, never false. Language shares,
per-package native-extension marking, fuzzing evidence and the .NET,
Python, JVM and Swift boundary inventories are facts no producer writes
yet; each appears in the not-assessed list naming its issue, once the
scan has the language or ecosystem and the producer ran, never computed
here from file names or guesses.

A state that carries no facts is never rendered as an empty table: a
missing, unreadable or empty evidence store, an analyzer that did not
complete or did not apply, a blint pipeline that was unavailable, a
document that could not be read, a binary no rule ran over and a check
that was not run each become a not-assessed row.

The same builder feeds the console tables, the HTML section, the
``report --format json`` export and the ``depscan mcp`` listing tool, so
every surface states the same facts from the same records. The console
and the HTML page render the rows :func:`view` builds, so they state the
same facts and mark the same truncations; the page lays some of them out
differently and keeps long lists collapsed. :func:`view` also groups
repeated rows for reading, which the posture document itself never does.
Nothing here runs a tool.
"""

import os
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from analysis_lib.findings.exploitability import MEMORY_SAFETY_CWES
from analysis_lib.purls import comparable_purl
from rich import box
from rich.markup import escape
from rich.table import Table

from depscan.lib.memory_safety import NATIVE_EXTS

#: The console table titles.
POSTURE_TABLE_TITLE = "Memory-safety posture"
BINARIES_TABLE_TITLE = "Memory-safety binaries (blint)"
RULES_TABLE_TITLE = "Memory-safety rules not run or off by default (blint)"
NOT_ASSESSED_TABLE_TITLE = "Memory-safety not assessed"

COMPONENTS_CAP = 200
BINARIES_CAP = 100
RULES_CAP = 100
NOT_ASSESSED_CAP = 100
EVIDENCE_SHOWN = 3
#: The most binaries one grouped rule row names before counting the rest.
RULE_BINARIES_SHOWN = 5
#: The example files a grouped parse row names on the console.
PARSE_EXAMPLES_SHOWN = 3

#: The upstream issues the not-assessed rows name, with their pages. The
#: HTML page links a reference only when it is one of these.
ISSUE_URLS = {
    f"{repository}#{number}": f"https://github.com/{owner}/{repository}/issues/{number}"
    for owner, repository, number in (
        ("cdxgen", "cdxgen", 4999),
        ("cdxgen", "cdxgen", 5000),
        ("cdxgen", "cdxgen", 5001),
        ("cdxgen", "cdxgen", 5002),
        ("owasp-dep-scan", "dosai", 172),
        ("AppThreat", "atom", 443),
        ("AppThreat", "atom", 444),
        ("AppThreat", "vulnerability-db", 332),
    )
}

#: The statements pipeline.py writes about atom's parse report: one per
#: file, with a dependency's purl in front for its own run, and one that
#: counts the files past the cap.
_PARSE_STATEMENT = re.compile(
    r"(?:(?P<purl>pkg:\S+) )?(?P<file>.+?): (?P<outcome>partial|dropped|unparsed)"
    r"(?: \((?P<message>.*)\))?",
    re.DOTALL,
)
_PARSE_REMAINDER = re.compile(
    r"(?:pkg:\S+ )?and (?P<count>\d+) more file\(s\) the parse report lists as not fully read"
)
#: The parse outcomes, the most that was read first, and the words for each.
_PARSE_OUTCOMES = (
    ("partial", "read in part"),
    ("dropped", "left out"),
    ("unparsed", "not parsed"),
)

#: The most entries the bounded walk for file kinds no analyzer reads visits.
WALK_LIMIT = 100_000
#: The most Zig paths one row lists.
ZIG_LISTED = 20

_APPLICATION = "(application)"
_ANALYSIS_FACT = "memory-safety analysis"
_EVIDENCE_FACT = "memory-safety evidence"
_RULES_FACT = "memory-safety rules"
_NOT_ASSESSED = "not assessed"

#: The boolean properties blint's review of a binary determines as
#: booleans in its ``security_properties`` block, true being the
#: protective state. The CET, fortify and stack-clash facts, which the
#: ``memory_safety`` block also states, are read separately so each
#: property appears once with one verdict.
_HARDENING_BOOLS = (
    "nx",
    "w_xor_x",
    "pie",
    "canary",
    "hardened_runtime",
    "aslr",
    "dep",
    "cfg",
)

#: Properties that describe the binary without a protective polarity:
#: ``packed`` and ``stripped`` are not mitigations, and a signature does
#: not protect memory. They are listed as stated, apart from hardening.
_DESCRIPTIVE = ("stripped", "packed", "is_signed")

#: The statuses of the ``memory_safety`` block's stack-clash entry and the
#: verdict each states.
_STACK_CLASH_STATUSES = {
    "protected": "present",
    "unprotected": "absent",
    "partial": "partial",
}

#: How many build-record facts one binary's hardening block states before
#: the rest are counted.
_BUILD_FACTS_SHOWN = 6

#: The memory-safety plugin producers and the languages whose unsafe
#: boundary inventory each one carries: the purl types that show the
#: language is in the scan, and the name the not-assessed row uses.
_BOUNDARY_PRODUCERS = (
    ("golem", ("golang",), "Go"),
    ("rusi", ("cargo",), "Rust"),
    ("kosi", ("maven", "swift"), "Kotlin, JVM and Swift"),
)

#: The ecosystems whose packages are C or C++ in the advisories the
#: affected-functions row concerns.
_NATIVE_PURL_TYPES = ("generic", "deb", "rpm", "apk", "conan", "vcpkg", "cocoapods", "alpm")


def _text(value: Any) -> Optional[str]:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _component_key(finding: Dict[str, Any]) -> str:
    components = [c for c in finding.get("components") or [] if isinstance(c, str) and c]
    return components[0] if components else _APPLICATION


def fact_key(finding: Any) -> Optional[Tuple[Any, ...]]:
    """The component fact a memory-safety finding is counted in, as
    (component, fact, producer, rule, cwes, confidence), or None for any
    other entry, an unsafe-boundary inventory included."""
    if not isinstance(finding, dict) or finding.get("category") != "memory-safety":
        return None
    stated = finding.get("producer")
    producer = str((stated if isinstance(stated, dict) else {}).get("name") or "unknown")
    rule = str(finding.get("rule") or "")
    if rule.startswith("MS-BOUNDARY-"):
        return None
    is_review = producer == "blint" and rule.startswith("BLINT-MS-API-")
    cwes = tuple(
        cwe
        for cwe in finding.get("cwes") or []
        if isinstance(cwe, int) and not isinstance(cwe, bool)
    )
    return (
        _component_key(finding),
        "review" if is_review else "defect",
        producer,
        rule,
        cwes,
        _text(finding.get("confidence")),
    )


def _row(
    fact: str, subject: str, producer: str, reason: str, issue: Optional[str] = None
) -> Dict[str, Any]:
    row: Dict[str, Any] = {
        "fact": fact,
        "subject": subject,
        "producer": producer,
        "reason": reason,
    }
    if issue:
        row["issue"] = issue
    return row


def load_records(reports_dir: Any) -> Tuple[List[Any], Optional[str]]:
    """The evidence records of a saved scan directory and, when they could
    not be read, why.

    The reason is None for a readable store, even one that holds no
    record. A directory that does not exist, a store file that is not
    there and a store that cannot be opened each give an empty list and
    the reason, so a caller states the gap instead of an empty posture.
    """
    if not reports_dir or not os.path.isdir(str(reports_dir)):
        return [], "the scan directory is not readable"
    path = os.path.join(str(reports_dir), "evidence.db")
    if not os.path.isfile(path):
        return [], "the scan directory holds no evidence store (evidence.db)"
    try:
        from analysis_lib.evidence.store import read as read_store

        return list(read_store(path)), None
    except Exception as exc:  # noqa: BLE001 - an unreadable store is stated, never clean
        return [], f"the evidence store (evidence.db) could not be read: {exc}"


def records_for_scan(reports_dir: Any) -> List[Any]:
    """The evidence records of a saved scan directory, empty when the
    store cannot be read (:func:`load_records` says why)."""
    return load_records(reports_dir)[0]


def _evidence_sources(
    records: List[Any], producer: str, rule: Optional[str], component: str
) -> List[str]:
    """The report paths of the records behind one finding group: the
    producer's records of the rule on the component (or with no component
    when the finding names none)."""
    sources: List[str] = []
    for record in records:
        if getattr(record, "producer", None) is None or record.producer.name != producer:
            continue
        attributes = record.attributes if isinstance(record.attributes, dict) else {}
        if rule is not None and attributes.get("rule") != rule and attributes.get("id") != rule:
            # Boundary counts ride on annotation records, which state
            # their rule only in the finding they became.
            if not str(rule).startswith("MS-BOUNDARY-"):
                continue
        purls = list(getattr(record.subject, "purls", None) or [])
        if component != _APPLICATION:
            if comparable_purl(component) not in {comparable_purl(p) for p in purls}:
                continue
        elif purls:
            continue
        source = _text(getattr(record, "source", None))
        if source and source not in sources:
            sources.append(source)
    return sorted(sources)


def _defect_facts(
    records: List[Any], findings: List[Dict[str, Any]]
) -> Tuple[Dict[str, List[Dict[str, Any]]], List[Dict[str, Any]]]:
    """Defect, review and unsafe-boundary facts per component, counted
    from the findings the scan built, and the not-assessed rows the
    producers declared on their boundary inventories."""
    groups: Dict[str, Dict[Any, Dict[str, Any]]] = {}
    declared: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    seen_boundaries: set = set()
    for finding in findings:
        if finding.get("category") != "memory-safety":
            continue
        component = _component_key(finding)
        producer = str((finding.get("producer") or {}).get("name") or "unknown")
        rule = str(finding.get("rule") or "")
        if rule.startswith("MS-BOUNDARY-"):
            if finding.get("id") in seen_boundaries:
                continue
            seen_boundaries.add(finding.get("id"))
            fact = groups.setdefault(component, {}).setdefault(
                ("unsafe-boundary", producer, rule),
                {
                    "fact": "unsafe-boundary",
                    "producer": producer,
                    "rule": rule,
                    "counts": {},
                    "kinds": [],
                },
            )
            confidences = fact.setdefault("_confidences", set())
            for prop in finding.get("properties") or []:
                if not isinstance(prop, dict):
                    continue
                name, value = str(prop.get("name") or ""), str(prop.get("value") or "")
                if name == "boundary:kinds":
                    for part in value.split(","):
                        part = part.strip()
                        if part and part not in fact["kinds"]:
                            fact["kinds"].append(part)
                elif name.startswith("boundary:count:"):
                    try:
                        kind = name[len("boundary:count:") :]
                        fact["counts"][kind] = fact["counts"].get(kind, 0) + int(value)
                    except ValueError:
                        continue
                elif name == "boundary:confidence" and value:
                    confidences.update(part.strip() for part in value.split(",") if part.strip())
                elif name == "boundary:sitesOmitted":
                    try:
                        fact["sitesOmitted"] = fact.get("sitesOmitted", 0) + int(value)
                    except ValueError:
                        continue
                elif name == "boundary:notAssessed" and value:
                    declared.setdefault(
                        (component, producer, value),
                        _row(
                            "unsafe-boundary inventory",
                            component,
                            producer,
                            value,
                        ),
                    )
            continue
        _component, kind, producer, rule, cwes, confidence = fact_key(finding)
        key = (kind, producer, rule, cwes, confidence)
        fact = groups.setdefault(component, {}).setdefault(
            key,
            {
                "fact": kind,
                "producer": producer,
                "rule": rule,
                "cwe": list(cwes),
                "confidence": confidence,
                "count": 0,
            },
        )
        fact["count"] += 1
    components: Dict[str, List[Dict[str, Any]]] = {}
    for component in sorted(groups):
        facts = []
        for key in sorted(
            groups[component], key=lambda item: (str(item[0]), str(item[1]), str(item[2]))
        ):
            fact = dict(groups[component][key])
            confidences = fact.pop("_confidences", None)
            if fact["fact"] == "unsafe-boundary":
                if confidences:
                    fact["confidence"] = ", ".join(sorted(confidences))
                fact["kinds"] = sorted(fact["kinds"])
            fact["evidence"] = _evidence_sources(
                records, fact["producer"], fact["rule"], component
            )
            facts.append(fact)
        components[component] = facts
    return components, [declared[key] for key in sorted(declared)]


def _state(value: Any, states: Optional[Dict[str, str]] = None) -> Optional[str]:
    """present, absent or partial for one stated value, None when it was
    not determined."""
    if states is not None:
        return states.get(value) if isinstance(value, str) else None
    if value is True:
        return "present"
    if value is False:
        return "absent"
    return None


def _hardening_facts(facts_record: Any) -> Dict[str, Any]:
    """One binary's hardening facts as stated: present, partial and absent
    apart, each property once with one verdict.

    A property the producer omitted, or stated undetermined (a
    ``not determined`` status, a declared gap), is not assessed: it
    appears in none of the other lists, never as absent. A property both
    blocks state takes the ``memory_safety`` block's verdict and falls back
    to the ``security_properties`` boolean. ``stripped``, ``packed`` and
    the signature are descriptive and listed apart, as stated."""
    attributes = facts_record.attributes if isinstance(facts_record.attributes, dict) else {}
    hardening = (
        attributes.get("hardening") if isinstance(attributes.get("hardening"), dict) else {}
    )
    security = (
        hardening.get("securityProperties")
        if isinstance(hardening.get("securityProperties"), dict)
        else {}
    )
    memory = (
        hardening.get("memorySafety") if isinstance(hardening.get("memorySafety"), dict) else {}
    )
    cet = memory.get("cet") if isinstance(memory.get("cet"), dict) else {}
    present: List[str] = []
    partial: List[str] = []
    absent: List[str] = []
    not_assessed: List[str] = []
    buckets = {"present": present, "partial": partial, "absent": absent}

    def decide(name: str, *verdicts: Optional[str]) -> None:
        for verdict in verdicts:
            if verdict in buckets:
                buckets[verdict].append(name)
                return
        not_assessed.append(name)

    for name in _HARDENING_BOOLS:
        decide(name, _state(security.get(name)))
    decide(
        "relro",
        _state(security.get("relro"), {"full": "present", "partial": "partial", "no": "absent"}),
    )
    decide(
        "cet-ibt",
        _state(cet.get("ibt")),
        _state(security.get("cet_ibt")),
    )
    decide(
        "cet-shadow-stack",
        _state(cet.get("shstk")),
        _state(security.get("cet_shadow_stack")),
    )
    fortify = memory.get("fortify")
    decide(
        "fortify",
        _state(
            fortify.get("status") if isinstance(fortify, dict) else fortify,
            {"fortified": "present", "unfortified": "absent"},
        ),
        _state(security.get("fortified")),
    )
    clash = memory.get("stack_clash_protection")
    decide(
        "stack-clash-protection",
        _state(clash.get("status") if isinstance(clash, dict) else clash, _STACK_CLASH_STATUSES),
    )
    decide("cfi", _kcfi_state(memory.get("kcfi")), _state(memory.get("cfi")))
    sanitizers = memory.get("sanitizers")
    if isinstance(sanitizers, list):
        decide("sanitizers", "present" if sanitizers else "absent")
    else:
        decide("sanitizers", None)
    properties = {
        name: security[name] for name in _DESCRIPTIVE if isinstance(security.get(name), bool)
    }
    gaps = [
        str(gap)
        for gap in hardening.get("securityPropertiesGaps") or []
        if isinstance(gap, (str, dict))
    ]
    return {
        "present": sorted(present),
        "partial": sorted(partial),
        "absent": sorted(absent),
        "notAssessed": sorted(not_assessed),
        "descriptive": dict(sorted(properties.items())),
        "gaps": gaps,
        "sanitizers": [str(s) for s in sanitizers] if isinstance(sanitizers, list) else [],
        "buildRecords": _build_record_facts(hardening.get("buildRecords")),
        "sanitizerChecks": _sanitizer_check_facts(memory.get("sanitizer_checks")),
    }


def _kcfi_state(kcfi: Any) -> Optional[str]:
    """The verdict of blint's ``kcfi`` fact: kernel control-flow integrity
    is present when blint measured trap checks in the code. A measurement
    of none, or an answer of not determined, states nothing here: the
    ``__cfi_check`` symbol (``cfi``) stays the deciding fact."""
    if not isinstance(kcfi, dict) or kcfi.get("status") != "measured":
        return None
    count = kcfi.get("check_count")
    if isinstance(count, int) and not isinstance(count, bool) and count > 0:
        return "present"
    return None


def _build_record_facts(records: Any) -> Dict[str, Dict[str, Any]]:
    """The build-record facts that state something, as name to the value
    and the source that stated it. A fact whose source is ``not
    determined`` names no value and is left out: its absence here is the
    not-assessed state, the rule the hardening lists follow."""
    if not isinstance(records, dict):
        return {}
    summary = records.get("summary") if isinstance(records.get("summary"), dict) else {}
    facts = summary.get("facts") if isinstance(summary.get("facts"), dict) else {}
    stated: Dict[str, Dict[str, Any]] = {}
    for name, fact in facts.items():
        if not isinstance(fact, dict) or fact.get("source") in (None, "not determined"):
            continue
        value = fact.get("value")
        if value is None:
            continue
        stated[str(name)] = {"value": value, "source": str(fact.get("source"))}
    return {name: stated[name] for name in sorted(stated)}


def _sanitizer_check_facts(checks: Any) -> Dict[str, Any]:
    """The sanitizer and trap checks the binary ships, as the compact
    facts the posture states: the shipped sanitizer markers, the C++
    hardening evidence and the trap counts, keeping blint's not-determined
    answers as a stated reason."""
    if not isinstance(checks, dict):
        return {}
    shipped = checks.get("shipped_sanitizers")
    facts: Dict[str, Any] = {
        "shippedSanitizers": sorted(str(name) for name in shipped)
        if isinstance(shipped, dict)
        else [],
    }
    traps = checks.get("trap_checks")
    if isinstance(traps, dict):
        if traps.get("determined") is True:
            facts["trapChecks"] = {
                "boundsChecks": traps.get("bounds_checks"),
                "overflowChecks": traps.get("overflow_checks"),
                "kcfiChecks": traps.get("kcfi_checks"),
            }
        elif traps.get("determined") is False:
            facts["trapChecksNotDetermined"] = str(traps.get("reason") or "")
    cxx = checks.get("cxx_hardening")
    if isinstance(cxx, dict) and cxx:
        facts["cxxHardening"] = sorted(str(name) for name in cxx)
    return facts


def _registered_rules() -> Optional[Dict[str, str]]:
    """The memory-safety rules the installed blint registers, by id, each
    with the precision note it states, or None when the registry cannot be
    read here (blint absent or without the memory-safety pipeline).

    An optional read: dep-scan never depends on it, and a document names
    the rules that ran, never the ones that did not, so the registry is
    the only place the rules a default run left out can come from."""
    try:
        from blint.lib.memsafe.registry import registered_rules

        registry = registered_rules()
        return {
            str(rule_id): str(getattr(rule.metadata, "precision_note", "") or "")
            for rule_id, rule in registry.items()
        }
    except Exception:  # noqa: BLE001 - an unavailable registry is stated, never guessed
        return None


def _binary_rows(records: List[Any], registry: Optional[Dict[str, str]]) -> List[Dict[str, Any]]:
    """One row per binary or slice blint stated facts or coverage about:
    the coverage summary of each slice and the hardening facts of the
    binary, each absent half stated as not assessed rather than omitted.

    The coverage annotation record carries the document-level facts (the
    rules block, the confidence floor and the count of findings below it)
    once for the document; the count is attached to the document's first
    slice only, so a column summed over slices never counts it twice."""
    rows: Dict[Any, Dict[str, Any]] = {}
    facts_by_binary: Dict[str, Any] = {}
    for record in records:
        attributes = record.attributes if isinstance(record.attributes, dict) else {}
        if not (
            record.kind == "presence"
            and record.polarity == "positive"
            and isinstance(attributes.get("symbols"), dict)
        ):
            continue
        binary = record.locations[0].file if record.locations else None
        if binary:
            facts_by_binary[binary] = record
    for record in records:
        attributes = record.attributes if isinstance(record.attributes, dict) else {}
        if record.kind != "annotation" or attributes.get("inventory") != "memory-safety-coverage":
            continue
        binary = _text(attributes.get("binary")) or _APPLICATION
        rules = (
            attributes.get("documentRules")
            if isinstance(attributes.get("documentRules"), list)
            else []
        )
        documented = {
            str(rule.get("id")): rule
            for rule in rules
            if isinstance(rule, dict) and rule.get("id")
        }
        below = attributes.get("findingsBelowMinConfidence")
        below = below if isinstance(below, int) and not isinstance(below, bool) else None
        suppressed = attributes.get("suppressedCount")
        suppressed = (
            suppressed
            if isinstance(suppressed, int) and not isinstance(suppressed, bool)
            else None
        )
        suppressed_entries = [
            item for item in attributes.get("suppressed") or [] if isinstance(item, dict)
        ]
        for position, entry in enumerate(
            item for item in attributes.get("coverage") or [] if isinstance(item, dict)
        ):
            rules_run = entry.get("rulesRun")
            rules_run = [str(rule) for rule in rules_run] if isinstance(rules_run, list) else []
            counts = (
                entry.get("notAssessedCounts")
                if isinstance(entry.get("notAssessedCounts"), dict)
                else {}
            )
            rules_not_run: List[Dict[str, str]] = []
            rules_not_run_known = True
            if rules_run:
                known: Dict[str, str] = {}
                if registry is not None:
                    known.update(registry)
                known.update(
                    {
                        rule_id: str(rule.get("precisionNote") or "")
                        for rule_id, rule in documented.items()
                    }
                )
                rules_not_run = [
                    {"id": rule_id, "precisionNote": known[rule_id]}
                    for rule_id in sorted(known)
                    if rule_id not in rules_run
                ]
                rules_not_run_known = registry is not None or any(
                    rule_id not in rules_run for rule_id in documented
                )
            # A rule the document states did not run over this binary is
            # named even when the registry and the rules block do not.
            named = {item["id"] for item in rules_not_run}
            for item in entry.get("rulesNotRunHere") or []:
                rule_id = item.get("ruleId") if isinstance(item, dict) else None
                if rule_id and rule_id not in named and rule_id not in rules_run:
                    named.add(rule_id)
                    rules_not_run.append({"id": str(rule_id), "precisionNote": ""})
            row = {
                "binary": binary,
                "components": sorted(record.subject.purls or []),
                "architecture": entry.get("architecture") or attributes.get("architecture"),
                "slice": entry.get("slice"),
                "evidence": [_text(record.source)] if _text(record.source) else [],
                "coverage": {
                    "rulesRun": rules_run,
                    "functionsKnown": entry.get("functionsKnown"),
                    "functionsAnalysed": entry.get("functionsAnalysed"),
                    "complete": entry.get("complete") is True and bool(rules_run),
                    "notAssessedCounts": {
                        str(reason): count
                        for reason, count in counts.items()
                        if isinstance(count, int) and count
                    },
                    "findingsBelowMinConfidence": below if position == 0 else None,
                    "suppressedCount": suppressed if position == 0 else None,
                    "suppressed": suppressed_entries if position == 0 else [],
                    "rulesNotRunHere": [
                        {str(key): value for key, value in item.items()}
                        for item in entry.get("rulesNotRunHere") or []
                        if isinstance(item, dict)
                    ],
                    "minConfidence": attributes.get("minConfidence"),
                    "mitigationCoverage": entry.get("mitigationCoverage"),
                    "rulesNotRun": rules_not_run,
                    "rulesNotRunKnown": rules_not_run_known,
                    "rulesRunOffDefault": [
                        {
                            "id": rule_id,
                            "precisionNote": str(documented[rule_id].get("precisionNote") or ""),
                        }
                        for rule_id in sorted(documented)
                        if rule_id in rules_run
                        and documented[rule_id].get("defaultEnabled") is False
                        and documented[rule_id].get("precisionNote")
                    ],
                },
            }
            rows[(binary, entry.get("slice"))] = row
    for binary, record in facts_by_binary.items():
        hardening = _hardening_facts(record)
        targets = [row for (name, _slice), row in rows.items() if name == binary]
        if not targets:
            targets = [
                rows.setdefault(
                    (binary, None),
                    {
                        "binary": binary,
                        "components": sorted(record.subject.purls or []),
                        "architecture": record.attributes.get("architecture"),
                        "slice": None,
                        "evidence": [],
                    },
                )
            ]
        # A fat binary's metadata describes the file, so every slice row
        # carries the same hardening facts.
        for row in targets:
            if _text(record.source) and _text(record.source) not in row["evidence"]:
                row["evidence"].append(_text(record.source))
            row["hardening"] = hardening
    for row in rows.values():
        row.setdefault("coverage", None)
        row.setdefault("hardening", None)
    return [
        rows[key]
        for key in sorted(rows, key=lambda item: (item[0], -1 if item[1] is None else item[1]))
    ]


def _purl_types(records: List[Any], findings: List[Dict[str, Any]]) -> set:
    types = set()
    for finding in findings:
        for component in finding.get("components") or []:
            if isinstance(component, str):
                head = comparable_purl(component).split("/", 1)[0]
                if head.startswith("pkg:"):
                    types.add(head[4:].lower())
    for record in records:
        for purl in getattr(record.subject, "purls", None) or []:
            head = comparable_purl(purl).split("/", 1)[0]
            if head.startswith("pkg:"):
                types.add(head[4:].lower())
    return types


def _tool(manifest: Optional[Dict[str, Any]], name: str) -> Optional[Dict[str, Any]]:
    for tool in (manifest or {}).get("tools") or []:
        if isinstance(tool, dict) and tool.get("name") == name:
            return tool
    return None


def _cdxgen_ran(manifest: Optional[Dict[str, Any]]) -> bool:
    """Whether cdxgen produced a BOM for this scan: a completed cdxgen
    analyzer entry, or an inventory stage that wrote a BOM, and the scan
    did not start from stored BOMs only."""
    manifest = manifest or {}
    inputs = [
        entry.get("type")
        for entry in manifest.get("inputs") or []
        if isinstance(entry, dict) and entry.get("type")
    ]
    if inputs and all(kind in ("bom", "bom-dir") for kind in inputs):
        return False
    for entry in manifest.get("analyzers") or []:
        if (
            isinstance(entry, dict)
            and entry.get("name") == "cdxgen"
            and entry.get("status") == "completed"
        ):
            return True
    for stage in manifest.get("stages") or []:
        if isinstance(stage, dict) and stage.get("name") == "inventory":
            if any(
                isinstance(out, dict) and out.get("status") == "completed"
                for out in stage.get("outputs") or []
            ):
                return True
    return False


def _tool_found(manifest: Optional[Dict[str, Any]], name: str) -> bool:
    tool = _tool(manifest, name)
    return bool(tool and tool.get("path"))


def _reachability_ran(manifest: Optional[Dict[str, Any]]) -> bool:
    """Whether the enrichment stage (atom's and dosai's reachability runs)
    completed for some project type."""
    return any(
        isinstance(stage, dict)
        and stage.get("name") == "enrichment"
        and stage.get("status") == "completed"
        for stage in (manifest or {}).get("stages") or []
    )


def _atom_ran(manifest: Optional[Dict[str, Any]]) -> bool:
    """Whether atom ran: a completed atom memory-safety run, or the
    reachability stage."""
    for entry in (manifest or {}).get("analyzers") or []:
        run = entry.get("run") if isinstance(entry, dict) else None
        for atom_run in (run or {}).get("atomRuns") or []:
            if isinstance(atom_run, dict) and atom_run.get("status") == "completed":
                return True
    return _tool_found(manifest, "atom") and _reachability_ran(manifest)


def _entry_rows(
    manifest: Optional[Dict[str, Any]],
    holds_blint_facts: bool,
    unassessed_binaries: List[str],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """The not-assessed rows the memory-safety analyzer entries state, and
    the entries themselves."""
    rows: List[Dict[str, Any]] = []
    entries: List[Dict[str, Any]] = []
    if isinstance(manifest, dict):
        entries = [
            entry
            for entry in manifest.get("analyzers") or []
            if isinstance(entry, dict) and entry.get("name") == "memory-safety"
        ]
    if not entries:
        rows.append(
            _row(
                _ANALYSIS_FACT,
                "scan",
                "dep-scan",
                "the manifest carries no memory-safety analyzer entry",
            )
        )
    read_elsewhere = any(entry.get("status") == "completed" for entry in entries)
    for entry in entries:
        status = _text(entry.get("status"))
        subject = str(entry.get("projectType") or "scan")
        if status != "completed":
            row = _row(
                _ANALYSIS_FACT,
                subject,
                "dep-scan",
                _text(entry.get("reason")) or f"the analyzer's status is {status or 'unstated'}",
            )
            if status == "not-applicable":
                # There was nothing to read, which is not a failed run.
                row["status"] = status
                if read_elsewhere:
                    row["readElsewhere"] = True
            rows.append(row)
        for caveat in entry.get("caveats") or []:
            if not isinstance(caveat, dict):
                continue
            detail = _text(caveat.get("detail"))
            if not detail:
                continue
            if _covered(detail, holds_blint_facts, unassessed_binaries):
                continue
            rows.append(_row("memory-safety coverage", subject, "dep-scan", detail))
    stated = {row["reason"] for row in rows}
    stages = manifest.get("stages") if isinstance(manifest, dict) else None
    for stage in stages or []:
        if not isinstance(stage, dict) or stage.get("name") != "memory-safety":
            continue
        # A statement the stage recorded without an analyzer caveat (a
        # blint document that could not be read, beside findings other
        # producers wrote) is still a gap of the scan.
        for statement in stage.get("notAssessed") or []:
            detail = _text(statement)
            if (
                detail
                and detail not in stated
                and not _covered(detail, holds_blint_facts, unassessed_binaries)
            ):
                stated.add(detail)
                rows.append(
                    _row(
                        "memory-safety coverage",
                        str(stage.get("projectType") or "scan"),
                        "dep-scan",
                        detail,
                    )
                )
    return rows, entries


def _covered(detail: str, holds_blint_facts: bool, unassessed_binaries: List[str]) -> bool:
    """Whether the binary rows already state a blint caveat: the
    per-function sentences are counted by reason on the rows, and a binary
    no rule ran over has its own not-assessed row. Every other blint
    statement (a pipeline that is not installed, a document that could not
    be read, a document with no coverage record) stays in the list."""
    if holds_blint_facts and _states_function_gap(detail):
        return True
    return any(
        detail.startswith("blint memory-safety: no memory-safety rule ran over ")
        and f"ran over {binary};" in detail
        for binary in unassessed_binaries
    )


def _states_function_gap(detail: str) -> bool:
    """Whether a blint caveat is a per-function gap sentence the binary
    rows count by reason (``function X was not assessed`` and the overflow
    count), as against a statement about the whole document or binary."""
    if not detail.startswith("blint memory-safety:"):
        return False
    body = detail[len("blint memory-safety:") :]
    return " was not assessed: " in body or ") were not assessed (" in body


def _plugin_rows(entries: List[Dict[str, Any]], statements: List[str]) -> List[Dict[str, Any]]:
    """One row per plugin memory-safety pass the entries record as not
    completed, unless a caveat already states the same pass."""
    rows: List[Dict[str, Any]] = []
    for entry in entries:
        run = entry.get("run") if isinstance(entry.get("run"), dict) else {}
        for plugin in run.get("pluginRuns") or []:
            if not isinstance(plugin, dict) or plugin.get("status") == "completed":
                continue
            producer = str(plugin.get("producer") or "plugin")
            if any(text.startswith(f"{producer} memory-safety:") for text in statements):
                continue
            reason = _text(plugin.get("reason")) or f"the pass ended as {plugin.get('status')}"
            rows.append(
                _row(
                    f"{producer} memory-safety pass",
                    str(plugin.get("directory") or "scan"),
                    producer,
                    reason,
                )
            )
    return rows


def _binary_gap_rows(
    binaries: List[Dict[str, Any]], registry_missing: bool
) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for binary in binaries:
        coverage = binary.get("coverage")
        label = str(binary.get("binary") or "")
        if isinstance(binary.get("slice"), int):
            label = f"{label} slice {binary['slice']}"
        if coverage is not None and not coverage.get("rulesRun"):
            rows.append(
                _row(
                    _RULES_FACT,
                    label,
                    "blint",
                    "no memory-safety rule ran over this binary; its memory safety is not assessed",
                )
            )
    if registry_missing:
        rows.append(
            _row(
                "blint rules not run",
                "scan",
                "blint",
                "the installed blint's rule registry could not be read here, so the rules a "
                "default run left out are not named; the documents name only the rules that ran",
            )
        )
    return rows


def _walk_zig(source_root: str) -> Tuple[List[str], bool]:
    """The Zig sources under a scanned tree, relative with ``/``, and
    whether the walk stopped at its bound. Symbolic links are not
    followed, version-control directories are skipped, the suffix is
    matched case-insensitively."""
    found: List[str] = []
    visited = 0
    bounded = False
    for current, dirs, files in os.walk(source_root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in (".git", ".hg", ".svn", ".chen"))
        for name in sorted(files):
            visited += 1
            if name.lower().endswith(".zig"):
                relative = os.path.relpath(os.path.join(current, name), source_root)
                found.append(relative.replace(os.sep, "/"))
        visited += len(dirs)
        if visited >= WALK_LIMIT:
            bounded = True
            break
    return sorted(found), bounded


def _no_analyzer_rows(source_root: Optional[str], expected: bool) -> List[Dict[str, Any]]:
    """The file kinds present with no analyzer: Zig, from a bounded walk of
    the scanned tree. No producer writes a file inventory today (cdxgen's
    BOM carries no file component for a Zig file), so dep-scan states what
    it sees in the tree itself and names itself as the producer."""
    if source_root is None:
        return []
    if not os.path.isdir(source_root):
        if not expected:
            return []
        return [
            _row(
                "file kinds with no analyzer",
                "scan",
                "dep-scan",
                "the scanned source tree is not readable here, so Zig sources are not assessed",
            )
        ]
    found, bounded = _walk_zig(source_root)
    rows: List[Dict[str, Any]] = []
    if found:
        row = _row(
            "Zig sources",
            "scan",
            "dep-scan",
            f"no analyzer reads Zig; {len(found)} file(s) in the scanned tree"
            + (", the walk stopped at its bound" if bounded else ""),
        )
        row["evidence"] = found[:ZIG_LISTED]
        rows.append(row)
    elif bounded:
        rows.append(
            _row(
                "file kinds with no analyzer",
                "scan",
                "dep-scan",
                f"the walk of the scanned tree stopped after {WALK_LIMIT} entries, so Zig "
                "sources are not assessed",
            )
        )
    return rows


def _upstream_rows(
    records: List[Any],
    findings: List[Dict[str, Any]],
    manifest: Optional[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """The facts no producer writes yet, each naming its upstream issue and
    stated only when the scan has the language or ecosystem and the
    producer ran."""
    rows: List[Dict[str, Any]] = []
    types = _purl_types(records, findings)
    cdxgen = _cdxgen_ran(manifest)
    if cdxgen:
        rows.append(
            _row(
                "language mix per component",
                "scan",
                "cdxgen",
                "cdxgen does not report the lines per language per component yet",
                "cdxgen#5000",
            )
        )
        rows.append(
            _row(
                "fuzzing evidence per component",
                "scan",
                "cdxgen",
                "cdxgen does not report fuzz harnesses or OSS-Fuzz membership yet",
                "cdxgen#5001",
            )
        )
        if "pypi" in types:
            rows.append(
                _row(
                    "native code inside a package",
                    "scan",
                    "cdxgen",
                    "cdxgen does not mark Python packages that ship extension modules or device "
                    "code yet",
                    "cdxgen#4999",
                )
            )
        if "swift" in types:
            rows.append(
                _row(
                    "Swift unsafe-pointer inventory",
                    "scan",
                    "cdxgen",
                    "cdxgen does not report Swift unsafe pointers yet",
                    "cdxgen#5002",
                )
            )
    if "nuget" in types and _tool_found(manifest, "dosai") and _reachability_ran(manifest):
        rows.append(
            _row(
                ".NET unsafe and native boundaries",
                "scan",
                "dosai",
                "dosai does not report its unsafe, P/Invoke and LibraryImport inventory yet",
                "dosai#172",
            )
        )
    atom_ran = _atom_ran(manifest)
    if "pypi" in types and atom_ran:
        rows.append(
            _row(
                "Python native boundaries",
                "scan",
                "atom",
                "atom does not tag ctypes and cffi boundaries yet",
                "atom#443",
            )
        )
    if "maven" in types and atom_ran:
        rows.append(
            _row(
                "JVM native boundaries",
                "scan",
                "atom",
                "atom does not tag native methods, Unsafe and FFM calls yet",
                "atom#444",
            )
        )
    native_advisory = any(
        finding.get("category") == "vulnerability"
        and MEMORY_SAFETY_CWES.intersection(
            cwe for cwe in finding.get("cwes") or [] if isinstance(cwe, int)
        )
        and any(
            isinstance(component, str)
            and comparable_purl(component).split("/", 1)[0][4:].lower() in _NATIVE_PURL_TYPES
            for component in finding.get("components") or []
        )
        for finding in findings
    )
    if native_advisory:
        rows.append(
            _row(
                "affected functions for C and C++ advisories",
                "scan",
                "vulnerability-db",
                "the database does not carry affected functions for C and C++ advisories yet; "
                "the corroboration join applies only where an advisory names them",
                "vulnerability-db#332",
            )
        )
    return rows


def _producer_rows(
    records: List[Any], findings: List[Dict[str, Any]], manifest: Optional[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """The boundary inventories whose producer is not installed, for each
    language the scan holds: Go without golem, Rust without rusi, Kotlin,
    JVM and Swift without kosi."""
    types = _purl_types(records, findings)
    rows: List[Dict[str, Any]] = []
    for producer, purl_types, language in _BOUNDARY_PRODUCERS:
        tool = _tool(manifest, producer)
        if tool is None or tool.get("path") or not types.intersection(purl_types):
            continue
        reason = _text(tool.get("reason")) or f"{producer} was not found"
        rows.append(
            _row(
                f"unsafe-boundary inventory ({language})",
                "scan",
                producer,
                f"{producer} did not run, so the {language} unsafe and native boundary "
                f"inventory is not assessed ({reason})",
            )
        )
    return rows


def _not_assessed(
    records: List[Any],
    findings: List[Dict[str, Any]],
    manifest: Optional[Dict[str, Any]],
    binaries: List[Dict[str, Any]],
    declared: List[Dict[str, Any]],
    evidence_problem: Optional[str],
    source_root: Optional[str],
    registry: Optional[Dict[str, str]],
) -> List[Dict[str, Any]]:
    """The explicit not-assessed list: what the scan's own entries state
    was not assessed, what the evidence store could not tell, each binary
    no rule ran over, the gaps the producers declared, the facts no
    producer writes today (each naming its upstream issue) and the file
    kinds present with no analyzer."""
    counts_stated = any(
        (binary.get("coverage") or {}).get("notAssessedCounts") for binary in binaries
    )
    unassessed = [
        str(binary.get("binary"))
        for binary in binaries
        if binary.get("coverage") is not None and not binary["coverage"].get("rulesRun")
    ]
    rows, entries = _entry_rows(manifest, counts_stated, unassessed)
    statements = [row["reason"] for row in rows]
    if evidence_problem and (
        any(entry.get("status") == "completed" for entry in entries)
        or any(
            isinstance(entry, dict) and entry.get("name") == "blint"
            for entry in (manifest or {}).get("analyzers") or []
        )
    ):
        rows.append(_row(_EVIDENCE_FACT, "scan", "dep-scan", evidence_problem))
    rows.extend(_plugin_rows(entries, statements))
    has_coverage = any(binary.get("coverage") is not None for binary in binaries)
    rows.extend(
        _binary_gap_rows(binaries, has_coverage and registry is None and _unnamed(binaries))
    )
    rows.extend(declared)
    rows.extend(_producer_rows(records, findings, manifest))
    rows.extend(_upstream_rows(records, findings, manifest))
    expected = bool((manifest or {}).get("sourceRoot"))
    rows.extend(_no_analyzer_rows(source_root, expected))
    return rows


def _unnamed(binaries: List[Dict[str, Any]]) -> bool:
    """Whether some binary's rules not run could not be named: the
    document names only the rules that ran and the registry was
    unavailable."""
    return any(
        coverage.get("rulesRun") and not coverage.get("rulesNotRunKnown")
        for coverage in (binary.get("coverage") or {} for binary in binaries)
    )


def posture(
    records: Optional[Iterable[Any]],
    findings: Optional[Iterable[Any]],
    manifest: Optional[Dict[str, Any]] = None,
    *,
    evidence_problem: Optional[str] = None,
    source_root: Optional[str] = None,
) -> Dict[str, Any]:
    """The memory-safety posture document of one scan: per-component
    facts, per-binary blint coverage and hardening, and the explicit
    not-assessed list. ``records`` are the scan's evidence records,
    ``findings`` its finding documents and ``manifest`` its scan manifest
    (or analyzer entries), each read as given. ``evidence_problem`` is why
    the store could not be read (:func:`load_records`), stated as a
    not-assessed row; ``source_root`` is the scanned tree the file kinds
    with no analyzer are read from."""
    held = list(records or [])
    documents = [finding for finding in findings or [] if isinstance(finding, dict)]
    facts, declared = _defect_facts(held, documents)
    registry = _registered_rules()
    binaries = _binary_rows(held, registry)
    components = [
        {"component": component, "facts": rows} for component, rows in sorted(facts.items())
    ]
    return {
        "components": components,
        "binaries": binaries,
        "notAssessed": _not_assessed(
            held, documents, manifest, binaries, declared, evidence_problem, source_root, registry
        ),
    }


def memory_safety_facts(
    reports_dir: Any, findings: Optional[Iterable[Any]], manifest: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """The posture document of a saved scan directory, from its evidence
    store: the HTML report and the JSON export read the same facts."""
    from depscan.lib import decisions

    records, problem = load_records(reports_dir)
    source_root = (
        decisions.manifest_source_root(manifest, str(reports_dir)) if reports_dir else None
    )
    return posture(records, findings, manifest, evidence_problem=problem, source_root=source_root)


def _cap(total: int, cap: int) -> str:
    if total > cap:
        return f" ({cap} of {total} shown, and {total - cap} more; the JSON export holds them all)"
    return ""


def _evidence_text(paths: Iterable[str]) -> str:
    listed = [str(path) for path in paths]
    shown = ", ".join(listed[:EVIDENCE_SHOWN]) or "-"
    if len(listed) > EVIDENCE_SHOWN:
        shown += f" (and {len(listed) - EVIDENCE_SHOWN} more)"
    return shown


def _fact_detail(fact: Dict[str, Any]) -> str:
    if fact.get("fact") == "unsafe-boundary":
        counts = ", ".join(f"{name} {n}" for name, n in sorted((fact.get("counts") or {}).items()))
        kinds = ", ".join(fact.get("kinds") or [])
        parts = [part for part in (kinds, counts) if part]
        if fact.get("confidence"):
            parts.append(f"confidence {fact['confidence']}")
        if fact.get("sitesOmitted"):
            parts.append(f"{fact['sitesOmitted']} site(s) omitted")
        return "; ".join(parts) or "no kinds stated"
    return _fact_lead(fact) + _count(fact.get("count", 0), "finding")


def _fact_lead(fact: Dict[str, Any]) -> str:
    """What a defect or review row states before its finding count."""
    parts = [f"CWE-{cwe}" for cwe in fact.get("cwe") or []]
    if fact.get("confidence"):
        parts.append(str(fact["confidence"]))
    return "".join(f"{part}, " for part in parts)


def _count(number: int, noun: str, plural: Optional[str] = None) -> str:
    return f"{number} {noun if number == 1 else plural or noun + 's'}"


def hardening_text(hardening: Optional[Dict[str, Any]]) -> str:
    """The hardening column as both surfaces print it: the protective
    properties present, partial and absent, the count not assessed, then
    the build records that state something and the sanitizer and trap
    checks blint counted."""
    if not hardening:
        return _NOT_ASSESSED

    def names(key: str) -> str:
        return ", ".join(hardening.get(key) or []) or "none"

    text = (
        f"present: {names('present')}; partial: {names('partial')}; absent: {names('absent')}; "
        f"not assessed: {names('notAssessed')}"
    )
    build = build_records_text(hardening.get("buildRecords"))
    if build:
        text += f"; build records: {build}"
    checks = sanitizer_checks_text(hardening.get("sanitizerChecks"))
    if checks:
        text += f"; sanitizer checks: {checks}"
    return text


def build_records_text(records: Any) -> str:
    """The build-record facts as the surfaces print them: name, value and
    where the answer came from, capped like the rest of the row."""
    if not isinstance(records, dict) or not records:
        return ""
    facts = list(records.items())[:_BUILD_FACTS_SHOWN]
    text = ", ".join(f"{name} {item['value']} ({item['source']})" for name, item in facts)
    hidden = len(records) - len(facts)
    if hidden > 0:
        text += f"; and {hidden} more"
    return text


def sanitizer_checks_text(checks: Any) -> str:
    """The sanitizer and trap checks as the surfaces print them, keeping
    blint's not-determined answer as a reason."""
    if not isinstance(checks, dict):
        return ""
    parts = []
    shipped = checks.get("shippedSanitizers") or []
    if shipped:
        parts.append(f"sanitizer runtime markers: {', '.join(shipped)}")
    traps = checks.get("trapChecks")
    if isinstance(traps, dict):
        counts = ", ".join(
            f"{name} {count}"
            for name, count in (
                ("bounds", traps.get("boundsChecks")),
                ("overflow", traps.get("overflowChecks")),
                ("kcfi", traps.get("kcfiChecks")),
            )
            if isinstance(count, int) and count
        )
        parts.append(f"trap checks counted ({counts})" if counts else "trap checks counted (0)")
    elif checks.get("trapChecksNotDetermined"):
        parts.append(f"trap checks not determined ({checks['trapChecksNotDetermined']})")
    cxx = checks.get("cxxHardening") or []
    if cxx:
        parts.append(f"C++ hardening evidence: {', '.join(cxx)}")
    return "; ".join(parts)


def properties_text(hardening: Optional[Dict[str, Any]]) -> str:
    """The descriptive properties (stripped, packed, signed), as stated."""
    if not hardening:
        return _NOT_ASSESSED
    properties = hardening.get("descriptive") or {}
    return ", ".join(f"{name}: {str(value).lower()}" for name, value in properties.items()) or "-"


def _binary_label(binary: Dict[str, Any]) -> str:
    label = str(binary.get("binary") or "")
    if isinstance(binary.get("slice"), int):
        label = f"{label} slice {binary['slice']}"
    return label


def suppressed_detail(count: int, entries: Any) -> str:
    """The findings blint's safe-language gate held back, one by one: rule,
    function, address, language and reason, for the entries the coverage
    record keeps, and the number of the rest. Empty when no entry is kept."""
    shown = [entry for entry in entries or [] if isinstance(entry, dict)]
    if not shown:
        return ""
    items = []
    for entry in shown:
        text = f"{entry.get('ruleId')} in {entry.get('function')} at {entry.get('address')}"
        if entry.get("language"):
            text += f" ({entry['language']})"
        if entry.get("reason"):
            text += f": {entry['reason']}"
        items.append(text)
    detail = " [" + "; ".join(items)
    if count > len(shown):
        detail += f"; and {count - len(shown)} more"
    return detail + "]"


def _hardening_lines(hardening: Optional[Dict[str, Any]]) -> List[Tuple[str, str, str]]:
    """The hardening column as (key, label, text) lines for the page, with
    the same facts :func:`hardening_text` states on one line."""
    if not hardening:
        return []
    lines = [
        (key, label, ", ".join(hardening.get(source) or []) or "none")
        for key, label, source in (
            ("present", "Present", "present"),
            ("partial", "Partial", "partial"),
            ("absent", "Absent", "absent"),
            ("not-assessed", "Not assessed", "notAssessed"),
        )
    ]
    build = build_records_text(hardening.get("buildRecords"))
    if build:
        lines.append(("build", "Build records", build))
    checks = sanitizer_checks_text(hardening.get("sanitizerChecks"))
    if checks:
        lines.append(("checks", "Sanitizer checks", checks))
    return lines


def _binary_record(binary: Dict[str, Any], row: Tuple[str, ...]) -> Dict[str, Any]:
    """One binary row as the page lays it out, from the console row."""
    name, arch, _rules, functions, gaps, below, _hardening, properties = row
    coverage = binary.get("coverage") or {}
    return {
        "binary": name,
        "architecture": arch,
        "rulesRun": list(coverage.get("rulesRun") or []),
        "rulesText": row[2],
        "functions": functions,
        "gaps": gaps,
        # Without counts the text is a state (complete, not complete), not a gap.
        "gapCounts": bool(coverage.get("notAssessedCounts")) or not coverage,
        "below": below,
        "hardening": _hardening_lines(binary.get("hardening")),
        "properties": properties,
    }


def _binary_view(binary: Dict[str, Any], slice_count: int) -> Tuple[str, ...]:
    coverage = binary.get("coverage")
    if coverage:
        rules_run = coverage.get("rulesRun") or []
        if rules_run:
            rules = ", ".join(rules_run)
            functions = (
                f"{coverage.get('functionsAnalysed')} of {coverage.get('functionsKnown')} analysed"
            )
        else:
            rules = "not assessed (no rule ran)"
            functions = "not assessed (no rule ran)"
        counts = coverage.get("notAssessedCounts") or {}
        gaps = ", ".join(f"{reason} {count}" for reason, count in sorted(counts.items()))
        if not gaps:
            gaps = "complete" if coverage.get("complete") else "not complete"
        below = coverage.get("findingsBelowMinConfidence")
        if isinstance(below, int):
            below_text = f"{below} below threshold"
            suppressed = coverage.get("suppressedCount")
            if isinstance(suppressed, int) and suppressed:
                below_text += f", {suppressed} suppressed" + suppressed_detail(
                    suppressed, coverage.get("suppressed")
                )
            if slice_count > 1:
                below_text += " (all slices)"
        elif binary.get("slice") not in (None, 0) and slice_count > 1:
            below_text = "counted on the first slice"
        else:
            below_text = "below threshold unknown"
    else:
        rules, functions, gaps, below_text = (_NOT_ASSESSED,) * 3 + ("",)
    arch = str(binary.get("architecture") or "")
    if isinstance(binary.get("slice"), int):
        arch = f"{arch} slice {binary['slice']}".strip()
    hardening = binary.get("hardening")
    return (
        str(binary.get("binary") or ""),
        arch,
        rules,
        functions,
        gaps,
        below_text,
        hardening_text(hardening),
        properties_text(hardening),
    )


def _empty_state(document: Dict[str, Any]) -> Optional[str]:
    """The sentence under an empty component table, chosen so that it never
    reads as clean when the analysis did not complete or part of the code
    was not assessed."""
    if document.get("components"):
        return None
    rows = document.get("notAssessed") or []
    facts = {row.get("fact") for row in rows}
    failed = any(
        row.get("fact") == _ANALYSIS_FACT and row.get("status") != "not-applicable" for row in rows
    )
    if failed or _EVIDENCE_FACT in facts:
        return (
            "No memory-safety findings can be shown: the memory-safety analysis did not "
            "complete or its evidence could not be read. See the not-assessed rows."
        )
    held_back = sum(
        (binary.get("coverage") or {}).get("suppressedCount") or 0
        for binary in document.get("binaries") or []
    )
    if held_back:
        return (
            "No memory-safety findings were recorded, but blint's safe-language gate held "
            f"back {_count(held_back, 'finding')}, which is no clean result. See the binaries table "
            "for the entries."
        )
    partial = (
        _RULES_FACT in facts
        or "memory-safety coverage" in facts
        or any(
            binary.get("coverage") is not None and not binary["coverage"].get("complete")
            for binary in document.get("binaries") or []
        )
    )
    if partial:
        return (
            "No memory-safety findings were recorded, but part of the scanned code was not "
            "assessed. See the not-assessed rows and the binaries table."
        )
    if any(row.get("status") == "not-applicable" and not row.get("readElsewhere") for row in rows):
        return (
            "No memory-safety findings can be shown: the memory-safety check did not apply, "
            "because there is nothing in this tree for it to read. See the not-assessed rows."
        )
    return "No memory-safety findings in this scan's evidence."


def _binaries_text(names: List[str]) -> str:
    if len(names) == 1:
        return names[0]
    shown = ", ".join(names[:RULE_BINARIES_SHOWN])
    hidden = len(names) - RULE_BINARIES_SHOWN
    if hidden > 0:
        shown += f" and {hidden} more"
    return f"{shown} ({len(names)} binaries)"


def _group_rules(rule_rows: List[Tuple[str, str, str, str]]) -> List[Tuple[str, str, str, str]]:
    """One row per rule, state and note, naming the binaries it holds for."""
    grouped: Dict[Tuple[str, str, str], Dict[str, None]] = {}
    for binary, rule, state, note in rule_rows:
        grouped.setdefault((rule, state, note), {})[binary] = None
    return [
        (_binaries_text(list(binaries)), rule, state, note)
        for (rule, state, note), binaries in grouped.items()
    ]


def _rules_summary(rule_rows: List[Tuple[str, str, str, str]]) -> str:
    """How many rules and binaries the rule rows are about."""
    parts = []
    for state, words in (
        ("not run", "not run"),
        ("ran, off by default", "run while off by default"),
    ):
        rules = {row[1] for row in rule_rows if row[2] == state}
        if rules:
            parts.append(f"{_count(len(rules), 'rule')} {words}")
    binaries = {row[0] for row in rule_rows}
    return f"{' and '.join(parts)}, across {_count(len(binaries), 'binary', 'binaries')}"


def _parse_statement(row: Dict[str, Any]) -> Optional[Tuple[str, str, str]]:
    """The (file, outcome, message) of a not-assessed row that is one of
    the pipeline's per-file parse statements, else None."""
    if row.get("fact") != "memory-safety coverage" or row.get("producer") != "dep-scan":
        return None
    match = _PARSE_STATEMENT.fullmatch(str(row.get("reason") or ""))
    if not match:
        return None
    file = match["file"]
    if "\n" in file or ": " in file or not file.lower().endswith(NATIVE_EXTS):
        return None
    if match["purl"]:
        file = f"{match['purl']} {file}"
    return file, match["outcome"], match["message"] or ""


def _plain_not_assessed(row: Dict[str, Any]) -> Tuple[str, str, str, str]:
    return (
        str(row.get("fact") or ""),
        str(row.get("subject") or ""),
        row.get("issue") or str(row.get("producer") or ""),
        str(row.get("reason") or "")
        + (f" ({_evidence_text(row['evidence'])})" if row.get("evidence") else ""),
    )


def _not_assessed_view(
    rows: List[Dict[str, Any]],
) -> List[Tuple[Tuple[str, str, str, str], Dict[str, Any]]]:
    """The not-assessed rows as text, each with what the page adds to it.

    The gaps of this scan come first, then one row per analyzer entry for
    the files its parse report lists, then the facts no producer writes
    yet. A lone parse statement stays as it is."""
    gaps: List[Dict[str, Any]] = []
    upstream: List[Dict[str, Any]] = []
    parsed: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        subject = str(row.get("subject") or "")
        statement = _parse_statement(row)
        remainder = (
            _PARSE_REMAINDER.fullmatch(str(row.get("reason") or ""))
            if row.get("fact") == "memory-safety coverage"
            else None
        )
        if statement or remainder:
            group = parsed.setdefault(subject, {"rows": [], "files": {}, "more": 0})
            group["rows"].append(row)
            if statement:
                file, outcome, message = statement
                group["files"].setdefault(file, []).append((outcome, message))
            else:
                group["more"] += int(remainder["count"])
        elif row.get("issue"):
            upstream.append(row)
        else:
            gaps.append(row)
    views = [(_plain_not_assessed(row), {}) for row in gaps]
    for subject, group in parsed.items():
        if len(group["rows"]) == 1:
            views.append((_plain_not_assessed(group["rows"][0]), {}))
            continue
        files = group["files"]
        # A file two front ends read is counted once, by the most read.
        counts = {outcome: 0 for outcome, _words in _PARSE_OUTCOMES}
        for statements in files.values():
            outcomes = {outcome for outcome, _message in statements}
            counts[next(name for name, _words in _PARSE_OUTCOMES if name in outcomes)] += 1
        stated = [f"{counts[name]} {words}" for name, words in _PARSE_OUTCOMES if counts[name]]
        if group["more"]:
            stated.append(f"{group['more']} more past the cap, not named")
        total = len(files) + group["more"]
        text = f"{_count(total, 'file')} not fully read by the parser: {', '.join(stated)}"
        examples = list(files)[:PARSE_EXAMPLES_SHOWN]
        console = text
        if examples:
            console += f"; for example {', '.join(examples)}"
        views.append(
            (
                ("memory-safety coverage", subject, "dep-scan", console),
                {
                    "text": text,
                    "files": [
                        (
                            file,
                            "; ".join(
                                dict.fromkeys(
                                    f"{dict(_PARSE_OUTCOMES)[outcome]}"
                                    + (f" ({message})" if message else "")
                                    for outcome, message in statements
                                )
                            ),
                        )
                        for file, statements in files.items()
                    ],
                },
            )
        )
    views.extend(
        (_plain_not_assessed(row), {"url": ISSUE_URLS.get(str(row.get("issue")))})
        for row in upstream
    )
    return views


def view(document: Dict[str, Any]) -> Dict[str, Any]:
    """The tables of one posture document as rows of text, with the totals
    and caps stated, for the console and the HTML page. Each table also
    carries what the page needs to lay its rows out."""
    component_facts = [
        (component["component"], fact)
        for component in document.get("components") or []
        for fact in component.get("facts") or []
    ]
    component_rows = [
        (
            component,
            str(fact.get("fact") or "")
            + (
                f" {fact['rule']}"
                if fact.get("rule") and fact.get("fact") != "unsafe-boundary"
                else ""
            ),
            str(fact.get("producer") or ""),
            _fact_detail(fact),
            _evidence_text(fact.get("evidence") or []),
        )
        for component, fact in component_facts
    ]
    binaries = document.get("binaries") or []
    slice_counts: Dict[str, int] = {}
    for binary in binaries:
        slice_counts[binary.get("binary")] = slice_counts.get(binary.get("binary"), 0) + 1
    binary_rows = [_binary_view(binary, slice_counts[binary.get("binary")]) for binary in binaries]
    rule_rows = []
    for binary in binaries:
        coverage = binary.get("coverage") or {}
        label = _binary_label(binary)
        here = {
            item.get("ruleId"): item
            for item in coverage.get("rulesNotRunHere") or []
            if isinstance(item, dict)
        }
        for rule in coverage.get("rulesNotRun") or []:
            stated = here.get(rule.get("id"))
            note = rule.get("precisionNote") or "on by default; this run did not run it"
            if stated:
                why = stated.get("reason") or "not run"
                if stated.get("detail"):
                    why += f" ({stated['detail']})"
                note = f"{why}; {note}" if rule.get("precisionNote") else why
            rule_rows.append((label, rule.get("id", ""), "not run", note))
        for rule in coverage.get("rulesRunOffDefault") or []:
            rule_rows.append(
                (label, rule.get("id", ""), "ran, off by default", rule.get("precisionNote") or "")
            )
    not_assessed = _not_assessed_view(document.get("notAssessed") or [])

    def section(title, columns, rows, cap):
        return {
            "title": title,
            "columns": columns,
            "rows": rows[:cap],
            "total": len(rows),
            "shown": min(len(rows), cap),
            "caption": f"count: {len(rows)}{_cap(len(rows), cap)}",
            "truncated": max(0, len(rows) - cap),
        }

    data = {
        "components": section(
            POSTURE_TABLE_TITLE,
            ("Component", "Fact", "Producer", "Detail", "Evidence"),
            component_rows,
            COMPONENTS_CAP,
        ),
        "binaries": section(
            BINARIES_TABLE_TITLE,
            (
                "Binary",
                "Architecture",
                "Rules run",
                "Functions",
                "Not assessed",
                "Below threshold (per document)",
                "Hardening",
                "Properties",
            ),
            binary_rows,
            BINARIES_CAP,
        ),
        "rules": section(
            RULES_TABLE_TITLE,
            ("Binaries", "Rule", "State", "Precision note"),
            _group_rules(rule_rows),
            RULES_CAP,
        ),
        "notAssessed": section(
            NOT_ASSESSED_TABLE_TITLE,
            ("Fact", "Subject", "Producer", "Reason"),
            [row for row, _extra in not_assessed],
            NOT_ASSESSED_CAP,
        ),
        "emptyState": _empty_state(document),
    }
    # The key each component row's findings are counted under, None for an
    # unsafe-boundary row, which counts no findings.
    data["components"]["findings"] = [
        None
        if fact.get("fact") == "unsafe-boundary"
        else {
            "key": (
                component,
                fact.get("fact"),
                fact.get("producer"),
                fact.get("rule"),
                tuple(fact.get("cwe") or []),
                fact.get("confidence"),
            ),
            "rule": fact.get("rule"),
            "component": "(no package)" if component == _APPLICATION else component,
            "lead": _fact_lead(fact),
            "count": _count(fact.get("count", 0), "finding"),
        }
        for component, fact in component_facts[:COMPONENTS_CAP]
    ]
    data["binaries"]["records"] = [
        _binary_record(binary, row) for binary, row in zip(binaries, binary_rows[:BINARIES_CAP])
    ]
    data["rules"]["summary"] = _rules_summary(rule_rows) if rule_rows else ""
    data["notAssessed"]["extras"] = [extra for _row_, extra in not_assessed[:NOT_ASSESSED_CAP]]
    return data


def _table(section: Dict[str, Any], *, fold: bool = False, caption: Optional[str] = None) -> Table:
    table = Table(
        title=section["title"],
        box=box.DOUBLE_EDGE,
        header_style="bold magenta",
        show_lines=True,
        min_width=150,
        caption=caption or section["caption"],
    )
    for column in section["columns"]:
        table.add_column(column, overflow="fold" if fold else "ellipsis")
    for row in section["rows"]:
        table.add_row(*(escape(str(cell)) for cell in row))
    return table


def posture_table(document: Dict[str, Any]) -> Table:
    """The per-component facts table: one row per fact, in component
    order, capped with the remainder counted in the caption. An empty
    table states why it is empty in the caption."""
    data = view(document)
    section = data["components"]
    caption = section["caption"]
    if data["emptyState"]:
        caption = f"{caption}. {data['emptyState']}"
    return _table(section, caption=caption)


def binaries_table(document: Dict[str, Any]) -> Table:
    """The per-binary blint table: rules run, functions analysed of
    known, what was not assessed and the hardening stated, per binary or
    slice. A binary with no coverage or no hardening facts says so."""
    return _table(view(document)["binaries"], fold=True)


def rules_table(document: Dict[str, Any]) -> Table:
    """The blint rules that did not run, or ran while off by default, each
    with the precision note blint states for it."""
    return _table(view(document)["rules"], fold=True)


def not_assessed_table(document: Dict[str, Any]) -> Table:
    """The explicit not-assessed table."""
    return _table(view(document)["notAssessed"], fold=True)


def posture_is_empty(document: Dict[str, Any]) -> bool:
    """Whether the document states no component fact and no binary: the
    standing not-assessed rows alone do not make a posture."""
    return not document.get("components") and not document.get("binaries")


def print_tables(document: Dict[str, Any], out: Any) -> None:
    """Print the posture tables on a console: the component facts, the
    binaries and the rules when there are any, and the not-assessed list."""
    data = view(document)
    out.print(posture_table(document))
    if data["binaries"]["total"]:
        out.print(binaries_table(document))
    if data["rules"]["total"]:
        out.print(rules_table(document))
    out.print(not_assessed_table(document))
