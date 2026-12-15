"""The memory-safety posture view: facts per component and per binary.

The document :func:`posture` builds is a table of facts with the producer
of each fact and the evidence path it rests on, plus an explicit
not-assessed list. It is never a score, a percentage of safe code or a
ranking of components: counts of one producer's findings sit beside the
counts of another's, and what no producer reported is listed as not
assessed, naming the upstream issue that would carry the fact.

Facts available today: defect findings by producer, rule, CWE and
confidence (blint's API reviews shown apart as reviews, the way blint
counts them apart from precision), the unsafe-boundary inventory counts,
blint's per-binary coverage (the rules that ran, the functions analysed
of the functions known, the not-assessed reasons and counts, the findings
the confidence threshold dropped, and the rules that did not run with the
precision note for each), and blint's hardening and sanitizer facts per
binary, where a property blint omitted is not assessed, never false.
Language shares, per-package native-extension marking, fuzzing evidence
and the .NET, Python, JVM and Swift boundary inventories are facts no
producer writes yet; each appears in the not-assessed list naming its
issue, never computed here from file names or guesses.

The same builder feeds the console tables, the HTML section, the
``report --format json`` export and the ``depscan mcp`` listing tool, so
every surface states the same facts from the same records. Nothing here
runs a tool.
"""

from typing import Any, Dict, Iterable, List, Optional

from analysis_lib.findings.exploitability import MEMORY_SAFETY_CWES
from analysis_lib.purls import comparable_purl
from rich import box
from rich.markup import escape
from rich.table import Table

from depscan.lib.service_ai_review import records_for_scan

#: The console table titles.
POSTURE_TABLE_TITLE = "Memory-safety posture"
BINARIES_TABLE_TITLE = "Memory-safety binaries (blint)"
NOT_ASSESSED_TABLE_TITLE = "Memory-safety not assessed"

COMPONENTS_CAP = 200
BINARIES_CAP = 100
NOT_ASSESSED_CAP = 100

_APPLICATION = "(application)"

#: The library techniques blint's review of a binary determines as booleans
#: in its ``security_properties`` block.
_HARDENING_BOOLS = (
    "nx",
    "w_xor_x",
    "pie",
    "canary",
    "stripped",
    "is_signed",
    "cet_ibt",
    "cet_shadow_stack",
    "fortified",
    "hardened_runtime",
    "aslr",
    "dep",
    "cfg",
    "packed",
)

#: The ``memory_safety`` block statuses and the verdict each states.
_MEMORY_SAFETY_STATUSES = (
    ("fortify", "fortify", {"fortified": "present", "unfortified": "absent"}),
    (
        "stack_clash_protection",
        "stack-clash-protection",
        {"protected": "present", "unprotected": "absent"},
    ),
)


def _text(value: Any) -> Optional[str]:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _component_key(finding: Dict[str, Any]) -> str:
    components = [c for c in finding.get("components") or [] if isinstance(c, str) and c]
    return components[0] if components else _APPLICATION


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
) -> Dict[str, List[Dict[str, Any]]]:
    """Defect, review and unsafe-boundary facts per component, counted
    from the findings the scan built."""
    groups: Dict[str, Dict[Any, Dict[str, Any]]] = {}
    for finding in findings:
        if finding.get("category") != "memory-safety":
            continue
        component = _component_key(finding)
        producer = str((finding.get("producer") or {}).get("name") or "unknown")
        rule = str(finding.get("rule") or "")
        if rule.startswith("MS-BOUNDARY-"):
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
            for prop in finding.get("properties") or []:
                if not isinstance(prop, dict):
                    continue
                name, value = str(prop.get("name") or ""), str(prop.get("value") or "")
                if name == "boundary:kinds":
                    fact["kinds"] = [part.strip() for part in value.split(",") if part.strip()]
                elif name.startswith("boundary:count:"):
                    try:
                        fact["counts"][name[len("boundary:count:") :]] = int(value)
                    except ValueError:
                        continue
            continue
        is_review = producer == "blint" and rule.startswith("BLINT-MS-API-")
        cwes = tuple(
            cwe
            for cwe in finding.get("cwes") or []
            if isinstance(cwe, int) and not isinstance(cwe, bool)
        )
        confidence = _text(finding.get("confidence"))
        key = ("review" if is_review else "defect", producer, rule, cwes, confidence)
        fact = groups.setdefault(component, {}).setdefault(
            key,
            {
                "fact": "review" if is_review else "defect",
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
            if fact["fact"] == "unsafe-boundary":
                fact["evidence"] = _evidence_sources(
                    records, fact["producer"], fact["rule"], component
                )
                if fact["counts"]:
                    fact["count"] = sum(fact["counts"].values())
            else:
                fact["evidence"] = _evidence_sources(
                    records, fact["producer"], fact["rule"], component
                )
            facts.append(fact)
        components[component] = facts
    return components


def _hardening_facts(facts_record: Any) -> Dict[str, Any]:
    """One binary's hardening facts as stated, present and absent apart.

    A property the producer omitted, or stated undetermined (a
    ``not determined`` status, a declared gap), is not assessed: it
    appears in neither list, never as absent."""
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
    present: List[str] = []
    absent: List[str] = []
    not_assessed: List[str] = []
    for name in _HARDENING_BOOLS:
        value = security.get(name)
        if value is True:
            present.append(name)
        elif value is False:
            absent.append(name)
        else:
            not_assessed.append(name)
    relro = security.get("relro")
    if relro == "full":
        present.append("relro")
    elif relro == "no":
        absent.append("relro")
    elif relro is not None:
        not_assessed.append("relro")
    else:
        not_assessed.append("relro")
    for block_key, name, verdicts in _MEMORY_SAFETY_STATUSES:
        block = memory.get(block_key)
        status = block.get("status") if isinstance(block, dict) else block
        verdict = verdicts.get(status) if isinstance(status, str) else None
        if verdict == "present":
            present.append(name)
        elif verdict == "absent":
            absent.append(name)
        else:
            not_assessed.append(name)
    cfi = memory.get("cfi")
    if cfi is True:
        present.append("cfi")
    elif cfi is False:
        absent.append("cfi")
    else:
        not_assessed.append("cfi")
    cet = memory.get("cet") if isinstance(memory.get("cet"), dict) else {}
    for key, name in (("ibt", "cet-ibt"), ("shadow_stack", "cet-shadow-stack")):
        value = cet.get(key)
        if value is True:
            present.append(name)
        elif value is False:
            absent.append(name)
        else:
            not_assessed.append(name)
    sanitizers = memory.get("sanitizers")
    if isinstance(sanitizers, list):
        if sanitizers:
            present.append("sanitizers")
        else:
            absent.append("sanitizers")
    else:
        not_assessed.append("sanitizers")
    gaps = [
        str(gap)
        for gap in hardening.get("securityPropertiesGaps") or []
        if isinstance(gap, (str, dict))
    ]
    return {
        "present": sorted(present),
        "absent": sorted(absent),
        "notAssessed": sorted(not_assessed),
        "gaps": gaps,
        "sanitizers": [str(s) for s in sanitizers] if isinstance(sanitizers, list) else [],
    }


def _binary_rows(records: List[Any]) -> List[Dict[str, Any]]:
    """One row per binary blint stated facts or coverage about: the
    coverage summary of each slice and the hardening facts of the binary,
    each absent half stated as not assessed rather than omitted."""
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
        notes = {
            str(rule.get("id")): str(rule.get("precisionNote") or "")
            for rule in rules
            if isinstance(rule, dict) and rule.get("id")
        }
        off_default = {
            str(rule.get("id")): str(rule.get("precisionNote") or "")
            for rule in rules
            if isinstance(rule, dict) and rule.get("id") and rule.get("defaultEnabled") is False
        }
        for entry in attributes.get("coverage") or []:
            if not isinstance(entry, dict):
                continue
            rules_run = entry.get("rulesRun")
            rules_run = rules_run if isinstance(rules_run, list) else []
            counts = (
                entry.get("notAssessedCounts")
                if isinstance(entry.get("notAssessedCounts"), dict)
                else {}
            )
            row = {
                "binary": binary,
                "components": sorted(record.subject.purls or []),
                "architecture": entry.get("architecture") or attributes.get("architecture"),
                "slice": entry.get("slice"),
                "evidence": [_text(record.source)] if _text(record.source) else [],
                "coverage": {
                    "rulesRun": [str(rule) for rule in rules_run],
                    "functionsKnown": entry.get("functionsKnown"),
                    "functionsAnalysed": entry.get("functionsAnalysed"),
                    "complete": entry.get("complete") is True,
                    "notAssessedCounts": {
                        str(reason): count
                        for reason, count in counts.items()
                        if isinstance(count, int) and count
                    },
                    "findingsBelowMinConfidence": attributes.get("findingsBelowMinConfidence"),
                    "minConfidence": attributes.get("minConfidence"),
                    "rulesNotRun": [
                        {"id": rule_id, "precisionNote": notes.get(rule_id, "")}
                        for rule_id, _note in sorted(off_default.items())
                        if rule_id not in rules_run
                    ],
                    "rulesRunOffDefault": [
                        {"id": rule_id, "precisionNote": note}
                        for rule_id, note in sorted(off_default.items())
                        if rule_id in rules_run and note
                    ],
                },
            }
            rows[(binary, entry.get("slice"))] = row
    for binary, record in facts_by_binary.items():
        row = rows.get((binary, None))
        if row is None:
            row = {
                "binary": binary,
                "components": sorted(record.subject.purls or []),
                "architecture": record.attributes.get("architecture"),
                "slice": None,
                "evidence": [_text(record.source)] if _text(record.source) else [],
            }
            rows[(binary, None)] = row
        elif _text(record.source) and _text(record.source) not in row["evidence"]:
            row["evidence"].append(_text(record.source))
        row["hardening"] = _hardening_facts(record)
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


def _not_assessed(
    records: List[Any], findings: List[Dict[str, Any]], manifest: Optional[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """The explicit not-assessed list: what the scan's own entries state
    was not assessed, the facts no producer writes today (each naming its
    upstream issue), and the file kinds present with no analyzer."""
    rows: List[Dict[str, Any]] = []
    entries = []
    if isinstance(manifest, dict):
        entries = [
            entry
            for entry in manifest.get("analyzers") or []
            if isinstance(entry, dict) and entry.get("name") == "memory-safety"
        ]
    if not entries:
        rows.append(
            {
                "fact": "memory-safety analysis",
                "subject": "scan",
                "producer": "dep-scan",
                "reason": "the manifest carries no memory-safety analyzer entry",
            }
        )
    for entry in entries:
        status = _text(entry.get("status"))
        if status in ("not-assessed", "failed"):
            rows.append(
                {
                    "fact": "memory-safety analysis",
                    "subject": str(entry.get("projectType") or "scan"),
                    "producer": "dep-scan",
                    "reason": _text(entry.get("reason")) or status,
                }
            )
        for caveat in entry.get("caveats") or []:
            if not isinstance(caveat, dict):
                continue
            detail = _text(caveat.get("detail"))
            # The blint per-binary gaps are stated with their counts on
            # the binary rows; repeating the sentences here would say the
            # same fact twice.
            if detail and not detail.startswith("blint memory-safety:"):
                rows.append(
                    {
                        "fact": "memory-safety coverage",
                        "subject": str(entry.get("projectType") or "scan"),
                        "producer": "dep-scan",
                        "reason": detail,
                    }
                )
    types = _purl_types(records, findings)
    rows.append(
        {
            "fact": "language mix per component",
            "subject": "scan",
            "producer": "cdxgen",
            "issue": "cdxgen#5000",
            "reason": "cdxgen does not report the lines per language per component yet",
        }
    )
    rows.append(
        {
            "fact": "native code inside a package",
            "subject": "scan",
            "producer": "cdxgen",
            "issue": "cdxgen#4999",
            "reason": "cdxgen does not mark packages that ship extension modules or device code yet",
        }
    )
    rows.append(
        {
            "fact": "fuzzing evidence per component",
            "subject": "scan",
            "producer": "cdxgen",
            "issue": "cdxgen#5001",
            "reason": "cdxgen does not report fuzz harnesses or OSS-Fuzz membership yet",
        }
    )
    if "nuget" in types:
        rows.append(
            {
                "fact": ".NET unsafe and native boundaries",
                "subject": "scan",
                "producer": "dosai",
                "issue": "dosai#172",
                "reason": "dosai does not report its unsafe, P/Invoke and LibraryImport inventory yet",
            }
        )
    if "pypi" in types:
        rows.append(
            {
                "fact": "Python native boundaries",
                "subject": "scan",
                "producer": "atom",
                "issue": "atom#443",
                "reason": "atom does not tag ctypes and cffi boundaries yet",
            }
        )
    if "maven" in types:
        rows.append(
            {
                "fact": "JVM native boundaries",
                "subject": "scan",
                "producer": "atom",
                "issue": "atom#444",
                "reason": "atom does not tag native methods, Unsafe and FFM calls yet",
            }
        )
    if "swift" in types:
        rows.append(
            {
                "fact": "Swift unsafe-pointer inventory",
                "subject": "scan",
                "producer": "cdxgen",
                "issue": "cdxgen#5002",
                "reason": "cdxgen does not report Swift unsafe pointers yet",
            }
        )
    if any(
        finding.get("category") == "vulnerability"
        and MEMORY_SAFETY_CWES.intersection(
            cwe for cwe in finding.get("cwes") or [] if isinstance(cwe, int)
        )
        for finding in findings
    ):
        rows.append(
            {
                "fact": "affected functions for C and C++ advisories",
                "subject": "scan",
                "producer": "vulnerability-db",
                "issue": "vulnerability-db#332",
                "reason": "the database does not carry affected functions for C and C++ advisories in the installed flavor; the corroboration join applies only where an advisory names them",
            }
        )
    zig_files = sorted(
        {
            location.file
            for record in records
            for location in getattr(record, "locations", None) or []
            if location.file and location.file.endswith(".zig")
        }
    )
    if zig_files:
        rows.append(
            {
                "fact": "Zig sources",
                "subject": "scan",
                "producer": "dep-scan",
                "reason": "no analyzer reads Zig",
                "evidence": zig_files[:20],
            }
        )
    return rows


def posture(
    records: Optional[Iterable[Any]],
    findings: Optional[Iterable[Any]],
    manifest: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """The memory-safety posture document of one scan: per-component
    facts, per-binary blint coverage and hardening, and the explicit
    not-assessed list. ``records`` are the scan's evidence records,
    ``findings`` its finding documents and ``manifest`` its scan manifest
    (or analyzer entries), each read as given."""
    held = list(records or [])
    documents = [finding for finding in findings or [] if isinstance(finding, dict)]
    components = [
        {"component": component, "facts": facts}
        for component, facts in sorted(_defect_facts(held, documents).items())
    ]
    return {
        "components": components,
        "binaries": _binary_rows(held),
        "notAssessed": _not_assessed(held, documents, manifest),
    }


def memory_safety_facts(
    reports_dir: Any, findings: Optional[Iterable[Any]], manifest: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """The posture document of a saved scan directory, from its evidence
    store: the HTML report and the JSON export read the same facts."""
    return posture(records_for_scan(reports_dir), findings, manifest)


def _cap(rows: List[Any], cap: int) -> str:
    if len(rows) > cap:
        return f" ({cap} of {len(rows)} shown, and {len(rows) - cap} more)"
    return ""


def _fact_detail(fact: Dict[str, Any]) -> str:
    if fact.get("fact") == "unsafe-boundary":
        counts = ", ".join(f"{name} {n}" for name, n in sorted((fact.get("counts") or {}).items()))
        kinds = ", ".join(fact.get("kinds") or [])
        parts = [part for part in (kinds, counts) if part]
        return "; ".join(parts) or "no kinds stated"
    parts = []
    if fact.get("cwe"):
        parts.append(", ".join(f"CWE-{cwe}" for cwe in fact["cwe"]))
    if fact.get("confidence"):
        parts.append(str(fact["confidence"]))
    parts.append(f"{fact.get('count', 0)} finding(s)")
    return ", ".join(parts)


def posture_table(document: Dict[str, Any]) -> Table:
    """The per-component facts table: one row per fact, in component
    order, capped with the remainder counted in the caption."""
    rows = [
        (
            component["component"],
            str(fact.get("fact") or ""),
            str(fact.get("producer") or ""),
            _fact_detail(fact),
            ", ".join(fact.get("evidence") or []) or "-",
        )
        for component in document.get("components") or []
        for fact in component.get("facts") or []
    ]
    table = Table(
        title=POSTURE_TABLE_TITLE,
        box=box.DOUBLE_EDGE,
        header_style="bold magenta",
        show_lines=True,
        min_width=150,
        caption=f"count: {len(rows)}{_cap(rows, COMPONENTS_CAP)}",
    )
    for column in ("Component", "Fact", "Producer", "Detail", "Evidence"):
        table.add_column(column, overflow="ellipsis")
    for row in rows[:COMPONENTS_CAP]:
        table.add_row(*(escape(str(cell)) for cell in row))
    return table


def binaries_table(document: Dict[str, Any]) -> Table:
    """The per-binary blint table: rules run, functions analysed of
    known, what was not assessed and the hardening stated, per binary or
    slice. A binary with no coverage or no hardening facts says so."""
    rows = []
    for binary in document.get("binaries") or []:
        coverage = binary.get("coverage")
        if coverage:
            rules = f"{len(coverage.get('rulesRun') or [])} rule(s) run"
            functions = (
                f"{coverage.get('functionsAnalysed')} of {coverage.get('functionsKnown')} analysed"
            )
            counts = coverage.get("notAssessedCounts") or {}
            gaps = (
                ", ".join(f"{reason} {count}" for reason, count in sorted(counts.items()))
                or "complete"
            )
            below = coverage.get("findingsBelowMinConfidence")
            below_text = (
                f"{below} below threshold" if isinstance(below, int) else "below threshold unknown"
            )
        else:
            rules, functions, gaps, below_text = (
                "not assessed",
                "not assessed",
                "not assessed",
                "",
            )
        hardening = binary.get("hardening")
        if hardening:
            hardening_text = (
                f"present: {', '.join(hardening.get('present') or []) or 'none'}; "
                f"absent: {', '.join(hardening.get('absent') or []) or 'none'}"
            )
        else:
            hardening_text = "not assessed"
        arch = str(binary.get("architecture") or "")
        if isinstance(binary.get("slice"), int):
            arch = f"{arch} slice {binary['slice']}".strip()
        rows.append(
            (
                str(binary.get("binary") or ""),
                arch,
                rules,
                functions,
                gaps,
                below_text,
                hardening_text,
            )
        )
    table = Table(
        title=BINARIES_TABLE_TITLE,
        box=box.DOUBLE_EDGE,
        header_style="bold magenta",
        show_lines=True,
        min_width=150,
        caption=f"count: {len(rows)}{_cap(rows, BINARIES_CAP)}",
    )
    for column in (
        "Binary",
        "Architecture",
        "Rules",
        "Functions",
        "Not assessed",
        "Below threshold",
        "Hardening (absent)",
    ):
        table.add_column(column, overflow="ellipsis")
    for row in rows[:BINARIES_CAP]:
        table.add_row(*(escape(str(cell)) for cell in row))
    return table


def not_assessed_table(document: Dict[str, Any]) -> Table:
    """The explicit not-assessed table."""
    rows = [
        (
            str(row.get("fact") or ""),
            str(row.get("subject") or ""),
            row.get("issue") or str(row.get("producer") or ""),
            str(row.get("reason") or ""),
        )
        for row in document.get("notAssessed") or []
    ]
    table = Table(
        title=NOT_ASSESSED_TABLE_TITLE,
        box=box.DOUBLE_EDGE,
        header_style="bold magenta",
        show_lines=True,
        min_width=150,
        caption=f"count: {len(rows)}{_cap(rows, NOT_ASSESSED_CAP)}",
    )
    for column in ("Fact", "Subject", "Producer", "Reason"):
        table.add_column(column, overflow="fold")
    for row in rows[:NOT_ASSESSED_CAP]:
        table.add_row(*(escape(str(cell)) for cell in row))
    return table


def posture_is_empty(document: Dict[str, Any]) -> bool:
    """Whether the document states nothing but the standing not-assessed
    rows: no component facts and no binaries."""
    return not document.get("components") and not document.get("binaries")
