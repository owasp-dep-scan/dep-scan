"""The text and Markdown renderings of a ``why`` document.

Both are views of the one document :func:`depscan.api.why` builds: a view
chooses the words and the layout, never the facts. The document becomes a list
of sections, each a title and lines (a line is a string or a table), and the
two renderers differ only in how they print a section, so the text and the
Markdown always say the same.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Union

from analysis_lib.terminal import UNSAFE_CHARS, clean
from analysis_lib import matchbasis


@dataclass
class Table:
    headers: Sequence[str]
    rows: Sequence[Sequence[Any]]


Line = Union[str, Table]


@dataclass
class Section:
    """A titled block of lines. ``prose`` lines are paragraphs: Markdown prints
    them as plain text and not as list items."""

    title: str
    lines: List[Any] = field(default_factory=list)
    prose: bool = False
    #: The lines carry text a producer wrote, which Markdown prints escaped
    #: so that it cannot add a heading, a link or an image of its own.
    untrusted: bool = False


#: Whitespace, control characters (escape sequences start with one), the
#: Unicode line and paragraph separators and the bidirectional controls:
#: none belongs in a line of console output.
_UNSAFE = re.compile(f"[\\s{UNSAFE_CHARS}]+")

#: The characters that give Markdown meaning inside a line.
_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>&|~])")


def _plain(value: Any) -> str:
    """A producer's text as one printable line: every run of whitespace and
    control characters (escape sequences included) becomes one space."""
    return _UNSAFE.sub(" ", str(value)).strip()


def _md_escape(text: str) -> str:
    return _MD_SPECIAL.sub(r"\\\1", text)


def _cell(value: Any) -> str:
    return "-" if value is None or value == "" else str(value)


def _step_location(step: Dict[str, Any]) -> str:
    """Name where a step of a witness path is: the file and line when the
    record has both, the file alone, the line alone, or a question mark."""
    file, line = step.get("file"), step.get("line")
    if file and line:
        return f"{file}:{line}"
    if file:
        return str(file)
    if line:
        return f"line {line}"
    return "?"


def _gate_line(entry: Dict[str, Any]) -> str:
    """One gate entry that matched a finding: its id and its status, and the
    action or kind of the entry when that says more than the status does (a
    matched entry's status is its action, so the two are printed once)."""
    status = entry.get("status")
    detail = entry.get("action") or entry.get("kind")
    suffix = f" ({detail})" if detail and detail != status else ""
    return f"{entry['id']}: {status}{suffix}"


def _crypto_lines(crypto: Dict[str, Any]) -> List[Line]:
    """The Crypto section of a finding view: every line is the producer's
    own value, printed as one plain line, and the label only names which
    property it came from. A rule that merged with others is explained rule
    by rule, each line naming the rule that stated it."""
    lines: List[Line] = []

    def add(label: str, value: Any, sep: str = ": ") -> None:
        text = "" if value is None else _plain(value)
        if text:
            lines.append(f"{label}{sep}{text}" if label else text)

    add("kind", crypto.get("kind"), sep=" ")
    matters = crypto.get("matters") or {}
    add("", matters.get("ruleMessage"))
    add("class", matters.get("pqcClass"), sep=" ")
    add("CNSA status", matters.get("cnsaStatus"), sep=" ")
    add("transition", matters.get("transition"))
    add("", matters.get("title"))
    use = crypto.get("use") or {}
    if use:
        add("used here as", ", ".join(_plain(value) for value in use.values()))
    replacement = crypto.get("replacement") or {}
    add("replaces with", replacement.get("migratesTo"))
    add("the producer recommends", replacement.get("recommendation"))
    add("the rule's mitigation", replacement.get("mitigation"))
    add("how the algorithm is chosen", crypto.get("agility"))
    citation = crypto.get("citation") or {}
    add("the class comes from", citation.get("classSource"))
    add("the rule cites", citation.get("ruleStandards"))
    if citation.get("cwe"):
        add("the producer lists", ", ".join(_plain(cwe) for cwe in citation["cwe"]))
    add("the rule describes itself as", citation.get("ruleDescription"))
    add("", citation.get("reason"))
    for other in crypto.get("otherRules") or []:
        name = _plain(other.get("rule"))
        add(f"{name} also reports", other.get("message"))
        add(f"{name} describes itself as", other.get("description"))
        add(f"{name} recommends", other.get("recommendation"))
        add(f"{name} mitigation", other.get("mitigation"))
        add(f"{name} cites", other.get("standards"))
    return lines


def _more(listing: Dict[str, Any]) -> Optional[str]:
    """The line that says a capped list has more items than it shows."""
    total, shown = listing.get("total", 0), listing.get("shown", 0)
    if total > shown:
        return f"... and {total - shown} more ({shown} of {total} shown)"
    return None


def _site(item: Dict[str, Any]) -> str:
    where = item.get("file") or "(no location)"
    return f"{where}:{item['line']}" if item.get("line") else str(where)


def _path(items: Sequence[str]) -> str:
    return " > ".join(_short(p) for p in items)


def _short(purl: str) -> str:
    return purl[len("pkg:") :] if purl.startswith("pkg:") else purl


def _declaration_line(item: Dict[str, Any]) -> str:
    parts = [item["handle"]]
    manifests = item.get("declaredIn") or []
    if item.get("declaredInBasis") == "unknown":
        parts.append(f"not known: {item.get('unknownReason')}")
        return "; ".join(parts)
    if manifests:
        parts.append("declared in " + ", ".join(manifests))
    elif item.get("foundIn"):
        parts.append(
            "found in " + ", ".join(item["foundIn"]) + " (the producer records no declaration)"
        )
    else:
        parts.append("the producer records no declaring manifest")
    if item.get("direct") is True:
        parts.append("direct dependency")
    elif item.get("direct") is False:
        hops = list(item.get("dependencyPath") or [])
        if item.get("dependencyPathTruncated") and len(hops) > 1:
            via = _path(hops[:-1]) + " > ... > " + _short(hops[-1]) + " (path cut)"
        else:
            via = _path(hops)
        parts.append("transitive via " + via)
    else:
        parts.append(f"direct or transitive unknown: {item.get('unknownReason')}")
    if item.get("phases"):
        parts.append("phase " + ", ".join(item["phases"]))
    if item.get("scope"):
        parts.append("scope " + item["scope"])
    if item.get("replaces"):
        parts.append("the build uses it in place of " + ", ".join(item["replaces"]))
    return "; ".join(parts)


def _evidence_line(item: Dict[str, Any]) -> str:
    site = _site(item)
    return f"{item['id']}  {item['producer']} {item['kind']}  {site}"


def _findings_table(listing: Dict[str, Any]) -> List[Line]:
    if not listing["items"]:
        return ["none"]
    lines: List[Line] = [
        Table(
            ["finding", "rule", "severity", "grade", "reach", "triage", "component"],
            [
                [
                    f["handle"],
                    f["rule"],
                    f["severity"],
                    f["grade"],
                    f["reach"],
                    f["triage"],
                    _short(f["purl"]) if f.get("purl") else None,
                ]
                for f in listing["items"]
            ],
        )
    ]
    more = _more(listing)
    if more:
        lines.append(more)
    return lines


def _counts(counts: Dict[str, int]) -> str:
    return ", ".join(f"{name} {n}" for name, n in counts.items()) or "none"


def _grade_counts(counts: Dict[str, int]) -> str:
    ordered = [
        g for g in ("critical", "high", "moderate", "low", "shielded", "unassessed") if g in counts
    ]
    ordered += [g for g in counts if g not in ordered]
    return ", ".join(f"{g} {counts[g]}" for g in ordered) or "none"


# --- one section builder per kind -------------------------------------------------------


def fix_lines(fix: Dict[str, Any]) -> List[Line]:
    """The fixed versions of a finding and what the scan recommends."""
    fixed = fix.get("fixedVersions")
    none = "no fixed version is recorded"
    if fix.get("replacement"):
        none += " under this package's name"
    lines: List[Line] = ["fixed in " + ", ".join(fixed) if fixed else none]
    if fix.get("recommendation"):
        lines.append(fix["recommendation"])
    if fix.get("replacement"):
        lines.append(fix["replacement"]["note"])
    return lines


def _finding(document: Dict[str, Any]) -> List[Section]:
    finding = document["finding"]
    sections: List[Section] = []
    head = [
        f"{finding['rule']} ({finding['category']}, severity {finding['severity']})",
        f"{finding['title']}",
        "components: " + (", ".join(finding["components"]) or "none"),
    ]
    if finding["componentHandles"]:
        head.append("component handles: " + ", ".join(finding["componentHandles"]))
    sections.append(Section(f"Finding {finding['handle']}", head))
    grade = document["grade"]
    lines: List[Line] = []
    if grade.get("value") is None:
        lines.append(grade.get("reason") or "no grade")
    else:
        rule = grade.get("rule") or {}
        lines.append(f"grade {grade['value']}")
        if rule:
            if rule.get("kind") == "fixed":
                lines.append(f"set by the fixed rule {rule['id']}: {rule['description']}")
            else:
                match = rule.get("match") or {}
                accepted = (
                    "; ".join(f"{axis} in {', '.join(values)}" for axis, values in match.items())
                    or "any axis values"
                )
                where = (
                    f"row {rule['position']} of {rule['source']}"
                    if rule.get("position")
                    else rule["source"]
                )
                lines.append(f"set by the rule {rule['id']} ({where}): accepts {accepted}")
        axes = document.get("axes") or {}
        rows = []
        for axis, entry in axes.items():
            ev = entry["evidence"]
            rows.append(
                [
                    axis,
                    entry["value"],
                    ", ".join(entry["sources"]) or None,
                    f"{ev['total']} record(s)"
                    + (": " + ", ".join(i["id"] for i in ev["items"]) if ev["items"] else ""),
                ]
            )
        if rows:
            lines.append(Table(["axis", "value", "sources", "evidence"], rows))
        for axis, entry in axes.items():
            if entry.get("notAssessed"):
                lines.append(f"{axis} not assessed: {entry['notAssessed']}")
            witness = entry.get("witness")
            if witness:
                path = witness["path"]
                lines.append(
                    f"reach witness {witness['id']} ({witness['producer']} {witness['kind']}):"
                )
                for step in path["items"]:
                    lines.append(f"  {_step_location(step)}  {step['symbol'] or ''}".rstrip())
                more = _more(path)
                if more:
                    lines.append("  " + more)
        if absent := document.get("notInBuild"):
            lines.append(absent["sentence"])
        if found := document.get("vulnerableFunction"):
            lines.append(found["sentence"])
            lines.extend(f"  {step}" for step in found["path"])
        if reached := document.get("vulnerablePackages"):
            lines.append(reached["sentence"])
    sections.append(Section("Grade", lines))
    crypto = document.get("crypto")
    if isinstance(crypto, dict):
        sections.append(Section("Crypto", _crypto_lines(crypto), untrusted=True))
    advisory = document.get("advisory")
    if advisory:
        lines = [
            f"{advisory['id']}"
            + (f", also {', '.join(advisory['aliases'])}" if advisory["aliases"] else "")
        ]
        for item in advisory["affected"]:
            if item.get("range"):
                lines.append(f"{item.get('status', 'affected')} range {item['range']}")
            elif item.get("version"):
                lines.append(f"{item.get('status')} version {item['version']}")
        for rating in advisory["ratings"]:
            lines.append(
                "rating "
                + " ".join(str(rating[k]) for k in ("method", "severity", "score") if k in rating)
            )
        if advisory.get("published"):
            lines.append(f"published {advisory['published']}, updated {advisory.get('updated')}")
        basis = advisory.get("matchBasis")
        if isinstance(basis, dict):
            lines.append(
                matchbasis.basis_sentence(
                    {
                        "matched_by": basis.get("matchedBy"),
                        "purl_prefixes": basis.get("purlPrefixes"),
                        "match_via": basis.get("via"),
                    }
                )
            )
        if advisory.get("description"):
            lines.append(advisory["description"])
        sections.append(Section("Advisory", lines))
    triage = document["triage"]
    lines = []
    if triage.get("state"):
        lines.append(
            f"state {triage['state']}"
            + (f" ({triage['justification']})" if triage.get("justification") else "")
        )
        who = [f"{k} {triage[k]}" for k in ("author", "approver", "proposedBy") if triage.get(k)]
        if who:
            lines.append(", ".join(who))
        if triage.get("expires"):
            lines.append(
                f"expires {triage['expires']}" + (" (expired)" if triage.get("expired") else "")
            )
        if triage.get("detail"):
            lines.append(triage["detail"])
        entry = triage.get("entry") or {}
        if entry.get("found"):
            lines.append(f"decisions-file entry {entry['handle']}")
        elif entry:
            lines.append(f"decisions-file entry not shown: {entry.get('reason')}")
    else:
        lines.append(triage.get("reason") or "no decision")
    for proposal in triage["pendingProposals"]:
        lines.append(
            f"pending proposal {proposal.get('handle')}: {proposal.get('state')} "
            f"proposed by {proposal.get('proposedBy')}"
        )
    sections.append(Section("Triage", lines))
    vex = document.get("vex") or {}
    vlines: List[str] = []
    cyclonedx = vex.get("cyclonedx") or {}
    openvex = vex.get("openvex") or {}
    if cyclonedx:
        state = f"state {cyclonedx.get('state')}"
        if cyclonedx.get("justification"):
            state += f" ({cyclonedx['justification']})"
        state += " (a decision)" if openvex.get("fromDecision") else " (from the evidence table)"
        vlines.append(state)
        if cyclonedx.get("detail"):
            vlines.append(cyclonedx["detail"])
        vlines.append(
            f"openvex status {openvex.get('status')}"
            + (f" ({openvex['justification']})" if openvex.get("justification") else "")
        )
        for key in ("impactStatement", "actionStatement"):
            if openvex.get(key):
                vlines.append(str(openvex[key]))
    if vlines:
        sections.append(Section("VEX", vlines))
    baseline = document["baseline"]
    sections.append(
        Section("Baseline", [baseline["state"] or baseline.get("reason") or "no baseline"])
    )
    gate = document["gate"]
    lines = []
    if not gate["evaluated"]:
        lines.append(gate["reason"])
    elif not gate["matched"]:
        lines.append("no gate entry matched this finding")
    else:
        lines.extend(_gate_line(m) for m in gate["matched"])
    sections.append(Section("Gate", lines))
    focus = document.get("focus")
    if isinstance(focus, dict):
        flines: List[Line] = []
        if focus.get("inFocus"):
            flines.append(
                f"focus item #{focus.get('position')} (included by rule {focus.get('rule')})"
            )
        else:
            reason = focus.get("reason") or "no-matching-rule"
            extra = (
                f"; candidate #{focus.get('candidatePosition')}, cap {focus.get('limit')}"
                if reason == "below-cap" and focus.get("candidatePosition")
                else ""
            )
            flines.append(f"excluded: {reason} (rule {focus.get('rule')}{extra})")
            if focus.get("representedBy"):
                flines.append(f"needs the same upgrade as {focus['representedBy']}")
        if focus.get("standsFor"):
            flines.append(f"stands for {focus['standsFor']} more that need the same upgrade")
        if focus.get("movedByIntelligence"):
            flines.append(f"moved by intelligence: {focus['movedByIntelligence']}")
        sections.append(Section("Focus", flines))
    sections.append(Section("Fix", fix_lines(document["fix"])))
    lives = document["lives"]
    if lives.get("placed") is False:
        lines: List[Line] = ["not known: the scan carries no evidence store to place it with"]
    else:
        lines = [
            ("units " + ", ".join(lives["units"])) if lives["units"] else "no unit",
            f"{lives['projectCount']} project(s): " + (", ".join(lives["projects"]) or "none"),
        ]
    sections.append(Section("Lives in", lines))
    declared: List[Line] = []
    for entry in document["declaredBy"]:
        declared.append(f"{entry['purl']} ({entry['handle']}):")
        if not entry["declarations"]["items"]:
            declared.append("  no project's BOM in the scan declares it")
        for item in entry["declarations"]["items"]:
            declared.append("  " + _declaration_line(item))
        more = _more(entry["declarations"])
        if more:
            declared.append("  " + more)
    if declared:
        sections.append(Section("Why the component is in the scan", declared))
    return sections


def _component(document: Dict[str, Any]) -> List[Section]:
    component = document["component"]
    sections = [
        Section(
            f"Component {component['handle']}",
            [
                f"{component['purl']} ({component['ecosystem']})"
                if component["purl"]
                else f"{component['name']} (no package URL)"
            ],
        )
    ]
    lines: List[Line] = [_declaration_line(item) for item in document["declaredBy"]["items"]]
    more = _more(document["declaredBy"])
    if more:
        lines.append(more)
    sections.append(
        Section(
            f"Why it is in the scan ({document['declaredBy']['total']} declaration(s))",
            lines or ["no project declares it" if component["purl"] else "not assessed"],
        )
    )
    used = document["usedAt"]
    lines = [_evidence_line(item) for item in used["items"]]
    more = _more(used)
    if more:
        lines.append(more)
    sections.append(
        Section(
            f"Where it is used ({used['total']} located record(s))",
            lines or ["no record locates it" if component["purl"] else "not assessed"],
        )
    )
    findings = document["findings"]
    lines = [f"by grade: {_grade_counts(findings['byGrade'])}"]
    lines += _findings_table(findings["list"])
    sections.append(Section(f"Findings ({findings['list']['total']})", lines))
    return sections


def _asset(document: Dict[str, Any]) -> List[Section]:
    asset = document["asset"]
    head: List[Line] = [f"{asset.get('type') or 'asset'} {asset['identity']}"]
    refs = asset.get("refs") or []
    head.append("refs " + ", ".join(refs) if refs else "no producer ref")
    sections = [Section(f"Asset {asset.get('handle') or asset['identity']}", head)]
    findings = document["findings"]
    lines: List[Line] = [f"by grade: {_grade_counts(findings['byGrade'])}"]
    lines += _findings_table(findings["list"])
    sections.append(Section(f"Findings ({findings['list']['total']})", lines))
    evidence = document.get("evidence")
    if evidence is not None:
        lines = [_evidence_line(item) for item in evidence["items"]]
        more = _more(evidence)
        if more:
            lines.append(more)
        sections.append(
            Section(
                f"Evidence the findings cite ({evidence['total']})",
                lines or ["no record is shown"],
            )
        )
    return sections


def _file(document: Dict[str, Any]) -> List[Section]:
    file = document["file"]
    head = [f"{file['records']} record(s) located here"]
    if file["units"]:
        head.append("unit " + ", ".join(file["units"]))
    sections = [Section(f"File {file['path']}", head)]
    components = document["components"]
    lines: List[Line] = []
    for package in components["items"]:
        sites = ", ".join(
            (f"line {s['line']}" if s.get("line") else "no line") + f" ({s['evidence']})"
            for s in package["sites"]
        )
        lines.append(f"{package['purl']} ({package['handle']}): {sites}")
        if package["findings"]["total"]:
            lines.append(f"  {package['findings']['total']} finding(s)")
    more = _more(components)
    if more:
        lines.append(more)
    sections.append(Section(f"Components it uses ({components['total']})", lines or ["none"]))
    located = document["findingsLocatedHere"]
    sections.append(
        Section(f"Findings located here ({located['total']})", _findings_table(located))
    )
    sections.extend(_file_memsafe_sections(document.get("memorySafety")))
    return sections


def _file_memsafe_sections(memsafe: Optional[Dict[str, Any]]) -> List[Section]:
    """The memory-safety facts blint stated about the file, as the why
    view prints them: the hardening verdicts and the per-slice coverage,
    where a binary no rule ran over says so instead of reading as clean."""
    if not memsafe:
        return []
    from depscan.lib import memory_safety_review

    lines: List[Line] = []
    if memsafe.get("hardening"):
        lines.append(memsafe["hardening"])
    if memsafe.get("properties") and memsafe["properties"] != "-":
        lines.append(f"properties: {memsafe['properties']}")
    if memsafe.get("symbols"):
        lines.append(f"symbols: {memsafe['symbols']}")
    for entry in memsafe.get("coverage") or []:
        arch = str(entry.get("architecture") or "")
        if not entry.get("rulesRun"):
            lines.append(f"{arch}: not assessed (no memory-safety rule ran over it)".strip(": "))
            continue
        parts = [
            f"{arch}: {len(entry['rulesRun'])} rule(s) ran",
            f"{entry.get('functionsAnalysed')} of {entry.get('functionsKnown')} functions analysed",
            "complete" if entry.get("complete") else "not complete",
        ]
        below = entry.get("findingsBelowMinConfidence")
        if isinstance(below, int):
            parts.append(f"{below} below the {entry.get('minConfidence')} threshold")
        suppressed = entry.get("suppressedCount")
        if isinstance(suppressed, int) and suppressed:
            parts.append(
                f"{suppressed} finding(s) suppressed by blint (a suppressed finding is not a "
                "clean result)"
                + memory_safety_review.suppressed_detail(suppressed, entry.get("suppressed"))
            )
        if entry.get("rulesNotRun"):
            here = {
                item.get("ruleId"): item
                for item in entry.get("rulesNotRunHere") or []
                if isinstance(item, dict)
            }
            named = []
            for rule in entry["rulesNotRun"][:4]:
                text = str(rule.get("id"))
                note = rule.get("precisionNote")
                stated = here.get(rule.get("id"))
                if stated and stated.get("reason"):
                    text += f" ({stated['reason']})"
                elif note:
                    text += f" ({note})"
                named.append(text)
            more = len(entry["rulesNotRun"]) - 4
            parts.append(
                f"rules not run: {', '.join(named)}" + (f"; and {more} more" if more > 0 else "")
            )
        lines.append("; ".join(str(part) for part in parts))
    if memsafe.get("coverageNotAssessed"):
        lines.append(str(memsafe["coverageNotAssessed"]))
    coverage = memsafe.get("coverage") or []
    with_ratios = [
        entry
        for entry in coverage
        if isinstance(entry.get("mitigationCoverage"), dict)
        and isinstance(entry["mitigationCoverage"].get("ratios"), dict)
        and entry["mitigationCoverage"]["ratios"]
    ]
    if with_ratios:
        stated = []
        for name, ratio in with_ratios[0]["mitigationCoverage"]["ratios"].items():
            if not isinstance(ratio, dict):
                continue
            if ratio.get("state") == "measured":
                stated.append(f"{name} {ratio.get('protected')}/{ratio.get('out_of')}")
            elif ratio.get("state") == "no_candidates":
                stated.append(f"{name} no candidates")
        if stated:
            lines.append(f"mitigations: {', '.join(stated)}")
    elif coverage:
        mitigation = coverage[0].get("mitigationCoverage")
        reason = (
            mitigation.get("not_determined")
            if isinstance(mitigation, dict) and mitigation.get("not_determined")
            else "blint stated no mitigation ratios for it"
        )
        lines.append(f"mitigations: not determined ({reason})")
    return [Section("Memory-safety facts (blint)", lines)]


def _evidence(document: Dict[str, Any]) -> List[Section]:
    record = document["record"]
    head = [
        f"{record['producer']} {record['evidenceKind']} ({record.get('polarity')})",
        f"source {record.get('source')}",
    ]
    if record.get("confidence"):
        head.append(f"confidence {record['confidence']}")
    sections = [Section(f"Evidence record {record['handle']}", head)]
    if "locations" in document:
        sections.append(
            Section(
                "Locations",
                [
                    f"{x['file']}:{x['line']}" if x.get("line") else x["file"]
                    for x in document["locations"]
                ]
                or ["none"],
            )
        )
        subjects = document["subjects"]
        sections.append(
            Section(
                f"About ({subjects['total']})",
                [f"{s['purl']} ({s['handle']})" for s in subjects["items"]] or ["no package"],
            )
        )
        backs = document["backs"]
        sections.append(Section(f"Findings it backs ({backs['total']})", _findings_table(backs)))
    return sections


def _scope(document: Dict[str, Any], head: Section) -> List[Section]:
    sections = [head]
    projects = document.get("projectTypes")
    if projects is None:
        findings = document["findings"]
        sections.append(Section("Findings", [f"{findings['total']} in the scope"]))
        return sections
    sections.append(
        Section(
            "Made of",
            [
                "ecosystems: "
                + (
                    ", ".join(
                        f"{e['ecosystem']} {e['components']}" for e in document["ecosystems"]
                    )
                    or "none"
                ),
                "project types: "
                + (
                    ", ".join(
                        f"{p['projectType']} {p['assessed']} of {p['projects']} assessed"
                        for p in projects
                    )
                    or "none"
                ),
            ],
        )
    )
    components = document["components"]
    lines: List[Line] = [
        f"{components['declared']} declared, {components['withUsageEvidence']} with usage evidence, "
        f"{components['withLocatedEvidence']} with a located record",
        Table(
            ["project type", "declared", "with usage evidence", "with a located record"],
            [
                [r["projectType"], r["declared"], r["withUsageEvidence"], r["withLocatedEvidence"]]
                for r in components["byProjectType"]
            ],
        ),
    ]
    sample = components.get("sample") or []
    if sample:
        lines.append(f"used, with a record of each ({len(sample)} shown):")
        lines += [
            f"  {item['handle']}  {_short(item['purl'])}  {item['evidence']}" for item in sample
        ]
    sections.append(Section("Declared and used", lines))
    entries = document["entryPoints"]
    lines = []
    records = entries["records"]
    for item in records["items"]:
        lines.append(
            f"{item.get('route') or '(no route)'}  {item.get('exposure') or ''}  "
            f"{item['producer']}  {_site(item)}  {item['evidence']}".rstrip()
        )
    more = _more(records)
    if more:
        lines.append(more)
    openapi = entries["openapi"]
    lines.append(
        f"OpenAPI: {openapi['documentsRead']} of {openapi['documents']} document(s) read, "
        f"{openapi['operations']} operation(s)"
    )
    for route in openapi["routes"]["items"]:
        lines.append(f"  {' '.join(route['methods']) or '?'} {route['route']}")
    executables = document["executables"]
    lines.append(
        f"executables and binaries the BOMs record: {executables['total']} "
        f"({executables['bomsRead']} of {executables['bomsInScope']} BOMs read)"
    )
    for item in executables["items"]:
        lines.append(f"  {item['purl']}  {', '.join(item['recorded'])}  {item['project']}")
    sections.append(Section(f"Entry points ({records['total']} record(s))", lines))
    producers = document["producers"]
    lines = (
        [
            Table(
                ["producer", "type", "capability", "status", "reason"],
                [
                    [s["name"], s["projectType"], s["capability"], s["status"], s.get("reason")]
                    for s in producers["stages"]
                ],
            )
        ]
        if producers["stages"]
        else ["no producer ran for it"]
    )
    lines.append(
        "records: "
        + (", ".join(f"{r['producer']} {r['records']}" for r in producers["records"]) or "none")
    )
    sections.append(Section("Producers", lines))
    gaps = document["notAssessedProjects"]
    if gaps["total"]:
        lines = [f"{i['handle']}: {i['reason'] or 'not assessed'}" for i in gaps["items"]]
        more = _more(gaps)
        if more:
            lines.append(more)
        sections.append(Section(f"Projects not assessed or with a gap ({gaps['total']})", lines))
    findings = document["findings"]
    lines = [
        f"{findings['total']} finding(s); by grade: {_grade_counts(findings['byGrade'])}",
        f"by reach: {_counts(findings['byReach'])}",
        f"{findings['reached']} reached; by grade: {_grade_counts(findings['reachedByGrade'])}",
    ]
    lines += _findings_table(findings["top"])
    sections.append(Section("Findings", lines))
    return sections


def _project(document: Dict[str, Any]) -> List[Section]:
    project = document["project"]
    head = [
        f"{project['projectType']} project {project['token']}"
        + (f" of unit {project['unit']}" if project.get("unit") else ""),
        f"directory {project.get('directory') or 'not recorded'}; "
        f"BOM {project.get('bom') or 'not recorded'}",
        ("assessed" if project.get("assessed") else f"not assessed: {project.get('reason')}")
        + (f"; phase {', '.join(project['phases'])}" if project.get("phases") else ""),
    ]
    return _scope(document, Section(f"Project {project['handle']}", head))


def _unit(document: Dict[str, Any]) -> List[Section]:
    unit = document["unit"]
    head = [
        f"origin {unit.get('origin') or 'none recorded'}",
        f"commit {unit.get('commit') or 'unknown'}"
        + (" (dirty: uncommitted changes)" if unit.get("dirty") else ""),
        f"directory {unit.get('directory')}",
    ]
    for duplicate in unit["duplicates"]:
        head.append(
            f"duplicate of this unit, not scanned: {duplicate.get('path')} at {duplicate.get('commit')}"
        )
    fixtures = unit["fixtureProjects"]
    head.append(f"{fixtures['total']} fixture project(s) listed and not scanned")
    for item in fixtures["items"]:
        head.append(f"  {item['handle']}  {item['directory']}")
    more = _more(fixtures)
    if more:
        head.append("  " + more)
    return _scope(document, Section(f"Unit {unit['handle']}", head))


def _scan(document: Dict[str, Any]) -> List[Section]:
    info = document["scanInfo"]
    head = [
        f"dep-scan {info['depscanVersion']}, layout {info['layoutVersion']}",
        f"started {info['startUtc']}, ended {info['endUtc']}",
        f"database {info['database']['flavor']}, built {info['database']['createdUtc']}",
        f"{info['units']['total']} unit(s): "
        + (", ".join(u["handle"] for u in info["units"]["items"]) or "none"),
    ]
    sections = _scope(document, Section(f"Scan {info['handle']}", head))
    verdict = document.get("verdict")
    if isinstance(verdict, dict) and verdict.get("sentence"):
        verdict_lines: List[Line] = [str(verdict["sentence"])]
        excluded = verdict.get("excludedByReason") or {}
        if excluded:
            from depscan.lib.verdict_words import exclusion_summary

            summary = exclusion_summary(excluded)
            if summary:
                verdict_lines.append(f"not in focus: {summary}")
        sections.insert(0, Section("Verdict", verdict_lines))
    return sections


def _candidates(document: Dict[str, Any]) -> List[Section]:
    narrowing = any(c.get("narrowedBy") for c in document["candidates"])
    rows = []
    for c in document["candidates"]:
        row = [
            c["handle"],
            c["kind"],
            c.get("label"),
            c.get("unit") or ", ".join(c.get("units") or []) or None,
            c.get("findingCount"),
        ]
        if narrowing:
            chosen = (c.get("narrowedBy") or {}).get("component")
            row.append(f"--component {chosen}" if chosen else None)
        rows.append(row)
    headers = ["handle", "kind", "what", "unit", "findings"]
    if narrowing:
        headers.append("choose with")
    lines: List[Line] = [document["reason"], Table(headers, rows)]
    if document["total"] > document["returned"]:
        lines.append(f"... and {document['total'] - document['returned']} more")
    return [Section("Candidates", lines)]


_KIND_RENDERERS = {
    "finding": _finding,
    "component": _component,
    "asset": _asset,
    "file": _file,
    "evidence": _evidence,
    "project": _project,
    "unit": _unit,
    "scan": _scan,
    "candidates": _candidates,
}


def sections(document: Dict[str, Any]) -> List[Section]:
    """The sections of a document, in print order, ending with what the scan
    could not establish."""
    kind = document["kind"]
    if kind == "no-match":
        out = [Section("No match", [document["reason"]])]
        for item in document.get("notSearched") or []:
            out.append(Section(f"Not searched: {item['kind']}", [item["reason"]]))
        return out
    out = _KIND_RENDERERS[kind](document)
    gaps = document.get("notAssessed") or []
    if gaps:
        out.append(
            Section(
                "Not assessed",
                [
                    f"{g['fact']}: {g['reason']}"
                    + (f" (needs the {g['needs']})" if g.get("needs") else "")
                    for g in gaps
                ],
            )
        )
    tree = document.get("sourceTree") or {}
    if any(g.get("needs") == "source-tree" for g in gaps) and tree.get("present") is False:
        out.append(
            Section(
                "Source tree",
                [
                    "the source tree the scan read is not here; the facts above that need it are not shown"
                ],
            )
        )
    return out


# --- the two printers -------------------------------------------------------------------


def _table_text(table: Table) -> List[str]:
    rows = [[_cell(c) for c in row] for row in table.rows]
    widths = [
        max([len(str(h))] + [len(row[i]) for row in rows]) for i, h in enumerate(table.headers)
    ]

    def fmt(cells: Sequence[str]) -> str:
        return "  ".join(str(c).ljust(widths[i]) for i, c in enumerate(cells)).rstrip()

    return [fmt(list(table.headers)), *(fmt(row) for row in rows)]


def text_of(head: str, parts: Sequence[Section]) -> str:
    """Print sections as plain text under a first line: each section a title
    and its lines indented, a table as aligned columns."""
    out = [head]
    for section in parts:
        out.append("")
        out.append(section.title)
        for line in section.lines:
            if isinstance(line, Table):
                out.extend("  " + row for row in _table_text(line))
            else:
                out.append("  " + line)
    return clean("\n".join(out)) + "\n"


def render_text(document: Dict[str, Any]) -> str:
    """The plain text rendering, with the scan's handle on its first line."""
    return text_of(f"scan {document.get('scan')}", sections(document))


def _md_cell(value: Any) -> str:
    return _cell(value).replace("|", "\\|").replace("\n", " ")


def markdown_of(head: str, parts: Sequence[Section]) -> str:
    """Print sections as Markdown under a first line: each section a heading
    and a bullet list, a table as a Markdown table."""
    out = [head]
    for section in parts:
        out.append("")
        out.append(f"## {section.title}")
        out.append("")
        if section.prose:
            for index, line in enumerate(section.lines):
                if index:
                    out.append("")
                out.append(line)
            continue
        bullets: List[str] = []
        for line in section.lines:
            if isinstance(line, Table):
                if bullets:
                    out.extend(bullets)
                    bullets = []
                    out.append("")
                out.append("| " + " | ".join(str(h) for h in line.headers) + " |")
                out.append("| " + " | ".join("---" for _ in line.headers) + " |")
                for row in line.rows:
                    out.append("| " + " | ".join(_md_cell(c) for c in row) + " |")
                out.append("")
            else:
                text = _md_escape(line) if section.untrusted else line
                bullets.append(
                    f"- {text.strip()}" if not line.startswith("  ") else f"  - {text.strip()}"
                )
        out.extend(bullets)
    return clean("\n".join(out)).rstrip() + "\n"


def render_markdown(document: Dict[str, Any]) -> str:
    """The Markdown rendering, suitable for a pull request comment."""
    return markdown_of(f"Scan `{document.get('scan')}`", sections(document))
