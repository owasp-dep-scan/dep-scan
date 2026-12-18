"""The text and Markdown renderings of a ``depscan-diff`` document, and the
plain-language summary ``--narrate`` adds.

Both views, like the JSON, are made from the one document
:meth:`depscan.lib.scan_diff.ScanDiff.document` builds: a view chooses the
words and the layout, never the facts. The summary is built from templates
over the document, in a fixed order with fixed wording, and never by a
language model, so the same two scans always give the same text. The text uses
ASCII only, so it prints the same on a console of any code page.
"""

from typing import Any, Dict, List, Optional, Sequence, Tuple

from depscan.lib.why_render import Section, Table, markdown_of, text_of

#: How many components a table cell names before it counts the rest.
_COMPONENTS_SHOWN = 2

#: What the gate and the exit code do with a diff, said at the end of the
#: report so a reader does not take it for a check that can fail a build.
GATING_NOTE = (
    "A diff always exits 0 whatever it finds. To fail a build, use a decisions file "
    "or --fail-on, which gate the scan itself."
)

_COVERAGE_PHRASES = {
    "units": "the units differ",
    "database-flavor": "the database flavors differ",
    "database-build": "the database builds differ",
    "analyzers": "the analyzers differ",
    "stages": "a stage did not complete in both",
    "project-types": "the project types scanned differ",
    "projects": "the projects assessed differ",
}


def _short(purl: str) -> str:
    return purl[len("pkg:") :] if purl.startswith("pkg:") else purl


def _components(row: Dict[str, Any]) -> str:
    purls = [_short(p) for p in row.get("components") or []]
    if not purls:
        return "-"
    shown = ", ".join(purls[:_COMPONENTS_SHOWN])
    rest = len(purls) - _COMPONENTS_SHOWN
    return shown + (f" and {rest} more" if rest > 0 else "")


def _word(count: int, singular: str, plural: str) -> str:
    return singular if count == 1 else plural


# --- the summary -------------------------------------------------------------------------


def _names(values: Sequence[str]) -> str:
    return ", ".join(values)


def _unit_sentence(document: Dict[str, Any]) -> Optional[str]:
    units = document.get("units")
    if not units:
        return None
    parts = []
    for key, text in (
        ("added", "added"),
        ("removed", "removed"),
        ("moved", "moved to another commit"),
        ("becameDirty", "became dirty"),
        ("becameClean", "became clean"),
    ):
        names = units.get(key) or []
        if names:
            parts.append(f"{len(names)} {text} ({_names(names)})")
    if not parts:
        return None
    sentence = "Of the units, " + "; ".join(parts) + "."
    return sentence


def _not_scanned_sentence(document: Dict[str, Any]) -> Optional[str]:
    count = document["summary"]["notScanned"]
    if not count:
        return None
    return (
        f"{count} {_word(count, 'finding', 'findings')} of the old scan "
        f"{_word(count, 'is', 'are')} not in the new scan because it did not cover "
        f"{_word(count, 'it', 'them')}, and {_word(count, 'is', 'are')} not counted as fixed."
    )


def _coverage_sentence(document: Dict[str, Any]) -> str:
    kinds = [w["kind"] for w in document["warnings"] if w["kind"] in _COVERAGE_PHRASES]
    if kinds:
        phrases = [_COVERAGE_PHRASES[k] for k in kinds]
        listed = (
            phrases[0] if len(phrases) == 1 else ", ".join(phrases[:-1]) + " and " + phrases[-1]
        )
        return (
            f"Coverage changed between the scans: {listed}. Some of these changes may come from "
            "that and not from the code."
        )
    old, new = document["scans"]["old"], document["scans"]["new"]
    if old["database"] is not None and new["database"] is not None:
        built = (old["database"].get("builtUtc"), new["database"].get("builtUtc"))
        if built[0] and built[0] == built[1]:
            same = "the same database"
        else:
            same = "the same database flavor (a scan did not record its database build)"
        if old["analyzers"] is not None and new["analyzers"] is not None:
            same += " and analyzers"
        return f"Coverage is the same in both scans: {same}."
    return "Coverage was not compared: an input has no manifest."


def narrative(document: Dict[str, Any]) -> str:
    """The summary ``--narrate`` prints: the counts, what triage did, the
    highest-grade new finding, what happened to the units and whether the two
    scans looked at the same things."""
    summary = document["summary"]
    new, fixed, changed, unchanged = (summary[k] for k in ("new", "fixed", "changed", "unchanged"))
    sentences = [
        f"Compared with the old scan, {new} {_word(new, 'finding is', 'findings are')} new, "
        f"{fixed} {_word(fixed, 'is', 'are')} fixed and {changed} "
        f"{_word(changed, 'has', 'have')} changed; {unchanged} "
        f"{_word(unchanged, 'is', 'are')} unchanged."
    ]
    triaged, reopened = summary["triaged"], summary["reopened"]
    if triaged == 1:
        sentences.append(
            "1 of the changed findings was triaged away: it is still in the scan with a "
            "decision that suppresses it, which is not a fix."
        )
    elif triaged:
        sentences.append(
            f"{triaged} of the changed findings were triaged away: they are still in the scan "
            "with a decision that suppresses them, which is not a fix."
        )
    if reopened == 1:
        sentences.append("1 changed finding lost the decision that suppressed it.")
    elif reopened:
        sentences.append(f"{reopened} changed findings lost the decision that suppressed them.")
    rows = document["new"]["findings"]
    if rows:
        top = rows[0]
        grade = top.get("grade") or "unassessed"
        reach = (top.get("reach") or "not assessed").replace("_", " ")
        sentences.append(
            f"The highest-grade new finding is {top['rule']} on {_components(top)} "
            f"(grade {grade}, severity {top['severity']}, reach {reach})."
        )
    for sentence in (_unit_sentence(document), _not_scanned_sentence(document)):
        if sentence:
            sentences.append(sentence)
    sentences.append(_coverage_sentence(document))
    return " ".join(sentences)


# --- the sections -------------------------------------------------------------------------


def _grade(value: Optional[str]) -> str:
    return value or "-"


def _finding_table(rows: Sequence[Dict[str, Any]], *, units: bool, reasons: bool) -> Table:
    headers = ["grade", "severity", "rule", "component"]
    if units:
        headers.append("units")
    if reasons:
        headers.append("why")
    body = []
    for row in rows:
        cells: List[Any] = [_grade(row["grade"]), row["severity"], row["rule"], _components(row)]
        if units:
            cells.append(", ".join(row["units"]) or "-")
        if reasons:
            cells.append((row.get("reason") or {}).get("detail"))
        body.append(cells)
    return Table(headers, body)


def _value(name: str, value: Any) -> str:
    if value is None:
        return "none" if name in ("triage", "gate") else "-"
    if isinstance(value, list):
        return ", ".join(_short(str(v)) for v in value) or "-"
    return str(value)


_TRIAGE_MARKS = {
    "triaged": "triaged away, not fixed",
    "reopened": "the decision no longer suppresses it",
}


def _changed_table(rows: Sequence[Dict[str, Any]], *, units: bool) -> Table:
    headers = ["rule", "component"] + (["units"] if units else []) + ["field", "old", "new"]
    body = []
    for row in rows:
        for change in row["changes"]:
            new_value = _value(change["field"], change["new"])
            if change["field"] == "triage" and row.get("triaged"):
                new_value += f" ({_TRIAGE_MARKS[row['triaged']]})"
            cells: List[Any] = [row["rule"], _components(row)]
            if units:
                cells.append(", ".join(row["units"]) or "-")
            cells += [change["field"], _value(change["field"], change["old"]), new_value]
            body.append(cells)
    return Table(headers, body)


def _more(listing: Dict[str, Any]) -> Optional[str]:
    if listing["count"] > listing["returned"]:
        return f"{listing['returned']} of {listing['count']} shown; --limit 0 lists every finding"
    return None


def _grouped(rows: Sequence[Dict[str, Any]]) -> List[Tuple[Optional[str], List[Dict[str, Any]]]]:
    """Rows grouped by unit, a finding in several units under each of them,
    and the findings of no unit last."""
    groups: Dict[Optional[str], List[Dict[str, Any]]] = {}
    for row in rows:
        for unit in row["units"] or [None]:
            groups.setdefault(unit, []).append(row)
    ordered: List[Tuple[Optional[str], List[Dict[str, Any]]]] = [
        (unit, groups[unit]) for unit in sorted(u for u in groups if u is not None)
    ]
    if None in groups:
        ordered.append((None, groups[None]))
    return ordered


def _category(
    document: Dict[str, Any], key: str, title: str, *, units: bool, reasons: bool
) -> List[Section]:
    listing = document[key]
    if not listing["count"]:
        return []
    rows = listing["findings"]
    if not rows:
        return []
    sections: List[Section] = []
    more = _more(listing)
    groups = _grouped(rows) if units else [(None, rows)]
    for unit, group in groups:
        if units:
            where = f"in unit {unit}" if unit is not None else "in no unit"
            heading = f"{title} {where} ({len(group)}{' shown' if more else ''})"
        else:
            heading = f"{title} ({listing['count']})"
        table = (
            _changed_table(group, units=units)
            if key == "changed"
            else _finding_table(group, units=units, reasons=reasons)
        )
        sections.append(Section(heading, [table]))
    if more:
        sections[-1].lines.append(more)
    return sections


def _scan_line(label: str, scan: Dict[str, Any]) -> str:
    parts = [scan["source"] + (f" ({scan['handle']})" if scan.get("handle") else "")]
    parts.append(f"{scan['findings']} {_word(scan['findings'], 'finding', 'findings')}")
    if scan.get("startUtc"):
        parts.append(f"scanned {scan['startUtc']}")
    return f"{label}: " + ", ".join(parts)


def _counts_line(summary: Dict[str, int]) -> str:
    changed = f"{summary['changed']} changed"
    marks = []
    if summary["triaged"]:
        marks.append(f"{summary['triaged']} triaged away")
    if summary["reopened"]:
        marks.append(f"{summary['reopened']} reopened")
    if marks:
        changed += " (" + ", ".join(marks) + ")"
    line = f"{summary['new']} new, {summary['fixed']} fixed, {changed}, {summary['unchanged']} unchanged"
    if summary["notScanned"]:
        line += f", {summary['notScanned']} not scanned"
    return line


MOVEMENT_LABELS = {
    "hybrid-group-added": "hybrid group added",
    "hybrid-group-removed": "hybrid group removed",
    "classical-kex-removed": "classical key exchange removed",
    "classical-kex-added": "classical key exchange added",
    "class-changed": "IR 8547 class changed",
    "quantum-vulnerable-added": "new quantum-vulnerable use",
    "quantum-vulnerable-removed": "quantum-vulnerable use removed",
    "re-issued": "key or certificate re-issued",
    "post-quantum-regressed": "post-quantum key or certificate replaced by a quantum-vulnerable one",
    "library-ready": "library reached its first post-quantum version",
    "library-regressed": "library back below its first post-quantum version",
}


def _crypto_table(crypto: Dict[str, Any]) -> Optional[Table]:
    """One table of what moved in the crypto inventory: the movements and
    their counts, then the uses behind them."""
    movements = crypto.get("movements") or {}
    rows = []
    for name, count in sorted(movements.items()):
        if not count:
            continue
        rows.append([MOVEMENT_LABELS.get(name, name), str(count)])
    for name, counts in sorted((crypto.get("byFunction") or {}).items()):
        for function, count in sorted(counts.items()):
            rows.append([f"use {name} ({function})", str(count)])
    if not rows:
        return None
    return Table(["what moved", "count"], rows)


def _crypto_sections(crypto: Dict[str, Any]) -> List[Section]:
    """The crypto section of a diff: what moved, one table, then the uses
    of each movement, then what could not be compared."""
    out: List[Section] = []
    table = _crypto_table(crypto)
    if table is None and not crypto.get("notAssessed"):
        return out
    if table is not None:
        out.append(Section("Crypto inventory", [table]))
    for name in ("added", "removed", "changed", "reIssued"):
        listing = crypto.get(name) or {}
        if not listing.get("count"):
            continue
        rows = []
        for use in listing.get("uses") or []:
            where = str(use.get("file") or "")
            if use.get("line") is not None:
                where += f":{use['line']}"
            line = f"{use.get('name') or use.get('identity')} at {where or 'no place stated'}"
            klass = use.get("pqcClass")
            if klass:
                line += f" ({klass})"
            movements = use.get("movements") or []
            if movements:
                line += " [" + ", ".join(MOVEMENT_LABELS.get(m, m) for m in movements) + "]"
            for change in use.get("changes") or []:
                line += f"; {change['fact']}: {change.get('before')!r} -> {change.get('after')!r}"
            if use.get("movement") == "re-issued":
                before = (use.get("before") or {}).get("identity")
                after = (use.get("after") or {}).get("identity")
                line = f"at {where}: {before} -> {after}"
            rows.append(line)
        out.append(Section(f"Crypto: {name} ({listing['count']})", rows))
    for row in crypto.get("notAssessed") or []:
        out.append(
            Section(
                "Crypto: not assessed",
                [f"{row.get('side')}: {row.get('reason')}"],
            )
        )
    return out


def _unit_table(units: Dict[str, Any]) -> Optional[Table]:
    rows = []
    for item in units["byUnit"]:
        old, new = item.get("old") or {}, item.get("new") or {}
        counts = item["counts"]
        rows.append(
            [
                item["unit"],
                ", ".join(item["status"]) or "-",
                (old.get("commit") or "-")[:12],
                (new.get("commit") or "-")[:12],
                counts["new"],
                counts["fixed"],
                counts["changed"],
                counts["notScanned"],
            ]
        )
    if not rows:
        return None
    return Table(
        ["unit", "status", "old commit", "new commit", "new", "fixed", "changed", "not scanned"],
        rows,
    )


def sections(document: Dict[str, Any]) -> List[Section]:
    """The sections of a diff document in print order: the warnings first,
    then the two scans, the summary, the units, one table for each list and
    what the inputs could not say."""
    out: List[Section] = []
    if document["warnings"]:
        out.append(Section("Warnings", [w["message"] for w in document["warnings"]]))
    old, new = document["scans"]["old"], document["scans"]["new"]
    out.append(Section("Scans", [_scan_line("old", old), _scan_line("new", new)]))
    summary = document["summary"]
    if "narrative" in document:
        out.append(Section("Summary", [document["narrative"], _counts_line(summary)], prose=True))
    else:
        out.append(Section("Summary", [_counts_line(summary)]))
    units = document.get("units")
    workspace = units is not None
    if workspace and units["byUnit"]:
        table = _unit_table(units)
        if table is not None:
            out.append(Section("Units", [table]))
    out += _category(document, "new", "New findings", units=workspace, reasons=True)
    out += _category(document, "fixed", "Fixed findings", units=workspace, reasons=True)
    out += _category(document, "changed", "Changed findings", units=workspace, reasons=False)
    out += _category(
        document,
        "notScanned",
        "Findings the new scan did not cover",
        units=workspace,
        reasons=True,
    )
    unchanged = document["unchanged"]
    if unchanged["count"] and not unchanged["returned"]:
        out.append(
            Section(
                f"Unchanged findings ({unchanged['count']})",
                ["not listed; --all lists them"],
            )
        )
    else:
        out += _category(
            document, "unchanged", "Unchanged findings", units=workspace, reasons=False
        )
    gaps = document["notAssessed"]
    if gaps:
        out.append(Section("Not assessed", [f"{g['fact']}: {g['reason']}" for g in gaps]))
    crypto = document.get("crypto") or {}
    out += _crypto_sections(crypto)
    out.append(Section("Gating", [GATING_NOTE]))
    return out


def render_text(document: Dict[str, Any]) -> str:
    """The plain text rendering."""
    return text_of("depscan diff", sections(document))


def render_markdown(document: Dict[str, Any]) -> str:
    """The Markdown rendering, suitable for a pull request comment."""
    return markdown_of("# dep-scan diff", sections(document))
