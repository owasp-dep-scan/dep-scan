"""Render a ``depscan-focus`` document as plain text or Rich terminal sections.

Every rendering reads the same ``depscan-focus`` document that
:func:`depscan.api.focus` returns, so the console after a scan,
``depscan report``, ``depscan report --format markdown``, JSON output and
MCP ``get_focus`` list the same focus items in the same order.

Outside an interactive terminal (pipes, CI logs, coding-agent shells) or
when ``NO_COLOR`` is set, levels 0 and 1 emit plain ASCII text within 100
columns without cutting any ``dsf1:`` finding id or ``cl-``/``cmp-`` handle.
Interactive terminals render the same sections through
:mod:`depscan.lib.rich_views`.
"""

import re
import textwrap
from typing import Any, List, Mapping, Optional

from analysis_lib.terminal import clean, clean_document
from depscan.lib import rich_views
from depscan.lib.verdict_words import (
    EXCLUSION_WORDS,
    beyond_limit,
    coverage_sentence,
    exclusion_summary,
)
from depscan.lib.why_render import Section, Table

#: Valid report detail levels.
REPORT_LEVELS = (0, 1, 2, 3)

#: Valid audience presets and the default level each implies when --level is
#: not given explicitly.
AUDIENCES = ("developer", "analyst", "release")
AUDIENCE_DEFAULT_LEVEL = {
    "developer": 1,
    "analyst": 2,
    "release": 0,
}

#: Maximum column width for plain text rendering outside a terminal.
MAX_LINE_WIDTH = 100

#: Maximum clusters and coverage gaps printed on a level-1 console summary so
#: a typical repository scan fits within one screen (50 lines at 100 columns).
MAX_TEXT_CLUSTERS = 6
MAX_TEXT_GAPS = 6


def resolve_level(level: Optional[int], audience: Optional[str], *, default: int = 1) -> int:
    """Resolve effective report level: explicit ``--level`` wins over audience."""
    if level is not None:
        return int(level)
    if audience in AUDIENCE_DEFAULT_LEVEL:
        return AUDIENCE_DEFAULT_LEVEL[audience]
    return default


def _short_purl(purl: str) -> str:
    return purl[len("pkg:") :] if purl.startswith("pkg:") else purl


def _trim(text: str, width: int) -> str:
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def _wrap_indent(text: str, *, indent: str = "  ", width: int = MAX_LINE_WIDTH) -> List[str]:
    avail = max(20, width - len(indent))
    wrapped = textwrap.wrap(
        text,
        width=avail,
        break_long_words=False,
        break_on_hyphens=False,
    )
    if not wrapped:
        return [indent + text] if text else []
    out: List[str] = []
    for line in wrapped:
        full = indent + line
        if len(full) > width and not _contains_handle(line):
            full = _trim(full, width)
        out.append(full)
    return out


#: A finding id or a scan, component, cluster or evidence handle, matched as
#: a whole token so that names such as ``dev-index.js`` or ``basic-auth`` do
#: not count as handles.
_HANDLE_RE = re.compile(
    r"(?<![0-9A-Za-z_-])"
    r"(?:dsf1:[0-9a-f]{64}|(?:sc|cmp)-[0-9a-f]{12,64}|cl-[0-9a-f]{12}|ev-[0-9a-f]{16}(?:-[0-9]+)?)"
    r"(?![0-9A-Za-z_-])"
)


def _contains_handle(text: str) -> bool:
    """Whether ``text`` holds a finding id or handle that must not be cut."""
    return _HANDLE_RE.search(text) is not None


def _shell_words(command: str) -> List[str]:
    """Split ``command`` at the spaces outside single and double quotes,
    keeping each word exactly as written (quotes included)."""
    words: List[str] = []
    current: List[str] = []
    quote = ""
    escaped = False
    for ch in command:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if ch == "\\" and quote != "'":
            current.append(ch)
            escaped = True
            continue
        if quote:
            current.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in ("'", '"'):
            quote = ch
            current.append(ch)
            continue
        if ch.isspace():
            if current:
                words.append("".join(current))
                current = []
            continue
        current.append(ch)
    if current:
        words.append("".join(current))
    return words


def _command_lines(command: str, *, indent: str, width: int = MAX_LINE_WIDTH) -> List[str]:
    """Print a shell command whole: when it does not fit on one line it
    continues on the next with a trailing backslash, broken only between
    words, so a copied command runs as printed. A single word longer than
    the line stays whole on its own line."""
    one = indent + command
    if len(one) <= width:
        return [one]
    words = _shell_words(command)
    if not words:
        return [one]
    lines: List[str] = []
    cont = indent + "  "
    current = indent + words[0]
    for word in words[1:]:
        # Two columns are kept for the " \\" continuation marker.
        if len(current) + 1 + len(word) + 2 <= width:
            current += " " + word
        else:
            lines.append(current + " \\")
            current = cont + word
    lines.append(current)
    return lines


def _verdict_lines(doc: Mapping[str, Any], *, width: int = MAX_LINE_WIDTH) -> List[str]:
    """The verdict sentence, then the reasons the other findings are not in
    focus and the failed gate checks; nothing is printed for a count of zero."""
    verdict = doc["verdict"]
    lines: List[str] = []
    lines.extend(_wrap_indent(str(verdict["sentence"]), indent="  ", width=width))
    excluded = exclusion_summary(verdict.get("excludedByReason") or {})
    if excluded:
        lines.extend(_wrap_indent(f"Not in focus: {excluded}.", indent="  ", width=width))
    return lines


def _excluded_lines(doc: Mapping[str, Any], *, width: int = MAX_LINE_WIDTH) -> List[str]:
    buckets = doc.get("excluded") or []
    if not buckets:
        return ["  No findings excluded."]
    lines: List[str] = []
    for bucket in buckets:
        reason = EXCLUSION_WORDS.get(str(bucket["reason"]), str(bucket["reason"]))
        line = f"{reason} ({bucket['rule']}): {bucket['count']}"
        lines.extend(_wrap_indent(line, indent="  ", width=width))
    return lines


def _focus_lines(doc: Mapping[str, Any], *, width: int = MAX_LINE_WIDTH) -> List[str]:
    items = doc.get("items") or []
    if not items:
        return ["  No findings in focus."]
    from depscan.lib import markdown_report

    clusters = {c.get("id"): c for c in doc.get("clusters") or [] if isinstance(c, Mapping)}
    lines: List[str] = []
    for item in items:
        reasons = item.get("reasons") or {}
        grade = reasons.get("grade") or "-"
        reach = reasons.get("reach") or "-"
        rule_id = reasons.get("focusRule") or "-"
        comps = item.get("components") or []
        pkg = _short_purl(comps[0]) if comps else "-"
        prefix = f"  #{item['position']} {item['rule']} [{item['severity']}/{grade}/{reach}] "
        suffix = f" ({rule_id})"
        room_for_pkg = width - len(prefix) - len(suffix)
        if room_for_pkg >= 8:
            pkg_str = _trim(pkg, room_for_pkg)
            head = f"{prefix}{pkg_str}{suffix}"
        else:
            head = _trim(f"{prefix}{pkg}{suffix}", width)
        lines.append(head)

        # Keep the full dsf1 id intact on its own subline (5 + 69 = 74 <= 100).
        id_line = f"     {item['id']}"
        extras: List[str] = []
        fix = reasons.get("fix") or {}
        replacement = fix.get("replacement")
        shipping = markdown_report.shipping_package(item, clusters.get(item.get("clusterId")))
        if shipping:
            extras.append(f"in {markdown_report.package_label(shipping)}")
        if fix_target := _target_label(fix):
            extras.append(f"fix->{fix_target}")
        moved = reasons.get("movedByIntelligence")
        if moved:
            extras.append(f"intel:{moved}")
        if extras:
            candidate = id_line + "  " + " ".join(extras)
            if len(candidate) <= width:
                id_line = candidate
            elif replacement or shipping:
                # Too long for the id's line, and what to do about the finding.
                id_line += "\n     " + " ".join(extras)
        lines.extend(id_line.split("\n"))
        for fact in ("build", "function"):
            if words := reasons.get(fact):
                lines.extend(_wrap_indent(str(words), indent="     ", width=width))
        if behind := (item.get("standsFor") or {}).get("count"):
            text = f"and {markdown_report.behind_words(item)}: one upgrade for all {behind + 1}"
            lines.extend(_wrap_indent(text, indent="     ", width=width))
    verdict = doc["verdict"]
    if omitted := beyond_limit(verdict):
        lines.append(
            f"  ... and {omitted} more that match the focus rules ({verdict['focusCount']} of "
            f"{verdict['candidates']} shown)"
        )
    return lines


def _target_label(target: Mapping[str, Any]) -> str:
    """The version a target or a finding's fix names, as the Markdown and
    HTML reports write it."""
    from depscan.lib import markdown_report

    return markdown_report.target_label(target)


def _target_value(cluster: Mapping[str, Any], target: Mapping[str, Any], key: str) -> Any:
    """A target's field; a cluster's only target leaves out the fields that
    repeat the cluster's, so those come from the cluster."""
    if key in target:
        return target[key]
    if len(cluster.get("targets") or []) == 1:
        return cluster.get(key)
    return None


def _targets_cell(cluster: Mapping[str, Any]) -> str:
    """The versions in use and their targets, as one table cell."""
    targets = [t for t in cluster.get("targets") or [] if isinstance(t, Mapping)]
    if not targets:
        return "none"
    parts = []
    for target in targets:
        origin = ", ".join(str(v) for v in target.get("fromVersions") or []) or "?"
        parts.append(f"{origin} -> {_target_label(target)}")
    return "; ".join(parts)


def _commands_cell(cluster: Mapping[str, Any]) -> str:
    """The upgrade commands (or the notes where no command applies), as one cell."""
    parts = []
    for target in cluster.get("targets") or []:
        if not isinstance(target, Mapping):
            continue
        text = _target_value(cluster, target, "upgradeCommand") or target.get("upgradeNote")
        if text and text not in parts:
            parts.append(str(text))
    return "; ".join(parts) or "-"


def _cluster_lines(
    doc: Mapping[str, Any],
    *,
    width: int = MAX_LINE_WIDTH,
    max_shown: int = MAX_TEXT_CLUSTERS,
) -> List[str]:
    clusters = doc.get("clusters") or []
    if not clusters:
        return ["  No fixable vulnerability clusters."]
    shown = clusters[:max_shown]
    lines: List[str] = []
    for cluster in shown:
        pkg = _short_purl(str(cluster["package"]))
        targets = [t for t in cluster.get("targets") or [] if isinstance(t, Mapping)]
        dep_type = str(cluster["dependencyType"])
        count = int(cluster["resolvesCount"])
        prefix = f"  {cluster['id']} "
        replaced = len(targets) == 1 and bool(targets[0].get("replacement"))
        if replaced:
            # Two package names do not fit one line.
            suffix = f" (major:{cluster['crossesMajor']}, {dep_type}, resolves {count})"
        elif len(targets) == 1:
            suffix = (
                f" -> {_target_label(targets[0])} (major:{cluster['crossesMajor']}, "
                f"{dep_type}, resolves {count})"
            )
        elif targets:
            suffix = f" -> {len(targets)} targets ({dep_type}, resolves {count})"
        else:
            suffix = f" no fixing upgrade ({int(cluster.get('unresolvedCount') or 0)} unresolved)"
        room = width - len(prefix) - len(suffix)
        if room >= 8:
            head = f"{prefix}{_trim(pkg, room)}{suffix}"
        else:
            head = _trim(f"{prefix}{pkg}{suffix}", width)
        lines.append(head)
        if replaced:
            lines.append(f"     replace with {_target_label(targets[0])}")
        for target in targets:
            check = _target_value(cluster, target, "targetCheck")
            note = _target_value(cluster, target, "targetCheckNote") or cluster.get(
                "targetCheckNote"
            )
            why = f" ({note})" if check == "moved" and note else ""
            if len(targets) > 1:
                origin = ", ".join(str(v) for v in target.get("fromVersions") or []) or "?"
                major = _target_value(cluster, target, "crossesMajor")
                lines.extend(
                    _wrap_indent(
                        f"{origin} -> {_target_label(target)} (major:{major}, check:{check}){why}",
                        indent="     ",
                        width=width,
                    )
                )
            elif check not in (None, "verified", "not-checked"):
                lines.extend(
                    _wrap_indent(f"target check: {check}{why}", indent="     ", width=width)
                )
            if target.get("targetWarning"):
                lines.extend(
                    _wrap_indent(str(target["targetWarning"]), indent="     ", width=width)
                )
            command = _target_value(cluster, target, "upgradeCommand")
            if command:
                lines.extend(_command_lines(str(command), indent="     ", width=width))
            if target.get("upgradeNote"):
                lines.extend(_wrap_indent(str(target["upgradeNote"]), indent="     ", width=width))
        if cluster.get("renameNote"):
            lines.extend(_wrap_indent(str(cluster["renameNote"]), indent="     ", width=width))
        if cluster.get("adviceNote"):
            lines.extend(_wrap_indent(str(cluster["adviceNote"]), indent="     ", width=width))
        if cluster.get("directParents"):
            parent = _short_purl(str(cluster["directParents"][0]["purl"]))
            more = int(cluster.get("directParentsTotal") or 0) - 1
            extra = f" and {more} more" if more > 0 else ""
            p_line = f"via parent {parent}{extra} (upgrade parent or add override)"
            lines.extend(_wrap_indent(p_line, indent="     ", width=width))
    total = int(doc.get("clustersTotal") or len(clusters))
    if total > len(shown):
        lines.append(
            f"  ... and {total - len(shown)} more cluster(s) ({len(shown)} of {total} shown)"
        )
    return lines


def _coverage_lines(
    doc: Mapping[str, Any],
    *,
    width: int = MAX_LINE_WIDTH,
    max_gaps: int = MAX_TEXT_GAPS,
) -> List[str]:
    verdict = doc["verdict"]
    na_stages_total = int(verdict["notAssessedStagesTotal"])
    sentence = coverage_sentence(verdict)
    if not sentence:
        return ["  Every component was assessed and every analysis step ran."]
    lines: List[str] = _wrap_indent(sentence, indent="  ", width=width)
    na_by_reason = verdict.get("notAssessedByReason") or {}
    if na_by_reason:
        summary = ", ".join(f"{k} {v}" for k, v in na_by_reason.items())
        lines.extend(_wrap_indent(f"Not assessed because: {summary}", indent="  ", width=width))
    gaps = verdict.get("notAssessedStages") or []
    for gap in gaps[:max_gaps]:
        label = str(gap.get("stage") or "stage")
        if gap.get("projectType"):
            label += f"/{gap['projectType']}"
        if gap.get("analyzer"):
            label += f" ({gap['analyzer']})"
        lines.extend(_wrap_indent(f"- {label}: {gap['reason']}", indent="  ", width=width))
    if na_stages_total > min(len(gaps), max_gaps):
        rem = na_stages_total - min(len(gaps), max_gaps)
        lines.append(f"  ... and {rem} more gap(s)")
    return lines


def _detail_lines(doc: Mapping[str, Any], *, width: int = MAX_LINE_WIDTH) -> List[str]:
    items = doc.get("items") or []
    if not items:
        return ["  No focus items to detail."]
    lines: List[str] = []
    for item in items:
        reasons = item.get("reasons") or {}
        lines.append(f"  #{item['position']} {item['id']}")
        rule_desc = reasons.get("focusRuleDescription")
        rule_line = f"rule: {reasons.get('focusRule')} (row {reasons.get('focusRulePosition')})"
        if rule_desc:
            rule_line += f" - {rule_desc}"
        lines.extend(_wrap_indent(rule_line, indent="    ", width=width))
        grade_line = (
            f"grade: {reasons.get('grade') or '-'} (rule {reasons.get('gradeRule') or '-'}), "
            f"reach: {reasons.get('reach') or '-'}, exposure: {reasons.get('exposure') or '-'}, "
            f"barrier: {reasons.get('barrier') or '-'}"
        )
        lines.extend(_wrap_indent(grade_line, indent="    ", width=width))
        witnesses = reasons.get("witnessIds") or []
        if witnesses:
            lines.append("    witnesses: " + ", ".join(witnesses))
        intel = reasons.get("intelligence") or []
        if intel:
            lines.extend(
                _wrap_indent("intelligence: " + ", ".join(intel), indent="    ", width=width)
            )
        if reasons.get("movedByIntelligence"):
            lines.extend(
                _wrap_indent(
                    f"moved by intelligence: {reasons['movedByIntelligence']}",
                    indent="    ",
                    width=width,
                )
            )
        if item.get("clusterId"):
            lines.append(f"    cluster: {item['clusterId']}")
        if item.get("units") or item.get("projects"):
            where = ", ".join([*(item.get("units") or []), *(item.get("projects") or [])])
            lines.extend(_wrap_indent(f"where: {where}", indent="    ", width=width))
    return lines


#: The sections each level adds to the one below it. A level bounds the
#: sections whatever the audience; the audience only orders them.
LEVEL_SECTIONS = {
    0: ("verdict",),
    1: ("focus", "clusters", "coverage"),
    2: ("excluded",),
    3: ("details",),
}

#: Section order per audience (None is the order without --audience).
AUDIENCE_ORDER = {
    None: ("verdict", "focus", "clusters", "coverage", "excluded", "details"),
    "developer": ("verdict", "clusters", "focus", "coverage", "excluded", "details"),
    "analyst": ("verdict", "excluded", "coverage", "focus", "clusters", "details"),
    "release": ("verdict", "coverage", "focus", "clusters", "excluded", "details"),
}

#: Sections an audience preset adds to its default level when --level is
#: not given: the release preset is level 0 with the coverage panel.
AUDIENCE_PRESET_EXTRAS = {"release": ("coverage",)}


def _section_order(level: int, audience: Optional[str], *, preset: bool = False) -> List[str]:
    """The sections to render, in order.

    ``level`` bounds which sections appear and ``audience`` orders them.
    ``preset`` is true when the level is the audience's default rather than
    an explicit ``--level``; only then does the preset add its extras.
    """
    allowed = set()
    for lvl, keys in LEVEL_SECTIONS.items():
        if lvl <= level:
            allowed.update(keys)
    if preset and audience in AUDIENCE_PRESET_EXTRAS:
        allowed.update(AUDIENCE_PRESET_EXTRAS[audience])
    order = AUDIENCE_ORDER.get(audience, AUDIENCE_ORDER[None])
    return [key for key in order if key in allowed]


def render_focus_text(
    doc: Mapping[str, Any],
    *,
    level: int = 1,
    audience: Optional[str] = None,
    width: int = MAX_LINE_WIDTH,
    preset: bool = False,
) -> str:
    """Render ``doc`` as plain text within ``width`` columns (no ANSI codes)."""
    doc = clean_document(doc)
    order = _section_order(level, audience, preset=preset)
    titles = {
        "verdict": "Verdict",
        "excluded": "Excluded",
        "focus": "Focus",
        "clusters": "Remedy clusters",
        "coverage": "Coverage",
        "details": "Focus details",
    }
    builders = {
        "verdict": lambda: _verdict_lines(doc, width=width),
        "excluded": lambda: _excluded_lines(doc, width=width),
        "focus": lambda: _focus_lines(doc, width=width),
        "clusters": lambda: _cluster_lines(doc, width=width),
        "coverage": lambda: _coverage_lines(doc, width=width),
        "details": lambda: _detail_lines(doc, width=width),
    }
    blocks: List[str] = []
    for key in order:
        body = builders[key]()
        blocks.append("\n".join([titles[key], *body]))
    return "\n\n".join(blocks) + "\n"


def _rich_lines(lines: List[str]) -> List[str]:
    """Plain lines without the two-column section indent the Rich view adds
    back, keeping the deeper indentation of continuation lines."""
    return [line[2:] if line.startswith("  ") else line for line in lines]


def _rich_sections(
    doc: Mapping[str, Any],
    *,
    level: int = 1,
    audience: Optional[str] = None,
    width: int = MAX_LINE_WIDTH,
    preset: bool = False,
) -> List[Section]:
    """The sections of the Rich view.

    The focus set and the clusters use the plain text lines at the
    terminal's width (at most 100 columns), so the terminal shows the same
    facts as a pipe in a comparable number of lines: a nine-column table
    with a 69-character finding id cannot fit 100 columns and would fall
    back to one stacked block per row.
    """
    doc = clean_document(doc)
    order = _section_order(level, audience, preset=preset)
    width = max(40, min(int(width), MAX_LINE_WIDTH))
    titles = {
        "verdict": "Verdict",
        "excluded": "Excluded",
        "focus": "Focus",
        "clusters": "Remedy clusters",
        "coverage": "Coverage",
        "details": "Focus details",
    }
    sections: List[Section] = []
    for key in order:
        if key == "excluded":
            buckets = doc.get("excluded") or []
            if buckets:
                table = Table(
                    ["reason", "rule", "count"],
                    [
                        [EXCLUSION_WORDS.get(str(b["reason"]), b["reason"]), b["rule"], b["count"]]
                        for b in buckets
                    ],
                )
                sections.append(Section("Excluded", [table]))
            else:
                sections.append(Section("Excluded", ["No findings excluded."]))
            continue
        builder = {
            "verdict": _verdict_lines,
            "focus": _focus_lines,
            "clusters": _cluster_lines,
            "coverage": _coverage_lines,
            "details": _detail_lines,
        }[key]
        sections.append(Section(titles[key], _rich_lines(builder(doc, width=width))))
    return sections


def print_focus(
    doc: Mapping[str, Any],
    *,
    level: int = 1,
    audience: Optional[str] = None,
    head: Optional[str] = None,
    console=None,
    preset: bool = False,
) -> None:
    """Print the focus document: Rich views on an interactive terminal, plain
    100-column text otherwise."""
    if rich_views.enabled():
        from depscan.lib.logger import console as default_console

        width = getattr(console or default_console, "width", MAX_LINE_WIDTH) or MAX_LINE_WIDTH
        sections = _rich_sections(doc, level=level, audience=audience, width=width, preset=preset)
        rich_views.print_sections(clean(head or "dep-scan summary"), sections, console=console)
        return
    import sys

    text = render_focus_text(doc, level=level, audience=audience, preset=preset)
    if head:
        text = f"{clean(head)}\n\n{text}"
    sys.stdout.write(text)
    sys.stdout.flush()
