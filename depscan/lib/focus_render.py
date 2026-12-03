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

import textwrap
from typing import Any, List, Mapping, Optional

from depscan.lib import rich_views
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


def _contains_handle(text: str) -> bool:
    return any(tok in text for tok in ("dsf1:", "cmp-", "cl-", "ev-", "sc-"))


def _verdict_lines(doc: Mapping[str, Any], *, width: int = MAX_LINE_WIDTH) -> List[str]:
    verdict = doc["verdict"]
    lines: List[str] = []
    lines.extend(_wrap_indent(str(verdict["sentence"]), indent="  ", width=width))
    counts_line = (
        f"Findings: {verdict['total']} total, {verdict['focusCount']} in focus "
        f"({verdict['candidates']} candidates), {verdict['excludedTotal']} excluded"
    )
    lines.extend(_wrap_indent(counts_line, indent="  ", width=width))
    excluded_by_reason = verdict.get("excludedByReason") or {}
    if excluded_by_reason:
        summary = ", ".join(f"{reason} {count}" for reason, count in excluded_by_reason.items())
        lines.extend(_wrap_indent(f"Excluded: {summary}", indent="  ", width=width))
    gate = verdict.get("gate") or {}
    if gate.get("ran"):
        gate_line = (
            f"Gate: {gate['status']} (exit {gate['exitCode']}, "
            f"{gate['failed']} fail, {gate['warned']} warn, "
            f"{gate['requireFailed']} require-not-assessed)"
        )
        lines.extend(_wrap_indent(gate_line, indent="  ", width=width))
    baseline = verdict.get("baseline") or {}
    if baseline.get("used"):
        lines.extend(
            _wrap_indent(
                f"Baseline: {baseline['new']} new, {baseline['existing']} existing",
                indent="  ",
                width=width,
            )
        )
    return lines


def _excluded_lines(doc: Mapping[str, Any], *, width: int = MAX_LINE_WIDTH) -> List[str]:
    buckets = doc.get("excluded") or []
    if not buckets:
        return ["  No findings excluded."]
    lines: List[str] = []
    for bucket in buckets:
        line = f"{bucket['reason']} ({bucket['rule']}): {bucket['count']}"
        lines.extend(_wrap_indent(line, indent="  ", width=width))
    return lines


def _focus_lines(doc: Mapping[str, Any], *, width: int = MAX_LINE_WIDTH) -> List[str]:
    items = doc.get("items") or []
    if not items:
        return ["  No findings in focus."]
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
        fix_target = (reasons.get("fix") or {}).get("targetVersion")
        if fix_target:
            extras.append(f"fix->{fix_target}")
        moved = reasons.get("movedByIntelligence")
        if moved:
            extras.append(f"intel:{moved}")
        if extras:
            candidate = id_line + "  " + " ".join(extras)
            if len(candidate) <= width:
                id_line = candidate
        lines.append(id_line)
    verdict = doc["verdict"]
    if verdict["candidates"] > verdict["focusCount"]:
        omitted = verdict["candidates"] - verdict["focusCount"]
        lines.append(
            f"  ... and {omitted} more candidate(s) below cap ({verdict['focusCount']} of "
            f"{verdict['candidates']} shown)"
        )
    return lines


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
        parts.append(f"{origin} -> {target['targetVersion']}")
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
        if len(targets) == 1:
            suffix = (
                f" -> {targets[0]['targetVersion']} (major:{cluster['crossesMajor']}, "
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
        for target in targets:
            check = _target_value(cluster, target, "targetCheck")
            if len(targets) > 1:
                origin = ", ".join(str(v) for v in target.get("fromVersions") or []) or "?"
                major = _target_value(cluster, target, "crossesMajor")
                lines.append(
                    _trim(
                        f"     {origin} -> {target['targetVersion']} "
                        f"(major:{major}, check:{check})",
                        width,
                    )
                )
            elif check not in (None, "verified", "not-checked"):
                lines.append(_trim(f"     target check: {check}", width))
            command = _target_value(cluster, target, "upgradeCommand")
            if command:
                lines.append(_trim(f"     {command}", width))
            if target.get("upgradeNote"):
                lines.extend(_wrap_indent(str(target["upgradeNote"]), indent="     ", width=width))
        if cluster.get("directParents"):
            parent = _short_purl(str(cluster["directParents"][0]["purl"]))
            more = int(cluster.get("directParentsTotal") or 0) - 1
            extra = f" and {more} more" if more > 0 else ""
            p_line = f"     via parent {parent}{extra} (upgrade parent or add override)"
            lines.append(_trim(p_line, width))
    total = int(doc.get("clustersTotal") or len(clusters))
    if total > len(shown):
        lines.append(f"  ... and {total - len(shown)} more cluster(s) ({len(shown)} of {total} shown)")
    return lines


def _coverage_lines(
    doc: Mapping[str, Any],
    *,
    width: int = MAX_LINE_WIDTH,
    max_gaps: int = MAX_TEXT_GAPS,
) -> List[str]:
    verdict = doc["verdict"]
    na_findings = int(verdict["notAssessedFindings"])
    na_stages_total = int(verdict["notAssessedStagesTotal"])
    lines: List[str] = [
        f"  Not assessed: {na_findings} finding(s), {na_stages_total} stage/analyzer gap(s)"
    ]
    na_by_reason = verdict.get("notAssessedByReason") or {}
    if na_by_reason:
        summary = ", ".join(f"{k} {v}" for k, v in na_by_reason.items())
        lines.extend(_wrap_indent(f"Finding gaps: {summary}", indent="  ", width=width))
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


def _section_order(level: int, audience: Optional[str]) -> List[str]:
    if audience == "developer":
        order = ["verdict"]
        if level >= 1:
            order.extend(["clusters", "focus", "coverage"])
        if level >= 3:
            order.append("details")
        return order
    if audience == "analyst":
        order = ["verdict", "excluded", "coverage"]
        if level >= 1:
            order.extend(["focus", "clusters"])
        if level >= 3:
            order.append("details")
        return order
    if audience == "release":
        order = ["verdict", "coverage"]
        if level >= 1:
            order.extend(["focus", "clusters"])
        if level >= 3:
            order.append("details")
        return order
    order = ["verdict"]
    if level >= 1:
        order.extend(["focus", "clusters", "coverage"])
    if level >= 3:
        order.append("details")
    return order


def render_focus_text(
    doc: Mapping[str, Any],
    *,
    level: int = 1,
    audience: Optional[str] = None,
    width: int = MAX_LINE_WIDTH,
) -> str:
    """Render ``doc`` as plain text within ``width`` columns (no ANSI codes)."""
    order = _section_order(level, audience)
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


def _rich_sections(
    doc: Mapping[str, Any],
    *,
    level: int = 1,
    audience: Optional[str] = None,
) -> List[Section]:
    order = _section_order(level, audience)
    sections: List[Section] = []
    for key in order:
        if key == "verdict":
            lines = [line.strip() for line in _verdict_lines(doc, width=200)]
            sections.append(Section("Verdict", lines))
        elif key == "excluded":
            buckets = doc.get("excluded") or []
            if buckets:
                table = Table(
                    ["reason", "rule", "count"],
                    [[b["reason"], b["rule"], b["count"]] for b in buckets],
                )
                sections.append(Section("Excluded", [table]))
            else:
                sections.append(Section("Excluded", ["No findings excluded."]))
        elif key == "focus":
            items = doc.get("items") or []
            if items:
                table = Table(
                    ["#", "finding", "rule", "severity", "grade", "reach", "component", "focus rule"],
                    [
                        [
                            item["position"],
                            item["id"],
                            item["rule"],
                            item["severity"],
                            (item.get("reasons") or {}).get("grade"),
                            (item.get("reasons") or {}).get("reach"),
                            _short_purl(item["components"][0]) if item.get("components") else None,
                            (item.get("reasons") or {}).get("focusRule"),
                        ]
                        for item in items
                    ],
                )
                lines: List[Any] = [table]
                verdict = doc["verdict"]
                if verdict["candidates"] > verdict["focusCount"]:
                    lines.append(
                        f"... and {verdict['candidates'] - verdict['focusCount']} more candidate(s) below cap"
                    )
                sections.append(Section("Focus", lines))
            else:
                sections.append(Section("Focus", ["No findings in focus."]))
        elif key == "clusters":
            clusters = doc.get("clusters") or []
            if clusters:
                table = Table(
                    ["cluster", "package", "target", "major", "type", "resolves", "command"],
                    [
                        [
                            c["id"],
                            _short_purl(c["package"]),
                            _targets_cell(c),
                            c["crossesMajor"],
                            c["dependencyType"],
                            c["resolvesCount"],
                            _commands_cell(c),
                        ]
                        for c in clusters[:MAX_TEXT_CLUSTERS]
                    ],
                )
                lines = [table]
                total = int(doc.get("clustersTotal") or len(clusters))
                if total > MAX_TEXT_CLUSTERS:
                    lines.append(
                        f"... and {total - MAX_TEXT_CLUSTERS} more cluster(s) "
                        f"({MAX_TEXT_CLUSTERS} of {total} shown)"
                    )
                sections.append(Section("Remedy clusters", lines))
            else:
                sections.append(Section("Remedy clusters", ["No fixable vulnerability clusters."]))
        elif key == "coverage":
            lines = [line.strip() for line in _coverage_lines(doc, width=200)]
            sections.append(Section("Coverage", lines))
        elif key == "details":
            lines = [line.strip() for line in _detail_lines(doc, width=200)]
            sections.append(Section("Focus details", lines))
    return sections


def print_focus(
    doc: Mapping[str, Any],
    *,
    level: int = 1,
    audience: Optional[str] = None,
    head: Optional[str] = None,
    console=None,
) -> None:
    """Print the focus document: Rich views on an interactive terminal, plain
    100-column text otherwise."""
    if rich_views.enabled():
        sections = _rich_sections(doc, level=level, audience=audience)
        rich_views.print_sections(head or "dep-scan summary", sections, console=console)
        return
    import sys

    text = render_focus_text(doc, level=level, audience=audience)
    if head:
        text = f"{head}\n\n{text}"
    sys.stdout.write(text)
    sys.stdout.flush()
