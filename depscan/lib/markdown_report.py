"""Markdown and pull-request summary renderer for ``depscan report --format markdown``.

Renders one ``depscan-focus`` document (and, when a baseline was used, the
``depscan-diff`` document from :func:`depscan.api.diff`) into GitHub-flavored
Markdown sized for pull-request comments and GitHub step summaries.

Every list is capped before rendering with an explicit count of omitted rows,
all values coming from the scanned project are escaped so markup, pipes,
backticks, HTML tags and newlines stay literal text inside table cells, and
the complete output is guaranteed to stay under 65,000 characters (below
GitHub's 65,536-character comment limit).
"""

import os
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence

from depscan.lib import focus_render

#: Hard character limit for GitHub PR comments (65,536 minus safety headroom).
MAX_MARKDOWN_CHARS = 65_000

#: Pre-render list caps.
MAX_MD_CLUSTERS = 15
MAX_MD_DIFF_ROWS = 15
MAX_MD_GAPS = 15
MAX_MD_GATE_ROWS = 15

_WHITESPACE_RE = re.compile(r"[\r\n\t]+")


def escape_md(value: Any) -> str:
    """Escape untrusted project-derived text for Markdown and GFM table cells.

    Newlines and tabs become single spaces so a value cannot break a table
    row. HTML angle brackets, pipes, backticks, backslashes and emphasis/link
    punctuation are escaped so ``<script>``, ``|`` and backticks render as
    plain text.
    """
    if value is None:
        return "-"
    text = _WHITESPACE_RE.sub(" ", str(value)).strip()
    if not text:
        return "-"
    text = text.replace("\\", "\\\\")
    text = text.replace("&", "&amp;")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    for ch in ("|", "`", "[", "]", "*", "_"):
        text = text.replace(ch, f"\\{ch}")
    return text


def escape_code(value: Any) -> str:
    """Escape a short identifier or command for inline display inside a table cell."""
    if value is None:
        return "-"
    text = _WHITESPACE_RE.sub(" ", str(value)).strip()
    if not text:
        return "-"
    # Inside GFM tables, pipes and angle brackets are escaped before wrapping;
    # if backticks appear in the value, fall back to plain escaped text so
    # an embedded backtick can never break out of a code span.
    if "`" in text or "<" in text or ">" in text:
        return escape_md(text)
    safe = text.replace("|", "\\|")
    return f"`{safe}`"


def _safe_url(url: str) -> Optional[str]:
    text = _WHITESPACE_RE.sub("", str(url or "")).strip()
    if not text:
        return None
    lowered = text.lower()
    if lowered.startswith(("javascript:", "data:", "vbscript:")):
        return None
    return text.replace("(", "%28").replace(")", "%29").replace(" ", "%20")


def _short_purl(purl: str) -> str:
    return purl[len("pkg:") :] if purl.startswith("pkg:") else purl


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def resolve_baseline_path(
    result: Any,
    expectations: Optional[Mapping[str, Any]],
    *,
    cli_baseline: Optional[str] = None,
) -> Optional[str]:
    """Resolve the baseline scan directory or findings file path, if any."""
    if cli_baseline:
        path = str(cli_baseline)
        return path if os.path.exists(path) else None
    if not isinstance(expectations, Mapping):
        return None
    baseline = expectations.get("baseline")
    if not isinstance(baseline, Mapping) or not baseline.get("scan"):
        return None
    raw = str(baseline["scan"]).replace("\\", "/")
    if os.path.isabs(raw) or re.match(r"^[A-Za-z]:/", raw):
        return raw if os.path.exists(raw) else None
    # Baseline in a decisions file is relative to the decisions file's directory.
    dec = expectations.get("decisions")
    dec_file = dec.get("file") if isinstance(dec, Mapping) else None
    candidates: List[str] = []
    if isinstance(dec_file, str) and dec_file:
        dec_abs = (
            dec_file
            if os.path.isabs(dec_file)
            else os.path.normpath(
                os.path.join(os.path.abspath(str(result.reports_dir)), *dec_file.split("/"))
            )
        )
        candidates.append(os.path.normpath(os.path.join(os.path.dirname(dec_abs), *raw.split("/"))))
    if getattr(result, "reports_dir", None):
        candidates.append(
            os.path.normpath(os.path.join(os.path.abspath(str(result.reports_dir)), *raw.split("/")))
        )
    candidates.append(os.path.normpath(raw))
    for candidate in candidates:
        if os.path.exists(candidate):
            return candidate
    return None


def compute_baseline_diff(
    result: Any,
    expectations: Optional[Mapping[str, Any]],
    *,
    cli_baseline: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Reuse :func:`depscan.api.diff` to compare ``result`` against its baseline."""
    from depscan import api

    baseline_path = resolve_baseline_path(result, expectations, cli_baseline=cli_baseline)
    if not baseline_path:
        return None
    try:
        return api.diff(baseline_path, result).document(limit=MAX_MD_DIFF_ROWS)
    except Exception:  # noqa: BLE001 - a missing/corrupt baseline diff never breaks rendering
        return None


def _section_verdict(focus_doc: Mapping[str, Any]) -> str:
    verdict = focus_doc["verdict"]
    lines = ["## Verdict", "", escape_md(verdict["sentence"]), ""]
    counts_rows = [
        ["Total findings", str(verdict["total"])],
        ["In focus", f"{verdict['focusCount']} (of {verdict['candidates']} candidates)"],
        ["Excluded", str(verdict["excludedTotal"])],
        ["Not assessed findings", str(verdict["notAssessedFindings"])],
        ["Stage/analyzer gaps", str(verdict["notAssessedStagesTotal"])],
    ]
    lines.append(_table(["Metric", "Count"], counts_rows))
    excluded_by_reason = verdict.get("excludedByReason") or {}
    if excluded_by_reason:
        summary = ", ".join(
            f"{escape_md(reason)}: {count}" for reason, count in excluded_by_reason.items()
        )
        lines.extend(["", f"Excluded by reason: {summary}"])
    return "\n".join(lines)


def _section_gate(
    focus_doc: Mapping[str, Any], expectations: Optional[Mapping[str, Any]]
) -> Optional[str]:
    gate = (focus_doc.get("verdict") or {}).get("gate") or {}
    if not gate.get("ran"):
        return None
    lines = [
        "## Gate",
        "",
        f"Status: **{escape_md(gate['status'])}** (exit code `{gate['exitCode']}`)",
    ]
    results = (expectations or {}).get("results") if isinstance(expectations, Mapping) else None
    if isinstance(results, list) and results:
        shown = results[:MAX_MD_GATE_ROWS]
        rows = [
            [
                escape_code(r.get("id")),
                escape_md(r.get("kind")),
                escape_md(r.get("status")),
                str(len(r.get("findings") or [])),
                escape_md(r.get("reason") or r.get("description") or "-"),
            ]
            for r in shown
            if isinstance(r, Mapping)
        ]
        if rows:
            lines.extend(["", _table(["Entry", "Kind", "Status", "Matched", "Detail"], rows)])
        if len(results) > len(shown):
            lines.append(f"\n... and {len(results) - len(shown)} more gate entry(ies) omitted.")
    return "\n".join(lines)


def _section_focus(focus_doc: Mapping[str, Any]) -> str:
    items = focus_doc.get("items") or []
    lines = ["## Focus set", ""]
    if not items:
        lines.append("No findings in focus.")
        return "\n".join(lines)
    rows: List[List[str]] = []
    for item in items:
        reasons = item.get("reasons") or {}
        comps = item.get("components") or []
        pkg = _short_purl(comps[0]) if comps else "-"
        fix_target = (reasons.get("fix") or {}).get("targetVersion")
        reason_bits = [str(reasons.get("focusRule") or "-")]
        if reasons.get("movedByIntelligence"):
            reason_bits.append(f"intel: {reasons['movedByIntelligence']}")
        if fix_target:
            reason_bits.append(f"fix -> {fix_target}")
        rows.append(
            [
                str(item["position"]),
                escape_code(item["id"]),
                escape_md(item["rule"]),
                escape_md(item["severity"]),
                escape_md(reasons.get("grade") or "-"),
                escape_md(reasons.get("reach") or "-"),
                escape_md(pkg),
                escape_md(item.get("title") or "-"),
                escape_md("; ".join(reason_bits)),
            ]
        )
    lines.append(
        _table(
            ["#", "Finding", "Rule", "Severity", "Grade", "Reach", "Component", "Title", "Reason"],
            rows,
        )
    )
    verdict = focus_doc["verdict"]
    if verdict["candidates"] > verdict["focusCount"]:
        omitted = verdict["candidates"] - verdict["focusCount"]
        lines.append(
            f"\n... and {omitted} more candidate finding(s) below the focus cap "
            f"({verdict['focusCount']} of {verdict['candidates']} shown)."
        )
    return "\n".join(lines)


def _section_clusters(
    focus_doc: Mapping[str, Any], *, max_rows: int = MAX_MD_CLUSTERS
) -> str:
    clusters = focus_doc.get("clusters") or []
    lines = ["## Remedy clusters", ""]
    if not clusters:
        lines.append("No fixable vulnerability clusters.")
        return "\n".join(lines)
    shown = clusters[:max_rows]
    rows: List[List[str]] = []
    for cluster in shown:
        targets = [t for t in cluster.get("targets") or [] if isinstance(t, Mapping)]
        upgrades = "; ".join(
            f"{', '.join(str(v) for v in t.get('fromVersions') or []) or '?'} -> "
            f"{t['targetVersion']}"
            for t in targets
        ) or f"none ({int(cluster.get('unresolvedCount') or 0)} unresolved)"
        dep_cell = str(cluster.get("dependencyType") or "unknown")
        if cluster.get("directParents"):
            parent = _short_purl(str(cluster["directParents"][0]["purl"]))
            more = int(cluster.get("directParentsTotal") or 0) - 1
            dep_cell += f" (via {parent}" + (f" and {more} more" if more > 0 else "") + ")"
        commands = [
            str(command)
            for t in targets
            if (
                command := t.get("upgradeCommand")
                or (cluster.get("upgradeCommand") if len(targets) == 1 else None)
            )
        ]
        notes = [str(t["upgradeNote"]) for t in targets if t.get("upgradeNote")]
        command_cell = "<br>".join(
            [escape_code(c) for c in dict.fromkeys(commands)]
            + [escape_md(n) for n in dict.fromkeys(notes)]
        ) or "-"
        rows.append(
            [
                escape_code(cluster["id"]),
                escape_md(_short_purl(cluster["package"])),
                escape_md(upgrades),
                escape_md(cluster["crossesMajor"]),
                escape_md(dep_cell),
                str(cluster["resolvesCount"]),
                command_cell,
            ]
        )
    lines.append(
        _table(
            ["Cluster", "Package", "Upgrade", "Major", "Dependency", "Resolves", "Command"],
            rows,
        )
    )
    total = int(focus_doc.get("clustersTotal") or len(clusters))
    if total > len(shown):
        lines.append(f"\n... and {total - len(shown)} more cluster(s) omitted ({len(shown)} of {total} shown).")
    return "\n".join(lines)


def _section_baseline(
    diff_doc: Optional[Mapping[str, Any]],
    focus_doc: Mapping[str, Any],
    *,
    max_rows: int = MAX_MD_DIFF_ROWS,
) -> Optional[str]:
    baseline = (focus_doc.get("verdict") or {}).get("baseline") or {}
    if diff_doc is None and not baseline.get("used"):
        return None
    lines = ["## Baseline comparison", ""]
    if diff_doc is None:
        lines.append(
            f"Baseline marks: {baseline['new']} new, {baseline['existing']} existing "
            "(baseline scan directory was not available for a full diff)."
        )
        return "\n".join(lines)
    summary = diff_doc.get("summary") or {}
    lines.append(
        f"Compared with baseline: **{summary.get('new', 0)}** new, "
        f"**{summary.get('fixed', 0)}** fixed, "
        f"**{summary.get('changed', 0)}** changed, "
        f"**{summary.get('unchanged', 0)}** unchanged."
    )
    for key, heading in (("new", "New findings"), ("fixed", "Fixed findings")):
        section = diff_doc.get(key) or {}
        findings = section.get("findings") or []
        total = int(section.get("count") or len(findings))
        if not total:
            continue
        shown = findings[:max_rows]
        lines.extend(["", f"### {heading} ({total})", ""])
        rows = [
            [
                escape_code(item.get("id")),
                escape_md(item.get("rule")),
                escape_md(item.get("severity")),
                escape_md(item.get("grade") or "-"),
                escape_md(
                    _short_purl(item["components"][0]) if item.get("components") else "-"
                ),
                escape_md(item.get("reason") or "-"),
            ]
            for item in shown
        ]
        lines.append(_table(["Finding", "Rule", "Severity", "Grade", "Component", "Reason"], rows))
        if total > len(shown):
            lines.append(f"\n... and {total - len(shown)} more {key} finding(s) omitted.")
    return "\n".join(lines)


def _section_coverage(
    focus_doc: Mapping[str, Any], *, max_gaps: int = MAX_MD_GAPS
) -> str:
    verdict = focus_doc["verdict"]
    lines = [
        "## Coverage and not assessed",
        "",
        f"Not assessed: **{verdict['notAssessedFindings']}** finding(s), "
        f"**{verdict['notAssessedStagesTotal']}** stage/analyzer gap(s).",
    ]
    na_by_reason = verdict.get("notAssessedByReason") or {}
    if na_by_reason:
        summary = ", ".join(f"{escape_md(k)}: {v}" for k, v in na_by_reason.items())
        lines.append(f"\nFinding coverage gaps: {summary}")
    gaps = verdict.get("notAssessedStages") or []
    if gaps:
        lines.append("")
        shown = gaps[:max_gaps]
        for gap in shown:
            label = str(gap.get("stage") or "stage")
            if gap.get("projectType"):
                label += f"/{gap['projectType']}"
            if gap.get("analyzer"):
                label += f" ({gap['analyzer']})"
            lines.append(f"- **{escape_md(label)}**: {escape_md(gap.get('reason'))}")
        total = int(verdict["notAssessedStagesTotal"])
        if total > len(shown):
            lines.append(f"- ... and {total - len(shown)} more gap(s) omitted.")
    return "\n".join(lines)


def _section_excluded(focus_doc: Mapping[str, Any]) -> str:
    buckets = focus_doc.get("excluded") or []
    lines = ["## Excluded findings", ""]
    if not buckets:
        lines.append("No findings excluded.")
        return "\n".join(lines)
    rows = [
        [
            escape_md(b["reason"]),
            escape_code(b["rule"]),
            str(b["count"]),
            str(b["omitted"]),
        ]
        for b in buckets
    ]
    lines.append(_table(["Reason", "Rule", "Count", "Omitted from sample"], rows))
    return "\n".join(lines)


def _section_details(focus_doc: Mapping[str, Any]) -> str:
    items = focus_doc.get("items") or []
    lines = ["## Focus details", ""]
    if not items:
        lines.append("No focus items to detail.")
        return "\n".join(lines)
    for item in items:
        reasons = item.get("reasons") or {}
        lines.append(
            f"- **#{item['position']}** {escape_code(item['id'])}: "
            f"rule {escape_code(reasons.get('focusRule'))} (row {reasons.get('focusRulePosition')}), "
            f"grade `{escape_md(reasons.get('grade') or '-')}` "
            f"(rule {escape_code(reasons.get('gradeRule') or '-')}), "
            f"reach `{escape_md(reasons.get('reach') or '-')}`"
            + (
                f", witnesses: {', '.join(escape_code(w) for w in reasons.get('witnessIds') or [])}"
                if reasons.get("witnessIds")
                else ""
            )
            + (
                f", intelligence: {escape_md(', '.join(reasons.get('intelligence') or []))}"
                if reasons.get("intelligence")
                else ""
            )
        )
    return "\n".join(lines)


def render_markdown_report(
    focus_doc: Mapping[str, Any],
    *,
    level: int = 1,
    audience: Optional[str] = None,
    expectations: Optional[Mapping[str, Any]] = None,
    diff_doc: Optional[Mapping[str, Any]] = None,
    report_url: Optional[str] = None,
    max_chars: int = MAX_MARKDOWN_CHARS,
) -> str:
    """Render the PR / CI Markdown summary, guaranteed to stay under ``max_chars``."""
    safe_link = _safe_url(report_url) if report_url else None

    def assemble(cluster_cap: int, diff_cap: int, gap_cap: int, include_details: bool) -> str:
        sections: List[str] = ["# OWASP dep-scan summary"]
        order = focus_render._section_order(level, audience)
        gate_block = _section_gate(focus_doc, expectations)
        baseline_block = _section_baseline(diff_doc, focus_doc, max_rows=diff_cap)

        for key in order:
            if key == "verdict":
                sections.append(_section_verdict(focus_doc))
                if gate_block:
                    sections.append(gate_block)
            elif key == "focus":
                sections.append(_section_focus(focus_doc))
            elif key == "clusters":
                sections.append(_section_clusters(focus_doc, max_rows=cluster_cap))
                if baseline_block:
                    sections.append(baseline_block)
                    baseline_block = None
            elif key == "excluded":
                sections.append(_section_excluded(focus_doc))
            elif key == "coverage":
                sections.append(_section_coverage(focus_doc, max_gaps=gap_cap))
            elif key == "details" and include_details:
                sections.append(_section_details(focus_doc))

        if baseline_block:
            sections.append(baseline_block)
        if safe_link:
            sections.append(f"Full report: [View full report]({safe_link})")
        return "\n\n".join(sections) + "\n"

    # Progressive reduction if any scan ever approaches GitHub's 65,536-char limit.
    attempts = (
        (MAX_MD_CLUSTERS, MAX_MD_DIFF_ROWS, MAX_MD_GAPS, True),
        (8, 8, 8, False),
        (5, 5, 5, False),
        (3, 0, 3, False),
    )
    rendered = ""
    for cluster_cap, diff_cap, gap_cap, include_details in attempts:
        rendered = assemble(cluster_cap, diff_cap, gap_cap, include_details)
        if len(rendered) <= max_chars:
            return rendered

    note = "\n\n... output truncated to stay under 65,000 characters.\n"
    return rendered[: max(0, max_chars - len(note))] + note
