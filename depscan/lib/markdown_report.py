"""Markdown and pull-request summary renderer for ``depscan report --format markdown``.

Renders one ``depscan-focus`` document (and, when a baseline was used, the
``depscan-diff`` document from :func:`depscan.api.diff`) into GitHub-flavored
Markdown sized for pull-request comments and GitHub step summaries.

Every list is capped before rendering with an explicit count of omitted rows,
all values coming from the scanned project are escaped so markup, pipes,
backticks, HTML tags and newlines stay literal text inside table cells, and
@mentions, issue references and bare links in that text are neutralised so a
summary posted as a comment notifies nobody and links nowhere. The only link
is the ``--report-url`` one.

The complete output stays under 65,000 characters (below GitHub's
65,536-character comment limit): free-text cells are shortened, and when the
summary is still too long whole rows and then the focus details are left
out, with a line naming what was left out. The verdict, every focus item and
the report link are always kept, and the output is never cut mid-row.
"""

import html
import os
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import quote, urlsplit

from depscan.lib import focus_render

#: Hard character limit for GitHub PR comments (65,536 minus safety headroom).
MAX_MARKDOWN_CHARS = 65_000

#: Pre-render list caps.
MAX_MD_CLUSTERS = 15
MAX_MD_DIFF_ROWS = 15
MAX_MD_GAPS = 15
MAX_MD_GATE_ROWS = 15
MAX_MD_EXCLUDED_ROWS = 30
MAX_MD_REASON_KEYS = 10

#: Longest free-text cell (titles, reasons, details, package names) before
#: the budget asks for shorter ones. Ids, handles and upgrade commands are
#: never shortened.
MAX_MD_CELL = 160

_WHITESPACE_RE = re.compile(r"[\r\n\t]+")

#: Zero-width joiner. Placed after ``@`` and ``#`` and inside ``://`` and
#: ``www.``, it stops GitHub from turning ``@name`` into a mention,
#: ``#123`` into an issue reference and a bare URL into a link, while the
#: text still reads the same.
_ZWJ = "\u200d"
_MENTION_RE = re.compile(r"([@#])(?=[0-9A-Za-z_])")
_AUTOLINK_RE = re.compile(r"(?i)(?<=[a-z0-9])(:)(?=//)|\b(www)(\.)")


def _defang(text: str) -> str:
    text = _MENTION_RE.sub(lambda m: m.group(1) + _ZWJ, text)
    return _AUTOLINK_RE.sub(
        lambda m: (_ZWJ + m.group(1)) if m.group(1) else (m.group(2) + _ZWJ + m.group(3)),
        text,
    )


def _clip(value: Any, limit: Optional[int]) -> str:
    """``value`` on one line, shortened to ``limit`` characters with "..."."""
    text = _WHITESPACE_RE.sub(" ", "" if value is None else str(value)).strip()
    if limit is None or len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[: limit - 3].rstrip() + "..."


def escape_md(value: Any, limit: Optional[int] = None) -> str:
    """Escape untrusted project-derived text for Markdown and GFM table cells.

    Newlines and tabs become single spaces so a value cannot break a table
    row. HTML angle brackets, pipes, backticks, backslashes, tildes and
    emphasis/link punctuation are escaped so ``<script>``, ``|`` and
    backticks render as plain text, and a zero-width joiner after ``@`` and
    ``#`` and inside ``://`` and ``www.`` keeps GitHub from turning the text
    into mentions, issue references or links. ``limit`` shortens the text
    first.
    """
    if value is None:
        return "-"
    text = _clip(value, limit)
    if not text:
        return "-"
    text = text.replace("\\", "\\\\")
    text = text.replace("&", "&amp;")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    for ch in ("|", "`", "[", "]", "*", "_", "~"):
        text = text.replace(ch, f"\\{ch}")
    return _defang(text)


def escape_code(value: Any, limit: Optional[int] = None) -> str:
    """Escape an identifier, package name or command for inline display
    inside a table cell, as a code span: GitHub never links or mentions
    anything inside one. ``limit`` shortens the text first; commands are
    passed without one."""
    if value is None:
        return "-"
    text = _clip(value, limit)
    if not text:
        return "-"
    # Inside GFM tables, pipes are escaped before wrapping; if backticks or
    # angle brackets appear in the value, fall back to plain escaped text so
    # an embedded backtick can never break out of a code span.
    if "`" in text or "<" in text or ">" in text:
        return escape_md(text)
    safe = text.replace("|", "\\|")
    return f"`{safe}`"


#: Longest accepted ``--report-url``.
MAX_REPORT_URL_CHARS = 2048


class ReportUrlError(ValueError):
    """The ``--report-url`` value is not an http or https URL with a host."""


def validate_report_url(url: Any) -> str:
    """The ``--report-url`` value, checked: only an http or https URL with a
    host is accepted, judged after removing whitespace and control
    characters and decoding HTML entities, so ``JaVaScRiPt:``,
    ``java&#09;script:`` or `` data:`` cannot pass.

    :raises ReportUrlError: For anything else.
    """
    raw = str(url or "")
    if len(raw) > MAX_REPORT_URL_CHARS:
        raise ReportUrlError(f"--report-url is longer than {MAX_REPORT_URL_CHARS} characters")
    text = html.unescape(raw)
    text = re.sub(r"[\x00-\x20\x7f\u200b-\u200d\u2060\ufeff]+", "", text)
    if not text:
        raise ReportUrlError("--report-url is empty; give an http or https URL")
    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise ReportUrlError(f"--report-url is not a valid URL: {exc}") from exc
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ReportUrlError(
            f"--report-url must be an http or https URL with a host, not {raw.strip()!r}"
        )
    return text


def _safe_url(url: str) -> Optional[str]:
    """The checked report URL with the characters that could end a Markdown
    link destination percent-encoded, or None when it is not acceptable."""
    try:
        text = validate_report_url(url)
    except ReportUrlError:
        return None
    return quote(text, safe="/:?#@!$&'*+,;=%-._~")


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
        candidates.append(
            os.path.normpath(os.path.join(os.path.dirname(dec_abs), *raw.split("/")))
        )
    if getattr(result, "reports_dir", None):
        candidates.append(
            os.path.normpath(
                os.path.join(os.path.abspath(str(result.reports_dir)), *raw.split("/"))
            )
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


class _Caps:
    """Row and cell limits for one rendering attempt."""

    def __init__(
        self,
        *,
        clusters: int = MAX_MD_CLUSTERS,
        diff: int = MAX_MD_DIFF_ROWS,
        gaps: int = MAX_MD_GAPS,
        gate: int = MAX_MD_GATE_ROWS,
        excluded: int = MAX_MD_EXCLUDED_ROWS,
        details: bool = True,
        cell: int = MAX_MD_CELL,
    ):
        self.clusters = clusters
        self.diff = diff
        self.gaps = gaps
        self.gate = gate
        self.excluded = excluded
        self.details = details
        self.cell = cell


def _reason_summary(counts: Mapping[str, Any], cell: int) -> str:
    keys = list(counts.items())
    shown = keys[:MAX_MD_REASON_KEYS]
    text = ", ".join(f"{escape_md(k, cell)}: {v}" for k, v in shown)
    if len(keys) > len(shown):
        text += f", and {len(keys) - len(shown)} more reason(s)"
    return text


def _section_verdict(focus_doc: Mapping[str, Any], caps: Optional[_Caps] = None) -> str:
    caps = caps or _Caps()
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
        lines.extend(["", f"Excluded by reason: {_reason_summary(excluded_by_reason, caps.cell)}"])
    return "\n".join(lines)


def _section_gate(
    focus_doc: Mapping[str, Any],
    expectations: Optional[Mapping[str, Any]],
    caps: Optional[_Caps] = None,
) -> Optional[str]:
    caps = caps or _Caps()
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
        entries = [r for r in results if isinstance(r, Mapping)]
        shown = entries[: caps.gate]
        rows = [
            [
                escape_code(r.get("id"), caps.cell),
                escape_md(r.get("kind"), caps.cell),
                escape_md(r.get("status"), caps.cell),
                str(len(r.get("findings") or [])),
                escape_md(r.get("reason") or r.get("description") or "-", caps.cell),
            ]
            for r in shown
        ]
        if rows:
            lines.extend(["", _table(["Entry", "Kind", "Status", "Matched", "Detail"], rows)])
        if len(entries) > len(shown):
            lines.append(f"\n... and {len(entries) - len(shown)} more gate entry(ies) omitted.")
    return "\n".join(lines)


def _section_focus(focus_doc: Mapping[str, Any], caps: Optional[_Caps] = None) -> str:
    """The focus table. Every item is listed whatever the budget; only the
    free-text cells get shorter."""
    caps = caps or _Caps()
    cell = caps.cell
    items = focus_doc.get("items") or []
    lines = ["## Focus set", ""]
    if not items:
        lines.append("No findings in focus.")
        return "\n".join(lines)
    rows: List[List[str]] = []
    for item in items:
        reasons = item.get("reasons") or {}
        comps = item.get("components") or []
        pkg = _short_purl(str(comps[0])) if comps else None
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
                escape_code(item["rule"], cell),
                escape_md(item["severity"]),
                escape_md(reasons.get("grade") or "-"),
                escape_md(reasons.get("reach") or "-"),
                escape_code(pkg, cell),
                escape_md(item.get("title") or "-", cell),
                escape_md("; ".join(reason_bits), cell),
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
    focus_doc: Mapping[str, Any],
    *,
    max_rows: Optional[int] = None,
    caps: Optional[_Caps] = None,
) -> str:
    caps = caps or _Caps()
    cell = caps.cell
    max_rows = caps.clusters if max_rows is None else max_rows
    clusters = focus_doc.get("clusters") or []
    lines = ["## Remedy clusters", ""]
    if not clusters:
        lines.append("No fixable vulnerability clusters.")
        return "\n".join(lines)
    shown = clusters[:max_rows]
    rows: List[List[str]] = []
    for cluster in shown:
        targets = [t for t in cluster.get("targets") or [] if isinstance(t, Mapping)]
        upgrades = (
            "; ".join(
                f"{', '.join(str(v) for v in t.get('fromVersions') or []) or '?'} -> "
                f"{t['targetVersion']}"
                for t in targets
            )
            or f"none ({int(cluster.get('unresolvedCount') or 0)} unresolved)"
        )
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
        # Commands are never shortened: a shortened command is a wrong one.
        command_cell = (
            "<br>".join(
                [escape_code(c) for c in dict.fromkeys(commands)]
                + [escape_md(n, cell) for n in dict.fromkeys(notes)]
            )
            or "-"
        )
        rows.append(
            [
                escape_code(cluster["id"]),
                escape_code(_short_purl(str(cluster["package"])), cell),
                escape_md(upgrades, cell),
                escape_md(cluster["crossesMajor"]),
                escape_md(dep_cell, cell),
                str(cluster["resolvesCount"]),
                command_cell,
            ]
        )
    if rows:
        lines.append(
            _table(
                ["Cluster", "Package", "Upgrade", "Major", "Dependency", "Resolves", "Command"],
                rows,
            )
        )
    total = int(focus_doc.get("clustersTotal") or len(clusters))
    if total > len(shown):
        lines.append(
            f"\n... and {total - len(shown)} more cluster(s) omitted ({len(shown)} of {total} shown)."
        )
    return "\n".join(lines)


def baseline_section_data(
    diff_doc: Optional[Mapping[str, Any]],
    focus_doc: Any,
    *,
    max_rows: int = MAX_MD_DIFF_ROWS,
) -> Optional[Dict[str, Any]]:
    """The baseline comparison as plain values, for the Markdown summary and
    the HTML report alike, or None when the scan used no baseline.

    With the ``depscan-diff`` document of :func:`compute_baseline_diff`,
    the value carries its summary counts and up to ``max_rows`` new and
    fixed findings each, with the number left out. Without it, only the
    marks the focus document's verdict recorded are known.
    """
    verdict = focus_doc.get("verdict") if isinstance(focus_doc, Mapping) else None
    baseline = (verdict.get("baseline") if isinstance(verdict, Mapping) else None) or {}
    if not isinstance(baseline, Mapping):
        baseline = {}
    if diff_doc is None and not baseline.get("used"):
        return None
    if diff_doc is None:
        return {
            "diff": False,
            "marks": {"new": baseline.get("new", 0), "existing": baseline.get("existing", 0)},
        }
    summary = diff_doc.get("summary") or {}
    groups = []
    for key, heading in (("new", "New findings"), ("fixed", "Fixed findings")):
        section = diff_doc.get(key) or {}
        findings = [item for item in section.get("findings") or [] if isinstance(item, Mapping)]
        total = int(section.get("count") or len(findings))
        if not total:
            continue
        shown = findings[:max_rows]
        rows = []
        for item in shown:
            components = [str(c) for c in item.get("components") or [] if c]
            rows.append(
                {
                    "id": item.get("id"),
                    "rule": item.get("rule"),
                    "severity": item.get("severity"),
                    "grade": item.get("grade") or "-",
                    "component": _short_purl(components[0]) if components else None,
                    "components": [_short_purl(c) for c in components],
                    "reason": item.get("reason") or "-",
                }
            )
        groups.append(
            {
                "key": key,
                "heading": heading,
                "total": total,
                "rows": rows,
                "omitted": total - len(shown),
            }
        )
    return {
        "diff": True,
        "summary": {
            name: summary.get(name, 0) for name in ("new", "fixed", "changed", "unchanged")
        },
        "groups": groups,
    }


def _section_baseline(
    diff_doc: Optional[Mapping[str, Any]],
    focus_doc: Mapping[str, Any],
    *,
    max_rows: Optional[int] = None,
    caps: Optional[_Caps] = None,
) -> Optional[str]:
    caps = caps or _Caps()
    cell = caps.cell
    max_rows = caps.diff if max_rows is None else max_rows
    data = baseline_section_data(diff_doc, focus_doc, max_rows=max_rows)
    if data is None:
        return None
    lines = ["## Baseline comparison", ""]
    if not data["diff"]:
        marks = data["marks"]
        lines.append(
            f"Baseline marks: {marks['new']} new, {marks['existing']} existing "
            "(baseline scan directory was not available for a full diff)."
        )
        return "\n".join(lines)
    summary = data["summary"]
    lines.append(
        f"Compared with baseline: **{summary['new']}** new, "
        f"**{summary['fixed']}** fixed, "
        f"**{summary['changed']}** changed, "
        f"**{summary['unchanged']}** unchanged."
    )
    for group in data["groups"]:
        lines.extend(["", f"### {group['heading']} ({group['total']})", ""])
        rows = [
            [
                escape_code(row["id"]),
                escape_code(row["rule"], cell),
                escape_md(row["severity"]),
                escape_md(row["grade"]),
                escape_code(row["component"], cell),
                escape_md(row["reason"], cell),
            ]
            for row in group["rows"]
        ]
        if rows:
            lines.append(
                _table(["Finding", "Rule", "Severity", "Grade", "Component", "Reason"], rows)
            )
        if group["omitted"]:
            lines.append(f"\n... and {group['omitted']} more {group['key']} finding(s) omitted.")
    return "\n".join(lines)


def _section_coverage(
    focus_doc: Mapping[str, Any],
    *,
    max_gaps: Optional[int] = None,
    caps: Optional[_Caps] = None,
) -> str:
    caps = caps or _Caps()
    cell = caps.cell
    max_gaps = caps.gaps if max_gaps is None else max_gaps
    verdict = focus_doc["verdict"]
    lines = [
        "## Coverage and not assessed",
        "",
        f"Not assessed: **{verdict['notAssessedFindings']}** finding(s), "
        f"**{verdict['notAssessedStagesTotal']}** stage/analyzer gap(s).",
    ]
    na_by_reason = verdict.get("notAssessedByReason") or {}
    if na_by_reason:
        lines.append(f"\nFinding coverage gaps: {_reason_summary(na_by_reason, cell)}")
    gaps = verdict.get("notAssessedStages") or []
    shown = gaps[:max_gaps]
    if shown:
        lines.append("")
        for gap in shown:
            label = str(gap.get("stage") or "stage")
            if gap.get("projectType"):
                label += f"/{gap['projectType']}"
            if gap.get("analyzer"):
                label += f" ({gap['analyzer']})"
            lines.append(f"- **{escape_md(label, cell)}**: {escape_md(gap.get('reason'), cell)}")
    total = int(verdict["notAssessedStagesTotal"])
    if total > len(shown):
        lines.append(f"\n... and {total - len(shown)} more gap(s) omitted.")
    return "\n".join(lines)


def _section_excluded(focus_doc: Mapping[str, Any], caps: Optional[_Caps] = None) -> str:
    caps = caps or _Caps()
    buckets = focus_doc.get("excluded") or []
    lines = ["## Excluded findings", ""]
    if not buckets:
        lines.append("No findings excluded.")
        return "\n".join(lines)
    shown = buckets[: caps.excluded]
    rows = [
        [
            escape_md(b["reason"], caps.cell),
            escape_code(b["rule"], caps.cell),
            str(b["count"]),
            str(b["omitted"]),
        ]
        for b in shown
    ]
    if rows:
        lines.append(_table(["Reason", "Rule", "Count", "Omitted from sample"], rows))
    if len(buckets) > len(shown):
        lines.append(f"\n... and {len(buckets) - len(shown)} more exclusion row(s) omitted.")
    return "\n".join(lines)


def _section_details(focus_doc: Mapping[str, Any], caps: Optional[_Caps] = None) -> str:
    caps = caps or _Caps()
    cell = caps.cell
    items = focus_doc.get("items") or []
    lines = ["## Focus details", ""]
    if not items:
        lines.append("No focus items to detail.")
        return "\n".join(lines)
    for item in items:
        reasons = item.get("reasons") or {}
        lines.append(
            f"- **Item {item['position']}** {escape_code(item['id'])}: "
            f"rule {escape_code(reasons.get('focusRule'), cell)} "
            f"(row {reasons.get('focusRulePosition')}), "
            f"grade {escape_code(reasons.get('grade') or '-', cell)} "
            f"(rule {escape_code(reasons.get('gradeRule') or '-', cell)}), "
            f"reach {escape_code(reasons.get('reach') or '-', cell)}"
            + (
                f", witnesses: {', '.join(escape_code(w) for w in reasons.get('witnessIds') or [])}"
                if reasons.get("witnessIds")
                else ""
            )
            + (
                f", intelligence: {escape_md(', '.join(reasons.get('intelligence') or []), cell)}"
                if reasons.get("intelligence")
                else ""
            )
        )
    return "\n".join(lines)


#: Rendering attempts, from the full summary to the smallest one. Each later
#: attempt shortens free-text cells and leaves out whole rows; none drops
#: the verdict, a focus item or the report link.
_ATTEMPTS: Tuple[_Caps, ...] = (
    _Caps(),
    _Caps(clusters=8, diff=8, gaps=8, gate=8, excluded=15, details=False, cell=100),
    _Caps(clusters=5, diff=5, gaps=5, gate=5, excluded=8, details=False, cell=60),
    _Caps(clusters=3, diff=3, gaps=3, gate=3, excluded=3, details=False, cell=40),
    _Caps(clusters=0, diff=0, gaps=0, gate=0, excluded=0, details=False, cell=24),
)


def _left_out(
    focus_doc: Mapping[str, Any],
    expectations: Optional[Mapping[str, Any]],
    diff_doc: Optional[Mapping[str, Any]],
    order: Sequence[str],
    caps: _Caps,
) -> str:
    """The line naming what an attempt after the first left out, with counts."""
    full = _ATTEMPTS[0]
    parts: List[str] = []

    def rows(name: str, available: int, full_cap: int, cap: int) -> None:
        lost = min(available, full_cap) - min(available, cap)
        if lost > 0:
            parts.append(f"{lost} {name}")

    if "clusters" in order:
        rows(
            "remedy cluster row(s)",
            len(focus_doc.get("clusters") or []),
            full.clusters,
            caps.clusters,
        )
    if "coverage" in order:
        gaps = (focus_doc.get("verdict") or {}).get("notAssessedStages") or []
        rows("coverage gap line(s)", len(gaps), full.gaps, caps.gaps)
    if "excluded" in order:
        rows(
            "exclusion row(s)", len(focus_doc.get("excluded") or []), full.excluded, caps.excluded
        )
    results = (expectations or {}).get("results") if isinstance(expectations, Mapping) else None
    if isinstance(results, list) and (focus_doc.get("verdict") or {}).get("gate", {}).get("ran"):
        rows("gate entry row(s)", len(results), full.gate, caps.gate)
    if diff_doc is not None:
        for key in ("new", "fixed"):
            found = len((diff_doc.get(key) or {}).get("findings") or [])
            rows(f"{key} finding row(s)", found, full.diff, caps.diff)
    if "details" in order and full.details and not caps.details:
        parts.append(f"the focus details ({len(focus_doc.get('items') or [])} item(s))")
    limit = f"{MAX_MARKDOWN_CHARS:,} characters"
    if parts:
        return (
            f"Left out to stay under {limit}: {', '.join(parts)}. "
            f"Text cells are cut to {caps.cell} characters."
        )
    return f"Text cells are cut to {caps.cell} characters to stay under {limit}."


def render_markdown_report(
    focus_doc: Mapping[str, Any],
    *,
    level: int = 1,
    audience: Optional[str] = None,
    expectations: Optional[Mapping[str, Any]] = None,
    diff_doc: Optional[Mapping[str, Any]] = None,
    report_url: Optional[str] = None,
    max_chars: int = MAX_MARKDOWN_CHARS,
    preset: bool = False,
) -> str:
    """Render the PR / CI Markdown summary, kept under ``max_chars``.

    ``level`` bounds the sections as it does for text: 0 is the verdict
    (with the gate result), 1 adds the focus set, the remedy clusters, the
    baseline comparison and the coverage lines, 2 adds the excluded
    findings, and 3 adds the focus details. ``audience`` orders them, and
    ``preset`` says the level is the audience's default.
    """
    safe_link = _safe_url(report_url) if report_url else None
    order = focus_render._section_order(level, audience, preset=preset)

    def assemble(caps: _Caps, note: Optional[str]) -> str:
        sections: List[str] = ["# OWASP dep-scan summary"]
        gate_block = _section_gate(focus_doc, expectations, caps)
        baseline_block = (
            _section_baseline(diff_doc, focus_doc, caps=caps) if "focus" in order else None
        )
        for key in order:
            if key == "verdict":
                sections.append(_section_verdict(focus_doc, caps))
                if gate_block:
                    sections.append(gate_block)
            elif key == "focus":
                sections.append(_section_focus(focus_doc, caps))
            elif key == "clusters":
                sections.append(_section_clusters(focus_doc, caps=caps))
                if baseline_block:
                    sections.append(baseline_block)
                    baseline_block = None
            elif key == "excluded":
                sections.append(_section_excluded(focus_doc, caps))
            elif key == "coverage":
                sections.append(_section_coverage(focus_doc, caps=caps))
            elif key == "details" and caps.details:
                sections.append(_section_details(focus_doc, caps))
        if baseline_block:
            sections.append(baseline_block)
        if note:
            sections.append(note)
        if safe_link:
            sections.append(f"Full report: [View full report]({safe_link})")
        return "\n\n".join(sections) + "\n"

    rendered = ""
    for index, caps in enumerate(_ATTEMPTS):
        note = _left_out(focus_doc, expectations, diff_doc, order, caps) if index else None
        rendered = assemble(caps, note)
        if len(rendered) <= max_chars:
            return rendered
    # The smallest attempt holds the verdict, a bounded focus table and
    # count lines only, so this is reached only by a focus document far
    # outside its schema; still never cut the string mid-row.
    return rendered
