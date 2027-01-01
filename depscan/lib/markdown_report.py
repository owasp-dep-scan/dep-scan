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

The summary leads with one heading that says whether anything needs
attention, lists the findings in focus as one row per package with the
upgrade that fixes them, and keeps everything else in one collapsed block.
Counts that are zero are left out rather than printed.

The complete output stays under 65,000 characters (below GitHub's
65,536-character comment limit): free-text cells are shortened, and when the
summary is still too long rows of the collapsed block are left out, with a
line saying so. The heading, every package with a finding in focus and the
report link are always kept, and the output is never cut mid-row.
"""

import html
import os
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import quote, unquote, urlsplit

from analysis_lib.findings.decisions import _split_purl
from analysis_lib.terminal import clean, clean_document
from depscan.lib import focus_render
from depscan.lib.verdict_words import (
    EXCLUSION_WORDS,
    beyond_limit,
    same_upgrade_count,
    unevaluated_words,
)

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
    text = clean(_WHITESPACE_RE.sub(" ", "" if value is None else str(value))).strip()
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


def compute_baseline_diff(
    result: Any,
    expectations: Optional[Mapping[str, Any]],
    *,
    cli_baseline: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Reuse :func:`depscan.api.diff` to compare ``result`` against its baseline.

    Besides the ``depscan-diff`` document (lists capped at
    ``MAX_MD_DIFF_ROWS``), the value carries ``newFindingIds``: every new
    finding's id, uncapped, so the summary can mark which focus items the
    pull request introduced.
    """
    from depscan import api

    baseline_path = resolve_baseline_path(result, expectations, cli_baseline=cli_baseline)
    if not baseline_path:
        return None
    try:
        scan_diff = api.diff(baseline_path, result)
        document = scan_diff.document(limit=MAX_MD_DIFF_ROWS)
        document["newFindingIds"] = [entry.id for entry in scan_diff.new]
        return document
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


#: Plain words for intelligence signals that moved a finding into focus.
_INTEL_WORDS = {"kev": "known exploited", "poc": "public exploit", "bounty": "bug bounty"}


def _count(n: int, one: str, many: Optional[str] = None) -> str:
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


def _and_join(parts: Sequence[str]) -> str:
    parts = [p for p in parts if p]
    if len(parts) <= 1:
        return "".join(parts)
    return ", ".join(parts[:-1]) + " and " + parts[-1]


def package_label(purl: Any) -> str:
    """A package as people write it, ``name version``, from its purl.

    Qualifiers and subpaths go, percent-escapes are decoded, and a distro
    package loses its distro namespace (``rails 2:6.1.7.10+dfsg-1~deb12u2``
    rather than ``deb/debian/rails@...``). Unparseable values come back as
    the purl without its ``pkg:`` prefix.
    """
    text = _short_purl(str(purl or "")).split("?", 1)[0].split("#", 1)[0]
    ptype, slash, rest = text.partition("/")
    if not slash:
        return text
    name, at, version = rest.rpartition("@")
    if not at or not name:
        name, version = rest, ""
    name, version = unquote(name), unquote(version)
    if ptype in ("deb", "rpm", "apk", "alpm") and "/" in name:
        name = name.rsplit("/", 1)[1]
    return f"{name} {version}".strip()


def _gate_failed(focus_doc: Mapping[str, Any]) -> bool:
    gate = (focus_doc.get("verdict") or {}).get("gate") or {}
    return bool(gate.get("ran")) and int(gate.get("exitCode") or 0) != 0


def _gate_entries(expectations: Optional[Mapping[str, Any]]) -> List[Mapping[str, Any]]:
    results = expectations.get("results") if isinstance(expectations, Mapping) else None
    return [r for r in results or [] if isinstance(r, Mapping)]


def _attention_count(verdict: Mapping[str, Any]) -> int:
    """The findings in focus, with those they stand for."""
    return int(verdict["focusCount"]) + same_upgrade_count(verdict)


def _headline(focus_doc: Mapping[str, Any]) -> str:
    focus_count = _attention_count(focus_doc["verdict"])
    if focus_count:
        verb = "needs" if focus_count == 1 else "need"
        title = f"{_count(focus_count, 'finding')} {verb} your attention"
    elif _gate_failed(focus_doc):
        title = "the policy gate failed"
    else:
        title = "no findings need your attention"
    return f"### OWASP dep-scan: {title}"


def _context_line(focus_doc: Mapping[str, Any], new_ids: Optional[set]) -> Optional[str]:
    """One sentence on what changed in this pull request, when a baseline
    was used, on inventories that failed, and on findings that could not be
    assessed."""
    verdict = focus_doc["verdict"]
    sentences: List[str] = []
    baseline = verdict.get("baseline") or {}
    if baseline.get("used") or new_ids is not None:
        new_total = len(new_ids) if new_ids is not None else int(baseline.get("new") or 0)
        new_in_focus = (
            sum(
                int(item.get("id") in new_ids) + int((item.get("standsFor") or {}).get("new") or 0)
                for item in focus_doc.get("items") or []
            )
            if new_ids
            else 0
        )
        if not new_total:
            sentences.append("Nothing new in this pull request.")
        elif not new_in_focus:
            sentences.append(
                f"This pull request adds {_count(new_total, 'finding')}, "
                "none that needs attention."
            )
        elif new_in_focus == _attention_count(verdict):
            sentences.append(
                "It is new in this pull request."
                if new_in_focus == 1
                else "All of them are new in this pull request."
            )
        else:
            verb = "is" if new_in_focus == 1 else "are"
            sentences.append(f"{new_in_focus:,} of them {verb} new in this pull request.")
    if types := verdict.get("incompleteInventories"):
        names = _and_join([escape_md(name, 80) for name in types])
        sentences.append(
            f"The inventory of {names} failed, so components may be missing from the scan."
        )
    not_assessed = int(verdict.get("notAssessedFindings") or 0)
    if not_assessed:
        reasons = verdict.get("notAssessedByReason") or {}
        why = _and_join([escape_md(k, 80) for k in list(reasons)[:3]])
        sentences.append(
            f"{_count(not_assessed, 'finding')} could not be assessed"
            + (f" ({why})" if why else "")
            + "."
        )
    return " ".join(sentences) or None


def _gate_alert(
    focus_doc: Mapping[str, Any], expectations: Optional[Mapping[str, Any]], caps: _Caps
) -> Optional[str]:
    """A GitHub alert naming the policy entries that failed the gate."""
    if not _gate_failed(focus_doc):
        return None
    gate = focus_doc["verdict"]["gate"]
    failed = [r for r in _gate_entries(expectations) if str(r.get("status")) != "pass"]
    lines = [
        "> [!CAUTION]",
        f"> The policy gate failed (exit code {int(gate.get('exitCode') or 0)}).",
    ]
    for entry in failed[: max(caps.gate, 3)]:
        detail = entry.get("reason") or entry.get("description")
        lines.append(
            f"> - {escape_code(entry.get('id'), caps.cell)}"
            + (f": {escape_md(detail, caps.cell)}" if detail else "")
        )
    if len(failed) > max(caps.gate, 3):
        lines.append(f"> - and {len(failed) - max(caps.gate, 3)} more")
    return "\n".join(lines)


def _signals(item: Mapping[str, Any]) -> List[str]:
    """The facts about one finding worth reading in a pull request: known
    exploitation, a public exploit, proven or likely reachability, or a path to
    the vulnerable function in its place, and a Go module that is not in the build golem analyzed."""
    reasons = item.get("reasons") or {}
    words = [_INTEL_WORDS[i] for i in reasons.get("intelligence") or [] if i in _INTEL_WORDS]
    reach = reasons.get("reach")
    if function := reasons.get("function"):
        words.append(escape_md(function))
    elif reach == "proven":
        words.append("reachable")
    elif reach == "likely":
        words.append("likely reachable")
    if build := reasons.get("build"):
        words.append(escape_md(build))
    return list(dict.fromkeys(words))


_SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")


def _severity_summary(items: Sequence[Mapping[str, Any]]) -> str:
    counts: Dict[str, int] = {}
    for item in items:
        sev = str(item.get("severity") or "unknown")
        counts[sev] = counts.get(sev, 0) + 1
    if len(counts) == 1:
        return escape_md(next(iter(counts)))
    order = _SEVERITIES
    keys = sorted(counts, key=lambda k: order.index(k) if k in order else len(order))
    return ", ".join(f"{counts[k]} {escape_md(k)}" for k in keys)


#: Most findings listed by rule in one package's row.
MAX_MD_RULES_PER_ROW = 6


def _quoted_as_code(text: str) -> str:
    """``text`` with its quoted parts as code. Package names to paste into a
    manifest must not carry the invisible characters :func:`escape_md` adds."""
    parts = text.split('"')
    if len(parts) % 2 == 0:
        return escape_md(text)
    out = []
    for i, part in enumerate(parts):
        if i % 2:
            out.append(escape_code(part))
        elif part.strip():
            # escape_md trims the spaces around the code.
            lead, trail = part[:1].isspace(), part[-1:].isspace()
            out.append(f"{' ' * lead}{escape_md(part)}{' ' * trail}")
        else:
            out.append(part)
    return "".join(out)


def target_label(target: Mapping[str, Any]) -> str:
    """The version a remedy target or a focus item's fix names, after the
    package's new name when it replaces a renamed package."""
    version = str(target.get("targetVersion") or "")
    replacement = target.get("replacement")
    if isinstance(replacement, Mapping) and replacement.get("package"):
        version = str(replacement.get("version") or version)
        return f"{package_label(replacement['package'])} {version}".strip()
    return version


def shipping_package(item: Mapping[str, Any], cluster: Optional[Mapping[str, Any]]) -> str:
    """The purl of the npm package that bundles the focus item's component,
    or an empty string. The cluster of such an item is about that package."""
    if not cluster or not cluster.get("bundles"):
        return ""
    package = _split_purl(str(cluster.get("package") or ""))[0]
    components = [c for c in item.get("components") or [] if isinstance(c, str)]
    if not components or package in {_split_purl(c)[0] for c in components}:
        return ""
    in_use = [v for v in cluster.get("versionsInUse") or [] if isinstance(v, Mapping)]
    return str((in_use[0].get("purl") if len(in_use) == 1 else None) or cluster["package"])


def _upgrade_cell(
    cluster: Optional[Mapping[str, Any]],
    items: Sequence[Mapping[str, Any]],
    cell: int,
    *,
    verb: str = "Upgrade",
) -> str:
    """How to fix one package's findings: the remedy cluster's upgrade and
    command, or the fixed version the findings name."""
    if cluster:
        targets = [t for t in cluster.get("targets") or [] if isinstance(t, Mapping)]
        advice_note = str(cluster.get("adviceNote") or "").rstrip(".")
        if not targets and advice_note:
            return escape_md(advice_note)
        if not targets:
            note = str(cluster.get("renameNote") or "").rstrip(".")
            none = "No fixed version yet" if verb == "Upgrade" else "no fixed version yet"
            return f"{none}. {escape_md(note)}" if note else none
        project = any(t.get("scannedProject") for t in targets)
        if len(targets) == 1 and targets[0].get("replacement"):
            verb = "Replace" if verb == "Upgrade" else "replace"
        versions = list(dict.fromkeys(target_label(t) for t in targets))
        commands = list(
            dict.fromkeys(
                str(c)
                for t in targets
                if (
                    c := t.get("upgradeCommand")
                    or (cluster.get("upgradeCommand") if len(targets) == 1 else None)
                )
            )
        )
        if len(targets) > 1:
            moves = [
                f"{', '.join(str(v) for v in t.get('fromVersions') or []) or '?'} to "
                f"{target_label(t)}"
                for t in targets
            ]
            text = f"{verb} " + _and_join([escape_md(m, cell) for m in moves])
        else:
            to = "with" if verb.lower() == "replace" else "to"
            text = f"{verb} {to} " + _and_join([escape_md(v, cell) for v in versions])
        notes = []
        if cluster.get("crossesMajor") in (True, "yes"):
            notes.append("major version")
        resolves = int(cluster.get("resolvesCount") or 0)
        if resolves > len(items):
            notes.append(f"fixes {_count(resolves, 'finding')}" + (" in all" if items else ""))
        advice = list(
            dict.fromkeys(
                str(t["upgradeNote"]).strip().rstrip(".") for t in targets if t.get("upgradeNote")
            )
        )
        replaced = any(t.get("replacement") for t in targets)
        if advice and not commands and not replaced and not project:
            # The ecosystem's own advice ("Upgrade OS package rails to ...
            # or rebuild from an updated base image") says it better.
            text = "; ".join(escape_md(a, cell) for a in advice)
            text = (
                text[:1].upper() + text[1:] if verb == "Upgrade" else text[:1].lower() + text[1:]
            )
        if notes:
            text += f" ({', '.join(notes)})"
        # Commands are never shortened: a shortened command is a wrong one.
        if commands:
            text += ": " + ", ".join(escape_code(c) for c in commands)
        if advice and (replaced or project):
            # The override or the check that goes with a replacement, or that
            # the package is the scanned project itself.
            text += ". " + ". ".join(_quoted_as_code(a) for a in advice)
        # Like commands, warnings keep their full length.
        for target in targets:
            if target.get("targetWarning"):
                text += ". " + escape_md(str(target["targetWarning"]).rstrip("."))
        if cluster.get("renameNote"):
            text += ". " + escape_md(str(cluster["renameNote"]).rstrip("."))
        if advice_note:
            text += ". " + escape_md(advice_note)
        return text
    versions = list(
        dict.fromkeys(
            str(v)
            for item in items
            if (v := ((item.get("reasons") or {}).get("fix") or {}).get("targetVersion"))
        )
    )
    if not versions:
        # An internal-packages finding has no version to move to; its advice
        # is what to do.
        advice = list(
            dict.fromkeys(
                str(text).strip().rstrip(".")
                for item in items
                if str(item.get("rule") or "").startswith("IPK-")
                and (text := ((item.get("reasons") or {}).get("fix") or {}).get("recommendation"))
            )
        )
        if advice:
            return "; ".join(escape_md(a, cell) for a in advice)
        return "No fixed version yet"
    return "Upgrade to " + _and_join([escape_md(v, cell) for v in versions])


def behind_words(item: Mapping[str, Any]) -> str:
    """``20 more findings (1 critical, 19 high)``: what an item stands for."""
    behind = item.get("standsFor") or {}
    counts = behind.get("bySeverity") or {}
    named = [f"{counts[s]} {s}" for s in _SEVERITIES if counts.get(s)]
    words = _count(int(behind.get("count") or 0), "more finding")
    return f"{words} ({', '.join(named)})" if named else words


def _section_focus(
    focus_doc: Mapping[str, Any], new_ids: Optional[set], caps: _Caps
) -> Optional[str]:
    """The findings that need attention, one row per package in focus
    order, with the upgrade that fixes them. Every package is listed
    whatever the budget; only the text cells get shorter."""
    items = focus_doc.get("items") or []
    if not items:
        return None
    clusters = {c.get("id"): c for c in focus_doc.get("clusters") or [] if c.get("id")}
    groups: Dict[str, List[Mapping[str, Any]]] = {}
    for item in items:
        comps = item.get("components") or []
        purl = str(comps[0]) if comps else ""
        # Everything a package bundles is one row, under the package to update.
        purl = shipping_package(item, clusters.get(item.get("clusterId"))) or purl
        groups.setdefault(purl, []).append(item)
    rows: List[List[str]] = []
    for purl, group in groups.items():
        named = []
        for item in group[:MAX_MD_RULES_PER_ROW]:
            text = escape_code(item.get("rule"), caps.cell)
            if item.get("category") != "vulnerability" and item.get("title"):
                # A supply-chain or license rule id alone says nothing.
                text = f"{escape_md(item['title'], min(caps.cell, 100))} {text}"
            notes = _signals(item)
            if new_ids and item.get("id") in new_ids:
                notes.insert(0, "new")
            if notes:
                text += f" ({', '.join(notes)})"
            if item.get("standsFor"):
                text += f" and {behind_words(item)}"
            named.append(text)
        if len(group) > len(named):
            named.append(f"and {len(group) - len(named)} more")
        cluster_ids = {item.get("clusterId") for item in group if item.get("clusterId")}
        cluster = clusters.get(next(iter(cluster_ids))) if len(cluster_ids) == 1 else None
        rows.append(
            [
                escape_md(package_label(purl), caps.cell) if purl else "-",
                ", ".join(named),
                _severity_summary(group),
                _upgrade_cell(cluster, group, caps.cell),
            ]
        )
    lines = [_table(["Package", "Findings", "Severity", "Fix"], rows)]
    verdict = focus_doc["verdict"]
    if more := beyond_limit(verdict):
        lines.append(
            f"\n{_count(more, 'more finding')} also match the focus rules; "
            "the full report lists them."
        )
    return "\n".join(lines)


def _upgrade_line(cluster: Mapping[str, Any], cell: int) -> str:
    package = package_label(cluster.get("package")).split(" ")[0]
    return f"- {escape_md(package, cell)}: " + _upgrade_cell(cluster, [], cell, verb="upgrade")


def _focus_cluster_ids(focus_doc: Mapping[str, Any]) -> set:
    return {
        item.get("clusterId") for item in focus_doc.get("items") or [] if item.get("clusterId")
    }


def _detail_counts(focus_doc: Mapping[str, Any]) -> Optional[str]:
    verdict = focus_doc["verdict"]
    total = int(verdict["total"])
    if not total:
        if verdict.get("incompleteInventories"):
            return "The scan found no findings among the components it could check."
        return "The scan found no findings."
    parts = []
    if verdict["focusCount"]:
        parts.append(f"{_attention_count(verdict):,} need attention")
    excluded = {
        reason: count
        for reason, count in (verdict.get("excludedByReason") or {}).items()
        if reason != "same-upgrade"
    }
    if excluded:
        parts.append(
            _and_join(
                [
                    f"{int(n):,} {escape_md(EXCLUSION_WORDS.get(str(k), str(k)))}"
                    for k, n in list(excluded.items())[:MAX_MD_REASON_KEYS]
                    if int(n)
                ]
            )
        )
    return f"{_count(total, 'finding')} in total: {_and_join(parts)}."


def _detail_gate(
    focus_doc: Mapping[str, Any], expectations: Optional[Mapping[str, Any]], caps: _Caps
) -> Optional[str]:
    gate = (focus_doc.get("verdict") or {}).get("gate") or {}
    if not gate.get("ran"):
        return None
    entries = _gate_entries(expectations)
    status = "failed" if _gate_failed(focus_doc) else "passed"
    if status == "passed" and (skipped := unevaluated_words(expectations)):
        status += f" with {skipped}"
    lines = [f"**Policy gate** {status}."]
    shown = entries[: caps.gate]
    if shown:
        rows = [
            [
                escape_code(r.get("id"), caps.cell),
                escape_md(r.get("status"), caps.cell),
                escape_md(r.get("reason") or r.get("description") or "-", caps.cell),
            ]
            for r in shown
        ]
        lines.extend(["", _table(["Entry", "Result", "Detail"], rows)])
    if len(entries) > len(shown):
        lines.append(f"\nand {_count(len(entries) - len(shown), 'more entry', 'more entries')}.")
    return "\n".join(lines)


def _detail_baseline(
    diff_doc: Optional[Mapping[str, Any]], focus_doc: Mapping[str, Any], caps: _Caps
) -> Optional[str]:
    data = baseline_section_data(diff_doc, focus_doc, max_rows=caps.diff)
    if data is None:
        return None
    if not data["diff"]:
        marks = data["marks"]
        return (
            f"**Compared with the base branch:** {int(marks['new']):,} new, "
            f"{int(marks['existing']):,} already there."
        )
    summary = data["summary"]
    parts = [
        f"{int(summary[k]):,} {word}"
        for k, word in (("new", "new"), ("fixed", "fixed"), ("changed", "changed"))
        if int(summary[k] or 0)
    ]
    head = (
        f"**Compared with the base branch:** {_and_join(parts)}, "
        f"{int(summary['unchanged']):,} unchanged."
        if parts
        else "**Compared with the base branch:** no new, fixed or changed findings."
    )
    lines = [head]
    for group in data["groups"]:
        rows = [
            [
                escape_code(row["rule"], caps.cell),
                escape_md(row["severity"]),
                escape_md(package_label(row["components"][0]), caps.cell)
                if row["components"]
                else "-",
                escape_md(row["reason"], caps.cell),
            ]
            for row in group["rows"]
        ]
        lines.extend(["", f"{group['heading']} ({group['total']:,}):", ""])
        if rows:
            lines.append(_table(["Finding", "Severity", "Package", "Detail"], rows))
        if group["omitted"]:
            lines.append(f"\nand {group['omitted']:,} more.")
    return "\n".join(lines)


def _detail_clusters(focus_doc: Mapping[str, Any], caps: _Caps) -> Optional[str]:
    """Upgrades that fix only findings outside the focus set."""
    wanted = _focus_cluster_ids(focus_doc)
    others = [c for c in focus_doc.get("clusters") or [] if c.get("id") not in wanted]
    if not others or not caps.clusters:
        return None
    shown = others[: caps.clusters]
    lines = ["**Other available upgrades**", ""]
    lines.extend(_upgrade_line(c, caps.cell) for c in shown)
    total = int(focus_doc.get("clustersTotal") or len(focus_doc.get("clusters") or [])) - (
        len(focus_doc.get("clusters") or []) - len(others)
    )
    if total > len(shown):
        lines.append(f"- and {total - len(shown):,} more")
    return "\n".join(lines)


def _detail_coverage(focus_doc: Mapping[str, Any], caps: _Caps) -> Optional[str]:
    verdict = focus_doc["verdict"]
    gaps = verdict.get("notAssessedStages") or []
    total = int(verdict.get("notAssessedStagesTotal") or 0)
    if not total or not caps.gaps:
        return None
    lines = ["**Analysis that did not run or was incomplete**", ""]
    for gap in gaps[: caps.gaps]:
        label = str(gap.get("stage") or "stage")
        if gap.get("projectType"):
            label += f"/{gap['projectType']}"
        if gap.get("analyzer"):
            label += f" ({gap['analyzer']})"
        lines.append(f"- {escape_md(label, caps.cell)}: {escape_md(gap.get('reason'), caps.cell)}")
    shown = min(len(gaps), caps.gaps)
    if total > shown:
        lines.append(f"- and {total - shown:,} more")
    return "\n".join(lines)


def _detail_excluded(focus_doc: Mapping[str, Any], caps: _Caps) -> Optional[str]:
    buckets = focus_doc.get("excluded") or []
    if not buckets or not caps.excluded:
        return None
    shown = buckets[: caps.excluded]
    rows = [
        [
            escape_md(EXCLUSION_WORDS.get(str(b["reason"]), b["reason"]), caps.cell),
            escape_code(b["rule"], caps.cell),
            f"{int(b['count']):,}",
        ]
        for b in shown
    ]
    lines = ["**Not in focus**", "", _table(["Reason", "Rule", "Findings"], rows)]
    if len(buckets) > len(shown):
        lines.append(f"\nand {len(buckets) - len(shown):,} more rows.")
    return "\n".join(lines)


def _detail_ids(focus_doc: Mapping[str, Any], caps: _Caps, *, full: bool) -> Optional[str]:
    """The focus items' finding ids in focus order, for ``depscan why``;
    ``full`` adds the rule, grade and reachability behind each."""
    items = focus_doc.get("items") or []
    if not items:
        return None
    lines = ["**Finding ids**, for `depscan why <id>`", ""]
    for item in items:
        reasons = item.get("reasons") or {}
        line = (
            f"{item['position']}. {escape_code(item.get('rule'), caps.cell)} "
            f"{escape_code(item['id'])}"
        )
        if full:
            line += (
                f": focus rule {escape_code(reasons.get('focusRule'), caps.cell)}, "
                f"grade {escape_md(reasons.get('grade') or '-')}, "
                f"reach {escape_md(reasons.get('reach') or '-')}"
            )
            if reasons.get("witnessIds"):
                line += ", witnesses " + ", ".join(escape_code(w) for w in reasons["witnessIds"])
            if reasons.get("intelligence"):
                line += ", intelligence " + escape_md(
                    ", ".join(reasons["intelligence"]), caps.cell
                )
        lines.append(line)
    return "\n".join(lines)


#: Rendering attempts, from the full summary to the smallest one. Each later
#: attempt shortens text cells and leaves out rows of the collapsed details;
#: none drops the headline, a finding in focus or the report link.
_ATTEMPTS: Tuple[_Caps, ...] = (
    _Caps(),
    _Caps(clusters=8, diff=8, gaps=8, gate=8, excluded=15, details=False, cell=100),
    _Caps(clusters=5, diff=5, gaps=5, gate=5, excluded=8, details=False, cell=60),
    _Caps(clusters=3, diff=3, gaps=3, gate=3, excluded=3, details=False, cell=40),
    _Caps(clusters=0, diff=0, gaps=0, gate=0, excluded=0, details=False, cell=24),
)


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
    """Render the pull request / CI summary, kept under ``max_chars``.

    The summary leads with one heading that says whether anything needs
    attention, then a line on what this pull request changed, the policy
    gate when it failed, the findings in focus with their fixes, and
    everything else in one collapsed "Scan details" block. Counts that are
    zero are left out rather than printed.

    ``level`` bounds what is shown as it does for text: 0 is the heading,
    the change line and a failed gate; 1 adds the findings, the upgrades
    and the details block (counts, gate, baseline, other upgrades,
    coverage, finding ids); 2 adds the excluded findings; 3 adds each focus
    item's rule, grade and reachability. ``audience`` orders the details,
    and ``preset`` says the level is the audience's default.
    """
    focus_doc = clean_document(focus_doc)
    expectations = clean_document(expectations)
    diff_doc = clean_document(diff_doc)
    safe_link = _safe_url(report_url) if report_url else None
    order = focus_render._section_order(level, audience, preset=preset)
    raw_new = diff_doc.get("newFindingIds") if isinstance(diff_doc, Mapping) else None
    new_ids = set(raw_new) if isinstance(raw_new, list) else None

    def assemble(caps: _Caps) -> str:
        sections: List[Optional[str]] = [
            _headline(focus_doc),
            _context_line(focus_doc, new_ids),
            _gate_alert(focus_doc, expectations, caps),
        ]
        details: List[Optional[str]] = []
        if "focus" in order:
            sections.append(_section_focus(focus_doc, new_ids, caps))
            details += [
                _detail_counts(focus_doc),
                _detail_gate(focus_doc, expectations, caps),
                _detail_baseline(diff_doc, focus_doc, caps),
            ]
        for key in order:
            if key == "clusters":
                details.append(_detail_clusters(focus_doc, caps))
            elif key == "coverage":
                details.append(_detail_coverage(focus_doc, caps))
            elif key == "excluded":
                details.append(_detail_excluded(focus_doc, caps))
        if "focus" in order:
            details.append(_detail_ids(focus_doc, caps, full="details" in order and caps.details))
        if any(details) and caps is not _ATTEMPTS[0]:
            details.append(
                "Some rows were left out and long text was shortened to fit "
                "GitHub's comment size limit; the full report has everything."
            )
        body = "\n\n".join(d for d in details if d)
        if body:
            sections.append(
                "<details>\n<summary>Scan details</summary>\n\n" + body + "\n\n</details>"
            )
        if safe_link:
            sections.append(f"[View full report]({safe_link})")
        return "\n\n".join(s for s in sections if s) + "\n"

    rendered = ""
    for caps in _ATTEMPTS:
        rendered = assemble(caps)
        if len(rendered) <= max_chars:
            return rendered
    # The smallest attempt holds the heading, the focus table and a few
    # count lines only, so this is reached only by a focus document far
    # outside its schema; still never cut the string mid-row.
    return rendered
