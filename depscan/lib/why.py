"""``api.why``: explain one subject of a saved scan, from the scan directory.

The answer is one document. Its ``kind`` says what was explained (a finding, a
component, a file, a project, a unit, the scan, an evidence record) or that
nothing was, because the text matched several things (``candidates``) or none
(``no-match``). The text and Markdown views and the MCP tool render this
document, so the three can never disagree.

Every claim cites a record: a finding's grade names the rule row that set it
and each axis the evidence ids behind it, a component's usage sites carry the
``ev-`` ids of the records that locate them, and a count names the store
table or document it was counted in. Every list is capped before it is built
and carries its full count beside it, so the document of a large unit stays
small without trimming afterwards. A fact the scan cannot establish is listed
in ``notAssessed`` with the reason, never left out or answered as nothing
found.

Only the scan directory is read: the store, the BOMs and the documents the
manifest lists. A fact that needs the source tree it was scanned from (the
decisions file, a custom rule table) says so when the tree is not there.
"""

import json
import os
import sqlite3
import types
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from analysis_lib import matchbasis
from analysis_lib.evidence import lookup
from analysis_lib.findings import handles
from analysis_lib.findings.assets import asset_handle, asset_key
from analysis_lib.findings.clusters import replacement_details
from analysis_lib.findings.decisions import alias_map_key
from analysis_lib.findings.exploitability import (
    AXES,
    FIXED_RULE_IDS,
    GRADES,
    NOT_ASSESSED,
    load_rules,
)
from analysis_lib.findings.placement import Placement
from analysis_lib.function_reach import (
    function_match,
    match_sentence,
    package_sentence,
    path_lines,
    reached_packages,
)
from analysis_lib.go_build import build_sentence, build_targets

from depscan.lib import placement as placement_lib
from depscan.lib import resolve as resolve_lib
from depscan.lib import scan_directory, why_crypto

SCHEMA_VERSION = "1"

#: The default and the largest number of items one list carries.
DEFAULT_LIMIT = 10
MAX_LIMIT = 50

#: Longest text of a free-form value (an advisory description, a record
#: attribute) the document carries.
MAX_TEXT = 400
#: A recommendation ends with its warnings, so it is cut later than other text.
MAX_RECOMMENDATION = 1000

_FIXED_RULES = {
    "unassessed-cap": (
        "any axis that is not_assessed caps the grade at moderate; four unassessed axes grade "
        "unassessed"
    ),
    "proven-barrier": "a proven barrier lowers the grade by one step from what the table gives",
    "no-matching-rule": "no row of the rule table matched the four axis values",
    "migration-cap": "a migration finding never grades critical on its own",
}

#: The categories graded as package findings, whose reach, and the exposure
#: that rests on it, only a record that counts as reached sets. A
#: memory-safety finding is graded on Low confidence flows too.
_PACKAGE_CATEGORIES = ("vulnerability", "malware")

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "unknown")


class Context:
    """What one answer reads: the scan, its store (when it has one), the
    list cap, the facts that could not be established, and the placement of
    its findings, built once and only when a view needs it."""

    @staticmethod
    def clamp(limit: Optional[int]) -> int:
        """The cap a ``limit`` gives every list: the default when none is
        given, and between 1 and :data:`MAX_LIMIT`."""
        return DEFAULT_LIMIT if limit is None else max(1, min(int(limit), MAX_LIMIT))

    def __init__(
        self,
        result: Any,
        limit: Optional[int],
        confine: Optional[Callable[[str], Any]] = None,
    ):
        self.result = result
        self.confine = confine
        self.reports_dir = str(result.reports_dir)
        self.scan: Optional[str] = result.handle
        self.limit = Context.clamp(limit)
        self.not_assessed: List[Dict[str, Any]] = []
        self.conn: Optional[sqlite3.Connection] = None
        self.store_reason: Optional[str] = None
        try:
            self.conn = resolve_lib.open_store(self.reports_dir)
        except resolve_lib.StoreUnavailable as exc:
            self.store_reason = exc.reason
        self._placement: Optional[Placement] = None
        self._placement_loaded = False
        self._placed: Optional[List[Tuple[Dict[str, Any], Any]]] = None
        self._source_root: Optional[Tuple[Optional[str], Optional[bool]]] = None

    def refusal(self, path: str) -> Optional[str]:
        """Why a file outside the scan directory may not be read, or None
        when it may. A caller that serves other clients (the MCP server)
        confines every such read to its allowed roots; the command line
        reads what the scan recorded."""
        if self.confine is None:
            return None
        try:
            self.confine(path)
        except ValueError as exc:
            return str(exc)
        return None

    def close(self) -> None:
        if self.conn is not None:
            self.conn.close()
            self.conn = None

    # --- facts that could not be established ---------------------------------------

    def note(self, fact: str, reason: str, needs: Optional[str] = None) -> None:
        entry: Dict[str, Any] = {"fact": fact, "reason": reason}
        if needs:
            entry["needs"] = needs
        if entry not in self.not_assessed:
            self.not_assessed.append(entry)

    def db(self) -> sqlite3.Connection:
        """The store's connection, for a view that has already checked
        :meth:`need_store`."""
        if self.conn is None:
            raise RuntimeError("the evidence store is not open")
        return self.conn

    def need_store(self, fact: str) -> bool:
        """Whether the store is there; when it is not, the fact is noted."""
        if self.conn is None:
            self.note(fact, self.store_reason or "the scan carries no evidence store")
            return False
        return True

    # --- the placement of the findings ----------------------------------------------

    def placement(self) -> Optional[Placement]:
        if not self._placement_loaded:
            self._placement_loaded = True
            self._placement = placement_lib.from_store(self.reports_dir)
        return self._placement

    def placed_findings(self) -> List[Tuple[Dict[str, Any], Any]]:
        """Every finding with where it lives. Without a placement the
        findings carry an empty one, and a view that depends on it notes
        that."""
        if self._placed is None:
            placement = self.placement()
            findings = [f for f in self.result.findings if isinstance(f, dict)]
            if placement is None:
                from analysis_lib.findings.placement import FindingPlacement

                self._placed = [(f, FindingPlacement()) for f in findings]
            else:
                self._placed = [(f, placement.of(f)) for f in findings]
        return self._placed

    # --- the source tree --------------------------------------------------------------

    def source_tree(self) -> Dict[str, Any]:
        """Where the scanned source tree was, and whether it is here."""
        recorded = (self.result.manifest or {}).get("sourceRoot")
        if self._source_root is None:
            present = False
            if isinstance(recorded, str) and recorded:
                path = (
                    recorded
                    if os.path.isabs(recorded)
                    else os.path.join(self.reports_dir, recorded)
                )
                # Whether a directory outside the allowed roots exists is not
                # this answer's to tell.
                present = None if self.refusal(path) else os.path.isdir(path)
            self._source_root = (recorded if isinstance(recorded, str) else None, present)
        recorded_path, present = self._source_root
        return {"recorded": recorded_path, "present": present if recorded_path else None}


def listing(
    items: Sequence[Any], total: int, source: str, *, limit: Optional[int] = None
) -> Dict[str, Any]:
    """A capped list: the items shown, the full count and where it was
    counted. ``items`` is already cut to the cap by the query that built it."""
    shown = list(items if limit is None else items[:limit])
    return {"total": int(total), "shown": len(shown), "items": shown, "from": source}


def clip(text: Any, limit: int = MAX_TEXT) -> Optional[str]:
    if text is None:
        return None
    value = str(text)
    return value if len(value) <= limit else value[: limit - 3] + "..."


def as_list(value: Any) -> List[Any]:
    """A field that is a list, or an empty list for any other value, so a
    document with a wrong type one level down never breaks a view."""
    return value if isinstance(value, list) else []


def as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def capped(ctx: "Context", items: Sequence[Any], cap: int, fact: str) -> List[Any]:
    """The first ``cap`` of ``items``; a list that is cut says so in the
    document's notAssessed, so no list is shorter than the data without a
    word."""
    if len(items) > cap:
        ctx.note(fact, f"{len(items) - cap} of {len(items)} are not shown")
    return list(items[:cap])


def grade_of(finding: Dict[str, Any]) -> Optional[str]:
    exploitability = finding.get("exploitability")
    return exploitability.get("grade") if isinstance(exploitability, dict) else None


def reach_of(finding: Dict[str, Any]) -> Optional[str]:
    exploitability = finding.get("exploitability")
    axes = exploitability.get("axes") if isinstance(exploitability, dict) else None
    return axes.get("reach") if isinstance(axes, dict) else None


def finding_rank(finding: Dict[str, Any]) -> Tuple[int, int, str]:
    grade = grade_of(finding)
    severity = finding.get("severity")
    return (
        GRADES.index(grade) if grade in GRADES else len(GRADES),
        _SEVERITY_ORDER.index(severity) if severity in _SEVERITY_ORDER else len(_SEVERITY_ORDER),
        str(finding.get("id")),
    )


def finding_entry(finding: Dict[str, Any]) -> Dict[str, Any]:
    """A finding as a list carries it: enough to tell it apart and to ask
    about it."""
    triage = finding.get("triage") if isinstance(finding.get("triage"), dict) else {}
    components = [c for c in finding.get("components") or [] if isinstance(c, str)]
    return {
        "handle": finding.get("id"),
        "rule": finding.get("rule"),
        "category": finding.get("category"),
        "title": clip(finding.get("title"), 160),
        "severity": finding.get("severity"),
        "grade": grade_of(finding),
        "reach": reach_of(finding),
        "triage": triage.get("state"),
        "baseline": finding.get("baseline"),
        "purl": components[0] if components else None,
        "componentHandles": handles.finding_component_handles(finding),
    }


def top_findings(findings: Sequence[Dict[str, Any]], limit: int, source: str) -> Dict[str, Any]:
    """The ``limit`` highest-ranked findings of a set, with the set's size."""
    ranked = sorted(findings, key=finding_rank)
    return listing([finding_entry(f) for f in ranked[:limit]], len(ranked), source)


#: The count key of the findings that carry no exploitability grade: the
#: findings of categories other than vulnerability and malware. "none" would
#: read as a grade or a reach value, and neither applies to them.
UNGRADED = "ungraded"


def count_by(findings: Sequence[Dict[str, Any]], key) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for finding in findings:
        value = key(finding)
        name = str(value) if value else UNGRADED
        counts[name] = counts.get(name, 0) + 1
    return counts


# --- the rule that set a grade --------------------------------------------------------


def rule_document(ctx: Context, rule_id: Optional[str]) -> Optional[Dict[str, Any]]:
    """The rule row that set a grade: its position in the table, the axis
    values it accepts and the grade it gives, or the fixed rule that
    overrode the table. The table is the one the scan graded with: the
    bundled one, or the file the manifest records when that file is here."""
    if not rule_id:
        return None
    if rule_id in FIXED_RULE_IDS:
        return {
            "id": rule_id,
            "kind": "fixed",
            "description": _FIXED_RULES[rule_id],
            "source": "fixed rules that apply whatever the rule table says",
        }
    inputs = (ctx.result.manifest or {}).get("inputs") or []
    custom = next(
        (
            item
            for item in inputs
            if isinstance(item, dict) and "exploitability" in str(item.get("path") or "").lower()
        ),
        None,
    )
    rules = None
    source = "the rule table bundled with dep-scan"
    if custom is not None:
        path = str(custom.get("path"))
        resolved = path if os.path.isabs(path) else os.path.join(ctx.reports_dir, path)
        if not ctx.refusal(resolved) and os.path.isfile(resolved):
            try:
                rules = load_rules(resolved)
                source = f"the rule table {path}"
            except ValueError:
                rules = None
        if rules is None:
            ctx.note(
                "the rule row that set the grade",
                f"the scan graded with the rule table {path}, which is not available here",
                needs="source-tree",
            )
            return {
                "id": rule_id,
                "kind": "table",
                "description": None,
                "source": f"the rule table {path}",
            }
    if rules is None:
        rules = load_rules()
    for position, row in enumerate(rules.rows, start=1):
        if row.id == rule_id:
            return {
                "id": rule_id,
                "kind": "table",
                "position": position,
                "grade": row.grade,
                "match": {axis: sorted(values) for axis, values in row.match.items()},
                "description": (
                    "the first row of the table whose axis values accept the finding's"
                    if row.match
                    else "the last row of the table, which accepts any axis values"
                ),
                "source": source,
            }
    ctx.note(
        "the rule row that set the grade",
        f"the row {rule_id!r} is not in {source}",
    )
    return {"id": rule_id, "kind": "table", "description": None, "source": source}


# --- the evidence behind an axis ------------------------------------------------------


def _evidence_items(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [
        {
            "id": row["id"],
            "kind": row["kind"],
            "producer": row["producer"],
            "file": row["file"],
            "line": row["line"],
            "unit": row["unit"] or None,
        }
        for row in rows
    ]


def axis_evidence(
    ctx: Context,
    axis: str,
    comparables: Sequence[str],
    sources: Sequence[str],
    *,
    counted: bool = False,
) -> Dict[str, Any]:
    """The records behind one axis of a finding: the ids that set its value,
    capped, with how many there are. Presence rests on the BOM producer's
    occurrence and call-stack records and, when an analyzer reached the
    package, on that analyzer's reach records too (a reach proves the package
    is there); reach rests on the reach records of the covering analyzers,
    exposure and barrier on dosai's. ``counted`` leaves out the reach records
    that are negative or of Low confidence, which set no axis of a package
    finding; an exploit chain lends its exposure at any confidence."""
    if ctx.conn is None:
        return listing([], 0, "the evidence store, which this scan does not carry")
    # The kinds to read, the producers to read them from, and the kinds among
    # them whose records must count.
    queries: List[Tuple[Sequence[str], Optional[List[str]], Sequence[str]]]
    reach_counted = lookup.REACH_KINDS if counted else ()
    if axis == "presence":
        queries = [(lookup.PRESENCE_KINDS, None, ())]
        analyzers = [name for name in sources if name not in ("vdb", "cdxgen")]
        if analyzers:
            queries.append((lookup.REACH_KINDS, analyzers, reach_counted))
    elif axis == "reach":
        if not sources:
            return listing([], 0, "no analyzer covers the package, so no record is read")
        queries = [(lookup.REACH_KINDS, list(sources), reach_counted)]
    else:
        exposure_counted = lookup.EXPOSURE_COUNTED_KINDS if counted else ()
        queries = [(lookup.EXPOSURE_KINDS, ["dosai"], exposure_counted)]
    total = 0
    items: List[Dict[str, Any]] = []
    for kinds, producers, counted_kinds in queries:
        for comparable in comparables:
            count, rows = lookup.component_records(
                ctx.conn,
                comparable,
                kinds=kinds,
                producers=producers,
                counted=counted_kinds,
                limit=ctx.limit,
            )
            total += count
            items.extend(_evidence_items(rows))
    items = items[: ctx.limit]
    parts = []
    for kinds, producers, counted_kinds in queries:
        part = f"of kind {', '.join(kinds)}"
        if producers:
            part += f" from {', '.join(producers)}"
        if counted_kinds:
            # A part that filters only some of its kinds names them.
            named = "" if set(counted_kinds) == set(kinds) else f"{', '.join(counted_kinds)} "
            part += f" ({named}only when positive and not of Low confidence)"
        parts.append(part)
    where = f"evidence.db: records about {', '.join(comparables)} " + "; and ".join(parts)
    return listing(items, total, where)


def _witness(ctx: Context, witness_id: Optional[str]) -> Optional[Dict[str, Any]]:
    """The witness path of a reach: the frames of the record the finding
    names, in order, capped."""
    if not witness_id or ctx.conn is None:
        return None
    row = lookup.evidence_row(ctx.conn, witness_id)
    if row is None:
        ctx.note("the reach witness", f"the record {witness_id} is not in the evidence store")
        return None
    total, frames = lookup.frames_of(ctx.conn, witness_id, ctx.limit + 2)
    return {
        "id": witness_id,
        "producer": row["producer"],
        "kind": row["kind"],
        "path": listing(
            [
                {"file": f["file"] or None, "line": f["line"], "symbol": f["symbol"]}
                for f in frames
            ],
            total,
            f"evidence.db: callstack_frame of {witness_id}",
            limit=ctx.limit + 2,
        ),
    }


def _axis_reason(ctx: Context, axis: str, finding: Dict[str, Any], value: str) -> Optional[str]:
    """Why an axis has no value, when it has none."""
    if value != NOT_ASSESSED:
        return None
    components = [c for c in finding.get("components") or [] if isinstance(c, str)]
    ecosystem = lookup.purl_type(handles_comparable(components[0])) if components else ""
    if axis in ("exposure", "barrier"):
        # dosai's records are looked up by package.
        if not ecosystem:
            return "no analyzer reported on it, and this finding names no package to look up"
        if ecosystem != "nuget":
            return (
                f"exposure and barrier are assessed from dosai's records, which cover NuGet "
                f"packages only; this package is {ecosystem}"
            )
        return _analyzer_reasons(ctx, "dosai") or "dosai did not assess this package"
    if axis == "reach":
        stated = as_dict(finding.get("exploitability")).get("reach_not_assessed")
        if stated and isinstance(stated, str):
            return clip(stated, 240)
        subject = "package" if ecosystem else "finding"
        return _analyzer_reasons(ctx, None) or (
            f"no reachability analyzer assessed this {subject}"
        )
    return None


def handles_comparable(purl: str) -> str:
    from analysis_lib.purls import comparable_purl

    return comparable_purl(purl)


def _analyzer_reasons(ctx: Context, name: Optional[str]) -> Optional[str]:
    """The not-assessed reasons the manifest's enrichment stages record for
    the reachability analyzers (or for one named analyzer)."""
    reasons = []
    for stage in (ctx.result.manifest or {}).get("stages") or []:
        if stage.get("name") != "enrichment":
            continue
        for analyzer in stage.get("analyzers") or []:
            if not isinstance(analyzer, dict) or analyzer.get("status") != "not-assessed":
                continue
            if name and analyzer.get("name") != name:
                continue
            text = f"{analyzer.get('name')} ({stage.get('projectType') or 'scan'}): {analyzer.get('reason')}"
            if text not in reasons:
                reasons.append(text)
    if name is None and not reasons:
        for stage in (ctx.result.manifest or {}).get("stages") or []:
            if stage.get("name") == "enrichment" and stage.get("status") != "completed":
                reasons.append(
                    f"the enrichment stage for {stage.get('projectType') or 'the scan'} was "
                    f"{stage.get('status')}: {stage.get('reason') or 'no reason recorded'}"
                )
    return "; ".join(reasons[:3]) or None


def axis_documents(
    ctx: Context,
    finding: Dict[str, Any],
    comparables: Sequence[str],
    *,
    witness: bool = False,
    memo: Optional[Dict[Any, Any]] = None,
) -> Dict[str, Any]:
    """The four exploitability axes of a graded finding: each with its value,
    the producers that set it, the records behind it and, when it was not
    assessed, why. ``witness`` adds the recorded path to the reach axis.

    A caller that explains many findings passes one ``memo`` dictionary for
    all of them: findings of one package share their records, so each query
    then runs once.
    """
    exploitability = as_dict(finding.get("exploitability"))
    axes = as_dict(exploitability.get("axes"))
    sources = as_dict(exploitability.get("sources"))
    memo = {} if memo is None else memo
    counted = finding.get("category") in _PACKAGE_CATEGORIES
    ecosystem = ""
    components = [c for c in finding.get("components") or [] if isinstance(c, str)]
    if components:
        ecosystem = lookup.purl_type(handles_comparable(components[0]))
    documents: Dict[str, Any] = {}
    for axis in AXES:
        value = axes.get(axis)
        stated = str(exploitability.get("reach_not_assessed")) if axis == "reach" else ""
        reason_key = ("reason", axis, ecosystem, str(value), stated)
        if reason_key not in memo:
            memo[reason_key] = _axis_reason(ctx, axis, finding, str(value))
        reason = memo[reason_key]
        named = [x for x in as_list(sources.get(axis)) if isinstance(x, str)]
        key = ("evidence", axis, tuple(comparables), tuple(named), counted)
        if key not in memo:
            memo[key] = axis_evidence(ctx, axis, comparables, named, counted=counted)
        entry: Dict[str, Any] = {"value": value, "sources": list(named), "evidence": memo[key]}
        if reason:
            entry["notAssessed"] = reason
            ctx.note(f"the {axis} axis", reason)
        if witness and axis == "reach" and exploitability.get("witness"):
            entry["witness"] = _witness(ctx, exploitability["witness"])
        documents[axis] = entry
    return documents


# --- the advisory -----------------------------------------------------------------------


def _vdr_entry(result: Any, finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    wanted = alias_map_key(str(finding.get("rule") or ""))
    components = {c for c in finding.get("components") or [] if isinstance(c, str)}
    candidate = None
    for tscan in result.types:
        for vuln in tscan.vulnerabilities:
            if alias_map_key(str(vuln.get("id") or "")) != wanted:
                continue
            refs = {a.get("ref") for a in vuln.get("affects") or [] if isinstance(a, dict)}
            if components & refs:
                return vuln
            candidate = candidate or vuln
    return candidate


def _match_basis(ctx: Context, finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The basis of the database match, from the finding's own fields: the
    VDR entry is written without the transient match fields, and the
    findings file is what carries them. A finding without a basis states so
    rather than inventing one."""
    basis = matchbasis.basis_of(finding)
    if basis is None:
        ctx.note("the basis of the match", matchbasis.NO_BASIS_REASON)
        return None
    return {
        "matchedBy": basis.get("matched_by"),
        "purlPrefixes": basis.get("purl_prefixes") or [],
        "via": basis.get("match_via") or [],
    }


def advisory_document(ctx: Context, finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The advisory a vulnerability finding rests on: its id and aliases,
    the affected range for the finding's component, the dates, the ratings
    and the fix, from the VDR entry the scan wrote."""
    if finding.get("category") not in ("vulnerability", "malware"):
        return None
    vuln = _vdr_entry(ctx.result, finding)
    if vuln is None:
        ctx.note(
            "the advisory",
            "the scan's VDR entries do not carry this advisory, so its affected range and "
            "aliases are not available",
        )
        return None
    components = {c for c in finding.get("components") or [] if isinstance(c, str)}
    ranges: List[Dict[str, Any]] = []
    for affect in vuln.get("affects") or []:
        if not isinstance(affect, dict) or (components and affect.get("ref") not in components):
            continue
        for version in affect.get("versions") or []:
            if isinstance(version, dict):
                ranges.append(
                    {k: version[k] for k in ("range", "version", "status") if k in version}
                )
    aliases = []
    for reference in vuln.get("references") or []:
        if (
            isinstance(reference, dict)
            and reference.get("id")
            and reference["id"] != vuln.get("id")
        ):
            aliases.append(str(reference["id"]))
    ratings = [
        {
            k: rating.get(k)
            for k in ("method", "severity", "score", "vector")
            if rating.get(k) is not None
        }
        for rating in vuln.get("ratings") or []
        if isinstance(rating, dict)
    ]
    source = vuln.get("source") if isinstance(vuln.get("source"), dict) else {}
    match_basis = _match_basis(ctx, finding)
    return {
        "id": vuln.get("id"),
        "aliases": aliases,
        "affected": capped(ctx, ranges, 12, "the advisory's affected ranges"),
        "fixedLocation": vuln.get("fixed_location"),
        "published": vuln.get("published"),
        "updated": vuln.get("updated"),
        "source": source.get("name"),
        "url": source.get("url"),
        "ratings": ratings,
        "cwes": [c for c in as_list(vuln.get("cwes")) if isinstance(c, int)],
        "description": clip(vuln.get("description")),
        "matchBasis": match_basis,
    }


# --- triage, gate, proposals -----------------------------------------------------------


def _expectations(ctx: Context) -> Optional[Dict[str, Any]]:
    path = os.path.join(ctx.reports_dir, scan_directory.EXPECTATIONS_FILE)
    if not os.path.isfile(path):
        return None
    try:
        with scan_directory.open_confined(path) as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        ctx.note("the gate result", f"{scan_directory.EXPECTATIONS_FILE} cannot be read")
        return None
    return document if isinstance(document, dict) else None


def _decision_entry(ctx: Context, finding: Dict[str, Any]) -> Dict[str, Any]:
    """The decisions-file entry that set a finding's triage state, found by
    reading the file the scan recorded when it is here."""
    from depscan import api
    from depscan.lib import decisions as decisions_lib

    manifest = ctx.result.manifest or {}
    resolution = decisions_lib.resolve_for_saved_scan(manifest, ctx.reports_dir)
    if resolution.path is None:
        reason = (
            resolution.warnings[0] if resolution.warnings else "the scan read no decisions file"
        )
        needs = "source-tree" if resolution.missing else None
        ctx.note("the decisions-file entry that set the triage state", reason, needs=needs)
        return {"found": False, "reason": reason}
    refused = ctx.refusal(str(resolution.path))
    if refused:
        reason = f"the decisions file the scan read is not readable here: {refused}"
        ctx.note("the decisions-file entry that set the triage state", reason)
        return {"found": False, "reason": reason}
    try:
        listing_document = api.triage_entries(file=resolution.path, scan_dir=ctx.reports_dir)
    except api.TriageApiError as exc:
        ctx.note("the decisions-file entry that set the triage state", str(exc))
        return {"found": False, "reason": str(exc)}
    finding_id = str(finding.get("id"))
    for entry in listing_document["entries"]:
        if entry.get("status") == "live" and finding_id in (entry.get("matches") or []):
            return {
                "found": True,
                "handle": entry.get("handle"),
                "file": resolution.record.get("file") if resolution.record else None,
                "selector": {
                    k: entry[k]
                    for k in ("finding", "advisory", "purl", "versionRange")
                    if k in entry
                },
            }
    return {"found": False, "reason": "no live entry of the decisions file selects this finding"}


def triage_document(ctx: Context, finding: Dict[str, Any]) -> Dict[str, Any]:
    triage = finding.get("triage") if isinstance(finding.get("triage"), dict) else None
    manifest_decisions = (ctx.result.manifest or {}).get("decisions")
    document: Dict[str, Any] = {"state": triage.get("state") if triage else None}
    if triage:
        from analysis_lib.findings.decisions import is_expired

        for key in ("justification", "responses", "author", "approver", "expires"):
            if triage.get(key):
                document[key] = triage[key]
        if triage.get("proposed_by"):
            document["proposedBy"] = triage["proposed_by"]
        if triage.get("detail"):
            document["detail"] = clip(triage["detail"])
        document["expired"] = is_expired(triage.get("expires"))
        document["entry"] = _decision_entry(ctx, finding)
    else:
        document["reason"] = (
            "no decision selects this finding"
            if manifest_decisions
            else "the scan applied no decisions file, so no decision was recorded or looked for"
        )
    proposals: List[Dict[str, Any]] = []
    expectations = _expectations(ctx)
    if expectations is not None:
        for report in (expectations.get("triage") or {}).get("proposals") or []:
            if str(finding.get("id")) in (report.get("findings") or []):
                proposals.append(
                    {
                        k: report.get(k)
                        for k in ("handle", "state", "proposedBy")
                        if report.get(k) is not None
                    }
                )
    document["pendingProposals"] = proposals
    return document


def gate_document(ctx: Context, finding: Dict[str, Any]) -> Dict[str, Any]:
    expectations = _expectations(ctx)
    if expectations is None:
        return {
            "evaluated": False,
            "reason": "the scan ran no gate: it recorded no depscan.expectations.json",
            "matched": [],
        }
    matched = []
    for result in expectations.get("results") or []:
        if str(finding.get("id")) in (result.get("findings") or []):
            matched.append(
                {
                    k: result.get(k)
                    for k in ("id", "status", "action", "description", "kind")
                    if result.get(k) is not None
                }
            )
    return {"evaluated": True, "matched": matched}


# --- the finding view -------------------------------------------------------------------


def find_finding(ctx: Context, candidate: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The finding document a finding candidate names; two findings that
    share an id are told apart by the component handle that narrows it."""
    narrowed = (candidate.get("narrowedBy") or {}).get("component")
    matches = [
        f
        for f in ctx.result.findings
        if isinstance(f, dict) and f.get("id") == candidate.get("id")
    ]
    if narrowed:
        for finding in matches:
            if narrowed in handles.finding_component_handles(finding):
                return finding
    return matches[0] if matches else None


def declared_by(ctx: Context, finding: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Why each component of a finding is in the scan: the projects that
    declare it, with the manifest, whether it is direct and the dependency
    path, capped per component."""
    out = []
    if ctx.conn is None:
        ctx.note("the projects that declare the component", ctx.store_reason or "no store")
        return out
    components = [c for c in as_list(finding.get("components")) if isinstance(c, str)]
    for purl in capped(ctx, components, 3, "the declarations of the finding's components"):
        comparable = handles_comparable(purl)
        declared = lookup.declarations(ctx.conn, [comparable])[comparable]
        shown = [
            resolve_lib.declaration_facts(ctx.reports_dir, ctx.conn, row)
            for row in declared[: ctx.limit]
        ]
        out.append(
            {
                "handle": handles.component_handle(purl),
                "purl": purl,
                "declarations": listing(
                    shown, len(declared), f"evidence.db: component rows of {comparable}"
                ),
            }
        )
        for item in shown:
            if item.get("unknownReason"):
                ctx.note(
                    f"how {purl} is declared in {item.get('handle')}",
                    item["unknownReason"],
                )
    return out


def why_finding(ctx: Context, candidate: Dict[str, Any]) -> Dict[str, Any]:
    finding = find_finding(ctx, candidate)
    if finding is None:
        raise LookupError(f"no finding {candidate.get('id')} in the scan")
    exploitability = (
        finding.get("exploitability") if isinstance(finding.get("exploitability"), dict) else None
    )
    components = [c for c in as_list(finding.get("components")) if isinstance(c, str)]
    comparables = [handles_comparable(c) for c in components]
    document: Dict[str, Any] = {
        "finding": {
            "handle": finding.get("id"),
            "rule": finding.get("rule"),
            "category": finding.get("category"),
            "title": clip(finding.get("title"), 200),
            "severity": finding.get("severity"),
            "confidence": finding.get("confidence"),
            "components": components,
            "componentHandles": handles.finding_component_handles(finding),
            "cwes": [
                c
                for c in as_list(finding.get("cwes"))
                if isinstance(c, int) and not isinstance(c, bool)
            ],
            "locations": [
                {k: v for k, v in location.items() if v is not None}
                for location in capped(
                    ctx,
                    [loc for loc in as_list(finding.get("locations")) if isinstance(loc, dict)],
                    5,
                    "the finding's locations",
                )
            ],
            "producer": finding.get("producer"),
        }
    }
    if exploitability is None:
        document["grade"] = {
            "value": None,
            "reason": (
                f"findings of category {finding.get('category')} carry no exploitability "
                "assessment; the severity comes from the producer"
            ),
        }
        document["axes"] = None
    else:
        document["grade"] = {
            "value": exploitability.get("grade"),
            "rule": rule_document(ctx, exploitability.get("rule")),
        }
        document["axes"] = axis_documents(ctx, finding, comparables, witness=True)
        if (targets := build_targets(finding)) is not None:
            document["notInBuild"] = {"targets": targets, "sentence": build_sentence(finding)}
        if found := function_match(finding):
            document["vulnerableFunction"] = {
                "function": found["function"],
                "sentence": match_sentence(finding),
                "path": path_lines(finding),
            }
        if names := reached_packages(finding):
            document["vulnerablePackages"] = {
                "packages": names,
                "sentence": package_sentence(finding),
            }
    coverage = finding.get("coverage") if isinstance(finding.get("coverage"), dict) else {}
    document["coverage"] = {
        "state": coverage.get("state"),
        "reasons": [
            {k: clip(v, 240) for k, v in reason.items() if v}
            for reason in capped(
                ctx,
                [r for r in as_list(coverage.get("reasons")) if isinstance(r, dict)],
                5,
                "the finding's coverage reasons",
            )
        ],
    }
    for reason in document["coverage"]["reasons"]:
        ctx.note(
            f"{reason.get('capability')} for this finding",
            reason.get("detail") or reason.get("reason") or "",
        )
    document["advisory"] = advisory_document(ctx, finding)
    crypto = why_crypto.crypto_document(finding)
    if crypto is not None:
        document["crypto"] = crypto
    document["triage"] = triage_document(ctx, finding)
    from analysis_lib.vex.status import vex_statement

    document["vex"] = vex_statement(dict(finding))
    document["baseline"] = (
        {"state": finding.get("baseline")}
        if finding.get("baseline")
        else {"state": None, "reason": "the scan had no baseline to compare with"}
    )
    document["gate"] = gate_document(ctx, finding)
    from depscan.lib import focus as focus_lib

    document["focus"] = focus_lib.finding_focus_place(ctx.result, finding, confine=ctx.confine)
    fix = finding.get("fix") if isinstance(finding.get("fix"), dict) else {}
    fix_document: Dict[str, Any] = {
        "fixedVersions": [v for v in as_list(fix.get("fixed_versions")) if isinstance(v, str)],
        "recommendation": clip(fix.get("recommendation"), MAX_RECOMMENDATION),
    }
    if replacement := replacement_details(finding):
        fix_document["replacement"] = replacement
    document["fix"] = fix_document
    document["declaredBy"] = declared_by(ctx, finding)
    known = ctx.placement() is not None
    placed = next((where for f, where in ctx.placed_findings() if f is finding), None)
    document["lives"] = {
        "placed": known,
        "units": sorted(placed.units) if placed else [],
        "projects": sorted(
            handles.project_handle(u or None, t, k)
            for u, t, k in (placed.projects if placed else ())
        )[: ctx.limit],
        "projectCount": len(placed.projects) if placed else 0,
    }
    if not known:
        ctx.note(
            "the units and projects the finding lives in",
            ctx.store_reason or "the scan carries no evidence store this version can read",
        )
    if finding.get("evidence"):
        document["producerEvidence"] = [
            clip(item, 300)
            for item in capped(
                ctx, as_list(finding["evidence"]), 3, "the producer's evidence of the finding"
            )
        ]
    return document


# --- the component view -----------------------------------------------------------------


def why_asset(ctx: Context, candidate: Dict[str, Any]) -> Dict[str, Any]:
    """Explain one asset a finding names: the findings about it and the
    evidence records of those findings. The subject is found by its type
    and identity together, which is what stays stable across runs, never by
    the bom-ref that spelled it; a service that spells a workload's identity
    is another asset."""
    identity = candidate["identity"]
    type_ = candidate.get("assetType")
    findings = []
    record_ids: List[str] = []
    for finding, _where in ctx.placed_findings():
        for asset in as_list(finding.get("assets")):
            if not isinstance(asset, dict) or asset_key(asset) != (type_, identity):
                continue
            findings.append(finding)
            for record_id in as_list(finding.get("evidence")):
                if isinstance(record_id, str) and record_id not in record_ids:
                    record_ids.append(record_id)
            break
    refs = [ref for ref in as_list(candidate.get("refs")) if isinstance(ref, str)]
    ref_count = candidate.get("refCount")
    if isinstance(ref_count, int) and ref_count > len(refs):
        ctx.note(
            "the refs the findings spell the asset with",
            f"{ref_count - len(refs)} of {ref_count} are not shown",
        )
    document: Dict[str, Any] = {
        "asset": {
            "handle": asset_handle(str(type_ or ""), identity),
            "identity": identity,
            "type": type_,
            "refs": refs,
        },
        "findings": {
            "byGrade": count_by(findings, grade_of),
            "list": top_findings(
                findings, ctx.limit, f"findings of the scan that name {type_} {identity}"
            ),
        },
    }
    if ctx.need_store("the evidence the findings cite"):
        rows = []
        for record_id in record_ids[: ctx.limit]:
            row = lookup.evidence_row(ctx.db(), record_id)
            if row is not None:
                rows.append(row)
        document["evidence"] = listing(
            _evidence_items(rows),
            len(record_ids),
            "evidence.db: the records the findings about this asset cite",
        )
    else:
        document["evidence"] = listing(
            [], len(record_ids), "the evidence store, which this scan does not carry"
        )
    return document


def why_component(ctx: Context, candidate: Dict[str, Any]) -> Dict[str, Any]:
    comparable = candidate["comparablePurl"]
    document: Dict[str, Any] = {
        "component": {
            "handle": candidate["handle"],
            "purl": candidate.get("purl"),
            "comparablePurl": comparable,
            "name": candidate.get("name"),
            "version": candidate.get("version"),
            "ecosystem": candidate.get("ecosystem"),
        }
    }
    if not ctx.need_store("why the component is in the scan"):
        document["declaredBy"] = listing(
            [], 0, "the evidence store, which this scan does not carry"
        )
        document["usedAt"] = listing([], 0, "the evidence store, which this scan does not carry")
    else:
        declared = lookup.declarations(ctx.db(), [comparable])[comparable]
        shown = [
            resolve_lib.declaration_facts(ctx.reports_dir, ctx.db(), row)
            for row in declared[: ctx.limit]
        ]
        document["declaredBy"] = listing(
            shown, len(declared), f"evidence.db: component rows of {comparable}"
        )
        for item in shown:
            if item.get("unknownReason"):
                ctx.note(f"how it is declared in {item['handle']}", item["unknownReason"])
        total, rows = lookup.component_records(
            ctx.db(),
            comparable,
            kinds=lookup.USAGE_SITE_KINDS,
            located=True,
            limit=ctx.limit,
        )
        document["usedAt"] = listing(
            _evidence_items(rows),
            total,
            f"evidence.db: located records of kind {', '.join(lookup.USAGE_SITE_KINDS)} about {comparable}",
        )
        if candidate.get("purl") is None:
            ctx.note(
                "why the component is in the scan and where it is used",
                "the evidence store knows a component by its package URL, and this one has none",
            )
        elif total == 0:
            _note_no_usage(ctx, shown)
    findings = [
        finding
        for finding, _where in ctx.placed_findings()
        if comparable
        in {handles_comparable(c) for c in finding.get("components") or [] if isinstance(c, str)}
    ]
    document["findings"] = {
        "byGrade": count_by(findings, grade_of),
        "list": top_findings(findings, ctx.limit, f"findings of the scan that name {comparable}"),
    }
    _note_database_coverage(ctx, comparable)
    return document


def _note_database_coverage(ctx: Context, comparable: str) -> None:
    """Say when the vulnerability database could not check the component,
    or checked it against a lagging shard, as the manifest's database
    coverage records it. Without this, a component of a type no data
    covers would read as one the database checked and found clean."""
    from analysis_lib.dbcoverage import missing_data_reason, stale_shard_reason

    coverage = ((ctx.result.manifest or {}).get("database") or {}).get("coverage") or {}
    for entry in coverage.get("uncoveredTypes") or []:
        if not isinstance(entry, dict):
            continue
        if comparable in {handles_comparable(str(c)) for c in entry.get("components") or []}:
            ctx.note(
                "whether the component has known vulnerabilities",
                f"{missing_data_reason(str(entry.get('type')))}, so the database did not check it",
            )
    _note_not_assessed_component(ctx, coverage, comparable)
    for entry in coverage.get("staleShards") or []:
        if not isinstance(entry, dict):
            continue
        if comparable in {handles_comparable(str(c)) for c in entry.get("components") or []}:
            ctx.note(
                "whether the vulnerability data for the component is current",
                f"{stale_shard_reason(str(entry.get('name')), entry.get('lagDays'))}; "
                "advisories newer than its build are not checked",
            )


def _note_not_assessed_component(ctx: Context, coverage: Dict[str, Any], comparable: str) -> None:
    """Say when a complete database answered, for this component alone,
    that it could not check it: no rows for the type, a recipe its C/C++
    identity mapping does not know, or a snapshot version it cannot
    compare. The manifest's ``notAssessedComponents`` entries carry the
    reason token; the words are the shared ones."""
    from analysis_lib.dbcoverage import (
        NO_VERSION,
        component_key_of,
        not_assessed_reason_text,
        replaced_modules,
        without_purl_entries,
    )

    for entry in coverage.get("notAssessedComponents") or []:
        if not isinstance(entry, dict):
            continue
        if comparable != handles_comparable(str(entry.get("purl"))):
            continue
        ctx.note(
            "whether the component has known vulnerabilities",
            f"the database could not check it ({not_assessed_reason_text(str(entry.get('reason')))}); "
            "it was not assessed",
        )
    for purl in coverage.get("versionlessComponents") or []:
        if comparable != handles_comparable(str(purl)):
            continue
        ctx.note(
            "whether the component has known vulnerabilities",
            f"the database could not check it ({not_assessed_reason_text(NO_VERSION)}); "
            "it was not assessed",
        )
    for entry in without_purl_entries(coverage):
        if comparable != component_key_of(entry):
            continue
        replaces = replaced_modules(entry)
        stands_for = f"; the build uses it in place of {', '.join(replaces)}" if replaces else ""
        ctx.note(
            "whether the component has known vulnerabilities",
            "the database could not check it "
            f"({not_assessed_reason_text(str(entry.get('reason')))}{stands_for}); "
            "it was not assessed",
        )


def _note_no_usage(ctx: Context, declarations: Sequence[Dict[str, Any]]) -> None:
    """Say what is and is not known when no record locates the component.

    A component with no usage record may be unused, or the scan may not have
    looked: the analyzers that read usage are named with their status, so
    the reader can tell which."""
    reasons = _analyzer_reasons(ctx, None)
    if reasons:
        ctx.note("where the component is used", f"no record locates it, and {reasons}")
    else:
        ctx.note(
            "where the component is used",
            "no record locates it; the analyzers that read usage completed, so it is declared "
            "and no usage was found",
        )


# --- the file view ----------------------------------------------------------------------


def why_file(ctx: Context, candidate: Dict[str, Any]) -> Dict[str, Any]:
    path = candidate["path"]
    document: Dict[str, Any] = {
        "file": {
            "handle": candidate["handle"],
            "path": path,
            "unit": candidate.get("unit"),
            "units": candidate.get("units") or [],
            "projects": (candidate.get("projects") or [])[: ctx.limit],
            "records": candidate.get("records", 0),
        }
    }
    packages: List[Dict[str, Any]] = []
    total = 0
    if ctx.need_store("the components a file uses"):
        total, rows = lookup.file_components(ctx.db(), path, ctx.limit)
        for row in rows:
            handle = handles.component_handle_of_comparable(row["comparable"])
            findings = [
                f
                for f, _w in ctx.placed_findings()
                if row["comparable"]
                in {handles_comparable(c) for c in f.get("components") or [] if isinstance(c, str)}
            ]
            packages.append(
                {
                    "handle": handle,
                    "purl": row["purl"],
                    "sites": [
                        {
                            "line": s["line"],
                            "evidence": s["id"],
                            "kind": s["kind"],
                            "producer": s["producer"],
                        }
                        for s in row["sites"]
                    ],
                    "siteCount": row["siteCount"],
                    "findings": top_findings(
                        findings, 3, f"findings that name {row['comparable']}"
                    ),
                }
            )
    document["components"] = listing(
        packages, total, f"evidence.db: records located at {path}, by the package they are about"
    )
    located = [
        f
        for f, _w in ctx.placed_findings()
        if any(
            isinstance(loc, dict) and loc.get("file") == path for loc in f.get("locations") or []
        )
    ]
    document["findingsLocatedHere"] = top_findings(
        located, ctx.limit, f"findings of the scan whose location is {path}"
    )
    if ctx.need_store("the memory-safety facts blint stated about this file"):
        memsafe = _file_memsafe_facts(ctx.db(), path)
        if memsafe is not None:
            document["memorySafety"] = memsafe
    if not packages and not located:
        ctx.note(
            "what the file uses",
            "no record is located at this file, and no finding names it as its location; it is "
            "known only because a witness path passes through it",
        )
    return document


def _file_memsafe_facts(conn: sqlite3.Connection, path: str) -> Optional[Dict[str, Any]]:
    """The memory-safety facts blint stated about one file, from its
    records in the store: the hardening verdicts, the coverage counts with
    the rules that did not run and the counts of findings dropped or
    suppressed. None when blint holds no record for the file, so the view
    states the gap instead of an empty block."""
    from depscan.lib import memory_safety_review

    records = lookup.blint_facts(conn, path)
    facts = records.get("facts")
    coverage_record = records.get("coverage")
    if facts is None and coverage_record is None:
        return None
    document: Dict[str, Any] = {}
    if facts is not None:
        attributes = facts["attributes"]
        record = types.SimpleNamespace(attributes=attributes)
        hardening = memory_safety_review._hardening_facts(record)
        document["hardening"] = memory_safety_review.hardening_text(hardening)
        document["properties"] = memory_safety_review.properties_text(hardening)
        symbols = attributes.get("symbols")
        if isinstance(symbols, dict) and symbols.get("names"):
            names = symbols["names"][:5]
            shown = ", ".join(str(name) for name in names)
            if len(symbols["names"]) > len(names):
                shown += f"; and {len(symbols['names']) - len(names)} more"
            document["symbols"] = shown
        document["factsRecord"] = facts["id"]
    if coverage_record is not None:
        attributes = coverage_record["attributes"]
        entries = [entry for entry in attributes.get("coverage") or [] if isinstance(entry, dict)]
        rules_not_run = _rules_not_run(attributes, entries)
        for position, entry in enumerate(entries):
            row: Dict[str, Any] = {
                "architecture": entry.get("architecture"),
                "rulesRun": entry.get("rulesRun") or [],
                "functionsKnown": entry.get("functionsKnown"),
                "functionsAnalysed": entry.get("functionsAnalysed"),
                "complete": entry.get("complete") is True and bool(entry.get("rulesRun")),
                "mitigationCoverage": entry.get("mitigationCoverage"),
                "rulesNotRunHere": [
                    item for item in entry.get("rulesNotRunHere") or [] if isinstance(item, dict)
                ],
            }
            if position == 0:
                below = attributes.get("findingsBelowMinConfidence")
                row["findingsBelowMinConfidence"] = (
                    below if isinstance(below, int) and not isinstance(below, bool) else None
                )
                suppressed = attributes.get("suppressedCount")
                row["suppressedCount"] = (
                    suppressed
                    if isinstance(suppressed, int) and not isinstance(suppressed, bool)
                    else None
                )
                row["suppressed"] = [
                    item for item in attributes.get("suppressed") or [] if isinstance(item, dict)
                ]
                row["minConfidence"] = attributes.get("minConfidence")
                row["rulesNotRun"] = rules_not_run
            document.setdefault("coverage", []).append(row)
        document["coverageRecord"] = coverage_record["id"]
    else:
        document["coverageNotAssessed"] = (
            "blint holds no memory-safety coverage record for this file, so which rules ran "
            "over it is not assessed"
        )
    return document


def _rules_not_run(
    attributes: Dict[str, Any], entries: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """The rules that did not run over the first slice, each with the
    precision note blint gives it: the registry's rules (the source the
    posture's rules table reads, so the off-by-default rules a default run
    leaves out are named), the rules the document's rules block names, and
    the rules the coverage record states did not run over this binary. None
    of the three is the document alone, which names only the rules that
    ran. The rules the record states did not run here come first, then those with a
    precision note (the off-by-default ones). An empty list when no rule ran at all, as the posture states."""
    from depscan.lib import memory_safety_review

    first = entries[0] if entries else {}
    rules_run = first.get("rulesRun") or []
    if not rules_run:
        return []
    known: Dict[str, str] = dict(memory_safety_review._registered_rules() or {})
    here = {
        str(item["ruleId"])
        for item in first.get("rulesNotRunHere") or []
        if isinstance(item, dict) and item.get("ruleId")
    }
    for rule in attributes.get("documentRules") or []:
        if isinstance(rule, dict) and rule.get("id"):
            known[str(rule["id"])] = str(rule.get("precisionNote") or "")
    for item in first.get("rulesNotRunHere") or []:
        if isinstance(item, dict) and item.get("ruleId"):
            known.setdefault(str(item["ruleId"]), "")
    return [
        {"id": rule_id, "precisionNote": known[rule_id] or None}
        for rule_id in sorted(
            known, key=lambda rule_id: (rule_id not in here, not known[rule_id], rule_id)
        )
        if rule_id not in rules_run
    ]


# --- the evidence record view -----------------------------------------------------------


def why_evidence(ctx: Context, candidate: Dict[str, Any]) -> Dict[str, Any]:
    record_id = candidate["id"]
    document: Dict[str, Any] = {
        "record": {
            "handle": record_id,
            "producer": candidate.get("producer"),
            "evidenceKind": candidate.get("evidenceKind"),
            "polarity": candidate.get("polarity"),
            "unit": candidate.get("unit"),
            "projectType": candidate.get("projectType"),
            "token": candidate.get("token"),
            "source": candidate.get("source"),
        }
    }
    if not ctx.need_store("the evidence record"):
        return document
    conn = ctx.db()
    attributes = lookup.record_attributes(conn, record_id)
    document["record"].update(
        {
            "producerVersion": attributes.get("producerVersion"),
            "confidence": attributes.get("confidence"),
            "caveats": [
                {"kind": c.get("kind"), "detail": clip(c.get("detail"), 240)}
                for c in (attributes.get("caveats") or [])[:5]
                if isinstance(c, dict)
            ],
            "attributes": _small(attributes.get("attributes")),
        }
    )
    document["locations"] = lookup.locations_of(conn, record_id)[: ctx.limit]
    total, frames = lookup.frames_of(conn, record_id, ctx.limit)
    document["frames"] = listing(
        [{"file": f["file"] or None, "line": f["line"], "symbol": f["symbol"]} for f in frames],
        total,
        f"evidence.db: callstack_frame of {record_id}",
    )
    subjects = lookup.subjects_of(conn, record_id)
    document["subjects"] = listing(
        [
            {
                "handle": handles.component_handle_of_comparable(s["comparable"]),
                "purl": s["purl"],
            }
            for s in subjects[: ctx.limit]
        ],
        len(subjects),
        f"evidence.db: evidence_subject of {record_id}",
    )
    count, keys = lookup.findings_of_record(conn, record_id, ctx.limit)
    by_key = {_finding_key(f): f for f in ctx.result.findings if isinstance(f, dict)}
    document["backs"] = listing(
        [finding_entry(by_key[key]) for key in keys if key in by_key],
        count,
        f"evidence.db: finding_evidence of {record_id}",
    )
    return document


def _finding_key(finding: Dict[str, Any]) -> str:
    purls = [str(p) for p in finding.get("components") or [] if str(p).strip()]
    finding_id = str(finding.get("id") or "")
    return f"{finding_id} {purls[0]}" if purls else finding_id


def _small(attributes: Any) -> Optional[Dict[str, Any]]:
    """A record's attributes cut to a few short values: the document names
    what a producer attached, and the record in the store holds the rest."""
    if not isinstance(attributes, dict):
        return None
    out: Dict[str, Any] = {}
    for key in sorted(attributes)[:8]:
        value = attributes[key]
        out[key] = (
            value
            if isinstance(value, (int, float, bool)) or value is None
            else clip(value if isinstance(value, str) else json.dumps(value, sort_keys=True), 160)
        )
    return out


# --- the entry point --------------------------------------------------------------------


def _concerns(candidate: Dict[str, Any], component: str) -> bool:
    """Whether a candidate is the component a handle names or a finding on it."""
    if candidate.get("kind") == "component":
        return handles.names_component(component, str(candidate.get("purl") or ""))
    if candidate.get("kind") == "finding":
        return any(handles.names_component(component, purl) for purl in candidate["components"])
    return False


def why(
    result: Any,
    subject: str,
    *,
    limit: Optional[int] = None,
    component: Optional[str] = None,
    confine: Optional[Callable[[str], Any]] = None,
) -> Dict[str, Any]:
    """Explain ``subject``, a handle or text :func:`depscan.api.resolve`
    accepts, in a saved scan.

    ``confine``, when given, is called with every path outside the scan
    directory the answer would read (the decisions file, a custom rule
    table, the source tree) and raises :class:`ValueError` for one that may
    not be read; such a fact is then noted as not assessed.

    When the text names exactly one thing, the document explains it. When it
    names several, the document is the list of candidates (``kind`` is
    ``candidates``) and explains none, so a caller never acts on a guess;
    when it names nothing it is a ``no-match`` document carrying the reason.

    One advisory on two versions of a package is two findings with one id,
    because a fingerprint leaves the version out. Such an id names several
    things, and ``component``, the handle of one of the components, chooses
    among them: only the candidates that are that component, or a finding on
    it, are kept. A handle that is not a component handle raises
    :class:`ValueError`.
    """
    if component is not None and handles.handle_kind(component) != "component":
        raise ValueError(
            f"component must be a cmp- handle with at least {handles.HANDLE_DIGEST_LENGTH} hex "
            f"digits, not {component!r}"
        )
    resolved: Dict[str, Any] = resolve_lib.resolve(
        result,
        subject,
        limit=resolve_lib.MAX_LIMIT,
        keep=None if component is None else (lambda c: _concerns(c, component)),
    )
    if component is not None and resolved["total"] == 0:
        # Every candidate is kept or left out before the list is cut, so
        # the count of what the text fits is asked for on its own.
        fits = resolve_lib.resolve(result, subject, limit=1)["total"]
        if fits:
            resolved = {
                **resolved,
                "reason": (
                    f"{subject!r} fits {fits} {'thing' if fits == 1 else 'things'} in this "
                    f"scan, and none of them is the component {component} or a finding on it"
                ),
            }
    base: Dict[str, Any] = {
        "schemaVersion": SCHEMA_VERSION,
        "scan": result.handle,
        "scanDir": str(result.reports_dir).replace(os.sep, "/"),
        "query": subject,
    }
    if resolved["total"] == 0:
        return {
            **base,
            "kind": "no-match",
            "reason": resolved.get("reason") or f"nothing in the scan matches {subject!r}",
            "notSearched": resolved["notSearched"],
        }
    if resolved["total"] > 1:
        return {
            **base,
            "kind": "candidates",
            "reason": (
                f"{subject!r} fits {resolved['total']} things in this scan; pass one of the "
                "handles below, so no answer rests on a guess"
                + (
                    ". Findings that share one id (one advisory on two versions of a package) "
                    "have the same handle, so choose with the component handle of the one you "
                    "mean: the --component option, or the component argument"
                    if any(c.get("narrowedBy") for c in resolved["candidates"])
                    else ""
                )
            ),
            "total": resolved["total"],
            "returned": resolved["returned"],
            "candidates": resolved["candidates"],
            "order": resolved["order"],
            "notSearched": resolved["notSearched"],
        }
    candidate = resolved["candidates"][0]
    from depscan.lib import why_scope

    builders = {
        "finding": why_finding,
        "component": why_component,
        "asset": why_asset,
        "file": why_file,
        "evidence": why_evidence,
        "project": why_scope.why_project,
        "unit": why_scope.why_unit,
        "scan": why_scope.why_scan,
    }

    def build(cap: Optional[int]) -> Dict[str, Any]:
        ctx = Context(result, cap, confine)
        try:
            body = builders[candidate["kind"]](ctx, candidate)
            return {
                **base,
                "kind": candidate["kind"],
                "subject": {
                    "handle": candidate["handle"],
                    "label": clip(candidate.get("label"), 200),
                    "matched": candidate.get("matched"),
                },
                **body,
                "sourceTree": ctx.source_tree(),
                "notAssessed": ctx.not_assessed,
            }
        finally:
            ctx.close()

    document = build(limit)
    # Every list is capped before it is built; a document whose lists are
    # long and wide together can still pass the size an agent reads in one
    # piece, so it is built again with half the cap until it fits, and says
    # so.
    asked = Context.clamp(limit)
    cap = asked
    # Room is left for the note that says the lists were cut.
    while _size(document) > MAX_DOCUMENT_BYTES - 512 and cap > 1:
        cap = max(1, cap // 2)
        document = build(cap)
    if cap < asked:
        document["notAssessed"].append(
            {
                "fact": f"the items past the first {cap} of each list",
                "reason": (
                    f"the lists were cut to {cap} items each, not the {asked} asked for, to keep "
                    f"the answer under {MAX_DOCUMENT_BYTES // 1024} KB; each list's total counts "
                    "all of them"
                ),
            }
        )
    return document


#: The most JSON one ``why`` document carries, compact: what an agent reads
#: in one piece.
MAX_DOCUMENT_BYTES = 32 * 1024


def _size(document: Dict[str, Any]) -> int:
    return len(json.dumps(document, separators=(",", ":")).encode("utf-8"))
