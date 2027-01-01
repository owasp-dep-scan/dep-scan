"""Turn text into handles: ``api.resolve``.

An agent or a person holds free text: a package name, an advisory id, a purl
typed from memory, a path. :func:`resolve` finds what in a scan that text can
mean and returns every candidate with the facts that tell them apart. It
never picks one: a name that fits two packages returns two candidates, and the
caller chooses by handle.

Where the answer comes from. Components, units, projects, files and evidence
records are looked up in the evidence store with SQL
(:mod:`analysis_lib.evidence.lookup`); nothing walks the evidence records. A
finding is found in the findings document, which a loaded scan already holds,
and its advisory aliases come from the VDR entries beside it. What a search
could not read, because the scan carries no store or an older one, is named in
``notSearched`` with the reason, never answered as an empty result.

The order of the candidates is fixed and documented in :data:`ORDER`.
"""

import os
import sqlite3
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qsl

from analysis_lib.evidence import lookup
from analysis_lib.evidence.query import NewerStoreError, OutdatedStoreError, open_current
from analysis_lib.evidence.store import comparable_of
from analysis_lib.findings import handles
from analysis_lib.findings.assets import asset_handle, asset_key, asset_matches
from analysis_lib.findings.decisions import alias_map_from_vulns, alias_map_key
from analysis_lib.findings.exploitability import GRADES

from depscan.lib import scan_directory, scan_facts

#: The most candidates one answer returns, and the default.
MAX_LIMIT = 100
DEFAULT_LIMIT = 25

#: How many declaring projects one component candidate details.
MAX_PROJECTS_PER_CANDIDATE = 8

#: How many producer refs and finding ids one asset candidate lists; the
#: candidate counts the rest in ``refCount`` and ``findingCount``.
MAX_ASSET_REFS = 8
MAX_ASSET_FINDING_IDS = 20

#: The kinds a candidate can be, in the order ties between kinds are broken.
KINDS = ("component", "finding", "asset", "unit", "project", "file", "evidence", "scan")

#: The rule the candidates are ordered by, as the document states it.
ORDER = (
    "by how the text matched (a handle or id, then an exact purl with a version, then an "
    "advisory id or alias, an asset handle, ref or identity, a purl without a version, a unit or "
    "project name or an exact path, then a bare package name or a path relative to a "
    "unit), then by kind "
    "(component, finding, asset, unit, project, file, evidence, scan), then components by "
    "finding "
    "count descending and findings by grade and severity, then by handle"
)

_MATCH_RANK = {
    "handle": 0,
    "id": 0,
    "purl": 1,
    "advisory": 2,
    "alias": 2,
    "asset": 2,
    "purl-without-version": 2,
    "unit-name": 2,
    "project-name": 2,
    "path": 2,
    "name": 3,
    "path-in-unit": 3,
}

_SEVERITY = ("critical", "high", "medium", "low", "info", "unknown")


class StoreUnavailable(Exception):
    """The scan has no store this version can read; ``reason`` says why."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def open_store(reports_dir: str) -> sqlite3.Connection:
    """A read-only connection to the scan's store, or :class:`StoreUnavailable`
    with the reason and the command that fixes it."""
    rebuild = f"depscan store rebuild {reports_dir}"
    path = os.path.join(str(reports_dir), scan_directory.EVIDENCE_DB_FILE)
    if not os.path.isfile(path):
        raise StoreUnavailable(
            f"the scan carries no evidence store ({scan_directory.EVIDENCE_DB_FILE}); "
            f"`{rebuild}` builds one from the raw reports the directory holds"
        )
    try:
        return open_current(path)
    except NewerStoreError as exc:
        raise StoreUnavailable(
            f"the evidence store has layout version {exc.version}, written by a later dep-scan"
        ) from exc
    except OutdatedStoreError as exc:
        raise StoreUnavailable(
            f"the evidence store was written by an earlier dep-scan and lacks "
            f"{', '.join(exc.missing)}; `{rebuild}` builds it again"
        ) from exc
    except sqlite3.DatabaseError as exc:
        raise StoreUnavailable(f"the evidence store cannot be read ({exc}); `{rebuild}`") from exc


def _grade_of(finding: Dict[str, Any]) -> Optional[str]:
    exploitability = finding.get("exploitability")
    return exploitability.get("grade") if isinstance(exploitability, dict) else None


def _reach_of(finding: Dict[str, Any]) -> Optional[str]:
    exploitability = finding.get("exploitability")
    axes = exploitability.get("axes") if isinstance(exploitability, dict) else None
    return axes.get("reach") if isinstance(axes, dict) else None


def _grade_rank(grade: Optional[str]) -> int:
    return GRADES.index(grade) if grade in GRADES else len(GRADES)


def _severity_rank(severity: Optional[str]) -> int:
    return _SEVERITY.index(severity) if severity in _SEVERITY else len(_SEVERITY)


def project_document(row: Dict[str, Any]) -> Dict[str, Any]:
    """One project as a document names it."""
    unit = row.get("repository") or row.get("unit") or None
    project_type = row.get("project_type")
    token = row.get("token")
    return {
        "handle": handles.project_handle(unit, str(project_type), str(token)),
        "unit": unit,
        "projectType": project_type,
        "token": token,
    }


def bom_path_of(
    conn: sqlite3.Connection, unit: Optional[str], project_type: str, token: str
) -> Tuple[Optional[str], Optional[str]]:
    """The BOM of one project and the project's directory, as the store
    records them: the project row's BOM, else the BOM artifact the layout
    names for the project."""
    rows = lookup.project_rows(conn, unit, project_type, token)
    root = rows[0].get("root") if rows else None
    bom = rows[0].get("bom") if rows else None
    if not bom:
        row = conn.execute(
            "SELECT path FROM artifact WHERE kind = 'bom' AND repository = ? "
            "AND project_type = ? AND token = ? ORDER BY path LIMIT 1",
            (unit or "", project_type, token),
        ).fetchone()
        bom = row["path"] if row else None
    return bom, root


def declaration_facts(
    reports_dir: str,
    conn: sqlite3.Connection,
    row: Dict[str, Any],
) -> Dict[str, Any]:
    """What one project's BOM states about the component of one
    ``component`` row, as a document: the project, the declaring manifest,
    whether the dependency is direct and the phase."""
    unit = row.get("repository") or None
    project_type = str(row.get("project_type") or "")
    token = str(row.get("token") or "root")
    bom, root = bom_path_of(conn, unit, project_type, token)
    index = None
    bom_file = None
    if bom:
        try:
            bom_file = scan_directory.output_path(reports_dir, bom)
        except ValueError:
            bom_file = None
        index = scan_facts.bom_index(bom_file) if bom_file else None
    declaration = scan_facts.declaration_of(
        index,
        bom=bom or "",
        project_root=root,
        bom_ref=row.get("bom_ref"),
        purl=str(row.get("purl") or ""),
    )
    if not bom:
        declaration.unknown_reason = "the scan records no BOM for this project"
    document = project_document(row)
    document.update(
        {
            "purl": row.get("purl"),
            "scope": declaration.scope or row.get("scope"),
            "declaredIn": declaration.manifests,
            "declaredInBasis": declaration.manifest_basis,
            "foundIn": declaration.found_in,
            "direct": declaration.direct,
            "dependencyPath": declaration.path,
            "dependencyPathTruncated": declaration.path_truncated,
            "phases": declaration.phases,
            "bom": bom,
            "unknownReason": declaration.unknown_reason,
        }
    )
    if declaration.replaces:
        document["replaces"] = declaration.replaces
    return document


def component_candidate(
    reports_dir: str,
    conn: Optional[sqlite3.Connection],
    comparable: str,
    declared: List[Dict[str, Any]],
    findings_count: int,
    scan: Optional[str],
    matched: str,
) -> Dict[str, Any]:
    """One component candidate: the package at a version, with the projects
    that declare it (capped, with the full count)."""
    head, version = lookup.split_purl_version(comparable)
    # A declaration is a row of the store, so there is none without it.
    projects = (
        []
        if conn is None
        else [
            declaration_facts(reports_dir, conn, row)
            for row in declared[:MAX_PROJECTS_PER_CANDIDATE]
        ]
    )
    units = sorted({row["repository"] for row in declared if row["repository"]})
    manifests = sorted({manifest for project in projects for manifest in project["declaredIn"]})
    purl = declared[0]["purl"] if declared else comparable
    return {
        "kind": "component",
        "handle": handles.component_handle_of_comparable(comparable),
        "label": comparable,
        "matched": matched,
        "purl": purl,
        "comparablePurl": comparable,
        "name": declared[0]["name"]
        if declared and declared[0].get("name")
        else head.rsplit("/", 1)[-1],
        "version": version,
        "ecosystem": lookup.purl_type(comparable),
        "units": units,
        "unit": units[0] if len(units) == 1 else None,
        "projectCount": len(declared),
        "projects": projects,
        "declaringManifest": manifests[0] if len(manifests) == 1 else None,
        "declaringManifests": manifests,
        "findingCount": findings_count,
        "scan": scan,
    }


def _alias_index(result: Any) -> Dict[str, Set[str]]:
    return alias_map_from_vulns(vuln for tscan in result.types for vuln in tscan.vulnerabilities)


def _finding_candidates(
    result: Any, wanted: Sequence[Dict[str, Any]], matched: str, scan: Optional[str]
) -> List[Dict[str, Any]]:
    """Candidates for findings; two findings that share one id (one advisory
    on two versions of a package) each carry the component handle that
    narrows the id to them."""
    id_counts: Dict[str, int] = {}
    for finding in result.findings:
        if isinstance(finding, dict):
            id_counts[str(finding.get("id"))] = id_counts.get(str(finding.get("id")), 0) + 1
    out = []
    for finding in wanted:
        components = [c for c in finding.get("components") or [] if isinstance(c, str)]
        component_handles = handles.finding_component_handles(finding)
        shared = id_counts.get(str(finding.get("id")), 0) > 1
        triage = finding.get("triage") if isinstance(finding.get("triage"), dict) else {}
        candidate: Dict[str, Any] = {
            "kind": "finding",
            "handle": finding.get("id"),
            "label": finding.get("title"),
            "matched": matched,
            "id": finding.get("id"),
            "rule": finding.get("rule"),
            "category": finding.get("category"),
            "severity": finding.get("severity"),
            "grade": _grade_of(finding),
            "reach": _reach_of(finding),
            "triage": triage.get("state"),
            "purl": components[0] if components else None,
            "components": components,
            "componentHandles": component_handles,
            "scan": scan,
        }
        if shared and component_handles:
            candidate["narrowedBy"] = {"component": component_handles[0]}
        out.append(candidate)
    return out


def _asset_candidates(result: Any, text: str, scan: Optional[str]) -> List[Dict[str, Any]]:
    """Candidates for the assets a finding names: one per type and identity,
    matched by the asset's handle (``<type>/<identity>``), its ref or its
    bare identity, exactly as a finding or a ``depscan why`` answer spells
    it. A bare identity that two types spell (a workload and a service of
    one name) resolves to one candidate per type, and the handle tells them
    apart. A finding about packages only names no asset, so a scan without
    assets resolves no asset candidate. Each candidate lists at most
    :data:`MAX_ASSET_REFS` refs and :data:`MAX_ASSET_FINDING_IDS` finding
    ids, and counts them all."""
    out: Dict[tuple, Dict[str, Any]] = {}
    for finding in result.findings:
        if not isinstance(finding, dict):
            continue
        assets = finding.get("assets")
        if not isinstance(assets, list):
            continue
        for asset in assets:
            if not isinstance(asset, dict) or not asset_matches(asset, text):
                continue
            key = asset_key(asset)
            type_, identity = key
            entry = out.setdefault(
                key,
                {
                    "kind": "asset",
                    "handle": asset_handle(type_, identity),
                    "label": f"{type_} {identity}",
                    "matched": "asset",
                    "assetType": type_,
                    "identity": identity,
                    "refs": [],
                    "refCount": 0,
                    "findingIds": [],
                    "findingCount": 0,
                    "scan": scan,
                    "_seenRefs": set(),
                    "_seenFindings": set(),
                },
            )
            ref = asset.get("ref")
            if isinstance(ref, str) and ref and ref not in entry["_seenRefs"]:
                entry["_seenRefs"].add(ref)
                entry["refCount"] += 1
                if len(entry["refs"]) < MAX_ASSET_REFS:
                    entry["refs"].append(ref)
            finding_id = str(finding.get("id") or "")
            if finding_id and finding_id not in entry["_seenFindings"]:
                entry["_seenFindings"].add(finding_id)
                entry["findingCount"] += 1
                if len(entry["findingIds"]) < MAX_ASSET_FINDING_IDS:
                    entry["findingIds"].append(finding_id)
    candidates = []
    for entry in out.values():
        entry.pop("_seenRefs")
        entry.pop("_seenFindings")
        candidates.append(entry)
    return candidates


def _findings_by_text(result: Any, text: str) -> Tuple[List[Dict[str, Any]], str]:
    """The findings whose rule is the advisory id or an alias of it, and
    whether the text matched the id itself or an alias."""
    wanted = alias_map_key(text)
    aliases = _alias_index(result)
    exact, via_alias = [], []
    for finding in result.findings:
        if not isinstance(finding, dict):
            continue
        rule = alias_map_key(str(finding.get("rule") or ""))
        if rule == wanted:
            exact.append(finding)
        elif wanted in aliases.get(rule, set()):
            via_alias.append(finding)
    if exact:
        return exact + via_alias, "advisory"
    return via_alias, "alias"


def _unit_candidates(
    conn, name: str, scan: Optional[str], by_handle: bool
) -> List[Dict[str, Any]]:
    out = []
    rows = lookup.repositories_named(conn, name)
    if not rows and name in _unit_names(conn):
        rows = [{"name": name, "path": None, "remote": None, "commit": None, "dirty": None}]
    for row in rows:
        unit = str(row["name"])
        projects = conn.execute(
            "SELECT COUNT(*) FROM project WHERE repository = ?", (unit,)
        ).fetchone()[0]
        out.append(
            {
                "kind": "unit",
                "handle": handles.unit_handle(unit),
                "label": unit,
                "matched": "handle" if by_handle else "unit-name",
                "unit": unit,
                "path": row.get("path"),
                "remote": row.get("remote") or None,
                "commit": row.get("commit") or None,
                "dirty": bool(row["dirty"]) if row.get("dirty") is not None else None,
                "projectCount": projects,
                "scan": scan,
            }
        )
    return out


def _unit_names(conn) -> Set[str]:
    names = {row[0] for row in conn.execute("SELECT name FROM repository")}
    names |= {
        row[0]
        for row in conn.execute("SELECT DISTINCT repository FROM project WHERE repository != ''")
    }
    return names


def _project_candidates(
    conn, rows: List[Dict[str, Any]], scan: Optional[str], by_handle: bool
) -> List[Dict[str, Any]]:
    out = []
    for row in rows:
        unit = row.get("repository") or None
        document = project_document(row)
        out.append(
            {
                **document,
                "kind": "project",
                "label": f"{row.get('project_type')} project {row.get('token')}"
                + (f" of {unit}" if unit else ""),
                "matched": "handle" if by_handle else "project-name",
                "name": row.get("name"),
                "root": row.get("root"),
                "bom": row.get("bom"),
                "assessed": bool(row.get("success")),
                "reason": row.get("reason"),
                "scan": scan,
            }
        )
    return out


def _path_forms(conn, text: str) -> List[Tuple[str, str]]:
    """The spellings a file path can have in the scan: as given, relative to
    the scanned tree, and joined to each unit's directory, relative to the
    unit. Each is ``(path, how it matched)``."""
    cleaned = text.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    forms = [(cleaned, "path")]
    for row in conn.execute("SELECT path FROM repository WHERE path IS NOT NULL AND path != ''"):
        prefix = row["path"].strip("/")
        if prefix and not cleaned.startswith(prefix + "/"):
            forms.append((f"{prefix}/{cleaned}", "path-in-unit"))
    return forms


def _file_candidates(
    result: Any,
    conn: Optional[sqlite3.Connection],
    text: str,
    scan: Optional[str],
    by_handle: bool,
) -> List[Dict[str, Any]]:
    cleaned = text[len(handles.FILE_PREFIX) :] if by_handle else text
    out: Dict[str, Dict[str, Any]] = {}
    forms = (
        _path_forms(conn, cleaned) if conn is not None else [(cleaned.replace("\\", "/"), "path")]
    )
    for path, how in forms:
        # A finding's own location (a manifest or lockfile a supply-chain
        # finding names) is a file the scan knows even when no record is
        # located there.
        located_by_findings = sum(
            1
            for finding in result.findings
            if isinstance(finding, dict)
            and any(
                isinstance(loc, dict) and loc.get("file") == path
                for loc in finding.get("locations") or []
            )
        )
        stored = lookup.files_matching(conn, [path]) if conn is not None else []
        frames = lookup.frames_matching(conn, [path]) if conn is not None else []
        if not (stored or located_by_findings or frames):
            continue
        entry = out.setdefault(
            path,
            {
                "kind": "file",
                "handle": handles.file_handle(path),
                "label": path,
                "matched": "handle" if by_handle and how == "path" else how,
                "path": path,
                "records": 0,
                "units": [],
                "projects": [],
                "findingCount": located_by_findings,
                "scan": scan,
            },
        )
        for item in stored:
            entry["records"] += item["records"]
            for project in item["projects"]:
                if project["unit"] and project["unit"] not in entry["units"]:
                    entry["units"].append(project["unit"])
                entry["projects"].append(
                    handles.project_handle(
                        project["unit"], str(project["projectType"]), str(project["token"])
                    )
                    if project["projectType"]
                    else None
                )
        entry["projects"] = sorted({p for p in entry["projects"] if p})
        entry["unit"] = entry["units"][0] if len(entry["units"]) == 1 else None
    return list(out.values())


def _evidence_candidates(
    conn: sqlite3.Connection, record_id: str, scan: Optional[str]
) -> List[Dict[str, Any]]:
    row = lookup.evidence_row(conn, record_id)
    if row is None:
        return []
    purls = [
        r[0]
        for r in conn.execute(
            "SELECT purl FROM evidence_subject WHERE evidence_id = ? ORDER BY purl", (record_id,)
        )
    ]
    return [
        {
            "kind": "evidence",
            "handle": row["id"],
            "label": f"{row['producer']} {row['kind']} record",
            "matched": "id",
            "id": row["id"],
            "producer": row["producer"],
            "evidenceKind": row["kind"],
            "polarity": row["polarity"],
            "unit": row["unit"] or None,
            "projectType": row["project_type"],
            "token": row["token"],
            "source": row["source"],
            "purls": purls[:5],
            "componentHandles": [handles.component_handle(p) for p in purls[:5]],
            "scan": scan,
        }
    ]


def _sort_key(candidate: Dict[str, Any]) -> Tuple[Any, ...]:
    kind = candidate["kind"]
    rank = _MATCH_RANK.get(candidate.get("matched", ""), 9)
    kind_rank = KINDS.index(kind) if kind in KINDS else len(KINDS)
    if kind == "component":
        inner: Tuple[Any, ...] = (-int(candidate.get("findingCount") or 0),)
    elif kind == "finding":
        inner = (
            _grade_rank(candidate.get("grade")),
            _severity_rank(candidate.get("severity")),
        )
    else:
        inner = ()
    return (
        rank,
        kind_rank,
        *inner,
        str(candidate.get("handle") or ""),
        str(candidate.get("purl") or ""),
    )


def resolve(
    result: Any,
    text: str,
    *,
    limit: Optional[int] = None,
    kinds: Optional[Sequence[str]] = None,
    keep: Optional[Callable[[Dict[str, Any]], bool]] = None,
) -> Dict[str, Any]:
    """Resolve ``text`` to candidates in a scan; see the module docstring.

    :param result: A scan from :func:`depscan.api.load_scan`.
    :param text: A handle of any kind, a ``dsf1:`` or ``ev-`` id, an advisory
        id or alias, a purl with or without version or qualifiers, a bare
        package name (``lodash``, ``@babel/core``, ``%40babel/core``,
        ``group:artifact``), a unit or project name, or a file path relative
        to the scanned tree or to a unit.
    :param limit: At most this many candidates are returned (default
        :data:`DEFAULT_LIMIT`, at most :data:`MAX_LIMIT`); ``total`` counts
        all of them.
    :param kinds: Only candidates of these kinds are returned.
    :param keep: Only candidates this returns true for are returned and
        counted, applied to every candidate before the limit cuts the list.
    :returns: The document: the candidates in the documented order, the
        count, what could not be searched, and, when there is no candidate,
        the reason.
    """
    needle = (text or "").strip()
    scan = result.handle
    reports_dir = str(result.reports_dir)
    not_searched: List[Dict[str, str]] = []
    candidates: List[Dict[str, Any]] = []
    if not needle:
        return _document(needle, scan, [], 0, not_searched, "the text to resolve is empty", limit)

    conn: Optional[sqlite3.Connection] = None
    try:
        conn = open_store(reports_dir)
    except StoreUnavailable as exc:
        for kind in ("component", "unit", "project", "file", "evidence"):
            not_searched.append({"kind": kind, "reason": exc.reason})
    try:
        kind_of_handle = handles.handle_kind(needle)
        searched_free_text = kind_of_handle is None
        if kind_of_handle == "scan":
            if handles.names_scan(needle, result.manifest):
                candidates.append(
                    {
                        "kind": "scan",
                        "handle": scan,
                        "label": f"dep-scan {(result.manifest or {}).get('depscanVersion', '')} scan",
                        "matched": "handle",
                        "scan": scan,
                        "scanDir": str(result.reports_dir).replace(os.sep, "/"),
                        "startUtc": (result.manifest or {}).get("startUtc"),
                    }
                )
        elif kind_of_handle == "component":
            digest = needle.lower()[len(handles.COMPONENT_PREFIX) :]
            if conn is not None:
                candidates += _components(
                    reports_dir, conn, lookup.comparables_for_handle(conn, digest), scan, "handle"
                )
            known = {str(c.get("comparablePurl")) for c in candidates}
            candidates += _unchecked_components(
                result,
                reports_dir,
                conn,
                scan,
                lambda purl: handles.names_component(needle, purl),
                "handle",
                known,
            )
        elif kind_of_handle == "finding":
            wanted = [
                f for f in result.findings if isinstance(f, dict) and f.get("id") == needle.lower()
            ]
            candidates += _finding_candidates(result, wanted, "id", scan)
        elif kind_of_handle == "evidence" and conn is not None:
            candidates += _evidence_candidates(conn, needle, scan)
        elif kind_of_handle == "unit" and conn is not None:
            candidates += _unit_candidates(conn, needle[len(handles.UNIT_PREFIX) :], scan, True)
        elif kind_of_handle == "project" and conn is not None:
            unit, project_type, token = handles.parse_project_handle(needle) or ("", "", "")
            candidates += _project_candidates(
                conn, lookup.project_rows(conn, unit or None, project_type, token), scan, True
            )
        elif kind_of_handle == "file":
            candidates += _file_candidates(result, conn, needle, scan, True)

        if searched_free_text:
            candidates += _free_text(result, conn, needle, scan, reports_dir)
        if kinds:
            wanted_kinds = set(kinds)
            candidates = [c for c in candidates if c["kind"] in wanted_kinds]
    finally:
        if conn is not None:
            conn.close()

    _enrich(result, reports_dir, candidates)
    # One candidate per handle and kind and narrowing: duplicates from two
    # routes to the same thing (a purl is also a name) collapse onto the
    # strongest match.
    unique: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for candidate in sorted(candidates, key=_sort_key):
        key = (
            candidate["kind"],
            str(candidate.get("handle")),
            str((candidate.get("narrowedBy") or {}).get("component", ""))
            + str(candidate.get("purl") or "")
            if candidate["kind"] == "finding"
            else "",
        )
        unique.setdefault(key, candidate)
    ordered = sorted(unique.values(), key=_sort_key)
    if keep is not None:
        ordered = [candidate for candidate in ordered if keep(candidate)]
    reason = None
    if not ordered:
        reason = _no_match_reason(needle, kind_of_handle, not_searched)
    return _document(needle, scan, ordered, len(ordered), not_searched, reason, limit)


def _enrich(result: Any, reports_dir: str, candidates: List[Dict[str, Any]]) -> None:
    """Give the unit, project and file candidates the counts that tell them
    apart: how many components their BOMs declare and how many findings live
    in them, from the scan's placement. A scan without a placement leaves
    the counts out, never at zero."""
    needing = [c for c in candidates if c["kind"] in ("unit", "project", "file")]
    if not needing:
        return
    from depscan.lib import placement as placement_lib

    placement = placement_lib.from_store(reports_dir)
    if placement is None:
        return
    placed = [
        (finding, placement.of(finding))
        for finding in result.findings
        if isinstance(finding, dict)
    ]
    for candidate in needing:
        if candidate["kind"] == "unit":
            name = candidate["unit"]
            candidate["findingCount"] = sum(1 for _f, where in placed if name in where.units)
            candidate["componentCount"] = len(
                {d.comparable for d in placement.all_declarations() if d.unit == name}
            )
        elif candidate["kind"] == "project":
            key = (
                candidate.get("unit") or "",
                str(candidate.get("projectType")),
                str(candidate.get("token")),
            )
            candidate["findingCount"] = sum(1 for _f, where in placed if key in where.projects)
            candidate["componentCount"] = len(
                {d.comparable for d in placement.all_declarations() if d.project == key}
            )
        elif not candidate.get("units"):
            unit = placement.unit_of_path(candidate["path"])
            if unit:
                candidate["units"] = [unit]
                candidate["unit"] = unit


def _components(
    reports_dir: str,
    conn: sqlite3.Connection,
    comparables: List[str],
    scan: Optional[str],
    matched: str,
) -> List[Dict[str, Any]]:
    if not comparables:
        return []
    declared = lookup.declarations(conn, comparables)
    counts = lookup.finding_counts(conn, comparables)
    return [
        component_candidate(
            reports_dir, conn, comparable, declared[comparable], counts[comparable], scan, matched
        )
        for comparable in comparables
    ]


def _unchecked_components(
    result: Any,
    reports_dir: str,
    conn: Optional[sqlite3.Connection],
    scan: Optional[str],
    matches: Callable[[str], bool],
    matched: str,
    known: Set[str],
) -> List[Dict[str, Any]]:
    """Component candidates for the components the vulnerability database
    could not check, read from the manifest's database coverage.

    Such a component has no finding, and the evidence store holds a
    component row only when a project declares it, so the store alone would
    not know it. ``matches`` says whether a BOM purl is the one asked for;
    comparables already found elsewhere (``known``) are not repeated.
    """
    from analysis_lib.dbcoverage import (
        LOCAL_SOURCE,
        component_key_of,
        replaced_modules,
        without_purl_entries,
        without_purl_label,
    )
    from analysis_lib.purls import comparable_purl

    coverage = ((result.manifest or {}).get("database") or {}).get("coverage") or {}
    purls: List[str] = []
    for entry in coverage.get("notAssessedComponents") or []:
        if isinstance(entry, dict) and isinstance(entry.get("purl"), str):
            purls.append(entry["purl"])
    for entry in coverage.get("uncoveredTypes") or []:
        if isinstance(entry, dict):
            purls.extend(c for c in entry.get("components") or [] if isinstance(c, str))
    purls.extend(c for c in coverage.get("versionlessComponents") or [] if isinstance(c, str))
    found: Dict[str, str] = {}
    for purl in purls:
        comparable = comparable_purl(purl)
        if comparable in known or comparable in found or not matches(purl):
            continue
        found[comparable] = purl
    out: List[Dict[str, Any]] = []
    for comparable, purl in sorted(found.items()):
        declared = lookup.declarations(conn, [comparable])[comparable] if conn is not None else []
        candidate = component_candidate(reports_dir, conn, comparable, declared, 0, scan, matched)
        candidate["purl"] = purl
        out.append(candidate)
    for entry in without_purl_entries(coverage):
        comparable = component_key_of(entry)
        # The module it stands for finds it as well.
        names = [comparable, *(f"pkg:golang/{module}" for module in replaced_modules(entry))]
        if comparable in known or not any(matches(name) for name in names):
            continue
        candidate = component_candidate(reports_dir, conn, comparable, [], 0, scan, matched)
        candidate.update(
            label=without_purl_label(entry),
            purl=None,
            name=entry["name"],
            version=entry.get("version"),
            ecosystem="golang" if entry.get("reason") == LOCAL_SOURCE else None,
        )
        out.append(candidate)
    return out


def _free_text(
    result: Any,
    conn: Optional[sqlite3.Connection],
    text: str,
    scan: Optional[str],
    reports_dir: str,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    # An asset a finding names, by its handle, its ref or its identity.
    out += _asset_candidates(result, text, scan)
    # An advisory id or an alias of one: its findings.
    wanted, how = _findings_by_text(result, text)
    out += _finding_candidates(result, wanted, how, scan)
    if text.lower().startswith("pkg:"):
        with_version = lookup.split_purl_version(comparable_of(text))[1] is not None
        matched = "purl" if with_version else "purl-without-version"
        found: List[Dict[str, Any]] = []
        if conn is not None:
            found = _components(
                reports_dir, conn, lookup.comparables_for_purl(conn, text), scan, matched
            )
            found = _with_qualifiers(conn, found, text)
        out += found
        out += _unchecked_components(
            result,
            reports_dir,
            conn,
            scan,
            _purl_matcher(text, with_version),
            matched,
            {str(c.get("comparablePurl")) for c in found},
        )
        if conn is None:
            return out
    else:
        if conn is None:
            # Without the store only the findings and the components the
            # manifest names as not assessed are searched; the document's
            # notSearched names the kinds that were not.
            return out + _unchecked_components(
                result, reports_dir, None, scan, _name_matcher(text), "name", set()
            )
        found = _components(
            reports_dir, conn, lookup.comparables_for_name(conn, text), scan, "name"
        )
        out += found
        out += _unchecked_components(
            result,
            reports_dir,
            conn,
            scan,
            _name_matcher(text),
            "name",
            {str(c.get("comparablePurl")) for c in found},
        )
        out += _unit_candidates(conn, text, scan, False)
        out += _project_candidates(conn, lookup.projects_named(conn, text), scan, False)
        out += _file_candidates(result, conn, text, scan, False)
    return out


def _name_matcher(text: str) -> Callable[[str], bool]:
    """A test for whether a BOM purl is a package a bare name names: the
    name is the end of the purl's path, in the spellings the evidence store
    accepts (``core`` also names ``pkg:npm/@babel/core``), at any version and
    whatever the case."""
    from analysis_lib.purls import comparable_purl

    tails = tuple(tail.lower() for tail in lookup.name_spellings(text))

    def matches(purl: str) -> bool:
        head = lookup.split_purl_version(comparable_purl(purl))[0].lower()
        return bool(tails) and head.endswith(tails)

    return matches


def _purl_matcher(text: str, with_version: bool) -> Callable[[str], bool]:
    """A test for whether a BOM purl is the package ``text`` names: the
    same comparable form with a version, any version without one. Case does
    not count in the names a package URL writes in lower case."""
    from analysis_lib.purls import folded_purl

    wanted = folded_purl(text)
    head = lookup.split_purl_version(wanted)[0]

    def matches(purl: str) -> bool:
        comparable = folded_purl(purl)
        if with_version:
            return comparable == wanted
        return lookup.split_purl_version(comparable)[0] == head

    return matches


def _with_qualifiers(
    conn: sqlite3.Connection, candidates: List[Dict[str, Any]], text: str
) -> List[Dict[str, Any]]:
    """The component candidates a purl typed with qualifiers can mean.

    The comparable form drops qualifiers, so the store matches the package
    whatever its qualifiers; a qualifier the text carries then narrows to the
    components some project declares with it, among every declaration, not
    only the projects a candidate lists. A purl without qualifiers narrows
    nothing."""
    if "?" not in text:
        return candidates
    wanted = dict(parse_qsl(text.split("?", 1)[1].split("#", 1)[0]))
    if not wanted:
        return candidates
    declared = lookup.declarations(conn, [str(c.get("comparablePurl")) for c in candidates])

    def declared_with(candidate: Dict[str, Any]) -> bool:
        for row in declared.get(str(candidate.get("comparablePurl"))) or []:
            purl = str(row.get("purl") or "")
            if "?" not in purl:
                continue
            have = dict(parse_qsl(purl.split("?", 1)[1].split("#", 1)[0]))
            if all(have.get(key) == value for key, value in wanted.items()):
                return True
        return False

    return [candidate for candidate in candidates if declared_with(candidate)]


def _no_match_reason(text: str, kind: Optional[str], not_searched: List[Dict[str, str]]) -> str:
    what = (
        "no scan, component, finding, evidence record, unit, project or file of this scan matches"
        if kind is None
        else f"no {kind} of this scan has the handle"
    )
    reason = f"{what} {text!r}"
    if not_searched:
        kinds = ", ".join(sorted({item["kind"] for item in not_searched}))
        reason += f"; not searched: {kinds} ({not_searched[0]['reason']})"
    return reason


def _document(
    text: str,
    scan: Optional[str],
    ordered: List[Dict[str, Any]],
    total: int,
    not_searched: List[Dict[str, str]],
    reason: Optional[str],
    limit: Optional[int],
) -> Dict[str, Any]:
    cap = DEFAULT_LIMIT if limit is None else max(1, min(int(limit), MAX_LIMIT))
    shown = ordered[:cap]
    document: Dict[str, Any] = {
        "query": text,
        "scan": scan,
        "total": total,
        "returned": len(shown),
        "candidates": shown,
        "order": ORDER,
        "notSearched": not_searched,
    }
    if reason:
        document["reason"] = reason
    return document


__all__ = [
    "DEFAULT_LIMIT",
    "MAX_LIMIT",
    "ORDER",
    "StoreUnavailable",
    "declaration_facts",
    "open_store",
    "resolve",
]
