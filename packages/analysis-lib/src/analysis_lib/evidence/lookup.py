"""The SQL lookups behind ``resolve``, ``why`` and ``query``.

Every function takes an open read-only connection (see
:func:`analysis_lib.evidence.query.open_current`), so one question opens the
store once, and answers with plain rows, never with evidence records decoded
for the sake of searching them. A search runs over the tables of the store
that are component-sized (``component``, ``finding_component``,
``repository``, ``project``) or over an indexed column of the large ones
(``evidence_location.file``, ``evidence.id``); nothing walks the evidence
records.

Component identity is the comparable purl the findings module defines. A
component handle is a digest of it, so a handle is looked up by hashing the
distinct comparable purls of the component tables inside SQLite, one pass over
tables of the size of the BOMs, and the comparable purls it matches go on to
the indexed lookups below.
"""

import hashlib
import json
import sqlite3
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from analysis_lib.evidence.store import comparable_of
from analysis_lib.findings.handles import HANDLE_DIGEST_LENGTH
from analysis_lib.purls import folded_purl
from analysis_lib.reachability import UNCOUNTED_CONFIDENCE

#: How many bound parameters one statement carries; SQLite's default limit is
#: 32766 since 3.32, and older builds allow 999.
_CHUNK = 500


def _like_escape(text: str) -> str:
    return text.replace("~", "~~").replace("%", "~%").replace("_", "~_")


def _chunks(items: Sequence[Any]) -> Iterable[Sequence[Any]]:
    for start in range(0, len(items), _CHUNK):
        yield items[start : start + _CHUNK]


def _full_digest(comparable: str) -> str:
    return hashlib.sha256(comparable.encode("utf-8")).hexdigest()


def comparables_for_handle(conn: sqlite3.Connection, digest: str) -> List[str]:
    """The comparable purls whose SHA-256 starts with ``digest`` (the hex
    digits of a component handle), over the components of the BOMs, the
    components findings name and the subjects of evidence records.

    The hash runs inside SQLite as a function over each table's distinct
    comparable column, so no record is read into Python to find a handle.
    """
    digest = digest.lower()
    conn.create_function("depscan_digest", 1, _full_digest, deterministic=True)
    found = set()
    for table in ("component", "finding_component", "evidence_subject"):
        sql = (
            f"SELECT comparable FROM (SELECT DISTINCT comparable FROM {table}) "
            "WHERE substr(depscan_digest(comparable), 1, ?) = ?"
        )
        for row in conn.execute(sql, (len(digest), digest)):
            found.add(row[0])
    return sorted(found)


def split_purl_version(comparable: str) -> Tuple[str, Optional[str]]:
    """A comparable purl split into its unversioned head and its version."""
    at = comparable.find("@", comparable.rfind("/") + 1)
    if at == -1:
        return comparable, None
    return comparable[:at], comparable[at + 1 :] or None


def comparables_for_purl(conn: sqlite3.Connection, purl: str) -> List[str]:
    """The comparable purls of the components that ``purl`` names: exactly
    one version when the purl has one, every version when it has none.
    Qualifiers and subpath are not part of the comparable form, so they
    narrow nothing here; the caller reads them from the declared purls."""
    comparable = _typed_lower(comparable_of(purl))
    version = split_purl_version(comparable)[1]
    tables = ("component", "finding_component", "evidence_subject")
    found = set()
    for table in tables:
        if version is not None:
            sql = f"SELECT DISTINCT comparable FROM {table} WHERE comparable = ?"
            params: Tuple[Any, ...] = (comparable,)
        else:
            sql = (
                f"SELECT DISTINCT comparable FROM {table} "
                "WHERE comparable = ? OR comparable LIKE ? ESCAPE '~'"
            )
            params = (comparable, _like_escape(comparable) + "@%")
        for row in conn.execute(sql, params):
            # LIKE folds ASCII case; a Go module path or a Maven group does
            # not, so the version prefix is compared exactly.
            if row[0] == comparable or row[0].startswith(comparable + "@"):
                found.add(row[0])
    if not found:
        # The purl may spell a name with capitals where the BOM has none.
        wanted = folded_purl(comparable)
        for table in tables:
            sql = f"SELECT DISTINCT comparable FROM {table} WHERE comparable LIKE ? ESCAPE '~'"
            for (known,) in conn.execute(sql, (_like_escape(wanted) + "%",)):
                folded = folded_purl(known)
                if wanted in (folded, split_purl_version(folded)[0]):
                    found.add(known)
    return sorted(found)


def _typed_lower(comparable: str) -> str:
    """``comparable`` with its purl type lowercased: the type is the one
    part of a purl that is case-insensitive in every ecosystem."""
    if not comparable[:4].lower() == "pkg:" or "/" not in comparable:
        return comparable
    head, rest = comparable[4:].split("/", 1)
    return f"pkg:{head.lower()}/{rest}"


def name_spellings(text: str) -> List[str]:
    """The path tails a bare package name can stand for in a comparable purl.

    ``lodash`` is ``/lodash``; ``@babel/core`` and its percent-encoded and
    scope-without-at spellings are ``/@babel/core``; a Maven coordinate
    ``group:artifact`` is ``/group/artifact``. Every spelling is a tail that
    follows ``pkg:<type>`` in the comparable form."""
    from urllib.parse import unquote

    plain = unquote(text.strip())
    if not plain or plain.startswith("pkg:"):
        return []
    spellings = [plain]
    if ":" in plain:
        spellings.append(plain.replace(":", "/", 1))
    if "/" in plain and not plain.startswith("@") and plain.count("/") == 1:
        spellings.append("@" + plain)
    return [f"/{spelling}" for spelling in dict.fromkeys(spellings)]


def comparables_for_name(conn: sqlite3.Connection, text: str) -> List[str]:
    """The comparable purls of the components a bare package name names, at
    every version: the name is the end of the purl's path, so ``core`` also
    names ``pkg:npm/@babel/core`` and ``pkg:maven/org.x/core``. The caller
    ranks the exact scoped spelling above the bare tail."""
    spellings = name_spellings(text)
    found = set()
    for table in ("component", "finding_component"):
        for tail in spellings:
            escaped = _like_escape(tail)
            sql = (
                f"SELECT DISTINCT comparable FROM {table} "
                "WHERE comparable LIKE ? ESCAPE '~' OR comparable LIKE ? ESCAPE '~'"
            )
            for row in conn.execute(sql, ("pkg:%" + escaped + "@%", "pkg:%" + escaped)):
                found.add(row[0])
    return sorted(found)


def declarations(
    conn: sqlite3.Connection, comparables: Sequence[str]
) -> Dict[str, List[Dict[str, Any]]]:
    """The projects that declare each comparable purl: one row per project
    BOM, with the purl as the BOM spells it, the BOM's own reference and
    scope, and the project's unit, type and token."""
    out: Dict[str, List[Dict[str, Any]]] = {comparable: [] for comparable in comparables}
    for chunk in _chunks(list(comparables)):
        marks = ", ".join("?" * len(chunk))
        rows = conn.execute(
            "SELECT comparable, purl, repository, project_type, token, bom_ref, name, version, "
            "scope FROM component WHERE comparable IN (" + marks + ") "
            "ORDER BY repository, project_type, token, purl",
            tuple(chunk),
        )
        for row in rows:
            out[row["comparable"]].append(dict(row))
    return out


def finding_counts(conn: sqlite3.Connection, comparables: Sequence[str]) -> Dict[str, int]:
    """How many findings name each comparable purl as a component."""
    counts = {comparable: 0 for comparable in comparables}
    for chunk in _chunks(list(comparables)):
        marks = ", ".join("?" * len(chunk))
        rows = conn.execute(
            "SELECT comparable, COUNT(DISTINCT finding_key) AS n FROM finding_component "
            "WHERE comparable IN (" + marks + ") GROUP BY comparable",
            tuple(chunk),
        )
        for row in rows:
            counts[row["comparable"]] = row["n"]
    return counts


def repositories_named(conn: sqlite3.Connection, name: str) -> List[Dict[str, Any]]:
    """The units whose name is ``name``, exactly."""
    return [
        dict(row)
        for row in conn.execute("SELECT * FROM repository WHERE name = ? ORDER BY name", (name,))
    ]


#: Every project of a scan as rows of the ``project`` table's columns: the
#: projects the projects file lists, and the projects only the components
#: name. A run that is not per project (one BOM for the scanned tree, a BOM
#: file or a purl) writes no projects file, so ``project`` is empty while its
#: components are still filed under a type and a token. Such a project is
#: assessed, since its BOM was read, and its BOM is the ``bom`` artifact of the
#: same type and token when the store records one. Use it as a table:
#: ``FROM {ALL_PROJECTS} AS project``.
ALL_PROJECTS = (
    "(SELECT repository, project_type, token, name, root, bom, success, reason FROM project "
    "UNION ALL "
    "SELECT d.repository, d.project_type, d.token, d.token, NULL, "
    "(SELECT a.path FROM artifact a WHERE a.kind = 'bom' AND a.project_type = d.project_type "
    "AND a.token = d.token AND COALESCE(a.repository, '') = d.repository "
    "ORDER BY a.path LIMIT 1), 1, NULL "
    "FROM (SELECT DISTINCT repository, project_type, token FROM component) d "
    "WHERE NOT EXISTS (SELECT 1 FROM project p WHERE p.repository = d.repository "
    "AND p.project_type = d.project_type AND p.token = d.token))"
)


def projects_named(conn: sqlite3.Connection, name: str) -> List[Dict[str, Any]]:
    """The projects whose token or name is ``name``, exactly (see
    :data:`ALL_PROJECTS` for the projects it covers)."""
    return [
        dict(row)
        for row in conn.execute(
            f"SELECT * FROM {ALL_PROJECTS} AS project WHERE token = ? OR name = ? "
            "ORDER BY repository, project_type, token",
            (name, name),
        )
    ]


def project_rows(
    conn: sqlite3.Connection, unit: Optional[str], project_type: str, token: str
) -> List[Dict[str, Any]]:
    """The project row of one ``(unit, type, token)`` (see :data:`ALL_PROJECTS`)."""
    return [
        dict(row)
        for row in conn.execute(
            f"SELECT * FROM {ALL_PROJECTS} AS project "
            "WHERE repository = ? AND project_type = ? AND token = ?",
            (unit or "", project_type, token),
        )
    ]


def project_units(conn: sqlite3.Connection) -> Dict[Tuple[str, str], str]:
    """The unit of each ``(project type, token)`` that exactly one unit has
    a project of.

    An analyzer report filed under ``analysis/`` without the unit level (an
    earlier workspace scan's rusi and cdx-audit reports) gives its artifact
    no repository; the project its type and token name tells the unit."""
    units: Dict[Tuple[str, str], Set[str]] = {}
    for row in conn.execute(
        "SELECT DISTINCT project_type, token, repository FROM project WHERE repository <> ''"
    ):
        units.setdefault((row[0], row[1]), set()).add(row[2])
    return {key: next(iter(names)) for key, names in units.items() if len(names) == 1}


def _with_units(
    conn: sqlite3.Connection, rows: List[Dict[str, Any]], key: str = "unit"
) -> List[Dict[str, Any]]:
    """``rows`` with ``key`` filled from :func:`project_units` where the
    artifact named no unit."""
    if not any(not row.get(key) and row.get("project_type") for row in rows):
        return rows
    known = project_units(conn)
    for row in rows:
        if not row.get(key) and row.get("project_type"):
            place = (str(row["project_type"]), str(row.get("token") or ""))
            row[key] = known.get(place) or row.get(key)
    return rows


def files_matching(conn: sqlite3.Connection, paths: Sequence[str]) -> List[Dict[str, Any]]:
    """The files among ``paths`` that records locate at, with how many
    records locate at each and the units and projects of those records."""
    found: Dict[str, Dict[str, Any]] = {}
    for chunk in _chunks(list(dict.fromkeys(paths))):
        marks = ", ".join("?" * len(chunk))
        sql = (
            "SELECT l.file AS file, a.repository AS unit, a.project_type AS project_type, "
            "a.token AS token, COUNT(DISTINCT l.evidence_id) AS records "
            "FROM evidence_location l JOIN evidence e ON e.id = l.evidence_id "
            "LEFT JOIN artifact a ON a.path = e.artifact "
            "WHERE l.file IN (" + marks + ") "
            "GROUP BY l.file, a.repository, a.project_type, a.token"
        )
        for row in conn.execute(sql, tuple(chunk)):
            entry = found.setdefault(
                row["file"], {"file": row["file"], "records": 0, "projects": []}
            )
            entry["records"] += row["records"]
            entry["projects"].append(
                {
                    "unit": row["unit"] or None,
                    "projectType": row["project_type"],
                    "token": row["token"],
                }
            )
    entries = [found[file] for file in sorted(found)]
    projects = [
        {"unit": p["unit"], "project_type": p["projectType"], "token": p["token"], "_p": p}
        for entry in entries
        for p in entry["projects"]
    ]
    for row in _with_units(conn, projects):
        row["_p"]["unit"] = row["unit"]
    return entries


def frames_matching(conn: sqlite3.Connection, paths: Sequence[str]) -> List[str]:
    """The files among ``paths`` that a witness path passes through."""
    found = set()
    for chunk in _chunks(list(dict.fromkeys(paths))):
        marks = ", ".join("?" * len(chunk))
        for row in conn.execute(
            "SELECT DISTINCT file FROM callstack_frame WHERE file IN (" + marks + ")",
            tuple(chunk),
        ):
            found.add(row[0])
    return sorted(found)


def evidence_row(conn: sqlite3.Connection, record_id: str) -> Optional[Dict[str, Any]]:
    """One evidence row (without its document) by id, with its artifact's
    project columns, or None."""
    row = conn.execute(
        "SELECT e.id, e.producer, e.kind, e.polarity, e.confidence, e.source, e.artifact, "
        "a.repository AS unit, a.project_type AS project_type, a.token AS token, "
        "a.slice_kind AS slice_kind FROM evidence e "
        "LEFT JOIN artifact a ON a.path = e.artifact WHERE e.id = ?",
        (record_id,),
    ).fetchone()
    return _with_units(conn, [dict(row)])[0] if row else None


def blint_facts(conn: sqlite3.Connection, path: str) -> Dict[str, Optional[Dict[str, Any]]]:
    """The blint records of one file: its hardening-facts record and its
    memory-safety coverage record, each as ``{"id": ..., "attributes": ...}``
    with the attributes parsed, or None when the store holds no such record.
    When the store holds several of one kind at the file (the same binary
    read from two sources), the one with the greatest record id is
    returned, so the answer does not depend on row order.

    The facts record (the presence record the binary-facts document wrote)
    carries the hardening blocks; the coverage annotation carries the
    coverage counts, the rules that ran and the counts of findings blint
    dropped or suppressed. Both are the records located at the file; a
    presence record without a hardening block is one of blint's review
    records, which carry no facts of their own.
    """
    out: Dict[str, Optional[Dict[str, Any]]] = {"facts": None, "coverage": None}
    rows = conn.execute(
        "SELECT e.id, e.kind, e.attributes FROM evidence e "
        "JOIN evidence_location l ON l.evidence_id = e.id "
        "WHERE e.producer = 'blint' AND l.position = 0 AND l.file = ? "
        "AND e.kind IN ('presence', 'annotation') ORDER BY e.id",
        (path,),
    ).fetchall()
    for record_id, kind, attributes in rows:
        try:
            parsed = json.loads(attributes) if attributes else None
        except ValueError:
            continue
        if not isinstance(parsed, dict):
            continue
        if kind == "presence":
            if "hardening" in parsed:
                out["facts"] = {"id": record_id, "attributes": parsed}
        elif parsed.get("inventory") == "memory-safety-coverage":
            out["coverage"] = {"id": record_id, "attributes": parsed}
    return out


def purl_type(comparable: str) -> str:
    """The ecosystem of a comparable purl: its type."""
    head = comparable[len("pkg:") :] if comparable.startswith("pkg:") else comparable
    return head.split("/", 1)[0].lower()


def digest_length_ok(digest: str) -> bool:
    """Whether ``digest`` is long enough to name a component."""
    return len(digest) >= HANDLE_DIGEST_LENGTH


# --- the queries behind ``why`` ------------------------------------------------------

#: The record kinds that place a package at a source line: the BOM producer's
#: occurrences and call stacks, atom's usages and call sites, and the language
#: tools' reached flows (whose location is a node of the flow, which need not
#: be a line that uses the package).
USAGE_SITE_KINDS = ("occurrence", "usage", "callsite", "callstack", "reached-flow")

#: The record kinds that count as usage evidence of a package for presence.
PRESENCE_KINDS = ("occurrence", "callstack")

#: The kinds that count as reached evidence, as the reachability engine
#: counts them.
REACH_KINDS = ("reached-flow", "usage", "callsite")

#: The kinds dosai attributes exposure and barrier evidence through.
EXPOSURE_KINDS = ("reached-flow", "entry-point", "exploit-chain")

#: The kinds of :data:`EXPOSURE_KINDS` that lend their exposure only when
#: the record counts as reached; an exploit chain lends it either way.
EXPOSURE_COUNTED_KINDS = ("reached-flow", "entry-point")

#: The ASCII whitespace SQLite's ``trim`` removes, which on its own removes
#: spaces only.
_WHITESPACE = " \t\n\r\v\f"


def _marks(values: Sequence[Any]) -> str:
    return ", ".join("?" * len(values))


def component_records(
    conn: sqlite3.Connection,
    comparable: str,
    *,
    kinds: Optional[Sequence[str]] = None,
    producers: Optional[Sequence[str]] = None,
    counted: Optional[Sequence[str]] = None,
    located: bool = False,
    limit: int = 10,
) -> Tuple[int, List[Dict[str, Any]]]:
    """The records about one component, as ``(total, first limit)``.

    Each row carries the record's id, kind, producer, polarity, its first
    location and its project. ``located`` keeps only records with a location.
    ``counted`` names the kinds whose records are kept only when they meet the
    polarity and confidence rule of
    :func:`analysis_lib.reachability.counts_as_reached`: positive, and not
    stated at Low confidence. Records of other kinds are kept either way.
    The count is taken in SQL over the same selection, so it names the whole
    answer however many rows are returned.
    """
    where = ["es.comparable = ?"]
    params: List[Any] = [comparable]
    if kinds:
        where.append(f"e.kind IN ({_marks(kinds)})")
        params += list(kinds)
    if producers:
        where.append(f"e.producer IN ({_marks(producers)})")
        params += list(producers)
    if counted:
        where.append(
            f"(e.kind NOT IN ({_marks(counted)}) OR (e.polarity = 'positive' "
            "AND lower(trim(COALESCE(e.confidence, ''), ?)) <> ?))"
        )
        params += [*counted, _WHITESPACE, UNCOUNTED_CONFIDENCE]
    # CROSS JOIN keeps the component's subjects as the outer table. SQLite
    # otherwise starts from the producer or kind index, which reads every
    # record of an analyzer once for each component asked about.
    joins = (
        "FROM evidence_subject es CROSS JOIN evidence e ON e.id = es.evidence_id "
        "LEFT JOIN evidence_location l ON l.evidence_id = e.id AND l.position = 0 "
        "LEFT JOIN artifact a ON a.path = e.artifact"
    )
    if located:
        where.append("l.file IS NOT NULL")
    clause = " WHERE " + " AND ".join(where)
    total = conn.execute(f"SELECT COUNT(DISTINCT e.id) {joins}{clause}", params).fetchone()[0]
    rows = conn.execute(
        "SELECT DISTINCT e.id AS id, e.kind AS kind, e.producer AS producer, "
        "e.polarity AS polarity, e.confidence AS confidence, l.file AS file, l.line AS line, "
        "a.repository AS unit, a.project_type AS project_type, a.token AS token "
        f"{joins}{clause} ORDER BY l.file, l.line, e.id LIMIT ?",
        [*params, max(0, int(limit))],
    ).fetchall()
    return int(total), _with_units(conn, [dict(row) for row in rows])


def frames_of(
    conn: sqlite3.Connection, record_id: str, limit: int = 12
) -> Tuple[int, List[Dict[str, Any]]]:
    """The witness frames of one record, in path order: ``(total, first
    limit)``."""
    total = conn.execute(
        "SELECT COUNT(*) FROM callstack_frame WHERE evidence_id = ?", (record_id,)
    ).fetchone()[0]
    rows = conn.execute(
        "SELECT position, file, line, symbol FROM callstack_frame WHERE evidence_id = ? "
        "ORDER BY position LIMIT ?",
        (record_id, max(0, int(limit))),
    ).fetchall()
    return int(total), [dict(row) for row in rows]


def locations_of(conn: sqlite3.Connection, record_id: str) -> List[Dict[str, Any]]:
    """The locations of one record, in order."""
    return [
        dict(row)
        for row in conn.execute(
            "SELECT file, line, method FROM evidence_location WHERE evidence_id = ? "
            "ORDER BY position",
            (record_id,),
        )
    ]


def subjects_of(conn: sqlite3.Connection, record_id: str) -> List[Dict[str, Any]]:
    """The packages one record is about."""
    return [
        dict(row)
        for row in conn.execute(
            "SELECT purl, comparable FROM evidence_subject WHERE evidence_id = ? ORDER BY purl",
            (record_id,),
        )
    ]


def record_attributes(conn: sqlite3.Connection, record_id: str) -> Dict[str, Any]:
    """The producer, confidence, caveats and attributes columns of one
    record, decoded; the document column is not read."""
    import json

    row = conn.execute(
        "SELECT producer_version, report_schema_version, confidence, caveats, attributes, source "
        "FROM evidence WHERE id = ?",
        (record_id,),
    ).fetchone()
    if row is None:
        return {}
    out: Dict[str, Any] = {
        "producerVersion": row["producer_version"],
        "reportSchemaVersion": row["report_schema_version"],
        "confidence": row["confidence"],
        "source": row["source"],
        "caveats": [],
        "attributes": None,
    }
    for column, key in (("caveats", "caveats"), ("attributes", "attributes")):
        text = row[column]
        if text:
            try:
                out[key] = json.loads(text)
            except ValueError:
                out[key] = None
    return out


def findings_of_record(
    conn: sqlite3.Connection, record_id: str, limit: int = 10
) -> Tuple[int, List[str]]:
    """The finding keys a record backs (through its subjects' comparable
    purls): ``(total, first limit)``."""
    total = conn.execute(
        "SELECT COUNT(DISTINCT finding_key) FROM finding_evidence WHERE evidence_id = ?",
        (record_id,),
    ).fetchone()[0]
    rows = conn.execute(
        "SELECT DISTINCT finding_key FROM finding_evidence WHERE evidence_id = ? "
        "ORDER BY finding_key LIMIT ?",
        (record_id, max(0, int(limit))),
    ).fetchall()
    return int(total), [row[0] for row in rows]


def file_components(
    conn: sqlite3.Connection, file: str, limit: int = 10, site_limit: Optional[int] = None
) -> Tuple[int, List[Dict[str, Any]]]:
    """The packages the records located at ``file`` are about, with the
    lines and record ids: ``(total packages, first limit)``. Each package
    carries its first ``site_limit`` sites (``limit`` when not given) and
    ``siteCount``, how many there are."""
    site_cap = max(0, int(limit if site_limit is None else site_limit))
    total = conn.execute(
        "SELECT COUNT(DISTINCT es.comparable) FROM evidence_location l "
        "JOIN evidence_subject es ON es.evidence_id = l.evidence_id WHERE l.file = ?",
        (file,),
    ).fetchone()[0]
    packages = conn.execute(
        "SELECT es.comparable AS comparable, MIN(es.purl) AS purl, "
        "COUNT(DISTINCT l.evidence_id) AS records FROM evidence_location l "
        "JOIN evidence_subject es ON es.evidence_id = l.evidence_id WHERE l.file = ? "
        "GROUP BY es.comparable ORDER BY records DESC, es.comparable LIMIT ?",
        (file, max(0, int(limit))),
    ).fetchall()
    out: List[Dict[str, Any]] = []
    sites_sql = (
        "SELECT DISTINCT l.line AS line, e.id AS id, e.kind AS kind, e.producer AS producer "
        "FROM evidence_location l JOIN evidence e ON e.id = l.evidence_id "
        "JOIN evidence_subject es ON es.evidence_id = e.id "
        "WHERE l.file = ? AND es.comparable = ?"
    )
    for package in packages:
        params = (file, package["comparable"])
        count = conn.execute(f"SELECT COUNT(*) FROM ({sites_sql})", params).fetchone()[0]
        sites = conn.execute(
            f"{sites_sql} ORDER BY l.line, e.id LIMIT ?", (*params, site_cap)
        ).fetchall()
        out.append(
            {
                "comparable": package["comparable"],
                "purl": package["purl"],
                "records": package["records"],
                "sites": [dict(site) for site in sites],
                "siteCount": int(count),
            }
        )
    return int(total), out


def count_where(conn: sqlite3.Connection, sql: str, params: Sequence[Any] = ()) -> int:
    """One count from a statement that selects one number."""
    return int(conn.execute(sql, tuple(params)).fetchone()[0])
