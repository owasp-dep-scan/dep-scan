"""The read queries over ``evidence.db``.

These are the lookups the removed ``evidence.index.json`` served, plus the
ones the later prompts (the workspace scan and the ``why``, ``query`` and
``resolve`` verbs) build on: records by purl, by file and line, by symbol,
by finding, and by project; the projects and the artifacts of a scan. Every
function opens the store read-only, holds the connection only for the call,
and returns records built from the canonical JSON the store keeps, so a
record a query returns is the record the export carries.

Purl comparisons use the comparable form the findings module defines, the
same rule the removed index used for its ``byComponent`` keys, so a reached
key and an ``affects`` ref spelled differently still meet.
"""

import json
from typing import Any, Dict, Iterator, List, Optional, Tuple

from analysis_lib.evidence import Evidence, EvidenceCaveat
from analysis_lib.evidence.store import SCHEMA_VERSION, comparable_of, open_ro


#: The tables and columns the selector queries read that a store written by
#: an earlier dep-scan does not carry. A store without them answers no
#: project or slices question, so a reader refuses it with
#: :class:`OutdatedStoreError` instead of failing inside SQLite.
_REQUIRED_COLUMNS: Dict[str, Tuple[str, ...]] = {
    "repository": ("name", "path", "remote", "commit", "dirty"),
    "project": ("repository", "project_type", "token", "name", "root", "bom"),
    "artifact": ("path", "repository", "project_type", "token", "slice_kind"),
}

#: The caveat kind a returned record carries when its stored ``source`` was
#: refused: an absolute path or one with a ``..`` segment would point a
#: reader outside the scan directory, so the record keeps no source.
UNSAFE_SOURCE_CAVEAT = "source-outside-scan"


class OutdatedStoreError(ValueError):
    """The store at ``path`` was written by an earlier dep-scan and lacks
    the tables or columns the query needs; ``missing`` names them."""

    def __init__(self, path: str, missing: List[str]):
        self.path = path
        self.missing = missing
        super().__init__(
            f"the evidence store {path} was written by an earlier dep-scan and lacks "
            f"{', '.join(missing)}"
        )


class NewerStoreError(OutdatedStoreError):
    """The store at ``path`` carries a table layout version a later dep-scan
    wrote, which this one cannot be sure to read."""

    def __init__(self, path: str, version: int):
        self.path = path
        self.missing = []
        self.version = version
        ValueError.__init__(
            self,
            f"the evidence store {path} has layout version {version}, written by a later "
            f"dep-scan; this one reads version {SCHEMA_VERSION}",
        )


def _check_schema(conn, path: str) -> None:
    """Refuse a store that lacks a table or column :data:`_REQUIRED_COLUMNS`
    names, and one a later dep-scan wrote."""
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version > SCHEMA_VERSION:
        raise NewerStoreError(path, version)
    missing: List[str] = []
    for table, columns in _REQUIRED_COLUMNS.items():
        present = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
        if not present:
            missing.append(f"the {table} table")
            continue
        missing.extend(f"{table}.{column}" for column in columns if column not in present)
    if missing:
        raise OutdatedStoreError(path, missing)


def _open_current(path: str):
    """A read-only connection to a store this version's selector queries can
    read, or :class:`OutdatedStoreError`."""
    conn = open_ro(path)
    try:
        _check_schema(conn, path)
    except BaseException:
        conn.close()
        raise
    return conn


def open_current(path: str):
    """A read-only connection to a store this version's queries can read.

    The caller closes it. :class:`OutdatedStoreError` and
    :class:`NewerStoreError` say the store needs a rebuild or a newer
    dep-scan; a damaged file raises SQLite's own error.
    """
    return _open_current(path)


def safe_source(source: Optional[str]) -> bool:
    """Whether a record's ``source`` is a path relative to the scan
    directory that stays inside it: not absolute in POSIX or Windows
    spelling, and without a ``..`` segment."""
    if not source or not isinstance(source, str):
        return False
    text = source.replace("\\", "/")
    if text.startswith("/") or (len(text) > 1 and text[1] == ":"):
        return False
    return ".." not in text.split("/")


def _checked_source(record: Evidence) -> Evidence:
    """The record with an unsafe ``source`` removed and named in a caveat,
    so a reader is never handed a path outside the scan directory."""
    if safe_source(record.source):
        return record
    detail = (
        f"the stored source {record.source!r} is not a path inside the scan directory, "
        "so the record names no source"
    )
    record.source = None  # type: ignore[assignment]
    record.caveats = [*record.caveats, EvidenceCaveat(kind=UNSAFE_SOURCE_CAVEAT, detail=detail)]
    return record


def _records(conn, where: str, params: Any = ()) -> Iterator[Evidence]:
    """The records of the rows the select names, each once, in id order.

    The canonical JSON the ``evidence`` table keeps is the only source, so a
    queried record carries every field the export carries.
    """
    cursor = conn.execute(
        f"SELECT DISTINCT document FROM evidence e JOIN ({where}) m ON e.id = m.evidence_id "
        "ORDER BY e.id",
        params,
    )
    cursor.arraysize = 256
    while rows := cursor.fetchmany():
        for row in rows:
            yield Evidence.from_dict(json.loads(row["document"]))


def records_for_purl(path: str, purl: str) -> List[Evidence]:
    """The records whose subject purls match ``purl`` in comparable form."""
    conn = open_ro(path)
    try:
        return list(
            _records(
                conn,
                "SELECT evidence_id AS evidence_id FROM evidence_subject WHERE comparable = ?",
                (comparable_of(purl),),
            )
        )
    finally:
        conn.close()


def records_for_file(path: str, file: str, line: Optional[int] = None) -> List[Evidence]:
    """The records with a location at ``file``, or at ``file`` and ``line``
    when the line is given.

    The file is the record location's own spelling: relative to the scanned
    source root with forward slashes, as every adapter writes it.
    """
    conn = open_ro(path)
    try:
        if line is None:
            return list(
                _records(
                    conn,
                    "SELECT evidence_id FROM evidence_location WHERE file = ?",
                    (file,),
                )
            )
        return list(
            _records(
                conn,
                "SELECT evidence_id FROM evidence_location WHERE file = ? AND line = ?",
                (file, line),
            )
        )
    finally:
        conn.close()


def records_for_symbol(path: str, symbol: str) -> List[Evidence]:
    """The records whose locations name ``symbol`` as their method or whose
    witness path carries it as a node symbol."""
    conn = open_ro(path)
    try:
        return list(
            _records(
                conn,
                "SELECT evidence_id FROM evidence_symbol WHERE symbol = ?",
                (symbol,),
            )
        )
    finally:
        conn.close()


def records_for_finding(
    path: str, finding_id: str, component_purl: Optional[str] = None
) -> List[Evidence]:
    """The records joined to a finding.

    A finding is keyed by its id and its first component purl, so two
    versions of one package keep separate joins; ``component_purl`` names
    which one when the caller knows it, and without it every finding of the
    id joins (the records of all of them, each once). With it, the finding
    whose component matches in comparable form is chosen, so a ref spelled
    differently still finds its records.
    """
    conn = open_ro(path)
    try:
        if component_purl is None:
            keys = [
                row["finding_key"]
                for row in conn.execute(
                    "SELECT finding_key FROM finding WHERE finding_id = ?", (finding_id,)
                )
            ]
        else:
            wanted = comparable_of(component_purl)
            keys = [
                row["finding_key"]
                for row in conn.execute(
                    "SELECT finding_key, component_purl FROM finding WHERE finding_id = ?",
                    (finding_id,),
                )
                if row["component_purl"] and comparable_of(row["component_purl"]) == wanted
            ]
        if not keys:
            return []
        marks = ", ".join("?" * len(keys))
        return list(
            _records(
                conn,
                f"SELECT evidence_id FROM finding_evidence WHERE finding_key IN ({marks})",
                tuple(keys),
            )
        )
    finally:
        conn.close()


def records_for_project(
    path: str,
    project_type: str,
    token: Optional[str] = None,
    unit: Optional[str] = None,
) -> List[Evidence]:
    """The records of one project of the scan, by the project its artifact
    belongs to. ``unit`` names the workspace repository for a scan that ran
    over one; None matches every unit."""
    conn = _open_current(path)
    try:
        clauses = ["a.project_type = ?"]
        params: list = [project_type]
        if token is not None:
            clauses.append("a.token = ?")
            params.append(token)
        if unit is not None:
            clauses.append("a.repository = ?")
            params.append(unit or "")
        where = (
            "SELECT e.id AS evidence_id FROM evidence e JOIN artifact a ON e.artifact = a.path "
            "WHERE " + " AND ".join(clauses)
        )
        return list(_records(conn, where, tuple(params)))
    finally:
        conn.close()


def repositories(path: str) -> List[Dict[str, Any]]:
    """The repository units of the scan, as the ``repository`` table carries
    them; empty for a scan that ran one repository or a plain tree."""
    conn = _open_current(path)
    try:
        return [
            {
                "name": row["name"],
                "path": row["path"],
                "remote": row["remote"],
                "commit": row["commit"],
                "dirty": bool(row["dirty"]),
            }
            for row in conn.execute("SELECT * FROM repository ORDER BY name")
        ]
    finally:
        conn.close()


#: The artifact columns returned beside each record :func:`search` answers.
_ARTIFACT_COLUMNS = (
    "path",
    "producer",
    "repository",
    "project_type",
    "token",
    "kind",
    "slice_kind",
    "size",
    "sha256",
    "record_count",
)


def _selection(
    *,
    purl: Optional[str],
    file: Optional[str],
    line: Optional[int],
    symbol: Optional[str],
    kind: Optional[str],
    producer: Optional[str],
    unit: Optional[str],
    project_type: Optional[str],
    token: Optional[str],
    slice_kind: Optional[str],
) -> Tuple[str, List[str], List[Any]]:
    """The joins, the where clauses and their parameters of one selection."""
    if line is not None and file is None:
        raise ValueError("a line narrows a file: give file with line")
    if not (
        purl
        or file is not None
        or symbol
        or kind
        or producer
        or (slice_kind and (project_type or token is not None or unit is not None))
    ):
        raise ValueError(
            "search needs a selector: a purl, a file, a symbol, a kind or a producer, "
            "or a slices kind with the project whose slices it is"
        )
    joins = " LEFT JOIN artifact a ON a.path = e.artifact"
    where: List[str] = []
    params: List[Any] = []
    if purl:
        joins += " JOIN evidence_subject es ON es.evidence_id = e.id"
        base, sep, tail = purl.split("?", 1)[0].rpartition("@")
        has_version = bool(sep and tail and "/" not in tail)
        if has_version:
            where.append("es.comparable = ?")
            params.append(comparable_of(purl))
        else:
            # A purl without a version names the package at every version:
            # the comparable form of a purl keeps its version, so the match
            # is the bare comparable form or that form followed by a
            # version. The prefix carries no LIKE wildcard worth escaping
            # beyond the scheme's own characters, and a percent sign in a
            # purl is rare enough to name as the escape here.
            bare = comparable_of(purl)
            where.append("(es.comparable = ? OR es.comparable LIKE ? ESCAPE '~')")
            params.append(bare)
            params.append(bare.replace("~", "~~").replace("%", "~%").replace("_", "~_") + "@%")
    if file is not None:
        joins += " JOIN evidence_location el ON el.evidence_id = e.id"
        if line is None:
            where.append("el.file = ?")
            params.append(file)
        else:
            where.append("el.file = ? AND el.line = ?")
            params.append(file)
            params.append(line)
    if symbol:
        joins += " JOIN evidence_symbol sy ON sy.evidence_id = e.id"
        where.append("sy.symbol = ?")
        params.append(symbol)
    if unit is not None:
        where.append("a.repository = ?")
        params.append(unit or "")
    if project_type is not None:
        where.append("a.project_type = ?")
        params.append(project_type)
    if token is not None:
        where.append("a.token = ?")
        params.append(token)
    if slice_kind is not None:
        where.append("a.slice_kind = ?")
        params.append(slice_kind)
    if kind is not None:
        where.append("e.kind = ?")
        params.append(kind)
    if producer is not None:
        where.append("e.producer = ?")
        params.append(producer)
    return joins, where, params


def search(
    path: str,
    *,
    purl: Optional[str] = None,
    file: Optional[str] = None,
    line: Optional[int] = None,
    symbol: Optional[str] = None,
    kind: Optional[str] = None,
    producer: Optional[str] = None,
    unit: Optional[str] = None,
    project_type: Optional[str] = None,
    token: Optional[str] = None,
    slice_kind: Optional[str] = None,
    after: Optional[str] = None,
    limit: Optional[int] = None,
) -> List[Tuple[Evidence, Dict[str, Any]]]:
    """The ``(record, artifact)`` pairs that match every given selector,
    in id order, each record once.

    At least one of ``purl``, ``file``, ``symbol``, ``kind`` or
    ``producer`` must name a selector: the call without one is refused with
    a ValueError, because a scan-wide walk is :func:`store.iter_records`'s
    business. ``file`` matches the record locations' own spelling (forward
    slashes, relative to the scanned source root), with ``line`` narrowing
    it; a ``line`` without a ``file`` is refused. ``unit``,
    ``project_type``, ``token`` and ``slice_kind`` select through the
    record's artifact, which is the report the record was read from; the
    artifact row is returned beside the record so an answer names its raw
    report and its project.

    ``after`` and ``limit`` page the answer in SQL: the records whose id
    sorts after ``after``, at most ``limit`` of them, so a page decodes only
    its own records. A record whose stored ``source`` is absolute or climbs
    out with ``..`` is returned without a source and with a
    :data:`UNSAFE_SOURCE_CAVEAT` caveat.

    :raises OutdatedStoreError: When the store predates the artifact and
        project columns the selectors read.
    """
    joins, where, params = _selection(
        purl=purl,
        file=file,
        line=line,
        symbol=symbol,
        kind=kind,
        producer=producer,
        unit=unit,
        project_type=project_type,
        token=token,
        slice_kind=slice_kind,
    )
    if after is not None:
        where.append("e.id > ?")
        params.append(after)
    clause = " WHERE " + " AND ".join(where) if where else ""
    selected = ", ".join(f"a.{name} AS a_{name}" for name in _ARTIFACT_COLUMNS)
    sql = (
        f"SELECT DISTINCT e.id AS id, e.document AS document, {selected} "
        f"FROM evidence e{joins}{clause} ORDER BY e.id"
    )
    if limit is not None:
        sql += " LIMIT ?"
        params.append(max(0, int(limit)))
    conn = _open_current(path)
    try:
        out: List[Tuple[Evidence, Dict[str, Any]]] = []
        cursor = conn.execute(sql, params)
        cursor.arraysize = 256
        while rows := cursor.fetchmany():
            for row in rows:
                record = _checked_source(Evidence.from_dict(json.loads(row["document"])))
                artifact = {name: row[f"a_{name}"] for name in _ARTIFACT_COLUMNS}
                out.append((record, artifact))
        return out
    finally:
        conn.close()


def count(
    path: str,
    *,
    purl: Optional[str] = None,
    file: Optional[str] = None,
    line: Optional[int] = None,
    symbol: Optional[str] = None,
    kind: Optional[str] = None,
    producer: Optional[str] = None,
    unit: Optional[str] = None,
    project_type: Optional[str] = None,
    token: Optional[str] = None,
    slice_kind: Optional[str] = None,
) -> int:
    """How many records :func:`search` answers for the same selectors,
    counted in SQL without decoding a record."""
    joins, where, params = _selection(
        purl=purl,
        file=file,
        line=line,
        symbol=symbol,
        kind=kind,
        producer=producer,
        unit=unit,
        project_type=project_type,
        token=token,
        slice_kind=slice_kind,
    )
    clause = " WHERE " + " AND ".join(where) if where else ""
    conn = _open_current(path)
    try:
        row = conn.execute(f"SELECT COUNT(DISTINCT e.id) FROM evidence e{joins}{clause}", params)
        return int(row.fetchone()[0])
    finally:
        conn.close()


def slice_kinds(path: str) -> List[str]:
    """The slices kinds the scan's artifacts carry, sorted."""
    conn = _open_current(path)
    try:
        return [
            row[0]
            for row in conn.execute(
                "SELECT DISTINCT slice_kind FROM artifact WHERE slice_kind IS NOT NULL "
                "AND slice_kind != '' ORDER BY slice_kind"
            )
        ]
    finally:
        conn.close()


def units(path: str) -> List[str]:
    """The repository units the scan's repositories, projects and artifacts
    name, sorted; empty for a scan that ran one repository or a plain
    tree."""
    conn = _open_current(path)
    try:
        return [
            row[0]
            for row in conn.execute(
                "SELECT name FROM repository WHERE name != '' "
                "UNION SELECT repository FROM project WHERE repository != '' "
                "UNION SELECT repository FROM artifact WHERE repository IS NOT NULL "
                "AND repository != '' ORDER BY 1"
            )
        ]
    finally:
        conn.close()


def project_types(path: str) -> List[str]:
    """The project types the scan's projects and artifacts name, sorted."""
    conn = _open_current(path)
    try:
        return [
            row[0]
            for row in conn.execute(
                "SELECT project_type FROM project WHERE project_type IS NOT NULL "
                "UNION SELECT project_type FROM artifact WHERE project_type IS NOT NULL "
                "ORDER BY 1"
            )
        ]
    finally:
        conn.close()


def projects(
    path: str, unit: Optional[str] = None, project_type: Optional[str] = None
) -> List[Dict[str, Any]]:
    """The projects of the scan, as the ``project`` table carries them,
    optionally filtered by unit and project type."""
    conn = _open_current(path)
    try:
        clauses = []
        params: list = []
        if unit is not None:
            clauses.append("repository = ?")
            params.append(unit or "")
        if project_type is not None:
            clauses.append("project_type = ?")
            params.append(project_type)
        sql = "SELECT * FROM project"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY repository, project_type, token"
        return [
            {
                "unit": row["repository"] or None,
                "project_type": row["project_type"],
                "token": row["token"],
                "name": row["name"],
                "root": row["root"],
                "bom": row["bom"],
                "success": bool(row["success"]),
                "reason": row["reason"],
            }
            for row in conn.execute(sql, params)
        ]
    finally:
        conn.close()


def artifacts(
    path: str,
    *,
    unit: Optional[str] = None,
    project_type: Optional[str] = None,
    token: Optional[str] = None,
    kind: Optional[str] = None,
    slice_kind: Optional[str] = None,
    producer: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """The artifacts of the scan, filtered by unit, project, token, kind,
    slices kind or producer."""
    conn = _open_current(path)
    try:
        clauses = []
        params: list = []
        if unit is not None:
            clauses.append("repository = ?")
            params.append(unit or "")
        if project_type is not None:
            clauses.append("project_type = ?")
            params.append(project_type)
        if token is not None:
            clauses.append("token = ?")
            params.append(token)
        if kind is not None:
            clauses.append("kind = ?")
            params.append(kind)
        if slice_kind is not None:
            clauses.append("slice_kind = ?")
            params.append(slice_kind)
        if producer is not None:
            clauses.append("producer = ?")
            params.append(producer)
        sql = "SELECT * FROM artifact"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY path"
        return [dict(row) for row in conn.execute(sql, params)]
    finally:
        conn.close()


def scan_info(path: str) -> Optional[Dict[str, Any]]:
    """The one ``scan`` row, or None when the store carries none."""
    conn = open_ro(path)
    try:
        row = conn.execute("SELECT * FROM scan WHERE key = 'scan'").fetchone()
        if row is None:
            return None
        info = dict(row)
        tools = info.get("tools")
        if tools:
            try:
                info["tools"] = json.loads(tools)
            except ValueError:
                pass
        return info
    finally:
        conn.close()


def finding_records(path: str, finding_key: str) -> List[Evidence]:
    """The records joined to a finding by its exact key."""
    conn = open_ro(path)
    try:
        return list(
            _records(
                conn,
                "SELECT evidence_id FROM finding_evidence WHERE finding_key = ?",
                (finding_key,),
            )
        )
    finally:
        conn.close()


__all__ = [
    "NewerStoreError",
    "open_current",
    "OutdatedStoreError",
    "UNSAFE_SOURCE_CAVEAT",
    "artifacts",
    "count",
    "finding_records",
    "project_types",
    "projects",
    "records_for_file",
    "records_for_finding",
    "records_for_project",
    "records_for_purl",
    "records_for_symbol",
    "repositories",
    "scan_info",
    "safe_source",
    "search",
    "slice_kinds",
    "units",
]
