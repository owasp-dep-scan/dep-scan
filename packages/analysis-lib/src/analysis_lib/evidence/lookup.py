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
import sqlite3
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from analysis_lib.evidence.store import comparable_of
from analysis_lib.findings.handles import HANDLE_DIGEST_LENGTH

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
    comparable = comparable_of(purl)
    head, version = split_purl_version(comparable)
    found = set()
    for table in ("component", "finding_component", "evidence_subject"):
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
            found.add(row[0])
    return sorted(found)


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


def declarations(conn: sqlite3.Connection, comparables: Sequence[str]) -> Dict[str, List[Dict[str, Any]]]:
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


def projects_named(conn: sqlite3.Connection, name: str) -> List[Dict[str, Any]]:
    """The projects whose token or name is ``name``, exactly."""
    return [
        dict(row)
        for row in conn.execute(
            "SELECT * FROM project WHERE token = ? OR name = ? "
            "ORDER BY repository, project_type, token",
            (name, name),
        )
    ]


def project_rows(
    conn: sqlite3.Connection, unit: Optional[str], project_type: str, token: str
) -> List[Dict[str, Any]]:
    """The project row of one ``(unit, type, token)``."""
    return [
        dict(row)
        for row in conn.execute(
            "SELECT * FROM project WHERE repository = ? AND project_type = ? AND token = ?",
            (unit or "", project_type, token),
        )
    ]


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
    return [found[file] for file in sorted(found)]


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
    return dict(row) if row else None


def purl_type(comparable: str) -> str:
    """The ecosystem of a comparable purl: its type."""
    head = comparable[len("pkg:") :] if comparable.startswith("pkg:") else comparable
    return head.split("/", 1)[0].lower()


def digest_length_ok(digest: str) -> bool:
    """Whether ``digest`` is long enough to name a component."""
    return len(digest) >= HANDLE_DIGEST_LENGTH
