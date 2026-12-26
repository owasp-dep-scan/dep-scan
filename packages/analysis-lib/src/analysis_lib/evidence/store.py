"""The SQLite evidence store, ``evidence.db``.

The store is one SQLite file at the top of the scan directory, built with the
standard library :mod:`sqlite3`. It is derived data: every row comes from a
raw report or a document in the scan directory, and
``depscan store rebuild`` can build the whole database again from the files
the manifest lists. A scan builds it into a temporary file in the same
directory and renames it into place, so a reader sees the previous database
or the complete new one. The journal mode is ``DELETE`` (no WAL side files a
copy could miss) and foreign keys are on. Readers open the file through a
``mode=ro`` URI, so a reader never creates or locks a file it should not.

The database is never the only copy of anything. The table ``artifact`` lists
every slices file and raw report (path relative to the scan directory,
producer, project, kind, size, SHA-256, record count), and every evidence
record names the artifact it came from in its ``source``, which the store
keeps in the ``artifact`` column of the ``evidence`` table. The records
themselves, the components, the findings and the joins between them are
rows. ``evidence.jsonl`` is an export of the ``evidence`` table in the
record format earlier versions wrote, one canonical JSON line per record
sorted by id (:func:`export`); a scan writes it only when asked.

Exact duplicates collapse: the enrichment stage builds the store once per
project type, so the same record can arrive twice. Copies that differ only
in their caveats (one run of a producer hit a timeout or a budget the other
did not report) become one record carrying every caveat of every copy, so no
caveat is lost to whichever copy arrived last. Records whose ids match but
whose other contents differ do not collapse; they keep their identity. The
group's members are ordered by their canonical JSON, the first keeps the
bare id and the ones after it get a ``-2``, ``-3`` suffix, so a rerun
renames the same records the same way and nothing is dropped. The rules are
deterministic, so a rebuild gives the same ids.

Reads stream one row at a time: the reachability engine walks the whole
store once per scan and never needs it in memory at once.

The index file earlier versions wrote (``evidence.index.json``) is gone. Its
``byComponent`` mapping is a query over the ``evidence_subject`` link table
and its ``byFinding`` mapping a query over ``finding_evidence``, with the
same comparable-purl rule, so a reached key and an ``affects`` ref spelled
differently still meet.

SQLite files are not byte-stable across builds. The deterministic form of a
store is its dump: :func:`dump_lines` prints every table's rows in
primary-key order as canonical JSON lines. Two builds from the same files
give identical dumps; tests and real-scan checks compare dumps, never
database bytes.
"""

import contextlib
import json
import os
import sqlite3
import tempfile
import urllib.parse
from contextvars import ContextVar
from dataclasses import replace
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from analysis_lib.evidence import Evidence, EvidenceCaveat

#: The file names of the store, as the scan directory layout names them.
#: ``evidence.db`` is the store; ``evidence.jsonl`` is the export format a
#: scan writes only when ``--export-evidence-jsonl`` asks for it.
EVIDENCE_DB_FILE = "evidence.db"
EVIDENCE_FILE = "evidence.jsonl"

#: Records whose place inside their JSON artifact the store could not
#: compute leave the ``place`` column empty. A JSON pointer is derived for a
#: record whose discriminator is the content hash of the report object it was
#: built from, by hashing every object of the artifact once; artifacts larger
#: than this many bytes are not walked (the raw reports of the research
#: scans stay far below it).
PLACE_WALK_MAX_BYTES = 256 * 1024 * 1024

#: The tables of the store, in the order :func:`dump_lines` prints them.
#: Each entry is ``(name, order-by columns)``; the order by is the table's
#: primary key, so the dump is the deterministic form of the store.
_TABLES: Sequence[Any] = (
    ("scan", ("key",)),
    ("repository", ("name",)),
    ("project", ("repository", "project_type", "token")),
    ("artifact", ("path",)),
    ("component", ("purl", "repository", "project_type", "token")),
    ("evidence", ("id",)),
    ("evidence_subject", ("evidence_id", "purl")),
    ("evidence_location", ("evidence_id", "position")),
    ("evidence_symbol", ("evidence_id", "symbol")),
    ("callstack_frame", ("evidence_id", "position")),
    ("finding", ("finding_key",)),
    ("finding_component", ("finding_key", "purl")),
)

#: The version of the table layout below, written to SQLite's
#: ``user_version``. A store an earlier dep-scan wrote carries 0; a reader
#: refuses a store whose version is higher than the one it knows.
SCHEMA_VERSION = 2

_SCHEMA = """
CREATE TABLE scan (
  key TEXT PRIMARY KEY,
  depscan_version TEXT,
  layout_version TEXT,
  tools TEXT
);
CREATE TABLE repository (
  name TEXT PRIMARY KEY,
  path TEXT,
  remote TEXT,
  "commit" TEXT,
  dirty INTEGER
);
CREATE TABLE project (
  repository TEXT NOT NULL DEFAULT '',
  project_type TEXT NOT NULL,
  token TEXT NOT NULL,
  name TEXT,
  root TEXT,
  bom TEXT,
  success INTEGER,
  reason TEXT,
  PRIMARY KEY (repository, project_type, token)
);
CREATE TABLE artifact (
  path TEXT PRIMARY KEY,
  producer TEXT NOT NULL,
  repository TEXT,
  project_type TEXT,
  token TEXT,
  kind TEXT NOT NULL,
  slice_kind TEXT,
  size INTEGER,
  sha256 TEXT,
  record_count INTEGER
);
CREATE TABLE component (
  purl TEXT NOT NULL,
  comparable TEXT NOT NULL,
  repository TEXT NOT NULL DEFAULT '',
  project_type TEXT,
  token TEXT,
  bom_ref TEXT,
  name TEXT,
  version TEXT,
  scope TEXT,
  PRIMARY KEY (purl, repository, project_type, token)
);
CREATE INDEX idx_component_comparable ON component(comparable);
CREATE TABLE evidence (
  id TEXT PRIMARY KEY,
  producer TEXT NOT NULL,
  producer_version TEXT,
  report_schema_version TEXT,
  kind TEXT NOT NULL,
  polarity TEXT NOT NULL,
  confidence TEXT,
  source TEXT,
  caveats TEXT,
  attributes TEXT,
  project_type TEXT,
  artifact TEXT,
  place TEXT,
  document TEXT NOT NULL
);
CREATE INDEX idx_evidence_producer ON evidence(producer);
CREATE INDEX idx_evidence_kind ON evidence(kind);
CREATE INDEX idx_evidence_artifact ON evidence(artifact);
CREATE TABLE evidence_subject (
  evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
  purl TEXT NOT NULL,
  comparable TEXT NOT NULL,
  bom_ref TEXT,
  PRIMARY KEY (evidence_id, purl)
) WITHOUT ROWID;
CREATE INDEX idx_subject_comparable ON evidence_subject(comparable);
CREATE TABLE evidence_location (
  evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
  position INTEGER NOT NULL,
  file TEXT NOT NULL,
  line INTEGER,
  method TEXT,
  PRIMARY KEY (evidence_id, position)
) WITHOUT ROWID;
CREATE INDEX idx_location_file_line ON evidence_location(file, line);
CREATE TABLE evidence_symbol (
  evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
  symbol TEXT NOT NULL,
  PRIMARY KEY (evidence_id, symbol)
) WITHOUT ROWID;
CREATE INDEX idx_symbol_symbol ON evidence_symbol(symbol);
CREATE TABLE callstack_frame (
  evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
  position INTEGER NOT NULL,
  file TEXT NOT NULL,
  line INTEGER,
  symbol TEXT,
  purl TEXT,
  PRIMARY KEY (evidence_id, position)
) WITHOUT ROWID;
CREATE INDEX idx_frame_file_line ON callstack_frame(file, line);
CREATE INDEX idx_frame_symbol ON callstack_frame(symbol);
CREATE TABLE finding (
  finding_key TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL,
  fingerprint TEXT,
  category TEXT,
  grade TEXT,
  axes TEXT,
  component_purl TEXT
);
CREATE INDEX idx_finding_id ON finding(finding_id);
CREATE TABLE finding_component (
  finding_key TEXT NOT NULL REFERENCES finding(finding_key) ON DELETE CASCADE,
  purl TEXT NOT NULL,
  comparable TEXT NOT NULL,
  PRIMARY KEY (finding_key, purl)
) WITHOUT ROWID;
CREATE INDEX idx_finding_component_comparable ON finding_component(comparable);
CREATE VIEW finding_evidence AS
  SELECT DISTINCT fc.finding_key AS finding_key, es.evidence_id AS evidence_id
  FROM finding_component fc
  JOIN evidence_subject es ON es.comparable = fc.comparable;
"""


def canonical_record(record: Evidence) -> str:
    """The record's canonical JSON: sorted keys, compact separators.

    This is the byte form of every export line and of the ``document``
    column, and the form the collision suffix rule and the duplicate rule
    compare records by.
    """
    return json.dumps(record.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def merge(base: Iterable[Evidence], incoming: Iterable[Evidence]) -> List[Evidence]:
    """The records written so far plus the records of this round.

    Merging only concatenates; :func:`finalize` applies the duplicate,
    caveat and collision rules at build time, so the rules hold for the
    store no matter how many rounds were merged.
    """
    return [*base, *incoming]


def _canonical_without_caveats(record: Evidence) -> str:
    data = record.to_dict()
    data.pop("caveats", None)
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _fold_caveats(copies: List[Evidence]) -> Evidence:
    """One record for copies that differ only in caveats.

    The copies are taken in canonical order; the first copy's caveats keep
    their order and every caveat a later copy adds follows, each once.
    """
    copies = sorted(copies, key=canonical_record)
    caveats = []
    seen = set()
    for record in copies:
        for caveat in record.caveats:
            key = (caveat.kind, caveat.detail)
            if key in seen:
                continue
            seen.add(key)
            caveats.append(caveat)
    if len(caveats) == len(copies[0].caveats):
        return copies[0]
    return replace(copies[0], caveats=caveats)


def finalize(records: Iterable[Evidence]) -> List[Evidence]:
    """The records as the store carries them: deduped, caveats merged,
    collisions suffixed, sorted by id.

    Records with the same id and the same canonical JSON collapse to one.
    Records with the same id that differ only in their caveats become one
    record holding the caveats of all of them. Records with the same id and
    other differences all survive: the group is ordered by canonical JSON,
    the first member keeps the bare id and each later member takes a ``-2``,
    ``-3`` suffix. The rules are deterministic, so a rerun of the same
    records builds the same store.
    """
    seen: Dict[str, Dict[str, List[Evidence]]] = {}
    for record in records:
        group = seen.setdefault(record.id, {})
        group.setdefault(_canonical_without_caveats(record), []).append(record)
    final: List[Evidence] = []
    for record_id, group in seen.items():
        members = sorted(
            (_fold_caveats(copies) for copies in group.values()), key=canonical_record
        )
        final.append(members[0])
        for suffix, record in enumerate(members[1:], start=2):
            final.append(replace(record, id=f"{record_id}-{suffix}"))
    final.sort(key=lambda record: record.id)
    return final


def _ro_uri(path: str) -> str:
    """A read-only ``file:`` URI for ``path``, with the path percent-encoded
    so a directory name with spaces or a question mark still opens."""
    absolute = os.path.abspath(path)
    if os.sep != "/":
        absolute = absolute.replace(os.sep, "/")
    return "file:" + urllib.parse.quote(absolute) + "?mode=ro"


def open_ro(path: str) -> sqlite3.Connection:
    """A read-only connection to the store at ``path``.

    A reader never creates the file, never journals, and never takes a
    write lock: the URI asks SQLite for ``mode=ro``. A missing file raises
    :class:`sqlite3.OperationalError`; callers check :func:`os.path.isfile`
    first when absence is a normal state.
    """
    conn = sqlite3.connect(_ro_uri(path), uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _connect_new(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(_SCHEMA)
    conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
    return conn


def _json_or_none(value: Any) -> Optional[str]:
    if value is None:
        return None
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def comparable_of(purl: str) -> str:
    """The comparable form of a purl, as the findings module defines it.

    The findings module is imported here rather than at module level so the
    two modules can import each other's names in either order as the
    consumers grow.
    """
    from analysis_lib.purls import comparable_purl

    return comparable_purl(purl)


def _symbols_of(record: Evidence) -> List[str]:
    """The symbols a record names: the method of every location and the
    symbol of every witness node, each once, in first-seen order."""
    symbols: List[str] = []
    for location in record.locations:
        method = (location.method or "").strip()
        if method and method not in symbols:
            symbols.append(method)
    for node in record.path or []:
        symbol = (node.symbol or "").strip()
        if symbol and symbol not in symbols:
            symbols.append(symbol)
    return symbols


def _place_map(artifact_path: str) -> Dict[str, str]:
    """The content hash of every object in a JSON artifact, mapped to the
    JSON pointer of the object.

    One walk over the parsed document hashes every object and array node
    the way :func:`analysis_lib.evidence.content_discriminator` does, so a
    record whose discriminator is such a hash points at the exact object it
    was built from. A document that cannot be read or parsed gives an empty
    map: the place is unknown, never invented.
    """
    import hashlib

    try:
        if os.path.getsize(artifact_path) > PLACE_WALK_MAX_BYTES:
            return {}
        with open(artifact_path, encoding="utf-8") as fp:
            document = json.load(fp)
    except (OSError, ValueError, RecursionError):
        return {}

    def encode(value: Any) -> str:
        return json.dumps(value, sort_keys=True, separators=(",", ":"))

    places: Dict[str, str] = {}
    stack: List[Any] = [("", document)]
    while stack:
        pointer, node = stack.pop()
        if isinstance(node, dict):
            digest = hashlib.md5(encode(node).encode("utf-8")).hexdigest()
            places.setdefault(digest, pointer or "")
            for key, value in node.items():
                stack.append((f"{pointer}/{key}" if pointer else f"/{key}", value))
        elif isinstance(node, list):
            digest = hashlib.md5(encode(node).encode("utf-8")).hexdigest()
            places.setdefault(digest, pointer or "")
            for index, value in enumerate(node):
                stack.append((f"{pointer}/{index}", value))
        # Scalars are not the objects records are built from.
    return places


def _finding_key(finding: Dict[str, Any]) -> str:
    """The key a finding's rows and evidence joins use: the finding id and
    its first component purl joined by one space, so two versions of one
    package (who share a fingerprint) keep separate entries. A finding
    without components is keyed by its bare id."""
    finding_id = str(finding.get("id") or "")
    purls = [str(purl) for purl in finding.get("components") or [] if str(purl).strip()]
    return f"{finding_id} {purls[0]}" if purls else finding_id


def build(
    path: str,
    records: Iterable[Evidence],
    *,
    scan: Optional[Dict[str, Any]] = None,
    repositories: Iterable[Dict[str, Any]] = (),
    projects: Iterable[Dict[str, Any]] = (),
    artifacts: Iterable[Dict[str, Any]] = (),
    components: Iterable[Dict[str, Any]] = (),
    findings: Iterable[Dict[str, Any]] = (),
    places: bool = True,
) -> int:
    """Build the store at ``path`` from the given rows and return how many
    evidence records were written.

    ``places`` False leaves the ``place`` column empty without reading the
    artifacts: the scan's per-type builds only feed the reachability engine,
    and its final build fills the column.

    The file is created (with its parent directories) even for an empty
    record set, so a scan with no reachability evidence still produces the
    uniform layout. The database is built into a temporary file in the
    target's directory and renamed into place, so a reader sees the previous
    store or the complete new one; a failure part-way removes the temporary
    file and leaves the previous store intact.

    ``scan`` is the one ``scan`` row's values (depscan version, layout
    version, the run's times, the tool versions). ``repositories`` are the
    units a workspace scan ran (name, path, remote, commit, dirty); a scan
    of one repository or a plain tree writes none, and its project rows
    carry the empty repository, which is the no-unit value everywhere a
    column names one. ``projects`` are the per-project entries of
    ``depscan-projects.json``. ``artifacts`` are the scan directory's raw
    files (path relative to the scan directory, producer, unit, project
    type, token, slices kind, size, SHA-256); the record count of each
    artifact is derived here from the records. ``components`` are the BOM
    components (purl, bom-ref, name, version, scope, unit, project). Each
    record's ``source`` names its artifact by the artifact table's path when
    one matches, and its project columns follow that artifact's.
    """
    final = finalize(records)
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = tempfile.NamedTemporaryFile(
        suffix=".tmp",
        dir=directory,
        prefix=os.path.basename(path) + ".",
        delete=False,
    )
    tmp.close()
    try:
        conn = _connect_new(tmp.name)
        try:
            artifact_rows = [dict(entry) for entry in artifacts]
            artifacts_by_path = {str(entry.get("path")): entry for entry in artifact_rows}
            places_cache: Dict[str, Dict[str, str]] = {}

            def place_of(record: Evidence) -> Optional[str]:
                """The place of the record inside its artifact, as a JSON
                pointer.

                The store derives it for a record whose discriminator is the
                content hash of its report object, by hashing every object
                of the artifact once. Records whose producer named its own
                discriminator, and records a join synthesized, carry no
                place: unknown, never invented. A line-oriented artifact
                would carry line numbers; no producer writes one today, and
                the record's own ``place`` marker is honoured when it has
                one.
                """
                marker = getattr(record, "place", None)
                if marker:
                    return str(marker)
                if not places:
                    return None
                source = record.source
                discriminator = record.discriminator
                if not source or not discriminator:
                    return None
                pointers = places_cache.get(source)
                if pointers is None:
                    full = os.path.join(directory, source)
                    pointers = _place_map(full) if os.path.isfile(full) else {}
                    places_cache[source] = pointers
                return pointers.get(discriminator)

            with conn:
                scan_row = dict(scan or {})
                conn.execute(
                    "INSERT OR REPLACE INTO scan VALUES (?, ?, ?, ?)",
                    (
                        "scan",
                        scan_row.get("depscan_version"),
                        scan_row.get("layout_version"),
                        _json_or_none(scan_row.get("tools")),
                    ),
                )
                for repository in repositories:
                    name = str(repository.get("name") or "")
                    if not name:
                        continue
                    conn.execute(
                        "INSERT OR REPLACE INTO repository VALUES (?, ?, ?, ?, ?)",
                        (
                            name,
                            repository.get("path"),
                            repository.get("remote"),
                            repository.get("commit"),
                            1 if repository.get("dirty") else 0,
                        ),
                    )
                for project in projects:
                    conn.execute(
                        "INSERT OR REPLACE INTO project VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            str(project.get("repository") or ""),
                            str(project.get("project_type") or ""),
                            str(project.get("token") or "root"),
                            project.get("name"),
                            project.get("root"),
                            project.get("bom"),
                            1 if project.get("success") else 0,
                            project.get("reason"),
                        ),
                    )
                for entry in artifact_rows:
                    conn.execute(
                        "INSERT OR REPLACE INTO artifact VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            str(entry.get("path")),
                            str(entry.get("producer") or "unknown"),
                            entry.get("repository"),
                            entry.get("project_type"),
                            entry.get("token"),
                            str(entry.get("kind") or "raw-report"),
                            entry.get("slice_kind"),
                            entry.get("size"),
                            entry.get("sha256"),
                            entry.get("record_count"),
                        ),
                    )
                for component in components:
                    purl = str(component.get("purl") or "")
                    if not purl:
                        continue
                    conn.execute(
                        "INSERT OR REPLACE INTO component VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            purl,
                            component.get("comparable") or comparable_of(purl),
                            str(component.get("repository") or ""),
                            component.get("project_type"),
                            component.get("token"),
                            component.get("bom_ref"),
                            component.get("name"),
                            component.get("version"),
                            component.get("scope"),
                        ),
                    )
                for record in final:
                    artifact = artifacts_by_path.get(record.source) if record.source else None
                    conn.execute(
                        "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            record.id,
                            record.producer.name,
                            record.producer.version,
                            record.producer.report_schema_version,
                            record.kind,
                            record.polarity,
                            record.confidence,
                            record.source,
                            _json_or_none([caveat.to_dict() for caveat in record.caveats]),
                            _json_or_none(record.attributes),
                            (artifact or {}).get("project_type"),
                            record.source or None,
                            place_of(record),
                            canonical_record(record),
                        ),
                    )
                    bom_ref = record.subject.component_ref
                    for purl in record.subject.purls:
                        conn.execute(
                            "INSERT OR REPLACE INTO evidence_subject VALUES (?, ?, ?, ?)",
                            (record.id, purl, comparable_of(purl), bom_ref),
                        )
                    for position, location in enumerate(record.locations):
                        conn.execute(
                            "INSERT INTO evidence_location VALUES (?, ?, ?, ?, ?)",
                            (
                                record.id,
                                position,
                                location.file,
                                location.line,
                                location.method,
                            ),
                        )
                    for symbol in _symbols_of(record):
                        conn.execute(
                            "INSERT OR REPLACE INTO evidence_symbol VALUES (?, ?)",
                            (record.id, symbol),
                        )
                    for position, node in enumerate(record.path or []):
                        purls = record.subject.purls
                        conn.execute(
                            "INSERT INTO callstack_frame VALUES (?, ?, ?, ?, ?, ?)",
                            (
                                record.id,
                                position,
                                node.file or "",
                                node.line,
                                node.symbol or node.method,
                                purls[0] if len(purls) == 1 else None,
                            ),
                        )
                insert_findings(conn, findings)
                counts: Dict[str, int] = {}
                for row in conn.execute(
                    "SELECT artifact, COUNT(*) AS n FROM evidence WHERE artifact IS NOT NULL "
                    "GROUP BY artifact"
                ):
                    counts[row["artifact"]] = row["n"]
                for artifact_path, count in counts.items():
                    conn.execute(
                        "UPDATE artifact SET record_count = ? WHERE path = ?",
                        (count, artifact_path),
                    )
        finally:
            conn.close()
        os.replace(tmp.name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp.name)
        raise
    return len(final)


def insert_findings(conn: sqlite3.Connection, findings: Iterable[Dict[str, Any]]) -> None:
    """Write the ``finding`` and ``finding_component`` rows of the given
    finding documents into an open store connection.

    Each finding keeps its id, fingerprint (its own when it states one, its
    id otherwise: the id carries the line-free fingerprint), category, grade,
    the four exploitability axes and its first component purl. Every
    component purl of the finding gets a ``finding_component`` row with its
    comparable form, and the ``finding_evidence`` view joins those rows to
    ``evidence_subject`` on that form: the join the removed index served,
    computed at read time instead of stored once per record and finding. A
    finding whose components match nothing joins no record, so the store
    says explicitly that no record backs it.
    """
    with conn:
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            finding_id = str(finding.get("id") or "")
            if not finding_id:
                continue
            key = _finding_key(finding)
            purls = [str(purl) for purl in finding.get("components") or [] if str(purl).strip()]
            exploitability = finding.get("exploitability")
            axes = None
            grade = None
            if isinstance(exploitability, dict):
                grade = exploitability.get("grade")
                axes = exploitability.get("axes")
            conn.execute(
                "INSERT OR REPLACE INTO finding VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    key,
                    finding_id,
                    str(finding.get("fingerprint") or finding_id),
                    finding.get("category"),
                    grade,
                    _json_or_none(axes),
                    purls[0] if purls else None,
                ),
            )
            for purl in purls:
                conn.execute(
                    "INSERT OR REPLACE INTO finding_component VALUES (?, ?, ?)",
                    (key, purl, comparable_of(purl)),
                )


def iter_records(path: str) -> Iterator[Evidence]:
    """Yield the records of the store one row at a time, in id order.

    The connection is read-only and closed when the iteration ends or is
    abandoned. The records are never materialized: a caller that stops
    iterating has read no further rows.
    """
    conn = open_ro(path)
    try:
        cursor = conn.execute("SELECT document FROM evidence ORDER BY id")
        cursor.arraysize = 256
        while rows := cursor.fetchmany():
            for row in rows:
                yield Evidence.from_dict(json.loads(row["document"]))
    finally:
        conn.close()


#: The stores already read inside :func:`shared_reads`, by path and file
#: identity, or None outside of it.
_SHARED_READS: ContextVar[Optional[Dict[Tuple[Any, ...], List[Evidence]]]] = ContextVar(
    "evidence_store_shared_reads", default=None
)


@contextlib.contextmanager
def shared_reads() -> Iterator[None]:
    """Let every :func:`read` of an unchanged store inside the block share
    one set of records.

    Several report sections read the same finished store, and decoding a
    large one takes many seconds. The records are shared, not copied, so
    code inside the block must not change them. A store that was rebuilt in
    the meantime is read again, and the records are released when the
    outermost block ends.
    """
    if _SHARED_READS.get() is not None:
        yield
        return
    token = _SHARED_READS.set({})
    try:
        yield
    finally:
        _SHARED_READS.reset(token)


def read(path: str) -> List[Evidence]:
    """Every record of the store, in id order.

    The list belongs to the caller. Inside :func:`shared_reads` the records
    in it are shared with the other readers.
    """
    shared = _SHARED_READS.get()
    if shared is None:
        return list(iter_records(path))
    try:
        stat = os.stat(path)
    except OSError:
        return list(iter_records(path))
    key = (os.path.abspath(path), stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_size)
    if key not in shared:
        shared[key] = list(iter_records(path))
    return list(shared[key])


def export(db_path: str, out_path: str) -> int:
    """Write ``evidence.jsonl`` from the store and return how many records
    were written.

    One canonical JSON line per record, sorted by id, UTF-8, line feeds on
    every platform: the export of the same records is byte-identical to what
    the earlier versions wrote directly.
    """
    directory = os.path.dirname(os.path.abspath(out_path))
    os.makedirs(directory, exist_ok=True)
    tmp = tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        newline="\n",
        dir=directory,
        prefix=os.path.basename(out_path) + ".",
        suffix=".tmp",
        delete=False,
    )
    try:
        written = 0
        conn = open_ro(db_path)
        try:
            with tmp as fp:
                cursor = conn.execute("SELECT document FROM evidence ORDER BY id")
                cursor.arraysize = 256
                while rows := cursor.fetchmany():
                    for row in rows:
                        fp.write(row["document"] + "\n")
                        written += 1
        finally:
            conn.close()
        os.replace(tmp.name, out_path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp.name)
        raise
    return written


def dump_lines(db_path: str) -> Iterator[str]:
    """Yield every table's rows in primary-key order as canonical JSON
    lines, one object per row with the table and the row named.

    SQLite files are not byte-stable across builds; this dump is the
    deterministic form two builds of the same rows share.
    """
    conn = open_ro(db_path)
    try:
        for table, order_by in _TABLES:
            columns = [row[1] for row in conn.execute(f"PRAGMA table_info({table})")]
            order = ", ".join(f'"{name}"' for name in order_by)
            for row in conn.execute(f"SELECT * FROM {table} ORDER BY {order}"):
                values = {name: row[index] for index, name in enumerate(columns)}
                yield json.dumps(
                    {"table": table, "row": values},
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                )
    finally:
        conn.close()


def dump(db_path: str) -> str:
    """The whole dump as one string, lines ending with a line feed."""
    return "".join(line + "\n" for line in dump_lines(db_path))


__all__ = [
    "EVIDENCE_DB_FILE",
    "EVIDENCE_FILE",
    "PLACE_WALK_MAX_BYTES",
    "Evidence",
    "EvidenceCaveat",
    "build",
    "canonical_record",
    "dump",
    "dump_lines",
    "export",
    "finalize",
    "insert_findings",
    "iter_records",
    "merge",
    "open_ro",
    "read",
]
