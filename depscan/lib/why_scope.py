"""The ``why`` views of a whole piece of software: a project, a unit, the scan.

These answer the first question one asks of software: what is it made of.
The view reports the ecosystems and project types, the declared components
against those with usage evidence (with the reasons usage was not looked for),
the entry points the scan knows, the producers that ran and what each could
not assess, the findings by grade and reach, and, for a unit, the repository
facts.

A number names how it was counted: each count carries the table or document
it came from, and the samples beside it carry record ids. The document does
not model threats or draw architecture; it is the factual base those would
be built on.
"""

import json
import sqlite3
from typing import Any, Dict, List, Optional, Sequence, Tuple

from analysis_lib.evidence import lookup
from analysis_lib.findings import handles

from depscan.lib import scan_directory, scan_facts
from depscan.lib.projects import OUTSIDE_PROJECTS_NAME
from depscan.lib.why import (
    Context,
    count_by,
    grade_of,
    listing,
    reach_of,
    top_findings,
)

#: At most this many project BOMs are read for the executables a BOM
#: records; the document says how many were not.
MAX_BOMS_READ = 25

#: At most this many OpenAPI documents are read for routes.
MAX_OPENAPI_READ = 10

_HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")

#: The component properties that say a package ships an executable.
_BINARY_PROPERTIES = ("cdx:npm:bin", "cdx:npm:has_binary", "cdx:npm:binaryDownload")

#: BOM component types that name an executable or a binary file.
_BINARY_TYPES = ("application", "file", "device-driver", "firmware")


class Scope:
    """The part of a scan a view is about: the whole scan, one unit, or one
    project; the SQL fragments that select it in each table."""

    def __init__(
        self,
        kind: str,
        unit: Optional[str] = None,
        project: Optional[Tuple[str, str]] = None,
    ):
        self.kind = kind
        self.unit = unit
        self.project = project

    def where(self, repository: str, project_type: str, token: str) -> Tuple[str, List[Any]]:
        """A clause selecting this scope over three columns, and its
        parameters; the empty clause for the whole scan."""
        clauses: List[str] = []
        params: List[Any] = []
        if self.unit is not None:
            clauses.append(f"COALESCE({repository}, '') = ?")
            params.append(self.unit)
        if self.project is not None:
            clauses.append(f"{project_type} = ? AND {token} = ?")
            params += list(self.project)
        return (" AND ".join(clauses) if clauses else "1 = 1"), params

    def artifact_where(self, alias: str = "a") -> Tuple[str, List[Any]]:
        """A clause selecting the artifacts of this scope.

        An artifact an analyzer wrote under ``analysis/`` is not filed under
        a unit, so it carries no repository. In a unit's scope it belongs to
        the unit when it is the artifact of one of the unit's projects: the
        token of a project names its directory below the scanned tree, so two
        units never share one."""
        prefix = f"{alias}." if alias else ""
        if self.unit is None:
            return self.where(f"{prefix}repository", f"{prefix}project_type", f"{prefix}token")
        clauses = [
            f"(COALESCE({prefix}repository, '') = ? OR (COALESCE({prefix}repository, '') = '' "
            "AND EXISTS (SELECT 1 FROM project p WHERE p.repository = ? "
            f"AND p.project_type = {prefix}project_type AND p.token = {prefix}token)))"
        ]
        params: List[Any] = [self.unit, self.unit]
        if self.project is not None:
            clauses.append(f"{prefix}project_type = ? AND {prefix}token = ?")
            params += list(self.project)
        return " AND ".join(clauses), params

    def holds_finding(self, where: Any) -> bool:
        """Whether a finding's placement puts it in this scope."""
        if self.project is not None:
            key = (self.unit or "", self.project[0], self.project[1])
            return key in where.projects
        if self.unit is not None:
            return self.unit in where.units
        return True


def _ecosystems(conn: sqlite3.Connection, scope: Scope) -> List[Dict[str, Any]]:
    clause, params = scope.where("repository", "project_type", "token")
    rows = conn.execute(
        "SELECT substr(comparable, 5, instr(substr(comparable, 5), '/') - 1) AS ecosystem, "
        "COUNT(DISTINCT comparable) AS components FROM component "
        f"WHERE {clause} GROUP BY ecosystem ORDER BY components DESC, ecosystem",
        params,
    ).fetchall()
    return [
        {"ecosystem": row["ecosystem"] or "unknown", "components": row["components"]}
        for row in rows
    ]


def _project_types(conn: sqlite3.Connection, scope: Scope) -> List[Dict[str, Any]]:
    clause, params = scope.where("repository", "project_type", "token")
    rows = conn.execute(
        "SELECT project_type, COUNT(*) AS projects, SUM(CASE WHEN success = 1 THEN 1 ELSE 0 END) "
        f"AS assessed FROM {lookup.ALL_PROJECTS} AS project WHERE ({clause}) "
        "AND name IS NOT ? GROUP BY project_type ORDER BY project_type",
        [*params, OUTSIDE_PROJECTS_NAME],
    ).fetchall()
    return [
        {
            "projectType": r["project_type"],
            "projects": r["projects"],
            "assessed": r["assessed"] or 0,
        }
        for r in rows
    ]


def _usage(conn: sqlite3.Connection, scope: Scope, limit: int) -> Dict[str, Any]:
    """Declared components against those with usage evidence and those with
    located evidence, per project type, with a sample of the records that
    prove the usage.

    Usage evidence is an occurrence or call-stack record about the component
    from a project of the scope, the BOM producer's own statement that it
    found the package used. Located evidence is any record of a kind that
    places a package at a source line (occurrences, usages, call sites, call
    stacks, reached flows), from any producer."""
    clause, params = scope.where("c.repository", "c.project_type", "c.token")
    declared = conn.execute(
        f"SELECT COUNT(DISTINCT c.comparable) FROM component c WHERE {clause}", params
    ).fetchone()[0]
    presence = lookup.PRESENCE_KINDS
    sites = lookup.USAGE_SITE_KINDS
    # An artifact an analyzer wrote carries no repository; its project type
    # and token, which name the project's directory, say whose it is.
    same_project = (
        "COALESCE(a.repository, '') IN ('', c.repository) AND a.project_type = c.project_type "
        "AND a.token = c.token"
    )
    used = (
        "EXISTS (SELECT 1 FROM evidence_subject es JOIN evidence e ON e.id = es.evidence_id "
        "JOIN artifact a ON a.path = e.artifact WHERE es.comparable = c.comparable "
        f"AND e.kind IN ({', '.join('?' * len(presence))}) AND {same_project})"
    )
    located = (
        "EXISTS (SELECT 1 FROM evidence_subject es JOIN evidence e ON e.id = es.evidence_id "
        "JOIN artifact a ON a.path = e.artifact "
        "JOIN evidence_location l ON l.evidence_id = e.id "
        f"WHERE es.comparable = c.comparable AND e.kind IN ({', '.join('?' * len(sites))}) "
        f"AND {same_project})"
    )
    per_type = conn.execute(
        "SELECT c.project_type AS project_type, COUNT(DISTINCT c.comparable) AS declared, "
        f"COUNT(DISTINCT CASE WHEN {used} THEN c.comparable END) AS used, "
        f"COUNT(DISTINCT CASE WHEN {located} THEN c.comparable END) AS located "
        f"FROM component c WHERE {clause} GROUP BY c.project_type ORDER BY c.project_type",
        [*presence, *sites, *params],
    ).fetchall()
    clause_a, params_a = scope.artifact_where("a")
    records = {
        row["project_type"]: row["n"]
        for row in conn.execute(
            "SELECT a.project_type AS project_type, COUNT(*) AS n FROM evidence e "
            "JOIN artifact a ON a.path = e.artifact "
            f"WHERE e.kind IN ({', '.join('?' * len(presence))}) AND {clause_a} "
            "GROUP BY a.project_type",
            [*presence, *params_a],
        )
    }
    sample = conn.execute(
        "SELECT c.comparable AS comparable, MIN(c.purl) AS purl, MIN(e.id) AS record "
        "FROM component c JOIN evidence_subject es ON es.comparable = c.comparable "
        "JOIN evidence e ON e.id = es.evidence_id JOIN artifact a ON a.path = e.artifact "
        f"WHERE {clause} AND e.kind IN ({', '.join('?' * len(presence))}) AND {same_project} "
        "GROUP BY c.comparable ORDER BY c.comparable LIMIT ?",
        [*params, *presence, limit],
    ).fetchall()
    return {
        "declared": int(declared),
        "withUsageEvidence": sum(row["used"] for row in per_type),
        "withLocatedEvidence": sum(row["located"] for row in per_type),
        "byProjectType": [
            {
                "projectType": row["project_type"],
                "declared": row["declared"],
                "withUsageEvidence": row["used"],
                "withLocatedEvidence": row["located"],
                "usageRecords": records.get(row["project_type"], 0),
            }
            for row in per_type
        ],
        "sample": [
            {
                "handle": handles.component_handle_of_comparable(row["comparable"]),
                "purl": row["purl"],
                "evidence": row["record"],
            }
            for row in sample
        ],
        "from": (
            "evidence.db: component rows of the scope against the records about them from "
            "projects of the scope; usage evidence is an occurrence or call-stack record"
        ),
    }


def _analyzers(ctx: Context, types: Sequence[str]) -> List[Dict[str, Any]]:
    """The analyzers the manifest records for the project types in scope,
    one entry per analyzer and type, with what it could not assess.

    A manifest of this version lists every analyzer run in its
    ``analyzers`` entries, blint's binary review included, and they are
    read as they stand. A manifest written before the entries existed, or
    one that lists none, is read from its stages: the enrichment stage's analyzer rows and the
    stages that ran one analyzer each."""
    wanted = set(types)
    manifest = ctx.result.manifest or {}
    recorded = manifest.get("analyzers")
    entries: List[Dict[str, Any]] = []
    if isinstance(recorded, list) and recorded:
        for analyzer in recorded:
            if not isinstance(analyzer, dict):
                continue
            project_type = analyzer.get("projectType")
            if wanted and project_type and project_type not in wanted:
                continue
            entries.append(
                {
                    "name": analyzer.get("name"),
                    "projectType": project_type,
                    "capability": analyzer.get("capability"),
                    "status": analyzer.get("status"),
                    "reason": analyzer.get("reason"),
                    "caveats": len(analyzer.get("caveats") or []),
                }
            )
        return entries
    for stage in manifest.get("stages") or []:
        project_type = stage.get("projectType")
        if wanted and project_type and project_type not in wanted:
            continue
        name = stage.get("name")
        if name == "enrichment":
            for analyzer in stage.get("analyzers") or []:
                if isinstance(analyzer, dict):
                    entries.append(
                        {
                            "name": analyzer.get("name"),
                            "projectType": project_type,
                            "capability": analyzer.get("capability"),
                            "status": analyzer.get("status"),
                            "reason": analyzer.get("reason"),
                            "caveats": len(analyzer.get("caveats") or []),
                        }
                    )
        elif name in ("licenses", "risk", "binary-review", "matching"):
            entries.append(
                {
                    "name": {
                        "licenses": "license",
                        "risk": "cdx-audit",
                        "binary-review": "blint",
                        "matching": "vdb",
                    }.get(name, name),
                    "projectType": project_type,
                    "capability": (stage.get("capabilities") or [None])[0],
                    "status": stage.get("status"),
                    "reason": stage.get("reason"),
                    "caveats": len(stage.get("notAssessed") or []),
                }
            )
    return entries


def _producer_records(conn: sqlite3.Connection, scope: Scope) -> List[Dict[str, Any]]:
    clause, params = scope.artifact_where("a")
    rows = conn.execute(
        "SELECT e.producer AS producer, COUNT(*) AS records FROM evidence e "
        f"JOIN artifact a ON a.path = e.artifact WHERE {clause} "
        "GROUP BY e.producer ORDER BY records DESC, e.producer",
        params,
    ).fetchall()
    return [{"producer": r["producer"], "records": r["records"]} for r in rows]


def _not_assessed_projects(conn: sqlite3.Connection, scope: Scope, limit: int) -> Dict[str, Any]:
    """The projects of the scope that were listed and not assessed, or were
    assessed with a stated gap, each with its reason."""
    clause, params = scope.where("repository", "project_type", "token")
    total = conn.execute(
        f"SELECT COUNT(*) FROM project WHERE {clause} AND (success = 0 OR reason IS NOT NULL)",
        params,
    ).fetchone()[0]
    rows = conn.execute(
        "SELECT repository, project_type, token, success, reason FROM project "
        f"WHERE {clause} AND (success = 0 OR reason IS NOT NULL) "
        "ORDER BY success, repository, project_type, token LIMIT ?",
        [*params, limit],
    ).fetchall()
    return listing(
        [
            {
                "handle": handles.project_handle(
                    row["repository"] or None, row["project_type"], row["token"]
                ),
                "assessed": bool(row["success"]),
                "reason": row["reason"],
            }
            for row in rows
        ],
        total,
        "evidence.db: project rows that were not assessed or carry a stated gap",
    )


def _entry_points(ctx: Context, scope: Scope) -> Dict[str, Any]:
    conn = ctx.conn
    assert conn is not None
    clause, params = scope.artifact_where("a")
    total = conn.execute(
        "SELECT COUNT(*) FROM evidence e JOIN artifact a ON a.path = e.artifact "
        f"WHERE e.kind = 'entry-point' AND {clause}",
        params,
    ).fetchone()[0]
    rows = conn.execute(
        "SELECT e.id AS id, e.producer AS producer, e.attributes AS attributes, "
        "l.file AS file, l.line AS line FROM evidence e JOIN artifact a ON a.path = e.artifact "
        "LEFT JOIN evidence_location l ON l.evidence_id = e.id AND l.position = 0 "
        f"WHERE e.kind = 'entry-point' AND {clause} ORDER BY e.id LIMIT ?",
        [*params, ctx.limit],
    ).fetchall()
    routes = []
    for row in rows:
        attributes: Dict[str, Any] = {}
        if row["attributes"]:
            try:
                attributes = json.loads(row["attributes"])
            except ValueError:
                attributes = {}
        routes.append(
            {
                "route": attributes.get("route") or attributes.get("endpoint"),
                "exposure": attributes.get("exposure"),
                "kind": attributes.get("kind"),
                "producer": row["producer"],
                "file": row["file"],
                "line": row["line"],
                "evidence": row["id"],
            }
        )
    document = {
        "records": listing(
            routes, total, "evidence.db: entry-point records of the scope (dosai and atom)"
        ),
        "openapi": _openapi(ctx, scope),
    }
    return document


def _openapi(ctx: Context, scope: Scope) -> Dict[str, Any]:
    conn = ctx.conn
    assert conn is not None
    clause, params = scope.artifact_where("a")
    rows = conn.execute(
        "SELECT a.path AS path FROM artifact a "
        f"WHERE a.kind = 'openapi' AND {clause} ORDER BY a.path",
        params,
    ).fetchall()
    routes: List[Dict[str, Any]] = []
    operations = 0
    read = 0
    unreadable = 0
    for row in rows[:MAX_OPENAPI_READ]:
        try:
            path = scan_directory.output_path(ctx.reports_dir, row["path"])
            with scan_directory.open_confined(path) as handle:
                document = json.load(handle)
        except (OSError, ValueError):
            unreadable += 1
            continue
        read += 1
        paths = document.get("paths") if isinstance(document, dict) else None
        for route, item in (paths or {}).items() if isinstance(paths, dict) else []:
            methods = [m.upper() for m in _HTTP_METHODS if isinstance(item, dict) and m in item]
            operations += len(methods) or 1
            if len(routes) < ctx.limit:
                routes.append({"route": route, "methods": methods, "document": row["path"]})
    if len(rows) > MAX_OPENAPI_READ:
        ctx.note(
            "the routes of every OpenAPI document",
            f"{len(rows) - MAX_OPENAPI_READ} of {len(rows)} OpenAPI documents were not read",
        )
    if unreadable:
        ctx.note(
            "the routes of an OpenAPI document", f"{unreadable} document(s) could not be read"
        )
    return {
        "documents": len(rows),
        "documentsRead": read,
        "operations": operations,
        "routes": listing(routes, operations, "the scope's openapi.json documents under slices/"),
    }


def _executables(ctx: Context, scope: Scope) -> Dict[str, Any]:
    """The executables and binaries the scope's BOMs record: components that
    state they ship one (``cdx:npm:bin`` and its kin) and components the BOM
    types as an application or a file, apart from the project's own root.
    At most :data:`MAX_BOMS_READ` BOMs are read."""
    conn = ctx.conn
    assert conn is not None
    clause, params = scope.where("repository", "project_type", "token")
    projects = conn.execute(
        f"SELECT repository, project_type, token, root, bom FROM {lookup.ALL_PROJECTS} AS project WHERE {clause} "
        "AND success = 1 AND bom IS NOT NULL ORDER BY repository, project_type, token",
        params,
    ).fetchall()
    found: List[Dict[str, Any]] = []
    total = 0
    read = 0
    for row in projects[:MAX_BOMS_READ]:
        try:
            path = scan_directory.output_path(ctx.reports_dir, row["bom"])
            with scan_directory.open_confined(path) as handle:
                document = json.load(handle)
        except (OSError, ValueError):
            continue
        if not isinstance(document, dict):
            continue
        read += 1
        metadata = document.get("metadata") if isinstance(document.get("metadata"), dict) else {}
        root_component = metadata.get("component")
        root = root_component.get("bom-ref") if isinstance(root_component, dict) else None
        components = document.get("components")
        for component in components if isinstance(components, list) else []:
            if not isinstance(component, dict) or component.get("bom-ref") == root:
                continue
            properties = component.get("properties")
            names = [
                prop.get("name")
                for prop in (properties if isinstance(properties, list) else [])
                if isinstance(prop, dict) and prop.get("name") in _BINARY_PROPERTIES
            ]
            typed = component.get("type") in _BINARY_TYPES
            if not (names or typed):
                continue
            total += 1
            if len(found) < ctx.limit:
                found.append(
                    {
                        "purl": component.get("purl") or component.get("name"),
                        "type": component.get("type"),
                        "recorded": names or [f"type {component.get('type')}"],
                        "project": handles.project_handle(
                            row["repository"] or None, row["project_type"], row["token"]
                        ),
                    }
                )
    if len(projects) > MAX_BOMS_READ:
        ctx.note(
            "the executables the BOMs record",
            f"{len(projects) - MAX_BOMS_READ} of {len(projects)} project BOMs were not read",
        )
    result = listing(
        found,
        total,
        f"the scope's project BOMs ({read} of {len(projects)} read): components that state they "
        "ship an executable or are typed application, file, device-driver or firmware",
    )
    result["bomsRead"] = read
    result["bomsInScope"] = len(projects)
    return result


def _findings_view(ctx: Context, scope: Scope, limit: int) -> Dict[str, Any]:
    in_scope = [f for f, where in ctx.placed_findings() if scope.holds_finding(where)]
    if ctx.placement() is None and (scope.unit is not None or scope.project is not None):
        ctx.note("the findings of the scope", ctx.store_reason or "no placement could be built")
    reached = [f for f in in_scope if reach_of(f) in ("proven", "likely")]
    return {
        "total": len(in_scope),
        "byGrade": count_by(in_scope, grade_of),
        "byReach": count_by(in_scope, reach_of),
        "reached": len(reached),
        "reachedByGrade": count_by(reached, grade_of),
        "top": top_findings(in_scope, limit, "findings of the scan placed in the scope"),
        "from": (
            "depscan.findings.json, placed by the file a finding names inside a unit, else by "
            "the components the scope's BOMs declare"
        ),
    }


def _scope_body(ctx: Context, scope: Scope) -> Dict[str, Any]:
    if not ctx.need_store("what the software is made of"):
        return {"findings": _findings_view(ctx, scope, ctx.limit)}
    conn = ctx.db()
    types = [row["projectType"] for row in _project_types(conn, scope)]
    body: Dict[str, Any] = {
        "ecosystems": _ecosystems(conn, scope),
        "projectTypes": _project_types(conn, scope),
        "components": _usage(conn, scope, ctx.limit),
        "entryPoints": _entry_points(ctx, scope),
        "executables": _executables(ctx, scope),
        "producers": {
            "stages": _analyzers(ctx, types),
            "records": _producer_records(conn, scope),
        },
        "notAssessedProjects": _not_assessed_projects(conn, scope, ctx.limit),
        "findings": _findings_view(ctx, scope, ctx.limit),
    }
    _state_usage_gaps(ctx, body)
    return body


def _state_usage_gaps(ctx: Context, body: Dict[str, Any]) -> None:
    """Where a project type declares components and no record shows any of
    them used, say why that is: either an analyzer that reads usage did not
    complete (with its reason), or the BOM producer recorded no usage
    record for the type at all, so usage was not measured from the BOM,
    or records exist and none names these components."""
    stages = body["producers"]["stages"]
    for row in body["components"]["byProjectType"]:
        if not row["declared"] or row["withUsageEvidence"]:
            continue
        kind = row["projectType"]
        incomplete = [
            f"{s['name']}: {s.get('reason') or s['status']}"
            for s in stages
            if s["projectType"] == kind
            and s.get("capability") == "reachability"
            and s.get("status") != "completed"
        ]
        if incomplete:
            cause = "usage was not looked for: " + "; ".join(incomplete)
        elif not row["usageRecords"]:
            cause = (
                "the BOM producer recorded no occurrence or call-stack record for any "
                f"{kind} project, so usage of {kind} packages was not measured from the BOM"
            )
        else:
            cause = "records exist for the type and none of them names these components"
        located = (
            f"; {row['withLocatedEvidence']} have a located record from another producer"
            if row["withLocatedEvidence"]
            else ""
        )
        ctx.note(
            f"usage of the {kind} components",
            f"none of the {row['declared']} declared {kind} components has a usage record: "
            f"{cause}{located}",
        )


def _project_facts(ctx: Context, scope: Scope) -> Optional[Dict[str, Any]]:
    conn = ctx.conn
    if conn is None or scope.project is None:
        return None
    rows = lookup.project_rows(conn, scope.unit or None, scope.project[0], scope.project[1])
    if not rows:
        return None
    row = rows[0]
    bom_ref = None
    phases: List[str] = []
    if row.get("bom"):
        try:
            index = scan_facts.bom_index(scan_directory.output_path(ctx.reports_dir, row["bom"]))
        except ValueError:
            index = None
        if index is not None:
            phases = index.phases
            bom_ref = index.root_ref
    return {
        "name": row.get("name"),
        "directory": row.get("root"),
        "bom": row.get("bom"),
        "assessed": bool(row.get("success")),
        "reason": row.get("reason"),
        "phases": phases,
        "rootComponent": bom_ref,
    }


def why_project(ctx: Context, candidate: Dict[str, Any]) -> Dict[str, Any]:
    unit = candidate.get("unit") or None
    scope = Scope(
        "project", unit=unit or "", project=(candidate["projectType"], candidate["token"])
    )
    document: Dict[str, Any] = {
        "project": {
            "handle": candidate["handle"],
            "unit": unit,
            "projectType": candidate["projectType"],
            "token": candidate["token"],
            **(_project_facts(ctx, scope) or {}),
        }
    }
    document.update(_scope_body(ctx, scope))
    if document["project"].get("assessed") is False:
        # The scan listed the project and did not read it (a fixture, a
        # failed inventory): its zeros are not measurements, and the stages
        # of its type ran for other projects.
        reason = document["project"].get("reason") or "the scan did not assess it"
        if isinstance(document.get("producers"), dict):
            document["producers"]["stages"] = []
        for fact in (
            "the components of the project and their usage",
            "the entry points of the project",
            "the findings of the project",
        ):
            ctx.note(fact, f"the scan listed the project and did not assess it: {reason}")
    return document


def _unit_repository(ctx: Context, name: str) -> Dict[str, Any]:
    conn = ctx.conn
    row = None
    if conn is not None:
        found = lookup.repositories_named(conn, name)
        row = found[0] if found else None
    manifest_record = (ctx.result.manifest or {}).get("repositories") or {}
    duplicates = [
        {k: d.get(k) for k in ("name", "path", "remote", "commit", "reason")}
        for d in manifest_record.get("duplicates") or []
        if isinstance(d, dict) and d.get("duplicateOf") == name
    ]
    fixtures = {"total": 0, "shown": 0, "items": [], "from": "evidence.db: project rows"}
    if conn is not None:
        total = conn.execute(
            "SELECT COUNT(*) FROM project WHERE repository = ? AND success = 0 "
            "AND reason LIKE '%fixture%'",
            (name,),
        ).fetchone()[0]
        rows = conn.execute(
            "SELECT project_type, token, root FROM project WHERE repository = ? AND success = 0 "
            "AND reason LIKE '%fixture%' ORDER BY project_type, token LIMIT ?",
            (name, ctx.limit),
        ).fetchall()
        fixtures = listing(
            [
                {
                    "handle": handles.project_handle(name, r["project_type"], r["token"]),
                    "directory": r["root"],
                }
                for r in rows
            ],
            total,
            "evidence.db: project rows of the unit that were listed as fixtures and not scanned",
        )
    return {
        "origin": (row or {}).get("remote") or None,
        "commit": (row or {}).get("commit") or None,
        "dirty": bool(row["dirty"]) if row and row.get("dirty") is not None else None,
        "directory": (row or {}).get("path"),
        "duplicates": duplicates,
        "fixtureProjects": fixtures,
    }


def why_unit(ctx: Context, candidate: Dict[str, Any]) -> Dict[str, Any]:
    name = candidate["unit"]
    scope = Scope("unit", unit=name)
    document: Dict[str, Any] = {
        "unit": {"handle": candidate["handle"], "name": name, **_unit_repository(ctx, name)}
    }
    document.update(_scope_body(ctx, scope))
    if document["unit"]["dirty"]:
        ctx.note(
            "the unit's commit",
            "the checkout had uncommitted changes when it was scanned, so the commit does not "
            "describe what was read",
        )
    return document


def why_scan(ctx: Context, candidate: Dict[str, Any]) -> Dict[str, Any]:
    manifest = ctx.result.manifest or {}
    scope = Scope("scan")
    units: Dict[str, Any] = {
        "total": 0,
        "shown": 0,
        "items": [],
        "from": "evidence.db: repository rows",
    }
    if ctx.conn is None:
        # The projects file names the units of a workspace scan too.
        from depscan.lib import scan_directory

        repositories = [
            r
            for r in scan_directory.read_workspace(ctx.reports_dir).get("repositories") or []
            if isinstance(r, dict) and isinstance(r.get("name"), str)
        ]
        repositories.sort(key=lambda r: r["name"])
        units = listing(
            [
                {
                    "handle": handles.unit_handle(r["name"]),
                    "commit": r.get("commit") or None,
                    "dirty": bool(r.get("dirty")),
                }
                for r in repositories[: ctx.limit]
            ],
            len(repositories),
            "depscan-projects.json: the workspace repositories (the scan carries no evidence store)",
        )
    else:
        rows = ctx.conn.execute(
            'SELECT name, "commit", dirty FROM repository ORDER BY name'
        ).fetchall()
        units = listing(
            [
                {
                    "handle": handles.unit_handle(r["name"]),
                    "commit": r["commit"] or None,
                    "dirty": bool(r["dirty"]),
                }
                for r in rows[: ctx.limit]
            ],
            len(rows),
            "evidence.db: repository rows",
        )
    database = (manifest.get("database") or {}).get("vulnerabilityDatabase") or {}
    document: Dict[str, Any] = {
        "scanInfo": {
            "handle": candidate["handle"],
            "scanDir": candidate.get("scanDir"),
            "depscanVersion": manifest.get("depscanVersion"),
            "layoutVersion": manifest.get("layoutVersion"),
            "startUtc": manifest.get("startUtc"),
            "endUtc": manifest.get("endUtc"),
            "database": {
                "flavor": (manifest.get("database") or {}).get("flavorUsed"),
                "createdUtc": database.get("createdUtc"),
                "ageHours": database.get("ageHours"),
            },
            "units": units,
        }
    }
    document.update(_scope_body(ctx, scope))
    from depscan.lib import focus as focus_lib

    document["verdict"] = focus_lib.load_or_compute_focus(ctx.result, confine=ctx.confine)[
        "verdict"
    ]
    return document


__all__ = ["Scope", "why_project", "why_scan", "why_unit"]
