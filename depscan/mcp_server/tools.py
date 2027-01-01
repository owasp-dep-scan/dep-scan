"""The MCP tools: one thin layer per tool over the dep-scan API and the
verb json documents.

Every tool validates its arguments against its published input schema
(``depscan-mcp-<tool>-input``), confines every path it takes with
:mod:`depscan.mcp_server.confinement`, and returns one JSON document that
validates against its published output schema. A tool failure is an
exception; :mod:`depscan.mcp_server.server` turns it into an ``isError``
result whose text names the rule or the input that was refused, so a
failure is never an empty or silent success.

Paths: the scan directories, the run_scan target and the spill files all
resolve, with :func:`os.path.realpath`, inside the effective roots (the
``--allow-dir`` roots the server started with plus the roots the client
announced). The effective roots are read from the request context through
:func:`depscan.mcp_server.server.effective_roots_for` on every call, so a
client that widens or narrows its roots mid-session is honoured on the
next request.

Response budget: a result may carry at most 32 KB of JSON, measured on the
compact serialization of the whole document. The list tools
(``list_findings``, ``list_components``, ``list_projects``, ``get_evidence``
and ``get_slices``) page first, with the ``cursor`` and ``limit``
arguments. The evidence tools page in SQL: their cursor carries the last
record id of the previous page, so a page decodes only its own records,
and their default page is smaller because a record carries its locations
and frames. A page that is still over the budget is written
with ``indent=2`` to ``<scan-dir>/mcp/<tool>-<sha256 of the canonical
arguments>.json`` and the tool returns the file path and the item count
instead. The single-document tools spill the same way when a scan
directory is known; ``doctor``, ``vdb_status`` and the run_scan dry run
have none, so an oversized result there is a tool error naming the budget.
The item count of a spilled result is the number of entries the document
carries: the findings or components of a page, the findings a summary
counts, the stages of a coverage report, the findings of a diff, the
candidates of a resolve, the entries of the capped lists of a why document, or
one for a single finding or a scan entry.

The session scan: ``use_scan`` chooses the scan directory every tool that
takes ``scan_dir`` reads when the call leaves it out, and a call with none
named and none chosen is refused with the arguments the tool takes. The
server runs over stdio for one client, so its own state holds the choice. A
path is confined again on every call, against the roots as they are then.

Handles: the tools that return a finding, a component, a project, a unit or
a scan carry its handle, and the tools that take a package accept the
``cmp-`` handle of a component in place of the purl, a unit by its ``unit:``
handle and a project by its ``project:`` handle.

Every response carries ``grounding`` and ``next`` (see
:mod:`depscan.mcp_server.followups`), the spill envelope included.
"""

import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
import sys
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, NoReturn, Optional, Tuple

from analysis_lib import analyzers as analyzers_lib
from analysis_lib.dbcoverage import without_purl_lines
from analysis_lib.evidence import lookup
from analysis_lib.findings import decisions as decision_lib
from analysis_lib.findings import handles
from analysis_lib.findings.schemas import SchemaValidationError, load_schema, validate
from mcp import types
from vdb.lib.utils import parse_purl

from depscan import api
from depscan.commands import checks as checks_table
from depscan.commands.config import _option_sources
from depscan.commands.output import json_path
from depscan.commands.scan import (
    _apply_target_options,
    _inventory_skip_requirements,
    _json_target,
    _resolve_targets,
    add_scan_options,
    internal_packages_of,
    manifest_stamp,
    offline_requested,
    resolved_namespace,
    scan_namespace,
)
from depscan.commands.targets import detect_kind
from depscan.lib import resolve as resolve_lib
from depscan.lib import scan_directory
from depscan.lib.scan_directory import CONFIDENTIAL_OPTIONS, REDACTED, option_is_set
from depscan.mcp_server import confinement, followups
from depscan.mcp_server import server as server_mod

__all__ = ["ToolError", "TOOL_BUDGET_BYTES", "handle_call_tool", "handle_list_tools"]

#: The response budget of one tool result, in bytes of compact JSON.
TOOL_BUDGET_BYTES = 32 * 1024

#: The page size bounds of the list tools.
DEFAULT_LIMIT = 50
MAX_LIMIT = 200

#: The default page size of get_evidence and get_slices. An evidence record
#: carries its locations and witness frames, so a page of this many records
#: fits the response budget for the records a scan typically holds; a page
#: that still does not is spilled like any other.
DEFAULT_RECORD_LIMIT = 10

#: How many items each list of a ``why`` answer carries, and how many
#: candidates a ``resolve`` answer lists, unless the caller asks for another
#: number. Both keep a typical answer inside the response budget; the full
#: counts are always in the answer.
WHY_DEFAULT_LIMIT = 10
RESOLVE_DEFAULT_LIMIT = 10

#: How many units ``use_scan`` names.
USE_SCAN_UNITS = 50

#: The run_scan target kinds that always name a filesystem path, and are
#: therefore confined. A purl, a git URL and a container image reference
#: are references, not paths, and are handed to the scan machinery as
#: given.
_FILESYSTEM_TARGET_KINDS = ("source", "bom", "bom-dir", "binary", "android")

#: The target kinds that are references most of the time but name a local
#: file or directory when one exists: an existing tar archive or OCI
#: layout directory is a container target, an existing .ipa file an ios
#: target, and both are paths the scan reads, so they confine like any
#: other path. A reference that names no local file is not confined.
_PATH_WHEN_EXISTS_TARGET_KINDS = ("container", "ios")

#: The exploitability reach values that mean a finding is reachable, and
#: those that mean it is not. ``unknown`` and ``not_assessed`` record no
#: reachability and match neither value of the ``reachable`` filter.
_REACHABLE_REACH_VALUES = ("proven", "likely")
_UNREACHABLE_REACH_VALUES = ("unlikely", "refuted")


class ToolError(ValueError):
    """A tool call that cannot be served.

    The message is what the client shows: it names the refused input, the
    confinement rule, or the missing file, never an empty result in its
    place.
    """


@dataclass(frozen=True)
class ToolSpec:
    """One tool: its name, its description and its input schema name.

    ``run`` takes the validated arguments, the effective roots and the
    ``allow_scans`` startup flag, and returns ``(document, items,
    spill_dir)``: the result document, the entries its item count counts,
    and the directory a spill file may be written into, when one exists.
    """

    name: str
    description: str
    schema_name: str
    run: Callable[..., Tuple[Dict[str, Any], List[Any], Optional[str]]]


def _spec(name: str, description: str, run) -> ToolSpec:
    return ToolSpec(
        name=name,
        description=description,
        schema_name=f"depscan-mcp-{name}-input",
        run=run,
    )


# --- the tool implementations -----------------------------------------------------


def _confined(args: Dict[str, Any], roots: Tuple[str, ...], key: str) -> str:
    """The realpath of the path argument ``key``, inside the roots.

    The confinement error passes through unchanged: its message already
    names the rule that refused the path and lists the roots.
    """
    return confinement.confine(str(args[key]), roots)


def _check_store(scan_dir: str) -> None:
    """Check the scan's evidence store against the roots right before it is
    opened.

    SQLite opens a database by its name and follows a link there, so the store
    cannot be read through a checked handle as the JSON documents are. A link
    swapped in between this check and the open inside the call that follows
    is still followed. That needs a local process writing into the scan
    directory during the request, and yields only what a file that is a
    store of this version holds.
    """
    scan_directory.check_read(os.path.join(scan_dir, scan_directory.EVIDENCE_DB_FILE))


def _component_argument(scan_dir: str, value: str) -> str:
    """The package a ``purl`` argument names. A ``cmp-`` handle is looked up
    in the scan's evidence store, with SQL, and answers the comparable purl it
    stands for; anything else is a purl and passes through. A handle that
    names nothing, or the prefix of more than one component, is refused with
    what to do next."""
    text = str(value)
    if not text.lower().startswith(handles.COMPONENT_PREFIX):
        return text
    digest = text[len(handles.COMPONENT_PREFIX) :].lower()
    if handles.handle_kind(text) != "component":
        raise ToolError(
            f"{text!r} is not a component handle: a handle is cmp- and at least "
            f"{handles.HANDLE_DIGEST_LENGTH} hex digits, as the answers of resolve, "
            "list_components and why carry them"
        )
    _check_store(scan_dir)
    try:
        conn = resolve_lib.open_store(scan_dir)
    except resolve_lib.StoreUnavailable as exc:
        raise ToolError(
            f"the handle {text} cannot be looked up: {exc}. Pass the purl instead."
        ) from exc
    try:
        found = lookup.comparables_for_handle(conn, digest)
    finally:
        conn.close()
    if not found:
        raise ToolError(
            f"no component of the scan at {json_path(scan_dir)} has the handle {text}; "
            "resolve returns the handles the scan carries"
        )
    if len(found) > 1:
        raise ToolError(
            f"the handle {text} is the prefix of more than one component ({', '.join(found)}); "
            "pass a longer handle, or the purl"
        )
    return found[0]


def _unit_argument(value: Optional[Any]) -> Optional[str]:
    """A unit name, from a name or from the ``unit:`` handle that names it."""
    if value is None:
        return None
    text = str(value)
    if text.startswith(handles.UNIT_PREFIX):
        text = text[len(handles.UNIT_PREFIX) :]
    return text or None


def _project_arguments(args: Dict[str, Any]) -> Dict[str, Optional[str]]:
    """The ``unit``, ``projectType`` and ``token`` an evidence question names
    its project by, from a ``project:`` handle or from the three arguments."""
    handle = args.get("project")
    if handle is None:
        return {
            "unit": _unit_argument(args.get("unit")),
            "projectType": args.get("project_type"),
            "token": args.get("token"),
        }
    if any(key in args for key in ("unit", "project_type", "token")):
        raise ToolError(
            "give the project as the project handle, or as unit, project_type and token, "
            "not both: the handle already names all three"
        )
    parsed = handles.parse_project_handle(str(handle))
    if parsed is None:
        raise ToolError(
            f"{handle!r} is not a project handle: it is project:<unit>/<type>/<token>, "
            "or project:<type>/<token> for a scan of one repository"
        )
    unit, project_type, token = parsed
    return {"unit": unit or None, "projectType": project_type, "token": token}


def _with_handles(finding: Dict[str, Any]) -> Dict[str, Any]:
    """A finding document with the handles of its components, which a scan
    written before handles was recorded does not carry; the finding schema
    has the field, so the document still validates."""
    if finding.get("component_handles") or not finding.get("components"):
        return finding
    return {**finding, "component_handles": handles.finding_component_handles(finding)}


def _unit_names(scan_dir: str, result: api.ScanResult) -> List[str]:
    """The unit names of a workspace scan, in the order the scan recorded
    them; empty for any other scan."""
    record = (result.manifest or {}).get("repositories")
    repositories = record.get("repositories") if isinstance(record, dict) else None
    if not repositories:
        repositories = scan_directory.read_workspace(scan_dir).get("repositories")
    return [
        str(item["name"])
        for item in repositories or []
        if isinstance(item, dict) and item.get("name")
    ]


def _loaded_scan(scan_dir: str, roots: Tuple[str, ...]) -> api.ScanResult:
    """The scan result of a confined scan directory.

    A directory that cannot be read as a scan is a tool error carrying
    api.load_scan's message, which names the directory and the file or
    manifest entry that was missing. A symlink inside the directory that
    leads out of the roots refuses the whole directory before anything in
    it is read.
    """
    confinement.confine_contents(scan_dir, roots)
    try:
        result = api.load_scan(scan_dir)
    except api.ScanError as exc:
        raise ToolError(str(exc)) from exc
    _check_documents(scan_dir, result)
    return result


def _check_documents(scan_dir: str, result: api.ScanResult) -> None:
    """Refuse a scan whose manifest or findings break their schemas.

    The tools reshape these documents into their own outputs, so a
    hand-edited or corrupted manifest or finding would otherwise surface as
    an output that breaks the tool's published schema, or as an attribute
    error, instead of an error naming the file.
    """
    if result.manifest is not None:
        try:
            validate("depscan-manifest", result.manifest)
        except SchemaValidationError as exc:
            raise ToolError(
                f"the manifest of the scan at {json_path(scan_dir)} does not "
                f"satisfy the depscan-manifest schema: {exc}"
            ) from exc
    for index, finding in enumerate(result.findings or []):
        try:
            validate("depscan-finding", finding)
        except SchemaValidationError as exc:
            raise ToolError(
                f"finding {index} of the scan at {json_path(scan_dir)} does "
                f"not satisfy the depscan-finding schema: {exc}"
            ) from exc


def _component_argument_ok(component: Any) -> str:
    """The component handle argument, or a refusal that says what it takes."""
    text = str(component)
    if handles.handle_kind(text) != "component":
        raise ToolError(
            f"component must be a cmp- handle with at least {handles.HANDLE_DIGEST_LENGTH} hex "
            f"digits, not {text!r}; the componentHandles of a finding name its components"
        )
    return text


def _finding_by_id(
    result: api.ScanResult, finding_id: str, component: Optional[str] = None
) -> Dict[str, Any]:
    """The finding with this id. One advisory on two versions of a package is
    two findings with one id, so an id that names several findings is refused
    unless ``component``, the handle of one of their components, chooses one:
    returning the first would answer for a version nobody asked about."""
    matches = [f for f in result.findings if isinstance(f, dict) and f.get("id") == finding_id]
    if component is not None:
        wanted = _component_argument_ok(component)
        matches = [
            f
            for f in matches
            if any(
                handles.names_component(wanted, purl)
                for purl in f.get("components") or []
                if isinstance(purl, str)
            )
        ]
    if not matches:
        raise ToolError(
            f"no finding with id {finding_id!r}"
            + (f" on the component {component}" if component is not None else "")
            + f" in the scan at {json_path(result.reports_dir)}; "
            "list_findings returns the ids the scan carries"
        )
    choices = {tuple(handles.finding_component_handles(f)) for f in matches}
    if len(choices) > 1:
        listed = "; ".join(
            f"{', '.join(choice)} ({', '.join(str(c) for c in f.get('components') or [])})"
            for choice, f in ((tuple(handles.finding_component_handles(f)), f) for f in matches)
        )
        raise ToolError(
            f"the id {finding_id!r} names {len(matches)} findings in the scan, one for each "
            f"version of a package the advisory affects, so no answer can rest on one of them "
            f"without a choice: pass component, the handle of the one you mean: {listed}"
        )
    return matches[0]


def _counts(findings: List[Dict[str, Any]], field: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for finding in findings:
        value = str(finding.get(field) or "unknown")
        counts[value] = counts.get(value, 0) + 1
    return counts


def _manifest_summary(manifest: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The manifest's summary, or None for a scan directory without one."""
    if manifest is None:
        return None
    stages = manifest.get("stages") or []
    by_status: Dict[str, int] = {}
    for stage in stages:
        status = str(stage.get("status") or "unknown")
        by_status[status] = by_status.get(status, 0) + 1
    return {
        "layoutVersion": str(manifest.get("layoutVersion") or ""),
        "depscanVersion": str(manifest.get("depscanVersion") or ""),
        "startUtc": manifest.get("startUtc"),
        "endUtc": manifest.get("endUtc"),
        "projectTypes": scan_directory.project_types(manifest),
        "stageCount": len(stages),
        "stagesByStatus": by_status,
        "inputCount": len(manifest.get("inputs") or []),
        "fileCount": len(manifest.get("files") or []),
    }


def scan_summary_tool(args, roots, allow_scans=False, allow_propose=False):
    """The manifest summary, the finding counts, the verdict and the server's
    grants of one scan directory."""
    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    findings = [finding for finding in result.findings if isinstance(finding, dict)]
    _check_store(scan_dir)
    try:
        focus_doc = api.focus(result, confine=_root_check(roots))
    except (api.ScanError, ValueError) as exc:
        raise ToolError(str(exc)) from exc
    document = {
        "scanDir": json_path(scan_dir),
        "scan": result.handle,
        "manifestSummary": _manifest_summary(result.manifest),
        "findingCount": len(findings),
        "countsByCategory": _counts(findings, "category"),
        "countsBySeverity": _counts(findings, "severity"),
        "verdict": focus_doc["verdict"],
        "grants": {"allowScans": bool(allow_scans), "allowPropose": bool(allow_propose)},
    }
    return document, findings, scan_dir


def get_focus_tool(args, roots, allow_scans=False, allow_propose=False):
    """The verdict, capped focus set, exclusion buckets and remedy clusters of
    a scan directory, optionally scoped to a unit or project."""
    del allow_scans, allow_propose
    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    level = int(args.get("level", 1))
    limit = args.get("limit")
    unit = _unit_argument(args.get("unit"))
    project = args.get("project")
    _check_store(scan_dir)
    try:
        focus_doc = api.focus(
            result,
            limit=limit,
            unit=unit,
            project=str(project) if project is not None else None,
            confine=_root_check(roots),
        )
    except (api.ScanError, ValueError) as exc:
        raise ToolError(str(exc)) from exc
    document: Dict[str, Any] = {
        "schemaVersion": focus_doc["schemaVersion"],
        "scan": result.handle,
        "level": level,
        "rules": focus_doc["rules"],
        "cache": focus_doc["cache"],
        "verdict": focus_doc["verdict"],
        "excluded": focus_doc["excluded"],
    }
    items: List[Any] = []
    if level >= 1:
        items = list(focus_doc["items"])
        document["items"] = items
        document["clusters"] = focus_doc["clusters"]
        document["clustersTotal"] = focus_doc["clustersTotal"]
        document["clustersOmitted"] = focus_doc["clustersOmitted"]
    return document, items, scan_dir


def _reach_of(finding: Dict[str, Any]) -> str:
    """The finding's recorded reach, lowercased; empty when none."""
    exploitability = finding.get("exploitability")
    axes = exploitability.get("axes") if isinstance(exploitability, dict) else None
    if not isinstance(axes, dict):
        return ""
    return str(axes.get("reach") or "").strip().lower()


def _triage_of(finding: Dict[str, Any]) -> str:
    """The finding's triage state, ``none`` when no decision selects it."""
    triage = finding.get("triage")
    state = triage.get("state") if isinstance(triage, dict) else None
    return str(state or "none")


def _matches_reachable(finding: Dict[str, Any], wanted: bool) -> bool:
    reach = _reach_of(finding)
    if wanted:
        return reach in _REACHABLE_REACH_VALUES
    return reach in _UNREACHABLE_REACH_VALUES


def _grade_of(finding: Dict[str, Any]) -> str:
    """The finding's recorded exploitability grade, lowercased; empty when none."""
    exploitability = finding.get("exploitability")
    if not isinstance(exploitability, dict):
        return ""
    return str(exploitability.get("grade") or "").strip().lower()


def _matches_grade(finding: Dict[str, Any], wanted: List[str]) -> bool:
    return _grade_of(finding) in wanted


def _matches_purl(finding: Dict[str, Any], wanted_purl: str) -> bool:
    """Whether one of the finding's components is the package URL.

    The comparison is api.query's purl matching, applied to the finding's
    ``components``: a purl without a version matches every version, and
    qualifiers and subpaths must match when the wanted purl carries them. A
    ``cmp-`` handle matches the findings that name that component, by the
    handles of their components, so it needs no store.
    """
    if wanted_purl.lower().startswith(handles.COMPONENT_PREFIX):
        return any(
            handles.names_component(wanted_purl, component)
            for component in finding.get("components") or []
            if isinstance(component, str)
        )
    wanted_obj = parse_purl(wanted_purl)
    affects = [{"ref": component} for component in finding.get("components") or []]
    return api._affects_purl({"affects": affects}, wanted_purl, wanted_obj)


def _filtered_findings(args: Dict[str, Any], findings: List[Dict[str, Any]]):
    """The findings that match every filter the call carried.

    The arguments the selector table publishes for this tool (category,
    the presence and exposure axes, producer, cwe, asset_type, asset,
    boundary) are matched by the gate's own evaluator, so a filter means
    here what it means in a decisions file. The tool's other filters are
    its own: an exact severity, a purl or ``cmp-`` handle, one rule id, the
    recorded reach values, a set of grades and of triage states. The input
    schema refuses any other argument name before this runs, so no filter
    is ever silently ignored.
    """
    selectors = {key: args[key] for key in analyzers_lib.mcp_selector_keys() if key in args}
    matched = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        if selectors and not decision_lib.finding_matches_selectors(finding, selectors):
            continue
        if "severity" in args and finding.get("severity") != args["severity"]:
            continue
        if "purl" in args and not _matches_purl(finding, str(args["purl"])):
            continue
        if "rule" in args and finding.get("rule") != args["rule"]:
            continue
        if "reachable" in args and not _matches_reachable(finding, bool(args["reachable"])):
            continue
        if "grade" in args and not _matches_grade(finding, [str(g) for g in args["grade"]]):
            continue
        if "reach" in args and _reach_of(finding) not in args["reach"]:
            continue
        if "triage" in args and _triage_of(finding) not in args["triage"]:
            continue
        matched.append(finding)
    return matched


def _decode_cursor(cursor: str) -> int:
    """The page offset a cursor carries.

    The cursor is the base64url encoding of ``{"o": <offset>}``; anything
    else is a tool error, so a stale or hand-made cursor is named rather
    than silently read as page zero.
    """
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
        offset = payload["o"]
    except (ValueError, KeyError, TypeError) as exc:
        raise ToolError(
            f"invalid cursor {cursor!r}: the cursor is the base64url "
            "encoding of {'o': <offset>}, as a previous call's nextCursor carried it"
        ) from exc
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ToolError(f"invalid cursor {cursor!r}: the offset must be a non-negative integer")
    return offset


def _encode_cursor(offset: int) -> str:
    payload = json.dumps({"o": offset}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def _page_offset(args: Dict[str, Any]) -> int:
    if "cursor" not in args:
        return 0
    return _decode_cursor(str(args["cursor"]))


def _page_limit(args: Dict[str, Any]) -> int:
    limit = args.get("limit", DEFAULT_LIMIT)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIMIT:
        raise ToolError(f"limit must be an integer between 1 and {MAX_LIMIT}; got {limit!r}")
    return limit


def list_findings_tool(args, roots, allow_scans=False, allow_propose=False):
    """One page of the scan's findings, filtered by the finding fields."""
    del allow_scans, allow_propose
    purl = args.get("purl")
    if (
        purl is not None
        and str(purl).lower().startswith(handles.COMPONENT_PREFIX)
        and handles.handle_kind(str(purl)) != "component"
    ):
        raise ToolError(
            f"{purl!r} is not a component handle: a handle is cmp- and at least "
            f"{handles.HANDLE_DIGEST_LENGTH} hex digits, as the answers of resolve, "
            "list_components and why carry them"
        )
    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    matched = _filtered_findings(
        args, [finding for finding in result.findings if isinstance(finding, dict)]
    )
    limit = _page_limit(args)
    offset = _page_offset(args)
    page = [_with_handles(finding) for finding in matched[offset : offset + limit]]
    document: Dict[str, Any] = {"findings": page, "scan": result.handle, "total": len(matched)}
    if offset + len(page) < len(matched):
        document["nextCursor"] = _encode_cursor(offset + len(page))
    return document, page, scan_dir


def get_finding_tool(args, roots, allow_scans=False, allow_propose=False):
    """One finding of the scan, exactly as the finding schema defines it."""
    del allow_scans, allow_propose
    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    finding = _with_handles(_finding_by_id(result, str(args["finding_id"]), args.get("component")))
    from analysis_lib.vex.status import vex_statement

    vex = vex_statement(dict(finding))
    return {"finding": finding, "vex": vex, "scan": result.handle}, [finding], scan_dir


def explain_finding_tool(args, roots, allow_scans=False, allow_propose=False):
    """One finding, the text api.explain renders for the scan, and the why
    document of the finding.

    The explanation covers the whole scan in this version, whatever the
    finding named; the tool description says so, and so does the output
    schema. The ``why`` field is the document the why tool returns for the
    finding, which says why it has its grade and where it lives.
    """
    del allow_scans, allow_propose
    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    finding = _with_handles(_finding_by_id(result, str(args["finding_id"]), args.get("component")))
    mode = str(args.get("mode") or "EndpointsAndReachables")
    try:
        text = api.explain(result, mode=mode)
    except api.ScanError as exc:
        raise ToolError(str(exc)) from exc
    handle = (handles.finding_component_handles(finding) or [None])[0]
    _check_store(scan_dir)
    why = api.why(
        result,
        str(finding["id"]),
        limit=WHY_DEFAULT_LIMIT,
        component=handle,
        confine=_root_check(roots),
    )
    document = {
        "finding": finding,
        "explanation": text,
        "scan": result.handle,
        "why": why,
    }
    if isinstance(why.get("focus"), dict):
        document["focus"] = why["focus"]
    return document, [finding], scan_dir


def coverage_tool(args, roots, allow_scans=False, allow_propose=False):
    """A scan directory's stages, analyzer accounting, not-assessed reasons
    and checks not run."""
    del allow_scans, allow_propose
    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    manifest = result.manifest
    stages = list((manifest or {}).get("stages") or [])
    analyzers = list((manifest or {}).get("analyzers") or [])
    not_assessed: List[Dict[str, Any]] = []
    # The manifest's analyzers entries are the account of every analyzer
    # run. A stage that restates an entry (it names the analyzer) and the
    # enrichment stage's analyzer rows are read from the entries instead,
    # so a gap is listed once; a manifest without the entries is read from
    # its stages alone.
    entries_recorded = bool(analyzers)
    inventory_only = {spec.name for spec in analyzers_lib.default().specs if not spec.capability}
    for stage in stages:
        if entries_recorded and stage.get("analyzer"):
            continue
        for reason in stage.get("notAssessed") or []:
            not_assessed.append({"stage": str(stage.get("name")), "reason": str(reason)})
        if entries_recorded:
            continue
        for analyzer in stage.get("analyzers") or []:
            if not isinstance(analyzer, dict) or analyzer.get("status") != "not-assessed":
                continue
            entry: Dict[str, Any] = {
                "stage": str(stage.get("name")),
                "analyzer": str(analyzer.get("name")),
                "reason": str(analyzer.get("reason")),
            }
            not_assessed.append(entry)
    for analyzer in analyzers:
        if not isinstance(analyzer, dict):
            continue
        status = str(analyzer.get("status") or "")
        place: Dict[str, Any] = {"stage": "analyzers", "analyzer": str(analyzer.get("name"))}
        if analyzer.get("projectType"):
            place["projectType"] = str(analyzer["projectType"])
        if status in ("not-assessed", "failed"):
            not_assessed.append(
                {**place, "reason": str(analyzer.get("reason") or f"analyzer {status}")}
            )
        if analyzer.get("name") in inventory_only:
            # cdxgen and tracebom serve no capability; a caveat on evidence
            # they skipped leaves nothing unassessed.
            continue
        for caveat in analyzer.get("caveats") or []:
            if isinstance(caveat, dict) and caveat.get("detail"):
                not_assessed.append({**place, "reason": str(caveat["detail"])})
    # These components leave the database stage completed, so no stage line
    # names them.
    coverage = ((manifest or {}).get("database") or {}).get("coverage")
    not_assessed.extend(
        {"stage": "database", "reason": line} for line in without_purl_lines(coverage)
    )
    checks_not_run: List[Dict[str, Any]] = []
    for stage in stages:
        name = str(stage.get("name") or "")
        if not name.startswith("check-") or stage.get("status") != "not-assessed":
            continue
        entry = {"name": name[len("check-") :]}
        if stage.get("reason"):
            entry["reason"] = str(stage["reason"])
        checks_not_run.append(entry)
    document = {
        "scanDir": json_path(scan_dir),
        "scan": result.handle,
        "stages": stages,
        "analyzers": analyzers,
        "notAssessedReasons": not_assessed,
        "checksNotRun": checks_not_run,
    }
    return document, stages, scan_dir


def _component_entry(
    component: Dict[str, Any], phase: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """The identity fields of one CycloneDX component, in camelCase, with its
    handle, the scope the BOM records for it and the lifecycle phase of the
    BOM it was read from.

    A component without a name or a type cannot be represented in the
    published shape and is skipped; a CycloneDX BOM always carries both.
    """
    name = component.get("name")
    comp_type = component.get("type")
    if not name or not comp_type:
        return None
    entry: Dict[str, Any] = {"name": str(name), "type": str(comp_type)}
    if component.get("version"):
        entry["version"] = str(component["version"])
    if component.get("purl"):
        entry["purl"] = str(component["purl"])
        entry["handle"] = handles.component_handle(str(component["purl"]))
    if component.get("bom-ref"):
        entry["bomRef"] = str(component["bom-ref"])
    if component.get("scope"):
        entry["scope"] = str(component["scope"])
    if phase:
        entry["phase"] = phase
    return entry


def _bom_phases(data: Dict[str, Any]) -> List[str]:
    """The lifecycle phases a BOM records, in the order it lists them."""
    lifecycles = (data.get("metadata") or {}).get("lifecycles") or []
    return [
        str(item["phase"]) for item in lifecycles if isinstance(item, dict) and item.get("phase")
    ]


def _bom_files(scan_dir: str, result: api.ScanResult) -> List[str]:
    """The BOM files the scan directory records, in scan order.

    The inventory stage's outputs name the BOM each project type settled
    on; a result type's own bom_file covers the older layout, which
    recovers the BOM from the VDR's sibling file name. A scan directory
    that records no BOM is a tool error, never an empty component list.
    """
    paths: List[str] = []
    seen = set()
    for _project_type, relative in scan_directory.stage_outputs(
        result.manifest or {}, "inventory"
    ):
        try:
            path = scan_directory.output_path(scan_dir, relative)
        except ValueError as exc:
            raise ToolError(str(exc)) from exc
        if os.path.isfile(path) and path not in seen:
            seen.add(path)
            paths.append(path)
    for tscan in result.types:
        if tscan.bom_file and os.path.isfile(tscan.bom_file) and tscan.bom_file not in seen:
            seen.add(tscan.bom_file)
            paths.append(tscan.bom_file)
    if not paths:
        raise ToolError(
            f"the scan at {json_path(scan_dir)} records no BOM the "
            "list_components tool could read: no completed inventory stage "
            "output and no BOM file of a scan result"
        )
    return paths


def _bom_components(
    scan_dir: str,
    result: api.ScanResult,
    scope: Optional[str] = None,
    phase: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """The BOM components of the scan, in BOM order, deduplicated, narrowed
    to one ``scope`` and to the BOMs recorded for one lifecycle ``phase`` when
    those are given.

    Every BOM file ``_bom_files`` returns is a document the scan recorded
    as the BOM of one of its project types, so each one must read as a
    CycloneDX document. A file that does not parse, or parses as something
    else, is a tool error naming the file, never a silent skip that would
    read back as a clean component page.
    """
    components: List[Dict[str, Any]] = []
    seen = set()
    for bom_file in _bom_files(scan_dir, result):
        try:
            with scan_directory.open_confined(bom_file) as fp:
                data = json.load(fp)
        except json.JSONDecodeError as exc:
            raise ToolError(
                f"the BOM file at {json_path(bom_file)} is unreadable: it is "
                f"not valid JSON ({exc})"
            ) from exc
        if not (isinstance(data, dict) and data.get("bomFormat") == "CycloneDX"):
            raise ToolError(
                f"the BOM file at {json_path(bom_file)} is unreadable: it is "
                "not a CycloneDX document, so it is not a BOM the scan's "
                "inventory stage settled on"
            )
        phases = _bom_phases(data)
        if phase is not None and phase not in phases:
            continue
        for component in data.get("components") or []:
            if not isinstance(component, dict):
                continue
            if scope is not None and component.get("scope") != scope:
                continue
            entry = _component_entry(component, phases[0] if phases else None)
            if entry is None:
                continue
            key = entry.get("bomRef") or entry.get("purl") or (entry["name"], entry.get("version"))
            if key in seen:
                continue
            seen.add(key)
            components.append(entry)
    return components


def list_components_tool(args, roots, allow_scans=False, allow_propose=False):
    """One page of the scan's BOM components."""
    del allow_scans, allow_propose
    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    components = _bom_components(scan_dir, result, args.get("scope"), args.get("phase"))
    limit = _page_limit(args)
    offset = _page_offset(args)
    page = components[offset : offset + limit]
    document: Dict[str, Any] = {
        "components": page,
        "scan": result.handle,
        "total": len(components),
    }
    if offset + len(page) < len(components):
        document["nextCursor"] = _encode_cursor(offset + len(page))
    return document, page, scan_dir


def list_services_tool(args, roots, allow_scans=False, allow_propose=False):
    """One page of the scan's CycloneDX services, from its evidence records."""
    del allow_scans, allow_propose
    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    from depscan.lib import service_ai_review

    _check_store(scan_dir)
    records = service_ai_review.records_for_scan(scan_dir)
    rows = service_ai_review.service_rows(records, result.findings)
    entries = [
        {
            "name": row["name"],
            "endpoints": row["endpoints"],
            "authentication": row["authentication"],
            "direction": row["direction"],
            "trustZone": row["trustZone"],
            "source": row["source"],
            "findings": row["findings"],
        }
        for row in rows
    ]
    limit = _page_limit(args)
    offset = _page_offset(args)
    page = entries[offset : offset + limit]
    document: Dict[str, Any] = {
        "services": page,
        "scan": result.handle,
        "total": len(entries),
    }
    if offset + len(page) < len(entries):
        document["nextCursor"] = _encode_cursor(offset + len(page))
    return document, page, scan_dir


def list_ai_components_tool(args, roots, allow_scans=False, allow_propose=False):
    """One page of the scan's AI inventory: models, datasets, MCP
    servers and agent configurations, from its evidence records."""
    del allow_scans, allow_propose
    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    from depscan.lib import service_ai_review

    _check_store(scan_dir)
    records = service_ai_review.records_for_scan(scan_dir)
    inventory = service_ai_review.ai_inventory_rows(records)
    entries: List[Dict[str, Any]] = []
    for group, kind in (
        ("models", "model"),
        ("datasets", "dataset"),
        ("mcpServers", "mcp-server"),
        ("agentConfigs", "agent-config"),
    ):
        for row in inventory.get(group, []):
            entry: Dict[str, Any] = {"kind": kind, "name": row["name"]}
            if row.get("purl"):
                entry["purl"] = row["purl"]
            if row.get("detail"):
                entry["detail"] = row["detail"]
            entries.append(entry)
    limit = _page_limit(args)
    offset = _page_offset(args)
    page = entries[offset : offset + limit]
    document: Dict[str, Any] = {
        "components": page,
        "scan": result.handle,
        "total": len(entries),
    }
    if offset + len(page) < len(entries):
        document["nextCursor"] = _encode_cursor(offset + len(page))
    return document, page, scan_dir


#: The room the page of the memory-safety listing leaves under the response
#: budget for the grounding, the follow-ups and the envelope fields.
_MEMORY_SAFETY_MARGIN = 6 * 1024


def list_memory_safety_tool(args, roots, allow_scans=False, allow_propose=False):
    """One page of the scan's memory-safety posture: the component facts,
    the per-binary blint rows and the not-assessed list, each paged by the
    same cursor.

    A page holds up to ``limit`` rows of each list, fewer when that many
    would leave too little room under the response budget, so a scan with
    many binaries still answers inline in smaller pages. Every list has
    its own total (``total`` for the components, ``totalBinaries`` and
    ``totalNotAssessed``), and a row appears on exactly one page, so the
    pages concatenate to the whole posture. A single row too large for the
    budget spills to a file like any other oversized answer."""
    del allow_scans, allow_propose
    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    from depscan.lib import memory_safety_review

    _check_store(scan_dir)
    posture = memory_safety_review.memory_safety_facts(scan_dir, result.findings, result.manifest)
    lists = {
        "components": posture["components"],
        "binaries": posture["binaries"],
        "notAssessed": posture["notAssessed"],
    }
    offset = _page_offset(args)
    size = _page_limit(args)
    while True:
        pages = {name: rows[offset : offset + size] for name, rows in lists.items()}
        probe = {**pages, "scan": result.handle}
        serialized = len(json.dumps(probe, separators=(",", ":")).encode("utf-8"))
        if size == 1 or serialized <= TOOL_BUDGET_BYTES - _MEMORY_SAFETY_MARGIN:
            break
        size = max(1, size // 2)
    document: Dict[str, Any] = {
        **pages,
        "scan": result.handle,
        "total": len(lists["components"]),
        "totalBinaries": len(lists["binaries"]),
        "totalNotAssessed": len(lists["notAssessed"]),
    }
    if any(offset + size < len(rows) for rows in lists.values()):
        document["nextCursor"] = _encode_cursor(offset + size)
    items = [row for name in lists for row in pages[name]]
    return document, items, scan_dir


def list_crypto_tool(args, roots, allow_scans=False, allow_propose=False):
    """One page of the scan's crypto migration view: the asset uses, the
    dependency readiness rows, the crypto findings and the not-assessed
    list, each paged by the same cursor.

    A page holds up to ``limit`` rows of each list, fewer when that many
    would leave too little room under the response budget. Every list
    has its own total (``total``, ``totalDependencies``,
    ``totalFindings`` and ``totalNotAssessed``), and a row appears on
    exactly one page, so the pages concatenate to the whole view. The
    six action summaries and the project context are complete on every
    page and are not rows. A single row too large for the budget spills
    to a file like any other oversized answer."""
    del allow_scans, allow_propose
    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    from depscan.lib import crypto_view

    _check_store(scan_dir)
    crypto_view.apply_current_decisions(result, confine=_root_check(roots))
    policy = str(args.get("policy") or crypto_view.DEFAULT_POLICY)
    if policy not in crypto_view.POLICIES:
        raise ToolError(f"the policy {policy!r} is not one of {', '.join(crypto_view.POLICIES)}")
    view = crypto_view.crypto_facts(
        scan_dir,
        result.findings,
        result.manifest,
        policy=policy,
        decisions_problem=getattr(result, "decisions_problem", None),
    )
    action = args.get("action")
    action_ids = [str(entry["id"]) for entry in view["actions"]]
    if action is not None and action not in action_ids:
        raise ToolError(f"the action {action!r} is not one of {', '.join(action_ids)}")
    lists = {
        "assets": view["assets"],
        "dependencies": view["dependencies"],
        "findings": view["findings"],
        "notAssessed": view["notAssessed"],
    }
    if action is not None:
        lists["assets"] = [row for row in lists["assets"] if action in row.get("actions", [])]
        lists["dependencies"] = [
            row for row in lists["dependencies"] if action in row.get("actions", [])
        ]
        kept = {
            str(found.get("id"))
            for row in lists["assets"]
            for found in row.get("findings", [])
            if isinstance(found, dict)
        }
        lists["findings"] = [row for row in lists["findings"] if str(row.get("id")) in kept]
    offset = _page_offset(args)
    size = _page_limit(args)
    summaries = [
        {"id": action["id"], "title": action["title"], "count": action["count"]}
        for action in view["actions"]
    ]
    complete: Dict[str, Any] = {
        "actions": summaries,
        "policy": policy,
        "project": view.get("project") or "",
        "projectContext": view.get("projectContext"),
        "projectAgility": view.get("projectAgility"),
        "coverage": view.get("coverage") or {},
    }
    if action is not None:
        complete["action"] = action
    if view.get("projectContextSource"):
        complete["projectContextSource"] = view["projectContextSource"]
    if view.get("emptyState"):
        complete["emptyState"] = view["emptyState"]
    totals = {
        "total": len(lists["assets"]),
        "totalDependencies": len(lists["dependencies"]),
        "totalFindings": len(lists["findings"]),
        "totalNotAssessed": len(lists["notAssessed"]),
    }
    while True:
        pages = {name: rows[offset : offset + size] for name, rows in lists.items()}
        probe = {**pages, **complete, **totals, "scan": result.handle}
        serialized = len(json.dumps(probe, separators=(",", ":")).encode("utf-8"))
        if size == 1 or serialized <= TOOL_BUDGET_BYTES - _MEMORY_SAFETY_MARGIN:
            break
        size = max(1, size // 2)
    document: Dict[str, Any] = {
        **pages,
        **complete,
        **totals,
        "scan": result.handle,
    }
    if any(offset + size < len(rows) for rows in lists.values()):
        document["nextCursor"] = _encode_cursor(offset + size)
    items = [row for name in lists for row in pages[name]]
    return document, items, scan_dir


def _refuse_a_workspace(scan_dir: str) -> None:
    """The plan is built from one scan; a workspace directory holds several,
    so the refusal says what the verb says: plan each scan directory."""
    if not os.path.isdir(scan_dir) or os.path.isfile(
        os.path.join(scan_dir, "depscan.manifest.json")
    ):
        return
    inside = sorted(
        entry
        for entry in os.listdir(scan_dir)
        if os.path.isfile(os.path.join(scan_dir, entry, "depscan.manifest.json"))
    )
    if inside:
        count = len(inside)
        raise ToolError(
            f"the plan is built from one scan, and {json_path(scan_dir)} is a workspace "
            f"directory that holds {count} scan director{'y' if count == 1 else 'ies'} "
            f"({', '.join(inside[:5])}); call crypto_plan on each scan directory"
        )


def crypto_plan_tool(args, roots, allow_scans=False, allow_propose=False):
    """One page of the scan's migration plan: the steps `depscan crypto
    --plan` builds, through the same function the verb path uses, with the
    conflicts, the not-assessed rows and the outcome.

    The plan is built once and validated against its published schema in
    that function's code path; the CLI is never run and its text is never
    parsed. The steps, the conflicts and the not-assessed rows page by the
    same cursor, a row on exactly one page; the outcome, the inventory
    counts, the misuse-findings note, the policy and the project are
    complete on every page. A step names the cdxgen fact it rests on and
    the findings it closes, as their ids, so a caller can ask why about
    them; the tool never applies a step and never returns key material."""
    del allow_scans, allow_propose
    scan_dir = _confined(args, roots, "scan_dir")
    _refuse_a_workspace(scan_dir)
    result = _loaded_scan(scan_dir, roots)
    from depscan.lib import crypto_view

    policy = str(args.get("policy") or crypto_view.DEFAULT_POLICY)
    if policy not in crypto_view.POLICIES:
        raise ToolError(f"the policy {policy!r} is not one of {', '.join(crypto_view.POLICIES)}")
    _check_store(scan_dir)
    try:
        plan = api.crypto_plan(result, policy=policy)
    except api.ScanError as exc:
        raise ToolError(str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 - one failure becomes the tool's failure
        message = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        raise ToolError(message) from exc
    lists = {
        "steps": plan.get("steps") or [],
        "conflicts": plan.get("conflicts") or [],
        "notAssessed": plan.get("notAssessed") or [],
    }
    offset = _page_offset(args)
    size = _page_limit(args)
    complete: Dict[str, Any] = {
        "outcome": plan.get("outcome"),
        "inventory": plan.get("inventory") or {},
        "misuseFindings": plan.get("misuseFindings") or {"count": 0, "note": ""},
        "policy": plan.get("policy") or policy,
        "project": plan.get("project") or "",
    }
    if plan.get("scanDir"):
        complete["scanDir"] = plan["scanDir"]
    totals = {
        "totalSteps": len(lists["steps"]),
        "totalConflicts": len(lists["conflicts"]),
        "totalNotAssessed": len(lists["notAssessed"]),
    }
    while True:
        pages = {name: rows[offset : offset + size] for name, rows in lists.items()}
        probe = {**pages, **complete, **totals, "scan": result.handle}
        serialized = len(json.dumps(probe, separators=(",", ":")).encode("utf-8"))
        if size == 1 or serialized <= TOOL_BUDGET_BYTES - _MEMORY_SAFETY_MARGIN:
            break
        size = max(1, size // 2)
    document: Dict[str, Any] = {
        **pages,
        **complete,
        **totals,
        "scan": result.handle,
    }
    if any(offset + size < len(rows) for rows in lists.values()):
        document["nextCursor"] = _encode_cursor(offset + size)
    items = [row for name in lists for row in pages[name]]
    return document, items, scan_dir


def list_projects_tool(args, roots, allow_scans=False, allow_propose=False):
    """The projects of a scan, one page at a time, with the repository
    units of a workspace scan.

    One entry per project a per-project run executed: its unit, the
    directory below the scanned tree, the BOM it wrote, and why it was not
    assessed when it was not. A fixture project the scan listed and never
    ran carries the fixture reason. A BOM the inventory stage recorded
    whose project has no entry of its own (the one project of a single-BOM
    run, or a type that ran without a per-project run) is listed with the
    unit and token its place in the layout names."""
    del allow_scans, allow_propose
    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    _check_store(scan_dir)
    try:
        document = api.projects(result)
    except api.ScanError as exc:
        raise ToolError(str(exc)) from exc
    entries = [
        {
            "handle": handles.project_handle(
                project.get("unit"), str(project.get("project_type")), str(project.get("token"))
            ),
            "unit": project.get("unit"),
            "projectType": project.get("project_type"),
            "token": project.get("token"),
            "name": project.get("name"),
            "root": project.get("root"),
            "bom": project.get("bom"),
            "success": bool(project.get("success")),
            "reason": project.get("reason"),
        }
        for project in document["projects"]
    ]
    repositories = [
        {
            "handle": handles.unit_handle(str(repository.get("name"))),
            "name": repository.get("name"),
            "path": repository.get("path"),
            "remote": repository.get("remote"),
            "commit": repository.get("commit"),
            "dirty": bool(repository.get("dirty")),
        }
        for repository in document["repositories"]
    ]
    limit = _page_limit(args)
    offset = _page_offset(args)
    page = entries[offset : offset + limit]
    out: Dict[str, Any] = {
        "scanDir": json_path(scan_dir),
        "scan": result.handle,
        "projects": page,
        "repositories": repositories,
        "duplicates": document["duplicates"],
        "excludedDirectories": document["excludedDirectories"],
        "total": len(entries),
    }
    if offset + len(page) < len(entries):
        out["nextCursor"] = _encode_cursor(offset + len(page))
    return out, page, scan_dir


def _decode_record_cursor(cursor: str) -> str:
    """The last record id a get_evidence or get_slices cursor carries.

    The cursor is the base64url encoding of ``{"a": <ev- id>}``: the next
    page starts after that id in the store's id order, so a page reads only
    its own records. Anything else is a tool error.
    """
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
        after = payload["a"]
    except (ValueError, KeyError, TypeError) as exc:
        raise ToolError(
            f"invalid cursor {cursor!r}: the cursor is the base64url encoding of "
            "{'a': <last record id>}, as a previous call's nextCursor carried it"
        ) from exc
    if not isinstance(after, str) or not after:
        raise ToolError(f"invalid cursor {cursor!r}: the last record id must be a string")
    return after


def _encode_record_cursor(after: str) -> str:
    payload = json.dumps({"a": after}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def _record_page_limit(args: Dict[str, Any]) -> int:
    limit = args.get("limit", DEFAULT_RECORD_LIMIT)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIMIT:
        raise ToolError(f"limit must be an integer between 1 and {MAX_LIMIT}; got {limit!r}")
    return limit


def _record_page(result: api.ScanResult, args: Dict[str, Any], **selectors) -> Dict[str, Any]:
    """One page of evidence records, read in SQL after the cursor's id."""
    after = _decode_record_cursor(str(args["cursor"])) if "cursor" in args else None
    _check_store(str(result.reports_dir))
    try:
        answer = api.evidence(result, limit=_record_page_limit(args), after=after, **selectors)
    except api.ScanError as exc:
        raise ToolError(str(exc)) from exc
    return answer


def get_evidence_tool(args, roots, allow_scans=False, allow_propose=False):
    """The evidence records that answer one question about a scan, one
    page at a time.

    Ask by purl (where is this package used), by file and optional line
    (what does this line use), or by symbol; narrow the answer with kind,
    producer, unit or project (``project_type`` with ``token``, and
    ``unit`` for a workspace scan). Each record carries its ``ev-`` id, its
    locations as file and line, its callstack frames, and the raw report
    path it was read from, so the next read can open what the record
    summarizes."""
    del allow_scans, allow_propose
    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    project = None
    if any(key in args for key in ("unit", "project_type", "token", "project")):
        project = _project_arguments(args)
    purl = args.get("purl")
    if purl is not None:
        purl = _component_argument(scan_dir, str(purl))
    answer = _record_page(
        result,
        args,
        purl=purl,
        file=args.get("file"),
        line=args.get("line"),
        symbol=args.get("symbol"),
        kind=args.get("kind"),
        producer=args.get("producer"),
        project=project,
    )
    page = answer["records"]
    out: Dict[str, Any] = {
        "scanDir": json_path(scan_dir),
        "scan": result.handle,
        "records": page,
        "total": answer["total"],
    }
    if answer.get("nextAfter"):
        out["nextCursor"] = _encode_record_cursor(answer["nextAfter"])
    return out, page, scan_dir


def get_slices_tool(args, roots, allow_scans=False, allow_propose=False):
    """The records of one slices kind for one project, one page at a time.

    ``slice_kind`` is the kind of slices file (``usages``, ``callsites``,
    ``reachables``, ``deps``, ``data-flow``, ``semantics``);
    ``project_type`` names the project's type, ``token`` its token in the
    layout and ``unit`` its repository in a workspace scan. The records are
    the ones the producer read from that project's slices file of that
    kind. When the selection names one slices file, the answer carries its
    path as ``slicesFile``; every record names its own file as ``source``."""
    del allow_scans, allow_propose
    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    slice_kind = str(args["slice_kind"])
    project = _project_arguments(args)
    answer = _record_page(result, args, slice_kind=slice_kind, project=project)
    page = answer["records"]
    _check_store(scan_dir)
    try:
        files = api._evidence_artifacts(
            result,
            unit=project["unit"],
            project_type=project["projectType"],
            token=project["token"],
            slice_kind=slice_kind,
        )
    except api.ScanError as exc:
        raise ToolError(str(exc)) from exc
    out: Dict[str, Any] = {
        "scanDir": json_path(scan_dir),
        "scan": result.handle,
        "records": page,
        "total": answer["total"],
        "sliceKind": slice_kind,
    }
    if len(files) == 1:
        out["slicesFile"] = files[0]["path"]
    if answer.get("nextAfter"):
        out["nextCursor"] = _encode_record_cursor(answer["nextAfter"])
    return out, page, scan_dir


#: How many findings each list of a ``diff_scans`` answer carries unless the
#: caller asks for another number, so the answer stays inside the response
#: budget; the full counts are always in the answer.
DIFF_DEFAULT_LIMIT = 10


def diff_scans_tool(args, roots, allow_scans=False, allow_propose=False):
    """The ``depscan-diff`` document of two scans: the findings that are new,
    fixed and changed, what the two scans looked at differently, and the
    units a workspace diff moved."""
    del allow_scans, allow_propose
    old_scan_dir = _confined(args, roots, "old_scan_dir")
    new_scan_dir = _confined(args, roots, "new_scan_dir")
    old_result = _loaded_scan(old_scan_dir, roots)
    new_result = _loaded_scan(new_scan_dir, roots)
    _check_store(old_scan_dir)
    _check_store(new_scan_dir)
    try:
        diff = api.diff(old_result, new_result)
    except api.ScanError as exc:
        raise ToolError(str(exc)) from exc
    document = diff.document(
        limit=int(args.get("limit") or DIFF_DEFAULT_LIMIT),
        include_unchanged=bool(args.get("include_unchanged")),
        narrate=bool(args.get("narrate")),
    )
    items = [
        row
        for key in ("new", "fixed", "changed", "unchanged", "notScanned")
        for row in document[key]["findings"]
    ]
    # An oversized diff spills into the later scan directory, the one a
    # reader of the diff is moving to.
    return document, items, new_scan_dir


def doctor_tool(args, roots, allow_scans=False, allow_propose=False):
    """The doctor report document for this machine."""
    del args, roots, allow_scans
    report = api.doctor().to_dict()
    return {"report": report}, [report], None


def vdb_status_tool(args, roots, allow_scans=False, allow_propose=False):
    """The vdb info document for this machine."""
    del args, roots, allow_scans
    from depscan import vdb_cli

    database = vdb_cli._info_document(vdb_cli._collect_info())
    return {"database": database}, [database], None


# --- use_scan, resolve and why ------------------------------------------------------


def use_scan_tool(args, roots, allow_scans=False, allow_propose=False):
    """Choose the scan every later call reads when it leaves ``scan_dir`` out.

    The directory is confined like any other path and read as a scan, so a
    path outside the roots, a directory that is not a scan and a scan with a
    symlink out of the roots are refused here, and nothing is remembered. The
    handler remembers the choice for the session and fills in ``previous``.
    """
    del allow_scans, allow_propose
    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    names = _unit_names(scan_dir, result)
    document = {
        "scanDir": json_path(scan_dir),
        "scan": result.handle,
        "findingCount": len([f for f in result.findings if isinstance(f, dict)]),
        "workspace": bool(names),
        "unitCount": len(names),
        "units": [
            {"handle": handles.unit_handle(name), "name": name} for name in names[:USE_SCAN_UNITS]
        ],
        "previous": None,
    }
    return document, [], None


def resolve_tool(args, roots, allow_scans=False, allow_propose=False):
    """Every candidate a text can mean in the scan, with the facts that tell
    them apart. The tool never picks one."""
    del allow_scans, allow_propose
    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    _check_store(scan_dir)
    try:
        document = api.resolve(
            result,
            str(args["text"]),
            limit=int(args.get("limit") or RESOLVE_DEFAULT_LIMIT),
            kinds=args.get("kinds"),
        )
    except (api.ScanError, ValueError) as exc:
        raise ToolError(str(exc)) from exc
    return document, list(document["candidates"]), scan_dir


def _root_check(roots):
    """The check ``why`` runs on a path outside the scan directory: the
    path must lie inside the allowed roots, as every path a tool reads."""

    def check(path: str) -> str:
        return confinement.confine(path, roots)

    return check


def why_tool(args, roots, allow_scans=False, allow_propose=False):
    """The why document of one subject of the scan: the answer to why a
    finding has its grade, why a package is in the scan, what a file uses and
    what a project or a unit is made of. A subject that fits several things
    returns the candidates and explains none."""
    del allow_scans, allow_propose
    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    _check_store(scan_dir)
    try:
        document = api.why(
            result,
            str(args["subject"]),
            limit=int(args.get("limit") or WHY_DEFAULT_LIMIT),
            component=args.get("component"),
            confine=_root_check(roots),
        )
    except (api.ScanError, ValueError) as exc:
        raise ToolError(str(exc)) from exc
    return document, _why_items(document), scan_dir


def _why_items(document: Dict[str, Any]) -> List[Any]:
    """The entries a why document lists, for the item count of a spilled
    answer: the candidates, or the entries of its capped lists, or the
    document itself when it lists nothing."""
    if document.get("kind") == "candidates":
        return list(document.get("candidates") or [])
    return followups.listed_items(document) or [document]


# --- run_scan ----------------------------------------------------------------------


def _scan_argv(args: Dict[str, Any]) -> List[str]:
    """The ``depscan scan`` argument vector the tool's arguments describe."""
    argv = ["depscan", "scan", str(args["target"])]
    if args.get("reports_dir"):
        argv += ["--reports-dir", str(args["reports_dir"])]
    if args.get("profile"):
        argv += ["--profile", str(args["profile"])]
    if args.get("offline"):
        argv.append("--offline")
    if args.get("checks"):
        argv += ["--checks", ",".join(str(check) for check in args["checks"])]
    if args.get("reachability_analyzer"):
        argv += ["--reachability-analyzer", str(args["reachability_analyzer"])]
    if args.get("explain"):
        argv.append("--explain")
    return argv


class _ScanArgsParser(argparse.ArgumentParser):
    """A scan-argument parser whose errors are tool errors, not exits.

    argparse's own error calls ``sys.exit(2)`` after printing the usage,
    and ``SystemExit`` is not an ``Exception``: it would pass through
    ``handle_call_tool``'s isError conversion and the verb's handler and
    stop the whole server process. A target the scan verb itself would
    reject, a dash-leading one most of all, has to fail as a tool error
    that names what did not parse.
    """

    def error(self, message: str) -> NoReturn:
        raise ToolError(
            f"the run_scan target and options do not parse as a depscan "
            f"scan command line: {message}"
        )


def _parsed_scan_args(argv: List[str]) -> argparse.Namespace:
    """The scan verb's parsed namespace for the argv the tool built.

    The same parser the scan verb registers, so the config show machinery
    sees exactly what ``depscan scan`` would have parsed.
    """
    parser = _ScanArgsParser(prog="depscan scan", add_help=False)
    add_scan_options(parser)
    return parser.parse_args(argv[2:])


@contextlib.contextmanager
def _option_errors():
    """Turn a refusal of the option parser into a tool error.

    The parser answers a value ``depscan.toml`` or the environment may not set
    by printing why and raising :class:`SystemExit`, which would end the
    server. The message is taken from what it printed; anything else printed
    on stderr meanwhile is passed on.
    """
    printed = io.StringIO()
    try:
        with contextlib.redirect_stderr(printed):
            yield
    except SystemExit as exc:
        reason = printed.getvalue().strip().split(": error: ", 1)[-1]
        raise ToolError(
            f"the scan options from the environment or depscan.toml are invalid: {reason}"
        ) from exc
    finally:
        sys.stderr.write(printed.getvalue())


def _options_document(scan_args: argparse.Namespace) -> Dict[str, Any]:
    """The effective options, as ``depscan config show --format json`` writes them."""
    with _option_errors():
        resolution = checks_table.resolve(scan_args)
        internal, set_by = resolved_namespace(scan_args, resolution)
        options = _option_sources(scan_args, internal, set_by)
    # The answer goes to an assistant, so the names stay out of it, and so do
    # the cdxgen arguments, which can carry the names or an API key.
    for dest in (*CONFIDENTIAL_OPTIONS, "cdxgen_args"):
        if dest in options and option_is_set(options[dest]["value"]):
            options[dest] = {**options[dest], "value": REDACTED}
    return {"options": options}


@contextlib.contextmanager
def _run_environment(license_requested: bool, offline: bool = False):
    """The environment of one real run: secure cdxgen, license only if asked.

    A real run_scan hands cdxgen a caller-chosen target, so cdxgen runs in
    secure mode for the whole run, the way the depscan server path does for
    untrusted sources. The license check turns on through FETCH_LICENSE,
    exactly as the scan verb sets it, except in an offline run: cdxgen's
    license fetch reads remote registries, so the variable is removed and
    the licenses stage records the check as not assessed. The server
    process outlives the run, so both variables are restored afterwards:
    one run's checks never leak into the next call's options.
    """
    saved = {name: os.environ.get(name) for name in ("CDXGEN_SECURE_MODE", "FETCH_LICENSE")}
    os.environ["CDXGEN_SECURE_MODE"] = "true"
    if offline:
        os.environ.pop("FETCH_LICENSE", None)
    elif license_requested:
        os.environ["FETCH_LICENSE"] = "true"
    try:
        yield
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def _confined_target(target: str, roots: Tuple[str, ...]) -> str:
    """The target's realpath when it names a filesystem path, inside the roots.

    Every kind the detection classifies as a path must resolve inside the
    roots, in the dry run as well as the real run, because the argv the dry
    run returns is the command the server would run. A purl and a git URL
    are never paths. A container target usually names an image reference,
    but an existing tar archive or OCI layout directory is one too, and an
    ios target is an existing .ipa file, so those confine when the target
    names a local file or directory and pass through as references when it
    does not. The run_scan tool takes no project type, so there is no
    explicit type to pass; the real run resolves its target through the scan
    verb's own resolution, and the two filesystem kinds of a directory
    (source and bom-dir) confine the same way.
    """
    kind, _reason = detect_kind(target)
    names_a_path = kind in _FILESYSTEM_TARGET_KINDS or (
        kind in _PATH_WHEN_EXISTS_TARGET_KINDS and os.path.exists(target)
    )
    if not names_a_path:
        return target
    return confinement.confine(target, roots)


def _scan_entry(
    target: str, kind: Optional[str], internal: argparse.Namespace, resolution
) -> Dict[str, Any]:
    """One scan: the scan entry of the scans document, or the refused entry.

    This runs the same stage pipeline the scan verb runs, with the same
    namespace the config show machinery resolved, and never runs a project's
    install or build steps: it does no more than ``depscan scan`` does. A
    scan that stopped early leaves its manifest on disk and reports the
    entry with no findings; one that stopped before it wrote a manifest and
    an unexpected error report the refused entry with the error message, the
    way the scans document does.
    """
    earlier = manifest_stamp(internal.reports_dir)
    try:
        with scan_directory.scanning_target():
            result = api.scan(
                internal,
                checks_not_assessed=resolution.not_assessed or None,
            )
    except api.ScanError as exc:
        reports_dir = str(internal.reports_dir)
        if manifest_stamp(reports_dir) in (None, earlier):
            return {"target": _json_target(target), "kind": None, "error": str(exc)}
        return {
            "target": _json_target(target),
            "kind": kind,
            "scanDir": json_path(reports_dir),
            "manifest": scan_directory.read_manifest(reports_dir),
            "findings": [],
        }
    except Exception as exc:  # noqa: BLE001 - the entry reports the failure
        message = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        return {"target": _json_target(target), "kind": None, "error": message}
    return {
        "target": _json_target(target),
        "kind": kind,
        "scanDir": json_path(result.reports_dir),
        "manifest": result.manifest,
        "findings": result.findings,
    }


def run_scan_tool(args, roots, allow_scans=False, allow_propose=False):
    """The dry run of a scan, or, with --allow-scans and execute, the scan."""
    del allow_propose
    target = str(args["target"])
    if args.get("execute"):
        if not allow_scans:
            raise ToolError(
                "run_scan cannot execute a real scan: the server was not "
                "started with --allow-scans, and the tool's arguments cannot "
                "turn real scans on. Only the person who starts the server "
                "can widen this default."
            )
        _confined_target(target, roots)
        argv = _scan_argv(args)
        scan_args = _parsed_scan_args(argv)
        if getattr(scan_args, "probe_public_registries_for_internal", False):
            # Only the person decides that internal names leave the network,
            # on their own command line or in their own configuration file.
            raise ToolError("run_scan cannot turn on the public registry check of internal names.")
        # The offline input and depscan.toml decide together whether the run
        # is offline; an option that would reach the network refuses it
        # before anything runs, as the scan verb does.
        conflicts: List[str] = []
        with _option_errors():
            offline_internal, _set_by = resolved_namespace(
                scan_args, checks_table.resolve(scan_args, expand=False), conflicts
            )
        if conflicts:
            raise ToolError(" ".join(conflicts))
        offline = offline_requested(scan_args, offline_internal)
        entries, refusal = _resolve_targets(scan_args, offline=offline)
        if refusal is not None:
            raise ToolError(refusal.message)
        if not entries:
            raise ToolError(f"the target {target} was never resolved to a kind")
        given_target, kind, target_refusal = entries[0]
        if target_refusal is not None or kind is None:
            entry = {
                "target": _json_target(given_target),
                "kind": None,
                "error": target_refusal or "the target was refused",
            }
            return {"entry": entry, "scan": None}, [], None
        resolution = checks_table.resolve(
            scan_args, skip_requirements=_inventory_skip_requirements([kind])
        )
        # The real run builds the namespace the way the scan verb does, so
        # the requested checks land the same way, the license pseudo type
        # included; the environment the builder and the scan touch is
        # restored afterwards, so one run's flags never leak into the next
        # call. The dry run below stops before any of this.
        with _run_environment("license" in resolution.checks, offline=offline):
            with _option_errors():
                internal = scan_namespace(scan_args, resolution=resolution)
            internal.internal_packages, message = internal_packages_of(internal, "run_scan")
            if message is not None:
                raise ToolError(message)
            _apply_target_options(internal, given_target, kind, scan_args, resolution)
            # A BOM can name a file outside the scanned directory for the
            # scan to read. It is read only inside the roots.
            internal.allowed_paths = list(roots)
            # The scan directory the run will write must resolve inside the
            # roots, whether the caller named it or the default chose it
            # (<cwd>/reports, or DEPSCAN_REPORTS_DIR): a real run never
            # writes outside them. The scan is given the path as it was
            # named, not its real path, so that its own check still sees a
            # link that leads out of the scanned project.
            confinement.confine(str(internal.reports_dir), roots)
            internal.reports_dir = os.path.abspath(str(internal.reports_dir))
            confinement.confine(internal.reports_dir, roots)
            entry = _scan_entry(given_target, kind, internal, resolution)
        spill_dir = entry.get("scanDir")
        if spill_dir:
            try:
                spill_dir = confinement.confine(spill_dir, roots)
            except confinement.PathOutsideRootsError:
                spill_dir = None
        document = {
            "entry": entry,
            "scan": handles.recorded_or_computed_scan_handle(entry.get("manifest")),
        }
        return document, [entry], spill_dir
    _confined_target(target, roots)
    if args.get("reports_dir"):
        # The argv the dry run returns is the command the server would run,
        # so a reports directory the real run would refuse is refused here.
        confinement.confine(str(args["reports_dir"]), roots)
    argv = _scan_argv(args)
    document = {"argv": argv, "options": _options_document(_parsed_scan_args(argv))}
    return document, [document], None


# --- decisions ----------------------------------------------------------------------


def get_decisions_tool(args, roots, allow_scans=False, allow_propose=False):
    """The decisions of one scan directory: the entries with their status,
    the stale, shadowed and expired ones, and the last gate result.

    The decisions file is the one ``depscan report`` would read for the
    scan (:func:`depscan.lib.decisions.resolve_for_saved_scan`): a file the
    server's environment or configuration names, else the file the scan
    recorded, resolved against the scan directory only. It is read only
    inside the allowed roots. A recorded file that cannot be found, that
    changed since the scan, or that another file overrides is named in
    ``warnings``.
    """
    del allow_scans, allow_propose
    from depscan.lib import decisions as decisions_lib

    scan_dir = _confined(args, roots, "scan_dir")
    result = _loaded_scan(scan_dir, roots)
    resolution = decisions_lib.resolve_for_saved_scan(
        result.manifest, scan_dir, confine=_root_check(roots)
    )
    if resolution.refused:
        raise ToolError(resolution.refused)
    document = {
        "scanDir": json_path(scan_dir),
        "scan": result.handle,
        "decisions": resolution.record,
        "entries": [],
        "stale": [],
        "shadowed": [],
        "expired": [],
        "proposals": [],
        "gate": _read_gate(scan_dir),
    }
    if resolution.path is not None:
        listing = api.triage_entries(
            file=confinement.confine(resolution.path, roots), scan_dir=scan_dir
        )
        for key in ("entries", "stale", "shadowed", "expired", "proposals"):
            document[key] = listing[key]
    if resolution.warnings:
        document["warnings"] = list(resolution.warnings)
    return document, [document], scan_dir


def _read_gate(scan_dir: str):
    """The scan directory's last gate result, None when it holds none."""
    gate_path = os.path.join(scan_dir, scan_directory.EXPECTATIONS_FILE)
    if not os.path.isfile(gate_path):
        return None
    with scan_directory.open_confined(gate_path) as handle:
        return json.load(handle)


def _proposal_file(scan_root: str, roots) -> Tuple[str, bool]:
    """The decisions file a proposal about the scan at ``scan_root`` goes
    into, and whether the tool may create it.

    The file is the one ``depscan report`` and ``get_decisions`` resolve for
    the scan (:func:`depscan.lib.decisions.resolve_for_saved_scan`): one the
    server's environment or configuration names, else the file the scan
    recorded, resolved against the scan directory. A scan that read no file
    gets ``.depscan/decisions.toml`` under the source root its manifest
    records, resolved against the scan directory too. The file must be a
    ``.toml`` file inside the roots, and that default is the only file the
    tool creates; a recorded file that cannot be found is refused.
    """
    from depscan.lib import decisions as decisions_lib

    manifest = scan_directory.read_manifest(scan_root) or {}
    resolution = decisions_lib.resolve_for_saved_scan(
        manifest, scan_root, confine=_root_check(roots)
    )
    if resolution.refused:
        raise ToolError(resolution.refused)
    if resolution.missing:
        raise ToolError(
            f"{resolution.warnings[0]}, so the proposal has nowhere to go; ask the person "
            "running the server to restore it"
        )
    # The default below is confined before anything looks at it, so the
    # recorded source root is taken as it stands here.
    source_root = decisions_lib.manifest_source_root(manifest, scan_root, confine=str)
    default = (
        os.path.join(source_root, decisions_lib.DEFAULT_DECISIONS_FILE) if source_root else None
    )
    path = resolution.path or default
    if path is None:
        raise ToolError(
            f"the scan at {json_path(scan_root)} names no source directory and no decisions "
            "file, so there is no project file to propose into"
        )
    path = confinement.confine(path, roots)
    if not path.endswith(".toml"):
        raise ToolError(
            f"the decisions file {json_path(path)} is not a .toml file; propose_triage "
            "writes only into a decisions file"
        )
    may_create = default is not None and os.path.realpath(path) == os.path.realpath(default)
    if not os.path.isfile(path) and not may_create:
        raise ToolError(
            f"the decisions file {json_path(path)} does not exist, and propose_triage "
            "creates no file other than .depscan/decisions.toml under the scanned project"
        )
    return path, may_create


def propose_triage_tool(args, roots, allow_scans=False, allow_propose=False):
    """Write one triage proposal into the scanned project's decisions file.

    The tool writes proposals only, through the function ``depscan triage
    set --proposed-by`` uses: the entry carries proposed_by and never an
    author or an approver, it is appended beside any person's decision with
    the same selector, and it replaces only the same proposer's earlier
    proposal for that selector. It changes nothing until a person runs
    ``depscan triage review``. The server must have been started with
    --allow-propose, and the file must resolve inside the allowed roots.
    """
    del allow_scans
    if not allow_propose:
        raise ToolError(
            "propose_triage cannot write: the server was not started with "
            "--allow-propose, and the tool's arguments cannot turn proposals "
            "on. Only the person who starts the server can widen this "
            "default."
        )
    if not args.get("scan_dir"):
        raise ToolError(
            "the proposal needs scan_dir: the scan whose project the proposal is about; "
            "the tool writes into that project's decisions file"
        )
    scan_root = confinement.confine(str(args["scan_dir"]), roots)
    confinement.confine_contents(scan_root, roots)
    file, may_create = _proposal_file(scan_root, roots)
    purl = args.get("purl")
    if purl is not None:
        purl = _component_argument(scan_root, str(purl))
    try:
        written = api.triage_set(
            file=file,
            state=str(args["state"]),
            proposed_by=str(args["proposed_by"]),
            finding=args.get("finding"),
            advisory=args.get("advisory"),
            purl=purl,
            version_range=args.get("version_range"),
            justification=args.get("justification"),
            detail=args.get("detail"),
            expires=args.get("expires"),
            owner=args.get("owner"),
            mitigation=args.get("mitigation"),
            due=args.get("due"),
            create=may_create,
        )
    except api.TriageApiError as exc:
        raise ToolError(f"the proposal cannot be written: {exc}") from exc
    document = {
        "decisionsFile": json_path(file),
        "scan": handles.recorded_or_computed_scan_handle(scan_directory.read_manifest(scan_root)),
        "result": "proposed" if written["result"] == "added" else "updated",
        "entry": written["entry"],
    }
    return document, [document], None


# --- the registry -------------------------------------------------------------------


TOOL_SPECS: Tuple[ToolSpec, ...] = (
    _spec(
        "use_scan",
        "Choose the scan every later call reads when it leaves scan_dir out: "
        "the answer names its handle, its findings and, for a workspace scan, its "
        "units. The path must resolve inside the allowed roots and hold a scan. "
        "Call it first, then pass handles to the other tools instead of paths.",
        use_scan_tool,
    ),
    _spec(
        "scan_summary",
        "Summarise a dep-scan scan directory: the manifest summary, the "
        "verdict counts and sentence, and the counts of its findings by "
        "category and severity.",
        scan_summary_tool,
    ),
    _spec(
        "get_focus",
        "Return the verdict, capped focus set (5 to 12 items), grouped "
        "exclusion counts and remedy clusters of a scan directory, optionally "
        "filtered to a unit or project. Start here for 'what should I fix "
        "first' instead of paging through list_findings.",
        get_focus_tool,
    ),
    _spec(
        "list_findings",
        "List the findings of a dep-scan scan directory, one page at a time, "
        "filtered by category, severity, purl or cmp- component handle (pass the "
        "handle when you have one), CWE, rule id, grade, reach, triage state, "
        "recorded reachability, or the asset a finding is about (asset_type and "
        "asset). Pass nextCursor from the previous page to read on. "
        "A finding whose exploitability carries a witness names the id of "
        "the evidence record whose witness path the reach verdict names.",
        list_findings_tool,
    ),
    _spec(
        "get_finding",
        "Read one finding of a dep-scan scan directory by its fingerprint id "
        "(dsf1 followed by the SHA-256 hex digest the finding's id carries). One "
        "advisory on two versions of a package is two findings with one id: pass "
        "component, the cmp- handle of the one you mean, and the tool refuses an "
        "id that names several findings without it.",
        get_finding_tool,
    ),
    _spec(
        "resolve",
        "Turn text into handles: every candidate a text can mean in the scan, "
        "with the facts that tell them apart (kind, handle, purl and version, "
        "the units and projects that declare a component, finding count). The "
        "text is a handle, a finding id, an advisory id or alias, a purl, a bare "
        "package name, a unit or project name, a file path, or an asset a finding "
        "is about (its <type>/<identity> handle, its ref or its identity, such as "
        "oid=1.2.840.113549.2.5). It never picks one: "
        "when two fit, both come back, and you choose by handle. Pass the handle "
        "to why, get_evidence and list_findings.",
        resolve_tool,
    ),
    _spec(
        "why",
        "Explain one subject of a scan from the scan directory alone: why a "
        "finding has its grade (the rule row, the four axes and the evidence ids "
        "behind each), why a package is in the scan (the projects that declare "
        "it, direct or transitive, one path), what a file uses, which findings "
        "name an asset (a crypto algorithm, a device, a workload) and the evidence "
        "they cite, and what a project, a unit or the scan is made of. Every list is capped with its "
        "full count beside it; a fact the scan could not establish is stated with "
        "the reason. A subject that fits several things returns the candidates "
        "and explains none; findings that share an id, one advisory on two "
        "versions of a package, are chosen with component, a cmp- handle. Pass a "
        "handle when you have one.",
        why_tool,
    ),
    _spec(
        "explain_finding",
        "Read one finding of a dep-scan scan directory together with the "
        "explanation dep-scan renders for it and the why document of the finding. "
        "The explanation is rendered for the whole scan in this version, not for "
        "the finding alone; read it as the scan's context around the finding. "
        "Call why for the same document without the scan-wide text, and for any "
        "other subject. An id shared by findings on two versions of a package "
        "needs component, as for get_finding.",
        explain_finding_tool,
    ),
    _spec(
        "coverage",
        "Report a dep-scan scan directory's coverage: the manifest's stage "
        "entries, the reasons parts of the analysis did not run, and the "
        "checks the scan did not run.",
        coverage_tool,
    ),
    _spec(
        "list_components",
        "List the components of a dep-scan scan's BOM, one page at a time. "
        "Pass nextCursor from the previous page to read on.",
        list_components_tool,
    ),
    _spec(
        "list_services",
        "List the CycloneDX services of a dep-scan scan from its evidence "
        "records, one page at a time: each service's name, endpoints, "
        "stated authentication, trust zone, producing detector and finding "
        "count. Authentication no trusted producer stated reads as not "
        "stated. Pass nextCursor from the previous page to read on.",
        list_services_tool,
    ),
    _spec(
        "list_ai_components",
        "List the AI inventory of a dep-scan scan from its evidence "
        "records, one page at a time: models, datasets, MCP servers and "
        "agent configurations with the risk properties each record "
        "states. Pass nextCursor from the previous page to read on.",
        list_ai_components_tool,
    ),
    _spec(
        "list_memory_safety",
        "List the memory-safety posture of a dep-scan scan from its "
        "evidence records, one page at a time: defect, review and "
        "unsafe-boundary facts per component with their producers, the "
        "per-binary blint coverage and hardening rows, and the explicit "
        "not-assessed list, each paged by the same cursor with its own "
        "total. Facts only, never a score. Pass nextCursor from the "
        "previous page to read on.",
        list_memory_safety_tool,
    ),
    _spec(
        "list_crypto",
        "List the post-quantum migration view of a dep-scan scan, one page "
        "at a time: cryptographic asset uses with their function, IR 8547 "
        "class, CNSA status, reach, readiness facts and next step, the "
        "dependency readiness rows (the first post-quantum library version, "
        "the TLS default at the installed version, the SSH default), the "
        "crypto findings, and the explicit not-assessed list, each paged "
        "by the same cursor with its own total, under the action "
        "summaries. Pass action (inventory, tls, ca, resign, update, triage or "
        "unassessed) to list only the assets, dependencies and findings under "
        "one action; the not-assessed list stays whole. Facts only, never a "
        "score. Pass nextCursor from the previous page to read on.",
        list_crypto_tool,
    ),
    _spec(
        "crypto_plan",
        "Return one page of the migration plan the `depscan crypto --plan` "
        "verb builds for a dep-scan scan: ordered steps in seven kinds "
        "(upgrade a runtime or base image, upgrade a library, change a "
        "setting, change code, re-issue a key or certificate, isolate and "
        "monitor, assess a certificate no algorithm table classifies), each naming the cdxgen fact it rests on and the findings "
        "it closes by id, with the conflicts between steps and the rows no "
        "step covers. The steps, the conflicts and the not-assessed rows "
        "page by the same cursor; the outcome and the inventory counts are "
        "complete on every page. The plan is never applied by this tool, "
        "and dep-scan never edits files: a person, or an agent with the "
        "user's consent, applies the steps and re-scans. Pass policy "
        "(nist-ir-8547 or cnsa-2.0) for the profile the plan is built "
        "under.",
        crypto_plan_tool,
    ),
    _spec(
        "list_projects",
        "List the projects of a dep-scan scan, one page at a time: each "
        "project's repository unit (for a workspace scan), its directory "
        "below the scanned tree, its BOM, and why it was not assessed when "
        "it was not. The repositories of a workspace scan are named beside "
        "the projects.",
        list_projects_tool,
    ),
    _spec(
        "get_evidence",
        "Answer an evidence question about a dep-scan scan: ask by purl "
        "(where is this package used), by file and optional line (what "
        "does this line use), or by symbol, and narrow with kind, "
        "producer, unit or project (pass the cmp-, unit: and project: handles "
        "when you have them). Each record carries its ev- id, its "
        "locations as file and line, its callstack frames, and the raw "
        "report path it was read from. One page at a time, ten records by "
        "default; pass nextCursor "
        "from the previous page to read on.",
        get_evidence_tool,
    ),
    _spec(
        "get_slices",
        "Read the records of one slices kind for one project of a dep-scan "
        "scan: the slice_kind (callsites, data-flow, deps, reachables, "
        "semantics, usages), the project_type, and optionally its token and "
        "repository unit. One page at a time, ten records by default; pass "
        "nextCursor from the previous page to read on. Each record names the "
        "slices file it was read from, and the answer names it as slicesFile "
        "when the selection is one project's file of one kind.",
        get_slices_tool,
    ),
    _spec(
        "diff_scans",
        "Compare two dep-scan scan directories by finding fingerprint: the "
        "findings the later scan added, fixed (with the reason when the scans "
        "show one) or changed (each field with both values), what the two "
        "scans looked at differently (database, analyzers, units), and for "
        "workspace scans the units that were added, removed or moved. A "
        "finding triaged away is reported as triaged, not fixed, and a "
        "finding of a unit the later scan did not cover is not fixed either. "
        "Each list carries ten findings unless limit says otherwise, with its "
        "full count beside it.",
        diff_scans_tool,
    ),
    _spec(
        "doctor",
        "Report the tools, data and capabilities dep-scan sees on this "
        "machine, as the depscan doctor command does. A missing tool or "
        "database is a reported state, not an error.",
        doctor_tool,
    ),
    _spec(
        "vdb_status",
        "Report the local vulnerability database and shard store state, as "
        "the depscan vdb info command does.",
        vdb_status_tool,
    ),
    _spec(
        "run_scan",
        "Plan or run one dep-scan scan. A dry run by default: it returns the "
        "depscan scan command and the effective options and executes "
        "nothing. A real run needs the server started with --allow-scans "
        "and execute set to true; it scans only targets inside the allowed "
        "roots, never runs a project's install or build steps, and runs "
        "cdxgen in secure mode.",
        run_scan_tool,
    ),
    _spec(
        "get_decisions",
        "Read the triage decisions of a dep-scan scan directory: every "
        "entry with its status (live, proposal, expired, stale, shadowed), "
        "what it matches, and the last gate result the scan recorded.",
        get_decisions_tool,
    ),
    _spec(
        "propose_triage",
        "Propose one triage decision about a finding of a scan, as a "
        "proposal a person approves with depscan triage review. The proposal "
        "goes into the decisions file depscan report would read for the scan, "
        "found relative to the scan directory; the tool creates no file other "
        "than .depscan/decisions.toml under the scanned project. The server must be started with --allow-propose; the tool "
        "never writes an approved decision, never sets an author or an "
        "approver, and never changes a person's decision.",
        propose_triage_tool,
    ),
)

_SPEC_BY_NAME = {spec.name: spec for spec in TOOL_SPECS}


# --- the MCP handlers ---------------------------------------------------------------


async def handle_list_tools(ctx, params) -> types.ListToolsResult:
    """Every tool this server serves, with its published input schema."""
    del ctx, params
    tools = [
        types.Tool(
            name=spec.name,
            description=spec.description,
            inputSchema=load_schema(spec.schema_name),
        )
        for spec in TOOL_SPECS
    ]
    return types.ListToolsResult(tools=tools)


def _chosen_scan(ctx) -> Optional[str]:
    """The scan directory ``use_scan`` chose, or None. The server runs over
    stdio for one client, so the server's own state is the session: the
    choice lives as long as the process and is lost with it."""
    chosen = ctx.lifespan_context.get("session_scan")
    return str(chosen) if chosen else None


def _with_session_scan(ctx, spec: ToolSpec, args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    """The arguments with ``scan_dir`` filled in from the session's scan when
    the call left it out, and whether that happened.

    A call that names no scan, with none chosen, is refused with the
    arguments the tool does take, so a caller learns what to pass.
    """
    properties = load_schema(spec.schema_name).get("properties") or {}
    if "scan_dir" not in properties or "scan_dir" in args:
        return args, False
    chosen = _chosen_scan(ctx)
    if chosen is None:
        raise ToolError(
            f"{spec.name} needs a scan directory and none was chosen: pass scan_dir, or "
            "call use_scan first to choose the scan every later call reads. The "
            f"arguments of {spec.name} are: {', '.join(properties)}."
        )
    return {**args, "scan_dir": chosen}, True


async def handle_call_tool(ctx, params) -> types.CallToolResult:
    """One tool call, validated, confined, paged and budgeted."""
    spec = _SPEC_BY_NAME.get(params.name)
    if spec is None:
        raise ToolError(
            f"unknown tool {params.name!r}; this server serves: "
            f"{', '.join(spec.name for spec in TOOL_SPECS)}"
        )
    args = dict(params.arguments or {})
    try:
        validate(spec.schema_name, args)
    except SchemaValidationError as exc:
        raise ToolError(
            f"the arguments do not satisfy the {spec.name} input schema: {exc}"
        ) from exc
    state = ctx.lifespan_context
    startup_roots = tuple(state.get("startup_roots") or ())
    roots = await server_mod.effective_roots_for(ctx, startup_roots)
    args, from_session = _with_session_scan(ctx, spec, args)
    # Every file the shared readers open while this call runs is checked
    # against the roots as it is opened.
    with scan_directory.confined_reads(_root_check(roots)):
        return _serve_call(ctx, spec, params.name, args, roots, from_session, state)


def _serve_call(ctx, spec, name, args, roots, from_session, state) -> types.CallToolResult:
    """Run one validated tool call and shape its result."""
    allow_scans = bool(state.get("allow_scans"))
    allow_propose = bool(state.get("allow_propose"))
    try:
        document, items, spill_dir = spec.run(
            args, roots, allow_scans=allow_scans, allow_propose=allow_propose
        )
    except SystemExit as exc:
        # No tool call may end the server.
        raise ToolError(f"{spec.name} stopped on options it cannot use") from exc
    if spec.name == "use_scan":
        previous = _chosen_scan(ctx)
        document["previous"] = json_path(previous) if previous else None
    # The calls that follow a use_scan leave scan_dir out: the scan is chosen.
    call = followups.Call(
        tool=spec.name,
        args=args,
        session=from_session or spec.name == "use_scan",
        roots=roots,
    )
    followups.attach(call, document, items)
    try:
        validate(f"depscan-mcp-{spec.name}-output", document)
    except SchemaValidationError as exc:
        raise ToolError(
            f"the {spec.name} result does not satisfy its published output "
            f"schema, so it is withheld: {exc}"
        ) from exc
    if spec.name == "use_scan":
        ctx.lifespan_context["session_scan"] = str(args["scan_dir"])
    return _document_result(name, args, document, items, spill_dir, roots)


def _within_budget(document: Dict[str, Any]) -> bool:
    serialized = json.dumps(document, separators=(",", ":"))
    return len(serialized.encode("utf-8")) <= TOOL_BUDGET_BYTES


def _spill_path(tool_name: str, args: Dict[str, Any], scan_dir: str) -> str:
    canonical = json.dumps(args, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return os.path.join(scan_dir, "mcp", f"{tool_name}-{digest}.json")


def _document_result(
    tool_name: str,
    args: Dict[str, Any],
    document: Dict[str, Any],
    items: List[Any],
    spill_dir: Optional[str],
    roots: Tuple[str, ...],
) -> types.CallToolResult:
    """The result of one tool call, over the response budget or within it.

    An oversized result is written with indent=2 into the scan directory's
    ``mcp`` directory, whose path is confined again on the way in, and the
    tool returns the file path and the item count. Without a scan directory
    to spill into the oversize is a tool error naming the budget.
    """
    if _within_budget(document):
        text = json.dumps(document, separators=(",", ":"))
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)])
    if spill_dir is None:
        raise ToolError(
            f"the {tool_name} result exceeds the {TOOL_BUDGET_BYTES}-byte "
            "response budget and there is no scan directory to spill it into; "
            "narrow the request or scan a smaller target"
        )
    spill_file = _spill_path(tool_name, args, spill_dir)
    confinement.confine(spill_file, roots)
    scan_directory.atomic_write_json(spill_file, document)
    # The envelope says what the file holds and that the answer was cut by the
    # size cap; its follow-ups are the document's own.
    envelope = {
        "file": json_path(spill_file),
        "count": len(items),
        "grounding": {**document["grounding"], "cut": "size-cap"},
        "next": document["next"],
    }
    text = json.dumps(envelope, separators=(",", ":"))
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)])
