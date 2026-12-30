"""The two fields every response of every MCP tool carries: ``grounding`` and
``next``.

``grounding`` says what a response holds: the scan it was read from, how many
of each thing it lists out of how many the question matched, the ids and
handles of the first things listed, and whether the answer is whole or was
cut by paging or by a cap. An agent that reads it knows what it has seen
without counting, and knows whether more exists.

``next`` lists two or three calls that follow from the response, with their
arguments filled in from it: ``why`` on the highest-grade finding a page
returned, ``get_evidence`` for the component a finding names, the next page
with its cursor. Each call is built from a record the response showed, and
only when the call will work on this scan: a call that needs the evidence
store is offered only when the scan has one that can be read. A test runs
every call of every tool against fixture scans, a workspace of two units
among them.

When the response was produced with the scan ``use_scan`` chose, the calls
leave ``scan_dir`` out, as the call that produced them did; otherwise they
carry it. A diff names two scans, so its calls always say which.
"""

import json
import os
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from analysis_lib.findings import handles

from depscan.commands.output import json_path
from depscan.lib import resolve as resolve_lib
from depscan.lib.scan_directory import (
    EVIDENCE_DB_FILE,
    FINDINGS_FILE,
    check_read,
    open_confined,
)
from depscan.lib.scan_query import rank_key
from depscan.lib.verdict_words import same_upgrade_count

#: How many ids a grounding block lists.
MAX_IDS = 20

#: The tools that read a scan directory through ``scan_dir``.
SCAN_TOOLS = frozenset(
    {
        "scan_summary",
        "get_focus",
        "list_findings",
        "get_finding",
        "resolve",
        "why",
        "explain_finding",
        "coverage",
        "list_components",
        "list_services",
        "list_ai_components",
        "list_memory_safety",
        "list_crypto",
        "crypto_plan",
        "list_projects",
        "get_evidence",
        "get_slices",
        "get_decisions",
        "propose_triage",
    }
)

#: Calls that work on any scan this version can load, used to bring a list of
#: follow-ups up to two.
_SAFE = (
    (
        "scan_summary",
        {},
        "Summarise the scan: its manifest, its findings by category and severity.",
    ),
    ("coverage", {}, "See which stages and analyzers ran, and what the scan could not assess."),
    ("get_decisions", {}, "Read the triage decisions and the last gate result of the scan."),
    ("list_findings", {}, "List the findings of the scan."),
)


@dataclass(frozen=True)
class Call:
    """What the follow-ups need to know about the call that produced a
    response: the tool, its arguments with ``scan_dir`` filled in, whether
    the scan came from ``use_scan``, and the roots that confine its paths."""

    tool: str
    args: Dict[str, Any]
    session: bool
    roots: Tuple[str, ...]

    @property
    def scan_dir(self) -> Optional[str]:
        value = self.args.get("scan_dir") or self.args.get("new_scan_dir")
        return str(value) if value else None


def _text_path(path: str) -> str:
    return json_path(os.path.realpath(path)) or path


def _store_usable(scan_dir: Optional[str]) -> bool:
    """Whether the scan holds an evidence store this version can read: the
    calls that read evidence are offered only then."""
    if not scan_dir:
        return False
    try:
        check_read(os.path.join(scan_dir, EVIDENCE_DB_FILE))
        conn = resolve_lib.open_store(scan_dir)
    except (resolve_lib.StoreUnavailable, ValueError):
        return False
    conn.close()
    return True


def _shared_finding_ids(scan_dir: Optional[str]) -> Set[str]:
    """The finding ids that more than one finding of the scan carries: one
    advisory on two versions of a package is two findings with one id, and a
    call that names such an id alone cannot say which one it means."""
    if not scan_dir:
        return set()
    try:
        with open_confined(os.path.join(scan_dir, FINDINGS_FILE)) as fp:
            document = json.load(fp)
    except (OSError, ValueError):
        return set()
    findings = document.get("findings") if isinstance(document, dict) else None
    seen: Dict[str, int] = {}
    for finding in findings if isinstance(findings, list) else []:
        if isinstance(finding, dict) and isinstance(finding.get("id"), str):
            seen[finding["id"]] = seen.get(finding["id"], 0) + 1
    return {key for key, count in seen.items() if count > 1}


def _row_component(row: Dict[str, Any]) -> Optional[str]:
    """The handle of the first component a finding row names."""
    found = row.get("componentHandles") or handles.finding_component_handles(row)
    return found[0] if found else None


def _walk_findings(node: Any, found: List[Tuple[str, Optional[str]]]) -> None:
    """Every finding row a document lists, as its id and its first component
    handle, in document order."""
    if isinstance(node, dict):
        for key in ("handle", "id"):
            value = node.get(key)
            if isinstance(value, str) and handles.handle_kind(value) == "finding":
                found.append((value, _row_component(node)))
                break
        for value in node.values():
            _walk_findings(value, found)
    elif isinstance(node, list):
        for value in node:
            _walk_findings(value, found)


def _finding_rows(document: Dict[str, Any]) -> List[Tuple[str, Optional[str]]]:
    found: List[Tuple[str, Optional[str]]] = []
    _walk_findings(document, found)
    return found


# --- grounding ------------------------------------------------------------------------


def _ids(values: Iterable[Any]) -> List[str]:
    out: List[str] = []
    for value in values:
        if isinstance(value, str) and value and value not in out:
            out.append(value)
        if len(out) >= MAX_IDS:
            break
    return out


def _walk_handles(node: Any, found: List[str]) -> None:
    """Every handle a document names, in document order."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("handle", "id") and isinstance(value, str) and handles.handle_kind(value):
                found.append(value)
            else:
                _walk_handles(value, found)
    elif isinstance(node, list):
        for value in node:
            _walk_handles(value, found)


def _document_handles(document: Dict[str, Any]) -> List[str]:
    found: List[str] = []
    _walk_handles(document, found)
    return _ids(found)


def _count(returned: int, total: Optional[int] = None) -> Dict[str, int]:
    return {"returned": returned, "total": returned if total is None else max(total, returned)}


def _is_listing(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and isinstance(value.get("total"), int)
        and isinstance(value.get("shown"), int)
    )


def _listings(document: Dict[str, Any]) -> Dict[str, Dict[str, int]]:
    """The capped lists of a why document: every object that carries ``total``
    and ``shown``, named by the keys above it (``findings.top``)."""
    counts: Dict[str, Dict[str, int]] = {}

    def walk(node: Any, path: Tuple[str, ...]) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if _is_listing(value):
                    name = ".".join((*path, key))
                    while name in counts:
                        name += "+"
                    counts[name] = _count(value["shown"], value["total"])
                else:
                    walk(value, (*path, key))
        elif isinstance(node, list):
            for value in node:
                walk(value, path)

    walk(document, ())
    return counts


def listed_items(document: Dict[str, Any]) -> List[Any]:
    """The entries of every capped list of a why document, in document order:
    what a spilled answer counts."""
    items: List[Any] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if _is_listing(value):
                    items.extend(value.get("items") or [])
                else:
                    walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(document)
    return items


def _cut(
    document: Dict[str, Any], counts: Dict[str, Dict[str, int]], ignore: Iterable[str] = ()
) -> str:
    if document.get("nextCursor"):
        return "paging"
    skipped = set(ignore)
    if any(c["total"] > c["returned"] for name, c in counts.items() if name not in skipped):
        return "size-cap"
    return "none"


def _grounding_use_scan(document, items):
    units = document["units"]
    counts = {
        "units": _count(len(units), document["unitCount"]),
        "findings": _count(0, document["findingCount"]),
    }
    return (
        document["scan"],
        counts,
        _ids([document["scan"], *(u["handle"] for u in units)]),
        # The findings are counted, never listed, by design; the units are
        # cut at the tool's cap.
        _cut(document, counts, ignore=["findings"]),
    )


def _grounding_scan_summary(document, items):
    counts = {"findings": _count(0, document["findingCount"])}
    return document["scan"], counts, _ids([document["scan"]]), "none"


def _grounding_get_focus(document, items):
    verdict = document["verdict"]
    returned_items = document.get("items") or []
    clusters = document.get("clusters") or []
    level = int(document.get("level", 1))
    # A finding behind an item is counted by the item and not cut off.
    wanted = verdict["candidates"] - same_upgrade_count(verdict)
    counts: Dict[str, Dict[str, int]] = {
        "items": _count(len(returned_items), wanted),
        "findings": _count(len(returned_items), verdict["total"]),
    }
    if level >= 1:
        counts["clusters"] = _count(len(clusters), document.get("clustersTotal", len(clusters)))
    ids = _ids(
        [
            *(item.get("id") for item in returned_items),
            *(cluster.get("componentHandle") for cluster in clusters),
        ]
    )
    if level >= 1 and (wanted > len(returned_items) or document.get("clustersOmitted", 0) > 0):
        cut = "size-cap"
    else:
        cut = "none"
    return document.get("scan"), counts, ids, cut


def _grounding_list_findings(document, items):
    counts = {"findings": _count(len(document["findings"]), document["total"])}
    return (
        document["scan"],
        counts,
        _ids(f.get("id") for f in document["findings"]),
        _cut(document, counts),
    )


def _grounding_get_finding(document, items):
    finding = document["finding"]
    return document["scan"], {"findings": _count(1)}, _ids([finding.get("id")]), "none"


def _grounding_explain_finding(document, items):
    finding = document["finding"]
    counts = {"findings": _count(1), **_listings(document["why"])}
    return (
        document["scan"],
        counts,
        _ids([finding.get("id")]),
        _cut(document["why"], counts, ignore=["findings"]),
    )


def _grounding_coverage(document, items):
    counts = {"stages": _count(len(document["stages"]))}
    return document["scan"], counts, _ids([document["scan"]]), "none"


def _grounding_list_components(document, items):
    components = document["components"]
    counts = {"components": _count(len(components), document["total"])}
    ids = _ids(c.get("handle") for c in components)
    return document["scan"], counts, ids, _cut(document, counts)


def _grounding_list_services(document, items):
    services = document["services"]
    counts = {"services": _count(len(services), document["total"])}
    return document["scan"], counts, _ids(s.get("name") for s in services), _cut(document, counts)


def _grounding_list_memory_safety(document, items):
    components = document["components"]
    counts = {
        "components": _count(len(components), document["total"]),
        "binaries": _count(len(document["binaries"]), document["totalBinaries"]),
        "notAssessed": _count(len(document["notAssessed"]), document["totalNotAssessed"]),
    }
    return (
        document["scan"],
        counts,
        _ids(component.get("component") for component in components),
        _cut(document, counts),
    )


def _grounding_list_crypto(document, items):
    counts = {
        "assets": _count(len(document["assets"]), document["total"]),
        "dependencies": _count(len(document["dependencies"]), document["totalDependencies"]),
        "findings": _count(len(document["findings"]), document["totalFindings"]),
        "notAssessed": _count(len(document["notAssessed"]), document["totalNotAssessed"]),
    }
    ids = _ids(
        [
            *(finding.get("id") for finding in document["findings"]),
            *(asset.get("identity") for asset in document["assets"]),
        ]
    )
    return document["scan"], counts, ids, _cut(document, counts)


def _grounding_crypto_plan(document, items):
    counts = {
        "steps": _count(len(document["steps"]), document["totalSteps"]),
        "conflicts": _count(len(document["conflicts"]), document["totalConflicts"]),
        "notAssessed": _count(len(document["notAssessed"]), document["totalNotAssessed"]),
    }
    ids = _ids(
        [
            *(step.get("id") for step in document["steps"]),
            *(finding for step in document["steps"] for finding in step.get("resolves") or []),
        ]
    )
    return document["scan"], counts, ids, _cut(document, counts)


def _grounding_list_ai_components(document, items):
    components = document["components"]
    counts = {"components": _count(len(components), document["total"])}
    return (
        document["scan"],
        counts,
        _ids(c.get("name") for c in components),
        _cut(document, counts),
    )


def _grounding_list_projects(document, items):
    projects = document["projects"]
    repositories = document["repositories"]
    counts = {
        "projects": _count(len(projects), document["total"]),
        "units": _count(len(repositories)),
    }
    ids = _ids([*(p.get("handle") for p in projects), *(r.get("handle") for r in repositories)])
    return document["scan"], counts, ids, _cut(document, counts)


def _grounding_records(document, items):
    records = document["records"]
    counts = {"records": _count(len(records), document["total"])}
    return document["scan"], counts, _ids(r.get("id") for r in records), _cut(document, counts)


def _grounding_diff(document, items):
    counts = {}
    ids: List[str] = []
    for key in ("new", "fixed", "changed", "unchanged", "notScanned"):
        listing = document[key]
        counts[key] = _count(listing["returned"], listing["count"])
        ids.extend(row["id"] for row in listing["findings"])
    include_unchanged = document["unchanged"]["returned"] > 0
    cut = _cut(document, counts, ignore=[] if include_unchanged else ["unchanged"])
    return document["scans"]["new"]["handle"], counts, _ids(ids), cut


def _grounding_resolve(document, items):
    counts = {"candidates": _count(document["returned"], document["total"])}
    ids = _ids(c.get("handle") for c in document["candidates"])
    return document["scan"], counts, ids, _cut(document, counts)


def _grounding_why(document, items):
    counts = _listings(document)
    if document.get("kind") == "candidates":
        counts["candidates"] = _count(document["returned"], document["total"])
    return document.get("scan"), counts, _document_handles(document), _cut(document, counts)


def _grounding_decisions(document, items):
    counts = {
        "entries": _count(len(document["entries"])),
        "proposals": _count(len(document["proposals"])),
    }
    # The entries carry their handles; the proposals are listed by handle.
    ids = _ids([*(e.get("handle") for e in document["entries"]), *document["proposals"]])
    return document["scan"], counts, ids, "none"


def _grounding_propose(document, items):
    entry = document["entry"]
    return document["scan"], {"entries": _count(1)}, _ids([entry.get("handle")]), "none"


def _grounding_doctor(document, items):
    report = document["report"]
    counts = {
        "tools": _count(len(report.get("tools") or [])),
        "capabilities": _count(len(report.get("capabilities") or [])),
    }
    return None, counts, [], "none"


def _grounding_vdb(document, items):
    return None, {}, [], "none"


def _grounding_run_scan(document, items):
    if "entry" in document:
        return document.get("scan"), {}, _ids([document.get("scan")]), "none"
    return None, {}, [], "none"


_GROUNDING: Dict[str, Callable[..., Tuple[Optional[str], Dict[str, Any], List[str], str]]] = {
    "use_scan": _grounding_use_scan,
    "scan_summary": _grounding_scan_summary,
    "get_focus": _grounding_get_focus,
    "list_findings": _grounding_list_findings,
    "get_finding": _grounding_get_finding,
    "resolve": _grounding_resolve,
    "why": _grounding_why,
    "explain_finding": _grounding_explain_finding,
    "coverage": _grounding_coverage,
    "list_components": _grounding_list_components,
    "list_services": _grounding_list_services,
    "list_ai_components": _grounding_list_ai_components,
    "list_memory_safety": _grounding_list_memory_safety,
    "list_crypto": _grounding_list_crypto,
    "crypto_plan": _grounding_crypto_plan,
    "list_projects": _grounding_list_projects,
    "get_evidence": _grounding_records,
    "get_slices": _grounding_records,
    "diff_scans": _grounding_diff,
    "doctor": _grounding_doctor,
    "vdb_status": _grounding_vdb,
    "run_scan": _grounding_run_scan,
    "get_decisions": _grounding_decisions,
    "propose_triage": _grounding_propose,
}


def grounding(call: Call, document: Dict[str, Any], items: List[Any]) -> Dict[str, Any]:
    """The grounding block of a response."""
    scan, counts, ids, cut = _GROUNDING[call.tool](document, items)
    return {"scan": scan, "counts": counts, "ids": ids, "cut": cut}


# --- next -----------------------------------------------------------------------------


class _Plan:
    """The follow-ups of one response, in the order they are offered."""

    def __init__(self, call: Call, document: Dict[str, Any], items: List[Any]) -> None:
        self.call = call
        self.document = document
        self.items = items
        self.calls: List[Dict[str, Any]] = []
        self._seen = set()
        scan_dir = call.scan_dir
        self.scan_dir_text = _text_path(scan_dir) if scan_dir else None
        self._store: Optional[bool] = None
        self._shared: Dict[Optional[str], Set[str]] = {}

    @property
    def store(self) -> bool:
        if self._store is None:
            self._store = _store_usable(self.call.scan_dir)
        return self._store

    def add(
        self,
        tool: str,
        arguments: Dict[str, Any],
        reason: str,
        *,
        scan_dir: Optional[str] = None,
        explicit: bool = False,
    ) -> None:
        args = dict(arguments)
        if tool in SCAN_TOOLS:
            target = scan_dir or self.scan_dir_text
            if target and (explicit or not self.call.session):
                args["scan_dir"] = target
        key = (tool, json.dumps(args, sort_keys=True))
        if key in self._seen:
            return
        self._seen.add(key)
        self.calls.append({"tool": tool, "arguments": args, "reason": reason})

    def shared(self, finding_id: str, scan_dir: Optional[str] = None) -> bool:
        """Whether more than one finding of the scan carries this id."""
        directory = scan_dir or self.call.scan_dir
        if directory not in self._shared:
            self._shared[directory] = _shared_finding_ids(directory)
        return finding_id in self._shared[directory]

    def why(
        self,
        subject: str,
        reason: str,
        *,
        component: Optional[str] = None,
        **kwargs: Any,
    ) -> None:
        """Offer why on ``subject``. A finding id that several findings share
        is offered with the handle of the component the finding is on, or,
        when the response does not say which finding it means, as a resolve
        that lists them."""
        if handles.handle_kind(subject) == "finding" and self.shared(
            subject, kwargs.get("scan_dir")
        ):
            if component:
                self.add("why", {"subject": subject, "component": component}, reason, **kwargs)
            else:
                self.add(
                    "resolve",
                    {"text": subject},
                    "This id names several findings, one for each version of a package; "
                    "list them to choose.",
                    **kwargs,
                )
            return
        self.add("why", {"subject": subject}, reason, **kwargs)

    def finish(self) -> List[Dict[str, Any]]:
        out = self.calls[:3]
        if len(out) < 2 and self.call.scan_dir:
            for tool, arguments, reason in _SAFE:
                if tool == self.call.tool:
                    continue
                self.add(tool, arguments, reason)
                out = self.calls[:3]
                if len(out) >= 2:
                    break
        return out


def _top(findings: Iterable[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    ranked = sorted((f for f in findings if isinstance(f, dict)), key=rank_key)
    return ranked[0] if ranked else None


def _first_component_handle(finding: Dict[str, Any]) -> Optional[str]:
    found = handles.finding_component_handles(finding)
    return found[0] if found else None


def _evidence_of(plan: _Plan, component: Optional[str], reason: str) -> None:
    if component and plan.store:
        plan.add("get_evidence", {"purl": component}, reason)


def _findings_of(plan: _Plan, component: Optional[str], reason: str) -> None:
    if component:
        plan.add("list_findings", {"purl": component}, reason)


def _next_page(plan: _Plan, tool: str) -> None:
    cursor = plan.document.get("nextCursor")
    if cursor:
        arguments = {k: v for k, v in plan.call.args.items() if k != "scan_dir"}
        arguments["cursor"] = cursor
        plan.add(tool, arguments, "Read the next page.")


def _next_use_scan(plan: _Plan) -> None:
    document = plan.document
    plan.add("scan_summary", {}, "Read the counts of the scan you chose.")
    plan.add(
        "list_findings",
        {"grade": ["critical", "high"]},
        "List the findings of grade high or above.",
    )
    if document["workspace"] and document["units"]:
        plan.why(document["units"][0]["handle"], "Explain the first unit of the workspace.")
    else:
        plan.add("coverage", {}, "See what the scan left unassessed.")


def _next_scan_summary(plan: _Plan) -> None:
    top = _top(plan.items)
    if top:
        plan.why(top["id"], "Explain the highest-grade finding.", component=_row_component(top))
    plan.add("coverage", {}, "See which stages and analyzers ran.")
    plan.add("get_decisions", {}, "Read the triage decisions and the gate result.")


def _next_get_focus(plan: _Plan) -> None:
    items = plan.document.get("items") or []
    clusters = plan.document.get("clusters") or []
    if items:
        first = items[0]
        plan.why(
            first["id"],
            "Explain the top focus item: its grade, evidence and fix.",
            component=_row_component(first),
        )
    if clusters:
        first_cluster = clusters[0]
        handle = first_cluster.get("componentHandle")
        if handle:
            plan.add(
                "list_findings",
                {"purl": handle},
                "List all findings in the top remedy cluster.",
            )
    plan.add("coverage", {}, "See which stages and analyzers ran.")


def _next_list_findings(plan: _Plan) -> None:
    top = _top(plan.document["findings"])
    if top:
        plan.why(
            top["id"],
            "Explain the highest-grade finding of this page.",
            component=_row_component(top),
        )
        _evidence_of(
            plan, _first_component_handle(top), "See where the component of that finding is used."
        )
    _next_page(plan, "list_findings")
    if not top:
        plan.add("scan_summary", {}, "Summarise the scan.")


def _next_get_finding(plan: _Plan) -> None:
    finding = plan.document["finding"]
    plan.why(
        finding["id"],
        "Explain this finding: its grade, its evidence and where it lives.",
        component=_row_component(finding),
    )
    component = _first_component_handle(finding)
    _evidence_of(plan, component, "See where the component of this finding is used.")
    _findings_of(plan, component, "List the other findings on the same component.")


def _next_explain_finding(plan: _Plan) -> None:
    finding = plan.document["finding"]
    component = _first_component_handle(finding)
    _evidence_of(plan, component, "See where the component of this finding is used.")
    _findings_of(plan, component, "List the other findings on the same component.")
    plan.add("get_decisions", {}, "Read the triage decisions that may select this finding.")


def _next_coverage(plan: _Plan) -> None:
    plan.add("scan_summary", {}, "Summarise the scan.")
    plan.add("get_decisions", {}, "Read the triage decisions and the gate result.")
    plan.add("list_findings", {}, "List the findings of the scan.")


def _next_list_components(plan: _Plan) -> None:
    components = [c for c in plan.document["components"] if c.get("handle")]
    if components:
        first = components[0]["handle"]
        plan.why(first, "Explain why the first component is in the scan.")
        _evidence_of(plan, first, "See where the first component is used.")
    _next_page(plan, "list_components")


def _next_list_services(plan: _Plan) -> None:
    if any(service.get("findings") for service in plan.document["services"]):
        plan.add("list_findings", {}, "List the findings sitting on these services.")
    _next_page(plan, "list_services")


def _next_list_memory_safety(plan: _Plan) -> None:
    if any(
        fact.get("fact") in ("defect", "review")
        for component in plan.document["components"]
        for fact in component.get("facts") or []
    ):
        plan.add("list_findings", {}, "List the memory-safety findings behind these facts.")
    _next_page(plan, "list_memory_safety")


def _next_list_crypto(plan: _Plan) -> None:
    if plan.document["findings"]:
        plan.add(
            "why",
            {"subject": plan.document["findings"][0]["id"]},
            "Explain the first crypto finding in this list.",
        )
    _next_page(plan, "list_crypto")


def _next_crypto_plan(plan: _Plan) -> None:
    steps = plan.document["steps"]
    if steps:
        first = steps[0]
        resolved = first.get("resolves") or []
        if resolved:
            plan.why(
                resolved[0],
                f"Explain the first finding step {first.get('id')} closes.",
            )
        else:
            plan.add("list_crypto", {}, "Read the migration view the plan was built from.")
    _next_page(plan, "crypto_plan")


def _next_list_ai_components(plan: _Plan) -> None:
    if plan.document["components"]:
        plan.add("list_findings", {}, "List the findings of the scan, AI findings included.")
    _next_page(plan, "list_ai_components")


def _next_list_projects(plan: _Plan) -> None:
    projects = plan.document["projects"]
    repositories = plan.document["repositories"]
    if projects:
        plan.why(projects[0]["handle"], "Explain what the first project is made of.")
    if repositories:
        plan.why(repositories[0]["handle"], "Explain what the first unit is made of.")
    _next_page(plan, "list_projects")


def _next_records(plan: _Plan) -> None:
    records = plan.document["records"]
    if records:
        plan.why(
            records[0]["id"], "Explain the first record: its producer, its path and what it backs."
        )
        purls = records[0].get("purls") or []
        if purls:
            plan.why(
                handles.component_handle(purls[0]),
                "Explain why the component the record names is in the scan.",
            )
    _next_page(plan, plan.call.tool)


def _next_diff(plan: _Plan) -> None:
    document = plan.document
    old_dir = _text_path(str(plan.call.args["old_scan_dir"]))
    new_dir = _text_path(str(plan.call.args["new_scan_dir"]))
    for key, label, directory in (
        ("new", "Explain the highest-grade new finding.", new_dir),
        ("changed", "Explain the highest-grade changed finding.", new_dir),
        ("fixed", "Explain a finding the earlier scan had and the later one does not.", old_dir),
    ):
        rows = document[key]["findings"]
        if rows:
            plan.why(
                rows[0]["id"],
                label,
                component=_row_component(rows[0]),
                scan_dir=directory,
                explicit=True,
            )
    plan.add("scan_summary", {}, "Summarise the later scan.", scan_dir=new_dir, explicit=True)
    plan.add(
        "coverage", {}, "See what the later scan left unassessed.", scan_dir=new_dir, explicit=True
    )


def _candidate_calls(plan: _Plan, candidates: List[Dict[str, Any]]) -> None:
    """The follow-ups of a list of candidates: explain the first two, then
    the question that suits the first one's kind."""
    for candidate in candidates[:2]:
        plan.why(
            candidate["handle"],
            f"Explain the {candidate['kind']} {candidate.get('label') or candidate['handle']}.",
            component=(candidate.get("narrowedBy") or {}).get("component"),
        )
    if not candidates:
        return
    first = candidates[0]
    kind, handle = first["kind"], first["handle"]
    if kind == "component":
        if first.get("findingCount"):
            _findings_of(plan, handle, "List the findings on this component.")
        _evidence_of(plan, handle, "See where this component is used.")
    elif kind == "finding":
        component = (first.get("componentHandles") or [None])[0]
        _evidence_of(plan, component, "See where the component of this finding is used.")
    elif kind == "file" and plan.store:
        plan.add(
            "get_evidence",
            {"file": handle[len(handles.FILE_PREFIX) :]},
            "See what this file uses.",
        )


def _next_resolve(plan: _Plan) -> None:
    _candidate_calls(plan, plan.document["candidates"])
    if not plan.document["candidates"]:
        plan.add("scan_summary", {}, "Summarise the scan.")


def _next_why(plan: _Plan) -> None:
    document = plan.document
    kind = document.get("kind")
    found = _document_handles(document)
    own = (document.get("subject") or {}).get("handle")
    by_kind: Dict[str, List[str]] = {}
    for handle in found:
        if handle != own:
            by_kind.setdefault(handles.handle_kind(handle) or "", []).append(handle)
    rows = [row for row in _finding_rows(document) if row[0] != own]
    if kind == "candidates":
        _candidate_calls(plan, document["candidates"])
    elif kind == "finding":
        component = (by_kind.get("component") or [None])[0]
        if component:
            plan.why(component, "Explain why the component is in the scan.")
            _evidence_of(plan, component, "See where the component is used.")
            _findings_of(plan, component, "List the findings on the same component.")
    elif kind == "component":
        for finding, _ in rows[:1]:
            plan.why(
                finding, "Explain the highest-grade finding on this component.", component=own
            )
        if own:
            _evidence_of(plan, own, "See where the component is used.")
        for project in by_kind.get("project", [])[:1]:
            plan.why(project, "Explain the first project that declares it.")
    elif kind == "file":
        if own and own.startswith(handles.FILE_PREFIX) and plan.store:
            plan.add(
                "get_evidence",
                {"file": own[len(handles.FILE_PREFIX) :]},
                "See what the file uses.",
            )
        for component in by_kind.get("component", [])[:1]:
            plan.why(component, "Explain the first component the file uses.")
    elif kind in ("project", "unit", "scan"):
        for finding, component in rows[:1]:
            plan.why(finding, "Explain the highest-grade finding.", component=component)
        for unit in by_kind.get("unit", [])[:1]:
            plan.why(unit, "Explain the first unit.")
        for component in by_kind.get("component", [])[:1]:
            plan.why(component, "Explain the first component.")
        if kind == "scan":
            plan.add("coverage", {}, "See which stages and analyzers ran.")
    elif kind == "evidence":
        for component in by_kind.get("component", [])[:1]:
            plan.why(component, "Explain the component the record is about.")
        for finding, component in rows[:1]:
            plan.why(finding, "Explain the finding the record backs.", component=component)
    else:
        plan.add("scan_summary", {}, "Summarise the scan.")


def _next_get_decisions(plan: _Plan) -> None:
    document = plan.document
    for entry in document["entries"]:
        matches = entry.get("matches") or []
        if matches:
            plan.why(matches[0], "Explain a finding a decision selects.")
            break
    plan.add("scan_summary", {}, "Summarise the scan.")
    plan.add("list_findings", {"triage": ["none"]}, "List the findings no decision selects.")


def _next_propose(plan: _Plan) -> None:
    entry = plan.document["entry"]
    plan.add("get_decisions", {}, "Read the proposal back with the other decisions.")
    if entry.get("finding"):
        plan.why(entry["finding"], "Explain the finding the proposal is about.")
    plan.add("scan_summary", {}, "Summarise the scan.")


def _first_root(plan: _Plan) -> Optional[str]:
    for root in plan.call.roots:
        if os.path.isdir(root):
            return json_path(root)
    return None


def _next_doctor(plan: _Plan) -> None:
    plan.add("vdb_status", {}, "Check the vulnerability database a scan matches against.")
    root = _first_root(plan)
    if root:
        plan.add(
            "run_scan",
            {"target": root},
            "Plan a scan of an allowed directory, without running it.",
        )


def _next_vdb_status(plan: _Plan) -> None:
    plan.add("doctor", {}, "See the tools and capabilities of this machine.")
    root = _first_root(plan)
    if root:
        plan.add(
            "run_scan",
            {"target": root},
            "Plan a scan of an allowed directory, without running it.",
        )


def _next_run_scan(plan: _Plan) -> None:
    document = plan.document
    entry = document.get("entry")
    scan_dir = (entry or {}).get("scanDir")
    if scan_dir:
        plan.add("use_scan", {"scan_dir": scan_dir}, "Read the scan this run wrote.")
        plan.add("scan_summary", {}, "Summarise it.", scan_dir=scan_dir, explicit=True)
    else:
        plan.add("doctor", {}, "See which tools and capabilities a scan can use here.")
        plan.add("vdb_status", {}, "Check the vulnerability database a scan matches against.")


_NEXT: Dict[str, Callable[[_Plan], None]] = {
    "use_scan": _next_use_scan,
    "scan_summary": _next_scan_summary,
    "get_focus": _next_get_focus,
    "list_findings": _next_list_findings,
    "get_finding": _next_get_finding,
    "resolve": _next_resolve,
    "why": _next_why,
    "explain_finding": _next_explain_finding,
    "coverage": _next_coverage,
    "list_components": _next_list_components,
    "list_services": _next_list_services,
    "list_ai_components": _next_list_ai_components,
    "list_memory_safety": _next_list_memory_safety,
    "list_crypto": _next_list_crypto,
    "crypto_plan": _next_crypto_plan,
    "list_projects": _next_list_projects,
    "get_evidence": _next_records,
    "get_slices": _next_records,
    "diff_scans": _next_diff,
    "doctor": _next_doctor,
    "vdb_status": _next_vdb_status,
    "run_scan": _next_run_scan,
    "get_decisions": _next_get_decisions,
    "propose_triage": _next_propose,
}


def next_calls(call: Call, document: Dict[str, Any], items: List[Any]) -> List[Dict[str, Any]]:
    """Two or three calls that follow from a response."""
    plan = _Plan(call, document, items)
    _NEXT[call.tool](plan)
    return plan.finish()


def attach(call: Call, document: Dict[str, Any], items: List[Any]) -> None:
    """Add ``grounding`` and ``next`` to a response, in place. ``items`` are
    the entries the response lists, as the tool returned them."""
    document["grounding"] = grounding(call, document, items)
    document["next"] = next_calls(call, document, items)
