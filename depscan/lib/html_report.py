"""The self-contained HTML report of a scan directory.

The renderer reads the four documents a scan writes, the findings file, the
manifest, ``depscan.focus.json`` and ``depscan.expectations.json``, with
the dependency paths of :func:`dependency_facts` and, when the run has a
baseline, the comparison the Markdown summary makes, and writes one
``depscan.html`` that needs nothing from the network: the styles
and the small filter script are inline, there are no images, fonts or
scripts to load, and the only links are the http and https references the
findings themselves carry. Every value that comes from the scanned project
or an advisory is HTML-escaped by Jinja2's autoescape, so markup in a title
or a package name is shown as text.

The page works with JavaScript off. Every finding is in the document; the
filter and sort controls only hide and reorder what is already there.

The same documents drive the Markdown pull-request summary, so
:mod:`depscan.lib.markdown_report` and this module show one scan the same
way; helpers are shared rather than copied.
"""

import json
import os
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote

from jinja2 import Environment, FileSystemLoader

from analysis_lib import analyzers as analyzers_lib
from analysis_lib import matchbasis
from analysis_lib.evidence.service_facts import redact_credentials
from analysis_lib.function_reach import match_label
from analysis_lib.go_build import build_label, build_sentence
from depscan.lib import action_plan, markdown_report, reach_view
from depscan.lib.verdict_words import (
    EXCLUSION_WORDS,
    coverage_sentence,
    exclusion_summary,
    unevaluated_words,
)

#: Template directory of this module, and the one page template.
_TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "html_report_templates")
_TEMPLATE_NAME = "report.html.j2"

#: Order filters and sorts use. Anything absent sorts last.
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "unknown")
GRADE_ORDER = ("critical", "high", "moderate", "low", "shielded", "unassessed")
#: The category display order, from the analyzer registry's category table,
#: which is where the surfaces' category order lives.
CATEGORY_ORDER = analyzers_lib.category_order()
TRIAGE_ORDER = (
    "in_triage",
    "exploitable",
    "not_affected",
    "false_positive",
    "resolved",
    "resolved_with_pedigree",
)
AXES = ("presence", "reach", "exposure", "barrier")

#: Most witness paths the reachability table lists, findings named beside
#: one of them, and service findings linked before the rest are counted.
MAX_FLOWS = 50
MAX_FLOW_FINDINGS = 10
MAX_SERVICE_FINDINGS = 5
#: Most endpoints of a service listed before the rest are folded away.
MAX_ENDPOINTS = 8

_NO_EVIDENCE = "The evidence store was not read for this page."
_NOT_GRADED = (
    "The finding carries no exploitability assessment, so the scan records nothing "
    "about how it is reached."
)

#: Display rank maps for the sort keys written into ``data-*`` attributes.
_ORDER_RANK = {
    name: {value: index for index, value in enumerate(order)}
    for name, order in (
        ("severity", SEVERITY_ORDER),
        ("grade", GRADE_ORDER),
        ("category", CATEGORY_ORDER),
        ("triage", TRIAGE_ORDER),
    )
}


def _d(value: Any) -> Dict[str, Any]:
    """``value`` when it is a dict, else an empty one."""
    return value if isinstance(value, dict) else {}


def _l(value: Any) -> List[Any]:
    """``value`` when it is a list, else an empty one."""
    return value if isinstance(value, list) else []


def _s(value: Any) -> str:
    """``value`` as trimmed text, or the empty string."""
    return str(value).strip() if value is not None else ""


def _count_by(findings: List[Dict[str, Any]], key: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for finding in findings:
        value = _s(_d(finding).get(key)) or "unknown"
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))


def reference_link(url: Any) -> Tuple[Optional[str], str]:
    """The reference URL as a link target, or None with the reason it stays
    text.

    Only an http or https URL with a host is linked, judged by
    :func:`depscan.lib.markdown_report.validate_report_url`, which strips
    whitespace, control characters and HTML entities first, so
    ``javascript:`` and ``data:`` schemes and their encoded spellings are
    refused. A URL that only passes after that clean-up is not linked
    either: the link would open an address other than the text the page
    shows.
    """
    text = _s(url)
    if not text:
        return None, "empty"
    if len(text) > markdown_report.MAX_REPORT_URL_CHARS:
        return None, f"longer than {markdown_report.MAX_REPORT_URL_CHARS} characters"
    try:
        checked = markdown_report.validate_report_url(text)
    except markdown_report.ReportUrlError:
        return None, "only http and https URLs with a host are linked"
    if checked != text:
        return None, (
            "it holds whitespace, control characters or HTML entities, so the "
            "address would differ from the text shown"
        )
    href = markdown_report._safe_url(checked)
    if href is None:
        return None, "only http and https URLs with a host are linked"
    return href, ""


def safe_href(url: Any) -> Optional[str]:
    """The reference URL as a link target, or None when it must stay text;
    see :func:`reference_link`."""
    return reference_link(url)[0]


def _rank(name: str, value: str) -> int:
    return _ORDER_RANK.get(name, {}).get(value, len(_ORDER_RANK.get(name, ())))


def _in_order(name: str, counts: Dict[str, int]) -> Dict[str, int]:
    """``counts`` from the worst severity or grade to the mildest."""
    return dict(sorted(counts.items(), key=lambda entry: _rank(name, entry[0])))


def _tree_label(ref: Any) -> str:
    """A purl as the dependency tree names it: ``name@version`` with its
    namespace, without the ``pkg:type/`` prefix and the qualifiers."""
    text = _s(ref)
    if not text.startswith("pkg:") or "/" not in text:
        return text
    body = text[len("pkg:") :].split("/", 1)[1]
    body = body.split("?", 1)[0].split("#", 1)[0]
    return unquote(body)


def _tree_text(root: str, path: List[str], truncated: bool) -> str:
    """The dependency path as an indented tree, the root first."""
    lines = [root] if root else []
    depth = 0
    for step in path:
        if not lines:
            lines.append(step)
            continue
        lines.append("    " * depth + "\u2514\u2500\u2500 " + step)
        depth += 1
    if truncated:
        lines.append("    " * depth + "\u2514\u2500\u2500 ...")
    return "\n".join(lines)


def dependency_facts(
    reports_dir: Optional[str],
    findings: Any,
    *,
    manifest: Any = None,
) -> Dict[str, List[Dict[str, Any]]]:
    """How each vulnerable component sits in its project's dependency
    graph, keyed by comparable purl, for the findings' evidence paths.

    The facts are the BOM declarations the remedy clusters use
    (:func:`depscan.lib.focus.declarations_for_scan`: ``evidence.db`` when
    the scan has one, else the BOMs the manifest lists), each with the
    project's root component added from its BOM, so the tree starts at the
    project the way the console report's tree does. Nothing here is fatal:
    a scan directory without either source gives no facts, and the page
    falls back to the remedy cluster's parents.
    """
    from depscan.lib import focus as focus_lib
    from depscan.lib import scan_directory, scan_facts

    if not reports_dir or not os.path.isdir(str(reports_dir)):
        return {}
    try:
        declarations = focus_lib.declarations_for_scan(
            str(reports_dir),
            [finding for finding in _l(findings) if isinstance(finding, dict)],
            manifest=_d(manifest),
        )
    except Exception:  # noqa: BLE001 - the evidence path is optional context
        return {}
    out: Dict[str, List[Dict[str, Any]]] = {}
    for key, facts in _d(declarations).items():
        enriched = []
        for fact in _l(facts):
            if not isinstance(fact, dict):
                continue
            item = dict(fact)
            bom = _s(item.get("bom"))
            if bom and "root" not in item:
                try:
                    index = scan_facts.bom_index(scan_directory.output_path(str(reports_dir), bom))
                except ValueError:
                    index = None
                item["root"] = index.root_ref if index is not None else None
            enriched.append(item)
        if enriched:
            out[_s(key)] = enriched
    return out


def service_ai_facts(
    reports_dir: Optional[str],
    findings: Any,
) -> Tuple[List[Dict[str, Any]], Dict[str, List[Dict[str, Any]]]]:
    """The services table and AI inventory of a scan directory, from its
    evidence store: the rows :mod:`depscan.lib.service_ai_review`
    builds from the same records the console tables read. A directory
    without a readable store gives no facts and the page falls back to
    its not-available lines."""
    from depscan.lib import service_ai_review

    records = service_ai_review.records_for_scan(reports_dir)
    services = service_ai_review.service_rows_with_findings(records, _l(findings))
    inventory = service_ai_review.ai_inventory_rows(records)
    if service_ai_review.ai_inventory_is_empty(inventory):
        inventory = {}
    return services, inventory


def _dependency_views(
    components: List[str],
    dependencies: Dict[str, List[Dict[str, Any]]],
    cluster: Dict[str, Any],
) -> Dict[str, Any]:
    """The evidence path lines of one finding: a tree per project the
    component is declared in, or the remedy cluster's direct parents and
    versions in use when the scan holds no declaration facts."""
    from analysis_lib.purls import comparable_purl

    trees = []
    for component in components:
        for fact in dependencies.get(comparable_purl(component), [])[:5]:
            path = [_tree_label(step) for step in _l(fact.get("dependencyPath")) if _s(step)]
            if not path:
                continue
            parents = [
                _tree_label(_d(parent).get("purl"))
                for parent in _l(fact.get("directParents"))
                if _s(_d(parent).get("purl"))
            ]
            total = fact.get("directParentsTotal")
            trees.append(
                {
                    "project": _s(fact.get("handle")),
                    "bom": _s(fact.get("bom")),
                    "direct": fact.get("direct"),
                    "tree": _tree_text(
                        _tree_label(fact.get("root")),
                        path,
                        bool(fact.get("dependencyPathTruncated")),
                    ),
                    "parents": parents[:8],
                    "parents_more": max(
                        0, (total if isinstance(total, int) else len(parents)) - 8
                    ),
                }
            )
    parents = [
        _tree_label(_d(parent).get("purl"))
        for parent in _l(cluster.get("directParents"))
        if _s(_d(parent).get("purl"))
    ]
    versions = [
        _tree_label(_d(entry).get("purl")) or _s(_d(entry).get("version"))
        for entry in _l(cluster.get("versionsInUse"))
        if _s(_d(entry).get("purl")) or _s(_d(entry).get("version"))
    ]
    return {
        "dependency_trees": trees,
        "cluster_parents": parents[:8] if not trees else [],
        "cluster_dependency_type": _s(cluster.get("dependencyType")) if not trees else "",
        "cluster_versions": versions[:8] if not trees else [],
    }


def _match_basis_text(doc: Dict[str, Any]) -> Dict[str, str]:
    """The match basis of a finding as the detail shows it: its sentence,
    or for a database-match finding without one the sentence that says the
    scan records none. Both read as ``depscan why`` words them."""
    basis = matchbasis.basis_of(doc)
    if basis is not None:
        return {"text": matchbasis.basis_sentence(basis), "missing": ""}
    if matchbasis.lacks_basis(doc):
        reason = matchbasis.NO_BASIS_REASON
        return {"text": "", "missing": reason[0].upper() + reason[1:] + "."}
    return {"text": "", "missing": ""}


def _finding_view(
    finding: Any,
    index: int,
    cluster_of: Dict[str, str],
    clusters_by_id: Optional[Dict[str, Dict[str, Any]]] = None,
    dependencies: Optional[Dict[str, List[Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """One finding as the template reads it, tolerating any wrong type.

    Fields the schema promises but the document does not carry correctly
    render as absent; the malformations are named on the finding's own
    caveat line, so nothing disappears without a count.
    """
    doc = _d(finding)
    view: Dict[str, Any] = {
        "index": index,
        "dom_id": f"finding-{index}",
        "id": _s(doc.get("id")) or "-",
        "short_id": _s(doc.get("id"))[:16] or "-",
        "category": _s(doc.get("category")) or "unknown",
        "rule": _s(doc.get("rule")) or "-",
        "title": _s(doc.get("title")) or "-",
        "severity": _s(doc.get("severity")) or "unknown",
        "confidence": _s(doc.get("confidence")),
        "cwes": [cwe for cwe in _l(doc.get("cwes")) if isinstance(cwe, int)],
        "components": [_s(component) for component in _l(doc.get("components")) if _s(component)],
        "match_basis": _match_basis_text(doc),
        "producer": _d(doc.get("producer")),
        "baseline": _s(doc.get("baseline")),
        "cluster_id": cluster_of.get(_s(doc.get("id")), ""),
        "caveats": [],
        "raw": "",
    }
    if not isinstance(finding, dict):
        # Every other key still gets its empty default below, so the
        # template reads the same fields for this entry as for any other.
        view["caveats"].append("the entry is not a JSON object, so none of its fields are read")
        try:
            raw = json.dumps(finding, ensure_ascii=False)
        except (TypeError, ValueError):
            raw = repr(finding)
        view["raw"] = raw[:200] + (" ..." if len(raw) > 200 else "")

    components = _l(doc.get("components"))
    handles = _l(doc.get("component_handles"))
    if components and handles and len(components) != len(handles):
        view["caveats"].append(
            f"{len(components)} components carry {len(handles)} handles; the handles are left out"
        )
        handles = []

    locations = []
    for location in _l(doc.get("locations")):
        loc = _d(location)
        if not loc:
            view["caveats"].append("one location entry is not a JSON object and is left out")
            continue
        places = []
        file = _s(loc.get("file"))
        if file:
            places.append(file)
        binary = _s(loc.get("binary"))
        if binary:
            places.append(binary)
        line = loc.get("line")
        column = loc.get("column")
        if isinstance(line, int) and line >= 1:
            spot = f"line {line}"
            if isinstance(column, int) and column >= 1:
                spot += f", column {column}"
            end_line = loc.get("end_line")
            if isinstance(end_line, int) and end_line >= 1 and end_line != line:
                spot += f" to {end_line}"
            places.append(spot)
        elif isinstance(loc.get("offset"), int):
            places.append(f"offset {loc['offset']}")
        function = _s(loc.get("function"))
        locations.append(
            {
                "where": ": ".join(places) or "location given without a place",
                "function": function,
            }
        )
    view["locations"] = locations

    exploitability = _d(doc.get("exploitability"))
    axes_doc = _d(exploitability.get("axes"))
    axes = []
    for axis in AXES:
        value = _s(axes_doc.get(axis)) or "not_assessed"
        sources = [
            _s(source) for source in _l(_d(exploitability.get("sources")).get(axis)) if _s(source)
        ]
        axes.append({"name": axis, "value": value, "sources": sources})
    view["axes"] = axes
    view["graded"] = bool(exploitability)
    view["grade"] = _s(exploitability.get("grade")) or "unassessed"
    view["grade_rule"] = _s(exploitability.get("rule"))
    view["grade_unassessed"] = [
        _s(axis) for axis in _l(exploitability.get("unassessed")) if _s(axis)
    ]
    view["witness"] = _s(exploitability.get("witness"))
    view["build_label"] = build_label(doc)
    view["build_sentence"] = build_sentence(doc)
    view["function_label"] = match_label(doc)

    coverage = _d(doc.get("coverage"))
    view["coverage_state"] = _s(coverage.get("state")) or "unknown"
    view["coverage_reasons"] = [
        {
            "capability": _s(_d(reason).get("capability")) or "-",
            "reason": _s(_d(reason).get("reason")) or "-",
            "detail": _s(_d(reason).get("detail")),
        }
        for reason in _l(coverage.get("reasons"))
        if isinstance(reason, dict)
    ]
    malformed_reasons = sum(
        1 for reason in _l(coverage.get("reasons")) if not isinstance(reason, dict)
    )
    if malformed_reasons:
        view["caveats"].append(
            f"{malformed_reasons} coverage reason(s) are not JSON objects and are left out"
        )

    fix = _d(doc.get("fix"))
    view["fix_recommendation"] = _s(fix.get("recommendation"))
    view["fix_versions"] = [_s(v) for v in _l(fix.get("fixed_versions")) if _s(v)]
    view["upgrade_path"] = [_s(v) for v in _l(fix.get("upgrade_path")) if _s(v)]

    triage = _d(doc.get("triage"))
    view["triage"] = {
        "state": _s(triage.get("state")) or "",
        "justification": _s(triage.get("justification")),
        "responses": [_s(r) for r in _l(triage.get("responses")) if _s(r)],
        "detail": _s(triage.get("detail")),
        "author": _s(triage.get("author")),
        "approver": _s(triage.get("approver")),
        "proposed_by": _s(triage.get("proposed_by")),
        "created": _s(triage.get("created")),
        "expires": _s(triage.get("expires")),
    }

    references = []
    for reference in _l(doc.get("references")):
        ref = _d(reference)
        if not ref:
            view["caveats"].append("one reference entry is not a JSON object and is left out")
            continue
        url = _s(ref.get("url"))
        href, refused = reference_link(url)
        references.append(
            {"url": url, "href": href, "refused": refused, "type": _s(ref.get("type"))}
        )
    view["references"] = references

    properties = []
    for prop in _l(doc.get("properties")):
        entry = _d(prop)
        if not entry:
            continue
        properties.append({"name": _s(entry.get("name")), "value": _s(entry.get("value"))})
    view["properties"] = properties

    view["evidence_count"] = len([e for e in _l(doc.get("evidence")) if _s(e)])
    view["evidence_ids"] = [_s(e) for e in _l(doc.get("evidence")) if _s(e)][:8]

    for key, value in (
        ("id", doc.get("id")),
        ("title", doc.get("title")),
    ):
        if key in doc and not _s(value):
            view["caveats"].append(f"the {key} is empty")

    view.update(
        _dependency_views(
            view["components"],
            dependencies or {},
            (clusters_by_id or {}).get(view["cluster_id"], {}),
        )
    )
    view["sev_rank"] = _rank("severity", view["severity"])
    view["grade_rank"] = _rank("grade", view["grade"])
    view["category_rank"] = _rank("category", view["category"])
    view["triage_rank"] = _rank("triage", view["triage"]["state"] or "none")
    view["purl"] = view["components"][0] if view["components"] else ""
    view["package_label"] = markdown_report.package_label(view["purl"]) if view["purl"] else ""
    view["place"] = None if view["components"] else action_plan.finding_place(doc)
    view["why_command"] = action_plan.why_command(view["id"])
    return view


def _cluster_view(cluster: Any) -> Dict[str, Any]:
    """One remedy cluster of the focus document, tolerating wrong types."""
    doc = _d(cluster)
    targets = []
    for target in _l(doc.get("targets")):
        t = _d(target)
        upgrade_command = _s(t.get("upgradeCommand"))
        targets.append(
            {
                "from_versions": [_s(v) for v in _l(t.get("fromVersions")) if _s(v)],
                "target_version": markdown_report.target_label(t),
                "crosses_major": _s(t.get("crossesMajor")),
                "target_check": _s(t.get("targetCheck")),
                "upgrade_command": upgrade_command,
                "copyable": action_plan.is_copyable(
                    upgrade_command or _s(doc.get("upgradeCommand"))
                ),
                "upgrade_note": _s(t.get("upgradeNote")),
                "resolves_count": t.get("resolvesCount")
                if isinstance(t.get("resolvesCount"), int)
                else None,
            }
        )
    return {
        "id": _s(doc.get("id")) or "-",
        "name": action_plan.package_name(doc.get("package"))["full"] or "-",
        "dependency_type": _s(doc.get("dependencyType")) or "unknown",
        "crosses_major": _s(doc.get("crossesMajor")) or "unknown",
        "resolves_count": doc.get("resolvesCount")
        if isinstance(doc.get("resolvesCount"), int)
        else 0,
        "unresolved_count": doc.get("unresolvedCount")
        if isinstance(doc.get("unresolvedCount"), int)
        else 0,
        "target_version": _s(doc.get("targetVersion")),
        "targets": targets,
        "recommendation": _s(doc.get("recommendation")),
        "upgrade_command": _s(doc.get("upgradeCommand")),
        "target_check": _s(doc.get("targetCheck")),
        "target_check_note": _s(doc.get("targetCheckNote")),
        "highest_grade": _s(doc.get("highestGrade")),
        "in_focus": bool(doc.get("inFocus")),
    }


def _stage_views(manifest: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The manifest stages as the coverage section lists them."""
    stages = []
    for stage in _l(manifest.get("stages")):
        doc = _d(stage)
        analyzers = [
            {
                "name": _s(_d(entry).get("name")) or "-",
                "status": _s(_d(entry).get("status")) or "-",
                "reason": _s(_d(entry).get("reason")),
            }
            for entry in _l(doc.get("analyzers"))
            if isinstance(entry, dict)
        ]
        stages.append(
            {
                "name": _s(doc.get("name")) or "-",
                "status": _s(doc.get("status")) or "-",
                "project_type": _s(doc.get("projectType")),
                "reason": _s(doc.get("reason")),
                "not_assessed": [_s(line) for line in _l(doc.get("notAssessed"))],
                "analyzers": analyzers,
            }
        )
    return stages


def _database_view(manifest: Dict[str, Any]) -> Dict[str, Any]:
    """The manifest's database block, the P27 coverage record included."""
    database = _d(manifest.get("database"))
    coverage = _d(database.get("coverage"))
    uncovered = []
    for entry in _l(coverage.get("uncoveredTypes")):
        doc = _d(entry)
        components = _l(doc.get("components"))
        uncovered.append(
            {
                "type": _s(doc.get("type")) or "-",
                "components": len(components),
                "shown": [_s(c) for c in components[:8]],
                "more": max(0, len(components) - 8),
            }
        )
    stale = []
    for entry in _l(coverage.get("staleShards")):
        doc = _d(entry)
        components = _l(doc.get("components"))
        stale.append(
            {
                "name": _s(doc.get("name")) or "-",
                "lag_days": doc.get("lagDays")
                if isinstance(doc.get("lagDays"), (int, float))
                else None,
                "built_utc": _s(doc.get("builtUtc")),
                "types": [_s(t) for t in _l(doc.get("types")) if _s(t)],
                "components": len(components),
            }
        )
    # The components that could not be checked, with the shared sentence for
    # their reason token.
    from analysis_lib.dbcoverage import (
        NO_VERSION,
        not_assessed_reason_text,
        without_purl_entries,
        without_purl_label,
    )

    not_assessed = []
    for entry in _l(coverage.get("notAssessedComponents")):
        doc = _d(entry)
        not_assessed.append(
            {
                "purl": _s(doc.get("purl")) or "-",
                "reason": _s(doc.get("reason")) or "-",
                "reason_text": not_assessed_reason_text(_s(doc.get("reason")) or ""),
            }
        )
    for purl in _l(coverage.get("versionlessComponents")):
        not_assessed.append(
            {
                "purl": _s(purl) or "-",
                "reason": NO_VERSION,
                "reason_text": not_assessed_reason_text(NO_VERSION),
            }
        )
    for entry in without_purl_entries(coverage):
        reason = _s(entry.get("reason")) or "-"
        not_assessed.append(
            {
                "purl": without_purl_label(entry),
                "reason": reason,
                "reason_text": not_assessed_reason_text(reason),
            }
        )
    return {
        "flavor": _s(database.get("flavorUsed")),
        "shards_used": [_s(s) for s in _l(database.get("shardsUsed")) if _s(s)],
        "vulnerability_database": database.get("vulnerabilityDatabase")
        if isinstance(database.get("vulnerabilityDatabase"), dict)
        else None,
        "coverage_present": database.get("coverage") is not None,
        "uncovered_types": uncovered,
        "not_assessed": not_assessed,
        "not_assessed_shown": not_assessed[:8],
        "not_assessed_more": max(0, len(not_assessed) - 8),
        "stale_shards": stale,
        "shards_connected": bool(coverage.get("shardsConnected")),
        "coverage_flavor": _s(coverage.get("flavor")),
        "build_date": _s(coverage.get("buildDate")),
        "metadata_gated": [
            _s(g.get("feature")) if isinstance(g, dict) else _s(g)
            for g in _l(coverage.get("metadataGated"))
        ],
    }


def _gate_view(expectations: Any, focus: Any) -> Dict[str, Any]:
    """The policy result, from the gate result the scan or the run saved."""
    doc = _d(expectations)
    summary = _d(doc.get("summary"))
    triage = _d(doc.get("triage"))
    results = []
    for entry in _l(doc.get("results")):
        item = _d(entry)
        results.append(
            {
                "kind": _s(item.get("kind")) or "-",
                "id": _s(item.get("id")) or "-",
                "status": _s(item.get("status")) or "-",
                "action": _s(item.get("action")),
                "matched": len(_l(item.get("findings"))),
                "reason": _s(item.get("reason")),
                "description": _s(item.get("description")),
                "capability": _s(item.get("capability")),
                "project_type": _s(item.get("projectType")),
                "stages": [
                    {
                        "name": _s(_d(stage).get("name")) or "-",
                        "status": _s(_d(stage).get("status")) or "-",
                        "project_type": _s(_d(stage).get("projectType")),
                    }
                    for stage in _l(item.get("stages"))
                    if isinstance(stage, dict)
                ],
            }
        )
    # The gate status comes from the gate result itself, the way the focus
    # document's verdict derives it, so a scan directory whose focus
    # document is missing still shows the gate that ran.
    from depscan.lib import focus as focus_lib

    verdict_gate = (
        _d(focus_lib._gate_summary(doc)) if doc else _d(_d(_d(focus).get("verdict")).get("gate"))
    )
    decisions = _d(doc.get("decisions"))
    return {
        "present": bool(doc),
        "evaluated_utc": _s(doc.get("evaluatedUtc")),
        "source": _s(doc.get("source")),
        "decisions_file": _s(decisions.get("file")),
        "baseline_scan": _s(_d(doc.get("baseline")).get("scan")),
        "summary_present": bool(summary),
        "summary": {
            key: summary.get(key) if isinstance(summary.get(key), int) else 0
            for key in (
                "expect",
                "require",
                "fail",
                "warn",
                "notEvaluated",
                "requireNotAssessed",
                "suppressed",
                "new",
                "existing",
            )
        },
        "results": results,
        "warnings": [_s(w) for w in _l(doc.get("warnings")) if _s(w)],
        "triage_present": bool(triage),
        "triage": {
            "applied": triage.get("applied") if isinstance(triage.get("applied"), int) else 0,
            "suppressed": triage.get("suppressed")
            if isinstance(triage.get("suppressed"), int)
            else 0,
            "expired": len(_l(triage.get("expired"))),
            "stale": len(_l(triage.get("stale"))),
            "proposals": len(_l(triage.get("proposals"))),
            "shadowed": len(_l(triage.get("shadowed"))),
        },
        "verdict_gate": {
            "ran": bool(verdict_gate.get("ran")),
            "status": _s(verdict_gate.get("status")),
            "unevaluated": unevaluated_words(doc),
            "exit_code": verdict_gate.get("exitCode")
            if isinstance(verdict_gate.get("exitCode"), int)
            else None,
        },
    }


def _verdict_view(focus: Any) -> Dict[str, Any]:
    """The focus document's verdict and section lists, tolerant of absence."""
    doc = _d(focus)
    verdict = _d(doc.get("verdict"))

    def _int(key: str) -> int:
        value = verdict.get(key)
        return value if isinstance(value, int) else 0

    gaps = []
    for gap in _l(verdict.get("notAssessedStages")):
        entry = _d(gap)
        label = _s(entry.get("stage")) or "stage"
        if _s(entry.get("projectType")):
            label += f"/{entry['projectType']}"
        if _s(entry.get("analyzer")):
            label += f" ({entry['analyzer']})"
        gaps.append({"label": label, "reason": _s(entry.get("reason"))})
    return {
        "present": bool(doc),
        "sentence": _s(verdict.get("sentence")),
        "coverage_sentence": coverage_sentence(
            {
                "notAssessedFindings": _int("notAssessedFindings"),
                "notAssessedStagesTotal": _int("notAssessedStagesTotal"),
                "notAssessedComponents": _int("notAssessedComponents"),
                "incompleteInventories": _l(verdict.get("incompleteInventories")),
            }
        ),
        "excluded_summary": exclusion_summary(
            {
                _s(k): v
                for k, v in _d(verdict.get("excludedByReason")).items()
                if isinstance(v, int)
            }
        ),
        "total": _int("total"),
        "candidates": _int("candidates"),
        "focus_count": _int("focusCount"),
        "excluded_total": _int("excludedTotal"),
        "excluded_by_reason": {
            _s(k): v for k, v in _d(verdict.get("excludedByReason")).items() if isinstance(v, int)
        },
        "not_assessed_findings": _int("notAssessedFindings"),
        "not_assessed_by_reason": {
            _s(k): v
            for k, v in _d(verdict.get("notAssessedByReason")).items()
            if isinstance(v, int)
        },
        "not_assessed_stages": gaps,
        "not_assessed_stages_total": _int("notAssessedStagesTotal"),
        "baseline": _d(verdict.get("baseline")),
        "excluded": [
            {
                "reason": EXCLUSION_WORDS.get(_s(_d(bucket).get("reason")), "")
                or _s(_d(bucket).get("reason"))
                or "-",
                "rule": _s(_d(bucket).get("rule")) or "-",
                "count": _d(bucket).get("count")
                if isinstance(_d(bucket).get("count"), int)
                else 0,
                "omitted": _d(bucket).get("omitted")
                if isinstance(_d(bucket).get("omitted"), int)
                else 0,
                "sample": [_s(s) for s in _l(_d(bucket).get("sample"))[:5]],
            }
            for bucket in _l(doc.get("excluded"))
        ],
        "focus_items": [
            {
                "position": _d(item).get("position")
                if isinstance(_d(item).get("position"), int)
                else 0,
                "id": _s(_d(item).get("id")),
                "rule": _s(_d(item).get("rule")),
                "title": _s(_d(item).get("title")),
                "severity": _s(_d(item).get("severity")),
            }
            for item in _l(doc.get("items"))
        ],
        "clusters_total": doc.get("clustersTotal")
        if isinstance(doc.get("clustersTotal"), int)
        else None,
        "clusters_omitted": doc.get("clustersOmitted")
        if isinstance(doc.get("clustersOmitted"), int)
        else None,
    }


def memory_safety_view(
    memory_safety: Optional[Dict[str, Any]], findings: Optional[List[Any]] = None
) -> Dict[str, Any]:
    """The memory-safety section's tables as rows of text, the same rows
    and caps the console prints, or an empty dictionary when the report
    was given no posture document. A component row's finding count carries
    the element id of the first of ``findings`` it counts."""
    if not memory_safety:
        return {}
    from depscan.lib import memory_safety_review

    data = memory_safety_review.view(memory_safety)
    first: Dict[Any, str] = {}
    for index, finding in enumerate(findings or []):
        key = memory_safety_review.fact_key(finding)
        if key is not None:
            first.setdefault(key, f"finding-{index}")
    for fact in data["components"]["findings"]:
        if fact is not None:
            fact["target"] = first.get(fact["key"])
    return data


def crypto_view(crypto: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """The crypto section as structured rows, one per item of each
    migration action, or an empty dictionary when the report was given no
    crypto document."""
    if not crypto:
        return {}
    from depscan.lib import crypto_view as crypto_view_lib

    return crypto_view_lib.html_view(crypto)


def crypto_since(diff: Any) -> Dict[str, Any]:
    """What moved in the crypto inventory since the baseline, from the
    comparison document, or an empty dictionary when it carries none."""
    section = _d(diff).get("crypto")
    if not isinstance(section, dict):
        return {}
    from depscan.lib import crypto_view as crypto_view_lib

    return crypto_view_lib.html_since(section)


def _finding_facts(view: Dict[str, Any], facts: Dict[str, Any], read: bool) -> None:
    """Put what the evidence store says about one finding on its view. A
    finding the facts do not cover keeps its axes with their meanings and
    states that the records were not read."""
    flow = _d(facts.get("flow"))
    view["flow"] = flow if _l(flow.get("steps")) else None
    view["flow_sentence"] = _s(facts.get("sentence")) or (
        _NOT_GRADED if read and not view["graded"] else _NO_EVIDENCE
    )
    view["grade_sentence"] = _s(facts.get("grade"))
    rows = {_s(_d(axis).get("name")): _d(axis) for axis in _l(facts.get("axes"))}
    for axis in view["axes"]:
        row = rows.get(axis["name"], {})
        axis["meaning"] = _s(row.get("meaning")) or reach_view.meaning(
            view["category"], axis["name"], axis["value"]
        )
        axis["count"] = row.get("count") if isinstance(row.get("count"), int) else None
        axis["places"] = [_s(place) for place in _l(row.get("places")) if _s(place)]
        axis["more"] = row.get("more") if isinstance(row.get("more"), int) else 0
        axis["reason"] = _s(row.get("reason"))


def _reach_section(views: List[Dict[str, Any]], evidence: Dict[str, Any]) -> Dict[str, Any]:
    """The counts by reach value and one row per witness path."""
    counts = {"reached": 0, "not_observed": 0, "ruled_out": 0, "not_assessed": 0}
    reasons: Dict[str, int] = {}
    flows: Dict[str, Dict[str, Any]] = {}
    for view in views:
        reach = next(axis for axis in view["axes"] if axis["name"] == "reach")
        value = reach["value"]
        if value in reach_view.REACHED_VALUES:
            counts["reached"] += 1
        elif value == "unknown":
            counts["not_observed"] += 1
        elif value in ("unlikely", "refuted"):
            counts["ruled_out"] += 1
        else:
            counts["not_assessed"] += 1
            if not view["graded"]:
                reason = "the finding carries no exploitability assessment"
            else:
                reason = reach["reason"] or "no reason recorded"
            reasons[reason] = reasons.get(reason, 0) + 1
        flow = view["flow"]
        if not flow:
            continue
        # A path of the finding itself has no record, and its steps name it.
        key = _s(flow.get("id")) or json.dumps(flow["steps"])
        row = flows.setdefault(key, {"flow": flow, "findings": [], "packages": []})
        row["findings"].append(view)
        if view["package_label"] and view["package_label"] not in row["packages"]:
            row["packages"].append(view["package_label"])
    rows = []
    for row in flows.values():
        found = sorted(row["findings"], key=lambda view: (view["grade_rank"], view["index"]))
        rows.append(
            {
                **row,
                "findings": found[:MAX_FLOW_FINDINGS],
                "findings_more": max(0, len(found) - MAX_FLOW_FINDINGS),
                "rank": (found[0]["grade_rank"], found[0]["index"]),
            }
        )
    rows.sort(key=lambda row: row["rank"])
    available = bool(evidence.get("available"))
    if not views:
        empty = "There are no findings, so there is no path to show."
    elif not available:
        empty = _s(evidence.get("reason")) or _NO_EVIDENCE
    elif counts["reached"]:
        one = counts["reached"] == 1
        empty = (
            f"{counts['reached']} finding{' is' if one else 's are'} reached, and no record "
            f"with a path was found for {'it' if one else 'them'}."
        )
    elif counts["not_observed"]:
        empty = "Analyzers looked and observed no finding being reached, so there is no path."
    elif counts["ruled_out"]:
        empty = "No finding is reached, so there is no path."
    else:
        empty = "Reach was not assessed for any finding, so no path was looked for."
    return {
        "counts": counts,
        "reasons": sorted(reasons.items(), key=lambda item: (-item[1], item[0])),
        "flows": rows[:MAX_FLOWS],
        "flows_total": len(rows),
        "empty": empty,
    }


def _service_views(services: Any, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The services table: each row with its direction and authentication in
    words, its endpoints without credentials and links to its findings."""
    rows = []
    for service in _l(services):
        if not isinstance(service, dict):
            continue
        endpoints = [
            redact_credentials(_s(endpoint))
            for endpoint in _l(service.get("endpoints"))
            if _s(endpoint)
        ]
        named = [
            findings[position]
            for position in _l(service.get("findingIndexes"))
            if isinstance(position, int) and 0 <= position < len(findings)
        ]
        count = service.get("findings") if isinstance(service.get("findings"), int) else 0
        authentication = _s(service.get("authentication"))
        rows.append(
            {
                "name": _s(service.get("name")) or "-",
                "direction": {"inbound": "serves", "outbound": "calls out"}.get(
                    _s(service.get("direction")), "not stated"
                ),
                "endpoints": endpoints[:MAX_ENDPOINTS],
                "endpoints_rest": endpoints[MAX_ENDPOINTS:],
                "authentication": _AUTHENTICATION.get(authentication, "not stated"),
                "warn": authentication == "stated-unauthenticated",
                "trust_zone": _s(service.get("trustZone")) or "-",
                "source": _s(service.get("source")) or "-",
                "links": named[:MAX_SERVICE_FINDINGS],
                "count": max(count, len(named)),
                "more": max(0, max(count, len(named)) - len(named[:MAX_SERVICE_FINDINGS])),
            }
        )
    total = len(rows)
    directions = [row["direction"] for row in rows]
    parts = [
        f"{directions.count('serves')} serving requests",
        f"{directions.count('calls out')} called by the application",
        f"{directions.count('not stated')} with no direction stated",
    ]
    unauthenticated = sum(1 for row in rows if row["warn"])
    unstated = sum(1 for row in rows if row["authentication"] == "not stated")
    summary = (
        f"{total} service{'' if total == 1 else 's'}: {', '.join(parts)}. "
        f"{unauthenticated} stated to require no authentication; {unstated} with "
        "authentication not stated."
    )
    return {"rows": rows, "summary": summary}


_AUTHENTICATION = {
    "stated-authenticated": "authentication required",
    "stated-unauthenticated": "no authentication",
}


def _ai_views(inventory: Any) -> List[Dict[str, Any]]:
    """The AI inventory by kind, each item with its name and, when it says
    something else, its purl."""
    groups = []
    for key, label in (
        ("models", "Models"),
        ("datasets", "Datasets"),
        ("mcpServers", "MCP servers"),
        ("agentConfigs", "Agent configurations"),
    ):
        items = []
        for item in _l(_d(inventory).get(key)):
            if not isinstance(item, dict):
                continue
            name, purl = _s(item.get("name")), _s(item.get("purl"))
            items.append(
                {
                    "name": name or purl or "-",
                    "purl": purl if name and purl != name else "",
                    "detail": _s(item.get("detail")) or "-",
                }
            )
        if items:
            groups.append({"label": label, "items": items})
    return groups


def build_context(
    *,
    findings: Any,
    focus: Any = None,
    expectations: Any = None,
    manifest: Any = None,
    diff: Optional[Dict[str, Any]] = None,
    dependencies: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    generated_utc: Optional[str] = None,
    services: Optional[List[Dict[str, Any]]] = None,
    ai_inventory: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    memory_safety: Optional[Dict[str, Any]] = None,
    crypto: Optional[Dict[str, Any]] = None,
    evidence: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """The template context for one report, from the four documents.

    ``diff`` is the ``depscan-diff`` document of
    :func:`depscan.lib.markdown_report.compute_baseline_diff` when the run
    has a baseline; the baseline section is prepared by the function the
    Markdown summary uses, so both list the same new and fixed findings.
    ``dependencies`` are the facts of :func:`dependency_facts`, which the
    findings' evidence paths show. ``evidence`` is the answer of
    :func:`depscan.lib.reach_view.evidence_facts` for the same findings list:
    the recorded paths, the records behind each axis and the grade rules.

    Every document is optional and tolerated in any wrong shape: a section
    whose document is missing renders its own not-available line, and a
    finding entry that is not an object is counted and shown as a caveat
    rather than dropped.
    """
    manifest_doc = _d(manifest)
    finding_list = _l(findings)
    cluster_of: Dict[str, str] = {}
    clusters_by_id: Dict[str, Dict[str, Any]] = {}
    for cluster in _l(_d(focus).get("clusters")):
        cid = _s(_d(cluster).get("id"))
        if cid:
            clusters_by_id.setdefault(cid, _d(cluster))
        for finding_id in _l(_d(cluster).get("resolves")):
            if cid and _s(finding_id):
                cluster_of.setdefault(_s(finding_id), cid)
    views = [
        _finding_view(finding, index, cluster_of, clusters_by_id, _d(dependencies))
        for index, finding in enumerate(finding_list)
    ]
    # Cluster ids come from the focus document and may hold spaces or
    # repeat, so the page's element ids are generated, and a finding links
    # to the first cluster carrying its id.
    cluster_views = []
    dom_of: Dict[str, str] = {}
    for position, cluster in enumerate(_l(_d(focus).get("clusters")), start=1):
        view = _cluster_view(cluster)
        view["dom_id"] = f"cluster-{position}"
        dom_of.setdefault(view["id"], view["dom_id"])
        cluster_views.append(view)
    evidence_doc = _d(evidence)
    by_index = _d(evidence_doc.get("findings"))
    for view in views:
        view["cluster_dom_id"] = dom_of.get(view["cluster_id"], "")
        _finding_facts(view, _d(by_index.get(view["index"])), bool(evidence_doc))
    skipped = sum(1 for finding in finding_list if not isinstance(finding, dict))
    verdict = _verdict_view(focus)
    gate = _gate_view(expectations, focus)
    actions = action_plan.build_action_plan(
        findings=finding_list,
        focus=focus,
        expectations=expectations,
        manifest=manifest_doc,
        gate=gate["verdict_gate"],
        reached_from={
            view["dom_id"]: _s(view["flow"].get("start_place"))
            for view in views
            if view["flow"] and view["flow"].get("traced")
        },
    )
    severity_counts = _in_order("severity", _count_by(finding_list, "severity"))
    decisions = _d(manifest_doc.get("decisions"))
    focus_rules = _d(manifest_doc.get("focusRules"))
    return {
        "title": "OWASP dep-scan report",
        "generated_utc": generated_utc or _s(manifest_doc.get("endUtc")),
        "depscan_version": _s(manifest_doc.get("depscanVersion")) or "unknown",
        "layout_version": _s(manifest_doc.get("layoutVersion")) or "unknown",
        "start_utc": _s(manifest_doc.get("startUtc")),
        "source_root": _s(manifest_doc.get("sourceRoot")),
        "decisions_file": _s(decisions.get("file")),
        "focus_rules_source": _s(focus_rules.get("source")),
        "counts": {
            "total": len(finding_list),
            "category": _count_by(finding_list, "category"),
            "severity": severity_counts,
        },
        "grade_counts": _in_order("grade", _grade_counts(finding_list)),
        "triage_counts": _triage_counts(finding_list),
        "baseline_counts": _baseline_counts(finding_list),
        "skipped_findings": skipped,
        "findings": views,
        "verdict": verdict,
        "actions": actions,
        "upgrade_count": _upgrade_count(verdict, cluster_views),
        "clusters": cluster_views,
        "stages": _stage_views(manifest_doc),
        "database": _database_view(manifest_doc),
        "gate": gate,
        "services": _service_views(services, views),
        "ai_inventory": _ai_views(ai_inventory),
        "reach": _reach_section(views, evidence_doc),
        "memory_safety": memory_safety_view(memory_safety, finding_list),
        "crypto": crypto_view(crypto),
        "crypto_since": crypto_since(diff),
        "baseline": markdown_report.baseline_section_data(diff, focus),
        "orders": {
            "severity": list(SEVERITY_ORDER),
            "grade": list(GRADE_ORDER),
            "category": list(CATEGORY_ORDER),
            "triage": list(TRIAGE_ORDER),
        },
    }


def _upgrade_count(verdict: Dict[str, Any], clusters: List[Dict[str, Any]]) -> int:
    """The remedy clusters that name an upgrade: all the scan had, less the
    kept ones that have no fixing version."""
    total = verdict["clusters_total"]
    if total is None:
        total = len(clusters)
    return max(0, total - sum(1 for cluster in clusters if not cluster["targets"]))


def _grade_counts(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for finding in findings:
        grade = _s(_d(_d(finding).get("exploitability")).get("grade")) or "unassessed"
        counts[grade] = counts.get(grade, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))


def _triage_counts(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for finding in findings:
        state = _s(_d(_d(finding).get("triage")).get("state")) or "none"
        counts[state] = counts.get(state, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))


def _baseline_counts(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for finding in findings:
        state = _s(_d(finding).get("baseline"))
        if not state:
            continue
        counts[state] = counts.get(state, 0) + 1
    return counts


def render_documents(
    *,
    findings: Any,
    focus: Any = None,
    expectations: Any = None,
    manifest: Any = None,
    out_path: str,
    diff: Optional[Dict[str, Any]] = None,
    dependencies: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    generated_utc: Optional[str] = None,
    services: Optional[List[Dict[str, Any]]] = None,
    ai_inventory: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    memory_safety: Optional[Dict[str, Any]] = None,
    crypto: Optional[Dict[str, Any]] = None,
    evidence: Optional[Dict[str, Any]] = None,
) -> str:
    """Render the page from the four documents and write ``out_path``.

    Returns the HTML text. Any failure to read the templates or to render
    raises: a report that cannot be written must fail the run, not quietly
    leave the previous scan's file in place.
    """
    context = build_context(
        findings=findings,
        focus=focus,
        expectations=expectations,
        manifest=manifest,
        diff=diff,
        dependencies=dependencies,
        generated_utc=generated_utc,
        services=services,
        ai_inventory=ai_inventory,
        memory_safety=memory_safety,
        crypto=crypto,
        evidence=evidence,
    )
    environment = Environment(
        loader=FileSystemLoader(_TEMPLATE_DIR),
        # Indentation before a block tag is dropped, which keeps a page with
        # thousands of findings smaller.
        lstrip_blocks=True,
        # Escaping is on for every template this module loads; no template
        # opts out, and none builds markup from project values.
        autoescape=True,
    )
    page = environment.get_template(_TEMPLATE_NAME).render(**context)
    directory = os.path.dirname(os.path.abspath(out_path))
    os.makedirs(directory, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as handle:
        handle.write(page)
    return page
