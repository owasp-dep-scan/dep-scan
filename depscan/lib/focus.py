"""Build, cache and load the ``depscan-focus`` document for a scan.

One document drives every rendering: the console default (levels 0 and 1),
``depscan report`` (levels 0 through 3, text, JSON and Markdown),
``depscan why``, ``depscan query --focus``, the end-of-run summary and the
MCP ``get_focus`` tool.

At scan time the document is written to ``depscan.focus.json`` and indexed
in the manifest under the ``focus`` role. On read,
:func:`load_or_compute_focus` checks the recorded cache digests (findings,
decisions, expectations, focus rules, baseline and cap): when nothing
changed it returns the cached file, and when anything changed, or for a scan
directory written before ``depscan.focus.json`` existed, it recomputes on
read without writing back.
"""

import hashlib
import json
import os
import shlex
from collections import OrderedDict
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from analysis_lib import analyzers as analyzers_lib
from analysis_lib.dbcoverage import unchecked_component_count
from analysis_lib.evidence import lookup
from analysis_lib.evidence.adapters import memory_safety as memory_safety_adapter
from analysis_lib.component_roles import bundled_in
from analysis_lib.findings import handles
from analysis_lib.findings.clusters import (
    apply_cluster_recommendations,
    build_remedy_clusters,
    finding_target,
    place_clusters,
)
from analysis_lib.findings.decisions import (
    alias_map_from_vulns,
    finding_intelligence_signals,
    gate_exit_from_document,
)
from analysis_lib.findings.focus_rules import (
    EXCLUSION_REASONS,
    FocusEvaluation,
    FocusRules,
    evaluate_focus,
    load_focus_rules,
    set_prioritized_property,
    validate_focus_limit,
)
from analysis_lib.findings.placement import Placement, placement_matches
from analysis_lib.function_reach import match_label
from analysis_lib.go_build import build_label
from analysis_lib.purls import comparable_purl

from depscan.lib import placement as placement_lib
from depscan.lib import resolve as resolve_lib
from depscan.lib import scan_directory, scan_facts
from depscan.lib.verdict_words import (
    inventory_failures,
    unevaluated_words,
    verdict_sentence,
)

SCHEMA_VERSION = "1"

#: Cap on finding ids sampled per exclusion bucket.
MAX_EXCLUDED_SAMPLE = 5

#: Cap on remedy clusters carried in the focus document so large scans stay
#: well within the 32 KB MCP budget. Clusters referenced by focus items are
#: always kept first.
MAX_CLUSTERS = 7

#: Cap on per-cluster sub-lists (full counts stay in resolvesCount).
MAX_CLUSTER_RESOLVES = 3
MAX_CLUSTER_PARENTS = 2
MAX_PARENT_PROJECTS = 2
MAX_CLUSTER_VERSIONS = 5
MAX_CLUSTER_UNRESOLVED = 5

#: Cap on not-assessed stage/analyzer lines carried in the verdict.
MAX_NOT_ASSESSED_STAGES = 10

#: Cap on per-item lists and free-form text fields.
MAX_ITEM_COMPONENTS = 3
MAX_ITEM_PROJECTS = 5
MAX_ITEM_STANDS_FOR = 5
MAX_TITLE_LEN = 140
MAX_REASON_LEN = 160


def _clip(text: Any, limit: int) -> str:
    value = str(text or "")
    return value if len(value) <= limit else value[: limit - 3] + "..."


def _canonical_sha256(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _expectations_digest(expectations: Optional[Mapping[str, Any]]) -> Optional[str]:
    if not isinstance(expectations, Mapping):
        return None
    # Exclude run-time metadata (evaluatedUtc, source) so scan-time and
    # read-time evaluations of identical decisions share one cache digest.
    stable = {
        key: value for key, value in expectations.items() if key not in ("evaluatedUtc", "source")
    }
    return _canonical_sha256(stable)


def _baseline_digest(
    expectations: Optional[Mapping[str, Any]],
    findings: Sequence[Mapping[str, Any]],
) -> Optional[str]:
    if isinstance(expectations, Mapping):
        baseline = expectations.get("baseline")
        if isinstance(baseline, Mapping):
            if isinstance(baseline.get("digest"), str) and baseline["digest"]:
                return str(baseline["digest"]).lower()
            if baseline.get("scan"):
                return _canonical_sha256(
                    {"scan": str(baseline.get("scan")), "findings": baseline.get("findings")}
                )
    marks = [
        (str(f.get("id") or ""), str(f.get("baseline") or ""))
        for f in findings
        if isinstance(f, Mapping) and f.get("baseline") in ("new", "existing")
    ]
    if not marks:
        return None
    return _canonical_sha256(marks)


def _decisions_digest(
    manifest: Optional[Mapping[str, Any]],
    expectations: Optional[Mapping[str, Any]],
    explicit_digest: Optional[str] = None,
) -> Optional[str]:
    if explicit_digest:
        return str(explicit_digest).lower()
    if isinstance(expectations, Mapping):
        dec = expectations.get("decisions")
        if isinstance(dec, Mapping) and isinstance(dec.get("sha256"), str) and dec["sha256"]:
            return str(dec["sha256"]).lower()
    if isinstance(manifest, Mapping):
        dec = manifest.get("decisions")
        if isinstance(dec, Mapping) and isinstance(dec.get("sha256"), str) and dec["sha256"]:
            return str(dec["sha256"]).lower()
    return None


def _findings_digest(findings: Sequence[Mapping[str, Any]]) -> str:
    return _canonical_sha256(findings)


def cache_key(
    findings: Sequence[Mapping[str, Any]],
    *,
    rules: FocusRules,
    limit: int,
    manifest: Optional[Mapping[str, Any]] = None,
    expectations: Optional[Mapping[str, Any]] = None,
    decisions_digest: Optional[str] = None,
    baseline_digest: Optional[str] = None,
) -> Dict[str, Any]:
    """The digest tuple that identifies whether a cached focus document matches."""
    return {
        "findingsSha256": _findings_digest(findings),
        "decisionsSha256": _decisions_digest(manifest, expectations, decisions_digest),
        "expectationsSha256": _expectations_digest(expectations),
        "focusRulesSha256": rules.sha256,
        "baselineSha256": baseline_digest or _baseline_digest(expectations, findings),
        "limit": int(limit),
    }


def coverage_gaps(manifest: Optional[Mapping[str, Any]]) -> Tuple[List[Dict[str, Any]], int]:
    """Extract not-assessed stage and analyzer gaps from a manifest.

    The manifest's ``analyzers`` entries are the analyzer accounting this
    version writes, so they are the analyzer gaps a manifest carries;
    ``not-applicable`` is not a gap, because the analyzer does not apply to
    the target and is never counted as assessed. The stages that restate
    an entry (the ones naming an ``analyzer``) and the enrichment stage's
    rows are read from the entries instead, so a gap is counted once. A
    manifest written before the entries existed carries no ``analyzers``
    entries, and its gaps read from the ``stages`` entries the way they always
    did. Capped before allocation at :data:`MAX_NOT_ASSESSED_STAGES` with
    the full count.
    """
    stages = (manifest or {}).get("stages") or []
    manifest_analyzers = (manifest or {}).get("analyzers")
    entries_recorded = isinstance(manifest_analyzers, list) and bool(manifest_analyzers)
    gaps: List[Dict[str, Any]] = []
    seen: Set[Tuple[Any, ...]] = set()
    total = 0

    def record(
        stage_name: str,
        reason: str,
        *,
        project_type: Optional[str] = None,
        capability: Optional[str] = None,
        analyzer: Optional[str] = None,
    ) -> None:
        nonlocal total
        text = _clip(reason, MAX_REASON_LEN).strip()
        if not text:
            return
        key = (stage_name, project_type, capability, analyzer, text)
        if key in seen:
            return
        seen.add(key)
        total += 1
        if len(gaps) < MAX_NOT_ASSESSED_STAGES:
            entry: Dict[str, Any] = {"stage": stage_name, "reason": text}
            if project_type:
                entry["projectType"] = project_type
            if capability:
                entry["capability"] = capability
            if analyzer:
                entry["analyzer"] = analyzer
            gaps.append(entry)

    inventory_only = {spec.name for spec in analyzers_lib.default().specs if not spec.capability}

    def record_analyzer(analyzer: Mapping, stage_name: str, fallback_cap: Optional[str]) -> None:
        """One analyzer entry's gaps: its not-assessed and failed states, and
        the caveats of an analyzer that serves a capability. The inventory
        producers (cdxgen, tracebom) serve none, so a caveat on evidence they
        skipped leaves no capability unassessed and is not a gap.
        ``not-applicable`` never counts. How a run was configured is the
        entry's ``run`` object, which is not read here."""
        status = str(analyzer.get("status") or "")
        aname = str(analyzer.get("name") or "")
        acap = str(analyzer.get("capability") or "") or fallback_cap
        ptype = str(analyzer["projectType"]) if analyzer.get("projectType") else None
        caveats = [
            caveat
            for caveat in analyzer.get("caveats") or []
            if aname not in inventory_only and isinstance(caveat, Mapping) and caveat.get("detail")
        ]
        details = [str(caveat["detail"]) for caveat in caveats]
        if status in ("not-assessed", "failed"):
            reason = str(analyzer.get("reason") or f"analyzer {status}")
            # A reason that is the entry's caveats joined is no gap of its
            # own: the memory-safety stage, among others, joins into one
            # reason the very statements it lists as caveats, and each of
            # those is one gap below. A reason that says more than they do
            # stays.
            if reason.strip() != "; ".join(details):
                record(
                    stage_name,
                    reason,
                    project_type=ptype,
                    capability=acap,
                    analyzer=aname or None,
                )
        stated = list(details)
        if aname == "memory-safety":
            # The entry keeps one caveat per file atom did not fully read.
            # Together they are one gap: the analysis ran, on less than all
            # of the code.
            gap_positions = [
                i for i, caveat in enumerate(caveats) if caveat.get("kind") == "coverage-gap"
            ]
            summary, matched = memory_safety_adapter.summarize_parse_statements(
                details[i] for i in gap_positions
            )
            if summary:
                replaced = [gap_positions[i] for i in matched]
                stated[replaced[0]] = summary
                for i in replaced[1:]:
                    stated[i] = ""
        for detail in stated:
            record(
                stage_name,
                detail,
                project_type=ptype,
                capability=acap,
                analyzer=aname or None,
            )

    for stage in stages:
        if not isinstance(stage, Mapping):
            continue
        if entries_recorded and stage.get("analyzer"):
            # The stage restates an analyzer entry, read below.
            continue
        name = str(stage.get("name") or "")
        status = str(stage.get("status") or "")
        ptype = str(stage["projectType"]) if stage.get("projectType") else None
        caps = [str(c) for c in (stage.get("capabilities") or []) if isinstance(c, str)]
        cap = caps[0] if caps else None
        if status in ("not-assessed", "failed"):
            record(
                name,
                str(stage.get("reason") or f"stage {status}"),
                project_type=ptype,
                capability=cap,
            )
        for reason in stage.get("notAssessed") or []:
            if isinstance(reason, str) and reason.strip():
                record(name, reason, project_type=ptype, capability=cap)
        # The analyzer gaps come from the manifest's own analyzers entries
        # when it carries them; the stage's rows are the older spelling,
        # read only so a manifest without the entries still reports them.
        if not entries_recorded:
            for analyzer in stage.get("analyzers") or []:
                if not isinstance(analyzer, Mapping):
                    continue
                record_analyzer(analyzer, name, cap)
    if entries_recorded:
        for analyzer in manifest_analyzers or []:
            if isinstance(analyzer, Mapping):
                record_analyzer(analyzer, "analyzers", None)
    return gaps, total


def manifest_not_assessed(
    manifest: Optional[Mapping[str, Any]], findings: Sequence[Mapping[str, Any]]
) -> Dict[str, Any]:
    """The verdict's not-assessed fields as the manifest and the findings
    state them, for a reader with no focus document. They are counted by the
    rules :func:`build_focus` applies."""
    stages, total = coverage_gaps(manifest)
    by_findings, by_reason = _not_assessed_finding_counts(findings)
    return {
        "notAssessedFindings": by_findings,
        "notAssessedByReason": by_reason,
        "notAssessedStages": stages,
        "notAssessedStagesTotal": total,
        "notAssessedComponents": unchecked_component_count(
            ((manifest or {}).get("database") or {}).get("coverage")
        ),
        **_incomplete_inventories(manifest),
    }


def _incomplete_inventories(manifest: Optional[Mapping[str, Any]]) -> Dict[str, List[str]]:
    """The verdict's field naming the project types whose inventory failed;
    empty when none did."""
    failed = sorted(inventory_failures(manifest))
    return {"incompleteInventories": failed} if failed else {}


def _gate_summary(expectations: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    if not isinstance(expectations, Mapping):
        return {
            "ran": False,
            "status": None,
            "exitCode": None,
            "failed": 0,
            "warned": 0,
            "requireFailed": 0,
        }
    summary = expectations.get("summary")
    if not isinstance(summary, Mapping):
        summary = {}
    has_rules = bool(summary.get("expect") or summary.get("require"))
    if not has_rules:
        return {
            "ran": False,
            "status": None,
            "exitCode": None,
            "failed": 0,
            "warned": 0,
            "requireFailed": 0,
        }
    exit_code = gate_exit_from_document(dict(expectations))
    failed = int(summary.get("fail") or 0)
    warned = int(summary.get("warn") or 0)
    req_failed = int(summary.get("requireNotAssessed") or 0)
    if req_failed:
        status = "not-assessed"
    elif failed:
        status = "fail"
    elif warned:
        status = "warn"
    else:
        status = "pass"
    return {
        "ran": True,
        "status": status,
        "exitCode": exit_code,
        "failed": failed,
        "warned": warned,
        "requireFailed": req_failed,
    }


def _baseline_summary(
    findings: Sequence[Mapping[str, Any]],
    expectations: Optional[Mapping[str, Any]],
) -> Dict[str, Any]:
    new_count = sum(1 for f in findings if isinstance(f, Mapping) and f.get("baseline") == "new")
    existing_count = sum(
        1 for f in findings if isinstance(f, Mapping) and f.get("baseline") == "existing"
    )
    used = (new_count + existing_count) > 0
    if (
        not used
        and isinstance(expectations, Mapping)
        and isinstance(expectations.get("baseline"), Mapping)
    ):
        used = True
    return {"used": used, "new": new_count, "existing": existing_count}


def _not_assessed_finding_counts(
    findings: Sequence[Mapping[str, Any]],
) -> Tuple[int, Dict[str, int]]:
    count = 0
    by_reason: Dict[str, int] = {}
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        coverage = finding.get("coverage")
        if not isinstance(coverage, Mapping) or coverage.get("state") != "not_assessed":
            continue
        count += 1
        reasons = coverage.get("reasons")
        if isinstance(reasons, list) and reasons:
            first = reasons[0]
            label = (
                str(first.get("reason") or "not-assessed")
                if isinstance(first, Mapping)
                else "not-assessed"
            )
        else:
            label = "not-assessed"
        by_reason[label] = by_reason.get(label, 0) + 1
    return count, dict(sorted(by_reason.items()))


def declarations_for_scan(
    reports_dir: Optional[str],
    findings: Sequence[Mapping[str, Any]],
    *,
    manifest: Optional[Mapping[str, Any]] = None,
) -> Dict[str, List[Dict[str, Any]]]:
    """Load BOM declaration facts for the components named by vulnerability findings.

    Reads ``evidence.db`` when present; otherwise falls back to the BOM files
    recorded in ``manifest`` so pre-store directories still report direct vs
    transitive parents.
    """
    if not reports_dir or not os.path.isdir(reports_dir):
        return {}
    comparables: List[str] = []
    seen_cmp: Set[str] = set()
    purls_by_cmp: Dict[str, str] = {}
    for finding in findings:
        if not isinstance(finding, Mapping) or finding.get("category") != "vulnerability":
            continue
        # The cluster of a bundled component is about the package that ships it.
        for comp in [*(finding.get("components") or []), *bundled_in(finding)]:
            if isinstance(comp, str) and comp.strip():
                key = comparable_purl(comp)
                if key not in seen_cmp:
                    seen_cmp.add(key)
                    comparables.append(key)
                    purls_by_cmp[key] = comp
    if not comparables:
        return {}

    try:
        conn = resolve_lib.open_store(reports_dir)
    except resolve_lib.StoreUnavailable:
        conn = None

    if conn is not None:
        try:
            raw = lookup.declarations(conn, comparables)
            out: Dict[str, List[Dict[str, Any]]] = {}
            for cmp_key, rows in raw.items():
                facts = []
                for row in rows[:10]:
                    fact = resolve_lib.declaration_facts(reports_dir, conn, row)
                    _attach_direct_parents(reports_dir, fact, str(fact.get("bom") or ""))
                    facts.append(fact)
                if facts:
                    out[cmp_key] = facts
            if out:
                return out
        finally:
            conn.close()

    # Fallback when no evidence.db exists: inspect BOM files from the manifest.
    bom_entries = [
        entry
        for entry in (manifest or {}).get("files") or []
        if isinstance(entry, Mapping) and entry.get("role") == "bom" and entry.get("path")
    ]
    if not bom_entries:
        return {}
    out_fallback: Dict[str, List[Dict[str, Any]]] = {}
    for entry in bom_entries[:25]:
        rel = str(entry["path"])
        try:
            bom_path = scan_directory.output_path(reports_dir, rel)
        except ValueError:
            continue
        index = scan_facts.bom_index(bom_path)
        if index is None:
            continue
        unit = str(entry["projectUnit"]) if entry.get("projectUnit") else None
        ptype = str(entry.get("projectType") or "bom")
        token = str(entry.get("projectToken") or "root")
        proj_handle = handles.project_handle(unit, ptype, token)
        for cmp_key in comparables:
            purl = purls_by_cmp[cmp_key]
            decl = scan_facts.declaration_of(
                index, bom=rel, project_root=None, bom_ref=None, purl=purl
            )
            if decl.direct is None and not decl.path:
                continue
            parents, parents_total = (
                scan_facts.direct_parents(index, purl) if decl.direct is False else ([], 0)
            )
            out_fallback.setdefault(cmp_key, []).append(
                {
                    "unit": unit,
                    "handle": proj_handle,
                    "direct": decl.direct,
                    "dependencyPath": decl.path,
                    "dependencyPathTruncated": decl.path_truncated,
                    "directParents": parents,
                    "directParentsTotal": parents_total,
                }
            )
    return out_fallback


def _attach_direct_parents(reports_dir: str, fact: Dict[str, Any], bom_rel: str) -> None:
    """Add every direct parent the project's BOM records for a transitive
    component (capped, with the full count) to one declaration fact."""
    if fact.get("direct") is not False or not bom_rel or not isinstance(fact.get("purl"), str):
        return
    try:
        bom_path = scan_directory.output_path(reports_dir, bom_rel)
    except ValueError:
        return
    parents, total = scan_facts.direct_parents(scan_facts.bom_index(bom_path), fact["purl"])
    if parents:
        fact["directParents"] = parents
        fact["directParentsTotal"] = total


def _filter_findings_by_scope(
    findings: Sequence[Dict[str, Any]],
    placement: Optional[Placement],
    *,
    unit: Optional[str] = None,
    project: Optional[str] = None,
) -> List[Dict[str, Any]]:
    if not unit and not project:
        return [f for f in findings if isinstance(f, dict)]
    selectors: Dict[str, Any] = {}
    if unit:
        text = str(unit).strip()
        if text.startswith(handles.UNIT_PREFIX):
            text = text[len(handles.UNIT_PREFIX) :]
        if text:
            selectors["unit"] = text
    if project:
        text = str(project).strip()
        if text.startswith(handles.PROJECT_PREFIX):
            text = text[len(handles.PROJECT_PREFIX) :]
        if text:
            selectors["project"] = text
    if not selectors:
        return [f for f in findings if isinstance(f, dict)]
    if placement is None:
        return []
    return [
        f
        for f in findings
        if isinstance(f, dict) and placement_matches(placement.of(f), selectors)
    ]


def _compact_target(
    target: Mapping[str, Any], cluster: Mapping[str, Any], *, single: bool
) -> Dict[str, Any]:
    """One target as the document stores it: without the per-target copies of
    the resolved ids, rules and parents (the cluster lists them, and each item
    names its own target), without empty values, and, for a cluster's only
    target, without the fields that repeat the cluster's."""
    entry: Dict[str, Any] = {
        "fromVersions": list(target.get("fromVersions") or [])[:MAX_CLUSTER_VERSIONS],
        "targetVersion": target.get("targetVersion"),
        "resolvesCount": target.get("resolvesCount", 0),
    }
    for key in (
        "replacement",
        "scannedProject",
        "crossesMajor",
        "dependencyType",
        "targetCheck",
        "targetCheckNote",
        "otherAdvisoriesAtTarget",
        "newAdvisoriesAtTarget",
        "targetWarning",
        "alternative",
        "upgradeCommand",
        "upgradeNote",
        "recommendation",
    ):
        value = target.get(key)
        if value in (None, "", [], False):
            continue
        if key in cluster and cluster.get(key) == value and (single or key == "targetCheckNote"):
            continue
        if key in ("otherAdvisoriesAtTarget", "newAdvisoriesAtTarget"):
            value = list(value or [])[:MAX_CLUSTER_UNRESOLVED]
        elif key == "alternative" and isinstance(value, Mapping):
            advisories = list(value.get("newAdvisories") or [])[:MAX_CLUSTER_UNRESOLVED]
            value = {**value, "newAdvisories": advisories}
        entry[key] = value
    return entry


def _serialize_cluster(cluster: Mapping[str, Any]) -> Dict[str, Any]:
    """Strip internal/transient keys and apply list caps so cached and
    recomputed clusters match and stay within the 32 KB budget."""
    allowed = (
        "id",
        "package",
        "ecosystem",
        "componentHandle",
        "componentHandles",
        "versionsInUse",
        "targetVersion",
        "targets",
        "crossesMajor",
        "dependencyType",
        "directParents",
        "directParentsTotal",
        "transitiveNote",
        "renameNote",
        "adviceNote",
        "bundles",
        "bundlesTotal",
        "resolves",
        "resolvedRules",
        "resolvesCount",
        "unresolved",
        "unresolvedCount",
        "highestGrade",
        "inFocus",
        "bestFocusPosition",
        "upgradeCommand",
        "recommendation",
        "targetCheck",
        "targetCheckNote",
    )
    out = {key: cluster[key] for key in allowed if key in cluster}
    if isinstance(out.get("targets"), list):
        out["targets"] = [
            _compact_target(target, out, single=len(out["targets"]) == 1)
            for target in out["targets"][:MAX_CLUSTER_VERSIONS]
            if isinstance(target, Mapping)
        ]
    if isinstance(out.get("resolves"), list):
        out["resolves"] = out["resolves"][:MAX_CLUSTER_RESOLVES]
    if isinstance(out.get("resolvedRules"), list):
        out["resolvedRules"] = out["resolvedRules"][:MAX_CLUSTER_RESOLVES]
    if isinstance(out.get("directParents"), list):
        out["directParents"] = [
            {**parent, "projects": list(parent.get("projects") or [])[:MAX_PARENT_PROJECTS]}
            if isinstance(parent, Mapping)
            else parent
            for parent in out["directParents"][:MAX_CLUSTER_PARENTS]
        ]
    if isinstance(out.get("versionsInUse"), list):
        out["versionsInUse"] = [
            {
                **entry,
                "units": list(entry.get("units") or [])[:MAX_PARENT_PROJECTS],
                "projects": list(entry.get("projects") or [])[:MAX_PARENT_PROJECTS],
            }
            if isinstance(entry, Mapping)
            else entry
            for entry in out["versionsInUse"][:MAX_CLUSTER_VERSIONS]
        ]
    if isinstance(out.get("componentHandles"), list):
        out["componentHandles"] = out["componentHandles"][:MAX_CLUSTER_VERSIONS]
    if isinstance(out.get("bundles"), list):
        out["bundles"] = out["bundles"][:MAX_CLUSTER_VERSIONS]
    if isinstance(out.get("unresolved"), list):
        out["unresolved"] = out["unresolved"][:MAX_CLUSTER_UNRESOLVED]
    return out


def _cap_clusters(
    clusters: Sequence[Dict[str, Any]],
    focus_cluster_ids: Set[str],
    cap: int = MAX_CLUSTERS,
) -> Tuple[List[Dict[str, Any]], int, int]:
    total = len(clusters)
    if total <= cap:
        return [_serialize_cluster(c) for c in clusters], total, 0
    # Always keep clusters referenced by focus items first, then remaining in order.
    selected: List[Dict[str, Any]] = []
    selected_ids: Set[str] = set()
    for cluster in clusters:
        if cluster["id"] in focus_cluster_ids and cluster["id"] not in selected_ids:
            selected.append(_serialize_cluster(cluster))
            selected_ids.add(cluster["id"])
    for cluster in clusters:
        if len(selected) >= cap:
            break
        if cluster["id"] not in selected_ids:
            selected.append(_serialize_cluster(cluster))
            selected_ids.add(cluster["id"])
    # Preserve the canonical cluster order among selected clusters.
    order = {c["id"]: idx for idx, c in enumerate(clusters)}
    selected.sort(key=lambda c: order.get(c["id"], total))
    return selected, total, max(0, total - len(selected))


def _build_excluded_buckets(
    evaluation: FocusEvaluation,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    buckets: "OrderedDict[Tuple[str, str], Dict[str, Any]]" = OrderedDict()
    by_reason: Dict[str, int] = {}
    reason_order = {reason: idx for idx, reason in enumerate(EXCLUSION_REASONS)}

    for decision in evaluation.excluded:
        reason = decision.reason or "no-matching-rule"
        rule = decision.rule
        by_reason[reason] = by_reason.get(reason, 0) + 1
        key = (reason, rule)
        bucket: Optional[Dict[str, Any]] = buckets.get(key)
        if bucket is None:
            bucket = {
                "reason": reason,
                "rule": rule,
                "count": 0,
                "sample": [],
                "omitted": 0,
            }
            buckets[key] = bucket
        bucket["count"] = int(bucket["count"]) + 1
        fid = str(decision.finding.get("id") or "")
        sample_list: List[str] = bucket["sample"]
        if fid and len(sample_list) < MAX_EXCLUDED_SAMPLE and fid not in sample_list:
            sample_list.append(fid)

    ordered_buckets = sorted(
        buckets.values(),
        key=lambda b: (reason_order.get(b["reason"], len(reason_order)), -b["count"], b["rule"]),
    )
    for bucket in ordered_buckets:
        bucket["omitted"] = max(0, bucket["count"] - len(bucket["sample"]))

    ordered_by_reason = {
        reason: by_reason[reason] for reason in EXCLUSION_REASONS if reason in by_reason
    }
    return ordered_buckets, ordered_by_reason


def _scan_dir_argument(reports_dir: Optional[str]) -> Optional[str]:
    """The scan directory as the ``why`` commands name it: absolute, so the
    command runs as given from any working directory."""
    return os.path.abspath(str(reports_dir)) if reports_dir else None


def _item_next_steps(
    finding: Mapping[str, Any],
    component_handles: Sequence[str],
    cluster: Optional[Mapping[str, Any]],
    shared_ids: Set[str],
    reports_dir: Optional[str] = None,
) -> List[Dict[str, Any]]:
    fid = str(finding.get("id") or "")
    steps: List[Dict[str, Any]] = []
    why_args: Dict[str, Any] = {"subject": fid}
    why_cmd = f"depscan why {fid}"
    scan_dir_arg = _scan_dir_argument(reports_dir)
    if scan_dir_arg:
        why_cmd += f" {shlex.quote(scan_dir_arg)}"
    if fid in shared_ids and component_handles:
        why_args["component"] = component_handles[0]
        why_cmd += f" --component {component_handles[0]}"
    steps.append(
        {
            "kind": "why",
            "label": "Explain grade, reachability and evidence",
            "command": why_cmd,
            "tool": "why",
            "arguments": why_args,
        }
    )
    if component_handles:
        steps.append(
            {
                "kind": "evidence",
                "label": "Inspect component usage evidence",
                "tool": "get_evidence",
                "arguments": {"purl": component_handles[0]},
            }
        )
    if cluster is not None:
        # The recommendation itself is in reasons.fix; the step names the cluster.
        components = [c for c in finding.get("components") or [] if isinstance(c, str)]
        target = finding_target(cluster, fid, components)
        source = target if target is not None else {}
        step: Dict[str, Any] = {
            "kind": "upgrade",
            "label": f"Apply remedy cluster {cluster['id']}",
        }
        if source.get("upgradeCommand"):
            step["command"] = str(source["upgradeCommand"])
        steps.append(step)
    return steps


class _ClusterIndex:
    """Which remedy cluster each finding belongs to."""

    def __init__(self, clusters: Sequence[Dict[str, Any]]):
        self._by_id = {c["id"]: c for c in clusters}
        self._resolved: Dict[str, str] = {}
        # What a package bundles belongs to its cluster, resolved or not, so
        # that it all reads as one action. Two packages can bundle one
        # component at different versions, whose findings share an id.
        self._bundled: Dict[Tuple[str, str], str] = {}
        for cluster in clusters:
            for fid in cluster["resolves"]:
                self._resolved.setdefault(fid, cluster["id"])
            for fid, comparable in cluster.get("bundledFindings", ()):
                self._bundled.setdefault((fid, comparable), cluster["id"])

    def of(self, finding: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        fid = str(finding.get("id") or "")
        component = next((c for c in finding.get("components") or [] if isinstance(c, str)), "")
        cid = self._bundled.get((fid, comparable_purl(component) if component else ""))
        return self._by_id.get(cid or self._resolved.get(fid, ""))

    def upgrade_key(self, finding: Mapping[str, Any]) -> Optional[str]:
        """A key for the upgrade that resolves the finding: the target of its
        cluster, or the cluster for what an npm package bundles. None when no
        upgrade does."""
        cluster = self.of(finding)
        if cluster is None:
            return None
        fid = str(finding.get("id") or "")
        components = [c for c in finding.get("components") or [] if isinstance(c, str)]
        target = finding_target(cluster, fid, components)
        if target is None:
            return str(cluster["id"])
        return f"{cluster['id']} {','.join(target['fromVersions'])} {target['targetVersion']}"


def _stands_for(behind: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """The item's account of the findings that share its place."""
    if not behind:
        return {}
    severities: Dict[str, int] = {}
    for finding in behind:
        severity = str(finding.get("severity") or "unknown")
        severities[severity] = severities.get(severity, 0) + 1
    ids = [str(finding.get("id") or "") for finding in behind[:MAX_ITEM_STANDS_FOR]]
    entry: Dict[str, Any] = {"count": len(behind), "bySeverity": severities, "sample": ids}
    if new := sum(finding.get("baseline") == "new" for finding in behind):
        entry["new"] = new
    return {"standsFor": entry}


def _upgrade_keys(
    findings: Sequence[Mapping[str, Any]], clusters: _ClusterIndex
) -> Dict[int, str]:
    keyed = ((index, clusters.upgrade_key(f)) for index, f in enumerate(findings))
    return {index: key for index, key in keyed if key}


def build_focus(
    findings: Sequence[Dict[str, Any]],
    *,
    manifest: Optional[Mapping[str, Any]] = None,
    expectations: Optional[Mapping[str, Any]] = None,
    vulns: Optional[Iterable[Dict[str, Any]]] = None,
    rules: Optional[FocusRules] = None,
    limit: Optional[int] = None,
    reports_dir: Optional[str] = None,
    placement: Optional[Placement] = None,
    declarations: Optional[Mapping[str, Sequence[Mapping[str, Any]]]] = None,
    decisions_digest: Optional[str] = None,
    baseline_digest: Optional[str] = None,
    verify_with_db: bool = False,
    unit: Optional[str] = None,
    project: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a ``depscan-focus`` document from findings and scan metadata."""
    active_rules = rules or load_focus_rules()
    effective_limit = validate_focus_limit(limit) if limit is not None else active_rules.limit
    assert effective_limit is not None

    if placement is None and reports_dir:
        placement = placement_lib.from_store(reports_dir)

    scoped_findings = _filter_findings_by_scope(findings, placement, unit=unit, project=project)

    vulns_list = list(vulns or [])
    alias_map = alias_map_from_vulns(vulns_list) if vulns_list else None
    has_baseline = any(
        isinstance(f, Mapping) and f.get("baseline") in ("new", "existing")
        for f in scoped_findings
    )

    decls = (
        declarations
        if declarations is not None
        else declarations_for_scan(reports_dir, scoped_findings, manifest=manifest)
    )

    raw_clusters = build_remedy_clusters(
        scoped_findings,
        placement=placement,
        declarations_by_comparable=decls,
        vulns=vulns_list,
        alias_map=alias_map,
        verify_with_db=verify_with_db,
    )

    cluster_index = _ClusterIndex(raw_clusters)
    evaluation = evaluate_focus(
        scoped_findings,
        active_rules,
        limit=effective_limit,
        alias_map=alias_map,
        has_baseline=has_baseline,
        placement=placement,
        upgrades=lambda: _upgrade_keys(scoped_findings, cluster_index),
    )
    place_clusters(
        raw_clusters,
        {d.index: d.position for d in evaluation.focus_items if d.position is not None},
    )

    # Detect finding ids shared by more than one finding in the scan.
    id_counts: Dict[str, int] = {}
    for f in scoped_findings:
        fid = str(f.get("id") or "")
        if fid:
            id_counts[fid] = id_counts.get(fid, 0) + 1
    shared_ids = {fid for fid, cnt in id_counts.items() if cnt > 1}

    rule_descriptions = {row.id: row.description for row in active_rules.rows}
    focus_cluster_ids: Set[str] = set()
    items: List[Dict[str, Any]] = []
    for decision in evaluation.focus_items:
        finding = decision.finding
        fid = str(finding.get("id") or "")
        comps = [c for c in (finding.get("components") or []) if isinstance(c, str)][
            :MAX_ITEM_COMPONENTS
        ]
        comp_handles = handles.finding_component_handles(finding)[:MAX_ITEM_COMPONENTS]
        where = placement.of(finding) if placement is not None else None
        units = sorted(where.units)[:MAX_ITEM_PROJECTS] if where else []
        projects = (
            sorted(handles.project_handle(u or None, t, k) for u, t, k in where.projects)[
                :MAX_ITEM_PROJECTS
            ]
            if where
            else []
        )
        raw_exp = finding.get("exploitability")
        exp: Mapping[str, Any] = raw_exp if isinstance(raw_exp, Mapping) else {}
        raw_axes = exp.get("axes")
        axes: Mapping[str, Any] = raw_axes if isinstance(raw_axes, Mapping) else {}
        witness = exp.get("witness")
        witness_ids = [str(witness)] if isinstance(witness, str) and witness else []
        fix_obj = finding.get("fix") if isinstance(finding.get("fix"), Mapping) else {}
        fixed_versions = [
            str(v) for v in (fix_obj.get("fixed_versions") or []) if isinstance(v, str) and v
        ]
        cluster = cluster_index.of(finding)
        cid = cluster["id"] if cluster else None
        if cid:
            focus_cluster_ids.add(cid)
        line = finding_target(cluster, fid, comps) if cluster else None
        # A version of the package's new name is no version of the finding's
        # package, so it goes under replacement with that name.
        moved_to = (line.get("replacement") or {}).get("package") if line else None
        target_ver = str(line["targetVersion"]) if line and not moved_to else None
        fix_reason: Dict[str, Any] = {
            "fixedVersions": fixed_versions,
            "targetVersion": target_ver,
        }
        if line and moved_to:
            fix_reason["replacement"] = {
                "package": str(moved_to),
                "version": str(line["targetVersion"]),
            }
        # The cluster's text, so the item, the cluster and the finding written
        # at scan time (from the same clusters) say the same thing.
        rec: Optional[str] = (
            str(line["recommendation"])
            if line
            else (
                str(fix_obj.get("recommendation"))
                if isinstance(fix_obj.get("recommendation"), str) and fix_obj.get("recommendation")
                else None
            )
        )
        items.append(
            {
                "position": int(decision.position or len(items) + 1),
                "id": fid,
                "rule": str(finding.get("rule") or ""),
                "category": str(finding.get("category") or ""),
                "title": _clip(finding.get("title") or "", MAX_TITLE_LEN),
                "severity": str(finding.get("severity") or "unknown"),
                "components": comps,
                "componentHandles": comp_handles,
                "units": units,
                "projects": projects,
                "reasons": {
                    "focusRule": decision.rule,
                    "focusRulePosition": int(decision.rule_position or 1),
                    "focusRuleDescription": rule_descriptions.get(decision.rule),
                    "grade": str(exp["grade"]) if exp.get("grade") else None,
                    "gradeRule": str(exp["rule"]) if exp.get("rule") else None,
                    "reach": str(axes["reach"]) if axes.get("reach") else None,
                    "witnessIds": witness_ids,
                    "exposure": str(axes["exposure"]) if axes.get("exposure") else None,
                    "barrier": str(axes["barrier"]) if axes.get("barrier") else None,
                    **({"build": label} if (label := build_label(finding)) else {}),
                    **({"function": label} if (label := match_label(finding)) else {}),
                    "intelligence": finding_intelligence_signals(finding),
                    "movedByIntelligence": decision.moved_by_intelligence,
                    "fix": {**fix_reason, "recommendation": rec},
                },
                "clusterId": cid,
                **_stands_for(decision.stands_for),
                "next": _item_next_steps(
                    finding, comp_handles, cluster, shared_ids, reports_dir=reports_dir
                ),
            }
        )

    excluded_buckets, excluded_by_reason = _build_excluded_buckets(evaluation)
    capped_clusters, clusters_total, clusters_omitted = _cap_clusters(
        raw_clusters, focus_cluster_ids
    )
    na_findings, na_by_reason = _not_assessed_finding_counts(scoped_findings)
    na_stages, na_stages_total = coverage_gaps(manifest)
    na_components = unchecked_component_count(
        ((manifest or {}).get("database") or {}).get("coverage")
    )

    verdict: Dict[str, Any] = {
        "total": len(scoped_findings),
        "candidates": len(evaluation.candidates),
        "focusCount": len(items),
        "excludedTotal": len(evaluation.excluded),
        "excludedByReason": excluded_by_reason,
        "notAssessedFindings": na_findings,
        "notAssessedByReason": na_by_reason,
        "notAssessedStages": na_stages,
        "notAssessedStagesTotal": na_stages_total,
        "notAssessedComponents": na_components,
        **_incomplete_inventories(manifest),
        "gate": _gate_summary(expectations),
        "baseline": _baseline_summary(scoped_findings, expectations),
        "sentence": "",
    }
    verdict["sentence"] = verdict_sentence(verdict, unevaluated_words(expectations))

    recorded_path = (
        scan_directory.recorded_path(active_rules.path, reports_dir)
        if active_rules.path and reports_dir
        else active_rules.location
    )
    rules_doc: Dict[str, Any] = {
        "source": active_rules.source,
        "path": recorded_path,
        "sha256": active_rules.sha256,
        "limit": effective_limit,
    }
    if evaluation.rows_not_assessed:
        rules_doc["notAssessed"] = list(evaluation.rows_not_assessed[:50])
    return {
        "schemaVersion": SCHEMA_VERSION,
        "rules": rules_doc,
        "cache": cache_key(
            scoped_findings,
            rules=active_rules,
            limit=effective_limit,
            manifest=manifest,
            expectations=expectations,
            decisions_digest=decisions_digest,
            baseline_digest=baseline_digest,
        ),
        "verdict": verdict,
        "items": items,
        "excluded": excluded_buckets,
        "clusters": capped_clusters,
        "clustersTotal": clusters_total,
        "clustersOmitted": clusters_omitted,
    }


def apply_focus_to_findings(
    findings: List[Dict[str, Any]],
    *,
    rules: Optional[FocusRules] = None,
    vulns: Optional[Iterable[Dict[str, Any]]] = None,
    placement: Optional[Placement] = None,
    declarations: Optional[Mapping[str, Sequence[Mapping[str, Any]]]] = None,
    verify_with_db: bool = False,
) -> None:
    """Update ``depscan:prioritized`` and ``fix.recommendation`` on findings in place."""
    active_rules = rules or load_focus_rules()
    vulns_list = list(vulns or [])
    alias_map = alias_map_from_vulns(vulns_list) if vulns_list else None
    has_baseline = any(
        isinstance(f, Mapping) and f.get("baseline") in ("new", "existing") for f in findings
    )
    # The rules read the replacements this records on the findings.
    clusters = build_remedy_clusters(
        findings,
        placement=placement,
        declarations_by_comparable=declarations,
        vulns=vulns_list,
        alias_map=alias_map,
        verify_with_db=verify_with_db,
    )
    apply_cluster_recommendations(findings, clusters)
    evaluation = evaluate_focus(
        findings,
        active_rules,
        alias_map=alias_map,
        has_baseline=has_baseline,
        placement=placement,
    )
    candidate_indices = {d.index for d in evaluation.candidates}
    for idx, finding in enumerate(findings):
        if isinstance(finding, dict) and finding.get("category") in ("vulnerability", "malware"):
            set_prioritized_property(finding, idx in candidate_indices)


def _prioritized_value(finding: Mapping[str, Any]) -> Optional[bool]:
    for prop in finding.get("properties") or []:
        if isinstance(prop, Mapping) and prop.get("name") == "depscan:prioritized":
            return str(prop.get("value")).lower() == "true"
    return None


def sync_vdr_prioritized(
    findings: Sequence[Mapping[str, Any]],
    vulns: Iterable[Dict[str, Any]] = (),
    vdr_files: Iterable[Optional[str]] = (),
) -> None:
    """Make ``depscan:prioritized`` on the VDR entries, in memory and in the
    VDR files the scan wrote, the value the findings document carries.

    The VDR files are written per project type before the findings document
    exists, and the findings' evaluation also sees the triage decisions,
    the baseline and the placement; copying the findings' value afterwards
    means the two can never disagree. An entry is prioritized when any of
    its affected components is a candidate."""
    marks: Dict[Tuple[str, str], bool] = {}
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        value = _prioritized_value(finding)
        if value is None:
            continue
        for component in finding.get("components") or []:
            if isinstance(component, str):
                key = (str(finding.get("rule") or ""), comparable_purl(component))
                marks[key] = marks.get(key, False) or value
    if not marks:
        return

    def update(entries: Iterable[Any]) -> bool:
        changed = False
        for vuln in entries:
            if not isinstance(vuln, dict):
                continue
            refs = [
                comparable_purl(str(affect["ref"]))
                for affect in vuln.get("affects") or []
                if isinstance(affect, dict) and affect.get("ref")
            ]
            advisory = str(vuln.get("id") or "")
            known = [marks[(advisory, ref)] for ref in refs if (advisory, ref) in marks]
            if not known:
                continue
            wanted = any(known)
            if _prioritized_value(vuln) is not wanted:
                set_prioritized_property(vuln, wanted)
                changed = True
        return changed

    update(vulns)
    for path in vdr_files:
        if not path or not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as handle:
                document = json.load(handle)
        except (OSError, ValueError):
            continue
        if isinstance(document, dict) and update(document.get("vulnerabilities") or []):
            # Written compact, as the VDR export writes it, through a
            # temporary file and a rename.
            tmp = f"{path}.focus.tmp"
            with open(tmp, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(document, separators=(",", ":")))
            os.replace(tmp, path)


def read_cached_focus(reports_dir: Optional[str]) -> Optional[Dict[str, Any]]:
    """Read ``depscan.focus.json`` from ``reports_dir``, or None when absent/invalid."""
    if not reports_dir:
        return None
    path = os.path.join(reports_dir, scan_directory.FOCUS_FILE)
    try:
        with scan_directory.open_confined(path) as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return None
    return document if isinstance(document, dict) else None


class FocusRulesUnavailable(ValueError):
    """The focus rule table a saved scan recorded cannot be used on read:
    it cannot be found or read, lies outside the roots a server may read,
    or changed since the scan. The evaluation never falls back to another
    table, because the focus set would silently differ from the scan's."""


#: The manifest key that records the focus rule table a scan used.
MANIFEST_FOCUS_RULES = "focusRules"


def rules_record(rules: FocusRules, reports_dir: str) -> Dict[str, Any]:
    """The manifest record of the focus rule table a scan used: its source
    (``bundled`` or ``override``), its SHA-256 digest and, for an override,
    the file as :func:`scan_directory.recorded_path` records it (relative
    to the scan directory when a relative path exists). ``rules.path`` is
    absolute: the scan resolves a relative ``--focus-rules`` against the
    working directory it started in, before anything else reads it."""
    record: Dict[str, Any] = {"source": rules.source, "sha256": rules.sha256}
    if rules.path:
        record["file"] = scan_directory.recorded_path(str(rules.path), reports_dir)
    return record


def _recorded_rules(
    manifest: Optional[Mapping[str, Any]], reports_dir: Optional[str]
) -> Optional[Dict[str, Any]]:
    """The focus rule table a saved scan recorded: the manifest's
    ``focusRules`` record, or for a scan written before that key existed,
    the ``rules`` object of its cached ``depscan.focus.json``."""
    record = (manifest or {}).get(MANIFEST_FOCUS_RULES) if isinstance(manifest, Mapping) else None
    if isinstance(record, Mapping):
        return dict(record)
    cached = read_cached_focus(reports_dir)
    rules = cached.get("rules") if isinstance(cached, Mapping) else None
    if isinstance(rules, Mapping) and rules.get("source") in ("bundled", "override"):
        legacy: Dict[str, Any] = {"source": rules["source"], "sha256": rules.get("sha256")}
        if rules["source"] == "override" and isinstance(rules.get("path"), str):
            legacy["file"] = rules["path"]
        return legacy
    return None


def resolve_manifest_focus_rules(
    manifest: Optional[Mapping[str, Any]],
    reports_dir: Optional[str],
    *,
    override_path: Optional[str] = None,
    confine=None,
) -> FocusRules:
    """The focus rule table that applies to a saved scan.

    A table named on this run (``override_path``) wins. Otherwise the table
    the scan recorded applies: the bundled table when it recorded the
    bundled one, or the recorded override file, resolved against the scan
    directory only and checked against its digest.

    :raises FocusRulesUnavailable: When the recorded override cannot be
        found or read, lies outside what ``confine`` allows, or its digest
        differs from the record. Nothing falls back to the bundled table.
    """
    if override_path:
        return load_focus_rules(str(override_path))
    record = _recorded_rules(manifest, reports_dir)
    if not record or record.get("source") != "override":
        return load_focus_rules()
    from depscan.lib.decisions import resolve_recorded

    file = str(record.get("file") or "")
    if not file:
        raise FocusRulesUnavailable(
            "the scan used a focus rules file, and its manifest does not say which one; "
            "pass --focus-rules to name the table"
        )
    path = resolve_recorded(file, str(reports_dir or "."))
    if confine is not None:
        try:
            confine(path)
        except ValueError as exc:
            raise FocusRulesUnavailable(
                f"the focus rules file the scan used ({file}, relative to the scan directory) "
                f"lies outside the directories this server may read, so the focus set cannot "
                f"be built as the scan built it: {exc}"
            ) from exc
    if not os.path.isfile(path):
        raise FocusRulesUnavailable(
            f"the focus rules file the scan used ({file}, relative to the scan directory) "
            f"cannot be found at {path}; restore it, or pass --focus-rules to name the table "
            "to evaluate with"
        )
    try:
        rules = load_focus_rules(path)
    except ValueError as exc:
        raise FocusRulesUnavailable(str(exc)) from exc
    recorded_digest = record.get("sha256")
    if isinstance(recorded_digest, str) and recorded_digest and rules.sha256 != recorded_digest:
        raise FocusRulesUnavailable(
            f"the focus rules file {path} changed since the scan (its SHA-256 digest is "
            f"{rules.sha256}, the scan recorded {recorded_digest}); restore it, or pass "
            "--focus-rules to evaluate with the file as it is now"
        )
    return rules


def effective_focus_limit(
    manifest: Optional[Mapping[str, Any]],
    rules: FocusRules,
    limit: Optional[int] = None,
) -> int:
    """The focus cap every surface uses: ``limit`` when this run names one,
    else the ``--focus-limit`` the scan recorded in the manifest options,
    else the rule table's own ``limit``."""
    if limit is not None:
        checked = validate_focus_limit(limit)
        assert checked is not None
        return checked
    options = manifest.get("options") if isinstance(manifest, Mapping) else None
    if isinstance(options, Mapping) and options.get("focus_limit") is not None:
        try:
            recorded = validate_focus_limit(int(options["focus_limit"]))
        except (TypeError, ValueError):
            recorded = None
        if recorded is not None:
            return recorded
    return rules.limit


def current_decisions(result: Any, *, confine=None) -> Optional[Dict[str, Any]]:
    """Apply the decisions file as it is on disk now to ``result.findings``
    (in place) and return the gate document, the way ``depscan report``
    re-evaluates a saved scan, so every surface that shows the focus set
    shows the same triage.

    The decisions file resolves through
    :func:`depscan.lib.decisions.load_for_saved_scan`. When the file the
    scan recorded cannot be found, or lies outside what ``confine`` allows,
    the findings keep the scan's own application and the saved gate
    document is returned.
    """
    from depscan.lib import decisions as decisions_lib

    reports_dir = str(getattr(result, "reports_dir", "") or "")
    manifest = getattr(result, "manifest", None)
    saved = _read_saved_expectations(reports_dir)
    record = decisions_lib.manifest_record(manifest)
    if not record or not record.get("file"):
        # The scan read no decisions file; its own application stands.
        return saved
    recorded = [record] + [v for v in record.get("vex") or [] if isinstance(v, Mapping)]
    if all(
        located.exists and located.digest_matches
        for located in (
            decisions_lib.locate_recorded(dict(entry), reports_dir) for entry in recorded
        )
    ):
        # Nothing changed since the scan: the findings already carry this
        # application, baseline marks included.
        return saved
    if confine is not None:
        resolution = decisions_lib.resolve_for_saved_scan(manifest, reports_dir)
        for path in [resolution.path] if resolution.path else []:
            try:
                confine(path)
            except ValueError:
                return saved
    try:
        options = decisions_lib.parse_options(verb="report")
        run = decisions_lib.load_for_saved_scan(options, manifest, reports_dir, saved)
    except decisions_lib.GateUnavailableError:
        return saved
    if run.saved is not None:
        return dict(run.saved)
    if not run.active:
        return saved
    return decisions_lib.apply_run_decisions(
        run,
        getattr(result, "findings", None) or [],
        stages=scan_directory.gate_entries(manifest),
        vulns=(
            vuln
            for tscan in getattr(result, "types", None) or []
            for vuln in getattr(tscan, "vulnerabilities", None) or []
        ),
        source="report",
        scan_dir=reports_dir,
        placement=lambda: placement_lib.from_store(reports_dir),
    )


def _read_saved_expectations(reports_dir: Optional[str]) -> Optional[Dict[str, Any]]:
    if not reports_dir:
        return None
    path = os.path.join(reports_dir, scan_directory.EXPECTATIONS_FILE)
    try:
        with scan_directory.open_confined(path) as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return None
    return document if isinstance(document, dict) else None


def _cached_for_this_directory(cached: Mapping[str, Any], reports_dir: Optional[str]) -> bool:
    """Whether the cached document's ``why`` commands name this scan
    directory; a directory that was moved or copied recomputes them."""
    expected = _scan_dir_argument(reports_dir)
    for item in cached.get("items") or []:
        steps = item.get("next") if isinstance(item, Mapping) else None
        for step in steps or []:
            if not isinstance(step, Mapping) or step.get("kind") != "why":
                continue
            try:
                tokens = shlex.split(str(step.get("command") or ""))
            except ValueError:
                return False
            if expected is None or len(tokens) < 4 or tokens[3] != expected:
                return False
    return True


def load_or_compute_focus(
    result: Any,
    *,
    rules: Optional[FocusRules] = None,
    focus_rules_path: Optional[str] = None,
    limit: Optional[int] = None,
    expectations: Optional[Mapping[str, Any]] = None,
    decisions_digest: Optional[str] = None,
    baseline_digest: Optional[str] = None,
    unit: Optional[str] = None,
    project: Optional[str] = None,
    use_cache: bool = True,
    confine=None,
    verify_with_db: bool = True,
    reapply_decisions: bool = True,
) -> Dict[str, Any]:
    """Return the cached ``depscan.focus.json`` when its digests still match,
    otherwise recompute without writing back to disk.

    Unless the caller passes the gate document it already re-evaluated
    (``expectations``, with ``reapply_decisions`` false), the decisions file
    on disk is applied to the findings first (:func:`current_decisions`),
    so a triage decision made after the scan changes the document on every
    surface. The rule table is the one the scan recorded
    (:func:`resolve_manifest_focus_rules`) and the cap the one
    :func:`effective_focus_limit` gives. A recomputed document checks its
    cluster targets against the local vulnerability database; when the
    database is missing or empty the targets say ``unverified``.

    :raises FocusRulesUnavailable: When the recorded rule table cannot be used.
    """
    manifest = getattr(result, "manifest", None)
    reports_dir = getattr(result, "reports_dir", None)
    if expectations is None and reapply_decisions:
        active_expectations = current_decisions(result, confine=confine)
    else:
        active_expectations = (
            expectations
            if expectations is not None
            else (getattr(result, "expectations", None) or _read_saved_expectations(reports_dir))
        )
    findings = [f for f in (getattr(result, "findings", None) or []) if isinstance(f, dict)]
    active_rules = (
        rules
        if rules is not None
        else resolve_manifest_focus_rules(
            manifest, reports_dir, override_path=focus_rules_path, confine=confine
        )
    )
    effective_limit = effective_focus_limit(manifest, active_rules, limit)

    if use_cache and not unit and not project:
        cached = read_cached_focus(reports_dir)
        if cached is not None and cached.get("schemaVersion") == SCHEMA_VERSION:
            expected = cache_key(
                findings,
                rules=active_rules,
                limit=effective_limit,
                manifest=manifest,
                expectations=active_expectations,
                decisions_digest=decisions_digest,
                baseline_digest=baseline_digest,
            )
            if cached.get("cache") == expected and _cached_for_this_directory(cached, reports_dir):
                return cached

    vulns = getattr(result, "vulnerabilities", None) or []
    return build_focus(
        findings,
        manifest=manifest,
        expectations=active_expectations,
        vulns=vulns,
        rules=active_rules,
        limit=effective_limit,
        reports_dir=reports_dir,
        decisions_digest=decisions_digest,
        baseline_digest=baseline_digest,
        unit=unit,
        project=project,
        verify_with_db=verify_with_db,
    )


def evaluate_saved_scan(
    result: Any,
    *,
    rules: Optional[FocusRules] = None,
    limit: Optional[int] = None,
    confine=None,
    reapply_decisions: bool = True,
) -> FocusEvaluation:
    """The focus evaluation of a saved scan with the inputs
    :func:`load_or_compute_focus` uses: the decisions file as it is now,
    the recorded rule table, the effective cap, the advisory aliases, the
    baseline marks and the placement. ``why`` and ``query --focus`` read
    this, so they place a finding where the focus document does."""
    if reapply_decisions:
        current_decisions(result, confine=confine)
    findings = [f for f in (getattr(result, "findings", None) or []) if isinstance(f, dict)]
    manifest = getattr(result, "manifest", None)
    reports_dir = getattr(result, "reports_dir", None)
    active_rules = (
        rules
        if rules is not None
        else resolve_manifest_focus_rules(manifest, reports_dir, confine=confine)
    )
    vulns = getattr(result, "vulnerabilities", None) or []
    alias_map = alias_map_from_vulns(vulns) if vulns else None

    def upgrades() -> Dict[int, str]:
        clusters = build_remedy_clusters(
            findings, vulns=vulns, alias_map=alias_map, verify_with_db=True
        )
        return _upgrade_keys(findings, _ClusterIndex(clusters))

    return evaluate_focus(
        findings,
        active_rules,
        limit=effective_focus_limit(manifest, active_rules, limit),
        alias_map=alias_map,
        has_baseline=any(f.get("baseline") in ("new", "existing") for f in findings),
        placement=placement_lib.from_store(reports_dir) if reports_dir else None,
        upgrades=upgrades,
    )


def finding_focus_place(
    result: Any,
    finding: Mapping[str, Any],
    *,
    rules: Optional[FocusRules] = None,
    limit: Optional[int] = None,
    confine=None,
) -> Dict[str, Any]:
    """Return one finding's exact place in the focus evaluation: focus position
    and rule, or exclusion reason and rule."""
    findings = [f for f in (getattr(result, "findings", None) or []) if isinstance(f, dict)]
    evaluation = evaluate_saved_scan(result, rules=rules, limit=limit, confine=confine)
    target_id = str(finding.get("id") or "")
    target_comps = tuple(
        comparable_purl(c) for c in (finding.get("components") or []) if isinstance(c, str)
    )
    matched_decision = None
    for idx, f in enumerate(findings):
        if str(f.get("id") or "") != target_id:
            continue
        f_comps = tuple(
            comparable_purl(c) for c in (f.get("components") or []) if isinstance(c, str)
        )
        if f_comps == target_comps or not target_comps:
            matched_decision = evaluation.by_index.get(idx)
            break
    if matched_decision is None:
        return {
            "inFocus": False,
            "status": "excluded",
            "candidate": False,
            "rule": "no-matching-rule",
            "reason": "no-matching-rule",
            "position": None,
            "candidatePosition": None,
            "limit": evaluation.limit,
            "movedByIntelligence": None,
            "representedBy": None,
            "standsFor": 0,
        }
    return {
        "inFocus": matched_decision.status == "in",
        "status": "in" if matched_decision.status == "in" else "excluded",
        "candidate": matched_decision.candidate,
        "rule": matched_decision.rule,
        "reason": matched_decision.reason,
        "position": matched_decision.position,
        "candidatePosition": matched_decision.candidate_position,
        "limit": evaluation.limit,
        "movedByIntelligence": matched_decision.moved_by_intelligence,
        "representedBy": (
            str(matched_decision.represented_by.get("id") or "")
            if matched_decision.represented_by
            else None
        ),
        "standsFor": len(matched_decision.stands_for),
    }
