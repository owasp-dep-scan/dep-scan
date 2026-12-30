"""``api.query``: filter the findings of a saved scan.

``query`` reads, it does not explain: it selects findings and lists them, for
scripts and agents. The selectors are the ones the decisions file's
``[[expect]]`` entries and ``--fail-on`` use, matched by the same function
(:func:`analysis_lib.findings.decisions.finding_matches_selectors`), so a
query and a gate that say the same thing select the same findings,
except that the gate leaves out the findings a decision suppresses
(``not_affected``, ``false_positive`` and ``resolved``), which a query lists
with their triage state. A few filters exist only here: a set of grades, a CWE, a triage state, a component
handle and a scan handle. Every filter combines with the others by AND.

An answer with no finding says whether it could have had one. A selector that
asks something the scan did not assess (a reach on a scan where no analyzer
ran, a unit on a scan whose store is missing, ``new`` on a scan without a
baseline) is named in ``notAssessed`` with the number of findings it could
not decide, so an empty list is never mistaken for a clean one.
"""

import csv
import io
import json
import os
from typing import Any, Dict, List, Optional, Sequence, Tuple

from analysis_lib.terminal import clean
from analysis_lib.findings import handles
from analysis_lib.findings.decisions import (
    GRADE_ORDER,
    MEASURED_SELECTOR_KEYS,
    SELECTOR_KEYS,
    TRIAGE_STATES,
    DecisionsError,
    alias_map_from_vulns,
    check_selectors,
    finding_matches_selectors,
    parse_fail_on,
    scan_has_usage_data,
    selector_fact,
)
from analysis_lib.findings.placement import Placement, selectors_need_placement
from xbom_lib.events import clean_line

from depscan.lib import focus as focus_lib
from depscan.lib import placement as placement_lib

SCHEMA_VERSION = "1"

#: The values the ``triage`` filter takes: a state, or ``none`` for a
#: finding no decision selects.
TRIAGE_VALUES = (*TRIAGE_STATES, "none")

#: The values the query-only ``focus`` filter takes. Not part of the gate
#: grammar because gating on a capped list would pass or fail with the cap.
FOCUS_VALUES = ("in", "candidate", "excluded")

#: The formats ``depscan query`` writes.
FORMATS = ("table", "json", "jsonl", "csv")

#: The columns of the table and CSV views, in order.
COLUMNS = (
    "id",
    "category",
    "rule",
    "severity",
    "grade",
    "reach",
    "triage",
    "baseline",
    "components",
    "units",
    "projects",
    "title",
)

_SEVERITY = ("critical", "high", "medium", "low", "info", "unknown")


class QueryError(ValueError):
    """A filter the query cannot use; the verb exits 2 with the message."""


def grade_of(finding: Dict[str, Any]) -> Optional[str]:
    """The exploitability grade of a finding document, None when it has none."""
    exploitability = finding.get("exploitability")
    return exploitability.get("grade") if isinstance(exploitability, dict) else None


def axes_of(finding: Dict[str, Any]) -> Dict[str, Any]:
    """The exploitability axes of a finding document, empty when it has none."""
    exploitability = finding.get("exploitability")
    axes = exploitability.get("axes") if isinstance(exploitability, dict) else None
    return axes if isinstance(axes, dict) else {}


def rank_key(finding: Dict[str, Any]) -> Tuple[int, int, str, str]:
    """The sort key of every list of findings the query and the diff print:
    highest grade first, then the most severe, then by rule and id so the order
    is the same on every run."""
    grade = grade_of(finding)
    order = (*GRADE_ORDER,)
    severity = finding.get("severity")
    return (
        order.index(grade) if grade in order else len(order),
        _SEVERITY.index(severity) if severity in _SEVERITY else len(_SEVERITY),
        str(finding.get("rule")),
        str(finding.get("id")),
    )


def parse_where(expression: str) -> Dict[str, Any]:
    """The selectors of one ``--fail-on`` style expression, validated by the
    same schema as an ``[[expect]]`` entry, plus the query-only ``focus``
    selector (``in``, ``candidate``, ``excluded``).

    :raises QueryError: With the key and the valid values.
    """
    parts = [part.strip() for part in expression.split(",") if part.strip()]
    focus_val: Optional[str] = None
    gate_parts: List[str] = []
    for part in parts:
        key, sep, val = (piece.strip() for piece in part.partition("="))
        if sep and key == "focus":
            if focus_val is not None:
                raise QueryError("focus is given twice; give it once")
            if val not in FOCUS_VALUES:
                raise QueryError(
                    f"{val!r} is not a focus value; valid values: {', '.join(FOCUS_VALUES)}"
                )
            focus_val = val
        else:
            gate_parts.append(part)
    selectors: Dict[str, Any] = {}
    if gate_parts:
        try:
            selectors.update(parse_fail_on(",".join(gate_parts)).selectors)
        except DecisionsError as exc:
            raise QueryError(str(exc).replace("--fail-on: ", "")) from exc
    elif focus_val is None:
        try:
            selectors.update(parse_fail_on(expression).selectors)
        except DecisionsError as exc:
            raise QueryError(str(exc).replace("--fail-on: ", "")) from exc
    if focus_val is not None:
        selectors["focus"] = focus_val
    return selectors


def build_selectors(
    *,
    where: Optional[str] = None,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    grade: Optional[str] = None,
    reach: Optional[str] = None,
    rule: Optional[Sequence[str]] = None,
    purl: Optional[str] = None,
    version_range: Optional[str] = None,
    confidence: Optional[str] = None,
    unit: Optional[str] = None,
    project: Optional[str] = None,
    new: Optional[bool] = None,
    malware: Optional[bool] = None,
    asset_type: Optional[str] = None,
    asset: Optional[str] = None,
) -> Dict[str, Any]:
    """The shared selectors a call gives, from an expression and from
    keywords; a key given by both, or twice, is refused.

    Each keyword is spelled as the gate spells it, and all of them are
    checked by the one grammar, so ``severity="hgih"`` names the valid
    values the way a decisions file does.
    """
    selectors: Dict[str, Any] = {}
    if where:
        selectors.update(parse_where(where))
    given: Dict[str, Any] = {
        "category": category,
        "severity": severity,
        "grade": grade,
        "reach": reach,
        "rule": [rule] if isinstance(rule, str) else (list(rule) if rule else None),
        "purl": purl,
        "version_range": version_range,
        "confidence": confidence,
        "unit": unit,
        "project": project,
        "new": new,
        "malware": malware,
        "asset_type": asset_type,
        "asset": asset,
    }
    values = {key: value for key, value in given.items() if value not in (None, "")}
    for key in values:
        if key in selectors:
            raise QueryError(
                f"the selector {key} is given twice, in the expression and as an option; "
                "give it once"
            )
    if values:
        # The values go to the grammar's checks as they are, never spelled
        # into an expression: a comma in a purl's qualifiers stays in it.
        try:
            selectors.update(check_selectors(values, origin="query"))
        except DecisionsError as exc:
            raise QueryError(str(exc).replace("query: ", "")) from exc
    for key in selectors:
        if (
            key != "focus" and key not in SELECTOR_KEYS
        ):  # pragma: no cover - the checks refuse it first
            raise QueryError(f"{key!r} is not a selector")
    return selectors


def _check_only(
    grades: Optional[Sequence[str]],
    cwe: Optional[Sequence[int]],
    triage: Optional[Sequence[str]],
    component: Optional[str],
    scan: Optional[str],
    focus: Optional[str] = None,
) -> Dict[str, Any]:
    only: Dict[str, Any] = {}
    if grades:
        valid = (*GRADE_ORDER,)
        bad = [g for g in grades if g not in valid]
        if bad:
            raise QueryError(f"{bad[0]!r} is not a grade; valid values: {', '.join(valid)}")
        only["grades"] = list(dict.fromkeys(grades))
    if cwe:
        try:
            only["cwe"] = [int(value) for value in cwe]
        except (TypeError, ValueError) as exc:
            raise QueryError(f"a CWE is a number, for example 79; got {cwe!r}") from exc
    if triage:
        bad = [t for t in triage if t not in TRIAGE_VALUES]
        if bad:
            raise QueryError(
                f"{bad[0]!r} is not a triage state; valid values: {', '.join(TRIAGE_VALUES)}"
            )
        only["triage"] = list(dict.fromkeys(triage))
    if component:
        if handles.handle_kind(component) != "component":
            raise QueryError(
                f"{component!r} is not a component handle (cmp- and twelve hex digits); "
                "`depscan why` and `api.resolve` give the handle of a package"
            )
        only["component"] = component.strip().lower()
    if scan:
        if handles.handle_kind(scan) != "scan":
            raise QueryError(f"{scan!r} is not a scan handle (sc- and twelve hex digits)")
        only["scan"] = scan.strip().lower()
    if focus is not None:
        if focus not in FOCUS_VALUES:
            raise QueryError(
                f"{focus!r} is not a focus value; valid values: {', '.join(FOCUS_VALUES)}"
            )
        only["focus"] = focus
    return only


def _listed(value: Any) -> List[Any]:
    """A finding field that is a list, or an empty list for any other
    value: a findings document carrying a wrong type one level down
    answers as having none, never as its characters or a crash."""
    return value if isinstance(value, list) else []


def _row(finding: Dict[str, Any], where: Any) -> Dict[str, Any]:
    triage = finding.get("triage") if isinstance(finding.get("triage"), dict) else {}
    axes = axes_of(finding)
    fix = finding.get("fix") if isinstance(finding.get("fix"), dict) else {}
    components = [c for c in _listed(finding.get("components")) if isinstance(c, str)]
    return {
        "id": finding.get("id"),
        "category": finding.get("category"),
        "rule": finding.get("rule"),
        "title": finding.get("title"),
        "severity": finding.get("severity"),
        "confidence": finding.get("confidence"),
        "grade": grade_of(finding),
        "reach": axes.get("reach"),
        "exposure": axes.get("exposure"),
        "triage": triage.get("state"),
        "baseline": finding.get("baseline"),
        "cwes": [
            c
            for c in _listed(finding.get("cwes"))
            if isinstance(c, int) and not isinstance(c, bool)
        ],
        "components": components,
        "componentHandles": handles.finding_component_handles(finding),
        "units": sorted(where.units) if where else [],
        "projects": sorted(
            handles.project_handle(u or None, t, k)
            for u, t, k in (where.projects if where else ())
        ),
        "fixedVersions": [v for v in _listed(fix.get("fixed_versions")) if isinstance(v, str)],
    }


def _not_assessed(
    result: Any,
    findings: List[Dict[str, Any]],
    selectors: Dict[str, Any],
    only: Dict[str, Any],
    placement: Optional[Placement],
    has_baseline: bool,
) -> List[Dict[str, Any]]:
    """What the filters asked that the scan could not answer, with how many
    findings each could not decide."""
    notes: List[Dict[str, Any]] = []
    total = len(findings)

    def note(selector: str, count: int, reason: str) -> None:
        notes.append({"selector": selector, "findings": count, "reason": reason})

    # The grade floor reads a finding without a grade as unassessed, so a
    # floor of unassessed decides every finding; a set of grades that names
    # unassessed selects the ungraded findings too.
    grade_decides_ungraded = selectors.get("grade") == "unassessed" or "unassessed" in (
        only.get("grades") or []
    )
    if ("grade" in selectors or "grades" in only) and not grade_decides_ungraded:
        ungraded = sum(1 for f in findings if grade_of(f) is None)
        if ungraded:
            note(
                "grade",
                ungraded,
                f"{ungraded} of {total} findings carry no exploitability grade (the findings of "
                "categories other than vulnerability and malware have none), so a grade filter "
                "decides nothing about them",
            )
        unassessed = sum(1 for f in findings if grade_of(f) == "unassessed")
        if unassessed:
            note(
                "grade",
                unassessed,
                f"{unassessed} findings are graded unassessed: no axis was assessed",
            )
    if "reach" in selectors and selectors["reach"] != "not_assessed":
        missing = sum(1 for f in findings if axes_of(f).get("reach") in (None, "not_assessed"))
        if missing:
            note(
                "reach",
                missing,
                f"{missing} of {total} findings have no assessed reach: no reachability analyzer "
                "covered them or none completed, so the reach filter could not select them",
            )
    for key in MEASURED_SELECTOR_KEYS:
        if key not in selectors:
            continue
        missing = sum(1 for f in findings if selector_fact(f, key) is None)
        if missing:
            note(
                key,
                missing,
                f"{missing} of {total} findings have no answer for {key}: "
                + {
                    "deployed": "the scan read no post-build BOM for them",
                    "direct": "the scan collected no usage data for them",
                    "endpoint_reached": "the scan found no endpoint-reached package for them",
                }[key]
                + f", so {key}={str(selectors[key]).lower()} could not select them",
            )
    if selectors_need_placement(selectors) and placement is None:
        note(
            "unit/project",
            total,
            "the scan carries no evidence store this version can read, so no finding could be "
            "placed in a unit or a project",
        )
    elif placement is not None and selectors_need_placement(selectors):
        unplaced = sum(1 for f in findings if not placement.of(f).is_placed)
        if unplaced:
            note(
                "unit/project",
                unplaced,
                f"{unplaced} of {total} findings could not be placed in a unit or a project "
                "(no BOM declares their component and no location names a unit)",
            )
    if "new" in selectors and not has_baseline:
        note("new", total, "the scan ran without a baseline, so no finding is new or existing")
    if "confidence" in selectors:
        missing = sum(1 for f in findings if not f.get("confidence"))
        if missing:
            note(
                "confidence",
                missing,
                f"{missing} of {total} findings state no confidence, so a confidence floor "
                "cannot select them",
            )
    if "triage" in only and "none" not in only["triage"]:
        if not (result.manifest or {}).get("decisions"):
            note(
                "triage",
                total,
                "the scan applied no decisions file, so no finding carries a decision",
            )
    if "scan" in only and not handles.names_scan(only["scan"], result.manifest):
        note(
            "scan",
            total,
            f"the scan handle {only['scan']} names another scan; this one is {result.handle}",
        )
    return notes


def query(
    result: Any,
    *,
    where: Optional[str] = None,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    grade: Optional[str] = None,
    grades: Optional[Sequence[str]] = None,
    reach: Optional[str] = None,
    rule: Optional[Sequence[str]] = None,
    purl: Optional[str] = None,
    version_range: Optional[str] = None,
    confidence: Optional[str] = None,
    unit: Optional[str] = None,
    project: Optional[str] = None,
    new: Optional[bool] = None,
    malware: Optional[bool] = None,
    asset_type: Optional[str] = None,
    asset: Optional[str] = None,
    cwe: Optional[Sequence[int]] = None,
    triage: Optional[Sequence[str]] = None,
    component: Optional[str] = None,
    scan: Optional[str] = None,
    focus: Optional[str] = None,
    limit: Optional[int] = None,
    offset: int = 0,
) -> Dict[str, Any]:
    """Filter the findings of ``result``; see the module docstring.

    :returns: The ``depscan-query`` document: the effective filters, how many
        findings matched, the page of them that was asked for, and what the
        filters could not decide.
    :raises QueryError: When a filter is not one the grammar knows or its
        value is not valid.
    """
    # A single value given where a sequence is expected is that one value,
    # never the characters of a string.
    if isinstance(rule, str):
        rule = [rule]
    if isinstance(grades, str):
        grades = [grades]
    if isinstance(triage, str):
        triage = [triage]
    if isinstance(cwe, (int, str)) and not isinstance(cwe, bool):
        cwe = [cwe]  # type: ignore[list-item]
    for name, value in (("rule", rule), ("grades", grades), ("cwe", cwe), ("triage", triage)):
        if value is not None and len(value) == 0:
            raise QueryError(
                f"{name} is empty, which would match nothing; pass None to leave the filter out"
            )
    selectors = build_selectors(
        where=where,
        category=category,
        severity=severity,
        grade=grade,
        reach=reach,
        rule=rule,
        purl=purl,
        version_range=version_range,
        confidence=confidence,
        unit=unit,
        project=project,
        new=new,
        malware=malware,
        asset_type=asset_type,
        asset=asset,
    )
    where_focus = selectors.pop("focus", None)
    if where_focus is not None and focus is not None:
        raise QueryError(
            "the selector focus is given twice, in the expression and as an option; give it once"
        )
    effective_focus = focus if focus is not None else where_focus
    only = _check_only(grades, cwe, triage, component, scan, focus=effective_focus)
    # The cwe filter exists on both sides, the gate grammar and the query's
    # own option, under the one name: given by both is given twice.
    if "cwe" in selectors and "cwe" in only:
        raise QueryError(
            "the selector cwe is given twice, in the expression and as an option; give it once"
        )
    if (
        not isinstance(offset, int)
        or isinstance(offset, bool)
        or offset < 0
        or (
            limit is not None
            and (not isinstance(limit, int) or isinstance(limit, bool) or limit < 1)
        )
    ):
        raise QueryError("offset is zero or more and limit is one or more, both whole numbers")
    # The decisions file as it is now applies to the findings first, as it
    # does for report, why and the focus document, so a triage decision
    # made after the scan is seen by every surface alike.
    focus_lib.current_decisions(result)
    findings = [f for f in result.findings if isinstance(f, dict)]
    aliases = alias_map_from_vulns(
        vuln for tscan in result.types for vuln in tscan.vulnerabilities
    )
    has_baseline = any(f.get("baseline") for f in findings)
    has_usage = scan_has_usage_data(findings)
    # The units and projects of the rows come from the placement as well as
    # the unit and project selectors, so it is read once for every query.
    placement = placement_lib.from_store(str(result.reports_dir))

    focus_eval = None
    if "focus" in only:
        # The one evaluation the focus document and why use: the recorded
        # rule table and the effective cap (a --focus-limit the scan
        # recorded included).
        try:
            focus_eval = focus_lib.evaluate_saved_scan(result, reapply_decisions=False)
        except ValueError as exc:
            raise QueryError(str(exc)) from exc

    def keep(index: int, finding: Dict[str, Any]) -> bool:
        if not finding_matches_selectors(
            finding,
            selectors,
            alias_map=aliases,
            has_baseline=has_baseline,
            placement=placement,
            usage_data=has_usage,
        ):
            return False
        if focus_eval is not None:
            decision = focus_eval.by_index.get(index)
            wanted_focus = only["focus"]
            if wanted_focus == "in" and (decision is None or decision.status != "in"):
                return False
            if wanted_focus == "candidate" and (decision is None or not decision.candidate):
                return False
            if wanted_focus == "excluded" and (decision is None or decision.status != "excluded"):
                return False
        if "grades" in only and (grade_of(finding) or "unassessed") not in only["grades"]:
            return False
        if "cwe" in only and not set(only["cwe"]) & {
            c for c in _listed(finding.get("cwes")) if isinstance(c, int)
        }:
            return False
        if "triage" in only:
            state = (
                (finding.get("triage") or {}).get("state")
                if isinstance(finding.get("triage"), dict)
                else None
            )
            if (state or "none") not in only["triage"]:
                return False
        if "component" in only and not any(
            isinstance(purl, str) and handles.names_component(only["component"], purl)
            for purl in _listed(finding.get("components"))
        ):
            return False
        if "scan" in only and not handles.names_scan(only["scan"], result.manifest):
            return False
        return True

    kept = [(idx, f) for idx, f in enumerate(findings) if keep(idx, f)]
    if focus_eval is not None and only["focus"] in ("in", "candidate"):
        # The focus set and the candidates are listed in focus order, the
        # order the focus document and the report show them in.
        order = {
            index: (decision.candidate_position or 0, decision.represented_by is not None)
            for index, decision in focus_eval.by_index.items()
        }
        kept.sort(key=lambda pair: order.get(pair[0], (0, False)))
        matched = [f for _, f in kept]
    else:
        matched = sorted((f for _, f in kept), key=rank_key)
    page = matched[offset : None if limit is None else offset + limit]
    rows = [_row(f, placement.of(f) if placement is not None else None) for f in page]
    effective: Dict[str, Any] = {**selectors, **only}
    document: Dict[str, Any] = {
        "schemaVersion": SCHEMA_VERSION,
        "scan": result.handle,
        "scanDir": str(result.reports_dir).replace(os.sep, "/"),
        "selectors": effective,
        "total": len(matched),
        "returned": len(rows),
        "offset": offset,
        "scanned": len(findings),
        "findings": rows,
        "notAssessed": _not_assessed(result, findings, selectors, only, placement, has_baseline),
    }
    return document


# --- the four renderings -----------------------------------------------------------------


def _cell(row: Dict[str, Any], column: str) -> str:
    value = row.get(column)
    if isinstance(value, list):
        return ";".join(str(v) for v in value)
    return "" if value is None else str(value)


def render_table(document: Dict[str, Any]) -> str:
    rows = [
        [" ".join(clean(clean_line(_cell(row, c))).split()) for c in COLUMNS]
        for row in document["findings"]
    ]
    out: List[str] = []
    if rows:
        widths = [max(len(c), *(len(r[i]) for r in rows)) for i, c in enumerate(COLUMNS)]
        out.append("  ".join(c.ljust(widths[i]) for i, c in enumerate(COLUMNS)).rstrip())
        out.extend("  ".join(v.ljust(widths[i]) for i, v in enumerate(r)).rstrip() for r in rows)
    summary = f"{document['total']} of {document['scanned']} findings matched"
    if document["returned"] < document["total"]:
        summary += f" ({document['returned']} shown from offset {document['offset']})"
    out.append(summary)
    for item in document["notAssessed"]:
        out.append(clean(f"not assessed ({item['selector']}): {item['reason']}"))
    return "\n".join(out) + "\n"


def render_json(document: Dict[str, Any]) -> str:
    return json.dumps(document, indent=2) + "\n"


def render_jsonl(document: Dict[str, Any]) -> str:
    return "".join(
        json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"
        for row in document["findings"]
    )


def render_csv(document: Dict[str, Any]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(COLUMNS)
    for row in document["findings"]:
        writer.writerow([_cell(row, c) for c in COLUMNS])
    return buffer.getvalue()


def render(document: Dict[str, Any], fmt: str) -> str:
    return {
        "table": render_table,
        "json": render_json,
        "jsonl": render_jsonl,
        "csv": render_csv,
    }[fmt](document)
