"""The VDR entries rendered from the findings the analysis built.

The matched advisory records carry what the finding model does not hold -
the ratings with their scores, the advisory prose and links, the per-affect
version ranges - and the findings carry everything else: the affected
components, the exploitability assessment, the evidence ids and the triage
decision. :func:`render_entries` joins the two so the written VDR and the
findings agree by construction: the ``affects`` array is derived from the
findings, the exploitability properties come from the worst-graded finding
of the entry, and the ``analysis`` object is the statement of the decision
every component shares, or of the evidence table when the findings agree on
one without a decision.

The 6.x fields stay: affects, ratings, advisories, fix recommendations and
the ``depscan:*`` property names a 6.x reader looks for are all carried from
the advisory record. Two properties are new:
``depscan:exploitability:unassessed`` names the axes no analyzer assessed
for the worst-graded component, and ``depscan:evidence`` lists the ids of
the records that set the axes. Evidence paths stay in the evidence file;
the property carries ids only, and no pressure property is written.
"""

import copy
import json
from typing import Any, Dict, Iterable, List, Optional

from analysis_lib.findings.exploitability import AXES, GRADES
from analysis_lib.vex.status import (
    DATE_UNKNOWN,
    DECIDED_BY,
    GENERATED_PROPERTY,
    decision_date,
    decision_of,
    vex_status,
)

#: The VDR properties this writer adds, beside the 6.x names it keeps.
UNASSESSED_PROPERTY = "depscan:exploitability:unassessed"
EVIDENCE_PROPERTY = "depscan:evidence"

#: The property the triage annotation sets on the analysis it wrote from a
#: person's decision; the analysis anything else carries is the matching
#: stage's and is replaced here.
ANNOTATED_ANALYSIS_PROPERTY = "depscan:triage:analysis"


def _severity_key(exploitability: Optional[Dict[str, Any]]) -> int:
    grade = str((exploitability or {}).get("grade") or "")
    return GRADES.index(grade) if grade in GRADES else len(GRADES)


def _property_names(entry: Dict[str, Any]) -> set:
    return {
        str(prop.get("name"))
        for prop in entry.get("properties") or []
        if isinstance(prop, dict) and prop.get("name")
    }


def _set_property(entry: Dict[str, Any], name: str, value: str) -> None:
    """Set one property on the entry in place, replacing an existing one."""
    for prop in entry.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") == name:
            prop["value"] = value
            return
    props = entry.get("properties")
    if not isinstance(props, list):
        props = []
        entry["properties"] = props
    props.append({"name": name, "value": value})


def _worst_finding(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The finding of one entry whose grade is the most severe, the one
    whose exploitability properties the entry carries."""
    return min(findings, key=lambda f: _severity_key(f.get("exploitability")))


def render_entries(
    entries: Iterable[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    *,
    skipped_entries: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Render the VDR entries from the advisory records and the findings.

    ``entries`` are the matched advisory records, already annotated with
    the triage decisions the decisions stage applied. ``findings`` are the
    documents the analysis built from them; each finding names its rule
    (the advisory id) and one affected component. The rendered list keeps
    the records' order and every field they carry, with three things
    derived from the findings instead: the ``affects`` array, the two new
    properties, and the ``analysis`` of an entry whose findings agree on a
    table state without a decision.

    An entry whose findings all name no component (every affects ref was
    skipped on the way into the findings, a ref that is not a valid
    package URL) is left out rather than raised: it cannot name a
    component, and one bad ref must not cost the scan its VDR. When
    ``skipped_entries`` is given, the advisory id of each such entry is
    collected there for the caller to log and count.

    :raises ValueError: when a finding names a rule no entry carries; the
        scan's own records always agree, so that mismatch is a bug, not a
        gap.
    """
    records = [entry for entry in entries if isinstance(entry, dict)]
    if not findings:
        # Nothing converted: the records pass through unchanged, so a
        # caller without findings renders what the analysis accepted.
        return records
    by_rule: Dict[str, List[Dict[str, Any]]] = {}
    for finding in findings:
        by_rule.setdefault(str(finding.get("rule") or ""), []).append(finding)
    rendered: List[Dict[str, Any]] = []
    for entry in records:
        rule = str(entry.get("id") or "")
        group = by_rule.pop(rule, None)
        if group is None:
            group = []
        if not group and entry.get("affects"):
            if skipped_entries is not None:
                skipped_entries.append(rule)
            continue
        # A deep copy: the properties and the analysis are edited below, and
        # the caller's records must come out as they went in, so rendering
        # twice gives the same entries.
        entry = copy.deepcopy(entry)
        _render_affects(entry, group)
        _render_properties(entry, group)
        _render_analysis(entry, group)
        rendered.append(entry)
    if by_rule:
        rules = ", ".join(sorted(by_rule))
        raise ValueError(
            f"{sum(len(v) for v in by_rule.values())} finding(s) name advisory ids the "
            f"analysis did not record ({rules[:200]}); the VDR and the findings "
            "must agree on ids and components"
        )
    return rendered


def _render_affects(entry: Dict[str, Any], group: List[Dict[str, Any]]) -> None:
    """Rebuild ``affects`` from the entry's findings, keeping the version
    ranges the advisory record holds for each ref."""
    versions_by_ref: Dict[str, List[Dict[str, Any]]] = {}
    for affect in entry.get("affects") or []:
        if isinstance(affect, dict) and affect.get("ref"):
            versions_by_ref[str(affect["ref"])] = [
                version for version in affect.get("versions") or [] if isinstance(version, dict)
            ]
    seen: set = set()
    affects: List[Dict[str, Any]] = []
    for finding in group:
        for component in finding.get("components") or []:
            ref = str(component)
            if ref in seen:
                continue
            seen.add(ref)
            affect: Dict[str, Any] = {"ref": ref}
            versions = versions_by_ref.get(ref)
            if versions:
                affect["versions"] = versions
            affects.append(affect)
    if affects:
        entry["affects"] = affects
    elif entry.get("affects"):
        # An entry whose findings were all dropped (no affects, no
        # findings) cannot name components nobody recorded.
        raise ValueError(f"the advisory {entry.get('id')!r} carries affects no finding covers")


def _render_properties(entry: Dict[str, Any], group: List[Dict[str, Any]]) -> None:
    """Add the unassessed axes and the evidence ids of the worst-graded
    finding of the entry."""
    if not group:
        return
    worst = _worst_finding(group)
    exploitability = worst.get("exploitability")
    if isinstance(exploitability, dict):
        unassessed = [
            str(axis) for axis in (exploitability.get("unassessed") or []) if str(axis) in AXES
        ]
        if unassessed:
            _set_property(entry, UNASSESSED_PROPERTY, ",".join(unassessed))
    evidence: List[str] = []
    for finding in group:
        for record_id in finding.get("evidence") or []:
            record_id = str(record_id)
            if record_id not in evidence:
                evidence.append(record_id)
    if evidence:
        _set_property(entry, EVIDENCE_PROPERTY, json.dumps(sorted(evidence)))


def _decided_sentence(finding: Dict[str, Any]) -> str:
    """One component's decision on a mixed entry: the component, the
    decided state, and who decided and when, then the decision's own
    detail."""
    component = ", ".join(str(ref) for ref in finding.get("components") or [])
    entry = decision_of(dict(finding))
    if entry is None:
        return f"{component or 'one component'}: an expired decision, which states nothing"
    who = entry.author or entry.approver or entry.proposed_by or entry.source
    when = decision_date(entry)
    sentence = f"{component or 'one component'}: {entry.state}"
    if entry.justification:
        sentence += f" ({entry.justification})"
    sentence += f", decided by {who}" + (f" on {when}" if when else f", {DATE_UNKNOWN}")
    if entry.detail and DECIDED_BY not in entry.detail:
        sentence += f" ({entry.detail})"
    return sentence


def _render_analysis(entry: Dict[str, Any], group: List[Dict[str, Any]]) -> None:
    """Write the analysis of an entry whose findings agree on a table
    state, so every entry a scan writes states something.

    A decision wins where it exists and is already rendered on the entry
    by the triage annotation; an entry whose components disagree keeps
    that per-component statement. Without a decision, the statement is the
    evidence table's: ``exploitable`` when every finding of the entry is
    graded critical or high with a witness path, ``not_affected`` when
    every finding's refutation fires, ``in_triage`` otherwise, which is
    also what an entry whose findings disagree with each other states,
    graded from the worst finding the way its properties are.

    Every statement this function writes is the evidence table's, so the
    entry carries the generated marker, once however often the entry is
    rendered, and a reader of the document takes no decision from it. A
    mixed entry, some of whose components carry a decision and some do
    not, names both sides in its detail, each decided component with its
    state and decider: a decision made for one component is not the
    entry's, and saying so is the difference between a mixed entry and a
    decided one. The ``--vex`` reader takes each component's decision back
    from its ``depscan:triage:component`` property.

    The matching stage's records carry an ``analysis`` of their own (a
    dependency tree, an advisory link), which predates the evidence table
    and carries no decision; the annotation marks the analysis it wrote
    from a person's decision, and keeps the matching stage's detail at its
    end, so anything unmarked and not generated is the matching stage's.
    It is replaced here, its detail appended to the new statement's on
    every path, because the dependency tree and the advisory link are
    evidence a reader still wants."""
    if not group:
        return
    props = entry.get("properties")
    if not isinstance(props, list):
        props = []
        entry["properties"] = props
    names = _property_names(entry)
    if entry.get("analysis") and ANNOTATED_ANALYSIS_PROPERTY in names:
        # The annotation wrote this entry's statement from a decision;
        # neither the table nor the generated marker may touch it.
        return
    previous = entry.pop("analysis", None)
    previous_detail = str(previous.get("detail") or "") if isinstance(previous, dict) else ""
    rerendered = GENERATED_PROPERTY in names
    if any(finding.get("triage") for finding in group):
        decided = [finding for finding in group if finding.get("triage")]
        undecided = [finding for finding in group if not finding.get("triage")]
        described = [_decided_sentence(finding) for finding in decided]
        parts = [
            f"{len(decided)} of {len(group)} affected components carry a "
            f"decision ({'; '.join(described)})"
        ]
        if undecided:
            parts.append(
                f"the other {len(undecided)} state the evidence table's result"
            )
        analysis: Dict[str, Any] = {"state": "in_triage", "detail": "; ".join(parts)}
    else:
        statuses = [vex_status(finding) for finding in group]
        states = {status.cyclonedx.get("state") for status in statuses}
        worst = vex_status(_worst_finding(group))
        if len(states) != 1:
            analysis = {"state": "in_triage", "detail": worst.cyclonedx.get("detail")}
        else:
            justifications = {status.cyclonedx.get("justification") for status in statuses}
            analysis = {"state": next(iter(states))}
            # The justification is kept only when every finding states the
            # same one: findings that refuted through different rows agree
            # on the state but not on the row, and naming one row would be
            # true of only some of the entry's components. The detail
            # comes from the worst finding, the way the entry's properties
            # do.
            if len(justifications) == 1 and next(iter(justifications)):
                analysis["justification"] = next(iter(justifications))
            analysis["detail"] = worst.cyclonedx.get("detail")
    detail = str(analysis.get("detail") or "")
    legacy = previous_detail
    if rerendered:
        # A statement this writer generated before is not the matching
        # stage's evidence; only the matching stage's detail it carried at
        # its end is kept, so rendering again changes nothing.
        if not detail:
            legacy = previous_detail
        elif previous_detail.startswith(detail + "; "):
            legacy = previous_detail[len(detail) + 2 :]
        else:
            legacy = ""
    if legacy and legacy not in detail:
        detail = "; ".join(part for part in (detail, legacy) if part)
    analysis["detail"] = detail
    entry["analysis"] = analysis
    _set_property(entry, GENERATED_PROPERTY, "true")
