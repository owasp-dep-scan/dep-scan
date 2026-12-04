"""One decision of the VEX status of a finding, from its evidence and the
triage decision that selects it.

This module holds the table the compliance plan publishes: what a finding's
evidence proves, what a person decided, and the CycloneDX ``analysis`` and
OpenVEX statement each produces. Every writer of a VEX-shaped statement goes
through :func:`vex_status` - the VDR's ``analysis`` object, the standalone
CycloneDX VEX, the OpenVEX document, and the suppressions of a SARIF result
- so none of them can disagree about what the evidence says.

The function is pure: it reads the finding document and the decision and
returns the statement parts. Nothing here opens a file, reads the clock, or
touches the network.

``in_triage`` is the default. A deciding axis that was not assessed never
produces ``not_affected``, a barrier alone never produces ``not_affected``,
and a malware finding is ``not_affected`` only through a person's decision.
A generated ``not_affected`` names its evidence ids and the producers that
set its axes, so the statement can be checked against the evidence file.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional, Tuple, TYPE_CHECKING

if TYPE_CHECKING:
    from analysis_lib.findings.decisions import TriageEntry

#: The finding categories a presence, reach or exposure refutation may
#: speak about. A malware finding is by definition present and executed
#: somewhere; only a person's decision may call one not affected.
TABLE_CATEGORIES = ("vulnerability",)

#: The axis values that refute a property of the finding. ``unlikely`` is
#: what the analyzers conclude from absence; ``refuted`` is the stronger
#: form the rule tables match, and both refute.
PRESENCE_REFUTED = frozenset({"unlikely", "refuted"})
REACH_REFUTED = frozenset({"unlikely", "refuted"})
EXPOSURE_REFUTED = frozenset({"unlikely", "refuted"})
#: A barrier proven on every path. A likely barrier is context, not proof,
#: and names itself in the detail of an in_triage statement.
BARRIER_PROVEN = "proven"

#: The grades that mean the finding is exploitable, with a witness path.
EXPLOITABLE_GRADES = frozenset({"critical", "high"})

#: The CycloneDX justification an evidence hint may name when the exposure
#: axis is refuted. No producer sets the hint today, so a refuted exposure
#: stays in triage; the hint is here so a producer that proves one of the
#: two can name it without another change to this table.
EXPOSURE_JUSTIFICATIONS = ("requires_environment", "requires_configuration")

#: OpenVEX status per CycloneDX analysis state.
OPENVEX_STATUS = {
    "not_affected": "not_affected",
    "false_positive": "not_affected",
    "exploitable": "affected",
    "in_triage": "under_investigation",
    "resolved": "fixed",
}

#: OpenVEX justification per CycloneDX justification, where one matches.
OPENVEX_JUSTIFICATION = {
    "code_not_present": "vulnerable_code_not_present",
    "code_not_reachable": "vulnerable_code_not_in_execute_path",
    "requires_configuration": "vulnerable_code_cannot_be_controlled_by_adversary",
    "requires_environment": "vulnerable_code_cannot_be_controlled_by_adversary",
    "protected_by_compiler": "inline_mitigations_already_exist",
    "protected_at_runtime": "inline_mitigations_already_exist",
    "protected_at_perimeter": "inline_mitigations_already_exist",
    "protected_by_mitigating_control": "inline_mitigations_already_exist",
}

#: The CycloneDX justification a false positive states. A false positive
#: means the vulnerability does not apply to the component, which CSAF
#: renders as vulnerable_code_not_present; OpenVEX has the same reading.
FALSE_POSITIVE_JUSTIFICATION = "code_not_present"

#: The one decision state without an honest OpenVEX equivalent. A pedigree
#: is a claim about a shipped fix that nobody verified, so an OpenVEX
#: ``fixed`` statement would repeat the claim as fact; the generated
#: statement stands instead, with the decision named in it.
STATES_WITHOUT_OPENVEX = ("resolved_with_pedigree",)

#: What a ``not_affected`` decision without a justification names in its
#: detail. The decisions loader refuses such a decision, but a saved triage
#: document or a hand-authored VEX document can still carry one, and the
#: gap is named rather than papered over with an invented justification.
NO_JUSTIFICATION_NOTE = "the decision recorded no justification"


@dataclass(frozen=True)
class VexStatus:
    """The VEX statement parts of one finding.

    ``cyclonedx`` is the ``analysis`` object a CycloneDX document carries
    for the finding's vulnerability entry; ``openvex_status``,
    ``openvex_justification``, ``openvex_impact_statement`` and
    ``openvex_action_statement`` are the parts of one OpenVEX statement.
    ``from_decision`` says whether a person's decision produced the
    statement (True) or the evidence table did (False)."""

    cyclonedx: Dict[str, Any]
    openvex_status: str
    from_decision: bool = False
    openvex_justification: Optional[str] = None
    openvex_impact_statement: Optional[str] = None
    openvex_action_statement: Optional[str] = None


def _axes(finding: Dict[str, Any]) -> Dict[str, str]:
    """The four axis values of a finding document, empty when ungraded."""
    exploitability = finding.get("exploitability")
    axes = exploitability.get("axes") if isinstance(exploitability, dict) else None
    if not isinstance(axes, dict):
        return {}
    return {key: str(value) for key, value in axes.items()}


def _grade(finding: Dict[str, Any]) -> str:
    exploitability = finding.get("exploitability")
    if not isinstance(exploitability, dict):
        return ""
    return str(exploitability.get("grade") or "")


def _witness(finding: Dict[str, Any]) -> str:
    exploitability = finding.get("exploitability")
    if not isinstance(exploitability, dict):
        return ""
    return str(exploitability.get("witness") or "")


def _evidence_ids(finding: Dict[str, Any]):
    ids = finding.get("evidence")
    return [str(item) for item in ids if isinstance(item, str)] if isinstance(ids, list) else []


def _producers(finding: Dict[str, Any]):
    exploitability = finding.get("exploitability")
    sources = exploitability.get("sources") if isinstance(exploitability, dict) else None
    if not isinstance(sources, dict):
        return []
    names = []
    for axis in ("presence", "reach", "exposure", "barrier"):
        for name in sources.get(axis) or []:
            if isinstance(name, str) and name not in names:
                names.append(name)
    return names


def _generated_detail(finding: Dict[str, Any]) -> str:
    """The detail of a generated statement: the evidence ids and producers
    behind the axes, so the claim can be checked against the evidence."""
    evidence = _evidence_ids(finding)
    producers = _producers(finding)
    parts = []
    if producers:
        parts.append("graded from evidence of: " + ", ".join(producers))
    if evidence:
        parts.append("evidence " + ", ".join(evidence))
    return "; ".join(parts)


def _triage_facts(axes: Dict[str, str], refutable: bool) -> List[str]:
    """The facts that kept a statement in triage: a barrier that stands on
    the path but proves nothing, and a refuted exposure the evidence does
    not pin to one of the two justifications that could state it. Both are
    context a row that decided makes noise, so they are named only when no
    row decided, and the exposure note only for a category the table
    refutes."""
    parts = []
    barrier = axes.get("barrier")
    if barrier in ("proven", "likely"):
        parts.append(f"a {barrier} barrier stands on the path, which is context, not a refutation")
    if refutable and axes.get("exposure") in EXPOSURE_REFUTED:
        parts.append(
            "the exposure axis is refuted and the evidence does not say which of "
            "requires_environment or requires_configuration applies"
        )
    return parts


def _decision_detail(entry: "TriageEntry") -> str:
    """The detail of a decided statement: the decision's own detail with
    the person and the date named. A detail read back from a VEX document
    or a saved scan already carries the sentence it had before, wherever
    in it, so the sentence is not appended twice. Only the date the
    decision was made is named; the expiry says when the decision stops
    applying, not when it was made, and a decision without a recorded date
    names no date."""
    parts = [part for part in (entry.detail,) if part]
    who = entry.author or entry.approver or entry.proposed_by or entry.source
    when = entry.created
    named = f"Decided by {who}" + (f" on {when}" if when else "")
    if not parts or named not in parts[0]:
        parts.append(named)
    return "; ".join(parts)


def _from_decision(entry: "TriageEntry", finding: Dict[str, Any]) -> VexStatus:
    """The statement a person's decision produces, in both formats."""
    analysis: Dict[str, Any] = {"state": entry.state}
    justification = entry.justification
    if entry.state == "false_positive" and not justification:
        justification = FALSE_POSITIVE_JUSTIFICATION
    if justification:
        analysis["justification"] = justification
    if entry.responses:
        analysis["response"] = list(entry.responses)
    analysis["detail"] = _decision_detail(entry)
    if (
        entry.state == "not_affected"
        and not justification
        and NO_JUSTIFICATION_NOTE not in analysis["detail"]
    ):
        analysis["detail"] += "; " + NO_JUSTIFICATION_NOTE
    if entry.state in STATES_WITHOUT_OPENVEX:
        # The generated statement stands; the decision is recorded on the
        # finding and the CycloneDX document, and named, with the decision's
        # own detail, in the impact statement, because an OpenVEX fixed
        # statement would repeat the unverified pedigree as fact.
        generated = _from_table(finding)
        return VexStatus(
            cyclonedx=analysis,
            openvex_status=generated.openvex_status,
            from_decision=True,
            openvex_justification=generated.openvex_justification,
            openvex_impact_statement=(
                generated.openvex_impact_statement
                or f"{analysis['detail']} ({entry.state}); a verified statement "
                "follows when the pedigree is verified"
            ),
            openvex_action_statement=generated.openvex_action_statement,
        )
    status = OPENVEX_STATUS.get(entry.state, "under_investigation")
    openvex_justification = None
    impact = None
    action = None
    if status == "not_affected":
        openvex_justification = OPENVEX_JUSTIFICATION.get(justification or "")
        if not openvex_justification:
            impact = analysis["detail"]
    elif status == "affected":
        action = _action_statement(finding) or analysis["detail"]
    return VexStatus(
        cyclonedx=analysis,
        openvex_status=status,
        from_decision=True,
        openvex_justification=openvex_justification,
        openvex_impact_statement=impact,
        openvex_action_statement=action,
    )


def _action_statement(finding: Dict[str, Any]) -> str:
    """What a reader of an affected statement should do: the fix."""
    fix = finding.get("fix")
    if isinstance(fix, dict):
        fixed = fix.get("fixed_versions")
        if isinstance(fixed, list) and fixed:
            rule = str(finding.get("rule") or "this vulnerability")
            return f"Update {', '.join(str(v) for v in fixed)} to resolve {rule}."
        recommendation = fix.get("recommendation")
        if recommendation:
            return str(recommendation)
    title = str(finding.get("title") or "")
    return f"Address {title}" if title else "Address this finding"


def _from_table(
    finding: Dict[str, Any], exposure_justification: Optional[str] = None
) -> VexStatus:
    """The statement the evidence table produces, without a decision."""
    axes = _axes(finding)
    grade = _grade(finding)
    category = str(finding.get("category") or "")
    cdx_state = "in_triage"
    cdx_justification = None
    openvex_status = "under_investigation"
    openvex_justification = None
    impact = None
    action = None

    refutable = category in TABLE_CATEGORIES
    deciding_unassessed = any(value == "not_assessed" for value in axes.values())
    presence_refuted = refutable and axes.get("presence") in PRESENCE_REFUTED
    reach_refuted = refutable and axes.get("reach") in REACH_REFUTED
    exposure_refuted = refutable and axes.get("exposure") in EXPOSURE_REFUTED
    # A deciding axis that was not assessed never produces not_affected:
    # the refutation rows require the axes they speak about to be assessed
    # and none of the four left unanswered.
    can_refute = refutable and not deciding_unassessed

    if can_refute and presence_refuted:
        cdx_state = "not_affected"
        cdx_justification = "code_not_present"
        openvex_status = "not_affected"
        openvex_justification = "vulnerable_code_not_present"
    elif can_refute and reach_refuted:
        cdx_state = "not_affected"
        cdx_justification = "code_not_reachable"
        openvex_status = "not_affected"
        openvex_justification = "vulnerable_code_not_in_execute_path"
    elif can_refute and exposure_refuted and exposure_justification in EXPOSURE_JUSTIFICATIONS:
        cdx_state = "not_affected"
        cdx_justification = exposure_justification
        openvex_status = "not_affected"
        openvex_justification = OPENVEX_JUSTIFICATION[exposure_justification]
    elif grade in EXPLOITABLE_GRADES and _witness(finding):
        cdx_state = "exploitable"
        openvex_status = "affected"
        action = _action_statement(finding)

    detail = _generated_detail(finding)
    if cdx_state == "in_triage":
        # The barrier and the unpinned exposure are the facts that kept the
        # statement in triage; once a row decided, naming them would
        # contradict the row that fired.
        facts = _triage_facts(axes, refutable)
        if facts:
            detail = "; ".join([part for part in (detail,) if part] + facts)

    analysis: Dict[str, Any] = {"state": cdx_state}
    if cdx_justification:
        analysis["justification"] = cdx_justification
    analysis["detail"] = detail

    if openvex_status == "not_affected":
        impact = detail if detail else None
    return VexStatus(
        cyclonedx=analysis,
        openvex_status=openvex_status,
        openvex_justification=openvex_justification,
        openvex_impact_statement=impact,
        openvex_action_statement=action,
    )


def vex_status(
    finding: Dict[str, Any],
    decision: Optional["TriageEntry"] = None,
    *,
    exposure_justification: Optional[str] = None,
) -> VexStatus:
    """The VEX statement parts of one finding.

    ``decision`` is the triage decision that selects the finding, when one
    does; it overrides the table and names its author and date in the
    detail. Without one the statement follows the evidence table:
    ``in_triage`` unless the evidence refutes a property of the finding or
    the grade is critical or high with a witness path. A refuted exposure
    stays ``in_triage`` unless ``exposure_justification`` names which of
    ``requires_environment`` or ``requires_configuration`` the evidence
    proves; no producer names it today.
    """
    if decision is not None:
        return _from_decision(decision, finding)
    return _from_table(finding, exposure_justification=exposure_justification)


def decision_of(
    finding: Dict[str, Any], now: Optional["datetime"] = None
) -> Optional["TriageEntry"]:
    """The decision a finding is stated through when no explicit one is
    given: the saved ``triage`` object its scan recorded, read back as a
    decision. The saved object holds the state, the analysis values, the
    people, the date the decision was made and its expiry. An entry whose
    expiry has passed is not a decision: it suppresses nothing anywhere
    else, so it states nothing here either, and the finding falls to the
    evidence table. ``now`` is the clock, defaulting to the current UTC
    time; the callers that read a saved scan pass their own so a statement
    is checkable. None when no live decision selects the finding."""
    triage = finding.get("triage")
    if isinstance(triage, dict) and triage.get("state"):
        from analysis_lib.findings.decisions import TriageEntry, is_expired

        entry = TriageEntry.from_triage_document(triage)
        if entry.is_expired(now):
            return None
        return entry
    return None


def vex_statement(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Both vocabularies of one finding's statement, the shape the MCP
    tools return beside a finding and the vex documents build from.

    The finding is stated through its saved decision when it carries one,
    and through the evidence table otherwise."""
    status = vex_status(finding, decision_of(finding))
    openvex: Dict[str, Any] = {"status": status.openvex_status}
    if status.openvex_justification:
        openvex["justification"] = status.openvex_justification
    if status.openvex_impact_statement:
        openvex["impactStatement"] = status.openvex_impact_statement
    if status.openvex_action_statement:
        openvex["actionStatement"] = status.openvex_action_statement
    openvex["fromDecision"] = status.from_decision
    return {"cyclonedx": status.cyclonedx, "openvex": openvex}
