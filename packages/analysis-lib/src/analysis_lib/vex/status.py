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
from typing import Any, Dict, List, Optional, TYPE_CHECKING

from analysis_lib.function_reach import match_sentence, package_sentence
from analysis_lib.go_build import build_label

if TYPE_CHECKING:
    from analysis_lib.findings.decisions import TriageEntry

#: The finding categories a presence, reach or exposure refutation may
#: speak about. A malware finding is by definition present and executed
#: somewhere; only a person's decision may call one not affected.
TABLE_CATEGORIES = ("vulnerability",)

#: The axis values that mean the axis was never answered: a producer that
#: recorded nothing, one that recorded ``unknown`` and one that recorded
#: ``not_assessed`` are the same fact, and none of them can back a row.
NOT_ASSESSED = frozenset({"", "unknown", "not_assessed"})

#: The axis value that refutes a property of the finding. ``unlikely`` is
#: what the analyzers conclude from absence: a judgment that keeps the
#: finding in triage, never a clean bill. ``refuted`` is the assertion,
#: and the only value a refutation row states.
REFUTED = "refuted"

#: The axis values that make a barrier context worth naming in the detail
#: of an in_triage statement.
BARRIER_STATED = frozenset({"proven", "likely"})

#: The grades that mean the finding is exploitable, with a witness path.
EXPLOITABLE_GRADES = frozenset({"critical", "high"})

#: The CycloneDX justification an evidence hint may name when the exposure
#: axis is refuted. No producer sets the hint today, so a refuted exposure
#: stays in triage; the hint is here so a producer that proves one of the
#: two can name it without another change to this table.
EXPOSURE_JUSTIFICATIONS = ("requires_environment", "requires_configuration")

#: The property a generated CycloneDX statement carries, so a reader of
#: the document can tell what the evidence table stated from what a person
#: decided. The readers of a ``--vex`` document skip the statements that
#: carry it: a table verdict is not a person's decision, and freezing one
#: would pin an old verdict against new evidence.
GENERATED_PROPERTY = "depscan:vex:generated"

#: The marker a generated OpenVEX statement's ``status_notes`` starts
#: with, for the same reason; the OpenVEX statement object has no property
#: of its own to carry a marker in, and the notes are how the status was
#: determined. Every generated statement carries it, with or without notes
#: after it: a bare ``under_investigation`` statement the table wrote is
#: still the table's, not a person's.
GENERATED_NOTE_MARKER = "depscan:generated"

#: The marker followed by the separator the notes after it start with.
GENERATED_NOTE_PREFIX = GENERATED_NOTE_MARKER + "; "


def generated_notes(notes: str) -> str:
    """The ``status_notes`` of a generated OpenVEX statement: the marker,
    then the notes when there are any."""
    return GENERATED_NOTE_PREFIX + notes if notes else GENERATED_NOTE_MARKER


def is_generated_notes(notes: str) -> bool:
    """Whether an OpenVEX statement's ``status_notes`` mark it generated."""
    return notes == GENERATED_NOTE_MARKER or notes.startswith(GENERATED_NOTE_PREFIX)


#: The line the OpenVEX writer appends to ``status_notes`` when the
#: CycloneDX justification it states is one several CycloneDX values
#: share, so the exact value survives the round trip. The OpenVEX
#: vocabulary has one justification where CycloneDX has several, and a
#: document another tool wrote cannot carry the difference; ours name it.
JUSTIFICATION_NOTE_PREFIX = "depscan cyclonedx justification: "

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
#: statement stands instead, marked as generated, with the decision named
#: in its notes and impact statement. A reader therefore takes no decision
#: from it, rather than turning the table's status into a person's.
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
    statement (True) or the evidence table did (False).
    ``openvex_generated`` says the OpenVEX statement is the evidence
    table's even though a decision produced the CycloneDX one, the case of
    a state OpenVEX cannot say; ``openvex_notes`` is then the notes that
    statement carries, naming both the table's result and the decision."""

    cyclonedx: Dict[str, Any]
    openvex_status: str
    from_decision: bool = False
    openvex_justification: Optional[str] = None
    openvex_impact_statement: Optional[str] = None
    openvex_action_statement: Optional[str] = None
    openvex_generated: bool = False
    openvex_notes: Optional[str] = None

    @property
    def openvex_from_decision(self) -> bool:
        """Whether the OpenVEX statement is a person's decision."""
        return self.from_decision and not self.openvex_generated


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


def _producers(finding: Dict[str, Any], axis: Optional[str] = None):
    exploitability = finding.get("exploitability")
    sources = exploitability.get("sources") if isinstance(exploitability, dict) else None
    if not isinstance(sources, dict):
        return []
    names = []
    for axis_name in (axis,) if axis else ("presence", "reach", "exposure", "barrier"):
        for name in sources.get(axis_name) or []:
            if isinstance(name, str) and name not in names:
                names.append(name)
    return names


def _generated_detail(finding: Dict[str, Any], row: Optional[str] = None) -> str:
    """The detail of a generated statement: the fact the row stated, then
    the evidence ids and producers behind the axes, so the claim can be
    checked against the evidence. A generated ``not_affected`` never
    carries an empty detail: the row that decided names itself."""
    parts = []
    if row == "presence":
        parts.append(
            "the presence axis is refuted: the component, or the vulnerable "
            "code inside it, is absent from what ships"
        )
    elif row == "reach":
        parts.append(
            "the reach axis is refuted: no path from any root reaches the vulnerable code"
        )
    elif row == "exposure":
        parts.append("the exposure axis is refuted: no untrusted input reaches the path")
    if row in (None, "grade") and (path := match_sentence(finding) or package_sentence(finding)):
        parts.append(path.rstrip("."))
    evidence = _evidence_ids(finding)
    producers = _producers(finding)
    if producers:
        parts.append("graded from evidence of: " + ", ".join(producers))
    if evidence:
        parts.append("evidence " + ", ".join(evidence))
    return "; ".join(parts)


def _triage_facts(finding: Dict[str, Any], axes: Dict[str, str], refutable: bool) -> List[str]:
    """The facts that kept a statement in triage: an axis the analyzers
    judged ``unlikely``, which is not a refutation; a barrier that stands
    on the path but proves nothing, named with the evidence ids behind it;
    and a refuted exposure the evidence does not pin to one of the two
    justifications that could state it. All are context a row that decided
    makes noise, so they are named only when no row decided, and the
    exposure note only for a category the table refutes."""
    parts = []
    if label := build_label(finding):
        parts.append(f"the Go module is {label}")
    unlikely = [axis for axis in ("presence", "reach", "exposure") if axes.get(axis) == "unlikely"]
    if unlikely:
        parts.append(
            "the "
            + " and ".join(f"{axis} axis is unlikely" for axis in unlikely)
            + ", which the analyzers judge from absence and is not a refutation"
        )
    barrier = axes.get("barrier")
    if barrier in BARRIER_STATED:
        note = f"a {barrier} barrier stands on the path"
        evidence = _evidence_ids(finding)
        if evidence:
            note += f" (evidence {', '.join(evidence)})"
        parts.append(note + ", which is context, not a refutation")
    if refutable and axes.get("exposure") == REFUTED:
        parts.append(
            "the exposure axis is refuted and the evidence does not say which of "
            "requires_environment or requires_configuration applies"
        )
    return parts


#: What the detail of a decision without a recorded date says in place of
#: the date, so a reader never mistakes a missing date for a forgotten one.
DATE_UNKNOWN = "date unknown"

#: The sentence a decided statement's detail names its decider with.
DECIDED_BY = "Decided by "


def decision_date(entry: "TriageEntry") -> Optional[str]:
    """The date the decision was made, RFC 3339 UTC with ``Z``, or None
    when the decision recorded none or one that does not parse."""
    if not entry.created:
        return None
    from analysis_lib.findings.decisions import to_utc_timestamp

    return to_utc_timestamp(entry.created)


def _decision_detail(entry: "TriageEntry") -> str:
    """The detail of a decided statement: the decision's own detail with
    the person and the date named. A detail read back from a VEX document
    or a saved scan already carries the sentence it had before, wherever
    in it, so the sentence is not appended twice; nor is a second one
    naming the VEX document, when the detail it read already says who
    decided. Only the date the decision was made is named; the expiry says
    when the decision stops applying, not when it was made, and a decision
    without a recorded date says the date is unknown."""
    parts = [part for part in (entry.detail,) if part]
    who = entry.author or entry.approver or entry.proposed_by or entry.source
    when = decision_date(entry)
    named = f"{DECIDED_BY}{who}" + (f" on {when}" if when else f", {DATE_UNKNOWN}")
    read_back = str(who or "").startswith("VEX document") and any(
        DECIDED_BY in part for part in parts
    )
    if not read_back and (not parts or named not in parts[0]):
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
    created = decision_date(entry)
    if created:
        # The decision was made then, and an entry rewritten through the
        # triage verb carries its new time, so the two dates agree until a
        # decision is revised. Both are written RFC 3339 UTC with ``Z``,
        # whatever shape the decision recorded the date in.
        analysis["firstIssued"] = created
        analysis["lastUpdated"] = created
    analysis["detail"] = _decision_detail(entry)
    if (
        entry.state == "not_affected"
        and not justification
        and NO_JUSTIFICATION_NOTE not in analysis["detail"]
    ):
        analysis["detail"] += "; " + NO_JUSTIFICATION_NOTE
    if entry.state in STATES_WITHOUT_OPENVEX:
        # The generated statement stands, marked as generated; the decision
        # is recorded on the finding and the CycloneDX document, and named,
        # with the decision's own detail, in the notes and the impact
        # statement, because an OpenVEX fixed statement would repeat the
        # unverified pedigree as fact. The marker keeps a reader from
        # taking the table's status back as the person's decision.
        generated = _from_table(finding)
        named = (
            f"the {entry.state} decision is not stated in OpenVEX until the "
            f"pedigree is verified ({analysis['detail']})"
        )
        table_detail = str(generated.cyclonedx.get("detail") or "")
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
            openvex_generated=True,
            openvex_notes="; ".join(part for part in (table_detail, named) if part),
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


def _needs_words(finding: Dict[str, Any], fixed: List[Any]) -> bool:
    """Whether the fixed versions alone would mislead: they are not versions
    of something the reader can update on its own."""
    from analysis_lib.platform_builds import main_build_note, same_build

    if finding["fix"].get("replacement"):
        return True
    return bool(finding["fix"].get("recommendation")) and bool(
        finding.get("scanned_project")
        or finding.get("bundled_in")
        or not all(
            same_build(str(component), str(version))
            and not main_build_note(str(component), str(version))
            for component in finding.get("components") or []
            for version in fixed
        )
    )


def _action_statement(finding: Dict[str, Any]) -> str:
    """What a reader of an affected statement should do: the fix."""
    fix = finding.get("fix")
    if isinstance(fix, dict):
        fixed = fix.get("fixed_versions")
        if isinstance(fixed, list) and fixed and not _needs_words(finding, fixed):
            rule = str(finding.get("rule") or "this vulnerability")
            return f"Update {', '.join(str(v) for v in fixed)} to resolve {rule}."
        recommendation = fix.get("recommendation")
        if recommendation:
            return str(recommendation)
    title = str(finding.get("title") or "")
    return f"Address {title}" if title else "Address this finding"


def _assessed(axes: Dict[str, str], name: str) -> bool:
    """Whether the axis was answered at all. An axis a producer never set,
    one set to ``unknown`` and one recorded ``not_assessed`` are the same
    fact: unanswered."""
    return axes.get(name, "") not in NOT_ASSESSED


def _reachable(axes: Dict[str, str], witness: str) -> bool:
    """Whether the reach axis proves the code reachable, the one reach
    state the exposure row cannot stand beside."""
    return axes.get("reach") == "proven" and bool(witness)


def _from_table(
    finding: Dict[str, Any], exposure_justification: Optional[str] = None
) -> VexStatus:
    """The statement the evidence table produces, without a decision.

    Each row depends on the axes that row speaks about, and only on them:
    an axis a row does not depend on may be unanswered without blocking it.
    Presence refuted depends on presence alone; reach refuted on presence
    assessed and not refuted, and reach; exposure refuted on presence,
    reach (not proven reachable with a witness) and exposure, plus the
    evidence naming which justification applies. The exploitable row
    depends on the grade and its witness, and the grade already folds the
    unanswered axes in. ``in_triage`` is the default, and only ``refuted``
    refutes: ``unlikely`` is the analyzers' judgment from absence, and
    names itself in the detail."""
    axes = _axes(finding)
    grade = _grade(finding)
    witness = _witness(finding)
    category = str(finding.get("category") or "")
    cdx_state = "in_triage"
    cdx_justification = None
    openvex_status = "under_investigation"
    openvex_justification = None
    impact = None
    action = None
    row = None

    refutable = category in TABLE_CATEGORIES
    presence_answered = refutable and _assessed(axes, "presence")
    presence_refuted = presence_answered and axes.get("presence") == REFUTED
    reach_answered = refutable and _assessed(axes, "reach")
    reach_refuted = reach_answered and axes.get("reach") == REFUTED
    exposure_answered = refutable and _assessed(axes, "exposure")
    exposure_refuted = exposure_answered and axes.get("exposure") == REFUTED

    if presence_refuted:
        row = "presence"
        cdx_state = "not_affected"
        cdx_justification = "code_not_present"
        openvex_status = "not_affected"
        openvex_justification = "vulnerable_code_not_present"
    elif reach_refuted and presence_answered and not presence_refuted:
        row = "reach"
        cdx_state = "not_affected"
        cdx_justification = "code_not_reachable"
        openvex_status = "not_affected"
        openvex_justification = "vulnerable_code_not_in_execute_path"
    elif (
        exposure_refuted
        and exposure_justification in EXPOSURE_JUSTIFICATIONS
        and presence_answered
        and not presence_refuted
        and reach_answered
        and not _reachable(axes, witness)
    ):
        row = "exposure"
        cdx_state = "not_affected"
        cdx_justification = exposure_justification
        openvex_status = "not_affected"
        openvex_justification = OPENVEX_JUSTIFICATION[exposure_justification]
    elif grade in EXPLOITABLE_GRADES and witness:
        row = "grade"
        cdx_state = "exploitable"
        openvex_status = "affected"
        action = _action_statement(finding)

    detail = _generated_detail(finding, row)
    if cdx_state == "in_triage":
        # The unlikely axes, the barrier and the unpinned exposure are the
        # facts that kept the statement in triage; once a row decided,
        # naming them would contradict the row that fired.
        facts = _triage_facts(finding, axes, refutable)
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

    A generated ``not_affected`` always names what produced it, the row
    and the evidence behind it; the invariant is checked here, so a writer
    cannot state a clean bill that says nothing."""
    status = (
        _from_decision(decision, finding)
        if decision is not None
        else _from_table(finding, exposure_justification=exposure_justification)
    )
    if (
        not status.from_decision
        and status.cyclonedx.get("state") == "not_affected"
        and not str(status.cyclonedx.get("detail") or "").strip()
    ):
        raise ValueError(
            "a generated not_affected statement must name the row and the "
            "evidence that produced it; this one has an empty detail"
        )
    return status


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
        from analysis_lib.findings.decisions import TriageEntry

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
    openvex["fromDecision"] = status.openvex_from_decision
    return {"cyclonedx": status.cyclonedx, "openvex": openvex}
