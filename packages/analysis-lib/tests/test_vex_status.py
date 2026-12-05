"""The VEX table: what one finding's evidence and decision state.

Every row of the compliance table has a test here, in both vocabularies,
beside the override a triage decision makes and the states that have no
honest OpenVEX equivalent.
"""

from typing import Any, Dict, Optional

import pytest

from analysis_lib.vex.status import (
    EXPOSURE_JUSTIFICATIONS,
    OPENVEX_JUSTIFICATION,
    STATES_WITHOUT_OPENVEX,
    vex_status,
)


def finding(
    *,
    category: str = "vulnerability",
    axes: Optional[Dict[str, str]] = None,
    grade: str = "low",
    witness: Optional[str] = None,
    evidence: Optional[list] = None,
    sources: Optional[Dict[str, list]] = None,
    fix: Optional[Dict[str, Any]] = None,
    title: str = "CVE-2026-1 affects pkg:npm/lodash@4.17.20",
) -> Dict[str, Any]:
    """A finding document graded as named; every axis is assessed unless
    the test passes its own."""
    return {
        "id": "dsf1:test",
        "category": category,
        "rule": "CVE-2026-1",
        "title": title,
        "components": ["pkg:npm/lodash@4.17.20"],
        "exploitability": {
            "axes": axes
            or {
                "presence": "likely",
                "reach": "proven",
                "exposure": "likely",
                "barrier": "refuted",
            },
            "grade": grade,
            "witness": witness,
            "sources": sources or {},
        },
        "evidence": evidence or [],
        "fix": fix,
    }


def decision(state: str = "not_affected", **fields: Any):
    """A triage decision with the given state, attributed to alice and made
    on 2026-06-01, unless the test names its own ``created``."""
    from analysis_lib.findings.decisions import TriageEntry

    created = fields.pop("created", "2026-06-01T10:00:00Z")
    return TriageEntry(index=1, state=state, author="alice", created=created, **fields)


# --- the evidence table, row by row -------------------------------------------


def test_in_triage_is_the_default():
    status = vex_status(finding())
    assert status.cyclonedx["state"] == "in_triage"
    assert status.openvex_status == "under_investigation"
    assert status.from_decision is False


def test_presence_refuted_row():
    doc = finding(
        axes={
            "presence": "refuted",
            "reach": "likely",
            "exposure": "likely",
            "barrier": "refuted",
        },
        evidence=["ev-abc"],
        sources={"presence": ["vdb", "cdxgen"]},
    )
    status = vex_status(doc)
    assert status.cyclonedx["state"] == "not_affected"
    assert status.cyclonedx["justification"] == "code_not_present"
    assert status.openvex_status == "not_affected"
    assert status.openvex_justification == "vulnerable_code_not_present"


def test_reach_refuted_row():
    # Only refuted refutes; exposure and barrier may be unanswered, axes
    # the reach row does not depend on.
    doc = finding(
        axes={
            "presence": "likely",
            "reach": "refuted",
            "exposure": "not_assessed",
            "barrier": "not_assessed",
        }
    )
    status = vex_status(doc)
    assert status.cyclonedx["state"] == "not_affected"
    assert status.cyclonedx["justification"] == "code_not_reachable"
    assert status.openvex_justification == "vulnerable_code_not_in_execute_path"


def test_reach_unlikely_states_in_triage_with_its_reason():
    """The analyzers' unlikely is a judgment from absence, not a
    refutation; on master it stated a clean bill."""
    doc = finding(
        axes={
            "presence": "likely",
            "reach": "unlikely",
            "exposure": "likely",
            "barrier": "refuted",
        }
    )
    status = vex_status(doc)
    assert status.cyclonedx["state"] == "in_triage"
    assert status.openvex_status == "under_investigation"
    assert "reach axis is unlikely" in status.cyclonedx["detail"]


def test_presence_unlikely_states_in_triage_with_its_reason():
    """The BOM-scope heuristic grades presence unlikely for a package
    every copy of which is scoped out of the build; the finding stays in
    triage on it."""
    doc = finding(
        axes={
            "presence": "unlikely",
            "reach": "not_assessed",
            "exposure": "likely",
            "barrier": "refuted",
        }
    )
    status = vex_status(doc)
    assert status.cyclonedx["state"] == "in_triage"
    assert "presence axis is unlikely" in status.cyclonedx["detail"]


def test_exposure_refuted_row_needs_the_evidence_to_name_which():
    doc = finding(
        axes={
            "presence": "likely",
            "reach": "likely",
            "exposure": "refuted",
            "barrier": "refuted",
        }
    )
    status = vex_status(doc)
    # No producer tells requires_environment and requires_configuration
    # apart today, so the refuted exposure stays in triage and says so.
    assert status.cyclonedx["state"] == "in_triage"
    assert status.openvex_status == "under_investigation"
    assert "requires_environment" in status.cyclonedx["detail"]
    assert "requires_configuration" in status.cyclonedx["detail"]


@pytest.mark.parametrize("justification", EXPOSURE_JUSTIFICATIONS)
def test_exposure_refuted_row_with_a_named_justification(justification):
    # Reach is answered and not proven reachable with a witness, the state
    # the exposure row depends on; barrier may be unanswered.
    doc = finding(
        axes={
            "presence": "likely",
            "reach": "unlikely",
            "exposure": "refuted",
            "barrier": "not_assessed",
        }
    )
    status = vex_status(doc, exposure_justification=justification)
    assert status.cyclonedx["state"] == "not_affected"
    assert status.cyclonedx["justification"] == justification
    assert (
        status.openvex_justification
        == OPENVEX_JUSTIFICATION[justification]
        == "vulnerable_code_cannot_be_controlled_by_adversary"
    )


def test_exposure_row_is_blocked_when_reach_proves_a_witnessed_path():
    # The exposure row depends on reach not proven reachable with a
    # witness: a proven, witnessed path outruns the exposure refutation.
    doc = finding(
        axes={
            "presence": "likely",
            "reach": "proven",
            "exposure": "refuted",
            "barrier": "refuted",
        },
        witness="ev-flow",
    )
    status = vex_status(doc, exposure_justification="requires_environment")
    assert status.cyclonedx["state"] == "in_triage"


def test_exposure_row_survives_an_unwitnessed_proven_reach():
    doc = finding(
        axes={
            "presence": "likely",
            "reach": "proven",
            "exposure": "refuted",
            "barrier": "refuted",
        }
    )
    status = vex_status(doc, exposure_justification="requires_configuration")
    assert status.cyclonedx["state"] == "not_affected"


def test_barrier_alone_never_produces_not_affected():
    for barrier in ("proven", "likely"):
        doc = finding(
            axes={
                "presence": "likely",
                "reach": "likely",
                "exposure": "likely",
                "barrier": barrier,
            },
            sources={"barrier": ["dosai"]},
        )
        status = vex_status(doc)
        assert status.cyclonedx["state"] == "in_triage", barrier
        assert status.openvex_status == "under_investigation", barrier
        assert f"{barrier} barrier" in status.cyclonedx["detail"], barrier


def test_exploitable_row():
    doc = finding(grade="high", witness="ev-flow", fix={"fixed_versions": ["4.17.21"]})
    status = vex_status(doc)
    assert status.cyclonedx["state"] == "exploitable"
    assert status.openvex_status == "affected"
    assert status.openvex_action_statement is not None
    assert "4.17.21" in status.openvex_action_statement
    assert "CVE-2026-1" in status.openvex_action_statement


def test_exploitable_row_needs_a_witness_path():
    status = vex_status(finding(grade="critical"))
    assert status.cyclonedx["state"] == "in_triage"
    assert status.openvex_status == "under_investigation"


def test_moderate_grade_with_a_witness_stays_in_triage():
    status = vex_status(finding(grade="moderate", witness="ev-flow"))
    assert status.cyclonedx["state"] == "in_triage"


def test_an_unanswered_axis_blocks_only_the_rows_that_depend_on_it():
    """One test per row: an unrelated unanswered axis does not block the
    row, a related one does. Presence refuted depends on presence alone;
    reach refuted on presence and reach; exposure refuted on presence,
    reach and exposure; the exploitable row on the grade and its witness."""
    # The presence row fires with reach, exposure and barrier unanswered.
    status = vex_status(
        finding(
            axes={
                "presence": "refuted",
                "reach": "not_assessed",
                "exposure": "unknown",
                "barrier": "not_assessed",
            }
        )
    )
    assert status.cyclonedx["state"] == "not_affected"
    # The reach row fires with exposure and barrier unanswered, and is
    # blocked when presence is not assessed.
    refuted_reach = {
        "presence": "likely",
        "reach": "refuted",
        "exposure": "not_assessed",
        "barrier": "not_assessed",
    }
    assert vex_status(finding(axes=refuted_reach)).cyclonedx["state"] == "not_affected"
    blocked_reach = dict(refuted_reach, presence="not_assessed")
    assert vex_status(finding(axes=blocked_reach)).cyclonedx["state"] == "in_triage"
    # The exposure row fires with barrier unanswered: presence assessed,
    # reach assessed without a witnessed proven path, exposure refuted and
    # the justification named. Reach is likely here, so neither earlier
    # row can be the one that fired.
    refuted_exposure = {
        "presence": "likely",
        "reach": "likely",
        "exposure": "refuted",
        "barrier": "not_assessed",
    }
    for justification in EXPOSURE_JUSTIFICATIONS:
        status = vex_status(
            finding(axes=refuted_exposure), exposure_justification=justification
        )
        assert status.cyclonedx["state"] == "not_affected"
        assert status.cyclonedx["justification"] == justification
        assert status.openvex_justification == OPENVEX_JUSTIFICATION[justification]
        assert "the exposure axis is refuted" in status.cyclonedx["detail"]
    # A proven reach without a witness is still not a witnessed path.
    status = vex_status(
        finding(axes=dict(refuted_exposure, reach="proven")),
        exposure_justification="requires_configuration",
    )
    assert status.cyclonedx["justification"] == "requires_configuration"
    # A witnessed proven path blocks the row.
    status = vex_status(
        finding(axes=dict(refuted_exposure, reach="proven"), witness="ev-flow"),
        exposure_justification="requires_configuration",
    )
    assert status.cyclonedx["state"] == "in_triage"
    # Each axis the row depends on blocks it when it is not assessed.
    for axis in ("presence", "reach"):
        for unanswered in ("not_assessed", "unknown", ""):
            status = vex_status(
                finding(axes=dict(refuted_exposure, **{axis: unanswered})),
                exposure_justification="requires_environment",
            )
            assert status.cyclonedx["state"] == "in_triage", (axis, unanswered)
            assert "justification" not in status.cyclonedx
    # Without the named justification the row does not fire either.
    status = vex_status(finding(axes=refuted_exposure))
    assert status.cyclonedx["state"] == "in_triage"
    # The exploitable row fires with barrier and exposure unanswered: the
    # grade folds the unanswered axes in already.
    exploitable = finding(
        grade="high",
        witness="ev-flow",
        axes={
            "presence": "proven",
            "reach": "likely",
            "exposure": "not_assessed",
            "barrier": "not_assessed",
        },
    )
    assert vex_status(exploitable).cyclonedx["state"] == "exploitable"
    assert vex_status(finding(grade="high")).cyclonedx["state"] == "in_triage"


def test_an_unassessed_presence_never_refutes_anything():
    """The guard the done condition keeps: an unanswered presence axis
    blocks every refutation row, so nothing the other axes say can state a
    clean bill without presence."""
    for reach, exposure in (
        ("refuted", "refuted"),
        ("refuted", "unlikely"),
        ("unlikely", "refuted"),
    ):
        doc = finding(
            axes={
                "presence": "not_assessed",
                "reach": reach,
                "exposure": exposure,
                "barrier": "not_assessed",
            }
        )
        status = vex_status(doc, exposure_justification="requires_environment")
        assert status.cyclonedx["state"] == "in_triage", (reach, exposure)
        assert status.openvex_status == "under_investigation", (reach, exposure)


def test_a_generated_not_affected_never_carries_an_empty_detail():
    """The assertion the table keeps: even a finding with no evidence and
    no producers names the row that decided."""
    doc = finding(
        axes={
            "presence": "refuted",
            "reach": "not_assessed",
            "exposure": "not_assessed",
            "barrier": "not_assessed",
        },
        evidence=[],
        sources={},
    )
    status = vex_status(doc)
    assert status.cyclonedx["state"] == "not_affected"
    assert "presence axis is refuted" in status.cyclonedx["detail"]
    assert status.cyclonedx["detail"].strip()


def test_malware_never_refutes_itself_off_the_table():
    doc = finding(
        category="malware",
        axes={
            "presence": "refuted",
            "reach": "refuted",
            "exposure": "unlikely",
            "barrier": "proven",
        },
    )
    status = vex_status(doc)
    assert status.cyclonedx["state"] == "in_triage"
    assert status.openvex_status == "under_investigation"


def test_generated_not_affected_names_its_evidence_and_producers():
    doc = finding(
        axes={
            "presence": "refuted",
            "reach": "likely",
            "exposure": "likely",
            "barrier": "refuted",
        },
        evidence=["ev-abc", "ev-def"],
        sources={"presence": ["vdb", "cdxgen"], "reach": ["atom"]},
    )
    detail = vex_status(doc).cyclonedx["detail"]
    assert "graded from evidence of: vdb, cdxgen, atom" in detail
    assert "evidence ev-abc, ev-def" in detail


# --- the override a decision makes --------------------------------------------


def test_decision_overrides_the_table_and_names_its_author_and_date():
    doc = finding(grade="high", witness="ev-flow")
    status = vex_status(
        doc, decision(decision_state := "not_affected", justification="code_not_present")
    )
    assert status.from_decision is True
    assert status.cyclonedx["state"] == decision_state
    assert status.cyclonedx["detail"].endswith("Decided by alice on 2026-06-01T10:00:00Z")


def test_decision_false_positive_implies_code_not_present():
    status = vex_status(finding(), decision("false_positive"))
    assert status.cyclonedx["state"] == "false_positive"
    assert status.cyclonedx["justification"] == "code_not_present"
    assert status.openvex_status == "not_affected"
    assert status.openvex_justification == "vulnerable_code_not_present"


def test_decision_not_affected_without_a_justification_states_why():
    status = vex_status(finding(), decision("not_affected", detail="patched in our fork"))
    assert status.openvex_status == "not_affected"
    assert status.openvex_justification is None
    assert status.openvex_impact_statement is not None
    assert "patched in our fork" in status.openvex_impact_statement
    assert "Decided by alice" in status.openvex_impact_statement


@pytest.mark.parametrize(
    "state,openvex_status",
    [
        ("not_affected", "not_affected"),
        ("false_positive", "not_affected"),
        ("exploitable", "affected"),
        ("in_triage", "under_investigation"),
        ("resolved", "fixed"),
    ],
)
def test_every_decision_state_maps_to_openvex(state, openvex_status):
    status = vex_status(finding(), decision(state))
    assert status.openvex_status == openvex_status


def test_resolved_with_pedigree_has_no_honest_openvex_status():
    # A pedigree is an unverified claim about a shipped fix, so the
    # statement is the evidence table's, with the decision named in it;
    # it never reads as OpenVEX fixed.
    doc = finding()
    status = vex_status(doc, decision("resolved_with_pedigree", detail="vendor says patched"))
    assert status.from_decision is True
    assert status.cyclonedx["state"] == "resolved_with_pedigree"
    assert status.openvex_status == "under_investigation"
    assert status.openvex_impact_statement is not None
    assert "resolved_with_pedigree" in status.openvex_impact_statement
    assert "vendor says patched" in status.openvex_impact_statement
    assert STATES_WITHOUT_OPENVEX == ("resolved_with_pedigree",)


def test_decision_exploitable_carries_the_action_statement():
    doc = finding(fix={"fixed_versions": ["4.17.21"]})
    status = vex_status(doc, decision("exploitable"))
    assert status.openvex_status == "affected"
    assert status.openvex_action_statement is not None
    assert "4.17.21" in status.openvex_action_statement


def test_decision_detail_is_not_named_twice():
    # A detail read back from a VEX document or a saved scan already ends
    # with the sentence it carried before.
    entry = decision(
        "not_affected",
        justification="code_not_present",
        detail="not shipped; Decided by alice on 2026-06-01T10:00:00Z",
    )
    status = vex_status(finding(), entry)
    assert status.cyclonedx["detail"].count("Decided by alice") == 1


# --- what a statement does not claim -------------------------------------------


def test_a_decision_without_a_date_says_the_date_is_unknown():
    # The expiry says when a decision stops applying, not when it was made;
    # a decision read back from a saved scan carries only the expiry.
    entry = decision("resolved", created=None, expires="2027-01-01T00:00:00Z")
    status = vex_status(finding(), entry)
    assert status.cyclonedx["detail"].endswith("Decided by alice, date unknown")
    assert "firstIssued" not in status.cyclonedx
    assert "2027-01-01" not in status.cyclonedx["detail"]


def test_a_row_that_decided_names_no_triage_facts():
    # The barrier and the unpinned exposure are the facts that kept a
    # statement in triage; once a refutation fired, naming them would
    # contradict the row that decided.
    doc = finding(
        axes={
            "presence": "refuted",
            "reach": "likely",
            "exposure": "refuted",
            "barrier": "proven",
        }
    )
    detail = vex_status(doc).cyclonedx["detail"]
    assert vex_status(doc).cyclonedx["state"] == "not_affected"
    assert "barrier" not in detail
    assert "exposure axis is refuted" not in detail


def test_an_in_triage_statement_names_its_barrier_and_exposure():
    doc = finding(
        axes={
            "presence": "likely",
            "reach": "likely",
            "exposure": "refuted",
            "barrier": "proven",
        }
    )
    status = vex_status(doc)
    assert status.cyclonedx["state"] == "in_triage"
    assert "a proven barrier stands on the path" in status.cyclonedx["detail"]
    assert "the exposure axis is refuted" in status.cyclonedx["detail"]


def test_malware_names_no_exposure_note():
    # The table refutes nothing about malware, so a refuted exposure is
    # not a fact about one and is left out of the detail.
    doc = finding(
        category="malware",
        axes={
            "presence": "refuted",
            "reach": "refuted",
            "exposure": "refuted",
            "barrier": "refuted",
        },
    )
    status = vex_status(doc)
    assert status.cyclonedx["state"] == "in_triage"
    assert "exposure" not in status.cyclonedx["detail"]
    assert "barrier" not in status.cyclonedx["detail"]


def test_a_not_affected_decision_without_a_justification_names_the_gap():
    entry = decision("not_affected", detail="patched in our fork")
    status = vex_status(finding(), entry)
    assert "the decision recorded no justification" in status.cyclonedx["detail"]
    # Reading the statement back must not stack the sentence or the named
    # decision again.
    again = decision("not_affected", detail=status.cyclonedx["detail"])
    repeat = vex_status(finding(), again)
    assert repeat.cyclonedx["detail"].count("the decision recorded no justification") == 1
    assert repeat.cyclonedx["detail"].count("Decided by alice") == 1


# --- saved decisions: expiry and the date they were made ----------------------


def test_an_expired_saved_decision_states_the_table_result():
    """A saved triage object whose expiry has passed is not a decision: it
    suppresses nothing anywhere else, so it states nothing here. On master
    the expired object still stated the decision."""
    doc = finding()
    doc["triage"] = {
        "state": "not_affected",
        "justification": "code_not_present",
        "author": "alice",
        "created": "2026-01-01T00:00:00Z",
        "expires": "2026-02-01T00:00:00Z",
    }
    from datetime import datetime, timezone

    from analysis_lib.vex.status import decision_of

    assert decision_of(doc, now=datetime(2026, 3, 1, tzinfo=timezone.utc)) is None
    status = vex_status(doc, decision_of(doc, now=datetime(2026, 3, 1, tzinfo=timezone.utc)))
    assert status.cyclonedx["state"] == "in_triage"
    assert status.from_decision is False


def test_a_live_saved_decision_states_the_decision_and_its_date():
    doc = finding()
    doc["triage"] = {
        "state": "not_affected",
        "justification": "code_not_present",
        "author": "alice",
        "created": "2026-06-01T10:00:00Z",
        "expires": "2099-01-01T00:00:00Z",
    }
    from analysis_lib.vex.status import decision_of, vex_statement

    entry = decision_of(doc)
    assert entry is not None and entry.created == "2026-06-01T10:00:00Z"
    statement = vex_statement(doc)
    assert statement["cyclonedx"]["state"] == "not_affected"
    assert "Decided by alice on 2026-06-01T10:00:00Z" in statement["cyclonedx"]["detail"]


def test_the_saved_triage_object_keeps_the_date_it_was_made():
    """``created`` travels through the document the decision writes into a
    finding, so the round trip keeps the date; on master the object dropped
    it and the statement named the person without one."""
    from analysis_lib.vex.status import decision_of

    entry = decision(state="resolved", created="2026-06-01T10:00:00Z")
    document = entry.to_triage_document()
    assert document["created"] == "2026-06-01T10:00:00Z"
    read_back = decision_of({"triage": document})
    assert read_back is not None and read_back.created == "2026-06-01T10:00:00Z"
