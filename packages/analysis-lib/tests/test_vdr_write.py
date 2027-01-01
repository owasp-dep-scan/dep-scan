"""The VDR entries rendered from the advisory records and the findings.

The written VDR and the findings must agree on ids, components and
counts, the 6.x fields must survive, and a generated statement may only
appear where the evidence table produced it.
"""

import json
from typing import Any, Dict, List

import pytest

from analysis_lib.findings.build import findings_from_entries
from analysis_lib.findings.vdr_write import (
    EVIDENCE_PROPERTY,
    UNASSESSED_PROPERTY,
    render_entries,
)


def advisory(
    vuln_id: str = "CVE-2026-1",
    ref: str = "pkg:npm/lodash@4.17.20",
    **fields: Any,
) -> Dict[str, Any]:
    """One matched advisory record, the shape the matching stage hands the
    VDR writer."""
    record: Dict[str, Any] = {
        "id": vuln_id,
        "source": "NVD",
        "ratings": [{"severity": "high", "score": 7.5, "method": "CVSSv31"}],
        "description": "Prototype pollution in lodash.",
        "advisories": [{"url": "https://nvd.example/CVE-2026-1"}],
        "recommendation": "Update to 4.17.21",
        "affects": [{"ref": ref}],
        "properties": [{"name": "depscan:insights", "value": "Direct dependency"}],
    }
    record.update(fields)
    return record


def build(records: List[Dict[str, Any]]):
    """The finding documents the builder makes for these records, one per
    advisory and component."""
    return [
        finding.to_dict() for finding in findings_from_entries(records, producer_version="7.0.0")
    ]


def _property(entry: Dict[str, Any], name: str):
    for prop in entry.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") == name:
            return prop["value"]
    return None


def test_records_pass_through_without_findings():
    records = [advisory()]
    assert render_entries(records, []) is not records
    assert render_entries(records, [])[0] == records[0]


def test_affects_come_from_the_findings_and_the_rest_survives():
    records = [advisory()]
    findings = build(records)
    rendered = render_entries(records, findings)
    assert len(rendered) == 1
    entry = rendered[0]
    assert [affect["ref"] for affect in entry["affects"]] == ["pkg:npm/lodash@4.17.20"]
    # The 6.x fields survive.
    assert entry["ratings"] == records[0]["ratings"]
    assert entry["recommendation"] == records[0]["recommendation"]
    assert entry["description"] == records[0]["description"]
    assert _property(entry, "depscan:insights") == "Direct dependency"


def test_version_ranges_of_a_ref_survive():
    records = [
        advisory(
            affects=[
                {
                    "ref": "pkg:npm/lodash@4.17.20",
                    "versions": [{"version": "< 4.17.21", "status": "affected"}],
                }
            ]
        )
    ]
    findings = build(records)
    rendered = render_entries(records, findings)
    assert rendered[0]["affects"][0]["versions"] == [
        {"version": "< 4.17.21", "status": "affected"}
    ]


def test_unassessed_and_evidence_properties_come_from_the_worst_finding():
    records = [advisory(), advisory("CVE-2026-2", "pkg:npm/tar@6.0.0")]
    findings = build(records)
    for finding in findings:
        finding["exploitability"] = {
            "axes": {
                "presence": "likely",
                "reach": "not_assessed",
                "exposure": "not_assessed",
                "barrier": "not_assessed",
            },
            "grade": "low",
            "unassessed": ["reach", "exposure", "barrier"],
            "sources": {"presence": ["vdb"]},
        }
        finding["evidence"] = ["ev-1", "ev-2"]
    findings[0]["exploitability"]["grade"] = "high"
    rendered = render_entries(records, findings)
    entry = rendered[0]
    assert _property(entry, UNASSESSED_PROPERTY) == "reach,exposure,barrier"
    evidence = _property(entry, EVIDENCE_PROPERTY)
    assert evidence is not None
    assert json.loads(evidence) == ["ev-1", "ev-2"]
    # The property carries record ids, never the paths of the records:
    # those live in the evidence file.
    assert "slices" not in (_property(entry, EVIDENCE_PROPERTY) or "")


def test_analysis_agrees_with_the_findings_without_a_decision():
    # A finding graded critical with a witness path renders the exploitable
    # statement on the entry that carries it.
    records = [advisory()]
    findings = build(records)
    for finding in findings:
        finding["exploitability"] = {
            "axes": {
                "presence": "proven",
                "reach": "proven",
                "exposure": "likely",
                "barrier": "refuted",
            },
            "grade": "critical",
            "witness": "ev-flow",
            "sources": {"reach": ["atom"]},
        }
        finding["evidence"] = ["ev-flow"]
    rendered = render_entries(records, findings)
    assert rendered[0]["analysis"]["state"] == "exploitable"
    assert "atom" in rendered[0]["analysis"]["detail"]
    assert "ev-flow" in rendered[0]["analysis"]["detail"]


def test_agreeing_states_keep_the_row_they_agree_on():
    records = [advisory(affects=[{"ref": "pkg:npm/lodash@4.17.20"}, {"ref": "pkg:npm/tar@6.0.0"}])]
    findings = build(records)
    for finding in findings:
        finding["exploitability"] = {
            "axes": {
                "presence": "refuted",
                "reach": "likely",
                "exposure": "likely",
                "barrier": "refuted",
            },
            "grade": "low",
            "sources": {"presence": ["vdb"]},
        }
    rendered = render_entries(records, findings)
    analysis = rendered[0]["analysis"]
    assert analysis["state"] == "not_affected"
    assert analysis["justification"] == "code_not_present"


def test_agreeing_states_that_refuted_through_different_rows_name_no_row():
    # Two components of one advisory both refute, one because the code is
    # not present and one because it is not reachable: the entry states
    # not_affected without naming one row, which would be true of only one
    # of its components, and the detail comes from the worst finding.
    records = [advisory(affects=[{"ref": "pkg:npm/lodash@4.17.20"}, {"ref": "pkg:npm/tar@6.0.0"}])]
    findings = build(records)
    findings[0]["exploitability"] = {
        "axes": {
            "presence": "refuted",
            "reach": "likely",
            "exposure": "likely",
            "barrier": "refuted",
        },
        "grade": "low",
        "sources": {"presence": ["vdb"]},
    }
    findings[1]["exploitability"] = {
        "axes": {
            "presence": "likely",
            "reach": "refuted",
            "exposure": "likely",
            "barrier": "refuted",
        },
        "grade": "high",
        "sources": {"reach": ["atom"]},
    }
    findings[0]["evidence"] = ["ev-1"]
    findings[1]["evidence"] = ["ev-2"]
    rendered = render_entries(records, findings)
    analysis = rendered[0]["analysis"]
    assert analysis["state"] == "not_affected"
    assert "justification" not in analysis
    assert "atom" in analysis["detail"] and "ev-2" in analysis["detail"]


def test_an_annotated_entry_analysis_stands_untouched():
    """The analysis the triage annotation wrote from a person's decision
    carries the annotation property and stands; the evidence table and
    the generated marker leave it alone."""
    records = [advisory()]
    findings = build(records)
    records[0]["analysis"] = {"state": "false_positive", "detail": "Decided by alice"}
    records[0]["properties"] = list(records[0].get("properties") or []) + [
        {"name": "depscan:triage:analysis", "value": "true"}
    ]
    rendered = render_entries(records, findings)
    assert rendered[0]["analysis"] == {"state": "false_positive", "detail": "Decided by alice"}
    assert _property(rendered[0], "depscan:vex:generated") is None


def test_a_finding_without_a_record_is_an_error():
    records = [advisory()]
    findings = build(records)
    findings.append(
        {
            "id": "dsf1:x",
            "rule": "CVE-2222-9",
            "components": ["pkg:npm/lodash@4.17.20"],
        }
    )
    with pytest.raises(ValueError, match="agree on ids"):
        render_entries(records, findings)


def test_an_entry_without_findings_for_its_affects_is_an_error():
    records = [advisory()]
    findings = build(records)
    for finding in findings:
        finding["components"] = []
    with pytest.raises(ValueError, match="affects no finding covers"):
        render_entries(records, findings)


def test_a_ref_that_is_not_a_purl_is_skipped_and_counted():
    """One affects ref the purl parser refuses costs its pair, not the VDR.

    On master the ValueError reached the matching stage uncaught and no VDR
    was written at all."""
    skipped: List[str] = []
    findings = findings_from_entries(
        [
            advisory(
                affects=[{"ref": "pkg:npm/lodash@4.17.20"}, {"ref": "not a purl"}],
            )
        ],
        producer_version="7.0.0",
        skipped=skipped,
    )
    assert len(findings) == 1
    assert skipped == ["CVE-2026-1: not a purl"]


def test_an_entry_whose_every_ref_was_skipped_is_left_out_and_counted():
    """An entry that cannot name a component is dropped with a count and
    the rest of the VDR is still written."""
    records = [
        advisory(affects=[{"ref": "still not a purl"}]),
        advisory(vuln_id="CVE-2026-2"),
    ]
    findings = build(records)
    # The builder skipped the junk pair, so the first record has no finding.
    assert len(findings) == 1
    dropped: List[str] = []
    rendered = render_entries(records, findings, skipped_entries=dropped)
    assert dropped == ["CVE-2026-1"]
    assert [entry["id"] for entry in rendered] == ["CVE-2026-2"]


# --- the analysis the evidence table writes -----------------------------------


def _decided_finding(record, ref, state="not_affected", justification="code_not_reachable"):
    finding = build([dict(record, affects=[{"ref": ref}])])[0]
    finding["triage"] = {"state": state, "justification": justification, "author": "alice"}
    return finding


def test_a_mixed_entry_names_both_sides_in_its_detail():
    """One decided component and one undecided: the entry's detail says
    which components carry a decision and which state the table's result,
    never one component's Decided-by sentence alone. On master the whole
    detail was the decided component's sentence."""
    record = advisory(affects=[{"ref": "pkg:npm/lodash@4.17.20"}, {"ref": "pkg:npm/tar@6.0.0"}])
    first = _decided_finding(record, "pkg:npm/lodash@4.17.20")
    second = build([dict(record, affects=[{"ref": "pkg:npm/tar@6.0.0"}])])[0]
    rendered = render_entries([record], [first, second])
    analysis = rendered[0]["analysis"]
    assert analysis["state"] == "in_triage"
    assert "1 of 2 affected components carry a decision" in analysis["detail"]
    assert (
        "pkg:npm/lodash@4.17.20: not_affected (code_not_reachable), decided by alice"
        in analysis["detail"]
    )
    assert "the other 1 state the evidence table's result" in analysis["detail"]
    # The statement is the writer's, not a person's: the marker is on.
    assert _property(rendered[0], "depscan:vex:generated") == "true"


def test_a_table_stated_entry_carries_the_generated_marker():
    record = advisory()
    rendered = render_entries([record], build([record]))
    assert _property(rendered[0], "depscan:vex:generated") == "true"


def test_a_decided_entry_carries_no_generated_marker_and_names_its_dates():
    """The annotation wrote the analysis of a decided entry, so the marker
    is off and the decision's dates travel on the analysis."""
    from analysis_lib.findings.decisions import TriageEntry, annotate_vdr_analysis

    record = advisory()
    entry = TriageEntry(
        index=1,
        state="not_affected",
        justification="code_not_reachable",
        author="alice",
        created="2026-06-01T10:00:00Z",
        advisory="CVE-2026-1",
        purl="pkg:npm/lodash@4.17.20",
    )
    from analysis_lib.findings.decisions import apply_triage

    annotate_vdr_analysis([record], apply_triage(build([record]), [entry]))
    rendered = render_entries([record], build([record]))
    assert _property(rendered[0], "depscan:vex:generated") is None
    analysis = rendered[0]["analysis"]
    assert analysis["firstIssued"] == "2026-06-01T10:00:00Z"
    assert analysis["lastUpdated"] == "2026-06-01T10:00:00Z"


def test_the_matching_stages_analysis_is_replaced_and_marked():
    """The matching stage writes an analysis of its own on the records (a
    dependency tree, an advisory link), which is nobody's decision: the
    writer replaces it with the evidence table's statement, keeps the
    detail as evidence, and marks the entry generated. On master the
    legacy object stood and the entry went unmarked, so a --vex round
    trip took a table verdict for a decision."""
    record = advisory(
        analysis={
            "state": "in_triage",
            "detail": 'Dependency Tree: ["pkg:npm/lodash@4.17.20"]',
        }
    )
    rendered = render_entries([record], build([record]))
    analysis = rendered[0]["analysis"]
    assert analysis["state"] == "in_triage"
    assert "Dependency Tree" in analysis["detail"], "the tree is evidence, it stays"
    assert _property(rendered[0], "depscan:vex:generated") == "true"


def test_an_annotated_analysis_is_neither_replaced_nor_marked():
    """The analysis the triage annotation wrote from a person's decision
    stands untouched, without the generated marker."""
    from analysis_lib.findings.decisions import TriageEntry, annotate_vdr_analysis, apply_triage

    record = advisory(
        analysis={
            "state": "in_triage",
            "detail": 'Dependency Tree: ["pkg:npm/lodash@4.17.20"]',
        }
    )
    entry = TriageEntry(
        index=1,
        state="not_affected",
        justification="code_not_reachable",
        author="alice",
        advisory="CVE-2026-1",
        purl="pkg:npm/lodash@4.17.20",
    )
    annotate_vdr_analysis([record], apply_triage(build([record]), [entry]))
    rendered = render_entries([record], build([record]))
    analysis = rendered[0]["analysis"]
    assert analysis["state"] == "not_affected"
    assert _property(rendered[0], "depscan:triage:analysis") == "true"
    assert _property(rendered[0], "depscan:vex:generated") is None


# --- decisions per component, matching-stage evidence, idempotence ---------------

TREE = 'Dependency Tree: ["pkg:npm/lodash@4.17.20"]'


def _entry(index, purl, state="not_affected", author="alice", **fields):
    from analysis_lib.findings.decisions import TriageEntry

    return TriageEntry(
        index=index,
        state=state,
        justification=fields.pop("justification", "code_not_reachable"),
        author=author,
        advisory="CVE-2026-1",
        purl=purl,
        **fields,
    )


def _annotated(record, entries):
    from analysis_lib.findings.decisions import annotate_vdr_analysis, apply_triage

    findings = build([record])
    annotate_vdr_analysis([record], apply_triage(findings, entries))
    return render_entries([record], findings)


def test_separate_decisions_that_agree_state_one_analysis():
    """Two copies of one package in a monorepo, decided separately by two
    people who agree: the entry states their shared state and both
    deciders, and is not marked generated."""
    record = advisory(
        affects=[{"ref": "pkg:npm/lodash@4.17.20"}, {"ref": "pkg:npm/lodash@4.17.21"}],
        analysis={"state": "in_triage", "detail": TREE},
    )
    rendered = _annotated(
        record,
        [
            _entry(1, "pkg:npm/lodash@4.17.20", created="2026-06-01T10:00:00Z"),
            _entry(2, "pkg:npm/lodash@4.17.21", author="bob", created="2026-06-02T10:00:00Z"),
        ],
    )
    entry = rendered[0]
    analysis = entry["analysis"]
    assert analysis["state"] == "not_affected"
    assert analysis["justification"] == "code_not_reachable"
    assert "Decided by alice on 2026-06-01T10:00:00Z" in analysis["detail"]
    assert "Decided by bob on 2026-06-02T10:00:00Z" in analysis["detail"]
    assert analysis["firstIssued"] == "2026-06-01T10:00:00Z"
    assert analysis["lastUpdated"] == "2026-06-02T10:00:00Z"
    assert analysis["detail"].endswith(TREE), "the matching stage's tree stays"
    assert _property(entry, "depscan:vex:generated") is None
    assert _property(entry, "depscan:triage:analysis") == "true"
    # The deciders differ, so no single author property is claimed.
    assert _property(entry, "depscan:triage:author") is None


def test_an_invalid_ref_does_not_break_unanimity():
    """A ref that is not a package URL has no finding and no affects item
    in the written VDR, so it does not count against a unanimous entry."""
    record = advisory(
        affects=[{"ref": "pkg:npm/lodash@4.17.20"}, {"ref": "not a purl"}],
    )
    rendered = _annotated(record, [_entry(1, "pkg:npm/lodash@4.17.20")])
    assert [affect["ref"] for affect in rendered[0]["affects"]] == ["pkg:npm/lodash@4.17.20"]
    assert rendered[0]["analysis"]["state"] == "not_affected"
    assert _property(rendered[0], "depscan:vex:generated") is None


def test_the_matching_stage_detail_stays_on_every_path():
    """The dependency tree the matching stage wrote is kept as trailing
    text whether the entry is decided, mixed, or its findings disagree."""
    two = [{"ref": "pkg:npm/lodash@4.17.20"}, {"ref": "pkg:npm/tar@6.0.0"}]
    legacy = {"state": "in_triage", "detail": TREE}
    # Decided.
    rendered = _annotated(advisory(analysis=dict(legacy)), [_entry(1, "pkg:npm/lodash@4.17.20")])
    assert rendered[0]["analysis"]["state"] == "not_affected"
    assert rendered[0]["analysis"]["detail"].endswith(TREE)
    # Mixed: one component decided, one not.
    rendered = _annotated(
        advisory(affects=two, analysis=dict(legacy)), [_entry(1, "pkg:npm/lodash@4.17.20")]
    )
    assert rendered[0]["analysis"]["state"] == "in_triage"
    assert rendered[0]["analysis"]["detail"].endswith(TREE)
    # Disagreeing table states.
    record = advisory(affects=two, analysis=dict(legacy))
    findings = build([record])
    findings[0]["exploitability"] = {
        "axes": {"presence": "refuted"},
        "grade": "low",
        "sources": {"presence": ["vdb"]},
    }
    rendered = render_entries([record], findings)
    assert rendered[0]["analysis"]["state"] == "in_triage"
    assert rendered[0]["analysis"]["detail"].endswith(TREE)


def test_rendering_leaves_the_records_alone_and_is_idempotent():
    """The records come out as they went in, and rendering the rendered
    entries again gives the same entries: one generated marker, one copy
    of the matching stage's detail."""
    import copy

    record = advisory(analysis={"state": "in_triage", "detail": TREE})
    before = copy.deepcopy(record)
    findings = build([record])
    first = render_entries([record], findings)
    assert record == before
    second = render_entries([record], findings)
    assert first == second
    again = render_entries(first, findings)
    assert again == first
    names = [prop["name"] for prop in again[0]["properties"]]
    assert names.count("depscan:vex:generated") == 1
    assert again[0]["analysis"]["detail"].count("Dependency Tree") == 1


def test_unchecked_components_are_marked_including_nested_and_respelled_ones():
    from analysis_lib.findings.vdr_write import (
        NOT_ASSESSED_PROPERTY,
        annotate_unchecked_components,
    )

    document: Dict[str, Any] = {
        "components": [
            {
                "purl": "pkg:conan/private-recipe@1.0.0",
                "components": [{"purl": "pkg:github/Owner/Repo@1"}],
            },
            {"purl": "pkg:npm/lodash@4.17.21", "properties": [{"name": "keep", "value": "1"}]},
            {"name": "no-purl"},
        ]
    }
    gaps = {
        "pkg:conan/private-recipe@1.0.0": "identity-unknown",
        "pkg:github/owner/repo@1": "data-missing",
    }
    assert annotate_unchecked_components(document, gaps) == 2
    top = document["components"][0]
    assert top["properties"] == [{"name": NOT_ASSESSED_PROPERTY, "value": "identity-unknown"}]
    assert top["components"][0]["properties"] == [
        {"name": NOT_ASSESSED_PROPERTY, "value": "data-missing"}
    ]
    assert document["components"][1]["properties"] == [{"name": "keep", "value": "1"}]
    assert annotate_unchecked_components(document, {}) == 0


def test_a_component_without_a_purl_is_marked_by_its_bom_ref():
    from analysis_lib.findings.vdr_write import annotate_unchecked_components

    document = {
        "components": [
            {"name": "golang.org/x/text", "bom-ref": "go-local/golang.org/x/text"},
            {"name": "bare", "version": "1"},
            {"name": "other", "bom-ref": "other"},
        ]
    }
    gaps = {"go-local/golang.org/x/text": "local-source", "bare@1": "no-purl"}
    assert annotate_unchecked_components(document, gaps) == 2
    marked = '"depscan:database:not-assessed", "value": '
    first, second, third = [json.dumps(component) for component in document["components"]]
    assert marked + '"local-source"' in first and marked + '"no-purl"' in second
    assert marked not in third
