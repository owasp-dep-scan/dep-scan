"""Tests for where a finding lives (units and projects) and for the unit and
project selectors the gate and the query command share."""

from typing import Any, Dict

import pytest

from analysis_lib.findings.decisions import (
    SELECTOR_KEYS,
    DecisionsError,
    decisions_from_document,
    evaluate_gate,
    finding_matches_selectors,
    parse_decisions_document,
    parse_fail_on,
)
from analysis_lib.findings.placement import (
    Declaration,
    Placement,
    project_matches,
)

LODASH = "pkg:npm/lodash@4.17.20"
RUSTIX = "pkg:cargo/rustix@1.1.5"


def _finding(rule="CVE-2021-23337", components=(LODASH,), **overrides) -> Dict[str, Any]:
    finding = {
        "id": "dsf1:" + (rule.encode("utf-8").hex() * 8)[:64],
        "category": "vulnerability",
        "rule": rule,
        "title": f"{rule} affects {components[0] if components else 'nothing'}",
        "severity": "high",
        "coverage": {"state": "assessed"},
        "producer": {"name": "dep-scan", "version": "7.0.0"},
        "components": list(components),
    }
    finding.update(overrides)
    return finding


def _placement() -> Placement:
    """lodash is declared by one project of each of two units; rustix by two
    projects of one unit; the scan has a third unit that declares nothing."""
    return Placement(
        declarations=[
            Declaration("pkg:npm/lodash@4.17.20", "app", "js", "app"),
            Declaration("pkg:npm/lodash@4.17.20", "lib", "js", "lib"),
            Declaration("pkg:cargo/rustix@1.1.5", "tools", "rust", "tools_cdxrs"),
            Declaration("pkg:cargo/rustix@1.1.5", "tools", "rust", "tools_cdxui"),
        ],
        repositories=[("app", "app"), ("lib", "lib"), ("tools", "tools"), ("empty", "empty")],
    )


def test_a_finding_lives_in_every_unit_and_project_that_declares_its_component():
    placement = _placement().of(_finding())
    assert placement.units == {"app", "lib"}
    assert placement.projects == {("app", "js", "app"), ("lib", "js", "lib")}
    two_projects = _placement().of(_finding("RUSTSEC-2024-1", components=(RUSTIX,)))
    assert two_projects.units == {"tools"}
    assert len(two_projects.projects) == 2


def test_a_purl_spelled_another_way_is_placed_by_its_comparable_form():
    finding = _finding(components=("pkg:npm/lodash@4.17.20?type=tgz",))
    assert _placement().of(finding).units == {"app", "lib"}


def test_a_finding_without_a_component_is_placed_by_the_unit_of_its_location():
    finding = _finding(components=(), locations=[{"file": "tools/src/main.rs"}])
    placed = _placement().of(finding)
    assert placed.units == {"tools"}
    assert placed.projects == frozenset()


def test_a_unit_nested_in_another_claims_its_own_files():
    placement = Placement(repositories=[("outer", "outer"), ("inner", "outer/inner")])
    finding = _finding(components=(), locations=[{"file": "outer/inner/a.py"}])
    assert placement.of(finding).units == {"inner"}
    assert placement.of(_finding(components=(), locations=[{"file": "outer/b.py"}])).units == {
        "outer"
    }


def test_a_finding_nothing_places_has_no_unit_and_no_project():
    placed = _placement().of(_finding(components=("pkg:npm/unknown@1.0.0",)))
    assert not placed.is_placed
    assert not finding_matches_selectors(
        _finding(components=("pkg:npm/unknown@1.0.0",)), {"unit": "app"}, placement=_placement()
    )


@pytest.mark.parametrize(
    "value,expected",
    [
        ("app", True),
        ("js/app", True),
        ("app/js/app", True),
        ("project:app/js/app", True),
        ("lib", False),
        ("rust/app", False),
        ("other/js/app", False),
        ("app/js", False),
        ("a/b/c/d", False),
    ],
)
def test_a_project_is_named_by_its_token_its_type_and_token_or_all_three(value, expected):
    assert project_matches(value, ("app", "js", "app")) is expected


def test_the_unit_selector_matches_findings_that_live_in_the_unit():
    placement = _placement()
    assert finding_matches_selectors(_finding(), {"unit": "app"}, placement=placement)
    assert finding_matches_selectors(_finding(), {"unit": "lib"}, placement=placement)
    assert not finding_matches_selectors(_finding(), {"unit": "tools"}, placement=placement)
    assert not finding_matches_selectors(_finding(), {"unit": "empty"}, placement=placement)


def test_the_project_selector_matches_findings_that_live_in_the_project():
    placement = _placement()
    assert finding_matches_selectors(_finding(), {"project": "js/lib"}, placement=placement)
    assert not finding_matches_selectors(_finding(), {"project": "rust/lib"}, placement=placement)


def test_unit_and_project_together_name_one_project_not_two():
    """lodash lives in project app of unit app and project lib of unit lib.
    unit=app with project=lib would match if the two were tested apart; it
    must not, because no one project is both."""
    placement = _placement()
    assert finding_matches_selectors(
        _finding(), {"unit": "app", "project": "app"}, placement=placement
    )
    assert not finding_matches_selectors(
        _finding(), {"unit": "app", "project": "lib"}, placement=placement
    )


def test_a_selector_that_asks_where_matches_nothing_without_a_placement():
    assert not finding_matches_selectors(_finding(), {"unit": "app"})
    assert not finding_matches_selectors(_finding(), {"project": "js/app"})
    # A selector that does not ask is unaffected.
    assert finding_matches_selectors(_finding(), {"category": "vulnerability"})


def test_unit_and_project_combine_with_the_other_selectors_by_and():
    placement = _placement()
    selectors = {"unit": "app", "category": "vulnerability", "severity": "high"}
    assert finding_matches_selectors(_finding(), selectors, placement=placement)
    assert not finding_matches_selectors(_finding(severity="low"), selectors, placement=placement)
    assert not finding_matches_selectors(
        _finding(), {**selectors, "category": "malware"}, placement=placement
    )


def test_both_selectors_are_in_the_shared_grammar_and_in_its_schema():
    assert "unit" in SELECTOR_KEYS and "project" in SELECTOR_KEYS
    document = parse_decisions_document(
        '[[expect]]\nid = "a"\naction = "fail"\nunit = "app"\n'
        '[[expect]]\nid = "b"\naction = "warn"\nproject = "js/app"\n'
    )
    assert document["expect"][0]["unit"] == "app"


def test_fail_on_takes_the_same_two_selectors_as_the_file():
    entry = parse_fail_on("unit=app,grade=high")
    assert entry.selectors == {"unit": "app", "grade": "high"}
    entry = parse_fail_on("project=js/app")
    assert entry.selectors == {"project": "js/app"}
    with pytest.raises(DecisionsError, match="is not a selector; valid values:.*unit.*project"):
        parse_fail_on("units=app")
    with pytest.raises(DecisionsError):
        parse_fail_on("unit=")


def test_an_expect_entry_with_a_unit_gates_only_the_findings_of_that_unit():
    decisions = decisions_from_document(
        {
            "expect": [
                {
                    "id": "no-tools-vulns",
                    "action": "fail",
                    "unit": "tools",
                    "category": "vulnerability",
                },
                {
                    "id": "no-app-vulns",
                    "action": "fail",
                    "unit": "app",
                    "category": "vulnerability",
                },
            ]
        }
    )
    findings = [
        _finding("CVE-2021-23337"),
        _finding("RUSTSEC-2024-1", components=(RUSTIX,)),
    ]
    evaluation = evaluate_gate(findings, [], decisions, placement=_placement())
    by_id = {result.id: result for result in evaluation.results}
    # Positive control: both entries evaluated and matched something.
    assert by_id["no-tools-vulns"].status == "fail"
    assert by_id["no-app-vulns"].status == "fail"
    assert by_id["no-tools-vulns"].findings == [findings[1]["id"]]
    assert by_id["no-app-vulns"].findings == [findings[0]["id"]]
    assert evaluation.exit_code == 3


def test_a_gate_without_a_placement_does_not_evaluate_a_unit_entry():
    decisions = decisions_from_document(
        {"expect": [{"id": "by-unit", "action": "fail", "unit": "app"}]}
    )
    evaluation = evaluate_gate([_finding()], [], decisions)
    result = evaluation.results[0]
    assert result.status == "not_evaluated"
    assert "unit or project" in (result.reason or "")
    assert evaluation.exit_code == 0


def test_a_finding_that_names_a_file_in_a_unit_lives_in_that_unit_alone():
    """A supply-chain finding on lodash in lib/package-lock.json is lib's
    finding: app's copy of lodash is a finding of its own, with its own
    file and id."""
    located = _finding(
        "INT-005", category="supply-chain", locations=[{"file": "lib/package-lock.json"}]
    )
    placement = _placement().of(located)
    assert placement.units == {"lib"}
    assert placement.projects == {("lib", "js", "lib")}
    # A file outside every unit places nothing; the components still do.
    outside = _finding("INT-005", locations=[{"file": "README.md"}])
    assert _placement().of(outside).units == {"app", "lib"}


@pytest.mark.parametrize("field,value", [("components", 5), ("locations", 5), ("locations", "x")])
def test_a_finding_field_of_the_wrong_type_places_nothing_and_never_raises(field, value):
    finding = dict(_finding(), **{field: value})
    assert _placement().of(finding).units == (
        frozenset() if field == "components" else {"app", "lib"}
    )
