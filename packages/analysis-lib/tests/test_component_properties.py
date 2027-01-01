"""A finding states the facts of its own component, not of the other
components its advisory also hits."""

import json
from types import SimpleNamespace

from analysis_lib.findings.build import finding_from_entry
from analysis_lib.findings.exploitability import (
    BY_COMPONENT_PROPERTY,
    ExploitabilityInputs,
    annotate_exploitability,
    load_rules,
)
from analysis_lib.merge import dedupe_vdrs, remove_extra_metadata
from analysis_lib.output import _exploitability_cell

DIRECT = "pkg:npm/lodash@4.17.15"
NESTED = "pkg:npm/lodash.set@4.3.2"
THIRD = "pkg:npm/lodash.get@4.4.2"


def _entry(ref, insight, deployed, advisory="CVE-2020-8203"):
    return {
        "id": advisory,
        "bom-ref": f"{advisory}/{ref}",
        "affects": [{"ref": ref, "versions": [{"version": "1", "status": "affected"}]}],
        "properties": [
            {"name": "depscan:prioritized", "value": "false"},
            {"name": "depscan:insights", "value": insight},
            {"name": "depscan:deployed", "value": deployed},
        ],
    }


def _merged():
    entries = dedupe_vdrs(
        [
            _entry(DIRECT, "Direct dependency", "true"),
            _entry(NESTED, "Indirect dependency", "false"),
            _entry(THIRD, "Indirect dependency", "false"),
        ]
    )
    assert len(entries) == 1
    entries[0]["properties"].append({"name": "depscan:intel:kev", "value": "true"})
    return entries[0]


def _graded(entry, monkeypatch, presence):
    """Grade the entry with the given presence value of each component."""
    from analysis_lib.findings import exploitability as module
    from analysis_lib.findings.model import Exploitability, ExploitabilityAxes

    def assess(package, _rules, _category):
        value = presence[package.ref]
        return Exploitability(
            axes=ExploitabilityAxes(
                presence=value,
                reach="not_assessed",
                exposure="not_assessed",
                barrier="not_assessed",
            ),
            grade="low" if value == "unlikely" else "moderate",
            rule="not-shipped" if value == "unlikely" else "assessed",
        )

    monkeypatch.setattr(module, "exploitability_for", assess)
    monkeypatch.setattr(module, "memory_safety_corroboration", lambda *_: ([], []))
    monkeypatch.setattr(
        ExploitabilityInputs, "evidence_for", lambda _self, ref: SimpleNamespace(ref=ref)
    )
    return annotate_exploitability([entry], ExploitabilityInputs(rules=load_rules()))


def _values(finding):
    names = [prop.name for prop in finding.properties]
    assert len(names) == len(set(names)), names
    return {prop.name: prop.value for prop in finding.properties}


def test_a_finding_carries_the_facts_of_its_own_component():
    entry = _merged()
    direct = _values(finding_from_entry(entry, DIRECT, producer_version="7"))
    nested = _values(finding_from_entry(entry, NESTED, producer_version="7"))
    assert direct["depscan:insights"] == "Direct dependency"
    assert direct["depscan:deployed"] == "true"
    assert nested["depscan:insights"] == "Indirect dependency"
    assert nested["depscan:deployed"] == "false"
    # What the advisory itself states belongs to every finding.
    assert direct["depscan:intel:kev"] == nested["depscan:intel:kev"] == "true"


def test_an_entry_of_one_component_is_carried_as_it_is():
    entry = _entry(DIRECT, "Direct dependency", "true")
    values = _values(finding_from_entry(entry, DIRECT, producer_version="7"))
    assert values == {prop["name"]: prop["value"] for prop in entry["properties"]}


def test_a_finding_carries_its_own_grade(monkeypatch):
    entry = _merged()
    presence = {DIRECT: "likely", NESTED: "unlikely", THIRD: "unlikely"}
    graded = _graded(entry, monkeypatch, presence)
    for ref, value in presence.items():
        own = graded[(entry["id"], ref)]
        values = _values(finding_from_entry(entry, ref, producer_version="7", exploitability=own))
        assert values["depscan:exploitability:grade"] == own.grade
        assert values["depscan:exploitability:axis:presence"] == value
        assert BY_COMPONENT_PROPERTY not in values


def test_the_entry_names_each_grade_only_when_they_differ(monkeypatch):
    entry = _merged()
    _graded(entry, monkeypatch, {DIRECT: "likely", NESTED: "unlikely", THIRD: "unlikely"})
    values = {prop["name"]: prop["value"] for prop in entry["properties"]}
    assert values["depscan:exploitability:grade"] == "moderate"
    assert json.loads(values[BY_COMPONENT_PROPERTY]) == {
        DIRECT: {"grade": "moderate", "rule": "assessed"},
        NESTED: {"grade": "low", "rule": "not-shipped"},
        THIRD: {"grade": "low", "rule": "not-shipped"},
    }
    # A table made from the saved VDR shows each component's grade.
    assert _exploitability_cell(entry, NESTED) == "low\nnot-shipped"
    assert _exploitability_cell(entry, DIRECT) == "moderate\nassessed"

    _graded(entry, monkeypatch, dict.fromkeys((DIRECT, NESTED, THIRD), "likely"))
    assert BY_COMPONENT_PROPERTY not in {prop["name"] for prop in entry["properties"]}


def test_the_written_entry_has_no_working_fields():
    assert "component_properties" not in remove_extra_metadata([_merged()])[0]
