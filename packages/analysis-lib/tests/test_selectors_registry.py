"""Tests for the selector keys the registry declares.

The decisions, focus-rules and query schemas are generated from the
registry's selector table; the evaluator, the ``--fail-on`` grammar and the
query verb read the same table. A key added to a schema file by hand, or
added to the table without regenerating the files, fails these tests.
"""

import json

import pytest

from analysis_lib import analyzers
from analysis_lib.findings import decisions as decision_lib
from analysis_lib.findings.decisions import (
    check_selectors,
    decisions_from_document,
    evaluate_gate,
    finding_matches_selectors,
    parse_fail_on,
)
from analysis_lib.findings.schemas import schema_text, validate


@pytest.mark.parametrize(
    ("region", "filename"),
    [
        ("decisions-expect", "depscan-decisions.schema.json"),
        ("focus-rules-match", "depscan-focus-rules.schema.json"),
        ("query-selectors", "depscan-query.schema.json"),
    ],
)
def test_the_selector_regions_are_generated(region, filename):
    """The checked-in file carries the grammar the registry generates: a
    hand-edited key list, or a table entry without a regeneration, fails
    here."""
    assert analyzers.selectors_schema_text(schema_text(filename), region) == schema_text(filename)


def test_the_gate_grammar_names_every_gate_key():
    """The evaluator's key list is the registry's gate keys, in publication
    order, and the schemas carry them."""
    assert list(decision_lib.SELECTOR_KEYS) == list(analyzers.GATE_SELECTOR_KEYS)
    decisions_schema = json.loads(schema_text("depscan-decisions.schema.json"))
    expect_properties = decisions_schema["properties"]["expect"]["items"]["properties"]
    for key in analyzers.SELECTOR_KEYS:
        if "gate" in key.surfaces:
            assert key.name in expect_properties, key.name
        if "query" in key.surfaces:
            query_properties = json.loads(schema_text("depscan-query.schema.json"))[
                "properties"
            ]["selectors"]["properties"]
            assert key.name in query_properties, key.name
            focus_match = json.loads(schema_text("depscan-focus-rules.schema.json"))["$defs"][
                "rule"
            ]["properties"]["match"]["properties"]
            if "gate" in key.surfaces:
                assert key.name in focus_match, key.name


@pytest.mark.parametrize(
    ("selector", "finding_overrides", "expected"),
    [
        ({"producer": "blint"}, {"producer": {"name": "blint", "version": "4"}}, True),
        ({"producer": "blint"}, {"producer": {"name": "cdx-audit", "version": "13"}}, False),
        ({"presence": "proven"}, {"presence_axis": "proven"}, True),
        ({"presence": "proven"}, {"presence_axis": "not_assessed"}, False),
        ({"presence": "not_assessed"}, {}, True),
        ({"exposure": "likely"}, {"exposure_axis": "likely"}, True),
        ({"exposure": "likely"}, {"exposure_axis": "unlikely"}, False),
        ({"cwe": [79]}, {"cwes": [79, 89]}, True),
        ({"cwe": [22]}, {"cwes": [79, 89]}, False),
        ({"asset_type": "crypto-asset"}, {"assets": [{"type": "crypto-asset", "identity": "oid=1"}]}, True),
        ({"asset_type": "kernel"}, {"assets": [{"type": "crypto-asset", "identity": "oid=1"}]}, False),
        ({"asset": "oid=1"}, {"assets": [{"ref": "r", "type": "crypto-asset", "identity": "oid=1"}]}, True),
        ({"asset": "r"}, {"assets": [{"ref": "r", "type": "crypto-asset", "identity": "oid=1"}]}, True),
        ({"asset": "other"}, {"assets": [{"ref": "r", "type": "crypto-asset", "identity": "oid=1"}]}, False),
        ({"asset_type": "workload"}, {}, False),
        ({"boundary": "container-host"}, {"isolation": {"boundary": "container-host"}}, True),
        ({"boundary": "hardware"}, {"isolation": {"boundary": "container-host"}}, False),
        ({"boundary": "container-host"}, {}, False),
    ],
)
def test_the_new_keys_match_their_finding_fact(selector, finding_overrides, expected):
    finding = _finding(**finding_overrides)
    assert finding_matches_selectors(finding, selector) is expected


def _finding(
    *,
    producer=None,
    presence_axis=None,
    exposure_axis=None,
    cwes=None,
    assets=None,
    isolation=None,
):
    finding = {
        "id": "dsf1:" + "0" * 64,
        "category": "isolation",
        "rule": "ISO-TEST",
        "title": "A test finding",
        "severity": "high",
        "coverage": {"state": "assessed"},
        "producer": producer or {"name": "dep-scan", "version": "7.0.0"},
    }
    axes = {"presence": presence_axis, "exposure": exposure_axis}
    if any(value is not None for value in axes.values()):
        finding["exploitability"] = {
            "axes": {
                "presence": axes["presence"] or "not_assessed",
                "reach": "not_assessed",
                "exposure": axes["exposure"] or "not_assessed",
                "barrier": "not_assessed",
            }
        }
    if cwes is not None:
        finding["cwes"] = cwes
    if assets is not None:
        finding["assets"] = assets
    if isolation is not None:
        finding["isolation"] = isolation
    return finding


def test_the_grammar_parses_the_new_keys():
    entry = parse_fail_on("presence=proven,exposure=likely,cwe=79|89,producer=blint")
    assert entry.selectors == {
        "presence": "proven",
        "exposure": "likely",
        "cwe": [79, 89],
        "producer": "blint",
    }
    with pytest.raises(decision_lib.DecisionsError, match="whole numbers"):
        parse_fail_on("cwe=not-a-number")
    with pytest.raises(decision_lib.DecisionsError, match="query-only selector"):
        parse_fail_on("focus=in")


def test_a_decisions_file_and_the_query_take_the_new_keys():
    document = {
        "expect": [
            {
                "id": "isolation-boundary",
                "action": "fail",
                "category": "isolation",
                "boundary": "container-host",
                "grade": "high",
            }
        ]
    }
    decisions = decisions_from_document(document)
    assert decisions.expects[0].selectors == {
        "category": "isolation",
        "boundary": "container-host",
        "grade": "high",
    }
    assert check_selectors({"asset_type": "crypto-asset", "asset": "oid=1"}) == {
        "asset_type": "crypto-asset",
        "asset": "oid=1",
    }


def test_the_isolation_boundary_policy_gates_a_fixture():
    """The policy the plan names, ``category=isolation boundary=container-host
    grade=high``, gates a fixture: the graded finding fails the gate and an
    ungraded one on another boundary does not."""
    document = {
        "expect": [
            {
                "id": "isolation-container-host",
                "action": "fail",
                "category": "isolation",
                "boundary": "container-host",
                "grade": "high",
            }
        ]
    }
    decisions = decisions_from_document(document)
    container_host = _finding(isolation={"boundary": "container-host", "kind": "configuration"})
    container_host["exploitability"] = {
        "axes": {
            "presence": "proven",
            "reach": "not_assessed",
            "exposure": "not_assessed",
            "barrier": "not_assessed",
        },
        "grade": "high",
        "rule": "unassessed-cap",
    }
    other = _finding(isolation={"boundary": "hardware", "kind": "hardware"})
    other["id"] = "dsf1:" + "1" * 64
    other["exploitability"] = {
        "axes": {
            "presence": "proven",
            "reach": "not_assessed",
            "exposure": "not_assessed",
            "barrier": "not_assessed",
        },
        "grade": "moderate",
        "rule": "unassessed-cap",
    }
    evaluation = evaluate_gate([container_host, other], [], decisions)
    entry = evaluation.results[0]
    assert entry.status == "fail"
    ids = set(entry.findings)
    assert container_host["id"] in ids and other["id"] not in ids


def test_a_registry_only_key_is_accepted_by_the_schemas_query_and_a_decisions_file(monkeypatch):
    """One new SelectorKey is enough to publish a key everywhere: the
    generated schemas accept it, the query grammar parses it and a decisions
    file carries it."""
    probe = analyzers.SelectorKey(
        name="probe_key",
        type="string",
        reads="the finding's probe fact",
        values=("one", "two"),
        surfaces=("gate", "query"),
        description="The probe key, for the test that adds one by registry entry alone.",
    )
    monkeypatch.setattr(analyzers, "SELECTOR_KEYS", (*analyzers.SELECTOR_KEYS, probe))
    monkeypatch.setattr(
        analyzers, "GATE_SELECTOR_KEYS", (*analyzers.GATE_SELECTOR_KEYS, probe.name)
    )
    monkeypatch.setattr(
        analyzers, "QUERY_SELECTOR_KEYS", (*analyzers.QUERY_SELECTOR_KEYS, probe.name)
    )
    monkeypatch.setattr(decision_lib, "SELECTOR_KEYS", (*decision_lib.SELECTOR_KEYS, probe.name))
    decisions_schema = analyzers.selectors_schema_text(
        schema_text("depscan-decisions.schema.json"), "decisions-expect"
    )
    query_schema = analyzers.selectors_schema_text(
        schema_text("depscan-query.schema.json"), "query-selectors"
    )
    focus_schema = analyzers.selectors_schema_text(
        schema_text("depscan-focus-rules.schema.json"), "focus-rules-match"
    )
    for text in (decisions_schema, query_schema, focus_schema):
        assert "probe_key" in text
    document = {
        "expect": [{"id": "probe", "action": "warn", "probe_key": "one"}]
    }
    from jsonschema import Draft202012Validator
    from analysis_lib.findings.schemas import FORMAT_CHECKER, _registry

    schema = json.loads(decisions_schema)
    validator = Draft202012Validator(schema, registry=_registry(), format_checker=FORMAT_CHECKER)
    validator.validate(document)
    with pytest.raises(Exception):
        validator.validate({"expect": [{"id": "probe", "action": "warn", "probe_key": "three"}]})
    entry = parse_fail_on("probe_key=two")
    assert entry.selectors == {"probe_key": "two"}
