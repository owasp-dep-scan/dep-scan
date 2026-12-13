"""Tests for the selector keys the registry declares.

The decisions, focus-rules and query schemas are generated from the
registry's selector table; the evaluator, the ``--fail-on`` grammar and the
query verb read the same table. A key added to a schema file by hand, or
added to the table without regenerating the files, fails these tests.
"""

import json
import os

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
from analysis_lib.findings.schemas import schema_text


@pytest.mark.parametrize(
    ("region", "filename"),
    [
        ("decisions-expect", "depscan-decisions.schema.json"),
        ("focus-rules-match", "depscan-focus-rules.schema.json"),
        ("query-selectors", "depscan-query.schema.json"),
        ("mcp-list-findings", "depscan-mcp-list_findings-input.schema.json"),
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
    assert list(decision_lib.selector_keys()) == list(analyzers.gate_selector_keys())
    decisions_schema = json.loads(schema_text("depscan-decisions.schema.json"))
    expect_properties = decisions_schema["properties"]["expect"]["items"]["properties"]
    for key in analyzers.SELECTOR_KEYS:
        if "gate" in key.surfaces:
            assert key.name in expect_properties, key.name
        if "query" in key.surfaces:
            query_properties = json.loads(schema_text("depscan-query.schema.json"))["properties"][
                "selectors"
            ]["properties"]
            assert key.name in query_properties, key.name
            focus_match = json.loads(schema_text("depscan-focus-rules.schema.json"))["$defs"][
                "rule"
            ]["properties"]["match"]["properties"]
            if "gate" in key.surfaces:
                assert key.name in focus_match, key.name


@pytest.mark.parametrize(
    ("selector", "finding_overrides", "expected"),
    [
        ({"producer": ["blint"]}, {"producer": {"name": "blint", "version": "4"}}, True),
        ({"producer": ["blint"]}, {"producer": {"name": "cdx-audit", "version": "13"}}, False),
        (
            {"producer": ["blint", "cdx-audit"]},
            {"producer": {"name": "cdx-audit", "version": "13"}},
            True,
        ),
        ({"producer": ["dep-scan"]}, {}, True),
        ({"presence": "proven"}, {"presence_axis": "proven"}, True),
        ({"presence": "proven"}, {"presence_axis": "not_assessed"}, False),
        ({"presence": "not_assessed"}, {}, True),
        ({"exposure": "likely"}, {"exposure_axis": "likely"}, True),
        ({"exposure": "likely"}, {"exposure_axis": "unlikely"}, False),
        ({"cwe": [79]}, {"cwes": [79, 89]}, True),
        ({"cwe": [22]}, {"cwes": [79, 89]}, False),
        (
            {"asset_type": "crypto-asset"},
            {"assets": [{"type": "crypto-asset", "identity": "oid=1"}]},
            True,
        ),
        (
            {"asset_type": "kernel"},
            {"assets": [{"type": "crypto-asset", "identity": "oid=1"}]},
            False,
        ),
        (
            {"asset": "oid=1"},
            {"assets": [{"ref": "r", "type": "crypto-asset", "identity": "oid=1"}]},
            True,
        ),
        (
            {"asset": "r"},
            {"assets": [{"ref": "r", "type": "crypto-asset", "identity": "oid=1"}]},
            True,
        ),
        (
            {"asset": "other"},
            {"assets": [{"ref": "r", "type": "crypto-asset", "identity": "oid=1"}]},
            False,
        ),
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
        "producer": ["blint"],
    }
    assert parse_fail_on("producer=blint|cdx-audit").selectors == {
        "producer": ["blint", "cdx-audit"]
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


def _graded(finding, axes):
    """The finding with the exploitability block the bundled rule table
    gives ``axes``, so every grade a fixture carries is one the table can
    reach."""
    from analysis_lib.findings.exploitability import AXES, grade_axes, load_rules

    grade, rule = grade_axes(axes, load_rules(), finding["category"])
    unassessed = [axis for axis in AXES if axes[axis] == "not_assessed"]
    finding["exploitability"] = {"axes": dict(axes), "grade": grade, "rule": rule}
    if unassessed:
        finding["exploitability"]["unassessed"] = unassessed
    return finding


def test_the_isolation_boundary_policy_gates_a_fixture():
    """The policy the plan names, ``category=isolation boundary=container-host
    grade=high``, gates a fixture. The boundary selector alone keeps out a
    hardware finding graded high, and the grade floor alone keeps out a
    container-host finding graded moderate, so each selector is shown to
    decide. The grades come from the bundled rule table."""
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
    assessed = {
        "presence": "proven",
        "reach": "proven",
        "exposure": "likely",
        "barrier": "unknown",
    }
    container_host = _graded(
        _finding(isolation={"boundary": "container-host", "kind": "configuration"}), assessed
    )
    hardware = _graded(_finding(isolation={"boundary": "hardware", "kind": "hardware"}), assessed)
    hardware["id"] = "dsf1:" + "1" * 64
    capped = _graded(
        _finding(isolation={"boundary": "container-host", "kind": "configuration"}),
        {**assessed, "exposure": "not_assessed"},
    )
    capped["id"] = "dsf1:" + "2" * 64
    assert container_host["exploitability"]["grade"] == "high"
    assert hardware["exploitability"]["grade"] == "high"
    assert capped["exploitability"]["grade"] == "moderate"
    evaluation = evaluate_gate([container_host, hardware, capped], [], decisions)
    entry = evaluation.results[0]
    assert entry.status == "fail"
    assert set(entry.findings) == {container_host["id"]}


def _probe(**match):
    return analyzers.SelectorKey(
        name="probe_key",
        type="string",
        reads="the finding's probe fact",
        match=analyzers.SelectorMatch(**match),
        values=("one", "two"),
        surfaces=("gate", "query"),
        description="The probe key, for the test that adds one by registry entry alone.",
    )


def test_a_registry_only_key_is_accepted_by_the_schemas_query_and_a_decisions_file(monkeypatch):
    """One new SelectorKey is enough to publish a key everywhere: the
    generated schemas accept it, the query grammar parses it, a decisions
    file carries it and the evaluator matches it by its declared match."""
    probe = _probe(kind="equals", path=("isolation", "kind"))
    monkeypatch.setattr(analyzers, "SELECTOR_KEYS", (*analyzers.SELECTOR_KEYS, probe))
    assert "probe_key" in decision_lib.SELECTOR_KEYS
    assert "probe_key" in analyzers.QUERY_SELECTOR_KEYS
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
    document = {"expect": [{"id": "probe", "action": "warn", "probe_key": "one"}]}
    from jsonschema import Draft202012Validator
    from analysis_lib.findings.schemas import FORMAT_CHECKER, _registry

    schema = json.loads(decisions_schema)
    validator = Draft202012Validator(schema, registry=_registry(), format_checker=FORMAT_CHECKER)
    validator.validate(document)
    with pytest.raises(Exception):
        validator.validate({"expect": [{"id": "probe", "action": "warn", "probe_key": "three"}]})
    assert decisions_from_document(document).expects[0].selectors == {"probe_key": "one"}
    entry = parse_fail_on("probe_key=two")
    assert entry.selectors == {"probe_key": "two"}
    one = _finding(isolation={"boundary": "hardware", "kind": "one"})
    two = _finding(isolation={"boundary": "hardware", "kind": "two"})
    assert finding_matches_selectors(one, {"probe_key": "one"}) is True
    assert finding_matches_selectors(two, {"probe_key": "one"}) is False
    assert finding_matches_selectors(_finding(), {"probe_key": "one"}) is False


def test_a_key_without_an_evaluator_is_refused_not_matched(monkeypatch):
    """A key whose declared fact no evaluator answers raises on use instead
    of matching every finding, and so does a key the table does not
    declare."""
    probe = _probe(kind="fact", fact="no-such-fact")
    monkeypatch.setattr(analyzers, "SELECTOR_KEYS", (*analyzers.SELECTOR_KEYS, probe))
    with pytest.raises(ValueError, match="no-such-fact"):
        finding_matches_selectors(_finding(), {"probe_key": "one"})
    monkeypatch.undo()
    with pytest.raises(ValueError, match="not a selector key"):
        finding_matches_selectors(_finding(), {"probe_key": "one"})
    with pytest.raises(ValueError, match="match kind"):
        analyzers.SelectorMatch(kind="guess", path=("category",))


def test_every_shipped_key_has_an_evaluator():
    """Every key of the shipped table names a match kind the evaluator
    answers, and every fact it names has an evaluator."""
    for key in analyzers.SELECTOR_KEYS:
        assert key.match.kind in analyzers.MATCH_KINDS, key.name
        if key.match.kind == "fact":
            assert key.match.fact in decision_lib._FACT_EVALUATORS, key.name


def _resolved(schema, prop):
    """``prop`` with a finding-schema ``$ref`` replaced by the definition it
    names."""
    if "$ref" not in prop:
        return prop
    ref = prop["$ref"]
    assert ref.startswith("depscan-finding.schema.json#/")
    target = json.loads(schema_text("depscan-finding.schema.json"))
    for step in ref.split("#/", 1)[1].split("/"):
        target = target[step]
    return {**target, **{k: v for k, v in prop.items() if k != "$ref"}}


@pytest.mark.parametrize(
    ("region", "filename", "path"),
    [
        (
            "decisions-expect",
            "depscan-decisions.schema.json",
            ("properties", "expect", "items", "properties"),
        ),
        (
            "query-selectors",
            "depscan-query.schema.json",
            ("properties", "selectors", "properties"),
        ),
        ("mcp-list-findings", "depscan-mcp-list_findings-input.schema.json", ("properties",)),
    ],
)
def test_the_generated_properties_are_at_least_as_strict_as_the_published_ones(
    region, filename, path
):
    """Every pattern, minimum length, minimum and enum the hand-written
    schemas published before the selector table generated them is still
    there, on the value or on each item of a key that became a list. An
    enum may only grow where the finding schema's own definition grew (a
    new category)."""
    published = json.loads(
        open(
            os.path.join(
                os.path.dirname(__file__), "data", "selectors", "published-constraints.json"
            ),
            encoding="utf-8",
        ).read()
    )[region]
    document = json.loads(schema_text(filename))
    properties = document
    for step in path:
        properties = properties[step]
    for name, constraints in published.items():
        assert name in properties, name
        prop = _resolved(document, properties[name])
        for keyword, expected in constraints.items():
            if keyword == "items":
                target = _resolved(document, prop["items"])
                for item_keyword, item_expected in expected.items():
                    assert target.get(item_keyword) == item_expected, (name, item_keyword)
                continue
            target = prop
            if keyword not in prop and prop.get("type") == "array":
                # A scalar key that became a list keeps its constraint on
                # each item (the MCP cwe argument).
                target = _resolved(document, prop["items"])
            if keyword == "enum" and name == "category":
                assert set(expected) <= set(target["enum"]), name
            else:
                assert target.get(keyword) == expected, (name, keyword)


@pytest.mark.parametrize(
    "expression",
    ["purl=lodash", "unit=", "producer=nobody", "cwe=0", "version_range=,purl=pkg:npm/x"],
)
def test_a_value_no_finding_could_match_is_refused(expression):
    with pytest.raises(decision_lib.DecisionsError):
        parse_fail_on(expression)


def test_the_producer_values_are_the_registry_names_and_dep_scan():
    key = analyzers.selector_key("producer")
    assert key is not None
    assert key.values == ("dep-scan", *analyzers.REGISTRY.names)
    assert key.list_separator == "|"


def test_a_spec_selector_names_a_declared_key():
    """A spec's selectors are read: they name keys of the table, and the
    registry refuses a name the table does not declare."""
    assert analyzers.REGISTRY.selector_owners("audit_mode") == ("cdx-audit",)
    for spec in analyzers.REGISTRY.specs:
        for name in spec.selectors:
            assert analyzers.selector_key(name) is not None, (spec.name, name)
    bad = analyzers.AnalyzerSpec(
        name="probe",
        check=None,
        capability=None,
        issue=None,
        implemented=False,
        selectors=("unsafe-boundary-inventory",),
    )
    with pytest.raises(ValueError, match="unsafe-boundary-inventory"):
        analyzers.Registry((bad,))


def test_the_asset_key_tells_types_apart_by_handle():
    from analysis_lib.findings.decisions import finding_matches_selectors

    identity = "kind=Svc;namespace=web;name=api"
    workload = {
        "category": "isolation",
        "assets": [{"ref": "r0", "type": "workload", "identity": identity}],
    }
    service = {
        "category": "isolation",
        "assets": [{"ref": "r1", "type": "service", "identity": identity}],
    }
    handle = f"workload/{identity}"
    assert finding_matches_selectors(workload, {"asset": handle})
    assert not finding_matches_selectors(service, {"asset": handle})
    # A bare identity names every type that spells it; a ref names one asset.
    assert finding_matches_selectors(service, {"asset": identity})
    assert finding_matches_selectors(service, {"asset": "r1"})
    assert not finding_matches_selectors(workload, {"asset": "r1"})
