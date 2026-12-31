"""The plugins' shared memory-safety finding contract adapter, against the
recorded output of the current plugin builds.

The recorded documents are real runs of the cdxgen-plugins-bin ``main``
builds (rusi, golem and kosi, see the report for the commit): rusi's
``memory-safety`` subcommand over the plugins' own ``memsafe-send`` fixture
with the stable backend, golem's ``analyze --memory-safety`` over
``mem-cgo-double-free``, and kosi's ``analyze --backend resolved`` over
``memsafe-jni``. The golem and kosi reports are cut to the keys the adapter
and its coverage reader touch (the tool block, the options' backend, the
diagnostics and the findings key); every value in them is the run's own.
The vendored schema is the plugins' published ``finding.schema.json``
unchanged.
"""

import copy
import json
import os

import pytest

from analysis_lib.evidence.adapters import memsafe_contract

_HERE = os.path.dirname(os.path.abspath(__file__))
_DATA = os.path.join(_HERE, "data", "memsafe-contract")


def _load(name):
    with open(os.path.join(_DATA, name), encoding="utf-8") as fp:
        return json.load(fp)


@pytest.fixture
def rusi_findings():
    return _load("rusi-findings.json")


@pytest.fixture
def golem_report():
    return _load("golem-report.json")


@pytest.fixture
def kosi_report():
    return _load("kosi-report.json")


def _extract(report, producer, **kwargs):
    kwargs.setdefault("source", "analysis/rusi/memory-safety.json")
    kwargs.setdefault("producer_version", "4.5.0")
    kwargs.setdefault("source_root", "/checkout/project")
    return memsafe_contract.extract(report, producer=producer, **kwargs)


def test_the_rusi_array_becomes_records_with_the_plugin_s_own_values(rusi_findings):
    result = _extract(rusi_findings, "rusi")
    assert result.status == "completed"
    assert len(result.records) == 2
    record = result.records[0]
    assert record.producer.name == "rusi"
    assert record.producer.version == "4.5.0"
    assert record.kind == "weakness"
    assert record.attributes["rule"] == "RUSI-MS-SEND-001"
    assert record.attributes["cwe"] == 362
    assert record.attributes["severity"] == "high"
    assert record.confidence == "low"
    assert record.attributes["fingerprint"] == "616ea31096bf7f91"
    assert record.attributes["function"] == "SharedUnbounded<T>"
    assert record.locations[0].file == "src/lib.rs"
    assert record.locations[0].line == 24
    assert record.confidence == "low"


def test_the_flow_is_the_record_path_with_role_and_note(rusi_findings):
    result = _extract(rusi_findings, "rusi")
    nodes = list(result.records[0].path or [])
    assert len(nodes) == 1
    assert nodes[0].file == "src/lib.rs"
    assert nodes[0].line == 24
    assert nodes[0].symbol == "unsafe-impl: unsafe impl Send for SharedUnbounded<T> (T unbounded)"
    assert result.records[0].attributes["apiNames"] == [
        "unsafe impl Send for SharedUnbounded<T> (T unbounded)"
    ]


def test_the_fingerprint_is_the_discriminator_and_survives_a_moved_root(rusi_findings):
    first = _extract(rusi_findings, "rusi", source_root="/checkout/one")
    second = _extract(rusi_findings, "rusi", source_root="/somewhere/else/two")
    assert [r.id for r in first.records] == [r.id for r in second.records]
    assert [r.discriminator for r in first.records] == [
        "616ea31096bf7f91",
        "53d335fb3222f0dc",
    ]


def test_the_golem_report_s_findings_key_is_read(golem_report):
    result = _extract(golem_report, "golem", source="analysis/golem/golem.json")
    assert result.status == "completed"
    rules = sorted(record.attributes["rule"] for record in result.records)
    assert rules == ["GOLEM-MS-CGO-002", "GOLEM-MS-CGO-002"]
    record = result.records[0]
    assert record.producer.name == "golem"
    assert record.attributes["cwe"] == 415
    assert record.confidence == "high"
    assert [node.symbol for node in record.path or []] == [
        "alloc: C.CString",
        "free: C.free",
        "double-free: C.free",
    ]


def test_the_kosi_report_s_purl_is_the_subject(kosi_report):
    result = _extract(kosi_report, "kosi", source="analysis/kosi/kosi.json")
    assert result.status == "completed"
    assert len(result.records) == 3
    record = result.records[0]
    assert record.producer.name == "kosi"
    assert record.subject.purls == ["pkg:generic/memsafe-jni@unspecified"]
    assert record.attributes["rule"] == "KOSI-MS-JNI-001"
    assert record.attributes["cwe"] == 130


def test_a_finding_without_a_purl_in_a_vendored_directory_carries_the_component_s_purl(
    rusi_findings,
):
    bom = [
        {
            "name": "vendored-lib",
            "purl": "pkg:generic/vendored-lib@1.0",
            "properties": [{"name": "cdx:vendored:path", "value": "src"}],
        }
    ]
    result = _extract(rusi_findings, "rusi", bom_components=bom)
    assert all(
        record.subject.purls == ["pkg:generic/vendored-lib@1.0"] for record in result.records
    )


def test_a_findings_key_that_is_not_an_array_is_not_assessed():
    result = _extract({"memorySafetyFindings": "nope"}, "golem")
    assert result.status == "not-assessed"
    assert "expected an array" in result.reason


def test_a_document_with_no_findings_key_at_all_is_not_assessed():
    result = _extract({"tool": {"name": "golem"}}, "golem")
    assert result.status == "not-assessed"
    assert "carries no memory-safety findings" in result.reason


def test_unreadable_json_text_is_not_assessed():
    result = _extract("{not json", "rusi")
    assert result.status == "not-assessed"
    assert "not valid JSON" in result.reason


def test_findings_that_are_not_objects_are_dropped_and_counted():
    document = [
        "a string",
        {"ruleId": "RUSI-MS-SEND-001", "cwe": 362, "kind": "unbounded-send-impl"},
    ]
    result = _extract(document, "rusi")
    assert result.status == "not-assessed"
    assert "none of the 2 finding(s) could be read" in result.reason


def test_a_bad_finding_among_good_ones_is_a_counted_skip(rusi_findings):
    document = list(rusi_findings) + [{"ruleId": 42}]
    result = _extract(document, "rusi")
    assert result.status == "completed"
    assert len(result.records) == 2
    assert any("could not be read" in c.detail for c in result.caveats)


def test_a_rule_id_of_another_plugin_is_dropped_with_the_reason(golem_report):
    golem = copy.deepcopy(golem_report)
    golem["memorySafetyFindings"][0]["ruleId"] = "RUSI-MS-SEND-001"
    result = _extract(golem, "golem")
    assert result.status == "completed"
    assert len(result.records) == 1
    assert any("does not name golem" in c.detail for c in result.caveats)


def test_an_unknown_producer_is_refused():
    result = _extract([], "atom")
    assert result.status == "not-assessed"
    assert "no plugin is named 'atom'" in result.reason


def test_a_finding_with_an_unknown_property_is_still_read(rusi_findings):
    document = copy.deepcopy(rusi_findings)
    document[0]["usageScopes"] = ["runtime"]
    result = _extract(document, "rusi")
    assert result.status == "completed"
    assert len(result.records) == 2


def test_the_rusi_backend_diagnostics_state_the_gap():
    report = {
        "tool": {"name": "rusi"},
        "memory_safety_findings": [],
        "diagnostics": [
            {
                "kind": "backend-unsupported",
                "message": "compiler backend unavailable: toolchain 'stable' is not installed",
            }
        ],
    }
    assert memsafe_contract.coverage_gaps(report) == [
        "the rusi compiler backend could not run: compiler backend unavailable: "
        "toolchain 'stable' is not installed"
    ]


def test_a_skipped_rule_list_becomes_one_entry_per_rule():
    report = {
        "tool": {"name": "rusi"},
        "memory_safety_findings": [],
        "skipped_rules": [
            {"rule": "RUSI-MS-PANIC-001", "reason": "the stable backend cannot see unwind paths"},
            "RUSI-MS-SYS-001",
        ],
    }
    gaps = memsafe_contract.coverage_gaps(report)
    assert gaps == [
        "RUSI-MS-PANIC-001 was not assessed: the stable backend cannot see unwind paths",
        "RUSI-MS-SYS-001 was not assessed",
    ]


def test_the_kosi_syntax_tier_states_its_memory_safety_pass(kosi_report):
    assert memsafe_contract.coverage_gaps(kosi_report) == []
    syntax = copy.deepcopy(kosi_report)
    syntax["options"]["backend"] = "syntax"
    assert memsafe_contract.coverage_gaps(syntax) == [
        "kosi's syntax tier does not run the memory-safety passes; the resolved "
        "tier is needed and was not asked for"
    ]


def test_a_bare_array_states_no_gap(rusi_findings):
    assert memsafe_contract.coverage_gaps(rusi_findings) == []


def test_the_report_s_tool_block_names_the_producer():
    assert memsafe_contract.producer_of({"tool": {"name": "Golem"}}) == "golem"
    assert memsafe_contract.producer_of({"tool": "rusi"}) == "rusi"
    assert memsafe_contract.producer_of({"tool": {"name": "other"}}) is None
    assert memsafe_contract.producer_of(["a"]) is None


def test_a_malformed_flow_step_drops_its_finding_and_is_counted(rusi_findings):
    # A flow step with an object where a string belongs fails the shape
    # check, and the finding it belongs to is dropped with the reason while
    # the others of the run stand.
    document = copy.deepcopy(rusi_findings)
    document[0]["flow"] = [
        {"file": {"nested": "obj"}, "line": 1, "column": 1, "role": "r", "note": "n"}
    ]
    result = _extract(document, "rusi")
    assert result.status == "completed"
    assert len(result.records) == 1
    assert any("could not be read" in c.detail for c in result.caveats)


def test_two_findings_that_share_a_fingerprint_at_different_lines_stay_two_findings(
    rusi_findings,
):
    """The contract's fingerprint leaves the line out, so two calls to one
    API in one function agree on it. They are two defects, and a record that
    arrives twice from two reports is still one."""
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

    first = rusi_findings[0]
    second = {**first, "line": first["line"] + 10}
    records = _extract([first, second], "rusi").records
    assert len({record.id for record in records}) == 2
    findings = findings_from_memory_safety_records(records)
    assert len(findings) == 2
    assert len({finding.id for finding in findings}) == 2
    twice = findings_from_memory_safety_records(
        [*records, *_extract([first], "rusi", source="analysis/other.json").records]
    )
    assert len(twice) == 2


@pytest.mark.parametrize(
    "listed, expected",
    [
        ("pkg:golang/github.com/acme/lib@v1.0.0", "pkg:golang/github.com/acme/lib@v1.0.0"),
        ("pkg:golang/github.com/other/lib@v1.0.0", "pkg:golang/github.com/Acme/lib@v1.0.0"),
    ],
)
def test_a_finding_takes_the_bom_spelling_of_its_module(golem_report, listed, expected):
    report = copy.deepcopy(golem_report)
    key = "memorySafetyFindings" if "memorySafetyFindings" in report else "memory_safety_findings"
    report[key][0]["purl"] = "pkg:golang/github.com/Acme/lib@v1.0.0"
    result = _extract(report, "golem", bom_components=[{"purl": listed}])
    assert result.records[0].subject.purls == [expected]
