"""The memory-safety findings converter.

The converter reads only records: atom's weakness records become defect
findings, the boundary inventory records become the informational
findings. Every test here carries a positive control, so a converter that
stops reading records cannot pass by returning nothing.
"""

import json
import os

from analysis_lib.evidence import EvidenceCaveat
from analysis_lib.evidence.adapters import boundaries as boundaries_adapter
from analysis_lib.evidence.adapters import memory_safety as memory_safety_adapter
from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

_DATA = os.path.join(os.path.dirname(__file__), "data", "memory-safety")


def _atom_record(**overrides):
    finding = {
        "rule": "MS-ALLOC-002",
        "cwe": "CWE-416",
        "kind": "use-after-free",
        "file": "ms-c-fixture/src/ua.c",
        "line": 11,
        "column": 12,
        "severity": "high",
        "confidence": "high",
        "message": "buf: a pointer already freed is read or written",
        "function": "probe_after_release",
        "flow": [
            {"file": "src/ua.c", "line": 11, "code": "buf[0]", "role": "memory-operation"},
            {"file": "src/ua.c", "line": 10, "code": "free(buf)", "role": "definition"},
        ],
        "fingerprint": "1ddb4646823cd5e3ee30c6c64b5810ece9dead3037d68dbea6d9a096178b7999",
        "atom": "app.atom",
        **overrides,
    }
    result = memory_safety_adapter.extract(
        [finding],
        source="analysis/memory-safety/c-root-memory-safety.json",
        producer_version="4.0.7",
        source_root="/checkout/ms-c-fixture",
    )
    assert result.status == "completed"
    return result.records[0]


def test_an_atom_record_becomes_a_finding_with_every_field():
    finding = findings_from_memory_safety_records([_atom_record()])
    assert len(finding) == 1
    document = finding[0].to_dict()
    assert document["category"] == "memory-safety"
    assert document["rule"] == "MS-ALLOC-002"
    assert document["cwes"] == [416]
    assert document["severity"] == "high"
    assert document["confidence"] == "high"
    assert document["producer"] == {"name": "atom", "version": "4.0.7"}
    assert document["title"].startswith("buf:")
    assert document["locations"][0]["file"] == "src/ua.c"
    assert document["locations"][0]["function"] == "probe_after_release"
    assert document.get("components") is None


def test_the_id_is_dsf1_and_the_atom_fingerprint_rides_in_the_evidence():
    finding = findings_from_memory_safety_records([_atom_record()])
    document = finding[0].to_dict()
    assert document["id"].startswith("dsf1:")
    assert document["evidence"] == [
        "atom/memorySafety/v1=1ddb4646823cd5e3ee30c6c64b5810ece9dead3037d68dbea6d9a096178b7999"
    ]


def test_the_id_survives_a_moved_root_and_a_line_change():
    first = findings_from_memory_safety_records([_atom_record()])
    moved = memory_safety_adapter.extract(
        [
            {
                "rule": "MS-ALLOC-002",
                "cwe": "CWE-416",
                "kind": "use-after-free",
                "file": "ms-c-fixture/src/ua.c",
                "line": 99,
                "column": 12,
                "severity": "high",
                "confidence": "high",
                "message": "buf: a pointer already freed is read or written",
                "function": "probe_after_release",
                "flow": [
                    {"file": "src/ua.c", "line": 11, "code": "buf[0]", "role": "memory-operation"},
                ],
                "fingerprint": "2ddb4646823cd5e3ee30c6c64b5810ece9dead3037d68dbea6d9a096178b7999",
                "atom": "app.atom",
            }
        ],
        source="analysis/memory-safety/c-root-memory-safety.json",
        producer_version="4.0.7",
        source_root="/checkout/other/ms-c-fixture",
    )
    second = findings_from_memory_safety_records(moved.records)
    # The analysed directory's name is stripped from the file, and the line
    # is not part of the id, so the same finding in a moved tree keeps it.
    assert second[0].locations
    assert second[0].locations[0].file == "src/ua.c"
    assert first[0].id == second[0].id


def test_a_mutated_record_changes_the_finding():
    """Positive control: the converter reads the records, so a record whose
    rule differs produces a different finding."""
    finding = findings_from_memory_safety_records([_atom_record(rule="MS-ALLOC-009")])
    assert finding[0].rule == "MS-ALLOC-009"
    assert finding[0].id != findings_from_memory_safety_records([_atom_record()])[0].id


def test_an_empty_record_list_yields_no_finding():
    """Positive control: the converter maps records, not atmosphere."""
    assert findings_from_memory_safety_records([]) == []
    assert findings_from_memory_safety_records(None) == []


def test_instances_become_the_property_and_are_never_grouped():
    record = _atom_record(instances=["int", "long"])
    finding = findings_from_memory_safety_records([record])
    document = finding[0].to_dict()
    values = {p["name"]: p["value"] for p in document["properties"]}
    assert values["atom:instances"] == "int, long"
    assert values["atom:kind"] == "use-after-free"


def test_a_non_integer_cwe_keeps_the_finding_without_the_cwe():
    finding = findings_from_memory_safety_records([_atom_record(cwe="CWE-?")])
    assert finding[0].cwes is None
    assert finding[0].rule == "MS-ALLOC-002"


def test_the_component_purl_and_the_coverage_reasons_travel():
    record = _atom_record()
    record.subject.purls = ["pkg:generic/sqlite@3"]
    record.caveats = list(record.caveats or []) + [
        EvidenceCaveat(kind="coverage-gap", detail="src/partial.c: partial (syntax error)")
    ]
    finding = findings_from_memory_safety_records([record])
    document = finding[0].to_dict()
    assert document["components"] == ["pkg:generic/sqlite@3"]
    reasons = document["coverage"]["reasons"]
    assert reasons and reasons[-1]["detail"] == "src/partial.c: partial (syntax error)"
    assert document["coverage"]["state"] == "assessed"


def _boundary_records(**reports):
    """The inventory records of the real Go BOM cut from the ms-go-fixture
    run (see test_memory_safety_boundaries.py for its provenance)."""
    with open(os.path.join(_DATA, "go-boundary-bom.json"), encoding="utf-8") as fp:
        bom = json.load(fp)
    return boundaries_adapter.extract([bom], source="boms/go-bom.json", **reports).records


def test_a_boundary_record_becomes_one_informational_finding():
    with open(os.path.join(_DATA, "go-golem-report.json"), encoding="utf-8") as fp:
        report = json.load(fp)
    findings = findings_from_memory_safety_records(
        _boundary_records(golem_reports=[report], source_root="/scan/root")
    )
    by_purl = {f.components[0]: f.to_dict() for f in findings if f.components}
    document = by_purl["pkg:golang/example.com/ms-go-fixture/nativedep"]
    assert document["rule"] == "MS-BOUNDARY-GOLEM"
    assert document["severity"] == "info"
    assert document["producer"] == {"name": "golem", "version": "4.5.0"}
    assert "confidence" not in document
    values = {}
    for prop in document["properties"]:
        values.setdefault(prop["name"], []).append(prop["value"])
    assert values["boundary:kinds"] == ["native-interop"]
    assert values["boundary:count:signals"] == ["1"]
    assert values["boundary:count:cgoCallSites"] == ["4"]
    assert values["boundary:confidence"] == ["textual"]
    assert len(values["boundary:callSite"]) == 4
    assert values["boundary:notAssessed"][0].startswith("golem loaded the packages with cgo")
    assert document["locations"][0] == {
        "file": "nativedep/shim.go",
        "line": 3,
        "function": "C",
    }


def test_a_boundary_record_without_the_marker_is_not_ours():
    records = _boundary_records()
    assert findings_from_memory_safety_records(records)
    for record in records:
        assert record.attributes is not None
        record.attributes.pop("inventory")
    assert findings_from_memory_safety_records(records) == []


def test_a_weakness_record_of_another_producer_stays_out():
    record = _atom_record()
    record.producer.name = "dosai"
    assert findings_from_memory_safety_records([record]) == []


def test_distinct_atom_findings_that_share_every_dsf1_input_stay_distinct():
    """The C fixture's two frees of one pointer agree on the rule, the file,
    the function and the call names; atom tells them apart with its own
    fingerprint, and so does the converter. The first keeps the id it had
    without the ordinal, and the second gains ``occurrence/1``."""
    import json
    import os

    from analysis_lib.findings.fingerprint import finding_fingerprint

    path = os.path.join(os.path.dirname(__file__), "data", "memory-safety", "ms-c-findings.json")
    with open(path, encoding="utf-8") as fp:
        document = json.load(fp)
    result = memory_safety_adapter.extract(
        document,
        source="analysis/memory-safety/c-root-memory-safety.json",
        producer_version="4.0.7",
        source_root="/checkout/ms-c-fixture",
    )
    findings = findings_from_memory_safety_records(result.records)
    assert len(findings) == len(document) == 4
    frees = [f for f in findings if f.rule == "MS-ALLOC-001"]
    assert len(frees) == 2
    base = finding_fingerprint(
        "memory-safety",
        "MS-ALLOC-001",
        [],
        file="src/double_free.c",
        function="release_twice",
        symbols=["free"],
    )
    second = finding_fingerprint(
        "memory-safety",
        "MS-ALLOC-001",
        [],
        file="src/double_free.c",
        function="release_twice",
        symbols=["free", "occurrence/1"],
    )
    assert [f.id for f in frees] == [base, second]
    # A record that arrives twice (two project types read one run) is
    # still one finding, and the ordinal does not move.
    again = findings_from_memory_safety_records(result.records + result.records)
    assert [f.id for f in again] == [f.id for f in findings]
