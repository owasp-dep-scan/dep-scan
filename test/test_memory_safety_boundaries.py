"""The unsafe-boundary inventory against real golem output.

The recorded report is what golem 4.5.0 wrote for
``contrib/corpus/fixtures/ms-go-fixture`` during a dep-scan scan, cut to
the sections the inventory reads and with the recording machine's
directory spelled ``/scan/root`` in every path. The shapes, the
categories, the call-site records and their confidence are the run's own.
"""

import json
import os

import pytest

from analysis_lib.evidence.adapters import boundaries as boundaries_adapter
from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

_HERE = os.path.dirname(__file__)


@pytest.fixture
def go_bom():
    with open(os.path.join(_HERE, "data", "memory-safety", "go-boundary-bom.json"), encoding="utf-8") as fp:
        return json.load(fp)


@pytest.fixture
def go_golem_report():
    with open(os.path.join(_HERE, "data", "memory-safety", "go-golem-report.json"), encoding="utf-8") as fp:
        return json.load(fp)


def test_the_inventory_reads_the_real_report(go_bom, go_golem_report):
    result = boundaries_adapter.extract(
        [go_bom], source="sbom-go.cdx.json", golem_report=go_golem_report, source_root="/scan/root"
    )
    assert result.status == "completed"
    assert len(result.records) == 1
    record = result.records[0]
    assert record.attributes is not None
    assert record.producer.name == "golem"
    assert record.subject.purls == ["pkg:golang/example.com/golem/corpus/cgo-benign"]
    assert record.attributes["kinds"] == ["native-interop"]
    assert record.attributes["counts"] == {"cgoFiles": 1}
    # The call-site records carry golem's own confidence.
    assert record.attributes["confidence"] == "textual"
    assert record.locations[0].file == "main.go"
    assert record.locations[0].method == "C.CString"


def test_the_inventory_finding_keeps_the_locations_and_confidence(
    go_bom, go_golem_report
):
    result = boundaries_adapter.extract(
        [go_bom], source="sbom-go.cdx.json", golem_report=go_golem_report, source_root="/scan/root"
    )
    findings = findings_from_memory_safety_records(result.records)
    assert len(findings) == 1
    document = findings[0].to_dict()
    assert document["rule"] == "MS-BOUNDARY-GOLEM"
    assert document["severity"] == "info"
    # golem's call-site confidence is not one of the finding schema's
    # confidence values, so it rides in the property.
    values = {p["name"]: p["value"] for p in document["properties"]}
    assert values["boundary:confidence"] == "textual"
    assert document.get("confidence") is None
    assert document["locations"][0]["file"] == "main.go"
    assert document["locations"][0]["function"] == "C.CString"


def test_the_inventory_without_the_report_says_so(go_bom):
    result = boundaries_adapter.extract([go_bom], source="sbom-go.cdx.json")
    assert result.records == []


def test_the_compiled_only_category_is_never_a_count(go_bom, go_golem_report):
    report = json.loads(json.dumps(go_golem_report))
    report["cgo"].setdefault("packages", [])
    for summary in report["cgo"]["packages"]:
        summary["riskCategories"] = ["cgo-unpinned-reachable"]
    result = boundaries_adapter.extract(
        [go_bom], source="sbom-go.cdx.json", golem_report=report, source_root="/scan/root"
    )
    record = result.records[0]
    assert record.attributes is not None
    assert "cgo-unpinned-reachable" not in record.attributes["kinds"]
    assert record.attributes["notAssessed"].startswith(
        "the cgo-unpinned-reachable category needs the compiled view"
    )


def test_a_moved_scan_root_gives_the_same_record(go_bom, go_golem_report):
    report = json.loads(json.dumps(go_golem_report))
    moved = json.loads(json.dumps(report).replace("/scan/root", "/elsewhere/tree"))
    first = boundaries_adapter.extract(
        [go_bom], source="sbom-go.cdx.json", golem_report=report, source_root="/scan/root"
    )
    second = boundaries_adapter.extract(
        [go_bom], source="sbom-go.cdx.json", golem_report=moved, source_root="/elsewhere/tree"
    )
    assert [r.id for r in first.records] == [r.id for r in second.records]


def test_the_rusi_and_kosi_property_families_become_their_own_records():
    """Synthetic BOM documents, since no recorded rusi or kosi run was cut
    for the corpus: the rusi and kosi property families read through the
    same property loop as golem's, so each producer gets its own record
    with the kinds its properties name and nothing it does not state."""
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "library",
                "name": "memcrate",
                "purl": "pkg:cargo/memcrate@1.2.0",
                "bom-ref": "pkg:cargo/memcrate@1.2.0",
                "properties": [
                    {"name": "cdx:rusi:securitySignalCategory", "value": "unsafe-code"},
                ],
            },
            {
                "type": "library",
                "name": "jni-bridge",
                "purl": "pkg:maven/com.example/jni-bridge@0.4.0",
                "bom-ref": "pkg:maven/com.example/jni-bridge@0.4.0",
                "properties": [
                    {"name": "cdx:kosi:securitySignalCode", "value": "JNI"},
                ],
            },
        ],
    }
    result = boundaries_adapter.extract([bom], source="sbom.cdx.json")
    by_producer = {record.producer.name: record for record in result.records}
    assert set(by_producer) == {"rusi", "kosi"}
    assert by_producer["rusi"].attributes is not None
    assert by_producer["rusi"].attributes["kinds"] == ["unsafe-code"]
    assert by_producer["rusi"].subject.purls == ["pkg:cargo/memcrate@1.2.0"]
    assert "counts" not in by_producer["rusi"].attributes
    assert by_producer["kosi"].attributes is not None
    assert by_producer["kosi"].attributes["kinds"] == ["JNI"]
