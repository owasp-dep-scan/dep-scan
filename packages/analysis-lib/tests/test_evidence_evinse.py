"""Tests for the evinse evidence index and the purls it joins.

The index is the only join between the raw reports a language tool wrote and
the packages the BOM lists: a record's purls come from the occurrence and
callstack evidence the BOM itself carries, at the record's location, or the
record stays unattributed and is counted. The fixtures here are hand-built
BOM documents and report fragments in the shapes cdxgen 13.9 and dosai 5
write; the moved-root test pins the identity rule the other adapters' tests
pin: the same evidence scanned from another directory gives the same
records.
"""

import copy
import json


from analysis_lib.evidence import EvidenceLocation
from analysis_lib.evidence.adapters import evinse
from analysis_lib.evidence.adapters.dosai import extract as dosai_extract

BOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.7",
    "components": [
        {
            "type": "library",
            "name": "sha2",
            "purl": "pkg:cargo/sha2@0.10.9",
            "bom-ref": "sha2",
            "evidence": {
                "occurrences": [
                    {"location": "src/main.rs", "line": 7, "offset": 4, "symbol": "sha2::Sha256"},
                ]
            },
        },
        {
            "type": "library",
            "name": "declared-only",
            "purl": "pkg:cargo/block-buffer@0.10.4",
            "bom-ref": "block-buffer",
            "properties": [
                {"name": evinse.DECLARATION_OCCURRENCES_PROPERTY, "value": "Cargo.lock"}
            ],
            "evidence": {"occurrences": [{"location": "Cargo.lock"}]},
        },
        {
            "type": "library",
            "name": "stacked",
            "purl": "pkg:npm/express@4.19.2",
            "bom-ref": "express",
            "evidence": {
                "callstack": {
                    "frames": [{"fullFilename": "lib/server.js", "line": 12, "function": "route"}]
                }
            },
        },
    ],
}


def test_index_keys_use_site_evidence_and_skips_declarations():
    index = evinse.build_evinse_index(copy.deepcopy(BOM))
    assert index is not None
    assert index.by_file_line[("src/main.rs", 7)] == ("pkg:cargo/sha2@0.10.9",)
    # A callstack frame is kept apart from the occurrences.
    assert ("lib/server.js", 12) not in index.by_file_line
    assert index.frames_by_file_line[("lib/server.js", 12)] == ("pkg:npm/express@4.19.2",)
    # The declaration occurrence (the manifest that names the component,
    # with no line) is not a use and never joins a record.
    assert all(file != "Cargo.lock" for file, _line in index.by_file_line)


def test_a_bom_without_usable_evidence_gives_no_index():
    document = {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": []}
    assert evinse.build_evinse_index(document) is None
    assert evinse.build_evinse_index("not json at all") is None
    assert evinse.build_evinse_index(["a", "list"]) is None


def test_purls_at_unions_the_record_locations():
    index = evinse.build_evinse_index(copy.deepcopy(BOM))
    assert index is not None
    found = index.purls_at(
        (
            EvidenceLocation(file="src/main.rs", line=7),
            EvidenceLocation(file="lib/server.js", line=12),
        ),
        frames=True,
    )
    assert found == ("pkg:cargo/sha2@0.10.9", "pkg:npm/express@4.19.2")
    # A location the evidence does not cover contributes nothing; a record
    # whose only locations are uncovered stays unattributed.
    assert index.purls_at((EvidenceLocation(file="src/other.rs", line=1),)) == ()
    assert index.purls_at((EvidenceLocation(file="src/main.rs", line=999),)) == ()


def _dead_code_entry(name, file_name, line):
    return {
        "NodeId": f"n:{name}",
        "Name": name,
        "ClassName": name,
        "Namespace": "Demo",
        "Kind": "Method",
        "FileName": file_name,
        "LineNumber": line,
    }


DOSAI_REPORT = {
    "Metadata": {"Tool": "Dosai", "SchemaVersion": "5.1.0", "AnalyzerVersion": "5.0.0.0"},
    "methods": {
        "Metadata": {"Tool": "Dosai", "SchemaVersion": "5.1.0"},
        "DeadCode": [
            _dead_code_entry("Covered", "src/main.rs", 7),
            _dead_code_entry("Uncovered", "src/never_seen.rs", 3),
        ],
    },
    "dataflows": {"Metadata": {"Tool": "Dosai", "SchemaVersion": "5.1.0"}},
}


def test_dosai_dead_code_joins_through_the_evidence_or_stays_counted():
    index = evinse.build_evinse_index(copy.deepcopy(BOM), source_root="/tree")
    result = dosai_extract(
        copy.deepcopy(DOSAI_REPORT),
        source="analysis/dosai/dotnet-dataflows.json",
        source_root="/tree",
        evinse_index=index,
    )
    assert result.status == "completed"
    dead = {
        r.attributes["kind"] + r.attributes["className"]: r
        for r in result.records
        if r.kind == "dead-code"
    }
    # The dead method whose location the evidence covers carries the purl
    # the BOM names there.
    assert set(dead["MethodCovered"].subject.purls) == {"pkg:cargo/sha2@0.10.9"}
    joined = [c for c in dead["MethodCovered"].caveats if c.kind == "attributed"]
    assert joined and "evinse" in joined[0].detail
    # The dead method nothing saw stays unattributed: no purl, no guess.
    assert not dead["MethodUncovered"].subject.purls
    detail = " ".join(c.detail for c in result.caveats if c.kind == "record-skipped")
    assert "1 stayed unattributed" in detail


def test_dosai_records_without_an_index_keep_their_report_behaviour():
    result = dosai_extract(
        copy.deepcopy(DOSAI_REPORT),
        source="analysis/dosai/dotnet-dataflows.json",
        source_root="/tree",
    )
    dead = [r for r in result.records if r.kind == "dead-code"]
    assert len(dead) == 2
    assert all(not r.subject.purls for r in dead)
    assert not any(c.kind == "evinse-unmatched" for c in result.caveats)


def test_the_same_evidence_scanned_from_another_directory_gives_the_same_records(tmp_path):
    """A copied tree must give byte-identical records: the record ids are
    computed from paths relative to the scanned root, so moving the tree
    moves nothing in the store."""

    report = copy.deepcopy(DOSAI_REPORT)
    bom = copy.deepcopy(BOM)
    first = tmp_path / "first"
    second = tmp_path / "second"
    for base in (first, second):
        (base / "analysis" / "dosai").mkdir(parents=True)
        with open(base / "analysis" / "dosai" / "report.json", "w", encoding="utf-8") as fp:
            json.dump(report, fp)
        with open(base / "bom.json", "w", encoding="utf-8") as fp:
            json.dump(bom, fp)
    index = evinse.build_evinse_index(bom, source_root=str(first))
    first_result = dosai_extract(
        report,
        source="analysis/dosai/report.json",
        source_root=str(first),
        evinse_index=index,
    )
    index_two = evinse.build_evinse_index(bom, source_root=str(second))
    second_result = dosai_extract(
        report,
        source="analysis/dosai/report.json",
        source_root=str(second),
        evinse_index=index_two,
    )
    ids_one = sorted(r.id for r in first_result.records)
    ids_two = sorted(r.id for r in second_result.records)
    assert ids_one == ids_two
    assert ids_one
    from dataclasses import asdict

    for record in first_result.records + second_result.records:
        blob = json.dumps(asdict(record), default=str)
        assert str(tmp_path) not in blob and str(first) not in blob and str(second) not in blob


def test_windows_paths_in_a_report_stay_relative_or_outside(tmp_path):
    """A report whose paths are Windows-shaped, read on a POSIX root, gives
    records that carry neither drive letters nor absolute paths: the
    location stays in its outside-root form and the caveat counts it."""
    report = copy.deepcopy(DOSAI_REPORT)
    report["methods"]["DeadCode"] = [
        {
            "NodeId": "n:w",
            "Name": "Win",
            "Kind": "Method",
            "FileName": "C:\\tree\\src\\win.rs",
            "LineNumber": 4,
        }
    ]
    result = dosai_extract(report, source="analysis/dosai/report.json", source_root=str(tmp_path))
    dead = [r for r in result.records if r.kind == "dead-code"]
    assert len(dead) == 1
    assert not dead[0].locations
    blob = json.dumps([r.to_dict() for r in result.records])
    assert "C:\\tree" not in blob and "C:" not in blob


def _rusi_result(index, tmp_path):
    """One extract of the rusi recording with the given evinse index."""
    import os

    from analysis_lib.evidence.adapters import rusi as rusi_adapter

    data_dir = os.path.join(os.path.dirname(__file__), "data", "rusi")
    with open(os.path.join(data_dir, "rusi-reachable-app.json"), encoding="utf-8") as fp:
        report = json.load(fp)
    bom_components = [
        {"type": "library", "name": "reachable-app", "purl": "pkg:cargo/reachable-app@0.1.0"}
    ]
    return rusi_adapter.extract(
        report,
        source="analysis/rusi/rusi.json",
        producer_version="4.4.0",
        bom_components=bom_components,
        source_root=str(tmp_path),
        evinse_index=index,
    )


def test_rusi_keeps_the_purls_it_reports_itself(tmp_path):
    """A purl rusi states for a record is the producer's own statement: an
    evinse index that covers nothing at the record's location neither drops
    nor moves it, and nothing is counted as unattributed."""
    result = _rusi_result(evinse.EvinseIndex(), tmp_path)
    assert result.status == "completed"
    flows = [r for r in result.records if r.kind == "reached-flow"]
    assert flows
    assert all("pkg:cargo/reachable-app@0.1.0" in r.subject.purls for r in flows)
    assert all(not (r.attributes or {}).get("reportedPurls") for r in flows)


def test_records_without_purls_take_the_evidence_purls_or_are_counted():
    from analysis_lib.evidence import Evidence, EvidenceProducer, EvidenceSubject

    def record(file, line, purls=()):
        return Evidence(
            schema_version="1",
            id=f"r-{file}-{line}",
            source="rust-usages.slices.json",
            producer=EvidenceProducer(name="rusi", version="4.4.0", report_schema_version="0.1"),
            kind="reached-flow",
            polarity="positive",
            subject=EvidenceSubject(purls=list(purls)),
            locations=[EvidenceLocation(file=file, line=line)],
            caveats=[],
        )

    index = evinse.build_evinse_index(copy.deepcopy(BOM))
    stated = record("src/other.rs", 1, purls=["pkg:cargo/own@1.0.0"])
    covered = record("src/main.rs", 7)
    uncovered = record("src/never_seen.rs", 3)
    records, unmatched = evinse.join_purls_for(
        [stated, covered, uncovered], index, kinds={"reached-flow"}
    )
    assert unmatched == 1
    assert records[0] is stated
    assert list(records[1].subject.purls) == ["pkg:cargo/sha2@0.10.9"]
    assert records[1].caveats[-1].kind == "attributed"
    assert not records[2].subject.purls
    # The rewritten record keeps the caveat list the store writer reads.
    from analysis_lib.evidence.store import canonical_record

    assert isinstance(records[1].caveats, list) and canonical_record(records[1])


PER_PROJECT_BOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.7",
    "components": [
        {
            "type": "library",
            "name": "lodash",
            "purl": "pkg:npm/lodash@4.17.21",
            "evidence": {"occurrences": [{"location": "src/index.js", "line": 3}]},
        }
    ],
}


def test_per_project_evidence_is_spelled_from_the_scanned_tree(tmp_path):
    """Two projects of one tree both hold ``src/index.js``: each project's
    BOM spells its occurrence from its own directory, and the index of each
    spells it from the scanned tree, so the two never meet."""
    web = tmp_path / "services" / "web"
    api = tmp_path / "services" / "api"
    web_index = evinse.build_evinse_index(
        copy.deepcopy(PER_PROJECT_BOM), source_root=str(web), scan_root=str(tmp_path)
    )
    api_bom = copy.deepcopy(PER_PROJECT_BOM)
    api_bom["components"][0]["purl"] = "pkg:npm/lodash@4.17.4"
    api_index = evinse.build_evinse_index(api_bom, source_root=str(api), scan_root=str(tmp_path))
    assert web_index is not None and api_index is not None
    assert list(web_index.by_file_line) == [("services/web/src/index.js", 3)]
    assert list(api_index.by_file_line) == [("services/api/src/index.js", 3)]


def test_atom_usages_join_through_their_own_projects_evidence(tmp_path):
    from analysis_lib.evidence import Evidence, EvidenceProducer, EvidenceSubject
    from analysis_lib.evidence import EvidencePathNode
    from analysis_lib.reachability import attribute_atom_usages_evinse

    indexes = {}
    for name, version in (("web", "4.17.21"), ("api", "4.17.4")):
        bom = copy.deepcopy(PER_PROJECT_BOM)
        bom["components"][0]["purl"] = f"pkg:npm/lodash@{version}"
        indexes[f"js-{name}-usages.slices.json"] = evinse.build_evinse_index(
            bom, source_root=str(tmp_path / name), scan_root=str(tmp_path)
        )

    def usage(name, file):
        return Evidence(
            schema_version="1",
            id=f"u-{name}",
            source=f"js-{name}-usages.slices.json",
            producer=EvidenceProducer(name="atom", version="4.0.3", report_schema_version="4"),
            kind="usage",
            polarity="positive",
            subject=EvidenceSubject(purls=[]),
            locations=[EvidenceLocation(file=file, line=3)],
            path=[EvidencePathNode(file=file, line=3, symbol="merge")],
            caveats=[],
        )

    records = [usage("web", "web/src/index.js"), usage("api", "api/src/index.js")]
    # A record whose project has no index is counted too.
    records.append(usage("gone", "gone/src/index.js"))
    attributed, unmatched = attribute_atom_usages_evinse(
        records, lambda record: indexes.get(record.source)
    )
    assert unmatched == 1
    assert [list(r.subject.purls) for r in attributed] == [
        ["pkg:npm/lodash@4.17.21"],
        ["pkg:npm/lodash@4.17.4"],
    ]
