"""The unsafe-boundary inventory against real cdxgen, golem, rusi and kosi
output.

The data under ``test/data/memory-safety/`` was cut from cdxgen 13.10.0 runs
with golem, rusi and kosi 4.5.0 on the ``ms-go-fixture``,
``ms-rust-fixture`` and ``ms-kotlin-fixture`` corpus fixtures: the BOMs
are ``cdxgen -t <type>`` followed by ``evinse -l <type> --profile
research``, cut to the metadata, the components and their ``cdx:*``
properties; the reports are the raw reports of the same runs, cut to the
sections the inventory reads, with the recording directory spelled
``/scan/root``. The ``go-cgo-*`` files are the same Go run with
``--golem-cgo``. The fixture READMEs say what each analyser reports and why.
"""

import copy
import json
import os

import pytest

from analysis_lib.evidence.adapters import boundaries as boundaries_adapter
from analysis_lib.findings.decisions import finding_matches_selectors, parse_fail_on
from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

_DATA = os.path.join(os.path.dirname(__file__), "data", "memory-safety")

ROOT = "pkg:golang/example.com/ms-go-fixture"
NATIVEDEP = "pkg:golang/example.com/ms-go-fixture/nativedep"
RUST_ROOT = "pkg:cargo/ms-rust-fixture@0.1.0"
FFI_SHIM = "pkg:cargo/ffi-shim@0.1.0"
KOTLIN_ROOT = "pkg:maven/dev.depscan.fixture/ms-kotlin-fixture@0.1.0?type=jar"


def _load(name):
    with open(os.path.join(_DATA, name), encoding="utf-8") as fp:
        return json.load(fp)


@pytest.fixture
def go_bom():
    return _load("go-boundary-bom.json")


@pytest.fixture
def go_report():
    return _load("go-golem-report.json")


def _extract(boms, **reports):
    return boundaries_adapter.extract(
        boms, source="sbom.cdx.json", source_root="/scan/root", **reports
    )


def _by_purl(result, producer):
    return {
        record.subject.purls[0]: record
        for record in result.records
        if record.producer.name == producer
    }


def _values(finding):
    values = {}
    for prop in finding.properties or []:
        values.setdefault(prop.name, []).append(prop.value)
    return values


# ---------------------------------------------------------------------------
# golem


def test_golem_report_gives_each_component_its_boundaries(go_bom, go_report):
    result = _extract([go_bom], golem_reports=[go_report])
    assert result.status == "completed"
    assert result.caveats == []
    records = _by_purl(result, "golem")
    assert set(records) == {ROOT, NATIVEDEP}
    root = records[ROOT].attributes
    assert root["kinds"] == ["unsafe"]
    assert root["counts"] == {"signals": 2}
    assert [(loc.file, loc.line) for loc in records[ROOT].locations] == [
        ("main.go", 17),
        ("main.go", 6),
    ]
    native = records[NATIVEDEP].attributes
    assert native["kinds"] == ["native-interop"]
    assert native["counts"] == {"signals": 1, "cgoCallSites": 4, "cgoFiles": 1}
    assert native["confidence"] == "textual"
    assert records[NATIVEDEP].confidence is None


def test_signals_that_are_not_boundaries_stay_out(go_bom, go_report):
    """golem reports main.go's http.Get as an http-client signal, and cdxgen
    writes it on the root component; neither the report nor the property
    makes it a boundary kind."""
    assert any(signal["category"] == "http-client" for signal in go_report["securitySignals"])
    root_properties = go_bom["metadata"]["component"]["properties"]
    assert {"name": "cdx:golem:securitySignalCategory", "value": "http-client"} in root_properties
    for reports in ({"golem_reports": [go_report]}, {}):
        result = _extract([go_bom], **reports)
        for record in result.records:
            assert "http-client" not in record.attributes["kinds"]
        assert all(loc.line != 23 for r in result.records for loc in r.locations)


def test_call_sites_keep_the_argument_shape_owner_and_confidence(go_bom, go_report):
    record = _by_purl(_extract([go_bom], golem_reports=[go_report]), "golem")[NATIVEDEP]
    sites = {site["symbol"]: site for site in record.attributes["callSites"]}
    assert set(sites) == {"C.CString", "C.free", "C.strlen", "C.consume"}
    assert sites["C.consume"] == {
        "file": "nativedep/shim.go",
        "line": 31,
        "symbol": "C.consume",
        "confidence": "textual",
        "arguments": [{"shape": "unchecked", "owner": "go", "index": 0}],
    }
    finding = findings_from_memory_safety_records([record])[0]
    assert (
        "nativedep/shim.go:31 C.consume (textual): arg0 shape=unchecked owner=go"
        in (_values(finding)["boundary:callSite"])
    )


def test_cgo_off_leaves_the_compiled_only_category_not_assessed(go_bom, go_report):
    """The report's cgo.mode is disabled, so every component with cgo
    evidence names cgo-unpinned-reachable as not assessed, and the root
    module, which has no cgo, does not."""
    assert go_report["cgo"]["mode"] == "disabled"
    records = _by_purl(_extract([go_bom], golem_reports=[go_report]), "golem")
    assert (
        records[NATIVEDEP]
        .attributes["notAssessed"]
        .startswith("golem loaded the packages with cgo disabled")
    )
    assert "notAssessed" not in records[ROOT].attributes


def test_cgo_off_drops_the_compiled_only_category_a_property_names(go_bom, go_report):
    bom = copy.deepcopy(go_bom)
    component = next(c for c in bom["components"] if c["purl"] == NATIVEDEP)
    component["properties"].append(
        {"name": "cdx:golem:cgo:riskCategories", "value": "cgo-unpinned-reachable"}
    )
    record = _by_purl(_extract([bom], golem_reports=[go_report]), "golem")[NATIVEDEP]
    assert "cgo-unpinned-reachable" not in record.attributes["kinds"]
    assert "cgo-unpinned-reachable" in record.attributes["notAssessed"]


def test_cgo_on_reports_the_pointer_check_categories():
    bom = _load("go-cgo-boundary-bom.json")
    report = _load("go-cgo-golem-report.json")
    assert report["cgo"]["mode"] == "enabled"
    record = _by_purl(_extract([bom], golem_reports=[report]), "golem")[NATIVEDEP]
    assert record.attributes["kinds"] == ["cgo-pointer-check-untyped", "native-interop"]
    assert "notAssessed" not in record.attributes
    assert record.attributes["confidence"] == "high, textual"
    sites = {site["symbol"]: site for site in record.attributes["callSites"]}
    assert sites["C.consume"]["confidence"] == "high"
    assert sites["C.consume"]["arguments"] == [{"shape": "untyped", "owner": "go", "index": 0}]
    finding = findings_from_memory_safety_records([record])[0]
    assert finding.confidence is None
    assert _values(finding)["boundary:confidence"] == ["high, textual"]


def test_cgo_on_keeps_the_compiled_only_category_as_a_kind():
    bom = _load("go-cgo-boundary-bom.json")
    report = _load("go-cgo-golem-report.json")
    report["cgo"]["packages"][0]["riskCategories"].append("cgo-unpinned-reachable")
    record = _by_purl(_extract([bom], golem_reports=[report]), "golem")[NATIVEDEP]
    assert "cgo-unpinned-reachable" in record.attributes["kinds"]
    assert "notAssessed" not in record.attributes


def test_the_risk_categories_property_is_split(go_bom):
    """cdxgen writes cdx:golem:cgo:riskCategories as one sorted
    comma-separated value; the pointer-check categories become kinds and the
    build-input categories stay apart."""
    bom = copy.deepcopy(go_bom)
    component = next(c for c in bom["components"] if c["purl"] == NATIVEDEP)
    component["properties"].append(
        {
            "name": "cdx:golem:cgo:riskCategories",
            "value": "cgo-pointer-check-untyped,cgocheck-disabled,path-escape",
        }
    )
    record = _by_purl(_extract([bom]), "golem")[NATIVEDEP]
    assert record.attributes["kinds"] == [
        "native-interop",
        "cgo-pointer-check-untyped",
        "cgocheck-disabled",
    ]
    assert record.attributes["cgoBuildInputs"] == ["path-escape"]


def test_properties_alone_give_the_inventory_without_locations(go_bom):
    result = _extract([go_bom])
    assert result.caveats == []
    records = _by_purl(result, "golem")
    assert records[ROOT].attributes["kinds"] == ["unsafe"]
    assert records[NATIVEDEP].attributes["kinds"] == ["native-interop"]
    for record in records.values():
        assert record.locations == []
        assert "counts" not in record.attributes
        assert [caveat.kind for caveat in record.caveats] == ["coverage-gap"]
        assert record.producer.version == "4.5.0"
    # The BOM names the run's cgo mode, so the reason says which.
    assert "cgo disabled" in records[NATIVEDEP].attributes["notAssessed"]


def test_a_moved_scan_root_gives_the_same_records(go_bom, go_report):
    moved = json.loads(json.dumps(go_report).replace("/scan/root", "/elsewhere/tree"))
    first = _extract([go_bom], golem_reports=[go_report])
    second = boundaries_adapter.extract(
        [go_bom], source="sbom.cdx.json", golem_reports=[moved], source_root="/elsewhere/tree"
    )
    assert [r.id for r in first.records] == [r.id for r in second.records]
    assert [r.locations for r in first.records] == [r.locations for r in second.records]


def test_a_sibling_directory_is_not_the_analysed_root(go_bom, go_report):
    """A signal golem gives no package path belongs to the module whose
    directory holds its file; a file in a sibling directory that only
    shares the prefix belongs to none."""
    report = copy.deepcopy(go_report)
    report["securitySignals"] = [
        {
            "category": "unsafe",
            "range": {"start": {"filename": "/scan/root-other/main.go", "line": 3}},
        },
        {
            "category": "unsafe",
            "range": {"start": {"filename": "/scan/root/main.go", "line": 4}},
        },
    ]
    report["cgo"] = {"mode": "disabled"}
    records = _by_purl(_extract([go_bom], golem_reports=[report]), "golem")
    assert records[ROOT].attributes["counts"] == {"signals": 1}
    assert [(loc.file, loc.line) for loc in records[ROOT].locations] == [("main.go", 4)]


def test_a_report_of_the_wrong_shape_does_not_stop_the_inventory(go_bom, go_report):
    report = copy.deepcopy(go_report)
    report["securitySignals"] = [{"category": "unsafe", "range": {"start": "main.go:1"}}, "x"]
    report["cgo"] = {"mode": ["disabled"], "callSites": "none", "packages": [7]}
    report["modules"] = {"path": "example.com/ms-go-fixture"}
    result = _extract([go_bom], golem_reports=[report])
    assert result.status == "completed"
    assert set(_by_purl(result, "golem")) == {ROOT, NATIVEDEP}


def test_a_report_the_inventory_cannot_read_is_a_gap(go_bom, go_report, monkeypatch):
    """A golem report that fails to read is left out with a gap naming it,
    and the other producers' reports are still read."""

    def broken(*args, **kwargs):
        raise TypeError("unexpected shape")

    monkeypatch.setattr(boundaries_adapter, "_read_golem", broken)
    result = _extract(
        [go_bom, _load("rust-boundary-bom.json")],
        golem_reports=[go_report],
        rusi_reports=[_load("rust-rusi-report.json")],
    )
    assert result.status == "completed"
    gaps = [caveat.detail for caveat in result.caveats if caveat.kind == "coverage-gap"]
    assert len(gaps) == 1 and gaps[0].startswith("a golem report has a shape")
    assert set(_by_purl(result, "rusi")) == {RUST_ROOT, FFI_SHIM}
    # The BOM's golem properties still give the Go inventory.
    assert set(_by_purl(result, "golem")) == {ROOT, NATIVEDEP}


# ---------------------------------------------------------------------------
# rusi and kosi


def test_rusi_report_gives_each_crate_its_boundary():
    result = _extract(
        [_load("rust-boundary-bom.json")], rusi_reports=[_load("rust-rusi-report.json")]
    )
    records = _by_purl(result, "rusi")
    assert set(records) == {RUST_ROOT, FFI_SHIM}
    assert records[RUST_ROOT].attributes["kinds"] == ["unsafe-code"]
    assert [(loc.file, loc.line) for loc in records[RUST_ROOT].locations] == [("src/lib.rs", 10)]
    assert [(loc.file, loc.line) for loc in records[FFI_SHIM].locations] == [
        ("ffi-shim/src/lib.rs", 14)
    ]
    assert records[FFI_SHIM].attributes["counts"] == {"signals": 1}
    assert result.caveats == []


def test_rusi_properties_alone_name_the_kinds():
    records = _by_purl(_extract([_load("rust-boundary-bom.json")]), "rusi")
    assert set(records) == {RUST_ROOT, FFI_SHIM}
    for record in records.values():
        assert record.attributes["kinds"] == ["unsafe-code"]
        assert record.locations == []


def test_kosi_report_gives_the_project_its_boundaries():
    result = _extract(
        [_load("kotlin-boundary-bom.json")], kosi_reports=[_load("kotlin-kosi-report.json")]
    )
    records = _by_purl(result, "kosi")
    assert set(records) == {KOTLIN_ROOT}
    record = records[KOTLIN_ROOT]
    assert record.attributes["kinds"] == ["native-interop", "unsafe-interop"]
    assert record.attributes["counts"] == {"signals": 6}
    sites = [(loc.file, loc.line) for loc in record.locations]
    # The cinterop .def file names no purl and belongs to the project.
    assert sites == [
        ("src/main/kotlin/Native.kt", 13),
        ("src/main/kotlin/Native.kt", 20),
        ("src/main/kotlin/Native.kt", 24),
        ("src/nativeInterop/cinterop/nativehash.def", 1),
    ]
    # The negative controls: the plain functions and stray.def.
    assert not any(file == "stray.def" or line in (26, 28) for file, line in sites)


def test_kosi_names_the_project_a_bom_without_packages_leaves_out():
    """cdxgen writes a BOM with no component at all when Gradle cannot
    resolve the build; kosi's own modules then name the project."""
    records = _by_purl(
        _extract(
            [{"metadata": {}, "components": []}], kosi_reports=[_load("kotlin-kosi-report.json")]
        ),
        "kosi",
    )
    (record,) = records.values()
    assert list(records) == [KOTLIN_ROOT.split("?")[0]]
    assert record.attributes["kinds"] == ["native-interop", "unsafe-interop"]
    assert "src/main/kotlin/Native.kt" in {location.file for location in record.locations}


def test_kosi_properties_alone_name_the_codes():
    records = _by_purl(_extract([_load("kotlin-boundary-bom.json")]), "kosi")
    assert records[KOTLIN_ROOT].attributes["kinds"] == ["native-interop", "unsafe-interop"]


# ---------------------------------------------------------------------------
# coverage gaps


def _bare(bom):
    """The BOM with every producer property removed: what cdxgen writes when
    no language analysis ran."""
    bom = copy.deepcopy(bom)
    for component in [bom["metadata"]["component"], *bom["components"]]:
        component["properties"] = [
            p
            for p in component.get("properties", [])
            if not p["name"].startswith(("cdx:golem:", "cdx:rusi:", "cdx:kosi:"))
        ]
    return bom


@pytest.mark.parametrize(
    "name,producer",
    [
        ("go-boundary-bom.json", "golem"),
        ("rust-boundary-bom.json", "rusi"),
        ("kotlin-boundary-bom.json", "kosi"),
    ],
)
def test_an_ecosystem_without_its_producer_is_a_gap(name, producer):
    result = _extract([_bare(_load(name))])
    assert result.records == []
    gaps = [caveat.detail for caveat in result.caveats if caveat.kind == "coverage-gap"]
    assert len(gaps) == 1
    assert f"no {producer} report and the BOM no cdx:{producer} properties" in gaps[0]


def test_an_inventory_from_its_producer_is_no_gap(go_bom, go_report):
    for reports in ({"golem_reports": [go_report]}, {}):
        result = _extract([go_bom], **reports)
        assert [c for c in result.caveats if c.kind == "coverage-gap"] == []


def test_one_gap_per_missing_producer(go_bom):
    result = _extract([go_bom, _bare(_load("rust-boundary-bom.json"))])
    gaps = [caveat.detail for caveat in result.caveats if caveat.kind == "coverage-gap"]
    assert len(gaps) == 1 and "no rusi report" in gaps[0]
    assert set(_by_purl(result, "golem")) == {ROOT, NATIVEDEP}


# ---------------------------------------------------------------------------
# findings


def test_the_finding_id_is_the_category_rule_and_purl(go_bom, go_report):
    with_report = findings_from_memory_safety_records(
        _extract([go_bom], golem_reports=[go_report]).records
    )
    without = findings_from_memory_safety_records(_extract([go_bom]).records)
    assert {f.id for f in with_report} == {f.id for f in without}
    reordered = copy.deepcopy(go_report)
    reordered["securitySignals"].reverse()
    reordered["cgo"]["callSites"].reverse()
    again = findings_from_memory_safety_records(
        _extract([go_bom], golem_reports=[reordered]).records
    )
    assert {f.id for f in again} == {f.id for f in with_report}
    for finding in with_report:
        assert finding.rule == "MS-BOUNDARY-GOLEM"
        assert finding.severity == "info"
        assert finding.confidence is None


def test_the_rule_selector_filters_the_inventory(go_bom, go_report):
    """A policy selects the inventory by its rule ids, and a gate on
    memory-safety defects with a severity floor never matches it."""
    boundary = findings_from_memory_safety_records(
        _extract([go_bom], golem_reports=[go_report]).records
    )[0].to_dict()
    defect = {
        "id": "dsf1:" + "0" * 64,
        "category": "memory-safety",
        "rule": "MS-ALLOC-002",
        "severity": "high",
    }
    rules = ["MS-BOUNDARY-GOLEM", "MS-BOUNDARY-RUSI", "MS-BOUNDARY-KOSI"]
    assert finding_matches_selectors(boundary, {"rule": rules})
    assert not finding_matches_selectors(defect, {"rule": rules})
    gate = parse_fail_on("category=memory-safety,severity=low")
    assert not finding_matches_selectors(boundary, gate.selectors)
    assert finding_matches_selectors(defect, gate.selectors)
    listed = parse_fail_on("rule=MS-BOUNDARY-GOLEM|MS-BOUNDARY-RUSI|MS-BOUNDARY-KOSI")
    assert finding_matches_selectors(boundary, listed.selectors)


# ---------------------------------------------------------------------------
# the memory-safety stage


def _stage_context(tmp_path, project_type, bom_name, reports=()):
    """A scan context over an empty tree (no C or C++ sources) whose one
    type scan holds ``bom_name`` from the test data, and the raw reports
    placed at ``(relative path, data file)`` under the reports directory."""
    from depscan.cli_options import build_parser
    from depscan.lib import pipeline

    src = tmp_path / "tree-root"
    src.mkdir(parents=True)
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    bom_file = reports_dir / "sbom.cdx.json"
    bom_file.write_text(json.dumps(_load(bom_name)))
    for relative, name in reports:
        target = reports_dir.joinpath(*relative.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(_load(name)))
    args = build_parser().parse_args([])
    args.src_dir = str(src)
    args.reports_dir = str(reports_dir)
    args.memory_safety = True
    args.memory_safety_deps = False
    ctx = pipeline.build_context(args)
    ctx.src_dir = str(src)
    ctx.reports_dir = str(reports_dir)
    ctx.source_root = "/scan/root"
    ctx.depscan_options.update(
        {**vars(args), "src_dir": str(src), "reports_dir": str(reports_dir)}
    )
    scan = pipeline.TypeScan(project_type=project_type)
    scan.bom_files = [str(bom_file)]
    ctx.scans.append(scan)
    return ctx, scan


def test_a_go_scan_with_an_inventory_is_complete_without_c_sources(tmp_path):
    """A Go scan's tree holds no C, so the atom run does not apply; the
    inventory is the analyzer's result. The golem report of the recorded
    scan predates the memory-safety findings, and the stage states that the
    pass behind them did not run instead of reading it as clean."""
    from depscan.lib import pipeline

    ctx, scan = _stage_context(
        tmp_path,
        "go",
        "go-boundary-bom.json",
        [("analysis/golem/go/root/golem.json", "go-golem-report.json")],
    )
    pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    caveats = [c for c in entry.get("caveats") or [] if c["kind"] == "coverage-gap"]
    assert [c["detail"] for c in caveats] == [
        "the golem memory-safety findings were not assessed: the report carries no "
        "memory-safety findings; the pass behind them did not run (golem's analyze "
        "needs --memory-safety, rusi's pass attaches its findings to the analyze report)"
    ]
    assert scan.not_assessed and "golem memory-safety" in scan.not_assessed[0]
    findings = findings_from_memory_safety_records(ctx.evidence_records)
    assert {(f.components or [""])[0] for f in findings} == {ROOT, NATIVEDEP}
    native = next(f for f in findings if f.components == [NATIVEDEP])
    assert native.locations and native.locations[0].file == "nativedep/shim.go"


def test_the_stage_reads_the_scan_s_own_report_only(tmp_path):
    """A report another project of the type left under its own token is
    not this project's: only ``analysis/golem/go/root/`` is read."""
    from depscan.lib import pipeline

    ctx, scan = _stage_context(
        tmp_path,
        "go",
        "go-boundary-bom.json",
        [("analysis/golem/go/other-module/golem.json", "go-cgo-golem-report.json")],
    )
    pipeline.stage_memory_safety(ctx, scan)
    findings = findings_from_memory_safety_records(ctx.evidence_records)
    native = next(f for f in findings if f.components == [NATIVEDEP])
    # The other module's report (a cgo-on run) would have added the
    # pointer-check category and the call sites; the BOM alone names neither.
    assert _values(native)["boundary:kinds"] == ["native-interop"]
    assert native.locations is None


def test_the_stage_reads_rusi_and_kosi_reports_from_cdxgen_s_place(tmp_path):
    from depscan.lib import pipeline

    ctx, scan = _stage_context(
        tmp_path,
        "rust",
        "rust-boundary-bom.json",
        [("slices/rust/root/semantics.slices.json", "rust-rusi-report.json")],
    )
    pipeline.stage_memory_safety(ctx, scan)
    findings = findings_from_memory_safety_records(ctx.evidence_records)
    assert {f.rule for f in findings} == {"MS-BOUNDARY-RUSI"}
    assert all(f.locations for f in findings)
    ctx, scan = _stage_context(
        tmp_path / "kt",
        "kotlin",
        "kotlin-boundary-bom.json",
        [("analysis/kosi/kotlin/root/kosi.json", "kotlin-kosi-report.json")],
    )
    pipeline.stage_memory_safety(ctx, scan)
    findings = findings_from_memory_safety_records(ctx.evidence_records)
    assert [f.rule for f in findings] == ["MS-BOUNDARY-KOSI"]
    assert len(findings[0].locations or []) == 4


def test_a_go_bom_without_golem_is_not_assessed(tmp_path):
    from depscan.lib import pipeline

    ctx, scan = _stage_context(tmp_path, "go", "go-boundary-bom.json")
    bom_file = scan.bom_files[0]
    with open(bom_file, "w", encoding="utf-8") as fp:
        json.dump(_bare(_load("go-boundary-bom.json")), fp)
    pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "not-assessed"
    assert "no golem report and the BOM no cdx:golem properties" in entry["reason"]
