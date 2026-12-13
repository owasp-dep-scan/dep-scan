"""The plugins' memory-safety findings through the memory-safety stage.

The recorded documents are the real runs described in
``test_memsafe_contract_adapter.py``; this file is about the stage wiring:
where the reports are read from, what the stage runs itself, and what it
states when a run did not happen.
"""

import json
import os


_HERE = os.path.dirname(os.path.abspath(__file__))
_DATA = os.path.join(_HERE, "data", "memsafe-contract")


def _load(name):
    with open(os.path.join(_DATA, name), encoding="utf-8") as fp:
        return json.load(fp)


def _bom(*components):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "app", "bom-ref": "root"}},
        "components": list(components),
    }


def _stage_context(tmp_path, project_type, bom, reports=(), *, src_files=()):
    """A scan context whose one type scan carries ``bom`` and whose reports
    sit at ``(relative path, document)`` under the reports directory."""
    from depscan.cli_options import build_parser
    from depscan.lib import pipeline

    src = tmp_path / "tree-root"
    src.mkdir(parents=True)
    for name in src_files:
        (src / name).parent.mkdir(parents=True, exist_ok=True)
        (src / name).write_text("fn main() {}\n" if name.endswith(".rs") else "package main\n")
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    bom_file = reports_dir / "sbom.cdx.json"
    bom_file.write_text(json.dumps(bom))
    for relative, document in reports:
        target = reports_dir.joinpath(*relative.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(document))
    args = build_parser().parse_args([])
    args.src_dir = str(src)
    args.reports_dir = str(reports_dir)
    args.memory_safety = True
    args.memory_safety_deps = False
    ctx = pipeline.build_context(args)
    ctx.src_dir = str(src)
    ctx.reports_dir = str(reports_dir)
    ctx.source_root = str(src)
    ctx.depscan_options.update(
        {**vars(args), "src_dir": str(src), "reports_dir": str(reports_dir)}
    )
    scan = pipeline.TypeScan(project_type=project_type)
    scan.bom_files = [str(bom_file)]
    ctx.scans.append(scan)
    return ctx, scan


def _findings(records):
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

    return findings_from_memory_safety_records(records)


def test_the_recorded_plugin_reports_become_findings_with_their_fingerprints(tmp_path):
    from depscan.lib import pipeline

    ctx, scan = _stage_context(
        tmp_path,
        "universal",
        _bom(
            {
                "type": "library",
                "name": "native-dep",
                "purl": "pkg:golang/example.com/native-dep@1.0.0",
            }
        ),
        reports=[
            ("analysis/golem/universal/root/golem.json", _load("golem-report.json")),
            ("analysis/kosi/universal/root/kosi.json", _load("kosi-report.json")),
        ],
    )
    assert pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    findings = _findings(ctx.evidence_records)
    rules = sorted({f.rule for f in findings if f.producer.name in ("rusi", "golem", "kosi")})
    assert rules == ["GOLEM-MS-CGO-002", "KOSI-MS-JNI-001", "KOSI-MS-JNI-002"]
    golem = next(f for f in findings if f.rule == "GOLEM-MS-CGO-002")
    assert golem.producer.name == "golem"
    assert golem.evidence == ["golem/memorySafety/v1=3aaa4eed246d9cdb"]
    assert golem.cwes == [415]
    assert golem.locations and golem.locations[0].file == "main.go"
    assert golem.locations and golem.locations[0].line == 13
    kosi = next(f for f in findings if f.rule == "KOSI-MS-JNI-001")
    assert kosi.components == ["pkg:generic/memsafe-jni@unspecified"]
    assert kosi.evidence == ["kosi/memorySafety/v1=a0324c43632e069a"]


def test_the_findings_name_the_version_the_doctor_read(tmp_path):
    """A plugin's report names no version of the tool that wrote it, so the
    producer block takes the version from the doctor report; a version the
    doctor could not read stays ``unknown``."""
    from depscan.lib import pipeline
    from depscan.lib.doctor import DoctorReport, ToolStatus

    ctx, scan = _stage_context(
        tmp_path,
        "universal",
        _bom(
            {
                "type": "library",
                "name": "native-dep",
                "purl": "pkg:golang/example.com/native-dep@1.0.0",
            }
        ),
        reports=[
            ("analysis/golem/universal/root/golem.json", _load("golem-report.json")),
            ("analysis/kosi/universal/root/kosi.json", _load("kosi-report.json")),
        ],
    )
    ctx.doctor_report = DoctorReport(
        schema_version="1",
        depscan_version="test",
        platform={},
        tools=[
            ToolStatus(name="kosi", version="4.5.0"),
            ToolStatus(name="golem", version=None),
        ],
        data={},
        capabilities=[],
    )
    assert pipeline.stage_memory_safety(ctx, scan)
    findings = _findings(ctx.evidence_records)
    kosi = [f for f in findings if f.producer.name == "kosi"]
    assert kosi, "the kosi report's findings are among the stage's"
    assert {f.producer.version for f in kosi} == {"4.5.0"}
    golem = [f for f in findings if f.producer.name == "golem"]
    assert golem, "the golem report's findings are among the stage's"
    assert {f.producer.version for f in golem} == {"unknown"}


def test_the_stage_runs_rusi_s_memory_safety_pass_on_a_rust_tree(tmp_path, monkeypatch):
    from depscan.lib import pipeline
    from xbom_lib import rusi as rusi_mod

    seen = {}

    def fake_pass(src_dir, out_path, **kwargs):
        seen["src_dir"] = src_dir
        seen["kwargs"] = kwargs
        with open(out_path, "w", encoding="utf-8") as fp:
            json.dump(_load("rusi-findings.json"), fp)
        return rusi_mod.RusiResult(success=True, report_path=out_path)

    monkeypatch.setattr(rusi_mod, "run_rusi_memory_safety", fake_pass)
    monkeypatch.setattr(
        "depscan.lib.pipeline.memory_safety_lib.has_rust_sources", lambda tree: True
    )
    ctx, scan = _stage_context(
        tmp_path,
        "rust",
        _bom({"type": "library", "name": "shared", "purl": "pkg:cargo/shared@1.0.0"}),
        src_files=["Cargo.toml", "src/lib.rs"],
    )
    assert pipeline.stage_memory_safety(ctx, scan)
    # The stub was called with the stable backend, never the compiler one.
    assert seen["kwargs"]["min_confidence"] == "medium"
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    run = entry["run"]["pluginRuns"][0]
    assert run["producer"] == "rusi"
    assert run["backend"] == "stable"
    findings = _findings(ctx.evidence_records)
    rusi = [f for f in findings if f.producer.name == "rusi"]
    assert {f.rule for f in rusi} == {"RUSI-MS-SEND-001"}
    assert all(f.evidence and f.evidence[0].startswith("rusi/memorySafety/v1=") for f in rusi)
    assert all(f.confidence == "low" for f in rusi)


def test_a_skipped_rusi_pass_is_a_not_assessed_entry(tmp_path, monkeypatch):
    from depscan.lib import pipeline
    from xbom_lib import rusi as rusi_mod

    called = []

    def fake_pass(src_dir, out_path, **kwargs):
        called.append(src_dir)
        return rusi_mod.RusiResult(
            success=False, skipped=True, command_output="rusi binary not found"
        )

    monkeypatch.setattr(rusi_mod, "run_rusi_memory_safety", fake_pass)
    monkeypatch.setattr(
        "depscan.lib.pipeline.memory_safety_lib.has_rust_sources", lambda tree: True
    )
    ctx, scan = _stage_context(
        tmp_path,
        "rust",
        _bom({"type": "library", "name": "shared", "purl": "pkg:cargo/shared@1.0.0"}),
        src_files=["Cargo.toml"],
    )
    assert pipeline.stage_memory_safety(ctx, scan)
    assert called, "the rusi pass must be attempted on a tree with Rust sources"
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "not-assessed"
    assert any(
        "rusi memory-safety: the pass was skipped" in reason for reason in scan.not_assessed
    )


def test_a_kosi_syntax_tier_report_states_its_passes(tmp_path):
    from depscan.lib import pipeline

    kosi = _load("kosi-report.json")
    kosi["options"]["backend"] = "syntax"
    kosi["memorySafetyFindings"] = []
    ctx, scan = _stage_context(
        tmp_path,
        "kotlin",
        _bom({"type": "library", "name": "app", "purl": "pkg:maven/example/app@1.0.0"}),
        reports=[("analysis/kosi/kotlin/root/kosi.json", kosi)],
    )
    assert pipeline.stage_memory_safety(ctx, scan)
    assert any(
        "kosi memory-safety: kosi's syntax tier does not run the memory-safety passes" in reason
        for reason in scan.not_assessed
    )


def test_bom_properties_without_a_report_name_the_missing_report(tmp_path):
    from depscan.lib import pipeline

    bom = _bom(
        {
            "type": "library",
            "name": "native-dep",
            "purl": "pkg:golang/example.com/native-dep@1.0.0",
        }
    )
    bom["components"][0]["properties"] = [
        {"name": "cdx:golem:memorySafety:findingCount", "value": "2"}
    ]
    ctx, scan = _stage_context(tmp_path, "go", bom)
    assert pipeline.stage_memory_safety(ctx, scan)
    assert any(
        "the BOM's properties say golem ran its memory-safety pass" in reason
        for reason in scan.not_assessed
    )


def test_two_types_of_one_tree_run_the_rusi_pass_once(tmp_path, monkeypatch):
    from depscan.lib import pipeline
    from xbom_lib import rusi as rusi_mod

    called = []

    def fake_pass(src_dir, out_path, **kwargs):
        called.append(out_path)
        with open(out_path, "w", encoding="utf-8") as fp:
            json.dump(_load("rusi-findings.json"), fp)
        return rusi_mod.RusiResult(success=True, report_path=out_path)

    monkeypatch.setattr(rusi_mod, "run_rusi_memory_safety", fake_pass)
    monkeypatch.setattr(
        "depscan.lib.pipeline.memory_safety_lib.has_rust_sources", lambda tree: True
    )
    ctx, first = _stage_context(
        tmp_path,
        "rust",
        _bom({"type": "library", "name": "shared", "purl": "pkg:cargo/shared@1.0.0"}),
        src_files=["Cargo.toml"],
    )
    second = pipeline.TypeScan(project_type="go")
    second.bom_files = list(first.bom_files)
    ctx.scans.append(second)
    assert pipeline.stage_memory_safety(ctx, first)
    assert pipeline.stage_memory_safety(ctx, second)
    assert len(called) == 1, called
    assert len(_findings(ctx.evidence_records)) == 2

    # The second entry names where the tree's rusi findings went; the first,
    # which ran the pass, does not.
    def rusi_notes(scan):
        entry = scan.analyzer_entries.get("memory-safety") or {}
        return [
            c["detail"]
            for c in entry.get("caveats") or []
            if "pass over this tree ran once" in c.get("detail", "")
        ]

    assert rusi_notes(second) == [
        "rusi's memory-safety pass over this tree ran once, for the rust type; "
        "its findings and statements are that type's"
    ]
    assert rusi_notes(first) == []


def test_a_stable_backend_run_states_that_the_compiler_rules_did_not_run(tmp_path, monkeypatch):
    """A crate the stable backend found nothing in is not a crate the rules
    that need the compiler backend passed: the entry says so beside the
    findings, and a rusi that lists its skipped rules says which instead."""
    from depscan.lib import pipeline
    from xbom_lib import rusi as rusi_mod

    def fake_pass(src_dir, out_path, **kwargs):
        with open(out_path, "w", encoding="utf-8") as fp:
            json.dump(_load("rusi-findings.json"), fp)
        return rusi_mod.RusiResult(success=True, report_path=out_path)

    monkeypatch.setattr(rusi_mod, "run_rusi_memory_safety", fake_pass)
    monkeypatch.setattr(
        "depscan.lib.pipeline.memory_safety_lib.has_rust_sources", lambda tree: True
    )
    ctx, scan = _stage_context(
        tmp_path,
        "rust",
        _bom({"type": "library", "name": "shared", "purl": "pkg:cargo/shared@1.0.0"}),
        src_files=["Cargo.toml"],
    )
    assert pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    details = [c["detail"] for c in entry["caveats"] if c["kind"] == "coverage-gap"]
    assert any("stable backend ran" in detail for detail in details), details
    assert any("stable backend ran" in line for line in scan.not_assessed)


def test_a_failed_rusi_pass_is_a_caveat_of_an_entry_that_read_other_records(tmp_path, monkeypatch):
    from depscan.lib import pipeline
    from xbom_lib import rusi as rusi_mod

    monkeypatch.setattr(
        rusi_mod,
        "run_rusi_memory_safety",
        lambda *a, **k: rusi_mod.RusiResult(success=False, command_output="boom"),
    )
    monkeypatch.setattr(
        "depscan.lib.pipeline.memory_safety_lib.has_rust_sources", lambda tree: True
    )
    ctx, scan = _stage_context(
        tmp_path,
        "universal",
        _bom(
            {
                "type": "library",
                "name": "native-dep",
                "purl": "pkg:golang/example.com/native-dep@1.0.0",
            }
        ),
        reports=[("analysis/golem/universal/root/golem.json", _load("golem-report.json"))],
        src_files=["Cargo.toml"],
    )
    assert pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    assert entry["recordCount"] > 0
    details = [c["detail"] for c in entry["caveats"] if c["kind"] == "coverage-gap"]
    assert any("the pass failed (boom)" in detail for detail in details), details
