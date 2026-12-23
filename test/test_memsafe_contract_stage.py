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


def _crate(name, extra=""):
    return f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n{extra}'


def _write(root, files):
    for name, text in files.items():
        path = root.joinpath(*name.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def test_every_crate_is_found_once(tmp_path):
    """A workspace reads its members, so only the crates no run covers get
    one of their own; dependencies and excluded directories get none."""
    from depscan.lib.exclusions import ExclusionSet
    from depscan.lib.memory_safety import find_rust_crates

    _write(
        tmp_path,
        {
            "ws/Cargo.toml": '[workspace]\nmembers = ["a"]\nexclude = ["left-out"]\n',
            "ws/a/Cargo.toml": _crate("a"),
            "ws/left-out/Cargo.toml": _crate("left-out"),
            "ws/fuzz/Cargo.toml": _crate("fuzz", "[workspace]\n"),
            "plain/Cargo.toml": _crate("plain"),
            "plain/tools/Cargo.toml": _crate("tools"),
            "plain/third_party/dep/Cargo.toml": _crate("dep"),
            "plain/third_party/dep/.cargo-checksum.json": "{}",
            "plain/target/package/x/Cargo.toml": _crate("x"),
            "broken/Cargo.toml": "not toml [",
        },
    )

    def names(exclusions=None):
        found = find_rust_crates(str(tmp_path), exclusions)
        return [os.path.relpath(path, tmp_path).replace(os.sep, "/") for path in found]

    expected = ["broken", "plain", "plain/tools", "ws", "ws/fuzz", "ws/left-out"]
    assert names() == expected
    assert names(ExclusionSet.from_patterns(["plain/**"])) == [
        n for n in expected if "plain" not in n
    ]


def _nested_crates(tmp_path, monkeypatch, outcomes):
    """The stage over a tree with the crates ``bindings/rust`` and ``tui``
    and no manifest at its root. ``outcomes`` gives a crate's findings, or
    the text its failed run printed."""
    from depscan.lib import pipeline
    from xbom_lib import rusi as rusi_mod

    calls = []

    def fake_pass(src_dir, out_path, **kwargs):
        relative = os.path.relpath(src_dir, ctx.src_dir).replace(os.sep, "/")
        calls.append(relative)
        with open(os.path.join(src_dir, "Cargo.lock"), "a", encoding="utf-8") as fp:
            fp.write("# cargo was here\n")
        outcome = outcomes[relative]
        if isinstance(outcome, str):
            return rusi_mod.RusiResult(success=False, command_output=outcome)
        with open(out_path, "w", encoding="utf-8") as fp:
            json.dump(outcome, fp)
        return rusi_mod.RusiResult(success=True, report_path=out_path)

    monkeypatch.setattr(rusi_mod, "run_rusi_memory_safety", fake_pass)
    ctx, scan = _stage_context(tmp_path, "universal", _bom())
    root = tmp_path / "tree-root"
    _write(
        root,
        {
            "bindings/rust/Cargo.toml": _crate("one"),
            "bindings/rust/src/lib.rs": "",
            "tui/Cargo.toml": _crate("two"),
            "tui/Cargo.lock": "",
            "tui/src/lib.rs": "",
        },
    )
    assert pipeline.stage_memory_safety(ctx, scan)
    assert calls == ["bindings/rust", "tui"]
    return ctx, scan, root


def test_nested_crates_each_get_a_pass_and_name_their_files_from_the_tree(tmp_path, monkeypatch):
    findings = _load("rusi-findings.json")
    ctx, scan, root = _nested_crates(
        tmp_path, monkeypatch, {"bindings/rust": findings, "tui": findings}
    )
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    assert [(run["directory"], run["status"]) for run in entry["run"]["pluginRuns"]] == [
        ("bindings/rust", "completed"),
        ("tui", "completed"),
    ]
    # The same defect in both crates is two findings, each at its own file.
    located = {
        (place.file, place.line)
        for f in _findings(ctx.evidence_records)
        for place in f.locations or []
    }
    assert located == {
        (f"{crate}/src/lib.rs", line) for crate in ("bindings/rust", "tui") for line in (24, 49)
    }
    # The document a later reader finds is the merged one.
    stored = root.parent / "reports" / entry["run"]["pluginRuns"][0]["findings"]
    documents = json.loads(stored.read_text())
    assert len(documents) == 4
    assert documents[0]["flow"][0]["file"] == "bindings/rust/src/lib.rs"
    # The lock file cargo wrote is gone, and the one the tree had stays.
    assert not (root / "bindings/rust/Cargo.lock").exists()
    assert (root / "tui/Cargo.lock").exists()
    assert any("2 crates are not assessed" in reason for reason in scan.not_assessed)


def test_a_crate_that_fails_is_named_beside_the_findings_of_the_others(tmp_path, monkeypatch):
    _ctx, scan, _root = _nested_crates(
        tmp_path,
        monkeypatch,
        {"bindings/rust": "no network", "tui": _load("rusi-findings.json")},
    )
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed" and entry["findingCount"] == 2
    assert [run["status"] for run in entry["run"]["pluginRuns"]] == ["failed", "completed"]
    statement = (
        "rusi memory-safety: the pass on bindings/rust failed (no network); "
        "its findings are not assessed"
    )
    assert statement in scan.not_assessed
    assert statement in [caveat["detail"] for caveat in entry["caveats"]]


def test_a_path_dependency_two_runs_read_is_reported_once(tmp_path, monkeypatch):
    """rusi names a file outside the crate it ran on by its full path."""
    finding = _load("rusi-findings.json")[0]
    outside = os.path.realpath(tmp_path / "tree-root" / "tui" / "src" / "lib.rs")
    ctx, _scan, _root = _nested_crates(
        tmp_path,
        monkeypatch,
        {"bindings/rust": [{**finding, "file": outside}], "tui": [finding]},
    )
    findings = _findings(ctx.evidence_records)
    assert [place.file for f in findings for place in f.locations or []] == ["tui/src/lib.rs"]


def test_rust_sources_without_a_manifest_say_so(tmp_path):
    from depscan.lib import pipeline

    ctx, scan = _stage_context(tmp_path, "universal", _bom(), src_files=["docs/sample.rs"])
    assert pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "not-assessed"
    assert "no Cargo.toml" in entry["reason"]


def _kotlin_scan(tmp_path, monkeypatch, outcome, project_type="universal", source="src/Native.kt"):
    """A whole scan of a Kotlin tree whose BOM lists no component, with a
    kosi that writes ``outcome``, or fails and prints it."""
    from depscan import api
    from depscan.lib import pipeline
    from xbom_lib import kosi as kosi_mod

    calls = []

    def fake_kosi(src_dir, out_path, *, backend, **kwargs):
        calls.append(backend)
        if isinstance(outcome, str):
            return kosi_mod.KosiResult(command_output=outcome, backend=backend)
        with open(out_path, "w", encoding="utf-8") as fp:
            json.dump(outcome, fp)
        return kosi_mod.KosiResult(success=True, report_path=out_path, backend=backend)

    def fake_boms(ctx, scan):
        bom_file = os.path.join(ctx.reports_dir, f"sbom-{scan.project_type}.cdx.json")
        with open(bom_file, "w", encoding="utf-8") as fp:
            json.dump(_bom(), fp)
        scan.bom_files = [bom_file]
        scan.bom_file = bom_file
        return True

    monkeypatch.setattr(kosi_mod, "run_kosi", fake_kosi)
    monkeypatch.setattr(pipeline, "_produce_boms", fake_boms)
    monkeypatch.setattr(pipeline, "stage_database", lambda ctx: None)
    src = tmp_path / "app"
    _write(src, {source: "external fun hash(): Int\n", "build.gradle.kts": ""})
    reports = tmp_path / "reports"
    options = api.scan_options(
        src_dir_image=str(src),
        reports_dir=str(reports),
        project_type=[project_type],
        reachability_analyzer="off",
        no_banner=True,
    )
    options.memory_safety = True
    result = api.scan(options, render=False)
    manifest = result.manifest or {}
    (entry,) = [e for e in manifest["analyzers"] if e["name"] == "memory-safety"]
    findings_file = reports / "depscan.findings.json"
    findings = (
        json.loads(findings_file.read_text())["findings"] if findings_file.exists() else None
    )
    return calls, entry, findings


def test_a_kotlin_tree_without_packages_gets_kosi_s_check(tmp_path, monkeypatch):
    calls, entry, findings = _kotlin_scan(tmp_path, monkeypatch, _load("kosi-report.json"))
    assert calls == ["resolved"]
    assert entry["status"] == "completed"
    (run,) = entry["run"]["pluginRuns"]
    assert (run["producer"], run["status"]) == ("kosi", "completed")
    assert run["findings"] == "analysis/kosi/universal/root/kosi.json"
    assert {"KOSI-MS-JNI-001", "KOSI-MS-JNI-002"} <= {f["rule"] for f in findings or []}


def test_a_clean_kosi_run_is_a_completed_check(tmp_path, monkeypatch):
    report = _load("kosi-report.json")
    report["memorySafetyFindings"] = []
    for section in ("nativeInterop", "securitySignals", "usages", "imports"):
        if section in report:
            report[section] = []
    _calls, entry, findings = _kotlin_scan(tmp_path, monkeypatch, report)
    assert entry["status"] == "completed"
    assert findings == []


def test_a_kosi_run_that_fails_states_its_reason(tmp_path, monkeypatch):
    output = "WARNING: jvm internals\nkosi: the analysis session could not be created\n"
    _calls, entry, findings = _kotlin_scan(tmp_path, monkeypatch, output)
    assert entry["status"] == "not-assessed"
    assert "the pass failed (kosi: the analysis session could not be created)" in entry["reason"]
    assert "jvm internals" not in entry["reason"]
    assert findings is None


def test_kosi_stays_out_of_a_tree_or_type_that_is_not_kotlin(tmp_path, monkeypatch):
    for case, options in enumerate(({"source": "src/Main.java"}, {"project_type": "python"})):
        calls, entry, _findings_list = _kotlin_scan(
            tmp_path / str(case), monkeypatch, _load("kosi-report.json"), **options
        )
        assert calls == []
        assert entry["status"] == "not-applicable"
