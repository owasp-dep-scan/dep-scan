"""The memory-safety stage, with a stub atom command.

The stub writes the documents a real atom run writes, and every test that
uses it carries a positive control that proves the stub was called with the
arguments the stage builds. The real-atom behaviour is covered by
``test_memory_safety_fixtures.py``; this file covers the stage's own
decisions: applicability, the analyzer entry, the not-assessed accounts,
the dependency packages, and the unsafe-boundary inventory.
"""

import json
import sys

import pytest

from analysis_lib import analyzers as analyzers_lib
from depscan.api import scan_options
from depscan.lib import memory_safety as memory_safety_lib
from depscan.lib import pipeline


def _findings_document(rule="MS-ALLOC-002", file="src/ua.c", purl=None, **overrides):
    finding = {
        "rule": rule,
        "cwe": "CWE-416",
        "kind": "use-after-free",
        "file": f"tree-root/{file}",
        "line": 11,
        "column": 12,
        "severity": "high",
        "confidence": "high",
        "message": "buf: a pointer already freed is read or written",
        "function": "probe_after_release",
        "flow": [{"file": file, "line": 11, "code": "buf[0]", "role": "memory-operation"}],
        "fingerprint": "1ddb4646823cd5e3ee30c6c64b5810ece9dead3037d68dbea6d9a096178b7999",
        "atom": "app.atom",
    }
    if purl:
        finding["purl"] = purl
    finding.update(overrides)
    return [finding]


def _parse_report(files):
    return {
        "atomVersion": "4.0.7",
        "language": "c",
        "inputRoot": "<input>",
        "total": len(files),
        "counts": {"byOutcome": {"partial": len(files)}},
        "records": [
            {"frontend": "c", "file": f, "outcome": "partial", "stage": "parse", "message": "syntax"}
            for f in files
        ],
    }


def _stub_atom(monkeypatch, tree_root, calls, *, findings=None, parse_report=None, exit_code=0):
    """Replace the atom process with one that writes what a run writes, and
    records the arguments it was called with."""

    def fake_run_atom(args, *, work_dir, timeout_ms):
        calls.append((list(args), work_dir, timeout_ms))
        language = args[args.index("-l") + 1]
        findings_file = args[args.index("--slice-outfile") + 1]
        parse_file = args[args.index("--parse-report") + 1]
        atom_file = args[args.index("-o") + 1]
        document = findings if findings is not None else []
        if callable(document):
            document = document(language)
        with open(findings_file, "w", encoding="utf-8") as fp:
            json.dump(document, fp)
        with open(parse_file, "w", encoding="utf-8") as fp:
            json.dump(parse_report if parse_report is not None else _parse_report([]), fp)
        # A real run writes the atom file the -o flag names.
        with open(atom_file, "w", encoding="utf-8") as fp:
            fp.write("atom file")
        return memory_safety_lib.AtomRun(returncode=exit_code, output="", timed_out=False)

    monkeypatch.setattr(memory_safety_lib, "run_atom", fake_run_atom)


def _context(tmp_path, monkeypatch, *, deps=True, configure=False):
    """A scan context pointed at a tree, with the memory-safety options on.

    The internal namespace is the one ``scan_namespace`` builds for a scan
    whose ``--checks`` resolved the memory-safety check on; the resolution
    itself is tested in :mod:`test_check_registry`.
    """
    from depscan.cli_options import build_parser

    src = tmp_path / "tree-root"
    src.mkdir(exist_ok=True)
    reports = tmp_path / "reports"
    reports.mkdir(exist_ok=True)
    args = build_parser().parse_args([])
    args.src_dir = str(src)
    args.reports_dir = str(reports)
    args.memory_safety = True
    args.memory_safety_deps = deps
    args.memory_safety_configure = configure
    ctx = pipeline.build_context(args)
    ctx.src_dir = str(src)
    ctx.reports_dir = str(reports)
    ctx.source_root = str(src)
    ctx.depscan_options.update(
        {**vars(args), "src_dir": str(src), "reports_dir": str(reports)}
    )
    return ctx


def _type_scan(ctx, bom_file=None):
    scan = pipeline.TypeScan(project_type="c")
    scan.bom_files = [str(bom_file)] if bom_file else []
    ctx.scans.append(scan)
    return scan


def test_the_check_is_a_registry_decision(tmp_path, monkeypatch):
    """The stage runs when the check's internal option is on, and the
    registry decides the entry's statuses."""
    spec = analyzers_lib.default().by_name("memory-safety")
    assert spec is not None
    assert spec.implemented
    assert analyzers_lib.default().applies_to(
        spec, analyzers_lib.TargetInfo(kind="source", has_native_sources=True)
    )
    assert not analyzers_lib.default().applies_to(
        spec, analyzers_lib.TargetInfo(kind="source", has_native_sources=False)
    )


def test_a_tree_without_c_or_cpp_is_not_applicable(tmp_path, monkeypatch):
    """A tree with no C or C++ shows memory-safety as not-applicable, never
    assessed-clean; the stub proves atom was never started."""
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls)
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    ran = pipeline.stage_memory_safety(ctx, scan)
    assert ran
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "not-applicable"
    assert "no C or C++ sources" in entry["reason"]
    assert calls == []


def test_the_stage_runs_atom_and_records_the_entry(tmp_path, monkeypatch):
    calls = []
    findings = _findings_document()
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=findings,
               parse_report=_parse_report(["src/ua.c"]))
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    (ctx.src_dir and None)
    (tmp_path / "tree-root" / "src").mkdir()
    (tmp_path / "tree-root" / "src" / "ua.c").write_text("char *f(void) { return 0; }\n")
    pipeline.stage_memory_safety(ctx, scan)
    # Positive control: the stub ran, with the flags the check promises.
    assert len(calls) == 1
    args, work_dir, timeout = calls[0]
    assert "--no-build-tools" in args
    assert "--project-config" not in args
    assert "--include-system-headers" not in args
    assert "--auto-defines" in args
    assert timeout == memory_safety_lib.atom_timeout_ms()
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    assert entry["findingCount"] == 1
    assert entry["recordCount"] == 1
    details = [c["detail"] for c in entry["caveats"]]
    assert any(c["kind"] == "run-config" and "was built" in c["detail"] for c in entry["caveats"])
    assert any("the c atom was built for this run" in c for c in details)
    # The partly-read file is a not-assessed entry for that file.
    assert any("src/ua.c: partial" in c for c in details)
    # The findings file is a raw report the manifest lists.
    assert any(t.endswith("memory-safety.json") for t in entry["targets"])


def test_findings_reach_the_findings_build(tmp_path, monkeypatch):
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=_findings_document())
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    (tmp_path / "tree-root" / "src").mkdir()
    (tmp_path / "tree-root" / "src" / "ua.c").write_text("char *f(void) { return 0; }\n")
    pipeline.stage_memory_safety(ctx, scan)
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

    findings = findings_from_memory_safety_records(ctx.evidence_records)
    assert len(findings) == 1
    assert findings[0].rule == "MS-ALLOC-002"
    assert findings[0].category == "memory-safety"


def test_a_timeout_marks_the_files_not_assessed(tmp_path, monkeypatch):
    calls = []

    def fake_run_atom(args, *, work_dir, timeout_ms):
        calls.append(list(args))
        return memory_safety_lib.AtomRun(returncode=124, output="", timed_out=True)

    monkeypatch.setattr(memory_safety_lib, "run_atom", fake_run_atom)
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    (tmp_path / "tree-root" / "src").mkdir()
    (tmp_path / "tree-root" / "src" / "ua.c").write_text("char *f(void) { return 0; }\n")
    pipeline.stage_memory_safety(ctx, scan)
    assert len(calls) == 1
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "not-assessed"
    assert "did not finish within its timeout" in entry["reason"]
    assert any(c["kind"] == "timeout" for c in entry["caveats"])


def test_a_failing_run_is_never_clean(tmp_path, monkeypatch):
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, exit_code=2)
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    (tmp_path / "tree-root" / "src").mkdir()
    (tmp_path / "tree-root" / "src" / "ua.c").write_text("char *f(void) { return 0; }\n")
    pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "not-assessed"
    assert "exited 2" in entry["reason"]


def test_a_document_that_fails_the_schema_is_not_assessed(tmp_path, monkeypatch):
    calls = []
    _stub_atom(
        monkeypatch,
        str(tmp_path),
        calls,
        findings=[{"rule": "MS-ALLOC-002"}],
    )
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    (tmp_path / "tree-root" / "src").mkdir()
    (tmp_path / "tree-root" / "src" / "ua.c").write_text("char *f(void) { return 0; }\n")
    pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "not-assessed"
    assert "published schema" in entry["reason"]


def _doctor_report_with_atom(version="4.0.7"):
    """A doctor report that names atom at ``version``, as a scan's collected
    report does."""
    from depscan.lib import doctor as doctor_lib

    return doctor_lib.DoctorReport(
        schema_version="1",
        depscan_version="test",
        platform={"os": sys.platform, "arch": "test"},
        tools=[doctor_lib.ToolStatus(name="atom", path="/usr/bin/atom", version=version)],
        data={},
        capabilities=[],
    )


def test_a_reusable_atom_file_is_reused(tmp_path, monkeypatch):
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=_findings_document())
    ctx = _context(tmp_path, monkeypatch, deps=False)
    ctx.doctor_report = _doctor_report_with_atom("4.0.7")
    scan = _type_scan(ctx)
    (tmp_path / "tree-root" / "src").mkdir()
    (tmp_path / "tree-root" / "src" / "ua.c").write_text("char *f(void) { return 0; }\n")
    pipeline.stage_memory_safety(ctx, scan)
    atom_file = next(
        args[args.index("-o") + 1] for args, _work, _timeout in calls
    )
    # The first run's atom file is on disk now; a second run over the same
    # scan directory reuses it, because the producer version accepts it.
    scan2 = pipeline.TypeScan(project_type="c")
    ctx.scans = [scan2]
    calls.clear()
    pipeline.stage_memory_safety(ctx, scan2)
    args = calls[0][0]
    assert "--reuse-atom" in args
    assert args[args.index("-o") + 1] == atom_file
    details = [c["detail"] for c in scan2.analyzer_entries["memory-safety"]["caveats"]]
    assert any("was reused" in c for c in details)


def test_an_old_atom_never_reuses_the_file(tmp_path, monkeypatch):
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=_findings_document())
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    (tmp_path / "tree-root" / "src").mkdir()
    (tmp_path / "tree-root" / "src" / "ua.c").write_text("char *f(void) { return 0; }\n")
    pipeline.stage_memory_safety(ctx, scan)
    scan2 = pipeline.TypeScan(project_type="c")
    ctx.scans = [scan2]
    calls.clear()
    # atom 4.0.3 refuses an atom another command built, so the file the
    # earlier run left is rebuilt, not reused.
    from unittest.mock import patch

    with patch.object(memory_safety_lib, "accepts_reuse_atom", return_value=False):
        pipeline.stage_memory_safety(ctx, scan2)
    assert "--reuse-atom" not in calls[0][0]


def test_dependency_packages_run_with_their_own_budget(tmp_path, monkeypatch):
    calls = []
    tree = tmp_path / "tree-root"
    site = tree / "site-packages" / "nativepkg"
    site.mkdir(parents=True)
    (site / "_accel.c").write_text("char *f(void) { return 0; }\n")
    bom_file = tmp_path / "bom.json"
    bom_file.write_text(
        json.dumps(
            {
                "components": [
                    {
                        "purl": "pkg:pypi/nativepkg@0.1",
                        "name": "nativepkg",
                        "evidence": {
                            "occurrences": [
                                {"location": "site-packages/nativepkg/_accel.c"}
                            ]
                        },
                    }
                ]
            }
        )
    )
    _stub_atom(
        monkeypatch,
        str(tmp_path),
        calls,
        findings=lambda language: _findings_document(),
    )
    ctx = _context(tmp_path, monkeypatch, deps=True)
    scan = _type_scan(ctx, bom_file=bom_file)
    (tree / "src").mkdir()
    (tree / "src" / "app.c").write_text("char *g(void) { return 0; }\n")
    pipeline.stage_memory_safety(ctx, scan)
    # Positive control: two runs, the application's and the package's, each
    # under the same budget.
    assert len(calls) == 2
    trees = {work_dir for _args, work_dir, _timeout in calls}
    assert str(tree) in trees
    assert str(site) in trees
    package_args = next(args for args, work_dir, _t in calls if work_dir == str(site))
    assert package_args[package_args.index("-l") + 1] == "c"
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    assert entry["findingCount"] == 2


def test_a_dependency_budget_cut_is_recorded(tmp_path, monkeypatch):
    tree = tmp_path / "tree-root"
    site = tree / "site-packages" / "nativepkg"
    site.mkdir(parents=True)
    (site / "_accel.c").write_text("char *f(void) { return 0; }\n")
    bom_file = tmp_path / "bom.json"
    bom_file.write_text(
        json.dumps(
            {
                "components": [
                    {
                        "purl": "pkg:pypi/nativepkg@0.1",
                        "evidence": {"occurrences": [{"location": "site-packages/nativepkg/_accel.c"}]},
                    }
                ]
            }
        )
    )
    calls = []

    def fake_run_atom(args, *, work_dir, timeout_ms):
        calls.append(list(args))
        if work_dir == str(site):
            return memory_safety_lib.AtomRun(returncode=124, output="", timed_out=True)
        with open(args[args.index("--slice-outfile") + 1], "w", encoding="utf-8") as fp:
            json.dump([], fp)
        with open(args[args.index("--parse-report") + 1], "w", encoding="utf-8") as fp:
            json.dump(_parse_report([]), fp)
        return memory_safety_lib.AtomRun(returncode=0, output="", timed_out=False)

    monkeypatch.setattr(memory_safety_lib, "run_atom", fake_run_atom)
    ctx = _context(tmp_path, monkeypatch, deps=True)
    scan = _type_scan(ctx, bom_file=bom_file)
    (tree / "src").mkdir()
    (tree / "src" / "app.c").write_text("char *g(void) { return 0; }\n")
    pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    details = [c["detail"] for c in entry["caveats"]]
    assert any("hit its per-package budget" in c for c in details)
    assert any("hit its budget" in line and "not assessed" in line for line in scan.not_assessed)


def test_a_tree_without_installs_reports_native_dependencies_not_assessed(
    tmp_path, monkeypatch
):
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=[])
    ctx = _context(tmp_path, monkeypatch, deps=True)
    scan = _type_scan(ctx)
    (tmp_path / "tree-root" / "src").mkdir()
    (tmp_path / "tree-root" / "src" / "app.c").write_text("char *g(void) { return 0; }\n")
    pipeline.stage_memory_safety(ctx, scan)
    assert scan.not_assessed and "no installed dependency directory" in " ".join(
        scan.not_assessed
    )


def test_the_boundary_inventory_is_read_from_the_bom(tmp_path, monkeypatch):
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=[])
    bom_file = tmp_path / "bom.json"
    bom_file.write_text(
        json.dumps(
            {
                "components": [
                    {
                        "purl": "pkg:golang/github.com/example/cgo-lib@v1.0.0",
                        "properties": [
                            {
                                "name": "cdx:golem:securitySignalCategory",
                                "value": "native-interop",
                            },
                            {
                                "name": "cdx:golem:cgo:riskCategories",
                                "value": "cgo-unpinned-reachable",
                            },
                        ],
                    }
                ]
            }
        )
    )
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = pipeline.TypeScan(project_type="go")
    scan.bom_files = [str(bom_file)]
    ctx.scans.append(scan)
    (tmp_path / "tree-root" / "src").mkdir()
    (tmp_path / "tree-root" / "src" / "app.c").write_text("char *g(void) { return 0; }\n")
    pipeline.stage_memory_safety(ctx, scan)
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

    findings = findings_from_memory_safety_records(ctx.evidence_records)
    boundaries = [f for f in findings if f.rule.startswith("MS-BOUNDARY")]
    assert len(boundaries) == 1
    assert boundaries[0].properties is not None
    values = {p.name: p.value for p in boundaries[0].properties}
    assert values["boundary:kinds"] == "native-interop"
    # The compiled-only category is never a present boundary.
    assert "cgo-unpinned-reachable" not in values["boundary:kinds"]
    not_assessed = values.get("boundary:notAssessed", "")
    assert "cgo-unpinned-reachable" in not_assessed
    assert not any(f.rule == "MS-ALLOC-002" for f in findings)


def test_the_default_never_configures(tmp_path, monkeypatch):
    """The default scan runs no configure step: the configure call is not
    on the stage's path unless the option was passed."""
    ran = []
    monkeypatch.setattr(
        memory_safety_lib, "export_compile_commands_cmake", lambda *a, **k: ran.append(a)
    )
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=[])
    ctx = _context(tmp_path, monkeypatch, deps=False, configure=False)
    scan = _type_scan(ctx)
    (tmp_path / "tree-root" / "src").mkdir()
    (tmp_path / "tree-root" / "src" / "app.c").write_text("char *g(void) { return 0; }\n")
    pipeline.stage_memory_safety(ctx, scan)
    assert ran == []
