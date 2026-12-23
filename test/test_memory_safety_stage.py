"""The memory-safety stage, with a stub atom command.

The stub writes the documents a real atom run writes, and every test that
uses it carries a positive control that proves the stub was called with the
arguments the stage builds. The real-atom behaviour is covered by
``test_memory_safety_fixtures.py``; this file covers the stage's own
decisions: applicability, one run per tree, the cdxgen atom reuse, the
analyzer entry and its ``run`` object, the not-assessed accounts, the
dependency packages and their budgets, and the unsafe-boundary inventory.
"""

import json
import os
import time

import pytest
from jsonschema import Draft202012Validator

from analysis_lib import analyzers as analyzers_lib
from analysis_lib.findings import schemas as schemas_lib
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


def _parse_report(files, units=None):
    report = {
        "atomVersion": "4.0.7",
        "language": "c",
        "inputRoot": "<input>",
        "total": len(files),
        "counts": {"byOutcome": {"partial": len(files)}},
        "records": [
            {
                "frontend": "c",
                "file": f,
                "outcome": "partial",
                "stage": "parse",
                "message": "syntax",
            }
            for f in files
        ],
    }
    if units is not None:
        report["units"] = units
    return report


def _tree_of(args):
    return args[-1]


def _json_calls(calls):
    return [
        call
        for call in calls
        if call[0][0] == "memory-safety" and call[0][call[0].index("--format") + 1] == "json"
    ]


def _stub_atom(
    monkeypatch,
    tree_root,
    calls,
    *,
    findings=None,
    parse_report=None,
    exit_code=0,
    output="",
    outcome=None,
):
    """Replace the atom process with one that writes what a run writes, and
    records the arguments it was called with. ``outcome`` decides a run's
    (exit code, timed out) from its arguments when given."""

    def fake_run_atom(args, *, work_dir, timeout_ms):
        calls.append((list(args), work_dir, timeout_ms))
        if outcome is not None:
            code, timed_out = outcome(args)
            if code != 0 or timed_out:
                return memory_safety_lib.AtomRun(returncode=code, output="", timed_out=timed_out)
        if args[0] == "usages":
            # The usages run over the atom file the first run built. The
            # stub states no calls: the real slices are the fixtures of
            # test_memory_safety_bare_tree.py.
            with open(args[args.index("-s") + 1], "w", encoding="utf-8") as fp:
                json.dump({"objectSlices": [], "userDefinedTypes": []}, fp)
            with open(args[args.index("--also-callsites") + 1], "w", encoding="utf-8") as fp:
                json.dump({"callsites": []}, fp)
            return memory_safety_lib.AtomRun(returncode=0, output="", timed_out=False)
        language = args[args.index("-l") + 1]
        output_format = args[args.index("--format") + 1]
        out_file = args[args.index("--slice-outfile") + 1]
        atom_file = args[args.index("-o") + 1]
        if output_format == "sarif":
            with open(out_file, "w", encoding="utf-8") as fp:
                json.dump({"version": "2.1.0", "runs": []}, fp)
            return memory_safety_lib.AtomRun(returncode=exit_code, output="", timed_out=False)
        document = findings if findings is not None else []
        if callable(document):
            document = document(language, args)
        with open(out_file, "w", encoding="utf-8") as fp:
            json.dump(document, fp)
        parse_file = args[args.index("--parse-report") + 1]
        with open(parse_file, "w", encoding="utf-8") as fp:
            json.dump(parse_report if parse_report is not None else _parse_report([]), fp)
        if "--reuse-atom" not in args:
            # A real build writes the atom file the -o flag names.
            with open(atom_file, "w", encoding="utf-8") as fp:
                fp.write("atom file")
        return memory_safety_lib.AtomRun(returncode=exit_code, output=output, timed_out=False)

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
    args.src_dir_image = str(src)
    args.reports_dir = str(reports)
    args.memory_safety = True
    args.memory_safety_deps = deps
    args.memory_safety_configure = configure
    ctx = pipeline.build_context(args)
    ctx.src_dir = str(src)
    ctx.reports_dir = str(reports)
    ctx.source_root = str(src)
    ctx.chen_dirs_before = set()
    ctx.depscan_options.update({**vars(args), "src_dir": str(src), "reports_dir": str(reports)})
    return ctx


def _type_scan(ctx, bom_file=None, project_type="c"):
    scan = pipeline.TypeScan(project_type=project_type)
    scan.bom_files = [str(bom_file)] if bom_file else []
    ctx.scans.append(scan)
    return scan


def _c_tree(tmp_path, name="ua.c"):
    (tmp_path / "tree-root" / "src").mkdir(parents=True, exist_ok=True)
    (tmp_path / "tree-root" / "src" / name).write_text("char *f(void) { return 0; }\n")


def _validate_entry(entry):
    """The analyzer entry validates against the manifest schema's analyzer
    definition, ``run`` object included."""
    validator = Draft202012Validator(
        {"$ref": "depscan-manifest.schema.json#/$defs/analyzer"},
        registry=schemas_lib.referencing_registry(),
    )
    errors = list(validator.iter_errors(entry))
    assert not errors, [error.message for error in errors]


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
    # A binary target applies whatever sources it holds: its memory-safety
    # findings are the documents blint's pipeline wrote, and atom never
    # runs for it.
    binary = analyzers_lib.TargetInfo(kind="binary")
    assert analyzers_lib.default().applies_to(spec, binary)
    assert not analyzers_lib.memory_safety_reads_sources(binary)
    assert analyzers_lib.memory_safety_reads_sources(
        analyzers_lib.TargetInfo(kind="source", has_native_sources=False)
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
    _stub_atom(
        monkeypatch,
        str(tmp_path),
        calls,
        findings=findings,
        parse_report=_parse_report(
            ["src/ua.c"],
            units={
                "total": 1,
                "records": [
                    {"frontend": "c", "file": "src/ua.c", "includeDirectories": ["/usr/include"]}
                ],
            },
        ),
        output="MemoryApiPass: memory-api profiles: glib\nMacro census: CONFIG_X\n",
    )
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    _c_tree(tmp_path)
    pipeline.stage_memory_safety(ctx, scan)
    # Positive control: the stub ran, with the flags the check promises:
    # one analysis run and one SARIF render of the same atom file.
    json_runs = _json_calls(calls)
    assert len(json_runs) == 1
    args, work_dir, timeout = json_runs[0]
    reports = str(tmp_path / "reports")
    assert "--no-build-tools" in args
    assert "--project-config" not in args
    assert "--include-system-headers" not in args
    assert "--auto-defines" in args
    assert args[args.index("--cache-dir") + 1].startswith(reports)
    assert args[args.index("--bom-file") + 1].startswith(reports)
    assert work_dir.startswith(reports)
    assert timeout == memory_safety_lib.atom_timeout_ms()
    sarif_runs = [
        call for call in calls if call[0][0] == "memory-safety" and call not in json_runs
    ]
    assert len(sarif_runs) == 1
    assert "--reuse-atom" in sarif_runs[0][0]
    assert sarif_runs[0][0][sarif_runs[0][0].index("-o") + 1] == args[args.index("-o") + 1]
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    assert entry["findingCount"] == 1
    assert entry["recordCount"] == 1
    # The caveats state limitations only; how the run was configured is the
    # run object.
    assert {c["kind"] for c in entry["caveats"]} == {"coverage-gap"}
    assert any("src/ua.c: partial" in c["detail"] for c in entry["caveats"])
    atom_run = entry["run"]["atomRuns"][0]
    assert atom_run["atom"] == "built"
    assert atom_run["status"] == "completed"
    assert atom_run["language"] == "c"
    assert atom_run["profiles"] == "glib"
    assert atom_run["defines"] == "CONFIG_X"
    assert atom_run["inputName"] == "tree-root"
    assert atom_run["sarif"].endswith("-memory-safety.sarif")
    assert atom_run["units"]["records"][0] == {
        "frontend": "c",
        "file": "src/ua.c",
        "includeDirectoryCount": 1,
    }
    assert any(t.endswith("memory-safety.json") for t in entry["targets"])
    assert not any(os.path.isabs(t) for t in entry["targets"])
    assert "/usr/include" not in json.dumps(entry)
    _validate_entry(entry)
    # Nothing landed in the scanned tree, the AST cache included.
    assert sorted(os.listdir(tmp_path / "tree-root")) == ["src"]


def test_a_clean_complete_run_is_completed(tmp_path, monkeypatch):
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=[])
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    _c_tree(tmp_path)
    pipeline.stage_memory_safety(ctx, scan)
    assert _json_calls(calls)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    assert entry["findingCount"] == 0
    assert entry["recordCount"] == 0
    assert scan.not_assessed == []
    _validate_entry(entry)


def test_findings_reach_the_findings_build(tmp_path, monkeypatch):
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=_findings_document())
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    _c_tree(tmp_path)
    pipeline.stage_memory_safety(ctx, scan)
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

    findings = findings_from_memory_safety_records(ctx.evidence_records)
    assert len(findings) == 1
    assert findings[0].rule == "MS-ALLOC-002"
    assert findings[0].category == "memory-safety"


def test_one_bad_finding_does_not_discard_the_run(tmp_path, monkeypatch):
    calls = []
    document = _findings_document() + [{"rule": "MS-ALLOC-002"}]
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=document)
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    _c_tree(tmp_path)
    pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    assert entry["findingCount"] == 1
    skipped = [c for c in entry["caveats"] if c["kind"] == "record-skipped"]
    assert len(skipped) == 1 and "1 of 2" in skipped[0]["detail"]


@pytest.mark.parametrize(
    "returncode,output,timed_out",
    [
        (124, "", True),
        (124, "", False),
        (1, "atom: stopped after exceeding ATOM_TIMEOUT (1000 ms).", False),
    ],
)
def test_a_timeout_marks_the_files_not_assessed(
    tmp_path, monkeypatch, returncode, output, timed_out
):
    """Exit 124 and atom's timeout line are both timeouts, whether the
    wrapper or dep-scan's own wait stopped the run."""
    calls = []

    def fake_run_atom(args, *, work_dir, timeout_ms):
        calls.append(list(args))
        return memory_safety_lib.AtomRun(
            returncode=returncode,
            output=output,
            timed_out=timed_out or memory_safety_lib.atom_timed_out(returncode, output),
        )

    monkeypatch.setattr(memory_safety_lib, "run_atom", fake_run_atom)
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    _c_tree(tmp_path)
    pipeline.stage_memory_safety(ctx, scan)
    assert len(calls) == 1
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "not-assessed"
    assert "did not finish within its budget" in entry["reason"]
    assert any(c["kind"] == "timeout" for c in entry["caveats"])
    assert entry["run"]["atomRuns"][0]["status"] == "timed-out"


def test_a_failing_run_is_never_clean(tmp_path, monkeypatch):
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, exit_code=2)
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    _c_tree(tmp_path)
    pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "not-assessed"
    assert "exited 2" in entry["reason"]


def test_a_failed_run_does_not_hide_behind_boundary_records(tmp_path, monkeypatch):
    """With boundary records read, a failed application run makes the entry
    failed, never completed."""
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, exit_code=2)
    bom_file = tmp_path / "bom.json"
    bom_file.write_text(
        json.dumps(
            {
                "components": [
                    {
                        "purl": "pkg:golang/github.com/example/cgo-lib@v1.0.0",
                        "properties": [
                            {"name": "cdx:golem:securitySignalCategory", "value": "native-interop"}
                        ],
                    }
                ]
            }
        )
    )
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx, bom_file=bom_file)
    _c_tree(tmp_path)
    pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["recordCount"] >= 1
    assert entry["status"] == "failed"
    assert "exited 2" in entry["reason"]


def test_a_document_of_the_wrong_kind_is_not_assessed(tmp_path, monkeypatch):
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings={"rule": "MS-ALLOC-002"})
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    _c_tree(tmp_path)
    pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "not-assessed"
    assert "JSON array" in entry["reason"]


def test_one_atom_run_per_tree_whatever_the_project_types(tmp_path, monkeypatch):
    """A tree with C and C++ is one ``-l cpp`` run, and a second project
    type of the same scan does not run atom again."""
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=_findings_document())
    ctx = _context(tmp_path, monkeypatch, deps=False)
    _c_tree(tmp_path)
    _c_tree(tmp_path, "b.cpp")
    first = _type_scan(ctx, project_type="c")
    second = _type_scan(ctx, project_type="cpp")
    pipeline.stage_memory_safety(ctx, first)
    pipeline.stage_memory_safety(ctx, second)
    json_runs = _json_calls(calls)
    assert len(json_runs) == 1
    args = json_runs[0][0]
    assert args[args.index("-l") + 1] == "cpp"
    assert first.analyzer_entries["memory-safety"]["status"] == "completed"
    later = second.analyzer_entries["memory-safety"]
    assert later["status"] == "not-applicable"
    assert "c project type's entry accounts for it" in later["reason"]


def _cdxgen_atom(ctx, project_type="c", age=0.0):
    """The atom file cdxgen leaves for a C project, moved under the layout."""
    directory = os.path.join(ctx.reports_dir, "analysis", "atom", project_type, "root")
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, "c-app.atom")
    with open(path, "w", encoding="utf-8") as fp:
        fp.write("cdxgen atom")
    if age:
        stamp = ctx.started_at - age
        os.utime(path, (stamp, stamp))
    return path


def test_the_atom_file_this_scan_s_cdxgen_wrote_is_reused(tmp_path, monkeypatch):
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=_findings_document())
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    _c_tree(tmp_path)
    cdxgen_atom = _cdxgen_atom(ctx)
    pipeline.stage_memory_safety(ctx, scan)
    args = _json_calls(calls)[0][0]
    assert "--reuse-atom" in args
    assert args[args.index("-o") + 1] == os.path.abspath(cdxgen_atom)
    atom_run = scan.analyzer_entries["memory-safety"]["run"]["atomRuns"][0]
    assert atom_run["atom"] == "reused"
    assert atom_run["reusedFrom"] == "analysis/atom/c/root/c-app.atom"
    # The SARIF render reads the same reused file.
    sarif = [call for call in calls if "sarif" in call[0]][0][0]
    assert sarif[sarif.index("-o") + 1] == os.path.abspath(cdxgen_atom)


def test_an_atom_file_older_than_the_scan_is_never_reused(tmp_path, monkeypatch):
    """A file an earlier scan left, or dep-scan's own output of an earlier
    run, is not this scan's: the run builds its own."""
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=_findings_document())
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    _c_tree(tmp_path)
    _cdxgen_atom(ctx, age=3600)
    pipeline.stage_memory_safety(ctx, scan)
    first = _json_calls(calls)[0][0]
    assert "--reuse-atom" not in first
    own_atom = first[first.index("-o") + 1]
    assert os.path.isfile(own_atom)
    # A later scan into the same reports directory finds dep-scan's own atom
    # file of the first and does not read it.
    ctx2 = _context(tmp_path, monkeypatch, deps=False)
    scan2 = _type_scan(ctx2)
    calls.clear()
    pipeline.stage_memory_safety(ctx2, scan2)
    assert "--reuse-atom" not in _json_calls(calls)[0][0]


def test_a_reuse_atom_failure_falls_back_to_a_fresh_build(tmp_path, monkeypatch):
    calls = []
    _stub_atom(
        monkeypatch,
        str(tmp_path),
        calls,
        findings=_findings_document(),
        outcome=lambda args: (
            (3, False) if "--reuse-atom" in args and "json" in args else (0, False)
        ),
    )
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    _c_tree(tmp_path)
    _cdxgen_atom(ctx)
    pipeline.stage_memory_safety(ctx, scan)
    json_runs = _json_calls(calls)
    assert len(json_runs) == 2
    assert "--reuse-atom" in json_runs[0][0]
    assert "--reuse-atom" not in json_runs[1][0]
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    atom_run = entry["run"]["atomRuns"][0]
    assert atom_run["atom"] == "built"
    assert "exited 3" in atom_run["reuseFailed"]


def test_install_and_reports_directories_are_excluded_and_block_reuse(tmp_path, monkeypatch):
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=[])
    ctx = _context(tmp_path, monkeypatch, deps=False)
    tree = tmp_path / "tree-root"
    reports = tree / "reports"
    reports.mkdir(parents=True)
    ctx.reports_dir = str(reports)
    ctx.depscan_options["reports_dir"] = str(reports)
    (tree / "node_modules" / "addon").mkdir(parents=True)
    (tree / "node_modules" / "addon" / "a.c").write_text("int f(void) { return 0; }\n")
    _c_tree(tmp_path)
    scan = _type_scan(ctx)
    _cdxgen_atom(ctx)
    pipeline.stage_memory_safety(ctx, scan)
    args = _json_calls(calls)[0][0]
    excluded = args[args.index("--exclude") + 1].split(",")
    assert str(tree / "node_modules") in excluded
    assert str(reports) in excluded
    assert "--reuse-atom" not in args
    atom_run = scan.analyzer_entries["memory-safety"]["run"]["atomRuns"][0]
    assert atom_run["excluded"] == ["node_modules", "reports"]
    assert "excludes" in atom_run["reuseRefused"]


def test_a_tree_that_shipped_an_atom_cache_is_never_reused_from(tmp_path, monkeypatch):
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=[])
    ctx = _context(tmp_path, monkeypatch, deps=False)
    _c_tree(tmp_path)
    ctx.chen_dirs_before = {str(tmp_path / "tree-root" / ".chen")}
    scan = _type_scan(ctx)
    _cdxgen_atom(ctx)
    pipeline.stage_memory_safety(ctx, scan)
    assert "--reuse-atom" not in _json_calls(calls)[0][0]


def test_a_bom_scan_without_a_named_source_runs_no_atom(tmp_path, monkeypatch):
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=[])
    ctx = _context(tmp_path, monkeypatch, deps=True)
    _c_tree(tmp_path)
    bom_file = tmp_path / "bom.json"
    bom_file.write_text(json.dumps({"components": []}))
    ctx.args.bom = str(bom_file)
    ctx.source_root = None
    scan = _type_scan(ctx, bom_file=bom_file)
    pipeline.stage_memory_safety(ctx, scan)
    assert calls == []
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "not-assessed"
    assert "named no source directory" in entry["reason"]


def _package_bom(tmp_path, *components):
    bom_file = tmp_path / "bom.json"
    bom_file.write_text(json.dumps({"components": list(components)}))
    return bom_file


def _site_package(tmp_path, name="nativepkg"):
    site = tmp_path / "tree-root" / "site-packages" / name
    site.mkdir(parents=True)
    (site / "_accel.c").write_text("char *f(void) { return 0; }\n")
    return site


def _occurrence_component(name="nativepkg"):
    return {
        "purl": f"pkg:pypi/{name}@0.1",
        "name": name,
        "evidence": {"occurrences": [{"location": f"site-packages/{name}/_accel.c"}]},
    }


def test_dependency_packages_run_with_their_own_budget(tmp_path, monkeypatch):
    calls = []
    site = _site_package(tmp_path)
    bom_file = _package_bom(tmp_path, _occurrence_component())
    _stub_atom(
        monkeypatch, str(tmp_path), calls, findings=lambda language, args: _findings_document()
    )
    ctx = _context(tmp_path, monkeypatch, deps=True)
    scan = _type_scan(ctx, bom_file=bom_file)
    _c_tree(tmp_path, "app.c")
    pipeline.stage_memory_safety(ctx, scan)
    # Positive control: two analysis runs, the application's and the
    # package's.
    json_runs = _json_calls(calls)
    assert len(json_runs) == 2
    trees = {_tree_of(args) for args, _work, _timeout in json_runs}
    assert trees == {str(tmp_path / "tree-root"), os.path.realpath(site)}
    app_args = next(a for a, _w, _t in json_runs if _tree_of(a) == str(tmp_path / "tree-root"))
    # The application run leaves the install directory to the package run.
    assert (
        str(tmp_path / "tree-root" / "site-packages") in app_args[app_args.index("--exclude") + 1]
    )
    package_args = next(a for a, _w, _t in json_runs if _tree_of(a) == os.path.realpath(site))
    assert package_args[package_args.index("-l") + 1] == "c"
    # A package run reads an empty BOM, never the tree's or the package's.
    bom = package_args[package_args.index("--bom-file") + 1]
    assert json.load(open(bom, encoding="utf-8"))["components"] == []
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    assert entry["findingCount"] == 2
    runs = entry["run"]["atomRuns"]
    assert [r.get("purl") for r in runs] == [None, "pkg:pypi/nativepkg@0.1"]
    assert runs[1]["directory"] == "site-packages/nativepkg"
    assert entry["run"]["dependencies"]["packagesRun"] == 1
    _validate_entry(entry)


def test_dependencies_run_without_first_party_c(tmp_path, monkeypatch):
    calls = []
    _site_package(tmp_path)
    bom_file = _package_bom(tmp_path, _occurrence_component())
    _stub_atom(
        monkeypatch, str(tmp_path), calls, findings=lambda language, args: _findings_document()
    )
    ctx = _context(tmp_path, monkeypatch, deps=True)
    scan = _type_scan(ctx, bom_file=bom_file, project_type="python")
    pipeline.stage_memory_safety(ctx, scan)
    json_runs = _json_calls(calls)
    assert len(json_runs) == 1
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    assert entry["findingCount"] == 1


def test_only_a_timeout_is_a_dependency_budget_cut(tmp_path, monkeypatch):
    slow = _site_package(tmp_path, "slowpkg")
    broken = _site_package(tmp_path, "brokenpkg")
    bom_file = _package_bom(
        tmp_path, _occurrence_component("slowpkg"), _occurrence_component("brokenpkg")
    )
    calls = []

    def outcome(args):
        if _tree_of(args) == os.path.realpath(slow):
            return 124, True
        if _tree_of(args) == os.path.realpath(broken):
            return 1, False
        return 0, False

    _stub_atom(monkeypatch, str(tmp_path), calls, findings=[], outcome=outcome)
    ctx = _context(tmp_path, monkeypatch, deps=True)
    scan = _type_scan(ctx, bom_file=bom_file)
    _c_tree(tmp_path, "app.c")
    pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    budget = [c["detail"] for c in entry["caveats"] if c["kind"] == "budget"]
    assert any("pkg:pypi/slowpkg@0.1" in line for line in budget)
    assert any(line.startswith("1 dependency package(s) were cut") for line in budget)
    assert not any("brokenpkg" in line for line in budget)
    gaps = [c["detail"] for c in entry["caveats"] if c["kind"] == "coverage-gap"]
    assert any("pkg:pypi/brokenpkg@0.1" in line and "exited 1" in line for line in gaps)
    deps = entry["run"]["dependencies"]
    assert deps["budgetCuts"] == 1
    assert deps["failed"] == 1
    assert any("slowpkg" in line and "not assessed" in line for line in scan.not_assessed)


def test_the_package_cap_and_the_shared_budget_cut_packages(tmp_path, monkeypatch):
    names = [f"pkg{index}" for index in range(4)]
    for name in names:
        _site_package(tmp_path, name)
    bom_file = _package_bom(tmp_path, *[_occurrence_component(name) for name in names])
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=[])
    monkeypatch.setattr(memory_safety_lib, "MAX_DEPENDENCY_PACKAGES", 3)
    # The shared budget fits one package: the stub spends it all.
    monkeypatch.setenv("ATOM_TIMEOUT", str(memory_safety_lib.MIN_PACKAGE_BUDGET_MS))
    real_monotonic = time.monotonic
    clock = {"offset": 0.0}

    def monotonic():
        return real_monotonic() + clock["offset"]

    monkeypatch.setattr(pipeline.time, "monotonic", monotonic)
    stub = memory_safety_lib.run_atom

    def spending_run_atom(args, *, work_dir, timeout_ms):
        clock["offset"] += timeout_ms / 1000
        return stub(args, work_dir=work_dir, timeout_ms=timeout_ms)

    monkeypatch.setattr(memory_safety_lib, "run_atom", spending_run_atom)
    ctx = _context(tmp_path, monkeypatch, deps=True)
    scan = _type_scan(ctx, bom_file=bom_file, project_type="python")
    pipeline.stage_memory_safety(ctx, scan)
    deps = scan.analyzer_entries["memory-safety"]["run"]["dependencies"]
    assert deps["packagesFound"] == 4
    assert deps["packageCap"] == 3
    assert deps["packagesRun"] == 1
    assert deps["budgetCuts"] == 3
    lines = " ".join(scan.not_assessed)
    assert "shared budget was spent" in lines
    assert "past the cap of 3" in lines and "pkg:pypi/pkg3@0.1" in lines


def test_a_tree_without_installs_reports_native_dependencies_not_assessed(tmp_path, monkeypatch):
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=[])
    ctx = _context(tmp_path, monkeypatch, deps=True)
    scan = _type_scan(ctx)
    _c_tree(tmp_path, "app.c")
    pipeline.stage_memory_safety(ctx, scan)
    assert scan.not_assessed and "no installed dependency directory" in " ".join(scan.not_assessed)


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
    _c_tree(tmp_path, "app.c")
    pipeline.stage_memory_safety(ctx, scan)
    assert ran == []


def test_a_config_file_cannot_allow_the_configure_step(tmp_path, monkeypatch):
    """``memory_safety_configure`` comes from the command line or the
    environment only; a depscan.toml (the project's own, by default) that
    sets it is ignored, and a relative memory_api_config resolves against
    the file's directory."""
    from depscan.cli_options import build_parser

    config_dir = tmp_path / "project" / ".config"
    config_dir.mkdir(parents=True)
    config = config_dir / "depscan.toml"
    config.write_text('memory_safety_configure = true\nmemory_api_config = "memory-apis.json"\n')
    monkeypatch.delenv("DEPSCAN_MEMORY_SAFETY_CONFIGURE", raising=False)
    args = build_parser().parse_args(["--config", str(config)])
    assert args.memory_safety_configure is False
    assert args.memory_api_config == str(config_dir / "memory-apis.json")
    args = build_parser().parse_args(["--config", str(config), "--memory-safety-configure"])
    assert args.memory_safety_configure is True
    monkeypatch.setenv("DEPSCAN_MEMORY_SAFETY_CONFIGURE", "true")
    assert build_parser().parse_args([]).memory_safety_configure is True


def test_the_sample_config_never_writes_the_configure_key(tmp_path):
    path = tmp_path / "depscan.toml.sample"
    assert pipeline.write_config_file(
        {"memory_safety_configure": True, "memory_safety_deps": True}, str(path)
    )
    text = path.read_text()
    assert "memory_safety_configure" not in text
    assert "memory_safety_deps" in text


def test_the_manifest_names_the_memory_api_config_without_its_path(tmp_path, monkeypatch):
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=[])
    ctx = _context(tmp_path, monkeypatch, deps=False)
    config = tmp_path / "cfg" / "memory-apis.json"
    config.parent.mkdir()
    config.write_text("{}")
    ctx.depscan_options["memory_api_config"] = str(config)
    scan = _type_scan(ctx)
    _c_tree(tmp_path, "app.c")
    pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["run"]["memoryApiConfig"]["name"] == "memory-apis.json"
    assert len(entry["run"]["memoryApiConfig"]["sha256"]) == 64
    assert str(tmp_path) not in json.dumps(entry)
    from depscan.lib.scan_directory import redact_options

    assert "memory_api_config" not in redact_options({"memory_api_config": str(config)})


def test_a_store_rebuild_keeps_the_dependency_attribution(tmp_path):
    """``depscan store rebuild`` reads only the findings documents, and the
    manifest's run object gives each one the directory name and the package
    purl the scan used, so a dependency finding keeps its package."""
    from analysis_lib.evidence import store as evidence_store
    from depscan.lib import scan_directory
    from depscan.lib.store_rebuild import rebuild_store

    tree = tmp_path / "tree"
    (tree / "site-packages" / "nativepkg").mkdir(parents=True)
    scan = tmp_path / "out"
    producer = scan / "analysis" / "memory-safety" / "python" / "deps"
    producer.mkdir(parents=True)
    stem = "nativepkg-0.1"
    findings = _findings_document(file="_accel.c")
    findings[0]["file"] = "nativepkg/_accel.c"
    (producer / f"{stem}-memory-safety.json").write_text(json.dumps(findings))
    (producer / f"{stem}-parse-report.json").write_text(json.dumps(_parse_report([])))
    (producer / f"{stem}-memory-safety.sarif").write_text(json.dumps({"runs": []}))
    relative = f"analysis/memory-safety/python/deps/{stem}"
    raw = [
        {"path": f"{relative}{suffix}", "role": "raw-report", "producer": "memory-safety"}
        for suffix in ("-memory-safety.json", "-parse-report.json", "-memory-safety.sarif")
    ]
    (scan / scan_directory.MANIFEST_FILE).write_text(
        json.dumps(
            {
                "sourceRoot": "../tree",
                "files": raw,
                "analyzers": [
                    {
                        "name": "memory-safety",
                        "status": "completed",
                        "run": {
                            "atomRuns": [
                                {
                                    "language": "c",
                                    "status": "completed",
                                    "directory": "site-packages/nativepkg",
                                    "inputName": "nativepkg",
                                    "purl": "pkg:pypi/nativepkg@0.1",
                                    "findings": f"{relative}-memory-safety.json",
                                }
                            ]
                        },
                    }
                ],
            }
        )
    )
    rebuild_store(str(scan))
    conn = evidence_store.open_ro(str(scan / "evidence.db"))
    try:
        records = [
            json.loads(row["document"])
            for row in conn.execute("SELECT document FROM evidence ORDER BY id")
        ]
    finally:
        conn.close()
    memory = [r for r in records if (r.get("attributes") or {}).get("rule") == "MS-ALLOC-002"]
    assert len(memory) == 1, records
    assert memory[0]["subject"]["purls"] == ["pkg:pypi/nativepkg@0.1"]
    assert [loc["file"] for loc in memory[0]["locations"]][0] == "_accel.c"


def test_a_c_tree_without_packages_still_gets_the_memory_safety_run(tmp_path, monkeypatch):
    """A C tree with no package manifest gives the inventory nothing to
    match. The memory-safety check still reads its sources, and its
    findings reach the findings file."""
    from depscan import api
    from test.test_evidence_wiring import install_scan_stubs

    install_scan_stubs(monkeypatch.setattr)
    monkeypatch.setattr(pipeline, "stage_inventory", lambda ctx, scan: False)
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=_findings_document())
    _c_tree(tmp_path)
    reports = tmp_path / "reports"
    options = api.scan_options(
        src_dir_image=str(tmp_path / "tree-root"),
        reports_dir=str(reports),
        project_type=["c"],
        no_banner=True,
    )
    # What --checks memory-safety resolves to; the resolution itself is
    # tested in test_check_registry.
    options.memory_safety = True
    result = api.scan(options, render=False)
    assert _json_calls(calls), "the stub atom should have run"
    assert result.manifest is not None
    entries = {entry["name"]: entry for entry in result.manifest["analyzers"]}
    assert entries["memory-safety"]["status"] == "completed"
    assert entries["vdb"]["status"] == "not-assessed"
    document = json.loads((reports / "depscan.findings.json").read_text())
    assert [f["rule"] for f in document["findings"]] == ["MS-ALLOC-002"]


def test_a_small_budget_is_passed_as_given(tmp_path, monkeypatch):
    """ATOM_TIMEOUT reaches atom unchanged, however small, so a budget the
    user set is never stretched."""
    monkeypatch.setenv("ATOM_TIMEOUT", "5")
    calls = []
    _stub_atom(monkeypatch, str(tmp_path), calls, findings=[])
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    _c_tree(tmp_path)
    pipeline.stage_memory_safety(ctx, scan)
    assert _json_calls(calls)[0][2] == 5


def test_a_tree_behind_a_link_is_named_by_relative_paths(tmp_path, monkeypatch):
    """atom resolves symbolic links, so it can name the tree's files by the
    directory's resolved location while the scan names the link."""
    real = tmp_path / "real" / "tree-root"
    (real / "src").mkdir(parents=True)
    (real / "src" / "ua.c").write_text("char *f(void) { return 0; }\n")
    try:
        os.symlink(real, tmp_path / "tree-root", target_is_directory=True)
    except OSError:
        pytest.skip("symbolic links are not available here")
    resolved = os.path.realpath(real).replace(os.sep, "/")
    outside = os.path.realpath(tmp_path).replace(os.sep, "/") + "/elsewhere/x.h"
    report = _parse_report(
        [f"{resolved}/include/a.h", "src/ua.c", outside],
        units={"total": 1, "records": [{"frontend": "c", "file": f"{resolved}/src/ua.c"}]},
    )
    report["records"][1]["message"] = f'cannot open source file "{resolved}/include/a.h"'
    findings = _findings_document()
    findings[0]["file"] = f"{resolved}/src/ua.c"
    findings[0]["flow"][0]["file"] = f"{resolved}/src/ua.c"
    _stub_atom(monkeypatch, str(tmp_path), [], findings=findings, parse_report=report)
    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    details = [caveat["detail"] for caveat in entry["caveats"]]
    assert details == [
        "include/a.h: partial (syntax)",
        'src/ua.c: partial (cannot open source file "include/a.h")',
        f"{outside}: partial (syntax)",
    ]
    assert entry["run"]["atomRuns"][0]["units"]["records"] == [
        {"frontend": "c", "file": "src/ua.c"}
    ]
    record = scan.adapter_results["memory-safety"].records[0]
    assert [location.file for location in record.locations] == ["src/ua.c"]
    assert [node.file for node in record.path or ()] == ["src/ua.c"]
    assert not [caveat for caveat in record.caveats if caveat.kind == "location-outside-root"]


def test_what_rusi_prints_about_the_tree_names_it_relatively(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from xbom_lib import rusi as rusi_lib

    ctx = _context(tmp_path, monkeypatch, deps=False)
    scan = _type_scan(ctx)
    tree = str(tmp_path / "tree-root")
    (tmp_path / "tree-root" / "lib.rs").write_text("fn main() {}\n")
    printed = f"could not find `Cargo.toml` in `{os.path.realpath(tree)}` or any parent directory"
    monkeypatch.setattr(
        rusi_lib,
        "run_rusi_memory_safety",
        lambda *args, **kwargs: SimpleNamespace(
            skipped=False, timed_out=False, success=False, command_output=printed
        ),
    )
    not_assessed = []
    _, run = pipeline._run_rusi_memsafe_pass(
        ctx,
        scan,
        tree,
        pipeline._memory_safety_options(ctx),
        "root",
        None,
        not_assessed,
    )
    assert run and run["reason"] == "could not find `Cargo.toml` in `.` or any parent directory"
    assert os.path.realpath(tree) not in not_assessed[0]
