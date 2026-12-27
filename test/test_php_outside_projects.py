"""A per-project PHP scan says what it did not read.

Files outside every project folder get a run of their own, a project whose
source atom did not read owes its packages a reach gap, and so does a package
without a namespace whose use cdxgen could not see.
"""

import json
import sqlite3
from dataclasses import replace
from types import SimpleNamespace

import pytest

from analysis_lib.reachability import ReachabilityAnalysisKV
from depscan.cli_options import build_parser
from depscan.lib import bom as bom_lib
from depscan.lib import pipeline, why_scope
from depscan.lib.bom import ATOM_TIMEOUT_REASON, ProjectRootResult
from depscan.lib.exclusions import ExclusionSet
from depscan.lib.projects import outside_project_runs, per_project_roots

DOMPDF = "pkg:composer/dompdf/dompdf@v3.1.4"
PHPMAILER = "pkg:composer/phpmailer/phpmailer@v6.4.0"
SMARTY = "pkg:composer/smarty/smarty@v4.3.0"
CALL = {"objectSlices": [{"fileName": "a.php", "fullName": "A->x", "lineNumber": 1, "usages": []}]}
EMPTY = {"objectSlices": [], "userDefinedTypes": []}


def _write(root, name, text="<?php A\\B::f();\n"):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _two_projects(tmp_path):
    src = tmp_path / "tree"
    for project in ("inc", "tools"):
        _write(src, f"{project}/composer.json", "{}")
        _write(src, f"{project}/A.php")
    return src


def _runs(src, *patterns, skipped=()):
    exclusions = ExclusionSet.from_patterns(patterns)
    projects = per_project_roots(str(src), "php", exclusions)
    scanned = [root for root in projects if not root.fixture]
    return outside_project_runs(str(src), exclusions, projects, scanned, skipped_paths=skipped)


def test_the_files_outside_every_project_get_one_run(tmp_path):
    src = _two_projects(tmp_path)
    # A folder that shares a project's name is not the project.
    _write(src, "web/inc/r.php")
    _write(src, "tests/boot.php")
    _write(src, "bin/console", "#!/usr/bin/env php\n<?php f();\n")
    _write(src, "web/m.module")
    for left_out in (
        "web/c.inc",
        "vendor/x/y.php",
        ".hidden/h.php",
        "skip/s.php",
        "lib/dep/d.php",
        "tests/fixtures/p/F.php",
    ):
        _write(src, left_out, "int x;" if left_out.endswith(".inc") else "<?php f();\n")
    _write(src, "tests/fixtures/p/composer.json", "{}")

    [run] = _runs(src, "skip/**", skipped=[str(src / "lib" / "dep")])

    assert run.token == "outside-projects"
    assert run.root == str(src)
    assert sorted(run.outside_files) == [
        "bin/console",
        "tests/boot.php",
        "web/inc/r.php",
        "web/m.module",
    ]


def test_a_top_folder_that_is_a_project_needs_no_extra_run(tmp_path):
    src = _two_projects(tmp_path)
    _write(src, "composer.json", "{}")
    _write(src, "web/r.php")

    assert _runs(src) == []


def test_a_source_folder_given_as_a_relative_path_gives_the_same_runs(tmp_path, monkeypatch):
    src = _two_projects(tmp_path)
    _write(src, "web/r.php")
    monkeypatch.chdir(tmp_path)

    assert [run.outside_files for run in _runs("tree")] == [("web/r.php",)]
    _write(src, "composer.json", "{}")
    assert _runs("tree") == []


def test_a_project_folder_with_the_token_keeps_it(tmp_path):
    src = _two_projects(tmp_path)
    _write(src, "outside-projects/composer.json", "{}")
    _write(src, "web/r.php")

    [run] = _runs(src)

    assert run.token.startswith("outside-projects-")


def test_the_extra_run_reads_a_copy_of_just_those_files(tmp_path, monkeypatch):
    src = _two_projects(tmp_path)
    _write(src, "web/inc/r.php")
    seen = {}

    def create_bom(bom_file, src_dir, options=None):
        seen["files"] = sorted(
            str(p.relative_to(src_dir)).replace("\\", "/")
            for p in type(src)(src_dir).rglob("*")
            if p.is_file()
        )
        with open(bom_file, "w", encoding="utf-8") as fp:
            json.dump({"components": []}, fp)
        with open(f"{bom_file}.introspection.json", "w", encoding="utf-8") as fp:
            json.dump({"overall": {"tier": "manifest", "score": 10}}, fp)
        return bom_lib.BomResult(success=True, bom_files=[bom_file], primary=bom_file)

    monkeypatch.setattr(bom_lib, "create_bom", create_bom)
    result = bom_lib.create_boms_per_root(
        str(src), _runs(src), str(tmp_path / "reports"), {"project_type": ["php"]}
    )

    [run] = result.root_results
    assert seen["files"] == ["web/inc/r.php"]
    assert (run.root, run.outside, run.success, run.not_assessed) == (str(src), True, True, [])


def _component(purl, namespaced=True, occurrences=None, namespace="A\\"):
    component = {"type": "library", "bom-ref": purl, "purl": purl, "name": purl.split("/")[-1]}
    if namespaced:
        component["properties"] = [{"name": "internal:Namespaces", "value": namespace}]
    if occurrences:
        component["evidence"] = {"occurrences": [{"location": name} for name in occurrences]}
    return component


def _scan(tmp_path, src, runs):
    """A php scan over ``runs``, each ``(token, components, usages)``; a run
    whose usages are None failed."""
    reports = tmp_path / "reports"
    args = build_parser().parse_args(
        ["--src", str(src), "--reports-dir", str(reports), "-t", "php", "--profile", "research"]
    )
    ctx = pipeline.build_context(args)
    pipeline.stage_setup(ctx)
    scan = pipeline.TypeScan(project_type="php")
    scan.bom_dir = None
    scan.bom_files = []
    for token, components, usages in runs:
        outside = token == "outside-projects"
        read = usages is not None
        bom_files = []
        if read:
            name = f"boms/php/{token}/sbom-php-{token}.cdx.json"
            _write(reports, name, json.dumps({"components": components}))
            _write(reports, f"slices/php/{token}/usages.slices.json", json.dumps(usages))
            _write(reports, f"slices/php/{token}/callsites.slices.json", '{"callsites": []}')
            bom_files = [str(reports / name)]
            scan.bom_files += bom_files
        scan.root_results.append(
            ProjectRootResult(
                root=str(src) if outside else str(src / token),
                safe_name=token,
                label=token,
                project_type="php",
                success=read,
                bom_files=bom_files,
                failure_reason=None if read else "cdxgen exited with status 1",
                outside=outside,
                outside_files=("web/r.php",) if outside else (),
            )
        )
    return ctx, scan, reports


def _atom(ctx, scan, src, reports):
    options = ReachabilityAnalysisKV(
        project_types=["php"], src_dir=str(src), bom_dir=str(reports), source_root=str(src)
    )
    return pipeline._atom_adapter_result(ctx, scan, options)


def test_a_project_atom_did_not_read_owes_its_packages_a_gap(tmp_path):
    src = _two_projects(tmp_path)
    ctx, scan, reports = _scan(
        tmp_path,
        src,
        [
            ("inc", [_component(DOMPDF), _component(PHPMAILER)], EMPTY),
            ("tools", [_component(PHPMAILER)], CALL),
        ],
    )

    result = _atom(ctx, scan, src, reports)

    # That the other project declares PHPMailer too says nothing about its use
    # in the project atom did not read.
    assert set(scan.reach_gaps) == {DOMPDF, PHPMAILER}
    assert "project inc has PHP source" in scan.reach_gaps[DOMPDF]
    assert result.status == "completed"
    assert any(c.kind == "coverage-gap" and "project inc" in c.detail for c in result.caveats)


@pytest.mark.parametrize(
    "text",
    [
        None,
        "<?php return ['a' => A\\B::class];\n",
        "<h1>What is new</h1><?php echo $title; ?><script>a.b(); f = () => '\\u00e9'</script>",
        '<?php // new A\\B() and $a->b()\n/* A::b() */ echo "done\\n";',
    ],
    ids=["none", "array", "template", "comment"],
)
def test_a_project_without_a_call_a_library_could_answer_is_no_gap(tmp_path, text):
    src = _two_projects(tmp_path)
    (src / "inc" / "A.php").unlink()
    if text:
        _write(src, "inc/config.php", text)
    ctx, scan, reports = _scan(
        tmp_path, src, [("inc", [_component(DOMPDF)], EMPTY), ("tools", [], CALL)]
    )

    _atom(ctx, scan, src, reports)

    assert scan.reach_gaps == {}


@pytest.mark.parametrize("usages", [None, EMPTY], ids=["failed", "nothing-read"])
def test_an_extra_run_that_read_nothing_is_a_gap_for_every_package(tmp_path, usages):
    src = _two_projects(tmp_path)
    _write(src, "web/r.php")
    ctx, scan, reports = _scan(
        tmp_path,
        src,
        [
            ("inc", [_component(DOMPDF)], CALL),
            ("tools", [_component(PHPMAILER)], CALL),
            ("outside-projects", [], usages),
        ],
    )

    result = _atom(ctx, scan, src, reports)

    assert set(scan.reach_gaps) == {DOMPDF, PHPMAILER}
    assert (
        "1 PHP file outside the project folders was not read (web/r.php)"
        in (scan.reach_gaps[DOMPDF])
    )
    assert result.status == "completed"


def test_a_stopped_atom_run_is_a_reach_gap_for_its_own_packages(tmp_path):
    ctx, scan, _reports = _scan(
        tmp_path,
        _two_projects(tmp_path),
        [
            ("inc", [_component(DOMPDF), _component(PHPMAILER)], CALL),
            ("tools", [_component(PHPMAILER)], CALL),
        ],
    )
    scan.root_results[0].not_assessed.append(f"project inc: {ATOM_TIMEOUT_REASON}")

    pipeline._mark_root_usage_gaps(ctx, scan)

    assert set(scan.reach_gaps) == {DOMPDF, PHPMAILER}


@pytest.mark.parametrize(
    "installed, occurrences, projects, gap",
    [
        (False, ["composer.lock"], 1, "install the libraries"),
        (True, ["composer.lock"], 1, None),
        (True, [], 2, "from another project"),
        (True, ["S.php#1"], 2, None),
        (False, ["S.php#1"], 1, None),
    ],
    ids=["not-installed", "installed-unused", "other-project", "used", "used-uninstalled"],
)
def test_a_package_without_a_namespace(tmp_path, installed, occurrences, projects, gap):
    src = _two_projects(tmp_path)
    _write(src, "inc/composer.json", '{"config": {"vendor-dir": "../libs"}}')
    if installed:
        (src / "libs" / "smarty" / "smarty").mkdir(parents=True)
    runs = [("inc", [_component(SMARTY, False, occurrences)], CALL), ("tools", [], CALL)]
    ctx, scan, _reports = _scan(tmp_path, src, runs[:projects])

    pipeline._mark_classmap_gaps(ctx, scan)

    caveats = [caveat.detail for caveat in _atom(ctx, scan, src, _reports).caveats]
    if gap:
        assert gap in scan.reach_gaps[SMARTY]
        assert any("smarty/smarty" in detail and gap in detail for detail in caveats)
    else:
        assert scan.reach_gaps == {}


def _named(namespace, *sources, occurrences=None):
    """A component with the names cdxgen records for it, ``sources`` being its
    ``cdx:composer:namesFrom`` values."""
    component = _component(SMARTY, bool(namespace), occurrences, namespace)
    component["properties"] = [
        *component.get("properties", []),
        *({"name": "cdx:composer:namesFrom", "value": source} for source in sources),
    ]
    return component


NOT_INSTALLED = "libraries of smarty/smarty were not installed"
CUT_SHORT = "names smarty/smarty declares could not all be read"


@pytest.mark.parametrize(
    "namespace, sources, gap",
    [
        # A namespace describes the package, whatever else it loads by path.
        ("Smarty\\", ["file-names"], None),
        ("Smarty\\", ["unknown"], None),
        ("Smarty\\", ["installed-files-partial"], None),
        (None, ["file-names"], NOT_INSTALLED),
        (None, ["unknown"], NOT_INSTALLED),
        (None, ["installed-files"], None),
        (None, ["installed-files-partial"], CUT_SHORT),
        (None, ["installed-files", "file-names"], NOT_INSTALLED),
        (None, ["installed-files", "installed-files-partial"], CUT_SHORT),
        (None, ["installed-files", "installed-files"], None),
        ("Smarty\\", [], None),
    ],
)
def test_guessed_or_partial_names_are_a_reach_gap(tmp_path, namespace, sources, gap):
    src = _two_projects(tmp_path)
    components = [_named(namespace, *sources)]
    ctx, scan, reports = _scan(tmp_path, src, [("inc", components, CALL), ("tools", [], CALL)])

    pipeline._mark_classmap_gaps(ctx, scan)

    if not gap:
        assert scan.reach_gaps == {}
        return
    assert gap in scan.reach_gaps[SMARTY]
    caveats = [caveat.detail for caveat in _atom(ctx, scan, src, reports).caveats]
    assert any("(smarty/smarty)" in detail for detail in caveats)
    assert not any("no namespace" in detail for detail in caveats)


def test_guessed_names_with_a_recorded_use_leave_usage_assessed(tmp_path):
    src = _two_projects(tmp_path)
    components = [_named(None, "file-names", occurrences=["S.php#1"])]
    ctx, scan, _reports = _scan(tmp_path, src, [("inc", components, CALL)])

    pipeline._mark_classmap_gaps(ctx, scan)

    assert NOT_INSTALLED in scan.reach_gaps[SMARTY]
    assert ctx.usage_not_assessed == {}
    assert scan.classmap_gaps == {}


def test_a_package_of_a_stored_bom_counts_as_not_installed(tmp_path):
    src = _two_projects(tmp_path)
    (src / "inc" / "vendor" / "smarty" / "smarty").mkdir(parents=True)
    ctx, scan, _reports = _scan(tmp_path, src, [("inc", [_component(SMARTY, False)], CALL)])
    ctx.source_root = None

    pipeline._mark_classmap_gaps(ctx, scan)

    assert list(scan.reach_gaps) == [SMARTY]


def test_the_projects_file_marks_the_extra_run_and_reads_it_back(tmp_path):
    src = _two_projects(tmp_path)
    ctx, scan, reports = _scan(tmp_path, src, [("inc", [], CALL), ("outside-projects", [], CALL)])

    pipeline._record_projects(ctx, scan)
    read = pipeline._projects_from_scan_dir(
        SimpleNamespace(source_root=str(src)), scan, str(reports)
    )

    entries = json.loads((reports / "depscan-projects.json").read_text())["projectTypes"]["php"]
    assert [entry.get("kind") for entry in entries] == [None, "outside-projects"]
    assert [project.outside for project in read] == [False, True]


@pytest.mark.parametrize(
    "path, text, gap",
    [
        ("web/r.php", "<?php class Z extends \\Dompdf\\Dompdf {}", True),
        ("web/r.php", "<?php use Dompdf\\{Options, Dompdf};", True),
        ("web/r.php", "<?php $name = '\\\\Dompdf\\\\Dompdf';", True),
        ("web/r.php", "<?php use DompdfPro\\Dompdf;", False),
        ("tests/r.php", "<?php class Z extends \\Dompdf\\Dompdf {}", False),
        ("web/test_r.php", "<?php class Z extends \\Dompdf\\Dompdf {}", True),
        ("inc/r.php", "<?php class Z extends \\Dompdf\\Dompdf {}", False),
        ("web/r.php", "<?php // see \\Dompdf\\Dompdf", False),
        (
            "web/r.php",
            "<?php namespace Dompdf; class Dompdf {} $name = '\\Dompdf\\Dompdf';",
            False,
        ),
    ],
    ids=[
        "extends",
        "group-use",
        "string",
        "other-namespace",
        "test-file",
        "test-named-page",
        "own-project",
        "comment",
        "own-class",
    ],
)
def test_a_class_named_outside_its_project_without_a_call_is_a_gap(tmp_path, path, text, gap):
    src = _two_projects(tmp_path)
    _write(src, path, text)
    dompdf = _component(DOMPDF, namespace="Dompdf\\")
    outside = [("outside-projects", [], CALL)] if not path.startswith("inc") else []
    runs = [("inc", [dompdf], CALL), ("tools", [], CALL), *outside]
    ctx, scan, reports = _scan(tmp_path, src, runs)
    if outside:
        scan.root_results[-1] = replace(scan.root_results[-1], outside_files=(path,))
    pipeline._record_projects(ctx, scan)

    pipeline._mark_named_elsewhere(ctx, scan, _atom(ctx, scan, src, reports))

    assert list(scan.reach_gaps) == ([DOMPDF] if gap else [])
    if gap:
        assert f"{path} names " in scan.reach_gaps[DOMPDF]


def _extra_run(tmp_path, monkeypatch, src, options=None):
    """The result of the extra run alone, with a cdxgen that writes an empty
    BOM, and the files it was given."""
    seen = []

    def create_bom(bom_file, src_dir, options=None):
        seen.extend(sorted(p.name for p in type(src)(src_dir).rglob("*") if p.is_file()))
        with open(bom_file, "w", encoding="utf-8") as fp:
            json.dump({"components": []}, fp)
        return bom_lib.BomResult(success=True, bom_files=[bom_file], primary=bom_file)

    monkeypatch.setattr(bom_lib, "create_bom", create_bom)
    result = bom_lib.create_boms_per_root(
        str(src),
        _runs(src),
        str(tmp_path / "reports"),
        {"project_type": ["php"], "fail_on_error": True, **(options or {})},
    )
    return result.root_results[0], seen


def test_a_file_that_cannot_be_copied_is_named_and_the_others_are_read(tmp_path, monkeypatch):
    src = _two_projects(tmp_path)
    _write(src, "web/a.php")
    _write(src, "web/b.php")
    copy = bom_lib.shutil.copyfile

    def copyfile(source, target):
        if source.endswith("b.php"):
            raise PermissionError(source)
        return copy(source, target)

    monkeypatch.setattr(bom_lib.shutil, "copyfile", copyfile)
    run, seen = _extra_run(tmp_path, monkeypatch, src)

    assert run.success
    assert seen == ["a.php"]
    assert "1 of 2 files could not be read" in run.not_assessed[0]


def test_the_extra_run_is_a_stated_gap_when_a_server_runs_cdxgen(tmp_path, monkeypatch):
    src = _two_projects(tmp_path)
    _write(src, "web/a.php")

    # fail_on_error is set, and the failure of this run does not stop the scan.
    run, seen = _extra_run(tmp_path, monkeypatch, src, {"cdxgen_server": "http://127.0.0.1:1"})

    assert (run.success, seen) == (False, [])
    assert "a cdxgen server cannot read a copy of the files" in (run.failure_reason or "")


def test_the_memory_safety_stage_leaves_the_extra_run_out(tmp_path):
    src = _two_projects(tmp_path)
    ctx, scan, _reports = _scan(tmp_path, src, [("inc", [], CALL), ("outside-projects", [], CALL)])

    assert [run.token for run in pipeline._memory_safety_root_runs(ctx, scan)] == ["inc"]


@pytest.mark.parametrize("analyzer, runs", [("off", 2), ("SemanticReachability", 3)])
def test_a_scan_without_reachability_makes_no_extra_run(tmp_path, analyzer, runs):
    src = _two_projects(tmp_path)
    _write(src, "web/a.php")
    ctx, scan, _reports = _scan(tmp_path, src, [])
    ctx.args.reachability_analyzer = analyzer

    assert len(pipeline._per_project_roots(ctx, scan)) == runs


def test_a_file_name_cannot_put_control_characters_into_a_reason():
    record = SimpleNamespace(locations=[SimpleNamespace(file="web/a\n\x1b[31m.php")])

    assert pipeline._in_files([record]) == ", in web/a??[31m.php"


def test_a_project_count_leaves_the_extra_run_out(tmp_path):
    src = _two_projects(tmp_path)
    ctx, scan, reports = _scan(tmp_path, src, [("inc", [], CALL), ("outside-projects", [], CALL)])
    pipeline._record_projects(ctx, scan)
    columns = ("repository", "project_type", "token", "name", "root", "bom", "success", "reason")
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(f"CREATE TABLE project ({', '.join(columns)})")
    conn.execute("CREATE TABLE component (repository, project_type, token)")
    conn.execute("CREATE TABLE artifact (path, kind, project_type, token, repository)")
    for row in pipeline._project_rows(str(reports)):
        conn.execute("INSERT INTO project VALUES (?,?,?,?,?,?,?,?)", [row.get(c) for c in columns])

    counted = why_scope._project_types(conn, why_scope.Scope("scan"))

    assert [(row["projectType"], row["projects"]) for row in counted] == [("php", 1)]
