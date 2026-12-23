"""Empty atom slices over a tree with source files are not a clean result."""

import json

import pytest

from analysis_lib.reachability import ReachabilityAnalysisKV
from depscan.cli_options import build_parser
from depscan.lib import atom_coverage, focus, pipeline
from depscan.lib import doctor as doctor_lib

# The slices atom writes when it parses nothing.
EMPTY_SLICES = {
    "usages.slices.json": {"objectSlices": [], "userDefinedTypes": []},
    "callsites.slices.json": {"callsites": []},
    "reachables.slices.json": [],
}

USAGES = {
    "objectSlices": [
        {
            "fileName": "src/Render.php",
            "fullName": "Lab\\Render::render",
            "signature": "",
            "lineNumber": 3,
            "usages": [],
        }
    ],
    "userDefinedTypes": [],
}


def _tree(tmp_path, files=("src/Render.php",)):
    src = tmp_path / "src-tree"
    src.mkdir()
    for name in files:
        path = src / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("<?php\n", encoding="utf-8")
    return src


def _run(tmp_path, src, project_type="php", slices=EMPTY_SLICES, argv=("--profile", "research")):
    """The atom entry and enrichment stage rows of one type over ``slices``."""
    reports = tmp_path / "reports"
    args = build_parser().parse_args(
        ["--src", str(src), "--reports-dir", str(reports), "-t", project_type, *argv]
    )
    ctx = pipeline.build_context(args)
    pipeline.stage_setup(ctx)
    scan = pipeline.TypeScan(project_type=project_type)
    scan.bom_dir = None
    slices_dir = reports / "slices" / project_type / "root"
    slices_dir.mkdir(parents=True, exist_ok=True)
    for name, document in (slices or {}).items():
        (slices_dir / name).write_text(json.dumps(document), encoding="utf-8")
    options = ReachabilityAnalysisKV(
        project_types=[project_type],
        src_dir=str(src),
        bom_dir=str(reports),
        source_root=str(src),
    )
    scan.adapter_results["atom"] = pipeline._atom_adapter_result(ctx, scan, options)
    return ctx, scan


def _atom_entry(ctx, scan):
    pipeline.record_enrichment_analyzers(ctx, scan)
    return scan.analyzer_entries["atom"]


@pytest.mark.parametrize("slices", [EMPTY_SLICES, None], ids=["empty", "missing"])
def test_unread_php_source_is_not_assessed_everywhere(tmp_path, slices):
    ctx, scan = _run(tmp_path, _tree(tmp_path), slices=slices)
    entry = _atom_entry(ctx, scan)
    assert entry["status"] == "not-assessed"
    assert "PHP source files" in entry["reason"]
    # The enrichment stage row is what `depscan why` reads, and the manifest
    # entry is what the coverage section reads.
    rows = pipeline.enrichment_stage_rows(scan)
    assert [row["reason"] for row in rows if row["name"] == "atom"] == [entry["reason"]]
    gaps, _ = focus.coverage_gaps({"stages": [], "analyzers": [entry]})
    assert any("PHP source files" in str(gap) for gap in gaps)


def test_the_console_and_the_doctor_reason_name_the_cause(tmp_path, monkeypatch, caplog):
    tools = [
        doctor_lib.ToolStatus(name="cdxgen", path="cdxgen"),
        doctor_lib.ToolStatus(name="php-parse", reason="php-parse was not found"),
    ]
    report = doctor_lib.DoctorReport("1", "7", {}, tools, {}, [])
    reports = tmp_path / "reports"
    src = _tree(tmp_path)
    args = build_parser().parse_args(
        ["--src", str(src), "--reports-dir", str(reports), "-t", "php", "--profile", "research"]
    )
    ctx = pipeline.build_context(args)
    pipeline.stage_setup(ctx)
    ctx.doctor_report = report
    scan = pipeline.TypeScan(project_type="php")
    options = ReachabilityAnalysisKV(
        project_types=["php"], src_dir=str(src), bom_dir=str(reports), source_root=str(src)
    )
    with caplog.at_level("WARNING"):
        result = pipeline._atom_adapter_result(ctx, scan, options)
    assert "php-parse: php-parse was not found" in (result.reason or "")
    assert "atom reachability was not assessed" in caplog.text


def test_records_from_the_slices_keep_the_result_completed(tmp_path):
    ctx, scan = _run(tmp_path, _tree(tmp_path), slices={"usages.slices.json": USAGES})
    assert _atom_entry(ctx, scan)["status"] == "completed"


@pytest.mark.parametrize(
    "files, project_type",
    [
        ((), "php"),
        (("vendor/dompdf/Dompdf.php",), "php"),
        ((".hidden/x.php", "notes.txt"), "php"),
        (("main.go",), "go"),
        (("main.scala",), "scala"),
        (("app.py",), "php"),
    ],
    ids=["empty-project", "vendor-only", "hidden-only", "go", "scala", "other-language"],
)
def test_no_note_without_source_atom_should_read(tmp_path, files, project_type):
    ctx, scan = _run(tmp_path, _tree(tmp_path, files), project_type=project_type)
    assert "source files" not in (scan.adapter_results["atom"].reason or "")


def test_another_types_records_do_not_count_as_reading_this_one(tmp_path):
    other = tmp_path / "reports" / "slices" / "js" / "root"
    other.mkdir(parents=True)
    (other / "usages.slices.json").write_text(json.dumps(USAGES), encoding="utf-8")
    ctx, scan = _run(tmp_path, _tree(tmp_path))
    result = scan.adapter_results["atom"]
    assert result.status == "not-assessed"
    assert len(result.records) == 1


def test_a_scan_that_did_not_ask_for_atom_gets_no_note(tmp_path):
    ctx, scan = _run(tmp_path, _tree(tmp_path), argv=())
    assert scan.adapter_results["atom"].status == "completed"


@pytest.mark.parametrize(
    "project_type, file_name, label",
    [
        ("python312", "app.py", "Python"),
        ("nodejs20", "index.ts", "JavaScript or TypeScript"),
        ("java17", "App.java", "Java"),
        ("ruby", "app.rb", "Ruby"),
        ("c", "main.c", "C or C++"),
        ("universal", "index.php", "PHP"),
    ],
)
def test_every_atom_language_is_checked(tmp_path, project_type, file_name, label):
    src = _tree(tmp_path, (file_name,))
    assert atom_coverage.source_languages(project_type, str(src)) == [label]


def test_excluded_and_report_paths_are_not_source(tmp_path):
    src = _tree(tmp_path, ("legacy/a.php", "reports/b.php"))
    exclusions = atom_coverage.ExclusionSet.from_patterns(["legacy"])
    assert (
        atom_coverage.source_languages(
            "php", str(src), exclusions=exclusions, skipped_paths=[str(src / "reports")]
        )
        == []
    )


@pytest.mark.parametrize(
    "file_name",
    ["a.phtml", "a.pht", "a.php3", "a.php4", "a.php5", "a.php7", "a.php8", "a.phps", "A.PHP"],
)
def test_php_only_extensions_are_php_source(tmp_path, file_name):
    src = _tree(tmp_path, ())
    (src / file_name).write_bytes(b"")
    assert atom_coverage.source_languages("php", str(src)) == ["PHP"]


@pytest.mark.parametrize(
    "extension", ["inc", "ctp", "module", "install", "theme", "profile", "engine"]
)
@pytest.mark.parametrize(
    "content, expected",
    [
        (b"<?php\necho 1;\n", ["PHP"]),
        (b"<h1>x</h1>\n<?= $title ?>\n", ["PHP"]),
        (b"#define SIZE 4\n", []),
        (b"x" * 60_000 + b"<?php\n", ["PHP"]),
        (b"x" * 65_536 + b"<?php\n", []),
    ],
    ids=["open-tag", "echo-tag", "c-header", "late-tag", "tag-past-the-prefix"],
)
def test_shared_extensions_are_php_only_with_an_open_tag(tmp_path, extension, content, expected):
    src = _tree(tmp_path, ())
    (src / f"table.{extension}").write_bytes(content)
    assert atom_coverage.source_languages("php", str(src)) == expected


def test_a_c_project_with_inc_files_reads_as_c_only(tmp_path):
    src = _tree(tmp_path, ())
    (src / "main.c").write_text('#include "table.inc"\n', encoding="utf-8")
    (src / "table.inc").write_text("{1, 2},\n", encoding="utf-8")
    assert atom_coverage.source_languages("universal", str(src)) == ["C or C++"]


def test_an_unreadable_shared_extension_file_does_not_count(tmp_path, monkeypatch):
    src = _tree(tmp_path, ())
    (src / "a.inc").write_text("<?php\n", encoding="utf-8")
    (src / "dangling.inc").symlink_to(tmp_path / "missing")

    def refuse(*_args, **_kwargs):
        raise PermissionError("denied")

    monkeypatch.setattr("builtins.open", refuse)
    assert atom_coverage.source_languages("php", str(src)) == []


def test_no_file_is_read_once_php_is_found(tmp_path, monkeypatch):
    src = _tree(tmp_path, ("index.php", "lib/a.inc"))
    monkeypatch.setattr(atom_coverage, "_has_php_open_tag", pytest.fail)
    assert atom_coverage.source_languages("php", str(src)) == ["PHP"]
