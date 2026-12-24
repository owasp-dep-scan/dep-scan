"""The evidence store commands and the rebuild of a scan directory.

A scan's store is derived data: ``depscan store rebuild`` reads the same raw
files the scan read, by the roles the manifest gives them, and builds the
same database. The dump is the deterministic form, so a rebuild is checked
against the scan's own store dump, never against database bytes. The store
commands run through the verb registry the way a user runs them.
"""

import argparse
import json
import os
import shutil
from pathlib import Path

import pytest

from analysis_lib.evidence import store as evidence_store
from analysis_lib.evidence.adapters import cdxgen as cdxgen_adapter
from analysis_lib.reachability import ReachabilityAnalysisKV
from depscan import api
from depscan.cli_options import build_parser
from depscan.lib import bom as bom_lib
from depscan.lib import pipeline, scan_directory
from depscan.lib.projects import ProjectRoot
from test.test_evidence_wiring import FIXTURES, install_scan_stubs


@pytest.fixture
def scan_stubs(monkeypatch):
    install_scan_stubs(monkeypatch.setattr)


def _scan_dir(tmp_path, name="dejacode"):
    bom_dir = tmp_path / name
    bom_dir.mkdir()
    for entry in (FIXTURES / name).iterdir():
        if entry.is_file():
            shutil.copy2(entry, bom_dir / entry.name)
    result = api.scan(
        api.scan_options(
            bom_dir=str(bom_dir),
            reports_dir=str(bom_dir),
            no_banner=True,
            reachability_analyzer="SemanticReachability",
        ),
        render=False,
    )
    return Path(result.reports_dir)


def _dump(scan_dir):
    return evidence_store.dump(str(Path(scan_dir) / "evidence.db"))


def _store_ids(scan_dir):
    conn = evidence_store.open_ro(str(Path(scan_dir) / "evidence.db"))
    try:
        return [row["id"] for row in conn.execute("SELECT id FROM evidence ORDER BY id")]
    finally:
        conn.close()


def _store_records(scan_dir):
    conn = evidence_store.open_ro(str(Path(scan_dir) / "evidence.db"))
    try:
        return [
            json.loads(row["document"])
            for row in conn.execute("SELECT document FROM evidence ORDER BY id")
        ]
    finally:
        conn.close()


def test_a_rebuild_of_the_scan_directory_dumps_identically(scan_stubs, tmp_path):
    """The rebuild reads the manifest's files and builds the store the scan
    wrote: every table row equal, from the records to the finding joins."""
    from depscan.lib.store_rebuild import rebuild_store

    scan_dir = _scan_dir(tmp_path)
    scan_dump = _dump(scan_dir)
    # Move the store aside: the rebuild must produce it again from the raw
    # files, not carry it over.
    (scan_dir / "evidence.db").unlink()
    summary = rebuild_store(str(scan_dir))
    assert summary["records"] > 0
    assert _dump(scan_dir) == scan_dump, "a rebuild of the same files dumps identically"


def test_a_rebuild_gives_the_same_ids_the_scan_wrote(scan_stubs, tmp_path):
    """The store's duplicate, caveat and collision rules run at rebuild time
    too, so every record id the scan wrote comes back."""
    from depscan.lib.store_rebuild import rebuild_store

    scan_dir = _scan_dir(tmp_path)
    scan_ids = _store_ids(scan_dir)
    (scan_dir / "evidence.db").unlink()
    rebuild_store(str(scan_dir))
    assert _store_ids(scan_dir) == scan_ids


def test_the_store_verbs_run(scan_stubs, tmp_path, capsys):
    """rebuild, export and dump run through the verb registry, and the
    export is one canonical JSON line per record, sorted by id."""
    from depscan.commands import store as store_verb

    scan_dir = _scan_dir(tmp_path)
    export = tmp_path / "out.jsonl"
    assert (
        store_verb.run(
            argparse.Namespace(
                verb="store",
                store_command="export",
                scan_dir=str(scan_dir),
                out=str(export),
                format=None,
            )
        )
        == 0
    )
    lines = export.read_text(encoding="utf-8").splitlines()
    records = [json.loads(line) for line in lines]
    ids = [record["id"] for record in records]
    assert ids == sorted(ids)
    assert lines == [
        json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        for record in records
    ]
    assert lines == _export_lines(scan_dir)
    capsys.readouterr()

    assert (
        store_verb.run(
            argparse.Namespace(
                verb="store", store_command="dump", scan_dir=str(scan_dir), format=None
            )
        )
        == 0
    )
    dumped = capsys.readouterr().out
    assert dumped == _dump(scan_dir)

    rebuilt = tmp_path / "copied"
    shutil.copytree(scan_dir, rebuilt)
    (rebuilt / "evidence.db").unlink()
    assert (
        store_verb.run(
            argparse.Namespace(
                verb="store",
                store_command="rebuild",
                scan_dir=str(rebuilt),
                out=None,
                export_evidence_jsonl=False,
                format=None,
            )
        )
        == 0
    )
    assert _dump(rebuilt) == _dump(scan_dir)


def _export_lines(scan_dir):
    from depscan.lib.store_rebuild import export_store

    target = Path(scan_dir) / "exported.jsonl"
    export_store(str(scan_dir), str(target))
    return target.read_text(encoding="utf-8").splitlines()


def test_the_store_verbs_refuse_a_directory_without_a_store(tmp_path, capsys):
    """A directory with no store is an error naming what is missing, never
    an empty answer."""
    from depscan.commands import store as store_verb

    empty = tmp_path / "empty"
    empty.mkdir()
    assert (
        store_verb.run(
            argparse.Namespace(
                verb="store", store_command="export", scan_dir=str(empty), out=None, format=None
            )
        )
        == 1
    )
    err = capsys.readouterr().err
    assert "store export" in err and "rebuild" in err


def test_an_export_round_trips_the_records(scan_stubs, tmp_path):
    """Exporting the scan's store and reading the lines back gives exactly
    the records the store carries."""
    scan_dir = _scan_dir(tmp_path)
    lines = _export_lines(scan_dir)
    records = [json.loads(line) for line in lines if line]
    assert records == _store_records(scan_dir)


def test_per_project_paths_hold_on_posix_and_windows_style_tokens(tmp_path):
    """Every directory a per-project scan writes is derived from the token,
    with no path separator inside it and no file left at the top: the token
    a Windows-style project path produces is safe on both platforms."""
    from depscan.lib.bom import analysis_producer_dir, slices_output_dir
    from depscan.lib.projects import safe_root_name

    reports = tmp_path / "reports"
    reports.mkdir()
    # A project below a Windows-style scan root: the token is safe on both
    # platforms, and every directory it names stays inside the scan
    # directory.
    token = safe_root_name(str(Path("C:\\tree\\services\\web")), "C:\\tree")
    assert os.sep not in token and "/" not in token, token
    slices = slices_output_dir(str(reports), "js", token)
    side = analysis_producer_dir(str(reports), "atom", "js", token)
    bom_file = Path(reports / "boms" / "js" / token / f"sbom-js-{token}.cdx.json")
    for directory in (slices, side, str(bom_file.parent)):
        assert directory.startswith(str(reports) + os.sep), directory
        relative = os.path.relpath(directory, reports)
        assert not relative.startswith(".."), relative
    assert bom_file.name == f"sbom-js-{token}.cdx.json"


def test_two_projects_run_by_workers_writes_separate_directories(tmp_path, monkeypatch):
    """With two project workers, each root's run still writes into its own
    boms, slices and atom directories: the directories are the runs'
    isolation, whatever the concurrency."""
    roots = [
        ProjectRoot(root=str(tmp_path / "web"), token="web"),
        ProjectRoot(root=str(tmp_path / "api"), token="api"),
    ]
    for root in roots:
        os.makedirs(root.root, exist_ok=True)
    reports = tmp_path / "reports"
    calls = []

    def fake_create_bom(bom_file, src_dir, options=None):
        options = options or {}
        os.makedirs(os.path.dirname(bom_file), exist_ok=True)
        with open(bom_file, "w", encoding="utf-8") as fp:
            fp.write('{"bomFormat": "CycloneDX", "components": []}')
        calls.append((bom_file, options.get("slices_dir"), options.get("side_files_dir")))
        return bom_lib.BomResult(success=True, bom_files=[bom_file], primary=bom_file)

    monkeypatch.setattr(bom_lib, "create_bom", fake_create_bom)
    monkeypatch.setenv("DEPSCAN_PROJECT_WORKERS", "2")
    result = bom_lib.create_boms_per_root(
        str(tmp_path),
        roots,
        str(reports),
        {
            "project_type": ["js"],
            "profile": "research",
            "reachability_analyzer": "SemanticReachability",
            "reports_dir": str(reports),
        },
    )
    assert result.success
    assert len(calls) == 2
    slices_dirs = {call[1] for call in calls}
    side_dirs = {call[2] for call in calls}
    assert len(slices_dirs) == 2, "two runs never share a slices directory"
    assert len(side_dirs) == 2, "two runs never share an atom side-file directory"
    bom_dirs = {os.path.dirname(call[0]) for call in calls}
    assert len(bom_dirs) == 2, "two runs never share a BOM directory"


def test_the_rebuild_indexes_each_projects_bom_from_its_own_directory(tmp_path):
    """A per-project BOM spells its occurrences from the project's
    directory. The rebuild's evinse index of that BOM spells them from the
    scanned tree, as the scan's did, so an atom usage at
    ``app/lib/x.py:3`` is joined to the package the BOM names there."""
    import json

    from depscan.lib import scan_directory
    from depscan.lib.store_rebuild import _evinse_indexes

    tree = tmp_path / "tree"
    (tree / "app" / "lib").mkdir(parents=True)
    scan = tmp_path / "scan"
    bom = scan / "boms" / "python" / "app" / "sbom-python-app.cdx.json"
    bom.parent.mkdir(parents=True)
    bom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "name": "rich",
                        "version": "13.4.2",
                        "purl": "pkg:pypi/rich@13.4.2",
                        "bom-ref": "pkg:pypi/rich@13.4.2",
                        "evidence": {"occurrences": [{"location": "lib/x.py", "line": 3}]},
                    }
                ],
            }
        )
    )
    scan_directory.write_projects(
        str(scan), "python", [{"name": "app", "path": "app", "boms": []}]
    )
    files = [{"path": "boms/python/app/sbom-python-app.cdx.json", "role": "bom"}]
    indexes = _evinse_indexes(str(scan), files, str(tree), str(tree))
    index = indexes["/python/app"]
    assert ("app/lib/x.py", 3) in index.by_file_line
    assert ("lib/x.py", 3) not in index.by_file_line


def _write_bom(path, components):
    import json

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components})
    )


def test_the_rebuild_unites_the_names_and_evidence_of_a_scans_several_boms(tmp_path):
    """A scan that ran no type per project holds several BOMs under one
    key. The rebuild unites their names name by name and their evidence
    location by location, the way the scan does, so a name two BOMs carry
    for two packages is ambiguous and no BOM's evidence is dropped."""
    from depscan.lib.store_rebuild import _bom_entries_of, _evinse_indexes, _name_indexes

    scan = tmp_path / "scan"
    _write_bom(
        scan / "sbom-js.cdx.json",
        [
            {
                "purl": "pkg:npm/yaml@2.9.1",
                "evidence": {"occurrences": [{"location": "a.js", "line": 1}]},
            }
        ],
    )
    _write_bom(
        scan / "sbom-universal.cdx.json",
        [
            {
                "purl": "pkg:npm/yaml@1.10.2",
                "evidence": {"occurrences": [{"location": "b.js", "line": 2}]},
            },
            {"purl": "pkg:npm/tar@7.5.22"},
        ],
    )
    files = [
        {"path": "sbom-js.cdx.json", "role": "bom"},
        {"path": "sbom-universal.cdx.json", "role": "bom"},
    ]
    # Two types a scan ran once each keep their names apart.
    typed = [dict(files[0], projectType="js"), dict(files[1], projectType="universal")]
    assert _name_indexes(str(scan), typed, {})["//js"]["npm:yaml"] == {"pkg:npm/yaml@2.9.1"}
    # The reports of a language tool find the BOM of the type at the top.
    assert _bom_entries_of(typed, (None, "js", "root")) == typed[:1]
    names = _name_indexes(str(scan), files, {})[""]
    assert names["npm:yaml"] == {"pkg:npm/yaml@2.9.1", "pkg:npm/yaml@1.10.2"}
    assert names["npm:tar"] == {"pkg:npm/tar@7.5.22"}
    index = _evinse_indexes(str(scan), files, None, None)[""]
    assert set(index.by_file_line) == {("a.js", 1), ("b.js", 2)}


def test_a_report_under_its_unit_is_read_as_that_units_project(tmp_path):
    """A workspace scan writes the fallback tools', blint, license and
    cdx-audit reports under analysis/<producer>/<unit>/<type>/<token>/,
    and a manifest entry may name the type and token alone. The rebuild
    takes the unit from the path, for the group and for the artifact's
    repository; the unit-less path of an earlier scan directory still
    reads, its unit answered by the BOM entries."""
    from depscan.lib import scan_directory
    from depscan.lib.store_rebuild import _WORKSPACE, _artifact_rows, _group_of, _resolve_unit

    workspace_dir = tmp_path / "workspace-scan"
    workspace_dir.mkdir()
    scan_directory.write_workspace(
        str(workspace_dir), {"repositories": [{"name": "cdxgen"}, {"name": "caxa"}]}
    )
    plain_dir = tmp_path / "plain-scan"
    plain_dir.mkdir()
    flag = _WORKSPACE.set(True)
    unit_entry = {
        "path": "analysis/rusi/cdxgen/rust/cdxgen_tools/rusi-report.json",
        "role": "raw-report",
        "producer": "rusi",
        "projectType": "rust",
        "projectToken": "cdxgen_tools",
    }
    assert _group_of(unit_entry) == ("cdxgen", "rust", "cdxgen_tools")
    audit_entry = {
        "path": "analysis/cdx-audit/caxa/js/caxa/cdx-audit-js.json",
        "role": "raw-report",
        "producer": "cdx-audit",
    }
    rows = {
        row["path"]: row for row in _artifact_rows([unit_entry, audit_entry], str(workspace_dir))
    }
    assert rows[unit_entry["path"]]["repository"] == "cdxgen"
    assert rows[audit_entry["path"]]["repository"] == "caxa"
    old_entry = dict(unit_entry, path="analysis/rusi/rust/cdxgen_tools/rusi-report.json")
    bom_entry = {
        "path": "boms/cdxgen/rust/cdxgen_tools/sbom-rust.cdx.json",
        "role": "bom",
        "projectUnit": "cdxgen",
        "projectType": "rust",
        "projectToken": "cdxgen_tools",
    }
    _WORKSPACE.reset(flag)
    assert _group_of(old_entry) == (None, "rust", "cdxgen_tools")
    assert _resolve_unit([bom_entry], _group_of(old_entry)) == (
        "cdxgen",
        "rust",
        "cdxgen_tools",
    )
    old_rows = _artifact_rows([old_entry], str(plain_dir))
    assert old_rows[0]["repository"] == ""


def test_a_rebuild_refuses_a_source_root_that_does_not_resolve(tmp_path):
    """The rebuild spells every record path from the scanned tree. A
    manifest whose sourceRoot does not resolve from the scan directory (a
    copied scan directory) is refused with an error that names the root
    and the option, never rebuilt with different paths; the option names
    the tree, and a name that is not a directory is refused too."""
    import json

    from depscan.commands import store as store_command
    from depscan.lib import scan_directory
    from depscan.lib.store_rebuild import StoreError, rebuild_store

    scan = tmp_path / "copy" / "out"
    scan.mkdir(parents=True)
    (scan / scan_directory.MANIFEST_FILE).write_text(
        json.dumps({"sourceRoot": "../workspace", "files": []})
    )
    with pytest.raises(StoreError) as refused:
        rebuild_store(str(scan))
    message = str(refused.value)
    assert "../workspace" in message and "--source-root" in message
    assert not (scan / scan_directory.EVIDENCE_DB_FILE).exists()
    with pytest.raises(StoreError):
        rebuild_store(str(scan), source_root=str(tmp_path / "missing"))
    tree = tmp_path / "tree"
    tree.mkdir()
    rebuild_store(str(scan), source_root=str(tree))
    assert (scan / scan_directory.EVIDENCE_DB_FILE).exists()
    parser = argparse.ArgumentParser()
    store_command.register(parser.add_subparsers())
    args = parser.parse_args(["store", "rebuild", str(scan), "--source-root", str(tree)])
    assert store_command.run(args) == 0


def test_a_rebuild_spells_an_earlier_workspace_audit_report_from_the_tree(tmp_path):
    """A workspace scan of an earlier alpha filed its cdx-audit reports under
    analysis/cdx-audit/<type>/<token>/, without the unit level the workspace
    layout has. The manifest entry names the type and token, and the BOM
    entries name the unit, so the rebuild spells the lockfile from the
    scanned tree (``caxa/package-lock.json``), as the scan did, and never
    from the project's own directory."""
    from depscan.lib import scan_directory
    from depscan.lib.store_rebuild import rebuild_store

    tree = tmp_path / "workspace"
    (tree / "caxa").mkdir(parents=True)
    (tree / "caxa" / "package-lock.json").write_text("{}")
    scan = tmp_path / "out"
    bom_path = "boms/caxa/js/caxa/sbom-js-caxa.cdx.json"
    _write_bom(scan / bom_path, [{"name": "left-pad", "purl": "pkg:npm/left-pad@1.3.0"}])
    scan_directory.write_projects(
        str(scan),
        "js",
        [{"name": "caxa", "path": "caxa", "unit": "caxa", "boms": [bom_path], "assessed": True}],
    )
    scan_directory.write_workspace(str(scan), {"repositories": [{"name": "caxa"}]})
    report = {
        "auditMode": "direct",
        "results": [
            {
                "findings": [
                    {
                        "ruleId": "INT-005",
                        "severity": "low",
                        "category": "package-integrity",
                        "location": {
                            "bomRef": "pkg:npm/left-pad@1.3.0",
                            "purl": "pkg:npm/left-pad@1.3.0",
                        },
                        "_match": {
                            "purl": "pkg:npm/left-pad@1.3.0",
                            "properties": [
                                {"name": "internal:SrcFile", "value": "package-lock.json"}
                            ],
                        },
                    }
                ]
            }
        ],
    }
    audit_path = "analysis/cdx-audit/js/caxa/cdx-audit-js.json"
    (scan / audit_path).parent.mkdir(parents=True)
    (scan / audit_path).write_text(json.dumps(report))
    (scan / scan_directory.MANIFEST_FILE).write_text(
        json.dumps(
            {
                "sourceRoot": "../workspace",
                "files": [
                    {
                        "path": bom_path,
                        "role": "bom",
                        "projectUnit": "caxa",
                        "projectType": "js",
                        "projectToken": "caxa",
                    },
                    {
                        "path": audit_path,
                        "role": "raw-report",
                        "producer": "cdx-audit",
                        "projectType": "js",
                        "projectToken": "caxa",
                    },
                ],
            }
        )
    )
    rebuild_store(str(scan))
    files = [
        location["file"]
        for record in _store_records(scan)
        if record["producer"]["name"] == "cdx-audit"
        for location in record.get("locations") or []
    ]
    assert files == ["caxa/package-lock.json"]


#: PHP files of one project and whether their file-level code is reach.
PHP_SCRIPTS = {
    "pdf.php": True,
    "lib/pdf.inc": True,
    "views/pdf.phtml": True,
    "bin/pdf": True,
    "tests/bootstrap.php": False,
}


def _write_php_scan(scan_dir, bom_path):
    """A recorded PHP scan: one BOM with a Dompdf occurrence on line 5 of
    every script, and the usage slice of each script's file-level code."""
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "library",
                "name": "dompdf",
                "purl": "pkg:composer/dompdf/dompdf@v3.1.4",
                "evidence": {
                    "occurrences": [{"location": file, "line": 5} for file in PHP_SCRIPTS]
                },
            }
        ],
    }
    slices = []
    for file in PHP_SCRIPTS:
        call = {"name": "pdf", "resolvedMethod": "Dompdf\\Dompdf->__construct", "lineNumber": 5}
        slices.append(
            {
                "fileName": file,
                "fullName": f"{file}:<global>",
                "lineNumber": 1,
                "usages": [{"targetObj": call}],
            }
        )
    documents = {
        bom_path: ("bom", bom),
        "slices/php/root/usages.slices.json": (
            "slices",
            {"objectSlices": slices, "userDefinedTypes": []},
        ),
    }
    files = []
    for relative, (role, document) in documents.items():
        path = scan_dir / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(document), encoding="utf-8")
        files.append(scan_directory.classify_file(relative))
        assert files[-1]["role"] == role
    (scan_dir / scan_directory.MANIFEST_FILE).write_text(
        json.dumps({"files": files}), encoding="utf-8"
    )
    return bom


def _atom_usages(records):
    """The id and purls of every atom usage record, ordered by id."""
    return sorted(
        (record["id"], record["subject"].get("purls") or [], record["locations"][0]["file"])
        for record in records
        if record["producer"]["name"] == "atom" and record["kind"] == "usage"
    )


@pytest.mark.parametrize(
    "bom_path",
    ["boms/php/root/sbom-php.cdx.json", "sbom-php.cdx.json"],
    ids=["project-folder", "top-level"],
)
def test_a_rebuild_joins_php_file_level_usage_the_way_the_scan_does(tmp_path, bom_path):
    from depscan.lib.store_rebuild import rebuild_store

    scan_dir = tmp_path / "scan"
    src = tmp_path / "src"
    src.mkdir()
    args = build_parser().parse_args(
        ["--src", str(src), "--reports-dir", str(scan_dir), "-t", "php", "--profile", "research"]
    )
    ctx = pipeline.build_context(args)
    pipeline.stage_setup(ctx)
    scan = pipeline.TypeScan(project_type="php")
    scan.bom_dir = None
    # Written after the stage setup, which clears an earlier scan's output.
    bom = _write_php_scan(scan_dir, bom_path)
    scan.bom_files = [str(scan_dir / bom_path)]
    scan.adapter_results["cdxgen"] = cdxgen_adapter.extract(bom, source=bom_path)
    options = ReachabilityAnalysisKV(
        project_types=["php"], src_dir=str(src), bom_dir=str(scan_dir), source_root=str(src)
    )
    scanned = pipeline._attribute_atom_result(
        ctx, scan, pipeline._atom_adapter_result(ctx, scan, options)
    )
    rebuild_store(str(scan_dir))

    from_scan = _atom_usages(record.to_dict() for record in scanned.records)
    assert _atom_usages(_store_records(scan_dir)) == from_scan
    assert {file for _id, purls, file in from_scan if purls} == {
        file for file, reached in PHP_SCRIPTS.items() if reached
    }
    assert not any("record-skipped" == caveat.kind for caveat in scanned.caveats)


DOMPDF = "pkg:composer/dompdf/dompdf@v3.1.4"
PROCESS = "pkg:composer/symfony/process@v5.4.0"


def _write_two_project_php_scan(scan_dir, src):
    """A recorded per-project PHP scan: ``inc`` declares Dompdf and a
    require-dev Process; ``tools`` declares neither, its application code
    calls Dompdf and its test code calls Process."""

    def component(purl, namespace, **extra):
        properties = [{"name": "internal:Namespaces", "value": namespace}]
        return {"type": "library", "name": purl, "purl": purl, "properties": properties, **extra}

    def usage(file, call, **extra):
        node = {"name": "c", "resolvedMethod": call, "isExternal": True, "lineNumber": 3}
        return {
            "fileName": file,
            "fullName": "C->f",
            "lineNumber": 2,
            "usages": [{"targetObj": node}],
            **extra,
        }

    boms = {
        "inc": [
            component(DOMPDF, "Dompdf\\"),
            component(PROCESS, "Symfony\\Component\\Process\\", scope="optional"),
        ],
        "tools": [],
    }
    slices = {
        "inc": [usage("tests/ATest.php", "Symfony\\Component\\Process\\Process->mustRun")],
        "tools": [
            usage("report.php", "Dompdf\\Dompdf->loadHtml"),
            usage("tests/ATest.php", "Symfony\\Component\\Process\\Process->mustRun"),
        ],
    }
    files = []
    for token, components in boms.items():
        for usage_entry in slices[token]:
            source = src / token / usage_entry["fileName"]
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text("<?php\n", encoding="utf-8")
        documents = {
            "bom": (
                f"boms/php/{token}/sbom-php-{token}.cdx.json",
                {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components},
            ),
            "slices": (
                f"slices/php/{token}/usages.slices.json",
                {"objectSlices": slices[token], "userDefinedTypes": []},
            ),
        }
        for role, (relative, document) in documents.items():
            path = scan_dir / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(document), encoding="utf-8")
            files.append(
                {"path": relative, "role": role, "projectType": "php", "projectToken": token}
            )
    scan_directory.write_projects(
        str(scan_dir),
        "php",
        [{"name": token, "path": token, "boms": []} for token in boms],
    )
    (scan_dir / scan_directory.MANIFEST_FILE).write_text(
        json.dumps({"files": files, "sourceRoot": str(src)}), encoding="utf-8"
    )
    return [str(scan_dir / entry["path"]) for entry in files if entry["role"] == "bom"]


def test_a_rebuild_of_a_per_project_scan_keeps_the_project_folder_in_paths(tmp_path):
    from depscan.lib.store_rebuild import rebuild_store

    scan_dir = tmp_path / "scan"
    src = tmp_path / "src"
    src.mkdir()
    _write_two_project_php_scan(scan_dir, src)
    rebuild_store(str(scan_dir))

    assert {file for _id, _purls, file in _atom_usages(_store_records(scan_dir))} == {
        "inc/tests/ATest.php",
        "tools/report.php",
        "tools/tests/ATest.php",
    }


def test_a_rebuild_credits_another_projects_package_the_way_the_scan_does(tmp_path):
    from depscan.lib.store_rebuild import rebuild_store

    scan_dir = tmp_path / "scan"
    src = tmp_path / "src"
    src.mkdir()
    args = build_parser().parse_args(
        ["--src", str(src), "--reports-dir", str(scan_dir), "-t", "php", "--profile", "research"]
    )
    ctx = pipeline.build_context(args)
    pipeline.stage_setup(ctx)
    scan = pipeline.TypeScan(project_type="php")
    scan.bom_dir = None
    # Written after the stage setup, which clears an earlier scan's output.
    scan.bom_files = _write_two_project_php_scan(scan_dir, src)
    scan.root_results = [
        bom_lib.ProjectRootResult(
            root=str(src / token), safe_name=token, label=token, project_type="php"
        )
        for token in ("inc", "tools")
    ]
    scan.adapter_results["cdxgen"] = cdxgen_adapter.extract(
        json.loads(Path(scan.bom_files[0]).read_text()),
        source="boms/php/inc/sbom-php-inc.cdx.json",
    )
    options = ReachabilityAnalysisKV(
        project_types=["php"], src_dir=str(src), bom_dir=str(scan_dir), source_root=str(src)
    )
    scanned = pipeline._attribute_atom_result(
        ctx, scan, pipeline._atom_adapter_result(ctx, scan, options)
    )
    rebuild_store(str(scan_dir))

    from_scan = _atom_usages(record.to_dict() for record in scanned.records)
    assert _atom_usages(_store_records(scan_dir)) == from_scan
    assert [(file, purls) for _id, purls, file in from_scan if purls] == [
        ("tools/report.php", [DOMPDF])
    ]
    # The one record left unattributed for a reason is named, the credited one is not.
    details = " ".join(caveat.detail for caveat in scanned.caveats)
    assert "tools/tests/ATest.php" not in details
    assert "tools/report.php" not in details
