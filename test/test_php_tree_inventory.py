"""A per-project PHP scan lists the packages of the whole tree.

A project's own run starts in its folder, so it cannot see that the folder is
a WordPress plugin, or what sits below no project at all.
"""

import json
import os
import subprocess

import pytest

from depscan.cli_options import build_parser
from depscan.lib import bom as bom_lib
from depscan.lib import pipeline, placement, scan_diff, scan_directory
from depscan.lib.workspace import discover

PLUGIN = "pkg:generic/wordpress/plugin/litespeed-cache@7.8.1"
CORE = "pkg:generic/wordpress/wordpress@7.0"
DOMPDF = "pkg:composer/dompdf/dompdf@v3.1.4"
TWIG = "pkg:composer/twig/twig@v3.10.3"
SODIUM = "wp-includes/sodium_compat"
PLUGIN_DIR = "wp-content/plugins/litespeed-cache"


def _write(root, name, text="{}"):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _site(src):
    """WordPress and a plugin, each folder with a ``composer.json``, and a
    fixture project."""
    _write(src, f"{SODIUM}/composer.json", '{"name": "paragonie/sodium_compat"}')
    _write(src, f"{PLUGIN_DIR}/composer.json", '{"name": "litespeed/lab"}')
    _write(src, "tests/fixtures/app/composer.json")
    _write(src, "wp-includes/version.php", '<?php $wp_version = "7.0";\n')
    return src


def _component(purl):
    name, version = purl.split("/")[-1].split("@")
    return {"type": "library", "bom-ref": purl, "purl": purl, "name": name, "version": version}


TREE = [_component(CORE), _component(PLUGIN), _component(TWIG), _component(DOMPDF)]
PROJECTS = {SODIUM: [_component(DOMPDF)]}


def _cdxgen(monkeypatch, src, tree=TREE, seen=None):
    """A cdxgen whose run over a tree lists ``tree``, or fails when it is
    None, and whose run in a project lists what ``PROJECTS`` names."""

    def create_bom(bom_file, src_dir, options=None):
        whole = not (options or {})["no_recurse"]
        if whole and seen is not None:
            seen.append((src_dir, options))
        relative = os.path.relpath(src_dir, src).replace(os.sep, "/")
        components = tree if whole else PROJECTS.get(relative, [])
        with open(bom_file, "w", encoding="utf-8") as fp:
            json.dump({"bomFormat": "CycloneDX", "components": components or []}, fp)
        if components is None:
            return bom_lib.BomResult(success=False, failure_reason="cdxgen exited with status 1")
        return bom_lib.BomResult(success=True, bom_files=[bom_file], primary=bom_file)

    monkeypatch.setattr(bom_lib, "create_bom", create_bom)


def _context(tmp_path, src, *extra):
    args = build_parser().parse_args(
        ["--src", str(src), "--reports-dir", str(tmp_path / "reports"), "-t", "php", *extra]
    )
    ctx = pipeline.build_context(args)
    pipeline.stage_setup(ctx)
    return ctx, pipeline.TypeScan(project_type="php")


def _inventory(tmp_path, monkeypatch, src, *extra, tree=TREE, seen=None):
    _cdxgen(monkeypatch, src, tree, seen)
    ctx, scan = _context(tmp_path, src, *extra)
    assert pipeline.stage_inventory(ctx, scan)
    return ctx, scan


def _purls(scan):
    return sorted(package["purl"] for package in scan.pkg_list)


SEMANTIC = ("--reachability-analyzer", "SemanticReachability")


def test_the_packages_of_the_whole_tree_are_loaded_once(tmp_path, monkeypatch):
    src = _site(tmp_path / "site")
    seen = []

    ctx, scan = _inventory(
        tmp_path, monkeypatch, src, *SEMANTIC, "--cdxgen-args=--exclude docs/**", seen=seen
    )

    assert _purls(scan) == sorted([CORE, PLUGIN, TWIG, DOMPDF])
    document = os.path.join(ctx.reports_dir, "sbom-php.cdx.json")
    assert scan.bom_files[-1] == document
    [(src_dir, options)] = seen
    assert src_dir == ctx.src_dir
    assert options["reachability_analyzer"] == "off"
    assert not options["install_deps"]
    assert {"tests/fixtures/app/**", "docs/**"} <= set(options["cdxgen_excludes"])
    # It is no project: the projects file and the namespaces leave it out.
    projects = scan_directory.read_projects(str(ctx.reports_dir))["php"]
    assert "root" not in [entry["name"] for entry in projects]
    declared, _project_of, _types = scan_directory.composer_namespace_projects(
        str(ctx.reports_dir), scan.bom_files, {}
    )
    assert "root" not in {token for _unit, _type, token in declared}


def test_fixtures_are_listed_only_when_asked_for(tmp_path, monkeypatch):
    src = _site(tmp_path / "site")
    seen = []

    _inventory(tmp_path, monkeypatch, src, *SEMANTIC, "--include-fixtures", seen=seen)

    assert "tests/fixtures/app/**" not in seen[0][1]["cdxgen_excludes"]


def test_a_single_run_of_the_tree_needs_no_second(tmp_path):
    src = _site(tmp_path / "site")
    ctx, scan = _context(tmp_path, src, "--reachability-analyzer", "off")

    assert pipeline._per_project_roots(ctx, scan) == []
    assert scan.inventory_trees == []


def test_a_library_no_project_lists_is_not_graded_unused(tmp_path, monkeypatch):
    src = _site(tmp_path / "site")

    _ctx, scan = _inventory(tmp_path, monkeypatch, src, *SEMANTIC, "--profile", "research")

    # A project lists Dompdf, and the plugin and WordPress are no libraries.
    assert TWIG in scan.reach_gaps
    assert "no project lists the package" in scan.reach_gaps[TWIG]
    assert not {PLUGIN, CORE} & set(scan.reach_gaps)


def test_a_failed_inventory_is_a_stated_gap_and_fails_nothing(tmp_path, monkeypatch):
    src = _site(tmp_path / "site")

    ctx, scan = _inventory(tmp_path, monkeypatch, src, *SEMANTIC, "--fail-on-error", tree=None)

    assert _purls(scan) == [DOMPDF]
    assert not os.path.exists(os.path.join(ctx.reports_dir, "sbom-php.cdx.json"))
    # The inventory stage records these in the manifest.
    [gap] = [r for r in scan.not_assessed if "the packages of the whole tree were not listed" in r]
    assert "cdxgen exited with status 1" in gap


def test_a_cdxgen_server_that_cannot_leave_folders_out_is_not_asked(tmp_path, monkeypatch):
    src = _site(tmp_path / "site")
    seen = []
    _cdxgen(monkeypatch, src, seen=seen)
    ctx, scan = _context(tmp_path, src, *SEMANTIC)
    ctx.depscan_options["cdxgen_server"] = "http://127.0.0.1:1"

    assert pipeline.stage_inventory(ctx, scan)

    assert seen == []
    assert any("a cdxgen server is not told" in reason for reason in scan.not_assessed)


def test_a_stored_scan_reads_the_inventory_back(tmp_path, monkeypatch):
    src = _site(tmp_path / "site")
    ctx, _scan = _inventory(tmp_path, monkeypatch, src, *SEMANTIC)

    entries = scan_directory.walk_files(str(ctx.reports_dir))

    [entry] = [e for e in entries if e["path"] == "sbom-php.cdx.json"]
    assert (entry["role"], entry["projectType"]) == ("bom", "php")
    assert os.path.join(ctx.reports_dir, "sbom-php.cdx.json") in pipeline.get_all_bom_files(
        str(ctx.reports_dir)
    )


@pytest.mark.parametrize("analyzer", ["off", "SemanticReachability"])
def test_a_workspace_lists_each_repository(tmp_path, monkeypatch, analyzer):
    ws = tmp_path / "ws"
    for unit in ("site", "app"):
        _write(ws / unit, "composer.json")
        _write(ws / unit, "composer.lock")
        subprocess.run(["git", "-C", str(ws / unit), "init", "-q"], check=True)
    _cdxgen(monkeypatch, ws)
    ctx, scan = _context(tmp_path, ws, "--reachability-analyzer", analyzer)
    ctx.workspace = discover(str(ws))

    assert pipeline.stage_inventory(ctx, scan)

    assert set(scan.inventory_boms) == {"app", "site"}
    for unit, document in scan.inventory_boms.items():
        relative = os.path.relpath(document, ctx.reports_dir).replace(os.sep, "/")
        assert relative == f"boms/{unit}/sbom-php.cdx.json"
        assert scan_directory.layout_place(document, str(ctx.reports_dir)) is None
    assert PLUGIN in _purls(scan)
    units = pipeline._unit_package_keys(scan)
    assert units["site"] and units["app"]


def test_a_second_scan_leaves_no_inventory_behind_when_it_fails(tmp_path, monkeypatch):
    src = _site(tmp_path / "site")
    ctx, _scan = _inventory(tmp_path, monkeypatch, src, *SEMANTIC)

    ctx, scan = _inventory(tmp_path, monkeypatch, src, *SEMANTIC, tree=None)

    assert PLUGIN not in _purls(scan)
    assert not os.path.exists(os.path.join(ctx.reports_dir, "sbom-php.cdx.json"))


def _finished(ctx, scan):
    """The scan directory as a finished scan leaves it: a finding on each
    package, the store and the manifest."""
    findings = [
        {
            "id": f"dsf1:{purl}",
            "category": "vulnerability",
            "rule_id": f"CVE-{purl}",
            "severity": "high",
            "components": [purl],
        }
        for purl in _purls(scan)
    ]
    rows = pipeline._component_rows(
        str(ctx.reports_dir), scan_directory.walk_files(str(ctx.reports_dir))
    )
    return scan_diff.Side(
        label="",
        source=str(ctx.reports_dir),
        kind=scan_diff.SCAN_DIRECTORY,
        findings=findings,
        reports_dir=str(ctx.reports_dir),
        placement=placement.from_rows(rows),
    )


@pytest.mark.parametrize("workspace", [False, True])
def test_a_finding_the_failed_inventory_would_list_is_never_called_fixed(
    tmp_path, monkeypatch, workspace
):
    src = tmp_path / "ws"
    site = _site(src / "site" if workspace else src)
    if workspace:
        subprocess.run(["git", "-C", str(site), "init", "-q"], check=True)
    monkeypatch.setitem(PROJECTS, f"site/{SODIUM}", PROJECTS[SODIUM])
    sides = []
    for label, tree in (("old", TREE), ("new", None)):
        _cdxgen(monkeypatch, src, tree)
        ctx, scan = _context(tmp_path / label, src, *SEMANTIC)
        if workspace:
            ctx.workspace = discover(str(src))
            assert ctx.workspace is not None
            scan_directory.write_workspace(str(ctx.reports_dir), ctx.workspace.to_dict())
        assert pipeline.stage_inventory(ctx, scan)
        side = _finished(ctx, scan)
        side.label = label
        sides.append(side)
    old, new = sides

    if workspace:
        assert old.placement is not None
        assert old.placement.of({"components": [PLUGIN]}).units == {"site"}
    comparison = scan_diff._Comparison(old, new)
    diff = comparison.run()

    assert diff.fixed == []
    assert {e.old["components"][0] for e in diff.not_scanned if e.old} == {CORE, PLUGIN, TWIG}
    assert all(
        e.reason and "could not list the php packages" in e.reason["detail"]
        for e in diff.not_scanned
    )
    assert [w["kind"] for w in comparison.warnings] == ["projects"]
    # The other way round the finding is new because nothing listed it before.
    old.label, new.label = "new", "old"
    reverse = scan_diff._Comparison(new, old).run()
    assert {e.reason["code"] for e in reverse.new if e.reason} == {"coverage-added"}
    # Two scans that both failed looked at the same things.
    assert scan_diff._Comparison(new, new).warnings == []
