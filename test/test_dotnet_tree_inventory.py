"""A per-project .NET scan lists the packages of the whole tree.

A project's own run starts in its folder, so it misses what is recorded
elsewhere: the SDK's ``artifacts/obj``, a ``paket.lock`` at the solution root.
"""

import json
import os
import subprocess
from test.test_php_tree_inventory import _component, _finished, _purls, _write

import pytest
from analysis_lib import search
from analysis_lib.findings.reach_scope import ReachScope, assess_reach
from analysis_lib.purls import comparable_purl

from depscan.cli_options import build_parser
from depscan.lib import bom as bom_lib
from depscan.lib import pipeline, scan_diff, scan_directory
from depscan.lib.utils import detect_project_type
from depscan.lib.workspace import discover

BSON = "pkg:nuget/Newtonsoft.Json.Bson@1.0.2"
JSON = "pkg:nuget/Newtonsoft.Json@12.0.1"
NLOG = "pkg:nuget/NLog@5.0.0"
LOG4NET = "pkg:nuget/log4net@2.0.8"
VERSIONLESS = {"type": "library", "bom-ref": "pkg:nuget/log4net", "purl": "pkg:nuget/log4net"}

TREE = [_component(BSON), _component(JSON), _component(NLOG)]
PROJECTS = {"App": [_component(BSON)], "Tool": [_component(BSON)]}


def _solution(src):
    _write(src, "App/App.csproj", "<Project />")
    _write(src, "Tool/Tool.fsproj", "<Project />")
    return src


def _cdxgen(monkeypatch, src, tree=TREE, projects=PROJECTS, seen=None):
    """A cdxgen whose run over a tree lists ``tree``, or fails when it is
    None, and whose run in a project lists what ``projects`` names for its
    folder."""

    def create_bom(bom_file, src_dir, options=None):
        whole = not (options or {})["no_recurse"]
        if whole and seen is not None:
            seen.append((src_dir, options))
        components = tree if whole else projects.get(os.path.basename(src_dir), [])
        with open(bom_file, "w", encoding="utf-8") as fp:
            json.dump({"bomFormat": "CycloneDX", "components": components or []}, fp)
        if components is None:
            return bom_lib.BomResult(success=False, failure_reason="cdxgen exited with status 1")
        return bom_lib.BomResult(success=True, bom_files=[bom_file], primary=bom_file)

    monkeypatch.setattr(bom_lib, "create_bom", create_bom)


def _context(tmp_path, src, *extra):
    args = build_parser().parse_args(
        ["--src", str(src), "--reports-dir", str(tmp_path / "reports"), "-t", "dotnet", *extra]
    )
    ctx = pipeline.build_context(args)
    pipeline.stage_setup(ctx)
    return ctx, pipeline.TypeScan(project_type="dotnet")


def _inventory(tmp_path, monkeypatch, src, *extra, seen=None, **cdxgen):
    _cdxgen(monkeypatch, src, seen=seen, **cdxgen)
    ctx, scan = _context(tmp_path, src, *extra)
    assert pipeline.stage_inventory(ctx, scan)
    return ctx, scan


def _comparable(*purls):
    return {comparable_purl(purl) for purl in purls}


def test_the_packages_of_the_whole_tree_are_loaded_once(tmp_path, monkeypatch):
    src = _solution(tmp_path / "solution")
    seen = []

    ctx, scan = _inventory(tmp_path, monkeypatch, src, seen=seen)

    assert _purls(scan) == sorted([BSON, JSON, NLOG])
    document = os.path.join(ctx.reports_dir, "sbom-dotnet.cdx.json")
    assert scan.bom_files[-1] == document
    [(src_dir, options)] = seen
    assert src_dir == ctx.src_dir
    assert options["reachability_analyzer"] == "off"
    assert not options["install_deps"]
    [entry] = [
        e
        for e in scan_directory.walk_files(str(ctx.reports_dir))
        if e["path"] == "sbom-dotnet.cdx.json"
    ]
    assert (entry["role"], entry["projectType"]) == ("bom", "dotnet")
    assert scan_directory.read_tree_inventories(str(ctx.reports_dir)) == [
        {"projectType": "dotnet", "assessed": True}
    ]


def test_a_package_only_the_tree_lists_is_not_graded_unused(tmp_path, monkeypatch):
    src = _solution(tmp_path / "solution")

    # The default scan: dosai reads the projects and atom's slices are not asked for.
    ctx, scan = _inventory(tmp_path, monkeypatch, src)

    assert set(scan.reach_gaps) == _comparable(JSON, NLOG)
    assert "no project's BOM lists this version" in scan.reach_gaps[comparable_purl(JSON)]
    assert set(ctx.usage_not_assessed) == _comparable(JSON, NLOG)
    scope = ReachScope(
        analyzers=["dosai"],
        succeeded=True,
        reached_by={"dosai": {BSON, NLOG}},
        gaps=scan.reach_gaps,
    )
    assert assess_reach(scope, JSON)[0] == "not_assessed"
    # What dosai did reach keeps its reach.
    assert assess_reach(scope, NLOG)[0] == "likely"


def test_a_package_a_project_lists_is_loaded_from_it_and_is_no_gap(tmp_path, monkeypatch):
    src = _solution(tmp_path / "solution")

    _ctx, scan = _inventory(tmp_path, monkeypatch, src)

    assert _purls(scan).count(BSON) == 1
    assert set(scan.reach_gaps) == _comparable(JSON, NLOG)


def test_a_version_only_the_tree_states_is_searched(tmp_path, monkeypatch):
    src = _solution(tmp_path / "solution")
    projects = {"App": [VERSIONLESS], "Tool": [VERSIONLESS]}
    _ctx, scan = _inventory(
        tmp_path, monkeypatch, src, tree=[_component(LOG4NET)], projects=projects
    )
    asked = []

    def search_packages_batched(locators, **_kwargs):
        asked.extend(locator.get("purl") for locator in locators)
        return iter(())

    monkeypatch.setattr(search, "search_packages_batched", search_packages_batched)
    search.find_vulns("dotnet", scan.pkg_list)

    assert asked == [LOG4NET]


def test_a_failed_inventory_is_a_stated_gap_and_fails_nothing(tmp_path, monkeypatch):
    src = _solution(tmp_path / "solution")
    ctx, _scan = _inventory(tmp_path, monkeypatch, src)

    ctx, scan = _inventory(tmp_path, monkeypatch, src, "--fail-on-error", tree=None)

    assert _purls(scan) == [BSON]
    # The document of the earlier scan is gone as well.
    assert not os.path.exists(os.path.join(ctx.reports_dir, "sbom-dotnet.cdx.json"))
    [gap] = [r for r in scan.not_assessed if "the packages of the whole tree were not listed" in r]
    assert "paket.lock" in gap
    assert "WordPress" not in gap
    assert "cdxgen exited with status 1" in gap


def test_a_single_project_needs_no_second_run(tmp_path):
    two = _solution(tmp_path / "two")
    one = tmp_path / "one"
    _write(one, "App/App.csproj", "<Project />")

    ctx, scan = _context(tmp_path / "a", two)
    pipeline._per_project_roots(ctx, scan)
    assert len(scan.inventory_trees) == 1

    ctx, scan = _context(tmp_path / "b", one)
    assert pipeline._per_project_roots(ctx, scan) == []
    assert scan.inventory_trees == []


def test_a_scan_without_reachability_needs_no_second_run(tmp_path):
    src = _solution(tmp_path / "solution")

    ctx, scan = _context(tmp_path / "a", src)
    pipeline._per_project_roots(ctx, scan)
    assert len(scan.inventory_trees) == 1

    ctx, scan = _context(tmp_path / "b", src, "--reachability-analyzer", "off")
    assert pipeline._per_project_roots(ctx, scan) == []
    assert scan.inventory_trees == []


def _repositories(ws):
    for unit in ("api", "worker"):
        _solution(ws / unit)
        subprocess.run(["git", "-C", str(ws / unit), "init", "-q"], check=True)
    return ws


@pytest.mark.parametrize("analyzer", ["off", "FrameworkReachability"])
def test_a_workspace_lists_each_repository(tmp_path, monkeypatch, analyzer):
    ws = _repositories(tmp_path / "ws")
    _cdxgen(monkeypatch, ws)
    ctx, scan = _context(tmp_path, ws, "--reachability-analyzer", analyzer)
    ctx.workspace = discover(str(ws))

    assert pipeline.stage_inventory(ctx, scan)

    assert set(scan.inventory_boms) == {"api", "worker"}
    for unit, document in scan.inventory_boms.items():
        relative = os.path.relpath(document, ctx.reports_dir).replace(os.sep, "/")
        assert relative == f"boms/{unit}/sbom-dotnet.cdx.json"
    assert JSON in _purls(scan)
    units = pipeline._unit_package_keys(scan)
    assert len(units["api"]) == len(units["worker"]) == len(TREE)
    assert (comparable_purl(JSON) in scan.reach_gaps) == (analyzer != "off")


@pytest.mark.parametrize("workspace", [False, True])
def test_a_finding_the_failed_inventory_would_list_is_never_called_fixed(
    tmp_path, monkeypatch, workspace
):
    src = tmp_path / "ws"
    if workspace:
        _repositories(src)
    else:
        _solution(src)
    sides = []
    for label, tree in (("old", TREE), ("new", None)):
        _cdxgen(monkeypatch, src, tree)
        ctx, scan = _context(tmp_path / label, src)
        if workspace:
            ctx.workspace = discover(str(src))
            assert ctx.workspace is not None
            scan_directory.write_workspace(str(ctx.reports_dir), ctx.workspace.to_dict())
        assert pipeline.stage_inventory(ctx, scan)
        side = _finished(ctx, scan)
        side.label = label
        sides.append(side)

    diff = scan_diff._Comparison(*sides).run()

    assert diff.fixed == []
    assert {e.old["components"][0] for e in diff.not_scanned if e.old} == {JSON, NLOG}
    assert all(
        e.reason and "could not list the dotnet packages" in e.reason["detail"]
        for e in diff.not_scanned
    )


@pytest.mark.parametrize("name", ["App.csproj", "App.vbproj", "App.fsproj"])
def test_every_dotnet_project_file_is_detected(tmp_path, name):
    _write(tmp_path, f"src/{name}", "<Project />")

    assert "dotnet" in detect_project_type(str(tmp_path))
