"""Every writer of a workspace scan puts the unit on the path, every reader
finds it there, and the layout reader decides the unit level from what the
scan was, not from how deep a path is."""

import json
import os
from types import SimpleNamespace

from depscan.lib import bom as bom_mod
from depscan.lib import pipeline, scan_directory


def _tool(name):
    return next(tool for tool in bom_mod._REACHABILITY_TOOLS if tool.name == name)


def test_a_fallback_report_source_names_the_directory_it_was_written_to(tmp_path):
    options = {
        "reports_dir": str(tmp_path),
        "project_type": ["rust"],
        "project_token": "svc",
        "project_unit": "repoA",
    }
    tool = _tool("rusi")
    written = bom_mod._fallback_report_dir(str(tmp_path), tool.name, options)
    source = bom_mod._fallback_source_for(tool, options)
    assert os.path.normpath(os.path.dirname(os.path.join(tmp_path, source))) == os.path.normpath(
        written
    )
    assert source.startswith("analysis/rusi/repoA/rust/svc/")


def test_the_blint_review_lands_under_the_unit(tmp_path, monkeypatch):
    import xbom_lib.blint as blint_mod

    seen = {}

    def fake_review(targets, review_dir, **kwargs):
        seen["dir"] = review_dir
        return SimpleNamespace(success=True, command_output="", memory_safety_reason=None)

    monkeypatch.setattr(blint_mod, "run_blint_reviews", fake_review)
    src = tmp_path / "src"
    src.mkdir()
    options = {
        "reports_dir": str(tmp_path / "reports"),
        "project_type": ["js"],
        "project_unit": "repoA",
    }
    os.makedirs(options["reports_dir"])
    assert bom_mod._run_blint_review(str(tmp_path / "bom.json"), str(src), options) == []
    assert seen["dir"] == str(
        tmp_path / "reports" / "analysis" / "blint" / "repoA" / "js" / "root"
    )


def _workspace_scan_dir(reports):
    scan_directory.write_workspace(
        str(reports), {"repositories": [{"name": "repoA", "path": "repoA"}]}
    )


def test_an_audit_report_carries_the_unit_of_the_bom_it_audits(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    _workspace_scan_dir(reports)
    ctx = SimpleNamespace(reports_dir=str(reports))
    scan = SimpleNamespace(project_type="js")
    bom_path = reports / "boms" / "repoA" / "js" / "svc" / "sbom-js-svc.cdx.json"
    path = pipeline._audit_report_file(ctx, scan, None, bom_path=str(bom_path))
    assert os.path.relpath(path, reports).replace(os.sep, "/") == (
        "analysis/cdx-audit/repoA/js/svc/cdx-audit-js.json"
    )


def test_the_predictive_audit_runs_once_per_unit(tmp_path, monkeypatch):
    reports = tmp_path / "reports"
    reports.mkdir()
    _workspace_scan_dir(reports)
    ctx = SimpleNamespace(reports_dir=str(reports))
    scan = SimpleNamespace(project_type="js")
    places = []
    monkeypatch.setattr(
        pipeline,
        "_run_predictive_audit_once",
        lambda ctx, scan, cmd, version, boms, ns, records, caveats, place: places.append(
            (place, len(boms))
        ),
    )
    boms = [
        str(reports / "boms" / "a" / "js" / "a" / "sbom-js-a.cdx.json"),
        str(reports / "boms" / "b" / "js" / "b" / "sbom-js-b.cdx.json"),
        str(reports / "boms" / "b" / "js" / "b_web" / "sbom-js-b_web.cdx.json"),
    ]
    pipeline._run_predictive_audit(ctx, scan, "cdx-audit", "1", boms, None, [], [])
    assert places == [(("a", "a"), 1), (("b", None), 2)]


def test_the_license_report_is_split_by_unit(tmp_path):
    bom = tmp_path / "sbom.json"
    bom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {"name": "x", "version": "1", "purl": "pkg:npm/x@1", "type": "library"}
                ],
            }
        )
    )
    scan = SimpleNamespace(
        root_results=[SimpleNamespace(unit="repoA", bom_files=[str(bom)])],
    )
    units = pipeline._unit_package_keys(scan)
    assert set(units) == {"repoA"} and units["repoA"]


def test_the_layout_level_comes_from_the_scan_not_the_depth(tmp_path):
    deep = "analysis/atom/js/root/extra/x.json"
    # A scan without units: the fourth segment is never a unit, however
    # deep the file sits.
    assert scan_directory.layout_place(deep, workspace=False) == ("analysis", None, "js", "root")
    entry = scan_directory.classify_file(deep, workspace=False)
    assert "projectUnit" not in entry and entry["projectToken"] == "root"
    # A workspace scan directory says so itself.
    reports = tmp_path / "reports"
    reports.mkdir()
    assert scan_directory.is_workspace_scan(str(reports)) is False
    assert scan_directory.layout_place(deep, str(reports)) == ("analysis", None, "js", "root")
    _workspace_scan_dir(reports)
    assert scan_directory.is_workspace_scan(str(reports)) is True
    place = scan_directory.layout_place("analysis/rusi/repoA/js/svc/rusi.json", str(reports))
    assert place == ("analysis", "repoA", "js", "svc")
    # A workspace path one level short names no project.
    assert scan_directory.layout_place("boms/js/svc/x.json", workspace=True) is None
    entry = scan_directory.classify_file("boms/repoA/js/svc/sbom-js-svc.cdx.json", workspace=True)
    assert entry["projectUnit"] == "repoA" and entry["projectToken"] == "svc"


def test_an_artifact_without_a_recorded_unit_takes_its_layout_unit(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    _workspace_scan_dir(reports)
    files = [
        {
            "path": "analysis/rusi/repoA/rust/svc/rusi.json",
            "role": "raw-report",
            "producer": "rusi",
        }
    ]
    rows = pipeline._artifact_rows(files, str(reports))
    assert rows[0]["repository"] == "repoA"


def test_a_bom_directory_read_finds_a_units_reports(tmp_path):
    tool = _tool("rusi")
    names = bom_mod._layout_report_names(tool, ["rust"], "svc", unit="repoA")
    assert "slices/repoA/rust/svc/semantics.slices.json" in names
    assert any(name.startswith("analysis/rusi/repoA/rust/svc/") for name in names)
