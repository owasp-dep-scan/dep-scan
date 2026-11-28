"""The per-project BOM step: the per-root arguments, the isolation of a
failing root, and the merged result the scan reads."""

import json
import os
from types import SimpleNamespace

import pytest

from depscan.lib import bom as bom_lib
from depscan.lib.bom import ProjectRootResult, create_boms_per_root

ROOTS = None


def _make_roots(tmp_path):
    roots = []
    for name in ("services_a", "services_b", "services_c"):
        root = tmp_path / name
        root.mkdir(exist_ok=True)
        roots.append((str(root), name))
    return roots


def _options(tmp_path):
    return {
        "project_type": ["js"],
        "profile": "research",
        "fail_on_error": False,
    }


class _CreateBomSpy:
    """A stand-in for :func:`create_bom` that records each root's options."""

    def __init__(self, failing=(), documents=True):
        self.calls = []
        self.failing = set(failing)
        self.documents = documents

    def __call__(self, bom_file, src_dir, options=None):
        self.calls.append((bom_file, src_dir, dict(options or {})))
        root_name = os.path.basename(src_dir)
        if root_name in self.failing:
            return bom_lib.BomResult(
                success=False, failure_reason="cdxgen exited with status 1"
            )
        files = []
        if self.documents:
            os.makedirs(os.path.dirname(bom_file), exist_ok=True)
            document = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {"type": "library", "name": "dep", "purl": f"pkg:npm/dep@{root_name}"}
                ],
            }
            with open(bom_file, "w", encoding="utf-8") as fp:
                json.dump(document, fp)
            files = [bom_file]
        return bom_lib.BomResult(success=True, bom_files=files, primary=files[0] if files else None)


@pytest.fixture()
def spy(monkeypatch):
    def install(failing=(), documents=True):
        stub = _CreateBomSpy(failing=failing, documents=documents)
        monkeypatch.setattr(bom_lib, "create_bom", stub)
        return stub

    return install


def test_every_root_gets_its_own_run_and_names(tmp_path, spy):
    stub = spy()
    roots = _make_roots(tmp_path)
    result = create_boms_per_root(str(tmp_path), roots, str(tmp_path / "reports"), _options(tmp_path))
    assert result.success
    assert len(stub.calls) == 3
    for bom_file, src_dir, options in stub.calls:
        # The run is one project per invocation, from the project's own
        # directory, with names that cannot collide with another root's.
        assert options.get("no_recurse") is True
        assert options.get("slices_prefix") == f"js-{os.path.basename(src_dir)}"
        assert options.get("analysis_subdir") == os.path.basename(src_dir)
        assert bom_file.endswith(f"sbom-js-{os.path.basename(src_dir)}.cdx.json")
        assert os.path.dirname(os.path.abspath(bom_file)) == str(tmp_path / "reports")
    # The BOMs are kept per root, in root order, and no single one is
    # nominated: the scan reads them together.
    assert [os.path.basename(f) for f in result.bom_files] == [
        "sbom-js-services_a.cdx.json",
        "sbom-js-services_b.cdx.json",
        "sbom-js-services_c.cdx.json",
    ]
    assert result.primary is None
    assert [r.safe_name for r in result.root_results] == [
        "services_a",
        "services_b",
        "services_c",
    ]


def test_a_per_project_run_carries_no_lifecycle_mode(tmp_path, spy):
    """The per-project run is the invocation matrix's shape: one research
    run per project, whose document is that project's own BOM. The
    lifecycle stages of the calling scan are not repeated per root, and the
    per-root options carry no lifecycle paths that could aggregate the tree
    again."""
    stub = spy()
    roots = _make_roots(tmp_path)
    options = _options(tmp_path)
    options["lifecycle_analysis_mode"] = True
    options["build_bom_file"] = str(tmp_path / "reports" / "sbom-build-js.cdx.json")
    create_boms_per_root(str(tmp_path), roots, str(tmp_path / "reports"), options)
    assert stub.calls
    for _bom, _src, call_options in stub.calls:
        assert call_options.get("lifecycle_analysis_mode") is False
        assert call_options.get("lifecycles") == []
        assert "build_bom_file" not in call_options
        assert "prebuild_bom_file" not in call_options
        assert "postbuild_bom_file" not in call_options


def test_a_failing_root_does_not_stop_the_others(tmp_path, spy):
    spy(failing={"services_b"})
    roots = _make_roots(tmp_path)
    result = create_boms_per_root(str(tmp_path), roots, str(tmp_path / "reports"), _options(tmp_path))
    # The roots that ran keep their documents; the failed root is recorded
    # with the reason and the scan goes on.
    assert result.success
    assert len(result.bom_files) == 2
    failed = [r for r in result.root_results if not r.success]
    assert [r.safe_name for r in failed] == ["services_b"]
    assert "cdxgen exited with status 1" in (failed[0].failure_reason or "")
    assert any(
        "project services_b: cdxgen exited with status 1" in reason
        for reason in result.not_assessed
    )


def test_fail_on_error_stops_the_scan_on_a_failed_root(tmp_path, spy):
    spy(failing={"services_b"})
    roots = _make_roots(tmp_path)
    options = _options(tmp_path)
    options["fail_on_error"] = True
    with pytest.raises(bom_lib.ScanFailureError):
        create_boms_per_root(str(tmp_path), roots, str(tmp_path / "reports"), options)


def test_a_root_without_documents_is_not_assessed(tmp_path, spy):
    spy(documents=False)
    roots = _make_roots(tmp_path)
    result = create_boms_per_root(str(tmp_path), roots, str(tmp_path / "reports"), _options(tmp_path))
    assert not result.success
    assert result.bom_files == []
    assert all(not r.success for r in result.root_results)
    assert all("was not created" in (r.failure_reason or "") for r in result.root_results)


def test_a_stale_document_of_an_earlier_run_is_removed(tmp_path, spy):
    roots = _make_roots(tmp_path)
    reports = tmp_path / "reports"
    reports.mkdir()
    stale = reports / "sbom-js-services_b.cdx.json"
    stale.write_text('{"bomFormat": "CycloneDX", "components": []}')
    stale_slices = reports / "js-services_b-usages.slices.json"
    stale_slices.write_text("{}")
    spy()
    create_boms_per_root(str(tmp_path), roots, str(reports), _options(tmp_path))
    # The stale BOM is gone; the run wrote its own document in its place.
    with open(stale, encoding="utf-8") as fp:
        document = json.load(fp)
    assert document["components"][0]["purl"] == "pkg:npm/dep@services_b"


def test_per_project_roots_gate(tmp_path, monkeypatch):
    from depscan.lib.pipeline import _per_project_roots

    args = type("Args", (), {})()
    args.bom = None
    args.bom_dir = None
    args.search_purl = None
    ctx = type("Ctx", (), {})()
    ctx.args = args
    ctx.src_dir = str(tmp_path)
    ctx.depscan_options = {"reachability_analyzer": "SemanticReachability"}

    def make_ctx(**changes):
        c = type("Ctx", (), {})()
        c.args = args
        c.src_dir = str(tmp_path)
        c.depscan_options = {"reachability_analyzer": "SemanticReachability", **changes}
        return c

    # One project below the scan root keeps the single invocation.
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "package.json").write_text("{}")
    scan = type("Scan", (), {})()
    scan.project_type = "js"
    assert _per_project_roots(make_ctx(), scan) == []
    # Two projects run per project.
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "package.json").write_text("{}")
    roots = _per_project_roots(make_ctx(), scan)
    assert [os.path.basename(r) for r, _name in roots] == ["api", "web"]
    # Reachability off keeps the single invocation.
    scan.project_type = "js"
    assert _per_project_roots(make_ctx(reachability_analyzer="off"), scan) == []
    # A type without markers never runs per project.
    scan.project_type = "universal"
    assert _per_project_roots(make_ctx(), scan) == []


def test_usage_gaps_of_a_partial_root_name_its_packages(tmp_path, monkeypatch):
    from analysis_lib.findings.vdr_convert import comparable_purl
    from depscan.lib.pipeline import _mark_root_usage_gaps

    reports = tmp_path / "reports"
    reports.mkdir()
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "library", "name": "dep", "purl": "pkg:npm/dep@1.0.0", "bom-ref": "dep"},
        ],
    }
    bom_file = reports / "sbom-js-partial.cdx.json"
    bom_file.write_text(json.dumps(document))
    scan = type("Scan", (), {})()
    scan.project_type = "js"
    scan.root_results = [
        ProjectRootResult(
            root=str(tmp_path / "partial"),
            safe_name="partial",
            success=True,
            not_assessed=["project partial: atom did not finish within its timeout and was stopped"],
        )
    ]
    ctx = type("Ctx", (), {})()
    ctx.reports_dir = str(reports)
    ctx.usage_not_assessed = {}
    _mark_root_usage_gaps(ctx, scan)
    assert ctx.usage_not_assessed[comparable_purl("pkg:npm/dep@1.0.0")] == (
        "project partial: atom did not finish within its timeout and was stopped"
    )


def test_a_root_whose_bom_never_existed_owes_no_package_lines(tmp_path):
    scan = type("Scan", (), {})()
    scan.project_type = "js"
    scan.root_results = [
        ProjectRootResult(
            root=str(tmp_path / "broken"),
            safe_name="broken",
            success=False,
            failure_reason="cdxgen exited with status 1",
        )
    ]
    ctx = type("Ctx", (), {})()
    ctx.reports_dir = str(tmp_path / "reports")
    ctx.usage_not_assessed = {}
    from depscan.lib.pipeline import _mark_root_usage_gaps

    _mark_root_usage_gaps(ctx, scan)
    assert ctx.usage_not_assessed == {}


def test_vdr_of_a_per_project_scan_is_named_for_the_type(tmp_path):
    from depscan.lib.pipeline import _vdr_file_path

    scan = type("Scan", (), {})()
    scan.bom_file = None
    scan.bom_dir = None
    scan.project_roots = [(str(tmp_path / "web"), "web")]
    ctx = type("Ctx", (), {})()
    ctx.reports_dir = str(tmp_path)
    vdr_path = _vdr_file_path(ctx, scan)
    assert vdr_path is not None
    assert os.path.basename(vdr_path) == "depscan-universal.vdr.json"


def test_a_timed_out_root_marks_only_its_own_atom_records(tmp_path, monkeypatch):
    """The atom records of a per-project scan carry the timeout caveat of
    their own root: one slow project's stopped atom run does not mark the
    other projects' records, and the other roots' results stay completed."""
    from depscan.lib import pipeline

    root_a, root_b = tmp_path / "proj_a", tmp_path / "proj_b"
    root_a.mkdir()
    root_b.mkdir()
    slices_a = tmp_path / "js-proj_a-usages.slices.json"
    slices_b = tmp_path / "js-proj_b-usages.slices.json"
    for path in (slices_a, slices_b):
        path.write_text(
            json.dumps(
                {
                    "objectSlices": [
                        {
                            "fullName": "app",
                            "fileName": "app.py",
                            "lineNumber": 1,
                            "usages": [],
                        }
                    ]
                }
            )
        )
    timeout_reason = (
        "atom did not finish within its timeout and was stopped; the reachability "
        "slices are missing or incomplete"
    )
    scan = SimpleNamespace(
        project_type="js",
        not_assessed=[f"project proj_a: {timeout_reason}"],
        root_results=[
            ProjectRootResult(
                root=str(root_a),
                safe_name="proj_a",
                success=True,
                not_assessed=[f"project proj_a: {timeout_reason}"],
            ),
            ProjectRootResult(root=str(root_b), safe_name="proj_b", success=True),
        ],
        bom_files=[],
        cdxgen_reads={},
        adapter_results={},
        pkg_list=[],
        bom_dir=str(tmp_path),
        reachability_succeeded=True,
        reached_purls={},
        reached_services={},
        endpoint_reached_purls={},
        introspection_gate_missed=[],
        ungraded_usage_records=0,
    )
    ctx = SimpleNamespace(
        atom_results={},
        source_root=str(tmp_path),
        doctor_report=None,
        args=SimpleNamespace(
            bom=None, bom_dir=None, search_purl=None, reachability_analyzer="off", profile=None
        ),
    )
    options = SimpleNamespace(
        slices_files=[str(slices_a), str(slices_b)], openapi_spec_files=[], bom_dir=str(tmp_path),
        bom_files=[],
    )
    result = pipeline._atom_adapter_result(ctx, scan, options)
    assert result is not None and result.status == "completed"
    records = result.records
    assert records, "both slices files should have been read"
    by_source = {str(r.source): r for r in records}
    timed_out = by_source["js-proj_a-usages.slices.json"]
    healthy = by_source["js-proj_b-usages.slices.json"]
    # Only the timed-out root's records carry the timeout caveat.
    assert any(c.kind == "timeout" for c in timed_out.caveats)
    assert not any(c.kind == "timeout" for c in healthy.caveats)


def test_project_workers_reads_the_environment(monkeypatch, tmp_path_factory, spy):
    """DEPSCAN_PROJECT_WORKERS sets how many projects of a type run at
    once; a value that is not a number falls back to one with a warning,
    never a crash. Both values run every root and write every root's
    document."""
    roots = _make_roots(tmp_path_factory.mktemp("workers-roots"))
    for raw in ("not-a-number", "2"):
        monkeypatch.setenv("DEPSCAN_PROJECT_WORKERS", raw)
        spy()
        result = create_boms_per_root(
            str(tmp_path_factory.mktemp("workers-src")),
            roots,
            str(tmp_path_factory.mktemp("workers-reports")),
            _options(roots[0][0]),
        )
        assert result.success and len(result.bom_files) == 3
