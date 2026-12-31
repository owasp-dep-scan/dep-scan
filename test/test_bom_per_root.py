"""The per-project BOM step: the per-root arguments, the isolation of a
failing root, and the merged result the scan reads."""

import json
import os
from types import SimpleNamespace

import pytest

from depscan.lib import bom as bom_lib
from depscan.lib.bom import ProjectRootResult, create_boms_per_root
from depscan.lib.projects import ProjectRoot

ROOTS = None


def _make_roots(tmp_path):
    roots = []
    for name in ("services_a", "services_b", "services_c"):
        root = tmp_path / name
        root.mkdir(exist_ok=True)
        roots.append(ProjectRoot(root=str(root), token=name))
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
            return bom_lib.BomResult(success=False, failure_reason="cdxgen exited with status 1")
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
        return bom_lib.BomResult(
            success=True, bom_files=files, primary=files[0] if files else None
        )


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
    result = create_boms_per_root(
        str(tmp_path), roots, str(tmp_path / "reports"), _options(tmp_path)
    )
    assert result.success
    assert len(stub.calls) == 3
    for bom_file, src_dir, options in stub.calls:
        # The run is one project per invocation, from the project's own
        # directory, in directories that cannot collide with another root's.
        assert options.get("no_recurse") is True
        token = os.path.basename(src_dir)
        assert options.get("slices_prefix") == f"js-{token}"
        assert options.get("analysis_subdir") == f"js-{token}"
        # The layout gives the run its own directories: the BOM and its
        # introspection report under boms/<type>/<token>/, the slices files
        # under slices/<type>/<token>/, the atom side files under
        # analysis/atom/<type>/<token>/.
        assert options.get("project_token") == token
        assert options.get("slices_dir") == str(tmp_path / "reports" / "slices" / "js" / token)
        assert options.get("side_files_dir") == str(
            tmp_path / "reports" / "analysis" / "atom" / "js" / token
        )
        # The tools' paths are spelled from the scanned tree, and blint waits
        # for the whole tree.
        assert options.get("scan_root") == str(tmp_path)
        assert options.get("skip_blint_review") is True
        assert bom_file.endswith(f"sbom-js-{token}.cdx.json")
        assert os.path.dirname(os.path.abspath(bom_file)) == str(
            tmp_path / "reports" / "boms" / "js" / token
        )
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


@pytest.mark.parametrize("analyzer", ["FrameworkReachability", "SemanticReachability", "off"])
def test_a_per_project_run_is_deep_when_reachability_is_on(tmp_path, spy, analyzer):
    stub = spy()
    options = {**_options(tmp_path), "profile": "generic", "reachability_analyzer": analyzer}
    create_boms_per_root(str(tmp_path), _make_roots(tmp_path), str(tmp_path / "reports"), options)
    assert stub.calls
    for _bom, _src, call_options in stub.calls:
        research = (call_options.get("deep"), call_options.get("profile")) == (True, "research")
        assert research is (analyzer != "off")


def test_a_failing_root_does_not_stop_the_others(tmp_path, spy):
    spy(failing={"services_b"})
    roots = _make_roots(tmp_path)
    result = create_boms_per_root(
        str(tmp_path), roots, str(tmp_path / "reports"), _options(tmp_path)
    )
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
    result = create_boms_per_root(
        str(tmp_path), roots, str(tmp_path / "reports"), _options(tmp_path)
    )
    assert not result.success
    assert result.bom_files == []
    assert all(not r.success for r in result.root_results)
    assert all("was not created" in (r.failure_reason or "") for r in result.root_results)
    # The type's own failure names every project and why.
    assert result.failure_reason is not None
    assert result.failure_reason.startswith("no project of the type 'js' produced a BOM: ")
    for name in ("services_a", "services_b", "services_c"):
        assert (
            f"{name} (the BOM for the project '{name}' was not created)" in result.failure_reason
        )


def test_a_crash_in_one_root_is_that_roots_failure(tmp_path, spy, monkeypatch):
    stub = spy()

    def crashing(bom_file, src_dir, options=None):
        if os.path.basename(src_dir) == "services_b":
            raise ValueError("unexpected document")
        return stub(bom_file, src_dir, options=options)

    monkeypatch.setattr(bom_lib, "create_bom", crashing)
    roots = _make_roots(tmp_path)
    result = create_boms_per_root(
        str(tmp_path), roots, str(tmp_path / "reports"), _options(tmp_path)
    )
    assert result.success
    assert [r.safe_name for r in result.root_results if r.success] == ["services_a", "services_c"]
    failed = [r for r in result.root_results if not r.success][0]
    assert failed.failure_reason == (
        "the BOM step for the project 'services_b' failed: ValueError: unexpected document"
    )


def test_every_failed_root_of_a_tool_is_counted(tmp_path, monkeypatch):
    from analysis_lib.evidence.adapters import AdapterResult, not_assessed

    def per_root(bom_file, src_dir, options=None):
        os.makedirs(os.path.dirname(bom_file), exist_ok=True)
        with open(bom_file, "w", encoding="utf-8") as fp:
            json.dump({"bomFormat": "CycloneDX", "components": []}, fp)
        name = os.path.basename(src_dir)
        result = (
            AdapterResult(status="completed", records=[], caveats=[])
            if name == "services_a"
            else not_assessed(f"rusi stopped in {name}")
        )
        return bom_lib.BomResult(
            success=True, bom_files=[bom_file], adapter_results={"rusi": result}
        )

    monkeypatch.setattr(bom_lib, "create_bom", per_root)
    result = create_boms_per_root(
        str(tmp_path), _make_roots(tmp_path), str(tmp_path / "reports"), _options(tmp_path)
    )
    rusi = result.adapter_results["rusi"]
    assert rusi.status == "completed"
    details = [c.detail for c in rusi.caveats if c.kind == "record-skipped"]
    assert details == [
        "the rusi evidence of the project services_b was not assessed and holds no "
        "records: rusi stopped in services_b",
        "the rusi evidence of the project services_c was not assessed and holds no "
        "records: rusi stopped in services_c",
    ]


def test_blint_reviews_the_tree_once(tmp_path, spy, monkeypatch):
    spy()
    reviews = []
    monkeypatch.setattr(
        bom_lib,
        "_run_blint_review",
        lambda bom_file, src_dir, options: reviews.append((bom_file, src_dir)) or ["blint failed"],
    )
    options = {**_options(tmp_path), "techniques": ["binary-analysis"]}
    result = create_boms_per_root(
        str(tmp_path), _make_roots(tmp_path), str(tmp_path / "reports"), options
    )
    assert [src for _bom, src in reviews] == [str(tmp_path)]
    assert os.path.dirname(reviews[0][0]) == str(tmp_path / "reports")
    assert result.review_not_assessed == ["blint failed"]


def test_a_stale_document_of_an_earlier_run_is_removed(tmp_path, spy):
    roots = _make_roots(tmp_path)
    reports = tmp_path / "reports"
    reports.mkdir()
    stale = reports / "sbom-js-services_b.cdx.json"
    stale.write_text('{"bomFormat": "CycloneDX", "components": []}')
    stale_slices = reports / "js-services_b-usages.slices.json"
    stale_slices.write_text("{}")
    # The files of a single-project scan of the type, and of a project the
    # tree no longer holds, would read as this run's evidence.
    leftovers = [
        reports / "sbom-js.cdx.json",
        reports / "js-usages.slices.json",
        reports / "js-openapi.json",
        reports / "js-gone-reachables.slices.json",
        reports / "sbom-js-gone.cdx.json",
    ]
    for leftover in leftovers:
        leftover.write_text("{}")
    gone_dir = reports / "analysis" / "rusi" / "js-gone"
    gone_dir.mkdir(parents=True)
    (gone_dir / "rusi.json").write_text("{}")
    # Another type's files are not this type's to clear.
    other = reports / "python-usages.slices.json"
    other.write_text("{}")
    spy()
    create_boms_per_root(str(tmp_path), roots, str(reports), _options(tmp_path))
    # The stale document of the earlier layout is gone; the run wrote its
    # own in the project's place in the layout.
    assert not stale.exists()
    fresh = reports / "boms" / "js" / "services_b" / "sbom-js-services_b.cdx.json"
    with open(fresh, encoding="utf-8") as fp:
        document = json.load(fp)
    assert document["components"][0]["purl"] == "pkg:npm/dep@services_b"
    assert not stale_slices.exists()
    assert [path.name for path in leftovers if path.exists()] == []
    assert not gone_dir.exists()
    assert other.exists()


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
    assert [os.path.basename(root.root) for root in roots] == ["api", "web"]
    # Reachability off keeps the single invocation.
    scan.project_type = "js"
    assert _per_project_roots(make_ctx(reachability_analyzer="off"), scan) == []
    # A type without markers never runs per project.
    scan.project_type = "universal"
    assert _per_project_roots(make_ctx(), scan) == []


def test_usage_gaps_of_a_partial_root_name_its_packages(tmp_path, monkeypatch):
    from analysis_lib.purls import comparable_purl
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
    document["components"].append(
        {"type": "library", "name": "shared", "purl": "pkg:npm/shared@1.0.0", "bom-ref": "shared"}
    )
    bom_file = reports / "sbom-js-partial.cdx.json"
    bom_file.write_text(json.dumps(document))
    clean_file = reports / "sbom-js-clean.cdx.json"
    clean_file.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "components": [
                    {"type": "library", "name": "shared", "purl": "pkg:npm/shared@1.0.0"}
                ],
            }
        )
    )
    scan = type("Scan", (), {})()
    scan.project_type = "js"
    scan.root_results = [
        ProjectRootResult(
            root=str(tmp_path / "partial"),
            safe_name="partial",
            success=True,
            bom_files=[str(bom_file)],
            not_assessed=[
                "project partial: atom did not finish within its timeout and was stopped"
            ],
        ),
        ProjectRootResult(
            root=str(tmp_path / "clean"),
            safe_name="clean",
            success=True,
            bom_files=[str(clean_file)],
        ),
    ]
    ctx = type("Ctx", (), {})()
    ctx.reports_dir = str(reports)
    ctx.usage_not_assessed = {}
    _mark_root_usage_gaps(ctx, scan)
    assert ctx.usage_not_assessed == {
        comparable_purl("pkg:npm/dep@1.0.0"): (
            "project partial: atom did not finish within its timeout and was stopped"
        )
    }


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
    scan.project_roots = [ProjectRoot(root=str(tmp_path / "web"), token="web")]
    ctx = type("Ctx", (), {})()
    ctx.reports_dir = str(tmp_path)
    scan.project_type = "js"
    vdr_path = _vdr_file_path(ctx, scan)
    assert vdr_path is not None
    assert os.path.basename(vdr_path) == "sbom-js.vdr.json"
    # A second multi-project type writes its own file.
    scan.project_type = "python"
    assert os.path.basename(_vdr_file_path(ctx, scan) or "") == "sbom-python.vdr.json"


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
    reachables_a = tmp_path / "js-proj_a-reachables.slices.json"
    flow = {
        "label": "CALL",
        "name": "run",
        "isExternal": False,
        "parentMethodName": "app",
        "parentFileName": "app.py",
        "lineNumber": 1,
        "tags": "framework-input",
    }
    reachables_a.write_text(
        json.dumps([{"purls": ["pkg:npm/dep@1.0.0"], "flows": [flow, {**flow, "lineNumber": 2}]}])
    )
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
        slices_files=[str(slices_a), str(slices_b), str(reachables_a)],
        openapi_spec_files=[],
        bom_dir=str(tmp_path),
        bom_files=[],
    )
    result = pipeline._atom_adapter_result(ctx, scan, options)
    assert result is not None and result.status == "completed"
    records = result.records
    assert records, "both slices files should have been read"
    by_source = {str(r.source): r for r in records}
    timed_out = by_source["js-proj_a-usages.slices.json"]
    healthy = by_source["js-proj_b-usages.slices.json"]
    # Only the timed-out root's records carry the timeout caveat, the
    # reached flows that grade reachability among them.
    assert any(c.kind == "timeout" for c in timed_out.caveats)
    assert not any(c.kind == "timeout" for c in healthy.caveats)
    flows = [r for r in records if str(r.source) == "js-proj_a-reachables.slices.json"]
    assert flows and all(any(c.kind == "timeout" for c in r.caveats) for r in flows)
    # Each project's file names are spelled from the scanned tree.
    assert timed_out.locations[0].file == "proj_a/app.py"
    assert healthy.locations[0].file == "proj_b/app.py"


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
            _options(roots[0].root),
        )
        assert result.success and len(result.bom_files) == 3


def _bom(path, components, dependencies=None):
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components}
    if dependencies is not None:
        document["dependencies"] = dependencies
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document))
    return str(path)


def test_the_projects_file_records_and_classifies_the_projects(tmp_path):
    from depscan.lib.pipeline import _projects_from_scan_dir, _record_projects
    from depscan.lib.scan_directory import PROJECTS_FILE, read_projects, walk_files

    reports = tmp_path / "reports"
    web_bom = _bom(reports / "sbom-js-services_web.cdx.json", [])
    (reports / "js-services_web-usages.slices.json").write_text("[]")
    ctx = SimpleNamespace(src_dir=str(tmp_path / "src"), reports_dir=str(reports))
    scan = SimpleNamespace(
        project_type="js",
        root_results=[
            ProjectRootResult(
                root=str(tmp_path / "src" / "services" / "web"),
                safe_name="services_web",
                project_type="js",
                success=True,
                bom_files=[web_bom],
                package_count=0,
            ),
            ProjectRootResult(
                root=str(tmp_path / "src" / "tools"),
                safe_name="tools",
                project_type="js",
                success=False,
                not_assessed=["project tools: cdxgen exited with status 1"],
            ),
        ],
    )
    _record_projects(ctx, scan)
    assert read_projects(str(reports)) == {
        "js": [
            {
                "name": "services_web",
                "path": "services/web",
                "assessed": True,
                "boms": ["sbom-js-services_web.cdx.json"],
                "packages": 0,
                "notAssessed": [],
            },
            {
                "name": "tools",
                "path": "tools",
                "assessed": False,
                "boms": [],
                "packages": None,
                "notAssessed": ["project tools: cdxgen exited with status 1"],
            },
        ]
    }
    # The manifest names the files' project type, not the project's stem.
    entries = {entry["path"]: entry for entry in walk_files(str(reports))}
    assert entries["sbom-js-services_web.cdx.json"]["projectType"] == "js"
    assert entries["js-services_web-usages.slices.json"]["projectType"] == "js"
    assert entries[PROJECTS_FILE]["role"] == "report"
    # A later scan of the directory gets the projects back, below whatever
    # source directory it names.
    later = SimpleNamespace(source_root=str(tmp_path / "copy"))
    projects = _projects_from_scan_dir(later, SimpleNamespace(project_type="js"), str(reports))
    assert [(p.root, p.success, p.bom_files) for p in projects] == [
        (str(tmp_path / "copy" / "services" / "web"), True, [web_bom]),
        (str(tmp_path / "copy" / "tools"), False, []),
    ]
    # A scan of another single type finds none of them.
    assert (
        _projects_from_scan_dir(later, SimpleNamespace(project_type="python"), str(reports)) == []
    )


def test_a_later_scan_reads_back_the_fixtures_that_ran_and_not_the_skipped_ones(tmp_path):
    from depscan.lib.pipeline import _projects_from_scan_dir
    from depscan.lib.scan_directory import write_projects

    fixture = {"scope": "fixture", "assessed": False, "boms": []}
    write_projects(
        str(tmp_path),
        "js",
        [
            {
                **fixture,
                "name": "tests_ran",
                "path": "tests/ran",
                "included": True,
                "notAssessed": ["project tests/ran: cdxgen exited with status 1"],
            },
            {**fixture, "name": "tests_skipped", "path": "tests/skipped"},
        ],
    )
    write_projects(
        str(tmp_path), "python", [{**fixture, "name": "tests_skipped", "path": "tests/skipped"}]
    )
    ctx = SimpleNamespace(source_root=str(tmp_path / "src"))
    projects = _projects_from_scan_dir(ctx, SimpleNamespace(project_type="bom"), str(tmp_path))
    assert [(p.project_type, p.safe_name, p.success, p.not_assessed) for p in projects] == [
        ("js", "tests_ran", False, ["project tests/ran: cdxgen exited with status 1"])
    ]


def test_a_per_project_bom_is_read_with_paths_from_the_scanned_tree(tmp_path):
    from depscan.lib.pipeline import _cdxgen_adapter_result

    reports = tmp_path / "reports"
    component = {
        "type": "library",
        "name": "lodash",
        "purl": "pkg:npm/lodash@4.17.21",
        "bom-ref": "pkg:npm/lodash@4.17.21",
        "evidence": {"occurrences": [{"location": "src/index.js", "line": 3}]},
    }
    web = _bom(reports / "sbom-js-web.cdx.json", [component])
    api = _bom(reports / "sbom-js-api.cdx.json", [component])
    scan = SimpleNamespace(
        project_type="js",
        bom_dir=None,
        bom_files=[web, api],
        introspection_gate_missed=[],
        cdxgen_document_keys={},
        cdxgen_reads={},
        bom_documents={},
        root_results=[
            ProjectRootResult(
                root=str(tmp_path / "src" / name),
                safe_name=name,
                project_type="js",
                success=True,
                bom_files=[path],
            )
            for name, path in (("web", web), ("api", api))
        ],
    )
    ctx = SimpleNamespace(source_root=str(tmp_path / "src"), reports_dir=str(reports))
    result = _cdxgen_adapter_result(ctx, scan)
    assert result is not None
    files = sorted(location.file for record in result.records for location in record.locations)
    assert files == ["api/src/index.js", "web/src/index.js"]


def test_a_package_two_projects_declare_is_loaded_once_and_required_wins(tmp_path):
    from depscan.lib.pipeline import _load_packages

    dev = {
        "type": "library",
        "name": "a",
        "purl": "pkg:npm/a@1.0.0",
        "bom-ref": "a",
        "scope": "optional",
    }
    run = {**dev, "scope": "required"}
    first = _bom(tmp_path / "sbom-js-one.cdx.json", [dev])
    second = _bom(tmp_path / "sbom-js-two.cdx.json", [run])
    scan = SimpleNamespace(
        project_type="js", bom_dir=None, bom_file=None, bom_files=[first, second], pkg_list=[]
    )
    ctx = SimpleNamespace(purl_pkg_list=[], args=SimpleNamespace(search_purl=None))
    _load_packages(ctx, scan)
    assert [(p["purl"], p.get("scope")) for p in scan.pkg_list] == [
        ("pkg:npm/a@1.0.0", "required")
    ]


def test_the_dependency_trees_of_every_project_are_read(tmp_path):
    from analysis_lib.packages import get_all_lifecycle_pkgs, retrieve_bom_dependency_tree

    first = _bom(tmp_path / "one.json", [], [{"ref": "app-one", "dependsOn": ["a"]}])
    second = _bom(tmp_path / "two.json", [], [{"ref": "app-two", "dependsOn": ["b"]}])
    tree = retrieve_bom_dependency_tree(None, None, bom_files=[first, second])
    assert [entry["ref"] for entry in tree] == ["app-one", "app-two"]
    assert retrieve_bom_dependency_tree(None, None) == []
    assert len(get_all_lifecycle_pkgs(None, bom_files=[first, second])) == 7


def test_the_golem_reports_of_several_projects_keep_their_documents():
    from analysis_lib.evidence.adapters import AdapterResult, not_assessed
    from analysis_lib.go_build import GoBuild

    def root(name, result):
        documents = [f"{name}.cdx.json"]
        return ProjectRootResult(root=name, safe_name=name, bom_files=documents), {"golem": result}

    build = GoBuild({"github.com/a/b": {"v1"}}, True, "linux/amd64")
    merged = bom_lib._merge_root_adapter_results(
        [
            root("one", AdapterResult(status="completed", go_builds=[build])),
            root("two", AdapterResult(status="completed", go_builds=[build])),
            root("three", not_assessed("no report")),
        ]
    )["golem"]
    assert [b.bom_files for b in merged.go_builds] == [("one.cdx.json",), ("two.cdx.json",)]


def test_the_modules_of_a_project_golem_did_not_analyze_are_gaps(tmp_path):
    from analysis_lib.evidence.adapters import AdapterResult, not_assessed

    def root(name, result, *purls):
        document = _bom(tmp_path / f"{name}.json", [{"purl": p, "name": "x"} for p in purls], [])
        return ProjectRootResult(root=name, safe_name=name, label=name, bom_files=[document]), {
            "golem": result,
            "kosi": result,
        }

    roots = [
        root("one", AdapterResult(status="completed"), "pkg:golang/example.com/x@v1.0.0"),
        root(
            "two", not_assessed("no report"), "pkg:golang/example.com/y@v1.0.0", "pkg:npm/z@1.0.0"
        ),
    ]
    merged = bom_lib._merge_root_adapter_results(roots)
    assert merged["golem"].reach_gaps == {
        "pkg:golang/example.com/y@v1.0.0": "golem did not analyze the project two"
    }
    assert merged["kosi"].reach_gaps == {}
