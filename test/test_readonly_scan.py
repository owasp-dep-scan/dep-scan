"""A scan of a workspace: the units in the layout and the store, and the
scanned tree left exactly as the scan found it.

The repositories here are real git repositories, created with the same
scratch identity the workspace tests use; the scan runs with the database
and the cdxgen process stubbed, but every stage the scan itself runs
(discovery, the per-project invocation, the enrichment, the manifest and
the store) runs for real. The fake cdxgen writes the atom AST cache
(``<project>/.chen``) the real one's evidence run writes, so the test can
prove the scan removes the caches its own run created and nothing else.
"""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from depscan import api
from depscan.lib import doctor as doctor_mod
from depscan.lib import pipeline, vdb_setup
from depscan.lib.projects import ProjectRoot
from depscan.lib import html_report
from xbom_lib import cdxgen as cdxgen_mod

GIT = ["git", "-c", "core.fsmonitor=false", "--no-optional-locks"]
GIT_IDENTITY = ["-c", "user.name=dep-scan tests", "-c", "user.email=tests@example.com"]

BOM_DOCUMENT = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "components": [{"type": "library", "name": "fakedep", "purl": "pkg:pypi/fakedep@1.0"}],
}


def _run(args, cwd):
    result = subprocess.run(
        [*GIT, *args],
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


def _commit(repo):
    _run(["add", "-A"], repo)
    _run([*GIT_IDENTITY, "commit", "-m", "first", "--quiet"], repo)


@pytest.fixture()
def two_unit_workspace(tmp_path):
    """Two git repositories, each an npm project, and an output directory
    no repository backs."""
    for name in ("app", "lib"):
        repo = tmp_path / name
        repo.mkdir()
        (repo / "package.json").write_text('{"name": "%s"}' % name)
        (repo / "index.js").write_text("require('semver');\n")
        _run(["init", "--quiet", "-b", "main"], repo)
        _commit(repo)
    (tmp_path / "probe-out").mkdir()
    (tmp_path / "probe-out" / "result.json").write_text("{}")
    return tmp_path


def _tree_state(root: Path):
    """Every file below the root with its content digest, and the git
    status the before-and-after check compares, ignored files included."""
    state = {}
    for directory, dirs, names in os.walk(root):
        dirs[:] = [name for name in dirs if name != ".git"]
        for name in names:
            path = Path(directory) / name
            state[str(path.relative_to(root)).replace(os.sep, "/")] = hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
    status = subprocess.run(
        [*GIT, "status", "--porcelain", "--ignored"],
        cwd=str(root),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        encoding="utf-8",
        errors="replace",
        check=False,
    ).stdout
    return state, status


@pytest.fixture()
def readonly_stubs(monkeypatch):
    """Stub a scan's database, matching, supply-chain audit and cdxgen
    process. The fake cdxgen writes its BOM and creates the atom AST cache
    (``.chen``) in the directory it ran in, as the real one's evidence run
    does; a positive control asserts the cache was there before the finisher
    ran, so its absence afterwards is this scan's cleanup and not an
    artifact of a fake that wrote nothing."""
    calls: dict = {"cdxgen": [], "caches": [], "targets": []}

    monkeypatch.setattr(
        vdb_setup, "resolve_scan_vdb_image", lambda args: ("oras://vdb", False, "app-only")
    )
    monkeypatch.setattr(vdb_setup, "vdb_download_needed", lambda url, d: (False, ""))
    monkeypatch.setattr(vdb_setup, "configure_vdb_readonly", lambda: None)
    monkeypatch.setattr(vdb_setup, "ensure_vdb_usable", lambda: None)
    monkeypatch.setattr(pipeline, "get_pkgs_by_scope", lambda pkg_list: {})
    monkeypatch.setattr(
        pipeline, "get_pkg_list", lambda f: ([{"purl": "pkg:pypi/fakedep@1.0"}], [])
    )
    monkeypatch.setattr(html_report, "render_documents", lambda *a, **k: None)
    monkeypatch.setattr(pipeline.console, "save_text", lambda *a, **k: None)
    from test.conftest import fake_cdx_audit

    fake_cdx_audit(monkeypatch, {"risk": []})

    def fake_exec_tool(args, *a, **k):
        calls["cdxgen"].append([str(arg) for arg in args])
        argv = [str(arg) for arg in args]
        for index, arg in enumerate(argv):
            if index + 1 >= len(argv):
                break
            if arg == "-o":
                Path(argv[index + 1]).write_text(json.dumps(BOM_DOCUMENT), encoding="utf-8")
            elif arg.endswith("-slices-file"):
                Path(argv[index + 1]).write_text('{"columns": [], "callsites": []}')
            elif arg == "--introspect-json":
                Path(argv[index + 1]).write_text(
                    '{"overall": {"score": 72, "tier": "lockfile", "confidence": "high"}}'
                )
        # exec_tool takes the working directory and the environment as its
        # second and third arguments, by position or by keyword.
        cwd = k.get("cwd", a[0] if a else None)
        if cwd:
            chen = Path(cwd) / ".chen"
            chen.mkdir(exist_ok=True)
            (chen / "cache.bin").write_bytes(b"cache")
            calls["caches"].append(str(chen))
            # cargo writes its target directory where CARGO_TARGET_DIR
            # says, and into the project only without it.
            env = k.get("env", a[1] if len(a) > 1 else None) or {}
            target = Path(env.get("CARGO_TARGET_DIR") or Path(cwd) / "target")
            target.mkdir(parents=True, exist_ok=True)
            (target / "lib.rmeta").write_bytes(b"metadata")
            calls["targets"].append(str(target))
            # A maven or gradle run writes its build output into the project.
            if (Path(cwd) / "pom.xml").is_file():
                (Path(cwd) / "build" / "classes").mkdir(parents=True, exist_ok=True)
        return cdxgen_mod.BOMResult(success=True, command_output="BOM saved")

    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(cdxgen_mod, "exec_tool", fake_exec_tool)
    from depscan.lib import bom as bom_mod

    monkeypatch.setattr(bom_mod, "_local_cdxgen_found", lambda logger=None: True)
    monkeypatch.setattr(bom_mod, "_has_bundled_cdxgen", lambda: True)

    class StubVDRAnalyzer:
        def __init__(self, vdr_options):
            self.vdr_options = vdr_options

        def process(self):
            from analysis_lib.findings.exploitability import annotate_exploitability

            class _Result:
                success = True
                pkg_vulnerabilities = []
                direct_purls = {}
                reached_purls = {}
                reached_services = {}
                endpoint_reached_purls = {}
                exploitability = annotate_exploitability(
                    [], self.vdr_options.exploitability_inputs
                )
                prioritized_pkg_vuln_trees = {}

            return _Result()

    monkeypatch.setattr(pipeline, "VDRAnalyzer", StubVDRAnalyzer)
    python_tool = doctor_mod.ToolStatus(name="python", path=sys.executable, source="runtime")
    monkeypatch.setattr(
        doctor_mod, "build_tools", lambda: ([python_tool], {"python": python_tool})
    )
    return calls


def test_a_workspace_scan_runs_its_units_and_leaves_the_tree_untouched(
    two_unit_workspace, readonly_stubs, tmp_path
):
    """The scan records both units with their remote and commit, lays every
    document out under the unit's own directory, keeps the two projects of
    one token apart in the store, and leaves every repository exactly as it
    found it, atom's cache included."""
    import sqlite3

    from depscan.lib import scan_directory

    workspace = two_unit_workspace
    reports = tmp_path / "reports"
    before = {name: _tree_state(workspace / name) for name in ("app", "lib")}
    calls = readonly_stubs
    options = api.scan_options(
        src_dir_image=str(workspace),
        project_type=["js"],
        reports_dir=str(reports),
        profile="research",
        no_banner=True,
    )
    result = api.scan(options)
    assert result.reports_dir == str(reports)

    # The projects file names both units, and the manifest repeats them.
    recorded = scan_directory.read_projects(str(reports))
    entries = recorded.get("js") or []
    assert [(entry["unit"], entry["path"]) for entry in entries] == [
        ("app", "app"),
        ("lib", "lib"),
    ]
    manifest = scan_directory.read_manifest(str(reports))
    assert manifest is not None
    workspace_record = manifest.get("repositories") or {}
    repositories = workspace_record.get("repositories") or []
    assert {repository["name"] for repository in repositories} == {"app", "lib"}
    assert repositories[0]["remote"] == ""
    excluded = workspace_record.get("excludedDirectories") or []
    assert [entry["path"] for entry in excluded] == ["probe-out"]

    # The layout carries each unit's documents under the unit's own
    # directory; the two projects share the token ``<unit>``, and the
    # database keeps them apart by the repository column.
    assert (reports / "boms" / "app" / "js" / "app" / "sbom-js-app.cdx.json").is_file()
    assert (reports / "boms" / "lib" / "js" / "lib" / "sbom-js-lib.cdx.json").is_file()
    assert (reports / "slices" / "app" / "js" / "app" / "usages.slices.json").is_file()
    connection = sqlite3.connect(str(reports / "evidence.db"))
    try:
        rows = connection.execute(
            "SELECT repository, project_type, token FROM project ORDER BY repository"
        ).fetchall()
        assert rows == [("app", "js", "app"), ("lib", "js", "lib")]
        repository_rows = connection.execute("SELECT name FROM repository").fetchall()
        assert {row[0] for row in repository_rows} == {"app", "lib"}
        artifact_units = {
            row[0]
            for row in connection.execute(
                "SELECT DISTINCT repository FROM artifact WHERE repository IS NOT NULL"
            )
        }
        assert {"app", "lib"} <= artifact_units
        unitless = connection.execute(
            "SELECT path FROM artifact WHERE (repository IS NULL OR repository = '') AND "
            "(path LIKE 'boms/%' OR path LIKE 'slices/%' OR path LIKE 'analysis/%')"
        ).fetchall()
        assert unitless == []
    finally:
        connection.close()

    # The scan ran cdxgen twice, once per project, from the project's own
    # directory, and handed it --no-install-deps.
    assert len(calls["cdxgen"]) == 2
    for argv in calls["cdxgen"]:
        assert "--no-install-deps" in argv
        assert "--no-recurse" in argv
    cwds = {argv[-1] for argv in calls["cdxgen"]}
    assert cwds == {str(workspace / "app"), str(workspace / "lib")}

    # Every repository is exactly as the scan found it: the caches the run
    # wrote into the tree are gone, the lockfiles and node_modules an
    # install would have written never appeared, and git reports nothing
    # new, ignored files included.
    for name in ("app", "lib"):
        state, status = _tree_state(workspace / name)
        assert state == before[name][0], f"{name} gained or lost files"
        assert status == before[name][1], f"{name} git status changed: {status}"
        assert not list((workspace / name).rglob(".chen"))
        assert not list((workspace / name).rglob("target")), (
            f"{name} gained a build-state directory the scan did not remove"
        )


def test_the_same_project_token_in_two_units_keeps_its_records_apart(
    two_unit_workspace, readonly_stubs, tmp_path
):
    """A record without a location carries its unit and project token in
    its id, so the same document in both units gives two ids, and the
    store's collision suffixes never have to arbitrate."""
    from analysis_lib.evidence import store as evidence_store

    workspace = two_unit_workspace
    reports = tmp_path / "reports-same-token"
    options = api.scan_options(
        src_dir_image=str(workspace),
        project_type=["js"],
        reports_dir=str(reports),
        profile="research",
        no_banner=True,
    )
    api.scan(options)
    rows = evidence_store.dump(str(reports / "evidence.db")).splitlines()
    scan_rows = [line for line in rows if '"table":"scan"' in line]
    assert scan_rows
    connection = evidence_store.open_ro(str(reports / "evidence.db"))
    try:
        ids = (
            [
                row["id"]
                for row in connection.execute("SELECT id FROM evidence WHERE locations_count = 0")
            ]
            if _has_locations_count(connection)
            else [
                row[0]
                for row in connection.execute(
                    "SELECT e.id FROM evidence e LEFT JOIN evidence_location l "
                    "ON l.evidence_id = e.id WHERE l.evidence_id IS NULL"
                )
            ]
        )
    finally:
        connection.close()
    # The fixture's fakedep BOM produces no location-less records today;
    # the introspection documents of the two roots do, one per unit, and
    # their ids differ because the unit names them.
    unlocated = [record_id for record_id in ids if record_id.startswith("ev-")]
    assert len(unlocated) == len(set(unlocated))


def _has_locations_count(connection):
    names = {row[1] for row in connection.execute("PRAGMA table_info(evidence)").fetchall()}
    return "locations_count" in names


def test_per_project_roots_carry_the_unit_through_the_run(tmp_path):
    """The roots a workspace discovery returns name their unit, so the
    layout, the projects file and the record ids agree on the project a
    document belongs to."""
    from depscan.lib.exclusions import ExclusionSet
    from depscan.lib.projects import per_project_roots
    from depscan.lib import workspace as workspace_lib

    found = workspace_lib.discover(str(tmp_path))
    assert found is None
    for name in ("app", "lib"):
        repo = tmp_path / name
        repo.mkdir()
        (repo / "package.json").write_text("{}")
        _run(["init", "--quiet", "-b", "main"], repo)
        _commit(repo)
    found = workspace_lib.discover(str(tmp_path))
    roots = per_project_roots(str(tmp_path), "js", ExclusionSet(), workspace=found)
    assert sorted(root.unit or "" for root in roots) == ["app", "lib"]
    assert isinstance(roots[0], ProjectRoot)


def test_the_workspace_question_harness_scores_a_fixture_scan(
    two_unit_workspace, readonly_stubs, tmp_path
):
    """The question runner is an MCP client over the real server: against
    the two-unit fixture scan it starts `depscan mcp`, asks questions and
    scores the exact answers. A deliberately wrong expectation misses."""
    import json
    import subprocess

    workspace = two_unit_workspace
    reports = tmp_path / "reports-q"
    options = api.scan_options(
        src_dir_image=str(workspace),
        project_type=["js"],
        reports_dir=str(reports),
        profile="research",
        no_banner=True,
    )
    api.scan(options)
    questions = tmp_path / "questions.json"
    questions.write_text(
        json.dumps(
            {
                "schemaVersion": 1,
                "item": "fixture-questions",
                "questions": [
                    {
                        "id": "q-units",
                        "question": "Which repositories did the scan run?",
                        "tool": "list_projects",
                        "arguments": {"scan_dir": "{scan_dir}", "limit": 200},
                        "check": {
                            "kind": "unitNames",
                            "equals": ["app", "lib"],
                        },
                        "source": "the fixture's two repositories",
                    },
                    {
                        "id": "q-excluded",
                        "question": "Which directories were not walked?",
                        "tool": "list_projects",
                        "arguments": {"scan_dir": "{scan_dir}", "limit": 200},
                        "check": {"kind": "excludedPaths", "equals": ["probe-out"]},
                        "source": "the fixture's one non-repository directory",
                    },
                    {
                        "id": "q-wrong",
                        "question": "Which repositories did the scan run, wrongly spelled?",
                        "tool": "list_projects",
                        "arguments": {"scan_dir": "{scan_dir}", "limit": 200},
                        "check": {"kind": "unitNames", "equals": ["app"]},
                        "source": "a deliberately wrong expectation: the runner must miss it",
                    },
                ],
            }
        )
    )
    runner = Path(__file__).parent.parent / "contrib" / "corpus" / "workspace_questions.py"
    result = subprocess.run(
        [
            sys.executable,
            str(runner),
            "--scan-dir",
            str(reports),
            "--questions",
            str(questions),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=300,
        env={**os.environ},
    )
    assert "2 of 3 workspace questions answered exactly" in result.stdout, (
        result.stdout + result.stderr
    )
    assert "MISS q-wrong" in result.stdout
    assert result.returncode == 1


def _run_cli(monkeypatch, argv):
    from depscan import cli

    monkeypatch.setattr(sys, "argv", ["depscan", *argv])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    return excinfo.value.code


@pytest.mark.parametrize("flags", [[], ["--install-deps", "--include-fixtures"]])
def test_the_install_and_fixture_flags_reach_cdxgen_from_the_command_line(
    two_unit_workspace, readonly_stubs, tmp_path, monkeypatch, flags
):
    """--install-deps reaches the cdxgen argv and --include-fixtures runs the
    fixture project, both from the command line through the scan verb."""
    fixture = two_unit_workspace / "app" / "test" / "fx"
    fixture.mkdir(parents=True)
    (fixture / "package.json").write_text('{"name": "fx"}')
    _commit(two_unit_workspace / "app")
    reports = tmp_path / "reports-flags"
    _run_cli(
        monkeypatch,
        [
            "scan",
            str(two_unit_workspace),
            "--type",
            "js",
            "--reports-dir",
            str(reports),
            "--no-banner",
            *flags,
        ],
    )
    argvs = readonly_stubs["cdxgen"]
    cwds = sorted(argv[-1] for argv in argvs)
    if flags:
        assert all("--install-deps" in argv for argv in argvs)
        assert str(fixture) in cwds
    else:
        assert all("--no-install-deps" in argv for argv in argvs)
        assert str(fixture) not in cwds
    assert str(two_unit_workspace / "app") in cwds
    from depscan.lib import scan_directory

    paths = [entry["path"] for entry in scan_directory.read_projects(str(reports)).get("js") or []]
    # The fixture is listed once, scanned or not.
    assert paths.count("app/test/fx") == 1


def test_a_scan_without_a_scan_directory_still_leaves_the_tree_untouched(
    two_unit_workspace, readonly_stubs, tmp_path
):
    """The server's request path writes no scan directory; the caches its
    tools wrote into the tree are removed all the same."""
    workspace = two_unit_workspace
    options = api.scan_options(
        src_dir_image=str(workspace),
        project_type=["js"],
        reports_dir=str(tmp_path / "reports-nodir"),
        profile="research",
        no_banner=True,
    )
    api._run_stages(options, render=False, database=False)
    assert readonly_stubs["caches"], "the fake cdxgen wrote no cache to remove"
    assert not (tmp_path / "reports-nodir" / "depscan.manifest.json").exists()
    for name in ("app", "lib"):
        assert not list((workspace / name).rglob(".chen"))
        assert not list((workspace / name).rglob("target"))


def test_the_build_state_removal_spares_units_reports_and_existing_directories(
    readonly_stubs, tmp_path
):
    """A unit named build, a reports directory below a project's own build
    directory, and a bin directory the project already had all stay; the
    build directory each run created at its project root goes."""
    workspace = tmp_path / "ws"
    for name in ("build", "app"):
        repo = workspace / name
        repo.mkdir(parents=True)
        (repo / "pom.xml").write_text("<project/>")
        _run(["init", "--quiet", "-b", "main"], repo)
        _commit(repo)
    (workspace / "app" / "bin").mkdir()
    (workspace / "app" / "bin" / "tool.sh").write_text("echo")
    (workspace / "app" / ".gitignore").write_text("build/\n")
    _commit(workspace / "app")
    before = {name: _tree_state(workspace / name) for name in ("build", "app")}
    reports = workspace / "app" / "build" / "depscan"
    options = api.scan_options(
        src_dir_image=str(workspace),
        project_type=["java"],
        reports_dir=str(reports),
        profile="research",
        no_banner=True,
    )
    api.scan(options)
    assert len(readonly_stubs["cdxgen"]) == 2
    assert (reports / "depscan.manifest.json").is_file()
    assert (workspace / "build" / "pom.xml").is_file()
    assert not (workspace / "build" / "build").exists()
    assert (workspace / "app" / "bin" / "tool.sh").is_file()
    assert _tree_state(workspace / "build") == before["build"]
    # The app's ignored build directory holds the reports, which stay.
    assert (workspace / "app" / "build").is_dir()
    for target in readonly_stubs["targets"]:
        assert not target.startswith(str(workspace))


def _excludes_of(argv):
    """The patterns dep-scan passes, each bound to its --exclude."""
    return [arg.removeprefix("--exclude=") for arg in argv if arg.startswith("--exclude=")]


def test_a_universal_workspace_scan_runs_each_unit_from_its_root(
    two_unit_workspace, readonly_stubs, tmp_path
):
    """Without a type, a workspace runs each unit once from the unit's
    root, walked whole, with the unit's fixtures and ignored paths excluded,
    and its documents under the unit's layout; nothing runs from the
    workspace root."""
    workspace = two_unit_workspace
    app = workspace / "app"
    (app / "test" / "fx").mkdir(parents=True)
    (app / "test" / "fx" / "package.json").write_text("{}")
    (app / ".gitignore").write_text("out/\n")
    _commit(app)
    (app / "out").mkdir()
    (app / "out" / "package.json").write_text("{}")
    reports = tmp_path / "reports-universal"
    options = api.scan_options(
        src_dir_image=str(workspace),
        reports_dir=str(reports),
        profile="research",
        no_banner=True,
        cdxgen_args="--exclude lib/skip/**",
    )
    api.scan(options)
    argvs = readonly_stubs["cdxgen"]
    by_cwd = {argv[-1]: argv for argv in argvs}
    assert set(by_cwd) == {str(app), str(workspace / "lib")}
    for argv in argvs:
        assert "--no-recurse" not in argv
    assert {"test/fx/**", "out/**"} <= set(_excludes_of(by_cwd[str(app)]))
    assert "skip/**" in _excludes_of(by_cwd[str(workspace / "lib")])
    assert list((reports / "boms" / "app" / "universal").glob("*/sbom-universal-*.cdx.json"))
    from depscan.lib import scan_directory

    recorded = scan_directory.read_projects(str(reports)).get("universal") or []
    fixtures = [entry for entry in recorded if entry.get("scope") == "fixture"]
    assert [(entry["unit"], entry["path"]) for entry in fixtures] == [("app", "app/test/fx")]


def test_a_workspace_runs_its_projects_with_the_reachability_analyzer_off(
    two_unit_workspace, readonly_stubs, tmp_path
):
    options = api.scan_options(
        src_dir_image=str(two_unit_workspace),
        project_type=["js"],
        reports_dir=str(tmp_path / "reports-off"),
        reachability_analyzer="off",
        no_banner=True,
    )
    api.scan(options)
    cwds = sorted(argv[-1] for argv in readonly_stubs["cdxgen"])
    assert cwds == [str(two_unit_workspace / "app"), str(two_unit_workspace / "lib")]
    assert (tmp_path / "reports-off" / "boms" / "app" / "js").is_dir()


def test_a_single_repository_keeps_its_fixtures_out_of_the_run(
    two_unit_workspace, readonly_stubs, tmp_path
):
    app = two_unit_workspace / "app"
    (app / "tests" / "fx").mkdir(parents=True)
    (app / "tests" / "fx" / "package.json").write_text("{}")
    _commit(app)
    reports = tmp_path / "reports-single"
    options = api.scan_options(
        src_dir_image=str(app),
        project_type=["js"],
        reports_dir=str(reports),
        profile="research",
        no_banner=True,
    )
    api.scan(options)
    argvs = readonly_stubs["cdxgen"]
    assert len(argvs) == 1
    assert "tests/fx/**" in _excludes_of(argvs[0])
    from depscan.lib import scan_directory

    recorded = scan_directory.read_projects(str(reports)).get("js") or []
    assert [(entry["path"], entry["scope"]) for entry in recorded] == [("tests/fx", "fixture")]
