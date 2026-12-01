"""The workspace model: the units a scanned tree holds, the checkouts that
repeat one of them, the directories nothing is walked in, and the fixture
projects a repository carries.

Every repository here is created with real git commands, so the worktrees
carry the ``.git`` file shape a developer's workspace holds; the git
invocations run with a scratch identity and never touch the network.
"""

import os
import subprocess

import pytest

from depscan.lib import workspace
from depscan.lib.exclusions import ExclusionSet
from depscan.lib.projects import per_project_roots

GIT = ["git", "-c", "core.fsmonitor=false", "--no-optional-locks"]
GIT_IDENTITY = ["-c", "user.name=dep-scan tests", "-c", "user.email=tests@example.com"]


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


def _commit(repo, message):
    _run(["add", "-A"], repo)
    _run([*GIT_IDENTITY, "commit", "-m", message, "--quiet"], repo)


def _repo(path, files):
    path.mkdir(parents=True)
    for name, content in files.items():
        target = path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    _run(["init", "--quiet", "-b", "main"], path)
    _commit(path, "first")
    return path


@pytest.fixture()
def ws(tmp_path):
    """A workspace with the shapes the model tells apart.

    ``app`` is a repository with an npm project at its root and a fixture
    project under ``test/``; ``app-same`` is a worktree of it at the same
    commit; ``app-branch`` is a worktree at another commit; ``scratch`` is
    a directory no repository backs and that ``.gitignore`` names; and
    ``lib`` is a second repository with a python project."""
    app = _repo(tmp_path / "app", {"package.json": '{"name": "app"}'})
    # The fixture project is a committed directory of the app repository,
    # the shape test fixtures take: no repository of its own, a manifest of
    # its own, deliberately vulnerable.
    fixture = app / "test" / "vulnerable-fixture"
    fixture.mkdir(parents=True)
    (fixture / "package.json").write_text('{"name": "fixture"}')
    _commit(app, "fixture")
    (tmp_path / ".gitignore").write_text("scratch/\n")
    (tmp_path / "scratch").mkdir()
    (tmp_path / "scratch" / "output.txt").write_text("scan output")
    (tmp_path / "probe-out").mkdir()
    (tmp_path / "probe-out" / "result.json").write_text("{}")
    lib = _repo(tmp_path / "lib", {"requirements.txt": "six==1.16.0\n"})
    same = tmp_path / "app-same"
    _run(["worktree", "add", "--quiet", str(same), "HEAD"], app)
    branch = tmp_path / "app-branch"
    # A branch one worktree holds cannot be checked out twice, so the
    # second worktree carries its own branch, committed there.
    _run(["worktree", "add", "--quiet", "-b", "feature", str(branch), "HEAD"], app)
    (branch / "package.json").write_text('{"name": "app", "version": "2.0.0"}')
    _commit(branch, "second")
    return tmp_path


def test_the_workspace_names_the_units_and_the_excluded_directories(ws):
    found = workspace.discover(str(ws))
    assert found is not None
    # The worktree at the same commit is a duplicate of app, so three units
    # run and one directory pair is excluded.
    assert [repository.name for repository in found.repositories] == [
        "app",
        "app-branch",
        "lib",
    ]
    by_name = {repository.name: repository for repository in found.repositories}
    assert by_name["app"].commit == _run(["rev-parse", "HEAD"], ws / "app").strip()
    assert by_name["lib"].remote == ""
    assert by_name["app"].dirty is False
    # Every child directory of the workspace that is no repository is
    # excluded whole, whatever a workspace-level .gitignore says: the
    # workspace itself is no repository, so its ignore file names nothing.
    excluded = {entry["path"]: entry["reason"] for entry in found.excluded}
    assert set(excluded) == {"probe-out", "scratch"}
    assert "not a git repository" in excluded["probe-out"]


def test_a_worktree_at_the_same_commit_is_a_duplicate(ws):
    found = workspace.discover(str(ws))
    assert found is not None
    assert [repository.name for repository in found.repositories] == [
        "app",
        "app-branch",
        "lib",
    ]
    duplicates = found.duplicates
    assert [(duplicate["name"], duplicate["duplicateOf"]) for duplicate in duplicates] == [
        ("app-same", "app")
    ]
    app = found.repository_by_name("app")
    assert app is not None
    assert duplicates[0]["commit"] == app.commit
    assert "not scanned again" in duplicates[0]["reason"]


def test_a_worktree_at_another_commit_is_its_own_unit(ws):
    found = workspace.discover(str(ws))
    assert found is not None
    app = found.repository_by_name("app")
    branch = found.repository_by_name("app-branch")
    assert app is not None and branch is not None
    assert app.commit != branch.commit


def test_the_units_discover_their_projects_and_the_fixture_scope(ws):
    found = workspace.discover(str(ws))
    assert found is not None
    roots = per_project_roots(str(ws), "js", ExclusionSet(), workspace=found)
    scanned = [(root.unit, root.token) for root in roots if not root.fixture]
    fixtures = [(root.unit, root.token) for root in roots if root.fixture]
    assert ("lib", None) not in scanned
    assert ("app", "app") in scanned
    assert ("app-branch", "app-branch") in scanned
    # Both worktrees of app carry its committed fixture directory, each as
    # a fixture of its own unit.
    assert fixtures == [
        ("app", "app_test_vulnerable-fixture"),
        ("app-branch", "app-branch_test_vulnerable-fixture"),
    ]


def test_the_fixture_root_carries_its_repository_and_path(ws):
    found = workspace.discover(str(ws))
    assert found is not None
    roots = per_project_roots(str(ws), "js", ExclusionSet(), workspace=found)
    fixtures = [root for root in roots if root.fixture and root.unit == "app"]
    assert len(fixtures) == 1
    assert fixtures[0].root == str(ws / "app" / "test" / "vulnerable-fixture")


def test_a_repositories_files_keep_ignored_trees_out_and_untracked_projects_in(tmp_path):
    app = _repo(tmp_path / "app", {"package.json": "{}", "src/index.js": "//"})
    (app / "build").mkdir()
    (app / "build" / "package.json").write_text('{"name": "build-output"}')
    (app / ".gitignore").write_text("build/\n")
    _commit(app, "ignore build")
    # A project not yet committed and named by no ignore rule is part of
    # the repository's files, so the scan reads it.
    (app / "untracked" / "svc").mkdir(parents=True)
    (app / "untracked" / "svc" / "package.json").write_text('{"name": "v"}')
    repository = workspace.Repository(
        name="app",
        path=str(app),
        tracked=workspace.tracked_files(str(app)),
    )
    from depscan.lib.projects import _type_roots_of_unit

    roots = _type_roots_of_unit(str(app), "js", ExclusionSet(), repository)
    assert roots == [str(app), str(app / "untracked" / "svc")]
    assert str(app / "build") not in roots


def test_a_repository_whose_tracked_set_is_unknown_walks_as_it_stands(tmp_path):
    app = _repo(tmp_path / "app", {"package.json": "{}"})
    repository = workspace.Repository(name="app", path=str(app), tracked=None)
    from depscan.lib.projects import _type_roots_of_unit

    roots = _type_roots_of_unit(str(app), "js", ExclusionSet(), repository)
    assert roots == [str(app)]


def test_fixture_rules_cover_the_named_directories_and_the_pytest_paths(tmp_path):
    app = _repo(
        tmp_path / "app",
        {
            "pyproject.toml": '[tool.pytest.ini_options]\ntestpaths = ["slowtests"]\n',
            "slowtests/helper/package.json": "{}",
        },
    )
    test_paths = workspace.pytest_test_paths(str(app))
    assert test_paths == ["slowtests"]
    assert workspace.is_fixture_path(str(app), "slowtests/helper", tuple(test_paths))
    assert workspace.is_fixture_path(str(app), "tests/unit")
    assert workspace.is_fixture_path(str(app), "__tests__/x")
    assert workspace.is_fixture_path(str(app), "testdata/y")
    assert workspace.is_fixture_path(str(app), "js-pnpm-metadata-repotest")
    assert not workspace.is_fixture_path(str(app), "lib")


def test_the_workspace_record_names_the_units_for_the_manifest(ws):
    found = workspace.discover(str(ws))
    assert found is not None
    record = found.to_dict()
    names = [repository["name"] for repository in record["repositories"]]
    assert names == ["app", "app-branch", "lib"]
    assert record["repositories"][0]["path"] == "app"
    assert record["duplicates"][0]["name"] == "app-same"
    assert record["excludedDirectories"][0]["path"] == "probe-out"


def test_a_repository_tree_is_no_workspace(tmp_path):
    app = _repo(tmp_path / "app", {"package.json": "{}"})
    # A repository is not a workspace, and a tree holding one repository is
    # scanned as a workspace over that single unit.
    assert workspace.discover(str(app)) is None
    plain = _repo(tmp_path / "plain", {"requirements.txt": ""})
    del plain
    found = workspace.discover(str(tmp_path))
    assert found is not None and found.repositories
    assert found.repositories[0].name == "app"


def test_unit_names_survive_the_token_rule(tmp_path):
    assert workspace.safe_unit_name("cdxgen", str(tmp_path / "cdxgen")) == "cdxgen"
    odd = tmp_path / "weird name"
    assert workspace.safe_unit_name(".", str(odd)).startswith("unit-")
    assert workspace.safe_unit_name("", str(odd)).startswith("unit-")


def test_windows_separators_never_reach_a_unit_or_record_path(tmp_path):
    """The layout spells every path it records with forward slashes, and
    the workspace names are single segments on every platform."""
    from depscan.lib.scan_directory import classify_file, layout_place

    place = layout_place("boms\\wt-cdxgen\\js\\root\\sbom-js-root.cdx.json")
    assert place == ("boms", "wt-cdxgen", "js", "root")
    # The manifest walk spells every path with forward slashes before it
    # classifies, so the classifier reads the unit from that spelling.
    entry = classify_file("analysis/atom/wt-cdxgen/js/root/js-root.atom")
    assert entry["projectUnit"] == "wt-cdxgen"
    assert entry["projectType"] == "js"
    assert entry["projectToken"] == "root"
    assert entry["producer"] == "atom"
    repository = workspace.Repository(
        name="wt-cdxgen",
        path=str(tmp_path / "wt-cdxgen"),
        tracked=frozenset({"lib\\version.js".replace("\\", "/")}),
    )
    assert workspace.is_tracked_file(repository.tracked, "lib/version.js")
    assert workspace.relative_path(str(tmp_path), str(tmp_path / "wt-cdxgen")) == "wt-cdxgen"


def test_a_monorepo_subdirectory_is_a_single_repository_scan(tmp_path):
    """A directory git places inside a work tree is never a workspace, even
    when it holds a nested repository of its own."""
    mono = _repo(
        tmp_path / "mono",
        {"packages/svc/package.json": "{}", "packages/lib/package.json": "{}"},
    )
    _repo(mono / "packages" / "inner", {"package.json": "{}"})
    assert workspace.discover(str(mono / "packages")) is None
    assert workspace.work_tree_top(str(mono / "packages")) == os.path.realpath(mono)
    roots = per_project_roots(str(mono / "packages"), "js", ExclusionSet(), workspace=None)
    assert {os.path.basename(root.root) for root in roots} >= {"svc", "lib"}


def test_submodules_nested_and_unborn_repositories_are_units(tmp_path):
    ws_root = tmp_path / "ws"
    ws_root.mkdir()
    library = _repo(tmp_path / "outside" / "lib-src", {"package.json": '{"name": "lib"}'})
    app = _repo(ws_root / "app", {"package.json": "{}"})
    _run(
        [
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "--quiet",
            str(library),
            "vendor/lib",
        ],
        app,
    )
    _commit(app, "submodule")
    _repo(app / "nested", {"package.json": '{"name": "nested"}'})
    unborn = ws_root / "fresh"
    unborn.mkdir()
    (unborn / "package.json").write_text("{}")
    _run(["init", "--quiet", "-b", "main"], unborn)
    found = workspace.discover(str(ws_root))
    assert found is not None
    paths = {
        repository.name: workspace.relative_path(str(ws_root), repository.path)
        for repository in found.repositories
    }
    assert paths == {
        "app": "app",
        "app_nested": "app/nested",
        "app_vendor_lib": "app/vendor/lib",
        "fresh": "fresh",
    }
    app_unit = found.repository_by_name("app")
    assert app_unit is not None
    assert set(app_unit.nested) == {"nested", "vendor/lib"}
    assert not any(name.startswith(("nested/", "vendor/")) for name in app_unit.tracked or ())
    fresh = found.repository_by_name("fresh")
    assert fresh is not None and fresh.commit == ""
    assert "package.json" in (fresh.tracked or ())
    roots = per_project_roots(str(ws_root), "js", ExclusionSet(), workspace=found)
    # Each project is found once, by the innermost unit that holds it.
    assert sorted(
        (root.unit, os.path.relpath(root.root, ws_root).replace(os.sep, "/")) for root in roots
    ) == [
        ("app", "app"),
        ("app_nested", "app/nested"),
        ("app_vendor_lib", "app/vendor/lib"),
        ("fresh", "fresh"),
    ]
    owner = workspace.unit_of(found, str(app / "vendor" / "lib" / "x"))
    assert owner is not None and owner.name == "app_vendor_lib"


def test_repositories_below_plain_directories_are_found(tmp_path):
    _repo(tmp_path / "org" / "r1", {"package.json": "{}"})
    (tmp_path / "org" / "notes").mkdir()
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    found = workspace.discover(str(tmp_path))
    assert found is not None
    assert [repository.name for repository in found.repositories] == ["org_r1"]
    excluded = {entry["path"]: entry["reason"] for entry in found.excluded}
    assert "not a git repository" in excluded["org/notes"]
    assert "outside every git repository" in excluded["package.json"]
    assert "dependency directory" in excluded["node_modules"]


def test_exclude_patterns_stay_anchored_at_the_scan_root(tmp_path):
    _repo(
        tmp_path / "a",
        {"package.json": "{}", "contest/package.json": "{}", "keep/package.json": "{}"},
    )
    found = workspace.discover(str(tmp_path))
    exclusions = ExclusionSet.from_patterns(["a/contest/**"])
    roots = per_project_roots(str(tmp_path), "js", exclusions, workspace=found)
    assert sorted(os.path.relpath(root.root, tmp_path).replace(os.sep, "/") for root in roots) == [
        "a",
        "a/keep",
    ]
    whole = per_project_roots(
        str(tmp_path), "js", ExclusionSet.from_patterns(["a"]), workspace=found
    )
    assert whole == []
    assert exclusions.rebased("a") == ["contest/**"]


@pytest.mark.parametrize(
    "files, expected",
    [
        ({"pytest.ini": "[pytest]\ntestpaths = itests\n    more\n"}, ["itests", "more"]),
        # pytest.ini wins even with no [pytest] section.
        ({"pytest.ini": "", "tox.ini": "[pytest]\ntestpaths = t\n"}, []),
        (
            {
                "pyproject.toml": '[tool.pytest.ini_options]\ntestpaths = ["a", "b"]\n',
                "tox.ini": "[pytest]\ntestpaths = t\n",
            },
            ["a", "b"],
        ),
        # A pyproject.toml without the table does not answer.
        (
            {"pyproject.toml": "[project]\nname = 'x'\n", "tox.ini": "[pytest]\ntestpaths = t\n"},
            ["t"],
        ),
        ({"setup.cfg": "[tool:pytest]\ntestpaths =\n  it\n  more\n"}, ["it", "more"]),
        ({"setup.cfg": "[metadata]\nname = x\n"}, []),
    ],
)
def test_pytest_testpaths_follow_pytests_own_order(tmp_path, files, expected):
    for name, content in files.items():
        (tmp_path / name).write_text(content)
    assert workspace.pytest_test_paths(str(tmp_path)) == expected


def test_a_testpaths_entry_holding_a_project_is_not_a_fixture_tree(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[tool.pytest.ini_options]\ntestpaths = [".", "src", "tests", "it*"]\n'
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "package.json").write_text("{}")
    assert workspace.fixture_test_paths(str(tmp_path)) == ("tests", "it*")
    assert workspace.is_fixture_path(str(tmp_path), "itests/x", ("it*",))
    assert not workspace.is_fixture_path(str(tmp_path), "src/x", ("tests",))


def test_a_single_repository_scan_marks_its_fixtures(tmp_path):
    app = _repo(
        tmp_path / "app",
        {"package.json": "{}", "test/fixture/package.json": "{}", "lib/package.json": "{}"},
    )
    roots = per_project_roots(str(app), "js", ExclusionSet(), workspace=None)
    fixtures = [
        os.path.relpath(root.root, app).replace(os.sep, "/") for root in roots if root.fixture
    ]
    assert fixtures == ["test/fixture"]
    assert all(root.unit is None for root in roots)


def test_a_dirty_checkout_at_the_same_commit_is_no_duplicate(ws):
    (ws / "app-same" / "package.json").write_text('{"name": "changed"}')
    found = workspace.discover(str(ws))
    assert found is not None
    assert "app-same" in [repository.name for repository in found.repositories]
    assert found.duplicates == []


def test_unit_names_keep_only_safe_characters(tmp_path):
    odd = tmp_path / "we ird:name"
    name = workspace.safe_unit_name("we ird:name", str(odd))
    assert name.startswith("we_ird_name-")
    assert all(ch.isalnum() or ch in "._-" for ch in name)
    assert workspace.safe_unit_name("org/r1", str(tmp_path / "org" / "r1")) == "org_r1"
    taken = {"org_r1"}
    assert workspace.safe_unit_name("org_r1", str(tmp_path / "org_r1"), taken).startswith(
        "org_r1-"
    )


def test_a_junction_is_not_walked(tmp_path, monkeypatch):
    _repo(tmp_path / "app", {"package.json": "{}"})
    (tmp_path / "linked").mkdir()
    real = tmp_path / "linked"
    monkeypatch.setattr(
        os.path, "isjunction", lambda path: os.path.abspath(path) == str(real), raising=False
    )
    found = workspace.discover(str(tmp_path))
    assert found is not None
    excluded = {entry["path"]: entry["reason"] for entry in found.excluded}
    assert "symbolic link" in excluded["linked"]
