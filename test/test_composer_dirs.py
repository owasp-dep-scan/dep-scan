"""Composer libraries outside ``vendor`` stay out of the code analysis."""

import json
import os
import subprocess

import pytest
from xbom_lib import cdxgen as cdxgen_mod

from depscan.lib import composer_dirs
from depscan.lib.atom_coverage import source_languages
from depscan.lib.exclusions import ExclusionSet
from depscan.lib.pipeline import _per_project_roots
from depscan.lib.projects import SKIPPED_DIRS
from depscan.lib.workspace import discover


def write(path, content=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content))


def composer_app(project, vendor_dir, packages=("psr/log",), installed=True, **manifest):
    write(project / "composer.json", {"config": {"vendor-dir": vendor_dir}, **manifest})
    write(
        project / "composer.lock",
        {"packages": [{"name": name} for name in packages], "packages-dev": []},
    )
    if not installed:
        return
    folder = project / vendor_dir
    for name in packages:
        write(folder / name / "composer.json", {"name": name})
    write(folder / "autoload.php", "<?php")
    write(
        folder / "composer" / "installed.json",
        {"packages": [{"name": name, "install-path": f"../{name}"} for name in packages]},
    )


def left_out(tree, exclusions=None):
    paths = composer_dirs.library_paths(str(tree), exclusions or ExclusionSet(), SKIPPED_DIRS)
    return composer_dirs.relative_libraries(str(tree), paths)


@pytest.mark.parametrize("vendor_dir", ["vendor", "./vendor", "src/vendor", None])
def test_a_folder_the_walks_skip_needs_nothing(tmp_path, vendor_dir):
    composer_app(tmp_path, vendor_dir or "vendor")
    if vendor_dir is None:
        write(tmp_path / "composer.json", {"require": {"psr/log": "^3"}})
    assert left_out(tmp_path) == []


def test_a_custom_folder_leaves_out_what_composer_installed(tmp_path):
    composer_app(tmp_path, "lib", ["psr/log", "symfony/mime", "symfony/mailer"])
    write(tmp_path / "lib" / "Own" / "Helper.php", "<?php")
    assert left_out(tmp_path) == ["lib/autoload.php", "lib/composer", "lib/psr", "lib/symfony"]


def test_application_code_beside_the_libraries_is_kept(tmp_path):
    composer_app(tmp_path / "lib", "./", ["acme/used"])
    write(tmp_path / "lib" / "Minz" / "Mailer.php", "<?php")
    write(tmp_path / "lib" / "acme" / "own" / "Tool.php", "<?php")
    assert left_out(tmp_path) == ["lib/acme/used", "lib/autoload.php", "lib/composer"]


@pytest.mark.parametrize(
    "document",
    [
        # Composer 1 writes a bare list.
        [{"name": "psr/log"}],
        # A missing installed.json falls back to composer.lock.
        None,
    ],
)
def test_older_and_missing_package_lists(tmp_path, document):
    composer_app(tmp_path, "3rdparty")
    state = tmp_path / "3rdparty" / "composer" / "installed.json"
    if document is None:
        state.unlink()
    else:
        write(state, document)
    assert left_out(tmp_path) == ["3rdparty/autoload.php", "3rdparty/composer", "3rdparty/psr"]


def test_a_folder_composer_has_not_filled_yet(tmp_path):
    write(tmp_path / "composer.json", {"config": {"vendor-dir": "lib"}})
    assert left_out(tmp_path) == ["lib"]
    # An existing folder with no package list may hold anything.
    write(tmp_path / "lib" / "Own.php", "<?php")
    assert left_out(tmp_path) == []


@pytest.mark.parametrize("vendor_dir", [".", "./", "src/.."])
def test_the_project_directory_is_never_left_out(tmp_path, vendor_dir):
    write(tmp_path / "composer.json", {"config": {"vendor-dir": vendor_dir}})
    assert left_out(tmp_path) == []


@pytest.mark.parametrize(
    "vendor_dir",
    ["/etc", "~/lib", "$HOME/lib", "../outside", "lib/../../outside", "C:\\lib", "", 7, ["lib"]],
)
def test_a_folder_outside_the_tree_names_nothing(tmp_path, vendor_dir):
    tree = tmp_path / "tree"
    write(tree / "composer.json", {"config": {"vendor-dir": vendor_dir}})
    write(tree / "composer.lock", {"packages": [{"name": "psr/log"}]})
    assert left_out(tree) == []


def test_windows_separators(tmp_path):
    composer_app(tmp_path, "third/libs")
    write(tmp_path / "composer.json", {"config": {"vendor-dir": "third\\libs"}})
    assert "third/libs/psr" in left_out(tmp_path)


def test_a_folder_that_links_outside_the_tree_is_ignored(tmp_path):
    tree = tmp_path / "tree"
    composer_app(tree, "lib", installed=False)
    (tmp_path / "elsewhere").mkdir()
    try:
        (tree / "lib").symlink_to(tmp_path / "elsewhere", target_is_directory=True)
    except OSError:
        pytest.skip("symbolic links are not available")
    assert left_out(tree) == []


@pytest.mark.parametrize(
    "content",
    ["{not json", "[]", '"text"', '{"config": []}', "[" * 100000],
)
def test_malformed_manifests(tmp_path, content):
    write(tmp_path / "composer.json", content)
    assert left_out(tmp_path) == []


def test_malformed_and_hostile_package_lists(tmp_path):
    composer_app(tmp_path, "lib")
    write(tmp_path / "src" / "App.php", "<?php")
    write(tmp_path / "lib" / "ok" / "one" / "One.php", "<?php")
    write(
        tmp_path / "lib" / "composer" / "installed.json",
        {
            "packages": [
                1,
                {"install-path": None},
                {"install-path": "../../src"},
                {"install-path": "/etc"},
                {"install-path": "../.."},
                {"install-path": ".."},
                {"name": "../../src"},
                {"name": "a/.."},
                {"install-path": "../ok/one"},
            ]
        },
    )
    assert left_out(tmp_path) == ["lib/autoload.php", "lib/composer", "lib/ok"]
    write(tmp_path / "lib" / "composer" / "installed.json", "{not json")
    write(tmp_path / "composer.lock", {"packages": "psr/log", "packages-dev": [None, {}]})
    assert left_out(tmp_path) == []


def test_an_oversized_package_list_is_not_read(tmp_path, monkeypatch):
    composer_app(tmp_path, "lib")
    monkeypatch.setattr(composer_dirs, "_MAX_PACKAGE_LIST_BYTES", 2)
    assert left_out(tmp_path) == []


@pytest.mark.parametrize(
    "autoload",
    [
        {"psr-4": {"A\\": "lib/psr/log/"}},
        {"psr-4": {"A\\": ["src", "lib/psr/log/src"]}},
        {"classmap": ["lib/psr/log"]},
        {"files": ["lib/psr/log/helpers.php"]},
    ],
)
def test_the_projects_own_autoload_paths_are_kept(tmp_path, autoload):
    composer_app(tmp_path, "lib", ["psr/log", "acme/tool"], autoload=autoload)
    assert "lib/psr" not in left_out(tmp_path)
    assert "lib/acme" in left_out(tmp_path)


def test_a_fallback_folder_does_not_name_an_autoload_folder(tmp_path):
    write(
        tmp_path / "composer.json",
        {"config": {"vendor-dir": "lib"}, "autoload": {"psr-4": {"A\\": "src/lib/"}}},
    )
    assert left_out(tmp_path) == []


def test_user_exclusions_apply_to_the_manifests(tmp_path):
    composer_app(tmp_path / "old", "lib")
    assert left_out(tmp_path, ExclusionSet.from_patterns(["old/**"])) == []


def test_patterns_name_no_folder_for_atom():
    patterns = composer_dirs.cdxgen_patterns(["lib/symfony/mailer", "lib/autoload.php"])
    assert patterns == [
        "[l]ib/[s]ymfony/[m]ailer/**",
        "[l]ib/[a]utoload.php",
        "[l]ib/[a]utoload.php/**",
    ]
    matched = ExclusionSet.from_patterns(patterns)
    assert matched.excludes("lib/symfony/mailer/Mailer.php")
    assert not matched.excludes("lib/symfony/mailerx/Mailer.php")
    assert not matched.excludes("src/mailer/Send.php")


def test_a_package_directory_named_like_a_php_file(tmp_path):
    composer_app(tmp_path, "lib", ["acme/foo.php"])
    write(tmp_path / "lib" / "acme" / "Own.php", "<?php")
    relatives = left_out(tmp_path)
    assert "lib/acme/foo.php" in relatives
    matched = ExclusionSet.from_patterns(composer_dirs.cdxgen_patterns(relatives))
    assert matched.excludes("lib/acme/foo.php/src/Client.php")
    assert matched.excludes("lib/autoload.php")
    assert not matched.excludes("lib/acme/Own.php")


def test_libraries_are_no_source_of_the_application(tmp_path):
    composer_app(tmp_path, "lib")
    write(tmp_path / "lib" / "psr" / "log" / "Logger.php", "<?php")
    paths = composer_dirs.library_paths(str(tmp_path), ExclusionSet(), SKIPPED_DIRS)
    assert source_languages("php", str(tmp_path), skipped_paths=paths) == ["PHP"]
    (tmp_path / "lib" / "autoload.php").unlink()
    assert source_languages("php", str(tmp_path), skipped_paths=paths) == []


def scan_context(tree, workspace=None, **options):
    args = type("Args", (), {"bom": None, "bom_dir": None, "search_purl": None})()
    ctx = type("Ctx", (), {})()
    ctx.args = args
    ctx.src_dir = str(tree)
    ctx.reports_dir = str(tree.parent / "reports")
    ctx.workspace = workspace
    ctx.depscan_options = {"reachability_analyzer": "SemanticReachability", **options}
    return ctx


def type_scan(project_type="php"):
    scan = type("Scan", (), {})()
    scan.project_type = project_type
    return scan


def cdxgen_run(monkeypatch, tmp_path, options):
    captured = {}

    def fake_exec_tool(args, cwd=None, env=None, stdout=None, logger=None):
        captured.update(args=args, env=env)
        return cdxgen_mod.BOMResult(success=True, command_output="", returncode=0)

    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(cdxgen_mod, "exec_tool", fake_exec_tool)
    cdxgen_mod.CdxgenGenerator(
        str(tmp_path), str(tmp_path / "bom.cdx.json"), options=options
    ).generate()
    assert "--exclude" not in captured["args"]
    excludes = [
        arg.removeprefix("--exclude=") for arg in captured["args"] if arg.startswith("--exclude=")
    ]
    return excludes, captured["env"]


def test_the_single_run_gets_the_excludes_and_the_user_patterns(tmp_path, monkeypatch):
    monkeypatch.delenv("CHEN_PHP_IGNORE_DIRS", raising=False)
    tree = tmp_path / "app"
    composer_app(tree, "lib")
    scan = type_scan()
    ctx = scan_context(tree, cdxgen_args="--exclude docs/**")
    assert _per_project_roots(ctx, scan) == []
    assert scan.composer_libraries == ["lib/autoload.php", "lib/composer", "lib/psr"]
    excludes, env = cdxgen_run(
        monkeypatch,
        tmp_path,
        {
            "project_type": ["php"],
            "cdxgen_excludes": scan.cdxgen_excludes,
            "composer_libraries": scan.composer_libraries,
        },
    )
    assert excludes == [
        "docs/**",
        "[l]ib/[a]utoload.php",
        "[l]ib/[a]utoload.php/**",
        "[l]ib/[c]omposer/**",
        "[l]ib/[p]sr/**",
    ]
    assert env["CHEN_PHP_IGNORE_DIRS"] == "lib/autoload.php,lib/composer,lib/psr"


def test_a_default_layout_changes_nothing(tmp_path, monkeypatch):
    monkeypatch.delenv("CHEN_PHP_IGNORE_DIRS", raising=False)
    tree = tmp_path / "app"
    composer_app(tree, "vendor")
    scan = type_scan()
    assert _per_project_roots(scan_context(tree, cdxgen_args="--exclude docs/**"), scan) == []
    assert scan.cdxgen_excludes == [] and scan.composer_libraries == []
    _, env = cdxgen_run(monkeypatch, tmp_path, {"project_type": ["php"]})
    assert "CHEN_PHP_IGNORE_DIRS" not in env


def test_the_container_run_gets_the_atom_paths(tmp_path, monkeypatch):
    monkeypatch.setenv("CDXGEN_TEMP_DIR", str(tmp_path))
    monkeypatch.setenv("CHEN_PHP_IGNORE_DIRS", "legacy")
    generator = cdxgen_mod.CdxgenImageBasedGenerator(
        str(tmp_path),
        str(tmp_path / "bom.cdx.json"),
        options={"composer_libraries": ["lib/psr"]},
    )
    _, args = generator._container_run_cmd()
    assert "CHEN_PHP_IGNORE_DIRS=legacy,lib/psr" in args


def test_per_project_runs_exclude_their_own_libraries(tmp_path):
    tree = tmp_path / "app"
    composer_app(tree / "one", "lib")
    composer_app(tree / "two", "3rdparty")
    write(tree / "three" / "composer.json", {})
    scan = type_scan()
    roots = _per_project_roots(scan_context(tree, cdxgen_args="--exclude one/docs/**"), scan)
    # The libraries' own composer.json files are no projects.
    assert [os.path.basename(root.root) for root in roots] == ["one", "three", "two"]
    one, three, two = roots
    assert one.libraries == ("lib/autoload.php", "lib/composer", "lib/psr")
    assert one.excludes == (
        "docs/**",
        "[l]ib/[a]utoload.php",
        "[l]ib/[a]utoload.php/**",
        "[l]ib/[c]omposer/**",
        "[l]ib/[p]sr/**",
    )
    assert two.libraries == ("3rdparty/autoload.php", "3rdparty/composer", "3rdparty/psr")
    assert three.excludes == () and three.libraries == ()


def test_workspace_runs_exclude_the_libraries(tmp_path):
    tree = tmp_path / "ws"
    for unit in ("one", "two"):
        composer_app(tree / unit, "lib")
        subprocess.run(["git", "-C", str(tree / unit), "init", "-q"], check=True)
    workspace = discover(str(tree))
    assert workspace is not None
    for project_type in ("php", "universal"):
        roots = _per_project_roots(scan_context(tree, workspace), type_scan(project_type))
        assert [os.path.basename(root.root) for root in roots] == ["one", "two"]
        for root in roots:
            assert root.libraries == ("lib/autoload.php", "lib/composer", "lib/psr")
            assert "[l]ib/[p]sr/**" in root.excludes
