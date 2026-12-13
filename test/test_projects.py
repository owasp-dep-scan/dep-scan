"""The per-project root discovery: the marker walk, its topmost exceptions
and the root names that go into file names and reasons."""

import os

from depscan.lib.exclusions import ExclusionSet
from depscan.lib.projects import (
    PROJECT_TYPE_MARKERS,
    markers_for_type,
    per_project_roots,
    safe_root_name,
    type_project_roots,
)

FIXTURE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "test",
    "data",
    "polyglot-monorepo",
)


def roots_of(ptype, root=FIXTURE, exclusions=None):
    return type_project_roots(root, ptype, exclusions or ExclusionSet())


def names_of(ptype, root=FIXTURE):
    return [safe_root_name(r, root) for r in roots_of(ptype, root)]


def test_every_type_finds_its_projects_in_the_fixture():
    assert roots_of("js") == [os.path.join(FIXTURE, "services", "web")]
    assert roots_of("python") == [
        os.path.join(FIXTURE, "services", "api"),
        os.path.join(FIXTURE, "tools", "migrator"),
    ]
    assert roots_of("java") == [os.path.join(FIXTURE, "java-app")]
    assert roots_of("go") == [os.path.join(FIXTURE, "libs", "golib")]
    # The workspace member below the topmost Cargo.toml is not a root: the
    # workspace resolves as one project.
    assert roots_of("rust") == [os.path.join(FIXTURE, "libs", "rustlib")]


def test_the_scan_root_itself_is_a_root_when_it_holds_a_manifest(tmp_path):
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "package.json").write_text("{}")
    roots = roots_of("js", root=str(tmp_path))
    assert roots == [str(tmp_path), str(tmp_path / "sub")]


def test_per_project_pairs_carry_a_safe_name():
    roots = per_project_roots(FIXTURE, "python", ExclusionSet())
    tokens = {root.root: root.token for root in roots}
    assert tokens[os.path.join(FIXTURE, "services", "api")] == "services_api"
    assert tokens[os.path.join(FIXTURE, "tools", "migrator")] == "tools_migrator"


def test_safe_root_name_of_the_scan_root(tmp_path):
    assert safe_root_name(str(tmp_path), str(tmp_path)) == "root"


def test_safe_root_name_survives_unsafe_characters(tmp_path):
    root = str(tmp_path / "my lib")
    (tmp_path / "my lib").mkdir()
    assert safe_root_name(root, str(tmp_path)) == "my_lib"


def test_no_path_separator_survives_in_the_token(tmp_path):
    # The token comes from os.path on the platform the scan runs on: a
    # Windows scan hands over backslash separators, a POSIX scan forward
    # ones, and neither may survive into a file name or a record.
    root = tmp_path / "deep" / "nested lib"
    root.mkdir(parents=True)
    token = safe_root_name(str(root), str(tmp_path))
    assert os.sep not in token and "/" not in token and "\\" not in token
    assert token == "deep_nested_lib"


def test_excluded_projects_are_not_roots():
    exclusions = ExclusionSet.from_options({"cdxgen_args": "--exclude **/migrator/**"})
    assert roots_of("python", exclusions=exclusions) == [os.path.join(FIXTURE, "services", "api")]


def test_gradle_multi_project_is_one_root(tmp_path):
    root = tmp_path / "gradle-build"
    (root / "src").mkdir(parents=True)
    (root / "settings.gradle").write_text("rootProject.name = 'multi'\n")
    (root / "app").mkdir()
    (root / "app" / "build.gradle").write_text("plugins { id 'java' }\n")
    standalone = tmp_path / "standalone"
    standalone.mkdir()
    (standalone / "build.gradle").write_text("plugins { id 'java' }\n")
    roots = roots_of("java", root=str(tmp_path))
    assert roots == [str(root), str(standalone)]


def test_a_sln_directory_is_not_a_root_but_its_csproj_dirs_are(tmp_path):
    root = tmp_path / "solution"
    (root / "App").mkdir(parents=True)
    (root / "App" / "App.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk" />')
    (root / "Solution.sln").write_text("Microsoft Visual Studio Solution File\n")
    roots = roots_of("dotnet", root=str(tmp_path))
    assert roots == [str(root / "App")]


def test_types_without_marker_tables_give_no_roots():
    for ptype in ("bom", "universal", "docker", "license"):
        assert roots_of(ptype) == []
        assert markers_for_type(ptype) == ()


def test_marker_tables_cover_every_type_the_evidence_path_runs():
    # The types a source scan names for the reachability tools must all have
    # markers, or the per-project rule silently never applies to them.
    for ptype in ("js", "python", "java", "go", "rust", "php", "ruby", "dotnet", "swift"):
        assert PROJECT_TYPE_MARKERS[ptype], ptype


def _write(path, text="{}"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _rel(roots, base):
    return [os.path.relpath(root, base).replace(os.sep, "/") for root in roots]


def test_workspace_members_are_not_roots_of_their_own(tmp_path):
    _write(tmp_path / "package.json", '{"workspaces": ["packages/*", "!packages/skip"]}')
    _write(tmp_path / "package-lock.json")
    _write(tmp_path / "packages" / "a" / "package.json")
    _write(tmp_path / "packages" / "skip" / "package.json")
    _write(tmp_path / "apps" / "web" / "package.json")
    _write(tmp_path / "pnpm" / "package.json")
    _write(tmp_path / "pnpm" / "pnpm-workspace.yaml", "packages:\n  - 'libs/**'\n# note\n")
    _write(tmp_path / "pnpm" / "libs" / "deep" / "x" / "package.json")
    assert _rel(roots_of("js", root=str(tmp_path)), tmp_path) == [
        ".",
        "apps/web",
        "packages/skip",
        "pnpm",
    ]


def test_maven_modules_and_gradle_subprojects_are_part_of_their_build(tmp_path):
    _write(
        tmp_path / "parent" / "pom.xml",
        "<project><modules><module>core</module><module> web </module></modules></project>",
    )
    _write(tmp_path / "parent" / "core" / "pom.xml", "<project/>")
    _write(tmp_path / "parent" / "web" / "pom.xml", "<project/>")
    _write(tmp_path / "standalone" / "pom.xml", "<project/>")
    _write(tmp_path / "gradle" / "settings.gradle", "")
    _write(tmp_path / "gradle" / "app" / "build.gradle", "")
    _write(tmp_path / "gradle" / "app" / "gradle.lockfile", "")
    _write(tmp_path / "sbt" / "build.sbt", "")
    _write(tmp_path / "sbt" / "sub" / "build.sbt", "")
    assert _rel(roots_of("java", root=str(tmp_path)), tmp_path) == [
        "gradle",
        "parent",
        "sbt",
        "standalone",
    ]


def test_go_work_modules_and_uv_workspace_members(tmp_path):
    _write(tmp_path / "go" / "go.work", "go 1.22\n\nuse (\n\t./api // the api\n\t./lib\n)\n")
    _write(tmp_path / "go" / "api" / "go.mod", "module api\n")
    _write(tmp_path / "go" / "lib" / "go.mod", "module lib\n")
    _write(tmp_path / "go" / "tools" / "go.mod", "module tools\n")
    _write(tmp_path / "go" / "go.mod", "module root\n")
    # A go.work with no go.mod beside it: cdxgen writes no BOM there, so the
    # modules it uses stay roots of their own.
    _write(tmp_path / "single" / "go.work", "go 1.22\nuse ./mod\n")
    _write(tmp_path / "single" / "mod" / "go.mod", "module mod\n")
    _write(tmp_path / "bare" / "go.work", "go 1.22\nuse (\n\t./a\n\t./b\n)\n")
    _write(tmp_path / "bare" / "a" / "go.mod", "module a\n")
    _write(tmp_path / "bare" / "b" / "go.mod", "module b\n")
    assert _rel(roots_of("go", root=str(tmp_path)), tmp_path) == [
        "bare/a",
        "bare/b",
        "go",
        "go/tools",
        "single/mod",
    ]
    _write(
        tmp_path / "py" / "pyproject.toml",
        '[project]\nname = "x"\n\n[tool.uv.workspace]\nmembers = ["pkgs/*"]\nexclude = ["pkgs/old"]\n',
    )
    _write(tmp_path / "py" / "pkgs" / "a" / "pyproject.toml", "")
    _write(tmp_path / "py" / "pkgs" / "old" / "pyproject.toml", "")
    assert _rel(roots_of("python", root=str(tmp_path / "py")), tmp_path / "py") == [
        ".",
        "pkgs/old",
    ]


def test_vendored_trees_hold_no_projects(tmp_path):
    _write(tmp_path / "app" / "composer.json")
    _write(tmp_path / "app" / "vendor" / "acme" / "lib" / "composer.json")
    _write(tmp_path / "rb" / "Gemfile", "")
    _write(tmp_path / "rb" / "vendor" / "bundle" / "gems" / "x" / "x.gemspec", "")
    _write(tmp_path / "py" / "requirements.txt", "")
    _write(tmp_path / "py" / ".venv" / "lib" / "pkg" / "setup.py", "")
    assert _rel(roots_of("php", root=str(tmp_path)), tmp_path) == ["app"]
    assert _rel(roots_of("ruby", root=str(tmp_path)), tmp_path) == ["rb"]
    assert _rel(roots_of("python", root=str(tmp_path)), tmp_path) == ["py"]


def test_colliding_tokens_are_made_unique(tmp_path):
    for rel in ("a/b_c", "a_b/c", "root", "plain"):
        _write(tmp_path / rel / "package.json")
    _write(tmp_path / "package.json")
    roots = per_project_roots(str(tmp_path), "js", ExclusionSet())
    names = {
        os.path.relpath(root.root, tmp_path).replace(os.sep, "/"): root.token for root in roots
    }
    assert names["."] == "root"
    assert names["plain"] == "plain"
    assert len(set(names.values())) == len(names)
    for rel in ("a/b_c", "a_b/c"):
        assert names[rel].startswith("a_b_c-") and len(names[rel]) == len("a_b_c-") + 8
    assert names["root"].startswith("root-")
    # The suffix comes from the relative path, so it is the same on every
    # machine and on Windows.
    again = per_project_roots(str(tmp_path), "js", ExclusionSet())
    assert sorted(root.token for root in again) == sorted(names.values())
