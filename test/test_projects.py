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

FIXTURE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "test", "data", "polyglot-monorepo")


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
    pairs = dict(per_project_roots(FIXTURE, "python", ExclusionSet()))
    assert pairs[os.path.join(FIXTURE, "services", "api")] == "services_api"
    assert pairs[os.path.join(FIXTURE, "tools", "migrator")] == "tools_migrator"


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
    assert roots_of("python", exclusions=exclusions) == [
        os.path.join(FIXTURE, "services", "api")
    ]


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
    (root / "App" / "App.csproj").write_text("<Project Sdk=\"Microsoft.NET.Sdk\" />")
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
