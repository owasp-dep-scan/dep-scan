"""The record path rules of :class:`SourcePaths`, with and without a
project directory inside a larger scanned tree."""

import pytest

from analysis_lib.evidence.adapters import SourcePaths
from analysis_lib.source_files import in_library_directory


def test_a_whole_tree_run_spells_paths_from_its_roots():
    paths = SourcePaths(["/tree"])
    assert paths.relative("src/app.py") == "src/app.py"
    assert paths.relative("/tree/src/app.py") == "src/app.py"
    assert paths.relative("/elsewhere/app.py") is None
    assert paths.dropped == 1


def test_a_project_run_spells_paths_from_the_scanned_tree():
    paths = SourcePaths(["/tree/services/web"], scan_root="/tree", anchor="/tree/services/web")
    # A relative path is the project's own.
    assert paths.relative("src/index.js") == "services/web/src/index.js"
    assert paths.relative("./src/index.js") == "services/web/src/index.js"
    # An absolute path below the project, or elsewhere in the tree.
    assert paths.relative("/tree/services/web/src/index.js") == "services/web/src/index.js"
    assert paths.relative("/tree/libs/shared/a.js") == "libs/shared/a.js"
    # Climbing out of the project stays inside the tree.
    assert paths.relative("../api/x.js") == "services/api/x.js"
    # Climbing out of the tree is outside.
    assert paths.relative("../../../x.js") is None
    assert paths.absolute_form("/tree/services/web") == "services/web"


def test_a_root_the_report_names_is_spelled_from_the_scanned_tree():
    # golem and rusi name the directory they analysed; it is the project's.
    paths = SourcePaths(
        ["/tree/libs/golib", "/tree/libs/golib"], scan_root="/tree", anchor="/tree/libs/golib"
    )
    assert paths.relative("/tree/libs/golib/main.go") == "libs/golib/main.go"


def test_neutral_and_redacted_text_keep_the_project_directory():
    paths = SourcePaths(["/tree/web"], scan_root="/tree", anchor="/tree/web")
    assert paths.neutral("node /tree/web/app.js") == "node <root>/web/app.js"
    assert paths.redact("node /tree/web/app.js") == "node web/app.js"
    assert paths.redact("cd /tree/web") == "cd web"
    assert paths.redact("cd /tree") == "cd ."


def test_windows_project_paths():
    paths = SourcePaths(
        ["C:\\tree\\services\\web"], scan_root="C:\\tree", anchor="C:\\tree\\services\\web"
    )
    assert paths.relative("src\\index.js") == "services/web/src/index.js"
    assert paths.relative("c:\\Tree\\services\\web\\src\\index.js") == "services/web/src/index.js"


def test_the_spelling_of_a_linked_tree_does_not_change_the_paths(tmp_path):
    """A report that names the tree by its real directory, read against a
    source root given as a link to it (or the other way round), spells the
    same record paths: both sides are compared by their resolved path."""
    real = tmp_path / "real"
    (real / "proj" / "internal").mkdir(parents=True)
    (real / "proj" / "internal" / "a.go").write_text("package internal\n")
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    real_file = str(real / "proj" / "internal" / "a.go")
    link_file = str(link / "proj" / "internal" / "a.go")
    # The report names its working directory by the real path; the caller
    # names the tree and the project through the link.
    paths = SourcePaths(
        [str(real / "proj"), str(link / "proj")],
        scan_root=str(link),
        anchor=str(link / "proj"),
    )
    assert paths.relative(real_file) == "proj/internal/a.go"
    assert paths.relative(link_file) == "proj/internal/a.go"
    assert paths.relative("internal/a.go") == "proj/internal/a.go"
    # The caller names the real tree; the report names the file through
    # the link, a spelling no root carries.
    paths = SourcePaths([str(real / "proj")], scan_root=str(real), anchor=str(real / "proj"))
    assert paths.relative(link_file) == "proj/internal/a.go"
    assert paths.absolute_form(str(link / "proj")) == "proj"
    assert paths.dropped == 0


def test_many_package_directories_change_no_spelling():
    """A report names hundreds of module directories. Text that holds none of
    them is kept, and text that does is rewritten each time it comes up."""
    prefixes = [
        (f"/home/dev/go/mod/example.com/m{n}@v1.0.{n}", f"m{n}@v1.0.{n}") for n in range(300)
    ]
    paths = SourcePaths(["C:/Work/App", "/src/app"], prefixes)
    for _ in range(2):
        assert paths.neutral("example.com/m7.(*T).Run") == "example.com/m7.(*T).Run"
        assert paths.neutral("/home/dev/go/mod/example.com/m7@v1.0.7/t.go:3") == "m7@v1.0.7/t.go:3"
        assert paths.neutral("at /src/app/main.go") == "at <root>/main.go"
        # A Windows path is compared in any letter case.
        assert paths.neutral(r"c:\WORK\app\main.go") == "<root>/main.go"
        assert paths.redact(r"open c:\WORK\app\main.go") == "open main.go"
        assert paths.relative("/home/dev/go/mod/example.com/m9@v1.0.9/t.go") == "m9@v1.0.9/t.go"
        assert paths.relative("/elsewhere/t.go") is None
    assert paths.dropped == 1


@pytest.mark.parametrize(
    ("file", "expected"),
    [
        ("vendor/github.com/acme/a.go", True),
        ("web/node_modules/acme/index.js", True),
        ("app/vendor/src/main/kotlin/com/acme/Main.kt", True),
        ("src/vendors/a.py", False),
        ("cmd/vendor", False),
        # A package directory below a source root is the project's own.
        ("src/main/kotlin/com/acme/vendor/Main.kt", False),
    ],
)
def test_the_directories_that_hold_libraries(file, expected):
    assert in_library_directory(file) is expected
