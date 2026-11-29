"""The record path rules of :class:`SourcePaths`, with and without a
project directory inside a larger scanned tree."""

from analysis_lib.evidence.adapters import SourcePaths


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
