"""Attribution of binaries to the packages that installed them.

The BOMs are cut from real cdxgen runs over a real ``node_modules`` with
the N-API package ``@napi-rs/nice`` installed and a real virtual
environment with numpy installed (the report names the cdxgen commit): the
npm document keeps the two ``@napi-rs/nice`` components with their
occurrences and properties, the Python document keeps numpy with its
``internal:SrcFile``. The blint review documents are cut the same way from
real blint runs over the two trees, with the recording machine's tree
spelled ``/scan/root`` in every path. The tests create stand-in files at
the paths the reports name; no binary ships with the repository.
"""

import json
import os
import shutil

import pytest

from analysis_lib.evidence.adapters import blint as blint_adapter

_HERE = os.path.dirname(os.path.abspath(__file__))
_DATA = os.path.join(_HERE, "data", "memsafe-contract")

NPM_PURL = "pkg:npm/%40napi-rs/nice@1.1.1"
PLATFORM_PURL = "pkg:npm/%40napi-rs/nice-darwin-arm64@1.1.1"
NUMPY_PURL = "pkg:pypi/numpy@2.5.5"
NPM_BINARY = "node_modules/@napi-rs/nice-darwin-arm64/nice.darwin-arm64.node"
NUMPY_BINARY = "lib/python3.15/site-packages/numpy/_core/_multiarray_umath.cpython-315-darwin.so"


def _load(name):
    with open(os.path.join(_DATA, name), encoding="utf-8") as fp:
        return json.load(fp)


def _tree(tmp_path):
    """The stand-in tree: the files the recorded reports name, as text
    files at the same paths, plus the directories the index needs (the
    npm layout's package directories, and numpy's ``.dist-info`` with the
    ``RECORD`` the real environment carries)."""
    tree = tmp_path / "tree"
    for relative in (NPM_BINARY, NUMPY_BINARY):
        target = tree.joinpath(*relative.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("a stand-in for the binary this path names\n")
    (tree / "node_modules/@napi-rs/nice").mkdir(parents=True, exist_ok=True)
    dist_info = tree / "lib/python3.15/site-packages/numpy-2.5.5.dist-info"
    dist_info.mkdir(parents=True, exist_ok=True)
    (dist_info / "RECORD").write_text("numpy/__init__.py,,\n")
    return tree


def _index(tmp_path, *documents):
    from depscan.lib.memory_safety import install_path_index

    return install_path_index([_load(name) for name in documents], str(_tree(tmp_path)))


def test_the_npm_index_names_the_installed_packages(tmp_path):
    index = _index(tmp_path, "node-modules-bom.json")
    assert index["node_modules/@napi-rs/nice"] == NPM_PURL
    assert index["node_modules/@napi-rs/nice-darwin-arm64"] == PLATFORM_PURL


def test_the_numpy_dist_info_names_the_package_directories(tmp_path):
    tree = _tree(tmp_path)
    dist_info = tree / "lib/python3.15/site-packages/numpy-2.5.5.dist-info"
    dist_info.mkdir(parents=True, exist_ok=True)
    (dist_info / "RECORD").write_text("numpy/__init__.py,,\n")
    from depscan.lib.memory_safety import install_path_index

    index = install_path_index([_load("site-packages-bom.json")], str(tree))
    assert index["lib/python3.15/site-packages/numpy"] == NUMPY_PURL


def test_a_purl_of_another_ecosystem_adds_no_conventional_directory(tmp_path):
    from depscan.lib.memory_safety import _npm_install_dir

    assert _npm_install_dir("pkg:pypi/numpy@2.5.5") is None
    assert _npm_install_dir("pkg:golang/example.com/pkg@1.0.0") is None
    assert _npm_install_dir("pkg:npm/") is None
    assert _npm_install_dir("pkg:npm/@scope/name@1.0.0") == "node_modules/@scope/name"


def test_the_napi_binary_is_its_platform_package_s(tmp_path):
    index = _index(tmp_path, "node-modules-bom.json")
    result = blint_adapter.extract(
        _load("npm-review-findings.json"),
        source="analysis/blint/findings.json",
        reviews_document=_load("npm-review-reviews.json"),
        reviews_source="analysis/blint/reviews.json",
        source_root="/scan/root",
        install_index=index,
    )
    assert result.status == "completed"
    assert len(result.records) == 2
    assert all(record.subject.purls == [PLATFORM_PURL] for record in result.records)
    assert all(
        record.locations
        and record.locations[0].file == NPM_BINARY
        for record in result.records
    )


def test_the_numpy_binaries_are_numpy_s(tmp_path):
    index = _index(tmp_path, "site-packages-bom.json")
    result = blint_adapter.extract(
        None,
        source="analysis/blint/reviews.json",
        reviews_document=_load("numpy-review-reviews.json"),
        reviews_source="analysis/blint/reviews.json",
        source_root="/scan/root",
        install_index=index,
    )
    assert result.status == "completed"
    assert len(result.records) == 2
    assert all(record.subject.purls == [NUMPY_PURL] for record in result.records)
    assert all(
        record.locations
        and record.locations[0].file == NUMPY_BINARY
        for record in result.records
    )


def test_a_binary_no_install_path_names_stays_the_application_s(tmp_path):
    index = _index(tmp_path, "site-packages-bom.json")
    result = blint_adapter.extract(
        _load("pip-review-findings.json"),
        source="analysis/blint/findings.json",
        source_root="/scan/root",
        install_index=index,
    )
    assert result.status == "completed"
    assert len(result.records) == 2
    assert all(record.subject.purls == [] for record in result.records)
    assert all(
        record.locations
        and record.locations[0].file == "lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe"
        for record in result.records
    )


def test_the_install_path_wins_over_the_name_match(tmp_path):
    """A component whose name is the binary's file name, but whose package
    did not install the binary, loses to the install path."""
    tree = _tree(tmp_path)
    impostor = {
        "type": "library",
        "name": "nice.darwin-arm64.node",
        "purl": "pkg:generic/impostor@9.9.9",
    }
    from depscan.lib.memory_safety import install_path_index

    index = install_path_index(
        [_load("node-modules-bom.json"), {"components": [impostor]}], str(tree)
    )
    result = blint_adapter.extract(
        _load("npm-review-findings.json"),
        source="analysis/blint/findings.json",
        source_root="/scan/root",
        install_index=index,
    )
    assert result.status == "completed"
    assert all(record.subject.purls == [PLATFORM_PURL] for record in result.records)


def test_without_an_index_the_name_match_still_answers(tmp_path):
    result = blint_adapter.extract(
        _load("npm-review-findings.json"),
        source="analysis/blint/findings.json",
        source_root="/scan/root",
    )
    assert result.status == "completed"
    # The binary's file name matches no component name in the BOM, so the
    # record carries no purl and its location carries the file.
    assert all(record.subject.purls == [] for record in result.records)


def test_a_stand_in_file_recognised_as_a_binary_is_attributed_by_its_install_path(
    tmp_path,
):
    """The positive control: a real binary copied to the stand-in path is
    parsed by the real blint review, and its records are attributed to the
    platform package whose directory contains it."""
    from xbom_lib import blint as blint_lib
    from xbom_lib.blint import run_blint_reviews

    if not blint_lib.BLINT_AVAILABLE:
        pytest.skip("blint is not installed")
    real_binary = _real_compiled_artifact()
    if real_binary is None:
        pytest.skip("no compiled module in this environment's site-packages")
    tree = _tree(tmp_path)
    shutil.copy(real_binary, tree / NPM_BINARY)
    reports = tmp_path / "review"
    review = run_blint_reviews([str(tree)], str(reports))
    assert review.success
    coverage = json.loads((reports / "analysis-coverage.json").read_text())
    assert coverage["units"]["attempted"] >= 1
    assert coverage["units"]["succeeded"] >= 1
    from depscan.lib.memory_safety import install_path_index

    index = install_path_index([_load("node-modules-bom.json")], str(tree))
    result = blint_adapter.extract(
        (reports / "findings.json").read_text() if (reports / "findings.json").exists() else None,
        source="analysis/blint/findings.json",
        reviews_document=(reports / "reviews.json").read_text(),
        reviews_source="analysis/blint/reviews.json",
        source_root=str(tree),
        install_index=index,
    )
    assert result.status == "completed"
    assert result.records
    assert all(record.subject.purls == [PLATFORM_PURL] for record in result.records)


def _real_compiled_artifact():
    """A real compiled module of the environment's site-packages, or None.

    blint itself is a compiled package on every platform; its extension
    module is a binary the review parses, whatever the platform calls it.
    """
    import blint

    package = os.path.dirname(os.path.abspath(blint.__file__))
    for root, _dirs, files in os.walk(os.path.dirname(package)):
        for name in files:
            if name.endswith((".so", ".pyd", ".dylib")) and "lief" in root:
                return os.path.join(root, name)
    return None
