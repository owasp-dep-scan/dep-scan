"""The reader of the facts a project's BOM states about its components.

The other tests build their BOMs with the scan fixture builder. This one reads
a BOM cdxgen wrote (see test/data/scan-facts/README.md for how it was cut), so
a change in how cdxgen spells a scope, a declaration or a dependency edge
fails here and not on a user's scan.
"""

import json
from pathlib import Path

import pytest

from depscan.lib import scan_facts

BOM = Path(__file__).parent / "data" / "scan-facts" / "sbom-js-caxa.cdx.json"
BOM_NAME = "boms/caxa/js/caxa/sbom-js-caxa.cdx.json"
ROOT = "pkg:npm/@cdxgen/caxa@4.0.1"
ARCHIVER = "pkg:npm/archiver@8.0.0"
READDIR_GLOB = "pkg:npm/readdir-glob@3.0.0"
MINIMATCH = "pkg:npm/minimatch@10.2.6"
TYPES_ARCHIVER = "pkg:npm/%40types/archiver@8.0.0"
PRETTIER = "pkg:npm/prettier@3.9.6"
ED25519 = "crypto/algorithm/ed25519@1.3.101.112"


@pytest.fixture(autouse=True)
def _fresh_cache():
    scan_facts.clear_cache()
    yield
    scan_facts.clear_cache()


def _declaration(purl, *, ref=None, root="caxa"):
    return scan_facts.declaration_of(
        scan_facts.bom_index(str(BOM)),
        bom=BOM_NAME,
        project_root=root,
        bom_ref=ref,
        purl=purl,
    )


def test_the_index_reads_the_root_the_phase_the_components_and_the_edges():
    index = scan_facts.bom_index(str(BOM))
    assert index is not None
    assert index.root_ref == ROOT
    assert index.phases == ["pre-build"]
    assert sorted(index.components) == sorted(
        [ARCHIVER, READDIR_GLOB, MINIMATCH, "pkg:npm/@types/archiver@8.0.0", PRETTIER, ED25519]
    )
    assert index.depends_on[READDIR_GLOB] == [MINIMATCH]
    assert index.by_purl[TYPES_ARCHIVER] == ["pkg:npm/@types/archiver@8.0.0"]
    # A component without a purl is known by its reference alone.
    assert index.components[ED25519].purl is None
    assert ED25519 not in {ref for refs in index.by_purl.values() for ref in refs}


def test_a_direct_dependency_is_direct_and_a_deep_one_names_its_path():
    direct = _declaration(ARCHIVER)
    assert direct.direct is True
    assert direct.path == [ARCHIVER]
    deep = _declaration(MINIMATCH)
    assert deep.direct is False
    assert deep.path == [ARCHIVER, READDIR_GLOB, MINIMATCH]
    assert deep.path_truncated is False
    assert deep.unknown_reason is None


def test_the_declaring_manifest_is_the_declaration_property_and_not_the_source_file():
    declared = _declaration(READDIR_GLOB)
    assert declared.manifests == ["caxa/package-lock.json"]
    assert declared.manifest_basis == "declaration"
    assert declared.found_in == ["caxa/package-lock.json"]
    # cdxgen recorded the file archiver was found in and no declaration, so
    # nothing is claimed about which manifest declares it.
    found_only = _declaration(ARCHIVER)
    assert found_only.manifests == []
    assert found_only.manifest_basis == "none"
    assert found_only.found_in == ["caxa/package-lock.json"]


@pytest.mark.parametrize(
    ("purl", "scope"),
    [(ARCHIVER, "required"), (TYPES_ARCHIVER, "excluded"), (PRETTIER, "optional")],
)
def test_the_scope_is_the_one_the_bom_states(purl, scope):
    assert _declaration(purl).scope == scope


def test_paths_are_joined_to_the_project_directory_and_stay_relative_to_the_tree():
    nested = _declaration(READDIR_GLOB, root="repos/caxa")
    assert nested.manifests == ["repos/caxa/package-lock.json"]
    assert nested.found_in == ["repos/caxa/package-lock.json"]
    # A project at the top of the tree needs no prefix, and the path is
    # written with forward slashes.
    top = _declaration(READDIR_GLOB, root=".")
    assert top.manifests == ["package-lock.json"]
    windows = _declaration(READDIR_GLOB, root="repos\\caxa")
    assert windows.manifests == ["repos/caxa/package-lock.json"]


@pytest.mark.parametrize(
    ("spelled", "expected"),
    [
        # The control: a path inside the project is joined to its directory.
        ("web/package-lock.json", "caxa/web/package-lock.json"),
        # A BOM written on Windows spells its separators with backslashes.
        ("web\\package-lock.json", "caxa/web/package-lock.json"),
        # A path that climbs out of the project, or is absolute, is kept as spelled.
        ("../shared/package-lock.json", "../shared/package-lock.json"),
        ("/srv/app/package-lock.json", "/srv/app/package-lock.json"),
        ("C:\\app\\package-lock.json", "C:/app/package-lock.json"),
    ],
)
def test_a_path_the_bom_spells_is_joined_or_kept(tmp_path, spelled, expected):
    document = json.loads(BOM.read_text(encoding="utf-8"))
    for component in document["components"]:
        if component["bom-ref"] == READDIR_GLOB:
            for prop in component["properties"]:
                prop["value"] = spelled
    bom = tmp_path / "spelled.cdx.json"
    bom.write_text(json.dumps(document), encoding="utf-8")
    declaration = scan_facts.declaration_of(
        scan_facts.bom_index(str(bom)),
        bom=BOM_NAME,
        project_root="caxa",
        bom_ref=None,
        purl=READDIR_GLOB,
    )
    assert declaration.manifests == [expected]
    assert declaration.found_in == [expected]


def test_a_component_no_path_reaches_says_so_instead_of_guessing():
    asset = _declaration("", ref=ED25519)
    assert asset.bom_found is True
    assert asset.direct is None
    assert asset.path == []
    assert asset.unknown_reason == (
        "the BOM's dependency graph records no path from the project to the component"
    )
    # The same component is found by its reference, with the facts it states.
    assert asset.found_in == ["caxa/bench/cases.mjs"]


def test_a_component_the_bom_does_not_list_says_so():
    missing = _declaration("pkg:npm/absent@1.0.0")
    assert missing.bom_found is True
    assert missing.direct is None
    assert missing.manifests == [] and missing.found_in == [] and missing.scope is None
    assert missing.unknown_reason == "the BOM does not list the component"


def test_a_bom_that_cannot_be_read_says_so(tmp_path):
    broken = tmp_path / "broken.cdx.json"
    broken.write_text("{not json", encoding="utf-8")
    assert scan_facts.bom_index(str(broken)) is None
    assert scan_facts.bom_index(str(tmp_path / "missing.cdx.json")) is None
    declaration = scan_facts.declaration_of(
        None, bom=BOM_NAME, project_root="caxa", bom_ref=None, purl=ARCHIVER
    )
    assert declaration.bom_found is False
    assert declaration.direct is None
    assert BOM_NAME in (declaration.unknown_reason or "")


def test_a_bom_without_a_root_component_records_no_direct_dependencies(tmp_path):
    document = json.loads(BOM.read_text(encoding="utf-8"))
    del document["metadata"]["component"]
    rootless = tmp_path / "rootless.cdx.json"
    rootless.write_text(json.dumps(document), encoding="utf-8")
    index = scan_facts.bom_index(str(rootless))
    declaration = scan_facts.declaration_of(
        index, bom=BOM_NAME, project_root="caxa", bom_ref=None, purl=ARCHIVER
    )
    assert declaration.direct is None
    assert declaration.unknown_reason == (
        "the BOM names no root component, so it records no direct dependencies"
    )
    # The control: the same component in the unmodified BOM has its path.
    assert _declaration(ARCHIVER).direct is True


def test_a_long_dependency_path_is_cut_and_says_so(tmp_path):
    hops = scan_facts.MAX_PATH_HOPS + 3
    refs = [f"pkg:npm/chain{n}@1.0.0" for n in range(hops)]
    document = {
        "metadata": {"component": {"bom-ref": "root", "name": "root"}},
        "components": [{"bom-ref": ref, "purl": ref, "name": ref} for ref in refs],
        "dependencies": [{"ref": "root", "dependsOn": [refs[0]]}]
        + [{"ref": refs[n], "dependsOn": [refs[n + 1]]} for n in range(hops - 1)],
    }
    chain = tmp_path / "chain.cdx.json"
    chain.write_text(json.dumps(document), encoding="utf-8")
    index = scan_facts.bom_index(str(chain))
    deepest = scan_facts.declaration_of(
        index, bom="chain.cdx.json", project_root=None, bom_ref=refs[-1], purl=refs[-1]
    )
    assert deepest.path_truncated is True
    assert len(deepest.path) == scan_facts.MAX_PATH_HOPS
    # The cut path keeps its first hops and ends at the component itself.
    assert deepest.path[:-1] == refs[: scan_facts.MAX_PATH_HOPS - 1]
    assert deepest.path[-1] == refs[-1]
    assert deepest.direct is False
    from depscan.lib.why_render import _declaration_line

    line = _declaration_line(
        {
            "handle": "project:js/root",
            "declaredIn": [],
            "foundIn": [],
            "direct": False,
            "dependencyPath": deepest.path,
            "dependencyPathTruncated": True,
        }
    )
    assert line.endswith("> ... > npm/chain14@1.0.0 (path cut)")
    shallow = scan_facts.declaration_of(
        index, bom="chain.cdx.json", project_root=None, bom_ref=refs[2], purl=refs[2]
    )
    assert shallow.path_truncated is False
    assert shallow.path == refs[:3]


def test_a_bom_that_cannot_be_read_leaves_the_declaration_unknown_not_absent():
    declaration = scan_facts.declaration_of(
        None, bom="boms/js/app/sbom.json", project_root="app", bom_ref=None, purl="pkg:npm/x@1"
    )
    assert declaration.manifest_basis == "unknown"
    from depscan.lib.why_render import _declaration_line

    line = _declaration_line(
        {
            "handle": "project:js/app",
            "declaredIn": [],
            "declaredInBasis": "unknown",
            "foundIn": [],
            "direct": None,
            "unknownReason": declaration.unknown_reason,
        }
    )
    assert "records no declaring manifest" not in line
    assert "not known: the project's BOM boms/js/app/sbom.json" in line
