"""The workspace accuracy scorer's independent readers: the lockfile
parsers and the purl normalisation, checked against hand-written fixtures
so a wrong reader cannot agree with a wrong BOM."""

import importlib.util
import json
from pathlib import Path

_MODULE = Path(__file__).parent.parent / "contrib" / "corpus" / "workspace_accuracy.py"
_SPEC = importlib.util.spec_from_file_location("workspace_accuracy", _MODULE)
assert _SPEC is not None and _SPEC.loader is not None
wa = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(wa)


def test_npm_lockfile_reader_reads_the_packages_map(tmp_path):
    lock = tmp_path / "package-lock.json"
    lock.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app", "version": "1.0.0"},
                    "node_modules/semver": {"version": "7.6.0"},
                    "node_modules/@babel/parser": {"version": "8.0.10"},
                },
            }
        )
    )
    purls = {wa._norm_purl(p) for p in wa._npm_lockfile_purls(lock)}
    assert "pkg:npm/semver@7.6.0" in purls
    assert "pkg:npm/@babel/parser@8.0.10" in purls


def test_pnpm_lockfile_reader_reads_the_packages_section(tmp_path):
    lock = tmp_path / "pnpm-lock.yaml"
    lock.write_text(
        """lockfileVersion: '9.0'

packages:
  'semver@7.6.0':
    resolution: {integrity: sha512-abc}
  '@babel/parser@8.0.10':
    resolution: {integrity: sha512-def}
"""
    )
    purls = {wa._norm_purl(p) for p in wa._pnpm_lockfile_purls(lock)}
    assert "pkg:npm/semver@7.6.0" in purls
    assert "pkg:npm/@babel/parser@8.0.10" in purls


def test_gomod_reader_reads_blocks_and_indirects(tmp_path):
    manifest = tmp_path / "go.mod"
    manifest.write_text(
        """module example.com/app

go 1.27.1

require (
\tgolang.org/x/mod v0.41.0
\tgolang.org/x/tools v0.50.0
)

require golang.org/x/sync v0.23.0 // indirect
"""
    )
    purls = wa._gomod_purls(manifest)
    assert purls == {
        "pkg:golang/golang.org/x/mod@v0.41.0",
        "pkg:golang/golang.org/x/tools@v0.50.0",
        "pkg:golang/golang.org/x/sync@v0.23.0",
    }


def test_cargo_lockfile_reader_reads_the_packages(tmp_path):
    lock = tmp_path / "Cargo.lock"
    lock.write_text(
        """version = 3

[[package]]
name = "serde"
version = "1.0.210"

[[package]]
name = "syn"
version = "2.0.79"
"""
    )
    assert wa._cargo_lockfile_purls(lock) == {
        "pkg:cargo/serde@1.0.210",
        "pkg:cargo/syn@2.0.79",
    }


def test_requirements_reader_reads_pins_only(tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("jsonschema\nsix==1.16.0\n# comment\n-r other.txt\n")
    assert wa._requirements_purls(manifest) == {"pkg:pypi/six@1.16.0"}


def test_norm_purl_folds_the_npm_scope_spellings():
    assert wa._norm_purl("pkg:npm/%40babel/parser@8.0.10") == wa._norm_purl(
        "pkg:npm/@babel/parser@8.0.10"
    )
    assert wa._norm_purl("pkg:npm/semver@7.6.0") == "pkg:npm/semver@7.6.0"


def test_module_names_of_purl_covers_the_import_spellings():
    assert "parser" in wa._module_names_of_purl("pkg:npm/@babel/parser@8.0.10")
    assert "@babel/parser" in wa._module_names_of_purl("pkg:npm/@babel/parser@8.0.10")
    assert "yaml" in wa._module_names_of_purl("pkg:pypi/PyYAML@6.0.2") or "pyyaml" in wa._module_names_of_purl(
        "pkg:pypi/PyYAML@6.0.2"
    )
    assert "golang.org/x/mod" in wa._module_names_of_purl("pkg:golang/golang.org/x/mod@v0.41.0")
    assert "serde" in wa._module_names_of_purl("pkg:cargo/serde@1.0.210")


def test_line_uses_reads_a_use_from_the_line_text():
    names = wa._module_names_of_purl("pkg:npm/@babel/parser@8.0.10")
    assert wa._line_uses('import { parse } from "@babel/parser";', names)
    assert not wa._line_uses('import { readFileSync } from "fs";', names)
