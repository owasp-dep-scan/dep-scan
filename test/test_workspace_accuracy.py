"""The workspace accuracy scorer's independent readers: the lockfile
parsers and the purl normalisation, checked against hand-written fixtures
so a wrong reader cannot agree with a wrong BOM, and the BOM, precision and
recall checks over a small scan directory built here."""

import importlib.util
import json
from pathlib import Path

from analysis_lib.evidence import store as evidence_store

_MODULE = Path(__file__).parent.parent / "contrib" / "corpus" / "workspace_accuracy.py"
_SPEC = importlib.util.spec_from_file_location("workspace_accuracy", _MODULE)
assert _SPEC is not None and _SPEC.loader is not None
wa = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(wa)


def _norm(read):
    purls, _own = read
    return {wa._norm_purl(p) for p in purls}


# --- the readers -------------------------------------------------------------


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
    purls = _norm(wa._npm_lockfile_purls(lock))
    assert "pkg:npm/semver@7.6.0" in purls
    assert "pkg:npm/@babel/parser@8.0.10" in purls


def test_npm_lockfile_reader_names_nested_and_aliased_packages(tmp_path):
    lock = tmp_path / "package-lock.json"
    lock.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app", "version": "1.0.0"},
                    "node_modules/a/node_modules/b": {"version": "2.0.0"},
                    "node_modules/a/node_modules/@s/c": {"version": "3.0.0"},
                    "node_modules/string-width-cjs": {
                        "name": "string-width",
                        "version": "4.2.3",
                    },
                    "packages/member": {"name": "member", "version": "0.1.0"},
                    "node_modules/member": {"resolved": "packages/member", "link": True},
                },
            }
        )
    )
    purls, own = wa._npm_lockfile_purls(lock)
    normalised = {wa._norm_purl(p) for p in purls}
    assert "pkg:npm/b@2.0.0" in normalised
    assert "pkg:npm/@s/c@3.0.0" in normalised
    assert "pkg:npm/string-width@4.2.3" in normalised
    assert not any("string-width-cjs" in purl or "a/node_modules" in purl for purl in purls)
    assert {wa._norm_purl(p) for p in own} == {"pkg:npm/app@1.0.0", "pkg:npm/member@0.1.0"}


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
    purls = _norm(wa._pnpm_lockfile_purls(lock))
    assert purls == {"pkg:npm/semver@7.6.0", "pkg:npm/@babel/parser@8.0.10"}


def test_pnpm_lockfile_reader_skips_the_environment_document(tmp_path):
    lock = tmp_path / "pnpm-lock.yaml"
    lock.write_text(
        """---
lockfileVersion: '9.0'

importers:

  .:
    configDependencies: {}
    packageManagerDependencies:
      pnpm:
        specifier: 12.18.0
        version: 12.18.0

packages:

  '@pnpm/exe.darwin-arm64@12.18.0':
    resolution: {integrity: sha512-a}

  pnpm@12.18.0:
    resolution: {integrity: sha512-b}

---
lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      semver:
        specifier: ^7.6.0
        version: 7.6.0

packages:

  semver@7.6.0:
    resolution: {integrity: sha512-c}
"""
    )
    assert _norm(wa._pnpm_lockfile_purls(lock)) == {"pkg:npm/semver@7.6.0"}


def test_pnpm_keys_of_every_lockfile_version():
    assert wa._pnpm_key("/debug@4.3.4(supports-color@8.1.1)") == ("debug", "4.3.4")
    assert wa._pnpm_key("/@babel/core@7.0.0") == ("@babel/core", "7.0.0")
    assert wa._pnpm_key("/ms/2.1.2") == ("ms", "2.1.2")
    assert wa._pnpm_key("/@babel/core/7.0.0_react@18.0.0") == ("@babel/core", "7.0.0")
    assert wa._pnpm_key("@scope/pkg@1.2.3(react@18.0.0)") == ("@scope/pkg", "1.2.3")
    assert wa._pnpm_key("string-width-cjs@npm:string-width@4.2.3") == ("string-width", "4.2.3")
    assert wa._pnpm_key("'@x/y@npm:@a/b@1.0.0'") == ("@a/b", "1.0.0")
    assert wa._pnpm_key("foo@https://codeload.github.com/a/b/tar.gz/abc") is None
    assert wa._pnpm_key("bar@file:../bar") is None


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
    purls, own = wa._gomod_purls(manifest)
    assert purls == {
        "pkg:golang/golang.org/x/mod@v0.41.0",
        "pkg:golang/golang.org/x/tools@v0.50.0",
        "pkg:golang/golang.org/x/sync@v0.23.0",
    }
    assert own == set()


def test_gomod_reader_applies_every_replace_form(tmp_path):
    manifest = tmp_path / "go.mod"
    manifest.write_text(
        """module m

require (
\tgithub.com/a/b v1.0.0
\tgithub.com/c/d v1.2.0
\tgithub.com/e/f v0.1.0 // indirect
\tgithub.com/g/h v0.3.0
\tgithub.com/i/j v0.4.0
)

replace github.com/a/b v1.0.0 => github.com/x/b v1.0.1
replace github.com/c/d => ../local/d
replace (
\tgithub.com/e/f v0.1.0 => github.com/y/f v0.2.0 // pinned fork
\tgithub.com/g/h => github.com/z/h v0.9.0
)
replace github.com/i/j v0.0.1 => github.com/w/j v9.9.9
"""
    )
    purls, _own = wa._gomod_purls(manifest)
    assert purls == {
        "pkg:golang/github.com/x/b@v1.0.1",
        "pkg:golang/github.com/c/d@v1.2.0",
        "pkg:golang/github.com/y/f@v0.2.0",
        "pkg:golang/github.com/z/h@v0.9.0",
        # A replace for another version of the module does not apply.
        "pkg:golang/github.com/i/j@v0.4.0",
    }


def test_cargo_lockfile_reader_reads_the_packages(tmp_path):
    lock = tmp_path / "Cargo.lock"
    lock.write_text(
        """version = 3

[[package]]
name = "app"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "syn"
version = "2.0.79"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
    )
    assert wa._cargo_lockfile_purls(lock) == (
        {"pkg:cargo/app@0.1.0", "pkg:cargo/serde@1.0.210", "pkg:cargo/syn@2.0.79"},
        {"pkg:cargo/app@0.1.0"},
    )


def test_requirements_reader_reads_pins_only(tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("jsonschema\nsix==1.16.0\n# comment\n-r other.txt\n")
    assert wa._requirements_purls(manifest) == ({"pkg:pypi/six@1.16.0"}, set())


def test_requirements_reader_joins_continuations_and_cuts_comments(tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text(
        "requests==2.32.3 \\\n"
        "    --hash=sha256:abc \\\n"
        "    --hash=sha256:def\n"
        "urllib3==2.2.2  # via requests\n"
        "zope.interface==7.0\n"
        "Foo_Bar==1.0; python_version < '3.9'\n"
        "PyYAML[extra]==6.0.2\n"
        "ranged>=1,<2\n"
    )
    purls, _own = wa._requirements_purls(manifest)
    assert purls == {
        "pkg:pypi/requests@2.32.3",
        "pkg:pypi/urllib3@2.2.2",
        "pkg:pypi/zope-interface@7.0",
        "pkg:pypi/foo-bar@1.0",
        "pkg:pypi/pyyaml@6.0.2",
    }


def test_uv_lockfile_reader_marks_the_virtual_project_as_own(tmp_path):
    lock = tmp_path / "uv.lock"
    lock.write_text(
        """version = 1

[[package]]
name = "app"
version = "1.0.0"
source = { virtual = "." }

[[package]]
name = "Six"
version = "1.16.0"
source = { registry = "https://pypi.org/simple" }
"""
    )
    assert wa._uv_lockfile_purls(lock) == (
        {"pkg:pypi/app@1.0.0", "pkg:pypi/six@1.16.0"},
        {"pkg:pypi/app@1.0.0"},
    )


# --- the purl normalisation --------------------------------------------------


def test_norm_purl_folds_the_npm_scope_spellings():
    assert wa._norm_purl("pkg:npm/%40babel/parser@8.0.10") == wa._norm_purl(
        "pkg:npm/@babel/parser@8.0.10"
    )
    assert wa._norm_purl("pkg:npm/semver@7.6.0") == "pkg:npm/semver@7.6.0"


def test_norm_purl_decodes_percent_encoding_on_both_sides():
    encoded = "pkg:golang/github.com/docker/cli@v29.7.2%2Bincompatible"
    literal = "pkg:golang/github.com/docker/cli@v29.7.2+incompatible"
    assert wa._norm_purl(encoded) == wa._norm_purl(literal) == literal


def test_norm_purl_keeps_go_letter_case_and_normalises_pypi_names():
    assert wa._norm_purl("pkg:golang/github.com/Azure/go-ansiterm@v1") == (
        "pkg:golang/github.com/Azure/go-ansiterm@v1"
    )
    assert wa._norm_purl("pkg:pypi/Zope.Interface@7.0") == "pkg:pypi/zope-interface@7.0"


# --- the BOM check -----------------------------------------------------------


def _scan_dir(tmp_path, projects, records=()):
    """A scan directory with a projects file and an evidence store holding
    ``records``: (id, project type, token, purl, file, line)."""
    scan_dir = tmp_path / "out"
    scan_dir.mkdir()
    (scan_dir / "depscan-projects.json").write_text(
        json.dumps({"projectTypes": projects}), encoding="utf-8"
    )
    conn = evidence_store._connect_new(str(scan_dir / "evidence.db"))
    for record_id, project_type, token, purl, file_name, line in records:
        artifact = f"slices/{token}/{project_type}.json"
        conn.execute(
            "INSERT OR IGNORE INTO artifact (path, producer, repository, project_type, token, kind) "
            "VALUES (?, 'test', 'u', ?, ?, 'slices')",
            (artifact, project_type, token),
        )
        locations = [{"file": file_name, "line": line}] if file_name else []
        document = {
            "id": record_id,
            "kind": "occurrence",
            "locations": locations,
            "subject": {"purls": [purl]},
        }
        conn.execute(
            "INSERT INTO evidence (id, producer, kind, polarity, project_type, artifact, document) "
            "VALUES (?, 'test', 'occurrence', 'positive', ?, ?, ?)",
            (record_id, project_type, artifact, json.dumps(document)),
        )
        conn.execute(
            "INSERT INTO evidence_subject (evidence_id, purl, comparable) VALUES (?, ?, ?)",
            (record_id, purl, purl),
        )
        if file_name:
            conn.execute(
                "INSERT INTO evidence_location (evidence_id, position, file, line) "
                "VALUES (?, 0, ?, ?)",
                (record_id, file_name, line),
            )
    conn.commit()
    conn.close()
    return scan_dir


def _bom(path, purls, root=None):
    document: dict = {"components": [{"purl": purl} for purl in purls]}
    if root:
        document["metadata"] = {"component": {"purl": root}}
    path.write_text(json.dumps(document), encoding="utf-8")


def test_bom_check_reports_case_only_go_spellings(tmp_path):
    workspace = tmp_path / "ws"
    (workspace / "u" / "go").mkdir(parents=True)
    (workspace / "u" / "go" / "go.mod").write_text(
        "module m\n\nrequire (\n\tgithub.com/Azure/go-ansiterm v1.0.0\n\tgithub.com/x/y v1.0.0\n)\n"
    )
    scan_dir = _scan_dir(
        tmp_path,
        {"go": [{"unit": "u", "name": "u_go", "path": "u/go", "boms": ["bom-go.json"]}]},
    )
    _bom(
        scan_dir / "bom-go.json",
        [
            "pkg:golang/github.com/azure/go-ansiterm@v1.0.0",
            "pkg:golang/github.com/x/y@v1.0.0",
        ],
    )
    report = wa.score_boms(scan_dir, workspace, None, None)
    row = report["projects"][0]
    assert row["missing"] == [] and row["extra"] == []
    assert row["spelling"] == [
        {
            "pinned": "pkg:golang/github.com/Azure/go-ansiterm@v1.0.0",
            "bom": "pkg:golang/github.com/azure/go-ansiterm@v1.0.0",
        }
    ]
    assert report["complete"] == 0 and report["spelling"] == 1


def test_bom_check_leaves_projects_that_pin_nothing_out_of_the_share(tmp_path):
    workspace = tmp_path / "ws"
    for name in ("empty", "rootonly", "full"):
        (workspace / "u" / name).mkdir(parents=True)
    (workspace / "u" / "empty" / "requirements.txt").write_text("jsonschema\n")
    (workspace / "u" / "rootonly" / "package-lock.json").write_text(
        json.dumps({"packages": {"": {"name": "app", "version": "1.0.0"}}})
    )
    (workspace / "u" / "full" / "package-lock.json").write_text(
        json.dumps(
            {
                "packages": {
                    "": {"name": "app", "version": "1.0.0"},
                    "node_modules/semver": {"version": "7.6.0"},
                }
            }
        )
    )
    scan_dir = _scan_dir(
        tmp_path,
        {
            "python": [{"unit": "u", "name": "u_empty", "path": "u/empty", "boms": ["e.json"]}],
            "js": [
                {"unit": "u", "name": "u_rootonly", "path": "u/rootonly", "boms": ["r.json"]},
                {"unit": "u", "name": "u_full", "path": "u/full", "boms": ["f.json"]},
            ],
        },
    )
    _bom(scan_dir / "e.json", [])
    _bom(scan_dir / "r.json", [], root="pkg:npm/app@1.0.0")
    _bom(scan_dir / "f.json", ["pkg:npm/semver@7.6.0"], root="pkg:npm/app@1.0.0")
    report = wa.score_boms(scan_dir, workspace, None, None)
    assert report["assessed"] == 1 and report["notScorable"] == 2
    assert report["complete"] == 1 and report["share"] == 1.0
    by_token = {row["token"]: row for row in report["projects"]}
    assert by_token["u_empty"]["scorable"] is False
    assert by_token["u_rootonly"]["scorable"] is False


def test_bom_check_matches_percent_encoded_versions(tmp_path):
    workspace = tmp_path / "ws"
    (workspace / "u").mkdir(parents=True)
    (workspace / "u" / "go.mod").write_text(
        "module m\n\nrequire github.com/docker/cli v29.7.2+incompatible\n"
    )
    scan_dir = _scan_dir(
        tmp_path, {"go": [{"unit": "u", "name": "u", "path": "u", "boms": ["b.json"]}]}
    )
    _bom(scan_dir / "b.json", ["pkg:golang/github.com/docker/cli@v29.7.2%2Bincompatible"])
    report = wa.score_boms(scan_dir, workspace, None, None)
    assert report["projects"][0]["missing"] == []
    assert report["projects"][0]["extra"] == []
    assert report["complete"] == 1


# --- the precision check -----------------------------------------------------


def test_module_names_of_purl_covers_the_import_spellings():
    assert wa._module_names_of_purl("pkg:npm/@babel/parser@8.0.10") == ["@babel/parser"]
    assert "yaml" in wa._module_names_of_purl("pkg:pypi/PyYAML@6.0.2")
    assert "golang.org/x/mod" in wa._module_names_of_purl("pkg:golang/golang.org/x/mod@v0.41.0")
    assert "echo" in wa._module_names_of_purl("pkg:golang/github.com/labstack/echo/v4@v4.0.0")
    assert "v4" not in wa._module_names_of_purl("pkg:golang/github.com/labstack/echo/v4@v4.0.0")
    assert "serde" in wa._module_names_of_purl("pkg:cargo/serde@1.0.210")


def test_line_uses_reads_a_use_from_the_line_text():
    names = wa._module_names_of_purl("pkg:npm/@babel/parser@8.0.10")
    assert wa._line_uses('import { parse } from "@babel/parser";', names)
    assert not wa._line_uses('import { readFileSync } from "fs";', names)


def test_line_uses_matches_whole_words_only():
    assert not wa._line_uses("const target = build();", ["tar"])
    assert not wa._line_uses("globalThis.x = 1;", ["glob"])
    assert not wa._line_uses("model.fit()", ["mod"])
    assert wa._line_uses('import { x } from "tar";', ["tar"])
    assert wa._line_uses("const list = listTar(entries);", ["tar"], {"listTar"})
    assert not wa._line_uses("const listTarget = 1;", ["tar"], {"listTar"})


def test_line_uses_skips_comment_only_lines():
    assert not wa._line_uses('// import { x } from "tar";', ["tar"], suffix=".js")
    assert not wa._line_uses("# import yaml", ["yaml"], suffix=".py")
    assert wa._line_uses("import yaml  # the loader", ["yaml"], suffix=".py")


def test_imported_symbols_reads_bindings_from_import_statements():
    text = (
        'import { Parser as TarParser } from "tar";\n'
        'import def, { a, b as c } from "lib";\n'
        'const { t: listTarEntries } = await import("tar");\n'
        'import { x } from "./tarUtils.js";\n'
    )
    assert wa._imported_symbols(text, ["tar"], ".js") == {"TarParser", "listTarEntries"}
    assert wa._imported_symbols(text, ["lib"], ".js") == {"def", "a", "c"}


def test_imported_symbols_reads_go_import_declarations_only():
    text = (
        "package p\n\n"
        "import (\n"
        '\t"fmt"\n'
        '\tmf "golang.org/x/mod/modfile"\n'
        '\t"golang.org/x/net/http2/hpack"\n'
        ")\n\n"
        'var s = "golang.org/x/mod/zip"\n'
    )
    assert wa._imported_symbols(text, ["golang.org/x/mod"], ".go") == {"mf"}
    assert wa._imported_symbols(text, ["golang.org/x/net"], ".go") == {"hpack"}


def test_precision_counts_unreadable_rows_as_misses_and_samples_in_id_order(tmp_path):
    workspace = tmp_path / "ws"
    (workspace / "u").mkdir(parents=True)
    (workspace / "u" / "a.js").write_text('import { x } from "tar";\nconst target = 1;\n')
    records = [
        ("ev-3", "js", "u", "pkg:npm/tar@7.0.0", "u/a.js", 1),
        ("ev-1", "js", "u", "pkg:npm/tar@7.0.0", "u/a.js", 2),
        ("ev-2", "js", "u", "pkg:npm/tar@7.0.0", "u/missing.js", 1),
        ("ev-4", "js", "u", "pkg:npm/tar@7.0.0", "u/a.js", 99),
    ]
    scan_dir = _scan_dir(tmp_path, {}, records)
    report = wa.score_precision(scan_dir, workspace, 10, 42)
    npm = report["languages"]["npm"]
    assert npm["checked"] == 4 and npm["good"] == 1 and npm["unreadable"] == 2
    assert npm["share"] == 0.25
    # The same records inserted in another order give the same sample.
    other = tmp_path / "other"
    other.mkdir()
    reordered = _scan_dir(other, {}, list(reversed(records)))
    small = wa.score_precision(scan_dir, workspace, 2, 7)
    assert [m["id"] for m in small["misses"]] == [
        m["id"] for m in wa.score_precision(reordered, workspace, 2, 7)["misses"]
    ]


# --- the recall check --------------------------------------------------------


def test_recall_matches_import_specifiers_exactly_and_keys_by_project(tmp_path):
    workspace = tmp_path / "ws"
    root = workspace / "cdxgen"
    (root / "lib").mkdir(parents=True)
    (root / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {
                    "@appthreat/atom": "1.0.0",
                    "semver": "7.0.0",
                    "tar": "7.0.0",
                    "lodash": "4.0.0",
                }
            }
        )
    )
    (root / "lib" / "a.js").write_text(
        'import { x } from "./atomUtils.js";\n'
        'import semver from "semver";\n'
        'const { t } = await import("tar");\n'
        'import fp from "lodash/fp";\n'
    )
    (root / "pyproject.toml").write_text(
        '[project]\nname = "cdxgen"\nversion = "1"\n'
        'dependencies = ["requests[socks]>=2", "custom-json-diff>=2.1"]\n'
        '[project.optional-dependencies]\nyaml = ["PyYAML>=6"]\n'
    )
    (root / "contrib").mkdir()
    (root / "contrib" / "requirements.txt").write_text("jsonschema\n")
    (root / "contrib" / "v.py").write_text("from jsonschema.exceptions import ValidationError\n")
    (root / "lib" / "b.py").write_text("import requests\nimport yaml\nimport custom_json_diff\n")
    tracked = {"package.json", "lib/a.js", "pyproject.toml", "lib/b.py"}
    tracked |= {"contrib/requirements.txt", "contrib/v.py"}
    projects = {
        "js": [{"unit": "cdxgen", "name": "cdxgen", "path": "cdxgen"}],
        "python": [
            {"unit": "cdxgen", "name": "cdxgen", "path": "cdxgen"},
            {"unit": "cdxgen", "name": "cdxgen_contrib", "path": "cdxgen/contrib"},
        ],
    }
    records = [
        ("ev-1", "js", "cdxgen", "pkg:npm/semver@7.0.0", "cdxgen/lib/a.js", 2),
        # Located evidence for tar sits on the python project only.
        ("ev-2", "python", "cdxgen", "pkg:npm/tar@7.0.0", "cdxgen/lib/b.py", 1),
        # Unlocated evidence does not count.
        ("ev-3", "js", "cdxgen", "pkg:npm/lodash@4.0.0", None, None),
        # A package whose name only starts with the dependency's does not count.
        ("ev-4", "python", "cdxgen", "pkg:pypi/requests-toolbelt@1.0", "cdxgen/lib/b.py", 1),
        ("ev-5", "python", "cdxgen", "pkg:pypi/pyyaml@6.0", "cdxgen/lib/b.py", 2),
        ("ev-6", "python", "cdxgen_contrib", "pkg:pypi/jsonschema@4", "cdxgen/contrib/v.py", 1),
    ]
    scan_dir = _scan_dir(tmp_path, projects, records)
    report = wa.score_recall(scan_dir, workspace, "cdxgen", lambda _unit: tracked)
    by_key = {(p["projectType"], p["token"]): p for p in report["projects"]}
    js = by_key[("js", "cdxgen")]
    assert js["importedInSource"] == 3  # semver, tar, lodash; not @appthreat/atom
    assert js["misses"] == ["lodash", "tar"]
    python = by_key[("python", "cdxgen")]
    assert python["declaredDirect"] == 3
    assert python["importedInSource"] == 3
    assert python["misses"] == ["custom-json-diff", "requests"]
    contrib = by_key[("python", "cdxgen_contrib")]
    assert contrib["importedInSource"] == 1 and contrib["misses"] == []
