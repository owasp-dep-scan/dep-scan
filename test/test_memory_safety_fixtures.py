"""The memory-safety fixtures against the atom installed on this machine.

These tests run the real ``atom memory-safety`` command on copies of the
corpus fixtures, with the arguments dep-scan builds, so nothing is ever
written into the committed tree. They are skipped, with the reason, when
atom is not on the PATH: the Windows VM has no atom, and the argument
builder, the adapter and the converter are covered against recorded atom
output by the other test modules, so the skip takes only these live checks
out.
"""

import json
import os
import shutil
from typing import Any, Tuple

import pytest

from analysis_lib.evidence.adapters import memory_safety as memory_safety_adapter
from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records
from depscan.lib import memory_safety as memory_safety_lib

FIXTURES = os.path.join(os.path.dirname(__file__), "..", "contrib", "corpus", "fixtures")

pytestmark = pytest.mark.skipif(
    shutil.which("atom") is None,
    reason="atom is not installed on this machine; the live memory-safety checks need it",
)


def _copy_fixture(tmp_path, fixture):
    """A private copy of a fixture, so a run's outputs and caches never land
    in the committed tree."""
    tree = tmp_path / fixture
    shutil.copytree(os.path.join(FIXTURES, fixture), tree)
    return tree


def _run(
    tmp_path,
    tree,
    language,
    *,
    bom_file=None,
    options=None,
    excludes=(),
    timeout_ms=300000,
    check=True,
    extra_args=(),
    with_edga=False,
) -> Tuple[memory_safety_lib.AtomRun, Any]:
    """One atom memory-safety run over ``tree``, with the arguments dep-scan
    builds: outputs, the AST cache and the BOM all sit outside the tree."""
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    if bom_file is None:
        bom_file = str(out / "no-bom.json")
        memory_safety_lib.write_empty_bom(bom_file)
    findings_file = out / f"{language}-memory-safety.json"
    args = memory_safety_lib.build_atom_args(
        language=language,
        tree=str(tree),
        findings_file=str(findings_file),
        atom_file=str(out / f"{language}.atom"),
        parse_report_file=str(out / f"{language}-parse-report.json"),
        bom_file=str(bom_file),
        cache_dir=str(out / "cache"),
        options=options or memory_safety_lib.MemorySafetyOptions(),
        excludes=excludes,
        with_edga=with_edga,
    )
    if extra_args:
        args[-1:-1] = list(extra_args)
    run = memory_safety_lib.run_atom(args, work_dir=str(out), timeout_ms=timeout_ms)
    if not check:
        return run, None
    assert run.returncode == 0, f"atom exited {run.returncode}: {run.output[-500:]}"
    with open(findings_file, encoding="utf-8") as fp:
        return run, json.load(fp)


def _tree_files(tree):
    return sorted(
        os.path.relpath(os.path.join(root, name), tree)
        for root, _dirs, files in os.walk(tree)
        for name in files
    )


def _by_rule(document, source_root, **kwargs):
    result = memory_safety_adapter.extract(
        document, source="test", producer_version="test", source_root=str(source_root), **kwargs
    )
    counts = {}
    for record in result.records:
        key = (record.attributes["rule"], record.locations[0].file)
        counts[key] = counts.get(key, 0) + 1
    return result, counts


C_LABELS = {
    ("MS-ALLOC-001", "src/double_free.c"): 2,
    ("MS-ALLOC-002", "src/use_after_free.c"): 1,
    ("MS-BOUND-002", "src/oob_write.c"): 1,
}


def test_the_c_fixture_labels_and_nothing_lands_in_the_tree(tmp_path):
    tree = _copy_fixture(tmp_path, "ms-c-fixture")
    before = _tree_files(tree)
    _run_info, document = _run(tmp_path, tree, "c")
    result, counts = _by_rule(document, tree)
    assert counts == C_LABELS
    # The negative controls stay clean.
    assert not any(record.locations[0].file.startswith("negative/") for record in result.records)
    # The two double frees stay two findings through the converter.
    findings = findings_from_memory_safety_records(result.records)
    double = [f for f in findings if f.rule == "MS-ALLOC-001"]
    assert len(double) == 2
    assert len({f.id for f in double}) == 2
    # The run wrote nothing into the scanned tree, the AST cache included.
    assert _tree_files(tree) == before


def test_the_project_atom_json_is_not_read_and_would_change_the_result(tmp_path):
    """The fixture's atom.json excludes ``src``. The default run finds the
    labels, and the positive control, a run told to read the project
    configuration, loses them: so the default run did not read the file."""
    tree = _copy_fixture(tmp_path, "ms-c-fixture")
    assert (tree / "atom.json").is_file()
    _run_info, document = _run(tmp_path, tree, "c")
    _result, counts = _by_rule(document, tree)
    assert counts == C_LABELS
    _run_info, controlled = _run(tmp_path, tree, "c", extra_args=["--project-config"])
    _result, control_counts = _by_rule(controlled, tree)
    assert control_counts != C_LABELS
    assert not any(file.startswith("src/") for _rule, file in control_counts)


def test_the_cpp_fixture_labels_and_the_negative_control(tmp_path):
    tree = _copy_fixture(tmp_path, "ms-cpp-fixture")
    _run_info, findings = _run(tmp_path, tree, "cpp")
    files = {finding["file"]: finding["rule"] for finding in findings}
    assert files["ms-cpp-fixture/src/plain.cpp"] == "MS-BOUND-006"
    assert files["ms-cpp-fixture/src/template.cpp"] == "MS-BOUND-006"
    assert not any("negative" in file for file in files)


def test_the_cpp_template_instances_with_the_edg_frontend(tmp_path):
    """With edga installed the template's finding carries the instances
    list; without it the mapping is covered by the converter tests.

    The run passes ``with_edga`` the way a scan does when its doctor report
    finds a usable edga, so the EDG front end is asked for by name instead
    of depending on atom's default frontend."""
    if shutil.which("edga") is None:
        pytest.skip(
            "edga is not installed on this machine; the CDT front end does not "
            "export template instance arguments, so the instances list needs it"
        )
    tree = _copy_fixture(tmp_path, "ms-cpp-fixture")
    _run_info, findings = _run(tmp_path, tree, "cpp", with_edga=True)
    template = next(f for f in findings if f["file"].endswith("template.cpp"))
    assert template.get("instances"), "the EDG run should name the template instances"


def _vendored_bom(tmp_path, tree):
    """Moves the fixture's BOM out of the copied tree, so only the
    ``--bom-file`` flag can bring it to atom, and returns it with the
    vendored component's purl."""
    bom_file = tmp_path / "vendored-bom.json"
    shutil.move(str(tree / "bom.json"), bom_file)
    with open(bom_file, encoding="utf-8") as fp:
        bom = json.load(fp)
    vendored = next(
        component
        for component in bom["components"]
        if any(p.get("name") == "cdx:vendored:path" for p in component.get("properties", []))
    )
    return bom_file, bom, vendored["purl"]


def test_the_vendored_fixture_attributes_through_the_bom_file(tmp_path):
    tree = _copy_fixture(tmp_path, "ms-vendored-fixture")
    bom_file, bom, purl = _vendored_bom(tmp_path, tree)
    _run_info, document = _run(tmp_path, tree, "c", bom_file=bom_file)
    result = memory_safety_adapter.extract(
        document,
        source="test",
        producer_version="test",
        source_root=str(tree),
        bom_components=bom.get("components", []),
    )
    by_file = {record.locations[0].file: record.subject.purls for record in result.records}
    assert by_file["vendor/tinylib/vendored.c"] == [purl]
    assert by_file["src/app.c"] == []
    # The clean file stays clean: the BOM wiring adds attribution, never a
    # finding.
    assert "src/ok.c" not in by_file
    # Positive control for the wiring: atom itself read the BOM the flag
    # named, so its own finding carries the purl.
    vendored = [f for f in document if f["file"].endswith("vendored.c")]
    assert vendored and all(f.get("purl") == purl for f in vendored)


def test_a_bom_planted_in_the_tree_is_never_read(tmp_path):
    """A scanned tree that ships a bom.json cannot attribute findings: the
    run passes dep-scan's empty BOM, so atom never looks in the tree."""
    tree = _copy_fixture(tmp_path, "ms-vendored-fixture")
    with open(tree / "bom.json", encoding="utf-8") as fp:
        planted = json.load(fp)
    planted["components"][0]["purl"] = "pkg:generic/evil@6.6.6"
    (tree / "bom.json").write_text(json.dumps(planted))
    _run_info, document = _run(tmp_path, tree, "c")
    assert document, "the vendored fixture should still report its findings"
    assert not any("evil" in json.dumps(finding) for finding in document)


def test_a_planted_atom_cache_is_never_read(tmp_path):
    """A ``.chen`` directory shipped in the tree is not the run's cache:
    the cache directory is under the run's outputs, and the planted one is
    left as it was."""
    tree = _copy_fixture(tmp_path, "ms-c-fixture")
    planted = tree / ".chen"
    planted.mkdir()
    (planted / "poison").write_text("not an AST cache")
    _run_info, document = _run(tmp_path, tree, "c")
    _result, counts = _by_rule(document, tree)
    assert counts == C_LABELS
    assert sorted(os.listdir(planted)) == ["poison"]
    assert (tmp_path / "out" / "cache").is_dir()


def test_a_run_past_its_budget_is_a_timeout(tmp_path):
    """atom's wrapper stops the run at ATOM_TIMEOUT and the stage reads the
    exit as a timeout, never as a clean run."""
    tree = _copy_fixture(tmp_path, "ms-c-fixture")
    run, _document = _run(tmp_path, tree, "c", timeout_ms=1, check=False)
    assert run.returncode != 0
    assert run.timed_out, f"exit {run.returncode}: {run.output[-500:]}"
    assert memory_safety_lib.atom_timed_out(run.returncode, run.output)


def test_install_directories_are_excluded_from_the_application_run(tmp_path):
    tree = _copy_fixture(tmp_path, "ms-c-fixture")
    package = tree / "node_modules" / "addon" / "src"
    package.mkdir(parents=True)
    shutil.copy(tree / "src" / "use_after_free.c", package / "addon.c")
    # Positive control: without the exclusion the package's copy is found.
    _run_info, unexcluded = _run(tmp_path, tree, "c")
    _result, unexcluded_counts = _by_rule(unexcluded, tree)
    assert ("MS-ALLOC-002", "node_modules/addon/src/addon.c") in unexcluded_counts
    _run_info, document = _run(
        tmp_path, tree, "c", excludes=memory_safety_lib.install_dirs(str(tree))
    )
    _result, counts = _by_rule(document, tree)
    assert counts == C_LABELS


def test_a_nested_node_modules_package_is_attributed_to_itself(tmp_path):
    """The dependency package path for an npm tree: the BOM names the nested package by its
    ``internal:SrcFile`` package.json, the way cdxgen writes it, and the
    finding goes to that package, not its parent."""
    tree = tmp_path / "app"
    nested = tree / "node_modules" / "parent" / "node_modules" / "nested"
    (nested / "src").mkdir(parents=True)
    (nested / "package.json").write_text('{"name": "nested", "version": "2.0.0"}')
    shutil.copy(
        os.path.join(FIXTURES, "ms-c-fixture", "src", "use_after_free.c"),
        nested / "src" / "uaf.c",
    )
    (tree / "node_modules" / "parent" / "package.json").write_text(
        '{"name": "parent", "version": "1.0.0"}'
    )
    bom = {
        "components": [
            {
                "name": "parent",
                "purl": "pkg:npm/parent@1.0.0",
                "properties": [
                    {"name": "internal:SrcFile", "value": "node_modules/parent/package.json"}
                ],
            },
            {
                "name": "nested",
                "purl": "pkg:npm/nested@2.0.0",
                "properties": [
                    {
                        "name": "internal:SrcFile",
                        "value": "node_modules/parent/node_modules/nested/package.json",
                    }
                ],
            },
        ]
    }
    packages = memory_safety_lib.package_dirs_with_native_sources([bom], str(tree))
    assert [p.purl for p in packages] == ["pkg:npm/nested@2.0.0"]
    package = packages[0]
    _run_info, document = _run(
        tmp_path,
        package.directory,
        "c",
        excludes=memory_safety_lib.install_dirs(package.directory),
    )
    result = memory_safety_adapter.extract(
        document,
        source="test",
        producer_version="test",
        source_root=package.directory,
        attribution_purl=package.purl,
    )
    findings = findings_from_memory_safety_records(result.records)
    assert [f.rule for f in findings] == ["MS-ALLOC-002"]
    assert findings[0].components == ["pkg:npm/nested@2.0.0"]


def test_the_dependency_package_finding_is_attributed_to_the_package(tmp_path):
    """The dependency package path for a Python tree: the installed package's C source is
    read in place, and the finding carries the package purl the BOM's
    occurrence names."""
    tree = tmp_path / "tree"
    shutil.copytree(os.path.join(FIXTURES, "ms-python-ext-fixture", "tree"), tree)
    with open(os.path.join(FIXTURES, "ms-python-ext-fixture", "bom.json"), encoding="utf-8") as fp:
        bom = json.load(fp)
    packages = memory_safety_lib.package_dirs_with_native_sources([bom], str(tree))
    assert [p.purl for p in packages] == ["pkg:pypi/nativepkg@0.1"]
    package = packages[0]
    _run_info, document = _run(tmp_path, package.directory, "c")
    result = memory_safety_adapter.extract(
        document,
        source="test",
        producer_version="test",
        source_root=package.directory,
        attribution_purl=package.purl,
    )
    findings = findings_from_memory_safety_records(result.records)
    assert len(findings) == 1
    assert findings[0].rule == "MS-ALLOC-002"
    assert findings[0].components == ["pkg:pypi/nativepkg@0.1"]
