"""The memory-safety fixtures against the atom installed on this machine.

These tests run the real ``atom memory-safety`` command on the corpus
fixtures. They are skipped, with the reason, when atom is not on the PATH:
the Windows VM has no atom, and the argument builder, the adapter and the
converter are covered against recorded atom output by the other test
modules, so the skip takes only these live checks out.
"""

import json
import os
import shutil

import pytest

from analysis_lib.evidence.adapters import memory_safety as memory_safety_adapter
from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records
from depscan.lib import memory_safety as memory_safety_lib

FIXTURES = os.path.join(
    os.path.dirname(__file__), "..", "contrib", "corpus", "fixtures"
)

pytestmark = pytest.mark.skipif(
    shutil.which("atom") is None,
    reason="atom is not installed on this machine; the live memory-safety checks need it",
)


def _run_memory_safety(fixture, language, bom_file=None, min_confidence="medium"):
    """One atom memory-safety run over a corpus fixture, with the flags
    dep-scan passes, returning the parsed findings document."""
    out = os.path.join(FIXTURES, fixture, ".atom-out")
    os.makedirs(out, exist_ok=True)
    findings_file = os.path.join(out, f"{language}-memory-safety.json")
    parse_report_file = os.path.join(out, f"{language}-parse-report.json")
    args = memory_safety_lib.build_atom_args(
        language=language,
        tree=os.path.join(FIXTURES, fixture),
        findings_file=findings_file,
        atom_file=os.path.join(out, f"{language}.atom"),
        parse_report_file=parse_report_file,
        bom_file=bom_file,
        options=memory_safety_lib.MemorySafetyOptions(min_confidence=min_confidence),
    )
    run = memory_safety_lib.run_atom(args, work_dir=os.path.join(FIXTURES, fixture), timeout_ms=300000)
    assert run.returncode == 0, f"atom exited {run.returncode}: {run.output[-500:]}"
    with open(findings_file, encoding="utf-8") as fp:
        return json.load(fp)


@pytest.fixture(autouse=True)
def _clean_chen():
    """Leave the fixtures exactly as committed: the runs' chen caches are
    removed after each test, so a dirty tree never reaches the next."""
    yield
    for entry in os.listdir(FIXTURES):
        cache = os.path.join(FIXTURES, entry, ".chen")
        if os.path.isdir(cache):
            shutil.rmtree(cache, ignore_errors=True)
        out = os.path.join(FIXTURES, entry, ".atom-out")
        if os.path.isdir(out):
            shutil.rmtree(out, ignore_errors=True)


def test_the_c_fixture_labels_at_the_default_confidence():
    findings = _run_memory_safety("ms-c-fixture", "c")
    result = memory_safety_adapter.extract(
        findings,
        source="test",
        producer_version="test",
        source_root=os.path.join(FIXTURES, "ms-c-fixture"),
    )
    by_rule = {}
    for record in result.records:
        by_rule.setdefault((record.attributes["rule"], record.locations[0].file), 0)
        by_rule[(record.attributes["rule"], record.locations[0].file)] += 1
    assert by_rule == {
        ("MS-ALLOC-001", "src/double_free.c"): 2,
        ("MS-ALLOC-002", "src/use_after_free.c"): 1,
        ("MS-BOUND-002", "src/oob_write.c"): 1,
    }
    # The project's atom.json excludes src; a run that read it would find
    # nothing, so the labels above prove the file was not read.
    assert os.path.isfile(os.path.join(FIXTURES, "ms-c-fixture", "atom.json"))


def test_the_c_fixture_negative_controls_stay_clean():
    findings = _run_memory_safety("ms-c-fixture", "c")
    negative = [
        finding
        for finding in findings
        if finding["file"].startswith("ms-c-fixture/negative")
    ]
    assert negative == []


def test_the_cpp_fixture_labels_and_the_negative_control():
    findings = _run_memory_safety("ms-cpp-fixture", "cpp")
    files = {finding["file"]: finding["rule"] for finding in findings}
    assert files["ms-cpp-fixture/src/plain.cpp"] == "MS-BOUND-006"
    assert files["ms-cpp-fixture/src/template.cpp"] == "MS-BOUND-006"
    assert not any("negative" in file for file in files)


def test_the_cpp_template_instances_with_the_edg_frontend():
    """With edga installed the template's finding carries the instances
    list; without it the mapping is covered by the converter tests."""
    edga = shutil.which("edga")
    if edga is None:
        pytest.skip(
            "edga is not installed on this machine; the CDT front end does not "
            "export template instance arguments, so the instances list needs it"
        )
    findings = _run_memory_safety("ms-cpp-fixture", "cpp")
    template = next(f for f in findings if f["file"].endswith("template.cpp"))
    assert template.get("instances"), "the EDG run should name the template instances"


def test_the_vendored_fixture_attributes_to_the_component():
    bom_file = os.path.join(FIXTURES, "ms-vendored-fixture", "bom.json")
    with open(bom_file, encoding="utf-8") as fp:
        bom = json.load(fp)
    findings = _run_memory_safety("ms-vendored-fixture", "c", bom_file=bom_file)
    result = memory_safety_adapter.extract(
        findings,
        source="test",
        producer_version="test",
        source_root=os.path.join(FIXTURES, "ms-vendored-fixture"),
        bom_components=bom.get("components", []),
    )
    by_file = {
        record.locations[0].file: record.subject.purls for record in result.records
    }
    assert by_file["src/app.c"] == []
    assert by_file["vendor/tinylib/vendored.c"] == [
        "pkg:generic/example/tinylib@1.0.0"
    ]


def test_the_dependency_package_finding_is_attributed_to_the_package(tmp_path):
    """The dependency-package path: the installed package's C source is scanned in place,
    and the finding carries the package purl the BOM's occurrence names."""
    tree = tmp_path / "tree"
    shutil.copytree(
        os.path.join(FIXTURES, "ms-python-ext-fixture", "tree"), tree
    )
    bom_file = os.path.join(FIXTURES, "ms-python-ext-fixture", "bom.json")
    with open(bom_file, encoding="utf-8") as fp:
        bom = json.load(fp)
    packages = memory_safety_lib.package_dirs_with_native_sources([bom], str(tree))
    assert [p.purl for p in packages] == ["pkg:pypi/nativepkg@0.1"]
    package = packages[0]
    out = tmp_path / "out"
    out.mkdir()
    args = memory_safety_lib.build_atom_args(
        language="c",
        tree=package.directory,
        findings_file=str(out / "findings.json"),
        atom_file=str(out / "pkg.atom"),
        parse_report_file=str(out / "parse.json"),
        bom_file=None,
        options=memory_safety_lib.MemorySafetyOptions(),
    )
    run = memory_safety_lib.run_atom(args, work_dir=package.directory, timeout_ms=300000)
    assert run.returncode == 0, run.output[-500:]
    with open(out / "findings.json", encoding="utf-8") as fp:
        document = json.load(fp)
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
