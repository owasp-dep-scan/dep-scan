"""Handles in scan directories: the manifest records the scan's handle, the
findings record their component handles, and a directory written before
either existed loads with the same handles computed on read."""

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from analysis_lib.findings import handles
from analysis_lib.findings.schemas import validate
from depscan import api
from depscan.lib import scan_directory

from test.scan_fixtures import Dep, Project, ScanFixture

DATA_DIR = Path(__file__).parent / "data"
OLD_SCAN = DATA_DIR / "scan-directory"

LODASH = "pkg:npm/lodash@4.17.20"
EXPRESS = "pkg:npm/express@4.18.2"


def _single_scan(path: Path) -> Path:
    fixture = ScanFixture(path)
    fixture.project(
        Project(
            unit=None,
            project_type="js",
            token="root",
            root=".",
            components=[Dep(LODASH), Dep(EXPRESS)],
            direct=[LODASH, EXPRESS],
        )
    )
    fixture.advisory("CVE-2021-23337", LODASH)
    fixture.grade("CVE-2021-23337", LODASH)
    return fixture.write()


def test_a_fixture_scan_loads_and_its_documents_validate(tmp_path):
    reports = _single_scan(tmp_path / "scan")
    result = api.load_scan(str(reports))
    assert result.manifest is not None
    validate("depscan-manifest", result.manifest)
    assert len(result.findings) == 1
    for finding in result.findings:
        validate("depscan-finding", finding)
    assert result.project_types == ["js"]


def test_the_manifest_records_the_handle_its_own_content_computes_to(tmp_path):
    reports = _single_scan(tmp_path / "scan")
    manifest = json.loads((reports / scan_directory.MANIFEST_FILE).read_text(encoding="utf-8"))
    recorded = manifest["handle"]
    assert recorded.startswith("sc-")
    # Recomputed from the parsed document by the documented rule, written
    # out here from the bytes: the digest of the canonical JSON without the
    # handle field.
    document = {key: value for key, value in manifest.items() if key != "handle"}
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert recorded == "sc-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
    assert api.load_scan(str(reports)).handle == recorded


def test_the_scan_handle_is_the_same_in_a_copy_in_another_directory(tmp_path):
    reports = _single_scan(tmp_path / "scan")
    copy = tmp_path / "elsewhere" / "deeper" / "copy"
    shutil.copytree(reports, copy)
    assert api.load_scan(str(copy)).handle == api.load_scan(str(reports)).handle


def test_the_scan_handle_survives_a_rewrite_of_the_manifest_file(tmp_path):
    """A copy through a tool that changes line endings or indentation (a
    Windows checkout does) leaves the parsed manifest, and its handle, the
    same."""
    reports = _single_scan(tmp_path / "scan")
    path = reports / scan_directory.MANIFEST_FILE
    manifest = json.loads(path.read_text(encoding="utf-8"))
    path.write_bytes(json.dumps(manifest, indent=4).replace("\n", "\r\n").encode("utf-8"))
    assert api.load_scan(str(reports)).handle == manifest["handle"]


def test_two_scans_of_different_content_have_different_handles(tmp_path):
    first = _single_scan(tmp_path / "one")
    second = ScanFixture(tmp_path / "two", start_utc="2026-12-02T10:00:00Z")
    second.project(
        Project(None, "js", "root", ".", components=[Dep(LODASH)], direct=[LODASH])
    )
    second.advisory("CVE-2021-23337", LODASH)
    second.grade("CVE-2021-23337", LODASH)
    second.write()
    assert api.load_scan(str(first)).handle != api.load_scan(str(tmp_path / "two")).handle


def test_findings_record_the_handle_of_each_component(tmp_path):
    reports = _single_scan(tmp_path / "scan")
    document = json.loads((reports / scan_directory.FINDINGS_FILE).read_text(encoding="utf-8"))
    assert document["schemaVersion"] == scan_directory.FINDINGS_SCHEMA_VERSION == "2.1"
    finding = document["findings"][0]
    assert finding["components"] == [LODASH]
    # The expected handle is the documented rule applied to a hand-typed
    # comparable purl.
    expected = "cmp-" + hashlib.sha256(b"pkg:npm/lodash@4.17.20").hexdigest()[:12]
    assert finding["component_handles"] == [expected]


def test_a_finding_without_components_records_no_handles(tmp_path):
    """A container audit finding located by a bom-ref that is no purl names
    no component, so it records no component handles; its sibling on a
    purl records one."""
    from analysis_lib.evidence.adapters import cdx_audit

    data = Path(__file__).parent.parent / "packages" / "analysis-lib" / "tests" / "data"
    report = json.loads((data / "cdx_audit" / "container-report.json").read_text())
    records = cdx_audit.extract(report, source="a.json", producer_version="13.9.0").records
    findings = scan_directory.build_findings(
        [], "7.0.0a4", supply_chain=True, evidence_records=records
    )
    without = [f for f in findings if not f.get("components")]
    assert len(without) == 3
    assert all("component_handles" not in f for f in without)
    with_purl = [f for f in findings if f.get("components")]
    assert [f["component_handles"] for f in with_purl] == [
        [handles.component_handle(f["components"][0])] for f in with_purl
    ]


def test_the_manifest_layout_moves_to_its_next_minor():
    assert scan_directory.LAYOUT_VERSION == "3.2"


@pytest.mark.parametrize(
    "version,supported",
    [
        ("2", True),
        ("2.0", True),
        ("2.1", True),
        ("2.10", True),
        ("3", False),
        ("3.0", False),
        ("1", False),
        ("2.x", False),
        ("2.", False),
        (2, False),
        (None, False),
    ],
)
def test_findings_of_major_two_are_read_with_any_minor(version, supported):
    assert scan_directory.findings_version_supported(version) is supported


# --- a scan directory written before handles existed ------------------------------


def test_an_older_scan_directory_loads_with_the_handles_computed_on_read(tmp_path):
    copy = tmp_path / "old"
    shutil.copytree(OLD_SCAN, copy)
    manifest_before = (copy / scan_directory.MANIFEST_FILE).read_bytes()
    findings_before = (copy / scan_directory.FINDINGS_FILE).read_bytes()
    document = json.loads(findings_before)
    assert "handle" not in json.loads(manifest_before)
    assert document["schemaVersion"] == "2"
    assert all("component_handles" not in finding for finding in document["findings"])

    result = api.load_scan(str(copy))
    assert result.findings, "the directory carries findings"
    assert result.findings_version == "2"
    # The scan handle is the one the manifest computes to by the rule.
    manifest = json.loads(manifest_before)
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert result.handle == "sc-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
    # The finding's component handles are computed from its components.
    finding = result.findings[0]
    computed = handles.finding_component_handles(finding)
    assert computed == [
        "cmp-" + hashlib.sha256(purl.encode("utf-8")).hexdigest()[:12]
        for purl in finding["components"]
    ]
    # Reading never writes back: both files are byte for byte what they were.
    assert (copy / scan_directory.MANIFEST_FILE).read_bytes() == manifest_before
    assert (copy / scan_directory.FINDINGS_FILE).read_bytes() == findings_before
    # Positive control: the loaded finding did not gain the field either.
    assert "component_handles" not in finding
