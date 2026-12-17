"""Tests for the CBOM the report renders and the crypto entries of the VDR.

``test/data/crypto-rows-scan`` is the scan directory ``depscan scan
--profile research --checks crypto`` wrote for the polyglot fixture (see the
README beside it). The CBOM under test is built the way ``depscan report
--format cbom`` builds it, from the scan's own BOM documents, so the tests
read real scan output, not hand-built documents.
"""

import json
import os
import shutil
import subprocess

import pytest

from depscan import api
from depscan.lib import crypto_cbom
from depscan.lib.crypto_view import documents_for_scan

DATA = os.path.join(os.path.dirname(__file__), "data", "crypto-rows-scan")

_CDX_VALIDATE = shutil.which("cdx-validate")


@pytest.fixture
def recorded_scan(tmp_path):
    """A writable copy of the recorded crypto scan directory."""
    target = tmp_path / "scan"
    shutil.copytree(DATA, target)
    return target


@pytest.fixture
def result(recorded_scan):
    return api.load_scan(str(recorded_scan))


def _props(component):
    return {
        prop["name"]: prop["value"]
        for prop in component.get("properties") or []
        if isinstance(prop, dict) and prop.get("name")
    }


def test_the_report_cbom_carries_reach_exposure_and_grade_on_matched_uses(result):
    cbom, warnings = crypto_cbom.report_cbom(result)
    with_properties = [
        component
        for component in cbom["components"]
        if component.get("type") == "cryptographic-asset"
        and any(name.startswith("depscan:crypto:") for name in _props(component))
    ]
    assert with_properties, "no crypto component carries a dep-scan fact"
    sha1 = next(component for component in with_properties if component.get("name") == "SHA-1")
    props = _props(sha1)
    assert props["depscan:crypto:reach"] == "likely"
    assert props["depscan:crypto:grade"] in ("moderate", "low", "high")
    # Uses of one identity that disagree carry the values apart per place.
    per_place = [name for name in props if name.startswith("depscan:crypto:location:")]
    assert per_place, "the SHA-1 uses disagree on reach, so one place must state its own"
    stated = json.loads(props[per_place[0]])
    assert set(stated) <= {"reach", "exposure", "grade"}


def test_the_report_cbom_annotates_the_crypto_findings(result):
    cbom, warnings = crypto_cbom.report_cbom(result)
    annotations = cbom.get("annotations") or []
    assert annotations, "the scan's crypto findings are not in the annotations"
    rules = [annotation["text"].split(";")[0] for annotation in annotations]
    assert "GOLEM-CRYPTO-WEAK-SHA1" in rules
    assert "PQC-006" in rules
    for annotation in annotations:
        assert annotation["annotator"]["organization"]["name"] == "OWASP dep-scan"
        assert annotation["subjects"]
        assert isinstance(annotation["timestamp"], str) and annotation["timestamp"]
        assert "BEGIN" not in annotation["text"]
    # A migrated finding names its kind, and its places ride in the text.
    pqc = next(a for a in annotations if a["text"].startswith("PQC-006"))
    assert "(migration)" in pqc["text"]
    sha1 = next(a for a in annotations if a["text"].startswith("GOLEM-CRYPTO-WEAK-SHA1"))
    assert "(misuse)" in sha1["text"]
    # Every subject names a component the document carries.
    refs = {component.get("bom-ref") for component in cbom["components"]}
    for annotation in annotations:
        assert set(annotation["subjects"]) <= refs
    # The findings no component carries are counted, never dropped silently.
    assert any("crypto finding" in warning for warning in warnings)


def test_the_report_cbom_carries_the_context_owner(result):
    scan = result.reports_dir
    manifest_path = os.path.join(str(scan), "depscan.manifest.json")
    with open(manifest_path, encoding="utf-8") as handle:
        manifest = json.load(handle)
    manifest.setdefault("options", {})["crypto"] = {
        "data_lifetime_years": 25,
        "impact": "high",
        "owner": "platform-team",
    }
    with open(manifest_path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle)
    reloaded = api.load_scan(str(scan))
    cbom, _warnings = crypto_cbom.report_cbom(reloaded)
    metadata_props = _props(cbom["metadata"]["component"])
    assert metadata_props["depscan:crypto:owner"] == "platform-team"
    sha1 = next(component for component in cbom["components"] if component.get("name") == "SHA-1")
    assert _props(sha1)["depscan:crypto:owner"] == "platform-team"


def test_the_report_cbom_never_reads_a_bom_documents_context(result):
    # A BOM document carrying depscan:crypto:owner is an input, never the
    # project context: only the manifest's recorded table supplies one.
    scan = result.reports_dir
    bom_path = None
    manifest_path = os.path.join(str(scan), "depscan.manifest.json")
    with open(manifest_path, encoding="utf-8") as handle:
        manifest = json.load(handle)
    for entry in manifest.get("files") or []:
        if entry.get("role") == "bom":
            bom_path = os.path.join(str(scan), entry.get("path") or entry.get("file"))
            break
    assert bom_path and os.path.isfile(bom_path)
    with open(bom_path, encoding="utf-8") as handle:
        bom = json.load(handle)
    bom.setdefault("metadata", {}).setdefault("properties", []).append(
        {"name": "depscan:crypto:owner", "value": "attacker-owned"}
    )
    with open(bom_path, "w", encoding="utf-8") as handle:
        json.dump(bom, handle)
    reloaded = api.load_scan(str(scan))
    cbom, _warnings = crypto_cbom.report_cbom(reloaded)
    metadata_props = _props(cbom["metadata"]["component"])
    assert metadata_props.get("depscan:crypto:owner") != "attacker-owned"


def test_a_scan_without_a_cbom_is_an_error_not_an_empty_document(recorded_scan):
    # The scan's crypto analysis produced no CBOM (the bom and cbom files
    # are gone from the copy): the rendering refuses rather than writing an
    # empty document that could read as "no crypto anywhere".
    for name in os.listdir(str(recorded_scan)):
        if name.endswith(".cdx.json") or name == "depscan.cbom.json":
            os.unlink(os.path.join(str(recorded_scan), name))
    manifest_path = os.path.join(str(recorded_scan), "depscan.manifest.json")
    with open(manifest_path, encoding="utf-8") as handle:
        manifest = json.load(handle)
    manifest["files"] = [
        entry
        for entry in manifest.get("files") or []
        if isinstance(entry, dict) and entry.get("role") not in ("bom", "cbom")
    ]
    with open(manifest_path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle)
    result = api.load_scan(str(recorded_scan))
    with pytest.raises(crypto_cbom.CryptoBomUnavailable) as excinfo:
        crypto_cbom.report_cbom(result)
    assert "--checks crypto" in str(excinfo.value)


@pytest.mark.skipif(_CDX_VALIDATE is None, reason="cdx-validate is not installed")
def test_the_report_cbom_passes_schema_and_deep_validation(result, tmp_path):
    """The rendered CBOM passes cdx-validate's schema and deep checks.

    The benchmark scorecards cdx-validate also prints grade how complete
    the inventory is, which no fixture CBOM is; the assertion is the
    document's own validity."""
    validator = _CDX_VALIDATE
    assert validator is not None
    cbom, _warnings = crypto_cbom.report_cbom(result)
    path = tmp_path / "depscan.cbom.json"
    path.write_text(json.dumps(cbom, indent=2), encoding="utf-8")
    report_path = tmp_path / "validate.json"
    completed = subprocess.run(
        [validator, "-i", str(path), "-r", "json", "-o", str(report_path), "--strict"],
        capture_output=True,
        text=True,
        timeout=180,
    )
    report = {}
    if report_path.is_file():
        report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report, f"cdx-validate wrote no report: {completed.stderr[-400:]}"
    assert report.get("schemaValid") is True, report.get("schemaErrors")
    assert report.get("deepValid") is True, report.get("deepErrors")


def test_the_report_verb_writes_the_cbom_file(recorded_scan, tmp_path):
    from depscan.lib.report import parse_report_args, run_report_args

    out = tmp_path / "out" / "depscan.cbom.json"
    args = parse_report_args([str(recorded_scan), "--format", "cbom", "--out", str(out)])
    code = run_report_args(args)
    assert code == 0
    document = json.loads(out.read_text(encoding="utf-8"))
    assert document["bomFormat"] == "CycloneDX" and document["specVersion"] == "1.7"
    assert document.get("annotations")
    # A level option shapes nothing here and is refused.
    args = parse_report_args([str(recorded_scan), "--format", "cbom", "--level", "1"])
    code = run_report_args(args)
    assert code == 2


def test_the_view_lists_the_cbom_benchmark_as_not_assessed(result):
    from analysis_lib.findings import schemas

    document = result
    from depscan.lib import crypto_view

    view_document = crypto_view.view_for_result(document)
    schemas.validate("depscan-crypto", view_document)
    benchmarks = view_document["benchmarks"]
    assert benchmarks and benchmarks[0]["id"] == "cbom-minimum-elements"
    assert benchmarks[0]["status"] == "not-assessed"
    assert "cdxgen" in benchmarks[0]["reason"]
    # A scan that wrote no CBOM states that instead of the benchmark.
    from depscan.lib.compliance import cbom_benchmarks

    assert cbom_benchmarks(False)[0]["reason"].startswith("the scan holds no CBOM")


def test_sync_vdr_crypto_appends_the_crypto_findings_once(recorded_scan, tmp_path):
    from analysis_lib.findings.vdr_write import (
        crypto_entries,
        crypto_component_index,
        sync_vdr_crypto,
        subjects_for_finding,
    )

    with open(
        os.path.join(str(recorded_scan), "depscan.findings.json"), encoding="utf-8"
    ) as handle:
        findings = json.load(handle)["findings"]
    documents = documents_for_scan(str(recorded_scan), api.load_scan(str(recorded_scan)).manifest)
    components = [
        component for document in documents for component in document.get("components") or []
    ]
    index = crypto_component_index(components)
    vdr_path = tmp_path / "depscan.vdr.json"
    with open(
        os.path.join(str(recorded_scan), "sbom-universal.cdx.json"), encoding="utf-8"
    ) as handle:
        vdr = json.load(handle)
    vdr.pop("vulnerabilities", None)
    vdr_path.write_text(json.dumps(vdr), encoding="utf-8")
    added, unmatched = sync_vdr_crypto(findings, [str(vdr_path)])
    assert added > 0
    assert unmatched >= 0
    document = json.loads(vdr_path.read_text(encoding="utf-8"))
    entries = {entry["id"]: entry for entry in document["vulnerabilities"]}
    assert "GOLEM-CRYPTO-WEAK-SHA1" in entries
    entry = entries["GOLEM-CRYPTO-WEAK-SHA1"]
    props = {prop["name"]: prop["value"] for prop in entry["properties"]}
    assert props["depscan:crypto:kind"] == "misuse"
    assert props["depscan:crypto:reach"]
    assert props["depscan:crypto:grade"]
    refs = {component.get("bom-ref") for component in vdr.get("components") or []}
    for affect in entry["affects"]:
        assert affect["ref"] in refs
    migration = [e for e in entries.values() if e["id"].startswith("PQC")]
    assert migration, "the migration findings have VDR entries too"
    mprops = {prop["name"]: prop["value"] for prop in migration[0]["properties"]}
    assert mprops["depscan:crypto:kind"] == "migration"
    # A second sync adds nothing: the entries are already there. The
    # findings no component carries stay unmatched, the same count as the
    # first pass reported.
    second, second_unmatched = sync_vdr_crypto(findings, [str(vdr_path)])
    assert second == 0 and second_unmatched == unmatched
    # The index finds a certificate component through its redacted ref's
    # occurrence places, so the finding about it reaches the document.
    cert_findings = [
        finding
        for finding in findings
        if finding.get("category") == "crypto"
        and any(
            "fingerprint=" in str(asset.get("identity") or "")
            for asset in finding.get("assets") or []
        )
    ]
    assert cert_findings and subjects_for_finding(cert_findings[0], index)
    built = crypto_entries(findings, index)
    assert any("PQC-006" in entry["id"] for entry in built)


def test_a_crypto_decision_rides_into_the_vdr_entry(tmp_path):
    from analysis_lib.findings.vdr_write import crypto_entries, crypto_component_index

    findings = [
        {
            "id": "dsf1:abc",
            "category": "crypto",
            "rule": "PQC-001",
            "title": "Classical key exchange",
            "severity": "none",
            "producer": {"name": "cdx-audit", "version": "1.0"},
            "assets": [{"identity": "oid=1.2.3", "type": "crypto-asset"}],
            "locations": [],
            "properties": [
                {"name": "crypto.kind", "value": "migration"},
                {"name": "crypto:pqc-class", "value": "quantum-vulnerable-key-establishment"},
            ],
            "exploitability": {
                "axes": {"reach": "likely", "exposure": "likely"},
                "grade": "low",
            },
            "triage": {
                "state": "in_triage",
                "owner": "netops",
                "mitigation": "isolated",
                "due": "2027-01-01T00:00:00Z",
            },
        }
    ]
    components = [{"bom-ref": "crypto/algorithm/x@1.2.3", "type": "cryptographic-asset"}]
    entries = crypto_entries(findings, crypto_component_index(components))
    assert len(entries) == 1
    props = {prop["name"]: prop["value"] for prop in entries[0]["properties"]}
    assert props["depscan:triage:owner"] == "netops"
    assert props["depscan:triage:mitigation"] == "isolated"
    assert props["depscan:triage:due"] == "2027-01-01T00:00:00Z"
    assert props["depscan:crypto:class"] == "quantum-vulnerable-key-establishment"
    assert entries[0]["affects"] == [{"ref": "crypto/algorithm/x@1.2.3"}]
