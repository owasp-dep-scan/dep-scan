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
    rules = [annotation["text"].split(" (")[0] for annotation in annotations]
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
    # A finding no component carries is named in the warning, never dropped
    # silently: its rule and the asset it is about, so a reader can find it
    # in the findings document.
    dropped = [warning for warning in warnings if "crypto finding" in warning]
    assert dropped, warnings
    assert "4 crypto finding(s)" in dropped[0]
    assert "GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY internal/tlsconfig/tls.go:11" in dropped[0]
    annotated = {annotation["text"].split(" (")[0] for annotation in annotations}
    assert "GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY" not in annotated


def test_the_report_cbom_names_the_asset_uses_no_component_carries(result):
    cbom, warnings = crypto_cbom.report_cbom(result)
    (warning,) = [w for w in warnings if "crypto asset use(s)" in w]
    count = int(warning.split()[0])
    named = warning.split(": ", 1)[1].split("; ")
    assert len(named) == count
    # The reached AES-GCM uses of the Go and C# sources have no component in
    # the BOM; the warning names the identity and the places of each.
    assert any(
        entry.startswith("oid=2.16.840.1.101.3.4.1") and "internal/gcm/seal.go:17" in entry
        for entry in named
    ), named
    assert not any(not entry for entry in named)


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


PROGRESS = os.path.join(os.path.dirname(__file__), "data", "crypto-progress")


@pytest.fixture
def tls_hybrid_scan(tmp_path):
    """A writable copy of the recorded scan with a certificate, its RSA key
    and a PQC-006 finding about the certificate."""
    target = tmp_path / "tls-hybrid"
    shutil.copytree(os.path.join(PROGRESS, "tls-hybrid"), target)
    return target


def test_a_redacted_certificate_does_not_name_itself_as_its_public_key(tls_hybrid_scan):
    cbom, _warnings = crypto_cbom.report_cbom(api.load_scan(str(tls_hybrid_scan)))
    refs = [component["bom-ref"] for component in cbom["components"]]
    assert len(refs) == len(set(refs)), "bom-refs must be unique"
    certificates = [
        component
        for component in cbom["components"]
        if (component.get("cryptoProperties") or {}).get("assetType") == "certificate"
    ]
    assert certificates, "the recorded scan holds a certificate"
    seen_link = False
    for certificate in certificates:
        related = certificate["cryptoProperties"]["certificateProperties"].get(
            "relatedCryptographicAssets"
        )
        for entry in related or []:
            if entry.get("type") != "publicKey":
                continue
            seen_link = True
            assert entry["ref"] != certificate["bom-ref"]
            target = next(c for c in cbom["components"] if c["bom-ref"] == entry["ref"])
            assert target["cryptoProperties"]["assetType"] == "related-crypto-material"
    assert seen_link, "the certificate must name its public key"


def test_the_report_cbom_grades_the_certificate_the_finding_is_about(tls_hybrid_scan):
    cbom, warnings = crypto_cbom.report_cbom(api.load_scan(str(tls_hybrid_scan)))
    certificate = next(
        component
        for component in cbom["components"]
        if (component.get("cryptoProperties") or {}).get("assetType") == "certificate"
    )
    props = _props(certificate)
    assert props["depscan:crypto:grade"] == "moderate"
    assert props["depscan:crypto:exposure"] == "not_assessed"
    assert not any("name no component" in warning for warning in warnings), warnings
    # The annotation of the finding about the certificate names the
    # certificate and not the algorithms that share its file.
    pqc = next(a for a in cbom["annotations"] if a["text"].startswith("PQC-006"))
    assert pqc["subjects"] == [certificate["bom-ref"]]


VDR_SCAN = os.path.join(os.path.dirname(__file__), "data", "crypto-vdr-scan")


@pytest.fixture
def vdr_scan(tmp_path):
    """A writable copy of the recorded scan whose findings include one about
    a package (PQC-002) and one about a certificate (PQC-006)."""
    target = tmp_path / "vdr-scan"
    shutil.copytree(VDR_SCAN, target)
    return target


def test_every_finding_of_the_recorded_scan_is_annotated_on_its_own_subject(vdr_scan):
    cbom, warnings = crypto_cbom.report_cbom(api.load_scan(str(vdr_scan)))
    assert warnings == []
    by_rule = {a["text"].split(" (")[0]: a for a in cbom["annotations"]}
    assert sorted(by_rule) == ["PQC-001", "PQC-002", "PQC-006"]
    # The rule and its kind open the text as one phrase, not two list items.
    assert by_rule["PQC-001"]["text"].startswith("PQC-001 (migration); ")
    assert "; (" not in by_rule["PQC-001"]["text"]
    components = {c["bom-ref"]: c for c in cbom["components"]}
    # PQC-002 names a package and no asset: the CBOM's root component.
    assert by_rule["PQC-002"]["subjects"] == [cbom["metadata"]["component"]["bom-ref"]]
    # PQC-001 is about the X25519 key and PQC-006 about the certificate alone.
    assert by_rule["PQC-001"]["subjects"] == ["crypto/algorithm/x25519@1.3.101.110"]
    (certificate,) = by_rule["PQC-006"]["subjects"]
    assert components[certificate]["cryptoProperties"]["assetType"] == "certificate"
    # The certificate states the finding's grade; no other component of the
    # same file does.
    assert _props(components[certificate])["depscan:crypto:grade"] == "moderate"
    # The public key (whose ref the redaction replaced) and the shared secret
    # (whose ref names no identity) state their reach as well.
    for component in cbom["components"]:
        material = (component.get("cryptoProperties") or {}).get("relatedCryptoMaterialProperties")
        if material:
            assert "depscan:crypto:reach" in _props(component), component["bom-ref"]
    secret = components["crypto/material/shared-secret@shared-secret"]
    assert _props(secret)["depscan:crypto:reach"] == "unknown"


def test_the_report_cbom_has_a_serial_number_a_time_and_the_tool(vdr_scan):
    cbom, _warnings = crypto_cbom.report_cbom(api.load_scan(str(vdr_scan)))
    assert cbom["serialNumber"].startswith("urn:uuid:")
    manifest = api.load_scan(str(vdr_scan)).manifest or {}
    assert cbom["metadata"]["timestamp"] == manifest["endUtc"]
    (tool,) = cbom["metadata"]["tools"]["components"]
    assert tool["name"] == "depscan" and tool["version"]
    again, _ = crypto_cbom.report_cbom(api.load_scan(str(vdr_scan)))
    assert again["serialNumber"] == cbom["serialNumber"]


def test_the_report_cbom_has_metadata_when_no_bom_has_a_root_component(tls_hybrid_scan):
    cbom, _warnings = crypto_cbom.report_cbom(api.load_scan(str(tls_hybrid_scan)))
    assert "component" not in cbom["metadata"]
    assert cbom["metadata"]["timestamp"] and cbom["metadata"]["tools"]


def test_the_report_cbom_will_not_overwrite_the_scans_own_cbom(vdr_scan, capsys):
    from depscan.lib.report import parse_report_args, run_report_args

    own = vdr_scan / "depscan.cbom.json"
    before = own.read_bytes()
    args = parse_report_args([str(vdr_scan), "--format", "cbom", "--out", str(own)])
    assert run_report_args(args) != 0
    assert "records by digest" in capsys.readouterr().err
    assert own.read_bytes() == before
    # Another name in the same directory is fine.
    other = vdr_scan / "with-facts.cbom.json"
    args = parse_report_args([str(vdr_scan), "--format", "cbom", "--out", str(other)])
    assert run_report_args(args) == 0 and other.is_file()


def test_the_report_cbom_refuses_another_name_for_the_scans_own_cbom(vdr_scan, capsys):
    from depscan.lib.report import parse_report_args, run_report_args

    own = vdr_scan / "depscan.cbom.json"
    before = own.read_bytes()
    aliases = []
    # A hard link is the same file under another name on every file system.
    hard = vdr_scan / "alias.cbom.json"
    os.link(own, hard)
    aliases.append(hard)
    # A differently cased name is the same file on a case-insensitive one
    # (the default on macOS and Windows) and another path on a case-sensitive one.
    shouting = vdr_scan / "DEPSCAN.CBOM.JSON"
    if shouting.exists():
        aliases.append(shouting)
    for alias in aliases:
        args = parse_report_args([str(vdr_scan), "--format", "cbom", "--out", str(alias)])
        assert run_report_args(args) != 0, alias
        assert "records by digest" in capsys.readouterr().err
        assert own.read_bytes() == before, alias
    if not shouting.exists():
        # On a case-sensitive file system the other spelling is a new file.
        args = parse_report_args([str(vdr_scan), "--format", "cbom", "--out", str(shouting)])
        assert run_report_args(args) == 0 and shouting.is_file()
        assert own.read_bytes() == before


def test_two_findings_of_one_rule_about_one_asset_read_differently(vdr_scan):
    # The second finding is the scan's PQC-001 finding with another id and no
    # place, hand-built: the same text twice would be indistinguishable.
    import copy

    result = api.load_scan(str(vdr_scan))
    twin = copy.deepcopy(next(f for f in result.findings if f.get("rule") == "PQC-001"))
    twin["id"] = "dsf1:twin"
    result.findings.append(twin)
    cbom, _warnings = crypto_cbom.report_cbom(result)
    texts = [a["text"] for a in cbom["annotations"] if a["text"].startswith("PQC-001")]
    assert len(texts) == 2 and len(set(texts)) == 2


def test_the_benchmark_listing_needs_crypto_components_for_a_cbom(vdr_scan):
    from depscan.lib import compliance, crypto_view
    from depscan.lib.crypto_view import documents_for_scan

    result = api.load_scan(str(vdr_scan))
    documents = documents_for_scan(str(vdr_scan), result.manifest)
    assert compliance.holds_crypto_assets(documents)
    # A BOM with components and no cryptographic asset is not a CBOM.
    plain = [{"components": [{"type": "library", "name": "x", "bom-ref": "x"}]}]
    assert not compliance.holds_crypto_assets(plain)
    rows = {row["id"]: row for row in compliance.cbom_benchmarks(False)}
    assert rows["cbom-completeness"]["reason"].startswith("the scan holds no CBOM")
    held = {row["id"]: row for row in compliance.cbom_benchmarks(True)}
    assert set(held) == {"cbom-minimum-elements", "cbom-completeness"}
    assert "--benchmark cbom-completeness" in held["cbom-completeness"]["reason"]
    # The command names the CBOM by its file name, so it is run inside the scan directory.
    assert "from the scan directory" in held["cbom-completeness"]["reason"]
    assert all(row["status"] == "not-assessed" for row in held.values())
    from analysis_lib.findings import schemas

    document = crypto_view.view_for_result(result)
    schemas.validate("depscan-crypto", document)
    assert {row["id"] for row in document["benchmarks"]} == set(held)
