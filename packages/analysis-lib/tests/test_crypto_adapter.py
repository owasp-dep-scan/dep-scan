"""The crypto evidence adapter: the BOM attribution join, the material
kinds, the exact-position joins, redaction and the shapes a producer may
get wrong.

The recorded inputs under ``data/crypto`` are real output of the current
producers (see the README there). A test that needs a shape no recording
holds builds it by hand and says so.
"""

import json
from pathlib import Path

import pytest

from analysis_lib.evidence.adapters import crypto as crypto_adapter
from analysis_lib.evidence.adapters import SkipTally, SourcePaths
from analysis_lib.findings.crypto_convert import findings_from_crypto_records

DATA = Path(__file__).parent / "data" / "crypto"


def _load(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def _golem(bom=None, **kwargs):
    bom = bom if bom is not None else _load("cdxgen-go-crypto-bom.json")
    return crypto_adapter.extract_golem(
        _load("golem-crypto-polyglot.json"),
        source="analysis/golem/go/golem-report.json",
        producer_version="4.5.0",
        bom_components=bom.get("components"),
        dependencies=bom.get("dependencies"),
        **kwargs,
    )


def _component(ref, name, oid="", props=(), asset_type="algorithm", **crypto):
    properties = [{"name": n, "value": v} for n, v in props]
    return {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": name,
        "cryptoProperties": {"assetType": asset_type, **({"oid": oid} if oid else {}), **crypto},
        "properties": properties,
    }


def _bom(*components):
    return {"bomFormat": "CycloneDX", "components": list(components), "dependencies": []}


# ---------------------------------------------------------------------------
# the BOM path


def test_bom_properties_are_read_and_attribute_the_records():
    """cdxgen's go BOM carries golem's attribution as repeated name/value
    properties; the records keep them and none reads as text-matched."""
    bom = _load("cdxgen-go-crypto-bom.json")
    result = crypto_adapter.extract_bom(bom, source="bom.json", language="go")
    assert result.status == "completed" and len(result.records) == 3
    by_algorithm = {r.attributes["algorithm"]: r for r in result.records}
    sha1 = by_algorithm["SHA-1"]
    assert sha1.attributes["cdx:golem:crypto:symbol"] == "crypto/sha1.Sum"
    assert sha1.attributes["cdx:golem:crypto:sourceLocation"] == "internal/gitid/gitid.go:15:9"
    assert sha1.attributes["cdx:crypto:pqc:class"] == "hash-sha1"
    for record in result.records:
        assert not [c for c in record.caveats if c.kind == "low-confidence"]
        assert record.confidence == "medium"


def test_a_repeated_property_name_keeps_every_value():
    component = _component(
        "crypto/algorithm/AES@2.16.840.1.101.3.4.1",
        "AES",
        oid="2.16.840.1.101.3.4.1",
        props=[
            ("cdx:golem:crypto:symbol", "crypto/aes.NewCipher"),
            ("cdx:golem:crypto:symbol", "crypto/cipher.NewGCM"),
        ],
    )
    result = crypto_adapter.extract_bom(_bom(component), source="bom.json")
    assert result.records[0].attributes["cdx:golem:crypto:symbol"] == [
        "crypto/aes.NewCipher",
        "crypto/cipher.NewGCM",
    ]


def test_a_crypto_asset_carries_its_providers_readiness_facts():
    provider = {
        "type": "library",
        "name": "bcprov-jdk18on",
        "version": "1.78.1",
        "bom-ref": "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1",
        "purl": "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1",
        "properties": [
            {"name": "cdx:crypto:pqc:libraryReadyFrom", "value": "1.79"},
            {"name": "cdx:crypto:pqc:libraryHasPqApi", "value": "false"},
        ],
    }
    asset = _component(
        "crypto/algorithm/SHA-256@2.16.840.1.101.3.4.2.1",
        "SHA-256",
        oid="2.16.840.1.101.3.4.2.1",
    )
    bom = {
        "bomFormat": "CycloneDX",
        "components": [provider, asset],
        "dependencies": [{"ref": provider["bom-ref"], "provides": [asset["bom-ref"]]}],
    }
    record = crypto_adapter.extract_bom(
        bom, source="bom.json", dependencies=bom["dependencies"]
    ).records[0]
    assert record.attributes["cdx:crypto:pqc:libraryReadyFrom"] == "1.79"
    assert record.attributes["cdx:crypto:pqc:libraryHasPqApi"] == "false"
    assert record.subject.purls == ["pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1"]


def test_pqc_and_cnsa_annotations_do_not_attribute_a_text_match():
    """A hand-built shape after atom's Java SHA-1 component: it carries the
    cdx:crypto:pqc:* and cnsa:status annotations and no symbol or position,
    so it stays a low-confidence text match."""
    atom = _component(
        "crypto/algorithm/SHA-1@1.3.14.3.2.26",
        "SHA-1",
        oid="1.3.14.3.2.26",
        props=[
            ("cdx:crypto:cnsa:status", "outside-cnsa"),
            ("cdx:crypto:pqc:class", "hash-sha1"),
        ],
    )
    result = crypto_adapter.extract_bom(_bom(atom), source="bom.json", language="java")
    record = result.records[0]
    assert record.confidence == "low"
    assert [c.kind for c in record.caveats] == ["low-confidence"]
    # The same component with an engine attribution is not a text match.
    atom["properties"].append({"name": "cdx:golem:crypto:symbol", "value": "crypto/sha1.Sum"})
    record = crypto_adapter.extract_bom(_bom(atom), source="bom.json").records[0]
    assert record.confidence == "medium" and not record.caveats


def test_a_certificate_is_never_a_text_match():
    cert = _component(
        "crypto/certificate/ca@sha256:" + "ab" * 32,
        "ca",
        asset_type="certificate",
    )
    record = crypto_adapter.extract_bom(_bom(cert), source="bom.json").records[0]
    assert not record.caveats


def test_the_inventory_identity_is_the_findings_identity():
    """The inventory record of an algorithm and a finding built from its
    bom-ref share one identity: the OID alone, with no kind."""
    from analysis_lib.findings.assets import asset_from_bom_ref

    bom = _load("cdxgen-go-crypto-bom.json")
    result = crypto_adapter.extract_bom(bom, source="bom.json")
    for record in result.records:
        for asset in record.subject.assets:
            from_ref = asset_from_bom_ref(asset.ref)
            assert from_ref is not None and from_ref.identity == asset.identity
    identities = {a.identity for r in result.records for a in r.subject.assets}
    assert "oid=1.3.14.3.2.26" in identities
    assert not any("kind=algorithm" in identity for identity in identities)


def test_a_public_key_component_shares_the_identity_its_ref_spells():
    key = _component(
        "crypto/public-key/RSA-2048@spki-sha256:" + "cd" * 32,
        "RSA-2048",
        asset_type="related-crypto-material",
        relatedCryptoMaterialProperties={
            "type": "public-key",
            "fingerprint": {"alg": "SHA-256", "content": "cd" * 32},
        },
    )
    record = crypto_adapter.extract_bom(_bom(key), source="bom.json").records[0]
    assert (
        record.subject.assets[0].identity == f"fingerprint=spki-sha256:{'cd' * 32};kind=public-key"
    )


# ---------------------------------------------------------------------------
# the engine joins


def test_golem_records_join_their_bom_components_by_position_and_symbol():
    result = _golem()
    joined = {
        (r.kind, r.attributes.get("ruleId"), r.locations[0].file): r.subject.assets[0].ref
        for r in result.records
        if r.locations
    }
    assert joined[("occurrence", None, "internal/gitid/gitid.go")] == (
        "crypto/algorithm/SHA-1@1.3.14.3.2.26"
    )
    assert joined[("weakness", "GOLEM-CRYPTO-WEAK-SHA1", "internal/gitid/gitid.go")] == (
        "crypto/algorithm/SHA-1@1.3.14.3.2.26"
    )
    assert joined[("occurrence", None, "internal/gcm/seal.go")] is not None
    assert joined[("occurrence", None, "internal/tlsconfig/tls.go")] == "crypto/protocol/TLS@tls"


def test_a_golem_tls_finding_is_about_the_protocol():
    """The finding names an operation of the TLS protocol, no algorithm
    asset; it is about the protocol the report inventories."""
    result = _golem()
    protocol = next(
        r for r in result.records if r.kind == "occurrence" and r.attributes.get("protocol")
    )
    finding = next(
        r
        for r in result.records
        if r.attributes.get("ruleId") == "GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY"
    )
    assert finding.subject.assets[0].identity == "kind=protocol;name=tls"
    assert protocol.subject.assets[0].identity == finding.subject.assets[0].identity


def test_an_oid_shared_by_two_components_joins_neither():
    """P-256 and P-384 keys share the EC OID. An engine asset that states
    only the OID must not adopt whichever component came first."""
    p256 = _component(
        "crypto/algorithm/EC-P256@1.2.840.10045.2.1-P256", "EC-P256", oid="1.2.840.10045.2.1"
    )
    p384 = _component(
        "crypto/algorithm/EC-P384@1.2.840.10045.2.1-P384", "EC-P384", oid="1.2.840.10045.2.1"
    )
    report = _load("golem-crypto-polyglot.json")
    report["crypto"]["assets"] = [
        {
            "id": "a1",
            "name": "ecdsa",
            "assetType": "algorithm",
            "oid": "1.2.840.10045.2.1",
            "symbol": "crypto/ecdsa.GenerateKey",
            "range": {"start": {"filename": "/tmp/p32-golem-data/k.go", "line": 3}},
        }
    ]
    report["crypto"]["findings"] = []
    for components, adopted in (([p256, p384], False), ([p384], True)):
        result = crypto_adapter.extract_golem(
            report, source="g", bom_components=components, dependencies=[]
        )
        asset = result.records[0].subject.assets[0]
        assert (asset.ref is not None) is adopted, components
        if adopted:
            assert asset.ref == p384["bom-ref"]


def test_a_rusi_finding_joins_only_the_occurrence_at_its_line_and_algorithm():
    report = _load("rusi-crypto-polyglot.json")
    report["crypto"]["findings"] = [
        {
            "category": "weak-crypto",
            "summary": "SHA1 usage detected",
            "severity": "high",
            "file_path": "src/job.rs",
            "position": {"filename": "src/job.rs", "line": 1},
        },
        {
            "category": "weak-crypto",
            "summary": "SHA1 usage detected",
            "severity": "high",
            "file_path": "src/job.rs",
            "position": {"filename": "src/job.rs", "line": 12},
        },
    ]
    sha1 = _component(
        "crypto/algorithm/SHA-1@1.3.14.3.2.26",
        "SHA-1",
        oid="1.3.14.3.2.26",
        props=[("cdx:rusi:crypto:sourceLocation", "src/job.rs:12:3")],
    )
    # A second SHA-1 component keeps the OID from naming one component, so
    # only the exact position can join.
    other = _component("crypto/algorithm/SHA-1@1.3.14.3.2.26#other", "SHA-1", oid="1.3.14.3.2.26")
    result = crypto_adapter.extract_rusi(
        report, source="r", bom_components=[sha1, other], dependencies=[]
    )
    refs = {
        r.locations[0].line: r.subject.assets[0].ref
        for r in result.records
        if r.kind == "weakness"
    }
    assert refs == {1: None, 12: sha1["bom-ref"]}
    # A component of another algorithm at the same position is not joined.
    md5 = _component(
        "crypto/algorithm/MD5@1.2.840.113549.2.5",
        "MD5",
        oid="1.2.840.113549.2.5",
        props=[("cdx:rusi:crypto:sourceLocation", "src/job.rs:12:3")],
    )
    result = crypto_adapter.extract_rusi(report, source="r", bom_components=[md5], dependencies=[])
    assert all(r.subject.assets[0].ref is None for r in result.records if r.kind == "weakness")


def test_kosi_records_one_occurrence_per_operation():
    report = _load("kosi-crypto-polyglot.json")
    first = next(op for op in report["crypto"]["operations"] if op["asset"] == "MD5")
    second = json.loads(json.dumps(first))
    second["filePath"] = "kotlin/src/main/kotlin/demo/Other.kt"
    second["position"] = {"line": 41, "column": 9, "filename": second["filePath"]}
    report["crypto"]["operations"].append(second)
    operations = [first, second]
    result = crypto_adapter.extract_kosi(report, source="k", producer_version="1.0.0")
    md5 = [
        r
        for r in result.records
        if r.kind == "occurrence" and r.attributes.get("algorithm") == "MD5"
    ]
    assert {(r.locations[0].file, r.locations[0].line) for r in md5} == {
        (op["filePath"], op["position"]["line"]) for op in operations
    }
    assert len({r.id for r in md5}) == len(md5)


def test_a_kosi_asset_no_operation_names_still_becomes_a_record():
    report = _load("kosi-crypto-polyglot.json")
    report["crypto"]["operations"] = []
    report["crypto"]["assets"] = [
        {
            "algorithm": "SHA-256",
            "algorithmFamily": "hash",
            "position": {"filename": "src/Hash.kt", "line": 9},
            "resolution": "literal",
        }
    ]
    result = crypto_adapter.extract_kosi(report, source="k")
    sites = {
        (r.locations[0].file, r.locations[0].line)
        for r in result.records
        if r.kind == "occurrence"
    }
    assert sites == {("src/Hash.kt", 9)}


# ---------------------------------------------------------------------------
# key materials


def test_material_kinds_keep_their_spelling_across_producers():
    kinds = crypto_adapter._material_kind
    assert kinds("private-key") == "private-key"
    assert kinds("shared-secret") == "secret"
    assert kinds("nonce") == "iv" and kinds("iv-or-nonce") == "iv"
    assert kinds("private-key-or-certificate") == "private-key"
    assert kinds("key-or-secret") == "secret"
    assert kinds("credential") == "credential"
    assert kinds("Password") == "password"
    assert kinds("wrench") == "wrench", "an unknown kind keeps its own spelling"
    assert kinds("") == "material"


def _golem_with_materials():
    report = _load("golem-crypto-polyglot.json")

    def material(mid, kind, name, line):
        return {
            "id": mid,
            "type": kind,
            "name": name,
            "symbol": "literal",
            "range": {"start": {"filename": "/tmp/p32-golem-data/cfg/keys.go", "line": line}},
        }

    def finding(fid, mid, line):
        return {
            "id": fid,
            "ruleId": "GOLEM-CRYPTO-HARDCODED-MATERIAL",
            "severity": "high",
            "summary": "A key is written into the source.",
            "materialId": mid,
            "range": {"start": {"filename": "/tmp/p32-golem-data/cfg/keys.go", "line": line}},
        }

    report["crypto"]["materials"] = [
        material("m1", "shared-secret", "apiSecret", 4),
        material("m2", "private-key", "signingKey", 9),
    ]
    report["crypto"]["findings"] = [finding("f1", "m1", 4), finding("f2", "m2", 9)]
    return report


def test_golem_materials_read_their_type_and_findings_resolve_to_the_material():
    result = crypto_adapter.extract_golem(_golem_with_materials(), source="g")
    materials = [r for r in result.records if r.attributes.get("material")]
    assert {r.attributes["material"] for r in materials} == {"shared-secret", "private-key"}
    identities = {r.subject.assets[0].identity for r in materials}
    assert identities == {
        "kind=secret;name=apiSecret",
        "kind=private-key;name=signingKey",
    }
    weaknesses = [r for r in result.records if r.kind == "weakness"]
    assert {r.subject.assets[0].identity for r in weaknesses} == identities
    # Two secrets in one file are two findings, and none is an algorithm.
    findings = findings_from_crypto_records(weaknesses)
    assert len(findings) == 2
    assert not any("kind=algorithm" in a.identity for f in findings for a in f.assets or [])


def test_a_nameless_material_is_told_apart_by_its_line():
    report = _load("dosai-crypto-polyglot.json")
    location = {"Path": "Keys.cs", "FileName": "Keys.cs", "LineNumber": 5, "ColumnNumber": 1}
    report["Materials"] = [
        {"Id": "m1", "MaterialType": "key-or-secret", "Location": dict(location)},
        {"Id": "m2", "MaterialType": "key-or-secret", "Location": {**location, "LineNumber": 9}},
    ]
    report["Findings"] = [
        {
            "Id": f"f{i}",
            "RuleId": "DOSAI-CRYPTO-HARDCODED-MATERIAL",
            "Severity": "High",
            "Confidence": "High",
            "Summary": "Hardcoded material.",
            "MaterialIds": [f"m{i}"],
            "Location": {**location, "LineNumber": 5 if i == 1 else 9},
        }
        for i in (1, 2)
    ]
    result = crypto_adapter.extract_dosai(report, source="d", producer_version="5.1.0")
    weaknesses = [r for r in result.records if r.kind == "weakness"]
    assert {r.subject.assets[0].identity for r in weaknesses} == {
        "kind=secret;name=line-5",
        "kind=secret;name=line-9",
    }
    assert len(findings_from_crypto_records(weaknesses)) == 2


def test_rusi_and_kosi_materials_keep_kind_and_name():
    rusi = crypto_adapter.extract_rusi(_load("rusi-crypto-polyglot.json"), source="r")
    material = next(r for r in rusi.records if r.attributes.get("material") == "key")
    assert material.subject.assets[0].identity == "kind=key;name=keys"
    report = _load("kosi-crypto-polyglot.json")
    report["crypto"]["materials"] = [
        {
            "name": "SECRET",
            "kind": "secret",
            "filePath": "kotlin/src/main/kotlin/demo/Keys.kt",
            "position": {"line": 3, "filename": "kotlin/src/main/kotlin/demo/Keys.kt"},
        }
    ]
    kosi = crypto_adapter.extract_kosi(report, source="k")
    material = next(r for r in kosi.records if r.attributes.get("material") == "secret")
    assert material.subject.assets[0].identity == "kind=secret;name=SECRET"


# ---------------------------------------------------------------------------
# a producer that gets a shape wrong costs one record, not the report


def test_one_malformed_item_costs_one_record():
    report = _load("dosai-crypto-polyglot.json")
    assets = report["Assets"]
    assets[0]["EntryPointIds"] = [1, 2, None]
    assets[1]["DataFlowSliceIds"] = "not-a-list"
    assets[2]["Location"] = ["not", "an", "object"]
    result = crypto_adapter.extract_dosai(report, source="d", producer_version="5.1.0")
    assert result.status == "completed"
    first = next(r for r in result.records if r.attributes.get("algorithm") == assets[0]["Name"])
    assert first.attributes["entryPointIds"] == "1,2"
    assert len(result.records) >= len(assets) + len(report["Findings"]) - 1


def test_a_bom_component_with_a_string_algorithm_block_is_read():
    component = _component(
        "crypto/algorithm/AES@2.16.840.1.101.3.4.1", "AES", oid="2.16.840.1.101.3.4.1"
    )
    component["cryptoProperties"]["algorithmProperties"] = "unexpected"
    broken = {"type": "cryptographic-asset", "bom-ref": "x", "cryptoProperties": 7, "evidence": []}
    result = crypto_adapter.extract_bom(_bom(component, broken), source="bom.json")
    assert result.status == "completed"
    assert len(result.records) == 1


def test_a_builder_that_raises_is_counted_not_fatal(monkeypatch):
    report = _load("golem-crypto-polyglot.json")
    original = crypto_adapter._golem_asset_record

    def explode(ctx, asset):
        if asset.get("name") == "aes":
            raise TypeError("boom")
        return original(ctx, asset)

    monkeypatch.setattr(crypto_adapter, "_golem_asset_record", explode)
    result = crypto_adapter.extract_golem(report, source="g")
    assert result.status == "completed"
    assert any("could not be read" in c.detail for c in result.caveats)
    assert any(r.kind == "weakness" for r in result.records)


def test_dosai_protocols_are_records():
    report = _load("dosai-crypto-polyglot.json")
    report["Protocols"] = [
        {
            "Id": "cp1",
            "Name": "TLS",
            "Version": "1.0",
            "Location": {"Path": "TlsClient.cs", "FileName": "TlsClient.cs", "LineNumber": 7},
            "ReachableFromEntryPoint": True,
            "EntryPointIds": [],
        }
    ]
    result = crypto_adapter.extract_dosai(report, source="d", producer_version="5.1.0")
    protocol = next(r for r in result.records if r.attributes.get("protocol") == "TLS")
    assert protocol.subject.assets[0].identity == "kind=protocol;name=tls"
    assert protocol.attributes["ReachableFromEntryPoint"] == "True"


# ---------------------------------------------------------------------------
# paths


def test_a_host_absolute_bom_location_outside_the_root_is_not_kept(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    cert = _component("crypto/certificate/ca@sha256:" + "ab" * 32, "ca", asset_type="certificate")
    cert["evidence"] = {
        "occurrences": [
            {"location": "/home/alice/secrets/ca.pem"},
            {"location": str(root / "certs" / "ca.pem")},
        ]
    }
    result = crypto_adapter.extract_bom(_bom(cert), source="bom.json", source_root=str(root))
    blob = json.dumps(
        [r.to_dict() if hasattr(r, "to_dict") else r.attributes for r in result.records],
        default=str,
    )
    assert "alice" not in blob
    files = [r.locations[0].file for r in result.records if r.locations]
    assert files == ["certs/ca.pem"]
    assert any(c.kind == "location-outside-root" for c in result.caveats)


def test_a_leading_slash_location_below_the_root_is_kept_relative(tmp_path):
    root = tmp_path / "rootfs"
    (root / "etc" / "ssl").mkdir(parents=True)
    (root / "etc" / "ssl" / "ca.pem").write_text("x")
    cert = _component("crypto/certificate/ca@sha256:" + "ab" * 32, "ca", asset_type="certificate")
    cert["evidence"] = {"occurrences": [{"location": "/etc/ssl/ca.pem"}]}
    result = crypto_adapter.extract_bom(_bom(cert), source="bom.json", source_root=str(root))
    assert [r.locations[0].file for r in result.records] == ["etc/ssl/ca.pem"]


# ---------------------------------------------------------------------------
# redaction


def _redact(value, name=""):
    tally = SkipTally()
    return crypto_adapter.redact_material(value, SourcePaths([]), tally, name), tally


def test_secret_field_names_match_in_any_case_and_form():
    for field in (
        "Password",
        "API_SECRET",
        "clientSecret",
        "privateKey",
        "PrivateKey",
        "authToken",
        "value",
    ):
        out, _ = _redact({field: "hunter2"})
        assert out[field] == "<redacted>", field
    out, _ = _redact({"keySizeBits": "256", "algorithm": "AES"})
    assert out == {"keySizeBits": "256", "algorithm": "AES"}


def test_a_128_bit_hex_key_is_redacted_and_a_digest_identity_is_kept():
    key = "00112233445566778899aabbccddeeff"
    out, tally = _redact({"note": f"key={key}"})
    assert key not in json.dumps(out)
    assert tally.caveats()
    digest = "8b51728ad30b32f09b2d2438ab737aea912bdaf8d5f6c6948a77943e45746a6c"
    out, _ = _redact(
        {
            "cdx:crypto:spkiSha256": digest,
            "fingerprint": {"alg": "SHA-256", "content": digest},
            "hashes": [{"alg": "SHA-256", "content": digest}],
        }
    )
    assert out["cdx:crypto:spkiSha256"] == digest
    assert out["fingerprint"]["content"] == digest
    assert out["hashes"][0]["content"] == digest
    # A 64-digit hex run under a name that is no digest is redacted.
    out, _ = _redact({"comment": digest})
    assert out["comment"] == "<redacted material>"


def test_a_pem_body_is_redacted_even_under_a_digest_name():
    out, _ = _redact({"fingerprint": "-----BEGIN PRIVATE KEY-----\nMIIE"})
    assert out["fingerprint"] == "<redacted material>"


def test_a_cyclonedx_property_is_judged_by_its_name():
    out, _ = _redact(
        [
            {"name": "cdx:crypto:privateKey", "value": "hunter2"},
            {"name": "cdx:crypto:spkiSha256", "value": "ab" * 32},
            {"name": "cdx:crypto:keyStrength", "value": "2048"},
        ]
    )
    assert out[0]["value"] == "<redacted>"
    assert out[1]["value"] == "ab" * 32
    assert out[2]["value"] == "2048"


def test_the_cbom_component_helper_relativises_paths_and_strips_material(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    component = _component(
        "crypto/related-crypto-material/private-key/k",
        "k",
        asset_type="related-crypto-material",
        relatedCryptoMaterialProperties={
            "type": "private-key",
            "value": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
            "fingerprint": {"alg": "SHA-256", "content": "ab" * 32},
        },
    )
    component["evidence"] = {
        "occurrences": [
            {"location": str(root / "keys" / "k.pem"), "line": 1},
            {"location": "/home/alice/other.pem"},
        ]
    }
    component["properties"] = [
        {"name": "cdx:crypto:keyPath", "value": str(root / "keys" / "k.pem")},
        {"name": "cdx:crypto:certPath", "value": "/home/alice/ca.pem"},
        {"name": "cdx:crypto:spkiSha256", "value": "cd" * 32},
    ]
    tally = SkipTally()
    cleaned = crypto_adapter.redact_cbom_component(
        component, SourcePaths([str(root)]), tally, source_root=str(root)
    )
    blob = json.dumps(cleaned)
    assert "alice" not in blob and str(root) not in blob and "MIIEvQ" not in blob
    props = {p["name"]: p["value"] for p in cleaned["properties"]}
    assert props == {"cdx:crypto:keyPath": "keys/k.pem", "cdx:crypto:spkiSha256": "cd" * 32}
    assert cleaned["evidence"]["occurrences"][0]["location"] == "keys/k.pem"
    assert "location" not in cleaned["evidence"]["occurrences"][1]
    assert "value" not in cleaned["cryptoProperties"]["relatedCryptoMaterialProperties"]
    assert (
        cleaned["cryptoProperties"]["relatedCryptoMaterialProperties"]["fingerprint"]["content"]
        == "ab" * 32
    )
    assert component["properties"][0]["value"].startswith(str(root)), "the input is not changed"
    assert tally.caveats()


# ---------------------------------------------------------------------------
# a project of a larger tree


@pytest.mark.parametrize(
    "location, on_disk, expected",
    [
        ("certs/x.pem", "certs/x.pem", "a/b/certs/x.pem"),
        ("{project}/certs/x.pem", "certs/x.pem", "a/b/certs/x.pem"),
        # The project holds a folder with its own name.
        ("a/b/x.pem", "a/b/x.pem", "a/b/a/b/x.pem"),
        ("{project}/a/b/x.pem", "a/b/x.pem", "a/b/a/b/x.pem"),
        # The spelling of an image scan, below the root of the project.
        ("/etc/x.pem", "etc/x.pem", "a/b/etc/x.pem"),
    ],
)
def test_a_bom_location_names_the_project_folder_once(tmp_path, location, on_disk, expected):
    project = tmp_path / "a" / "b"
    (project / on_disk).parent.mkdir(parents=True)
    (project / on_disk).write_text("")
    component = _component("crypto/algorithm/RSA-2048", "RSA-2048", oid="1.2.840.113549.1.1.1")
    named = location.format(project=project)
    component["evidence"] = {"occurrences": [{"location": named, "line": 3}]}
    result = crypto_adapter.extract_bom(
        _bom(component),
        source="bom",
        language="rust",
        source_root=str(project),
        scan_root=str(tmp_path),
    )
    ((record,),) = [result.records]
    assert [(at.file, at.line) for at in record.locations] == [(expected, 3)]
    assert record.attributes["location"] == f"{expected}:3"
