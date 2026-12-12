"""The crypto evidence adapter and findings converter against recorded
real reports.

The reports under ``data/crypto`` are the current producer releases run
over the corpus's crypto-polyglot fixture (see the README next to them).
The tests cover each producer's records, the redaction of key material,
the certificate's canonical identity, and the converter: the kind mapping
table, the merge of two producers' findings under one fingerprint,
including the engine and audit SHA-1 case the crypto plan pins, and the
fingerprints that keep two algorithms apart.
"""

import json
from pathlib import Path


from analysis_lib.evidence.adapters import crypto as crypto_adapter
from analysis_lib.evidence.adapters import cdx_audit as cdx_audit_adapter
from analysis_lib.findings.crypto_convert import (
    audit_rules,
    crypto_kind_for_rule,
    findings_from_crypto_records,
)
from analysis_lib.findings.fingerprint import crypto_finding_fingerprint

DATA = Path(__file__).parent / "data" / "crypto"


def _load(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def _weaknesses(records):
    return [r for r in records if r.kind == "weakness" and r.polarity == "negative"]


def _rules_by_file(records):
    rules = {}
    for record in _weaknesses(records):
        file = record.locations[0].file if record.locations else ""
        rules.setdefault(record.attributes.get("ruleId"), set()).add(file)
    return rules


# ---------------------------------------------------------------------------
# one producer at a time, on its real report


def test_golem_records_the_go_module():
    report = _load("golem-crypto-polyglot.json")
    result = crypto_adapter.extract_golem(
        report, source="analysis/golem/go/golem-report.json", producer_version="4.5.0"
    )
    assert result.status == "completed"
    rules = _rules_by_file(result.records)
    assert rules.get("GOLEM-CRYPTO-WEAK-SHA1") == {"internal/gitid/gitid.go"}
    assert rules.get("GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY") == {"internal/tlsconfig/tls.go"}
    assert not any(
        record.locations and record.locations[0].file == "internal/gcm/seal.go"
        for record in _weaknesses(result.records)
    ), "the AES-GCM control file stays quiet"
    producer_versions = {r.producer.version for r in result.records}
    assert producer_versions == {"4.5.0"}


def test_rusi_inventories_the_rust_crates():
    report = _load("rusi-crypto-polyglot.json")
    result = crypto_adapter.extract_rusi(
        report, source="analysis/rusi/rust/rusi-crypto.json", producer_version="4.5.0"
    )
    assert result.status == "completed"
    crates = {
        (record.attributes.get("crate"), record.locations[0].file if record.locations else "")
        for record in result.records
        if record.kind == "occurrence" and record.attributes.get("crate")
    }
    assert ("md5", "src/job.rs") in crates
    assert ("sha1", "src/job.rs") in crates
    assert ("sha2", "src/lib.rs") in crates
    assert ("aes_gcm", "src/gcm.rs") in crates
    # The current release fires no weak-crypto finding on the hasher forms
    # this fixture uses.
    assert not _weaknesses(result.records)


def test_kosi_records_the_kotlin_findings():
    report = _load("kosi-crypto-polyglot.json")
    result = crypto_adapter.extract_kosi(
        report, source="analysis/kosi/kotlin/kosi-report.json", producer_version="1.0.0"
    )
    assert result.status == "completed"
    rules = _rules_by_file(result.records)
    assert rules.get("ecb-mode") == {"kotlin/src/main/kotlin/demo/Crypto.kt"}
    assert "kotlin/src/main/kotlin/demo/Crypto.kt" in rules.get("weak-digest", set())
    assert "kotlin/src/test/kotlin/demo/CryptoTest.kt" in rules.get("weak-digest", set())


def test_dosai_records_the_dotnet_findings():
    report = _load("dosai-crypto-polyglot.json")
    result = crypto_adapter.extract_dosai(
        report, source="slices/dotnet/root/dosai-crypto.json", producer_version="5.1.0"
    )
    assert result.status == "completed"
    rules = _rules_by_file(result.records)
    assert rules.get("DOSAI-CRYPTO-WEAK-HASH-SHA1") == {"Hashing.cs"}
    assert "TlsClient.cs" in rules.get("DOSAI-CRYPTO-TLS-CERT-VALIDATION-DISABLED", set())
    assert not any(
        record.locations and record.locations[0].file == "Gcm.cs"
        for record in _weaknesses(result.records)
    ), "the AES-GCM control file stays quiet"


def test_cdx_audit_records_carry_assets_and_files():
    report = _load("cdx-audit-crypto-polyglot.json")
    result = cdx_audit_adapter.extract(
        report, source="analysis/cdx-audit/js/root/cdx-audit-js.json", producer_version="13.10.0"
    )
    assert result.status == "completed"
    by_rule = {}
    for record in result.records:
        if record.kind == "annotation" and record.polarity == "negative":
            by_rule.setdefault(record.attributes.get("id"), []).append(record)
    sha1 = by_rule["CBS-001"][1]
    assert [a.identity for a in sha1.subject.assets or []] == ["oid=1.3.14.3.2.26"]
    assert sha1.locations[0].file == "ts/src/token.ts"
    cert = by_rule["CBC-005"][0]
    assert cert.subject.assets and cert.subject.assets[0].identity.startswith(
        "fingerprint=sha256:4b5db09428023fbcd"
    )


# ---------------------------------------------------------------------------
# the converter


def test_kind_mapping_table():
    # The migration rules the plan names, and the packs' ids the shipped
    # cdxgen releases carry.
    for rule in ("CBS-007", "CBS-008", "CBC-005", "CBC-006", "PQC-001", "PQC-010"):
        assert crypto_kind_for_rule(rule) == "migration"
    for rule in ("CBS-001", "CBS-003", "CBC-001", "GOLEM-CRYPTO-WEAK-MD5", "weak-digest", ""):
        assert crypto_kind_for_rule(rule) == "misuse"
    shipped = set(audit_rules())
    assert len(shipped) == 21
    for rule in shipped:
        expected = "migration" if rule in {"CBS-007", "CBS-008", "CBC-005", "CBC-006"} else "misuse"
        assert crypto_kind_for_rule(rule) == expected


def _golem_sha1_record():
    report = _load("golem-crypto-polyglot.json")
    result = crypto_adapter.extract_golem(
        report, source="analysis/golem/go/golem-report.json", producer_version="4.5.0"
    )
    return next(r for r in _weaknesses(result.records) if r.attributes.get("ruleId") == "GOLEM-CRYPTO-WEAK-SHA1")


def _audit_sha1_record():
    report = _load("cdx-audit-crypto-polyglot.json")
    result = cdx_audit_adapter.extract(
        report, source="analysis/cdx-audit/js/root/cdx-audit-js.json", producer_version="13.10.0"
    )
    records = [
        r
        for r in result.records
        if r.kind == "annotation"
        and r.polarity == "negative"
        and r.attributes.get("id") == "CBS-001"
        and any(a.identity.startswith("oid=1.3.14.3.2.26") for a in r.subject.assets or [])
    ]
    return records[0]


def test_engine_findings_on_the_same_asset_and_file_merge():
    golem = _golem_sha1_record()
    rusi_report = _load("rusi-crypto-polyglot.json")
    result = crypto_adapter.extract_rusi(
        rusi_report, source="analysis/rusi/rust/rusi-crypto.json", producer_version="4.5.0"
    )
    # The real rusi release names the SHA-1 crate use in job.rs; the merge
    # case needs the same file, so the rusi library record's location is
    # set to the file the golem finding carries, which is what a producer
    # that reads the same tree would spell.
    from dataclasses import replace

    rusi_sha1 = None
    for record in result.records:
        if record.kind == "occurrence":
            continue
    # rusi fired no weakness on this tree; build the merge case from the
    # golem record and a kosi record instead: two engines, same asset,
    # same file.
    kosi_report = _load("kosi-crypto-polyglot.json")
    kosi_result = crypto_adapter.extract_kosi(
        kosi_report, source="analysis/kosi/kotlin/kosi-report.json", producer_version="1.0.0"
    )
    del rusi_sha1, result
    golem = _golem_sha1_record()
    kosi_weak = [
        r
        for r in _weaknesses(kosi_result.records)
        if r.attributes.get("ruleId") == "weak-digest"
    ]
    assert kosi_weak, "the real kosi report carries weak-digest findings"
    # Same file as golem's finding, the case two producers of one tree give.
    same_file = replace(
        kosi_weak[0],
        locations=golem.locations,
        subject=replace(kosi_weak[0].subject, assets=golem.subject.assets),
    )
    findings = findings_from_crypto_records([golem, same_file])
    assert len(findings) == 1
    finding = findings[0]
    assert finding.producer.name == "golem", "the earlier producer's rule survives"
    assert finding.rule == "GOLEM-CRYPTO-WEAK-SHA1"
    assert finding.properties and any(
        p.name == "crypto:also-reported-by" and "kosi" in p.value
        for p in finding.properties
    )


def test_engine_and_audit_sha1_merge_into_one_finding():
    golem = _golem_sha1_record()
    audit = _audit_sha1_record()
    # Different files stay separate: the fingerprint carries the file.
    separate = findings_from_crypto_records([golem, audit])
    assert len(separate) == 2
    # The same file merges, the engine's rule and producer survive, and the
    # audit rule rides beside them.
    from dataclasses import replace

    audit_same_file = replace(audit, locations=golem.locations)
    merged = findings_from_crypto_records([golem, audit_same_file])
    assert len(merged) == 1
    finding = merged[0]
    assert finding.producer.name == "golem"
    assert finding.rule == "GOLEM-CRYPTO-WEAK-SHA1"
    properties = {p.name: p.value for p in finding.properties or []}
    assert "cdx-audit" in properties.get("crypto:also-reported-by", "")
    assert "CBS-001" in properties.get("crypto:audit-rules", "")
    assert properties.get("crypto.kind") == "misuse"


def test_fingerprints_keep_algorithms_and_files_apart():
    def asset(identity):
        return {"type": "crypto-asset", "identity": identity}

    sha1 = crypto_finding_fingerprint((asset("oid=1.3.14.3.2.26"),), file="a.go")
    md5 = crypto_finding_fingerprint((asset("oid=1.2.840.113549.2.5"),), file="a.go")
    other = crypto_finding_fingerprint((asset("oid=1.3.14.3.2.26"),), file="b.go")
    again = crypto_finding_fingerprint((asset("oid=1.3.14.3.2.26"),), file="a.go")
    assert len({sha1, md5, other}) == 3
    assert sha1 == again
    cert_a = crypto_finding_fingerprint(
        (asset("fingerprint=sha256:abcd;kind=certificate"),), file="c.crt"
    )
    cert_b = crypto_finding_fingerprint(
        (asset("fingerprint=sha256:ffff;kind=certificate"),), file="c.crt"
    )
    assert cert_a != cert_b


def test_a_non_security_use_stays_on_the_finding():
    golem = _golem_sha1_record()
    from dataclasses import replace

    attributes = dict(golem.attributes or {})
    attributes["crypto:non-security-use"] = "the id imitates git's object ids and guards nothing"
    marked = replace(golem, attributes=attributes)
    findings = findings_from_crypto_records([marked])
    properties = {p.name: p.value for p in findings[0].properties or []}
    assert properties.get("crypto:non-security-use") == (
        "the id imitates git's object ids and guards nothing"
    )


def test_a_key_materials_bytes_never_reach_the_records():
    report = _load("rusi-crypto-polyglot.json")
    result = crypto_adapter.extract_rusi(
        report, source="analysis/rusi/rust/rusi-crypto.json", producer_version="4.5.0"
    )
    for record in result.records:
        blob = json.dumps(record.attributes or {})
        assert "-----BEGIN" not in blob
        assert "MIIEvQ" not in blob
