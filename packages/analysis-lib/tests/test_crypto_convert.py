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
from dataclasses import replace
from pathlib import Path

import pytest


from analysis_lib.evidence import EvidenceAsset, EvidenceLocation, EvidenceProducer
from analysis_lib.evidence.adapters import build_record
from analysis_lib.evidence.adapters import crypto as crypto_adapter
from analysis_lib.evidence.adapters import cdx_audit as cdx_audit_adapter
from analysis_lib.findings.cdx_audit_convert import findings_from_cdx_audit_records
from analysis_lib.findings.crypto_convert import (
    audit_rules,
    crypto_kind_for_rule,
    findings_from_crypto_records,
    is_crypto_audit_annotation,
    pqc_rules,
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
    for rule in ("CBS-007", "CBS-008", "CBC-005", "CBC-006", "PQC-001", "PQC-010", "pqc-011"):
        assert crypto_kind_for_rule(rule) == "migration"
    for rule in pqc_rules():
        assert crypto_kind_for_rule(rule) == "migration"
    for rule in ("CBS-001", "CBS-003", "CBC-001", "GOLEM-CRYPTO-WEAK-MD5", "weak-digest", ""):
        assert crypto_kind_for_rule(rule) == "misuse"
    shipped = set(audit_rules())
    assert len(shipped) == 21
    for rule in shipped:
        expected = (
            "migration" if rule in {"CBS-007", "CBS-008", "CBC-005", "CBC-006"} else "misuse"
        )
        assert crypto_kind_for_rule(rule) == expected


def _golem_sha1_record():
    report = _load("golem-crypto-polyglot.json")
    result = crypto_adapter.extract_golem(
        report, source="analysis/golem/go/golem-report.json", producer_version="4.5.0"
    )
    return next(
        r
        for r in _weaknesses(result.records)
        if r.attributes.get("ruleId") == "GOLEM-CRYPTO-WEAK-SHA1"
    )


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
    # rusi fired no weakness on this tree; the merge case is built from the
    # golem record and a kosi record instead: two engines, same asset, same
    # file.
    kosi_report = _load("kosi-crypto-polyglot.json")
    kosi_result = crypto_adapter.extract_kosi(
        kosi_report, source="analysis/kosi/kotlin/kosi-report.json", producer_version="1.0.0"
    )
    golem = _golem_sha1_record()
    kosi_weak = [
        r for r in _weaknesses(kosi_result.records) if r.attributes.get("ruleId") == "weak-digest"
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
        p.name == "crypto:also-reported-by" and "kosi" in p.value for p in finding.properties
    )


def test_engine_and_audit_sha1_merge_into_one_finding():
    golem = _golem_sha1_record()
    audit = _audit_sha1_record()
    # Different files stay separate: the fingerprint carries the file.
    separate = findings_from_crypto_records([golem, audit])
    assert len(separate) == 2
    # The same file merges, the engine's rule and producer survive, and the
    # audit rule rides beside them.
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
    # The kind is in the id: a misuse and a migration item on one asset and
    # file are two findings.
    assert crypto_finding_fingerprint(
        (asset("oid=1.3.14.3.2.26"),), file="a.go", kind="misuse"
    ) != crypto_finding_fingerprint((asset("oid=1.3.14.3.2.26"),), file="a.go", kind="migration")
    cert_a = crypto_finding_fingerprint(
        (asset("fingerprint=sha256:abcd;kind=certificate"),), file="c.crt"
    )
    cert_b = crypto_finding_fingerprint(
        (asset("fingerprint=sha256:ffff;kind=certificate"),), file="c.crt"
    )
    assert cert_a != cert_b


def test_a_non_security_use_stays_on_the_finding():
    golem = _golem_sha1_record()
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


# ---------------------------------------------------------------------------
# merging: kinds, rules and severities


def _audit_records(name, producer_version="13.10.0"):
    result = cdx_audit_adapter.extract(
        _load(name),
        source="analysis/cdx-audit/x/cdx-audit.json",
        producer_version=producer_version,
    )
    return [r for r in result.records if r.kind == "annotation" and r.polarity == "negative"]


def _audit_record(
    rule, file="certs/server.crt", severity="low", identity=None, producer_rule=None
):
    """A hand-built cdx-audit annotation of the certificate the recorded
    audit reports on, so merge cases can vary the rule and the severity."""
    base = _audit_records("cdx-audit-pqc-crypto.json")[0]
    attributes = dict(base.attributes)
    attributes.update({"id": rule, "severity": severity})
    locations = [replace(base.locations[0], file=file)] if file else []
    return replace(base, attributes=attributes, locations=locations)


def test_the_pqc_pack_becomes_migration_crypto_findings():
    """The recorded cbom-pqc finding (PQC-006, a root CA valid past 2030)
    is a crypto finding of kind migration, not a supply-chain finding."""
    records = _audit_records("cdx-audit-pqc-crypto.json")
    assert {r.attributes["id"] for r in records} == {"PQC-006", "CBC-005"}
    assert all(is_crypto_audit_annotation(r) for r in records)
    findings = findings_from_cdx_audit_records(records)
    assert {f.category for f in findings} == {"crypto"}
    pqc = [
        f
        for f in findings
        if "PQC-006" in {f.rule, *(_prop(f, "crypto:audit-rules") or "").split(",")}
    ]
    assert pqc and _prop(pqc[0], "crypto.kind") == "migration"
    assert _prop(pqc[0], "crypto:pqc-action") == "ca"
    # The cdx-audit converter and the crypto converter give one id.
    assert {f.id for f in findings} == {f.id for f in findings_from_crypto_records(records)}


def _prop(finding, name):
    for prop in finding.properties or []:
        if prop.name == name:
            return prop.value
    return None


def test_the_crypto_packs_build_the_same_ids_with_and_without_the_crypto_check():
    records = _audit_records("cdx-audit-crypto-polyglot.json")
    without = findings_from_cdx_audit_records(records)
    crypto_ids = {f.id for f in findings_from_crypto_records(records)}
    assert {f.id for f in without if f.category == "crypto"} == crypto_ids
    # With the crypto check on, the audit converter leaves them to it.
    assert not [f for f in findings_from_cdx_audit_records(records, skip_crypto_packs=True)]


@pytest.mark.parametrize(
    "rule", ["GOLEM-SEC-003", "GOLEM-SEC-008", "GOLEM-SEC-009", "GOLEM-SEC-010", "GOLEM-SEC-011"]
)
def test_the_golem_pack_rules_that_restate_a_crypto_finding_are_skipped_when_the_report_ran(rule):
    """The golem-security pack's crypto restatements stay out of the
    supply-chain findings only when golem's crypto report was read in the
    same scan, which the golem records beside the audit show; a scan whose
    golem crypto pass never ran keeps the pack's finding."""
    base = _audit_records("cdx-audit-pqc-crypto.json")[0]
    attributes = dict(base.attributes)
    attributes.update({"id": rule, "category": "golem-security"})
    record = replace(
        base, attributes=attributes, locations=[], subject=replace(base.subject, assets=None)
    )
    assert [f.rule for f in findings_from_cdx_audit_records([record])] == [rule]
    # Without a golem crypto report in the scan, the restatement is the
    # only finding of its kind and stays.
    assert [f.rule for f in findings_from_cdx_audit_records([record], skip_crypto_packs=True)] == [
        rule
    ]
    golem_ran = build_record(
        source="reports/golem-crypto.json",
        producer=EvidenceProducer(name="golem", version="1", report_schema_version="1"),
        kind="occurrence",
        discriminator="crypto-use",
        polarity="positive",
        locations=(EvidenceLocation(file="internal/tlsconfig/tls.go", line=11),),
        assets=(EvidenceAsset(type="crypto-asset", identity="oid=1.3.14.3.2.26"),),
    )
    both = findings_from_cdx_audit_records([record, golem_ran], skip_crypto_packs=True)
    assert both == []


def test_a_misuse_and_a_migration_on_one_asset_and_file_stay_two_findings():
    misuse = _audit_record("CBS-003", severity="high")
    migration = _audit_record("CBS-007", severity="low")
    findings = findings_from_crypto_records([misuse, migration])
    kinds = [_prop(f, "crypto.kind") for f in findings]
    assert all(kind is not None for kind in kinds)
    assert sorted(str(kind) for kind in kinds) == ["migration", "misuse"]
    by_kind = {_prop(f, "crypto.kind"): f for f in findings}
    assert by_kind["misuse"].severity == "high" and by_kind["migration"].severity == "low"


def test_two_rules_of_one_producer_on_one_use_are_both_recorded_at_the_highest_severity():
    first = _audit_record("CBC-005", severity="low")
    second = _audit_record("PQC-006", severity="medium")
    findings = findings_from_crypto_records([first, second])
    assert len(findings) == 1
    finding = findings[0]
    merged = _prop(finding, "crypto:merged-rules")
    assert merged is not None
    assert set(merged.split(",")) == {"CBC-005", "PQC-006"}
    assert finding.severity == "medium"
    assert _prop(finding, "crypto.kind") == "migration"
    # A finding of one rule carries no merged-rules property.
    assert _prop(findings_from_crypto_records([first])[0], "crypto:merged-rules") is None


def test_the_recorded_audit_and_golem_finding_for_one_asset_merge_without_a_file():
    """The audit annotation of the go recording names no file (the BOM
    component carries golem's attribution and no occurrence); the golem
    report places the same SHA-1 in internal/gitid/gitid.go. One engine
    finding is the one place the annotation can describe."""
    bom = _load("cdxgen-go-crypto-bom.json")
    golem = crypto_adapter.extract_golem(
        _load("golem-crypto-polyglot.json"),
        source="analysis/golem/go/golem-report.json",
        producer_version="4.5.0",
        bom_components=bom["components"],
        dependencies=bom["dependencies"],
    )
    audit = _audit_records("cdx-audit-go-crypto.json")
    assert len(audit) == 1 and not audit[0].locations
    weaknesses = [r for r in golem.records if r.kind == "weakness"]
    findings = findings_from_crypto_records(weaknesses + audit)
    sha1 = [f for f in findings if f.assets and f.assets[0].identity == "oid=1.3.14.3.2.26"]
    assert len(sha1) == 1
    finding = sha1[0]
    assert finding.producer.name == "golem" and finding.rule == "GOLEM-CRYPTO-WEAK-SHA1"
    assert _prop(finding, "crypto:audit-rules") == "CBS-001"
    assert [loc.file for loc in finding.locations or []] == ["internal/gitid/gitid.go"]
    assert len(findings) == 2, "the TLS finding is its own"


def test_a_fileless_audit_annotation_joins_every_place_the_engines_found_the_asset():
    """Two golem SHA-1 findings in two files stay two findings, and the one
    audit annotation on the SHA-1 algorithm joins each of them: one finding
    per place, each listing the engine's rule and the audit's."""
    golem = _golem_sha1_record()
    elsewhere = replace(
        golem,
        locations=[replace(golem.locations[0], file="cmd/other.go", line=3)],
    )
    audit = _audit_records("cdx-audit-go-crypto.json")
    sha1_audit = [
        r for r in audit if any(a.identity == "oid=1.3.14.3.2.26" for a in r.subject.assets or [])
    ]
    assert len(sha1_audit) == 1 and not sha1_audit[0].locations
    findings = findings_from_crypto_records([golem, elsewhere, *sha1_audit])
    assert len(findings) == 2, "one finding per place, none standing apart"
    assert all(f.locations for f in findings) and golem.locations
    assert {(f.locations or [])[0].file for f in findings} == {
        golem.locations[0].file,
        "cmd/other.go",
    }
    for finding in findings:
        assert finding.producer.name == "golem"
        merged = _prop(finding, "crypto:merged-rules")
        assert merged is not None
        assert set(merged.split(",")) == {
            "GOLEM-CRYPTO-WEAK-SHA1",
            "CBS-001",
        }
        assert _prop(finding, "crypto:audit-rules") == "CBS-001"


def test_a_fileless_audit_annotation_does_not_join_another_asset_or_kind():
    golem = _golem_sha1_record()
    sha1 = _audit_records("cdx-audit-go-crypto.json")[0]
    assert not sha1.locations
    other_asset = replace(
        sha1,
        subject=replace(
            sha1.subject,
            assets=[
                replace(a, identity="oid=2.16.840.1.101.3.4.2.1") for a in sha1.subject.assets
            ],
        ),
    )
    findings = findings_from_crypto_records([golem, other_asset])
    assert len(findings) == 2, "an annotation on another asset stays its own finding"
    assert all(_prop(f, "crypto:merged-rules") is None for f in findings)
    migration = replace(sha1, attributes={**sha1.attributes, "id": "PQC-001"})
    mixed = findings_from_crypto_records([golem, migration])
    assert len(mixed) == 2, "a migration annotation never joins a misuse finding"
    assert all(_prop(f, "crypto:merged-rules") is None for f in mixed)


def test_a_providers_library_readiness_reaches_the_asset_finding():
    """A BOM provides link to a library that states its first post-quantum
    version puts that fact on the asset's occurrence record, and a finding
    built from it carries the property the pq_ready_from selector reads."""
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
    asset = {
        "type": "cryptographic-asset",
        "bom-ref": "crypto/algorithm/SHA-256@2.16.840.1.101.3.4.2.1",
        "name": "SHA-256",
        "cryptoProperties": {
            "assetType": "algorithm",
            "oid": "2.16.840.1.101.3.4.2.1",
            "algorithmProperties": {"primitive": "hash"},
        },
        "properties": [
            {"name": "cdx:golem:crypto:symbol", "value": "crypto/sha256.New"},
            {"name": "cdx:crypto:pqc:class", "value": "hash-sha256"},
        ],
        "evidence": {
            "occurrences": [{"location": "internal/hash.go", "line": 12, "symbol": "sha256.New"}]
        },
    }
    bom = {
        "bomFormat": "CycloneDX",
        "components": [provider, asset],
        "dependencies": [{"ref": provider["bom-ref"], "provides": [asset["bom-ref"]]}],
    }
    occurrence = crypto_adapter.extract_bom(
        bom, source="bom.json", dependencies=bom["dependencies"]
    ).records[0]
    assert occurrence.attributes["cdx:crypto:pqc:libraryReadyFrom"] == "1.79"
    weakness = replace(
        occurrence,
        kind="weakness",
        polarity="negative",
        producer=EvidenceProducer(name="golem", version="4.5.0", report_schema_version="unknown"),
        attributes={
            **occurrence.attributes,
            "ruleId": "GOLEM-CRYPTO-WEAK-SHA1",
            "severity": "medium",
        },
    )
    findings = findings_from_crypto_records([occurrence, weakness])
    assert len(findings) == 1
    props = {prop.name: prop.value for prop in findings[0].properties or []}
    assert props["crypto:pq-ready-from"] == "1.79"
    assert props["crypto:pqc-class"] == "hash-sha256"
    assert props["crypto:primitive"] == "hash"
    assert "crypto:function" not in props


def test_a_usage_scope_reaches_the_finding():
    report = _load("golem-crypto-polyglot.json")
    finding = report["crypto"]["findings"][0]
    finding["usageScope"] = "test"
    result = crypto_adapter.extract_golem(report, source="g")
    findings = findings_from_crypto_records(r for r in result.records if r.kind == "weakness")
    scopes = {
        f.rule: p.value
        for f in findings
        for p in f.properties or []
        if p.name == "crypto:usage-scope"
    }
    assert scopes[finding["ruleId"]] == "test"
    assert set(scopes.values()) <= {"test", "runtime"}
