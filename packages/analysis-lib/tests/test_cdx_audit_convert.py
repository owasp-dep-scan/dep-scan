"""Tests for the cdx-audit record-to-finding conversion.

The records come from the adapter over the real-report fixtures under
``data/cdx_audit/``, so the mapping is tested on producer output, not on
hand-built shapes.
"""

import json
from pathlib import Path

from analysis_lib.evidence.adapters import cdx_audit as adapter
from analysis_lib.findings.cdx_audit_convert import findings_from_cdx_audit_records

DATA_DIR = Path(__file__).parent / "data" / "cdx_audit"


def load_records(name, **kwargs):
    report = json.loads((DATA_DIR / name).read_text())
    return adapter.extract(report, source="audit.json", producer_version="13.9.0", **kwargs)


def test_direct_records_map_onto_supply_chain_findings():
    result = load_records("direct-report.json", source_root="/src")
    findings = findings_from_cdx_audit_records(result.records)
    assert {finding.rule for finding in findings} == {"INT-005", "INT-026"}
    deprecated = [f for f in findings if f.rule == "INT-005"]
    # request@2.88.0 and request@2.88.2 sit in different lockfiles and
    # left-pad@1.3.0 in both, so each lockfile's copy is its own finding.
    assert sorted(
        ((f.components or [""])[0], (f.locations or [])[0].file) for f in deprecated
    ) == [
        ("pkg:npm/left-pad@1.3.0", "svc-a/package-lock.json"),
        ("pkg:npm/left-pad@1.3.0", "svc-b/package-lock.json"),
        ("pkg:npm/request@2.88.0", "svc-b/package-lock.json"),
        ("pkg:npm/request@2.88.2", "svc-a/package-lock.json"),
    ]
    first = deprecated[0]
    assert first.category == "supply-chain"
    assert first.severity == "low"
    assert first.title == "npm deprecated package"
    assert first.producer.name == "cdx-audit"
    assert first.producer.version == "13.9.0"
    assert first.evidence, "the finding carries the audit's evidence"
    messages = {
        p.value for f in deprecated for p in f.properties or [] if p.name == "cdx-audit:message"
    }
    assert any("is deprecated" in message for message in messages)


def test_the_finding_file_enters_the_fingerprint():
    """Two lockfiles of a monorepo that pin the same package version give
    two findings with two ids, so suppressing one does not silence the
    other."""
    findings = findings_from_cdx_audit_records(
        load_records("direct-report.json", source_root="/src").records
    )
    left_pad = [
        f for f in findings if f.rule == "INT-005" and f.components == ["pkg:npm/left-pad@1.3.0"]
    ]
    assert len(left_pad) == 2
    assert len({f.id for f in left_pad}) == 2


def test_container_findings_located_by_bom_refs_never_raise():
    """The real container report names crypto assets and a repository by
    bom-refs that are no purls, and another repository by the generic purl
    cdxgen writes. A crypto bom-ref becomes the finding's asset, with the
    canonical identity from the ref's OID and no bom-ref property beside it;
    a rootfs bom-ref builds no asset and stays in a property; the generic
    purl stays the one component. All four findings keep their own id."""
    result = load_records("container-report.json", source_root="/src")
    findings = findings_from_cdx_audit_records(result.records)
    assert sorted((f.rule, f.category) for f in findings) == [
        ("CBS-001", "crypto"),
        ("CBS-001", "crypto"),
        ("RFS-001", "binary-hardening"),
        ("RFS-001", "binary-hardening"),
    ]
    assert len({f.id for f in findings}) == 4
    crypto = [f for f in findings if f.category == "crypto"]
    assert {f.assets[0].identity for f in crypto if f.assets} == {
        "oid=1.2.840.113549.2.5",
        "oid=1.3.14.3.2.26",
    }
    for finding in findings:
        refs = [p.value for p in finding.properties or [] if p.name == "cdx-audit:bomRef"]
        if finding.category == "crypto":
            # The asset is the subject: its ref names the bom-ref, and no
            # property says the same string again.
            assert finding.assets and not finding.components
            assert finding.assets[0].type == "crypto-asset"
            assert finding.assets[0].ref and finding.assets[0].ref.startswith("crypto/")
            assert not refs
        elif finding.components:
            assert finding.components == ["pkg:generic/os-repository/legacy-mirror@configured"]
            assert not refs
        else:
            assert refs and not refs[0].startswith("pkg:")
        finding.to_dict()


def test_crypto_finding_ids_survive_a_different_bom_ref_spelling():
    """The fingerprint carries the asset's identity, never the bom-ref: a
    second run whose BOM spells the same algorithm's ref differently keeps
    the finding's id, so a suppression keyed on it holds."""
    report = json.loads((DATA_DIR / "container-report.json").read_text())
    moved = json.loads(json.dumps(report))
    renamed = 0
    for result_findings in moved["results"][0].get("findings") or []:
        ref = (result_findings.get("location") or {}).get("bomRef") or ""
        if ref.startswith("crypto/"):
            # The same OID under another name: the name is spelling, the
            # OID is the identity.
            head, oid = ref.rsplit("@", 1)
            result_findings["location"]["bomRef"] = f"{head}-renamed@{oid}"
            renamed += 1
    assert renamed == 2
    first = findings_from_cdx_audit_records(
        load_records("container-report.json", source_root="/src").records
    )
    second = findings_from_cdx_audit_records(
        adapter.extract(moved, source="audit.json", producer_version="13.9.0").records
    )

    def crypto_ids(findings):
        return {f.id for f in findings if f.category == "crypto"}

    assert crypto_ids(first) == crypto_ids(second)
    moved_assets = {
        f.assets[0].identity: f.assets[0].ref
        for f in second
        if f.category == "crypto" and f.assets
    }
    assert any(
        (ref or "").endswith("-renamed@v1") or "-renamed@" in (ref or "")
        for ref in moved_assets.values()
    )


def test_a_native_function_suffix_on_a_crypto_ref_keeps_the_asset():
    """cdxgen's scalasem spells a native binding's algorithm with the C
    function after a ``#``. The finding still names the algorithm asset,
    with no suffix in the identity, and the same finding with the plain ref
    keeps its id."""

    def finding_of(ref):
        report = {
            "auditMode": "direct",
            "results": [
                {
                    "findings": [
                        {
                            "ruleId": "CBS-002",
                            "name": "Quantum-vulnerable key exchange",
                            "category": "cbom-security",
                            "severity": "medium",
                            "message": "ECDH on P-256",
                            "location": {"bomRef": ref},
                        }
                    ]
                }
            ],
        }
        records = adapter.extract(report, source="audit.json", producer_version="13.10.0").records
        (finding,) = findings_from_cdx_audit_records(records)
        return finding

    plain = finding_of("crypto/algorithm/EC-P256@1.2.840.10045.2.1-P256")
    native = finding_of("crypto/algorithm/EC-P256@1.2.840.10045.2.1-P256#EVP_PKEY_derive")
    for finding in (plain, native):
        assert [a.identity for a in finding.assets or []] == ["oid=1.2.840.10045.2.1;params=P256"]
        assert not any(p.name == "cdx-audit:bomRef" for p in finding.properties or [])
    assert native.assets and native.assets[0].ref == (
        "crypto/algorithm/EC-P256@1.2.840.10045.2.1-P256#EVP_PKEY_derive"
    )
    assert plain.id == native.id


def test_a_finding_without_a_severity_is_low_like_cdx_audits_count():
    report = json.loads((DATA_DIR / "direct-report.json").read_text())
    report["results"][0]["findings"][0].pop("severity")
    records = adapter.extract(report, source="audit.json", producer_version="13.9.0").records
    findings = findings_from_cdx_audit_records(records)
    assert "low" in {f.severity for f in findings}
    assert "unknown" not in {f.severity for f in findings}


def test_predictive_findings_of_one_target_stay_apart():
    """Every predictive finding names the target as its component, so the
    upstream component and file the finding matched enter the fingerprint;
    two pinning findings of one workflow repository stay two findings with
    their own evidence."""
    report = json.loads((DATA_DIR / "predictive-report.json").read_text())
    first = report["results"][0]["findings"][0]
    second = json.loads(json.dumps(first))
    second["location"] = {
        "bomRef": "pkg:github/actions/setup-python@v5",
        "purl": "pkg:github/actions/setup-python@v5",
    }
    second["message"] = "GitHub Action 'actions/setup-python@v5' pinned to mutable tag (not SHA)"
    second["evidence"] = {"currentVersion": "v5", "isOfficial": "true", "action": "setup-python"}
    report["results"][0]["findings"].append(second)
    records = adapter.extract(report, source="p.json", producer_version="13.9.0").records
    findings = findings_from_cdx_audit_records(records)
    pinned = [f for f in findings if f.rule == first["ruleId"]]
    assert len(pinned) == 2
    assert len({f.id for f in pinned}) == 2
    assert pinned[0].evidence != pinned[1].evidence


def test_a_random_bom_ref_does_not_enter_a_predictive_fingerprint():
    """cdx-audit gives a workflow and a workflow step of the child SBOM a
    random UUID bom-ref, so two audits of one tree name the same finding
    with two refs. The id must not change with it; the upstream file still
    tells two such findings apart."""
    report = json.loads((DATA_DIR / "predictive-report.json").read_text())
    finding = report["results"][0]["findings"][0]

    def ids(ref, file=".github/workflows/release.yml"):
        changed = json.loads(json.dumps(report))
        changed["results"][0]["findings"][0]["location"] = {"bomRef": ref, "file": file}
        records = adapter.extract(changed, source="p.json", producer_version="13.9.0").records
        return {
            f.id for f in findings_from_cdx_audit_records(records) if f.rule == finding["ruleId"]
        }

    first = ids("efc6cc3a-b5a7-4d50-bece-73c66878af86")
    assert first == ids("ea0e8247-0c1d-4e55-9a3b-2b4f2b3c9d10")
    assert ids("7f9b2d31-b049-4e7d-97c0-f98d144f66be-step-4") == ids(
        "urn:uuid:11111111-2222-4333-8444-555555555555-step-4"
    )
    assert first != ids("efc6cc3a-b5a7-4d50-bece-73c66878af86", ".github/workflows/ci.yml")
    # A ref that is not random still tells findings apart.
    assert ids("workflow-a") != ids("workflow-b")


def test_predictive_records_carry_the_audited_dependency():
    result = load_records("predictive-report.json", source_root="/src")
    findings = findings_from_cdx_audit_records(result.records)
    assert findings, "the audited target's finding mapped"
    finding = findings[0]
    assert finding.category == "supply-chain"
    assert finding.properties, "the audit context rides in properties"


def test_audit_categories_map_onto_their_own_finding_categories():
    """The cbom-security pack is crypto and rootfs-hardening is
    binary-hardening; everything else is supply-chain."""
    from analysis_lib.evidence import (
        Evidence,
        EvidenceProducer,
        EvidenceSubject,
    )

    def record_with(rule, category):
        return Evidence(
            schema_version="1",
            id=f"ev-{rule}",
            producer=EvidenceProducer(
                name="cdx-audit", version="13.9.0", report_schema_version="1"
            ),
            kind="annotation",
            polarity="negative",
            subject=EvidenceSubject(purls=["pkg:pypi/demo@1.0.0"]),
            source="audit.json",
            locations=[],
            caveats=[],
            attributes={"id": rule, "category": category, "severity": "high"},
        )

    records = [
        record_with("CBS-001", "cbom-security"),
        record_with("RFS-001", "rootfs-hardening"),
        record_with("CI-002", "ci-permission"),
        # The golem, kosi and rusi security packs are code-level signals.
        record_with("GOLEM-SEC-001", "golem-security"),
        record_with("KOSI-SEC-002", "kosi-security"),
        record_with("RUSI-MS-TRUST-001", "rusi-security"),
        # A category the audit spelled no category for still maps through
        # the rule id.
        record_with("CBC-003", None),
    ]
    findings = findings_from_cdx_audit_records(records)
    categories = {finding.rule: finding.category for finding in findings}
    assert categories == {
        "CBS-001": "crypto",
        "RFS-001": "binary-hardening",
        "CI-002": "supply-chain",
        "GOLEM-SEC-001": "code",
        "KOSI-SEC-002": "code",
        "RUSI-MS-TRUST-001": "code",
        "CBC-003": "crypto",
    }


def test_only_the_obfuscated_lifecycle_rule_is_a_malware_finding():
    """INT-009, an obfuscated or encoded execution inside an install-time
    hook, is a malware finding like a MAL- advisory. INT-001 fires on every
    npm package with an install script, so it stays a supply-chain finding
    with the rest of the package-integrity pack."""
    from analysis_lib.evidence import (
        Evidence,
        EvidenceProducer,
        EvidenceSubject,
    )

    def record_with(rule):
        return Evidence(
            schema_version="1",
            id=f"ev-{rule}",
            producer=EvidenceProducer(
                name="cdx-audit", version="13.11.0", report_schema_version="1"
            ),
            kind="annotation",
            polarity="negative",
            subject=EvidenceSubject(purls=["pkg:npm/left-pad@1.3.0"]),
            source="audit.json",
            locations=[],
            caveats=[],
            attributes={"id": rule, "category": "package-integrity", "severity": "high"},
        )

    findings = findings_from_cdx_audit_records(
        [record_with("INT-001"), record_with("INT-009"), record_with("INT-017")]
    )
    categories = {finding.rule: finding.category for finding in findings}
    assert categories == {
        "INT-001": "supply-chain",
        "INT-009": "malware",
        "INT-017": "supply-chain",
    }


def test_the_golem_crypto_duplicate_rules_stay_out_when_the_crypto_report_ran():
    """GOLEM-SEC-003 and its crypto restatements restate a golem crypto
    finding the scan already has with its own rule and place; they stay
    out when the golem crypto report was read, and stand in when it was
    not."""
    from analysis_lib.evidence import Evidence, EvidenceProducer, EvidenceSubject

    def record_with(rule):
        return Evidence(
            schema_version="1",
            id=f"ev-{rule}",
            producer=EvidenceProducer(
                name="cdx-audit", version="13.10.0", report_schema_version="1"
            ),
            kind="annotation",
            polarity="negative",
            subject=EvidenceSubject(purls=["pkg:golang/example.com/app@1"]),
            source="audit.json",
            locations=[],
            caveats=[],
            attributes={"id": rule, "category": "golem-security", "severity": "low"},
        )

    duplicates = [record_with("GOLEM-SEC-003"), record_with("GOLEM-SEC-008")]
    kept = findings_from_cdx_audit_records(duplicates, skip_crypto_packs=True)
    assert {finding.rule for finding in kept} == {"GOLEM-SEC-003", "GOLEM-SEC-008"}
    skipped = findings_from_cdx_audit_records(duplicates, skip_crypto_packs=False)
    assert {finding.rule for finding in skipped} == {"GOLEM-SEC-003", "GOLEM-SEC-008"}
    from analysis_lib.evidence import EvidenceAsset, EvidenceLocation
    from analysis_lib.evidence.adapters import build_record

    golem_ran = build_record(
        source="reports/golem-crypto.json",
        producer=EvidenceProducer(name="golem", version="1", report_schema_version="1"),
        kind="occurrence",
        discriminator="crypto-use",
        polarity="positive",
        locations=(EvidenceLocation(file="internal/tlsconfig/tls.go", line=11),),
        assets=(EvidenceAsset(type="crypto-asset", identity="oid=1.3.14.3.2.26"),),
    )
    # A golem record that is not about crypto (a memory-safety weakness) is
    # no sign the crypto report was read.
    golem_other = build_record(
        source="reports/golem-memsafe.json",
        producer=EvidenceProducer(name="golem", version="1", report_schema_version="1"),
        kind="weakness",
        discriminator="unsafe-use",
        polarity="negative",
        locations=(EvidenceLocation(file="internal/ffi/ffi.go", line=3),),
    )
    unrelated = findings_from_cdx_audit_records(
        [record_with("GOLEM-SEC-003"), golem_other], skip_crypto_packs=True
    )
    assert {finding.rule for finding in unrelated} == {"GOLEM-SEC-003"}
    with_crypto = [record_with("GOLEM-SEC-001"), *duplicates, golem_ran]
    both = findings_from_cdx_audit_records(with_crypto, skip_crypto_packs=True)
    assert {finding.rule for finding in both} == {"GOLEM-SEC-001"}


def test_caveats_become_coverage_reasons():
    """A bounded audit's caveats ride on every finding, so a cut-short audit
    never reads as a complete one; the state stays assessed because the
    audit ran."""
    result = load_records("predictive-report.json", source_root="/src")
    findings = findings_from_cdx_audit_records(result.records)
    for finding in findings:
        reasons = finding.coverage.reasons or []
        assert any(reason.reason == "coverage-gap" for reason in reasons)
        assert finding.coverage.state == "assessed"


def test_fingerprints_survive_a_rescan_from_a_moved_root():
    """The same audit of the same tree gives the same finding ids whatever
    directory the scan ran from, so a baseline keyed on them holds."""
    first = findings_from_cdx_audit_records(
        load_records("direct-report.json", source_root="/work/tree-a").records
    )
    second = findings_from_cdx_audit_records(
        load_records("direct-report.json", source_root="/elsewhere/tree-b").records
    )
    assert [f.id for f in first] == [f.id for f in second]
    assert all(f.id.startswith("dsf1:") for f in first)


def test_same_rule_on_two_components_gives_two_findings():
    """The fingerprint carries the component, so suppressions key on one
    finding without swallowing the other."""
    report = json.loads((DATA_DIR / "direct-report.json").read_text())
    finding = report["results"][0]["findings"][0]
    report["results"][0]["findings"] = [
        dict(finding, location={"purl": "pkg:pypi/one@1.0.0", "bomRef": "pkg:pypi/one@1.0.0"}),
        dict(finding, location={"purl": "pkg:pypi/two@2.0.0", "bomRef": "pkg:pypi/two@2.0.0"}),
    ]
    records = adapter.extract(report, source="audit.json", producer_version="13.9.0").records
    findings = findings_from_cdx_audit_records(records)
    assert len(findings) == 2
    assert len({f.id for f in findings}) == 2
    named = {component for f in findings for component in (f.components or [])}
    assert named == {"pkg:pypi/one@1.0.0", "pkg:pypi/two@2.0.0"}


def test_records_of_other_producers_and_kinds_are_ignored():
    """The converter reads only cdx-audit's own negative annotations; a
    reachability record that happens to be an annotation is not supply
    chain's to say."""
    records = load_records("direct-report.json", source_root="/src").records
    from analysis_lib.evidence import Evidence, EvidenceProducer, EvidenceSubject

    stranger = Evidence(
        schema_version="1",
        id="ev-y",
        producer=EvidenceProducer(name="atom", version="4.0.0", report_schema_version="1"),
        kind="annotation",
        polarity="negative",
        subject=EvidenceSubject(purls=["pkg:npm/x@1"]),
        source="slices.json",
        locations=[],
        caveats=[],
        attributes={"id": "INT-001"},
    )
    findings = findings_from_cdx_audit_records(list(records) + [stranger])
    assert all(f.producer.name == "cdx-audit" for f in findings)
    assert not any(f.rule == "INT-001" and f.producer.name == "atom" for f in findings)


def test_two_versions_of_one_package_merge_into_one_finding():
    """The fingerprint keys on the package, so the same rule on two
    versions of one package is one finding that names both versions'
    purls; no component the audit named disappears."""
    report = json.loads((DATA_DIR / "direct-report.json").read_text())
    finding = report["results"][0]["findings"][0]
    report["results"][0]["findings"] = [
        dict(
            finding, location={"purl": "pkg:pypi/acorn@8.11.3", "bomRef": "pkg:pypi/acorn@8.11.3"}
        ),
        dict(
            finding, location={"purl": "pkg:pypi/acorn@8.14.1", "bomRef": "pkg:pypi/acorn@8.14.1"}
        ),
    ]
    records = adapter.extract(report, source="audit.json", producer_version="13.9.0").records
    assert len(records) == 2
    findings = findings_from_cdx_audit_records(records)
    assert len(findings) == 1
    assert findings[0].components == ["pkg:pypi/acorn@8.11.3", "pkg:pypi/acorn@8.14.1"]
