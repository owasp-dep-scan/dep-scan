"""Tests for assets: findings and evidence about subjects that are not
packages, their identities, and the privacy rule the identities follow."""

import json

import pytest

from analysis_lib.findings.assets import (
    ASSET_TYPES,
    asset_from_bom_ref,
    fingerprint_symbol,
    identity_fields,
    make_asset,
)
from analysis_lib.findings.fingerprint import finding_fingerprint
from analysis_lib.findings.model import Asset, Coverage, Finding, Producer
from analysis_lib.findings.schemas import validate


def test_every_type_builds_and_validates_on_a_finding():
    """Each type the decision lists can be the subject of a finding: the
    asset validates on the finding schema and the finding round-trips
    through the model."""
    assets = [
        make_asset("crypto-asset", oid="1.2.840.113549.2.5"),
        make_asset("device", vendor="Acme", model="GX-2", **{"class": "gpu"}),
        make_asset("firmware", vendor="Acme", model="GX-2", version="1.4.1"),
        make_asset("operating-system", family="debian", name="ubuntu", version="24.04"),
        make_asset("kernel", release="6.8.0-45-generic", arch="arm64"),
        make_asset("workload", kind="Pod", namespace="web", name="api", container="proxy"),
        make_asset("service", kind="ClusterIP", namespace="web", name="api"),
        make_asset("host", id="9f2c1e77ab"),
    ]
    assert [asset.type for asset in assets] == list(ASSET_TYPES)
    for asset in assets:
        finding = Finding(
            id=finding_fingerprint("isolation", "ISO-TEST", [], assets=[asset]),
            category="isolation",
            rule="ISO-TEST",
            title=f"A finding about a {asset.type}",
            severity="medium",
            coverage=Coverage(state="assessed"),
            producer=Producer(name="dep-scan", version="7.0.0.dev0"),
            assets=[Asset(ref=asset.ref, type=asset.type, identity=asset.identity)],
        )
        document = finding.to_dict()
        validate("depscan-finding", document)
        assert Finding.from_dict(document) == finding


def test_identity_field_order_is_canonical():
    assert identity_fields("crypto-asset") == ("oid",)
    assert identity_fields("workload") == ("kind", "namespace", "name")
    assert identity_fields("host") == ("id",)


def test_optional_fields_enter_the_identity_only_when_stated():
    with_params = make_asset("crypto-asset", oid="1.3.132.0.34", params="secp256r1")
    assert with_params.identity == "oid=1.3.132.0.34;params=secp256r1"
    without = make_asset("crypto-asset", oid="1.3.132.0.34")
    assert without.identity == "oid=1.3.132.0.34"


def test_field_order_in_the_call_does_not_change_the_identity():
    first = make_asset("workload", kind="Pod", namespace="web", name="api")
    second = make_asset("workload", name="api", kind="Pod", namespace="web")
    assert first == second


@pytest.mark.parametrize(
    ("kwargs"),
    [
        {"vendor": "Acme", "model": "GX-2", "class": "gpu", "serial": "SN-12345"},
        {"vendor": "Acme", "model": "GX-2", "class": "gpu", "hostname": "node-7"},
        {"vendor": "Acme", "model": "GX-2", "class": "gpu", "user": "alice"},
        {"vendor": "Acme", "model": "GX-2", "class": "gpu", "username": "alice"},
        {"vendor": "Acme", "model": "GX-2", "class": "gpu", "ip": "10.0.0.7"},
    ],
)
def test_an_identity_never_carries_a_serial_a_hostname_or_a_user(kwargs):
    with pytest.raises(ValueError, match="may not carry"):
        make_asset("device", **kwargs)


def test_unknown_and_empty_fields_are_refused():
    with pytest.raises(ValueError, match="unknown identity fields"):
        make_asset("kernel", release="6.8.0", arch="arm64", firmware="x")
    with pytest.raises(ValueError, match="needs arch"):
        make_asset("kernel", release="6.8.0")
    with pytest.raises(ValueError, match="non-empty"):
        make_asset("kernel", release="  ", arch="arm64")
    with pytest.raises(ValueError, match="unknown asset type"):
        make_asset("algorithm")


def test_a_crypto_bom_ref_builds_an_asset_whose_identity_is_the_oid():
    asset = asset_from_bom_ref("crypto/algorithm/md5@1.2.840.113549.2.5")
    assert asset is not None
    assert asset.type == "crypto-asset"
    assert asset.identity == "oid=1.2.840.113549.2.5"
    assert asset.ref == "crypto/algorithm/md5@1.2.840.113549.2.5"
    # A name that carries a machine name or a user name is spelling: the
    # identity is the OID and nothing else.
    asset = asset_from_bom_ref("crypto/algorithm/md5-on-node7-for-alice@1.2.840.113549.2.5")
    assert asset is not None
    assert "node7" not in asset.identity and "alice" not in asset.identity


def test_a_bom_ref_with_a_parameter_set_tail_builds_an_asset():
    """The shapes cdxgen master spells for an algorithm with parameters:
    the OID in the bom-ref tail, the parameter set after it, separated by
    a hyphen. These refs are cut verbatim from a container BOM cdxgen
    13.10.0 recorded of python:3.14-alpine, whose 548 components carry 250
    crypto assets."""
    asset = asset_from_bom_ref("crypto/algorithm/EC-P256@1.2.840.10045.2.1-P256")
    assert asset is not None
    assert asset.identity == "oid=1.2.840.10045.2.1;params=P256"
    asset = asset_from_bom_ref("crypto/algorithm/RSA-2048@1.2.840.113549.1.1.1-2048")
    assert asset is not None
    assert asset.identity == "oid=1.2.840.113549.1.1.1;params=2048"
    # A related-crypto-material ref carries a hash, not an OID: no asset.
    assert asset_from_bom_ref(
        "crypto/related-crypto-material/public-key/"
        "%2Fetc%2Fapk%2Fkeys%2Falpine-devel%40lists.alpinelinux.org-58199dcc.rsa.pub"
        "@sha256:73867d92083f2f8ab899a26ccda7ef63dfaa0032a938620eda605558958a8041"
    ) is None


def test_a_bom_ref_without_an_oid_tail_builds_no_asset():
    for ref in ("file:/usr/bin/su", "urn:uuid:0d9f3c2a-1b4e-4f6a-9c8d-2e7f1a0b3c4d",
                "crypto/certificate/store@not-an-oid", "crypto/algorithm/md5"):
        assert asset_from_bom_ref(ref) is None, ref


def test_the_fingerprint_uses_the_identity_across_bom_refs():
    first = make_asset("workload", kind="Pod", namespace="web", name="api",
                       ref="workload/web/api")
    second = make_asset("workload", kind="Pod", namespace="web", name="api",
                        ref="urn:uuid:2222dddd-1b4e-4f6a-9c8d-2e7f1a0b3c4d")
    base = finding_fingerprint("isolation", "ISO-1", [], assets=[first])
    assert finding_fingerprint("isolation", "ISO-1", [], assets=[second]) == base
    assert fingerprint_symbol(first).startswith("asset/workload/")
    assert "workload/web/api" not in fingerprint_symbol(first)


def test_the_evidence_subject_carries_assets():
    """A record about a crypto asset names the asset in its subject, and the
    subject validates against the evidence schema."""
    from analysis_lib.evidence import (
        Evidence,
        EvidenceAsset,
        EvidenceLocation,
        EvidenceProducer,
        EvidenceSubject,
    )
    from analysis_lib.evidence.store import canonical_record as canonical_bytes

    record = Evidence(
        schema_version="1",
        id="ev-" + "a" * 16,
        producer=EvidenceProducer(name="cdx-audit", version="13.10.0", report_schema_version="1"),
        kind="annotation",
        polarity="negative",
        subject=EvidenceSubject(
            component_ref="crypto/algorithm/md5@1.2.840.113549.2.5",
            assets=[
                EvidenceAsset(
                    type="crypto-asset",
                    identity="oid=1.2.840.113549.2.5",
                    ref="crypto/algorithm/md5@1.2.840.113549.2.5",
                )
            ],
        ),
        source="audit.json",
        locations=[EvidenceLocation(file="audit.json")],
        caveats=[],
        discriminator="asset-test",
    )
    document = json.loads(canonical_bytes(record))
    from analysis_lib.findings.schemas import validation_errors

    errors = validation_errors("depscan-evidence", document)
    assert not errors, [str(error.message) for error in errors]
    roundtripped = Evidence.from_dict(document)
    assert roundtripped.subject.assets
    assert roundtripped.subject.assets[0].identity == "oid=1.2.840.113549.2.5"


def test_an_hbom_like_fixture_leaks_no_identity(tmp_path):
    """A BOM in the hardware-BOM style, whose components carry a serial
    number, a hostname and a user name beside their identities, feeds the
    cdx-audit path: what dep-scan itself writes, the record's subject asset,
    the finding's asset and every fingerprint, carries none of the three."""
    from analysis_lib.evidence.adapters import cdx_audit as adapter
    from analysis_lib.findings.cdx_audit_convert import findings_from_cdx_audit_records

    serial, hostname, user = "SN-ACME-000123", "node-7.corp.example", "alice"
    report = {
        "auditMode": "direct",
        "version": "1",
        "tool": {"name": "cdx-audit"},
        "results": [
            {
                "bomFormat": "CycloneDX",
                "findings": [
                    {
                        "ruleId": "CBS-001",
                        "name": "Broken hash function",
                        "category": "cbom-security",
                        "severity": "high",
                        "message": f"md5 used on {hostname} by {user} ({serial})",
                        "location": {"bomRef": "crypto/algorithm/md5@1.2.840.113549.2.5"},
                    }
                ],
            }
        ],
        "summary": {},
    }
    result = adapter.extract(report, source="audit.json", producer_version="13.10.0")
    assert result.status == "completed"
    findings = findings_from_cdx_audit_records(result.records)
    assert len(findings) == 1
    finding = findings[0]
    # The producer's own message is kept as it gave it; the text sits in a
    # property that quotes the audit, exactly as the audit wrote it.
    assert any(p.name == "cdx-audit:message" for p in finding.properties or [])
    # What dep-scan derives names the asset and nothing else.
    assert finding.assets
    assert finding.assets[0].identity == "oid=1.2.840.113549.2.5"
    derived = json.dumps(finding.to_dict()["assets"])
    assert serial not in derived and hostname not in derived and user not in derived
    for record in result.records:
        subject = json.dumps(record.subject.to_dict())
        assert serial not in subject and hostname not in subject and user not in subject
    assert serial not in finding.id and hostname not in finding.id and user not in finding.id
