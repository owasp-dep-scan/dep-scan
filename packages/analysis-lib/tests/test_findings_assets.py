"""Tests for assets: findings and evidence about subjects that are not
packages, their identities, and the privacy rule the identities follow."""

import json

import pytest

from analysis_lib.findings import assets as assets_lib
from analysis_lib.findings.assets import (
    ASSET_TYPES,
    asset_from_bom_ref,
    asset_from_component,
    asset_handle,
    asset_matches,
    fingerprint_symbol,
    identity_fields,
    make_asset,
    parse_identity,
)
from analysis_lib.findings.fingerprint import finding_fingerprint
from analysis_lib.findings.model import Asset, Coverage, Finding, Isolation, Producer
from analysis_lib.findings.schemas import load_schema, validate, validation_errors

HOST_ID = "9f2c1e77ab" * 4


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
        make_asset("model", name="pkg:huggingface/distilbert/distilbert-base-uncased"),
        make_asset("dataset", name="pkg:huggingface/datasets/imdb"),
        make_asset("mcp-server", name="remote-tools"),
        make_asset("agent-config", name=".claude/settings.json"),
        make_asset("host", id=HOST_ID),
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
            isolation=Isolation(boundary="container-host", kind="configuration"),
        )
        document = finding.to_dict()
        validate("depscan-finding", document)
        assert Finding.from_dict(document) == finding


def test_the_asset_types_are_the_schemas():
    """The Python tuple, the builder's field table and the finding schema
    name the same types in the same order; the evidence schema refers to
    the finding schema's definition."""
    enum = load_schema("finding")["$defs"]["asset"]["properties"]["type"]["enum"]
    assert list(ASSET_TYPES) == enum
    assert list(assets_lib._IDENTITY_FIELDS) == enum


@pytest.mark.parametrize(
    "value", ["node-7.corp.example", "NODE7", "9f2c1e77ab", "9F2C1E77AB" * 4, "id-" + "a" * 40]
)
def test_a_host_identity_is_a_hash(value):
    with pytest.raises(ValueError, match="salted hash"):
        make_asset("host", id=value)
    document = {"type": "host", "identity": f"id={value}"}
    assert validation_errors("depscan-finding", _finding_with(document))


def test_a_hashed_host_identity_validates():
    asset = make_asset("host", id=HOST_ID)
    assert not validation_errors("depscan-finding", _finding_with(asset.to_dict()))


@pytest.mark.parametrize("value", ["web;name=x", "a=b", "api,web", "line\nbreak"])
def test_an_identity_value_refuses_the_separators(value):
    with pytest.raises(ValueError, match="may not carry"):
        make_asset("workload", kind="Pod", namespace="web", name=value)
    if ";" in value:
        # The schema reads "name=web;name=x" as one more field; only the
        # builder, which knows the type's fields, can refuse it.
        return
    document = {"type": "workload", "identity": f"kind=Pod;namespace=web;name={value}"}
    assert validation_errors("depscan-finding", _finding_with(document))


@pytest.mark.parametrize("value", ["SN-ACME-000123", "S/N: 0042", "serial 7", "Serial No. 88"])
def test_a_value_that_reads_as_a_serial_is_refused(value):
    with pytest.raises(ValueError, match="serial number"):
        make_asset("device", vendor="Acme", model=value, **{"class": "gpu"})


@pytest.mark.parametrize("value", ["SN750", "WD Black SN750", "serial-port"])
def test_a_model_name_that_starts_like_a_serial_marker_is_kept(value):
    assert make_asset("device", vendor="Acme", model=value, **{"class": "gpu"})


def test_parse_identity_reads_back_what_make_asset_writes():
    asset = make_asset("workload", kind="Pod", namespace="web", name="api", container="proxy")
    assert parse_identity("workload", asset.identity) == asset
    with pytest.raises(ValueError, match="canonical"):
        parse_identity("workload", "name=api;kind=Pod;namespace=web")
    with pytest.raises(ValueError, match="key=value"):
        parse_identity("workload", "kind=Pod;kind=Job;namespace=web;name=api")


def test_type_and_identity_together_name_an_asset():
    """A workload and a service may spell one identity: the handle and the
    fingerprint symbol keep them apart, a bare identity matches both."""
    workload = make_asset("workload", kind="Pod", namespace="web", name="api", ref="w")
    service = make_asset("service", kind="Pod", namespace="web", name="api", ref="s")
    assert workload.identity == service.identity
    handle = asset_handle(workload.type, workload.identity)
    assert handle == "workload/kind=Pod;namespace=web;name=api"
    assert asset_matches(workload, handle)
    assert not asset_matches(service, handle)
    assert asset_matches(service.to_dict(), "asset/service/" + service.identity)
    assert not asset_matches(workload.to_dict(), "asset/service/" + service.identity)
    assert asset_matches(workload, workload.identity) and asset_matches(service, service.identity)
    assert asset_matches(workload, "w") and not asset_matches(service, "w")
    assert finding_fingerprint("isolation", "ISO-1", [], assets=[workload]) != finding_fingerprint(
        "isolation", "ISO-1", [], assets=[service]
    )


@pytest.mark.parametrize(
    ("ref", "identity"),
    [
        (
            "crypto/algorithm/ML-KEM-768@2.16.840.1.101.3.4.4.2#OQS_KEM_encaps",
            "oid=2.16.840.1.101.3.4.4.2",
        ),
        (
            "crypto/algorithm/EC-P256@1.2.840.10045.2.1-P256#EVP_PKEY_derive",
            "oid=1.2.840.10045.2.1;params=P256",
        ),
        ("crypto/algorithm/ML-KEM-768@2.16.840.1.101.3.4.4.2", "oid=2.16.840.1.101.3.4.4.2"),
        ("crypto/algorithm/EC-P256@1.2.840.10045.2.1-P256", "oid=1.2.840.10045.2.1;params=P256"),
    ],
)
def test_a_function_suffix_on_a_bom_ref_is_no_part_of_the_identity(ref, identity):
    """cdxgen's scalasem spells a native binding's algorithm with the C
    function after a ``#``; the identity is the same as without it, and the
    ref keeps the producer's spelling."""
    asset = asset_from_bom_ref(ref)
    assert asset is not None
    assert asset.identity == identity
    assert asset.ref == ref


def test_an_algorithm_component_builds_its_asset():
    component = {
        "type": "cryptographic-asset",
        "bom-ref": "urn:uuid:7c3e6f0a-1b4e-4f6a-9c8d-2e7f1a0b3c4d",
        "name": "ECDSA",
        "cryptoProperties": {
            "assetType": "algorithm",
            "oid": "1.2.840.10045.2.1",
            "algorithmProperties": {"parameterSetIdentifier": "P256"},
        },
    }
    asset = asset_from_component(component)
    assert asset is not None and asset.identity == "oid=1.2.840.10045.2.1;params=P256"
    assert asset.ref is None


def test_a_device_component_builds_its_asset_from_vendor_model_and_class():
    component = {
        "type": "device",
        "bom-ref": "urn:cdxgen:component:device:gpu:GX-2:1.4.1",
        "name": "GX-2",
        "manufacturer": {"name": "Acme"},
        "properties": [
            {"name": "cdx:hbom:hardwareClass", "value": "gpu"},
            {"name": "cdx:hbom:serialNumber", "value": "SN-ACME-000123"},
            {"name": "cdx:hbom:macAddress", "value": "00:1b:21:3a:4f:5c"},
        ],
    }
    asset = asset_from_component(component)
    assert asset is not None
    assert asset.identity == "vendor=Acme;model=GX-2;class=gpu"
    # A device without a class, or whose model is its serial, builds none.
    assert asset_from_component({**component, "properties": []}) is None
    assert asset_from_component({**component, "name": "SN-ACME-000123"}) is None


def _finding_with(asset_document):
    return {
        "id": "dsf1:" + "a" * 64,
        "category": "isolation",
        "rule": "ISO-TEST",
        "title": "A finding about an asset",
        "severity": "medium",
        "assets": [asset_document],
        "isolation": {"boundary": "container-host", "kind": "configuration"},
        "coverage": {"state": "assessed"},
        "producer": {"name": "dep-scan", "version": "7.0.0.dev0"},
    }


def test_identity_field_order_is_canonical():
    # A crypto asset carries no required field: an algorithm names its oid, a
    # certificate its fingerprint, and the shapes with neither their kind.
    assert identity_fields("crypto-asset") == ()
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
    # A related-crypto-material ref is keyed by its SPKI hash: the hash is
    # the identity's fingerprint, and the path in the name never enters it.
    asset = asset_from_bom_ref(
        "crypto/related-crypto-material/public-key/"
        "%2Fetc%2Fapk%2Fkeys%2Falpine-devel%40lists.alpinelinux.org-58199dcc.rsa.pub"
        "@sha256:73867d92083f2f8ab899a26ccda7ef63dfaa0032a938620eda605558958a8041"
    )
    assert asset is not None
    assert asset.identity == (
        "fingerprint=sha256:73867d92083f2f8ab899a26ccda7ef63dfaa0032a938620eda605558958a8041;"
        "kind=public-key"
    )


def test_a_bom_ref_without_an_oid_tail_builds_no_asset():
    for ref in (
        "file:/usr/bin/su",
        "urn:uuid:0d9f3c2a-1b4e-4f6a-9c8d-2e7f1a0b3c4d",
        "crypto/algorithm/md5",
    ):
        assert asset_from_bom_ref(ref) is None, ref


def test_material_and_protocol_refs_build_kind_identities():
    """A key material without a hash tail carries its kind and the digest of
    its path, so two keys are two assets; a protocol carries its kind and
    its folded name; a certificate without a hash tail is no stable
    identity and builds no asset."""
    server = asset_from_bom_ref("crypto/related-crypto-material/private-key/%2Fcerts%2Fserver.key")
    other = asset_from_bom_ref("crypto/related-crypto-material/private-key/%2Fcerts%2Fclient.key")
    assert server is not None and other is not None
    assert server.identity.startswith("kind=private-key;name=path-")
    assert server.identity != other.identity
    assert "server" not in server.identity, "the path is hashed, never spelled"
    tls = asset_from_bom_ref("crypto/protocol/TLS@tls")
    ssh = asset_from_bom_ref("crypto/protocol/SSH@ssh")
    assert tls is not None and ssh is not None
    assert tls.identity == "kind=protocol;name=tls"
    assert ssh.identity != tls.identity
    assert asset_from_bom_ref("crypto/certificate/store@not-an-oid") is None
    assert asset_from_bom_ref("crypto/related-crypto-material/wrench/x") is None


def test_a_key_component_ref_names_its_kind_and_spki_hash():
    """cdxgen's ref for the public key of a certificate, as the go and js
    recordings carry it."""
    digest = "8b51728ad30b32f09b2d2438ab737aea912bdaf8d5f6c6948a77943e45746a6c"
    asset = asset_from_bom_ref(f"crypto/public-key/RSA-2048@spki-sha256:{digest}")
    assert asset is not None
    assert asset.identity == f"fingerprint=spki-sha256:{digest};kind=public-key"


def test_a_key_materials_path_digest_ignores_the_home_directory():
    """The same key under two users' home directories is one identity, and
    neither user name is in it."""
    alice = asset_from_bom_ref(
        "crypto/related-crypto-material/private-key/%2Fhome%2Falice%2F.ssh%2Fid_rsa"
    )
    bob = asset_from_bom_ref(
        "crypto/related-crypto-material/private-key/%2Fhome%2Fbob%2F.ssh%2Fid_rsa"
    )
    assert alice is not None and bob is not None
    assert alice.identity == bob.identity
    assert "alice" not in alice.identity and "bob" not in bob.identity


def test_the_fingerprint_uses_the_identity_across_bom_refs():
    first = make_asset("workload", kind="Pod", namespace="web", name="api", ref="workload/web/api")
    second = make_asset(
        "workload",
        kind="Pod",
        namespace="web",
        name="api",
        ref="urn:uuid:2222dddd-1b4e-4f6a-9c8d-2e7f1a0b3c4d",
    )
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


SERIAL, HOSTNAME, USER = "SN-ACME-000123", "node-7.corp.example", "alice"


def _hbom_report(serial_number):
    """A direct cdx-audit report over a hardware and host BOM in the shape
    cdxgen writes: each finding carries its rule's message, location,
    evidence object and the matched component (``_match``). The GPU, the
    kernel and the workload are spelled with a serial number, a hostname
    and a user name in their refs, names, properties and messages, the way
    a raw-identifier HBOM spells them. Two further findings cover the crypto
    packs: an algorithm component with no bom-ref, which cdx-audit locates
    by the BOM's own ``serialNumber``, and a private key under a home
    directory."""
    gpu = {
        "type": "device",
        "bom-ref": f"device/{HOSTNAME}/{SERIAL}",
        "name": "GX-2",
        "manufacturer": {"name": "Acme"},
        "properties": [
            {"name": "cdx:hbom:hardwareClass", "value": "gpu"},
            {"name": "cdx:hbom:serialNumber", "value": SERIAL},
            {"name": "cdx:hbom:macAddress", "value": "00:1b:21:3a:4f:5c"},
            {"name": "cdx:hbom:hostname", "value": HOSTNAME},
            {"name": "cdx:hbom:assignedUser", "value": USER},
        ],
    }
    kernel = {
        "type": "operating-system",
        "bom-ref": f"urn:cdxgen:host:kernel:{HOSTNAME}:6.8.0-45-generic",
        "name": HOSTNAME,
        "version": "6.8.0-45-generic",
        "properties": [{"name": "cdx:hbom:architecture", "value": "arm64"}],
    }
    workload = {
        "type": "application",
        "bom-ref": f"k8s://{HOSTNAME}/web/api/{USER}",
        "name": "api",
        "properties": [
            {"name": "cdx:k8s:nodeName", "value": HOSTNAME},
            {"name": "cdx:k8s:runAsUser", "value": USER},
        ],
    }
    algorithm = {
        "type": "cryptographic-asset",
        "name": "MD5",
        "cryptoProperties": {"assetType": "algorithm", "oid": "1.2.840.113549.2.5"},
    }
    return {
        "auditMode": "direct",
        "version": 1,
        "tool": {"name": "cdx-audit"},
        "results": [
            {
                "findings": [
                    {
                        "ruleId": "HBS-004",
                        "name": "HBOM exposes raw hardware identifiers",
                        "category": "hbom-security",
                        "severity": "medium",
                        "message": (
                            f"HBOM entry 'GX-2' on {HOSTNAME} assigned to {USER} exposes "
                            f"raw hardware identifiers ({SERIAL})"
                        ),
                        "location": {"bomRef": gpu["bom-ref"]},
                        "evidence": {
                            "identifierPolicy": "raw",
                            "serialNumber": SERIAL,
                            "deviceSerial": SERIAL,
                            "macAddress": "00:1b:21:3a:4f:5c",
                        },
                        "_match": gpu,
                    },
                    {
                        "ruleId": "HMX-003",
                        "name": "Merged host inventory has no topology links",
                        "category": "host-topology",
                        "severity": "low",
                        "message": (
                            f"Merged host inventory for '{HOSTNAME}' contains no strict "
                            "HBOM-to-OBOM topology links"
                        ),
                        "location": {"bomRef": kernel["bom-ref"]},
                        "_match": kernel,
                    },
                    {
                        "ruleId": "OBOM-LNX-020",
                        "name": "Workload runs as a named user",
                        "category": "obom-runtime",
                        "severity": "medium",
                        "message": f"Container 'api' on {HOSTNAME} runs as {USER}",
                        "location": {"bomRef": workload["bom-ref"]},
                        "evidence": {"runAsUser": USER, "nodeName": HOSTNAME},
                        "_match": workload,
                    },
                    {
                        "ruleId": "CBS-001",
                        "name": "Broken hash function",
                        "category": "cbom-security",
                        "severity": "high",
                        "message": "MD5 is used",
                        "location": {"bomRef": serial_number},
                        "_match": algorithm,
                    },
                    {
                        "ruleId": "CBS-003",
                        "name": "Private key material in the BOM",
                        "category": "cbom-security",
                        "severity": "high",
                        "message": f"Private key at /home/{USER}/.ssh/id_rsa",
                        "location": {
                            "bomRef": (
                                "crypto/related-crypto-material/private-key/"
                                f"%2Fhome%2F{USER}%2F.ssh%2Fid_rsa"
                            )
                        },
                    },
                ]
            }
        ],
        "summary": {},
    }


def _convert(serial_number, monkeypatch):
    """The records and findings of the HBOM report, with every fingerprint
    input the converter hashed."""
    from analysis_lib.evidence.adapters import cdx_audit as adapter
    from analysis_lib.findings import cdx_audit_convert

    hashed = []
    original = cdx_audit_convert.finding_fingerprint

    def spy(*args, **kwargs):
        hashed.append((args, kwargs))
        return original(*args, **kwargs)

    monkeypatch.setattr(cdx_audit_convert, "finding_fingerprint", spy)
    result = adapter.extract(
        _hbom_report(serial_number), source="audit.json", producer_version="13.10.0"
    )
    assert result.status == "completed"
    findings = cdx_audit_convert.findings_from_cdx_audit_records(result.records)
    return result.records, findings, hashed


def _payload_text(args, kwargs):
    from analysis_lib.findings.fingerprint import _canonical_payload

    return json.dumps(_canonical_payload(*args, **kwargs), ensure_ascii=False)


def test_an_hbom_fixture_leaks_no_serial_hostname_or_user(monkeypatch):
    """No serial number, hostname or user name of the HBOM fixture reaches
    a finding (any field, property or asset), an evidence record (subject,
    componentRef, attributes) or a fingerprint input."""
    from analysis_lib.evidence.store import canonical_record

    records, findings, hashed = _convert(
        "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", monkeypatch
    )
    assert len(records) == 5 and len(findings) == 5
    texts = [json.dumps(f.to_dict(), ensure_ascii=False) for f in findings]
    texts += [canonical_record(r) for r in records]
    texts += [_payload_text(args, kwargs) for args, kwargs in hashed]
    for text in texts:
        for secret in (SERIAL, HOSTNAME, USER, "00:1b:21:3a:4f:5c"):
            assert secret not in text, (secret, text)
    by_rule = {finding.rule: finding for finding in findings}
    # The GPU is a device asset with no ref; the kernel and the workload
    # build none and keep no ref.
    gpu = by_rule["HBS-004"]
    assert [a.to_dict() for a in gpu.assets or []] == [
        {"type": "device", "identity": "vendor=Acme;model=GX-2;class=gpu"}
    ]
    assert not any(p.name == "cdx-audit:bomRef" for p in gpu.properties or [])
    message = next(p.value for p in gpu.properties or [] if p.name == "cdx-audit:message")
    assert message == (
        "HBOM entry 'GX-2' on <redacted> assigned to <redacted> exposes raw hardware "
        "identifiers (<redacted>)"
    )
    assert by_rule["HMX-003"].assets is None
    assert by_rule["OBOM-LNX-020"].assets is None
    for record in records:
        if record.attributes.get("id") in ("HBS-004", "HMX-003", "OBOM-LNX-020"):
            assert record.subject.component_ref is None
            assert "bomRef" not in record.attributes and "findingRef" not in record.attributes
    # The algorithm located by the BOM's serial number is an asset from its
    # component, and the UUID is in no fingerprint input.
    assert [a.identity for a in by_rule["CBS-001"].assets or []] == ["oid=1.2.840.113549.2.5"]
    assert all("3e671687" not in _payload_text(a, k) for a, k in hashed)
    # The key under a home directory is an asset of its kind, and keeps the
    # ref with the home taken out, because the path in it is the only place
    # the material's location survives.
    key = by_rule["CBS-003"]
    home_key = asset_from_bom_ref(
        "crypto/related-crypto-material/private-key/%2Fhome%2Fx%2F.ssh%2Fid_rsa"
    )
    assert home_key is not None
    assert [a.identity for a in key.assets or []] == [home_key.identity]
    ref = next(p.value for p in key.properties or [] if p.name == "cdx-audit:bomRef")
    assert ref == "crypto/related-crypto-material/private-key/~/.ssh/id_rsa"


def test_the_hbom_fixture_keeps_its_ids_across_bom_serial_numbers(monkeypatch):
    """Two runs whose BOMs carry different serial numbers give the same
    finding ids and the same record ids."""
    first_records, first, _ = _convert(
        "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", monkeypatch
    )
    second_records, second, _ = _convert(
        "urn:uuid:9b1d2c44-7a0e-4c3b-8f55-0c1e2d3f4a5b", monkeypatch
    )
    assert [f.id for f in first] == [f.id for f in second]
    assert [r.id for r in first_records] == [r.id for r in second_records]


@pytest.mark.parametrize(
    ("kwargs", "type_"),
    [
        ({"vendor": "NVIDIA", "model": "H100", "class": "gpu"}, "device"),
        ({"release": "6.8.0-45-generic", "arch": "arm64"}, "kernel"),
    ],
)
def test_a_gpu_and_a_kernel_keep_their_id_across_bom_refs(kwargs, type_):
    first = make_asset(type_, ref="urn:cdxgen:component:device:gpu:H100:1", **kwargs)
    second = make_asset(type_, ref="urn:uuid:2222dddd-1b4e-4f6a-9c8d-2e7f1a0b3c4d", **kwargs)
    base = finding_fingerprint("isolation", "ISO-1", [], assets=[first])
    assert finding_fingerprint("isolation", "ISO-1", [], assets=[second]) == base
