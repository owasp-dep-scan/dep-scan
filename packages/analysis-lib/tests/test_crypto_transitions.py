"""The dates by which classical certificates are due. The expected values are
what cdxgen's ``transitionValidityCutoff`` gives for the same components."""

import pytest

from analysis_lib.findings.crypto_transitions import (
    DEFAULT_CUTOFF,
    DISALLOWED_CUTOFF,
    SHORT_CURVE_CUTOFF,
    CertificateCutoffs,
)

RSA, EC, ECDSA_SHA256 = "1.2.840.113549.1.1.1", "1.2.840.10045.2.1", "1.2.840.10045.4.3.2"


def _asset(ref, kind, name="", oid="", properties=(), **details):
    group = {
        "algorithm": "algorithmProperties",
        "related-crypto-material": "relatedCryptoMaterialProperties",
        "certificate": "certificateProperties",
    }[kind]
    return {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": name,
        "cryptoProperties": {"assetType": kind, "oid": oid, group: details},
        "properties": [{"name": key, "value": value} for key, value in properties],
    }


def _key(ref, algorithm, size=None):
    related = [{"type": "algorithm", "ref": algorithm}]
    return _asset(
        ref, "related-crypto-material", "key", size=size, relatedCryptographicAssets=related
    )


def _certificate(ref, key="", **details):
    related = [{"type": "publicKey", "ref": key}]
    return _asset(ref, "certificate", ref, relatedCryptographicAssets=related, **details)


def _cutoff(certificate, *others, dependencies=(), facts=None):
    by_ref = {asset["bom-ref"]: asset for asset in (certificate, *others)}
    return CertificateCutoffs(by_ref, list(dependencies)).cutoff(certificate, facts or {})


@pytest.mark.parametrize(
    ("name", "oid", "curve", "size", "expected"),
    [
        ("RSA-2048", RSA, "", None, DEFAULT_CUTOFF),
        ("RSA-1024", RSA, "", None, DISALLOWED_CUTOFF),
        ("RSA", RSA, "", 1024, DISALLOWED_CUTOFF),
        ("RSA-1024", RSA, "", 4096, DEFAULT_CUTOFF),
        ("ECDSA-P256", EC, "nist/P-256", None, SHORT_CURVE_CUTOFF),
        ("ECDSA-P384", EC, "nist/P-384", None, DEFAULT_CUTOFF),
        ("EC", EC, "secg/secp256k1", None, SHORT_CURVE_CUTOFF),
        ("EC", EC, "brainpool/brainpoolP320r1", None, SHORT_CURVE_CUTOFF),
        ("EC", EC, "", 256, SHORT_CURVE_CUTOFF),
        ("EC", EC, "", 192, DISALLOWED_CUTOFF),
        ("EC", EC, "", None, DEFAULT_CUTOFF),
        ("ECDSA-256", EC, "", None, SHORT_CURVE_CUTOFF),
        ("ECDSA-256", ECDSA_SHA256, "", None, DEFAULT_CUTOFF),
        ("ECDSA-SHA256", ECDSA_SHA256, "", None, DEFAULT_CUTOFF),
        ("ssh-ed25519", "", "", None, SHORT_CURVE_CUTOFF),
        ("Ed448", "1.3.101.113", "", None, DEFAULT_CUTOFF),
        ("DSA", "1.2.840.10040.4.1", "", 2048, DISALLOWED_CUTOFF),
        ("FFDH-modp24", "1.2.840.113549.1.3.1", "", 2048, DISALLOWED_CUTOFF),
    ],
)
def test_the_key_of_a_certificate_sets_the_date(name, oid, curve, size, expected):
    algorithm = _asset("alg", "algorithm", name, oid, ellipticCurve=curve)
    assert _cutoff(_certificate("cert", "key"), algorithm, _key("key", "alg", size)) == expected


def test_the_key_of_the_issuer_counts_as_well():
    algorithms = [
        _asset("rsa", "algorithm", "RSA-2048", RSA),
        _asset("p256", "algorithm", "P-256"),
    ]
    keys = [_key("rsa-key", "rsa"), _key("ca-key@spki-sha256:abc", "p256")]
    leaf = _certificate("leaf", "rsa-key", issuerName="CN=ca")
    issuer = _certificate("ca", "ca-key@spki-sha256:abc", subjectName="CN=ca")
    stranger = _certificate("ca", "ca-key@spki-sha256:abc", subjectName="CN=other")
    edge = [{"ref": "leaf", "dependsOn": ["ca"]}]
    assert _cutoff(leaf, issuer, *algorithms, *keys) == DEFAULT_CUTOFF
    assert _cutoff(leaf, issuer, *algorithms, *keys, dependencies=edge) == SHORT_CURVE_CUTOFF
    assert _cutoff(leaf, stranger, *algorithms, *keys, dependencies=edge) == DEFAULT_CUTOFF
    by_digest = {"cdx:crypto:issuerSpkiSha256": "abc"}
    assert _cutoff(leaf, *algorithms, *keys, facts=by_digest) == SHORT_CURVE_CUTOFF


def test_oids_alone_and_malformed_documents():
    certificate = _certificate("cert")
    for name in ("cdx:crypto:publicKeyAlgorithmOid", "cdx:crypto:signatureAlgorithmOid"):
        assert _cutoff(certificate, facts={name: "1.3.101.112"}) == SHORT_CURVE_CUTOFF
        assert _cutoff(certificate, facts={name: "1.2.840.113549.1.1.5"}) == DEFAULT_CUTOFF
    broken = {"bom-ref": "cert", "cryptoProperties": {"certificateProperties": ["x"]}}
    dependencies = [None, {"ref": "cert", "dependsOn": [None, 4, "gone"]}]
    assert _cutoff(broken, dependencies=dependencies) == DEFAULT_CUTOFF
