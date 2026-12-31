"""The certificates the algorithm tables cannot assess (cdxgen#5089).

cdxgen's migration view puts a certificate under ``ca`` (and ``resign``)
only when its signature OID is in its classical signature table; a
certificate whose signature OID no table knows, or that states no signature,
goes to the ``unassessed`` group instead. dep-scan classifies with copies of
those OID tables, and the parity test here fails when cdxgen's tables move.
"""

import json
import os
import re
import shutil
import subprocess

import pytest
from analysis_lib.findings import crypto_oids
from analysis_lib.findings.crypto_actions import (
    ACTION_IDS,
    actions_for_asset,
    primary_action,
)

from depscan.lib import crypto_view
from test.test_crypto_rows import _cdxgen_groups, _view_names

READINESS = os.path.join(os.path.dirname(__file__), "data", "crypto-pq-readiness")

RSA_SHA256 = "1.2.840.113549.1.1.11"
ML_DSA_65 = "2.16.840.1.101.3.4.3.18"
RSA_KEY = "1.2.840.113549.1.1.1"
ML_DSA_65_KEY = ML_DSA_65
ID_ALG_UNSIGNED = "1.3.6.1.5.5.7.6.36"
ID_ALG_MTC_PROOF = "1.3.6.1.5.5.7.6.99"


def _certificate(signature=None, key=None, not_after="2040-01-01T00:00:00Z"):
    facts = {"kind": "certificate", "notValidAfter": not_after}
    if signature is not None:
        facts["cdx:crypto:signatureAlgorithmOid"] = signature
    if key is not None:
        facts["cdx:crypto:publicKeyAlgorithmOid"] = key
    return facts


def test_seven_actions_end_with_the_unassessed_group():
    assert ACTION_IDS == ("inventory", "tls", "ca", "resign", "update", "triage", "unassessed")


def test_a_classical_signature_sits_under_ca_and_resign():
    assert actions_for_asset(_certificate(RSA_SHA256, RSA_KEY)) == [
        "inventory",
        "ca",
        "resign",
    ]


@pytest.mark.parametrize(
    ("not_after", "is_due"),
    [
        ("2028-12-31T23:59:59Z", False),
        ("2028-12-31", False),
        ("2029-01-01T00:00:00Z", True),
        ("2029-01-01T01:00:00+02:00", False),
        ("2028-06-01T00:00:00", True),
        ("soon", True),
        ("", True),
    ],
)
def test_a_classical_certificate_is_due_when_it_outlives_2028(not_after, is_due):
    facts = _certificate(RSA_SHA256, RSA_KEY, not_after=not_after)
    assert ("resign" in actions_for_asset(facts)) is is_due


def test_a_padded_signature_oid_reads_as_the_oid_it_spells():
    assert "ca" in actions_for_asset(_certificate("1.2.840.113549.01.1.11", RSA_KEY))


def test_a_post_quantum_signature_over_a_classical_key_is_rekeyed_under_ca_only():
    actions = actions_for_asset(_certificate(ML_DSA_65, RSA_KEY))
    assert actions == ["inventory", "ca"]
    assert primary_action(_certificate(ML_DSA_65, RSA_KEY)) == "ca"


def test_a_post_quantum_signature_over_a_post_quantum_key_needs_nothing():
    assert actions_for_asset(_certificate(ML_DSA_65, ML_DSA_65_KEY)) == ["inventory"]


def test_a_post_quantum_signature_with_no_key_oid_needs_nothing():
    assert actions_for_asset(_certificate(ML_DSA_65)) == ["inventory"]


@pytest.mark.parametrize(
    "signature",
    [ID_ALG_MTC_PROOF, "1.2.3.4.5.6.7", ID_ALG_UNSIGNED, "1.3.6.1.5.5.7.6.2", None, ""],
    ids=["unknown-mtc", "unknown", "id-alg-unsigned", "id-alg-noSignature", "no-oid", "blank"],
)
def test_a_signature_no_table_classifies_or_none_is_unassessed(signature):
    facts = _certificate(signature, RSA_KEY)
    assert actions_for_asset(facts) == ["inventory", "unassessed"]
    assert primary_action(facts) == "unassessed"


def test_a_non_certificate_never_sits_under_unassessed():
    assert "unassessed" not in actions_for_asset({"kind": "algorithm"})


# --- the same placement as cdxgen's migration view, on recorded CBOMs ---------------------


def _cdxgen_root():
    cdxgen = shutil.which("cdxgen")
    node = shutil.which("node")
    if not cdxgen or not node:
        pytest.skip("node or cdxgen is not installed; its tables cannot be read")
    root = os.path.dirname(os.path.dirname(os.path.realpath(cdxgen)))
    if not os.path.isfile(os.path.join(root, "lib", "inventory", "cryptoIdentity.js")):
        pytest.skip(f"the installed cdxgen carries no cryptoIdentity.js under {root}")
    return node, root


def _view_certificate_actions(document):
    view = crypto_view.view([], [], None, documents=[document])
    return {
        row["name"]: row["actions"]
        for action in view["actions"]
        for row in action["items"]
        if row.get("kind") == "certificate"
    }


def test_the_reported_merkle_tree_and_unsigned_certificates_are_unassessed():
    path = os.path.join(READINESS, "mtc-reported", "mtc-reported.cbom.json")
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    placed = _view_certificate_actions(document)
    assert len(placed) == 2
    for name, actions in placed.items():
        assert "unassessed" in actions, name
        assert "ca" not in actions and "resign" not in actions, name


@pytest.mark.parametrize("name", ["mtc-reported", "pq-certificate", "keys-files"])
def test_the_certificate_groups_are_cdxgens_on_recorded_cboms(name):
    """The ca, resign and unassessed groups hold the same certificates as
    cdxgen's own view of the same CBOM (the inventory group is compared with
    the whole inventory in test_crypto_rows.py)."""
    path = os.path.join(READINESS, name, f"{name}.cbom.json")
    expected = _cdxgen_groups(path)
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    got = _view_names(crypto_view.view([], [], None, documents=[document]))
    for action in ("ca", "resign", "unassessed"):
        assert got[action] == expected[action], action


def _derived_document():
    """Certificates that state no OID property: the signature and public key
    OIDs come from the algorithm and public key assets they reference."""

    def algorithm(name, oid):
        return {
            "type": "cryptographic-asset",
            "name": name,
            "bom-ref": f"algorithm/{name}",
            "cryptoProperties": {"assetType": "algorithm", "oid": oid},
        }

    def key(name, algorithm_ref, oid):
        return {
            "type": "cryptographic-asset",
            "name": name,
            "bom-ref": f"key/{name}",
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "oid": oid,
                "relatedCryptoMaterialProperties": {
                    "type": "public-key",
                    "algorithmRef": algorithm_ref,
                },
            },
        }

    def certificate(name, signature_ref, key_ref):
        return {
            "type": "cryptographic-asset",
            "name": name,
            "bom-ref": f"certificate/{name}",
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {
                    "notValidAfter": "2040-01-01T00:00:00Z",
                    "relatedCryptographicAssets": [
                        {"type": "algorithm", "ref": signature_ref},
                        {"type": "publicKey", "ref": key_ref},
                    ],
                },
            },
        }

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "components": [
            algorithm("sha256WithRSA", RSA_SHA256),
            algorithm("ML-DSA-65", ML_DSA_65),
            algorithm("rsaEncryption", RSA_KEY),
            key("rsa-key", "algorithm/rsaEncryption", RSA_KEY),
            key("pq-key", "algorithm/ML-DSA-65", ML_DSA_65_KEY),
            certificate("classical", "algorithm/sha256WithRSA", "key/rsa-key"),
            certificate("rekey", "algorithm/ML-DSA-65", "key/rsa-key"),
            certificate("all-pq", "algorithm/ML-DSA-65", "key/pq-key"),
            certificate("no-signature", "algorithm/missing", "key/rsa-key"),
        ],
        "dependencies": [],
    }


def test_the_oids_are_derived_through_the_referenced_assets(tmp_path):
    document = _derived_document()
    placed = _view_certificate_actions(document)
    assert placed == {
        "classical": ["inventory", "ca", "resign"],
        "rekey": ["inventory", "ca"],
        "all-pq": ["inventory"],
        "no-signature": ["inventory", "unassessed"],
    }
    path = tmp_path / "derived.cbom.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    expected = _cdxgen_groups(str(path))
    got = _view_names(crypto_view.view([], [], None, documents=[document]))
    # Key material joins resign through the class property cdxgen derives
    # from the OID, which this hand-built document does not carry, so only
    # the certificates are compared.
    certificates = set(placed)
    for action in ("ca", "resign", "unassessed"):
        assert got[action] & certificates == expected[action] & certificates, action
    assert got["unassessed"] == expected["unassessed"]


# --- the copied OID tables equal cdxgen's ------------------------------------------------------

_PARITY_SCRIPT = """
import fs from "node:fs";
import { pathToFileURL } from "node:url";
const [module, oidFile] = process.argv.slice(-2);
const m = await import(pathToFileURL(module).href);
const oids = JSON.parse(fs.readFileSync(oidFile, "utf8"));
const out = {};
for (const oid of oids) {
  out[oid] = [
    m.isClassicalSignatureAlgorithmOid(oid),
    m.isNoSignatureAlgorithmOid(oid),
    m.isClassicalKeyAlgorithmOid(oid),
    m.isPostQuantumAlgorithmOid(oid),
  ];
}
console.log(JSON.stringify(out));
"""

_OID = re.compile(r"\b[0-2](?:\.[0-9]+){4,}\b")


def test_the_copied_oid_tables_equal_cdxgens(tmp_path):
    """Every OID either side lists (the literals of cryptoIdentity.js, the
    post-quantum table and dep-scan's copies) is classified the same way by
    cdxgen's predicates and by dep-scan's sets."""
    node, root = _cdxgen_root()
    module = os.path.join(root, "lib", "inventory", "cryptoIdentity.js")
    with open(module, encoding="utf-8") as handle:
        universe = set(_OID.findall(handle.read()))
    with open(os.path.join(root, "data", "crypto-pq-algorithms.json"), encoding="utf-8") as handle:
        universe |= {entry["oid"] for entry in json.load(handle)["algorithms"]}
    ours = (
        crypto_oids.CLASSICAL_SIGNATURE_OIDS,
        crypto_oids.NO_SIGNATURE_OIDS,
        crypto_oids.CLASSICAL_KEY_OIDS,
        crypto_oids.POST_QUANTUM_OIDS,
    )
    for table in ours:
        universe |= set(table)
    universe.add(ID_ALG_MTC_PROOF)
    oid_file = tmp_path / "oids.json"
    oid_file.write_text(json.dumps(sorted(universe)), encoding="utf-8")
    done = subprocess.run(
        [node, "--input-type=module", "-e", _PARITY_SCRIPT, module, str(oid_file)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    theirs = json.loads(done.stdout)
    differing = {
        oid: (theirs[oid], [oid in table for table in ours])
        for oid in sorted(universe)
        if theirs[oid] != [oid in table for table in ours]
    }
    assert not differing, f"cdxgen and dep-scan classify these OIDs differently: {differing}"
    assert any(flags[0] for flags in theirs.values()) and any(
        flags[3] for flags in theirs.values()
    )


def test_the_post_quantum_table_is_cdxgens_whole_table():
    _node, root = _cdxgen_root()
    with open(os.path.join(root, "data", "crypto-pq-algorithms.json"), encoding="utf-8") as handle:
        table = {entry["oid"] for entry in json.load(handle)["algorithms"]}
    assert crypto_oids.POST_QUANTUM_OIDS == table
