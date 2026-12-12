"""The crypto stage's CBOM writer and its coverage block.

The CBOM tests build BOM documents by hand, so the value stripping and the
link filtering are checked against shapes cdxgen could produce, not
against a recorded file; the coverage tests build the run blocks the
stage records.
"""

from depscan.lib.crypto_inventory import build_cbom, coverage_block


def _crypto_component(ref, oid=None, kind="algorithm", material_value=None):
    component = {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": ref.rsplit("@", 1)[0].rsplit("/", 1)[-1],
        "cryptoProperties": {"assetType": kind},
    }
    if oid:
        component["cryptoProperties"]["oid"] = oid
    if material_value is not None:
        component["cryptoProperties"]["relatedCryptoMaterialProperties"] = {
            "type": "privateKey",
            "value": material_value,
        }
    return component


def test_the_cbom_keeps_the_crypto_assets_and_their_providers():
    document = {
        "components": [
            _crypto_component("crypto/algorithm/MD5@1.2.840.113549.2.5", oid="1.2.840.113549.2.5"),
            {
                "type": "library",
                "bom-ref": "pkg:npm/left-pad@1.3.0",
                "name": "left-pad",
                "version": "1.3.0",
                "purl": "pkg:npm/left-pad@1.3.0",
            },
        ],
        "dependencies": [
            {"ref": "crypto/algorithm/MD5@1.2.840.113549.2.5", "provides": []},
            {"ref": "pkg:npm/left-pad@1.3.0", "dependsOn": []},
        ],
    }
    cbom = build_cbom([document])
    assert cbom is not None
    assert cbom["specVersion"] == "1.7"
    refs = {c["bom-ref"] for c in cbom["components"]}
    assert refs == {"crypto/algorithm/MD5@1.2.840.113549.2.5"}
    # A dependency entry that names no crypto ref stays out.
    assert all(dep["ref"] in refs for dep in cbom.get("dependencies") or [])


def test_the_cbom_writes_no_key_material():
    secret = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCX8s4v"
    document = {
        "components": [
            _crypto_component(
                "crypto/related-crypto-material/privateKey/service-key@sha256:abcd",
                kind="related-crypto-material",
                material_value=secret,
            ),
        ],
    }
    cbom = build_cbom([document])
    assert cbom is not None
    blob = repr(cbom)
    assert secret not in blob
    material = (
        cbom["components"][0]
        .get("cryptoProperties", {})
        .get("relatedCryptoMaterialProperties", {})
    )
    assert "value" not in material


def test_the_cbom_without_crypto_components_is_none():
    document = {
        "components": [
            {"type": "library", "bom-ref": "pkg:npm/left-pad@1.3.0", "name": "left-pad"}
        ]
    }
    assert build_cbom([document]) is None


def _run(overrides=None):
    run = {
        "cdxgen": {"status": "completed"},
        "golem": {"status": "completed"},
        "rusi": {"status": "not-assessed", "reason": "no rusi report for this type"},
    }
    run.update(overrides or {})
    return run


def test_coverage_credits_the_producers_that_read_the_language():
    block = coverage_block(_run(), ["go"])
    go = block["languages"]["go"]
    assert go["status"] == "assessed"
    assert sorted(go["producers"]) == ["cdxgen", "golem"]


def test_coverage_reports_the_engine_that_missed_beside_the_one_that_ran():
    block = coverage_block(_run(), ["rust"])
    rust = block["languages"]["rust"]
    assert rust["status"] == "assessed"
    assert sorted(rust["producers"]) == ["cdxgen", "golem"], "the producers that read rust ran"


def test_coverage_reports_a_language_only_engines_read_when_they_fail():
    run = {
        "cdxgen": {"status": "not-assessed", "reason": "no BOM of this type could be read"},
        "rusi": {"status": "not-assessed", "reason": "no rusi report for this type"},
    }
    block = coverage_block(run, ["rust"])
    rust = block["languages"]["rust"]
    assert rust["status"] == "not-assessed"
    assert "cdxgen" in rust["reason"]
    assert "rusi" in rust["reason"]


def test_coverage_reports_no_producer_when_none_reads_the_language():
    block = coverage_block(_run(), ["php"])
    php = block["languages"]["php"]
    assert php["status"] == "not-assessed"
    assert "no crypto producer ran" in php["reason"]


def test_coverage_records_an_assessed_language_with_no_findings():
    block = coverage_block(_run(), ["go"])
    assert block["languages"]["go"]["noneFound"] is False
