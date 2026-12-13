"""The store rebuild reads the crypto records the scan wrote.

The scan directories here are built by hand around the recorded producer
reports under ``packages/analysis-lib/tests/data/crypto``; the rebuild is the
real one.
"""

import json
from pathlib import Path

from analysis_lib.evidence import store as evidence_store

from depscan.lib import scan_directory
from depscan.lib.store_rebuild import rebuild_store

DATA = Path(__file__).resolve().parent.parent / "packages/analysis-lib/tests/data/crypto"


def _recorded(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def _records(scan):
    conn = evidence_store.open_ro(str(scan / "evidence.db"))
    try:
        return [
            json.loads(row["document"])
            for row in conn.execute("SELECT document FROM evidence ORDER BY id")
        ]
    finally:
        conn.close()


def _write(path, document):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")


def _crypto_bom():
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"type": "application", "name": "app", "bom-ref": "app"}},
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto/algorithm/sha-1@1.3.14.3.2.26",
                "name": "SHA-1",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": "hash"},
                    "oid": "1.3.14.3.2.26",
                },
                "evidence": {"occurrences": [{"location": "src/seal.js", "line": 3}]},
            }
        ],
    }


def _scan_dir(tmp_path, *, crypto_ran, golem_role="slices"):
    scan = tmp_path / "scan"
    golem = _recorded("golem-crypto-polyglot.json")
    # The reachability reader recognises a golem report by its call graph.
    golem["callGraph"] = {}
    group = {"projectType": "go", "projectToken": "root"}
    files = [
        {"path": "boms/go/root/sbom-go.cdx.json", "role": "bom", **group},
    ]
    _write(scan / "boms/go/root/sbom-go.cdx.json", _crypto_bom())
    if golem_role == "slices":
        relative = "slices/go/root/semantics.slices.json"
        files.append({"path": relative, "role": "slices", "producer": "cdxgen", **group})
    else:
        relative = "analysis/golem/go/root/golem.json"
        files.append({"path": relative, "role": "raw-report", "producer": "golem", **group})
    _write(scan / relative, golem)
    analyzers = [{"name": "crypto", "status": "completed"}] if crypto_ran else []
    _write(scan / scan_directory.MANIFEST_FILE, {"files": files, "analyzers": analyzers})
    return scan


def _crypto_records(records, producer):
    return [
        record
        for record in records
        if record["producer"]["name"] == producer
        and str((record.get("attributes") or {}).get("ruleId") or "").startswith("GOLEM-CRYPTO")
    ]


def test_the_rebuild_reads_the_golem_crypto_from_the_slices_report(tmp_path):
    scan = _scan_dir(tmp_path, crypto_ran=True, golem_role="slices")
    rebuild_store(str(scan))
    records = _records(scan)
    assert _crypto_records(records, "golem"), "golem's crypto findings are in the store"
    assert [
        r
        for r in records
        if r["producer"]["name"] == "cdxgen"
        and r["kind"] == "occurrence"
        and (r.get("subject") or {}).get("assets")
    ], "the BOM's crypto inventory is in the store"


def test_the_rebuild_reads_the_golem_crypto_from_a_raw_report_too(tmp_path):
    scan = _scan_dir(tmp_path, crypto_ran=True, golem_role="raw")
    rebuild_store(str(scan))
    assert _crypto_records(_records(scan), "golem")


def test_a_scan_that_never_ran_crypto_keeps_the_inventory_out_of_its_store(tmp_path):
    scan = _scan_dir(tmp_path, crypto_ran=False, golem_role="slices")
    rebuild_store(str(scan))
    records = _records(scan)
    assert not _crypto_records(records, "golem")
    assert not [r for r in records if (r.get("subject") or {}).get("assets")], (
        "no crypto asset record for a scan that did not run the check"
    )


def test_the_dosai_crypto_report_beside_the_slices_is_read(tmp_path):
    scan = _scan_dir(tmp_path, crypto_ran=True, golem_role="slices")
    relative = "slices/go/root/dosai-crypto.json"
    _write(scan / relative, _recorded("dosai-crypto-polyglot.json"))
    manifest = json.loads((scan / scan_directory.MANIFEST_FILE).read_text())
    manifest["files"].append(
        {
            "path": relative,
            "role": "other",
            "producer": "cdxgen",
            "projectType": "go",
            "projectToken": "root",
        }
    )
    _write(scan / scan_directory.MANIFEST_FILE, manifest)
    rebuild_store(str(scan))
    assert [r for r in _records(scan) if r["producer"]["name"] == "dosai"], (
        "dosai's persisted crypto report reached the store"
    )
