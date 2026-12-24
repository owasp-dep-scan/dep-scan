"""The files atom writes beside its slices.

``reachables.slices.crypto.json`` holds atom's crypto records, not reachables
flows, and ``reachables.slices_1.json`` is a further part of the reachables
slices. Each reader that goes by name tells the two apart.
"""

import json
from types import SimpleNamespace

from analysis_lib.evidence.adapters.atom import slice_role
from depscan.commands.targets import detect_kind
from depscan.lib import pipeline, scan_directory
from depscan.lib.store_rebuild import rebuild_store
from xbom_lib.cdxgen import remove_stale_slices

CRYPTO = "reachables.slices.crypto.json"
PARTS = ("reachables.slices.json", "reachables.slices_1.json")


def _flow(name):
    return [
        {
            "flows": [{"parentFileName": f"{name}.php", "lineNumber": 1}],
            "purls": [f"pkg:composer/acme/{name}@1.0.0"],
        }
    ]


def _project_scan_dir(tmp_path):
    directory = tmp_path / "reports" / "slices" / "php" / "app"
    directory.mkdir(parents=True)
    (directory / CRYPTO).write_text('{"version":1,"records":[]}')
    for index, name in enumerate(PARTS):
        (directory / name).write_text(json.dumps(_flow(f"part{index}")))
    return tmp_path / "reports", [str(directory / name) for name in (CRYPTO, *PARTS)]


def test_slice_role_reads_the_parts_and_not_the_crypto_records():
    assert [slice_role(name) for name in PARTS] == ["reachables", "reachables"]
    assert slice_role("php-usages.slices-2.json") == "usages"
    assert slice_role(CRYPTO) is None


def test_the_scan_reads_every_part_beside_the_crypto_records(tmp_path):
    reports, files = _project_scan_dir(tmp_path)
    ctx = SimpleNamespace(
        args=SimpleNamespace(),
        atom_results={},
        doctor_report=None,
        source_root=str(tmp_path),
        reports_dir=str(reports),
        depscan_options={},
    )
    options = SimpleNamespace(
        bom_dir=str(reports), bom_files=[], slices_files=files, openapi_spec_files=[]
    )
    result = pipeline._atom_adapter_result(ctx, pipeline.TypeScan(project_type="php"), options)
    assert result.status == "completed"
    assert len(result.records) == 2


def test_a_store_rebuild_reads_every_part_beside_the_crypto_records(tmp_path):
    reports, _files = _project_scan_dir(tmp_path)
    manifest = {"layoutVersion": scan_directory.LAYOUT_VERSION}
    (reports / scan_directory.MANIFEST_FILE).write_text(json.dumps(manifest))
    assert rebuild_store(str(reports))["records"] == 2


def test_the_crypto_records_are_not_listed_as_a_slices_file():
    entry = scan_directory.classify_file(f"slices/php/app/{CRYPTO}")
    assert (entry["role"], entry["producer"]) == ("raw-report", "atom")
    assert (entry["projectType"], entry["projectToken"]) == ("php", "app")
    top = scan_directory.classify_file(f"php-{CRYPTO}")
    assert (top["role"], top["producer"], top["projectType"]) == ("raw-report", "atom", "php")
    assert scan_directory.classify_file(f"slices/php/app/{PARTS[1]}")["role"] == "slices"


def test_a_directory_of_boms_with_atom_side_files_is_a_bom_directory(tmp_path):
    (tmp_path / "bom.json").write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []})
    )
    (tmp_path / f"php-{CRYPTO}").write_text('{"version":1,"records":[]}')
    (tmp_path / f"php-{PARTS[1]}").write_text("[]")
    assert detect_kind(str(tmp_path))[0] == "bom-dir"


def test_a_stale_part_or_crypto_file_does_not_survive_the_next_run(tmp_path):
    stale = [tmp_path / name for name in (CRYPTO, *PARTS, f"php-{CRYPTO}", f"php-{PARTS[1]}")]
    kept = [tmp_path / name for name in ("notes.slices_1.json", "reachables.slices.json.bak")]
    for path in (*stale, *kept):
        path.write_text("[]")
    remove_stale_slices("php", str(tmp_path))
    assert not [path.name for path in stale if path.exists()]
    assert all(path.exists() for path in kept)


def test_a_users_own_reports_directory_loses_only_the_prefixed_files(tmp_path):
    own = tmp_path / CRYPTO
    prefixed = tmp_path / f"php-{CRYPTO}"
    for path in (own, prefixed):
        path.write_text("{}")
    remove_stale_slices("php", str(tmp_path), layout=False)
    assert own.exists()
    assert not prefixed.exists()
