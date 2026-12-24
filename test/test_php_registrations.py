"""A scan and ``depscan store rebuild`` read the same registrations of bundles
and providers, from the BOM and the slices alone."""

import json
import sqlite3

import pytest

from analysis_lib.evidence.adapters import AdapterResult
from analysis_lib.evidence.adapters import cdxgen as cdxgen_adapter
from analysis_lib.reachability import ReachabilityAnalysisKV
from depscan.cli_options import build_parser
from depscan.lib import pipeline, scan_directory
from depscan.lib.bom import ProjectRootResult
from depscan.lib.store_rebuild import rebuild_store

SYMFONY = "pkg:composer/symfony/framework-bundle@v7.0.0"
BUNDLE = "pkg:composer/acme/search-bundle@1.0.0"
BUNDLE_CLASS = "Acme\\SearchBundle\\AcmeSearchBundle"


def _components(with_framework):
    bundle = {
        "type": "library",
        "bom-ref": BUNDLE,
        "purl": BUNDLE,
        "name": "search-bundle",
        "evidence": {
            "occurrences": [{"location": "config/bundles.php", "line": 3, "symbol": BUNDLE_CLASS}]
        },
    }
    framework = {"type": "library", "bom-ref": SYMFONY, "purl": SYMFONY, "name": "framework"}
    return [bundle, framework] if with_framework else [bundle]


def _write_scan(scan_dir, projects):
    """The BOM and slices of each ``(token, has the framework)`` of
    ``projects``; an empty token is a scan of one project."""
    site = {
        "file": "config/bundles.php",
        "line": 3,
        "col": 1,
        "method": "config/bundles.php:<global>",
        "module": BUNDLE_CLASS,
        "path": "",
        "kind": "ref",
        "resolvedMethod": BUNDLE_CLASS,
    }
    files = []
    boms = []
    for token, with_framework in projects:
        folder = token or "root"
        bom_path = f"boms/php/{folder}/sbom-php.cdx.json" if token else "sbom-php.cdx.json"
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": _components(with_framework),
        }
        documents = [
            (bom_path, "bom", bom),
            (f"slices/php/{folder}/usages.slices.json", "slices", {"objectSlices": []}),
            (f"slices/php/{folder}/callsites.slices.json", "slices", {"callsites": [site]}),
        ]
        for relative, role, document in documents:
            path = scan_dir / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(document), encoding="utf-8")
            files.append(
                {"path": relative, "role": role, "projectType": "php", "projectToken": folder}
            )
        boms.append((token, bom_path, bom))
    if any(token for token, _ in projects):
        scan_directory.write_projects(
            str(scan_dir),
            "php",
            [{"name": token, "path": token, "boms": []} for token, _ in projects],
        )
    (scan_dir / scan_directory.MANIFEST_FILE).write_text(
        json.dumps({"files": files, "sourceRoot": "src"}),
        encoding="utf-8",
    )
    return boms


def _registrations(records):
    return sorted(
        (r["id"], r["subject"]["purls"], r["locations"][0]["file"])
        for r in records
        if r["producer"]["name"] == "atom" and r["kind"] == "usage"
    )


@pytest.mark.parametrize(
    "projects, files",
    [
        ([("", True)], ["config/bundles.php"]),
        ([("", False)], []),
        # The framework of one project says nothing about the next.
        ([("web", True), ("lib", False)], ["web/config/bundles.php"]),
    ],
    ids=["one-project", "one-project-without-symfony", "two-projects"],
)
def test_a_rebuild_reads_registrations_the_way_the_scan_does(tmp_path, projects, files):
    scan_dir = tmp_path / "scan"
    src = scan_dir / "src"
    args = build_parser().parse_args(
        ["--src", str(src), "--reports-dir", str(scan_dir), "-t", "php", "--profile", "research"]
    )
    ctx = pipeline.build_context(args)
    pipeline.stage_setup(ctx)
    for token, _ in projects:
        (src / token / "config").mkdir(parents=True, exist_ok=True)
    scan = pipeline.TypeScan(project_type="php")
    scan.bom_dir = None
    scan.bom_files = []
    records = []
    # Written after the stage setup, which clears an earlier scan's output.
    for token, bom_path, bom in _write_scan(scan_dir, projects):
        scan.bom_files.append(str(scan_dir / bom_path))
        read = cdxgen_adapter.extract(
            bom,
            source=bom_path,
            source_root=str(src / token),
            scan_root=str(src) if token else None,
        )
        records.extend(read.records)
        if token:
            scan.root_results.append(
                ProjectRootResult(
                    root=str(src / token),
                    safe_name=token,
                    label=token,
                    project_type="php",
                    success=True,
                    bom_files=[str(scan_dir / bom_path)],
                )
            )
    scan.adapter_results["cdxgen"] = AdapterResult(status="completed", records=records)
    options = ReachabilityAnalysisKV(
        project_types=["php"], src_dir=str(src), bom_dir=str(scan_dir), source_root=str(src)
    )
    scanned = pipeline._attribute_atom_result(
        ctx, scan, pipeline._atom_adapter_result(ctx, scan, options)
    )
    rebuild_store(str(scan_dir))

    from_scan = _registrations(record.to_dict() for record in scanned.records)
    with sqlite3.connect(scan_dir / "evidence.db") as db:
        stored = {row[0] for row in db.execute("select id from evidence where kind = 'usage'")}
    assert [file for _id, _purls, file in from_scan] == files
    assert [purls for _id, purls, _file in from_scan] == [[BUNDLE]] * len(files)
    assert stored == {record_id for record_id, _purls, _file in from_scan}
