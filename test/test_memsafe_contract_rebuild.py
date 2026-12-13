"""``depscan store rebuild`` reads the plugins' memory-safety findings the
scan read, from the same recorded reports as the contract adapter tests."""

import json
from pathlib import Path

from analysis_lib.evidence import store as evidence_store
from depscan.lib import scan_directory
from depscan.lib.store_rebuild import rebuild_store

DATA = Path(__file__).resolve().parent / "data" / "memsafe-contract"


def _recorded(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def _write(path, document):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")


def _weaknesses(scan):
    conn = evidence_store.open_ro(str(scan / "evidence.db"))
    try:
        records = [
            json.loads(row["document"])
            for row in conn.execute("SELECT document FROM evidence ORDER BY id")
        ]
    finally:
        conn.close()
    return [r for r in records if r["kind"] == "weakness"]


def _scan(tmp_path, *, memory_safety_ran, golem_report=None):
    scan = tmp_path / "scan"
    group = {"projectType": "universal", "projectToken": "root"}
    files = [
        {
            "path": "analysis/golem/universal/root/golem.json",
            "role": "raw-report",
            "producer": "golem",
            **group,
        },
        {
            "path": "analysis/rusi/universal/root/memory-safety.json",
            "role": "raw-report",
            "producer": "rusi",
            **group,
        },
    ]
    _write(
        scan / "analysis/golem/universal/root/golem.json",
        golem_report if golem_report is not None else _recorded("golem-report.json"),
    )
    _write(
        scan / "analysis/rusi/universal/root/memory-safety.json", _recorded("rusi-findings.json")
    )
    analyzers = [{"name": "memory-safety", "status": "completed"}] if memory_safety_ran else []
    _write(scan / scan_directory.MANIFEST_FILE, {"files": files, "analyzers": analyzers})
    return scan


def test_the_rebuild_reads_the_plugins_memory_safety_findings(tmp_path):
    scan = _scan(tmp_path, memory_safety_ran=True)
    rebuild_store(str(scan))
    found = {
        (r["producer"]["name"], r["attributes"]["rule"], r["attributes"]["fingerprint"])
        for r in _weaknesses(scan)
    }
    assert ("golem", "GOLEM-MS-CGO-002", "3aaa4eed246d9cdb") in found
    assert {rule for producer, rule, _ in found if producer == "rusi"} == {"RUSI-MS-SEND-001"}
    assert len([1 for producer, _, _ in found if producer == "rusi"]) == 2


def test_a_scan_without_the_memory_safety_check_keeps_the_findings_out_of_its_store(tmp_path):
    scan = _scan(tmp_path, memory_safety_ran=False)
    rebuild_store(str(scan))
    assert _weaknesses(scan) == []


def test_a_golem_report_that_never_ran_the_pass_adds_nothing(tmp_path):
    report = _recorded("golem-report.json")
    report.pop("memorySafetyFindings")
    scan = _scan(tmp_path, memory_safety_ran=True, golem_report=report)
    rebuild_store(str(scan))
    assert {r["producer"]["name"] for r in _weaknesses(scan)} == {"rusi"}


def test_the_rebuild_reads_the_findings_of_the_report_cdxgen_persisted(tmp_path):
    scan = tmp_path / "scan"
    report = _recorded("golem-report.json")
    report["callGraph"] = {}
    group = {"projectType": "go", "projectToken": "root"}
    _write(scan / "slices/go/root/semantics.slices.json", report)
    _write(
        scan / scan_directory.MANIFEST_FILE,
        {
            "files": [
                {
                    "path": "slices/go/root/semantics.slices.json",
                    "role": "slices",
                    "producer": "cdxgen",
                    **group,
                }
            ],
            "analyzers": [{"name": "memory-safety", "status": "completed"}],
        },
    )
    rebuild_store(str(scan))
    expected = {item["fingerprint"] for item in report["memorySafetyFindings"]}
    found = {r["attributes"]["fingerprint"] for r in _weaknesses(scan)}
    assert found == expected and found
