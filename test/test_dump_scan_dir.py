"""Tests for the scan-directory dump the corpus before-and-after comparison
reads (``contrib/corpus/dump_scan_dir.py``)."""

import json

from contrib.corpus import dump_scan_dir as dump


def _write(path, document):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")


def _scan_dir(tmp_path, *, serial, when, grade="high", vdr_order=None):
    """One scan directory with a manifest, findings, a VDR, a SARIF file and
    a license report; ``serial`` and ``when`` vary per run."""
    scan = tmp_path / f"scan-{serial}"
    vulns = [
        {"id": "CVE-2024-0001", "ratings": [{"severity": grade}]},
        {"id": "CVE-2024-0002", "ratings": [{"severity": "low"}]},
    ]
    if vdr_order == "reversed":
        vulns.reverse()
    _write(
        scan / "depscan-universal.vdr.json",
        {
            "serialNumber": f"urn:uuid:{serial}",
            "metadata": {"timestamp": when},
            "vulnerabilities": vulns,
        },
    )
    _write(
        scan / "depscan.sarif",
        {
            "runs": [
                {
                    "invocations": [{"startTimeUtc": when}],
                    "results": [{"ruleId": "B"}, {"ruleId": "A", "level": grade}],
                }
            ]
        },
    )
    _write(
        scan / "analysis" / "license" / "js" / "root" / "license-js.json",
        [{"purl": "pkg:npm/b@1"}, {"purl": "pkg:npm/a@1", "license": "MIT"}],
    )
    _write(scan / "stable.json", {"fixed": True})
    (scan / "evidence-copy.html").write_text(f"<p>{when}</p>", encoding="utf-8")
    _write(
        scan / "depscan.findings.json",
        {
            "findings": [
                {"id": "dsf1-b", "component_handles": ["cm-1"], "rule": "r"},
                {"id": "dsf1-a", "component_handles": ["cm-2"], "rule": "r"},
            ]
        },
    )
    _write(
        scan / "depscan.manifest.json",
        {
            "startUtc": when,
            "sourceRoot": {"path": str(tmp_path / "src")},
            "stages": [{"name": "risk", "status": "completed", "analyzer": "cdx-audit"}],
            "analyzers": [{"name": "cdx-audit", "status": "completed"}],
            "files": [
                {"path": "depscan-universal.vdr.json", "sha256": "x", "size": 1},
                {"path": "stable.json", "sha256": "y", "size": 1},
                {"path": "evidence-copy.html", "sha256": "z", "size": 1},
            ],
        },
    )
    return scan


def test_two_runs_of_the_same_scan_dump_identically(tmp_path):
    first = dump.dump_scan_dir(
        str(_scan_dir(tmp_path, serial="1", when="2026-12-01T10:00:00Z")), []
    )
    second = dump.dump_scan_dir(
        str(_scan_dir(tmp_path, serial="2", when="2026-12-02T11:00:00Z", vdr_order="reversed")),
        [],
    )
    assert first == second


def test_a_grade_change_shows_in_the_vdr_sarif_and_digest(tmp_path):
    """A change in what the VDR or SARIF says is visible: the content dumps
    differ, and so does the VDR's normalised digest in the manifest."""
    before = dump.dump_scan_dir(
        str(_scan_dir(tmp_path, serial="1", when="2026-12-01T10:00:00Z")), []
    )
    after = dump.dump_scan_dir(
        str(_scan_dir(tmp_path, serial="2", when="2026-12-01T10:00:00Z", grade="critical")), []
    )
    assert (
        before["contents"]["depscan-universal.vdr.json"]
        != after["contents"]["depscan-universal.vdr.json"]
    )
    assert before["contents"]["depscan.sarif"] != after["contents"]["depscan.sarif"]
    digests = [
        {entry["path"]: entry.get("sha256") for entry in doc["manifest"]["files"]}
        for doc in (before, after)
    ]
    assert digests[0]["depscan-universal.vdr.json"] != digests[1]["depscan-universal.vdr.json"]
    assert digests[0]["stable.json"] == digests[1]["stable.json"]


def test_relative_paths_handles_and_digests_are_kept(tmp_path):
    document = dump.dump_scan_dir(
        str(_scan_dir(tmp_path, serial="1", when="2026-12-01T10:00:00Z")), []
    )
    files = {entry["path"]: entry for entry in document["manifest"]["files"]}
    assert set(files) == {"depscan-universal.vdr.json", "stable.json", "evidence-copy.html"}
    assert files["stable.json"]["sha256"].startswith("normalised:")
    assert "sha256" not in files["evidence-copy.html"]
    assert document["manifest"]["sourceRoot"]["path"] == "<path>"
    assert [f["id"] for f in document["findings"]["findings"]] == ["dsf1-a", "dsf1-b"]
    assert document["findings"]["findings"][0]["component_handles"] == ["cm-2"]
    assert set(document["contents"]) == {
        "analysis/license/js/root/license-js.json",
        "depscan-universal.vdr.json",
        "depscan.sarif",
    }


def test_drop_analyzers_leaves_the_entries_out(tmp_path):
    scan = str(_scan_dir(tmp_path, serial="1", when="2026-12-01T10:00:00Z"))
    kept = dump.dump_scan_dir(scan, [])
    dropped = dump.dump_scan_dir(scan, [], drop_analyzers=True)
    assert kept["manifest"]["analyzers"]
    assert kept["manifest"]["stages"][0]["analyzer"] == "cdx-audit"
    assert "analyzers" not in dropped["manifest"]
    assert "analyzer" not in dropped["manifest"]["stages"][0]
