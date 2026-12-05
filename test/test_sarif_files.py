"""The SARIF files a scan directory writes, and the documents the report
verb prints.

The scan-directory side is what the writer cannot know: the matched
advisory records a rule reads its text from, the witness paths of the
evidence store, and the manifests that declare each affected package.
"""

import json
from pathlib import Path

import pytest

from depscan.lib import sarif as sarif_lib
from depscan.lib import scan_directory


def _write_bom(path: Path, components=None, metadata_component=None):
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": metadata_component or {"name": "app", "type": "application"}},
        "components": components
        if components is not None
        else [
            {
                "name": "lodash",
                "version": "4.17.20",
                "purl": "pkg:npm/lodash@4.17.20",
                "bom-ref": "pkg:npm/lodash@4.17.20",
                "type": "library",
                "properties": [
                    {"name": "internal:SrcFile", "value": "services/web/package-lock.json"}
                ],
            }
        ],
    }
    path.write_text(json.dumps(bom))
    return str(path)


ADVISORY = {
    "id": "CVE-2026-1",
    "description": "Prototype pollution in lodash.",
    "advisories": [{"url": "https://nvd.example/CVE-2026-1"}],
    "recommendation": "Update to 4.17.21",
}


def _finding(purl="pkg:npm/lodash@4.17.20", rule="CVE-2026-1", **fields):
    doc = {
        "id": f"dsf1:{rule}-{purl}",
        "category": "vulnerability",
        "rule": rule,
        "title": f"{rule} affects {purl}",
        "severity": "high",
        "components": [purl],
        "exploitability": {
            "axes": {
                "presence": "proven",
                "reach": "proven",
                "exposure": "likely",
                "barrier": "refuted",
            },
            "grade": "high",
            "witness": "ev-flow",
            "sources": {"reach": ["atom"]},
        },
        "evidence": ["ev-flow"],
        "fix": {"fixed_versions": ["4.17.21"]},
    }
    doc.update(fields)
    return doc


@pytest.fixture
def scan_dir(tmp_path):
    """A scan directory of one js project: the project BOM the scan read,
    the matched advisory record, findings, a manifest, and an evidence
    store whose record witnesses the finding."""
    reports = tmp_path / "reports"
    reports.mkdir()
    _write_bom(
        reports / "sbom-js.cdx.json",
        metadata_component={"name": "app", "type": "application", "bom-ref": "app-1"},
    )
    (reports / "sbom-js.vdr.json").write_text(json.dumps([ADVISORY]))
    scan_directory.write_findings(str(reports), findings=[_finding()])
    builder = scan_directory.ScanDirectory(str(reports), depscan_version="7.0.0")
    builder.record_stage("inventory", "completed", project_type="js")
    builder.record_stage("matching", "completed", project_type="js")
    manifest = builder.build(options={}, database_flavor=None, shards_used=[])
    scan_directory.write_manifest(builder, manifest)
    _write_store(reports)
    return reports


def _write_store(reports: Path) -> None:
    from analysis_lib.evidence import (
        Evidence,
        EvidenceCaveat,
        EvidenceLocation,
        EvidencePathNode,
        EvidenceProducer,
        EvidenceSubject,
        EVIDENCE_SCHEMA_VERSION,
        store as evidence_store,
    )

    record = Evidence(
        schema_version=EVIDENCE_SCHEMA_VERSION,
        id="ev-flow",
        producer=EvidenceProducer(name="atom", version="4.0", report_schema_version="4"),
        kind="usage",
        polarity="positive",
        subject=EvidenceSubject(purls=["pkg:npm/lodash@4.17.20"]),
        source="slices/js/root/usages.slices.json",
        locations=[EvidenceLocation(file="app.js", line=9, method="merge")],
        caveats=[EvidenceCaveat(kind="attributed", detail="dep-scan joined this record")],
        path=[
            EvidencePathNode(file="app.js", line=9, symbol="merge"),
            EvidencePathNode(file="node_modules/lodash/index.js", line=120),
        ],
        discriminator="disc-flow",
    )
    evidence_store.build(
        str(reports / evidence_store.EVIDENCE_DB_FILE),
        [record],
        artifacts=[
            {
                "path": "slices/js/root/usages.slices.json",
                "producer": "cdxgen",
                "project_type": "js",
                "token": "root",
                "kind": "slices",
                "slice_kind": "usages",
                "size": 10,
                "sha256": "c" * 64,
            }
        ],
    )


def test_write_scan_sarif_writes_one_valid_file(scan_dir):
    findings = json.loads((scan_dir / "depscan.findings.json").read_text())["findings"]
    vulns = json.loads((scan_dir / "sbom-js.vdr.json").read_text())
    written = sarif_lib.write_scan_sarif(str(scan_dir), findings, vulns, driver_version="7.0.0")
    assert written == ["depscan.sarif"]
    document = json.loads((scan_dir / "depscan.sarif").read_text())
    run = document["runs"][0]
    assert run["tool"]["driver"]["name"] == "dep-scan"
    assert run["tool"]["driver"]["semanticVersion"] == "7.0.0"
    result = run["results"][0]
    # The rule text and link come from the matched advisory record.
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["fullDescription"]["text"] == ADVISORY["description"]
    assert rule["helpUri"] == ADVISORY["advisories"][0]["url"]
    # The witness path of the store renders a code flow.
    assert result["codeFlows"][0]["threadFlows"][0]["locations"]
    # The declaring manifest of the component names the location.
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith(
        "services/web/package-lock.json"
    )


def test_the_written_file_is_a_report_file_of_the_scan_directory(scan_dir):
    findings = json.loads((scan_dir / "depscan.findings.json").read_text())["findings"]
    vulns = json.loads((scan_dir / "sbom-js.vdr.json").read_text())
    sarif_lib.write_scan_sarif(str(scan_dir), findings, vulns, driver_version="7.0.0")
    entries = [
        entry
        for entry in scan_directory.walk_files(str(scan_dir))
        if entry["path"] == "depscan.sarif"
    ]
    assert entries and entries[0]["role"] == "report"


def test_saved_scan_documents_read_the_saved_files(scan_dir):
    findings = json.loads((scan_dir / "depscan.findings.json").read_text())["findings"]

    class _Result:
        reports_dir = str(scan_dir)
        manifest = json.loads((scan_dir / "depscan.manifest.json").read_text())
        types = [
            type("T", (), {"vulnerabilities": [ADVISORY]})(),
        ]

    documents, files_needed = sarif_lib.saved_scan_documents(
        _Result(), findings, driver_version="7.0.0"
    )
    assert files_needed == 1
    assert documents[0]["runs"][0]["results"][0]["ruleId"] == "CVE-2026-1"


def test_a_component_no_bom_names_points_at_the_root_manifest_or_nothing(scan_dir):
    """A package no BOM declares falls to the scanned root's own manifest,
    and with none of those the result carries a message and no physical
    location; on master it pointed at the scan directory's manifest."""
    from depscan.lib.sarif import declaring_map_for

    stranger = _finding(purl="pkg:npm/stranger@1.0.0")
    mapping = declaring_map_for([stranger], str(scan_dir))
    assert mapping == {}
    document = sarif_lib.log_from_findings([stranger], root_manifests=["package.json"])[0]
    result = document["runs"][0]["results"][0]
    location = result["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "package.json"
    assert "scanned root's own manifest" in location["message"]["text"]
    document = sarif_lib.log_from_findings([stranger])[0]
    result = document["runs"][0]["results"][0]
    assert result["locations"] == []


def test_two_manifests_share_one_finding_and_keep_both_locations(tmp_path):
    """Two projects of one scan declare the same package version: one
    finding, one affect, and a SARIF result whose locations name both
    declaring lockfiles, with the fingerprint the fold keeps."""
    reports = tmp_path / "reports"
    (reports / "boms" / "js" / "billing").mkdir(parents=True)
    (reports / "boms" / "js" / "web").mkdir(parents=True)
    for project in ("billing", "web"):
        # A per-project BOM names its declaring files relative to the
        # project directory the scan read it from.
        _write_bom(
            reports / "boms" / "js" / project / f"sbom-js-{project}.cdx.json",
            metadata_component={"name": project, "type": "application"},
            components=[
                {
                    "name": "lodash",
                    "version": "4.17.20",
                    "purl": "pkg:npm/lodash@4.17.20",
                    "bom-ref": "pkg:npm/lodash@4.17.20",
                    "type": "library",
                    "properties": [{"name": "internal:SrcFile", "value": "package-lock.json"}],
                }
            ],
        )
    scan_directory.write_projects(
        str(reports),
        "js",
        [
            {
                "name": "billing",
                "path": "services/billing",
                "boms": ["boms/js/billing/sbom-js-billing.cdx.json"],
            },
            {
                "name": "web",
                "path": "services/web",
                "boms": ["boms/js/web/sbom-js-web.cdx.json"],
            },
        ],
    )
    advisories = [
        {"id": "CVE-2026-1", "description": "One.", "advisories": []},
        {"id": "CVE-2026-2", "description": "Two.", "advisories": []},
    ]
    # Two advisories hit the same package the copies share; the pipeline's
    # fold keeps one finding per advisory, as the findings file records.
    findings = [
        _finding(rule="CVE-2026-1"),
        _finding(rule="CVE-2026-2"),
    ]

    written = sarif_lib.write_scan_sarif(
        str(reports), findings, advisories, driver_version="7.0.0"
    )
    assert written == ["depscan.sarif"]
    document = json.loads((reports / "depscan.sarif").read_text())
    run = document["runs"][0]
    by_rule = {result["ruleId"]: result for result in run["results"]}
    assert sorted(by_rule) == ["CVE-2026-1", "CVE-2026-2"]
    from analysis_lib.findings.sarif_write import FINGERPRINT_KEY

    fingerprints = {result["partialFingerprints"][FINGERPRINT_KEY] for result in run["results"]}
    assert len(fingerprints) == 2, "two advisories stay distinct results"
    for result in run["results"]:
        uris = [
            location["physicalLocation"]["artifactLocation"]["uri"]
            for location in result["locations"]
        ]
        assert sorted(uris) == [
            "services/billing/package-lock.json",
            "services/web/package-lock.json",
        ], result["ruleId"]


def test_a_rescan_removes_the_files_the_earlier_one_wrote(tmp_path):
    """A scan removes its own earlier depscan-N.sarif files before it
    writes, so a rescan that fits one file never leaves a stale second
    file behind for the manifest to list; on master both survived."""
    findings = [_finding()]
    first = sarif_lib.write_scan_sarif(str(tmp_path), findings, [ADVISORY])
    # An earlier scan wrote two files: plant the second by hand.
    (tmp_path / "depscan-2.sarif").write_text("{}")
    second = sarif_lib.write_scan_sarif(str(tmp_path), findings, [ADVISORY])
    assert first == ["depscan.sarif"]
    assert second == ["depscan.sarif"]
    names = sorted(path.name for path in tmp_path.glob("depscan*.sarif"))
    assert names == ["depscan.sarif"]


def test_saved_documents_count_files_not_runs(scan_dir, monkeypatch):
    """A size split into two documents of one run each is two files: the
    count is of the documents, on master it divided the run count by the
    per-file cap and saw one."""
    findings = json.loads((scan_dir / "depscan.findings.json").read_text())["findings"]
    # Digest titles cannot compress, so a handful of findings crosses a
    # tiny cap and forces the size split this test counts.
    from hashlib import sha256

    padded = []
    for index in range(8):
        finding = dict(findings[0])
        finding["id"] = f"{finding['id']}-{index}"
        finding["title"] = "see " + "".join(
            sha256(f"{index}-{i}".encode()).hexdigest() for i in range(24)
        )
        padded.append(finding)

    class _Result:
        reports_dir = str(scan_dir)
        manifest = json.loads((scan_dir / "depscan.manifest.json").read_text())
        types = [
            type("T", (), {"vulnerabilities": [ADVISORY]})(),
        ]

    monkeypatch.setattr(
        "analysis_lib.findings.sarif_write.MAX_UPLOAD_BYTES", 2_000, raising=True
    )
    documents, files_needed = sarif_lib.saved_scan_documents(_Result(), padded)
    assert files_needed == len(documents)
    assert files_needed >= 2, "the tiny cap forces the size split this test counts"


def test_locations_and_ids_follow_the_git_work_tree(tmp_path):
    """A scan of a subdirectory of a git work tree points at its files by
    their path from the top of the tree, the root code scanning resolves
    them against, and names its run by that path. The work tree is found
    by its .git entry; outside one, the scanned directory is the root."""
    repo = tmp_path / "repo"
    fixture = repo / "test" / "data" / "fixture"
    fixture.mkdir(parents=True)
    (repo / ".git").mkdir()
    (fixture / "package.json").write_text("{}")
    reports = tmp_path / "reports"
    reports.mkdir()
    assert sarif_lib.repository_root(str(fixture)) == str(repo)
    sarif_lib.write_scan_sarif(str(reports), [_finding()], [ADVISORY], source_root=str(fixture))
    run = json.loads((reports / "depscan.sarif").read_text())["runs"][0]
    assert run["automationDetails"]["id"] == "dep-scan/test/data/fixture/"
    location = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
    assert location["uri"] == "test/data/fixture/package.json"

    # The report verb reads sourceRoot relative to the scan directory.
    class _Result:
        reports_dir = str(reports)
        manifest = {"sourceRoot": "../repo/test/data/fixture"}
        types = [type("T", (), {"vulnerabilities": [ADVISORY]})()]

    documents, _count = sarif_lib.saved_scan_documents(_Result(), [_finding()])
    location = documents[0]["runs"][0]["results"][0]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == (
        "test/data/fixture/package.json"
    )

    (repo / ".git").rmdir()
    assert not sarif_lib.repository_root(str(fixture)).startswith(str(repo))


def test_findings_without_an_id_are_counted_in_a_warning(tmp_path, monkeypatch):
    """The writer skips a finding without an id; the scan says how many
    it left out instead of dropping them silently."""
    warnings = []
    monkeypatch.setattr(
        sarif_lib.LOG, "warning", lambda message, *args: warnings.append(message % args)
    )
    no_id = _finding(rule="CVE-2026-2")
    no_id["id"] = ""
    sarif_lib.write_scan_sarif(str(tmp_path), [_finding(), no_id], [ADVISORY])
    assert len(warnings) == 1 and "leaves out 1 finding" in warnings[0]


def test_clear_stale_files_removes_every_earlier_sarif_file(tmp_path):
    for name in ("depscan.sarif", "depscan-2.sarif", "depscan-3.sarif", "other.sarif"):
        (tmp_path / name).write_text("{}")
    sarif_lib.clear_stale_files(str(tmp_path))
    assert sorted(path.name for path in tmp_path.glob("*.sarif")) == ["other.sarif"]
