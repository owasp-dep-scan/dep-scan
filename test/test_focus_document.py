"""Tests for the depscan-focus document, caching, manifest role, and workspace support."""

import json
import shutil
from pathlib import Path

from analysis_lib.findings.decisions import apply_triage, decisions_from_document, parse_decisions_document
from analysis_lib.findings.schemas import validate
from depscan import api
from depscan.lib import focus as focus_lib
from depscan.lib import scan_directory
from test.scan_fixtures import workspace_scan

DATA_DIR = Path(__file__).parent / "data"


def test_pre_p25_scan_directory_computes_focus_without_writing_back(tmp_path):
    target = tmp_path / "scan-directory"
    shutil.copytree(DATA_DIR / "scan-directory", target)
    focus_path = target / scan_directory.FOCUS_FILE
    assert not focus_path.exists()

    result = api.load_scan(str(target))
    doc = api.focus(result)
    validate("depscan-focus", doc)

    # Nothing is written back on read for a pre-P25 scan directory.
    assert not focus_path.exists()
    assert doc["verdict"]["total"] == 1
    assert doc["verdict"]["focusCount"] == 0
    assert "0 findings need action" in doc["verdict"]["sentence"]
    assert "Not assessed:" in doc["verdict"]["sentence"]


def test_cached_and_recomputed_focus_are_equal_and_triage_invalidates_cache(tmp_path):
    target = tmp_path / "ws"
    workspace_scan(target)
    result = api.load_scan(str(target))

    # Write a cached depscan.focus.json as a scan does.
    computed = api.focus(result, use_cache=False)
    validate("depscan-focus", computed)
    focus_path = target / scan_directory.FOCUS_FILE
    scan_directory.atomic_write_json(str(focus_path), computed)

    # Reading back with cache returns an identical document.
    cached = api.focus(result, use_cache=True)
    recomputed = api.focus(result, use_cache=False)
    assert cached == recomputed == computed

    # Check manifest classification for the new focus role.
    classified = scan_directory.classify_file(scan_directory.FOCUS_FILE)
    assert classified["role"] == "focus"
    assert classified["producer"] == "dep-scan"

    # A new triage decision changes the recomputed document instead of serving
    # the stale cached copy.
    if computed["items"]:
        target_id = computed["items"][0]["id"]
    else:
        target_id = result.findings[0]["id"]
    dec = decisions_from_document(
        parse_decisions_document(
            f'[[triage]]\nfinding = "{target_id}"\nstate = "not_affected"\n'
            'justification = "code_not_reachable"\nauthor = "reviewer"\n'
        )
    )
    apply_triage(result.findings, dec.triage)
    updated = api.focus(result, use_cache=True)
    validate("depscan-focus", updated)
    assert updated != cached
    assert updated["verdict"]["excludedByReason"].get("triaged", 0) >= 1


def test_workspace_two_unit_focus_items_and_clusters_carry_units_and_projects(tmp_path):
    target = tmp_path / "ws"
    workspace_scan(target)
    result = api.load_scan(str(target))
    # Add an exploit signal so the shared lodash finding enters the focus set.
    for finding in result.findings:
        if "lodash" in str(finding.get("components")):
            props = list(finding.get("properties") or [])
            props.append({"name": "depscan:intel:kev", "value": "true"})
            finding["properties"] = props

    doc = api.focus(result, use_cache=False)
    validate("depscan-focus", doc)
    assert doc["items"], "expected lodash KEV finding in focus"
    lodash_item = next(item for item in doc["items"] if "lodash" in str(item["components"]))
    assert lodash_item["units"]
    assert lodash_item["projects"]

    # Every cluster records versionsInUse with units and projects.
    assert doc["clusters"]
    for cluster in doc["clusters"]:
        assert cluster["versionsInUse"]
        assert any(v["units"] for v in cluster["versionsInUse"])

    # Unit filter narrows focus to one unit.
    first_unit = lodash_item["units"][0]
    scoped = api.focus(result, unit=f"unit:{first_unit}", use_cache=False)
    validate("depscan-focus", scoped)
    assert all(first_unit in item["units"] for item in scoped["items"])


def test_focus_document_stays_under_32kb_on_large_scan():
    findings: list[dict[str, object]] = []
    for i in range(400):
        findings.append(
            {
                "id": f"dsf1:{i:064x}",
                "category": "vulnerability" if i < 60 else "supply-chain",
                "rule": f"CVE-2026-{i:04d}" if i < 60 else f"CI-{i:03d}",
                "title": f"Finding {i} affecting package-{i % 30}",
                "severity": "critical" if i < 20 else ("high" if i < 100 else "low"),
                "confidence": "high" if i >= 60 else None,
                "coverage": {"state": "assessed"},
                "producer": {"name": "dep-scan", "version": "7.0.0"},
                "components": [f"pkg:npm/pkg-{i % 30}@1.0.0"],
                "fix": {"fixed_versions": ["1.2.0"]} if i < 60 else None,
                "properties": (
                    [{"name": "depscan:insights", "value": "Endpoint-Reachable"}]
                    if i < 25
                    else []
                ),
            }
        )
        # Drop None keys to satisfy closed finding schema.
        findings[-1] = {k: v for k, v in findings[-1].items() if v is not None}

    doc = focus_lib.build_focus(findings)
    validate("depscan-focus", doc)
    encoded = json.dumps(doc, separators=(",", ":")).encode("utf-8")
    assert len(encoded) < 32 * 1024
    assert doc["verdict"]["focusCount"] == 10
    assert doc["verdict"]["focusCount"] + doc["verdict"]["excludedTotal"] == 400
    assert sum(doc["verdict"]["excludedByReason"].values()) == doc["verdict"]["excludedTotal"]
    assert doc["clustersTotal"] > len(doc["clusters"])
    assert doc["clustersOmitted"] == doc["clustersTotal"] - len(doc["clusters"])


def _semver_finding(fid="dsf1:" + "1" * 64, recommendation=None):
    finding = {
        "id": fid,
        "category": "vulnerability",
        "rule": "CVE-2022-25883",
        "title": "CVE-2022-25883 affects pkg:npm/semver@7.3.8",
        "severity": "high",
        "coverage": {"state": "assessed"},
        "producer": {"name": "dep-scan", "version": "7.0.0"},
        "components": ["pkg:npm/semver@7.3.8"],
        "properties": [{"name": "depscan:intel:kev", "value": "true"}],
        "fix": {"fixed_versions": ["7.5.2"]},
    }
    if recommendation:
        finding["fix"]["recommendation"] = recommendation
    return finding


def _semver_database(monkeypatch):
    from analysis_lib.findings import clusters as clusters_mod

    def lookup(eco, purl):
        if purl.endswith("@7.5.2"):
            return [{"cve_id": "CVE-2022-25883", "fix_version": "7.5.3"}]
        return []

    monkeypatch.setattr(clusters_mod, "database_status", lambda: "ready")
    monkeypatch.setattr(clusters_mod, "_default_db_lookup", lookup)


def test_focus_document_records_the_database_target_check(monkeypatch):
    """The focus document keeps targetCheck, and a read-time recomputation
    checks targets against the database: semver 7.5.2 is still affected by
    CVE-2022-25883, so the target moves to 7.5.3."""
    from types import SimpleNamespace

    _semver_database(monkeypatch)
    doc = focus_lib.build_focus([_semver_finding()], verify_with_db=True)
    validate("depscan-focus", doc)
    cluster = doc["clusters"][0]
    assert cluster["targetVersion"] == "7.5.3"
    assert cluster["targetCheck"] == "moved"
    assert doc["items"][0]["reasons"]["fix"]["targetVersion"] == "7.5.3"

    result = SimpleNamespace(
        findings=[_semver_finding()], manifest=None, reports_dir=None, vulnerabilities=[]
    )
    recomputed = focus_lib.load_or_compute_focus(result, use_cache=False)
    assert recomputed["clusters"][0]["targetCheck"] == "moved"
    assert recomputed["clusters"][0]["targetVersion"] == "7.5.3"

    monkeypatch.setattr(
        "analysis_lib.findings.clusters.database_status", lambda: "missing"
    )
    unverified = focus_lib.load_or_compute_focus(result, use_cache=False)
    validate("depscan-focus", unverified)
    assert unverified["clusters"][0]["targetCheck"] == "unverified"
    assert unverified["clusters"][0]["targetVersion"] == "7.5.2"


def test_focus_items_use_the_cluster_recommendation():
    """A recommendation already on the finding does not override the
    cluster's text in the focus item, so the item and the cluster agree."""
    findings = [_semver_finding(recommendation="Update to version 7.5.2.")]
    doc = focus_lib.build_focus(findings)
    item = doc["items"][0]
    assert item["reasons"]["fix"]["recommendation"] == doc["clusters"][0]["recommendation"]
    assert "7.5.2" in item["reasons"]["fix"]["recommendation"]
    assert item["reasons"]["fix"]["recommendation"] != "Update to version 7.5.2."


def test_scan_time_focus_uses_one_set_of_declarations_and_the_database(tmp_path, monkeypatch):
    """finish_scan_directory checks targets against the database and passes
    the same declarations to the recommendations written on findings and to
    the focus document, so their texts agree."""
    from types import SimpleNamespace

    from depscan.lib import pipeline

    finding = _semver_finding()
    calls = []
    declarations = {"marker": []}
    monkeypatch.setattr(pipeline.scan_directory, "write_findings", lambda *a, **k: {"findings": [finding]})
    monkeypatch.setattr(pipeline.scan_directory, "write_manifest", lambda *a, **k: None)
    monkeypatch.setattr(pipeline.scan_directory, "atomic_write_json", lambda *a, **k: None)
    monkeypatch.setattr(pipeline.scan_directory, "walk_files", lambda *a, **k: [])
    monkeypatch.setattr(pipeline, "_scan_placement", lambda ctx: None)
    monkeypatch.setattr(pipeline, "_scan_requested_blint_reviews", lambda ctx: False)
    monkeypatch.setattr(focus_lib, "declarations_for_scan", lambda *a, **k: declarations)
    monkeypatch.setattr(
        focus_lib, "apply_focus_to_findings", lambda findings, **kw: calls.append(("apply", kw))
    )
    monkeypatch.setattr(
        focus_lib, "build_focus", lambda findings, **kw: calls.append(("build", kw)) or {}
    )
    ctx = SimpleNamespace(
        tree_restored=True,
        scan_dir=SimpleNamespace(decisions_record=None, stages=[], build=lambda **k: {}),
        findings_list=[],
        decisions=None,
        decisions_outcome="pending",
        scans=["js"],
        blint_review_ran=False,
        reports_dir=str(tmp_path),
        all_pkg_vulnerabilities=[],
        exploitability=None,
        perform_risk_audit=False,
        evidence_records=[],
        usage_not_assessed=None,
        depscan_options={},
        focus_rules=None,
        focus_limit=None,
        expectations=None,
        vdb_flavor=None,
        shards_connected=None,
        focus_declarations=None,
    )
    pipeline.finish_scan_directory(ctx)
    assert [name for name, _ in calls] == ["apply", "build"]
    for _name, kwargs in calls:
        assert kwargs["verify_with_db"] is True
        assert kwargs["declarations"] is declarations


def test_direct_parents_lists_every_direct_dependency_reaching_a_component(tmp_path):
    from depscan.lib import scan_facts

    bom = {
        "bomFormat": "CycloneDX",
        "metadata": {"component": {"bom-ref": "root", "purl": "pkg:npm/app@1.0.0"}},
        "components": [
            {"bom-ref": ref, "purl": ref}
            for ref in (
                "pkg:npm/zeta@1.0.0",
                "pkg:npm/alpha@1.0.0",
                "pkg:npm/mid@1.0.0",
                "pkg:npm/leaf@1.0.0",
                "pkg:npm/other@1.0.0",
            )
        ],
        "dependencies": [
            {"ref": "root", "dependsOn": ["pkg:npm/zeta@1.0.0", "pkg:npm/alpha@1.0.0", "pkg:npm/other@1.0.0"]},
            {"ref": "pkg:npm/zeta@1.0.0", "dependsOn": ["pkg:npm/leaf@1.0.0"]},
            {"ref": "pkg:npm/alpha@1.0.0", "dependsOn": ["pkg:npm/mid@1.0.0"]},
            {"ref": "pkg:npm/mid@1.0.0", "dependsOn": ["pkg:npm/leaf@1.0.0"]},
        ],
    }
    path = tmp_path / "bom.cdx.json"
    path.write_text(json.dumps(bom), encoding="utf-8")
    index = scan_facts.bom_index(str(path))
    parents, total = scan_facts.direct_parents(index, "pkg:npm/leaf@1.0.0")
    assert total == 2
    assert parents == [
        {"purl": "pkg:npm/alpha@1.0.0", "path": ["pkg:npm/alpha@1.0.0", "pkg:npm/mid@1.0.0", "pkg:npm/leaf@1.0.0"]},
        {"purl": "pkg:npm/zeta@1.0.0", "path": ["pkg:npm/zeta@1.0.0", "pkg:npm/leaf@1.0.0"]},
    ]
    capped, total = scan_facts.direct_parents(index, "pkg:npm/leaf@1.0.0", limit=1)
    assert len(capped) == 1 and total == 2
    assert scan_facts.direct_parents(index, "pkg:npm/zeta@1.0.0") == ([], 0)
