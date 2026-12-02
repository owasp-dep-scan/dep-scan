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
