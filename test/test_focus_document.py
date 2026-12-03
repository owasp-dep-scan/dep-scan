"""Tests for the depscan-focus document, caching, manifest role, and workspace support."""

import json
import os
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

    # A new triage decision written into the decisions file on disk changes
    # the document instead of serving the stale cached copy: api.focus applies
    # the file as it is now, as depscan report does.
    if computed["items"]:
        target_id = computed["items"][0]["id"]
    else:
        target_id = result.findings[0]["id"]
    decisions_file = _recorded_decisions_file(target)
    with open(decisions_file, "a", encoding="utf-8") as handle:
        handle.write(
            f'\n[[triage]]\nfinding = "{target_id}"\nstate = "not_affected"\n'
            'justification = "code_not_reachable"\nauthor = "reviewer"\n'
        )
    updated = api.focus(api.load_scan(str(target)), use_cache=True)
    validate("depscan-focus", updated)
    assert updated != cached
    assert updated["verdict"]["excludedByReason"].get("triaged", 0) >= 1
    assert updated["cache"]["decisionsSha256"] != cached["cache"]["decisionsSha256"]


def _recorded_decisions_file(target: Path) -> Path:
    manifest = json.loads((target / scan_directory.MANIFEST_FILE).read_text(encoding="utf-8"))
    return (target / manifest["decisions"]["file"]).resolve()


def test_every_surface_sees_a_decision_made_after_the_scan(tmp_path):
    """report, api.focus (get_focus and scan_summary), why and query --focus
    all apply the decisions file as it is on disk now."""
    from depscan.lib import scan_query
    from depscan.mcp_server import tools

    target = tmp_path / "ws"
    workspace_scan(target)
    _add_known_exploits(target)
    before = api.focus(api.load_scan(str(target)))
    assert before["items"], "the fixture needs a focus item"
    first = before["items"][0]["id"]
    scan_directory.atomic_write_json(str(target / scan_directory.FOCUS_FILE), before)
    with open(_recorded_decisions_file(target), "a", encoding="utf-8") as handle:
        handle.write(
            f'\n[[triage]]\nfinding = "{first}"\nstate = "not_affected"\n'
            'justification = "code_not_reachable"\nauthor = "reviewer"\n'
        )
    roots = (str(tmp_path),)
    focus_doc = api.focus(api.load_scan(str(target)))
    assert first not in [item["id"] for item in focus_doc["items"]]
    mcp_doc, _, _ = tools.get_focus_tool({"scan_dir": str(target)}, roots)
    assert first not in [item["id"] for item in mcp_doc["items"]]
    summary, _, _ = tools.scan_summary_tool({"scan_dir": str(target)}, roots)
    assert summary["verdict"] == focus_doc["verdict"]
    queried = scan_query.query(api.load_scan(str(target)), focus="in")
    assert [row["id"] for row in queried["findings"]] == [
        item["id"] for item in focus_doc["items"]
    ]
    result = api.load_scan(str(target))
    finding = next(f for f in result.findings if f["id"] == first)
    place = focus_lib.finding_focus_place(result, finding)
    assert (place["status"], place["rule"]) == ("excluded", "triaged")


def _add_known_exploits(target: Path) -> None:
    """Mark every vulnerability of the fixture as carrying known exploits in a
    scan without usage data, so the bundled table includes them."""
    path = target / scan_directory.FINDINGS_FILE
    document = json.loads(path.read_text(encoding="utf-8"))
    for finding in document["findings"]:
        if finding.get("category") == "vulnerability":
            props = [
                p
                for p in finding.get("properties") or []
                if p.get("name") not in ("depscan:insights", "depscan:usage_data")
            ]
            props.append({"name": "depscan:insights", "value": "Known Exploits"})
            props.append({"name": "depscan:usage_data", "value": "false"})
            finding["properties"] = props
    path.write_text(json.dumps(document), encoding="utf-8")


def test_workspace_two_unit_focus_items_and_clusters_carry_units_and_projects(tmp_path):
    target = tmp_path / "ws"
    workspace_scan(target)
    result = api.load_scan(str(target))
    # Add an exploit signal so the shared lodash finding enters the focus set.
    for finding in result.findings:
        if "lodash" in str(finding.get("components")):
            props = list(finding.get("properties") or [])
            props.append({"name": "depscan:insights", "value": "Known Exploits"})
            props.append({"name": "depscan:usage_data", "value": "false"})
            finding["properties"] = props

    doc = api.focus(result, use_cache=False, reapply_decisions=False)
    validate("depscan-focus", doc)
    assert doc["items"], "expected lodash known-exploits finding in focus"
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


def _scan_with_candidates(target: Path, count: int = 8) -> Path:
    """The workspace fixture with ``count`` findings that the bundled table
    includes (known exploits on a scan without usage data), no decisions
    file, and no cached focus document."""
    workspace_scan(target)
    _add_known_exploits(target)
    path = target / scan_directory.FINDINGS_FILE
    document = json.loads(path.read_text(encoding="utf-8"))
    vulns = [f for f in document["findings"] if f.get("category") == "vulnerability"]
    for index in range(len(document["findings"]), count):
        clone = json.loads(json.dumps(vulns[0]))
        clone["id"] = f"dsf1:{index:064x}"
        clone["rule"] = f"CVE-2026-{90000 + index}"
        document["findings"].append(clone)
    for finding in document["findings"]:
        finding.pop("triage", None)
    path.write_text(json.dumps(document), encoding="utf-8")
    _edit_manifest(target, lambda manifest: manifest.update({"decisions": None}))
    return target


def _edit_manifest(target: Path, change) -> None:
    path = target / scan_directory.MANIFEST_FILE
    manifest = json.loads(path.read_text(encoding="utf-8"))
    change(manifest)
    path.write_text(json.dumps(manifest), encoding="utf-8")


def test_every_surface_uses_the_focus_limit_the_scan_recorded(tmp_path):
    from depscan.lib import scan_query

    target = _scan_with_candidates(tmp_path / "ws")
    _edit_manifest(target, lambda manifest: manifest["options"].update({"focus_limit": 5}))
    result = api.load_scan(str(target))
    doc = api.focus(result)
    assert doc["rules"]["limit"] == 5
    assert doc["verdict"]["focusCount"] == 5
    assert doc["verdict"]["candidates"] == 8
    in_focus = scan_query.query(api.load_scan(str(target)), focus="in")
    assert [row["id"] for row in in_focus["findings"]] == [item["id"] for item in doc["items"]]
    excluded = scan_query.query(api.load_scan(str(target)), focus="excluded")
    assert excluded["total"] == doc["verdict"]["excludedTotal"]
    in_ids = {item["id"] for item in doc["items"]}
    below = next(f for f in result.findings if f["id"] not in in_ids)
    place = focus_lib.finding_focus_place(api.load_scan(str(target)), below)
    assert (place["inFocus"], place["rule"], place["limit"]) == (False, "below-cap", 5)


def test_query_focus_lists_findings_in_focus_order(tmp_path):
    from depscan.lib import scan_query

    target = _scan_with_candidates(tmp_path / "ws")
    # A low-grade malware finding: first in focus order (row 1), last in the
    # query's rank order (grade first).
    path = target / scan_directory.FINDINGS_FILE
    document = json.loads(path.read_text(encoding="utf-8"))
    for finding in document["findings"]:
        finding["exploitability"] = {"grade": "high", "axes": {"reach": "unknown"}}
    malware = document["findings"][-1]
    malware["category"] = "malware"
    malware["exploitability"] = {"grade": "low", "axes": {"reach": "unknown"}}
    path.write_text(json.dumps(document), encoding="utf-8")
    doc = api.focus(api.load_scan(str(target)))
    focus_ids = [item["id"] for item in doc["items"]]
    assert focus_ids[0] == malware["id"]
    queried = scan_query.query(api.load_scan(str(target)), focus="in")
    assert [row["id"] for row in queried["findings"]] == focus_ids
    ranked = scan_query.query(api.load_scan(str(target)), grades=["high", "low"])
    assert [row["id"] for row in ranked["findings"]][-1] == malware["id"]


def _rules_file(directory: Path, limit: int = 5) -> Path:
    bundled = (
        Path(focus_lib.__file__).resolve().parents[2]
        / "packages/analysis-lib/src/analysis_lib/data/focus_rules.yaml"
    )
    text = bundled.read_text(encoding="utf-8").replace("limit: 10", f"limit: {limit}")
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "rules5.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_the_recorded_focus_rules_table_is_read_exactly(tmp_path):
    from analysis_lib.findings.focus_rules import load_focus_rules

    from depscan.lib import scan_query

    target = _scan_with_candidates(tmp_path / "ws")
    # A table named for the scan whose file name says nothing about focus:
    # the reader must not guess from input names.
    rules_path = _rules_file(tmp_path / "fx")
    renamed = rules_path.with_name("team-table.yaml")
    rules_path.rename(renamed)
    rules = load_focus_rules(str(renamed))
    record = focus_lib.rules_record(rules, str(target))
    assert record["file"] == "../fx/team-table.yaml"
    _edit_manifest(target, lambda manifest: manifest.update({"focusRules": record}))
    doc = api.focus(api.load_scan(str(target)))
    assert (doc["rules"]["source"], doc["rules"]["limit"]) == ("override", 5)
    assert doc["verdict"]["focusCount"] == 5
    queried = scan_query.query(api.load_scan(str(target)), focus="in")
    assert queried["total"] == 5

    # A changed table stops every reader with the reason, never a fallback.
    renamed.write_text(renamed.read_text(encoding="utf-8") + "\n# edited\n", encoding="utf-8")
    import pytest

    with pytest.raises(focus_lib.FocusRulesUnavailable, match="changed since the scan"):
        api.focus(api.load_scan(str(target)))
    with pytest.raises(scan_query.QueryError, match="changed since the scan"):
        scan_query.query(api.load_scan(str(target)), focus="in")
    renamed.unlink()
    with pytest.raises(focus_lib.FocusRulesUnavailable, match="cannot be found"):
        api.focus(api.load_scan(str(target)))
    # Naming a table on this run still works.
    other = _rules_file(tmp_path / "other", limit=6)
    assert api.focus(api.load_scan(str(target)), focus_rules=str(other))["rules"]["limit"] == 6


def test_a_rules_table_outside_the_server_roots_is_reported(tmp_path):
    import pytest

    from analysis_lib.findings.focus_rules import load_focus_rules
    from depscan.mcp_server import tools

    root = tmp_path / "root"
    target = _scan_with_candidates(root / "ws")
    rules_path = _rules_file(tmp_path / "outside")
    record = focus_lib.rules_record(load_focus_rules(str(rules_path)), str(target))
    _edit_manifest(target, lambda manifest: manifest.update({"focusRules": record}))
    with pytest.raises(tools.ToolError, match="outside the directories this server may read"):
        tools.get_focus_tool({"scan_dir": str(target)}, (str(root),))
    with pytest.raises(tools.ToolError, match="outside the directories this server may read"):
        tools.scan_summary_tool({"scan_dir": str(target)}, (str(root),))


def test_scan_records_relative_focus_rules_against_its_working_directory(tmp_path, monkeypatch):
    from analysis_lib.findings.focus_rules import load_focus_rules

    _rules_file(tmp_path / "fx")
    monkeypatch.chdir(tmp_path)
    reports = tmp_path / "out"
    reports.mkdir()
    # stage_setup resolves a relative --focus-rules against the working
    # directory before recording it; the record names the same file.
    absolute = os.path.abspath("fx/rules5.yaml")
    record = focus_lib.rules_record(load_focus_rules(absolute), str(reports))
    assert record["file"] == "../fx/rules5.yaml"
    from depscan.lib.decisions import resolve_recorded

    assert resolve_recorded(record["file"], str(reports)) == absolute


def test_item_next_commands_name_the_scan_directory(tmp_path):
    import shlex

    target = _scan_with_candidates(tmp_path / "with space")
    doc = api.focus(api.load_scan(str(target)))
    command = next(step for step in doc["items"][0]["next"] if step["kind"] == "why")["command"]
    tokens = shlex.split(command)
    assert tokens[:2] == ["depscan", "why"]
    assert tokens[3] == os.path.abspath(str(target))


def test_manifest_records_the_focus_rules_table(tmp_path):
    from analysis_lib.findings.focus_rules import load_focus_rules

    target = tmp_path / "ws"
    workspace_scan(target)
    manifest = json.loads((target / scan_directory.MANIFEST_FILE).read_text(encoding="utf-8"))
    bundled = focus_lib.rules_record(load_focus_rules(), str(target))
    assert set(bundled) == {"source", "sha256"}
    manifest["focusRules"] = bundled
    validate("depscan-manifest", manifest)
    override = focus_lib.rules_record(
        load_focus_rules(str(_rules_file(tmp_path / "fx"))), str(target)
    )
    manifest["focusRules"] = override
    validate("depscan-manifest", manifest)
