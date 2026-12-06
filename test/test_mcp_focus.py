"""Tests for MCP get_focus, scan_summary verdict, explain_finding/why focus place,
four-way id-order parity, and 32 KB response cap."""

import json
import re
import shutil
from pathlib import Path

from analysis_lib.findings.schemas import validate
from depscan.lib import report as report_lib
from depscan.mcp_server import tools as mcp_tools
from test.mcp_client import call, call_error, drive
from test.scan_fixtures import monorepo_scan, workspace_scan

DSF_RE = re.compile(r"dsf1:[0-9a-f]{64}")


def _seeded_scan(path: Path, *, workspace: bool = False) -> Path:
    if workspace:
        workspace_scan(path)
    else:
        monorepo_scan(path)
    fp = path / "depscan.findings.json"
    doc = json.loads(fp.read_text(encoding="utf-8"))
    # Ensure at least two vulnerability findings enter focus under distinct rules.
    vulns = [
        f
        for f in doc["findings"]
        if f.get("category") == "vulnerability"
        and (f.get("triage") or {}).get("state")
        not in ("not_affected", "false_positive", "resolved")
    ]
    if len(vulns) < 2 and vulns:
        clone = dict(vulns[0])
        clone["id"] = "dsf1:" + "9" * 64
        clone["rule"] = "CVE-2026-99991"
        clone["title"] = "CVE-2026-99991 affects " + (clone.get("components") or ["pkg"])[0]
        doc["findings"].append(clone)
        vulns.append(clone)
    for idx, finding in enumerate(vulns[:2]):
        props = list(finding.get("properties") or [])
        if idx == 0:
            props.append({"name": "depscan:intel:exploits", "value": "true"})
            props.append({"name": "depscan:usage_data", "value": "false"})
        else:
            props.append({"name": "depscan:intel:exploits", "value": "true"})
            props.append({"name": "depscan:direct", "value": "true"})
        finding["properties"] = props
    fp.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_get_focus_levels_limit_unit_filter_grounding_and_next(tmp_path):
    root = tmp_path.resolve()
    ws = _seeded_scan(root / "ws", workspace=True)

    async def scenario(session):
        await call(session, "use_scan", {"scan_dir": str(ws)})
        full = await call(session, "get_focus", {"level": 1, "limit": 5})
        lvl0 = await call(session, "get_focus", {"level": 0})
        unit = full["items"][0]["units"][0]
        scoped = await call(session, "get_focus", {"unit": f"unit:{unit}"})
        bad_limit = await call_error(session, "get_focus", {"limit": 20})
        summary = await call(session, "scan_summary", {})
        first_why = await call(session, "why", {"subject": full["items"][0]["id"]})
        return full, lvl0, scoped, bad_limit, summary, first_why

    full, lvl0, scoped, bad_limit, summary, first_why = drive(scenario, [root])
    validate("depscan-mcp-get_focus-output", full)
    validate("depscan-mcp-get_focus-output", lvl0)
    validate("depscan-mcp-get_focus-output", scoped)
    validate("depscan-mcp-scan_summary-output", summary)
    validate("depscan-why", first_why)

    assert full["level"] == 1
    assert len(full["items"]) >= 2
    assert full["grounding"]["ids"][: len(full["items"])] == [i["id"] for i in full["items"]]
    next_tools = [n["tool"] for n in full["next"]]
    assert "why" in next_tools
    assert "list_findings" in next_tools

    assert lvl0["level"] == 0
    assert "items" not in lvl0
    assert "clusters" not in lvl0
    assert lvl0["verdict"]["sentence"]

    assert all(scoped["items"][0]["units"][0] in item["units"] for item in scoped["items"])
    assert "12" in bad_limit or "maximum" in bad_limit

    # scan_summary includes verdict counts and sentence.
    assert summary["verdict"]["sentence"] == full["verdict"]["sentence"]
    assert summary["verdict"]["total"] == full["verdict"]["total"]

    # why returns focus placement.
    assert first_why["focus"]["inFocus"] is True
    assert first_why["focus"]["position"] == 1


def test_four_way_focus_id_order_matches_across_text_markdown_json_and_mcp(tmp_path, capsys):
    root = tmp_path.resolve()
    scan_dir = _seeded_scan(root / "mono", workspace=False)

    # 1. Text
    assert report_lib.run_report_command([str(scan_dir), "--level", "1"]) == 0
    text_out = capsys.readouterr().out
    focus_section = text_out.split("Focus\n", 1)[1].split("Remedy clusters", 1)[0]
    text_ids = DSF_RE.findall(focus_section)

    # 2. Markdown
    assert (
        report_lib.run_report_command([str(scan_dir), "--format", "markdown", "--level", "1"]) == 0
    )
    md_out = capsys.readouterr().out
    md_focus = md_out.split("**Finding ids**", 1)[1].split("</details>", 1)[0]
    md_ids = DSF_RE.findall(md_focus)

    # 3. JSON
    assert report_lib.run_report_command([str(scan_dir), "--format", "json"]) == 0
    json_out = json.loads(capsys.readouterr().out)
    json_ids = [item["id"] for item in json_out["focus"]["items"]]

    # 4. MCP get_focus
    async def scenario(session):
        return await call(session, "get_focus", {"scan_dir": str(scan_dir)})

    mcp_doc = drive(scenario, [root])
    mcp_ids = [item["id"] for item in mcp_doc["items"]]

    assert len(json_ids) >= 2
    assert text_ids == md_ids == json_ids == mcp_ids


def test_get_focus_stays_under_32kb_on_workspace_copy(tmp_path):
    ws_out = Path.home() / "sandbox" / "p24c" / "out"
    if not ws_out.is_dir():
        return
    from depscan import api

    # A copy of the scan directory with its evidence store and BOMs, so focus
    # items carry their units and projects and clusters their parents, as on
    # the real scan. The large store is linked, not copied (it is only read);
    # the original directory is never written to.
    copy_dir = tmp_path / "ws-copy"
    copy_dir.mkdir()
    for name in ("depscan.manifest.json", "depscan.findings.json", "depscan-projects.json"):
        src = ws_out / name
        if src.is_file():
            (copy_dir / name).write_bytes(src.read_bytes())
    for vdr in ws_out.glob("*.vdr.json"):
        (copy_dir / vdr.name).write_bytes(vdr.read_bytes())
    if (ws_out / "boms").is_dir():
        shutil.copytree(ws_out / "boms", copy_dir / "boms")
    if (ws_out / "evidence.db").is_file():
        (copy_dir / "evidence.db").symlink_to(ws_out / "evidence.db")

    result = api.load_scan(str(copy_dir))
    doc = api.focus(result, use_cache=False)
    validate("depscan-focus", doc)
    assert any(item["units"] for item in doc["items"]), "expected units from evidence.db"
    encoded = json.dumps(doc, separators=(",", ":")).encode("utf-8")
    assert len(encoded) <= mcp_tools.TOOL_BUDGET_BYTES - 2048

    units = sorted({unit for item in doc["items"] for unit in item["units"]})
    calls = [{"limit": 12}] + [{"limit": 12, "unit": f"unit:{unit}"} for unit in units]

    async def scenario(session):
        return [
            await call(session, "get_focus", {"scan_dir": str(copy_dir), **args}) for args in calls
        ]

    # The linked store must be readable, so its directory is a root too.
    roots = [tmp_path.resolve(), ws_out.resolve()]
    for args, mcp_doc in zip(calls, drive(scenario, roots)):
        validate("depscan-mcp-get_focus-output", mcp_doc)
        assert "file" not in mcp_doc, f"get_focus {args} on the workspace copy spilled past 32 KB"
        mcp_encoded = json.dumps(mcp_doc, separators=(",", ":")).encode("utf-8")
        assert len(mcp_encoded) <= mcp_tools.TOOL_BUDGET_BYTES - 2048, (args, len(mcp_encoded))
