"""Tests for Markdown and pull-request summaries (depscan report --format markdown)."""

import json
from pathlib import Path

from depscan import api
from depscan.lib import focus as focus_lib
from depscan.lib import markdown_report, report as report_lib
from test.scan_fixtures import monorepo_scan


def test_markdown_escaping_neutralises_pipes_backticks_script_and_newlines():
    fid = "dsf1:" + "b" * 64
    hostile_title = "Bad | title with `backtick` and <script>alert(1)</script>\nsecond line"
    finding = {
        "id": fid,
        "category": "vulnerability",
        "rule": "CVE-2026-12345",
        "title": hostile_title,
        "severity": "critical",
        "coverage": {"state": "assessed"},
        "producer": {"name": "dep-scan", "version": "7.0.0"},
        "components": ["pkg:npm/evil-pkg|name@1.0.0"],
        "fix": {"fixed_versions": ["2.0.0"]},
        "properties": [{"name": "depscan:intel:kev", "value": "true"}],
    }
    doc = focus_lib.build_focus([finding])
    md = markdown_report.render_markdown_report(
        doc,
        level=1,
        report_url="https://ci.example.com/runs/42/report.html",
    )
    assert "<script>" not in md
    assert "&lt;script&gt;" in md
    assert "\\|" in md
    assert "\\`backtick\\`" in md
    assert fid in md
    assert "[View full report](https://ci.example.com/runs/42/report.html)" in md
    # Ensure no newline broke the focus table row.
    focus_row = next(line for line in md.splitlines() if fid in line)
    assert "second line" in focus_row


def test_markdown_summary_stays_under_65000_chars_on_huge_scan():
    findings: list[dict[str, object]] = []
    for i in range(500):
        findings.append(
            {
                "id": f"dsf1:{i:064x}",
                "category": "vulnerability" if i < 100 else "supply-chain",
                "rule": f"CVE-2026-{i:04d}" if i < 100 else f"CI-{i:03d}",
                "title": ("Very long advisory description text " * 20) + str(i),
                "severity": "critical" if i < 20 else "high",
                "confidence": "high",
                "coverage": {"state": "assessed"},
                "producer": {"name": "dep-scan", "version": "7.0.0"},
                "components": [f"pkg:npm/pkg-{i % 40}@1.0.0"],
                "fix": {"fixed_versions": ["2.0.0"]} if i < 100 else None,
                "properties": (
                    [{"name": "depscan:intel:kev", "value": "true"}] if i < 20 else []
                ),
            }
        )
        findings[-1] = {k: v for k, v in findings[-1].items() if v is not None}

    doc = focus_lib.build_focus(findings)
    md = markdown_report.render_markdown_report(doc, level=3)
    assert len(md) <= markdown_report.MAX_MARKDOWN_CHARS
    assert "## Verdict" in md
    assert "## Focus set" in md
    assert "## Remedy clusters" in md
    assert "## Coverage and not assessed" in md
    assert "omitted" in md or "below the focus cap" in md


def test_markdown_summary_on_workspace_copy_stays_under_65000_chars():
    ws_out = Path.home() / "sandbox" / "p24c" / "out"
    if not ws_out.is_dir():
        return
    result = api.load_scan(str(ws_out))
    doc = api.focus(result, use_cache=False)
    md = markdown_report.render_markdown_report(doc, level=1)
    assert len(md) <= markdown_report.MAX_MARKDOWN_CHARS
    assert "## Verdict" in md


def test_report_markdown_cli_with_baseline_diff_and_levels(tmp_path, capsys):
    base_dir = tmp_path / "base"
    new_dir = tmp_path / "new"
    monorepo_scan(base_dir)
    monorepo_scan(new_dir)

    # Remove the first finding from base so it appears as new in the diff.
    base_fp = base_dir / "depscan.findings.json"
    base_doc = json.loads(base_fp.read_text(encoding="utf-8"))
    removed_id = base_doc["findings"][0]["id"]
    base_doc["findings"] = base_doc["findings"][1:]
    base_fp.write_text(json.dumps(base_doc), encoding="utf-8")

    # Put a focus item in new_dir so focus table is populated.
    new_fp = new_dir / "depscan.findings.json"
    new_doc = json.loads(new_fp.read_text(encoding="utf-8"))
    props = list(new_doc["findings"][0].get("properties") or [])
    props.append({"name": "depscan:intel:kev", "value": "true"})
    new_doc["findings"][0]["properties"] = props
    new_fp.write_text(json.dumps(new_doc), encoding="utf-8")

    exit_code = report_lib.run_report_command(
        [
            str(new_dir),
            "--format",
            "markdown",
            "--baseline",
            str(base_dir),
            "--report-url",
            "https://example.org/scan/1",
        ]
    )
    assert exit_code == 0
    md = capsys.readouterr().out
    assert "# OWASP dep-scan summary" in md
    assert "## Verdict" in md
    assert "## Focus set" in md
    assert "## Baseline comparison" in md
    assert "**1** new" in md
    assert removed_id in md
    assert "[View full report](https://example.org/scan/1)" in md
    assert len(md) <= markdown_report.MAX_MARKDOWN_CHARS

    # Verify levels 0, 1, 2, 3 all succeed in markdown format.
    for lvl in ("0", "1", "2", "3"):
        assert (
            report_lib.run_report_command([str(new_dir), "--format", "markdown", "--level", lvl])
            == 0
        )
        out = capsys.readouterr().out
        assert "## Verdict" in out
        if lvl == "0":
            assert "## Focus set" not in out
        else:
            assert "## Focus set" in out
        if lvl == "3":
            assert "## Focus details" in out


def test_javascript_url_is_dropped_from_report_url():
    doc = focus_lib.build_focus([])
    md = markdown_report.render_markdown_report(doc, report_url="javascript:alert(1)")
    assert "javascript:" not in md
    assert "View full report" not in md


def test_cluster_rows_show_each_target_and_no_placeholder_command():
    from analysis_lib.findings.clusters import build_remedy_clusters
    from depscan.lib import focus as focus_lib
    from depscan.lib.markdown_report import _section_clusters

    def finding(fid, comp, fixed):
        return {
            "id": "dsf1:" + fid * 64,
            "category": "vulnerability",
            "rule": "CVE-" + fid,
            "title": "t",
            "severity": "high",
            "coverage": {"state": "assessed"},
            "producer": {"name": "dep-scan", "version": "7.0.0"},
            "components": [comp],
            "fix": {"fixed_versions": fixed},
        }

    findings = [
        finding("1", "pkg:npm/ws@7.4.6", ["7.5.10"]),
        finding("2", "pkg:npm/ws@8.18.0", ["8.20.1"]),
        finding("3", "pkg:maven/org.a/b@1.0", ["1.2"]),
    ]
    doc = {
        "clusters": [focus_lib._serialize_cluster(c) for c in build_remedy_clusters(findings)],
        "clustersTotal": 2,
    }
    text = _section_clusters(doc)
    assert "7.4.6 -&gt; 7.5.10; 8.18.0 -&gt; 8.20.1" in text
    assert "`npm install ws@7.5.10`<br>`npm install ws@8.20.1`" in text
    assert "None" not in text
    assert "Update org.a:b to 1.2 in pom.xml" in text
