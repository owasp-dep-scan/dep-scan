"""Tests for report levels 0-3, --audience, 100-column output, depscan.txt/html
level-2 preservation, why/query focus integration, and end-of-run verdict."""

import io
import json
import re
from pathlib import Path

import pytest

from analysis_lib.findings.decisions import DecisionsError, parse_fail_on
from analysis_lib.findings.schemas import validate
from depscan import api
from depscan.lib import focus as focus_lib
from depscan.lib import focus_render, progress, report as report_lib
from depscan.lib import why_render
from reporting_lib.htmlgen import ReportGenerator
from test.scan_fixtures import monorepo_scan

DATA_DIR = Path(__file__).parent / "data"
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _fixture_with_focus_item(tmp_path: Path) -> Path:
    target = tmp_path / "scan"
    monorepo_scan(target)
    findings_path = target / "depscan.findings.json"
    doc = json.loads(findings_path.read_text(encoding="utf-8"))
    # Give the first finding an intelligence signal and a long component name
    # to test both focus inclusion and 100-column truncation without cutting id.
    first = doc["findings"][0]
    props = list(first.get("properties") or [])
    props.append({"name": "depscan:intel:kev", "value": "true"})
    first["properties"] = props
    findings_path.write_text(json.dumps(doc), encoding="utf-8")
    return target


def test_report_levels_text_and_json_validate_against_schema(tmp_path, capsys):
    scan_dir = _fixture_with_focus_item(tmp_path)
    for level in (0, 1, 2, 3):
        assert report_lib.run_report_command([str(scan_dir), "--level", str(level)]) == 0
        out = capsys.readouterr().out
        assert "Verdict" in out
        if level == 0:
            assert "Focus\n" not in out
            assert "Remedy clusters" not in out
        if level >= 1:
            assert "Focus\n" in out
            assert "Remedy clusters" in out
            assert "Coverage" in out
        if level >= 3:
            assert "Focus details" in out

        assert (
            report_lib.run_report_command(
                [str(scan_dir), "--level", str(level), "--format", "json"]
            )
            == 0
        )
        json_out = capsys.readouterr().out
        payload = json.loads(json_out)
        validate("depscan-report-output", payload)
        validate("depscan-focus", payload["focus"])


def test_audience_presets_and_explicit_level_override(tmp_path, capsys):
    scan_dir = _fixture_with_focus_item(tmp_path)

    # developer: level 1, led by clusters before focus.
    assert report_lib.run_report_command([str(scan_dir), "--audience", "developer"]) == 0
    dev_out = capsys.readouterr().out
    assert dev_out.index("Remedy clusters") < dev_out.index("Focus")
    assert "Vulnerabilities count:" not in dev_out

    # analyst: level 2, led by excluded counts and coverage before focus.
    assert report_lib.run_report_command([str(scan_dir), "--audience", "analyst"]) == 0
    analyst_out = capsys.readouterr().out
    assert analyst_out.index("Excluded") < analyst_out.index("Coverage") < analyst_out.index("Focus")

    # release: level 0 with verdict and coverage, no focus set.
    assert report_lib.run_report_command([str(scan_dir), "--audience", "release"]) == 0
    rel_out = capsys.readouterr().out
    assert "Verdict" in rel_out
    assert "Coverage" in rel_out
    assert "Focus\n" not in rel_out

    # Explicit --level wins over audience default.
    assert (
        report_lib.run_report_command(
            [str(scan_dir), "--audience", "release", "--level", "1"]
        )
        == 0
    )
    override_out = capsys.readouterr().out
    assert "Focus\n" in override_out


def test_100_column_plain_output_never_cuts_finding_ids():
    long_pkg = "pkg:npm/@very-long-organization-scope-name/super-long-package-name-that-exceeds-width@1.2.3"
    fid = "dsf1:" + "a" * 64
    finding = {
        "id": fid,
        "category": "vulnerability",
        "rule": "CVE-2026-99999",
        "title": "A vulnerability with a very long description " * 5,
        "severity": "critical",
        "coverage": {"state": "assessed"},
        "producer": {"name": "dep-scan", "version": "7.0.0"},
        "components": [long_pkg],
        "fix": {"fixed_versions": ["2.0.0"]},
        "properties": [{"name": "depscan:intel:kev", "value": "true"}],
    }
    doc = focus_lib.build_focus([finding])
    for level in (0, 1):
        rendered = focus_render.render_focus_text(doc, level=level, width=100)
        assert not ANSI_RE.search(rendered)
        for line in rendered.splitlines():
            assert len(line) <= 100, f"line exceeds 100 columns ({len(line)}): {line!r}"
        if level == 1:
            assert fid in rendered


def test_why_states_focus_place_and_scan_leads_with_verdict(tmp_path):
    scan_dir = _fixture_with_focus_item(tmp_path)
    result = api.load_scan(str(scan_dir))
    first = result.findings[0]

    finding_why = api.why(result, first["id"])
    validate("depscan-why", finding_why)
    assert finding_why["focus"]["inFocus"] is True
    assert finding_why["focus"]["position"] == 1
    assert finding_why["focus"]["rule"] == "kev-listed"
    assert finding_why["focus"]["movedByIntelligence"] == "kev"
    rendered_finding = why_render.render_text(finding_why)
    assert "focus item #1 (included by rule kev-listed)" in rendered_finding
    assert "moved by intelligence: kev" in rendered_finding

    assert result.handle is not None
    scan_why = api.why(result, result.handle)
    validate("depscan-why", scan_why)
    assert "verdict" in scan_why
    rendered_scan = why_render.render_text(scan_why)
    assert rendered_scan.index("Verdict") < rendered_scan.index(f"Scan {result.handle}")


def test_query_focus_selector_works_and_gate_refuses_it(tmp_path):
    scan_dir = _fixture_with_focus_item(tmp_path)
    result = api.load_scan(str(scan_dir))

    in_focus = api.query(result, focus="in")
    validate("depscan-query", in_focus)
    assert in_focus["total"] == 1
    assert in_focus["selectors"]["focus"] == "in"

    from_where = api.query(result, where="focus=in")
    validate("depscan-query", from_where)
    assert from_where["total"] == 1

    excluded = api.query(result, focus="excluded")
    validate("depscan-query", excluded)
    assert in_focus["total"] + excluded["total"] == len(result.findings)

    # Gate grammar strictly refuses focus (gating on a capped list depends on cap).
    with pytest.raises(DecisionsError, match="not a selector"):
        parse_fail_on("focus=in")


def test_recorded_txt_and_html_keep_prioritized_section_at_default_level(tmp_path):
    """Recording level-2 output keeps Prioritized Vulnerabilities in depscan.txt
    and depscan.html for htmlgen.py even when the terminal defaults to level 1."""
    from rich.console import Console

    from analysis_lib import Counts, VdrAnalysisKV
    from analysis_lib.output import generate_console_output, output_priority_suggestions

    rec = Console(record=True, file=io.StringIO(), width=150, force_terminal=False)
    vdr = {
        "id": "CVE-2024-47081",
        "bom-ref": "CVE-2024-47081/pkg:pypi/requests@2.31.0",
        "matched_by": "pkg:pypi/requests@2.31.0",
        "purl_prefix": "pkg:pypi/requests",
        "fixed_location": "2.32.4",
        "ratings": [{"severity": "high", "score": 7.5}],
        "insights": ["Reachable and Exploitable"],
        "affects": [
            {
                "ref": "pkg:pypi/requests@2.31.0",
                "versions": [
                    {"version": "2.31.0", "status": "affected"},
                    {"version": "2.32.4", "status": "unaffected"},
                ],
            }
        ],
        "properties": [{"name": "depscan:prioritized", "value": "true"}],
    }
    opts = VdrAnalysisKV(
        "python",
        init_results=[],
        pkg_aliases={},
        purl_aliases={},
        suggest_mode=False,
        scoped_pkgs={},
        no_vuln_table=False,
        console=rec,
    )
    pkg_group_rows, table = generate_console_output(
        [vdr], {}, {"CVE-2024-47081/pkg:pypi/requests@2.31.0"}, opts
    )
    output_priority_suggestions(
        Counts(),
        {},
        opts,
        pkg_group_rows,
        [vdr],
        {"pkg:pypi/requests@2.31.0": 1},
        {},
        {},
        {},
        {},
        {},
        {},
        {},
        table,
    )
    txt_file = tmp_path / "depscan.txt"
    html_file = tmp_path / "depscan.html"
    rec.save_text(str(txt_file), clear=False)
    rec.save_html(str(html_file), clear=False)
    ReportGenerator(
        input_rich_html_path=str(html_file),
        report_output_path=str(html_file),
        raw_content=False,
    ).parse_and_generate_report()

    txt = txt_file.read_text(encoding="utf-8")
    html = html_file.read_text(encoding="utf-8")
    assert "Prioritized Vulnerabilities" in txt
    assert "Vulnerability Disclosure Report" in txt
    assert "CVE-2024-47081" in html


def test_end_of_run_summary_prints_verdict_sentence(tmp_path, capsys):
    from types import SimpleNamespace

    ctx = SimpleNamespace(
        scan_dir=SimpleNamespace(stages=[{"name": "setup", "status": "completed"}]),
        reports_dir=str(tmp_path),
        focus_document={
            "verdict": {
                "sentence": "0 findings need action (0 findings in total). Not assessed: 0 findings, 0 stage/analyzer gaps."
            }
        },
    )
    reporter = progress.RunReporter(ctx, report=True)
    reporter._print_summary()
    err = capsys.readouterr().err
    assert "Verdict: 0 findings need action (0 findings in total)." in err


def test_text_clusters_list_one_line_per_target_and_unresolved_clusters():
    from analysis_lib.findings.clusters import build_remedy_clusters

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
        finding("3", "pkg:npm/x@3.0.0", ["2.0.0"]),
    ]
    doc = {
        "clusters": [focus_lib._serialize_cluster(c) for c in build_remedy_clusters(findings)],
        "clustersTotal": 2,
    }
    lines = focus_render._cluster_lines(doc)
    assert any("npm/ws -> 2 targets" in line for line in lines)
    assert "     7.4.6 -> 7.5.10 (major:no, check:not-checked)" in lines
    assert "     npm install ws@8.20.1" in lines
    assert any("npm/x no fixing upgrade (1 unresolved)" in line for line in lines)
    assert all(len(line) <= focus_render.MAX_LINE_WIDTH for line in lines)
