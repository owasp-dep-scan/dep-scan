"""Tests for Markdown and pull-request summaries (depscan report --format markdown)."""

import json
import re
from pathlib import Path

import pytest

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
    # A supply-chain finding's row shows its title, so the hostile text
    # reaches a table cell.
    doc["items"][0]["category"] = "supply-chain"
    doc["items"][0]["title"] = hostile_title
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
    focus_row = next(line for line in md.splitlines() if "CVE-2026-12345" in line)
    assert focus_row.startswith("| evil-pkg\\|name 1.0.0 |")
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
                "properties": ([{"name": "depscan:intel:kev", "value": "true"}] if i < 20 else []),
            }
        )
        findings[-1] = {k: v for k, v in findings[-1].items() if v is not None}

    doc = focus_lib.build_focus(findings)
    md = markdown_report.render_markdown_report(doc, level=3)
    assert len(md) <= markdown_report.MAX_MARKDOWN_CHARS
    assert md.startswith("### OWASP dep-scan: ")
    assert "| Package | Findings | Severity | Fix |" in md
    assert "<summary>Scan details</summary>" in md
    assert "also match the focus rules" in md


def test_markdown_summary_on_workspace_copy_stays_under_65000_chars():
    ws_out = Path.home() / "sandbox" / "p24c" / "out"
    if not ws_out.is_dir():
        return
    result = api.load_scan(str(ws_out))
    doc = api.focus(result, use_cache=False)
    md = markdown_report.render_markdown_report(doc, level=1)
    assert len(md) <= markdown_report.MAX_MARKDOWN_CHARS
    assert md.startswith("### OWASP dep-scan: ")


def test_report_markdown_cli_with_baseline_diff_and_levels(tmp_path, capsys):
    base_dir = tmp_path / "base"
    new_dir = tmp_path / "new"
    monorepo_scan(base_dir)
    monorepo_scan(new_dir)

    # Remove the first finding from base so it appears as new in the diff.
    base_fp = base_dir / "depscan.findings.json"
    base_doc = json.loads(base_fp.read_text(encoding="utf-8"))
    removed_id = base_doc["findings"][0]["id"]
    removed_rule = base_doc["findings"][0]["rule"]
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
    assert md.startswith("### OWASP dep-scan: ")
    assert "This pull request adds 1 finding, none that needs attention." in md
    assert "**Compared with the base branch:** 1 new," in md
    new_rows = md.split("New findings (1):", 1)[1].split("\n\n", 2)[1]
    assert f"`{removed_rule}`" in new_rows
    assert removed_id not in md
    assert "[View full report](https://example.org/scan/1)" in md
    assert len(md) <= markdown_report.MAX_MARKDOWN_CHARS

    # Verify levels 0, 1, 2, 3 all succeed in markdown format.
    for lvl in ("0", "1", "2", "3"):
        assert (
            report_lib.run_report_command([str(new_dir), "--format", "markdown", "--level", lvl])
            == 0
        )
        out = capsys.readouterr().out
        assert out.startswith("### OWASP dep-scan: ")
        if lvl == "0":
            assert "| Package |" not in out and "<details>" not in out
        else:
            assert "<summary>Scan details</summary>" in out
        if lvl != "3":
            assert "focus rule `" not in out


def test_javascript_url_is_dropped_from_report_url():
    doc = focus_lib.build_focus([])
    md = markdown_report.render_markdown_report(doc, report_url="javascript:alert(1)")
    assert "javascript:" not in md
    assert "View full report" not in md


def test_cluster_rows_show_each_target_and_no_placeholder_command():
    from analysis_lib.findings.clusters import build_remedy_clusters
    from depscan.lib import focus as focus_lib
    from depscan.lib.markdown_report import _Caps, _detail_clusters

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
    text = _detail_clusters(doc, _Caps())
    assert text is not None
    assert "- ws: upgrade 7.4.6 to 7.5.10 and 8.18.0 to 8.20.1" in text
    assert "`npm install ws@7.5.10`, `npm install ws@8.20.1`" in text
    assert "None" not in text
    assert (
        "- org.a/b: update org.a:b to 1.2 in pom.xml (or build.gradle) (fixes 1 finding)" in text
    )


def _outside_code_spans(md: str) -> str:
    return re.sub(r"`[^`\n]*`", "", md)


def _babel_doc():
    fid = "dsf1:" + "c" * 64
    finding = {
        "id": fid,
        "category": "vulnerability",
        "rule": "CVE-2023-45133",
        "title": "Arbitrary code execution in @babel/traverse, see #123",
        "severity": "critical",
        "coverage": {"state": "assessed"},
        "producer": {"name": "dep-scan", "version": "7.0.0"},
        "components": ["pkg:npm/@babel/traverse@7.22.0"],
        "fix": {"fixed_versions": ["7.23.2"]},
        "properties": [{"name": "depscan:intel:kev", "value": "true"}],
    }
    doc = focus_lib.build_focus([finding])
    # Text a project or an advisory can carry, set after the builder's caps.
    doc["items"][0]["title"] = (
        "Code execution in @babel/traverse fixes #123 (cc @octocat) "
        "http://evil.example/x and www.evil.com ~~struck~~ mail me@example.com"
    )
    doc["verdict"]["notAssessedStages"] = [
        {"stage": "enrichment", "reason": "ask @org/team about #42 at https://evil.example"}
    ]
    doc["verdict"]["notAssessedStagesTotal"] = 1
    return doc, fid


def test_markdown_neutralises_mentions_issue_references_links_and_tildes():
    doc, fid = _babel_doc()
    md = markdown_report.render_markdown_report(
        doc, level=3, report_url="https://ci.example.com/runs/42"
    )
    outside = _outside_code_spans(md)
    # GitHub links nothing inside a code span; outside one, no @name, #123,
    # bare URL, www. link or ~~strikethrough~~ may survive.
    assert not re.search(r"[@#][0-9A-Za-z]", outside), outside
    assert "http://" not in outside and "https://evil" not in outside
    assert "www.evil" not in outside
    assert not re.search(r"(?<!\\)~", outside)
    # The package keeps its scope, defanged, and the report link is the
    # only link.
    assert "@\u200dbabel/traverse 7.22.0" in md
    assert re.findall(r"\]\(", md) == ["]("]
    assert "[View full report](https://ci.example.com/runs/42)" in md
    assert fid in md


def _huge_focus_doc():
    findings = []
    for i in range(60):
        findings.append(
            {
                "id": f"dsf1:{i:064x}",
                "category": "vulnerability",
                "rule": f"CVE-2026-{i:04d}",
                "title": f"t{i}",
                "severity": "critical" if i < 12 else "high",
                "coverage": {"state": "assessed"},
                "producer": {"name": "dep-scan", "version": "7.0.0"},
                "components": [f"pkg:npm/pkg-{i}@1.0.0"],
                "fix": {"fixed_versions": ["2.0.0"]},
                "properties": [{"name": "depscan:intel:kev", "value": "true"}],
            }
        )
    doc = focus_lib.build_focus(findings)
    for item in doc["items"]:
        item["title"] = "T|" * 3000
    doc["verdict"]["notAssessedStages"] = [
        {"stage": "inventory", "projectType": "js", "reason": "R " * 400} for _ in range(10)
    ]
    doc["verdict"]["notAssessedStagesTotal"] = 117
    doc["verdict"]["gate"] = {
        "ran": True,
        "status": "fail",
        "exitCode": 3,
        "failed": 40,
        "warned": 0,
        "requireFailed": 0,
    }
    expectations = {
        "results": [
            {
                "id": f"e{i}",
                "kind": "expect",
                "status": "fail",
                "findings": [],
                "description": "D" * 3000,
            }
            for i in range(40)
        ]
    }
    return doc, expectations


def _assert_whole_rows(md):
    for line in md.splitlines():
        if line.startswith("|"):
            assert line.rstrip().endswith("|"), f"row cut: {line[-80:]!r}"


def test_markdown_budget_shortens_cells_and_drops_whole_rows_never_items():
    doc, expectations = _huge_focus_doc()
    ids = [item["id"] for item in doc["items"]]
    md = markdown_report.render_markdown_report(
        doc, level=3, expectations=expectations, report_url="https://ci.example.com/r/1"
    )
    assert len(md) <= markdown_report.MAX_MARKDOWN_CHARS
    assert all(fid in md for fid in ids)
    assert (
        "**Analysis that did not run or was incomplete**" in md and "**Policy gate** failed." in md
    )
    assert "[View full report](https://ci.example.com/r/1)" in md
    assert "T|" * 100 not in md
    _assert_whole_rows(md)

    # A tight budget leaves rows out and says what it left out, keeping the
    # verdict, every focus item and the report link.
    small = markdown_report.render_markdown_report(
        doc,
        level=3,
        expectations=expectations,
        report_url="https://ci.example.com/r/1",
        max_chars=9000,
    )
    assert len(small) <= 9000
    assert small.startswith("### OWASP dep-scan: 10 findings need your attention")
    assert all(fid in small for fid in ids)
    assert "[View full report](https://ci.example.com/r/1)" in small
    assert "fit GitHub's comment size limit" in small
    assert "focus rule `" not in small
    assert "truncated" not in small
    _assert_whole_rows(small)


def test_markdown_levels_bound_the_sections(tmp_path, capsys):
    scan_dir = tmp_path / "scan"
    monorepo_scan(scan_dir)

    def md(*extra):
        code = report_lib.run_report_command([str(scan_dir), "--format", "markdown", *extra])
        assert code == 0
        return capsys.readouterr().out

    level1, level2 = md("--level", "1"), md("--level", "2")
    assert "**Not in focus**" not in level1
    assert "**Not in focus**" in level2
    analyst0 = md("--audience", "analyst", "--level", "0")
    assert analyst0.startswith("### OWASP dep-scan: ")
    for part in (
        "<details>",
        "| Package |",
        "**Not in focus**",
        "**Analysis that did not run or was incomplete**",
    ):
        assert part not in analyst0
    # The release preset adds the coverage lines to level 0.
    doc = _focus_doc_of([])
    doc["verdict"]["notAssessedStages"] = [{"stage": "enrichment", "reason": "no slices"}]
    doc["verdict"]["notAssessedStagesTotal"] = 1
    release = markdown_report.render_markdown_report(doc, level=0, audience="release", preset=True)
    assert "- enrichment: no slices" in release
    assert "| Package |" not in release


def test_report_json_refuses_level_and_audience(tmp_path, capsys):
    scan_dir = tmp_path / "scan"
    monorepo_scan(scan_dir)
    for extra in (["--level", "1"], ["--audience", "analyst"]):
        code = report_lib.run_report_command([str(scan_dir), "--format", "json", *extra])
        assert code == 2
        document = json.loads(capsys.readouterr().out)
        assert document["error"]["exitCode"] == 2
        assert "--format json" in json.dumps(document)


@pytest.mark.parametrize(
    "url",
    [
        "javascript:alert(1)",
        " JaVaScRiPt:alert(1)",
        "java&#09;script:alert(1)",
        "&#106;avascript:alert(1)",
        "data:text/html,x",
        "vbscript:x",
        "ftp://example.com/x",
        "http://",
        "https:///path",
        "//example.com/x",
        "example.com/x",
        "",
    ],
)
def test_report_url_other_than_http_or_https_is_a_usage_error(tmp_path, capsys, url):
    scan_dir = tmp_path / "scan"
    monorepo_scan(scan_dir)
    code = report_lib.run_report_command(
        [str(scan_dir), "--format", "markdown", "--report-url", url]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert "--report-url" in captured.err
    assert captured.out == ""


def test_report_url_accepts_http_and_https_in_any_case(tmp_path, capsys):
    scan_dir = tmp_path / "scan"
    monorepo_scan(scan_dir)
    code = report_lib.run_report_command(
        [str(scan_dir), "--format", "markdown", "--report-url", " HTTPS://ci.example.com/a(b) "]
    )
    assert code == 0
    assert "[View full report](HTTPS://ci.example.com/a%28b%29)" in capsys.readouterr().out


def _focus_doc_of(findings):
    return focus_lib.build_focus(
        [
            {
                "category": "vulnerability",
                "title": "t",
                "coverage": {"state": "assessed"},
                "producer": {"name": "dep-scan", "version": "7.0.0"},
                "properties": [{"name": "depscan:intel:kev", "value": "true"}],
                **f,
            }
            for f in findings
        ]
    )


def test_clean_scan_is_one_line_with_no_zero_counts():
    doc = _focus_doc_of([])
    md = markdown_report.render_markdown_report(doc, report_url="https://ci.example.com/r/1")
    assert md == (
        "### OWASP dep-scan: no findings need your attention\n\n"
        "<details>\n<summary>Scan details</summary>\n\n"
        "The scan found no findings.\n\n</details>\n\n"
        "[View full report](https://ci.example.com/r/1)\n"
    )
    with_baseline = markdown_report.render_markdown_report(
        doc,
        diff_doc={
            "summary": {"new": 0, "fixed": 0, "changed": 0, "unchanged": 0},
            "newFindingIds": [],
        },
    )
    assert "Nothing new in this pull request." in with_baseline
    assert "no new, fixed or changed findings" in with_baseline


def test_focus_rows_group_by_package_and_mark_new_findings():
    doc = _focus_doc_of(
        [
            {
                "id": "dsf1:" + "a" * 64,
                "rule": "CVE-2026-0001",
                "severity": "critical",
                "components": ["pkg:npm/%40scope/lib@1.0.0"],
                "fix": {"fixed_versions": ["1.2.0"]},
            },
            {
                "id": "dsf1:" + "b" * 64,
                "rule": "CVE-2026-0002",
                "severity": "critical",
                "components": ["pkg:npm/%40scope/lib@1.0.0"],
                "fix": {"fixed_versions": ["1.2.0"]},
            },
        ]
    )
    diff = {
        "summary": {"new": 1, "fixed": 0, "changed": 0, "unchanged": 1},
        "new": {"count": 1, "findings": []},
        "newFindingIds": ["dsf1:" + "a" * 64],
    }
    md = markdown_report.render_markdown_report(doc, diff_doc=diff)
    assert md.startswith("### OWASP dep-scan: 2 findings need your attention\n\n")
    assert "1 of them is new in this pull request." in md
    rows = [line for line in md.splitlines() if line.startswith("| @")]
    assert len(rows) == 1
    assert "`CVE-2026-0001` (new, known exploited)" in rows[0]
    assert "`CVE-2026-0002` (known exploited)" in rows[0]
    assert "| critical |" in rows[0]
    assert "Upgrade to 1.2.0" in rows[0] and "`npm install @scope/lib@1.2.0`" in rows[0]
    assert "focus rule `" not in md
    detailed = markdown_report.render_markdown_report(doc, diff_doc=diff, level=3)
    assert "focus rule `" in detailed and "grade " in detailed


def test_failed_gate_is_an_alert_naming_the_failed_entries():
    doc = _focus_doc_of([])
    doc["verdict"]["gate"] = {"ran": True, "status": "fail", "exitCode": 3}
    expectations = {
        "results": [
            {"id": "no-critical", "kind": "expect", "status": "fail", "reason": "2 matched"},
            {"id": "licenses", "kind": "require", "status": "pass"},
        ]
    }
    md = markdown_report.render_markdown_report(doc, expectations=expectations)
    assert md.startswith("### OWASP dep-scan: the policy gate failed\n\n> [!CAUTION]\n")
    assert "> - `no-critical`: 2 matched" in md
    assert "> - `licenses`" not in md


@pytest.mark.parametrize(
    "purl, label",
    [
        ("pkg:npm/%40babel/traverse@7.22.0", "@babel/traverse 7.22.0"),
        (
            "pkg:deb/debian/rails@2:6.1.7%2Bdfsg-1?arch=all&distro=debian-12",
            "rails 2:6.1.7+dfsg-1",
        ),
        ("pkg:maven/org.a/b@1.0?type=jar", "org.a/b 1.0"),
        ("pkg:golang/github.com/x/y@v1.2.3", "github.com/x/y v1.2.3"),
        ("pkg:generic/thing", "thing"),
        ("not a purl", "not a purl"),
    ],
)
def test_package_label(purl, label):
    assert markdown_report.package_label(purl) == label
