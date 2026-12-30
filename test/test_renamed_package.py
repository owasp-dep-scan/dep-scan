"""How the reports show a package that continues under a new name.

Every output is made from one saved scan: what a user reads in the terminal,
the Markdown summary, the HTML page and the explanation of a finding must be
the same advice.
"""

import json
import re
from types import SimpleNamespace

import pytest
from analysis_lib.findings import clusters as clusters_module
from analysis_lib.findings.schemas import validate

from depscan import api
from depscan.lib import action_plan
from depscan.lib import focus as focus_lib
from depscan.lib import markdown_report
from depscan.lib import report as report_lib
from test.test_decisions_cli import run_main
from test.scan_fixtures import Dep, Project, ScanFixture

OLD = "pkg:npm/%40cyclonedx/cdxgen@12.9.0"
PARENT = "pkg:npm/bom-tool@2.1.0"
NEW = "pkg:npm/@cdxgen/cdxgen"
COMMAND = (
    "npm view @cdxgen/cdxgen@13.12.1 version && npm uninstall @cyclonedx/cdxgen "
    "&& npm install @cdxgen/cdxgen@13.12.1"
)
OVERRIDE = "npm:@cdxgen/cdxgen@13.12.1"
STEP = "A smaller step under the old name is 12.9.1, which leaves 1 of the 2 findings open"

#: The database: the rows of a package, and those that match a version.
ROWS = {
    "pkg:npm/@cyclonedx/cdxgen": [("GHSA-FIXED", "12.9.1"), ("GHSA-OPEN", "")],
    "pkg:npm/@cyclonedx/cdxgen@12.9.0": [("GHSA-FIXED", "12.9.1"), ("GHSA-OPEN", "")],
    "pkg:npm/@cyclonedx/cdxgen@12.9.1": [("GHSA-OPEN", "")],
    "pkg:npm/@cyclonedx/cdxgen@12.9.3": [("GHSA-OPEN", "")],
    NEW: [("GHSA-FIXED", "13.7.0"), ("GHSA-OPEN", "13.12.1")],
}


def _lookup(_eco, purl):
    return [
        {"cve_id": rule, "fix_version": fix, "vers": "" if fix else "vers:npm/>=12.0.0|<=12.9.3"}
        for rule, fix in ROWS.get(purl.replace("%40", "@"), [])
    ]


@pytest.fixture(params=["direct", "transitive"])
def scan(request, tmp_path, monkeypatch):
    """A saved scan with the old name in use, and whether it is direct."""
    direct = request.param == "direct"
    fixture = ScanFixture(tmp_path / "scan")
    fixture.project(
        Project(
            unit=None,
            project_type="js",
            token="web",
            root=".",
            components=[Dep(OLD)] if direct else [Dep(PARENT, depends_on=(OLD,)), Dep(OLD)],
            direct=[OLD] if direct else [PARENT],
        )
    )
    fixture.advisory("GHSA-FIXED", OLD, severity="critical", fixed="12.9.1")
    fixture.advisory("GHSA-OPEN", OLD, severity="high", fixed="")
    path = fixture.write()
    findings_file = path / "depscan.findings.json"
    doc = json.loads(findings_file.read_text(encoding="utf-8"))
    for finding in doc["findings"]:
        finding["properties"] = [
            *(finding.get("properties") or []),
            {"name": "depscan:intel:kev", "value": "true"},
        ]
    findings_file.write_text(json.dumps(doc), encoding="utf-8")
    monkeypatch.setattr(clusters_module, "database_status", lambda: "ready")
    monkeypatch.setattr(clusters_module, "_default_db_lookup", _lookup)
    return path, direct


def _report(scan_dir, capsys, *args):
    capsys.readouterr()
    assert report_lib.run_report_command([str(scan_dir), *args]) == 0
    out = capsys.readouterr().out
    # The Markdown keeps "@" and "://" from becoming mentions and links.
    out = out.replace("\u200d", "")
    assert not re.search(r"cyclonedx/cdxgen(@| | to )v?1[3-9]\.", out), out
    return out


def _words(text):
    return " ".join(text.split())


def test_the_focus_document_names_the_new_package_and_is_valid(scan):
    path, direct = scan
    doc = api.focus(api.load_scan(str(path)), use_cache=False)
    validate("depscan-focus", doc)
    (cluster,) = doc["clusters"]
    assert cluster["targetVersion"] is None
    (target,) = cluster["targets"]
    assert target["targetVersion"] == "13.12.1" and target["replacement"]["package"] == NEW
    assert cluster["upgradeCommand"] == (COMMAND if direct else None)
    assert doc["items"]
    for item in doc["items"]:
        fix = item["reasons"]["fix"]
        assert fix["targetVersion"] is None
        assert fix["replacement"] == {"package": NEW, "version": "13.12.1"}


def test_the_terminal_names_the_new_package(scan, capsys):
    path, direct = scan
    text = _words(_report(path, capsys, "--level", "1"))
    assert "replace with @cdxgen/cdxgen 13.12.1" in text
    assert "fix->@cdxgen/cdxgen 13.12.1" in text
    assert "renamed in 13.0.0, a new major version" in text and STEP in text
    # A long command continues on the next line after a backslash.
    text = text.replace(" \\ ", " ")
    assert (COMMAND if direct else OVERRIDE) in text
    assert (COMMAND in text) is direct


def test_the_markdown_summary_names_the_new_package(scan, capsys):
    path, direct = scan
    text = _report(path, capsys, "--format", "markdown")
    assert "Replace with @cdxgen/cdxgen 13.12.1" in text and STEP in text
    # Names to paste are code, without the characters that prevent mentions.
    assert (f"`{COMMAND}`" if direct else f"`{OVERRIDE}`") in text
    assert "Upgrade to" not in text


def test_text_to_paste_from_the_markdown_has_no_invisible_characters(scan, capsys):
    path, direct = scan
    capsys.readouterr()
    assert report_lib.run_report_command([str(path), "--format", "markdown"]) == 0
    assert f"`{COMMAND if direct else OVERRIDE}`" in capsys.readouterr().out


def test_the_page_names_the_new_package(scan, tmp_path):
    path, direct = scan
    out = tmp_path / "page.html"
    assert report_lib.run_report_command([str(path), "--format", "html", "-o", str(out)]) == 0
    html = out.read_text(encoding="utf-8")
    # The table of remedies names the target with its package.
    assert "<code>@cdxgen/cdxgen 13.12.1</code>" in html
    page = _words(re.sub(r"<[^>]+>", "", html).replace("&#34;", '"'))
    assert "Replace @cyclonedx/cdxgen 12.9.0 with @cdxgen/cdxgen 13.12.1" in page
    assert STEP in page
    assert (COMMAND.replace("&&", "&amp;&amp;") if direct else OVERRIDE) in page
    assert not re.search(r"cyclonedx/cdxgen(@| | to )v?1[3-9]\.", page)


def _with_advice(path, lookup=_lookup):
    """Write the advice into the findings file, as a scan does."""
    findings_file = path / "depscan.findings.json"
    doc = json.loads(findings_file.read_text(encoding="utf-8"))
    clusters = clusters_module.build_remedy_clusters(doc["findings"], db_lookup=lookup)
    clusters_module.apply_cluster_recommendations(doc["findings"], clusters)
    findings_file.write_text(json.dumps(doc), encoding="utf-8")
    return doc["findings"]


def test_why_prints_the_recommendation_and_what_to_know_before_the_move(scan, capsys, monkeypatch):
    path, _direct = scan
    findings = _with_advice(path)
    for finding in findings:
        validate("depscan-finding", finding)
        capsys.readouterr()
        assert run_main(monkeypatch, ["why", finding["id"], str(path)]) == 0
        text = _words(capsys.readouterr().out)
        assert (
            "Replace npm/@cyclonedx/cdxgen 12.9.0 with npm/@cdxgen/cdxgen 13.12.1 to resolve "
            f"{finding['rule']}, because the package was renamed in 13.0.0."
        ) in text
        assert f"13.0.0 is a new major version, so the move can need changes in your" in text
        assert text.count(STEP) == 1
        unfixed = "no fixed version is recorded under this package's name" in text
        assert unfixed is (finding["rule"] == "GHSA-OPEN")

        assert run_main(monkeypatch, ["why", finding["id"], str(path), "--format", "json"]) == 0
        doc = json.loads(capsys.readouterr().out)
        validate("depscan-why", doc)
        replacement = json.dumps(doc)
        assert f'"package": "{NEW}", "version": "13.12.1"' in replacement
        assert '"fromVersion": "12.9.0", "version": "12.9.1", "openCount": 1' in replacement


@pytest.mark.parametrize(
    "change",
    [
        {"smallerSteps": 7},
        {"smallerSteps": [{"fromVersion": "12.9.0", "version": "12.9.1", "newAdvisories": 5}]},
        {
            "smallerSteps": [
                {
                    "fromVersion": "12.9.0",
                    "version": "12.9.1",
                    "openCount": -5,
                    "findingsCount": 10**30,
                    "newAdvisories": 5,
                }
            ]
        },
        {"version": ["13.12.1"]},
        {"package": 3},
    ],
)
def test_a_malformed_saved_replacement_does_not_stop_a_report(
    scan, capsys, monkeypatch, tmp_path, change
):
    path, _direct = scan
    findings_file = path / "depscan.findings.json"
    findings = _with_advice(path)
    doc = json.loads(findings_file.read_text(encoding="utf-8"))
    for finding in doc["findings"]:
        finding["fix"]["replacement"].update(change)
    findings_file.write_text(json.dumps(doc), encoding="utf-8")
    monkeypatch.setattr(clusters_module, "database_status", lambda: "missing")
    text = _report(path, capsys, "--level", "2")
    assert "10000000" not in text and "-5" not in text
    _report(path, capsys, "--format", "markdown")
    page = tmp_path / "page.html"
    assert report_lib.run_report_command([str(path), "--format", "html", "-o", str(page)]) == 0
    assert run_main(monkeypatch, ["why", findings[0]["id"], str(path)]) == 0


def test_the_saved_table_names_the_replacement(scan, capsys, monkeypatch):
    path, _direct = scan
    findings = _with_advice(path)
    seen = {}
    monkeypatch.setattr(
        report_lib,
        "generate_console_output",
        lambda *args, **_kwargs: seen.setdefault("replacements", args[5]) and ({}, None),
    )
    type_scan = SimpleNamespace(project_type="js", vulnerabilities=[])
    report_lib._render_results(type_scan, findings)
    assert seen["replacements"] == {"pkg:npm/@cyclonedx/cdxgen": "npm/@cdxgen/cdxgen 13.12.1"}


def _plan(path):
    """The steps of the HTML page's action plan."""
    loaded = api.load_scan(str(path))
    doc = api.focus(loaded, use_cache=False)
    findings = json.loads((path / "depscan.findings.json").read_text(encoding="utf-8"))["findings"]
    return action_plan.build_action_plan(findings=findings, focus=doc)["steps"]


@pytest.mark.parametrize("old_fix", [True, False])
def test_the_reports_say_why_the_new_name_is_no_target(
    scan, capsys, tmp_path, monkeypatch, old_fix
):
    path, _direct = scan
    monkeypatch.setitem(ROWS, NEW, [])
    if not old_fix:
        findings_file = path / "depscan.findings.json"
        doc = json.loads(findings_file.read_text(encoding="utf-8"))
        doc["findings"] = [f for f in doc["findings"] if f["rule"] == "GHSA-OPEN"]
        findings_file.write_text(json.dumps(doc), encoding="utf-8")
    note = "The package was renamed to npm/@cdxgen/cdxgen in 13.0.0"
    terminal = _words(_report(path, capsys, "--level", "1"))
    markdown = _words(_report(path, capsys, "--format", "markdown")).replace("`", "")
    assert terminal.count(note) == 1, terminal
    assert markdown.count(note) == 1, markdown
    # The table cell of a finding in focus says the same.
    (cluster,) = api.focus(api.load_scan(str(path)), use_cache=False)["clusters"]
    cell = markdown_report._upgrade_cell(cluster, [], 60).replace("\u200d", "")
    assert cell.startswith("No fixed version yet. ") is not old_fix
    assert _words(cell).replace("`", "").count(note) == 1, cell
    if old_fix:
        (step,) = _plan(path)
        assert json.dumps(step).count(note) == 1, step


def test_every_version_in_use_gets_its_own_step(tmp_path, monkeypatch, capsys):
    """12.0.0 has a version under the old name that resolves its finding, and
    12.9.3 only one under the new name."""
    first, last = "pkg:npm/%40cyclonedx/cdxgen@12.0.0", "pkg:npm/%40cyclonedx/cdxgen@12.9.3"
    rows = {
        "pkg:npm/@cyclonedx/cdxgen": [("GHSA-FIXED", "12.9.1"), ("GHSA-OPEN", "")],
        "pkg:npm/@cyclonedx/cdxgen@12.0.0": [("GHSA-FIXED", "12.9.1")],
        "pkg:npm/@cyclonedx/cdxgen@12.9.3": [("GHSA-OPEN", "")],
        NEW: [("GHSA-FIXED", "13.7.0"), ("GHSA-OPEN", "13.12.1")],
    }
    fixture = ScanFixture(tmp_path / "scan")
    fixture.project(
        Project(
            unit=None,
            project_type="js",
            token="web",
            root=".",
            components=[Dep(first), Dep(last)],
            direct=[first, last],
        )
    )
    fixture.advisory("GHSA-FIXED", first, severity="critical", fixed="12.9.1")
    fixture.advisory("GHSA-OPEN", last, severity="critical", fixed="")
    path = fixture.write()

    def lookup(_eco, purl):
        return [
            {"cve_id": rule, "fix_version": fix, "vers": ""}
            for rule, fix in rows.get(purl.replace("%40", "@"), [])
        ]

    monkeypatch.setattr(clusters_module, "database_status", lambda: "ready")
    monkeypatch.setattr(clusters_module, "_default_db_lookup", lookup)
    _with_advice(path, lookup)
    out = tmp_path / "page.html"
    assert report_lib.run_report_command([str(path), "--format", "html", "-o", str(out)]) == 0
    page = _words(re.sub(r"<[^>]+>", " ", out.read_text(encoding="utf-8")))
    assert "npm install @cyclonedx/cdxgen@12.9.1" in page
    assert COMMAND.replace("&&", "&amp;&amp;") in page
    (step,) = _plan(path)
    assert [(c["from"], c["to"], c["command"]) for c in step["changes"]] == [
        ("12.0.0", "12.9.1", "npm install @cyclonedx/cdxgen@12.9.1"),
        ("12.9.3", "@cdxgen/cdxgen 13.12.1", COMMAND),
    ]
    summary = _report(path, capsys, "--format", "markdown")
    assert "12.0.0 to 12.9.1 and 12.9.3 to @cdxgen/cdxgen 13.12.1" in summary


def test_a_critical_finding_fixed_only_under_the_new_name_enters_the_focus_set(scan):
    path, _direct = scan
    findings_file = path / "depscan.findings.json"
    doc = json.loads(findings_file.read_text(encoding="utf-8"))
    finding = next(f for f in doc["findings"] if f["rule"] == "GHSA-OPEN")
    finding["severity"] = "critical"
    finding["properties"] = [p for p in finding["properties"] if p["name"] != "depscan:intel:kev"]
    findings = [finding]
    focus_lib.apply_focus_to_findings(findings, verify_with_db=True)
    assert finding["fix"]["replacement"]["version"] == "13.12.1"
    findings_file.write_text(json.dumps({**doc, "findings": findings}), encoding="utf-8")
    focus = api.focus(api.load_scan(str(path)), use_cache=False)
    assert [item["reasons"]["focusRule"] for item in focus["items"]] == ["critical-fixable"]


def test_the_plan_puts_every_finding_of_the_renamed_package_in_one_step():
    """The focus document names three findings of a cluster. The others that
    fail the gate reach it through the replacement they carry."""
    replacement = {"package": NEW, "version": "13.12.1", "smallerSteps": []}
    findings = [
        {
            "id": f"dsf1:{number}",
            "category": "vulnerability",
            "rule": f"GHSA-{number}",
            "severity": "high",
            "components": [OLD],
            "fix": {
                "replacement": replacement,
                "recommendation": f"Replace it to resolve GHSA-{number}.",
            },
        }
        for number in range(6)
    ]
    cluster = {
        "id": "cl-1",
        "package": "pkg:npm/@cyclonedx/cdxgen",
        "resolves": [f["id"] for f in findings[:3]],
        "resolvesCount": 6,
        "targets": [
            {
                "fromVersions": ["12.9.0"],
                "targetVersion": "13.12.1",
                "replacement": {"package": NEW},
                "recommendation": "Replace it.",
                "upgradeCommand": COMMAND,
            }
        ],
    }
    gate = [{"id": "fail-on:1", "status": "fail", "findings": [f["id"] for f in findings]}]
    (step,) = action_plan.build_action_plan(
        findings=findings, focus={"clusters": [cluster]}, expectations={"results": gate}
    )["steps"]
    assert [change["command"] for change in step["changes"]] == [COMMAND]
    assert len(step["findings"]) == 6 and "Replace it" not in json.dumps(step["notes"])
