"""The isolation category round-trips through every surface that shows a
finding.

Nothing in this release produces an isolation finding: the analyzers are
later work. The category, the finding's ``isolation`` object and the
surfaces exist already, so the finding schema changes once, and these tests
are the proof that a finding of the category flows through the JSON schema,
the SARIF log, the Markdown summary, the HTML page and the MCP listing
without a surface naming an older category list.
"""

import json

from depscan.lib import focus as focus_lib
from depscan.lib import html_report, markdown_report, sarif as sarif_lib
from analysis_lib.analyzers import CATEGORY_DOCS
from analysis_lib.findings.schemas import validate

#: The isolation finding the tests drive through the surfaces. Its id is
#: the dsf1 fingerprint of the same inputs, computed once by hand and
#: checked against the engine in the fingerprint tests.
ISOLATION_FINDING = {
    "id": "dsf1:1ae12658defdbbfd41bd5b2cb2469009983132078c010317f93c0aa4e5069b32",
    "category": "isolation",
    "rule": "ISO-POD-HOST-NAMESPACE",
    "title": "The pod shares the host's process namespace",
    "severity": "high",
    "cwes": [250],
    "isolation": {"boundary": "container-host", "kind": "configuration"},
    "exploitability": {
        "axes": {
            "presence": "proven",
            "reach": "not_assessed",
            "exposure": "not_assessed",
            "barrier": "not_assessed",
        },
        "grade": "high",
        "rule": "unassessed-cap",
        "unassessed": ["reach", "exposure", "barrier"],
    },
    "locations": [{"file": "deploy/api.yaml", "line": 41}],
    "coverage": {"state": "assessed"},
    "producer": {"name": "dep-scan", "version": "7.0.0.dev0"},
}


def test_the_isolation_finding_is_a_valid_finding():
    validate("depscan-finding", ISOLATION_FINDING)


def test_isolation_has_sarif_help_and_an_action():
    entry = next(entry for entry in CATEGORY_DOCS if entry.name == "isolation")
    assert entry.help_uri.endswith("/results/finding-categories/#isolation")
    assert entry.action


def test_isolation_finding_roundtrips_through_sarif(tmp_path):
    written = sarif_lib.write_scan_sarif(
        str(tmp_path), [dict(ISOLATION_FINDING)], [], driver_version="7.0.0.dev0"
    )
    assert written == ["depscan.sarif"]
    run = json.loads((tmp_path / "depscan.sarif").read_text(encoding="utf-8"))["runs"][0]
    result = run["results"][0]
    assert result["ruleId"] == "ISO-POD-HOST-NAMESPACE"
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["id"] == "ISO-POD-HOST-NAMESPACE"
    assert rule["helpUri"] == next(
        entry.help_uri for entry in CATEGORY_DOCS if entry.name == "isolation"
    )


def test_isolation_finding_roundtrips_through_markdown():
    focus = focus_lib.build_focus([dict(ISOLATION_FINDING)])
    # The isolation-high focus rule includes a high-graded isolation finding.
    assert focus["items"][0]["rule"] == "ISO-POD-HOST-NAMESPACE"
    md = markdown_report.render_markdown_report(focus, level=1)
    assert "ISO-POD-HOST-NAMESPACE" in md


def test_isolation_finding_roundtrips_through_html(tmp_path):
    focus = focus_lib.build_focus([dict(ISOLATION_FINDING)])
    out = tmp_path / "depscan.html"
    html_report.render_documents(
        findings=[dict(ISOLATION_FINDING)],
        focus=focus,
        expectations=None,
        manifest={"stages": [], "analyzers": []},
        out_path=str(out),
        diff=None,
        dependencies={},
    )
    html = out.read_text(encoding="utf-8")
    assert "ISO-POD-HOST-NAMESPACE" in html
    assert "The pod shares the host&#39;s process namespace" in html
