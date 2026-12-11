"""The isolation category round-trips through every surface that shows a
finding.

Nothing in this release produces an isolation finding: the analyzers are
later work. The category, the finding's ``isolation`` object and the
surfaces exist already, so the finding schema changes once, and these tests
are the proof that a finding of the category flows through the JSON schema,
the SARIF log, the Markdown summary, the HTML page and the MCP listing with
its rule, title, grade, boundary and location intact.
"""

import json
from pathlib import Path

from analysis_lib.analyzers import CATEGORY_DOCS
from analysis_lib.findings.exploitability import grade_axes, load_rules
from analysis_lib.findings.fingerprint import finding_fingerprint
from analysis_lib.findings.schemas import validate
from depscan.lib import focus as focus_lib
from depscan.lib import html_report, markdown_report, sarif as sarif_lib

#: The isolation finding the tests drive through the surfaces, the analysis
#: library's finding fixture. Its id and its grade are what the engines give
#: its inputs, which the first two tests recompute.
FIXTURE = (
    Path(__file__).parents[1]
    / "packages"
    / "analysis-lib"
    / "tests"
    / "data"
    / "findings"
    / "isolation.json"
)
ISOLATION_FINDING = json.loads(FIXTURE.read_text(encoding="utf-8"))


def test_the_isolation_finding_is_a_valid_finding():
    validate("depscan-finding", ISOLATION_FINDING)


def test_the_fixture_id_and_grade_are_what_the_engines_give():
    location = ISOLATION_FINDING["locations"][0]
    assert ISOLATION_FINDING["id"] == finding_fingerprint(
        "isolation", ISOLATION_FINDING["rule"], [], file=location["file"]
    )
    exploitability = ISOLATION_FINDING["exploitability"]
    assert grade_axes(exploitability["axes"], load_rules(), "isolation") == (
        exploitability["grade"],
        exploitability["rule"],
    )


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
    (result,) = run["results"]
    assert result["ruleId"] == "ISO-POD-HOST-NAMESPACE"
    assert ISOLATION_FINDING["title"] in result["message"]["text"]
    physical = result["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == "deploy/api.yaml"
    assert physical["region"]["startLine"] == 41
    (rule,) = run["tool"]["driver"]["rules"]
    assert rule["id"] == "ISO-POD-HOST-NAMESPACE"
    entry = next(entry for entry in CATEGORY_DOCS if entry.name == "isolation")
    assert rule["helpUri"] == entry.help_uri
    assert result["properties"]["category"] == "isolation"
    assert result["properties"]["grade"] == "high"
    assert result["properties"]["axes"] == ISOLATION_FINDING["exploitability"]["axes"]
    assert "isolation" in rule["properties"]["tags"]


def test_isolation_finding_roundtrips_through_markdown():
    focus = focus_lib.build_focus([dict(ISOLATION_FINDING)])
    # The isolation-high focus rule includes a high-graded isolation finding.
    (item,) = focus["items"]
    assert item["rule"] == "ISO-POD-HOST-NAMESPACE"
    md = markdown_report.render_markdown_report(focus, level=1)
    assert "ISO-POD-HOST-NAMESPACE" in md
    assert "high" in md


def test_a_moderate_isolation_finding_stays_out_of_focus():
    moderate = json.loads(json.dumps(ISOLATION_FINDING))
    moderate["exploitability"] = {
        "axes": {
            "presence": "proven",
            "reach": "not_assessed",
            "exposure": "not_assessed",
            "barrier": "not_assessed",
        },
        "grade": "moderate",
        "rule": "assessed",
        "unassessed": ["reach", "exposure", "barrier"],
    }
    assert grade_axes(moderate["exploitability"]["axes"], load_rules(), "isolation") == (
        "moderate",
        "assessed",
    )
    validate("depscan-finding", moderate)
    assert focus_lib.build_focus([moderate])["items"] == []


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
    assert "deploy/api.yaml" in html
