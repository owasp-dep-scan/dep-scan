"""How the reports show a path to the function an advisory names."""

import json

import pytest

from analysis_lib.findings.sarif_write import build_runs
from analysis_lib.findings.schemas import validate
from analysis_lib.vex.status import vex_status
from depscan import api
from depscan.lib import action_plan, focus_render, markdown_report, scan_directory, why_render
from depscan.lib import focus as focus_lib
from depscan.lib import report as report_lib
from depscan.lib.pipeline import _finding_assessed
from test.scan_fixtures import workspace_scan

WORDS = "vulnerable function reached"
PATH = [
    {"symbol": "app.main", "file": "main.go", "line": 7},
    {"symbol": "middle.Run"},
    {"symbol": "(*parser.Reader).Read"},
]


def _exploitability(path=PATH):
    return {
        "axes": {
            "presence": "proven",
            "reach": "proven",
            "exposure": "not_assessed",
            "barrier": "not_assessed",
        },
        "grade": "moderate",
        "rule": "reached",
        "sources": {"presence": ["vdb", "golem"], "reach": ["golem"]},
        "vulnerable_function": {"function": "parser.Listed", "path": path},
    }


@pytest.fixture
def scan(tmp_path):
    """A saved scan whose first vulnerability holds a path."""
    target = workspace_scan(tmp_path / "scan")
    path = target / scan_directory.FINDINGS_FILE
    document = json.loads(path.read_text(encoding="utf-8"))
    finding = next(f for f in document["findings"] if f["category"] == "vulnerability")
    finding["severity"] = "critical"
    finding["exploitability"] = _exploitability()
    finding["properties"] = [
        {"name": "depscan:deployed", "value": "true"},
        {"name": "depscan:intel:exploits", "value": "true"},
    ]
    path.write_text(json.dumps(document), encoding="utf-8")
    return target, finding


def test_the_finding_is_valid(scan):
    validate("depscan-finding", scan[1])


def test_why_shows_the_path(scan):
    target, finding = scan
    document = api.why(api.load_scan(str(target)), finding["id"])
    validate("depscan-why", document)
    assert document["vulnerableFunction"]["function"] == "parser.Listed"
    text = why_render.render_text(document)
    assert "app.main (main.go:7)" in text and "(*parser.Reader).Read" in text


def test_the_html_page_shows_the_path_in_place_of_the_package_witness(scan):
    target, _ = scan
    out = target.parent / "page.html"
    assert report_lib.run_report_command([str(target), "--format", "html", "-o", str(out)]) == 0
    html = out.read_text(encoding="utf-8")
    assert f'<span class="muted small">{WORDS}</span>' in html
    assert "a path of 3 functions from the project" in html
    assert "middle.Run" in html and "record <code></code>" not in html


def test_focus_names_the_match(scan):
    _, finding = scan
    document = focus_lib.build_focus([finding])
    validate("depscan-focus", document)
    (item,) = document["items"]
    assert item["reasons"]["function"] == WORDS
    assert WORDS in " ".join("\n".join(focus_render._focus_lines(document)).split())


def test_the_match_takes_the_place_of_the_reach_words():
    reach = _exploitability()["axes"]["reach"]
    words = markdown_report._signals({"reasons": {"reach": reach, "function": WORDS}})
    assert words == [WORDS]
    chips = action_plan._signals(reach, [], "", WORDS)
    assert [chip["text"] for chip in chips] == [WORDS]


def test_sarif_and_vex_name_the_match(scan):
    _, finding = scan
    text = json.dumps(build_runs([finding], driver_version="7"))
    assert WORDS in text
    status = vex_status(finding)
    assert "a path of 3 functions" in status.cyclonedx["detail"]


def test_a_copy_with_a_path_never_replaces_a_more_severe_one():
    severe = {"exploitability": {**_exploitability(), "grade": "high"}}
    del severe["exploitability"]["vulnerable_function"]
    plain = {"exploitability": {**_exploitability()}}
    del plain["exploitability"]["vulnerable_function"]
    path = {"exploitability": _exploitability()}
    assert _finding_assessed(severe) > _finding_assessed(path) > _finding_assessed(plain)


# --- a package of the standard library ----------------------------------------


@pytest.fixture
def scan_with(tmp_path):
    """Writes a saved scan whose first vulnerability has the given reach."""

    def write(reach, **fields):
        target = workspace_scan(tmp_path / "std")
        path = target / scan_directory.FINDINGS_FILE
        document = json.loads(path.read_text(encoding="utf-8"))
        finding = next(f for f in document["findings"] if f["category"] == "vulnerability")
        exploitability = _exploitability()
        del exploitability["vulnerable_function"]
        exploitability["axes"]["reach"] = reach
        finding["exploitability"] = {**exploitability, **fields}
        path.write_text(json.dumps(document), encoding="utf-8")
        validate("depscan-finding", finding)
        return target, finding

    return write


def _html(target):
    out = target.parent / "page.html"
    assert report_lib.run_report_command([str(target), "--format", "html", "-o", str(out)]) == 0
    return out.read_text(encoding="utf-8")


def test_the_reports_name_the_reached_package(scan_with):
    target, finding = scan_with("likely", vulnerable_packages=["net/http"])
    document = api.why(api.load_scan(str(target)), finding["id"])
    validate("depscan-why", document)
    assert document["vulnerablePackages"]["packages"] == ["net/http"]
    words = "golem reaches code of net/http"
    assert words in " ".join(why_render.render_text(document).split())
    assert words in _html(target)
    assert words in vex_status(finding).cyclonedx["detail"]


def test_the_reports_say_why_reach_is_not_assessed(scan_with):
    reason = "the advisory data names no package of the standard library"
    target, finding = scan_with("not_assessed", reach_not_assessed=reason)
    document = api.why(api.load_scan(str(target)), finding["id"])
    assert document["axes"]["reach"]["notAssessed"] == reason
    assert reason in _html(target)


def test_a_copy_that_says_why_reach_is_not_assessed_stays():
    plain = {"exploitability": {"axes": {"reach": "not_assessed"}, "grade": "moderate"}}
    said = {"exploitability": {**plain["exploitability"], "reach_not_assessed": "a reason"}}
    assert _finding_assessed(said) > _finding_assessed(plain)
