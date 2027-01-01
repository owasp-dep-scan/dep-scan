"""How the reports show a Go module that is not in the build golem analyzed."""

import json

import pytest

from analysis_lib.findings.schemas import validate
from depscan import api
from depscan.lib import focus as focus_lib
from depscan.lib import focus_render, markdown_report, scan_directory, why_render
from depscan.lib import report as report_lib
from depscan.lib.verdict_words import exclusion_summary
from test.scan_fixtures import workspace_scan

TARGET = "linux/amd64, without cgo"
LABEL = f"not in this build ({TARGET})"


def _scan(tmp_path, targets):
    """A saved scan whose first vulnerability is about a module that is in
    none of the builds, and is in focus for its known exploit."""
    target = workspace_scan(tmp_path / "scan")
    path = target / scan_directory.FINDINGS_FILE
    document = json.loads(path.read_text(encoding="utf-8"))
    finding = next(f for f in document["findings"] if f["category"] == "vulnerability")
    finding["severity"] = "critical"
    finding["exploitability"] = {
        "axes": {
            "presence": "unlikely",
            "reach": "unlikely",
            "exposure": "not_assessed",
            "barrier": "not_assessed",
        },
        "grade": "low",
        "rule": "not-shipped",
        "sources": {"presence": ["vdb", "golem"], "reach": ["golem"]},
        "not_in_build": targets,
    }
    finding["properties"] = [
        {"name": "depscan:deployed", "value": "true"},
        {"name": "depscan:intel:exploits", "value": "true"},
    ]
    path.write_text(json.dumps(document), encoding="utf-8")
    return target, finding


@pytest.fixture
def scan(tmp_path):
    return _scan(tmp_path, [TARGET])


def test_why_names_the_build(scan):
    target, finding = scan
    document = api.why(api.load_scan(str(target)), finding["id"])
    validate("depscan-why", document)
    assert document["notInBuild"]["targets"] == [TARGET]
    text = why_render.render_text(document)
    assert "build golem loaded" in " ".join(text.split()) and "linux/amd64" in text


def test_the_html_page_names_the_build(scan):
    target, _ = scan
    out = target.parent / "page.html"
    assert report_lib.run_report_command([str(target), "--format", "html", "-o", str(out)]) == 0
    html = out.read_text(encoding="utf-8")
    assert f'<span class="muted small">{LABEL}</span>' in html
    assert f"No path: the module is {LABEL}." in html
    assert f"build golem loaded ({TARGET})." in html


def test_text_in_place_of_a_platform_reaches_no_page(tmp_path):
    target, finding = _scan(tmp_path, ["<img src=x>/y"])
    assert "<img src=x" not in json.dumps(
        api.why(api.load_scan(str(target)), finding["id"])["notInBuild"]
    )


def test_the_markdown_words_name_the_build():
    words = markdown_report._signals({"reasons": {"reach": "unlikely", "build": LABEL}})
    assert words == [LABEL]


def test_a_finding_in_focus_for_another_reason_names_the_build(scan):
    _, finding = scan
    document = focus_lib.build_focus([finding])
    validate("depscan-focus", document)
    (item,) = document["items"]
    assert item["reasons"]["build"] == LABEL
    text = "\n".join(focus_render._focus_lines(document))
    assert f"     {LABEL}\n" in f"{text}\n"


def test_a_finding_that_is_not_in_the_build_is_left_out_of_focus_and_stays_counted(scan):
    _, finding = scan
    finding["properties"] = []
    verdict = focus_lib.build_focus([finding])["verdict"]
    assert (verdict["total"], verdict["focusCount"]) == (1, 0)
    assert verdict["excludedByReason"]["unreachable"] == 1
    assert "1 not reached" in exclusion_summary(verdict["excludedByReason"])
