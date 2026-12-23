"""The self-contained HTML report: escaping, no external requests, the
Nu validator, and rendering from a saved scan directory.

The hostile-value tests build findings whose title, package name, evidence
path, decision reason and decision author carry markup and a script URL,
render the page, and parse it with ``html.parser``: no element or attribute
may come from the values, and every value must appear only as escaped
text. The saved-scan tests render the committed fixture directory, a cut
down copy of a real scan (see its README), through the same function
``depscan report --format html`` uses.
"""

import glob
import json
import os
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path
from typing import NoReturn

import pytest

from depscan.lib import html_report, pipeline, report as report_lib
from test.test_v7_scan import scan_stubs  # noqa: F401 - a fixture

#: The real renderer and text export, captured at import time, before the
#: scan_stubs fixture of this file replaces them for the scan tests below.
REAL_HTML_RENDERER = html_report.render_documents
REAL_SAVE_TEXT = pipeline.console.save_text

DATA_DIR = Path(__file__).parent / "data"
SAVED_SCAN = DATA_DIR / "report-html"

#: The one script the page itself carries. Any other script element, or a
#: second one, is a value that escaped into markup.
FILTER_SCRIPT_SNIPPET = '"use strict"'

HOSTILE = {
    "title": '<script>alert(1)</script> & <img src=x onerror=alert(2)> "quoted"',
    "purl": 'pkg:npm/"><svg onload=alert(3)>@1.0.0',
    "path": 'src/"><svg>/evil.js',
    "reason": 'not affected because <script>document.location="javascript:alert(4)"</script>',
    "author": '<img src=x onerror="alert(5)">',
    "url": "javascript:alert(6)",
    "https_url": "https://example.test/advisory",
}

#: Raw fragments that can only come from a value reaching the page as
#: markup. Escaped text legitimately still contains ``onerror=`` and
#: ``javascript:`` inside ``&lt;``-escaped spans, so those are judged by the
#: parser pass above, not by a raw substring search.
PAYLOAD_MARKS = (
    "<script>alert",
    "<img",
    "<svg",
    "<iframe",
)


def _hostile_finding():
    return {
        "id": "dsf1:" + "b" * 64,
        "category": "vulnerability",
        "rule": "CVE-2026-1234",
        "title": HOSTILE["title"],
        "severity": "high",
        "coverage": {"state": "assessed"},
        "producer": {"name": "dep-scan", "version": "7.0.0"},
        "components": [HOSTILE["purl"]],
        "locations": [{"file": HOSTILE["path"], "line": 3}],
        "exploitability": {
            "axes": {
                "presence": "proven",
                "reach": "not_assessed",
                "exposure": "unknown",
                "barrier": "unlikely",
            },
            "grade": "moderate",
            "rule": "grade-rule-1",
        },
        "fix": {"fixed_versions": ["2.0.0"], "recommendation": HOSTILE["reason"]},
        "triage": {
            "state": "not_affected",
            "justification": "code_not_reachable",
            "detail": HOSTILE["reason"],
            "author": HOSTILE["author"],
        },
        "references": [
            {"url": HOSTILE["url"], "type": "advisory"},
            {"url": HOSTILE["https_url"], "type": "advisory"},
        ]
        + [{"url": url, "type": HOSTILE["title"]} for url in REFUSED_URLS],
        "properties": [{"name": HOSTILE["title"], "value": HOSTILE["author"]}],
    }


def _hostile_documents():
    finding = _hostile_finding()
    focus = {
        "schemaVersion": "1",
        "rules": {"source": "bundled", "sha256": "a" * 64, "limit": 8},
        "cache": {},
        "verdict": {
            "total": 1,
            "candidates": 1,
            "focusCount": 0,
            "excludedTotal": 1,
            "excludedByReason": {"no-matching-rule": 1},
            "notAssessedFindings": 0,
            "notAssessedByReason": {},
            "notAssessedStages": [],
            "notAssessedStagesTotal": 0,
            "gate": {
                "ran": True,
                "status": "pass",
                "exitCode": 0,
                "failed": 0,
                "warned": 0,
                "requireFailed": 0,
            },
            "baseline": {"used": False, "new": 0, "existing": 0},
            "sentence": f"1 finding needs review, and {HOSTILE['reason']} is the verdict reason",
        },
        "items": [
            {
                "position": 1,
                "id": HOSTILE["author"],
                "rule": HOSTILE["title"],
                "title": HOSTILE["title"],
                "severity": '"><img src=x onerror=alert(7)>',
                "components": [HOSTILE["purl"]],
                "projects": [HOSTILE["author"]],
                "clusterId": HOSTILE["purl"],
                "reasons": {
                    "intelligence": [HOSTILE["title"], "kev", "epss:" + HOSTILE["author"]],
                    "fix": {
                        "targetVersion": HOSTILE["author"],
                        "recommendation": HOSTILE["reason"],
                        "fixedVersions": [HOSTILE["title"]],
                    },
                },
                "next": [{"kind": "why", "command": HOSTILE["title"]}],
            },
            {
                "position": 2,
                "id": finding["id"],
                "clusterId": HOSTILE["purl"],
                "components": [HOSTILE["purl"]],
            },
        ],
        "excluded": [
            {
                "reason": "no-matching-rule",
                "rule": "CVE-2026-1234",
                "count": 1,
                "sample": [HOSTILE["reason"]],
                "omitted": 0,
            }
        ],
        "clusters": [
            {
                "id": HOSTILE["purl"],
                "package": HOSTILE["purl"],
                "dependencyType": HOSTILE["author"],
                "resolves": [finding["id"]],
                "resolvesCount": 1,
                "recommendation": HOSTILE["reason"],
                "highestGrade": '"><svg onload=alert(8)>',
                "transitiveNote": HOSTILE["reason"],
                "unresolved": [{"id": finding["id"], "reason": HOSTILE["title"]}],
                "unresolvedCount": 1,
                "directParents": [{"purl": HOSTILE["purl"]}],
                "versionsInUse": [{"purl": HOSTILE["purl"], "version": HOSTILE["title"]}],
                "targets": [
                    {
                        "fromVersions": [HOSTILE["title"]],
                        "targetVersion": HOSTILE["author"],
                        "targetCheck": HOSTILE["reason"],
                        "upgradeCommand": HOSTILE["title"],
                        "upgradeNote": HOSTILE["reason"],
                        "targetCheckNote": HOSTILE["author"],
                        "dependencyType": "transitive",
                        "otherAdvisoriesAtTarget": [HOSTILE["title"]],
                    }
                ],
            },
        ],
        "clustersTotal": 1,
        "clustersOmitted": 0,
    }
    expectations = {
        "schemaVersion": "1",
        "evaluatedUtc": "2026-12-05T00:00:00Z",
        "source": "scan",
        "summary": {
            "expect": 1,
            "require": 0,
            "fail": 0,
            "warn": 0,
            "notEvaluated": 0,
            "requireNotAssessed": 0,
            "suppressed": 1,
            "new": 0,
            "existing": 0,
        },
        "results": [
            {
                "kind": "expect",
                "id": "no-reached-high",
                "status": "pass",
                "findings": [],
                "evidence": [],
                "reason": HOSTILE["reason"],
            },
            {
                "kind": "expect",
                "id": HOSTILE["title"],
                "status": "fail",
                "findings": [finding["id"]],
                "description": HOSTILE["author"],
                "reason": HOSTILE["reason"],
            },
            {
                "kind": HOSTILE["title"],
                "id": HOSTILE["author"],
                "status": '"><img src=x>',
                "action": HOSTILE["title"],
                "findings": [],
                "description": HOSTILE["reason"],
                "capability": HOSTILE["author"],
                "projectType": HOSTILE["purl"],
                "stages": [
                    {
                        "name": HOSTILE["title"],
                        "status": HOSTILE["author"],
                        "projectType": HOSTILE["path"],
                    }
                ],
            },
        ],
        "warnings": [HOSTILE["reason"]],
        "triage": {
            "applied": 1,
            "suppressed": 1,
            "expired": [],
            "stale": [],
            "proposals": [],
            "shadowed": [],
        },
    }
    manifest = {
        "layoutVersion": HOSTILE["title"],
        "depscanVersion": HOSTILE["author"],
        "startUtc": HOSTILE["reason"],
        "endUtc": HOSTILE["title"],
        "focusRules": {"source": HOSTILE["author"]},
        "stages": [
            {
                "name": "matching",
                "status": "completed",
                "projectType": "npm",
                "reason": HOSTILE["reason"],
            },
        ],
        "database": {
            "flavorUsed": HOSTILE["title"],
            "shardsUsed": [HOSTILE["author"]],
            "coverage": {
                "uncoveredTypes": [{"type": HOSTILE["path"], "components": [HOSTILE["purl"]]}],
                "staleShards": [
                    {
                        "name": HOSTILE["author"],
                        "builtUtc": HOSTILE["title"],
                        "types": [HOSTILE["path"]],
                        "components": [HOSTILE["purl"]],
                    }
                ],
                "shardsConnected": True,
                "flavor": HOSTILE["title"],
                "buildDate": HOSTILE["author"],
                "metadataGated": [{"feature": HOSTILE["title"]}],
            },
        },
        "sourceRoot": HOSTILE["path"],
        "decisions": {"file": HOSTILE["path"]},
    }
    return finding, focus, expectations, manifest


#: Declaration facts whose purls and paths carry markup, for the evidence
#: path tree.
HOSTILE_DEPENDENCY_FACTS = [
    {
        "handle": HOSTILE["author"],
        "bom": HOSTILE["path"],
        "direct": False,
        "root": HOSTILE["purl"],
        "dependencyPath": [HOSTILE["title"], HOSTILE["purl"]],
        "directParents": [{"purl": HOSTILE["purl"]}],
        "directParentsTotal": 1,
    },
]


def render_hostile(tmp_path: Path) -> str:
    from analysis_lib.purls import comparable_purl

    finding, focus, expectations, manifest = _hostile_documents()
    out = tmp_path / "depscan.html"
    html_report.render_documents(
        findings=[finding],
        focus=focus,
        expectations=expectations,
        manifest=manifest,
        out_path=str(out),
        dependencies={comparable_purl(HOSTILE["purl"]): HOSTILE_DEPENDENCY_FACTS},
    )
    return out.read_text(encoding="utf-8")


class PageAudit(HTMLParser):
    """Every tag, attribute and script body of one page."""

    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.tags = []
        self.attrs = []
        self.scripts = []
        self.styles = []
        self._in_script = False
        self._in_style = False

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs.append((tag, dict(attrs)))
        if tag == "script":
            self._in_script = True
            self.scripts.append([])
        elif tag == "style":
            self._in_style = True
            self.styles.append([])

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False
        elif tag == "style":
            self._in_style = False

    def handle_data(self, data):
        if self._in_script:
            self.scripts[-1].append(data)
        elif self._in_style:
            self.styles[-1].append(data)

    def text_of(self, tag):
        return "".join(self.scripts[tag]) if self.scripts else ""


def audit(html: str) -> PageAudit:
    parser = PageAudit()
    parser.feed(html)
    parser.close()
    return parser


def test_markup_values_are_shown_as_text(tmp_path):
    html = render_hostile(tmp_path)
    page = audit(html)
    # Exactly one script element, the page's own filter script; no element a
    # value could have smuggled in.
    assert len(page.scripts) == 1
    assert FILTER_SCRIPT_SNIPPET in page.text_of(0)
    for tag in ("img", "svg", "iframe", "object", "embed", "link"):
        assert tag not in page.tags, tag
    for _, attrs in page.attrs:
        for name in attrs:
            assert not name.lower().startswith("on"), name
            value = str(attrs[name] or "")
            assert "javascript:" not in value.lower()
    # Every value that carried markup is in the page as escaped text, never
    # as markup.
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;img src=x onerror=alert(2)&gt;" in html
    assert "&lt;svg onload=alert(3)&gt;" in html
    for mark in PAYLOAD_MARKS:
        assert mark not in html, mark
    # The hostile reference URL is shown as text; only the https one is a
    # link.
    hrefs = [dict(attrs).get("href") for _, attrs in page.attrs if "href" in dict(attrs)]
    assert "https://example.test/advisory" in hrefs
    assert not any(h and "javascript:" in h.lower() for h in hrefs)
    assert HOSTILE["url"] in html, "the refused URL is still shown, as text"
    # Positive controls: the hostile values reached every section that
    # shows one, escaped, so the checks above judged rendered values.
    escaped_author = "&lt;img src=x onerror=&#34;alert(5)&#34;&gt;"
    tree = html[html.index('<pre class="dependency-tree">') :]
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in tree[: tree.index("</pre>")]
    sections = {
        "meta": html[html.index('<p class="meta">') : html.index('<nav id="toc">')],
        "focus": html[html.index('<ol class="focus-list">') : html.index("</ol>")],
        "actions": html[
            html.index('<section id="actions">') : html.index('<section id="summary">')
        ],
        "clusters": html[
            html.index('<section id="clusters">') : html.index('<section id="policy">')
        ],
        "policy": html[
            html.index('<section id="policy">') : html.index('<section id="coverage">')
        ],
        "coverage": html[
            html.index('<section id="coverage">') : html.index('<section id="services">')
        ],
        "footer": html[html.index("<footer>") :],
    }
    assert escaped_author in sections["meta"]
    assert escaped_author in sections["focus"]
    for escaped in (
        escaped_author,
        "&lt;script&gt;alert(1)&lt;/script&gt;",
        "&lt;svg onload=alert(3)&gt;",
        "&lt;script&gt;document.location",
    ):
        assert escaped in sections["actions"], escaped
    assert "&lt;svg onload=alert(3)&gt;" in sections["clusters"]
    assert escaped_author in sections["policy"]
    assert "&lt;svg&gt;/evil.js" in sections["policy"], "the gate entry's stage project type"
    assert escaped_author in sections["coverage"], "the stale shard name"
    assert escaped_author in sections["footer"], "the focus rules source"
    for url in REFUSED_URLS:
        assert f'href="{url}' not in html


def test_no_external_requests(tmp_path):
    html = render_hostile(tmp_path)
    page = audit(html)
    # No element loads anything: one inline script, no images, fonts,
    # frames or stylesheets.
    assert len(page.scripts) == 1
    for _, attrs in page.attrs:
        assert "src" not in attrs
    loaded = [dict(attrs).get("href") for _, attrs in page.attrs if "href" in dict(attrs)]
    assert loaded, "the page has links to judge"
    for value in loaded:
        text = value or ""
        assert text.startswith("#") or text.startswith(("http://", "https://")), text
    css = "\n".join("".join(lines) for lines in page.styles)
    assert "url(" not in css
    assert "@import" not in css
    # No link element at all: the page declares no stylesheet to fetch.
    assert "link" not in page.tags


def render_saved_scan(
    tmp_path: Path, *extra: str, scan_dir: Path = SAVED_SCAN, code: int = 0
) -> str:
    """The page ``depscan report --format html`` writes for ``scan_dir``.

    The verb re-evaluates the decisions and rebuilds the focus document
    before it renders, so the tests read the page a user gets, not one
    rendered from the saved files by a helper of their own.
    """
    out = tmp_path / "depscan.html"
    argv = [str(scan_dir), "--format", "html", "-o", str(out), *extra]
    assert report_lib.run_report_command(argv) == code
    return out.read_text(encoding="utf-8")


def test_saved_scan_render_passes_every_check(tmp_path):
    """The committed cut of a real scan renders whole: every finding of the
    findings file is in the page, and the page passes the escaping and
    external-request checks."""
    html = render_saved_scan(tmp_path)
    out = tmp_path / "depscan.html"
    page = audit(html)
    findings = json.loads((SAVED_SCAN / "depscan.findings.json").read_text(encoding="utf-8"))
    ids = [f["id"] for f in findings["findings"]]
    assert ids
    for finding_id in ids:
        assert finding_id in html
    assert html.count('<details class="finding"') == len(ids)
    # The saved scan carries a gate result and a suppressed decision; the
    # page shows both.
    assert "Policy result" in html
    assert "in_triage" in html or "not_affected" in html
    assert len(page.scripts) == 1
    for _, attrs in page.attrs:
        assert "src" not in attrs
    css = "\n".join("".join(lines) for lines in page.styles)
    assert "url(" not in css and "@import" not in css
    validate_with_vnu(out)


def test_report_verb_writes_the_html(tmp_path, capsys):
    """``depscan report --format html`` renders the saved scan into the
    scan directory by default and to -o anywhere else; the exit code is
    the gate's."""
    scan_dir = tmp_path / "scan"
    shutil.copytree(SAVED_SCAN, scan_dir)
    # -o writes where it is told.
    out = tmp_path / "elsewhere" / "report.html"
    assert report_lib.run_report_command([str(scan_dir), "--format", "html", "-o", str(out)]) == 0
    assert out.is_file()
    assert "<!DOCTYPE html>" in out.read_text(encoding="utf-8")
    # The default writes depscan.html into the scan directory, the place
    # the scan itself puts it (the fixture copy carries none of its own).
    assert report_lib.run_report_command([str(scan_dir), "--format", "html"]) == 0
    assert (scan_dir / "depscan.html").is_file()
    # stdout stays clean: the page went to a file and the run logged on
    # stderr.
    assert "<!DOCTYPE html>" not in capsys.readouterr().out
    validate_with_vnu(out)


def test_scan_writes_the_rendered_html(scan_stubs, monkeypatch, tmp_path):  # noqa: F811
    """A scan writes depscan.html from its documents, with the finding in
    it, and depscan.txt with the console's level-2 rendering, here the
    decisions and gate block the render stage records."""
    from test.test_v7_scan import _write_bom, run_main

    monkeypatch.setattr(html_report, "render_documents", REAL_HTML_RENDERER)
    monkeypatch.setattr(pipeline.console, "save_text", REAL_SAVE_TEXT)
    pipeline.console.record = True
    pipeline.console.export_text(clear=True)
    bom = _write_bom(tmp_path / "sbom-python.cdx.json")
    decisions = tmp_path / "decisions.toml"
    decisions.write_text(DECISIONS_TOML, encoding="utf-8")
    reports = tmp_path / "reports"
    argv = [
        "scan",
        str(bom),
        "--reports-dir",
        str(reports),
        "--no-banner",
        "--decisions",
        str(decisions),
    ]
    assert run_main(monkeypatch, argv) == 0
    html = (reports / "depscan.html").read_text(encoding="utf-8")
    assert "<details" in html
    assert "CVE-2024-1111" in html, "the stub's advisory is in the page"
    assert "pkg:pypi/requests@2.32.1" in html
    assert "Policy result" in html
    txt = (reports / "depscan.txt").read_text(encoding="utf-8")
    assert "Decisions and gate" in txt
    assert "Gate pass: no-critical (Nothing critical may stand)" in txt
    assert "suppressed by decisions: 1" in txt
    assert "<" not in txt, "the text report carries no markup"
    validate_with_vnu(reports / "depscan.html")


#: The Nu HTML Checker jar. The npm package ``vnu-jar`` ships it; the test
#: looks beside the checkout (``npm install --no-save vnu-jar`` at the
#: repository root, which the CI job does) or at ``DEPSCAN_VNU_JAR``, and
#: skips with the reason when neither is present, so a machine without the
#: jar is not a pass. With ``DEPSCAN_REQUIRE_VNU=1`` (the CI job that
#: installs the jar sets it) a missing or broken checker fails the test.
REQUIRE_VNU = os.getenv("DEPSCAN_REQUIRE_VNU") == "1"


def _vnu_unavailable(reason: str) -> NoReturn:
    if REQUIRE_VNU:
        pytest.fail(f"DEPSCAN_REQUIRE_VNU=1 but {reason}")
    pytest.skip(reason)


def find_vnu_jar() -> str | None:
    named = os.getenv("DEPSCAN_VNU_JAR")
    if named and os.path.isfile(named):
        return named
    root = Path(__file__).parent.parent
    for pattern in (
        "node_modules/vnu-jar/build/dist/vnu.jar",
        "node_modules/vnu-jar/dist/vnu.jar",
    ):
        candidate = root / pattern
        if candidate.is_file():
            return str(candidate)
    found = sorted(
        glob.glob(str(root / "node_modules" / "vnu-jar" / "**" / "vnu.jar"), recursive=True)
    )
    return found[0] if found else None


def validate_with_vnu(path: Path) -> None:
    jar = find_vnu_jar()
    if not jar:
        _vnu_unavailable(
            "the Nu HTML Checker jar is not installed (npm install --no-save vnu-jar)"
        )
    java = shutil.which("java")
    if not java:
        _vnu_unavailable("java is not installed, so the Nu HTML Checker cannot run")
    proc = subprocess.run(
        [str(java), "-jar", jar, "--format", "json", str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=600,
        check=False,
    )
    payload = proc.stderr.strip() or proc.stdout.strip()
    if not payload.startswith("{"):
        # The jar could not run (a corrupt download, an old Java). The
        # check never passes by accident: this is a skip with the reason,
        # or a failure where DEPSCAN_REQUIRE_VNU=1 says the checker is there.
        _vnu_unavailable(f"the Nu HTML Checker did not run: {payload[:200] or proc.returncode}")
    messages = json.loads(payload).get("messages") or []
    errors = [m for m in messages if m.get("type") == "error"]
    assert not errors, "\n".join(f"{e.get('lastLine')}: {e.get('message')}" for e in errors[:10])


def test_rendered_page_passes_the_validator(tmp_path):
    html = render_hostile(tmp_path)
    out = tmp_path / "depscan.html"
    out.write_text(html, encoding="utf-8")
    validate_with_vnu(out)


#: The section-by-section expectations of one render, checked by hand
#: against the fixture scan and recorded here: which section shows which
#: document, and what the fixture scan's numbers are.
RECORDED_FIXTURE_FACTS = {
    # 4 advisory findings, one suppressed by the fixture's decisions file.
    "findings": 4,
    # The gate entry the fixture's decisions file evaluates, and its result.
    "gate_entry": "no-reached-high",
    "gate_status": "pass",
    # The verdict sentence the scan printed, shown in the verdict section.
    "sentence_fragment": "No findings need your attention, out of 4 found.",
}


def _table_after(html: str, heading: str) -> str:
    """The first table body after ``heading``, for a count check."""
    start = html.index(heading)
    return html[html.index("<tbody>", start) : html.index("</tbody>", start)]


def test_saved_scan_shows_the_recorded_facts(tmp_path):
    html = render_saved_scan(tmp_path)
    out = tmp_path / "depscan.html"
    assert html.count('<details class="finding"') == RECORDED_FIXTURE_FACTS["findings"]
    assert RECORDED_FIXTURE_FACTS["gate_entry"] in html
    assert RECORDED_FIXTURE_FACTS["sentence_fragment"] in html
    assert "Database coverage" in html
    assert "Remedy clusters" in html
    # The suppressed decision names its author in the finding's triage
    # section.
    assert "code_not_reachable" in html
    # Every fixture finding is graded moderate, and the grade table counts
    # them under that grade.
    grades = _table_after(html, "By exploitability grade")
    assert 'grade-moderate">moderate</span></td><td>4</td>' in grades
    assert "{}" not in grades
    validate_with_vnu(out)


def test_a_non_object_findings_entry_is_listed_with_a_caveat(tmp_path):
    """An entry of the findings file that is not an object renders as a
    finding with every field at its default, the raw value shown, and the
    summary names how many such entries there are."""
    scan_dir = tmp_path / "scan"
    shutil.copytree(SAVED_SCAN, scan_dir)
    path = scan_dir / "depscan.findings.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["findings"].extend(["<b>oops</b>", 7])
    path.write_text(json.dumps(document), encoding="utf-8")
    html = render_saved_scan(tmp_path, scan_dir=scan_dir)
    assert html.count('<details class="finding"') == RECORDED_FIXTURE_FACTS["findings"] + 2
    assert "2 findings-file entries are not a JSON object" in html
    assert html.count("none of its fields are read") == 2
    assert "<code>&#34;&lt;b&gt;oops&lt;/b&gt;&#34;</code>" in html
    assert "<b>oops" not in html
    validate_with_vnu(tmp_path / "depscan.html")


def test_report_verb_names_a_page_it_cannot_write(tmp_path, capsys):
    """A destination that is a directory, or a read-only scan directory as
    the default destination, ends the run with exit 1 and one line naming
    the file, never a traceback."""
    scan_dir = tmp_path / "scan"
    shutil.copytree(SAVED_SCAN, scan_dir)
    folder = tmp_path / "a-directory"
    folder.mkdir()
    capsys.readouterr()
    assert (
        report_lib.run_report_command([str(scan_dir), "--format", "html", "-o", str(folder)]) == 1
    )
    err = capsys.readouterr().err
    assert f"depscan report: cannot write the HTML report to {folder}: " in err
    assert "Traceback" not in err
    if os.name != "nt" and os.geteuid() != 0:
        os.chmod(scan_dir, 0o555)
        try:
            assert report_lib.run_report_command([str(scan_dir), "--format", "html"]) == 1
        finally:
            os.chmod(scan_dir, 0o755)
        err = capsys.readouterr().err
        target = os.path.join(str(scan_dir), "depscan.html")
        assert f"depscan report: cannot write the HTML report to {target}: " in err
        assert "Traceback" not in err


#: Timestamps a page carries; a scan's page and its re-render differ only
#: in these and in which run evaluated the gate.
PAGE_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T[0-9:.+-]+Z?")
PAGE_SOURCE = re.compile(r"by the (scan|report) run")

DECISIONS_TOML = "\n".join(
    [
        "[[triage]]",
        'advisory = "CVE-2024-1111"',
        'purl = "pkg:pypi/requests"',
        'state = "not_affected"',
        'justification = "code_not_reachable"',
        'detail = "The client never calls the affected route"',
        'author = "alice"',
        "",
        "[[expect]]",
        'id = "no-critical"',
        'description = "Nothing critical may stand"',
        'severity = "critical"',
        'action = "warn"',
    ]
)


def _masked(html: str) -> str:
    return PAGE_SOURCE.sub("by the RUN run", PAGE_TIME.sub("TS", html))


def test_scan_page_matches_its_rerender(scan_stubs, monkeypatch, tmp_path):  # noqa: F811
    """The page a scan writes shows the finished scan: the manifest's
    stage list with the render and SARIF stages, the finish time, and the
    decisions file the policy section names. ``depscan report --format
    html`` of the same directory writes the same page, apart from the
    timestamps and the run that evaluated the gate."""
    from test.test_v7_scan import _write_bom, run_main

    from depscan.lib import focus as focus_lib

    monkeypatch.setattr(html_report, "render_documents", REAL_HTML_RENDERER)
    real_build_focus = focus_lib.build_focus
    focus_builds = []

    def counting_build_focus(*args, **kwargs):
        focus_builds.append(kwargs.get("verify_with_db"))
        return real_build_focus(*args, **kwargs)

    monkeypatch.setattr(focus_lib, "build_focus", counting_build_focus)
    bom = _write_bom(tmp_path / "sbom-python.cdx.json")
    decisions = tmp_path / "decisions.toml"
    decisions.write_text(DECISIONS_TOML, encoding="utf-8")
    reports = tmp_path / "reports"
    argv = ["scan", str(bom), "--reports-dir", str(reports), "--no-banner"]
    assert run_main(monkeypatch, [*argv, "--decisions", str(decisions)]) == 0
    # The page, depscan.focus.json and the console verdict share one focus
    # document, checked against the database once.
    assert focus_builds == [True]
    monkeypatch.setattr(focus_lib, "build_focus", real_build_focus)
    scanned = (reports / "depscan.html").read_text(encoding="utf-8")
    manifest = json.loads((reports / "depscan.manifest.json").read_text(encoding="utf-8"))
    assert "depscan.html" in [entry["path"] for entry in manifest["files"]]
    assert f", finished {manifest['endUtc']}" in scanned
    stage_rows = _table_after(scanned, "Stages of the scan")
    for stage in ("decisions", "render", "sarif"):
        assert f"<td>{stage}</td>" in stage_rows, stage
    assert "Decisions file recorded by the scan:\nnone" not in scanned
    assert str(decisions.name) in scanned.split("<footer>")[1]
    rerendered = render_saved_scan(tmp_path / "again", scan_dir=reports, code=0)
    assert _masked(scanned) == _masked(rerendered)
    validate_with_vnu(reports / "depscan.html")


def _baseline_of(scan_dir: Path, target: Path) -> tuple:
    """A baseline scan directory made from ``scan_dir``: its first finding
    is replaced by one the scan does not have, so against it the scan has
    one new finding and one fixed. Returns the two ids."""
    shutil.copytree(scan_dir, target)
    for name in ("depscan.html", "evidence.db"):
        if (target / name).exists():
            (target / name).unlink()
    path = target / "depscan.findings.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    first = document["findings"][0]
    gone = dict(
        first, id="dsf1:" + "e" * 64, rule="CVE-2020-0001", components=["pkg:npm/gone@1.0.0"]
    )
    document["findings"][0] = gone
    path.write_text(json.dumps(document), encoding="utf-8")
    return first["id"], gone["id"]


def _baseline_ids(html: str, key: str) -> list:
    start = html.index(f'class="plain baseline-{key}"')
    body = html[start : html.index("</table>", start)]
    return re.findall(r"<tr><td><code>(dsf1:[0-9a-f]+)</code>", body)


def test_report_verb_html_and_markdown_list_the_same_baseline_changes(tmp_path, capsys):
    """With --baseline, the HTML page carries a baseline section listing
    the same new and fixed findings the Markdown summary lists."""
    new_id, fixed_id = _baseline_of(SAVED_SCAN, tmp_path / "base")
    html = render_saved_scan(tmp_path, "--baseline", str(tmp_path / "base"))
    assert '<a href="#baseline">Baseline</a>' in html
    assert _baseline_ids(html, "new") == [new_id]
    assert _baseline_ids(html, "fixed") == [fixed_id]
    assert "<code>npm/gone@1.0.0</code>" in html
    capsys.readouterr()
    argv = [str(SAVED_SCAN), "--format", "markdown", "--baseline", str(tmp_path / "base")]
    assert report_lib.run_report_command(argv) == 0
    markdown = capsys.readouterr().out
    # The summary names findings by rule and package rather than by id.
    findings = json.loads((SAVED_SCAN / "depscan.findings.json").read_text(encoding="utf-8"))
    new_rule = next(f["rule"] for f in findings["findings"] if f["id"] == new_id)
    new_md = markdown.split("New findings (1):")[1].split("Fixed findings")[0]
    fixed_md = markdown.split("Fixed findings (1):")[1].split("\n\n**")[0]
    assert re.findall(r"^\| `([^`]+)`", new_md, re.M) == [new_rule]
    assert re.findall(r"^\| `([^`]+)`", fixed_md, re.M) == ["CVE-2020-0001"]
    assert "| gone 1.0.0 |" in fixed_md
    validate_with_vnu(tmp_path / "depscan.html")


def test_a_scan_with_a_baseline_shows_the_comparison(scan_stubs, monkeypatch, tmp_path):  # noqa: F811
    """A scan run with --baseline writes the baseline section into its
    page, the same section ``depscan report --format html --baseline``
    renders."""
    from test.test_v7_scan import _write_bom, run_main

    monkeypatch.setattr(html_report, "render_documents", REAL_HTML_RENDERER)
    bom = _write_bom(tmp_path / "sbom-python.cdx.json")
    first = tmp_path / "first"
    argv = ["scan", str(bom), "--no-banner"]
    assert run_main(monkeypatch, [*argv, "--reports-dir", str(first)]) == 0
    new_id, fixed_id = _baseline_of(first, tmp_path / "base")
    reports = tmp_path / "reports"
    baseline = str(tmp_path / "base")
    assert (
        run_main(monkeypatch, [*argv, "--reports-dir", str(reports), "--baseline", baseline]) == 0
    )
    scanned = (reports / "depscan.html").read_text(encoding="utf-8")
    assert _baseline_ids(scanned, "new") == [new_id]
    assert _baseline_ids(scanned, "fixed") == [fixed_id]
    rerendered = render_saved_scan(tmp_path / "again", "--baseline", baseline, scan_dir=reports)
    assert _masked(scanned) == _masked(rerendered)
    validate_with_vnu(reports / "depscan.html")


#: A supply-chain finding of a real scan (cdx-audit's INT-026 on a lockfile
#: that pins two versions of one package), so a finding with several
#: components is in the page.
SUPPLY_CHAIN_FINDING = {
    "id": "dsf1:7a1d66dd3044e4985212ca1056725fe8477b45f9de12a71b35979c4de94a8542",
    "category": "supply-chain",
    "rule": "INT-026",
    "title": "npm package without any release in six years",
    "severity": "low",
    "coverage": {"state": "assessed"},
    "producer": {"name": "cdx-audit", "version": "13.9.0"},
    "components": ["pkg:npm/safe-buffer@5.1.2", "pkg:npm/safe-buffer@5.2.1"],
    "locations": [{"file": "caxa/package-lock.json"}],
    "evidence": [
        '{"lastModifiedTime": "2023-07-10T23:16:22.564Z", "latestPublishTime": "2020-05-10T16:37:30.776Z"}'
    ],
}


def scan_with(tmp_path: Path, *extra_findings) -> Path:
    """A copy of the fixture scan with ``extra_findings`` appended to its
    findings file."""
    scan_dir = tmp_path / "scan"
    shutil.copytree(SAVED_SCAN, scan_dir)
    path = scan_dir / "depscan.findings.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["findings"].extend(extra_findings)
    path.write_text(json.dumps(document), encoding="utf-8")
    return scan_dir


def test_a_finding_lists_every_component(tmp_path):
    """A supply-chain finding with two components names both in its
    detail and offers both in the component filter's data."""
    html = render_saved_scan(tmp_path, scan_dir=scan_with(tmp_path, SUPPLY_CHAIN_FINDING))
    section = html[html.index('<details class="finding" id="finding-4"') :]
    section = section[: section.index("</details>")]
    assert SUPPLY_CHAIN_FINDING["id"] in section
    assert "<li><code>pkg:npm/safe-buffer@5.1.2</code></li>" in section
    assert "<li><code>pkg:npm/safe-buffer@5.2.1</code></li>" in section
    assert 'safe-buffer 5.1.2 <span class="muted">and 1 more</span>' in html
    assert 'data-components="pkg:npm/safe-buffer@5.1.2\npkg:npm/safe-buffer@5.2.1"' in html
    assert "INT-026" in html and "supply-chain" in html
    # Without the script the controls stay hidden: every finding is listed
    # and no select that cannot work is shown.
    assert 'class="toolbar hidden-controls" id="finding-controls"' in html
    assert '<select id="filter-component">' in html
    validate_with_vnu(tmp_path / "depscan.html")


class _ScriptPage(HTMLParser):
    """The finding elements' attributes and the page script, for the
    filter-script test."""

    def __init__(self):
        super().__init__()
        self.findings = []
        self.script = []
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "details" and attributes.get("class") == "finding":
            self.findings.append(attributes)
        self._in_script = tag == "script"

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script:
            self.script.append(data)


#: A small stand-in for the DOM the filter script uses, enough to run it in
#: node: elements with attributes, values, listeners and a child order.
DOM_SHIM = r"""
function El(attrs) {
  this.attrs = attrs || {};
  this.hidden = false;
  this.value = "";
  this.listeners = {};
  this.children = [];
  this.textContent = this.attrs.id || "";
  var classes = new Set((this.attrs["class"] || "").split(" ").filter(Boolean));
  this.classList = { add: function (c) { classes.add(c); }, remove: function (c) { classes.delete(c); }, contains: function (c) { return classes.has(c); } };
  this.open = false;
}
El.prototype.setAttribute = function (name, value) { this.attrs[name] = String(value); };
El.prototype.removeAttribute = function (name) { delete this.attrs[name]; };
El.prototype.scrollIntoView = function () {};
El.prototype.getAttribute = function (name) { return name in this.attrs ? this.attrs[name] : null; };
El.prototype.addEventListener = function (type, fn) { this.listeners[type] = fn; };
El.prototype.appendChild = function (child) {
  var at = this.children.indexOf(child);
  if (at >= 0) this.children.splice(at, 1);
  this.children.push(child);
};
El.prototype.querySelectorAll = function () { return this.children.slice(); };
El.prototype.insertBefore = function (child) { this.children.push(child); };
El.prototype.fire = function (type) { this.listeners[type](); };
var elements = {};
var list = new El({id: "finding-list"});
FINDINGS.forEach(function (attrs) { list.appendChild(new El(attrs)); });
elements["finding-list"] = list;
["filter-category", "filter-severity", "filter-grade", "filter-triage", "filter-component",
 "filter-text", "filter-reset", "sort-key", "sort-dir", "shown-count"].forEach(function (id) {
  elements[id] = new El({id: id});
});
elements["sort-dir"].value = "1";
elements["finding-controls"] = new El({id: "finding-controls", "class": "toolbar hidden-controls"});
elements["no-match"] = new El({id: "no-match"});
elements["no-match"].hidden = true;
var document = {
  getElementById: function (id) {
    return elements[id] || list.children.filter(function (row) { return row.getAttribute("id") === id; })[0] || null;
  },
  createElement: function () { return new El({}); },
  querySelectorAll: function () { return []; }
};
var windowListeners = {};
var window = {
  location: { hash: "" },
  addEventListener: function (type, fn) { windowListeners[type] = fn; },
  setTimeout: function (fn) { fn(); return 1; },
  clearTimeout: function () {}
};
"""

DOM_ACTIONS = r"""
function order() { return list.children.map(function (row) { return row.getAttribute("id"); }); }
function visible() { return list.children.filter(function (row) { return !row.hidden; }).map(function (row) { return row.getAttribute("id"); }); }
var out = {};
out.revealed = !elements["finding-controls"].classList.contains("hidden-controls");
out.components = elements["filter-component"].children.map(function (o) { return o.value; });
out.start = order();
elements["sort-key"].value = "sev-rank"; elements["sort-dir"].value = "-1";
elements["sort-key"].fire("change");
out.sorted = order();
elements["sort-key"].value = ""; elements["sort-key"].fire("change");
out.document_order = order();
elements["sort-key"].value = "sev-rank"; elements["sort-key"].fire("change");
elements["filter-component"].value = "pkg:npm/safe-buffer@5.2.1";
elements["filter-component"].fire("change");
out.component_filter = visible();
elements["filter-reset"].fire("click");
out.after_reset = order();
out.visible_after_reset = visible();
elements["filter-text"].value = "no finding holds this text";
elements["filter-text"].fire("input");
out.empty_shown = !elements["no-match"].hidden;
window.location.hash = "#finding-1";
windowListeners.hashchange();
out.opened = elements["finding-list"].children.filter(function (row) { return row.open; }).map(function (row) { return row.getAttribute("id"); });
out.filter_after_link = elements["filter-text"].value;
out.empty_after_link = !elements["no-match"].hidden;
console.log(JSON.stringify(out));
"""


def test_filter_script_filters_by_component_and_restores_the_order(tmp_path):
    """The page script, run in node over a stand-in DOM: the controls are
    revealed, the component filter offers every component and keeps the
    findings that carry it, and choosing document order or Reset after a
    sort puts the findings back in the order of the findings file."""
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    low_first = dict(SUPPLY_CHAIN_FINDING, id="dsf1:" + "1" * 64, components=["pkg:npm/one@1.0.0"])
    html = render_saved_scan(
        tmp_path, scan_dir=scan_with(tmp_path, SUPPLY_CHAIN_FINDING, low_first)
    )
    page = _ScriptPage()
    page.feed(html)
    harness = tmp_path / "harness.js"
    harness.write_text(
        "var FINDINGS = "
        + json.dumps(page.findings)
        + ";\n"
        + DOM_SHIM
        + "".join(page.script)
        + DOM_ACTIONS,
        encoding="utf-8",
    )
    proc = subprocess.run(
        [node, str(harness)], capture_output=True, text=True, timeout=60, check=True
    )
    out = json.loads(proc.stdout)
    ids = [f"finding-{n}" for n in range(len(page.findings))]
    assert out["revealed"]
    assert "pkg:npm/safe-buffer@5.1.2" in out["components"]
    assert "pkg:npm/safe-buffer@5.2.1" in out["components"]
    assert "pkg:npm/lodash@4.17.20" in out["components"]
    assert out["start"] == ids
    assert out["sorted"] != ids, "the sort moved the findings"
    assert out["document_order"] == ids
    assert out["component_filter"] == [f"finding-{ids.index('finding-4')}"]
    assert out["after_reset"] == ids
    assert out["visible_after_reset"] == ids
    # Filters that leave nothing say so; a link to a hidden finding clears
    # them and opens it.
    assert out["empty_shown"]
    assert out["opened"] == ["finding-1"]
    assert out["filter_after_link"] == ""
    assert not out["empty_after_link"]


FIXTURE_TREE = '<pre class="dependency-tree">depscan-ci-fixture@1.0.0\n└── lodash@4.17.20</pre>'


def test_vulnerability_findings_show_their_dependency_path(tmp_path):
    """Each vulnerability finding's evidence path is the tree from the
    project's root to the component, read from evidence.db, from the BOM
    the manifest lists when the store is gone, and from the remedy cluster
    when neither is left."""
    html = render_saved_scan(tmp_path)
    assert html.count(FIXTURE_TREE) == RECORDED_FIXTURE_FACTS["findings"]
    assert "Direct dependency of <code>project:npm/root</code>" in html
    no_store = tmp_path / "no-store"
    shutil.copytree(SAVED_SCAN, no_store)
    (no_store / "evidence.db").unlink()
    html = render_saved_scan(tmp_path / "a", scan_dir=no_store)
    assert html.count('<pre class="dependency-tree">') == RECORDED_FIXTURE_FACTS["findings"]
    assert "lodash@4.17.20</pre>" in html
    (no_store / "sbom-npm.cdx.json").unlink()
    html = render_saved_scan(tmp_path / "b", scan_dir=no_store)
    assert '<pre class="dependency-tree">' not in html
    # The three clustered findings keep the cluster's account of the
    # dependency; the triaged one, in no cluster, says no place was recorded.
    assert (
        html.count(
            "From the remedy cluster: unknown dependency; versions in use <code>lodash@4.17.20</code>."
        )
        == 3
    )
    validate_with_vnu(tmp_path / "b" / "depscan.html")


def test_policy_and_cluster_tables_keep_every_detail(tmp_path):
    """The policy table names each entry's action, its description and
    its reason, and a require entry's capability, project type and
    stages; the remedy table names each target's own check."""
    finding, focus, expectations, manifest = _hostile_documents()
    expectations["results"] = [
        {
            "kind": "expect",
            "id": "warn-high",
            "status": "warn",
            "action": "warn",
            "findings": [finding["id"]],
            "description": "High findings warn",
            "reason": "1 finding matched",
        },
        {
            "kind": "require",
            "id": "require-reachability-npm",
            "status": "fail",
            "action": "fail",
            "findings": [],
            "capability": "reachability",
            "projectType": "npm",
            "stages": [{"name": "enrichment", "status": "not-assessed", "projectType": "npm"}],
            "reason": "the reachability capability was not assessed",
        },
    ]
    focus["clusters"] = [
        {
            "id": "cl-1",
            "package": "pkg:npm/lodash",
            "dependencyType": "direct",
            "crossesMajor": "no",
            "resolves": [finding["id"]],
            "resolvesCount": 1,
            "targetCheck": "cluster-level",
            "targets": [
                {
                    "fromVersions": ["4.17.20"],
                    "targetVersion": "4.18.0",
                    "targetCheck": "verified",
                },
                {
                    "fromVersions": ["3.0.0"],
                    "targetVersion": "4.18.0",
                    "targetCheck": "unverified",
                },
            ],
        },
    ]
    out = tmp_path / "depscan.html"
    html = html_report.render_documents(
        findings=[finding],
        focus=focus,
        expectations=expectations,
        manifest=manifest,
        out_path=str(out),
    )
    entries = _table_after(html, "<h3>Entries</h3>")
    assert "<td>warn</td>" in entries and "<td>fail</td>" in entries
    assert "High findings warn<br>1 finding matched" in entries
    assert "Capability <code>reachability</code> for project type <code>npm</code>" in entries
    assert "Stages: enrichment/npm not-assessed" in entries
    clusters = html[html.index('<section id="clusters">') :]
    assert "<td>verified</td>" in clusters and "<td>unverified</td>" in clusters
    assert "<td>cluster-level</td>" not in clusters
    validate_with_vnu(out)


def test_gate_status_without_a_focus_document(tmp_path):
    """A scan directory holding a gate result but no focus document shows
    the gate's status from the gate result, not "did not run"."""
    scan_dir = tmp_path / "scan"
    shutil.copytree(SAVED_SCAN, scan_dir)
    _, _, expectations, manifest = _hostile_documents()
    out = tmp_path / "depscan.html"
    html = html_report.render_documents(
        findings=[], focus=None, expectations=expectations, manifest=manifest, out_path=str(out)
    )
    assert "Gate status pass, exit code 0." in html
    assert "did not run" not in html


def test_cluster_ids_with_spaces_and_repeats_keep_the_page_valid(tmp_path):
    """Cluster ids are focus-document values; the element ids and links are
    generated, so an id with a space or one used twice cannot break the
    page, and the finding links to its cluster."""
    finding, focus, expectations, manifest = _hostile_documents()
    focus["clusters"] = [
        {"id": "cl one", "package": "pkg:npm/a", "resolves": [finding["id"]], "resolvesCount": 1},
        {"id": "cl one", "package": "pkg:npm/b", "resolves": [], "resolvesCount": 0},
        {"id": '"><b>x</b>', "package": "pkg:npm/c", "resolves": [], "resolvesCount": 0},
    ]
    out = tmp_path / "depscan.html"
    html = html_report.render_documents(
        findings=[finding],
        focus=focus,
        expectations=expectations,
        manifest=manifest,
        out_path=str(out),
    )
    page = audit(html)
    ids = [attrs["id"] for _, attrs in page.attrs if attrs.get("id")]
    assert len(ids) == len(set(ids)), "every element id is unique"
    assert {"cluster-1", "cluster-2", "cluster-3"} <= set(ids)
    assert '<a href="#cluster-1"><code>cl one</code></a>' in html
    assert "&lt;b&gt;x&lt;/b&gt;" in html and "<b>x</b>" not in html
    validate_with_vnu(out)


#: Reference URLs that must stay text, each with the reason the page gives.
REFUSED_URLS = {
    "javascript:alert(1)": "only http and https URLs with a host are linked",
    "JaVaScRiPt:alert(1)": "only http and https URLs with a host are linked",
    "data:text/html,<script>alert(1)</script>": "only http and https URLs with a host are linked",
    "vbscript:msgbox(1)": "only http and https URLs with a host are linked",
    "//evil.test/x": "only http and https URLs with a host are linked",
    "https:evil": "only http and https URLs with a host are linked",
    "java&#09;script:alert(1)": "only http and https URLs with a host are linked",
    "java\tscript:alert(1)": "only http and https URLs with a host are linked",
    "&#x6A;avascript:alert(1)": "only http and https URLs with a host are linked",
    "https://exa mple.test/x": "the address would differ from the text shown",
    "https://example&#46;test/x": "the address would differ from the text shown",
    "https://example.test/" + "a" * 2100: "longer than 2048 characters",
}


def test_refused_reference_urls_stay_text_with_their_reason(tmp_path):
    finding, focus, expectations, manifest = _hostile_documents()
    finding["references"] = [{"url": url, "type": "advisory"} for url in REFUSED_URLS] + [
        {"url": "https://example.test/ok", "type": "advisory"}
    ]
    out = tmp_path / "depscan.html"
    html = html_report.render_documents(
        findings=[finding],
        focus=focus,
        expectations=expectations,
        manifest=manifest,
        out_path=str(out),
    )
    page = audit(html)
    hrefs = [
        attrs["href"]
        for tag, attrs in page.attrs
        if tag == "a" and not attrs["href"].startswith("#")
    ]
    assert hrefs == ["https://example.test/ok"]
    references = html[html.index("<h3>References</h3>") :]
    references = references[: references.index("</section>")]
    for reason in set(REFUSED_URLS.values()):
        assert reason in references, reason
    assert references.count("(not linked:") == len(REFUSED_URLS)
    assert "<script>alert" not in html
    validate_with_vnu(out)


def test_report_verb_exits_with_the_gate_and_the_page_shows_it(tmp_path):
    """A --fail-on that matches the saved findings fails the gate: the
    verb exits 3 and the page it wrote shows the failed entry."""
    decisions = Path(__file__).parent / "data" / "ci-fixture" / ".depscan" / "decisions.toml"
    html = render_saved_scan(
        tmp_path, "--decisions", str(decisions), "--fail-on", "category=vulnerability", code=3
    )
    assert "Gate status fail, exit code 3." in html
    entries = _table_after(html, "<h3>Entries</h3>")
    assert 'gate-fail">fail</span>' in entries
    assert "<td>fail</td>" in entries, "the entry's action"
    validate_with_vnu(tmp_path / "depscan.html")


def test_components_the_database_cannot_check_are_listed(tmp_path):
    """The coverage section lists the components a complete database said
    it cannot check, with the reason each, and drops the sentence that
    claims every type was covered."""
    scan_dir = tmp_path / "scan"
    shutil.copytree(SAVED_SCAN, scan_dir)
    path = scan_dir / "depscan.manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest["database"]["coverage"]["notAssessedComponents"] = [
        {"purl": "pkg:conan/private-recipe@1.0.0", "reason": "identity-unknown"},
        {"purl": "pkg:conan/stb@cci.20240531", "reason": "version-not-comparable"},
    ]
    path.write_text(json.dumps(manifest), encoding="utf-8")
    html = render_saved_scan(tmp_path, scan_dir=scan_dir)
    assert "pkg:conan/private-recipe@1.0.0" in html
    assert "identity-unknown" in html
    assert "version-not-comparable" in html
    assert "none of them was assessed" in html
    assert "carried data for every package-url type" not in html
    validate_with_vnu(tmp_path / "depscan.html")


def _hostile_scan(tmp_path: Path) -> tuple:
    """A store whose one path carries markup in its files, symbols, producer
    and caveat, and whose findings name it."""
    from analysis_lib.evidence import store
    from test.scan_fixtures import evidence_record

    path = [
        (HOSTILE["path"], 1, HOSTILE["title"]),
        (HOSTILE["path"], 2, HOSTILE["author"]),
    ]
    record = evidence_record(
        "reached-flow",
        [HOSTILE["purl"]],
        HOSTILE["path"],
        2,
        producer=HOSTILE["author"],
        source="slices/js/reachables.slices.json",
        path=path,
        caveats=[("callgraph", HOSTILE["reason"])],
    )
    reports = tmp_path / "reports"
    reports.mkdir()
    store.build(str(reports / "evidence.db"), [record])
    return reports, record


def test_markup_in_paths_services_and_crypto_is_shown_as_text(tmp_path):
    from depscan.lib import reach_view

    reports, record = _hostile_scan(tmp_path)
    finding: dict = _hostile_finding()
    finding["exploitability"] = {
        "axes": {"presence": "proven", "reach": "likely", "exposure": HOSTILE["title"]},
        "sources": {"reach": [HOSTILE["author"]]},
        "witness": record.id,
        "grade": "moderate",
        "rule": HOSTILE["title"],
    }
    unreached: dict = dict(finding, id="dsf1:" + "c" * 64)
    unreached["exploitability"] = {"axes": {"reach": "not_assessed"}}
    findings = [finding, unreached]
    manifest = {
        "analyzers": [
            {
                "name": "atom",
                "capability": "reachability",
                "status": "not-assessed",
                "projectType": "npm",
                "reason": HOSTILE["reason"],
            }
        ],
        "stages": [
            {
                "name": "enrichment",
                "status": "failed",
                "projectType": "npm",
                "reason": HOSTILE["reason"],
            }
        ],
    }
    evidence = reach_view.evidence_facts(str(reports), findings, manifest=manifest)
    text = HOSTILE["title"]
    services = [
        {
            "name": HOSTILE["title"],
            "direction": "inbound",
            "endpoints": [HOSTILE["url"], HOSTILE["author"]],
            "authentication": HOSTILE["author"],
            "trustZone": HOSTILE["reason"],
            "source": HOSTILE["author"],
            "findings": 1,
            "findingIndexes": [0],
        }
    ]
    ai_inventory = {"models": [{"name": text, "purl": HOSTILE["purl"], "detail": text}]}
    item = {
        "name": HOSTILE["title"],
        "version": HOSTILE["author"],
        "locations": [{"file": HOSTILE["path"], "line": 3}],
        "pqcClass": HOSTILE["author"],
        "cnsaStatus": HOSTILE["title"],
        "step": HOSTILE["reason"],
        "owner": HOSTILE["author"],
        "due": HOSTILE["title"],
        "mitigation": HOSTILE["reason"],
    }
    crypto = {
        "actions": [{"id": "ca", "title": text, "detail": text, "count": 1, "items": [item]}],
        "assets": [item],
        "notAssessed": [],
    }
    use = {
        "name": HOSTILE["title"],
        "file": HOSTILE["path"],
        "changes": [{"fact": text, "before": HOSTILE["author"], "after": HOSTILE["reason"]}],
        "movements": [HOSTILE["author"]],
    }
    diff = {
        "crypto": {
            "movements": {HOSTILE["title"]: 1},
            "changed": {"count": 1, "uses": [use]},
            "reIssued": {"count": 1, "uses": [{"file": HOSTILE["path"], "before": use}]},
            "notAssessed": [{"side": text, "reason": HOSTILE["reason"]}],
        }
    }
    out = tmp_path / "depscan.html"
    html = html_report.render_documents(
        findings=findings,
        manifest=manifest,
        out_path=str(out),
        evidence=evidence,
        services=services,
        ai_inventory=ai_inventory,
        crypto=crypto,
        diff=diff,
    )
    page = audit(html)
    assert len(page.scripts) == 1 and len(page.styles) == 1
    for mark in PAYLOAD_MARKS:
        assert mark not in html, mark
    for _, attrs in page.attrs:
        assert not any(name.lower().startswith("on") for name in attrs)
        assert not str(attrs.get("href") or "").lower().startswith("javascript:")
    # Each new place shows its value, escaped.
    detail = html[html.index('<section class="wide reach-detail">') :]
    for expected in ("&lt;svg&gt;/evil.js", "&lt;script&gt;alert(1)", "alert(5)", "alert(4)"):
        assert expected in detail[: detail.index("</section>")], expected
    for section in ("reach", "services", "ai-inventory", "crypto"):
        start = html.index(f'<section id="{section}">')
        end = html.find('<section id="', start + 1)
        assert "&lt;" in html[start : end if end > 0 else None], section
    validate_with_vnu(out)


@pytest.mark.parametrize("value", [None, 7, "text", [], [None, 3, "x", []], {"a": 1}])
def test_wrong_types_for_the_new_inputs_still_render(tmp_path, value):
    from depscan.lib import reach_view

    finding = _hostile_finding()
    for services, inventory, diff, crypto, evidence in (
        (value, value, {"crypto": value}, None, value),
        (
            [
                {
                    "name": value,
                    "endpoints": value,
                    "findingIndexes": value,
                    "findings": value,
                    "direction": value,
                    "authentication": value,
                }
            ],
            {"models": value, "datasets": [value]},
            {
                "crypto": {
                    "movements": value,
                    "changed": value,
                    "added": {"uses": value},
                    "reIssued": {"uses": [value]},
                    "notAssessed": value,
                    "assessed": value,
                }
            },
            {"actions": value, "assets": value, "notAssessed": value},
            {"findings": {0: {"flow": value, "axes": value, "sentence": value}}},
        ),
    ):
        html = html_report.render_documents(
            findings=[finding],
            manifest={},
            out_path=str(tmp_path / "depscan.html"),
            services=services,
            ai_inventory=inventory,
            diff=diff,
            crypto=crypto,
            evidence=evidence,
        )
        assert html.rstrip().endswith("</html>")
    reach_view.evidence_facts(None, value, manifest=value)


def test_memory_safety_counts_link_to_their_findings_and_names_stay_text(tmp_path):
    """A component's finding count points at the first finding it counts,
    and markup in a file name inside a collapsed group is shown as text."""

    def finding(identifier, rule):
        return {
            "id": identifier,
            "category": "memory-safety",
            "rule": rule,
            "producer": {"name": "atom"},
            "cwes": [121],
            "confidence": "high",
        }

    findings = [finding("a", "MS-OTHER-001"), finding("b", "MS-X-001"), finding("c", "MS-X-001")]
    hostile = '<img src=x onerror=alert(1)>"/</details><script>alert(2)</script>.c'
    manifest = {
        "analyzers": [
            {
                "name": "memory-safety",
                "status": "completed",
                "caveats": [
                    {"detail": f"{hostile}: partial (<b>bad</b>)"},
                    {"detail": "src/b.c: unparsed"},
                ],
            }
        ]
    }
    from depscan.lib import memory_safety_review

    page = html_report.render_documents(
        findings=findings,
        out_path=str(tmp_path / "depscan.html"),
        memory_safety=memory_safety_review.posture([], findings, manifest),
    )
    section = page.split('<section id="memory-safety">')[1].split("</section>")[0]
    assert (
        'href="#finding-1" data-filter-text="MS-X-001" data-filter-component="(no package)">2 findings</a>'
        in section
    )
    assert (
        'href="#finding-0" data-filter-text="MS-OTHER-001" data-filter-component="(no package)">1 finding</a>'
        in section
    )
    assert "<details><summary>Files and parser messages (2)</summary>" in section
    assert "&lt;script&gt;alert(2)&lt;/script&gt;.c" in section
    assert "&lt;b&gt;bad&lt;/b&gt;" in section
    assert "<script" not in section and "<img" not in section and "<b>" not in section
