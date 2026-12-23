"""The example HTML reports: each is built from a complete saved scan,
rendered the way ``depscan report --format html`` renders it, and checked as
a whole page and for what its example is about."""

import json
import re
from html import unescape
from types import SimpleNamespace

import pytest

from depscan.lib import pipeline
from test import report_examples
from test.test_html_report import _masked, audit, validate_with_vnu


class _Examples(dict):
    """The scan and page of each example, built when a test asks for it."""

    def __init__(self, tmp_path_factory):
        super().__init__()
        self._tmp_path_factory = tmp_path_factory

    def __missing__(self, name):
        _title, build = report_examples.EXAMPLES[name]
        work = self._tmp_path_factory.mktemp(name)
        scan, extra = build(work)
        out = work / f"{name}.html"
        self[name] = SimpleNamespace(
            work=work,
            scan=scan,
            extra=extra,
            out=out,
            html=report_examples.render(scan, out, extra),
        )
        return self[name]


@pytest.fixture
def built(tmp_path_factory):
    """The examples, built per test: the fixtures that keep a test away from
    the machine's vulnerability database and configuration are per test too,
    and a page built outside them would show what that database says."""
    return _Examples(tmp_path_factory)


def _section(html, name):
    start = html.index(f'<section id="{name}">')
    following = html.find('<section id="', start + 1)
    return html[start : following if following > 0 else None]


def _text(markup):
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", markup)).split())


def _detail(html, rule):
    for detail in re.findall(r'<details class="finding".*?</details>', html, re.S):
        if f'<span class="f-rule">{rule}</span>' in detail:
            return detail
    raise AssertionError(f"no finding {rule}")


@pytest.mark.parametrize("name", list(report_examples.EXAMPLES))
def test_an_example_is_one_self_contained_page(built, name):
    example = built[name]
    html = example.html
    page = audit(html)
    assert len(page.scripts) == 1 and len(page.styles) == 1
    for _, attrs in page.attrs:
        assert "src" not in attrs
        assert not any(key.lower().startswith("on") for key in attrs)
        href = attrs.get("href")
        if href is not None:
            assert href.startswith(("#", "http://", "https://")), href
    css = "".join(page.styles[0])
    assert "url(" not in css and "@import" not in css
    assert str(example.work) not in html
    assert not re.search(r"(?<![\w./-])/(?:tmp|home|root|Users|var)/", html)
    for secret in ("hunter2", "not-a-real-key-123456"):
        assert secret not in html
    validate_with_vnu(example.out)


@pytest.mark.parametrize("name", list(report_examples.EXAMPLES))
def test_an_example_renders_the_same_twice(built, name, tmp_path):
    example = built[name]
    again = report_examples.render(example.scan, tmp_path / "again.html", example.extra)
    assert _masked(again) == _masked(example.html)


def test_the_examples_can_be_written_with_an_index(tmp_path):
    written = report_examples.write_examples(tmp_path / "out")
    names = sorted(path.name for path in written)
    assert names == sorted([f"{name}.html" for name in report_examples.EXAMPLES] + ["index.html"])
    index = (tmp_path / "out" / "index.html").read_text(encoding="utf-8")
    for name in report_examples.EXAMPLES:
        assert f'href="{name}.html"' in index
    validate_with_vnu(tmp_path / "out" / "index.html")


@pytest.mark.parametrize("name", ["data-flow", "services"])
def test_the_scan_writes_the_same_sections_as_the_report(built, name, monkeypatch, tmp_path):
    """The function a scan writes its page with and the report verb read the
    same stores, so the sections that come from them are equal."""
    example = built[name]
    manifest = json.loads((example.scan / "depscan.manifest.json").read_text(encoding="utf-8"))
    findings = json.loads((example.scan / "depscan.findings.json").read_text(encoding="utf-8"))
    monkeypatch.setattr(pipeline, "_baseline_diff", lambda *_args: None)
    out = tmp_path / "scan.html"
    ctx = SimpleNamespace(
        html_report_file=str(out), reports_dir=str(example.scan), expectations=None
    )
    pipeline._write_html_report(ctx, manifest, findings["findings"], None)
    scanned = out.read_text(encoding="utf-8")
    for section in ("reach", "services", "ai-inventory"):
        assert _section(scanned, section) == _section(example.html, section), section
    pattern = r'<section class="wide reach-detail">.*?</section>'
    assert re.findall(pattern, scanned, re.S) == re.findall(pattern, example.html, re.S)


def test_the_data_flow_example(built):
    html = built["data-flow"].html
    reach = _text(_section(html, "reach"))
    assert "8 reached 1 looked for and not observed" in reach
    assert "1 not assessed" in reach
    assert "no virtual environment was found" in reach
    table = _section(html, "reach")
    rows = [_text(row) for row in re.findall(r"<tr>\s*<td.*?</tr>", table, re.S)]
    assert len(rows) == 6
    shared = [row for row in rows if "CVE-2021-23337" in row]
    assert len(shared) == 1 and "CVE-2020-28500" in shared[0]
    lodash = _detail(html, "CVE-2021-23337")
    assert "atom traced a path of 3 steps from web/src/routes/email.js:14" in _text(lodash)
    assert "15 steps not shown" in _text(_detail(html, "CVE-2021-44228"))
    assert "6 steps" in _text(_detail(html, "CVE-2020-36518"))
    assert "no path was recorded" in _text(_detail(html, "CVE-2022-23529"))
    usage = _detail(html, "CVE-2021-44906")
    assert "not a traced path" in _text(usage) and '<ol class="flow">' not in usage
    assert "did not observe this being reached" in _text(_detail(html, "CVE-2024-29041"))
    webhook = _text(_detail(html, "CVE-2024-21907"))
    assert "Untrusted input can reach this" in webhook or "entry point" in webhook
    actions = _section(html, "actions")
    assert "Reached from" in actions
    assert "web/scripts/seed.js" not in actions


def test_the_services_example(built):
    html = built["services"].html
    services = _section(html, "services")
    text = _text(services)
    assert (
        "8 services: 4 serving requests, 2 called by the application, 2 with no direction stated."
        in text
    )
    assert "no authentication" in text and "not stated" in text
    assert "<details" in services and "4 more" in text
    assert "api_key=" in services
    assert '<a href="https://' not in services
    ai = _text(_section(html, "ai-inventory"))
    for name in ("review-classifier", "amazon_polarity", "warehouse-tools", "settings.json"):
        assert name in ai, name


def test_the_pqc_transition_example(built):
    html = built["pqc-transition"].html
    text = _text(_section(html, "crypto"))
    for words in (
        "The migration actions",
        "Since the baseline",
        "overdue",
        "security-team",
        "platform-team",
        "The internal CA is kept offline",
        "not classified",
    ):
        assert words in text, words
    assert "safe" not in re.findall(r'class="badge [^"]*"', html)


def test_the_memory_safety_example(built):
    html = built["memory-safety"].html
    reach = _text(_section(html, "reach"))
    assert "2 reached 1 looked for and not observed" in reach
    assert "Not a traced path" in reach
