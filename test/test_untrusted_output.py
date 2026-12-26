import copy

from analysis_lib import search
from analysis_lib.dbcoverage import DatabaseCoverage, unchecked_component_count
from analysis_lib.findings.decisions import (
    decisions_from_document,
    evaluate_gate,
    unknown_project_type_note,
)
from analysis_lib.output import get_pkg_display
from analysis_lib.terminal import clean, clean_document, markup_safe
from rich.text import Text

from depscan.lib.decisions import apply_run_decisions, load_for_target, parse_options
from depscan.lib.focus import _gate_summary
from depscan.lib.markdown_report import escape_md
from depscan.lib.verdict_words import gate_sentence, unevaluated_words
from depscan.lib.why_render import Section, markdown_of, text_of

HOSTILE = "\x1b]8;;https://evil.example\x07name\x1b]8;;\x07 [red]x[/red] \u202e\u200b\x9b"


def _assert_no_controls(text):
    for char in ("\x1b", "\x07", "\x9b", "\u202e", "\u200b"):
        assert char not in text


def test_clean_and_markup_safe():
    _assert_no_controls(clean(HOSTILE))
    assert Text.from_markup(markup_safe(HOSTILE)).plain == clean(HOSTILE)
    for ordinary in ("pkg:npm/%40scope/name@1.0.0", "a\tb\nc", "café 1.0"):
        assert clean(ordinary) == ordinary
    assert markup_safe("pkg:npm/lodash@4.17.20") == "pkg:npm/lodash@4.17.20"
    assert clean_document({"a": ["x\r\ny\x1b"]}) == {"a": ["x y"]}


def test_tree_label_is_not_markup():
    label = get_pkg_display("[link=https://e.example]a[/link]", "[link=https://e.example]a[/link]")
    assert Text.from_markup(label).plain == "[link=https://e.example]a[/link]"
    assert not Text.from_markup(label).spans


def test_plain_writers_drop_controls():
    parts = [Section("Title", [HOSTILE])]
    _assert_no_controls(text_of("head", parts))
    _assert_no_controls(markdown_of("head", parts))
    _assert_no_controls(escape_md(HOSTILE))


def _gate(project_type):
    decisions = decisions_from_document(
        {"require": [{"capability": "reachability", "project_type": project_type}]}
    )
    stages = [{"name": "bom", "status": "completed", "capabilities": [], "projectType": "js"}]
    evaluation = evaluate_gate([], stages, decisions)
    return evaluation.to_document(evaluated_utc="2026-01-01T00:00:00Z", source="scan")


def test_a_passed_gate_states_what_was_not_evaluated():
    document = _gate("python")
    gate = _gate_summary(document)
    assert gate["status"] == "pass" and gate["exitCode"] == 0
    words = unevaluated_words(document)
    assert gate_sentence(gate, words) == "The policy gate passed with 1 requirement not evaluated."
    assert "warnings" not in document


def test_an_unknown_project_type_is_warned_about():
    document = _gate("pyhton")
    assert "python" in document["warnings"][0]
    assert "closest known names" in document["results"][0]["reason"]
    for known in ("js", "java21", "dotnet9", "python312", "universal", "oci", "netcore2.1"):
        assert unknown_project_type_note(known) is None


def test_the_warnings_of_the_file_and_of_the_run_are_both_kept(tmp_path):
    path = tmp_path / "decisions.toml"
    path.write_text(
        '[[require]]\ncapability = "reachability"\nproject_type = "pyhton"\n', encoding="utf-8"
    )
    options = parse_options(verb="scan", decisions=str(path))
    run = load_for_target(options)
    run.warnings.append("the decisions file changed")
    document = apply_run_decisions(
        run, [], stages=[], vulns=[], source="scan", scan_dir=str(tmp_path)
    )
    assert "pyhton" in document["warnings"][0]
    assert document["warnings"][1:] == ["the decisions file changed"]


PACKAGES = [
    {"purl": "pkg:npm/lodash", "type": "library"},
    {"purl": "pkg:npm/express@4.0.0", "version": "4.0.0", "type": "library"},
    {"purl": "pkg:npm/app", "type": "application"},
    {"purl": "pkg:generic/file", "type": "file"},
    {
        "purl": "pkg:npm/member",
        "properties": [{"name": "internal:is_workspace", "value": "true"}],
    },
]


def test_versionless_packages_are_recorded_as_not_checked(monkeypatch):
    monkeypatch.setattr(search, "find_vulns_batched", lambda *a, **k: [])
    coverage = DatabaseCoverage()
    search.find_vulns("js", copy.deepcopy(PACKAGES), coverage_sink=coverage)
    assert coverage.versionless == {"pkg:npm/lodash"}
    manifest = coverage.to_manifest()
    assert manifest["versionlessComponents"] == ["pkg:npm/lodash"]
    assert unchecked_component_count(manifest) == 1
    assert coverage.unchecked_components() == {"pkg:npm/lodash"}
    # The stage status and so every requirement are unaffected.
    assert not coverage.missing_lines() + coverage.not_assessed_lines()
    assert any("no version to match" in line for line in coverage.summary_lines())


def test_fuzzy_search_records_no_versionless_skip(monkeypatch):
    monkeypatch.setattr(search, "search_expanded", lambda *a, **k: [])
    monkeypatch.setattr(search, "generate_variations", lambda pkg, aliases: ([pkg], aliases, {}))
    coverage = DatabaseCoverage()
    search.find_vulns("js", [dict(PACKAGES[0], name="lodash")], True, coverage_sink=coverage)
    assert not coverage.versionless
