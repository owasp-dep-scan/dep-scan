"""The recorded paths, axis records and grade sentences of the HTML report.

Each test builds an evidence store from records made here and findings that
name them, so the steps, counts and sentences are checked against what the
fixture states.
"""

import os
import re
import sqlite3
from html import unescape
from pathlib import Path

import pytest

from analysis_lib.evidence import store
from analysis_lib.findings.exploitability import AXES, FIXED_RULE_IDS, NOT_ASSESSED
from depscan.lib import html_report, reach_view, why
from test.scan_fixtures import evidence_record

PURL = "pkg:npm/lodash@4.17.20"


def _record(path, kind="reached-flow", line=1, **extra):
    file, last, symbol = path[-1] if path else ("app/index.js", line, "")
    return evidence_record(
        kind,
        [PURL],
        file,
        last,
        producer="atom",
        source="slices/js/reachables.slices.json",
        method=symbol,
        path=path,
        discriminator=f"{kind}:{file}:{last}:{len(path or [])}",
        **extra,
    )


def _steps(count):
    return [(f"src/step{number}.js", number + 1, f"call{number}") for number in range(count)]


def _finding(witness="", number=1, reach="likely", presence="proven", **extra):
    finding = {
        "id": "dsf1:" + f"{number:064d}",
        "category": "vulnerability",
        "rule": f"CVE-2026-{number:04d}",
        "title": f"advisory {number}",
        "severity": "high",
        "coverage": {"state": "assessed"},
        "producer": {"name": "dep-scan", "version": "7.0.0"},
        "components": [PURL],
        "exploitability": {
            "axes": {
                "presence": presence,
                "reach": reach,
                "exposure": "not_assessed",
                "barrier": "not_assessed",
            },
            "sources": {"presence": ["atom"], "reach": ["atom"]},
            "witness": witness,
            "grade": "moderate",
            "rule": "reached",
            "unassessed": ["exposure", "barrier"],
        },
    }
    finding.update(extra)
    return finding


def _scan(tmp_path, records):
    reports = tmp_path / "reports"
    reports.mkdir()
    store.build(str(reports / "evidence.db"), records)
    return reports


def _page(tmp_path, findings, evidence):
    return html_report.render_documents(
        findings=findings,
        manifest={"depscanVersion": "7.0.0"},
        out_path=str(tmp_path / "depscan.html"),
        evidence=evidence,
    )


def _details(html):
    """The finding details of a page, one string per finding."""
    return re.findall(r'<details class="finding".*?</details>', html, re.S)


def _flow_of(tmp_path, record, **extra):
    reports = _scan(tmp_path, [record])
    findings = [_finding(record.id, **extra)]
    evidence = reach_view.evidence_facts(str(reports), findings)
    return evidence, evidence["findings"][0]


def test_a_traced_path_keeps_its_order(tmp_path):
    record = _record(_steps(6))
    evidence, facts = _flow_of(tmp_path, record)
    flow = facts["flow"]
    assert [step["symbol"] for step in flow["steps"]] == [f"call{n}" for n in range(6)]
    assert [step["place"] for step in flow["steps"]] == [
        f"src/step{n}.js:{n + 1}" for n in range(6)
    ]
    assert facts["sentence"] == (
        "atom traced a path of 6 steps from src/step0.js:1 to call5 in lodash 4.17.20."
    )
    html = _page(tmp_path, [_finding(record.id)], evidence)
    places = [html.index(f"src/step{n}.js:{n + 1}<") for n in range(6)]
    assert places == sorted(places)
    assert '<ol class="flow">' in html
    assert "Starts at" in html and "Ends in" in html


def test_a_long_path_keeps_its_first_and_last_steps_and_counts_the_rest(tmp_path):
    record = _record(_steps(40))
    evidence, facts = _flow_of(tmp_path, record)
    flow = facts["flow"]
    assert flow["total"] == 40
    shown = [step for step in flow["steps"] if "gap" not in step]
    assert len(shown) == reach_view.FIRST_STEPS + reach_view.LAST_STEPS == 25
    assert shown[0]["symbol"] == "call0" and shown[-1]["symbol"] == "call39"
    assert flow["steps"][reach_view.FIRST_STEPS] == {"gap": 15}
    assert "15 steps not shown" in _page(tmp_path, [_finding(record.id)], evidence)


def test_a_one_step_path_names_one_place(tmp_path):
    record = _record([("src/a.js", 3, "eval")])
    evidence, facts = _flow_of(tmp_path, record)
    assert facts["sentence"] == "atom traced a path of 1 step from src/a.js:3 in lodash 4.17.20."
    assert facts["flow"]["total"] == 1
    assert "eval" in _page(tmp_path, [_finding(record.id)], evidence)


def test_empty_and_repeated_steps_are_left_out_and_counted(tmp_path):
    path = [
        ("src/a.js", 1, "input"),
        (None, None, ""),
        ("src/a.js", 1, "again"),
        ("src/b.js", 2, "sink"),
        ("src/b.js", 2, "sink()"),
    ]
    evidence, facts = _flow_of(tmp_path, _record(path))
    flow = facts["flow"]
    assert [step["symbol"] for step in flow["steps"]] == ["input", "sink()"]
    assert (flow["total"], flow["empty"], flow["repeated"]) == (2, 1, 2)
    html = _page(tmp_path, [_finding(flow["id"])], evidence)
    detail = " ".join(unescape(_details(html)[0]).split())
    assert "neither a place nor a name, left out: 1." in detail
    assert "on the same line as the step listed beside them, left out: 2." in detail


def test_a_usage_record_is_never_described_as_a_path(tmp_path):
    record = _record(_steps(3), kind="usage")
    evidence, facts = _flow_of(tmp_path, record)
    assert facts["flow"]["traced"] is False
    assert facts["sentence"].endswith("These are what the function uses, not a traced path.")
    html = _page(tmp_path, [_finding(record.id)], evidence)
    detail = _details(html)[0]
    for word in ("Starts at", "Ends in", "traced a path", '<ol class="flow">'):
        assert word not in detail, word
    assert "Reached from" not in html
    assert '<td colspan="2">Not a traced path' in html


def test_a_shared_path_is_one_row_with_both_findings(tmp_path):
    record = _record(_steps(3))
    reports = _scan(tmp_path, [record])
    findings = [_finding(record.id, 1), _finding(record.id, 2)]
    evidence = reach_view.evidence_facts(str(reports), findings)
    html = _page(tmp_path, findings, evidence)
    table = html[html.index('<section id="reach">') : html.index('<section id="clusters">')]
    rows = re.findall(r"<tr>\s*<td.*?</tr>", table, re.S)
    assert len(rows) == 1
    assert "CVE-2026-0001" in rows[0] and "CVE-2026-0002" in rows[0]
    assert 'href="#reach"' in html


@pytest.mark.parametrize(
    "path,expected",
    [(None, "has no recorded steps"), ([(None, None, "")], "has no recorded steps")],
)
def test_a_witness_without_steps_says_so(tmp_path, path, expected):
    record = _record(path)
    _evidence, facts = _flow_of(tmp_path, record)
    assert facts["flow"] is None
    assert facts["sentence"].startswith("Reached, but no path can be shown.")
    assert expected in facts["sentence"]


def test_a_witness_the_store_does_not_hold_says_so(tmp_path):
    reports = _scan(tmp_path, [_record(_steps(2))])
    evidence = reach_view.evidence_facts(str(reports), [_finding("ev-0000000000000000")])
    facts = evidence["findings"][0]
    assert facts["flow"] is None
    assert "ev-0000000000000000" in facts["sentence"]
    assert "does not hold it" in facts["sentence"]


def _corrupt(path):
    path.write_bytes(b"this is not a database" * 100)


def _newer(path):
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version=99")
    conn.commit()
    conn.close()


def _outdated(path):
    conn = sqlite3.connect(path)
    conn.execute("DROP TABLE artifact")
    conn.commit()
    conn.close()


@pytest.mark.parametrize(
    "damage,words",
    [
        (os.remove, "holds no evidence store"),
        (_corrupt, "cannot be read"),
        (_newer, "a later dep-scan"),
        (_outdated, "an earlier dep-scan"),
    ],
    ids=["none", "corrupt", "newer", "outdated"],
)
def test_a_store_that_cannot_be_read_still_gives_a_page(tmp_path, damage, words):
    record = _record(_steps(3))
    reports = _scan(tmp_path, [record])
    damage(reports / "evidence.db")
    findings = [_finding(record.id)]
    evidence = reach_view.evidence_facts(str(reports), findings)
    assert evidence["available"] is False
    assert words in evidence["reason"]
    facts = evidence["findings"][0]
    assert facts["flow"] is None and words in facts["sentence"]
    assert [axis["count"] for axis in facts["axes"]] == [None] * len(AXES)
    html = _page(tmp_path, findings, evidence)
    assert words in unescape(html)
    assert str(tmp_path) not in html


def test_a_missing_scan_directory_is_not_read_from_the_working_directory(tmp_path):
    evidence = reach_view.evidence_facts(str(tmp_path / "absent"), [_finding("ev-1")])
    assert evidence["available"] is False
    assert evidence["findings"][0]["flow"] is None


def test_files_under_the_source_root_are_shown_relative(tmp_path):
    root = tmp_path / "checkout"
    record = _record(
        [(f"{root}/src/in.js", 1, "read"), ("/opt/build/agent/vendor/out.js", 2, "write")]
    )
    reports = _scan(tmp_path, [record])
    findings = [_finding(record.id)]
    evidence = reach_view.evidence_facts(
        str(reports), findings, manifest={"sourceRoot": "../checkout"}
    )
    steps = evidence["findings"][0]["flow"]["steps"]
    assert [step["place"] for step in steps] == ["src/in.js:1", ".../vendor/out.js:2"]
    html = _page(tmp_path, findings, evidence)
    assert str(tmp_path) not in html and "/opt/build" not in html


#: The values an axis can take, as the exploitability page lists them.
VALUES = ("proven", "likely", "unknown", "unlikely", "refuted", NOT_ASSESSED)


def test_every_axis_and_value_has_a_meaning():
    assert set(reach_view.MEANINGS) == set(AXES)
    for axis in AXES:
        assert set(reach_view.MEANINGS[axis]) == set(VALUES)
        for sentence in reach_view.MEANINGS[axis].values():
            assert sentence.endswith(".")


def test_the_axes_table_and_grade_sentence_state_the_records(tmp_path):
    record = _record(_steps(3))
    evidence, facts = _flow_of(tmp_path, record)
    reach = next(axis for axis in facts["axes"] if axis["name"] == "reach")
    assert reach["count"] == 1 and reach["places"] == ["src/step2.js:3"]
    assert "package level" in reach["meaning"]
    assert "from rule reached" in facts["grade"]
    assert "cannot be higher than moderate" in facts["grade"]
    html = unescape(_page(tmp_path, [_finding(record.id)], evidence))
    for axis in facts["axes"]:
        assert axis["meaning"] in html
    assert facts["grade"] in html


def test_the_axes_table_leaves_out_flows_that_do_not_count(tmp_path):
    """A Low confidence flow sets no axis of a package finding, so the table
    does not count it. A memory-safety finding is graded on such flows."""
    counted, low = _record(_steps(3)), _record(_steps(2), confidence="Low")
    reports = _scan(tmp_path, [counted, low])
    findings = [_finding(counted.id), _finding(counted.id, number=2, category="memory-safety")]
    facts = reach_view.evidence_facts(str(reports), findings)["findings"]
    counts = [
        next(axis["count"] for axis in facts[index]["axes"] if axis["name"] == "reach")
        for index in (0, 1)
    ]
    assert counts == [1, 2]


@pytest.mark.parametrize("findings", [None, 3, "text", {}, [None, 1, "x", [], {}]])
def test_wrong_types_for_findings_are_tolerated(tmp_path, findings):
    reports = _scan(tmp_path, [_record(_steps(2))])
    assert reach_view.evidence_facts(str(reports), findings)["findings"] == {}


@pytest.mark.parametrize(
    "manifest",
    [None, 3, "text", [], {"stages": 4, "inputs": "x", "sourceRoot": 7}, {"stages": [1, {}]}],
)
def test_wrong_types_for_the_manifest_and_exploitability_are_tolerated(tmp_path, manifest):
    reports = _scan(tmp_path, [_record(_steps(2))])
    findings = [
        {"exploitability": "likely", "components": 4},
        {"exploitability": {"axes": [], "sources": 3, "witness": {}, "unassessed": 5}},
        {"exploitability": {"axes": {"reach": ["x"]}}, "components": [1, None]},
    ]
    facts = reach_view.evidence_facts(str(reports), findings, manifest=manifest)
    _page(tmp_path, findings, facts)


@pytest.mark.parametrize("evidence", [None, 3, "text", [], {"findings": [1]}])
def test_wrong_types_for_the_evidence_argument_are_tolerated(tmp_path, evidence):
    html = _page(tmp_path, [_finding("ev-1")], evidence)
    assert "The evidence store was not read for this page." in html
    assert "src/step" not in Path(tmp_path / "depscan.html").read_text(encoding="utf-8")


def test_a_finding_without_an_assessment_says_so(tmp_path):
    reports = _scan(tmp_path, [_record(_steps(2))])
    finding = _finding("")
    del finding["exploitability"]
    evidence = reach_view.evidence_facts(str(reports), [finding])
    html = _page(tmp_path, [finding], evidence)
    assert "carries no exploitability assessment, so the scan records nothing" in html


def test_a_query_that_fails_after_the_store_opens_leaves_the_page(tmp_path):
    record = _record(_steps(3))
    reports = _scan(tmp_path, [record])
    conn = sqlite3.connect(reports / "evidence.db")
    conn.execute("DROP TABLE evidence_subject")
    conn.commit()
    conn.close()
    evidence = reach_view.evidence_facts(str(reports), [_finding(record.id)])
    assert evidence["available"] is False
    assert "cannot be read" in evidence["reason"]
    assert str(tmp_path) not in _page(tmp_path, [_finding(record.id)], evidence)


def test_a_finding_without_a_package_states_no_record_count(tmp_path):
    record = _record(_steps(2))
    reports = _scan(tmp_path, [record])
    findings = [_finding(record.id, components=[])]
    facts = reach_view.evidence_facts(str(reports), findings)["findings"][0]
    assert [axis["count"] for axis in facts["axes"]] == [None] * len(AXES)
    assert "no record" not in _details(_page(tmp_path, findings, {"findings": {0: facts}}))[0]


@pytest.mark.parametrize("category", ["memory-safety", "crypto"])
@pytest.mark.parametrize("read", [True, False])
def test_only_a_database_finding_says_the_database_matched(tmp_path, category, read):
    """A defect an analyzer found in the source is no database match."""
    reports = _scan(tmp_path, [_record(_steps(2))])
    findings = [
        _finding(number=1, presence="likely"),
        _finding(number=2, presence="likely", category=category, components=[]),
    ]
    evidence = reach_view.evidence_facts(str(reports), findings) if read else None
    database, analyzer = _details(_page(tmp_path, findings, evidence))
    assert "The database matched a package" in database
    assert "The database matched a package" not in analyzer
    assert "An analyzer reported this in what was scanned" in analyzer


def test_a_finding_without_a_package_gets_no_package_reason(tmp_path):
    """dosai reads .NET packages, so it is no reason for a defect in C code."""
    reports = _scan(tmp_path, [_record(_steps(2))])
    finding = _finding(reach="not_assessed", category="memory-safety", components=[])
    facts = reach_view.evidence_facts(str(reports), [finding])["findings"][0]
    reasons = {axis["name"]: axis["reason"] for axis in facts["axes"]}
    assert reasons["reach"] == "no reachability analyzer assessed this finding"
    for name in ("exposure", "barrier"):
        assert reasons[name].endswith("this finding names no package to look up")


def test_a_long_reason_does_not_break_the_axis_headings(tmp_path):
    """The details break words anywhere, and a long reason takes the width of
    the other columns, so the headings and "not read" must not wrap."""
    page = _page(tmp_path, [_finding(reach="not_assessed", components=[])], None)
    rule = re.search(r"([^{}]*)\{ white-space: nowrap; \}\s*table\.axes td\.meaning", page)
    assert rule is not None
    assert "table.axes thead th" in rule.group(1)
    assert "table.axes td:last-child > .muted" in rule.group(1)


def test_every_fixed_rule_has_a_description():
    """``depscan why`` and the page describe a grade a fixed rule set, so a
    rule without a description would stop both."""
    assert set(why._FIXED_RULES) == set(FIXED_RULE_IDS)
    assert all(why._FIXED_RULES.values())
