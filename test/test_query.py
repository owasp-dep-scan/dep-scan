"""``depscan query`` and ``api.query``: the findings of a saved scan, filtered
with the gate's own selectors."""

import csv
import io
import json
import sys

import pytest

from analysis_lib.findings import handles
from analysis_lib.findings.decisions import (
    Decisions,
    evaluate_gate,
    parse_fail_on,
)
from analysis_lib.findings.schemas import validate
from depscan import api, cli
from depscan.lib import placement as placement_lib
from depscan.lib import scan_query

from test.scan_fixtures import (
    EXPRESS_ADVISORY,
    LODASH,
    LODASH_ADVISORY,
    RUSTIX_ADVISORY,
    SEMVER_ADVISORY,
    monorepo_scan,
    workspace_scan,
)


@pytest.fixture(scope="module")
def workspace(tmp_path_factory):
    return api.load_scan(str(workspace_scan(tmp_path_factory.mktemp("q") / "scan")))


def _rules(document):
    return [row["rule"] for row in document["findings"]]


def _ids(document):
    return {row["id"] for row in document["findings"]}


def test_without_a_filter_every_finding_comes_highest_grade_first(workspace):
    document = api.query(workspace)
    validate("depscan-query", document)
    assert document["total"] == document["scanned"] == len(workspace.findings) == 4
    assert document["scan"] == workspace.handle
    # high, then moderate, then the two lows by severity: medium before low.
    assert _rules(document) == [
        LODASH_ADVISORY,
        SEMVER_ADVISORY,
        EXPRESS_ADVISORY,
        RUSTIX_ADVISORY,
    ]
    assert document["selectors"] == {}
    assert document["notAssessed"] == []


# --- each selector alone ---------------------------------------------------------------


@pytest.mark.parametrize(
    "filters,expected",
    [
        (
            {"category": "vulnerability"},
            {LODASH_ADVISORY, SEMVER_ADVISORY, EXPRESS_ADVISORY, RUSTIX_ADVISORY},
        ),
        ({"category": "malware"}, set()),
        ({"severity": "high"}, {LODASH_ADVISORY, SEMVER_ADVISORY}),
        ({"severity": "medium"}, {LODASH_ADVISORY, SEMVER_ADVISORY, EXPRESS_ADVISORY}),
        ({"severity": "critical"}, set()),
        ({"grade": "high"}, {LODASH_ADVISORY}),
        ({"grade": "moderate"}, {LODASH_ADVISORY, SEMVER_ADVISORY}),
        ({"grade": "low"}, {LODASH_ADVISORY, SEMVER_ADVISORY, EXPRESS_ADVISORY, RUSTIX_ADVISORY}),
        ({"grades": ["moderate"]}, {SEMVER_ADVISORY}),
        ({"grades": ["high", "low"]}, {LODASH_ADVISORY, EXPRESS_ADVISORY, RUSTIX_ADVISORY}),
        ({"reach": "reached"}, {LODASH_ADVISORY}),
        ({"reach": "not_assessed"}, {SEMVER_ADVISORY}),
        ({"reach": "not_reached"}, set()),
        ({"rule": [LODASH_ADVISORY]}, {LODASH_ADVISORY}),
        ({"rule": ["ghsa-35jh-r3h4-6jhm"]}, {LODASH_ADVISORY}),
        ({"rule": [RUSTIX_ADVISORY, SEMVER_ADVISORY]}, {RUSTIX_ADVISORY, SEMVER_ADVISORY}),
        ({"purl": "pkg:npm/lodash"}, {LODASH_ADVISORY}),
        ({"purl": "pkg:npm/%40babel/core"}, set()),
        ({"purl": LODASH}, {LODASH_ADVISORY}),
        ({"purl": "pkg:npm/lodash@4.17.21"}, set()),
        ({"purl": "pkg:npm/lodash", "version_range": "vers:npm/<4.17.21"}, {LODASH_ADVISORY}),
        ({"purl": "pkg:npm/lodash", "version_range": "vers:npm/>=4.17.21"}, set()),
        ({"cwe": [94]}, {LODASH_ADVISORY}),
        ({"cwe": [94, 601]}, {LODASH_ADVISORY, EXPRESS_ADVISORY}),
        ({"triage": ["not_affected"]}, {EXPRESS_ADVISORY}),
        ({"triage": ["none"]}, {LODASH_ADVISORY, SEMVER_ADVISORY, RUSTIX_ADVISORY}),
        ({"unit": "app"}, {LODASH_ADVISORY, EXPRESS_ADVISORY, SEMVER_ADVISORY}),
        ({"unit": "lib"}, {LODASH_ADVISORY, SEMVER_ADVISORY}),
        ({"unit": "tools"}, {RUSTIX_ADVISORY}),
        ({"unit": "elsewhere"}, set()),
        ({"project": "js/lib"}, {LODASH_ADVISORY, SEMVER_ADVISORY}),
        ({"project": "tools_cdxrs"}, {RUSTIX_ADVISORY}),
        ({"project": "tools/rust/tools_cdxui"}, {RUSTIX_ADVISORY}),
    ],
    ids=lambda value: json.dumps(value, sort_keys=True)[:60] if isinstance(value, dict) else "",
)
def test_each_selector_alone(workspace, filters, expected):
    document = api.query(workspace, **filters)
    assert set(_rules(document)) == expected
    assert document["total"] == len(expected)
    validate("depscan-query", document)


def test_the_component_and_scan_handles_filter(workspace):
    handle = handles.component_handle(LODASH)
    assert _rules(api.query(workspace, component=handle)) == [LODASH_ADVISORY]
    assert api.query(workspace, component="cmp-" + "0" * 12)["total"] == 0
    assert api.query(workspace, scan=workspace.handle)["total"] == 4
    other = api.query(workspace, scan="sc-" + "0" * 12)
    assert other["total"] == 0
    assert "names another scan" in other["notAssessed"][0]["reason"]


def test_the_selectors_combine_by_and(workspace):
    document = api.query(workspace, unit="app", severity="high", grade="moderate")
    assert _rules(document) == [LODASH_ADVISORY, SEMVER_ADVISORY]
    assert _rules(api.query(workspace, unit="app", severity="high", reach="reached")) == [
        LODASH_ADVISORY
    ]
    assert api.query(workspace, unit="tools", severity="high")["total"] == 0
    assert _rules(api.query(workspace, where="unit=app,severity=high", reach="reached")) == [
        LODASH_ADVISORY
    ]


def test_a_selector_given_twice_is_refused(workspace):
    with pytest.raises(ValueError, match="severity is given twice"):
        api.query(workspace, where="severity=high", severity="low")


@pytest.mark.parametrize(
    "filters,message",
    [
        ({"severity": "hgih"}, "valid values: critical, high, medium, low, info, unknown"),
        ({"grade": "severe"}, "valid values: critical, high, moderate"),
        ({"where": "color=red"}, "is not a selector; valid values:"),
        ({"where": "unit"}, "is not a key=value pair"),
        ({"grades": ["severe"]}, "is not a grade; valid values:"),
        ({"triage": ["maybe"]}, "is not a triage state; valid values:"),
        ({"component": "lodash"}, "is not a component handle"),
        ({"scan": "lodash"}, "is not a scan handle"),
        ({"cwe": ["x"]}, "a CWE is a number"),
        ({"limit": 0}, "limit is one or more"),
        ({"offset": -1}, "offset is zero or more"),
    ],
)
def test_a_filter_the_grammar_refuses_names_the_valid_values(workspace, filters, message):
    with pytest.raises(ValueError, match=message):
        api.query(workspace, **filters)


# --- one language with the gate ----------------------------------------------------------


GATE_EXPRESSIONS = [
    "category=vulnerability",
    "severity=high",
    "grade=high,reach=reached",
    "grade=moderate",
    "reach=reached",
    "reach=not_assessed",
    "rule=CVE-2021-23337|RUSTSEC-2024-0001",
    "rule=GHSA-35jh-r3h4-6jhm",
    "purl=pkg:npm/lodash",
    "purl=pkg:npm/lodash,version_range=vers:npm/<4.17.21",
    "unit=app",
    "unit=tools",
    "project=js/lib",
    "unit=app,project=js/lib",
    "malware=true",
    "category=vulnerability,severity=medium,unit=lib",
]


@pytest.mark.parametrize("expression", GATE_EXPRESSIONS)
def test_a_query_selects_what_the_gate_selects_for_the_same_expression(workspace, expression):
    """One grammar, one matcher: the findings ``--where`` selects are the
    findings a ``--fail-on`` of the same text matches, apart from the ones a
    live decision suppresses, which the gate leaves out and a query lists."""
    placement = placement_lib.from_store(workspace.reports_dir)
    gate = evaluate_gate(
        workspace.findings,
        [],
        Decisions(),
        cli_expects=[parse_fail_on(expression)],
        placement=placement,
        alias_map=_aliases(workspace),
    )
    from collections import Counter

    queried = api.query(workspace, where=expression, limit=1000)
    suppressing = ("not_affected", "false_positive", "resolved")
    assert any((f.get("triage") or {}).get("state") in suppressing for f in workspace.findings), (
        "the fixture has a suppressed finding, so the difference is exercised"
    )
    # Compared row by row, so two findings that share an id count twice.
    kept = Counter(row["id"] for row in queried["findings"] if row["triage"] not in suppressing)
    assert kept == Counter(gate.results[0].findings)


def _aliases(scan):
    from analysis_lib.findings.decisions import alias_map_from_vulns

    return alias_map_from_vulns(v for t in scan.types for v in t.vulnerabilities)


def test_a_suppressed_finding_is_listed_by_a_query_and_left_out_of_the_gate(workspace):
    express = api.query(workspace, rule=[EXPRESS_ADVISORY])
    assert express["total"] == 1 and express["findings"][0]["triage"] == "not_affected"
    gate = evaluate_gate(
        workspace.findings,
        [],
        Decisions(),
        cli_expects=[parse_fail_on(f"rule={EXPRESS_ADVISORY}")],
        alias_map=_aliases(workspace),
    )
    assert gate.results[0].findings == []


# --- what a filter could not decide ---------------------------------------------------------


def test_an_empty_answer_says_what_it_could_not_decide(workspace):
    document = api.query(workspace, grade="critical", reach="reached")
    assert document["total"] == 0
    assert document["notAssessed"] == [
        {
            "selector": "reach",
            "findings": 1,
            "reason": "1 of 4 findings have no assessed reach: no reachability analyzer covered "
            "them or none completed, so the reach filter could not select them",
        }
    ]


def test_a_baseline_selector_on_a_scan_without_one_says_so(workspace):
    document = api.query(workspace, new=True)
    assert document["total"] == 0
    assert any(n["selector"] == "new" and n["findings"] == 4 for n in document["notAssessed"])


def test_unit_and_project_say_when_the_store_cannot_place_findings(tmp_path):
    reports = workspace_scan(tmp_path / "scan")
    (reports / "evidence.db").unlink()
    document = api.query(api.load_scan(str(reports)), unit="app")
    assert document["total"] == 0
    note = next(n for n in document["notAssessed"] if n["selector"] == "unit/project")
    assert note["findings"] == 4 and "evidence store" in note["reason"]


def test_a_scan_with_a_baseline_marks_new_and_existing(tmp_path):
    from test.scan_fixtures import Dep, Project, ScanFixture

    fixture = ScanFixture(tmp_path / "scan")
    fixture.project(Project(None, "js", "root", ".", components=[Dep(LODASH)], direct=[LODASH]))
    fixture.advisory(LODASH_ADVISORY, LODASH)
    fixture.grade(LODASH_ADVISORY, LODASH)
    fixture.decide({"expect": [{"id": "x", "action": "warn", "grade": "low"}]}, baseline=[])
    scan = api.load_scan(str(fixture.write()))
    assert api.query(scan, new=True)["total"] == 1
    assert api.query(scan, new=False)["total"] == 0
    assert api.query(scan, new=True)["notAssessed"] == []


def test_a_confidence_floor_names_the_findings_without_one(workspace):
    document = api.query(workspace, confidence="high")
    assert document["total"] == 0
    assert document["notAssessed"][0]["selector"] == "confidence"


def test_a_scan_with_no_decisions_file_says_a_triage_filter_cannot_match(tmp_path):
    scan = api.load_scan(str(monorepo_scan(tmp_path / "scan")))
    document = api.query(scan, triage=["not_affected"])
    assert document["total"] == 0
    assert any(n["selector"] == "triage" for n in document["notAssessed"])


# --- paging and the four formats ----------------------------------------------------------------


def test_limit_and_offset_page_the_ordered_answer(workspace):
    everything = _rules(api.query(workspace))
    first = api.query(workspace, limit=2)
    second = api.query(workspace, limit=2, offset=2)
    assert first["total"] == second["total"] == 4
    assert first["returned"] == second["returned"] == 2
    assert _rules(first) + _rules(second) == everything
    assert api.query(workspace, offset=4)["returned"] == 0


def test_a_row_carries_where_the_finding_lives(workspace):
    row = api.query(workspace, rule=[LODASH_ADVISORY])["findings"][0]
    assert row["units"] == ["app", "lib"]
    assert row["projects"] == ["project:app/js/app", "project:lib/js/lib"]
    assert row["componentHandles"] == [handles.component_handle(LODASH)]
    assert row["fixedVersions"] == ["4.17.21"] and row["cwes"] == [94]


def run_main(monkeypatch, argv):
    monkeypatch.setattr(sys, "argv", ["depscan", *argv])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    return excinfo.value.code


def test_the_four_formats_carry_the_same_findings(tmp_path, monkeypatch, capsys):
    reports = str(workspace_scan(tmp_path / "scan"))
    base = ["query", reports, "--severity", "high"]
    assert run_main(monkeypatch, [*base, "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    validate("depscan-query", document)
    expected = [row["id"] for row in document["findings"]]
    assert len(expected) == 2

    assert run_main(monkeypatch, [*base, "--format", "jsonl"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert [json.loads(line)["id"] for line in lines] == expected

    assert run_main(monkeypatch, [*base, "--format", "csv"]) == 0
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert [row["id"] for row in rows] == expected
    assert rows[0]["units"] == "app;lib" and rows[0]["rule"] == LODASH_ADVISORY

    assert run_main(monkeypatch, [*base]) == 0
    table = capsys.readouterr().out
    assert all(identifier in table for identifier in expected)
    assert "2 of 4 findings matched" in table


def test_the_verb_takes_the_gates_expression_and_options_together(tmp_path, monkeypatch, capsys):
    reports = str(workspace_scan(tmp_path / "scan"))
    assert (
        run_main(
            monkeypatch,
            ["query", reports, "--where", "unit=app", "--grade", "moderate", "--format", "jsonl"],
        )
        == 0
    )
    rules = [json.loads(line)["rule"] for line in capsys.readouterr().out.splitlines()]
    assert rules == [LODASH_ADVISORY, SEMVER_ADVISORY]


def test_an_empty_answer_exits_0_and_a_bad_filter_exits_2(tmp_path, monkeypatch, capsys):
    reports = str(workspace_scan(tmp_path / "scan"))
    assert run_main(monkeypatch, ["query", reports, "--category", "malware"]) == 0
    assert "0 of 4 findings matched" in capsys.readouterr().out
    assert run_main(monkeypatch, ["query", reports, "--where", "grade=hgih"]) == 2
    assert "valid values" in capsys.readouterr().err
    assert (
        run_main(monkeypatch, ["query", reports, "--where", "grade=hgih", "--format", "json"]) == 2
    )
    assert json.loads(capsys.readouterr().out)["error"]["exitCode"] == 2
    assert run_main(monkeypatch, ["query", str(tmp_path / "nowhere")]) == 1
    capsys.readouterr()


def test_new_and_existing_are_exclusive_options(tmp_path, monkeypatch, capsys):
    reports = str(workspace_scan(tmp_path / "scan"))
    assert run_main(monkeypatch, ["query", reports, "--new", "--existing"]) == 2
    assert "not allowed with argument" in capsys.readouterr().err


def test_the_documented_columns_are_the_csv_header():
    assert scan_query.COLUMNS[0] == "id" and "units" in scan_query.COLUMNS


def test_the_filters_of_the_vulnerability_level_query_are_refused_with_their_replacement(
    workspace,
):
    with pytest.raises(TypeError, match=r"no longer takes vuln_id.*rule=\[<advisory id>\]"):
        api.query(workspace, vuln_id="CVE-2021-23337")
    with pytest.raises(TypeError, match="no longer takes severities.*severity=<floor>"):
        api.query(workspace, severities={"high"})


def test_the_severity_of_a_finding_is_its_highest_rating_whatever_the_score_order(tmp_path):
    """Two ratings on one advisory: the critical one without a score and a low
    one with a score. The finding's severity is the most severe rating, so a
    severity floor of critical selects it and a filter on low does not see it
    as low."""
    from test.scan_fixtures import Dep, Project, ScanFixture

    fixture = ScanFixture(tmp_path / "scan")
    fixture.project(Project(None, "js", "root", ".", components=[Dep(LODASH)], direct=[LODASH]))
    vuln = fixture.advisory(LODASH_ADVISORY, LODASH)
    vuln["ratings"] = [{"severity": "critical"}, {"severity": "low", "score": 2.0}]
    fixture.grade(LODASH_ADVISORY, LODASH)
    scan = api.load_scan(str(fixture.write()))
    assert api.query(scan, severity="critical")["total"] == 1
    assert api.query(scan)["findings"][0]["severity"] == "critical"


def test_an_empty_filter_set_is_refused_not_read_as_no_filter(workspace):
    for name in ("rule", "grades", "cwe", "triage"):
        with pytest.raises(ValueError, match=f"{name} is empty"):
            api.query(workspace, **{name: []})
    assert api.query(workspace, rule=None)["total"] == 4


def test_purl_qualifiers_do_not_narrow_a_query_as_they_do_not_narrow_the_gate(tmp_path):
    """The gate compares purls through the comparable form, which drops
    qualifiers, and the query uses the gate's matcher: a jar and a pom of one
    version are one package to both."""
    from test.scan_fixtures import Dep, Project, ScanFixture

    jar = "pkg:maven/org.a/b@1.0?type=jar"
    fixture = ScanFixture(tmp_path / "scan")
    fixture.project(Project(None, "java", "root", ".", components=[Dep(jar)], direct=[jar]))
    fixture.advisory("CVE-2024-1", jar)
    fixture.grade("CVE-2024-1", jar)
    scan = api.load_scan(str(fixture.write()))
    assert api.query(scan, purl="pkg:maven/org.a/b@1.0?type=jar")["total"] == 1
    assert api.query(scan, purl="pkg:maven/org.a/b@1.0?type=pom")["total"] == 1
    assert api.query(scan, purl="pkg:maven/org.a/b@1.0")["total"] == 1
    assert api.query(scan, purl="pkg:maven/org.a/b@2.0")["total"] == 0


# --- inputs of the wrong shape, and notes that must not mislead ---------------------------


def test_a_single_value_where_a_list_is_taken_is_that_value(workspace):
    one = api.query(workspace, rule=LODASH_ADVISORY)
    assert _rules(one) == [LODASH_ADVISORY]
    assert one["selectors"]["rule"] == [LODASH_ADVISORY]
    assert (
        api.query(workspace, grades="moderate")["total"]
        == api.query(workspace, grades=["moderate"])["total"]
    )
    assert (
        api.query(workspace, triage="none")["total"]
        == api.query(workspace, triage=["none"])["total"]
    )
    assert api.query(workspace, cwe=1321)["selectors"]["cwe"] == [1321]


def test_a_selector_given_twice_in_one_expression_is_refused(workspace):
    with pytest.raises(ValueError, match="grade is given twice"):
        api.query(workspace, where="grade=moderate,grade=low")
    with pytest.raises(Exception, match="grade is given twice"):
        parse_fail_on("grade=moderate,grade=low")


def test_a_purl_keyword_keeps_a_comma_in_its_qualifiers(workspace):
    document = api.query(workspace, purl="pkg:npm/lodash@4.17.20?a=b,c")
    assert document["selectors"]["purl"] == "pkg:npm/lodash@4.17.20?a=b,c"


def test_an_offset_that_is_not_a_number_is_a_usage_error(workspace):
    with pytest.raises(ValueError, match="whole numbers"):
        api.query(workspace, offset=None)
    with pytest.raises(ValueError, match="whole numbers"):
        api.query(workspace, limit="5")


def test_a_reach_of_not_assessed_is_the_answer_not_a_gap(workspace):
    document = api.query(workspace, reach="not_assessed")
    assert document["total"] > 0
    assert [n for n in document["notAssessed"] if n["selector"] == "reach"] == []
    reached = api.query(workspace, reach="reached")
    assert [n["selector"] for n in reached["notAssessed"]] == ["reach"]


def test_a_floor_of_unassessed_decides_the_ungraded_findings_too(workspace):
    document = api.query(workspace, grade="unassessed")
    assert document["total"] == document["scanned"]
    assert [
        n for n in document["notAssessed"] if "carry no exploitability grade" in n["reason"]
    ] == []


@pytest.mark.parametrize(
    "field,value",
    [("components", 5), ("components", "pkg:npm/foo@1"), ("locations", 5), ("cwes", 79)],
)
def test_a_finding_with_a_wrong_type_one_level_down_never_breaks_a_query(workspace, field, value):
    import copy

    scan = copy.copy(workspace)
    broken = dict(workspace.findings[0], **{field: value})
    scan.findings = [broken, *workspace.findings[1:]]
    document = api.query(scan, unit="app", cwe=[79])
    assert document["scanned"] == len(workspace.findings)
    row = api.query(scan, limit=1000)["findings"]
    mine = next(r for r in row if r["id"] == broken["id"])
    if field == "components":
        assert mine["components"] == []
    if field == "cwes":
        assert mine["cwes"] == []
