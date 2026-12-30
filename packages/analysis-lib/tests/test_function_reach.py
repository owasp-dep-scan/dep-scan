"""Tests for the paths from the project's code to the functions an advisory names."""

import json
from typing import Any, Dict

import pytest

from analysis_lib.evidence.adapters.golem import extract
from analysis_lib.findings.exploitability import (
    ExploitabilityInputs,
    annotate_exploitability,
    load_rules,
)
from analysis_lib.findings.model import Exploitability
from analysis_lib.findings.reach_scope import ReachScope
from analysis_lib.function_reach import (
    MAX_STEPS,
    FunctionMatch,
    best_match,
    function_match,
    go_function_name,
    match_label,
    match_sentence,
    match_strength,
    path_lines,
)
from analysis_lib.merge import combine_vdrs, remove_extra_metadata
from analysis_lib.normalize import dedup

APP = "example.com/app"
LIB = "github.com/acme/Parser"
LIB_PURL = "pkg:golang/github.com/acme/parser@v1.2.0"
MIDDLE = "github.com/other/middle"


def _node(label, package, module=None, version="v1.2.0", receiver="", **fields):
    node = {
        "id": label,
        "label": label,
        "name": label.rsplit(".", 1)[-1],
        "packagePath": package,
        **fields,
    }
    if receiver:
        node["receiver"] = receiver
    if module:
        node["module"] = {"path": module, "version": version}
        if module == APP:
            node["module"] = {"path": APP, "main": True}
    return node


NODES = [
    _node("app.main", APP, APP, position={"filename": "/src/main.go", "line": 7}),
    _node("middle.Run", MIDDLE, MIDDLE, "v0.1.0"),
    _node("(*parser.Reader).Read", LIB, LIB, receiver="*Reader"),
    _node("parser.init", LIB, LIB),
    _node("parser.helper", LIB, LIB),
    _node("parser/sub.Other", f"{LIB}/sub", LIB),
    _node("http.Get", "net/http", standard=True),
]


def _graph(*calls, nodes=NODES, runtime=None):
    report = {
        "tool": {"name": "golem"},
        "options": {"directory": "/src"},
        "runtime": runtime or {"targetGoos": "linux", "targetGoarch": "amd64"},
        "callGraph": {
            "nodes": nodes,
            "edges": [{"sourceId": s, "targetId": t} for s, t in calls],
        },
    }
    result = extract(report, source="semantics.slices.json", source_root="/src")
    assert result.status == "completed", result.reason
    return result.call_graphs[0]


def _named(*functions, path=LIB, **fields):
    return [{"path": path, **({"functions": list(functions)} if functions else {}), **fields}]


def _match(graph) -> FunctionMatch:
    found = graph.match(LIB_PURL, _named("Reader.Read"))
    assert found is not None
    return found


REACHED = [("app.main", "middle.Run"), ("middle.Run", "(*parser.Reader).Read")]


def test_a_path_through_a_dependency_reaches_the_listed_method():
    found = _match(_graph(*REACHED))
    assert found.to_dict() == {
        "match": "function",
        "function": "(*parser.Reader).Read",
        "path": [
            {"symbol": "app.main", "file": "main.go", "line": 7},
            {"symbol": "middle.Run"},
            {"symbol": "(*parser.Reader).Read"},
        ],
    }


def test_a_call_that_does_not_start_in_the_project_is_no_path():
    assert _graph(REACHED[1]).match(LIB_PURL, _named("Reader.Read")) is None


def test_the_shortest_path_wins():
    graph = _graph(*REACHED, ("app.main", "(*parser.Reader).Read"))
    assert len(graph.match(LIB_PURL, _named("Reader.Read")).path) == 2


def test_a_cycle_ends():
    graph = _graph(*REACHED, ("(*parser.Reader).Read", "middle.Run"))
    assert graph.match(LIB_PURL, _named("Reader.Read")).match == "function"


def test_a_function_the_listed_one_calls_is_a_weaker_match():
    graph = _graph(
        ("(*parser.Reader).Read", "parser.helper"),
        ("app.main", "middle.Run"),
        ("middle.Run", "parser.helper"),
    )
    found = _match(graph)
    assert (found.match, found.function) == ("callee", "(*parser.Reader).Read")
    assert found.path[-1]["symbol"] == "parser.helper"


def test_another_package_of_the_module_is_within_the_boundary():
    graph = _graph(("(*parser.Reader).Read", "parser/sub.Other"), ("app.main", "parser/sub.Other"))
    assert graph.match(LIB_PURL, _named("Reader.Read")).match == "callee"


@pytest.mark.parametrize("outside", ["middle.Run", "http.Get", "parser.init", "app.main"])
def test_a_callee_outside_the_module_or_run_by_every_import_does_not_count(outside):
    graph = _graph(("(*parser.Reader).Read", outside), ("app.main", outside))
    assert graph.match(LIB_PURL, _named("Reader.Read")) is None


def test_only_direct_callees_count():
    graph = _graph(
        ("(*parser.Reader).Read", "parser.helper"),
        ("parser.helper", "parser/sub.Other"),
        ("app.main", "parser/sub.Other"),
    )
    assert graph.match(LIB_PURL, _named("Reader.Read")) is None


@pytest.mark.parametrize("packages", [None, []])
def test_no_data_and_a_wholly_affected_component_are_not_compared(packages):
    assert _graph(*REACHED).match(LIB_PURL, packages) is None


def test_a_package_without_a_list_counts_except_for_its_initialization():
    assert _graph(*REACHED).match(LIB_PURL, _named()).match == "function"
    assert _graph(("app.main", "parser.init")).match(LIB_PURL, _named()) is None


def test_a_package_on_another_platform_does_not_count():
    graph = _graph(*REACHED)
    assert graph.match(LIB_PURL, _named("Reader.Read", goos=["windows"])) is None
    assert graph.match(LIB_PURL, _named("Reader.Read", goarch=["arm64"])) is None
    assert graph.match(LIB_PURL, _named("Reader.Read", goos=["linux"]))
    assert _graph(*REACHED, runtime={"goos": "linux"}).match(
        LIB_PURL, _named("Reader.Read", goos=["windows"])
    )


@pytest.mark.parametrize(
    "purl",
    [
        "pkg:golang/github.com/acme/parser@v1.3.0",
        "pkg:golang/github.com/acme/other@v1.2.0",
        "pkg:golang/stdlib@v1.25.6",
        "pkg:npm/parser@1.2.0",
        "",
    ],
)
def test_another_version_or_component_does_not_match(purl):
    assert _graph(*REACHED).match(purl, _named("Reader.Read")) is None


def test_the_version_of_a_replacement_counts():
    nodes = json.loads(json.dumps(NODES))
    nodes[2]["module"]["replace"] = {"path": "../fork", "version": "v1.3.0+incompatible"}
    purl = "pkg:golang/github.com/acme/parser@v1.3.0%2Bincompatible"
    assert _graph(*REACHED, nodes=nodes).match(purl, _named("Reader.Read"))


def test_the_standard_library_matches_the_component_of_that_name():
    graph = _graph(("app.main", "http.Get"))
    packages = _named("Get", path="net/http")
    assert graph.match("pkg:golang/stdlib@v1.25.6", packages).match == "function"
    assert graph.match("pkg:golang/net/http@v1.25.6", packages) is None


def test_the_projects_own_functions_are_no_match():
    graph = _graph(*REACHED)
    assert graph.match(f"pkg:golang/{APP}@v1.0.0", _named("main", path=APP)) is None


@pytest.mark.parametrize(
    "name, receiver, expected",
    [
        ("Read", "*Reader", "Reader.Read"),
        ("Read", "Reader", "Reader.Read"),
        ("Clone", "*Flag[[]example.com/x.Type]", "Flag.Clone"),
        ("Map[int, example.com/x.Type]", "", "Map"),
    ],
)
def test_names_take_the_form_of_the_go_vulnerability_database(name, receiver, expected):
    assert go_function_name(name, receiver) == expected


def test_a_long_path_keeps_both_ends():
    chain = [_node(f"middle.F{i}", MIDDLE, MIDDLE, "v0.1.0") for i in range(50)]
    names = ["app.main", *(n["id"] for n in chain), "(*parser.Reader).Read"]
    graph = _graph(*zip(names, names[1:]), nodes=[*NODES, *chain])
    found = _match(graph)
    assert len(found.path) == MAX_STEPS and found.omitted == 52 - MAX_STEPS
    assert (found.path[0]["symbol"], found.path[-1]["symbol"]) == (names[0], names[-1])
    lines = path_lines(_finding(found))
    assert lines[MAX_STEPS // 2] == f"... {52 - MAX_STEPS} more ..."


def test_the_strongest_match_of_several_reports_wins():
    weak = _graph(("(*parser.Reader).Read", "parser.helper"), ("app.main", "parser.helper"))
    strong = _graph(*REACHED)
    best = best_match([weak, strong], LIB_PURL, _named("Reader.Read"))
    assert best is not None and best.match == "function"
    assert best_match([], LIB_PURL, _named("Reader.Read")) is None


def test_malformed_nodes_edges_and_packages_are_passed_over():
    nodes = [*NODES, "text", {"id": 7}, {"id": "bare"}, {"id": "odd", "module": "x", "name": []}]
    graph = _graph(*REACHED, ("bare", "gone"), (None, 7), nodes=nodes)
    assert graph.match(LIB_PURL, ["text", {"path": 1}, *_named("Reader.Read")])


# --- grading -----------------------------------------------------------------


def _finding(found):
    return {"exploitability": {"vulnerable_function": found.to_dict()}}


def _assess(graphs, reached=(), packages=None, analyzers=("golem",)):
    vuln: Dict[str, Any] = {"id": "CVE-2026-0001", "affects": [{"ref": LIB_PURL}]}
    if packages is not None:
        vuln["affected_packages"] = {LIB_PURL: packages}
    scope = ReachScope(
        analyzers=list(analyzers),
        reached=set(reached),
        succeeded=True,
        reached_by={"golem": {*reached, "pkg:golang/github.com/other/middle@v0.1.0"}},
    )
    inputs = ExploitabilityInputs(rules=load_rules(), scope=scope, call_graphs=graphs)
    return annotate_exploitability([vuln], inputs)[("CVE-2026-0001", LIB_PURL)]


def test_a_path_to_the_function_makes_reach_proven():
    graded = _assess([_graph(*REACHED)], packages=_named("Reader.Read"))
    assert (graded.axes.reach, graded.axes.presence) == ("proven", "proven")
    assert graded.sources is not None and "golem" in graded.sources["reach"]
    document = json.loads(json.dumps(graded.to_dict()))
    assert Exploitability.from_dict(document) == graded


def test_the_weaker_match_makes_reach_likely():
    graph = _graph(("(*parser.Reader).Read", "parser.helper"), ("app.main", "parser.helper"))
    graded = _assess([graph], packages=_named("Reader.Read"))
    assert graded.axes.reach == "likely"
    assert graded.vulnerable_function is not None
    assert graded.vulnerable_function["match"] == "callee"


@pytest.mark.parametrize("reached", [(), (LIB_PURL,)])
@pytest.mark.parametrize("packages", [None, [], _named("Never.Called")])
def test_without_a_path_the_answer_stays(reached, packages):
    graph = _graph(*REACHED)
    before = _assess([], reached)
    after = _assess([graph], reached, packages)
    assert after == before
    assert "vulnerable_function" not in after.to_dict()


# --- from the database row to the entry -------------------------------------


def test_the_row_kept_for_a_finding_takes_over_the_affected_packages():
    purl = "pkg:golang/stdlib@v1.25.6"
    data = {"affected_packages": []}
    by_cpe = {"cve_id": "CVE-2026-0001", "matched_by": purl, "purl_prefix": "pkg:golang/go"}
    by_purl = {**by_cpe, "purl_prefix": "pkg:golang/stdlib", "override_data": data}
    (kept,) = dedup("go", [by_cpe, by_purl])
    assert kept["purl_prefix"] == "pkg:golang/go" and kept["override_data"] is data


def test_merged_entries_keep_the_packages_of_each_component_until_they_are_written():
    one = {"id": "CVE-2026-0001", "affected_packages": {"a": _named("A")}}
    two = {"id": "CVE-2026-0001", "affected_packages": {"b": _named("B")}}
    merged = combine_vdrs(one, two)
    assert merged["affected_packages"] == {"a": _named("A"), "b": _named("B")}
    assert "affected_packages" not in remove_extra_metadata([merged])[0]
    assert "affected_packages" not in combine_vdrs({"id": "x"}, {"id": "x"})


# --- what a document says ----------------------------------------------------


def test_the_words_of_both_matches():
    strong = _finding(_match(_graph(*REACHED)))
    assert match_label(strong) == "vulnerable function reached"
    assert match_strength(strong) == 2
    assert "a path of 3 functions" in match_sentence(strong)
    assert path_lines(strong)[0] == "app.main (main.go:7)"
    graph = _graph(("(*parser.Reader).Read", "parser.helper"), ("app.main", "parser.helper"))
    weak = _finding(_match(graph))
    assert match_label(weak) == "likely reached, through code the vulnerable function uses"
    assert match_strength(weak) == 1
    assert "No path to a function the advisory names was found" in match_sentence(weak)


@pytest.mark.parametrize(
    "found",
    [
        None,
        "text",
        {"match": "other", "function": "f", "path": []},
        {"match": "function", "function": 1, "path": []},
        {"match": "function", "function": "f", "path": "x"},
        {"match": "function", "function": "f", "path": [{"symbol": 1}]},
        {"match": ["function"], "function": "f", "path": []},
    ],
)
def test_anything_but_the_written_form_is_dropped(found):
    finding = {"exploitability": {"vulnerable_function": found}}
    assert function_match(finding) is None
    assert (match_label(finding), match_sentence(finding), path_lines(finding)) == ("", "", [])
    assert match_strength(finding) == 0
