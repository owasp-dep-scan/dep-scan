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
    package_sentence,
    path_lines,
    reached_packages,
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
    assert graph.match(LIB_PURL, _named("Reader.Read")) is not None


def test_a_path_to_a_helper_of_the_listed_function_does_not_count():
    graph = _graph(
        ("(*parser.Reader).Read", "parser.helper"),
        ("app.main", "middle.Run"),
        ("middle.Run", "parser.helper"),
    )
    assert graph.match(LIB_PURL, _named("Reader.Read")) is None


@pytest.mark.parametrize("packages", [None, []])
def test_no_data_and_a_wholly_affected_component_are_not_compared(packages):
    assert _graph(*REACHED).match(LIB_PURL, packages) is None


def test_a_package_without_a_list_counts_except_for_its_initialization():
    assert _graph(*REACHED).match(LIB_PURL, _named()) is not None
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
    assert graph.match("pkg:golang/stdlib@v1.25.6", packages) is not None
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
    assert best is not None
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


def test_the_words_of_the_match():
    finding = _finding(_match(_graph(*REACHED)))
    assert match_label(finding) == "vulnerable function reached"
    assert "a path of 3 functions" in match_sentence(finding)
    assert path_lines(finding)[0] == "app.main (main.go:7)"


@pytest.mark.parametrize(
    "found",
    [
        None,
        "text",
        {"path": []},
        {"function": 1, "path": []},
        {"function": "f", "path": "x"},
        {"function": "f", "path": [{"symbol": 1}]},
    ],
)
def test_anything_but_the_written_form_is_dropped(found):
    finding = {"exploitability": {"vulnerable_function": found}}
    assert function_match(finding) is None
    assert (match_label(finding), match_sentence(finding), path_lines(finding)) == ("", "", [])


# --- the packages of the standard library -------------------------------------

STDLIB = "pkg:golang/stdlib@v1.22.0"


def _std(label, package):
    return _node(label, package, standard=True)


STD_NODES = [
    *NODES[:5],
    _std("http.Get", "net/http"),
    _std("tls.Dial", "crypto/tls"),
    _std("http.init", "net/http"),
    _std("fmt.Println", "fmt"),
    _std("xml.Decode", "encoding/xml"),
]
PRINTS = ("app.main", "fmt.Println")


def _std_graph(
    *calls,
    stdlib=True,
    uses=(),
    live=None,
    live_standard=None,
    nodes=STD_NODES,
    runtime=None,
    diagnostics=(),
):
    """The call graph of a report golem wrote with or without the standard
    library. ``live`` and ``live_standard`` are the packages its
    dispatch-aware graph reaches."""
    report = {
        "tool": {"name": "golem"},
        "options": {"directory": "/src", "includeStdlib": stdlib},
        "runtime": {
            "targetGoos": "linux",
            "targetGoarch": "amd64",
            "modulesComplete": True,
            **(runtime or {}),
        },
        "callGraph": {"nodes": nodes, "edges": [{"sourceId": s, "targetId": t} for s, t in calls]},
        "usages": [{"standard": True, "packagePath": path, "name": "X"} for path in uses],
        "diagnostics": [{"kind": kind, "message": "text"} for kind in diagnostics],
    }
    if live is not None or live_standard is not None:
        report["dataFlow"] = {
            "sliceReachability": {
                "status": "computed",
                "algorithm": "rta",
                "reachablePackages": live or [APP],
                "reachableStandardPackages": live_standard,
            }
        }
    result = extract(report, source="semantics.slices.json", source_root="/src")
    assert result.status == "completed", result.reason
    assert not any(r.subject.purls for r in result.records)
    return result.call_graphs[0]


def _assess_std(graphs, packages, analyzers=("golem",), reached=(LIB_PURL,), gaps=None):
    vuln: Dict[str, Any] = {"id": "CVE-2026-0002", "affects": [{"ref": STDLIB}]}
    if packages is not None:
        vuln["affected_packages"] = {STDLIB: packages}
    scope = ReachScope(
        analyzers=list(analyzers),
        reached=set(reached),
        succeeded=True,
        reached_by={"golem": set(reached)},
        gaps=gaps or {},
    )
    inputs = ExploitabilityInputs(rules=load_rules(), scope=scope, call_graphs=graphs)
    graded = annotate_exploitability([vuln], inputs)[("CVE-2026-0002", STDLIB)]
    document = json.loads(json.dumps(graded.to_dict()))
    assert Exploitability.from_dict(document) == graded
    return graded


HTTP = _named("Client.Never", path="net/http")


def test_a_path_to_a_listed_function_of_the_standard_library_is_proven():
    graded = _assess_std([_std_graph(("app.main", "http.Get"))], _named("Get", path="net/http"))
    assert (graded.axes.reach, graded.axes.presence) == ("proven", "proven")
    assert graded.vulnerable_function and graded.vulnerable_packages is None


@pytest.mark.parametrize(
    "graph",
    [
        _std_graph(("app.main", "http.Get")),
        _std_graph(PRINTS, uses=["net/http"]),
        # A dependency that golem's dispatch-aware graph reaches.
        _std_graph(PRINTS, ("middle.Run", "http.Get"), live=[MIDDLE]),
        _std_graph(PRINTS, ("middle.Run", "tls.Dial"), ("tls.Dial", "http.Get"), live=[MIDDLE]),
    ],
)
def test_a_reached_package_without_a_listed_function_is_likely(graph):
    graded = _assess_std([graph], HTTP)
    assert (graded.axes.reach, graded.axes.presence) == ("likely", "proven")
    assert graded.vulnerable_packages == ["net/http"]
    assert graded.sources is not None and "golem" in graded.sources["reach"]
    finding = {"exploitability": graded.to_dict()}
    assert reached_packages(finding) == ["net/http"]
    assert "net/http" in package_sentence(finding)


def test_a_package_golem_reaches_through_an_interface_is_likely():
    # No call of the report leads to crypto/tls.
    graph = _std_graph(PRINTS, live_standard=["fmt", "crypto/tls"])
    graded = _assess_std([graph], _named("Conn.Never", path="crypto/tls"))
    assert (graded.axes.reach, graded.vulnerable_packages) == ("likely", ["crypto/tls"])


#: A build that does not have net/http.
SMALL_NODES = [*NODES[:5], _std("fmt.Println", "fmt")]


@pytest.mark.parametrize(
    "graph",
    [
        _std_graph(PRINTS),
        # An import runs the initialization, whatever the code then uses.
        _std_graph(PRINTS, ("app.main", "http.init"), ("http.init", "http.Get")),
        # A dependency nothing drives into.
        _std_graph(PRINTS, ("middle.Run", "http.Get"), live=[APP]),
    ],
)
@pytest.mark.parametrize("reached", [(LIB_PURL,), ()])
def test_a_compiled_in_package_that_is_not_reached_is_not_assessed(graph, reached):
    graded = _assess_std([graph], HTTP, reached=reached)
    assert (graded.axes.reach, graded.axes.presence) == ("not_assessed", "likely")
    assert graded.vulnerable_packages is None
    assert graded.reach_not_assessed == (
        "net/http is compiled into the build, and golem's call graph does not follow calls "
        "through interfaces"
    )


def test_the_reason_does_not_blame_interfaces_when_golem_follows_them():
    graph = _std_graph(PRINTS, live_standard=["fmt"])
    graded = _assess_std([graph], HTTP)
    assert graded.axes.reach == "not_assessed"
    assert graded.reach_not_assessed and "reflection" in graded.reach_not_assessed


@pytest.mark.parametrize("reached", [(LIB_PURL,), ()])
@pytest.mark.parametrize(
    "path",
    # An internal package cannot be there without the package that uses it.
    ["net/http", "net/http/internal/http2"],
)
def test_a_package_the_build_does_not_have_is_not_observed(reached, path):
    graph = _std_graph(PRINTS, nodes=SMALL_NODES)
    graded = _assess_std([graph], _named("F", path=path), reached=reached)
    assert (graded.axes.reach, graded.axes.presence) == ("unknown", "likely")
    assert graded.reach_not_assessed is None and graded.vulnerable_packages is None


@pytest.mark.parametrize(
    "fields, reason",
    [
        ({"runtime": {"modulesComplete": None}}, "does not say"),
        ({"runtime": {"modulesComplete": False}}, "every package of the build"),
        ({"runtime": {"cgoOnlyImports": ["example.com/zstd"]}}, "with cgo"),
        ({"diagnostics": ["recurse"]}, "every module"),
        ({"diagnostics": ["package"]}, "errors in the code"),
    ],
)
def test_a_package_that_may_be_missing_from_the_report_is_not_assessed(fields, reason):
    graph = _std_graph(PRINTS, nodes=SMALL_NODES, **fields)
    whole = _std_graph(PRINTS, nodes=SMALL_NODES)
    for graphs in ([graph], [whole, graph]):
        graded = _assess_std(graphs, HTTP)
        assert graded.axes.reach == "not_assessed"
        assert graded.reach_not_assessed and reason in graded.reach_not_assessed


@pytest.mark.parametrize(
    "path, cgo, reach",
    [
        ("runtime/cgo", False, "not_assessed"),
        ("runtime/cgo", True, "unknown"),
        ("net/http", False, "unknown"),
    ],
)
def test_the_runtime_of_cgo_is_not_assessed_when_golem_ran_without_cgo(path, cgo, reach):
    graph = _std_graph(PRINTS, nodes=SMALL_NODES, runtime={"cgoEnabled": cgo})
    graded = _assess_std([graph], _named("F", path=path))
    assert graded.axes.reach == reach
    assert ("golem ran without it" in (graded.reach_not_assessed or "")) == (
        not cgo and "cgo" in path
    )


@pytest.mark.parametrize(
    "graphs, packages, reason",
    [
        ([_std_graph(("app.main", "http.Get"))], None, "names no package"),
        (
            [_std_graph(("app.main", "http.Get"), stdlib=False)],
            HTTP,
            "without the standard library",
        ),
        (
            [_std_graph(PRINTS, nodes=SMALL_NODES), _std_graph(PRINTS, stdlib=False)],
            HTTP,
            "without the standard library",
        ),
        ([], HTTP, "without the standard library"),
        ([_std_graph(nodes=NODES[:5])], HTTP, "without the standard library"),
        # Internal packages move from one Go version to the next.
        (
            [_std_graph(PRINTS)],
            _named("F", path="crypto/internal/nistec"),
            "crypto/internal/nistec",
        ),
        (
            [_std_graph(("app.main", "http.Get"))],
            _named("Client.Never", path="net/http", goos=["windows"]),
            "another platform",
        ),
    ],
)
def test_without_having_looked_reach_is_not_assessed(graphs, packages, reason):
    graded = _assess_std(graphs, packages)
    assert (graded.axes.reach, graded.axes.presence) == ("not_assessed", "likely")
    assert graded.reach_not_assessed and reason in graded.reach_not_assessed
    assert "reach" not in (graded.sources or {}) and "reach" in (graded.unassessed or [])


def test_a_project_without_a_report_may_use_the_package():
    graph = _std_graph(PRINTS, nodes=SMALL_NODES)
    graded = _assess_std([graph], HTTP, gaps={STDLIB: "golem did not analyze the project b"})
    assert graded.axes.reach == "not_assessed"
    assert graded.reach_not_assessed == "golem did not analyze the project b"


def test_a_report_that_reaches_the_package_outweighs_one_without_the_standard_library():
    graphs = [_std_graph(PRINTS, stdlib=False), _std_graph(("app.main", "http.Get"))]
    assert _assess_std(graphs, HTTP).axes.reach == "likely"


def test_without_golem_the_standard_library_is_graded_as_before():
    graded = _assess_std([], HTTP, analyzers=(), reached=())
    assert graded.axes.reach == "not_assessed" and graded.reach_not_assessed is None


@pytest.mark.parametrize("found", [None, "net/http", [], [1], {"a": 1}])
def test_only_a_list_of_names_is_read_back(found):
    finding = {"exploitability": {"vulnerable_packages": found}}
    assert reached_packages(finding) == [] and package_sentence(finding) == ""
