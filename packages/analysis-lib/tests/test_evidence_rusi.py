"""Tests for the rusi evidence adapter.

The fixtures under ``tests/data/rusi`` are real rusi 4.3.1 reports,
recorded over the small repos in ``test/data/rusi/repos`` and trimmed per
the README next to them. The tests cover the version gate, malformed and
truncated reports, rusi's diagnostics, record paths and ids that do not
depend on the directory rusi ran in, the count of report objects that make
no record, and the reached-set contract: the reached purls and service
purls the records count for each recording are pinned below, checked
against the reports by hand, and must not change.

rusi's ``usages[]`` become ``callsite`` records, a kind the reached sets
do not count, so the pinned reached sets hold with them in place.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from analysis_lib.evidence.adapters import STATUS_COMPLETED, STATUS_NOT_ASSESSED
from analysis_lib.evidence.adapters.rusi import (
    build_bom_purl_index,
    extract,
    without_disabled,
)

DATA = Path(__file__).parent / "data" / "rusi"
SOURCE = "analysis/rusi/rusi.json"
REACHED_COUNTED = frozenset({"reached-flow", "usage", "entry-point"})

# The reached purls and service purls the records count for each recording,
# with the BOM components (and the metadata component) they are reconciled
# against. Verified against the reports by hand: reachable-app's one slice
# crosses workspace code only, and its unresolved call targets (sqlx,
# stdlib) name no BOM component; rustsec-app's call graph carries the edge
# into time::now, reconciled to the BOM's time 0.1.45, plus an edge into a
# workspace closure that carries the workspace purl; unreachable-app has no
# edges, slices or endpoints at all.
CASES = {
    "rusi-reachable-app.json": {
        "bom": [],
        "extra": [{"purl": "pkg:cargo/reachable-app@0.1.0"}],
        "reached": ["pkg:cargo/reachable-app@0.1.0"],
        "services": ["pkg:cargo/reachable-app@0.1.0"],
    },
    "rusi-rustsec-app.json": {
        "bom": [{"purl": "pkg:cargo/time@0.1.45"}],
        "extra": [{"purl": "pkg:cargo/rustsec-app@0.1.0"}],
        "reached": ["pkg:cargo/rustsec-app@0.1.0", "pkg:cargo/time@0.1.45"],
        "services": [],
    },
    "rusi-unreachable-app.json": {
        "bom": [],
        "extra": [{"purl": "pkg:cargo/unreachable-app@0.1.0"}],
        "reached": [],
        "services": [],
    },
}


def _report(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def _extract(name, **overrides):
    kwargs = {
        "source": SOURCE,
        "producer_version": "4.3.1",
        "bom_components": CASES[name]["bom"],
        "extra_components": CASES[name]["extra"],
    }
    kwargs.update(overrides)
    return extract(_report(name), **kwargs)


def _reached(result):
    out = set()
    for record in result.records:
        if record.kind in REACHED_COUNTED and record.polarity == "positive":
            out.update(record.subject.purls)
    return out


def _services(result):
    out = set()
    for record in result.records:
        if record.polarity != "positive":
            continue
        out.update((record.attributes or {}).get("servicePurls") or ())
    return out


@pytest.mark.parametrize("name", sorted(CASES))
def test_reached_set_on_the_recording(name):
    result = _extract(name)
    assert result.status == STATUS_COMPLETED
    assert _reached(result) == set(CASES[name]["reached"])


@pytest.mark.parametrize("name", sorted(CASES))
def test_service_attribution_on_the_recording(name):
    result = _extract(name)
    assert _services(result) == set(CASES[name]["services"])


@pytest.mark.parametrize("name", sorted(CASES))
def test_ids_and_records_are_byte_stable(name):
    first = _extract(name)
    second = _extract(name)
    left = [json.dumps(r.to_dict(), sort_keys=True) for r in first.records]
    right = [json.dumps(r.to_dict(), sort_keys=True) for r in second.records]
    assert left == right
    assert len({r.id for r in first.records}) == len(first.records)


def test_record_kinds_on_the_recording():
    """reachable-app's one slice carries its witness path and rule;
    rustsec-app's two call-graph edges carry the time and workspace
    purls. Each recording's usages are callsite records."""
    slice_result = _extract("rusi-reachable-app.json")
    assert [r.kind for r in slice_result.records] == ["reached-flow"] + ["callsite"] * 5
    slice_record = slice_result.records[0]
    slice_path = slice_record.path
    assert slice_path is not None
    assert len(slice_path) == 6
    slice_attrs = slice_record.attributes
    assert slice_attrs is not None
    assert slice_attrs["ruleId"] == "file-to-sql-query"
    assert slice_attrs["backend"] == "stable"
    assert slice_attrs["servicePurls"] == ["pkg:cargo/reachable-app@0.1.0"]
    assert slice_record.locations[0].file == "src/main.rs"

    edge_result = _extract("rusi-rustsec-app.json")
    assert sorted(r.kind for r in edge_result.records) == ["callsite"] * 5 + ["reached-flow"] * 2
    time_record = next(
        r for r in edge_result.records if r.subject.purls == ["pkg:cargo/time@0.1.45"]
    )
    assert time_record.path and len(time_record.path) == 2
    assert time_record.producer.name == "rusi"
    assert time_record.producer.version == "4.3.1"
    assert time_record.producer.report_schema_version == (
        "https://appthreat.github.io/rusi/schema/report-0.1"
    )


def test_producer_version_falls_back_to_the_report_tool_version():
    report = _report("rusi-reachable-app.json")
    result = extract(
        report,
        source=SOURCE,
        bom_components=CASES["rusi-reachable-app.json"]["bom"],
        extra_components=CASES["rusi-reachable-app.json"]["extra"],
    )
    assert result.status == STATUS_COMPLETED
    assert {r.producer.version for r in result.records} == {"4.3.1"}


def test_empty_report_is_completed_with_no_records():
    """unreachable-app's report is a genuine clean result: the tool ran, the
    report parsed, and it names nothing in the BOM."""
    result = _extract("rusi-unreachable-app.json")
    assert result.status == STATUS_COMPLETED
    assert result.records == []


@pytest.mark.parametrize(
    "version",
    [
        "https://appthreat.github.io/rusi/schema/report-0.2",
        "https://x/rusi/schema/report-latest",
        None,
    ],
)
def test_every_schema_version_is_read_and_recorded(version):
    """The report is read whatever schema version it names, or none: the
    records are the same, and the producer block records the version."""
    baseline = _extract("rusi-reachable-app.json")
    report = _report("rusi-reachable-app.json")
    if version is None:
        report.pop("schema_version")
    else:
        report["schema_version"] = version
    result = extract(
        report,
        source=SOURCE,
        producer_version="4.3.1",
        bom_components=CASES["rusi-reachable-app.json"]["bom"],
        extra_components=CASES["rusi-reachable-app.json"]["extra"],
    )
    assert result.status == STATUS_COMPLETED
    assert [r.id for r in result.records] == [r.id for r in baseline.records]
    assert [c.kind for c in result.caveats] == [c.kind for c in baseline.caveats]
    assert {r.producer.report_schema_version for r in result.records} == {version or "unknown"}


@pytest.mark.parametrize(
    "version",
    [
        "https://appthreat.github.io/rusi/schema/report-7.0",
        "https://appthreat.github.io/rusi/schema/report-99.4",
        "0.1",
        None,
    ],
)
def test_a_report_of_any_version_is_read_with_the_version_recorded(version):
    """No version is checked: a rusi report that names a schema version of
    any major, or none, is read by its shape and yields the baseline's
    records, and the stated version is recorded as provenance."""
    kwargs = dict(
        source=SOURCE,
        producer_version="4.3.1",
        bom_components=CASES["rusi-reachable-app.json"]["bom"],
        extra_components=CASES["rusi-reachable-app.json"]["extra"],
    )
    baseline = extract(_report("rusi-reachable-app.json"), **kwargs)
    report = _report("rusi-reachable-app.json")
    if version is None:
        report.pop("schema_version")
    else:
        report["schema_version"] = version
    result = extract(report, **kwargs)
    assert result.status == STATUS_COMPLETED, result.reason
    assert result.records
    assert [r.id for r in result.records] == [r.id for r in baseline.records]
    assert [c.kind for c in result.caveats] == [c.kind for c in baseline.caveats]
    assert {r.producer.report_schema_version for r in result.records} == {version or "unknown"}


def test_not_a_rusi_report_is_refused_with_a_reason():
    report = _report("rusi-reachable-app.json")
    report.pop("call_graph")
    report.pop("data_flow")
    result = extract(
        report,
        source=SOURCE,
        producer_version="4.3.1",
        bom_components=CASES["rusi-reachable-app.json"]["bom"],
    )
    assert result.status == STATUS_NOT_ASSESSED
    assert not result.records


def test_truncated_report_is_not_assessed_without_raising():
    text = (DATA / "rusi-reachable-app.json").read_text(encoding="utf-8")
    result = extract(
        text[: len(text) // 2],
        source=SOURCE,
        producer_version="4.3.1",
        bom_components=CASES["rusi-reachable-app.json"]["bom"],
    )
    assert result.status == STATUS_NOT_ASSESSED
    assert not result.records


def test_malformed_report_is_not_assessed_without_raising():
    for raw in ("[]", '"a string"', '{"tool": {}, "call_graph": }', ""):
        result = extract(
            raw,
            source=SOURCE,
            producer_version="4.3.1",
            bom_components=CASES["rusi-reachable-app.json"]["bom"],
        )
        assert result.status == STATUS_NOT_ASSESSED
        assert not result.records


def test_resolution_diagnostics_become_unresolved_call_site_caveats():
    """The recordings carry rusi's resolution diagnostics for every external
    call target; the producer caveat names them and the caveat lands on the
    call-graph record about the target it names."""
    result = _extract("rusi-rustsec-app.json")
    assert result.status == STATUS_COMPLETED
    producer_caveats = [c for c in result.caveats if c.kind == "unresolved-call-sites"]
    assert producer_caveats
    assert "time::now" in producer_caveats[0].detail
    time_record = next(r for r in result.records if r.subject.purls == ["pkg:cargo/time@0.1.45"])
    assert any(c.kind == "unresolved-call-sites" for c in time_record.caveats)


def test_timeout_diagnostic_is_a_timeout_caveat_on_every_record():
    report = _report("rusi-reachable-app.json")
    report["diagnostics"] = [
        {"kind": "timeout", "message": "data-flow analysis exceeded its time budget"}
    ]
    result = extract(
        report,
        source=SOURCE,
        producer_version="4.3.1",
        bom_components=CASES["rusi-reachable-app.json"]["bom"],
        extra_components=CASES["rusi-reachable-app.json"]["extra"],
    )
    assert result.status == STATUS_COMPLETED
    assert any(c.kind == "timeout" for c in result.caveats)
    assert result.records
    assert all(any(c.kind == "timeout" for c in record.caveats) for record in result.records)


def test_truncation_diagnostic_is_a_budget_caveat_on_every_record():
    report = _report("rusi-rustsec-app.json")
    report["call_graph"]["diagnostics"] = [
        {
            "kind": "call-candidates-truncated",
            "message": "call sites past the candidate cap were cut",
        }
    ]
    result = extract(
        report,
        source=SOURCE,
        producer_version="4.3.1",
        bom_components=CASES["rusi-rustsec-app.json"]["bom"],
        extra_components=CASES["rusi-rustsec-app.json"]["extra"],
    )
    assert result.status == STATUS_COMPLETED
    assert any(c.kind == "budget" for c in result.caveats)
    assert result.records
    assert all(any(c.kind == "budget" for c in record.caveats) for record in result.records)


def test_unexpected_object_shape_is_a_record_skipped_caveat():
    report = _report("rusi-rustsec-app.json")
    report["call_graph"]["edges"].append(42)
    result = extract(
        report,
        source=SOURCE,
        producer_version="4.3.1",
        bom_components=CASES["rusi-rustsec-app.json"]["bom"],
        extra_components=CASES["rusi-rustsec-app.json"]["extra"],
    )
    assert result.status == STATUS_COMPLETED
    skipped = [c for c in result.caveats if c.kind == "record-skipped" and "edges" in c.detail]
    assert skipped


def test_a_crate_with_one_version_is_matched_by_name():
    bom = [
        {"purl": "pkg:cargo/sqlx@0.6.2"},
        {"purl": "pkg:cargo/time@0.1.45"},
    ]
    crates = build_bom_purl_index(bom)
    assert crates.resolve("pkg:cargo/sqlx") == ("pkg:cargo/sqlx@0.6.2",)
    # a version the BOM does not list loses no evidence
    assert crates.resolve("pkg:cargo/sqlx@9.9.9") == ("pkg:cargo/sqlx@0.6.2",)
    assert crates.resolve("pkg:cargo/time@0.1.45") == ("pkg:cargo/time@0.1.45",)
    # stdlib pseudo-crates are dropped unconditionally
    for pseudo in ("pkg:cargo/std", "pkg:cargo/fs", "pkg:cargo/core", "pkg:cargo/alloc"):
        assert crates.resolve(pseudo) == ()
    # an unmatched crate name cannot correspond to a BOM component
    for unmatched in ("pkg:cargo/serde", "pkg:npm/express@4.22.2", "not-a-purl", "", None):
        assert crates.resolve(unmatched) == ()


def test_crate_names_match_across_dash_and_underscore():
    """Cargo ``-`` in the manifest matches ``_`` in the module path, both
    directions."""
    crates = build_bom_purl_index(
        [
            {"purl": "pkg:cargo/vulnerable-web-app@0.1.0", "name": "vulnerable-web-app"},
            {"purl": "pkg:cargo/some_lib@1.0.0", "name": "some_lib"},
        ]
    )
    assert crates.resolve("pkg:cargo/vulnerable_web_app@0.1.0") == (
        "pkg:cargo/vulnerable-web-app@0.1.0",
    )
    assert crates.resolve("pkg:cargo/some-lib") == ("pkg:cargo/some_lib@1.0.0",)


def test_a_type_name_is_not_the_crate_of_the_same_lowercase_name():
    crates = build_bom_purl_index(
        [{"purl": "pkg:cargo/time@0.1.45"}, {"purl": "pkg:cargo/Inflector@0.11.4"}]
    )
    assert crates.resolve("pkg:cargo/Time") == ()
    assert crates.resolve("pkg:cargo/time") == ("pkg:cargo/time@0.1.45",)
    # The library of a crate published with a capital is imported in lower case.
    assert crates.resolve("pkg:cargo/inflector") == ("pkg:cargo/Inflector@0.11.4",)


APP, CHRONO = "pkg:cargo/app@0.1.0", "pkg:cargo/chrono@0.4.19"
TIME_01, TIME_03 = "pkg:cargo/time@0.1.45", "pkg:cargo/time@0.3.40"
#: The bom-refs differ from the purls, as they may in any BOM.
TWO_TIMES = [{"purl": purl, "bom-ref": f"ref:{purl}"} for purl in (TIME_01, TIME_03, CHRONO)]
APP_GRAPH = [
    {"ref": f"ref:{APP}", "dependsOn": [f"ref:{TIME_03}", f"ref:{CHRONO}"]},
    {"ref": f"ref:{CHRONO}", "dependsOn": [f"ref:{TIME_01}"]},
]


def _two_versions_report(target="pkg:cargo/time", caller=APP, **edge) -> dict[str, Any]:
    symbol = "time::OffsetDateTime::parse"
    return {
        "tool": {"name": "rusi", "version": "5.0.0"},
        "options": {"directory": "/src/app"},
        "packages": [
            {
                "name": "app",
                "purl": APP,
                "module": {"name": "app", "version": "0.1.0", "workspace_member": True},
            }
        ],
        "call_graph": {
            "nodes": [
                {"id": "a", "qualified_name": "app::main", "purl": caller},
                {
                    "id": "b",
                    "qualified_name": symbol,
                    "purl": target,
                    "position": {"filename": "src/main.rs", "line": 4},
                },
            ],
            "edges": [{"id": "e", "source_id": "a", "target_id": "b", **edge}],
        },
        "usages": [
            {
                "name": symbol,
                "kind": "call",
                "purl": caller,
                "position": {"filename": "src/main.rs", "line": 4},
            }
        ],
        "data_flow": {
            "nodes": [
                {"id": "n", "name": symbol, "purl": caller, "category": "http-request"},
            ],
            "slices": [{"id": "s", "rule_name": "r", "node_ids": ["n"], "purls": [caller]}],
        },
    }


def _extract_two_versions(report, dependencies=APP_GRAPH):
    return extract(
        report,
        source=SOURCE,
        bom_components=TWO_TIMES,
        extra_components=[{"purl": APP, "bom-ref": f"ref:{APP}"}],
        bom_dependencies=dependencies,
    )


def _subjects(result):
    """The time versions of every record, by record kind."""
    out = {}
    for record in result.records:
        times = {purl for purl in record.subject.purls if "/time@" in purl}
        out.setdefault(record.kind, []).append(times)
    return out


@pytest.mark.parametrize(
    "report, dependencies, expected",
    [
        # the version rusi states wins over the graph
        (_two_versions_report(target=TIME_01), APP_GRAPH, {TIME_01}),
        (_two_versions_report(targetPurl=TIME_01), APP_GRAPH, {TIME_01}),
        # without one, the version the calling package depends on
        (_two_versions_report(), APP_GRAPH, {TIME_03}),
        (_two_versions_report(caller=CHRONO), APP_GRAPH, {TIME_01}),
        # a graph that does not say loses nothing
        (_two_versions_report(), None, {TIME_01, TIME_03}),
        (_two_versions_report(), [{"ref": APP, "dependsOn": [CHRONO]}], {TIME_01, TIME_03}),
        (
            _two_versions_report(),
            [{"ref": APP, "dependsOn": [TIME_01, TIME_03]}],
            {TIME_01, TIME_03},
        ),
        # a type called Time is not the crate
        (_two_versions_report(target="pkg:cargo/Time"), APP_GRAPH, set()),
    ],
)
def test_the_version_of_a_crate_the_bom_lists_twice(report, dependencies, expected):
    result = _extract_two_versions(report, dependencies)
    subjects = _subjects(result)
    assert [times for times in subjects["callsite"]] == [expected]
    # the slice and, when the edge names a crate, the edge
    assert len(subjects["reached-flow"]) == (2 if expected else 1)
    assert all(times == expected for times in subjects["reached-flow"])


def test_code_the_build_leaves_out_is_kept_but_not_reached():
    report = _two_versions_report(cfgDisabled=True)
    report["usages"][0]["cfgDisabled"] = True
    report["data_flow"]["slices"][0]["cfgDisabled"] = True
    result = _extract_two_versions(report)
    assert _reached(result) == set()
    assert _services(result) == set()
    assert [record.kind for record in result.records] == ["callsite"] * 3
    for record in result.records:
        assert record.subject.purls
        assert record.attributes["cfgDisabled"] is True
        assert not record.path
    # only the value true marks code as left out
    active = _two_versions_report(cfgDisabled=False)
    assert TIME_03 in _reached(_extract_two_versions(active))


def test_a_call_matched_by_its_name_alone_reaches_nothing():
    report = _two_versions_report(matchedByName=True)
    report["usages"], report["data_flow"]["slices"] = [], []
    result = _extract_two_versions(report)
    assert _reached(result) == set()
    assert [record.kind for record in result.records] == ["callsite"]
    [record] = result.records
    assert record.subject.purls
    assert record.attributes["matchedByName"] is True
    assert "directUses" not in record.attributes
    assert not record.path
    certain = _two_versions_report(matchedByName=False)
    certain["usages"], certain["data_flow"]["slices"] = [], []
    assert _reached(_extract_two_versions(certain))


def test_dependencies_without_sources_are_a_gap_of_the_analysis():
    message = (
        "the sources of some dependencies are not in the cargo home or a vendor directory"
        " (2): latency-budget@0.1.0, reqwest@0.13.5"
    )
    assert ("coverage-gap", f"rusi diagnostic: {message}") in _caveats_of(
        ("missing-source", message)
    )
    assert not any(kind == "budget" for kind, _ in _caveats_of(("missing-source", message)))
    assert any(kind == "coverage-gap" for kind, _ in _caveats_of(("missing-source", "")))


def test_a_call_into_another_crate_names_the_place_of_the_call():
    """All calls of one function share the target node and its position, so
    the place comes from the edge and the function that holds the call."""
    report = _report("rusi-rustsec-app.json")
    for node in report["call_graph"]["nodes"]:
        if node["external"]:
            node["position"] = {"filename": "src/tests.rs", "line": 99}
    calls = {
        tuple(record.subject.purls): (record.attributes or {}).get("directUses")
        for record in _extract("rusi-rustsec-app.json").records
        if record.kind == "reached-flow"
    }
    moved = extract(
        report,
        source=SOURCE,
        bom_components=CASES["rusi-rustsec-app.json"]["bom"],
        extra_components=CASES["rusi-rustsec-app.json"]["extra"],
    )
    # A call of the crate into its own code is no use of a package.
    assert calls == {
        ("pkg:cargo/time@0.1.45",): [{"file": "src/main.rs", "line": 12}],
        ("pkg:cargo/rustsec-app@0.1.0",): None,
    }
    assert [
        record.attributes["directUses"]
        for record in moved.records
        if "directUses" in (record.attributes or {})
    ] == [[{"file": "src/main.rs", "line": 12}]]
    # Neither a call in code the build leaves out nor one from a crate
    # outside the workspace is a use of the project.
    report["packages"][0]["module"]["workspace_member"] = False
    outside = _extract_with(report)
    for edge in report["call_graph"]["edges"]:
        edge["cfgDisabled"] = True
    report["packages"][0]["module"]["workspace_member"] = True
    for result in (outside, _extract_with(report)):
        assert not any("directUses" in (r.attributes or {}) for r in result.records)


def _extract_with(report):
    case = CASES["rusi-rustsec-app.json"]
    return extract(
        report, source=SOURCE, bom_components=case["bom"], extra_components=case["extra"]
    )


def test_without_disabled_leaves_out_edges_and_slices_only():
    report = _two_versions_report()
    assert without_disabled(report) is report
    report["call_graph"]["edges"][0]["cfgDisabled"] = True
    report["data_flow"]["slices"][0]["cfgDisabled"] = True
    active = without_disabled(report)
    assert active["call_graph"]["edges"] == []
    assert active["data_flow"]["slices"] == []
    assert active["call_graph"]["nodes"] == report["call_graph"]["nodes"]
    assert active["usages"] == report["usages"]
    assert len(report["call_graph"]["edges"]) == 1


def _caveats_of(*diagnostics):
    report = _two_versions_report()
    report["call_graph"]["diagnostics"] = [
        {"kind": kind, "message": message} for kind, message in diagnostics
    ]
    return [(caveat.kind, caveat.detail) for caveat in _extract_two_versions(report).caveats]


def test_a_method_named_like_a_limit_is_no_limit_of_the_analysis():
    caveats = _caveats_of(
        ("resolution", "unresolved or external call target connect_timeout"),
        ("resolution", "unresolved or external call target truncate"),
        ("missing-passthrough", "taint may be lost at 'connect_timeout' (observed 5 times)"),
        ("import-resolution", "glob import `timeout::*` targets a module outside this workspace"),
        ("macro", "timeout! bodies were not analyzed in 1 file(s) (for example src/budget.rs)"),
    )
    assert caveats == [
        ("unresolved-call-sites", "rusi could not resolve calls to connect_timeout, truncate")
    ]


@pytest.mark.parametrize(
    "kind, message, expected",
    [
        ("resolution", "88 ambiguous call sites were truncated to at most 8 edges", "budget"),
        ("macro", "the token budget of the package's macros was exceeded", "budget"),
        ("timeout", "stopped while reading call target foo", "timeout"),
        ("dataflow", "timeout after 30 s in `run`", "timeout"),
    ],
)
def test_a_limit_of_rusi_itself_is_still_a_caveat(kind, message, expected):
    assert _caveats_of((kind, message)) == [(expected, f"rusi diagnostic: {message}")]


def test_bom_index_ignores_non_cargo_components_and_holds_the_root():
    crates = build_bom_purl_index(
        [{"purl": "pkg:npm/express@4.21.2"}, {"purl": "pkg:cargo/time@0.1.45"}],
        extra_components=[{"purl": "pkg:cargo/rustsec-app@0.1.0"}],
    )
    assert crates.purls == {
        "time": ["pkg:cargo/time@0.1.45"],
        "rustsec-app": ["pkg:cargo/rustsec-app@0.1.0"],
    }


# --- usages ------------------------------------------------------------------


def test_usages_become_callsite_records_that_leave_the_reached_set_alone():
    """Every usage is a callsite record carrying the crate it sits in as
    callerPurl; the subject is the called crate only when the call graph
    names that exact qualified symbol. The reached set is the pinned one."""
    result = _extract("rusi-rustsec-app.json")
    callsites = [r for r in result.records if r.kind == "callsite"]
    assert [
        (r.subject.purls, (r.attributes or {}).get("name"), r.locations[0].line) for r in callsites
    ] == [
        ([], "unwrap_or_else", 10),
        (["pkg:cargo/time@0.1.45"], "time::now", 12),
        ([], "env::var", 10),
        ([], "as_str", 13),
        ([], "to_string", 10),
    ]
    assert {(r.attributes or {}).get("callerPurl") for r in callsites} == {
        "pkg:cargo/rustsec-app@0.1.0"
    }
    assert _reached(result) == {"pkg:cargo/rustsec-app@0.1.0", "pkg:cargo/time@0.1.45"}
    # Without the usages the reached set is the same.
    report = _report("rusi-rustsec-app.json")
    report["usages"] = []
    without = extract(
        report,
        source=SOURCE,
        bom_components=CASES["rusi-rustsec-app.json"]["bom"],
        extra_components=CASES["rusi-rustsec-app.json"]["extra"],
    )
    assert not any(r.kind == "callsite" for r in without.records)
    assert _reached(without) == _reached(result)
    assert _services(without) == _services(result)


def _macro_report(**usage) -> dict[str, Any]:
    """A crate that only derives and marks its code with the macros of ``time``."""
    report = _two_versions_report()
    report["call_graph"] = {"nodes": [], "edges": []}
    report["data_flow"] = {"nodes": [], "slices": []}
    report["usages"] = [
        {
            "name": "time::Timed",
            "kind": "derive",
            "purl": APP,
            "targetPurl": "pkg:cargo/time",
            "position": {"filename": "src/model.rs", "line": 3},
            "properties": {"item": "Row"},
            **usage,
        }
    ]
    return report


@pytest.mark.parametrize("kind", ["derive", "attribute-macro", "macro-call"])
def test_a_macro_is_a_use_of_its_crate_and_no_reached_code(kind):
    """The macro runs in the compiler, so it has no call edge."""
    result = _extract_two_versions(_macro_report(kind=kind))
    (record,) = result.records
    assert record.kind == "callsite"
    # Without a version, it is the one the calling package depends on.
    assert set(record.subject.purls) == {TIME_03}
    assert record.attributes["callerPurl"] == APP
    assert record.attributes["directUses"] == [{"file": "src/model.rs", "line": 3}]
    assert _reached(result) == set()
    assert _services(result) == set()


@pytest.mark.parametrize(
    "usage, subject",
    [
        # The version rusi states wins over the graph.
        ({"targetPurl": f"{TIME_01}", "cfgDisabled": True}, {TIME_01}),
        # A macro of the crate itself, and one of a crate that is not in the BOM.
        ({"targetPurl": APP}, {APP}),
        ({"targetPurl": "pkg:cargo/unknown"}, set()),
        # The code of a crate outside the workspace.
        ({"purl": CHRONO}, {TIME_01}),
        # A report of an older rusi, and a value of the wrong type.
        ({"targetPurl": None}, set()),
        ({"targetPurl": ["pkg:cargo/time"]}, set()),
    ],
)
def test_a_macro_that_is_no_use_of_the_project(usage, subject):
    (record,) = _extract_two_versions(_macro_report(**usage)).records
    assert set(record.subject.purls) == subject
    assert "directUses" not in record.attributes


def test_a_macro_call_with_an_edge_names_its_place_once():
    report = _two_versions_report(line=4)
    report["call_graph"]["nodes"][0]["file_path"] = "src/main.rs"
    report["usages"][0].update(kind="macro-call", targetPurl="pkg:cargo/time")
    places = {
        (use["file"], use["line"])
        for record in _extract_two_versions(report).records
        for use in (record.attributes or {}).get("directUses", [])
    }
    assert places == {("src/main.rs", 4)}


# --- unresolved call targets -------------------------------------------------


def test_the_unresolved_call_site_caveat_matches_the_target_exactly():
    """A resolution diagnostic for the target time::now_utc does not land on
    the record about time::now, whose name it merely contains; it lands on
    the record whose callee is exactly the target."""
    report = _report("rusi-rustsec-app.json")
    report["call_graph"]["diagnostics"] = [
        {"kind": "resolution", "message": "unresolved or external call target time::now_utc"}
    ]
    result = extract(
        report,
        source=SOURCE,
        bom_components=CASES["rusi-rustsec-app.json"]["bom"],
        extra_components=CASES["rusi-rustsec-app.json"]["extra"],
    )
    time_record = next(
        r
        for r in result.records
        if r.kind == "reached-flow" and r.subject.purls == ["pkg:cargo/time@0.1.45"]
    )
    assert not any(c.kind == "unresolved-call-sites" for c in time_record.caveats)
    report["call_graph"]["diagnostics"] = [
        {"kind": "resolution", "message": "unresolved or external call target time::now"}
    ]
    result = extract(
        report,
        source=SOURCE,
        bom_components=CASES["rusi-rustsec-app.json"]["bom"],
        extra_components=CASES["rusi-rustsec-app.json"]["extra"],
    )
    time_record = next(
        r
        for r in result.records
        if r.kind == "reached-flow" and r.subject.purls == ["pkg:cargo/time@0.1.45"]
    )
    assert [c.detail for c in time_record.caveats if c.kind == "unresolved-call-sites"] == [
        "rusi could not resolve calls to time::now"
    ]


def test_the_slice_carries_the_unresolved_targets_it_names():
    result = _extract("rusi-reachable-app.json")
    slice_record = result.records[0]
    assert [c.detail for c in slice_record.caveats if c.kind == "unresolved-call-sites"] == [
        "rusi could not resolve calls to fetch_one, sqlx::query, std::fs::read_to_string"
    ]


# --- endpoints ---------------------------------------------------------------


def _endpoint_report(purl):
    report = _report("rusi-reachable-app.json")
    report["api_endpoints"] = [
        {
            "purl": purl,
            "package_path": "reachable_app",
            "method": "GET",
            "path": "/a",
            "handler": "reachable_app::h",
            "position": {"filename": "src/main.rs", "line": 20},
        }
    ]
    return report


def test_an_endpoint_makes_the_framework_the_service_and_the_handler_crate_reached():
    """The framework crate is the entry point's subject and the service; the
    crate holding the handler is named in handlerPurl and gets a reached-flow
    record of its own, so it is reached without becoming a service."""
    bom = [{"purl": "pkg:cargo/axum@0.7.0"}]
    extra = [{"purl": "pkg:cargo/reachable-app@0.1.0"}]
    report = _endpoint_report("pkg:cargo/axum")
    report["data_flow"]["slices"] = []
    result = extract(report, source=SOURCE, bom_components=bom, extra_components=extra)
    entry = next(r for r in result.records if r.kind == "entry-point")
    assert entry.subject.purls == ["pkg:cargo/axum@0.7.0"]
    assert entry.attributes == {
        "servicePurls": ["pkg:cargo/axum@0.7.0"],
        "method": "GET",
        "route": "/a",
        "handler": "reachable_app::h",
        "handlerPurl": "pkg:cargo/reachable-app@0.1.0",
    }
    handler = [r for r in result.records if r.kind == "reached-flow"]
    assert [(r.subject.purls, (r.attributes or {}).get("servicePurls")) for r in handler] == [
        (["pkg:cargo/reachable-app@0.1.0"], [])
    ]
    assert _reached(result) == {"pkg:cargo/axum@0.7.0", "pkg:cargo/reachable-app@0.1.0"}
    assert _service_set(result) == {"pkg:cargo/axum@0.7.0"}


def test_an_endpoint_without_a_framework_purl_names_no_service():
    extra = [{"purl": "pkg:cargo/reachable-app@0.1.0"}]
    report = _endpoint_report("")
    report["data_flow"]["slices"] = []
    result = extract(report, source=SOURCE, bom_components=[], extra_components=extra)
    entry = next(r for r in result.records if r.kind == "entry-point")
    assert entry.subject.purls == []
    assert _reached(result) == {"pkg:cargo/reachable-app@0.1.0"}
    assert _service_set(result) == set()


def _service_set(result):
    """The reached services the engine counts: a record's servicePurls, and
    every subject purl of an entry point."""
    out = set()
    for record in result.records:
        if record.polarity != "positive" or record.kind not in REACHED_COUNTED:
            continue
        services = set((record.attributes or {}).get("servicePurls") or [])
        for purl in record.subject.purls:
            if purl in services or record.kind == "entry-point":
                out.add(purl)
    return out


# --- record paths, ids, malformed values, skipped objects --------------------


def test_record_paths_are_relative_and_never_absolute():
    """An absolute position under the analysed directory becomes relative, a
    Windows one too, a file in the Cargo registry takes the registry's
    crate-version spelling, and any other absolute path is left out."""
    report = _report("rusi-rustsec-app.json")
    usages = report["usages"]
    usages[0]["position"]["filename"] = "/src/repos/rustsec-app/src/main.rs"
    usages[1]["position"]["filename"] = (
        "/home/someone/.cargo/registry/src/index.crates.io-6f17d22bba15001f/time-0.1.45/src/lib.rs"
    )
    usages[2]["position"]["filename"] = "/opt/elsewhere/lib.rs"
    usages[3]["position"]["filename"] = "C:\\src\\repos\\rustsec-app\\src\\other.rs"
    report["options"]["directory"] = "C:\\src\\repos\\rustsec-app\\"
    report["runtime"]["working_directory"] = "/src/repos/rustsec-app"
    result = extract(
        report,
        source=SOURCE,
        bom_components=CASES["rusi-rustsec-app.json"]["bom"],
        extra_components=CASES["rusi-rustsec-app.json"]["extra"],
    )
    callsites = [r for r in result.records if r.kind == "callsite"]
    assert [[loc.file for loc in r.locations] for r in callsites] == [
        ["src/main.rs"],
        ["time-0.1.45/src/lib.rs"],
        [],
        ["src/other.rs"],
        ["src/main.rs"],
    ]
    assert [c.kind for c in callsites[2].caveats] == ["location-outside-root"]
    assert [c.kind for c in result.caveats].count("location-outside-root") == 1


def test_ids_do_not_depend_on_the_directory_rusi_ran_in():
    report = _report("rusi-reachable-app.json")
    report["data_flow"]["nodes"][0]["position"]["filename"] = (
        "/src/repos/reachable-app/src/main.rs"
    )
    moved = json.loads(json.dumps(report).replace("/src/repos", "/work/elsewhere"))
    assert moved != report
    kwargs = {
        "source": SOURCE,
        "bom_components": CASES["rusi-reachable-app.json"]["bom"],
        "extra_components": CASES["rusi-reachable-app.json"]["extra"],
    }
    first = extract(report, **kwargs)
    second = extract(moved, **kwargs)
    assert len(first.records) == 6
    assert [r.to_dict() for r in first.records] == [r.to_dict() for r in second.records]


@pytest.mark.parametrize(
    "path, value, problem",
    [
        (("call_graph",), [], "call_graph is a list, expected an object"),
        (("data_flow", "slices"), 3, "data_flow.slices is a int, expected an array"),
        (("usages",), "x", "usages is a str, expected an array"),
    ],
)
def test_a_section_of_the_wrong_type_is_not_assessed(path, value, problem):
    report = _report("rusi-reachable-app.json")
    holder = report
    for key in path[:-1]:
        holder = holder[key]
    holder[path[-1]] = value
    result = extract(report, source=SOURCE)
    assert result.status == STATUS_NOT_ASSESSED
    assert result.reason == f"the rusi report is malformed and was not assessed: {problem}"


def test_nested_values_of_the_wrong_type_are_read_without_raising():
    report = _report("rusi-rustsec-app.json")
    report["call_graph"]["nodes"] = None
    report["usages"][0]["position"] = [1, 2]
    report["usages"][1]["position"]["line"] = "twelve"
    report["schema_version"] = 0.1
    result = extract(report, source=SOURCE, bom_components=CASES["rusi-rustsec-app.json"]["bom"])
    assert result.status == STATUS_COMPLETED
    callsites = [r for r in result.records if r.kind == "callsite"]
    assert callsites[0].locations == []
    assert callsites[1].locations[0].line is None


def test_objects_that_make_no_record_are_counted_per_reason():
    """reachable-app: the edge into sqlx, which this BOM does not carry, is
    counted; the stdlib edges are not dependency evidence and are not."""
    result = _extract("rusi-reachable-app.json")
    assert [c.detail for c in result.caveats if c.kind == "record-skipped"] == [
        "1 call_graph.edges entries call a crate this BOM does not carry and became no record"
    ]
    bare = _extract("rusi-reachable-app.json", extra_components=[])
    assert [c.detail for c in bare.caveats if c.kind == "record-skipped"] == [
        "1 data_flow.slices entries name no crate this BOM carries and became no record",
        "1 call_graph.edges entries call a crate this BOM does not carry and became no record",
    ]
