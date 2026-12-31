"""Tests for the kosi evidence adapter.

The fixtures under ``tests/data/kosi`` are real kosi 4.3.1 recordings of
the resolved and syntax tiers (current-release output, kept from earlier
recordings, described in the README next to them). The tests cover the
version gate, malformed and truncated reports, kosi's stats and
diagnostics markers, record paths and ids that do not depend on the
directory kosi ran in, the count of report objects that make no record,
and the reached-set contract: the reached purls and service purls the
records count for each recording are pinned below, checked against the
reports by hand, and must not change.

The recordings name no library of a use, so their ``entry-point`` records name
no package and the pinned reached sets hold with them in place.
"""

import json
from pathlib import Path

import pytest

from analysis_lib.evidence.adapters import STATUS_COMPLETED, STATUS_NOT_ASSESSED
from analysis_lib.evidence.adapters.kosi import (
    attribute_name,
    build_bom_purl_index,
    extract,
    is_kosi_report,
    reconcile_purl,
)
from analysis_lib.reachability import _DirectUses

DATA = Path(__file__).parent / "data" / "kosi"
SOURCE = "analysis/kosi/kosi.json"
REACHED_COUNTED = frozenset({"reached-flow", "usage", "entry-point"})

OKHTTP = {"purl": "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0"}
KT2 = {"purl": "pkg:generic/kt2@unspecified"}

# The reached purls and service purls the records count for each recording,
# with the BOM components (and the metadata component) they are reconciled
# against. Verified against the
# reports by hand: the resolved tier's two slices cross the workspace
# (kt2) and the okhttp dependency its first slice sinks into, while its
# call graph holds only workspace functions so no edge flow exists; the
# syntax tier publishes no call graph or data flow at all, so only the
# four usages the imports can qualify reach okhttp.
CASES = {
    "kosi-resolved-report.json": {
        "bom": [OKHTTP],
        "extra": [KT2],
        "reached": ["pkg:generic/kt2@unspecified", "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0"],
        "services": [
            "pkg:generic/kt2@unspecified",
            "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0",
        ],
    },
    "kosi-syntax-report.json": {
        "bom": [OKHTTP],
        "extra": [KT2],
        "reached": ["pkg:maven/com.squareup.okhttp3/okhttp@4.12.0"],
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


def test_resolved_recording_record_kinds():
    """The resolved tier's two slices carry their frame witness paths, the
    producer's confidence, and the service purls the sink categories map
    to; the four attributed usages become usage records."""
    result = _extract("kosi-resolved-report.json")
    slices = [r for r in result.records if r.kind == "reached-flow"]
    assert len(slices) == 2
    for record in slices:
        assert record.confidence == "high"
        assert record.producer.report_schema_version == "kosi/1"
        assert record.path is not None
        assert len(record.path) >= 7
        assert record.locations[0].file == "src/main/kotlin/demo/App.kt"
    ssrf = next(
        r
        for r in slices
        if (r.attributes or {}).get("servicePurls")
        == [
            "pkg:generic/kt2@unspecified",
            "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0",
        ]
    )
    # the producer states no tier on these slices, so none is invented
    assert ssrf.attributes is not None
    assert "tier" not in ssrf.attributes
    other = [r for r in slices if r is not ssrf]
    assert len(other) == 1
    # the process-exec slice's only BOM purl is the workspace, attributed
    # through the sink category
    other_attrs = other[0].attributes
    assert other_attrs is not None
    assert other_attrs["servicePurls"] == ["pkg:generic/kt2@unspecified"]
    usages = [r for r in result.records if r.kind == "usage"]
    assert len(usages) == 4
    assert all(r.subject.purls == ["pkg:maven/com.squareup.okhttp3/okhttp@4.12.0"] for r in usages)
    assert not any(r.kind == "entry-point" for r in result.records)


def test_syntax_recording_has_only_usage_records():
    result = _extract("kosi-syntax-report.json")
    assert result.status == STATUS_COMPLETED
    assert all(r.kind == "usage" for r in result.records)
    assert len(result.records) == 4


def test_producer_version_falls_back_to_the_report_tool_version():
    report = _report("kosi-resolved-report.json")
    result = extract(
        report,
        source=SOURCE,
        bom_components=[OKHTTP],
        extra_components=[KT2],
    )
    assert result.status == STATUS_COMPLETED
    assert {r.producer.version for r in result.records} == {"4.3.1"}
    assert all(r.producer.name == "kosi" for r in result.records)


def test_call_graph_edge_into_a_dependency_becomes_a_reached_flow():
    """The resolved tier keeps workspace functions only, so an external
    edge arrives with other call-graph modes; the adapter must record it
    as reached evidence."""
    report = _report("kosi-resolved-report.json")
    report["callGraph"]["nodes"].append(
        {
            "id": "node-external-1",
            "name": "execute",
            "canonicalName": "okhttp3.Call.execute",
            "qualifiedName": "okhttp3.Call.execute",
            "external": True,
            "stdlib": False,
            "local": False,
            "filePath": "",
            "purl": "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0",
        }
    )
    report["callGraph"]["edges"].append(
        {
            "id": "edge-external-1",
            "sourceId": "node-000001",
            "targetId": "node-external-1",
            "callType": "static",
            "line": 20,
        }
    )
    result = extract(
        report,
        source=SOURCE,
        producer_version="4.3.1",
        bom_components=[OKHTTP],
        extra_components=[KT2],
    )
    assert result.status == STATUS_COMPLETED
    edges = [
        r
        for r in result.records
        if r.kind == "reached-flow"
        and r.subject.purls == ["pkg:maven/com.squareup.okhttp3/okhttp@4.12.0"]
        and r.path is not None
        and len(r.path) == 2
    ]
    assert len(edges) == 1
    assert edges[0].locations[0].line == 20


@pytest.mark.parametrize(
    "mark, external, kept",
    [
        ({"reached": False, "distance": -1, "roots": []}, True, False),
        ({"reached": False, "distance": -1, "roots": []}, False, True),
        ({"reached": True, "distance": 0, "roots": ["main"]}, True, True),
        ({"distance": -1}, True, True),
        (None, True, True),
    ],
)
def test_an_edge_from_a_library_function_marked_unreached_is_no_reach(mark, external, kept):
    """With dependency detail ``full`` kosi publishes the calls of code no
    root reaches and marks the caller. The mark drops the edge of a library
    function: a call in the project's own code stays a use, and a caller kosi
    states nothing about keeps its edge."""
    report = _report("kosi-resolved-report.json")
    graph = report["callGraph"]
    package = "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0"
    for node_id, name, outside, purl in (
        ("node-caller", "com.example.never", external, ""),
        ("node-callee", "okhttp3.Call.execute", True, package),
    ):
        graph["nodes"].append(
            {
                "id": node_id,
                "name": name.rsplit(".", 1)[-1],
                "canonicalName": name,
                "external": outside,
                "stdlib": False,
                "filePath": "",
                "purl": purl,
            }
        )
    graph["edges"].append({"id": "e1", "sourceId": "node-caller", "targetId": "node-callee"})
    if mark is not None:
        graph["reachability"].append({"nodeId": "node-caller", **mark})
    result = extract(report, source=SOURCE, producer_version="4.3.1", bom_components=[OKHTTP, KT2])
    assert result.status == STATUS_COMPLETED
    edges = [r for r in result.records if r.path and r.path[0].method == "com.example.never"]
    assert len(edges) == (1 if kept else 0)
    told = any("marked unreached from every root" in c.detail for c in result.caveats)
    assert told is not kept


@pytest.mark.parametrize("version", ["kosi/1.1", "kosi/latest", None])
def test_every_schema_version_is_read_and_recorded(version):
    """The report is read whatever schema version it names, or none: the
    records are the same, and the producer block records the version."""
    kwargs = dict(
        source=SOURCE, producer_version="4.3.1", bom_components=[OKHTTP], extra_components=[KT2]
    )
    baseline = extract(_report("kosi-resolved-report.json"), **kwargs)
    report = _report("kosi-resolved-report.json")
    if version is None:
        report.pop("schemaVersion")
    else:
        report["schemaVersion"] = version
    result = extract(report, **kwargs)
    assert result.status == STATUS_COMPLETED
    assert result.records
    assert [r.id for r in result.records] == [r.id for r in baseline.records]
    assert [c.kind for c in result.caveats] == [c.kind for c in baseline.caveats]
    assert {r.producer.report_schema_version for r in result.records} == {version or "unknown"}


@pytest.mark.parametrize("version", ["kosi/2", "kosi/99.4", "0.1", "atom/4", None])
def test_a_report_of_any_version_is_read_with_the_version_recorded(version):
    """No version is checked: a kosi report that names a schema version of
    any major or family, or none, is recognised by its shape and yields the
    baseline's records, with the stated version recorded as provenance."""
    kwargs = dict(
        source=SOURCE, producer_version="4.3.1", bom_components=[OKHTTP], extra_components=[KT2]
    )
    baseline = extract(_report("kosi-resolved-report.json"), **kwargs)
    report = _report("kosi-resolved-report.json")
    if version is None:
        report.pop("schemaVersion")
    else:
        report["schemaVersion"] = version
    result = extract(report, **kwargs)
    assert result.status == STATUS_COMPLETED, result.reason
    assert result.records
    assert [r.id for r in result.records] == [r.id for r in baseline.records]
    assert [c.kind for c in result.caveats] == [c.kind for c in baseline.caveats]
    assert {r.producer.report_schema_version for r in result.records} == {version or "unknown"}


@pytest.mark.parametrize("fixture", ["kosi-resolved-report.json", "kosi-syntax-report.json"])
def test_a_kosi_report_without_a_schema_version_is_recognised_by_its_shape(fixture):
    """Both tiers are recognised with no ``schemaVersion`` at all: the
    syntax tier's ``callGraph`` and ``dataFlow`` are null, and its
    ``usages`` and ``imports`` arrays carry the shape."""
    kwargs = dict(
        source=SOURCE, producer_version="4.3.1", bom_components=[OKHTTP], extra_components=[KT2]
    )
    baseline = extract(_report(fixture), **kwargs)
    report = _report(fixture)
    report.pop("schemaVersion")
    assert is_kosi_report(report)
    result = extract(report, **kwargs)
    assert result.status == STATUS_COMPLETED, result.reason
    assert [r.id for r in result.records] == [r.id for r in baseline.records]
    assert {r.producer.report_schema_version for r in result.records} <= {"unknown"}


@pytest.mark.parametrize(
    "mutate",
    [
        # Another tool's report with the same lowerCamelCase sections.
        lambda report: report["tool"].update(name="golem"),
        # No tool block at all, like an atom semantics slice.
        lambda report: report.pop("tool"),
        # A tool block but none of the sections the adapter reads.
        lambda report: [
            report.pop(key)
            for key in ("usages", "imports", "apiEndpoints", "callGraph", "dataFlow")
        ],
    ],
    ids=["golem-tool", "no-tool-block", "no-kosi-section"],
)
def test_not_a_kosi_report_is_refused_with_a_reason(mutate):
    """A JSON object without kosi's shape is not assessed with the reason
    naming the shape, whatever version it names."""
    report = _report("kosi-resolved-report.json")
    report.pop("schemaVersion")
    mutate(report)
    assert not is_kosi_report(report)
    result = extract(
        report,
        source=SOURCE,
        producer_version="4.3.1",
        bom_components=[OKHTTP],
    )
    assert result.status == STATUS_NOT_ASSESSED
    assert not result.records
    assert "kosi shape" in (result.reason or "")


def test_an_object_of_another_shape_is_refused_even_naming_a_kosi_version():
    report = {"schemaVersion": "kosi/1", "objectSlices": [], "userDefinedTypes": []}
    result = extract(report, source=SOURCE, producer_version="4.3.1", bom_components=[OKHTTP])
    assert result.status == STATUS_NOT_ASSESSED
    assert "kosi shape" in (result.reason or "")


def test_truncated_report_is_not_assessed_without_raising():
    text = (DATA / "kosi-resolved-report.json").read_text(encoding="utf-8")
    result = extract(
        text[: len(text) // 2],
        source=SOURCE,
        producer_version="4.3.1",
        bom_components=[OKHTTP],
    )
    assert result.status == STATUS_NOT_ASSESSED
    assert not result.records


def test_malformed_report_is_not_assessed_without_raising():
    for raw in ("[]", '"a string"', '{"tool": {}, "dataFlow": }', ""):
        result = extract(
            raw,
            source=SOURCE,
            producer_version="4.3.1",
            bom_components=[OKHTTP],
        )
        assert result.status == STATUS_NOT_ASSESSED
        assert not result.records


def test_unnameable_invoke_diagnostics_are_a_coverage_gap():
    """The resolved recording's diagnostics say taint stops at unnameable
    invokes, so an absent flow means unexamined, not clean; that is a
    coverage gap on the producer and on every record."""
    result = _extract("kosi-resolved-report.json")
    assert result.status == STATUS_COMPLETED
    assert any(c.kind == "coverage-gap" for c in result.caveats)
    assert result.records
    assert all(any(c.kind == "coverage-gap" for c in record.caveats) for record in result.records)


def test_syntax_tier_not_run_diagnostics_are_a_coverage_gap():
    result = _extract("kosi-syntax-report.json")
    assert result.status == STATUS_COMPLETED
    assert any(
        c.kind == "coverage-gap" and "callgraph-not-run" in c.detail for c in result.caveats
    )


def test_stats_truncations_are_a_budget_caveat():
    report = _report("kosi-resolved-report.json")
    report["stats"]["truncations"] = {"dataflow-slices": 3}
    result = extract(
        report,
        source=SOURCE,
        producer_version="4.3.1",
        bom_components=[OKHTTP],
        extra_components=[KT2],
    )
    assert result.status == STATUS_COMPLETED
    assert any(c.kind == "budget" and "dataflow-slices" in c.detail for c in result.caveats)
    assert result.records
    assert all(any(c.kind == "budget" for c in record.caveats) for record in result.records)


def test_stats_cap_hits_are_a_budget_caveat():
    report = _report("kosi-resolved-report.json")
    report["stats"]["fixpointCapHits"] = 2
    result = extract(
        report,
        source=SOURCE,
        producer_version="4.3.1",
        bom_components=[OKHTTP],
        extra_components=[KT2],
    )
    assert result.status == STATUS_COMPLETED
    assert any(c.kind == "budget" and "fixpointCapHits" in c.detail for c in result.caveats)


def test_timeout_diagnostic_is_a_timeout_caveat():
    report = _report("kosi-resolved-report.json")
    report["diagnostics"] = [
        {
            "code": "callgraph-timeout",
            "count": 1,
            "message": "call graph stopped at its time budget",
        }
    ]
    result = extract(
        report,
        source=SOURCE,
        producer_version="4.3.1",
        bom_components=[OKHTTP],
        extra_components=[KT2],
    )
    assert result.status == STATUS_COMPLETED
    assert any(c.kind == "timeout" for c in result.caveats)
    assert all(any(c.kind == "timeout" for c in record.caveats) for record in result.records)


def test_collapsed_edge_hops_are_a_caveat_and_an_attribute():
    """A call-graph edge that collapsed intermediate hops says so on its
    record, both as the producer's attribute and as a caveat."""
    report = _report("kosi-resolved-report.json")
    report["callGraph"]["nodes"].append(
        {
            "id": "node-external-1",
            "name": "execute",
            "canonicalName": "okhttp3.Call.execute",
            "qualifiedName": "okhttp3.Call.execute",
            "external": True,
            "stdlib": False,
            "local": False,
            "filePath": "",
            "purl": "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0",
        }
    )
    report["callGraph"]["edges"].append(
        {
            "id": "edge-external-1",
            "sourceId": "node-000001",
            "targetId": "node-external-1",
            "callType": "static",
            "line": 20,
            "collapsedHops": 2,
            "collapsedPackages": ["okhttp3.internal"],
        }
    )
    result = extract(
        report,
        source=SOURCE,
        producer_version="4.3.1",
        bom_components=[OKHTTP],
        extra_components=[KT2],
    )
    edges = [
        r
        for r in result.records
        if r.subject.purls == ["pkg:maven/com.squareup.okhttp3/okhttp@4.12.0"]
        and (r.attributes or {}).get("collapsed")
    ]
    assert len(edges) == 1
    edge_attrs = edges[0].attributes
    assert edge_attrs is not None
    assert edge_attrs["collapsed"] == {
        "collapsedHops": 2,
        "collapsedPackages": ["okhttp3.internal"],
    }
    assert any(c.kind == "collapsed-edges" for c in edges[0].caveats)


def test_unexpected_object_shape_is_a_record_skipped_caveat():
    report = _report("kosi-resolved-report.json")
    report["usages"].append(7)
    result = extract(
        report,
        source=SOURCE,
        producer_version="4.3.1",
        bom_components=[OKHTTP],
        extra_components=[KT2],
    )
    assert result.status == STATUS_COMPLETED
    skipped = [c for c in result.caveats if c.kind == "record-skipped" and "usages" in c.detail]
    assert skipped


def test_is_kosi_report_detects_by_shape():
    report = _report("kosi-resolved-report.json")
    assert is_kosi_report(report)
    assert not is_kosi_report({"tool": {}})
    assert not is_kosi_report({"schemaVersion": "kosi/1"})
    assert not is_kosi_report([])
    assert is_kosi_report({"tool": {"name": "kosi"}, "usages": []})
    assert is_kosi_report({"tool": {}, "callGraph": {}})
    assert not is_kosi_report({"tool": {"name": "golem"}, "usages": []})
    assert not is_kosi_report({"tool": {"name": "kosi"}, "usages": {}})


def test_attribute_name_by_coordinates():
    index = build_bom_purl_index([OKHTTP], extra_components=[KT2])
    assert attribute_name("okhttp3.Request.Builder.url", index) == {
        "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0"
    }
    assert attribute_name("okhttp3.OkHttpClient", index) == {
        "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0"
    }


@pytest.mark.parametrize(
    "name",
    [
        "java.lang.Runtime.exec",
        "kotlin.io.readLine",
        "android.app.Activity.onStart",
        "demo.readTarget",
        "",
    ],
)
def test_attribute_name_never_claims_runtime_or_unknown_packages(name):
    index = build_bom_purl_index([OKHTTP], extra_components=[KT2])
    assert attribute_name(name, index) == set()


def test_import_that_ties_two_artifacts_of_a_group_attributes_none():
    index = build_bom_purl_index(
        [
            {"purl": "pkg:maven/org.jetbrains.kotlinx/kotlinx-coroutines-jdk8@1.9.0"},
            {"purl": "pkg:maven/org.jetbrains.kotlinx/kotlinx-coroutines-core@1.9.0"},
        ]
    )
    assert attribute_name("kotlinx.coroutines.launch", index) == set()


def test_reconciler_behaviour_is_unchanged():
    index = build_bom_purl_index([OKHTTP], extra_components=[KT2])
    assert (
        reconcile_purl("pkg:maven/com.squareup.okhttp3/okhttp", index)
        == "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0"
    )
    assert (
        reconcile_purl("pkg:maven/com.squareup.okhttp3/okhttp@4.12.0", index)
        == "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0"
    )
    assert reconcile_purl("pkg:maven/com.squareup.okhttp3/okhttp-jvm@4.12.0", index) is None
    assert reconcile_purl("pkg:npm/express@4.21.2", index) is None
    assert reconcile_purl("", index) is None


def test_bom_index_holds_only_maven_components_and_the_root():
    index = build_bom_purl_index(
        [OKHTTP, {"purl": "pkg:npm/express@4.21.2"}], extra_components=[KT2]
    )
    assert index["pkg:maven/com.squareup.okhttp3/okhttp@4.12.0"] == OKHTTP["purl"]
    assert index["pkg:maven/com.squareup.okhttp3/okhttp"] == OKHTTP["purl"]
    # the workspace root is indexed whatever its purl type
    assert index["pkg:generic/kt2@unspecified"] == KT2["purl"]
    assert "pkg:npm/express@4.21.2" not in index


# --- usages ------------------------------------------------------------------


def test_every_call_site_of_a_symbol_keeps_its_own_record():
    """Two call sites of one okhttp symbol are two usage records, each with
    its own line; the usages that attribute to no BOM package are counted."""
    report = _report("kosi-resolved-report.json")
    again = json.loads(json.dumps(report["usages"][0]))
    again["id"] = "use-000099"
    again["position"]["line"] = 30
    report["usages"].append(again)
    result = extract(report, source=SOURCE, bom_components=[OKHTTP], extra_components=[KT2])
    usages = [r for r in result.records if r.kind == "usage"]
    assert [(r.locations[0].method, r.locations[0].line) for r in usages] == [
        ("okhttp3.OkHttpClient", 13),
        ("okhttp3.Request.Builder", 14),
        ("okhttp3.Request.Builder.url", 14),
        ("okhttp3.Request.Builder.url.build", 14),
        ("okhttp3.OkHttpClient", 30),
    ]
    assert len({r.id for r in usages}) == 5
    assert [c.detail for c in result.caveats if c.kind == "record-skipped"] == [
        "12 usages entries name no import that attributes to a BOM package and became no record"
    ]


# --- api endpoints -----------------------------------------------------------


ENDPOINT = {
    "id": "ep-000001",
    "framework": "ktor",
    "httpMethods": ["GET"],
    "pathTemplate": "/fetch",
    "pathParameters": [],
    "queryParameters": [],
    "consumes": [],
    "produces": [],
    "authentication": [],
    "handlerSymbol": "fetch",
    "handlerCanonicalName": "demo.fetch",
    "modulePath": ".",
    "purl": "pkg:generic/kt2@unspecified",
    "position": {"filename": "src/main/kotlin/demo/App.kt", "line": 19, "column": 1},
    "reachableSources": [],
    "sliceIds": [],
    "foundBy": "dsl",
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_api_endpoints_are_kept_without_changing_the_reached_sets(name):
    """An endpoint becomes an entry-point record that names no package: the
    workspace module that declares it is the modulePurl attribute. The
    reached and service sets are the pinned ones."""
    report = _report(name)
    assert report["apiEndpoints"] == []
    report["apiEndpoints"] = [ENDPOINT]
    result = extract(report, source=SOURCE, bom_components=[OKHTTP], extra_components=[KT2])
    entries = [r for r in result.records if r.kind == "entry-point"]
    assert len(entries) == 1
    entry = entries[0]
    assert entry.subject.purls == []
    assert entry.attributes == {
        "framework": "ktor",
        "httpMethods": ["GET"],
        "pathTemplate": "/fetch",
        "handlerSymbol": "fetch",
        "handlerCanonicalName": "demo.fetch",
        "foundBy": "dsl",
        "modulePurl": "pkg:generic/kt2@unspecified",
    }
    assert entry.locations[0].file == "src/main/kotlin/demo/App.kt"
    assert entry.locations[0].line == 19
    assert _reached(result) == set(CASES[name]["reached"])
    assert _services(result) == set(CASES[name]["services"])


# --- record paths, ids, malformed values -------------------------------------


def test_record_paths_are_relative_and_never_absolute():
    """An absolute path under kosi's working directory becomes relative, a
    Windows path too, a file in a Gradle cache takes its group, artifact
    and version spelling, and any other absolute path is left out."""
    report = _report("kosi-resolved-report.json")
    report["runtime"]["workingDirectory"] = "C:\\src\\kt2"
    frames = report["dataFlow"]["slices"][0]["frames"]
    frames[0]["file"] = "C:\\src\\kt2\\src\\main\\kotlin\\demo\\App.kt"
    frames[1]["file"] = (
        "/home/someone/.gradle/caches/modules-2/files-2.1/com.squareup.okhttp3/okhttp/"
        "4.12.0/0123abcd/okhttp-4.12.0-sources.jar"
    )
    frames[2]["file"] = "/opt/elsewhere/App.kt"
    result = extract(report, source=SOURCE, bom_components=[OKHTTP], extra_components=[KT2])
    record = next(r for r in result.records if r.kind == "reached-flow")
    assert [node.file for node in (record.path or [])[:3]] == [
        "src/main/kotlin/demo/App.kt",
        "com.squareup.okhttp3/okhttp/4.12.0/okhttp-4.12.0-sources.jar",
        None,
    ]
    assert "location-outside-root" in {c.kind for c in record.caveats}
    for rec in result.records:
        for location in rec.locations:
            assert not location.file.startswith("/") and ":" not in location.file


def test_ids_do_not_depend_on_the_directory_kosi_ran_in():
    report = _report("kosi-resolved-report.json")
    absolute = "/src/kt2/src/main/kotlin/demo/App.kt"
    for entry in report["usages"] + report["imports"]:
        entry["filePath"] = absolute
    moved = json.loads(json.dumps(report).replace("/src/kt2", "/work/elsewhere/kt2"))
    assert moved != report
    kwargs = {"source": SOURCE, "bom_components": [OKHTTP], "extra_components": [KT2]}
    first = extract(report, **kwargs)
    second = extract(moved, **kwargs)
    assert len(first.records) == 6
    assert [r.to_dict() for r in first.records] == [r.to_dict() for r in second.records]


def test_nested_values_of_the_wrong_type_are_read_without_raising():
    """A frame line that is text and a usage position that is a list are no
    line; the records are still built."""
    report = _report("kosi-resolved-report.json")
    report["dataFlow"]["slices"][0]["frames"][0]["line"] = "abc"
    report["usages"][0]["position"] = [1, 2]
    result = extract(report, source=SOURCE, bom_components=[OKHTTP], extra_components=[KT2])
    assert result.status == STATUS_COMPLETED
    record = next(r for r in result.records if r.kind == "reached-flow")
    assert (record.path or [])[0].line is None
    usage = next(r for r in result.records if r.kind == "usage")
    assert usage.locations[0].line is None


@pytest.mark.parametrize(
    "path, value, problem",
    [
        (("callGraph",), [], "callGraph is a list, expected an object"),
        (("usages",), 5, "usages is a int, expected an array"),
        (("apiEndpoints",), {}, "apiEndpoints is a dict, expected an array"),
    ],
)
def test_a_section_of_the_wrong_type_is_not_assessed(path, value, problem):
    report = _report("kosi-resolved-report.json")
    holder = report
    for key in path[:-1]:
        holder = holder[key]
    holder[path[-1]] = value
    result = extract(report, source=SOURCE)
    assert result.status == STATUS_NOT_ASSESSED
    assert result.reason == f"the kosi report is malformed and was not assessed: {problem}"


# ---------------------------------------------------------------------------
# which library a use belongs to
# ---------------------------------------------------------------------------

GSON = "pkg:maven/com.google.code.gson/gson@2.8.5"
GUAVA = "pkg:maven/com.google.guava/guava@29.0-jre"
COMPRESS = "pkg:maven/org.apache.commons/commons-compress@1.20"
FILEUPLOAD = "pkg:maven/commons-fileupload/commons-fileupload@1.4"
LOG4J_API = "pkg:maven/org.apache.logging.log4j/log4j-api@2.14.1"
LOG4J_CORE = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
MAIN = "src/main/kotlin/demo/Main.kt"


def _import(name, purl=None, **fields):
    return {"name": name, "filePath": MAIN, "purl": purl, **fields}


def _use(name, function=None, line=5):
    usage = {
        "name": name,
        "simpleName": name.rsplit(".", 1)[-1],
        "filePath": MAIN,
        "startLine": line,
    }
    return usage if function is None else {**usage, "enclosingFunctionId": function}


def _answers(report, *purls):
    """The reached packages, the packages with a use, and the gaps."""
    report = {"tool": {"name": "kosi"}, "usages": [], **report}
    result = extract(report, source=SOURCE, bom_components=[{"purl": purl} for purl in purls])
    assert result.status == STATUS_COMPLETED
    reached = {p for r in result.records if r.kind in REACHED_COUNTED for p in r.subject.purls}
    used = {p for r in result.records for p in r.subject.purls}
    return reached, used, result.reach_gaps


@pytest.mark.parametrize("purl", [GSON, GSON.replace("2.8.5", "unspecified")])
def test_the_purl_kosi_resolved_comes_before_the_name(purl):
    report = {"imports": [_import("shaded.json.Gson", purl)], "usages": [_use("Gson.toJson")]}
    reached, _used, gaps = _answers(report, GSON, GUAVA)
    assert reached == {GSON}
    assert gaps == {}


@pytest.mark.parametrize("version", ["@2.8.5", "@2.8.6", "@2.9.0", "@unspecified", ""])
def test_the_versions_of_a_library_come_from_the_bom(version):
    """The build can choose another version than its files state."""
    library = GSON.partition("@")[0]
    bom = [f"{library}@2.8.5", f"{library}@2.8.6", GUAVA]
    imported = {"imports": [_import("com.google.gson.Gson", library + version)]}
    missing = "offline resolution could not locate 1 coordinate(s): com.google.code.gson:gson:"
    unread = {
        "diagnostics": [
            {"code": "classpath-partial", "message": missing + (version[1:] or "?")},
        ]
    }
    both = set(bom[:2])
    assert _answers({**imported, "usages": [_use("Gson.toJson")]}, *bom) == (both, both, {})
    assert set(_answers(imported, *bom)[2]) == both
    assert set(_answers(unread, *bom)[2]) == both


@pytest.mark.parametrize("version", ["@2.3.5", "@2.0.0", ""])
def test_both_spellings_of_a_multiplatform_library_keep_every_version(version):
    root = "pkg:maven/io.ktor/ktor-client-core"
    bom = [f"{root}@2.3.4", f"{root}-jvm@2.3.5"]
    for named in (root, f"{root}-jvm"):
        report = {
            "imports": [_import("io.ktor.client.HttpClient", named + version)],
            "usages": [_use("HttpClient")],
        }
        assert _answers(report, *bom)[0] == set(bom)


def test_an_extension_function_is_matched_by_its_own_name():
    imports = [_import("okhttp3.HttpUrl.Companion.toHttpUrlOrNull")]
    report = {"imports": imports, "usages": [_use("s.toHttpUrlOrNull")]}
    assert _answers(report, OKHTTP["purl"])[0] == {OKHTTP["purl"]}


def test_a_nested_type_after_a_receiver_is_not_the_imported_type():
    report = {"imports": [_import("okhttp3.Request", "")], "usages": [_use("Own.Request")]}
    assert _answers(report, OKHTTP["purl"])[0] == set()


def test_a_use_that_spells_the_whole_name_needs_no_import():
    netty = "pkg:maven/io.netty/netty-codec-http@4.1.50.Final"
    handler = "pkg:maven/io.netty/netty-handler@4.1.50.Final"
    report = {"usages": [_use("io.netty.handler.codec.http.DefaultHttpHeaders")]}
    assert _answers(report, netty, handler)[0] == {netty}


@pytest.mark.parametrize("bom", [(COMPRESS,), (COMPRESS, FILEUPLOAD)])
def test_a_match_on_the_group_alone_names_no_library(bom):
    name = "org.apache.commons.fileupload.disk.DiskFileItemFactory"
    report = {"imports": [_import(name)], "usages": [_use("DiskFileItemFactory")]}
    reached, _used, gaps = _answers(report, *bom)
    assert reached == set(bom) - {COMPRESS}
    # Without the library that owns the name in the BOM nothing is claimed.
    assert (COMPRESS in gaps) is (FILEUPLOAD not in bom)


@pytest.mark.parametrize("bom", [(LOG4J_CORE,), (LOG4J_API, LOG4J_CORE)])
def test_libraries_a_name_cannot_tell_apart_are_a_gap(bom):
    name = "org.apache.logging.log4j.LogManager"
    report = {"imports": [_import(name)], "usages": [_use("LogManager.getLogger")]}
    reached, _used, gaps = _answers(report, *bom)
    assert reached == set()
    assert set(gaps) == set(bom)


def test_an_import_without_a_recorded_use_is_a_gap():
    name = "org.apache.commons.compress.archivers.zip.ZipFile"
    reached, used, gaps = _answers({"imports": [_import(name, COMPRESS)]}, COMPRESS, FILEUPLOAD)
    assert (reached, used) == (set(), set())
    assert set(gaps) == {COMPRESS}


def test_the_jvm_variant_kosi_names_is_the_library_of_the_bom():
    root = "pkg:maven/io.ktor/ktor-client-core@2.3.5"
    variant = "pkg:maven/io.ktor/ktor-client-core-jvm@2.3.5"
    for named, listed in ((variant, root), (root, variant)):
        report = {
            "imports": [_import("io.ktor.client.HttpClient", named)],
            "usages": [_use("HttpClient")],
        }
        assert _answers(report, listed)[0] == {listed}


# ---------------------------------------------------------------------------
# uses in functions nothing calls
# ---------------------------------------------------------------------------


def _graph_report(**changes):
    """``main`` is an entry point, and ``unused`` calls gson."""

    def node(name, reached):
        return (
            {"id": name, "name": name, "canonicalName": f"demo.{name}", "external": False},
            {"nodeId": name, "reached": reached, "roots": ["main"] if reached else []},
            {"kind": "function", "canonicalName": f"demo.{name}", "modifiers": []},
        )

    nodes = [node("main", True), node("unused", False)]
    report = {
        "imports": [_import("com.google.gson.Gson", GSON)],
        "usages": [_use("Gson.toJson", "unused")],
        "declarations": [declaration for _node, _reach, declaration in nodes],
        "callGraph": {
            "nodes": [n for n, _reach, _declaration in nodes],
            "edges": [],
            "reachability": [reach for _node, reach, _declaration in nodes],
        },
        "diagnostics": [],
        "stats": {},
    }
    return {**report, **changes}


def test_a_use_in_a_function_nothing_calls_is_a_use_and_no_reach():
    assert _answers(_graph_report(), GSON)[:2] == (set(), {GSON})


def _without_field(report):
    report["usages"] = [_use("Gson.toJson")]


def _called_by_main(report):
    report["usages"].append(_use("unused", "main"))


def _overrides_a_library(report):
    report["declarations"][1].update(modifiers=["override"], overrides=["java.lang.Runnable.run"])


def _annotated(report):
    report["declarations"][1]["annotations"] = [{"name": "Scheduled"}]


def _registers_an_endpoint(report):
    report["apiEndpoints"] = [{"handlerCanonicalName": "demo.unused$lambda0"}]


def _holds_a_lambda_that_runs(report):
    graph = report["callGraph"]
    graph["nodes"].append({"id": "l", "name": "lambda0", "canonicalName": "demo.unused$lambda0"})
    graph["reachability"].append({"nodeId": "l", "reached": True})


def _no_entry_point(report):
    report["callGraph"]["reachability"][0]["reached"] = False


def _missing_library(report):
    report["diagnostics"] = [
        {"code": "classpath-partial", "message": "offline resolution could not locate 1 "}
    ]


def _budget(report):
    report["diagnostics"] = [{"code": "rss-budget", "message": "the budget was exceeded"}]


def _no_graph(report):
    del report["callGraph"]


@pytest.mark.parametrize(
    "change",
    [
        _without_field,
        _called_by_main,
        _overrides_a_library,
        _annotated,
        _registers_an_endpoint,
        _holds_a_lambda_that_runs,
        _no_entry_point,
        _missing_library,
        _budget,
        _no_graph,
    ],
)
def test_a_call_graph_that_cannot_tell_keeps_the_use_as_reach(change):
    report = _graph_report()
    change(report)
    assert _answers(report, GSON)[0] == {GSON}


@pytest.mark.parametrize("caller, reached", [("main", {GSON}), ("unused", set())])
def test_an_edge_to_a_library_function_with_a_purl_is_evidence(caller, reached):
    report = _graph_report(imports=[], usages=[])
    graph = report["callGraph"]
    graph["nodes"].append({"id": "x", "canonicalName": "a.b.C.d", "external": True, "purl": GSON})
    graph["edges"].append({"id": "e", "sourceId": caller, "targetId": "x"})
    assert _answers(report, GSON)[:2] == (reached, {GSON})


@pytest.mark.parametrize("own", [GUAVA, ""])
def test_an_extension_function_also_uses_the_library_whose_type_it_extends(own):
    report = _graph_report(imports=[], usages=[])
    graph = report["callGraph"]
    extension = {"id": "x", "canonicalName": "a.b.d", "external": True, "receiverPurl": GSON}
    graph["nodes"].append(extension | {"purl": own})
    graph["edges"].append({"id": "e", "sourceId": "main", "targetId": "x"})
    assert _answers(report, GSON, GUAVA)[0] == {GSON} | {own} - {""}


@pytest.mark.parametrize(
    "library, expected", [(False, [{"file": "src/Main.kt", "line": 8}]), (True, None)]
)
def test_only_a_call_from_the_project_itself_is_a_direct_use(library, expected):
    report = _graph_report(imports=[], usages=[])
    graph = report["callGraph"]
    graph["nodes"][0].update(external=library, filePath="src/Main.kt")
    graph["nodes"].append({"id": "x", "canonicalName": "a.b.C.d", "external": True, "purl": GSON})
    graph["edges"].append({"id": "e", "sourceId": "main", "targetId": "x", "line": 8})
    report["tool"] = {"name": "kosi"}
    (record,) = extract(report, source=SOURCE, bom_components=[{"purl": GSON}]).records
    assert record.attributes.get("directUses") == expected


# ---------------------------------------------------------------------------
# the library and the kind of a use
# ---------------------------------------------------------------------------

NAMING_KINDS = ("annotation", "type", "property")


def _of(library, name, function="main", kind="call", line=5, column=1):
    """A use as kosi writes it since it names the library of each use."""
    usage = _use(name, function) | {"usageKind": kind}
    usage["position"] = {"filename": MAIN, "line": line, "column": column}
    return usage | ({"libraryPurl": library} if library else {})


@pytest.mark.parametrize("version", ["2.8.5", "9.9"])
def test_the_library_of_the_use_comes_before_import_and_name(version):
    library = GSON.replace("2.8.5", version)
    both = [GSON, GSON.replace("2.8.5", "2.8.6")]
    usages = [_of(library, "com.google.common.collect.Lists.of"), _of(library, "Lists.of")]
    imports = [_import("com.google.common.collect.Lists", GUAVA)]
    reached, _used, gaps = _answers(_graph_report(imports=imports, usages=usages), *both, GUAVA)
    assert reached == set(both)
    # The uses are not those of the import.
    assert set(gaps) == {GUAVA}


def test_an_import_counts_as_used_by_the_uses_of_its_library():
    imports = [_import("com.google.gson.Gson", GSON), _import("com.google.common.Own", GUAVA)]
    usages = [_of(GSON, "Gson.toJson"), _of(GSON, "own.Own")]
    reached, _used, gaps = _answers(_graph_report(imports=imports, usages=usages), GSON, GUAVA)
    assert reached == {GSON}
    assert set(gaps) == {GUAVA}


@pytest.mark.parametrize("library, unused", [(GSON, set()), (GUAVA, {GSON})])
def test_a_star_import_counts_as_used_by_the_uses_of_its_library(library, unused):
    imports = [_import("com.google.gson", GSON, star=True)]
    report = _graph_report(imports=imports, usages=[_of(library, "Gson.toJson", "unused")])
    reached, used, gaps = _answers(report, GSON, GUAVA)
    assert (reached, used, set(gaps)) == (set(), {library}, unused)


@pytest.mark.parametrize("library", [None, "pkg:maven/a/b@1"])
def test_without_a_library_of_the_bom_the_import_decides(library):
    report = _graph_report(usages=[_of(library, "Gson.toJson")])
    assert _answers(report, GSON) == ({GSON}, {GSON}, {})


@pytest.mark.parametrize("kind", NAMING_KINDS)
def test_a_use_that_calls_nothing_is_a_use_with_unknown_reach(kind):
    named = _of(GSON, "Gson", kind=kind)
    reached, used, gaps = _answers(_graph_report(usages=[named]), GSON)
    assert (reached, used, set(gaps)) == (set(), {GSON}, {GSON})
    assert "annotation, a type or a property" in gaps[GSON]
    # Outside every function kosi cannot tell either.
    named = _of(GSON, "Gson", None, kind)
    assert set(_answers(_graph_report(usages=[named]), GSON)[2]) == {GSON}
    called = [named, _of(GSON, "Gson.toJson")]
    assert _answers(_graph_report(usages=called), GSON) == ({GSON}, {GSON}, {})


@pytest.mark.parametrize("kind", NAMING_KINDS)
def test_uses_of_every_kind_in_functions_nothing_calls_are_no_gap(kind):
    dead = [_of(GSON, "Gson", "unused", kind), _of(GSON, "Gson.toJson", "unused")]
    assert _answers(_graph_report(usages=dead), GSON) == (set(), {GSON}, {})
    live = [*dead, _of(GSON, "Gson", "main", kind)]
    assert set(_answers(_graph_report(usages=live), GSON)[2]) == {GSON}


def test_a_name_that_calls_nothing_runs_no_function_of_that_name():
    usages = [_of(GSON, "Gson.toJson", "unused"), _of(GUAVA, "a.unused", "main", "property")]
    assert _answers(_graph_report(usages=usages), GSON, GUAVA)[0] == set()


def test_a_use_and_an_edge_at_one_place_are_one_direct_use():
    report = _graph_report(usages=[_of(GSON, "Gson.toJson"), _of(GSON, "Gson", kind="type")])
    graph = report["callGraph"]
    graph["nodes"][0]["filePath"] = MAIN
    graph["nodes"].append({"id": "x", "canonicalName": "a.b.C.d", "external": True, "purl": GSON})
    graph["edges"].append({"id": "e", "sourceId": "main", "targetId": "x", "line": 5})
    report["tool"] = {"name": "kosi"}
    records = extract(report, source=SOURCE, bom_components=[{"purl": GSON}]).records
    assert sorted(r.kind for r in records) == ["callstack", "reached-flow", "usage"]
    uses = _DirectUses(set(), {})
    for record in records:
        uses.add(record)
    assert uses.finish(True) == {GSON: 1}


# ---------------------------------------------------------------------------
# the library that serves a route
# ---------------------------------------------------------------------------

SPRING_WEB = "pkg:maven/org.springframework/spring-web@5.3.0"
SPRING_CONTEXT = "pkg:maven/org.springframework/spring-context@5.3.0"
VALIDATION = "pkg:maven/jakarta.validation/jakarta.validation-api@3.0.2"
BINDING = "org.springframework.web.bind.annotation"


def _at(line, column=1):
    return {"filename": MAIN, "line": line, "column": column}


def _route_report(on_handler=(), on_class=(), imports=(), **endpoint):
    """A handler ``demo.Api.get`` with annotations given as pairs of a library
    and a name. The first ones stand on the function, the others on its class."""
    lines = [(10, "demo.Api", on_class), (20, "demo.Api.get", on_handler)]
    declarations, usages = [], []
    for line, name, annotations in lines:
        places = [_at(line - 1, column) for column in range(1, len(annotations) + 1)]
        declarations.append(
            {
                "canonicalName": name,
                "filePath": MAIN,
                "position": _at(line),
                "annotations": [
                    {"name": short, "position": at}
                    for (_lib, short), at in zip(annotations, places)
                ],
            }
        )
        for (library, short), at in zip(annotations, places):
            usages.append(_of(library, short, None, "annotation", at["line"], at["column"]))
    route = {
        "framework": "spring-mvc",
        "foundBy": "annotation",
        "handlerCanonicalName": "demo.Api.get",
        "position": _at(20),
    }
    return {
        "imports": [_import(name) for name in imports],
        "usages": usages,
        "declarations": declarations,
        "apiEndpoints": [route | endpoint],
    }


BOM = (SPRING_WEB, SPRING_CONTEXT, VALIDATION)


def _entry_point(report):
    report = {"tool": {"name": "kosi"}, **report}
    result = extract(report, source=SOURCE, bom_components=[{"purl": purl} for purl in BOM])
    (record,) = [r for r in result.records if r.kind == "entry-point"]
    return record


@pytest.mark.parametrize(
    "imports",
    [[f"{BINDING}.GetMapping"], []],
)
def test_the_library_whose_annotation_routes_is_reached_and_serves(imports):
    name = "GetMapping" if imports else f"{BINDING}.GetMapping"
    others = [(VALIDATION, "Valid"), (SPRING_CONTEXT, "Transactional")]
    imports = [*imports, "jakarta.validation.Valid", "org.springframework.stereotype.Controller"]
    report = _route_report(
        [(SPRING_WEB, name), *others], [(SPRING_CONTEXT, "Controller")], imports
    )
    record = _entry_point(report)
    assert record.subject.purls == [SPRING_WEB]
    assert record.attributes["servicePurls"] == [SPRING_WEB]
    reached, _used, gaps = _answers(report, *BOM)
    assert reached == {SPRING_WEB}
    # The others are used, and nothing says that their code runs.
    assert {SPRING_CONTEXT, VALIDATION} <= set(gaps)


def test_a_star_import_can_name_the_routing_annotation():
    report = _route_report([(SPRING_WEB, "GetMapping")])
    report["imports"] = [_import(BINDING, SPRING_WEB, star=True)]
    assert _entry_point(report).subject.purls == [SPRING_WEB]


def test_the_annotation_of_the_class_can_route():
    report = _route_report(
        on_class=[(SPRING_WEB, "WebServlet")],
        imports=["jakarta.servlet.annotation.WebServlet"],
        framework="servlet",
    )
    assert _entry_point(report).subject.purls == [SPRING_WEB]


def test_a_handler_takes_the_mapping_of_the_member_it_overrides():
    mapping = [(SPRING_WEB, "GetMapping")]
    report = _route_report(mapping, imports=[f"{BINDING}.GetMapping"])
    implementation = {
        "canonicalName": "demo.Impl.get",
        "filePath": "src/Impl.kt",
        "overrides": ["demo.Api.get"],
    }
    report["declarations"].append(implementation)
    report["apiEndpoints"][0].update(handlerCanonicalName="demo.Impl.get", position={})
    assert _entry_point(report).subject.purls == [SPRING_WEB]


def _of_another_package(report):
    report["imports"] = [_import("own.GetMapping")]


def _on_another_function(report):
    report["declarations"][1]["canonicalName"] = "demo.Api.other"


def _on_an_overload(report):
    report["declarations"].append(
        {"canonicalName": "demo.Api.get", "filePath": MAIN, "position": _at(30)}
    )
    report["apiEndpoints"][0]["position"] = _at(30)


def _of_another_framework(report):
    report["apiEndpoints"][0]["framework"] = "micronaut"


def _registered_in_code(report):
    report["apiEndpoints"][0]["foundBy"] = "dsl"


def _without_a_handler(report):
    report["apiEndpoints"][0]["handlerCanonicalName"] = ""


def _without_a_library(report):
    del report["usages"][0]["libraryPurl"]


@pytest.mark.parametrize(
    "change",
    [
        _of_another_package,
        _on_another_function,
        _on_an_overload,
        _of_another_framework,
        _registered_in_code,
        _without_a_handler,
        _without_a_library,
    ],
)
def test_without_a_known_routing_annotation_the_route_names_no_library(change):
    report = _route_report([(SPRING_WEB, "GetMapping")], imports=[f"{BINDING}.GetMapping"])
    assert _entry_point(report).subject.purls == [SPRING_WEB]
    change(report)
    record = _entry_point(report)
    assert record.subject.purls == []
    assert "servicePurls" not in record.attributes


# ---------------------------------------------------------------------------
# libraries kosi could not follow
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("entries, unread", [(12, {GSON}), (0, {GSON, GUAVA})])
def test_a_library_kosi_did_not_find_is_a_gap(entries, unread):
    message = (
        "offline resolution could not locate 2 coordinate(s): com.google.code.gson:gson:?, "
        "a:b:1; calls into them resolve as unresolved"
    )
    report = {
        "diagnostics": [{"code": "classpath-partial", "message": message}],
        "stats": {"classpath": {"entries": entries}},
    }
    assert set(_answers(report, GSON, GUAVA)[2]) == unread


@pytest.mark.parametrize("analysed, unread", [(3, {GSON}), (9, set())])
def test_a_budget_that_left_functions_out_is_a_gap(analysed, unread):
    message = f"the budget was exceeded; {analysed} of 9 workspace function(s) analysed"
    report = {"diagnostics": [{"code": "rss-budget", "message": message}]}
    assert set(_answers(report, GSON)[2]) == unread
