"""Tests for the Go modules that are not in the build golem analyzed."""

import json
from dataclasses import replace
from typing import Any, Dict

import pytest

from analysis_lib.evidence import EvidencePathNode, EvidenceProducer
from analysis_lib.evidence.adapters import build_record
from analysis_lib.evidence.adapters.golem import extract
from analysis_lib.findings.exploitability import (
    ExploitabilityInputs,
    PackageEvidence,
    annotate_exploitability,
    exploitability_for,
    load_rules,
)
from analysis_lib.findings.model import Exploitability
from analysis_lib.findings.reach_scope import ReachScope
from analysis_lib.findings.schemas import schema_text
from analysis_lib.go_build import (
    MAX_MODULES,
    GoBuild,
    build_label,
    build_sentence,
    build_targets,
    missing_code,
    modules_in_build,
    not_in_build,
    read_build,
)
from analysis_lib.vex.status import vex_status

USED = "pkg:golang/github.com/spf13/cobra@v1.10.0"
ABSENT = "pkg:golang/github.com/containerd/containerd/v2@v2.3.5"
OTHER = "pkg:golang/github.com/other/used@v1.0.0"
GO_MOD = [{"name": "internal:SrcFile", "value": "go.mod"}]


def _module(purl, **fields):
    path, _, version = purl.removeprefix("pkg:golang/").rpartition("@")
    return {"path": path, "version": version, "purl": purl, **fields}


def _report(modules=(USED,), complete=True, goos="linux", goarch="amd64"):
    runtime = {"targetGoos": goos, "targetGoarch": goarch}
    if complete is not None:
        runtime["modulesComplete"] = complete
    listed = [_module(m) if isinstance(m, str) else m for m in modules]
    return {"tool": {"name": "golem"}, "runtime": runtime, "modules": listed, "callGraph": {}}


def _bom(*components, **fields):
    listed = [{"purl": c, "properties": GO_MOD} if isinstance(c, str) else c for c in components]
    return {"bomFormat": "CycloneDX", "components": listed, **fields}


def _absent(document, *reports):
    """The answer for one project with one or more reports about it."""
    builds = [replace(b, bom_files=("bom.json",)) for b in map(read_build, reports or [_report()])]
    return not_in_build(builds, [("bom.json", document)])


def test_a_module_the_complete_report_does_not_list_is_not_in_the_build():
    assert _absent(_bom(USED, ABSENT)) == {ABSENT: ["linux/amd64"]}


@pytest.mark.parametrize("complete", [None, False, "true", 1])
def test_a_report_that_does_not_say_it_is_complete_proves_nothing(complete):
    assert _absent(_bom(ABSENT), _report(complete=complete)) == {}


@pytest.mark.parametrize(
    "modules",
    [
        [],
        [USED, "text"],
        [USED, {"version": "v1"}],
        [USED, {"path": 7}],
        [USED, {"path": "x" * 5000}],
    ],
)
def test_a_module_list_that_cannot_be_read_in_full_proves_nothing(modules):
    report = _report()
    report["modules"] = [_module(m) if m == USED else m for m in modules]
    assert _absent(_bom(ABSENT), report) == {}


def test_a_module_list_that_is_too_long_proves_nothing():
    report = _report()
    report["modules"] = [{"path": "github.com/a/b"}] * (MAX_MODULES + 1)
    assert not read_build(report).complete


@pytest.mark.parametrize(
    "module, component",
    [
        ("pkg:golang/github.com/spf13/cobra@v1.10.0", "pkg:golang/github.com/spf13/cobra@v1.9.0"),
        ("pkg:golang/github.com/Masterminds/semver@v1.5.0", "pkg:golang/github.com/masterminds/semver@v1.5.0"),
        (
            "pkg:golang/github.com/docker/docker@v28.0.0+incompatible",
            "pkg:golang/github.com/docker/docker@v28.0.0%2Bincompatible",
        ),
        ("pkg:golang/github.com/foo/bar/v2@v2.1.0", "pkg:golang/github.com/foo/bar@v2.1.0"),
        ("pkg:golang/gopkg.in/yaml.v3@v3.0.1", "pkg:golang/gopkg.in/yaml@v3.0.1"),
        ("pkg:golang/github.com/foo/bar@v1.0.0", "pkg:golang/github.com/foo/bar@v1.0.0?type=module#pkg/x"),
    ],
)  # fmt: skip
def test_spellings_of_one_module_are_the_same_module(module, component):
    assert _absent(_bom(component), _report([module])) == {}


def test_another_major_version_is_another_module():
    v1 = "pkg:golang/github.com/foo/bar@v1.4.0"
    assert _absent(_bom(v1), _report(["pkg:golang/github.com/foo/bar/v2@v2.1.0"])) == {
        v1: ["linux/amd64"]
    }


def test_a_replaced_module_is_there_under_both_names():
    fork = "pkg:golang/github.com/fork/lib@v1.0.1"
    original = "pkg:golang/github.com/original/lib@v1.0.0"
    report = _report([_module(original, replace=_module(fork))])
    assert _absent(_bom(original, fork), report) == {}


def test_a_package_of_a_module_in_the_build_is_told_from_a_module_below_it():
    nested = "pkg:golang/go.opentelemetry.io/otel/exporters/otlp/otlptrace@v1.44.0"
    report = _report(["pkg:golang/go.opentelemetry.io/otel@v1.44.0"])
    assert _absent(_bom(nested), report) == {nested: ["linux/amd64"]}
    # No file declares this one as a module, so it can be a package of otel.
    assert _absent(_bom({"purl": nested}), report) == {}


@pytest.mark.parametrize(
    "purl",
    [
        "pkg:golang/stdlib@1.26.1",
        "pkg:golang/std@1.26.1",
        "pkg:golang/toolchain@go1.26.1",
        "pkg:golang/net/http@1.26.1",
        "pkg:npm/lodash@4.17.20",
    ],
)
def test_the_go_distribution_and_other_ecosystems_are_never_named(purl):
    assert _absent(_bom(purl)) == {}


def test_the_scanned_project_is_never_named():
    assert _absent(_bom(ABSENT, metadata={"component": {"purl": ABSENT}})) == {}


@pytest.mark.parametrize(
    "document",
    [
        _bom(ABSENT, metadata={"lifecycles": [{"phase": "post-build"}]}),
        _bom(
            {
                "purl": ABSENT,
                "properties": [{"name": "cdx:npm:bundledIn", "value": "pkg:npm/tool@1.0.0"}],
            }
        ),
        _bom(
            {
                "purl": ABSENT,
                "evidence": {"identity": [{"methods": [{"technique": "binary-analysis"}]}]},
            }
        ),
    ],
    ids=["post-build BOM", "npm package", "binary"],
)
@pytest.mark.parametrize("last", [True, False])
def test_a_document_that_shows_the_module_in_something_built_wins(document, last):
    builds = [GoBuild({"github.com/a/b": {"v1"}}, True, "linux/amd64", ("a", "b"))]
    documents = [("a", _bom(ABSENT)), ("b", document)]
    assert not_in_build(builds, documents if last else documents[::-1]) == {}


def _project(name, *modules, complete=True, target="linux/amd64"):
    held = {m.removeprefix("pkg:golang/").rpartition("@")[0]: {"v1"} for m in modules}
    return GoBuild(held, complete, target, (name,))


def test_several_projects():
    documents = [("a", _bom(ABSENT)), ("b", _bom(OTHER))]
    # The project that does not list the module need not have answered.
    builds = [_project("a", USED), _project("b", complete=False)]
    assert not_in_build(builds, documents) == {ABSENT: ["linux/amd64"]}
    # A build of any project that holds it does.
    assert not_in_build([_project("a", USED), _project("b", ABSENT, OTHER)], documents) == {}
    # Every project that lists it has to have answered.
    both = [("a", _bom(ABSENT)), ("b", _bom(ABSENT))]
    assert not_in_build([_project("a", USED), _project("b", complete=False)], both) == {}
    assert not_in_build([_project("a", USED)], both) == {}
    assert not_in_build(
        [_project("a", USED), _project("b", USED, target="windows/amd64")], both
    ) == {ABSENT: ["linux/amd64", "windows/amd64"]}


def test_two_builds_of_one_project_must_both_lack_the_module():
    windows = _report([USED, ABSENT], goos="windows")
    assert _absent(_bom(ABSENT), _report(), windows) == {}
    assert _absent(_bom(ABSENT), _report(), _report(goos="darwin", goarch="arm64")) == {
        ABSENT: ["darwin/arm64", "linux/amd64"]
    }
    assert _absent(_bom(ABSENT), _report(), _report(goos="windows", complete=False)) == {}


def test_a_build_nobody_linked_to_a_document_covers_none():
    assert not_in_build([read_build(_report())], [("bom.json", _bom(ABSENT))]) == {}


@pytest.mark.parametrize("goos", [None, 3, "<b>linux</b>", "x" * 40])
def test_a_platform_of_another_form_is_left_out(goos):
    assert _absent(_bom(ABSENT), _report(goos=goos)) == {ABSENT: []}


@pytest.mark.parametrize(
    "document", [None, [], {}, {"components": 3}, {"metadata": 1, "components": [1, {"purl": 2}]}]
)
def test_a_malformed_document_is_ignored(document):
    assert _absent(document) == {}


def _cgo(imports=None, enabled=False, **fields):
    report = _report(**fields)
    report["runtime"]["cgoEnabled"] = enabled
    if imports is not None:
        report["runtime"]["cgoOnlyImports"] = imports
    return report


@pytest.mark.parametrize(
    "component, path",
    [
        ("pkg:golang/github.com/datadog/zstd@v1.5.7", "github.com/DataDog/zstd"),
        ("pkg:golang/github.com/DataDog/zstd@v1.5.7", "github.com/datadog/zstd/sub/pkg"),
        ("pkg:golang/github.com/foo/bar/v2@v2.1.0", "github.com/foo/bar/v2/x"),
        ("pkg:golang/gopkg.in/yaml@v3.0.1", "gopkg.in/yaml.v3"),
    ],
)
def test_a_module_that_only_cgo_files_import_is_not_called_absent(component, path):
    # The other imports sort around the one that matters.
    imports = ["github.com/zz/last", path, "a.org/first", f"{path}-other"]
    document = _bom(component, ABSENT)
    assert _absent(document, _cgo(imports)) == {ABSENT: ["linux/amd64, without cgo"]}
    # One report that names the import is enough.
    assert component not in _absent(document, _report(), _cgo(imports))


def test_a_cgo_import_matches_only_at_a_path_separator():
    zstd = "pkg:golang/github.com/datadog/zstd@v1.5.7"
    imports = ["github.com/datadog/zstd-other/x", "github.com/datadog/zstdx", "github.com/datadog"]
    assert _absent(_bom(zstd), _cgo(imports)) == {zstd: ["linux/amd64, without cgo"]}


@pytest.mark.parametrize("imports", ["text", {}, [3], [""], ["x" * 5000], ["a.b/c"] * 100_001])
def test_a_cgo_list_that_cannot_be_read_in_full_proves_nothing(imports):
    assert _absent(_bom(ABSENT), _cgo(imports)) == {}


@pytest.mark.parametrize(
    "enabled, goos, target",
    [
        (False, "linux", ["linux/amd64, without cgo"]),
        (True, "linux", ["linux/amd64"]),
        (None, "linux", ["linux/amd64"]),
        ("false", "linux", ["linux/amd64"]),
        (False, None, ["without cgo"]),
    ],
)
def test_the_label_says_when_the_build_was_loaded_without_cgo(enabled, goos, target):
    named = _absent(_bom(ABSENT), _cgo(enabled=enabled, goos=goos))[ABSENT]
    assert named == target
    assert build_label(_finding(named)) == f"not in this build ({target[0]})"


def test_the_label_keeps_several_builds_apart():
    finding = _finding(["darwin/arm64", "linux/amd64, without cgo"])
    assert build_label(finding) == "not in this build (darwin/arm64; linux/amd64, without cgo)"


# --- the finding ----------------------------------------------------------------------


def _grade(records=(), component=None, **scope):
    components: Any = _bom(component or ABSENT, USED)["components"]
    result = extract(_report(), source="golem.json", bom_components=components)
    assert result.status == "completed" and result.go_builds[0].complete
    absent = {ABSENT.lower(): ["linux/amd64"]}
    given: Dict[str, Any] = {
        "analyzers": ["golem"],
        "succeeded": True,
        "reached_by": {"golem": {USED}},
    }
    given.update(scope)
    inputs = ExploitabilityInputs(
        rules=load_rules(),
        scope=ReachScope(not_in_build=absent, **given),
        bom_components=components,
        records=records,
    )
    entry = {"id": "CVE-2026-1", "affects": [{"ref": ABSENT}, {"ref": USED}]}
    graded = annotate_exploitability([entry], inputs)
    return graded[("CVE-2026-1", ABSENT)], graded[("CVE-2026-1", USED)]


def test_the_finding_reads_unlikely_and_names_the_build():
    absent, used = _grade()
    assert absent.axes.to_dict() == {
        "presence": "unlikely",
        "reach": "unlikely",
        "exposure": "not_assessed",
        "barrier": "not_assessed",
    }
    assert (absent.grade, absent.rule) == ("low", "not-shipped")
    assert absent.not_in_build == ["linux/amd64"] and absent.witness is None
    assert absent.sources == {"presence": ["vdb", "cdxgen", "golem"], "reach": ["golem"]}
    assert Exploitability.from_dict(absent.to_dict()) == absent
    assert used.axes.reach == "likely" and "not_in_build" not in used.to_dict()


def test_the_answer_does_not_need_a_reached_package():
    assert _grade(reached_by={"golem": set()})[0].axes.reach == "unlikely"


@pytest.mark.parametrize(
    "scope",
    [
        {"reached_by": {"golem": {ABSENT}}},
        {"analyzers": ["golem", "atom"], "reached_by": {"golem": {USED}, "atom": {ABSENT}}},
        {"reached": {ABSENT}},
    ],
    ids=["golem", "an analyzer that covers no Go", "the engine"],
)
def test_a_reached_module_is_not_absent(scope):
    assert _grade(**scope)[0].not_in_build is None


def test_a_recorded_use_shows_that_the_module_is_there():
    record = build_record(
        source="sbom.json",
        producer=EvidenceProducer("cdxgen", "14", "1"),
        kind="callstack",
        discriminator="1",
        purls=(ABSENT,),
        path=(EvidencePathNode(file="main.go", line=1),),
    )
    absent, _ = _grade(records=[record])
    assert absent.not_in_build is None and absent.axes.presence == "proven"


def _finding(targets=("linux/amd64",)):
    return {
        "id": "dsf1:" + "a" * 64,
        "category": "vulnerability",
        "components": [ABSENT],
        "exploitability": {
            "axes": {
                "presence": "unlikely",
                "reach": "unlikely",
                "exposure": "not_assessed",
                "barrier": "not_assessed",
            },
            "grade": "low",
            "not_in_build": list(targets),
        },
    }


def test_the_vex_state_stays_in_triage_and_says_why():
    status = vex_status(_finding(), None)
    assert status.cyclonedx["state"] == "in_triage"
    assert "justification" not in status.cyclonedx
    assert "the Go module is not in this build (linux/amd64)" in status.cyclonedx["detail"]


def test_the_label_repeats_only_platform_names():
    assert build_label(_finding()) == "not in this build (linux/amd64)"
    assert build_label(_finding([])) == "not in this build"
    hostile = _finding(["<script>/x", 3, "linux/amd64\n", "linux/amd64"])
    assert build_targets(hostile) == ["linux/amd64"]
    assert "golem loaded (linux/amd64)." in build_sentence(hostile)
    for other in (None, {}, {"exploitability": []}, {"exploitability": {"not_in_build": "x"}}):
        assert build_label(other) == build_sentence(other) == ""


def test_the_schema_accepts_only_platform_names():
    import jsonschema

    field = json.loads(schema_text("depscan-finding.schema.json"))["$defs"]["exploitability"][
        "properties"
    ]
    check = jsonschema.Draft202012Validator(field["not_in_build"])
    assert check.is_valid([]) and check.is_valid(
        ["linux/amd64, without cgo", "darwin/arm64", "without cgo"]
    )
    assert not check.is_valid(["<b>/x"]) and not check.is_valid("linux/amd64")


# --- a report that lacks code ---------------------------------------------------


@pytest.mark.parametrize("kind", ["recurse", "workspace", "load", "missing-module"])
def test_a_report_without_one_of_the_modules_proves_nothing(kind):
    report = {**_report(), "diagnostics": [{"kind": kind, "message": "text"}]}
    assert _absent(_bom(ABSENT), report) == {}
    assert missing_code(report) == "golem did not analyze every module of the project"


def test_an_error_in_a_package_leaves_the_module_list_of_one_module_whole():
    report = {**_report(), "diagnostics": [{"kind": "package", "message": "undefined: x"}]}
    assert _absent(_bom(ABSENT), report)
    assert "errors in the code" in missing_code(report)
    # A joined report says it is complete when one of the modules is.
    report["rootModules"] = [{"path": "example.com/a"}, {"path": "example.com/b"}]
    assert _absent(_bom(ABSENT), report) == {}


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"diagnostics": None},
        {"diagnostics": "text"},
        {"diagnostics": ["text", {"kind": ["recurse"]}, {"kind": "memsafe"}]},
        {"dataFlow": {"diagnostics": [{"kind": "seam"}, {"kind": "dataflow-budget"}]}},
        {"callGraph": {"diagnostics": [{"kind": "callgraph"}], "nodes": [{"id": "a"}]}},
    ],
)
def test_other_diagnostics_do_not_mean_missing_code(fields):
    report = {**_report(), **fields}
    assert missing_code(report) == "" and _absent(_bom(ABSENT), report)


def test_a_report_without_a_call_graph_lacks_code():
    report = {**_report(), "callGraph": {"diagnostics": [{"kind": "callgraph"}]}}
    assert missing_code(report) == "golem could not build a call graph"


@pytest.mark.parametrize("kind, reach", [("recurse", "not_assessed"), ("memsafe", "unknown")])
def test_a_library_without_evidence_may_be_used_in_the_missing_code(kind, reach):
    report = {**_report(), "diagnostics": [{"kind": kind, "message": "text"}]}
    components = [{"purl": USED}, {"purl": OTHER}]
    result = extract(report, source="semantics.slices.json", bom_components=components)
    scope = ReachScope(
        analyzers=["golem"], succeeded=True, reached_by={"golem": {USED}}, gaps=result.reach_gaps
    )
    graded = {
        purl: exploitability_for(PackageEvidence(ref=purl, scope=scope), load_rules())
        for purl in (USED, OTHER)
    }
    assert graded[USED].axes.reach == "likely" and graded[USED].reach_not_assessed is None
    assert graded[OTHER].axes.reach == reach
    assert graded[OTHER].reach_not_assessed == (
        "golem did not analyze every module of the project" if kind == "recurse" else None
    )


def _presence(report, ref, scope_name="optional"):
    build = read_build(report)
    absent = not_in_build([replace(build, bom_files=("bom.json",))], [("bom.json", _bom(ref))])
    scope = ReachScope(
        analyzers=["golem"],
        succeeded=True,
        reached_by={"golem": {OTHER}},
        not_in_build=absent,
        built=modules_in_build([build]),
    )
    component = {"purl": ref, "scope": scope_name}
    evidence = PackageEvidence(ref=ref, scope=scope, bom_components=[component])
    graded = exploitability_for(evidence, load_rules())
    return graded.axes.presence, (graded.sources or {}).get("presence"), graded.not_in_build


def _shipped(modules, tests: Any = False):
    report = _report(modules)
    report["runtime"]["tests"] = tests
    return report


def test_a_module_golem_lists_in_the_build_is_present_whatever_its_scope():
    """cdxgen scopes every module optional that go.mod marks as indirect."""
    proven = ("proven", ["vdb", "cdxgen", "golem"], None)
    assert _presence(_shipped([USED]), USED) == proven
    assert _presence(_shipped([USED]), USED, "excluded") == proven


def test_a_module_that_is_not_in_the_build_stays_unlikely():
    assert _presence(_shipped([USED]), ABSENT)[::2] == ("unlikely", ["linux/amd64"])


@pytest.mark.parametrize(
    "report",
    [
        # A module of the tests is listed too, or golem does not say.
        _shipped([USED], tests=True),
        _shipped([USED], tests=None),
        {**_shipped([USED]), "diagnostics": [{"kind": "load"}]},
        # Another version, and a module whose code another one replaces.
        _shipped([USED.rpartition("@")[0] + "@v9.9.9"]),
        _shipped([_module(USED, replace=_module("pkg:golang/github.com/fork/lib@v1.0.1"))]),
    ],
)
def test_a_list_that_does_not_prove_the_module_leaves_the_scope_to_decide(report):
    assert _presence(report, USED)[0] == "unlikely"
