"""``depscan why``: one subject of a saved scan, explained from the scan
directory, in text, Markdown and JSON.

The scans are written by the fixture builder, which states every fact a test
depends on: which unit declares which package, which record reaches it, what
the decisions file decided. The JSON of each subject is validated against its
published schema, and the three views are compared with each other.
"""

import copy
import json
import re
import shutil
import sys
from pathlib import Path

import pytest

from analysis_lib.findings import handles
from analysis_lib.findings.schemas import validate
from depscan import api, cli
from depscan.lib import why, why_render

from test.scan_fixtures import (
    BABEL,
    DEBUG,
    EXPRESS,
    EXPRESS_ADVISORY,
    LODASH,
    LODASH_ADVISORY,
    RUSTIX,
    RUSTIX_ADVISORY,
    SEMVER,
    SEMVER_ADVISORY,
    Dep,
    Project,
    ScanFixture,
    evidence_record,
    workspace_scan,
)

OLD_SCAN = Path(__file__).parent / "data" / "scan-directory"
ID = re.compile(r"(?:dsf1:[0-9a-f]{64}|ev-[0-9a-f]{16}(?:-\d+)?|cmp-[0-9a-f]{12}|sc-[0-9a-f]{12})")


@pytest.fixture(scope="module")
def workspace(tmp_path_factory):
    return api.load_scan(str(workspace_scan(tmp_path_factory.mktemp("why") / "scan")))


def _id_of(scan, rule):
    return next(f["id"] for f in scan.findings if f["rule"] == rule)


def _why(scan, subject, **kwargs):
    document = api.why(scan, subject, **kwargs)
    validate("depscan-why", document)
    return document


def _ids(text):
    return set(ID.findall(text))


def _json_ids(value, found=None):
    found = set() if found is None else found
    if isinstance(value, str):
        found |= _ids(value)
    elif isinstance(value, dict):
        for item in value.values():
            _json_ids(item, found)
    elif isinstance(value, list):
        for item in value:
            _json_ids(item, found)
    return found


def _views_agree(document):
    """The text and the Markdown say the same, and neither names an id the
    JSON does not hold."""
    text = why_render.render_text(document)
    markdown = why_render.render_markdown(document)
    assert _ids(text) == _ids(markdown)
    assert _ids(text) <= _json_ids(document)
    return text, markdown


# --- a finding -----------------------------------------------------------------


def test_a_reached_finding_names_its_rule_its_axes_and_the_witness_path(workspace):
    document = _why(workspace, LODASH_ADVISORY)
    assert document["kind"] == "finding"
    assert document["subject"]["handle"] == _id_of(workspace, LODASH_ADVISORY)
    assert document["scan"] == workspace.handle
    # The grade and the table row that set it, from the bundled table. The
    # three crypto rows and the three memory-safety rows sit above it, so
    # the row's position is the seventh.
    assert document["grade"]["value"] == "high"
    rule = document["grade"]["rule"]
    assert (rule["id"], rule["kind"], rule["position"]) == ("anonymous-route-reached", "table", 7)
    assert rule["match"]["exposure"] == ["likely", "proven"]
    # Each axis carries its value and the records behind it.
    axes = document["axes"]
    assert [axes[a]["value"] for a in ("presence", "reach", "exposure", "barrier")] == [
        "proven",
        "likely",
        "not_assessed",
        "not_assessed",
    ]
    presence = axes["presence"]["evidence"]
    reach = axes["reach"]["evidence"]
    assert [i["producer"] for i in reach["items"]] == ["atom"]
    # Presence rests on the BOM producer's occurrence and, because atom
    # reached the package, on atom's record as well: a reach proves presence.
    assert presence["total"] == 2
    assert (presence["items"][0]["file"], presence["items"][0]["line"]) == ("app/src/index.js", 3)
    assert presence["items"][1]["id"] == reach["items"][0]["id"]
    assert axes["presence"]["sources"] == ["vdb", "cdxgen", "atom"]
    witness = axes["reach"]["witness"]
    assert witness["id"] == reach["items"][0]["id"]
    assert [(f["file"], f["line"], f["symbol"]) for f in witness["path"]["items"]] == [
        ("app/src/routes.js", 12, "handler"),
        ("app/src/util.js", 40, "merge"),
        ("lodash/template.js", 7, "template"),
    ]
    # The axes nothing assessed say why, and the reason is in notAssessed.
    assert "NuGet" in axes["exposure"]["notAssessed"]
    assert any(item["fact"] == "the exposure axis" for item in document["notAssessed"])
    # The advisory with its affected range and its alias.
    advisory = document["advisory"]
    assert advisory["id"] == LODASH_ADVISORY and advisory["aliases"] == ["GHSA-35jh-r3h4-6jhm"]
    assert {"range": "vers:npm/<4.17.21", "status": "affected"} in advisory["affected"]
    assert document["fix"]["fixedVersions"] == ["4.17.21"]
    # The gate entry that matched it, and no triage.
    assert [(m["id"], m["status"]) for m in document["gate"]["matched"]] == [
        ("no-reached-high", "fail")
    ]
    assert document["triage"]["state"] is None and document["triage"]["pendingProposals"] == []
    assert document["baseline"]["state"] is None
    # It lives in both units that declare lodash.
    assert document["lives"]["units"] == ["app", "lib"]
    declared = document["declaredBy"][0]["declarations"]
    assert declared["total"] == 2
    assert {d["unit"]: d["declaredIn"] for d in declared["items"]} == {
        "app": ["app/package-lock.json"],
        "lib": ["lib/package-lock.json"],
    }
    assert all(d["direct"] is True and d["phases"] == ["pre-build"] for d in declared["items"])
    _views_agree(document)


NUGET = "pkg:nuget/Newtonsoft.Json@12.0.1"

#: Records that set no axis of a package finding, and the control: records
#: that do, one for each way a confidence can be stated or left out.
UNCOUNTED = [("positive", "Low"), ("positive", " LOW\n"), ("negative", "High"), ("negative", None)]
COUNTED = [("positive", "Medium"), ("positive", "High"), ("positive", None)]


def _reach_records_scan(tmp_path, kind):
    """A NuGet package with one occurrence at Low confidence and one ``kind``
    record of dosai for each entry of UNCOUNTED and COUNTED. Returns the scan,
    the occurrence's id and the ids of the two groups."""
    fixture = ScanFixture(tmp_path / "scan")
    project = fixture.project(
        Project(unit=None, project_type="dotnet", token="app", root="app", components=[Dep(NUGET)])
    )
    source = fixture.slices_rel(project)
    occurrence = fixture.record(
        evidence_record("occurrence", [NUGET], "A.cs", 1, source=source, confidence="Low")
    )
    groups = [
        [
            fixture.record(
                evidence_record(
                    kind,
                    [NUGET],
                    f"{name}.cs",
                    line,
                    producer="dosai",
                    source=source,
                    polarity=polarity,
                    confidence=confidence,
                )
            ).id
            for line, (polarity, confidence) in enumerate(entries, start=1)
        ]
        for name, entries in (("B", UNCOUNTED), ("C", COUNTED))
    ]
    fixture.advisory("CVE-2024-21907", NUGET)
    fixture.grade(
        "CVE-2024-21907",
        NUGET,
        axes={"presence": "proven", "reach": "likely", "exposure": "likely"},
        sources={
            "presence": ["vdb", "cdxgen", "dosai"],
            "reach": ["dosai"],
            "exposure": ["dosai"],
        },
    )
    return api.load_scan(str(fixture.write())), occurrence.id, groups[0], groups[1]


@pytest.mark.parametrize("limit", [10, 1])
def test_the_evidence_of_an_axis_leaves_out_the_records_that_do_not_count(tmp_path, limit):
    """A negative or Low confidence reached flow sets neither presence, reach
    nor exposure, so none is listed or counted behind them, also when the list
    is cut. An occurrence proves presence at any confidence."""
    scan, occurrence, _uncounted, counted = _reach_records_scan(tmp_path, "reached-flow")
    axes = _why(scan, "CVE-2024-21907", limit=limit)["axes"]
    for axis, expected in (
        ("presence", [occurrence, *counted]),
        ("reach", counted),
        ("exposure", counted),
    ):
        evidence = axes[axis]["evidence"]
        assert evidence["total"] == len(expected), axis
        assert [item["id"] for item in evidence["items"]] == expected[:limit], axis
        assert "only when positive and not of Low confidence" in evidence["from"], axis


def test_an_exploit_chain_is_exposure_evidence_at_any_confidence(tmp_path):
    scan, _occurrence, uncounted, counted = _reach_records_scan(tmp_path, "exploit-chain")
    evidence = _why(scan, "CVE-2024-21907")["axes"]["exposure"]["evidence"]
    assert [item["id"] for item in evidence["items"]] == uncounted + counted
    assert "(reached-flow, entry-point only when positive" in evidence["from"]


def test_a_memory_safety_finding_keeps_the_low_confidence_flows_it_is_graded_on(tmp_path):
    """The memory-safety grader reads a Low confidence flow as a likely reach.
    The findings of one package share a memo, which keeps the two apart."""
    scan, _occurrence, uncounted, counted = _reach_records_scan(tmp_path, "reached-flow")
    package = next(f for f in scan.findings if f["rule"] == "CVE-2024-21907")
    ctx = why.Context(scan, None)
    memo = {}
    try:
        totals = [
            why.axis_documents(
                ctx, {**package, "category": category}, [why.handles_comparable(NUGET)], memo=memo
            )["reach"]["evidence"]["total"]
            for category in ("vulnerability", "memory-safety")
        ]
    finally:
        ctx.close()
    assert totals == [len(counted), len(uncounted) + len(counted)]


def test_an_unreached_finding_says_what_the_analyzer_did_not_observe(workspace):
    document = _why(workspace, RUSTIX_ADVISORY)
    assert document["grade"]["value"] == "low"
    assert document["grade"]["rule"]["id"] == "not-observed"
    reach = document["axes"]["reach"]
    assert reach["value"] == "unknown" and reach["sources"] == ["rusi"]
    assert reach["evidence"]["total"] == 0  # a no-path record is not reached evidence
    assert document["gate"]["matched"] == []
    # Two projects of the tools unit declare it, neither through a manifest
    # the producer recorded, and the document says so.
    declared = document["declaredBy"][0]["declarations"]
    assert declared["total"] == 2
    assert all(d["declaredIn"] == [] and d["declaredInBasis"] == "none" for d in declared["items"])
    assert all(d["foundIn"] and d["foundIn"][0].endswith("Cargo.lock") for d in declared["items"])
    text, _ = _views_agree(document)
    assert "the producer records no declaration" in text


def test_a_triaged_finding_names_the_decision_and_the_entry_that_set_it(workspace):
    document = _why(workspace, EXPRESS_ADVISORY)
    triage = document["triage"]
    assert triage["state"] == "not_affected"
    assert triage["justification"] == "code_not_reachable"
    assert triage["author"] == "release-team"
    assert triage["detail"] == "The redirect helper is not used."
    assert triage["expired"] is False
    entry = triage["entry"]
    assert entry["found"] is True
    assert re.fullmatch(r"tr-[0-9a-f]{10}", entry["handle"])
    assert entry["selector"] == {"advisory": EXPRESS_ADVISORY, "purl": "pkg:npm/express"}
    # A suppressed finding is out of the gate.
    assert document["gate"]["matched"] == []
    text, _ = _views_agree(document)
    assert entry["handle"] in text


def test_a_finding_with_a_pending_proposal_lists_it_and_is_not_decided(workspace):
    document = _why(workspace, SEMVER_ADVISORY)
    triage = document["triage"]
    assert triage["state"] is None
    assert [(p["state"], p["proposedBy"]) for p in triage["pendingProposals"]] == [
        ("not_affected", "triage-agent session 1")
    ]
    assert [(m["id"], m["status"]) for m in document["gate"]["matched"]] == [
        ("warn-semver", "warn")
    ]
    # Presence has no usage record, so it rests on the BOM and the database.
    assert document["axes"]["presence"]["evidence"]["total"] == 0
    # Reach was not assessed, and the analyzer's own state is not invented.
    assert document["axes"]["reach"]["value"] == "not_assessed"
    text, _ = _views_agree(document)
    assert "pending proposal" in text


def test_a_finding_of_a_scan_with_no_decisions_says_none_were_read(tmp_path):
    from test.scan_fixtures import monorepo_scan

    scan = api.load_scan(str(monorepo_scan(tmp_path / "scan")))
    document = _why(scan, LODASH_ADVISORY)
    assert "no decisions file" in document["triage"]["reason"]
    assert document["gate"]["evaluated"] is False
    assert "no gate" in document["gate"]["reason"]
    assert document["baseline"]["reason"] == "the scan had no baseline to compare with"
    assert document["lives"]["units"] == []  # a scan without units has none
    assert document["lives"]["projectCount"] == 1


def test_a_finding_against_a_baseline_says_new_or_existing(tmp_path):
    from test.scan_fixtures import monorepo_scan

    fixture_dir = tmp_path / "scan"
    monorepo_scan(fixture_dir)
    other = ScanFixture(tmp_path / "scan2")
    other.project(
        Project(None, "js", "web", "services/web", components=[Dep(LODASH)], direct=[LODASH])
    )
    other.advisory(LODASH_ADVISORY, LODASH)
    other.grade(LODASH_ADVISORY, LODASH)
    other.decide({"expect": [{"id": "x", "action": "warn", "grade": "low"}]}, baseline=[])
    scan = api.load_scan(str(other.write()))
    document = _why(scan, LODASH_ADVISORY)
    assert document["baseline"] == {"state": "new"}


# --- a component ---------------------------------------------------------------


def test_a_component_says_why_it_is_in_the_scan_and_where_it_is_used(workspace):
    document = _why(workspace, "cmp-" + _sha(LODASH))
    assert document["kind"] == "component"
    assert document["component"]["purl"] == LODASH
    declared = document["declaredBy"]
    assert declared["total"] == 2
    used = document["usedAt"]
    # The located records about lodash: the BOM occurrence and atom's flow.
    assert used["total"] == 2
    assert {(i["file"], i["line"], i["producer"]) for i in used["items"]} == {
        ("app/src/index.js", 3, "cdxgen"),
        ("app/src/routes.js", 12, "atom"),
    }
    assert document["findings"]["byGrade"] == {"high": 1}
    assert [f["rule"] for f in document["findings"]["list"]["items"]] == [LODASH_ADVISORY]
    _views_agree(document)


def test_a_transitive_component_names_one_path_to_a_direct_parent(workspace):
    document = _why(workspace, "cmp-" + _sha(SEMVER, "pkg:npm/semver@7.5.0"))
    declarations = {d["unit"]: d for d in document["declaredBy"]["items"]}
    # In app, semver is optional and reached through express > babel.
    assert declarations["app"]["direct"] is False
    assert declarations["app"]["dependencyPath"] == [EXPRESS, BABEL, SEMVER]
    assert declarations["app"]["scope"] == "optional"
    # In lib the BOM lists it and the project's root does not depend on it: the
    # graph records no path, so the fact is unknown, with the reason.
    assert declarations["lib"]["direct"] is None
    assert "no path" in declarations["lib"]["unknownReason"]
    text, _ = _views_agree(document)
    assert "direct or transitive unknown" in text


def test_a_component_with_no_findings_and_no_usage_says_so(workspace):
    document = _why(workspace, DEBUG)
    assert document["findings"]["list"]["total"] == 0
    assert document["usedAt"]["total"] == 0
    assert document["declaredBy"]["items"][0]["foundIn"] == ["lib/src/log.js"]
    assert document["declaredBy"]["items"][0]["declaredIn"] == []
    gap = next(g for g in document["notAssessed"] if g["fact"] == "where the component is used")
    assert "no record locates it" in gap["reason"]
    text, _ = _views_agree(document)
    assert "no record locates it" in text


def _sha(purl, comparable=None):
    import hashlib

    return hashlib.sha256((comparable or purl).encode("utf-8")).hexdigest()[:12]


# --- a file --------------------------------------------------------------------


def test_a_file_lists_the_components_it_uses_with_their_lines_and_findings(workspace):
    document = _why(workspace, "app/src/index.js")
    assert document["kind"] == "file"
    assert document["file"]["unit"] == "app"
    packages = document["components"]["items"]
    assert [(p["purl"], [(s["line"], s["kind"]) for s in p["sites"]]) for p in packages] == [
        (LODASH, [(3, "occurrence")])
    ]
    assert packages[0]["findings"]["total"] == 1
    _views_agree(document)


@pytest.mark.parametrize(
    ("step", "expected"),
    [
        # The control: a step with both parts prints as it always did.
        ({"file": "app/src/util.js", "line": 40}, "app/src/util.js:40"),
        ({"file": "app/src/util.js", "line": None}, "app/src/util.js"),
        ({"file": None, "line": 1}, "line 1"),
        ({"file": None, "line": None}, "?"),
    ],
)
def test_a_witness_step_names_the_parts_it_has(step, expected):
    assert why_render._step_location(step) == expected


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        # A matched entry's status is its action, so the action is not repeated.
        ({"id": "no-reached-high", "status": "fail", "action": "fail"}, "no-reached-high: fail"),
        ({"id": "reached-moderate", "status": "warn", "action": "warn"}, "reached-moderate: warn"),
        # The control: a kind or an action that says more than the status stays.
        (
            {"id": "needs-reach", "status": "fail", "kind": "require"},
            "needs-reach: fail (require)",
        ),
        ({"id": "x", "status": "not_evaluated", "action": "fail"}, "x: not_evaluated (fail)"),
        ({"id": "bare", "status": "fail"}, "bare: fail"),
    ],
)
def test_a_gate_entry_that_matched_a_finding_prints_its_status_once(entry, expected):
    assert why_render._gate_line(entry) == expected


def test_the_text_of_a_gated_finding_names_the_entry_without_repeating_it(workspace):
    text = why_render.render_text(_why(workspace, LODASH_ADVISORY))
    assert "no-reached-high: fail\n" in text
    assert "fail (fail)" not in text


def test_a_witness_step_without_a_file_prints_no_none(workspace):
    document = copy.deepcopy(_why(workspace, LODASH_ADVISORY))
    steps = document["axes"]["reach"]["witness"]["path"]["items"]
    steps[0]["file"] = None
    for rendered in (why_render.render_text(document), why_render.render_markdown(document)):
        assert "None" not in rendered
        assert f"line {steps[0]['line']}  {steps[0]['symbol']}" in rendered
        # The steps that still have a file keep it.
        assert f"{steps[1]['file']}:{steps[1]['line']}" in rendered


def test_a_file_a_witness_path_passes_through_is_named_without_inventing_usage(workspace):
    document = _why(workspace, "app/src/util.js")
    assert document["components"]["total"] == 0
    assert any("no record is located at this file" in g["reason"] for g in document["notAssessed"])


# --- a project and a unit ---------------------------------------------------------


def test_a_unit_says_what_the_software_is_made_of(workspace):
    document = _why(workspace, "unit:app")
    assert document["kind"] == "unit"
    unit = document["unit"]
    assert unit["origin"] == "git@example.invalid:team/app.git"
    assert unit["commit"] == "a" * 40 and unit["dirty"] is False
    assert document["ecosystems"] == [{"ecosystem": "npm", "components": 5}]
    assert document["projectTypes"] == [{"projectType": "js", "projects": 1, "assessed": 1}]
    components = document["components"]
    assert components["declared"] == 5
    # lodash (an occurrence) and express (an occurrence) have usage evidence.
    assert components["withUsageEvidence"] == 2
    assert components["byProjectType"][0]["usageRecords"] == 2
    findings = document["findings"]
    assert findings["total"] == 3  # lodash, express and semver live in app
    assert findings["byGrade"] == {"high": 1, "low": 1, "moderate": 1}
    assert findings["reached"] == 1 and findings["reachedByGrade"] == {"high": 1}
    assert findings["top"]["items"][0]["rule"] == LODASH_ADVISORY
    # The producers that ran on it.
    stages = {(s["name"], s["status"]) for s in document["producers"]["stages"]}
    assert ("atom", "completed") in stages and ("vdb", "completed") in stages
    assert {r["producer"] for r in document["producers"]["records"]} == {"cdxgen", "atom"}
    _views_agree(document)


def test_a_unit_that_is_dirty_and_lists_fixtures_says_both(workspace):
    document = _why(workspace, "unit:tools")
    unit = document["unit"]
    assert unit["dirty"] is True
    assert unit["fixtureProjects"]["total"] == 1
    assert unit["fixtureProjects"]["items"][0]["handle"] == "project:tools/js/tools_test_fixture"
    assert document["projectTypes"] == [
        {"projectType": "js", "projects": 1, "assessed": 0},
        {"projectType": "rust", "projects": 2, "assessed": 2},
    ]
    assert document["notAssessedProjects"]["total"] == 1
    assert any(g["fact"] == "the unit's commit" for g in document["notAssessed"])
    text, _ = _views_agree(document)
    assert "uncommitted changes" in text and "1 fixture project(s)" in text


def test_a_project_is_the_scope_of_its_own_bom_only(workspace):
    document = _why(workspace, "project:tools/rust/tools_cdxrs")
    assert document["kind"] == "project"
    assert document["project"]["phases"] == ["pre-build"]
    assert document["components"]["declared"] == 2
    assert document["findings"]["total"] == 1
    # The whole unit holds two projects of the same two packages; the
    # project's own count is not doubled.
    unit = _why(workspace, "unit:tools")
    assert unit["components"]["declared"] == 2
    _views_agree(document)


def test_the_scan_is_the_widest_scope(workspace):
    document = _why(workspace, workspace.handle)
    assert document["kind"] == "scan"
    assert document["scanInfo"]["handle"] == workspace.handle
    assert document["scanInfo"]["units"]["total"] == 3
    assert document["findings"]["total"] == 4
    assert document["scanInfo"]["database"]["flavor"] == "app-only"
    _views_agree(document)


def test_a_usage_gap_names_why_usage_was_not_looked_for(tmp_path):
    fixture = ScanFixture(
        tmp_path / "scan",
        analyzers={
            "rust": [
                {
                    "name": "rusi",
                    "capability": "reachability",
                    "status": "not-assessed",
                    "reason": "rusi is not installed",
                }
            ]
        },
    )
    fixture.project(Project(None, "rust", "root", ".", components=[Dep(RUSTIX)], direct=[RUSTIX]))
    document = _why(api.load_scan(str(fixture.write())), "project:rust/root")
    gap = next(g for g in document["notAssessed"] if g["fact"] == "usage of the rust components")
    assert "rusi: rusi is not installed" in gap["reason"]


# --- a record -------------------------------------------------------------------


def test_an_evidence_record_names_its_place_its_subject_and_the_findings_it_backs(workspace):
    from analysis_lib.evidence import store

    records = store.read(str(Path(workspace.reports_dir) / "evidence.db"))
    flow = next(r for r in records if r.kind == "reached-flow")
    document = _why(workspace, flow.id)
    assert document["kind"] == "evidence"
    assert document["record"]["producer"] == "atom" and document["record"]["unit"] == "app"
    assert [(loc["file"], loc["line"]) for loc in document["locations"]] == [
        ("app/src/routes.js", 12)
    ]
    assert document["frames"]["total"] == 3
    assert [s["purl"] for s in document["subjects"]["items"]] == [LODASH]
    assert [f["rule"] for f in document["backs"]["items"]] == [LODASH_ADVISORY]
    _views_agree(document)


# --- several things, or none ------------------------------------------------------


def test_a_name_that_fits_several_things_explains_none_of_them(workspace):
    document = _why(workspace, "debug")
    assert document["kind"] == "candidates"
    assert document["total"] == 2
    assert {c["version"] for c in document["candidates"]} == {"4.3.1", "4.3.4"}
    assert "app" not in document  # nothing was explained
    text, _ = _views_agree(document)
    assert "fits 2 things" in text


def test_a_subject_that_fits_nothing_says_why(workspace):
    document = _why(workspace, "left-pad")
    assert document["kind"] == "no-match" and "left-pad" in document["reason"]
    assert "No match" in why_render.render_text(document)


# --- caps and the size budget -------------------------------------------------------


def _big_unit(path: Path, components: int = 3000) -> Path:
    fixture = ScanFixture(
        path,
        units={"mega": {"path": "mega", "commit": "d" * 40}},
    )
    deps = [Dep(f"pkg:npm/pkg-{i:05d}@1.0.{i % 7}") for i in range(components)]
    project = fixture.project(
        Project("mega", "js", "mega", "mega", components=deps, direct=[d.purl for d in deps[:40]])
    )
    source = fixture.slices_rel(project, "usages")
    for i in range(0, components, 3):
        fixture.record(
            evidence_record(
                "occurrence",
                [deps[i].purl],
                f"mega/src/m{i % 97}.js",
                i + 1,
                source=source,
                discriminator=f"big-{i}",
            )
        )
    for i in range(0, 600):
        advisory = f"CVE-2026-{10000 + i}"
        fixture.advisory(advisory, deps[i].purl, severity=["low", "medium", "high"][i % 3])
        fixture.grade(advisory, deps[i].purl, grade=["low", "moderate", "high"][i % 3])
    return fixture.write()


def test_the_document_of_a_large_unit_is_capped_before_it_is_built(tmp_path):
    scan = api.load_scan(str(_big_unit(tmp_path / "scan")))
    document = _why(scan, "unit:mega")
    compact = json.dumps(document, separators=(",", ":"))
    assert len(compact.encode("utf-8")) < 32 * 1024
    # The counts are the whole answer, the lists the cap.
    assert document["components"]["declared"] == 3000
    assert document["components"]["withUsageEvidence"] == 1000
    assert document["findings"]["total"] == 600
    top = document["findings"]["top"]
    assert top["total"] == 600 and top["shown"] == 10 == len(top["items"])
    assert len(document["components"]["sample"]) == 10
    # The same scan with a larger cap carries more, still bounded.
    wide = _why(scan, "unit:mega", limit=50)
    assert wide["findings"]["top"]["shown"] == 50
    assert len(json.dumps(wide, separators=(",", ":")).encode("utf-8")) < 32 * 1024
    # A finding of the unit, a component and the whole scan stay inside the cap.
    for subject in ("CVE-2026-10001", "cmp-" + _sha("pkg:npm/pkg-00001@1.0.1"), scan.handle):
        size = len(json.dumps(_why(scan, subject), separators=(",", ":")).encode("utf-8"))
        assert size < 32 * 1024, subject


def test_a_limit_is_bounded(workspace):
    assert _why(workspace, "unit:app", limit=10_000)["findings"]["top"]["shown"] <= 50
    assert _why(workspace, "unit:app", limit=0)["findings"]["top"]["shown"] == 1


# --- a scan directory without its source tree -----------------------------------------


def test_the_source_tree_is_not_needed_and_the_facts_that_need_it_say_so(tmp_path):
    reports = workspace_scan(tmp_path / "scan")
    scan = api.load_scan(str(reports))
    present = _why(scan, EXPRESS_ADVISORY)
    assert present["sourceTree"]["present"] is True
    assert present["triage"]["entry"]["found"] is True

    shutil.rmtree(tmp_path / "scan-tree")
    copy = tmp_path / "elsewhere" / "copy"
    shutil.copytree(reports, copy)
    scan = api.load_scan(str(copy))
    absent = _why(scan, EXPRESS_ADVISORY)
    assert absent["sourceTree"]["present"] is False
    # The decision itself is in the finding, and so is everything else.
    assert absent["triage"]["state"] == "not_affected"
    assert absent["triage"]["entry"]["found"] is False
    assert (
        absent["grade"]["value"] == "low" and absent["declaredBy"][0]["declarations"]["total"] == 1
    )
    gap = next(g for g in absent["notAssessed"] if "decisions-file entry" in g["fact"])
    assert gap["needs"] == "source-tree" and "cannot be found" in gap["reason"]
    text, _ = _views_agree(absent)
    assert "the source tree the scan read is not here" in text
    # The handles of the scan are the same on the other machine.
    assert absent["scan"] == present["scan"]
    # Every other kind answers from the copy.
    for subject in ("unit:app", "cmp-" + _sha(LODASH), "app/src/index.js"):
        assert _why(scan, subject)["kind"] != "no-match"


def test_a_scan_directory_without_a_store_answers_what_the_findings_hold(tmp_path):
    copy = tmp_path / "old"
    shutil.copytree(OLD_SCAN, copy)
    scan = api.load_scan(str(copy))
    rule = scan.findings[0]["rule"]
    document = _why(scan, rule)
    assert document["kind"] == "finding"
    assert document["axes"]["presence"]["evidence"]["total"] == 0
    assert "evidence store" in document["axes"]["presence"]["evidence"]["from"]
    assert any("evidence store" in g["reason"] for g in document["notAssessed"])
    unit = _why(scan, scan.handle)
    assert unit["kind"] == "scan" and unit["findings"]["total"] == len(scan.findings)


# --- the command ----------------------------------------------------------------------


def run_main(monkeypatch, argv):
    monkeypatch.setattr(sys, "argv", ["depscan", *argv])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    return excinfo.value.code


def test_the_verb_explains_one_subject_in_each_format(tmp_path, monkeypatch, capsys):
    reports = str(workspace_scan(tmp_path / "scan"))
    assert run_main(monkeypatch, ["why", LODASH_ADVISORY, reports]) == 0
    text = capsys.readouterr().out
    assert "anonymous-route-reached" in text and "app/src/routes.js:12" in text
    assert run_main(monkeypatch, ["why", LODASH_ADVISORY, reports, "--format", "markdown"]) == 0
    markdown = capsys.readouterr().out
    assert markdown.startswith("Scan `sc-") and "## Grade" in markdown
    assert run_main(monkeypatch, ["why", LODASH_ADVISORY, reports, "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    validate("depscan-why", document)
    assert document["kind"] == "finding"
    assert _ids(text) == _ids(why_render.render_text(document))


def test_the_verb_exits_2_with_the_candidates_when_the_subject_fits_several_things(
    tmp_path, monkeypatch, capsys
):
    reports = str(workspace_scan(tmp_path / "scan"))
    assert run_main(monkeypatch, ["why", "debug", reports]) == 2
    captured = capsys.readouterr()
    assert "cmp-" in captured.out and "fits 2 things" in captured.out
    assert "fits 2 things" in captured.err
    assert run_main(monkeypatch, ["why", "debug", reports, "--format", "json"]) == 2
    error = json.loads(capsys.readouterr().out)["error"]
    assert error["exitCode"] == 2 and error["verb"] == "why"
    validate("depscan-why", error["details"])
    assert error["details"]["kind"] == "candidates" and error["details"]["total"] == 2
    # A subject nothing matches is the same exit.
    assert run_main(monkeypatch, ["why", "left-pad", reports]) == 2
    capsys.readouterr()


def test_the_verb_exits_1_for_a_directory_that_is_no_scan(tmp_path, monkeypatch, capsys):
    assert run_main(monkeypatch, ["why", "x", str(tmp_path)]) == 1
    assert "Cannot load a scan" in capsys.readouterr().err
    assert run_main(monkeypatch, ["why", "x", str(tmp_path), "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["error"]["exitCode"] == 1


def test_the_verb_reads_the_default_scan_directory(tmp_path, monkeypatch, capsys):
    reports = workspace_scan(tmp_path / "reports")
    monkeypatch.chdir(tmp_path)
    assert run_main(monkeypatch, ["why", "unit:app"]) == 0
    assert "Unit unit:app" in capsys.readouterr().out
    monkeypatch.setenv("DEPSCAN_REPORTS_DIR", str(reports))
    monkeypatch.chdir(tmp_path.parent)
    assert run_main(monkeypatch, ["why", "unit:lib"]) == 0
    assert "Unit unit:lib" in capsys.readouterr().out


def test_nothing_is_written_into_the_scan_directory(tmp_path):
    import hashlib

    reports = workspace_scan(tmp_path / "scan")

    def state():
        return sorted(
            (str(p.relative_to(reports)), hashlib.sha256(p.read_bytes()).hexdigest())
            for p in reports.rglob("*")
            if p.is_file()
        )

    before = state()
    scan = api.load_scan(str(reports))
    assert scan.handle is not None
    for subject in (LODASH_ADVISORY, "unit:tools", "app/src/index.js", scan.handle):
        why_render.render_text(api.why(scan, subject))
    assert state() == before
    assert handles.recorded_or_computed_scan_handle(scan.manifest) == scan.handle


# --- what a view says when it cannot know, and inputs of the wrong shape --------------------


def test_findings_without_a_grade_count_as_ungraded_not_as_none():
    from depscan.lib.why import UNGRADED, count_by, grade_of, reach_of

    findings = [
        {"category": "supply-chain"},
        {"exploitability": {"grade": "low", "axes": {"reach": "unknown"}}},
    ]
    assert count_by(findings, grade_of) == {UNGRADED: 1, "low": 1}
    assert count_by(findings, reach_of) == {UNGRADED: 1, "unknown": 1}


def test_without_a_store_where_a_finding_lives_is_unknown_not_nowhere(workspace, tmp_path):
    copy_dir = tmp_path / "nodb"
    shutil.copytree(workspace.reports_dir, copy_dir)
    (copy_dir / "evidence.db").unlink()
    scan = api.load_scan(str(copy_dir))
    document = _why(scan, LODASH_ADVISORY)
    assert document["lives"]["placed"] is False
    facts = [n["fact"] for n in document["notAssessed"]]
    assert "the units and projects the finding lives in" in facts
    text, _markdown = _views_agree(document)
    assert "no unit" not in text and "not known" in text
    # The units of a workspace scan come from the projects file.
    whole = _why(scan, scan.handle)
    assert whole["scanInfo"]["units"]["total"] == len(
        _why(workspace, workspace.handle)["scanInfo"]["units"]["items"]
    )


def test_a_project_the_scan_did_not_assess_says_its_zeros_are_not_measured(tmp_path):
    fixture = ScanFixture(tmp_path / "scan")
    fixture.project(Project(None, "js", "app", "app", components=[Dep(LODASH)], direct=[LODASH]))
    fixture.project(
        Project(
            None,
            "js",
            "app_test_fixture",
            "app/test/fixture",
            assessed=False,
            reason="a fixture project of the repository; not scanned",
        )
    )
    fixture.advisory(LODASH_ADVISORY, LODASH)
    scan = api.load_scan(str(fixture.write()))
    document = _why(scan, "project:js/app_test_fixture")
    assert document["project"]["assessed"] is False
    assert document["producers"]["stages"] == []
    facts = {n["fact"] for n in document["notAssessed"]}
    assert "the findings of the project" in facts
    assert "no producer ran for it" in why_render.render_text(document)
    # The assessed project keeps its stages.
    assert _why(scan, "project:js/app")["producers"]["stages"]


def test_a_document_over_the_size_an_agent_reads_is_rebuilt_with_shorter_lists(
    tmp_path, monkeypatch
):
    from depscan.lib import why as why_lib

    scan = api.load_scan(str(_big_unit(tmp_path / "scan")))
    monkeypatch.setattr(why_lib, "MAX_DOCUMENT_BYTES", 12 * 1024)
    document = _why(scan, "unit:mega", limit=50)
    assert len(json.dumps(document, separators=(",", ":")).encode("utf-8")) < 12 * 1024
    top = document["findings"]["top"]
    assert top["total"] == 600 and top["shown"] < 50
    (note,) = [n for n in document["notAssessed"] if "lists were cut" in n["reason"]]
    assert f"cut to {top['shown']} items each, not the 50 asked for" in note["reason"]


def test_the_text_names_the_usage_records_the_json_samples(workspace):
    document = _why(workspace, "unit:app")
    sample = document["components"]["sample"]
    assert sample, "the unit has a used component"
    text, _markdown = _views_agree(document)
    for item in sample:
        assert item["evidence"] in text and item["handle"] in text


@pytest.mark.parametrize(
    "field,value",
    [
        ("exploitability", {"grade": "low", "axes": "reach", "sources": "atom"}),
        ("fix", {"fixed_versions": "33.7.2"}),
        ("cwes", 79),
        ("locations", "app/package-lock.json"),
        ("components", "pkg:npm/lodash@4.17.20"),
    ],
)
def test_a_finding_with_a_wrong_type_one_level_down_never_breaks_why(workspace, field, value):
    scan = copy.copy(workspace)
    finding = next(f for f in workspace.findings if f["rule"] == LODASH_ADVISORY)
    broken = dict(finding, **{field: value})
    scan.findings = [broken if f is finding else f for f in workspace.findings]
    document = api.why(scan, broken["id"])
    assert document["kind"] == "finding"
    if field == "fix":
        assert document["fix"]["fixedVersions"] == []
    if field == "cwes":
        assert document["finding"]["cwes"] == []


def _asset_scan(tmp_path, extra_findings):
    from test.scan_fixtures import Dep, Project, ScanFixture

    fixture = ScanFixture(tmp_path / "scan")
    fixture.project(
        Project(
            unit="app",
            project_type="js",
            token="root",
            root="app",
            components=[Dep(purl=LODASH, occurrences=[("src/index.js", 3)])],
        )
    )
    scan_dir = fixture.write()
    findings_path = scan_dir / "depscan.findings.json"
    document = json.loads(findings_path.read_text(encoding="utf-8"))
    document["findings"].extend(extra_findings)
    findings_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return api.load_scan(str(scan_dir))


_WORKLOAD_IDENTITY = "kind=Pod;namespace=web;name=api"


def _asset_finding(finding_id, type_, rule, ref):
    return {
        "id": finding_id,
        "category": "isolation",
        "rule": rule,
        "title": f"A finding about the {type_}",
        "severity": "high",
        "assets": [{"ref": ref, "type": type_, "identity": _WORKLOAD_IDENTITY}],
        "isolation": {"boundary": "container-host", "kind": "configuration"},
        "coverage": {"state": "assessed"},
        "producer": {"name": "dep-scan", "version": "7.0.0.dev0"},
    }


def test_why_explains_an_asset(tmp_path):
    """The subject an asset names is explained by its type and identity: the
    findings that name it and the evidence they cite, with the asset's refs
    beside, and the text and Markdown views print it."""
    finding_id = "dsf1:" + "e" * 64
    scan = _asset_scan(
        tmp_path,
        [_asset_finding(finding_id, "workload", "ISO-POD-HOST-NAMESPACE", "workload/web/api")],
    )
    document = _why(scan, _WORKLOAD_IDENTITY)
    assert document["kind"] == "asset"
    assert document["asset"] == {
        "handle": f"workload/{_WORKLOAD_IDENTITY}",
        "identity": _WORKLOAD_IDENTITY,
        "type": "workload",
        "refs": ["workload/web/api"],
    }
    assert document["findings"]["list"]["total"] == 1
    assert document["findings"]["list"]["items"][0]["handle"] == finding_id
    # The evidence listing says what the store answers, without inventing
    # records the finding does not cite.
    assert document["evidence"]["total"] == 0
    text, markdown = _views_agree(document)
    for rendered in (text, markdown):
        assert f"Asset workload/{_WORKLOAD_IDENTITY}" in rendered
        assert "refs workload/web/api" in rendered
        assert finding_id in rendered
        assert "ISO-POD-HOST-NAMESPACE" in rendered
    assert "## Asset " in markdown


def test_why_keeps_a_workload_and_a_service_of_one_identity_apart(tmp_path):
    """A workload and a service that spell the same identity are two assets:
    the bare identity is ambiguous and lists both, and each handle explains
    only its own findings."""
    workload_id, service_id = "dsf1:" + "e" * 64, "dsf1:" + "f" * 64
    scan = _asset_scan(
        tmp_path,
        [
            _asset_finding(workload_id, "workload", "ISO-POD-HOST-NAMESPACE", "workload/web/api"),
            _asset_finding(service_id, "service", "ISO-SVC-NODEPORT", "service/web/api"),
        ],
    )
    resolved = api.resolve(scan, _WORKLOAD_IDENTITY)
    assert sorted(c["handle"] for c in resolved["candidates"]) == [
        f"service/{_WORKLOAD_IDENTITY}",
        f"workload/{_WORKLOAD_IDENTITY}",
    ]
    for type_, finding_id in (("workload", workload_id), ("service", service_id)):
        document = _why(scan, f"{type_}/{_WORKLOAD_IDENTITY}")
        assert document["kind"] == "asset"
        assert document["asset"]["type"] == type_
        items = document["findings"]["list"]["items"]
        assert [item["handle"] for item in items] == [finding_id]
        _views_agree(document)


def test_the_fix_section_shows_the_recommendation_with_its_warning():
    from depscan.lib import why_render

    text = "Upgrade npm/x from 1.0.0 to 2.0.0. 2.0.0 is itself affected by CVE-2026-1."
    lines = why_render.fix_lines({"fixedVersions": ["2.0.0"], "recommendation": text})
    assert lines == ["fixed in 2.0.0", text]
    assert why_render.fix_lines({"fixedVersions": [], "recommendation": None}) == [
        "no fixed version is recorded"
    ]


def test_a_declaration_names_the_module_version_it_replaces(tmp_path):
    """blint records it on the replacement, so that a reader who looks for the
    version go.mod requires finds what the build used instead."""
    scan_dir = tmp_path / "scan"
    shutil.copytree(Path(__file__).parent / "data" / "blint4-go-scan", scan_dir)
    bom = scan_dir / "sbom-binary.cdx.json"
    document = json.loads(bom.read_text(encoding="utf-8"))
    (component,) = [c for c in document["components"] if "x/crypto@" in str(c.get("purl"))]
    component["properties"] = [
        {"name": "internal:go_replaced_module", "value": "golang.org/x/crypto@v0.40.0"}
    ]
    bom.write_text(json.dumps(document), encoding="utf-8")
    explained = _why(api.load_scan(str(scan_dir)), component["purl"])
    assert explained["declaredBy"]["items"][0]["replaces"] == ["golang.org/x/crypto@v0.40.0"]
    assert "the build uses it in place of golang.org/x/crypto@v0.40.0" in why_render.render_text(
        explained
    )
