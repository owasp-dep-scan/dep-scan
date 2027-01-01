"""``api.resolve``: text to handles, with every candidate and no guess."""

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from analysis_lib.findings import handles
from depscan import api
from depscan.lib import resolve as resolve_lib

from test.scan_fixtures import (
    BABEL,
    DEBUG,
    DEBUG_OLD,
    EXPRESS,
    EXPRESS_ADVISORY,
    LODASH,
    LODASH_ADVISORY,
    LODASH_ALIAS,
    LODASH_NEW,
    RUSTIX,
    RUSTIX_ADVISORY,
    SEMVER,
    monorepo_scan,
    workspace_scan,
)

OLD_SCAN = Path(__file__).parent / "data" / "scan-directory"


@pytest.fixture(scope="module")
def workspace(tmp_path_factory):
    return api.load_scan(str(workspace_scan(tmp_path_factory.mktemp("ws") / "scan")))


@pytest.fixture(scope="module")
def monorepo(tmp_path_factory):
    return api.load_scan(str(monorepo_scan(tmp_path_factory.mktemp("mono") / "scan")))


def _handles(document, kind=None):
    return [c["handle"] for c in document["candidates"] if kind in (None, c["kind"])]


def _finding_id(scan, rule):
    return next(f["id"] for f in scan.findings if f["rule"] == rule)


def _cmp(purl):
    """The handle by the documented rule, from a hand-typed comparable form."""
    return "cmp-" + hashlib.sha256(purl.encode("utf-8")).hexdigest()[:12]


# --- handles ---------------------------------------------------------------------


def test_a_scan_handle_resolves_to_the_scan(workspace):
    document = api.resolve(workspace, workspace.handle)
    assert [c["kind"] for c in document["candidates"]] == ["scan"]
    assert document["candidates"][0]["handle"] == workspace.handle
    assert document["scan"] == workspace.handle
    # Another scan's handle is not this scan.
    other = api.resolve(workspace, "sc-000000000000")
    assert other["candidates"] == [] and "sc-000000000000" in other["reason"]


def test_a_component_handle_resolves_to_the_package_with_every_project_that_declares_it(workspace):
    handle = _cmp("pkg:npm/lodash@4.17.20")
    document = api.resolve(workspace, handle)
    assert _handles(document) == [handle]
    candidate = document["candidates"][0]
    assert candidate["kind"] == "component"
    assert candidate["purl"] == LODASH
    assert candidate["version"] == "4.17.20"
    assert candidate["ecosystem"] == "npm"
    assert candidate["units"] == ["app", "lib"]
    assert candidate["projectCount"] == 2
    assert candidate["findingCount"] == 1
    assert candidate["scan"] == workspace.handle
    # The declaring manifest of each project, joined to the project's own
    # directory so it reads from the scanned tree.
    declared = {p["unit"]: p["declaredIn"] for p in candidate["projects"]}
    assert declared == {"app": ["app/package-lock.json"], "lib": ["lib/package-lock.json"]}
    assert candidate["declaringManifests"] == ["app/package-lock.json", "lib/package-lock.json"]
    # Two declarations, so no one declaring manifest names the component.
    assert candidate["declaringManifest"] is None


def test_a_finding_id_resolves_to_its_finding(workspace):
    finding_id = _finding_id(workspace, LODASH_ADVISORY)
    document = api.resolve(workspace, finding_id)
    assert _handles(document) == [finding_id]
    candidate = document["candidates"][0]
    assert candidate["kind"] == "finding"
    assert candidate["grade"] == "high"
    assert candidate["reach"] == "likely"
    assert candidate["componentHandles"] == [_cmp("pkg:npm/lodash@4.17.20")]


def test_an_evidence_id_resolves_to_its_record_and_the_components_it_is_about(workspace):
    from analysis_lib.evidence import store

    records = store.read(str(Path(workspace.reports_dir) / "evidence.db"))
    flow = next(r for r in records if r.kind == "reached-flow")
    document = api.resolve(workspace, flow.id)
    candidate = document["candidates"][0]
    assert candidate["kind"] == "evidence" and candidate["handle"] == flow.id
    assert candidate["producer"] == "atom"
    assert candidate["unit"] == "app"
    assert candidate["componentHandles"] == [_cmp("pkg:npm/lodash@4.17.20")]
    assert api.resolve(workspace, "ev-ffffffffffffffff")["candidates"] == []


def test_unit_and_project_and_file_handles_resolve_to_their_things(workspace):
    unit = api.resolve(workspace, "unit:tools")["candidates"]
    assert [(c["kind"], c["handle"], c["dirty"], c["projectCount"]) for c in unit] == [
        ("unit", "unit:tools", True, 3)
    ]
    project = api.resolve(workspace, "project:tools/rust/tools_cdxrs")["candidates"]
    assert [(c["kind"], c["handle"], c["assessed"]) for c in project] == [
        ("project", "project:tools/rust/tools_cdxrs", True)
    ]
    fixture_project = api.resolve(workspace, "project:tools/js/tools_test_fixture")["candidates"]
    assert fixture_project[0]["assessed"] is False
    assert "fixture" in fixture_project[0]["reason"]
    file = api.resolve(workspace, "file:app/src/index.js")["candidates"]
    assert [(c["kind"], c["handle"], c["records"], c["unit"]) for c in file] == [
        ("file", "file:app/src/index.js", 1, "app")
    ]
    assert api.resolve(workspace, "unit:nowhere")["candidates"] == []


# --- advisories --------------------------------------------------------------------


def test_an_advisory_id_and_an_alias_resolve_to_the_same_finding(workspace):
    finding_id = _finding_id(workspace, LODASH_ADVISORY)
    by_id = api.resolve(workspace, LODASH_ADVISORY)
    by_alias = api.resolve(workspace, LODASH_ALIAS)
    by_lowercase = api.resolve(workspace, LODASH_ADVISORY.lower())
    assert _handles(by_id) == _handles(by_alias) == _handles(by_lowercase) == [finding_id]
    assert by_id["candidates"][0]["matched"] == "advisory"
    assert by_alias["candidates"][0]["matched"] == "alias"


# --- purls -------------------------------------------------------------------------


def test_a_purl_with_a_version_names_one_component_and_without_one_every_version(monorepo):
    exact = api.resolve(monorepo, "pkg:npm/lodash@4.17.20")
    assert _handles(exact, "component") == [_cmp("pkg:npm/lodash@4.17.20")]
    assert exact["candidates"][0]["matched"] == "purl"
    bare = api.resolve(monorepo, "pkg:npm/lodash")
    assert sorted(_handles(bare, "component")) == sorted(
        [_cmp("pkg:npm/lodash@4.17.20"), _cmp("pkg:npm/lodash@4.17.21")]
    )
    assert {c["matched"] for c in bare["candidates"]} == {"purl-without-version"}


def test_a_purl_spelled_with_percent_encoding_resolves_like_the_plain_one(workspace):
    plain = api.resolve(workspace, "pkg:npm/@babel/core@7.24.0")
    encoded = api.resolve(workspace, "pkg:npm/%40babel/core@7.24.0")
    assert _handles(plain) == _handles(encoded) == [_cmp("pkg:npm/@babel/core@7.24.0")]


def test_qualifiers_narrow_a_purl_to_the_components_declared_with_them(tmp_path):
    from test.scan_fixtures import Dep, Project, ScanFixture

    jar = "pkg:maven/org.example/lib@1.0?type=jar"
    pom = "pkg:maven/org.example/lib@1.0?type=pom"
    fixture = ScanFixture(tmp_path / "scan")
    fixture.project(
        Project(None, "java", "root", ".", components=[Dep(jar), Dep(pom)], direct=[jar, pom])
    )
    result = api.load_scan(str(fixture.write()))
    both = api.resolve(result, "pkg:maven/org.example/lib@1.0")
    assert len(both["candidates"]) == 1
    typed = api.resolve(result, "pkg:maven/org.example/lib@1.0?type=jar")
    assert len(typed["candidates"]) == 1
    none = api.resolve(result, "pkg:maven/org.example/lib@1.0?type=war")
    assert none["candidates"] == []


# --- bare names --------------------------------------------------------------------


def test_a_bare_name_in_a_monorepo_returns_both_versions_and_picks_none(monorepo):
    document = api.resolve(monorepo, "lodash")
    components = [c for c in document["candidates"] if c["kind"] == "component"]
    # The order is the documented one: the version with findings first.
    assert [c["version"] for c in components] == ["4.17.20", "4.17.21"]
    assert len(components) == 2 and document["total"] == 2
    by_version = {c["version"]: c for c in components}
    # The facts that tell them apart: which project declares each, and the
    # findings that name each (only 4.17.20 is affected).
    assert [p["token"] for p in by_version["4.17.20"]["projects"]] == ["web"]
    assert [p["token"] for p in by_version["4.17.21"]["projects"]] == ["api"]
    assert by_version["4.17.20"]["findingCount"] == 1
    assert by_version["4.17.21"]["findingCount"] == 0
    assert by_version["4.17.20"]["handle"] != by_version["4.17.21"]["handle"]
    # The candidate with findings comes first, by the documented order.
    assert components[0]["version"] == "4.17.20"


def test_a_bare_name_in_a_workspace_returns_the_component_of_each_unit(workspace):
    document = api.resolve(workspace, "debug")
    components = [c for c in document["candidates"] if c["kind"] == "component"]
    assert {(c["version"], tuple(c["units"])) for c in components} == {
        ("4.3.1", ("app",)),
        ("4.3.4", ("lib",)),
    }
    assert document["total"] == 2
    assert handles.component_handle(DEBUG) in _handles(document)
    assert handles.component_handle(DEBUG_OLD) in _handles(document)


def test_a_scoped_npm_name_spelled_two_ways_resolves_to_the_same_component(workspace):
    spellings = ["@babel/core", "%40babel/core", "babel/core"]
    answers = [_handles(api.resolve(workspace, text), "component") for text in spellings]
    assert answers[0] == answers[1] == answers[2] == [_cmp("pkg:npm/@babel/core@7.24.0")]
    # The unscoped tail names the same package, because the name is the end
    # of the purl's path.
    assert _handles(api.resolve(workspace, "core"), "component") == answers[0]


def test_a_maven_coordinate_resolves_to_its_package(tmp_path):
    from test.scan_fixtures import Dep, Project, ScanFixture

    log4j = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    fixture = ScanFixture(tmp_path / "scan")
    fixture.project(Project(None, "java", "root", ".", components=[Dep(log4j)], direct=[log4j]))
    result = api.load_scan(str(fixture.write()))
    for text in ("org.apache.logging.log4j:log4j-core", "log4j-core"):
        assert _handles(api.resolve(result, text), "component") == [_cmp(log4j)]


@pytest.mark.parametrize("text", ["%", "_", "l_dash", "lodas%", "~", "lo%ash", "%%"])
def test_like_wildcards_in_a_name_match_nothing_they_were_not_typed_for(workspace, text):
    """% and _ are typed characters, not patterns: a name with one resolves
    only to packages that spell it."""
    assert api.resolve(workspace, text)["candidates"] == []


def test_a_name_that_is_a_unit_and_a_project_returns_both(workspace):
    document = api.resolve(workspace, "app")
    kinds = sorted(c["kind"] for c in document["candidates"])
    assert kinds == ["project", "unit"]
    handles_ = _handles(document)
    assert set(handles_) == {"unit:app", "project:app/js/app"}


# --- files -------------------------------------------------------------------------


def test_a_file_path_relative_to_the_root_and_relative_to_its_unit_name_the_same_file(workspace):
    from_root = api.resolve(workspace, "app/src/index.js")
    from_unit = api.resolve(workspace, "src/index.js")
    assert _handles(from_root, "file") == ["file:app/src/index.js"]
    assert _handles(from_unit, "file") == ["file:app/src/index.js"]
    assert from_root["candidates"][0]["matched"] == "path"
    assert from_unit["candidates"][0]["matched"] == "path-in-unit"
    # A witness path passes through a file no record is located at.
    assert (
        api.resolve(workspace, "app/src/util.js")["candidates"][0]["handle"]
        == "file:app/src/util.js"
    )


def test_a_file_that_nothing_in_the_scan_names_is_not_a_candidate(workspace):
    assert api.resolve(workspace, "app/src/never-mentioned.js")["candidates"] == []


# --- order, caps and the empty answer ----------------------------------------------


def test_the_candidates_come_in_the_documented_order(workspace):
    """A handle or an id outranks everything, and within a kind components
    with more findings come first; the order is stated in the answer."""
    document = api.resolve(workspace, "app")
    assert document["order"] == resolve_lib.ORDER
    assert "by handle" in document["order"]
    names = api.resolve(workspace, "lib")
    assert _handles(names) == sorted(_handles(names), key=lambda h: (h.startswith("project"), h))


def test_limit_caps_the_returned_candidates_and_total_counts_them_all(workspace):
    document = api.resolve(workspace, "debug", limit=1)
    assert document["returned"] == 1 and document["total"] == 2
    assert len(document["candidates"]) == 1


def test_no_match_is_an_empty_list_with_the_reason_not_an_error(workspace):
    document = api.resolve(workspace, "left-pad")
    assert document["candidates"] == [] and document["total"] == 0
    assert "left-pad" in document["reason"]
    assert document["notSearched"] == []
    empty = api.resolve(workspace, "   ")
    assert empty["candidates"] == [] and empty["reason"]


def test_kinds_narrow_the_answer(workspace):
    document = api.resolve(workspace, "app", kinds=["unit"])
    assert _handles(document) == ["unit:app"]


# --- a scan the store cannot answer for --------------------------------------------


def test_a_scan_without_a_store_names_what_it_could_not_search(tmp_path):
    copy = tmp_path / "old"
    shutil.copytree(OLD_SCAN, copy)
    assert not (copy / "evidence.db").exists()
    result = api.load_scan(str(copy))
    finding = result.findings[0]
    # Findings are still found from the findings document.
    by_rule = api.resolve(result, finding["rule"])
    assert [c["kind"] for c in by_rule["candidates"]] == ["finding"]
    # A component is not: the store is missing, and the answer says so
    # instead of reading as "no such package".
    document = api.resolve(result, "django")
    assert document["candidates"] == []
    assert {item["kind"] for item in document["notSearched"]} >= {"component", "unit", "file"}
    assert "evidence store" in document["notSearched"][0]["reason"]
    assert "depscan store rebuild" in document["notSearched"][0]["reason"]
    assert "not searched" in document["reason"]


def test_a_store_an_earlier_version_wrote_is_named_not_read(tmp_path):
    import sqlite3

    reports = workspace_scan(tmp_path / "scan")
    connection = sqlite3.connect(str(reports / "evidence.db"))
    connection.execute("DROP TABLE repository")
    connection.commit()
    connection.close()
    document = api.resolve(api.load_scan(str(reports)), "lodash")
    assert document["candidates"] == []
    assert "earlier dep-scan" in document["notSearched"][0]["reason"]


def test_resolving_never_writes_into_the_scan_directory(tmp_path):
    reports = workspace_scan(tmp_path / "scan")
    before = sorted(
        (str(p.relative_to(reports)), hashlib.sha256(p.read_bytes()).hexdigest())
        for p in reports.rglob("*")
        if p.is_file()
    )
    result = api.load_scan(str(reports))
    assert result.handle is not None
    for text in ("lodash", "app", "src/index.js", LODASH_ADVISORY, result.handle):
        api.resolve(result, text)
    after = sorted(
        (str(p.relative_to(reports)), hashlib.sha256(p.read_bytes()).hexdigest())
        for p in reports.rglob("*")
        if p.is_file()
    )
    assert after == before
    assert json.loads((reports / "depscan.manifest.json").read_text())["handle"] == result.handle


def test_the_other_advisories_and_components_of_the_fixture_resolve_too(workspace):
    assert _handles(api.resolve(workspace, EXPRESS_ADVISORY), "finding") == [
        _finding_id(workspace, EXPRESS_ADVISORY)
    ]
    assert _handles(api.resolve(workspace, RUSTIX_ADVISORY), "finding") == [
        _finding_id(workspace, RUSTIX_ADVISORY)
    ]
    rustix = api.resolve(workspace, "rustix")["candidates"][0]
    assert rustix["units"] == ["tools"] and rustix["projectCount"] == 2
    assert [c["version"] for c in api.resolve(workspace, "semver")["candidates"]] == ["7.5.0"]
    assert LODASH_NEW  # the monorepo fixture's second version is not in the workspace
    assert EXPRESS and BABEL and SEMVER and RUSTIX


# --- spellings the store holds next to each other -----------------------------------------


@pytest.fixture
def extended(tmp_path):
    """A copy of the workspace scan whose store also declares packages that
    test the edges of matching: two Go modules that differ in case, a
    package named like an evidence id, and a package nine projects declare,
    one of them with a qualifier."""
    import sqlite3

    scan = workspace_scan(tmp_path / "scan")
    conn = sqlite3.connect(str(scan / "evidence.db"))
    rows = [
        ("pkg:golang/github.com/Sirupsen/logrus@v1.0.0", "app", "go", "app"),
        ("pkg:golang/github.com/sirupsen/logrus@v1.9.0", "app", "go", "app"),
        ("pkg:npm/ev-emitter@2.1.2", "app", "js", "app"),
    ]
    rows += [("pkg:npm/zzq@1.0.0", "lib", "js", f"t{n}") for n in range(1, 9)]
    rows.append(("pkg:npm/zzq@1.0.0?arch=x64", "lib", "js", "t9"))
    for purl, unit, project_type, token in rows:
        comparable = purl.split("?", 1)[0]
        name, version = comparable.rsplit("/", 1)[1].split("@")
        conn.execute(
            "INSERT INTO component (purl, comparable, repository, project_type, token, bom_ref, "
            "name, version, scope) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'required')",
            (purl, comparable, unit, project_type, token, purl, name, version),
        )
    conn.commit()
    conn.close()
    return api.load_scan(str(scan))


def test_a_purl_without_a_version_keeps_the_case_of_its_path(extended):
    document = api.resolve(extended, "pkg:golang/github.com/sirupsen/logrus")
    assert [c["comparablePurl"] for c in document["candidates"]] == [
        "pkg:golang/github.com/sirupsen/logrus@v1.9.0"
    ]
    # The purl type is case-insensitive.
    typed = api.resolve(extended, "pkg:GOLANG/github.com/Sirupsen/logrus@v1.0.0")
    assert [c["comparablePurl"] for c in typed["candidates"]] == [
        "pkg:golang/github.com/Sirupsen/logrus@v1.0.0"
    ]


@pytest.mark.parametrize("version", ["", "@v1.9.0"])
def test_a_purl_finds_a_package_whose_name_is_in_lower_case(extended, version):
    document = api.resolve(extended, "pkg:golang/github.com/SirUpsen/Logrus" + version)
    found = [c["comparablePurl"] for c in document["candidates"]]
    assert "pkg:golang/github.com/sirupsen/logrus@v1.9.0" in found
    assert api.resolve(extended, "pkg:golang/github.com/SirUpsen/Log" + version)["total"] == 0


def test_a_package_named_like_an_evidence_id_is_searched_by_name(extended):
    document = api.resolve(extended, "ev-emitter")
    assert [c["purl"] for c in document["candidates"]] == ["pkg:npm/ev-emitter@2.1.2"]
    assert handles.handle_kind("ev-0123456789abcdef-2") == "evidence"
    assert handles.handle_kind("ev-emitter") is None


def test_a_qualifier_narrows_among_every_project_not_only_those_listed(extended):
    plain = api.resolve(extended, "pkg:npm/zzq@1.0.0")
    assert plain["total"] == 1
    assert plain["candidates"][0]["projectCount"] == 9
    assert len(plain["candidates"][0]["projects"]) == resolve_lib.MAX_PROJECTS_PER_CANDIDATE
    narrowed = api.resolve(extended, "pkg:npm/zzq@1.0.0?arch=x64")
    assert narrowed["total"] == 1
    assert api.resolve(extended, "pkg:npm/zzq@1.0.0?arch=arm64")["total"] == 0


def test_a_longer_scan_handle_names_the_scan(workspace):
    from depscan.lib import scan_directory

    manifest = scan_directory.read_manifest(str(workspace.reports_dir))
    assert manifest is not None
    digest = hashlib.sha256(handles.canonical_manifest_json(manifest).encode()).hexdigest()
    longer = "sc-" + digest[:20]
    assert [c["kind"] for c in api.resolve(workspace, longer)["candidates"]] == ["scan"]
    assert api.query(workspace, scan=longer)["total"] == len(workspace.findings)
    assert api.query(workspace, scan=" " + workspace.handle)["total"] == len(workspace.findings)
    wrong = "sc-" + digest[:12] + ("0" if digest[12] != "0" else "1")
    assert api.resolve(workspace, wrong)["candidates"] == []
    assert api.query(workspace, scan=wrong)["total"] == 0


def test_a_purl_with_an_encoded_question_mark_keeps_its_name():
    from analysis_lib.purls import comparable_purl

    assert comparable_purl("pkg:generic/a%3Fb@1?arch=x") == "pkg:generic/a?b@1"
    assert comparable_purl("pkg:npm/%40babel/core@7.0.0?x=y#sub") == "pkg:npm/@babel/core@7.0.0"


def test_an_asset_is_a_candidate_and_why_explains_it(tmp_path):
    """A finding that names an asset resolves by the asset's identity and by
    its ref, one candidate per identity, and ``depscan why`` explains the
    asset: the findings that name it and the evidence they cite."""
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
    identity = "kind=Pod;namespace=web;name=api;container=proxy"
    document["findings"].append(
        {
            "id": "dsf1:" + "e" * 64,
            "category": "isolation",
            "rule": "ISO-POD-HOST-NAMESPACE",
            "title": "The pod shares the host's process namespace",
            "severity": "high",
            "assets": [{"ref": "workload/web/api", "type": "workload", "identity": identity}],
            "isolation": {"boundary": "container-host", "kind": "configuration"},
            "coverage": {"state": "assessed"},
            "producer": {"name": "dep-scan", "version": "7.0.0.dev0"},
        }
    )
    findings_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    scan = api.load_scan(str(scan_dir))
    by_identity = api.resolve(scan, identity)
    assert [c["kind"] for c in by_identity["candidates"]] == ["asset"]
    candidate = by_identity["candidates"][0]
    assert candidate["assetType"] == "workload"
    assert candidate["refs"] == ["workload/web/api"]
    assert document["findings"][-1]["id"] in candidate["findingIds"]
    assert candidate["handle"] == f"workload/{identity}"
    by_ref = api.resolve(scan, "workload/web/api")
    assert [c["handle"] for c in by_ref["candidates"]] == [f"workload/{identity}"]
    by_handle = api.resolve(scan, f"workload/{identity}")
    assert [c["handle"] for c in by_handle["candidates"]] == [f"workload/{identity}"]
    assert api.resolve(scan, f"service/{identity}")["candidates"] == []
    assert api.resolve(scan, "not-an-asset-we-know")["candidates"] == []


def test_an_asset_candidate_caps_its_refs_and_finding_ids(tmp_path):
    """An asset that many findings name, each with its own ref, lists at
    most the cap of refs and finding ids and counts them all."""
    from depscan.lib import resolve as resolve_lib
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
    identity = "oid=1.2.840.113549.2.5"
    total = resolve_lib.MAX_ASSET_FINDING_IDS + 5
    for index in range(total):
        document["findings"].append(
            {
                "id": f"dsf1:{index:064x}",
                "category": "crypto",
                "rule": "CBS-001",
                "title": "Broken hash function",
                "severity": "high",
                "assets": [
                    {
                        "ref": f"crypto/algorithm/md5-{index}@1.2.840.113549.2.5",
                        "type": "crypto-asset",
                        "identity": identity,
                    }
                ],
                "coverage": {"state": "assessed"},
                "producer": {"name": "cdx-audit", "version": "13.10.0"},
            }
        )
    findings_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    scan = api.load_scan(str(scan_dir))
    (candidate,) = api.resolve(scan, identity)["candidates"]
    assert len(candidate["findingIds"]) == resolve_lib.MAX_ASSET_FINDING_IDS
    assert candidate["findingCount"] == total
    assert len(candidate["refs"]) == resolve_lib.MAX_ASSET_REFS
    assert candidate["refCount"] == total
    explained = api.why(scan, identity)
    assert explained["findings"]["list"]["total"] == total
    assert any(
        gap["fact"] == "the refs the findings spell the asset with"
        for gap in explained.get("notAssessed") or []
    )
