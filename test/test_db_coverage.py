"""Coverage gaps and stale shards as scan state.

A scan against a partial or stale database must never read as clean. These
tests build a real shard store in a temporary directory with vdb's own
functions (a small full database ingested through OSVSource, split with
``shard_split.split_db``); nothing about ``coverage_for_types`` is stubbed.
One shard is removed and another's build date moved back, and the search
path, the finding coverage and the manifest must show both conditions
separately. The positive control is the same store with both shards present
and fresh, which must show no gap at all.

A stale shard still matches: its findings stay assessed and in focus, with a
separate ``data-stale`` reason, and its components are listed as not
assessed for freshness. A type with no data is not assessed. Neither kind
is ever counted as a clean component.
"""

import json
import os
import shutil
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from analysis_lib.dbcoverage import OS_TYPES, DatabaseCoverage
from analysis_lib.vdr import VDRAnalyzer
from depscan.lib import scan_directory
from depscan.lib.vdb_setup import connect_shard_as_main

NPM_PURL = "pkg:npm/lodash.isboolean@3.0.3"
PYPI_PURL = "pkg:pypi/django-cors-headers@3.4.0"
MAVEN_PURL = "pkg:maven/ant-launcher/ant-launcher@1.9.4"

SYNTHETIC_ADVISORIES = [
    {
        "id": "GHSA-test-npm-seam",
        "modified": "2024-01-01T00:00:00Z",
        "published": "2024-01-01T00:00:00Z",
        "aliases": ["CVE-2024-0001"],
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "lodash.isboolean"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "4.0.0"}],
                    }
                ],
                "versions": ["3.0.3"],
            }
        ],
    },
    {
        "id": "GHSA-test-pypi-seam",
        "modified": "2024-01-01T00:00:00Z",
        "published": "2024-01-01T00:00:00Z",
        "aliases": ["CVE-2024-0002"],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "django-cors-headers"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "3.0"}, {"fixed": "3.14.0"}],
                    }
                ],
            }
        ],
    },
    {
        "id": "GHSA-test-maven-seam",
        "modified": "2024-01-01T00:00:00Z",
        "published": "2024-01-01T00:00:00Z",
        "affected": [
            {
                "package": {"ecosystem": "Maven", "name": "ant-launcher"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "1.10.12"}],
                    }
                ],
            }
        ],
    },
]


def _ingest_synthetic_db(db_dir):
    """A small full database with npm and pypi rows, built with vdb's own
    source and store, ready for the splitter."""
    from vdb.lib import db as db_lib
    from vdb.lib.osv import OSVSource

    os.makedirs(db_dir, exist_ok=True)
    db_file = os.path.join(db_dir, "data.vdb7")
    index_file = os.path.join(db_dir, "data.index.vdb7")
    db_lib.reset_connections()
    db_lib.get(db_file, index_file)
    db_lib.clear_all()
    osv = OSVSource()
    osv.db_conn, osv.index_conn = db_lib.get(db_file, index_file)
    for advisory in SYNTHETIC_ADVISORIES:
        vulns = osv.convert(advisory)
        assert vulns, f"fixture setup failed: {advisory['id']} converted to nothing"
        osv.store(vulns)
    db_lib.optimize_and_close_all()
    db_lib.reset_connections()
    with open(os.path.join(db_dir, "vdb.meta"), "w", encoding="utf-8") as fh:
        json.dump(
            {
                "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "cve_data_count": 0,
                "cve_index_count": 0,
                "include_metadata": False,
                "sources": ["OSVSource"],
            },
            fh,
        )
    return db_file, index_file


def _build_store(tmp_path, monkeypatch, shards, stale, connect):
    """An isolated database home whose shard store is split from the
    synthetic full database with vdb's own splitter. The shards named in
    *stale* have their build date moved back 40 days, and *connect* is the
    shard connected as the main database, as a shard-mode scan sees it.

    vdb's staleness is relative: a shard lags its siblings, so a store needs
    at least one fresh shard beside a stale one."""
    from vdb.lib import config, shard_split

    home = tmp_path.resolve() / "vdb-home"
    home.mkdir()
    monkeypatch.setenv("VDB_HOME", str(home))
    monkeypatch.setattr(config, "DATA_DIR", str(home))
    monkeypatch.setattr(config, "VDB_BIN_FILE", str(home / "data.vdb7"))
    monkeypatch.setattr(config, "VDB_BIN_INDEX", str(home / "data.index.vdb7"))
    monkeypatch.setattr(config, "VDB_METADATA_FILE", str(home / "vdb.meta"))
    store = (home / "shards").resolve()
    monkeypatch.setattr(config, "VDB_SHARDS_DIR", str(store))

    db_file, index_file = _ingest_synthetic_db(str(tmp_path.resolve() / "full-db"))
    shard_split.split_db(db_file, index_file, str(store), shards=tuple(shards))
    for name in stale:
        meta_path = store / name / "vdb.meta"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["created_utc"] = (datetime.now(timezone.utc) - timedelta(days=40)).isoformat(
            timespec="seconds"
        )
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
    connect_shard_as_main(str(store / connect), str(store))
    return store, home


@pytest.fixture
def store_env(tmp_path, monkeypatch):
    """Build a shard store on demand, and close its connections after."""
    from vdb.lib import db as db_lib, shard_store

    db_lib.reset_connections()
    shard_store.reset()

    def build(shards, stale, connect):
        store = _build_store(tmp_path, monkeypatch, shards, stale, connect)
        shard_store.reset()
        return store

    yield build
    db_lib.reset_connections()
    shard_store.reset()


@pytest.fixture
def shard_scan_env(store_env):
    """A store with a fresh pypi shard, a fresh maven shard and an npm shard
    whose build date is moved back 40 days; the npm shard is connected."""
    return store_env(("npm", "pypi", "maven"), ("npm",), "npm")


def _run_matching(pkg_list, coverage=None, requested_types=None):
    """The database stage's shard report and the matching stage's analyzer
    over a package list, against the connected shard store.

    ``report_shard_coverage`` is the real function ``stage_database`` calls
    once the shards are connected; the refresh it would trigger is already
    satisfied by the store. *requested_types* are the types the database
    stage knew before matching, the package list's own types by default."""
    from analysis_lib import VdrAnalysisKV
    from analysis_lib.dbcoverage import components_by_type
    from depscan.lib.vdb_setup import report_shard_coverage
    from vdb.lib import config

    if coverage is None:
        coverage = DatabaseCoverage()
    report_shard_coverage(
        sorted(requested_types or components_by_type(pkg_list)),
        store_dir=str(config.VDB_SHARDS_DIR),
        coverage_sink=coverage,
    )
    options = VdrAnalysisKV(
        "bom",
        [],
        pkg_aliases={},
        purl_aliases={},
        suggest_mode=False,
        scoped_pkgs={},
        no_vuln_table=True,
        pkg_list=pkg_list,
        logger=None,
        database_coverage=coverage,
    )
    result = VDRAnalyzer(vdr_options=options).process()
    return coverage, result


def _purl_pkg(purl):
    from vdb.lib.utils import parse_purl

    parsed = parse_purl(purl)
    parsed["purl"] = purl
    return parsed


def _findings_for(result, purl):
    return [f for f in result.findings if purl in (f.get("components") or [])]


def _scan_dir_with_stages(tmp_path, project_types=("javascript", "python")):
    """A scan directory whose database stage and per-type matching stages
    completed, the way a scan records them."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    scan_dir = scan_directory.ScanDirectory(str(reports_dir), depscan_version="7.0.0.dev0")
    scan_dir.record_stage("database", "completed", capabilities=["vulnerabilities"])
    for project_type in project_types:
        scan_dir.record_stage(
            "matching", "completed", project_type=project_type, capabilities=["vulnerabilities"]
        )
    return scan_dir


def test_missing_and_stale_conditions_are_separate_and_not_clean(shard_scan_env, tmp_path):
    """One removed shard and one stale shard: both conditions land in the
    record and the manifest as two separate lists. The missing type's
    component is not assessed; the stale match keeps its finding, assessed,
    with the freshness caveat beside it."""
    store, home = shard_scan_env
    shutil.rmtree(os.path.join(str(store), "maven"))
    from vdb.lib import shard_store

    shard_store.reset()
    coverage, result = _run_matching(
        [_purl_pkg(NPM_PURL), _purl_pkg(PYPI_PURL), _purl_pkg(MAVEN_PURL)]
    )
    # Missing data: the maven component is recorded under its type.
    assert coverage.uncovered == {"maven": {MAVEN_PURL}}
    # Old data: the npm shard with its lag, the type it answered and the
    # component, and nothing about the fresh pypi shard.
    assert sorted(coverage.stale_shards) == ["npm"]
    npm_stale = coverage.stale_shards["npm"]
    assert npm_stale["types"] == {"npm"}
    assert npm_stale["components"] == {NPM_PURL}
    assert npm_stale["lagDays"] is not None and npm_stale["lagDays"] > 39
    assert coverage.missing_reason_for_type("maven") == "no database coverage for maven"
    assert (
        coverage.stale_reason_for_type("npm")
        == "database shard npm is 40 days behind its siblings"
    )
    assert coverage.missing_reason_for_type("npm") is None
    assert coverage.stale_reason_for_type("maven") is None
    assert coverage.coverage_for_type("pypi") is None

    assert result.success and result.findings
    stale_findings = _findings_for(result, NPM_PURL)
    assert stale_findings, "the stale shard must still match its advisory"
    for finding in stale_findings:
        assert finding["coverage"]["state"] == "assessed"
        reason = finding["coverage"]["reasons"][0]
        assert reason["reason"] == "data-stale"
        assert reason["detail"] == "database shard npm is 40 days behind its siblings"
    for finding in _findings_for(result, PYPI_PURL):
        assert finding["coverage"] == {"state": "assessed"}

    # The stage lines name each condition once.
    assert coverage.missing_lines() == [
        "no database coverage for maven: 1 component(s) were not assessed"
    ]
    assert len(coverage.stale_lines()) == 1
    assert coverage.stale_lines()[0].startswith(
        "database shard npm is 40 days behind its siblings: 1 npm component(s)"
    )

    # A manifest built from the record carries both lists as separate keys,
    # with the components of each.
    reports_dir = os.path.join(str(home), "reports")
    os.makedirs(reports_dir, exist_ok=True)
    scan_dir = scan_directory.ScanDirectory(reports_dir, depscan_version="7.0.0.dev0")
    manifest = scan_dir.build(
        options={},
        database_flavor=None,
        shards_used=["npm"],
        database_coverage=coverage,
    )
    db_block = manifest["database"]["coverage"]
    assert db_block["uncoveredTypes"] == [{"type": "maven", "components": [MAVEN_PURL]}]
    [stale_entry] = db_block["staleShards"]
    assert stale_entry["name"] == "npm"
    assert stale_entry["types"] == ["npm"]
    assert stale_entry["components"] == [NPM_PURL]
    assert stale_entry["lagDays"] == round(stale_entry["lagDays"], 1) > 39
    assert db_block["shardsConnected"] is True
    from analysis_lib.findings.schemas import load_schema
    import jsonschema

    jsonschema.validate(
        db_block,
        {
            **load_schema("depscan-manifest")["$defs"]["database"]["properties"]["coverage"],
        },
    )


def test_a_fresh_complete_store_reports_no_gap(shard_scan_env):
    """Positive control: the same store with every shard present and fresh
    answers every type; no gap, no staleness, findings stay assessed."""
    from vdb.lib import shard_store

    store, _home = shard_scan_env
    npm_meta_path = os.path.join(str(store), "npm", "vdb.meta")
    meta = json.loads(open(npm_meta_path, encoding="utf-8").read())
    meta["created_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with open(npm_meta_path, "w", encoding="utf-8") as fh:
        json.dump(meta, fh)
    shard_store.reset()
    coverage, result = _run_matching(
        [_purl_pkg(NPM_PURL), _purl_pkg(PYPI_PURL), _purl_pkg(MAVEN_PURL)]
    )
    assert coverage.uncovered == {}
    assert coverage.stale_shards == {}
    assert coverage.missing_lines() == coverage.stale_lines() == []
    assert coverage.summary_lines() == []
    assert result.success and result.findings
    for finding in result.findings:
        assert finding["coverage"]["state"] == "assessed"


def test_a_stale_shard_finding_stays_in_focus_and_the_verdict_counts_it(shard_scan_env, tmp_path):
    """The npm finding matched from the stale shard is a real match: the
    focus set includes it, the verdict counts it as needing action, and the
    freshness caveat is one coverage gap beside it, not an exclusion."""
    from depscan.lib import focus as focus_lib, pipeline

    coverage, result = _run_matching([_purl_pkg(NPM_PURL), _purl_pkg(PYPI_PURL)])
    assert result.findings is not None
    findings = [dict(f) for f in result.findings]
    scan_dir = _scan_dir_with_stages(tmp_path)
    pipeline.record_database_coverage(
        SimpleNamespace(database_coverage=coverage, scan_dir=scan_dir)
    )
    # A table that includes every vulnerability, so the only reason a
    # finding could leave the focus set is its coverage.
    rules_path = tmp_path / "focus-rules.yaml"
    rules_path.write_text(
        "limit: 10\nrules:\n  - id: every-vulnerability\n    description: Every vulnerability.\n"
        "    match:\n      category: vulnerability\n    action: include\n",
        encoding="utf-8",
    )
    from analysis_lib.findings.focus_rules import load_focus_rules

    doc = focus_lib.build_focus(
        findings,
        manifest={"stages": scan_dir.stages},
        rules=load_focus_rules(str(rules_path)),
    )
    verdict = doc["verdict"]
    focused = {c for item in doc["items"] for c in item.get("components") or []}
    assert NPM_PURL in focused, doc["excluded"]
    assert "not-assessed" not in verdict["excludedByReason"]
    assert verdict["focusCount"] == len(findings) >= 2
    assert verdict["notAssessedFindings"] == 0
    assert verdict["notAssessedStagesTotal"] == 1
    assert (
        "database shard npm is 40 days behind its siblings"
        in verdict["notAssessedStages"][0]["reason"]
    )


def test_a_lagging_group_shard_says_nothing_about_a_type_a_fresh_shard_answers(store_env):
    """vdb answers npm from the per-type npm shard, the most specific one, so
    the lagging app group shard that also lists npm does not make npm stale.
    Maven, which only the app shard serves here, is answered from old data."""
    store_env(("app", "npm", "pypi"), ("app",), "npm")
    coverage, result = _run_matching([_purl_pkg(NPM_PURL), _purl_pkg(MAVEN_PURL)])
    assert coverage.stale_reason_for_type("npm") is None
    for finding in _findings_for(result, NPM_PURL):
        assert finding["coverage"] == {"state": "assessed"}
    # Positive control: the app shard does lag, and answers maven.
    assert sorted(coverage.stale_shards) == ["app"]
    assert coverage.stale_shards["app"]["types"] == {"maven"}
    assert coverage.stale_shards["app"]["components"] == {MAVEN_PURL}


def test_a_lagging_shard_the_scan_does_not_read_is_not_recorded(store_env):
    """A stale maven shard says nothing about a scan of npm and pypi."""
    store_env(("npm", "pypi", "maven"), ("maven",), "npm")
    coverage, result = _run_matching([_purl_pkg(NPM_PURL), _purl_pkg(PYPI_PURL)])
    assert coverage.stale_shards == {}
    assert coverage.to_manifest()["staleShards"] == []
    assert coverage.summary_lines() == []
    assert result.findings is not None
    for finding in result.findings:
        assert finding["coverage"] == {"state": "assessed"}
    # Positive control: vdb does call the maven shard stale.
    assert list(coverage.lagging_shards) == ["maven"]


def test_an_app_flavor_records_only_the_os_types_its_build_drops():
    """An application-only database is built with the OS feeds dropped, so
    the OS purl types are its gap; every application type, the ones outside
    vdb's app group shard included, is inside its scope."""
    assert set(OS_TYPES) == {"alpm", "apk", "deb", "rpm"}
    coverage = DatabaseCoverage(flavor="app-only")
    inside = [
        "pkg:pub/http@0.13.0",
        "pkg:hex/plug@1.0.0",
        "pkg:swift/github.com/apple/swift-nio@2.0.0",
        "pkg:cocoapods/AFNetworking@2.0.0",
        "pkg:generic/openssl@1.1.1",
        NPM_PURL,
    ]
    outside = [
        "pkg:deb/debian/rails@2:6.1.7",
        "pkg:rpm/redhat/openssl@1.1.1",
        "pkg:apk/alpine/zlib@1.2.11",
        "pkg:alpm/arch/glibc@2.33",
    ]
    coverage.record_components([{"purl": p} for p in inside + outside])
    assert sorted(coverage.uncovered) == ["alpm", "apk", "deb", "rpm"]
    assert coverage.missing_reason_for_type("deb") == "no database coverage for deb"
    # A complete database of the full flavor covers everything it carries.
    full = DatabaseCoverage(flavor="full")
    full.record_components([{"purl": p} for p in outside])
    assert full.uncovered == {}


def test_a_shard_store_is_never_judged_by_a_flavor(shard_scan_env):
    """The database stage resolves a flavor even in shard mode; the shard
    store says itself what it covers, so the flavor's scope never applies,
    and the fix it names is the shard download."""
    store, _home = shard_scan_env
    shutil.rmtree(os.path.join(str(store), "maven"))
    from vdb.lib import shard_store

    shard_store.reset()
    coverage = DatabaseCoverage(flavor="app-only")
    coverage, _result = _run_matching(
        [_purl_pkg(NPM_PURL), _purl_pkg(MAVEN_PURL), _purl_pkg("pkg:deb/debian/zlib@1.2")],
        coverage=coverage,
    )
    assert coverage.shards_connected
    # deb has no shard in this store: it is missing for that reason, and
    # maven is missing although the app-only flavor would cover it.
    assert sorted(coverage.uncovered) == ["deb", "maven"]
    assert not coverage.note_flavor_scope("rpm", "pkg:rpm/redhat/openssl@1.1.1")
    [missing_line] = [line for line in coverage.summary_lines() if "coverage" in line]
    assert "Fix: depscan vdb download --shards deb maven." in missing_line
    assert "--vdb-flavor" not in missing_line
    full = DatabaseCoverage(flavor="full", shards_connected=True)
    full.note_uncovered("cargo", "pkg:cargo/time@0.1.45")
    assert "depscan vdb download --shards cargo" in full.summary_lines()[0]


def test_each_condition_is_one_line_on_the_database_stage(shard_scan_env, tmp_path):
    """Two project types, one missing type and one stale shard: the
    database stage carries each condition once, written when every type's
    matching has run, and the per-type matching stages carry none of them.
    Writing again, as the end of the scan does, changes nothing."""
    from depscan.lib import focus as focus_lib, pipeline

    store, _home = shard_scan_env
    shutil.rmtree(os.path.join(str(store), "maven"))
    from vdb.lib import shard_store

    shard_store.reset()
    coverage, _r = _run_matching([_purl_pkg(NPM_PURL)])
    # The second project type's matching runs later and adds the gap.
    _c, _r = _run_matching([_purl_pkg(PYPI_PURL), _purl_pkg(MAVEN_PURL)], coverage=coverage)
    coverage.note_metadata_gap("the --severity search filter push-down")
    scan_dir = _scan_dir_with_stages(tmp_path)
    ctx = SimpleNamespace(database_coverage=coverage, scan_dir=scan_dir)
    pipeline.record_database_coverage(ctx)
    pipeline.record_database_coverage(ctx)
    database = next(s for s in scan_dir.stages if s["name"] == "database")
    assert database["status"] == "not-assessed"
    assert database["reason"] == "no database coverage for maven: 1 component(s) were not assessed"
    assert len(database["notAssessed"]) == 2
    assert database["notAssessed"][0].startswith("database shard npm is 40 days behind")
    assert database["notAssessed"][1].startswith("the database has no metadata tables")
    for stage in scan_dir.stages:
        if stage["name"] == "matching":
            assert "notAssessed" not in stage and stage["status"] == "completed"
    _gaps, total = focus_lib.coverage_gaps({"stages": scan_dir.stages})
    assert total == 3


def test_a_scan_without_a_database_stage_gets_one_entry(tmp_path):
    """A server request skips the database stage; its coverage still lands
    on one database entry, and a scan with no gap adds nothing."""
    from depscan.lib import pipeline

    scan_dir = _scan_dir_with_stages(tmp_path, ())
    scan_dir.stages.clear()
    clean = SimpleNamespace(database_coverage=DatabaseCoverage(), scan_dir=scan_dir)
    pipeline.record_database_coverage(clean)
    assert scan_dir.stages == []
    coverage = DatabaseCoverage(flavor="app-only")
    coverage.record_components([{"purl": "pkg:deb/debian/zlib@1.2"}])
    pipeline.record_database_coverage(
        SimpleNamespace(database_coverage=coverage, scan_dir=scan_dir)
    )
    assert scan_dir.stages == [
        {
            "name": "database",
            "status": "not-assessed",
            "capabilities": ["vulnerabilities"],
            "reason": "no database coverage for deb: 1 component(s) were not assessed",
        }
    ]


def test_a_vulnerabilities_requirement_fails_when_a_type_has_no_data(tmp_path):
    """A ``[[require]]`` entry for the vulnerabilities capability fails when
    components of a type the database has no data for were in the scan,
    for the whole scan and for the project type whose components were not
    covered, the way it fails on
    any stage recorded as not assessed. Old data alone does not fail it."""
    from analysis_lib.findings.decisions import RequireEntry, _require_result
    from depscan.lib import pipeline

    deb_purl = "pkg:deb/debian/zlib@1.2"
    coverage = DatabaseCoverage(flavor="app-only")
    coverage.record_components([{"purl": NPM_PURL}, {"purl": deb_purl}])
    scan_dir = _scan_dir_with_stages(tmp_path, project_types=("javascript", "os"))
    scans = [
        SimpleNamespace(project_type="javascript", pkg_list=[{"purl": NPM_PURL}]),
        SimpleNamespace(project_type="os", pkg_list=[{"purl": deb_purl}]),
    ]
    pipeline.record_database_coverage(
        SimpleNamespace(database_coverage=coverage, scan_dir=scan_dir, scans=scans)
    )
    database = next(stage for stage in scan_dir.stages if stage["name"] == "database")
    assert database["projectTypes"] == ["os"]
    for entry in (
        RequireEntry(capability="vulnerabilities"),
        RequireEntry(capability="vulnerabilities", project_type="os"),
    ):
        result = _require_result(entry, scan_dir.stages)
        assert result.status == "fail", entry
        assert "database (not-assessed)" in (result.reason or "")
    # The gap is the os type's: a requirement naming javascript, whose
    # components the database covered, passes.
    assert (
        _require_result(
            RequireEntry(capability="vulnerabilities", project_type="javascript"), scan_dir.stages
        ).status
        == "pass"
    )
    # Positive control: the same scan with every type covered passes.
    clean_dir = _scan_dir_with_stages(tmp_path / "clean")
    clean = DatabaseCoverage(flavor="app-only")
    clean.record_components([{"purl": NPM_PURL}])
    pipeline.record_database_coverage(SimpleNamespace(database_coverage=clean, scan_dir=clean_dir))
    assert _require_result(
        RequireEntry(capability="vulnerabilities"), clean_dir.stages
    ).status == ("pass")


def test_why_names_a_component_the_database_did_not_check(tmp_path):
    """``depscan why`` on a component of a type with no data, or one a
    lagging shard answered, says so instead of showing it as clean."""
    from depscan.lib import why

    deb = "pkg:deb/debian/zlib@1.2"
    manifest = {
        "database": {
            "coverage": {
                "uncoveredTypes": [{"type": "deb", "components": [deb]}],
                "staleShards": [
                    {
                        "name": "npm",
                        "lagDays": 40.2,
                        "types": ["npm"],
                        "components": [NPM_PURL],
                    }
                ],
            }
        }
    }
    result = SimpleNamespace(
        reports_dir=str(tmp_path), handle=None, manifest=manifest, findings=[], vulnerabilities=[]
    )
    ctx = why.Context(result, None)
    ctx._placed = []
    ctx.need_store = lambda fact: False
    for purl, expected in (
        (deb, "no database coverage for deb, so the database did not check it"),
        (NPM_PURL, "database shard npm is 40 days behind its siblings"),
    ):
        ctx.not_assessed = []
        candidate = {
            "handle": purl,
            "purl": purl,
            "comparablePurl": why.handles_comparable(purl),
        }
        document = why.why_component(ctx, candidate)
        assert document["findings"]["byGrade"] == {} or not document["findings"]["list"]
        reasons = [entry["reason"] for entry in ctx.not_assessed]
        assert any(expected in reason for reason in reasons), reasons
    # Positive control: a covered component gets no database note.
    ctx.not_assessed = []
    why.why_component(
        ctx,
        {
            "handle": PYPI_PURL,
            "purl": PYPI_PURL,
            "comparablePurl": why.handles_comparable(PYPI_PURL),
        },
    )
    assert not any("database" in entry["reason"] for entry in ctx.not_assessed)


def test_a_server_request_starts_from_the_prepared_database(monkeypatch):
    """A request skips the database stage; its coverage record starts from
    the flavor, shard store and build date the server prepared."""
    from depscan import api
    from depscan.lib import pipeline

    startup = SimpleNamespace(
        vdb_flavor="app-only",
        shards_connected=["npm"],
        database_coverage=DatabaseCoverage(
            flavor="app-only",
            shards_connected=True,
            build_date="2026-12-01T00:00:00+00:00",
            lagging_shards={"npm": 40.0},
        ),
    )
    seen = {}

    def fake_sequence(ctx, options, reporter, **kwargs):
        seen["ctx"] = ctx
        return api.ScanResult(reports_dir=str(options.reports_dir))

    monkeypatch.setattr(api, "_run_stage_sequence", fake_sequence)
    monkeypatch.setattr(pipeline, "configure_output", lambda ctx: None)
    options = api.scan_options(bom="unused.json", reports_dir="unused", no_banner=True)
    api._run_stages(options, render=False, database=False, database_from=startup)
    ctx = seen["ctx"]
    assert ctx.vdb_flavor == "app-only"
    assert ctx.shards_connected == ["npm"]
    assert ctx.database_coverage is not startup.database_coverage
    assert ctx.database_coverage.flavor == "app-only"
    assert ctx.database_coverage.shards_connected is True
    assert ctx.database_coverage.lagging_shards == {"npm": 40.0}
    assert ctx.database_coverage.build_date == "2026-12-01T00:00:00+00:00"
    # The request's components land on its own record only.
    assert startup.database_coverage.uncovered == {}


def test_the_record_names_bom_purls_versionless_ones_and_no_empty_types(shard_scan_env):
    """The database stage knew of a cargo type no component carries; it is
    not listed. A mixed-case purl of a type with no data is listed as the
    BOM spells it, and a versionless one, which the search skips, is counted
    too."""
    store, _home = shard_scan_env
    shutil.rmtree(os.path.join(str(store), "pypi"))
    from vdb.lib import shard_store

    shard_store.reset()
    mixed = "pkg:pypi/Django@3.0.1"
    versionless = "pkg:pypi/requests"
    coverage, _result = _run_matching(
        [_purl_pkg(NPM_PURL), _purl_pkg(mixed), {"name": "requests", "purl": versionless}],
        requested_types=["cargo", "npm", "pypi"],
    )
    assert coverage.to_manifest()["uncoveredTypes"] == [
        {"type": "pypi", "components": sorted([mixed, versionless])}
    ]
    assert "cargo" not in " ".join(coverage.summary_lines())
    assert "2 component(s) not assessed" in coverage.summary_lines()[0]


def test_the_console_summary_rounds_the_lag_and_says_it_is_relative():
    coverage = DatabaseCoverage(shards_connected=True)
    record = SimpleNamespace(
        name="npm", raw={"created_utc": "2026-10-01T00:00:00+00:00"}, build_id="b1"
    )
    coverage.lagging_shards = {"npm": 40.4567}
    coverage.note_stale_component(record, "npm", NPM_PURL)
    [line] = coverage.summary_lines()
    assert "npm (40 days behind its siblings)" in line
    assert "days old" not in line and "40.4567" not in line
    assert coverage.to_manifest()["staleShards"][0]["lagDays"] == 40.5
    assert coverage.to_manifest()["staleShards"][0]["builtUtc"] == "2026-10-01T00:00:00+00:00"


def test_the_database_stage_records_the_build_date_without_a_doctor_report(tmp_path, monkeypatch):
    """The manifest's coverage block carries the database's build date,
    read from its metadata, whether or not a doctor report ran."""
    from depscan.cli_options import build_parser
    from depscan.lib import pipeline, vdb_setup
    from vdb.lib import config

    meta = tmp_path / "vdb.meta"
    meta.write_text(json.dumps({"created_utc": "2026-12-01T06:00:00+00:00"}), encoding="utf-8")
    monkeypatch.setattr(config, "VDB_METADATA_FILE", str(meta))
    monkeypatch.setattr(
        vdb_setup, "resolve_scan_vdb_image", lambda args: ("oras://vdb-img", False, "app-only")
    )
    monkeypatch.setattr(vdb_setup, "vdb_download_needed", lambda url, data_dir: (False, None))
    monkeypatch.setattr(vdb_setup, "configure_vdb_readonly", lambda: None)
    monkeypatch.setattr(vdb_setup, "ensure_vdb_usable", lambda: None)
    monkeypatch.setattr(pipeline, "VDB_USE_SHARDS", False)
    reports = tmp_path / "reports"
    args = build_parser().parse_args(["--reports-dir", str(reports), "--no-banner", "--bom", "x"])
    ctx = pipeline.build_context(args)
    pipeline.stage_database(ctx)
    assert ctx.database_coverage is not None
    assert ctx.database_coverage.build_date == "2026-12-01T06:00:00+00:00"
    reports.mkdir()
    manifest = scan_directory.ScanDirectory(str(reports), depscan_version="7.0.0.dev0").build(
        options={},
        database_flavor="app-only",
        shards_used=[],
        database_coverage=ctx.database_coverage,
    )
    assert manifest["database"]["coverage"]["buildDate"] == "2026-12-01T06:00:00+00:00"
    assert manifest["database"]["coverage"]["shardsConnected"] is False


def test_an_offline_scan_puts_the_auto_fetch_settings_back(tmp_path, monkeypatch):
    """The offline database stage turns vdb's auto-fetch off for the
    process; when the scan ends, a later scan in the same process sees the
    settings it had before."""
    from depscan import api
    from depscan.cli_options import build_parser
    from depscan.lib import pipeline, vdb_setup
    import vdb.lib.config as vdb_lib_config

    monkeypatch.setenv("VDB_AUTO_FETCH", "true")
    monkeypatch.setattr(vdb_lib_config, "VDB_AUTO_FETCH", True)
    monkeypatch.setattr(
        vdb_setup, "resolve_scan_vdb_image", lambda args: ("oras://vdb-img", False, "app-only")
    )
    monkeypatch.setattr(vdb_setup, "configure_vdb_readonly", lambda: None)
    monkeypatch.setattr(vdb_setup, "ensure_vdb_usable", lambda: None)
    monkeypatch.setattr(pipeline, "VDB_USE_SHARDS", False)
    reports = tmp_path / "reports"
    args = build_parser().parse_args(
        ["--reports-dir", str(reports), "--no-banner", "--bom", "x", "--vdb-offline"]
    )
    ctx = pipeline.build_context(args)
    pipeline.stage_database(ctx)
    assert os.environ["VDB_AUTO_FETCH"] == "false"
    assert vdb_lib_config.VDB_AUTO_FETCH is False
    pipeline.restore_auto_fetch(ctx)
    assert os.environ["VDB_AUTO_FETCH"] == "true"
    assert vdb_lib_config.VDB_AUTO_FETCH is True

    # The API's scan runner restores them however the scan ends.
    def stopped_sequence(run_ctx, options, reporter, **kwargs):
        pipeline.stage_database(run_ctx)
        raise api.ScanError("stopped")

    monkeypatch.setattr(api, "_run_stage_sequence", stopped_sequence)
    monkeypatch.setattr(pipeline, "configure_output", lambda run_ctx: None)
    monkeypatch.delenv("VDB_AUTO_FETCH")
    with pytest.raises(api.ScanError):
        api._run_stages(
            api.scan_options(bom="x", reports_dir=str(reports), no_banner=True, vdb_offline=True),
            render=False,
            database=True,
        )
    assert "VDB_AUTO_FETCH" not in os.environ
    assert vdb_lib_config.VDB_AUTO_FETCH is True
