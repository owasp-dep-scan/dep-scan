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
from pathlib import Path
from types import SimpleNamespace

import pytest

from analysis_lib import search
from analysis_lib.dbcoverage import (
    DATA_MISSING,
    NO_ADVISORY_SOURCE,
    IDENTITY_UNKNOWN,
    OS_TYPES,
    VERSION_NOT_COMPARABLE,
    DatabaseCoverage,
)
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


# --- components a complete database cannot check ------------------------------


BAZEL_PURL = "pkg:bazel/rules_cc@0.0.9"
CONAN_OPENSSL_PURL = "pkg:conan/openssl@3.0.5"
CONAN_SNAPSHOT_PURL = "pkg:conan/stb@cci.20240531"
CONAN_PRIVATE_PURL = "pkg:conan/private-recipe@1.0.0"

#: A vuln entry shaped like the ones the search returns, for the finding
#: coverage tests.
UNMAPPED_VULN = {
    "id": "CVE-2024-0101",
    "bom-ref": "CVE-2024-0101/pkg:conan/private-recipe@1.0.0",
    "affects": [{"ref": "pkg:conan/private-recipe@1.0.0"}],
    "ratings": [{"severity": "high", "score": 8.1, "method": "CVSSv31"}],
}


@pytest.fixture
def complete_db_env(tmp_path, monkeypatch):
    """A complete (non-shard) synthetic database connected as the main one:
    npm and pypi rows, and no rows for any other type. Searches and row
    probes read it, and shard mode stays off."""
    from vdb.lib import config, db as db_lib, shard_store

    home = tmp_path.resolve() / "vdb-home"
    home.mkdir()
    monkeypatch.setenv("VDB_HOME", str(home))
    monkeypatch.setattr(config, "DATA_DIR", str(home))
    db_file, index_file = _ingest_synthetic_db(str(home))
    monkeypatch.setattr(config, "VDB_BIN_FILE", db_file)
    monkeypatch.setattr(config, "VDB_BIN_INDEX", index_file)
    monkeypatch.setattr(config, "VDB_METADATA_FILE", str(home / "vdb.meta"))
    monkeypatch.setattr(config, "VDB_SHARDS_DIR", str(home / "shards"))
    db_lib.reset_connections()
    db_lib.get(db_file, index_file)
    shard_store.reset()
    yield home
    db_lib.reset_connections()
    shard_store.reset()


def _run_complete_matching(pkg_list, coverage=None):
    """The matching stage's analyzer over a package list against the
    connected complete database. There is no shard report: a complete
    database is the main one, not a store. The record says a complete
    database is connected, as the database stage sets it before matching runs."""
    from analysis_lib import VdrAnalysisKV
    from analysis_lib.vdr import VDRAnalyzer

    if coverage is None:
        coverage = DatabaseCoverage(
            complete_database=True, build_date="2026-12-01T00:00:00+00:00", flavor="full"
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


def test_a_complete_database_records_the_components_it_cannot_check(complete_db_env):
    """A scan against a complete database: the npm component
    is matched and assessed, the mapped Conan recipe is a normal answer,
    and the components vdb says it cannot check (no rows for the type, a
    snapshot version, a recipe with no identity mapping) are recorded per
    component instead of reading as clean."""
    coverage, result = _run_complete_matching(
        [
            _purl_pkg(NPM_PURL),
            _purl_pkg(CONAN_OPENSSL_PURL),
            _purl_pkg(BAZEL_PURL),
            _purl_pkg(CONAN_SNAPSHOT_PURL),
            _purl_pkg(CONAN_PRIVATE_PURL),
        ]
    )
    npm_findings = _findings_for(result, NPM_PURL)
    assert npm_findings, "the npm component must still be matched"
    for finding in npm_findings:
        assert finding["coverage"]["state"] == "assessed"
    # The mapped recipe is answered by vdb's identity table and checked
    # through its upstream locators: no record.
    assert CONAN_OPENSSL_PURL not in coverage.not_assessed
    assert coverage.not_assessed == {
        BAZEL_PURL: DATA_MISSING,
        CONAN_SNAPSHOT_PURL: VERSION_NOT_COMPARABLE,
        CONAN_PRIVATE_PURL: IDENTITY_UNKNOWN,
    }
    document = coverage.to_manifest()
    assert document["notAssessedComponents"] == [
        {"purl": BAZEL_PURL, "reason": DATA_MISSING},
        {"purl": CONAN_PRIVATE_PURL, "reason": IDENTITY_UNKNOWN},
        {"purl": CONAN_SNAPSHOT_PURL, "reason": VERSION_NOT_COMPARABLE},
    ]
    # A complete database reports no uncovered types; this gap lives in
    # the per-component list, and the console names it with its count.
    assert document["uncoveredTypes"] == []
    [line] = [line for line in coverage.summary_lines() if line.startswith("Database lookup")]
    assert "3 component(s) were not assessed" in line
    assert "1 with no rows for their purl type" in line
    assert "1 with no identity mapping" in line
    assert "1 with a snapshot version" in line
    token, text = _component_answer(coverage, CONAN_PRIVATE_PURL)
    assert token == IDENTITY_UNKNOWN and "identity mapping" in text
    assert coverage.coverage_for_component(NPM_PURL) is None


def test_the_lookup_answers_are_batched_and_map_to_reason_tokens(complete_db_env, monkeypatch):
    """Each vdb answer means one dep-scan token. The questions are batched:
    a row-probed type is asked once for all its purls, a recipe type once
    per purl (a snapshot and a release of one recipe differ), and a probe
    that fails leaves its component with the flavor scope, never fails the
    scan."""
    from vdb.lib import search as vdb_search

    calls = []
    answers = {
        "pkg:npm/left-pad@1.0.0": {"status": "covered", "answerable": True},
        "pkg:conan/openssl@3.0.5": {
            "status": "mapped",
            "answerable": True,
            "locators": ["pkg:generic/openssl"],
        },
        "pkg:conan/private-recipe@1.0.0": {"status": "unmapped_recipe", "answerable": False},
        "pkg:conan/stb@cci.20240531": {"status": "unsupported_version", "answerable": False},
        "pkg:conan/stb@1.0.0": {"status": "mapped", "answerable": True},
        "pkg:bazel/rules_cc@0.0.9": {"status": "no_rows_for_type", "answerable": False},
    }

    def probe(purl):
        calls.append(purl)
        if purl == "pkg:zig/zig@0.11":
            raise RuntimeError("the probe blew up")
        return answers[purl]

    monkeypatch.setattr(vdb_search, "lookup_coverage", probe)
    coverage = DatabaseCoverage(complete_database=True, build_date="2026-12-01T00:00:00+00:00")
    coverage.record_components(
        [
            {"purl": p}
            for p in [
                "pkg:npm/left-pad@1.0.0",
                "pkg:npm/left-pad@1.0.1",
                "pkg:conan/openssl@3.0.5",
                "pkg:conan/private-recipe@1.0.0",
                "pkg:conan/stb@cci.20240531",
                "pkg:conan/stb@1.0.0",
                "pkg:bazel/rules_cc@0.0.9",
                "pkg:zig/zig@0.11",
            ]
        ]
    )
    assert coverage.not_assessed == {
        "pkg:conan/private-recipe@1.0.0": IDENTITY_UNKNOWN,
        "pkg:conan/stb@cci.20240531": VERSION_NOT_COMPARABLE,
        "pkg:bazel/rules_cc@0.0.9": DATA_MISSING,
    }
    # One call for npm's two versions and one for bazel (the answer is the
    # type's), one per conan purl, and the one zig call that raised.
    assert calls == [
        "pkg:npm/left-pad@1.0.0",
        "pkg:conan/openssl@3.0.5",
        "pkg:conan/private-recipe@1.0.0",
        "pkg:conan/stb@cci.20240531",
        "pkg:conan/stb@1.0.0",
        "pkg:bazel/rules_cc@0.0.9",
        "pkg:zig/zig@0.11",
    ]


def test_an_older_vdb_records_nothing_new(complete_db_env, monkeypatch):
    """A vdb without ``lookup_coverage`` and without the ``vdb.meta`` type
    list behaves exactly as before: nothing lands in the per-component
    list, and the application flavor's documented scope still records the
    OS types it was built without."""
    from vdb.lib import search as vdb_search

    monkeypatch.setattr(vdb_search, "lookup_coverage", None)
    coverage = DatabaseCoverage(
        flavor="app-only", complete_database=True, build_date="2026-12-01T00:00:00+00:00"
    )
    coverage.record_components([{"purl": NPM_PURL}, {"purl": "pkg:deb/debian/zlib@1.2"}])
    assert coverage.not_assessed == {}
    assert coverage.uncovered == {"deb": {"pkg:deb/debian/zlib@1.2"}}


def test_the_metadata_type_list_answers_when_the_helper_is_missing(complete_db_env, monkeypatch):
    """A vdb without the helper but with the ``purl_types.with_rows`` list
    in its metadata still names the types it holds no rows for, as
    ``data-missing``."""
    from vdb.lib import config, search as vdb_search

    monkeypatch.setattr(vdb_search, "lookup_coverage", None)
    meta_path = config.VDB_METADATA_FILE
    meta = json.loads(open(meta_path, encoding="utf-8").read())
    meta["purl_types"] = {"with_rows": ["npm", "pypi", "maven"]}
    with open(meta_path, "w", encoding="utf-8") as fh:
        json.dump(meta, fh)
    coverage = DatabaseCoverage(complete_database=True, build_date="2026-12-01T00:00:00+00:00")
    coverage.record_components([{"purl": NPM_PURL}, {"purl": BAZEL_PURL}])
    assert coverage.not_assessed == {BAZEL_PURL: DATA_MISSING}


def test_a_finding_on_a_component_the_database_cannot_check_is_not_assessed(complete_db_env):
    """A component-level answer outranks the type-level one and turns the
    finding's coverage state to ``not_assessed`` with its token, while a
    component of a checked type stays assessed."""
    from analysis_lib.findings.build import finding_from_entry

    coverage = DatabaseCoverage(complete_database=True, build_date="2026-12-01T00:00:00+00:00")
    coverage.note_not_assessed(CONAN_PRIVATE_PURL, IDENTITY_UNKNOWN)
    finding = finding_from_entry(
        UNMAPPED_VULN,
        CONAN_PRIVATE_PURL,
        producer_version="7.0.0.dev0",
        database_coverage=coverage,
    )
    assert finding.coverage is not None
    assert finding.coverage.state == "not_assessed"
    assert finding.coverage.reasons is not None
    [reason] = finding.coverage.reasons
    assert reason.capability == "vulnerabilities"
    assert reason.reason == IDENTITY_UNKNOWN
    assert reason.detail is not None and "identity mapping" in reason.detail
    # The component-level answer wins even when the type has its own gap.
    coverage.note_uncovered("conan", CONAN_SNAPSHOT_PURL)
    token, _text = _component_answer(coverage, CONAN_PRIVATE_PURL)
    assert token == IDENTITY_UNKNOWN
    # A component with no answer of its own falls back to the type's, here
    # the conan type no data covers, and a checked type answers nothing.
    uncovered_finding = finding_from_entry(
        UNMAPPED_VULN,
        CONAN_SNAPSHOT_PURL,
        producer_version="7.0.0.dev0",
        database_coverage=coverage,
    )
    assert uncovered_finding.coverage is not None
    assert uncovered_finding.coverage.state == "not_assessed"
    assert uncovered_finding.coverage.reasons is not None
    assert uncovered_finding.coverage.reasons[0].reason == DATA_MISSING
    assert coverage.coverage_for_component(PYPI_PURL) is None
    assert coverage.coverage_for_type("pypi") is None


def test_the_manifest_schema_carries_the_not_assessed_block(complete_db_env, tmp_path):
    """A manifest built from a record with not-assessed components carries
    the new block, and validates against the published schema."""
    import jsonschema
    from analysis_lib.findings.schemas import load_schema

    coverage, _result = _run_complete_matching([_purl_pkg(BAZEL_PURL)])
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True)
    manifest = scan_directory.ScanDirectory(str(reports_dir), depscan_version="7.0.0.dev0").build(
        options={}, database_flavor="full", shards_used=[], database_coverage=coverage
    )
    db_block = manifest["database"]["coverage"]
    assert db_block["notAssessedComponents"] == [{"purl": BAZEL_PURL, "reason": DATA_MISSING}]
    jsonschema.validate(
        db_block,
        load_schema("depscan-manifest")["$defs"]["database"]["properties"]["coverage"],
    )


def test_a_component_the_database_cannot_check_marks_the_stage(tmp_path, complete_db_env):
    """The database stage is not assessed, with the affected project type
    named, when a component of that type was not checked; the gap counts
    in the focus verdict the way an uncovered shard type does."""
    from depscan.lib import focus as focus_lib, pipeline

    coverage = DatabaseCoverage(complete_database=True, build_date="2026-12-01T00:00:00+00:00")
    pkg = _purl_pkg(CONAN_PRIVATE_PURL)
    coverage.record_components([pkg])
    scan_dir = _scan_dir_with_stages(tmp_path, project_types=("cpp",))
    ctx = SimpleNamespace(
        database_coverage=coverage,
        scan_dir=scan_dir,
        scans=[SimpleNamespace(project_type="cpp", pkg_list=[pkg])],
    )
    pipeline.record_database_coverage(ctx)
    database = next(s for s in scan_dir.stages if s["name"] == "database")
    assert database["status"] == "not-assessed"
    assert database["reason"] == coverage.not_assessed_lines()[0]
    assert database["projectTypes"] == ["cpp"]
    _gaps, total = focus_lib.coverage_gaps({"stages": scan_dir.stages})
    assert total >= 1


def test_the_summary_ends_on_the_database_line_when_components_were_not_assessed(
    complete_db_env, capsys
):
    """The summary's last line names the not-assessed components, so a scan
    whose database could not check anything does not end on a count that
    reads clean; a scan with no gap ends on the counts line as before."""
    from depscan.lib import progress

    coverage = DatabaseCoverage(complete_database=True, build_date="2026-12-01T00:00:00+00:00")
    coverage.record_components([_purl_pkg(CONAN_PRIVATE_PURL)])
    ctx = SimpleNamespace(
        scan_dir=SimpleNamespace(stages=[{"name": "setup", "status": "completed"}]),
        reports_dir=None,
        focus_document=None,
        database_coverage=coverage,
    )
    progress.RunReporter(ctx, report=True)._print_summary()
    lines = [line for line in capsys.readouterr().err.splitlines() if line.strip()]
    assert lines[-1].startswith("Database lookup:")
    assert "1 component(s) were not assessed" in lines[-1]
    # Positive control: no gap, no database line, counts line last.
    clean = DatabaseCoverage(complete_database=True, build_date="2026-12-01T00:00:00+00:00")
    ctx = SimpleNamespace(
        scan_dir=SimpleNamespace(stages=[{"name": "setup", "status": "completed"}]),
        reports_dir=None,
        focus_document=None,
        database_coverage=clean,
    )
    progress.RunReporter(ctx, report=True)._print_summary()
    lines = [line for line in capsys.readouterr().err.splitlines() if line.strip()]
    assert lines[-1].startswith("0 warning")
    assert not any(line.startswith("Database") for line in lines)


# --- the probe's gating, flavor scope and lookups -----------------------------


def test_the_probe_runs_for_a_connected_complete_database_not_for_a_build_date(monkeypatch):
    """vdb is asked whenever the database stage connected a complete
    database, whether or not its metadata recorded a build date; a record
    that never saw the stage asks nothing."""
    from vdb.lib import search as vdb_search

    calls = []

    def probe(purl):
        calls.append(purl)
        return {"status": "no_rows_for_type", "answerable": False}

    monkeypatch.setattr(vdb_search, "lookup_coverage", probe)
    pkgs = [{"purl": BAZEL_PURL}]
    no_stage = DatabaseCoverage(build_date="2026-12-01T00:00:00+00:00")
    no_stage.record_components(pkgs)
    assert calls == [] and no_stage.not_assessed == {}
    no_date = DatabaseCoverage(complete_database=True)
    no_date.record_components(pkgs)
    assert calls == [BAZEL_PURL]
    assert no_date.not_assessed == {BAZEL_PURL: DATA_MISSING}


def test_an_android_apps_own_code_has_no_advisory_source(monkeypatch):
    """A complete database holds ``pkg:android`` rows for the platform, so
    vdb answers the type as covered. The app's own code and libraries are
    still recorded as not assessed; a platform component is probed."""
    from vdb.lib import search as vdb_search

    calls = []

    def probe(purl):
        calls.append(purl)
        return {"status": "covered", "answerable": True}

    monkeypatch.setattr(vdb_search, "lookup_coverage", probe)
    app = ["pkg:android/classes@root='1.0'", "pkg:android/libfoo.so?abi=arm64-v8a%2Cx86"]
    platform = "pkg:android/platform/frameworks/base@12"
    pkgs = [{"purl": purl} for purl in [*app, platform, "pkg:android/:linux_kernel:@5"]]
    coverage = DatabaseCoverage(complete_database=True)
    coverage.record_components(pkgs)
    assert coverage.not_assessed == dict.fromkeys(app, NO_ADVISORY_SOURCE)
    assert calls and not set(calls) & set(app)
    assert "no advisory source" in " ".join(coverage.summary_lines())


def test_an_application_flavor_keeps_its_os_scope_whatever_the_probe_answers(monkeypatch):
    """An application-only database answers an OS component with no rows
    for the type. The flavor's documented scope records it under the
    uncovered types with the fix command, and the probe is not asked about
    it; a non-OS component of the same scan is still probed."""
    from vdb.lib import search as vdb_search

    calls = []

    def probe(purl):
        calls.append(purl)
        return {"status": "no_rows_for_type", "answerable": False}

    monkeypatch.setattr(vdb_search, "lookup_coverage", probe)
    deb = "pkg:deb/debian/openssl@1.0"
    coverage = DatabaseCoverage(
        flavor="app-only", complete_database=True, build_date="2026-01-01T00:00:00+00:00"
    )
    coverage.record_components([{"purl": deb}, {"purl": BAZEL_PURL}])
    assert coverage.uncovered == {"deb": {deb}}
    assert coverage.to_manifest()["uncoveredTypes"] == [{"type": "deb", "components": [deb]}]
    assert coverage.not_assessed == {BAZEL_PURL: DATA_MISSING}
    assert calls == [BAZEL_PURL]
    [line] = [x for x in coverage.summary_lines() if x.startswith("Database coverage")]
    assert "--vdb-flavor full" in line


def test_a_finding_ref_is_found_in_one_step_whatever_the_gap_count(monkeypatch):
    """The lookup by a differently spelled ref reads an index built when the
    gap is recorded: the canonical form is computed once per recorded
    component and once per lookup, never once per pair."""
    from analysis_lib import search

    coverage = DatabaseCoverage(complete_database=True)
    calls = []
    real = search.canonicalize_search_purl

    def counting(purl):
        calls.append(purl)
        return real(purl)

    monkeypatch.setattr(search, "canonicalize_search_purl", counting)
    for index in range(40):
        coverage.note_not_assessed(f"pkg:conan/Recipe{index}@1.0", IDENTITY_UNKNOWN)
    recorded = len(calls)
    assert recorded == 40
    for index in range(40):
        assert coverage.coverage_for_component(f"pkg:npm/pkg{index}@1.0") is None
    assert len(calls) - recorded == 40
    # A differently spelled ref still finds its record.
    coverage.note_not_assessed("pkg:github/Owner/Repo@1.0", DATA_MISSING)
    token, _text = _component_answer(coverage, "pkg:github/owner/repo@1.0")
    assert token == DATA_MISSING


def test_the_reason_lines_put_the_count_before_the_reason():
    coverage = DatabaseCoverage(complete_database=True)
    coverage.note_not_assessed(CONAN_PRIVATE_PURL, IDENTITY_UNKNOWN)
    coverage.note_not_assessed(CONAN_SNAPSHOT_PURL, VERSION_NOT_COMPARABLE)
    lines = coverage.not_assessed_lines()
    assert len(lines) == 2
    for line in lines:
        assert line.startswith("1 component(s) were not assessed: ")
    assert lines[0].endswith("so no upstream advisory location could be checked")


def test_a_stage_row_does_not_run_into_a_not_assessed_status(capsys):
    from depscan.lib import progress

    scan_dir = SimpleNamespace(
        stages=[
            {"name": "setup", "status": "completed"},
            {
                "name": "database",
                "status": "not-assessed",
                "reason": "1 component(s) were not assessed",
            },
        ]
    )
    ctx = SimpleNamespace(
        scan_dir=scan_dir, reports_dir=None, focus_document=None, database_coverage=None
    )
    progress.RunReporter(ctx, report=True)._print_summary()
    err = capsys.readouterr().err
    assert "not-assessed database" in err
    assert "not-assesseddatabase" not in err


# --- a real scan through the command line ------------------------------------


def _component_answer(coverage, purl):
    """The coverage answer for a component, which the test expects to exist."""
    answer = coverage.coverage_for_component(purl)
    assert answer is not None, purl
    return answer


def _run_cli(monkeypatch, argv):
    """Run ``depscan`` with ``argv``; the exit code."""
    import sys

    from depscan import cli

    monkeypatch.setattr(sys, "argv", ["depscan", *argv])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    return excinfo.value.code


def _write_bom(path, purls):
    components = [
        {
            "type": "library",
            "name": purl.split("/")[-1].split("@")[0],
            "version": purl.rsplit("@", 1)[1],
            "purl": purl,
            "bom-ref": purl,
        }
        for purl in purls
    ]
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {"component": {"name": "app", "type": "application"}},
                "components": components,
            }
        )
    )
    return str(path)


@pytest.fixture
def offline_scan_env(complete_db_env, monkeypatch):
    """The synthetic complete database behind a real offline scan: nothing
    in the database stage, the matching or the reports is stubbed."""
    from depscan.lib import pipeline

    monkeypatch.setenv("VDB_AUTO_FETCH", "false")
    monkeypatch.setenv("NO_COLOR", "1")
    # A quiet scan switches the shared consoles and the logger off for the
    # process; the values come back when the test ends.
    monkeypatch.setattr(pipeline.console, "quiet", pipeline.console.quiet)
    monkeypatch.setattr(pipeline.log_console, "quiet", pipeline.log_console.quiet)
    monkeypatch.setattr(pipeline.LOG, "disabled", pipeline.LOG.disabled)
    return complete_db_env


UNCHECKED_PURLS = [BAZEL_PURL, CONAN_SNAPSHOT_PURL, CONAN_PRIVATE_PURL]


def _scan(monkeypatch, tmp_path, purls, name, *extra):
    bom = _write_bom(tmp_path / f"{name}.cdx.json", purls)
    reports = tmp_path / name
    code = _run_cli(
        monkeypatch,
        ["scan", bom, "--offline", "-o", str(reports), "--no-banner", *extra],
    )
    return code, reports


def test_a_scan_that_could_not_check_components_does_not_read_clean(
    offline_scan_env, monkeypatch, tmp_path, capfd
):
    """Components the database cannot check are in the manifest with their
    reasons, `depscan why` explains each of them although none has a finding
    or a store row, and the result lines on stdout and stderr name how many
    were not checked instead of reading clean."""
    code, reports = _scan(monkeypatch, tmp_path, UNCHECKED_PURLS, "gaps")
    captured = capfd.readouterr()
    assert code == 0, captured.err
    manifest = json.loads((reports / "depscan.manifest.json").read_text())
    assert manifest["database"]["coverage"]["notAssessedComponents"] == [
        {"purl": BAZEL_PURL, "reason": DATA_MISSING},
        {"purl": CONAN_PRIVATE_PURL, "reason": IDENTITY_UNKNOWN},
        {"purl": CONAN_SNAPSHOT_PURL, "reason": VERSION_NOT_COMPARABLE},
    ]
    assert "No vulnerabilities found." not in captured.out
    # The console wraps at its own width, so compare with whitespace folded.
    assert "among the components the database checked; 3 components were not checked" in (
        " ".join(captured.out.split())
    )
    assert "the scan found none" not in captured.out
    assert "3 components were not checked by the database" in " ".join(captured.out.split())
    focus = json.loads((reports / "depscan.focus.json").read_text())
    assert focus["verdict"]["notAssessedComponents"] == 3
    assert captured.err.strip().splitlines()[-1].startswith("Database lookup: 3 component(s)")
    for purl, expected in (
        (CONAN_PRIVATE_PURL, "identity mapping"),
        (CONAN_SNAPSHOT_PURL, "snapshot"),
        (BAZEL_PURL, "no rows for this package-url type"),
    ):
        assert _run_cli(monkeypatch, ["why", purl, str(reports)]) == 0
        explained = capfd.readouterr().out
        assert "Component cmp-" in explained, explained
        assert "the database could not check it" in explained
        assert expected in explained
        assert "No match" not in explained
    # The bare package name finds the same component as its purl does.
    for name, expected in (
        ("private-recipe", "identity mapping"),
        ("STB", "snapshot"),
        ("rules_cc", "no rows for this package-url type"),
    ):
        assert _run_cli(monkeypatch, ["why", name, str(reports)]) == 0
        explained = capfd.readouterr().out
        assert "Component cmp-" in explained, explained
        assert "the database could not check it" in explained
        assert expected in explained
    # A name that is not the end of any purl's path finds nothing.
    assert _run_cli(monkeypatch, ["why", "rules", str(reports)]) != 0
    capfd.readouterr()
    # Positive control: a component the database did check is no gap.
    assert NPM_PURL not in json.dumps(manifest["database"]["coverage"])


def test_the_not_assessed_components_are_marked_in_the_vdr(
    offline_scan_env, monkeypatch, tmp_path, capfd
):
    """A scan with a finding writes a VDR; the components the database could
    not check carry the ``depscan:database:not-assessed`` property with the
    reason, and the matched component does not. The document validates as
    CycloneDX 1.7."""
    code, reports = _scan(monkeypatch, tmp_path, [NPM_PURL, *UNCHECKED_PURLS], "vdr")
    capfd.readouterr()
    assert code == 0
    [vdr_file] = sorted(reports.glob("*.vdr.json"))
    vdr = json.loads(vdr_file.read_text())
    assert vdr["specVersion"] == "1.7"
    assert vdr["vulnerabilities"], "the npm component must still produce a finding"
    marked = {}
    for component in vdr["components"]:
        for prop in component.get("properties") or []:
            if prop["name"] == "depscan:database:not-assessed":
                marked[component["purl"]] = prop["value"]
    assert marked == {
        BAZEL_PURL: DATA_MISSING,
        CONAN_PRIVATE_PURL: IDENTITY_UNKNOWN,
        CONAN_SNAPSHOT_PURL: VERSION_NOT_COMPARABLE,
    }
    from analysis_lib.validation import validate_cyclonedx

    assert validate_cyclonedx(vdr) == []


def test_a_quiet_scan_still_warns_that_components_were_not_checked(
    offline_scan_env, monkeypatch, tmp_path, capfd
):
    """``--quiet`` prints one warning line and nothing else."""
    code, _reports = _scan(monkeypatch, tmp_path, UNCHECKED_PURLS, "quiet", "--quiet")
    captured = capfd.readouterr()
    assert code == 0
    assert captured.out == ""
    [line] = captured.err.strip().splitlines()
    assert line.startswith("Warning: 3 components were not checked by the vulnerability database")
    # Positive control: a scan of a checked component prints nothing.
    _scan(monkeypatch, tmp_path, [NPM_PURL], "checked", "--quiet")
    assert capfd.readouterr().err == ""


def test_a_json_scan_keeps_stdout_one_document_and_says_components_were_not_checked(
    offline_scan_env, monkeypatch, tmp_path, capfd
):
    code, _reports = _scan(monkeypatch, tmp_path, UNCHECKED_PURLS, "json", "--format", "json")
    captured = capfd.readouterr()
    assert code == 0
    assert isinstance(json.loads(captured.out), dict)
    assert "Database lookup: 3 component(s)" in captured.err


# -- packages without a package URL ----------------------------------------------


def _local_module(name="golang.org/x/text", replaced="golang.org/x/text@v0.3.5"):
    """A Go module built from a local folder, as blint 4.2.3 writes it."""
    return {
        "type": "library",
        "name": name,
        "bom-ref": f"go-local/{name}",
        "scope": "required",
        "properties": [
            {"name": "internal:go_module_source", "value": "local"},
            {"name": "internal:go_replacement_path", "value": "./shim"},
            {"name": "internal:go_replaced_module", "value": replaced},
        ],
    }


def _recorded(components, **kwargs):
    """The coverage record of a search over ``components``."""
    from analysis_lib.dbcoverage import DatabaseCoverage

    coverage = DatabaseCoverage()
    search.find_vulns("go", components, coverage_sink=coverage, **kwargs)
    return coverage


def test_a_local_go_module_is_named_with_what_it_replaces(complete_db_env):
    """The record lists it with its reason and counts it, and leaves the
    stage and so every requirement alone."""
    from analysis_lib.dbcoverage import LOCAL_SOURCE, unchecked_component_count

    coverage = _recorded([_local_module()])
    manifest = coverage.to_manifest()
    assert manifest["componentsWithoutPurl"] == [
        {
            "name": "golang.org/x/text",
            "reason": LOCAL_SOURCE,
            "bomRef": "go-local/golang.org/x/text",
            "localPath": "./shim",
            "replaces": ["golang.org/x/text@v0.3.5"],
        }
    ]
    assert unchecked_component_count(manifest) == 1
    assert coverage.unchecked_components(["go-local/golang.org/x/text"])
    assert not coverage.missing_lines() + coverage.not_assessed_lines()
    (line,) = coverage.summary_lines()
    assert line.startswith("Database lookup: 1 component(s) were not assessed")
    assert (
        "1 built from a local folder: golang.org/x/text (in place of golang.org/x/text@v0.3.5)"
        in line
    )


@pytest.mark.parametrize("fuzzy", [False, True])
def test_a_local_go_module_is_never_searched(monkeypatch, fuzzy):
    asked = []
    monkeypatch.setattr(search, "search_expanded", lambda pkg, *a, **k: asked.append(pkg))
    monkeypatch.setattr(search, "_multiplatform_rows", lambda *a: [])
    monkeypatch.setattr(
        search, "find_vulns_batched", lambda pkgs, *a, **k: asked.extend(pkgs) or []
    )
    coverage = _recorded([_local_module()], fuzzy_search=fuzzy)
    assert asked == []
    assert len(coverage.without_purl) == 1


def test_only_packages_without_an_identifier_are_listed(complete_db_env):
    """What is no package, what the search can look up otherwise, the Go
    standard library and the project's own members are left out."""
    from analysis_lib.dbcoverage import NO_PURL

    coverage = _recorded(
        [
            {"type": "library", "name": "vendored", "version": "1.2", "bom-ref": "lib-1"},
            {"type": "library", "name": "bare"},
            {"type": "library", "name": "zlib", "cpe": "cpe:2.3:a:zlib:zlib:1.2.8:*:*:*:*:*:*:*"},
            {"type": "library", "name": "hosted", "url": "https://github.com/acme/hosted"},
            {"type": "library", "name": "go", "version": "1.27.5", "bom-ref": STDLIB_REF},
            {
                "type": "library",
                "name": "member",
                "properties": [{"name": "internal:is_workspace", "value": "true"}],
            },
            *(
                {"type": kind, "name": kind}
                for kind in (
                    "application",
                    "cryptographic-asset",
                    "data",
                    "file",
                    "framework",
                    "machine-learning-model",
                    "operating-system",
                )
            ),
        ]
    )
    assert coverage.to_manifest()["componentsWithoutPurl"] == [
        {"name": "bare", "reason": NO_PURL},
        {"name": "vendored", "reason": NO_PURL, "version": "1.2", "bomRef": "lib-1"},
    ]


STDLIB_REF = "pkg:golang/stdlib@v1.27.5"


def test_a_module_of_two_project_types_is_listed_once(complete_db_env):
    """The versions either BOM says it replaces are kept, and the entry of
    go.mod, which has a purl, stays its own component."""
    from analysis_lib.dbcoverage import DatabaseCoverage

    coverage = DatabaseCoverage()
    declared = {
        "type": "library",
        "name": "golang.org/x/text",
        "purl": "pkg:golang/golang.org/x/text",
    }
    for replaced in ("golang.org/x/text@v0.3.5", "golang.org/x/text@v0.3.7"):
        search.find_vulns(
            "go", [_local_module(replaced=replaced), dict(declared)], coverage_sink=coverage
        )
    manifest = coverage.to_manifest()
    (entry,) = manifest["componentsWithoutPurl"]
    assert entry["replaces"] == ["golang.org/x/text@v0.3.5", "golang.org/x/text@v0.3.7"]
    assert manifest["versionlessComponents"] == ["pkg:golang/golang.org/x/text"]
    assert len(coverage.unchecked_components()) == 2


def test_an_android_library_without_a_version_has_one_reason():
    """No version would make it assessable, so it is not listed a second time
    for having none."""
    from analysis_lib.dbcoverage import NO_ADVISORY_SOURCE, DatabaseCoverage

    purl = "pkg:android/libdemo.so?abi=arm64-v8a"
    coverage = DatabaseCoverage()
    coverage.note_not_assessed(purl, NO_ADVISORY_SOURCE)
    coverage.note_versionless_components([{"type": "library", "purl": purl}])
    assert coverage.versionless == set()


def test_names_in_the_coverage_lines_are_cleaned_and_capped():
    from analysis_lib.dbcoverage import without_purl_lines

    entries = [{"name": f"mod{i}\x1b[31m\n", "reason": "local-source"} for i in range(7)]
    coverage = {"componentsWithoutPurl": [*entries, None, {"name": 3}, {"reason": "no-purl"}]}
    (line,) = without_purl_lines(coverage)
    assert line.startswith("7 component(s) were not assessed: mod0[31m")
    assert "\x1b" not in line and "\n" not in line
    assert "and 2 more" in line
    assert without_purl_lines({"componentsWithoutPurl": "x"}) == without_purl_lines(None) == []


def test_a_scan_names_a_local_go_module_in_every_report(
    offline_scan_env, monkeypatch, tmp_path, capfd
):
    """The console, the text and HTML reports, the VDR, the focus document,
    ``why`` and the manifest name the module; no finding is made up for it and
    the exit code stays 0."""
    import jsonschema
    from analysis_lib.findings.schemas import load_schema

    local = _local_module("github.com/BurntSushi/toml", "github.com/BurntSushi/toml@v0.3.1")
    bom = _write_bom(tmp_path / "local.cdx.json", [NPM_PURL])
    document = json.loads(Path(bom).read_text())
    document["components"].append(local)
    Path(bom).write_text(json.dumps(document))
    reports = tmp_path / "local"
    assert (
        _run_cli(monkeypatch, ["scan", bom, "--offline", "-o", str(reports), "--no-banner"]) == 0
    )
    captured = capfd.readouterr()
    label = "github.com/BurntSushi/toml (in place of github.com/BurntSushi/toml@v0.3.1)"
    manifest = json.loads((reports / "depscan.manifest.json").read_text())
    jsonschema.validate(
        manifest["database"]["coverage"],
        load_schema("depscan-manifest")["$defs"]["database"]["properties"]["coverage"],
    )
    (entry,) = manifest["database"]["coverage"]["componentsWithoutPurl"]
    assert entry["name"] == "github.com/BurntSushi/toml"
    assert label in captured.err
    for name in ("depscan.txt", "depscan.html"):
        text = " ".join((reports / name).read_text(encoding="utf-8").split())
        assert label in text, name
    findings = json.loads((reports / "depscan.findings.json").read_text())["findings"]
    assert not [f for f in findings if "toml" in json.dumps(f)]
    vdr = json.loads(next(reports.glob("*.vdr.json")).read_text())
    (component,) = [c for c in vdr["components"] if c["name"] == "github.com/BurntSushi/toml"]
    assert {"name": "depscan:database:not-assessed", "value": "local-source"} in component[
        "properties"
    ]
    assert _run_cli(monkeypatch, ["report", str(reports), "--level", "2"]) == 0
    assert label in " ".join(capfd.readouterr().out.split())
    # Its name, the module it stands for and its handle all find it.
    handle = None
    for query in ("toml", "pkg:golang/github.com/BurntSushi/toml@v0.3.1", None):
        assert _run_cli(monkeypatch, ["why", query or handle, str(reports), "--format=json"]) == 0
        explained = json.loads(capfd.readouterr().out)
        jsonschema.validate(explained, load_schema("depscan-why"))
        assert explained["kind"] == "component"
        assert explained["component"]["purl"] is None
        assert "in place of github.com/BurntSushi/toml@v0.3.1" in json.dumps(explained)
        handle = explained["component"]["handle"]
    assert _run_cli(monkeypatch, ["why", "toml", str(reports)]) == 0
    text = capfd.readouterr().out
    assert "github.com/BurntSushi/toml (no package URL)" in text
    assert "no project declares it" not in text
