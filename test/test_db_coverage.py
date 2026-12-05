"""Coverage gaps and stale shards as scan state.

A scan against a partial or stale database must never read as clean. These
tests build a real shard store in a temporary directory with vdb's own
functions (a small full database ingested through OSVSource, split with
``shard_split.split_db``); nothing about ``coverage_for_types`` is stubbed.
One shard is removed and another's build date moved back, and the search
path, the finding coverage and the manifest must show both conditions
separately. The positive control is the same store with both shards present
and fresh, which must show no gap at all.
"""

import json
import os
import shutil
from datetime import datetime, timedelta, timezone

import pytest

from analysis_lib.dbcoverage import DatabaseCoverage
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


@pytest.fixture
def shard_scan_env(tmp_path, monkeypatch):
    """An isolated database home whose shard store holds a fresh pypi shard,
    a fresh maven shard and an npm shard whose build date is moved back; the
    connected main database is the npm shard, as a shard-mode scan sees it.

    Three shards, because vdb's staleness is relative: a shard lags its
    siblings, and a lone shard has none to lag against."""
    from vdb.lib import config, db as db_lib, shard_store

    home = tmp_path.resolve() / "vdb-home"
    home.mkdir()
    monkeypatch.setenv("VDB_HOME", str(home))
    monkeypatch.setattr(config, "DATA_DIR", str(home))
    monkeypatch.setattr(config, "VDB_BIN_FILE", str(home / "data.vdb7"))
    monkeypatch.setattr(config, "VDB_BIN_INDEX", str(home / "data.index.vdb7"))
    store = (home / "shards").resolve()
    monkeypatch.setattr(config, "VDB_SHARDS_DIR", str(store))

    db_file, index_file = _ingest_synthetic_db(str(tmp_path.resolve() / "full-db"))
    from vdb.lib import shard_split

    shard_split.split_db(
        db_file, index_file, str(store), shards=("npm", "pypi", "maven")
    )
    # Move the npm shard's build back 40 days: relative staleness (7 days of
    # lag against its fresh siblings) names it stale.
    npm_meta_path = store / "npm" / "vdb.meta"
    meta = json.loads(npm_meta_path.read_text(encoding="utf-8"))
    meta["created_utc"] = (
        datetime.now(timezone.utc) - timedelta(days=40)
    ).isoformat(timespec="seconds")
    npm_meta_path.write_text(json.dumps(meta), encoding="utf-8")

    connect_shard_as_main(str(store / "npm"), str(store))
    yield store, home
    db_lib.reset_connections()
    shard_store.reset()


def _run_matching(pkg_list, coverage=None):
    """The database stage's shard report and the matching stage's analyzer
    over a package list, against the connected shard store.

    ``report_shard_coverage`` is the real function ``stage_database`` calls
    once the shards are connected; the refresh it would trigger is already
    satisfied by the fixture's store."""
    from analysis_lib import VdrAnalysisKV
    from analysis_lib.dbcoverage import components_by_type
    from depscan.lib.vdb_setup import report_shard_coverage

    if coverage is None:
        coverage = DatabaseCoverage()
    from vdb.lib import config

    report_shard_coverage(
        sorted(components_by_type(pkg_list)),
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


def test_missing_and_stale_conditions_are_separate_and_not_clean(shard_scan_env):
    """One removed shard and one stale shard: both conditions land in the
    record, the stage lines and the manifest as two separate lists, and the
    stale match keeps its finding with a not-assessed coverage."""
    store, home = shard_scan_env
    shutil.rmtree(os.path.join(str(store), "maven"))
    from vdb.lib import shard_store

    shard_store.reset()
    coverage, result = _run_matching(
        [_purl_pkg(NPM_PURL), _purl_pkg(PYPI_PURL), _purl_pkg(MAVEN_PURL)]
    )
    # Missing data: the maven component is recorded under its type.
    assert "maven" in coverage.uncovered
    assert coverage.uncovered["maven"] == {MAVEN_PURL}
    # Old data: the npm shard with its age and the types it serves.
    npm_stale = coverage.stale_shards.get("npm")
    assert npm_stale is not None
    assert npm_stale["types"] == ["npm"]
    assert npm_stale["ageDays"] is not None and npm_stale["ageDays"] > 39
    # The two conditions read as different reasons.
    assert coverage.missing_reason_for_type("maven") == "no database coverage for maven"
    assert "npm" in coverage.stale_reason_for_type("npm")
    # Neither condition can be mistaken for the other, and the fresh pypi
    # shard carries no reason at all.
    assert coverage.missing_reason_for_type("npm") is None
    assert coverage.stale_reason_for_type("maven") is None
    assert coverage.reason_for_type("pypi") is None

    # The npm match survives, and its finding says it was read from stale
    # data; a finding whose type has no data could not exist here, so the
    # missing-data side is stated on the stage lines instead.
    assert result.success and result.findings
    stale_findings = [
        f for f in result.findings if NPM_PURL in (f.get("components") or [])
    ]
    assert stale_findings, "the stale shard must still match its advisory"
    for finding in stale_findings:
        assert finding["coverage"]["state"] == "not_assessed"
        reason = finding["coverage"]["reasons"][0]
        assert reason["reason"] == "data-stale"
        assert "npm" in reason["detail"] and "days old" in reason["detail"]
    # The pypi match, served by a fresh shard, stays assessed.
    pypi_findings = [
        f for f in result.findings if PYPI_PURL in (f.get("components") or [])
    ]
    assert pypi_findings
    for finding in pypi_findings:
        assert finding["coverage"]["state"] == "assessed"

    # The stage lines and the manifest name both conditions separately.
    lines = "\n".join(coverage.stage_lines())
    assert "no database coverage for maven" in lines
    assert "database shard npm is" in lines
    manifest_block = coverage.to_manifest()
    uncovered_types = [entry["type"] for entry in manifest_block["uncoveredTypes"]]
    stale_names = [entry["name"] for entry in manifest_block["staleShards"]]
    assert uncovered_types == ["maven"]
    assert stale_names == ["npm"]

    # A manifest built from the record carries both lists as separate keys.
    reports_dir = os.path.join(str(home), "reports")
    os.makedirs(reports_dir, exist_ok=True)
    scan_dir = scan_directory.ScanDirectory(
        reports_dir, depscan_version="7.0.0.dev0"
    )
    manifest = scan_dir.build(
        options={},
        database_flavor=None,
        shards_used=["npm"],
        database_coverage=coverage,
    )
    db_block = manifest["database"]["coverage"]
    assert [e["type"] for e in db_block["uncoveredTypes"]] == ["maven"]
    assert [e["name"] for e in db_block["staleShards"]] == ["npm"]
    assert db_block["uncoveredTypes"][0]["components"] == [MAVEN_PURL]


def test_a_fresh_complete_store_reports_no_gap(shard_scan_env):
    """Positive control: the same store with every shard present and fresh
    answers every type; no gap, no staleness, findings stay assessed."""
    from vdb.lib import shard_store

    store, _home = shard_scan_env
    # Only the npm build date was moved. Restore it so the store is complete
    # and fresh.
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
    assert coverage.stage_lines() == []
    assert result.success and result.findings
    for finding in result.findings:
        assert finding["coverage"]["state"] == "assessed"


def test_an_app_flavor_records_the_types_outside_its_scope():
    """A complete database of an application-only flavor carries no OS data;
    vdb reports no coverage outside shard mode, so the scan records the gap
    from the flavor's documented scope."""
    coverage = DatabaseCoverage(flavor="app-only")
    recorded = coverage.note_flavor_scope("deb", "pkg:deb/debian/rails@2:6.1.7")
    assert recorded
    assert coverage.missing_reason_for_type("deb") == "no database coverage for deb"
    # An application ecosystem is inside the flavor's scope.
    assert not coverage.note_flavor_scope("npm", NPM_PURL)
    assert coverage.missing_reason_for_type("npm") is None
    # A complete database of the full flavor covers everything it carries.
    full = DatabaseCoverage(flavor="full")
    assert not full.note_flavor_scope("deb", "pkg:deb/debian/rails@2:6.1.7")
    assert full.missing_reason_for_type("deb") is None
