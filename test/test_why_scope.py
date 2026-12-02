"""What a unit or a project of a workspace scan is made of, counted from the
evidence store.

An analyzer writes its report under ``analysis/<producer>/<type>/<token>/``,
and that path names no unit, so the artifact carries no repository. The
records in it still belong to the unit whose project has that type and token,
and a unit's counts must include them: a unit that says no record locates its
Rust packages while rusi located them would state a gap that is not there.
"""

import contextlib
import sqlite3

import pytest

from depscan import api
from test.scan_fixtures import (
    EXPRESS,
    LODASH,
    RUSTIX,
    SERDE,
    Dep,
    Project,
    ScanFixture,
    evidence_record,
)

RUSI_REPORT = "analysis/rusi/rust/tools_cdxrs/rusi.json"


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    units = {
        "app": {"path": "app", "remote": "git@example.invalid:team/app.git", "commit": "a" * 40},
        "tools": {
            "path": "tools",
            "remote": "git@example.invalid:team/tools.git",
            "commit": "c" * 40,
        },
    }
    fixture = ScanFixture(tmp_path_factory.mktemp("scope") / "scan", units=units)
    app = fixture.project(
        Project(
            unit="app",
            project_type="js",
            token="app",
            root="app",
            components=[Dep(LODASH), Dep(EXPRESS)],
            direct=[LODASH, EXPRESS],
        )
    )
    fixture.project(
        Project(
            unit="tools",
            project_type="rust",
            token="tools_cdxrs",
            root="tools/cdxrs",
            components=[Dep(RUSTIX), Dep(SERDE)],
            direct=[RUSTIX, SERDE],
        )
    )
    fixture.record(
        evidence_record(
            "occurrence",
            [LODASH],
            "app/src/index.js",
            3,
            source=fixture.slices_rel(app, "usages"),
            discriminator="lodash-index",
        )
    )
    # rusi's report sits under analysis/, which names no unit.
    fixture.record(
        evidence_record(
            "callsite",
            [RUSTIX],
            "tools/cdxrs/src/main.rs",
            12,
            producer="rusi",
            source=RUSI_REPORT,
            discriminator="rustix-call",
        )
    )
    scan = fixture.write()
    # A real workspace scan files an analyzer report with its project type
    # and token and no unit; the walk of the fixture's directory cannot tell
    # which project a file under analysis/ is for, so the row is written the
    # way the pipeline writes it.
    with contextlib.closing(sqlite3.connect(str(scan / "evidence.db"))) as conn:
        with conn:
            conn.execute(
                "UPDATE artifact SET repository = '', project_type = 'rust', "
                "token = 'tools_cdxrs' WHERE path = ?",
                [RUSI_REPORT],
            )
    return api.load_scan(str(scan))


def _by_type(document):
    return {row["projectType"]: row for row in document["components"]["byProjectType"]}


def _records(document):
    return {row["producer"]: row["records"] for row in document["producers"]["records"]}


def test_the_fixture_files_the_rusi_report_under_no_unit(result):
    from analysis_lib.evidence import lookup

    from depscan.lib import resolve as resolve_lib

    conn = resolve_lib.open_store(str(result.reports_dir))
    try:
        row = conn.execute(
            "SELECT repository, project_type, token FROM artifact WHERE path = ?", [RUSI_REPORT]
        ).fetchone()
        assert lookup.project_rows(conn, "tools", "rust", "tools_cdxrs")
    finally:
        conn.close()
    assert row is not None, "the control is wrong: the report is not an artifact of the store"
    assert (row["repository"] or "", row["project_type"], row["token"]) == (
        "",
        "rust",
        "tools_cdxrs",
    )


@pytest.mark.parametrize("subject", ["unit:tools", "project:tools/rust/tools_cdxrs"])
def test_a_scope_counts_the_records_of_an_analyzer_report_under_analysis(result, subject):
    document = api.why(result, subject)
    assert document["kind"] in ("unit", "project")
    rust = _by_type(document)["rust"]
    assert rust["declared"] == 2
    assert rust["withLocatedEvidence"] == 1, "rusi located rustix at a source line"
    # A call site is not the BOM producer's own statement of use.
    assert rust["withUsageEvidence"] == 0
    assert _records(document).get("rusi") == 1
    note = next(n for n in document["notAssessed"] if n["fact"] == "usage of the rust components")
    assert "1 have a located record from another producer" in note["reason"]


def test_a_unit_does_not_count_the_records_of_a_report_that_is_another_units(result):
    document = api.why(result, "unit:app")
    assert _by_type(document)["js"]["withUsageEvidence"] == 1
    assert "rusi" not in _records(document)
    assert "rust" not in _by_type(document)


def test_the_whole_scan_counts_every_producer(result):
    document = api.why(result, result.handle)
    assert _records(document).get("rusi") == 1
    assert _records(document).get("cdxgen") == 1
