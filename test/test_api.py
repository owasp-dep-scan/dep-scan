"""Unit tests for the public Python API in depscan.api.

The scan tests stub the database helpers and the vulnerability analyzer the
same way the pipeline tests do, so no test here touches the network or a host
database. Every stub records its calls and the tests assert the recording,
which proves the stub ran.
"""

import json
import os
from pathlib import Path

import pytest

from depscan import api
from depscan.lib import pipeline, vdb_setup

DATA_DIR = Path(__file__).parent / "data"


def _write_bom(path, components=None):
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"name": "app", "type": "application"}},
        "components": components
        if components is not None
        else [
            {
                "name": "time",
                "version": "0.1.45",
                "purl": "pkg:cargo/time@0.1.45",
                "bom-ref": "pkg:cargo/time@0.1.45",
                "type": "library",
            }
        ],
    }
    with open(path, "w") as fh:
        json.dump(bom, fh)
    return str(path)


# Hand-authored vulnerabilities, shaped like the objects the VDR writer
# serialises: id, bom-ref, affects refs, ratings and references ids.
VULN_REQUESTS = {
    "id": "CVE-2024-1111",
    "bom-ref": "CVE-2024-1111/pkg:pypi/requests@2.32.1",
    "affects": [{"ref": "pkg:pypi/requests@2.32.1"}],
    "ratings": [{"severity": "high", "score": 8.1, "method": "CVSSv31"}],
    "references": [{"id": "GHSA-AAAA-BBBB-CCCC"}],
}
VULN_BABEL = {
    "id": "CVE-2024-2222",
    "bom-ref": "CVE-2024-2222/pkg:npm/%40babel/core@7.21.4",
    "affects": [{"ref": "pkg:npm/%40babel/core@7.21.4"}],
    "ratings": [
        {"severity": "low", "score": 3.1, "method": "CVSSv31"},
        {"severity": "high", "score": 8.8, "method": "CVSSv31"},
    ],
    "references": [],
}


class _StubVdrResult:
    success = True
    prioritized_pkg_vuln_trees = {}
    exploitability = None

    def __init__(self, pkg_vulnerabilities, success=True):
        self.pkg_vulnerabilities = pkg_vulnerabilities
        self.success = success


@pytest.fixture
def scan_calls(monkeypatch):
    """Stub the database and the analyzer of a scan and record every call."""
    calls = {"analyzer": [], "database": []}

    monkeypatch.setattr(
        vdb_setup, "resolve_scan_vdb_image", lambda args: ("oras://vdb", False, "full")
    )
    monkeypatch.setattr(vdb_setup, "vdb_download_needed", lambda url, d: (False, ""))
    monkeypatch.setattr(vdb_setup, "configure_vdb_readonly", lambda: None)
    monkeypatch.setattr(vdb_setup, "ensure_vdb_usable", lambda: calls["database"].append(1))
    monkeypatch.setattr(pipeline, "get_pkgs_by_scope", lambda pkg_list: {})
    monkeypatch.setattr(
        pipeline,
        "get_pkg_list",
        lambda f: ([{"purl": "pkg:pypi/requests@2.32.1", "name": "requests"}], []),
    )
    monkeypatch.setattr(pipeline.ReportGenerator, "parse_and_generate_report", lambda self: None)
    monkeypatch.setattr(pipeline.console, "save_html", lambda *a, **k: None)
    monkeypatch.setattr(pipeline.console, "save_text", lambda *a, **k: None)

    class StubVDRAnalyzer:
        def __init__(self, vdr_options):
            calls["analyzer"].append(dict(vars(vdr_options)))

        def process(self):
            return _StubVdrResult([dict(VULN_REQUESTS), dict(VULN_BABEL)])

    monkeypatch.setattr(pipeline, "VDRAnalyzer", StubVDRAnalyzer)
    return calls


def _result_with_vulns(reports_dir, vulns, project_type="rust"):
    result = api.ScanResult(reports_dir=str(reports_dir))
    result.types = [api.TypeScanResult(project_type=project_type, vulnerabilities=vulns)]
    return result


# ---------------------------------------------------------------------------
# scan_options
# ---------------------------------------------------------------------------


def test_scan_options_returns_the_cli_defaults():
    from depscan.cli_options import build_parser

    defaults = vars(build_parser().parse_args([]))
    assert vars(api.scan_options()) == defaults


def test_scan_options_applies_overrides():
    options = api.scan_options(bom="bom.json", no_banner=True, search_purl="pkg:pypi/x@1")
    assert options.bom == "bom.json"
    assert options.no_banner is True
    assert options.search_purl == "pkg:pypi/x@1"
    # Untouched options keep their defaults.
    assert options.suggest is True


def test_scan_options_rejects_an_unknown_name():
    with pytest.raises(TypeError) as excinfo:
        api.scan_options(bom="bom.json", not_an_option=1)
    assert "not_an_option" in str(excinfo.value)


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------


def test_scan_returns_a_result_per_type(scan_calls, tmp_path):
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    result = api.scan(api.scan_options(bom=bom, reports_dir=str(reports), no_banner=True))

    # Positive controls: the stubbed analyzer and database guard both ran.
    assert scan_calls["analyzer"], "the matching stage never ran"
    assert scan_calls["database"], "the database stage never ran"

    assert result.reports_dir == str(reports)
    assert result.project_types == ["bom"]
    assert len(result.types) == 1
    tscan = result.types[0]
    assert tscan.project_type == "bom"
    assert tscan.bom_file == bom
    assert tscan.vdr_file == str(reports / "given.vdr.json")
    assert tscan.vulnerabilities == [VULN_REQUESTS, VULN_BABEL]
    assert result.vulnerabilities == tscan.vulnerabilities


def test_scan_result_vulnerabilities_are_what_the_vdr_file_carries(scan_calls, tmp_path):
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    result = api.scan(api.scan_options(bom=bom, reports_dir=str(reports), no_banner=True))

    vdr_file = result.types[0].vdr_file
    assert vdr_file is not None
    with open(vdr_file) as fh:
        vdr = json.load(fh)
    assert vdr["vulnerabilities"] == result.types[0].vulnerabilities


def test_scan_render_false_skips_the_rendering_but_writes_the_vdr(scan_calls, tmp_path):
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    options = api.scan_options(bom=bom, reports_dir=str(reports), no_banner=True)
    result = api.scan(options, render=False)

    assert result.types[0].vdr_file is not None
    assert os.path.exists(result.types[0].vdr_file)
    assert not os.path.exists(reports / "depscan.html")
    assert not os.path.exists(reports / "depscan.txt")
    # The console tables are rendering too, so the option is forced on.
    assert options.no_vuln_table is True
    assert result.vulnerabilities == [VULN_REQUESTS, VULN_BABEL]


def test_scan_raises_scan_error_when_a_stage_stops(tmp_path):
    with pytest.raises(api.ScanError) as excinfo:
        api.scan(
            api.scan_options(
                bom=str(tmp_path / "nope.json"), reports_dir=str(tmp_path / "reports")
            )
        )
    assert "does not exist" in str(excinfo.value)


def test_scan_error_carries_the_message_the_stage_logged(scan_calls, tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, "get_pkg_list", lambda f: ([], []))
    bom = _write_bom(tmp_path / "given.cdx.json")
    options = api.scan_options(
        bom=bom, reports_dir=str(tmp_path / "reports"), no_banner=True, fail_on_error=True
    )
    with pytest.raises(api.ScanError) as excinfo:
        api.scan(options)
    assert "No packages were found" in str(excinfo.value)


# ---------------------------------------------------------------------------
# load_scan
# ---------------------------------------------------------------------------


def test_load_scan_round_trips_a_scan(scan_calls, tmp_path):
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    result = api.scan(api.scan_options(bom=bom, reports_dir=str(reports), no_banner=True))

    loaded = api.load_scan(str(reports))
    assert loaded.reports_dir == str(reports)
    assert loaded.vulnerabilities == result.vulnerabilities
    assert loaded.types[0].vdr_file == result.types[0].vdr_file
    # A --bom scan keeps its BOM wherever the caller passed it, so the
    # reports directory records only the VDR.
    assert loaded.types[0].bom_file is None


def test_load_scan_on_an_empty_directory_raises(tmp_path):
    empty = tmp_path / "empty-reports"
    empty.mkdir()
    with pytest.raises(api.ScanError) as excinfo:
        api.load_scan(str(empty))
    assert "no VDR file" in str(excinfo.value)
    assert str(empty) in str(excinfo.value)


def test_load_scan_reads_todays_layout(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    for name, vulns in (
        ("depscan-universal.vdr.json", [{"id": "CVE-1"}]),
        ("sbom-rust.vdr.json", [{"id": "CVE-2"}]),
    ):
        (reports / name).write_text(
            json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "vulnerabilities": vulns})
        )
    _write_bom(reports / "sbom-rust.cdx.json")
    # Neither a risk report nor a BOM without vulnerabilities is a VDR.
    (reports / "depscan-risk-rust.json").write_text(json.dumps({"risks": []}))
    _write_bom(reports / "sbom-java.cdx.json")

    loaded = api.load_scan(str(reports))
    assert loaded.project_types == ["bom", "rust"]
    by_type = {t.project_type: t for t in loaded.types}
    assert by_type["bom"].vulnerabilities == [{"id": "CVE-1"}]
    assert by_type["bom"].bom_file is None
    assert by_type["rust"].vulnerabilities == [{"id": "CVE-2"}]
    assert by_type["rust"].bom_file == str(reports / "sbom-rust.cdx.json")
    assert by_type["rust"].vdr_file == str(reports / "sbom-rust.vdr.json")


# ---------------------------------------------------------------------------
# query
# ---------------------------------------------------------------------------


def test_query_with_no_filters_returns_every_vulnerability():
    result = _result_with_vulns("reports", [VULN_REQUESTS, VULN_BABEL])
    assert api.query(result) == [VULN_REQUESTS, VULN_BABEL]


def test_query_purl_matches_the_exact_version_only():
    result = _result_with_vulns("reports", [VULN_REQUESTS, VULN_BABEL])
    # Only the version differs from the affected requests purl.
    assert api.query(result, purl="pkg:pypi/requests@2.32.0") == []
    assert api.query(result, purl="pkg:pypi/requests@2.32.1") == [VULN_REQUESTS]


def test_query_purl_without_a_version_matches_every_version():
    result = _result_with_vulns("reports", [VULN_REQUESTS, VULN_BABEL])
    assert api.query(result, purl="pkg:pypi/requests") == [VULN_REQUESTS]
    # The encoded and decoded spellings of a namespace are the same package.
    assert api.query(result, purl="pkg:npm/@babel/core") == [VULN_BABEL]
    assert api.query(result, purl="pkg:npm/%40babel/core") == [VULN_BABEL]


def test_query_vuln_id_matches_references_ignoring_case():
    result = _result_with_vulns("reports", [VULN_REQUESTS, VULN_BABEL])
    assert api.query(result, vuln_id="cve-2024-1111") == [VULN_REQUESTS]
    # The id appears only under references, not as the vulnerability id.
    assert api.query(result, vuln_id="ghsa-aaaa-bbbb-cccc") == [VULN_REQUESTS]
    assert api.query(result, vuln_id="CVE-2024-9999") == []


def test_query_severities_match_the_highest_rating():
    result = _result_with_vulns("reports", [VULN_REQUESTS, VULN_BABEL])
    # VULN_BABEL carries a low and a high rating; the higher score wins, so
    # a filter for the low rating must not match it.
    assert api.query(result, severities={"low"}) == []
    assert api.query(result, severities={"high"}) == [VULN_REQUESTS, VULN_BABEL]
    assert api.query(result, severities={"HIGH", "critical"}) == [VULN_REQUESTS, VULN_BABEL]
    assert api.query(result, severities={"info"}) == []


def test_query_severities_ignore_a_vulnerability_without_ratings():
    unrated = {"id": "CVE-2024-3333", "affects": [{"ref": "pkg:pypi/requests@2.32.1"}]}
    result = _result_with_vulns("reports", [VULN_REQUESTS, unrated])
    assert api.query(result, severities={"high", "unknown"}) == [VULN_REQUESTS]


def test_query_combines_filters():
    result = _result_with_vulns("reports", [VULN_REQUESTS, VULN_BABEL])
    assert api.query(result, purl="pkg:pypi/requests", vuln_id="CVE-2024-1111") == [VULN_REQUESTS]
    assert api.query(result, purl="pkg:pypi/requests", vuln_id="CVE-2024-2222") == []


# ---------------------------------------------------------------------------
# explain
# ---------------------------------------------------------------------------


def _result_with_rust_evidence(tmp_path, vulns):
    reports = tmp_path / "reports"
    reports.mkdir(exist_ok=True)
    from analysis_lib.evidence import EvidencePathNode, EvidenceProducer
    from analysis_lib.evidence.adapters import build_record
    from analysis_lib.evidence import store as evidence_store

    record = build_record(
        source="evidence.db",
        producer=EvidenceProducer(name="rusi", version="9.9.9", report_schema_version="1"),
        kind="reached-flow",
        discriminator="rusi-sqlx",
        purls=("pkg:cargo/sqlx@0.6.2",),
        path=(
            EvidencePathNode(file="src/main.rs", line=11, method="main"),
            EvidencePathNode(file="src/main.rs", line=14, method="main", symbol="sqlx::query"),
        ),
    )
    evidence_store.build(str(reports / evidence_store.EVIDENCE_DB_FILE), [record])
    return _result_with_vulns(reports, vulns, project_type="rust")


def test_explain_returns_the_rendered_text(tmp_path):
    vuln = {
        "id": "CVE-2024-SQLX",
        "affects": [{"ref": "pkg:cargo/sqlx@0.6.2"}],
        "ratings": [{"severity": "high", "score": 8.0}],
    }
    result = _result_with_rust_evidence(tmp_path, [vuln])
    text = api.explain(result)
    assert text.strip()
    assert "src/main.rs" in text
    assert "pkg:cargo/sqlx@0.6.2" in text
    # The returned text is plain, whatever console colours are in play.
    assert "\x1b" not in text


def test_explain_raises_when_nothing_can_be_explained(tmp_path):
    result = _result_with_vulns(tmp_path, [VULN_REQUESTS])
    with pytest.raises(api.ScanError) as excinfo:
        api.explain(result)
    assert "evidence store" in str(excinfo.value)


def test_explain_on_a_loaded_scan_names_what_is_missing(scan_calls, tmp_path):
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    api.scan(api.scan_options(bom=bom, reports_dir=str(reports), no_banner=True))
    loaded = api.load_scan(str(reports))
    with pytest.raises(api.ScanError) as excinfo:
        api.explain(loaded)
    # The scan wrote the (empty) store, so the message names the gates the
    # records did not meet, not a missing file.
    assert "no evidence record met the rendering gates" in str(excinfo.value)


def test_explain_endpoints_mode_names_the_missing_specification(tmp_path):
    result = _result_with_vulns(tmp_path, [VULN_REQUESTS])
    with pytest.raises(api.ScanError) as excinfo:
        api.explain(result, mode="Endpoints")
    assert "OpenAPI specification" in str(excinfo.value)


# ---------------------------------------------------------------------------
# diff
# ---------------------------------------------------------------------------


def _vuln(vid, ref, severity="high", score=7.0):
    return {
        "id": vid,
        "affects": [{"ref": ref}],
        "ratings": [{"severity": severity, "score": score}],
    }


def test_diff_reports_new_and_fixed():
    old = _result_with_vulns("reports", [_vuln("CVE-1", "pkg:pypi/a@1")])
    new = _result_with_vulns("reports", [_vuln("CVE-2", "pkg:pypi/b@1")])
    result = api.diff(old, new)
    assert [(e.id, e.ref) for e in result.new] == [("CVE-2", "pkg:pypi/b@1")]
    assert [(e.id, e.ref) for e in result.fixed] == [("CVE-1", "pkg:pypi/a@1")]
    assert result.new[0].old is None and result.fixed[0].new is None
    assert result.changed == []


def test_diff_changed_pairs_carry_both_sides():
    old = _result_with_vulns("reports", [_vuln("CVE-1", "pkg:pypi/a@1", score=5.0)])
    new = _result_with_vulns("reports", [_vuln("CVE-1", "pkg:pypi/a@1", score=9.9)])
    result = api.diff(old, new)
    assert result.new == [] and result.fixed == []
    assert len(result.changed) == 1
    entry = result.changed[0]
    assert entry.old is not None and entry.new is not None
    assert entry.old["ratings"][0]["score"] == 5.0
    assert entry.new["ratings"][0]["score"] == 9.9


def test_diff_changed_on_severity_alone():
    old = _result_with_vulns("reports", [_vuln("CVE-1", "pkg:pypi/a@1", severity="low")])
    new = _result_with_vulns("reports", [_vuln("CVE-1", "pkg:pypi/a@1", severity="critical")])
    assert len(api.diff(old, new).changed) == 1
    old = _result_with_vulns("reports", [_vuln("CVE-1", "pkg:pypi/a@1", severity="high")])
    new = _result_with_vulns("reports", [_vuln("CVE-1", "pkg:pypi/a@1", severity="high")])
    assert api.diff(old, new).changed == []


def test_diff_keys_on_the_id_and_ref_pair_not_the_purl_alone():
    """Two advisories on one package: a key of the purl alone would collapse
    them and hide the fixed advisory; the (id, ref) key keeps them apart."""
    old = _result_with_vulns(
        "reports", [_vuln("CVE-1", "pkg:pypi/a@1"), _vuln("CVE-2", "pkg:pypi/a@1")]
    )
    new = _result_with_vulns("reports", [_vuln("CVE-1", "pkg:pypi/a@1")])
    result = api.diff(old, new)
    assert [e.id for e in result.fixed] == ["CVE-2"]
    assert result.changed == []


def test_diff_keys_on_each_affected_ref():
    """One advisory affecting two components: only the component it stopped
    affecting is reported as fixed."""
    both = [
        {
            "id": "CVE-1",
            "affects": [{"ref": "pkg:pypi/a@1"}, {"ref": "pkg:pypi/b@1"}],
            "ratings": [{"severity": "high", "score": 7.0}],
        }
    ]
    only_a = [_vuln("CVE-1", "pkg:pypi/a@1")]
    result = api.diff(_result_with_vulns("reports", both), _result_with_vulns("reports", only_a))
    assert [(e.id, e.ref) for e in result.fixed] == [("CVE-1", "pkg:pypi/b@1")]
    assert result.new == [] and result.changed == []


# ---------------------------------------------------------------------------
# the server's BOM scanner
# ---------------------------------------------------------------------------


def test_build_server_bom_scanner_scans_through_the_api(monkeypatch, tmp_path):
    recorded = {}

    def fake_run_stages(options, *, render, database):
        recorded["options"] = vars(options).copy()
        recorded["render"] = render
        recorded["database"] = database
        return _result_with_vulns(tmp_path, [VULN_REQUESTS])

    monkeypatch.setattr(api, "_run_stages", fake_run_stages)
    scanner = pipeline.build_server_bom_scanner()
    vulns = scanner("bom.json", str(tmp_path / "req-reports"), "js", suggest_mode=True)

    # Positive control: the scan went through the API, not around it.
    assert recorded, "depscan.api.scan was never called"
    assert recorded["render"] is False
    # The server prepares the database once at start; a request never does.
    assert recorded["database"] is False
    options = recorded["options"]
    assert options["bom"] == "bom.json"
    assert options["reports_dir"] == str(tmp_path / "req-reports")
    assert options["project_type"] == ["js"]
    assert options["suggest"] is True
    assert options["no_banner"] is True
    # The server never ran reachability, the supply-chain audit or the CLI search order.
    assert options["reachability_analyzer"] == "off"
    assert options["risk_audit"] is False
    assert options["fail_on_error"] is False
    assert options["search_order"] is None
    assert vulns == [VULN_REQUESTS]


def test_requests_skip_the_database_stage(monkeypatch, tmp_path):
    called = []
    monkeypatch.setattr(pipeline, "stage_database", lambda ctx: called.append("database"))

    def stop_after_setup(ctx):
        called.append("finalize")
        raise pipeline.ScanStageError("stop here")

    monkeypatch.setattr(pipeline, "finalize_setup", stop_after_setup)
    options = api.scan_options(bom=str(tmp_path / "missing.json"), no_banner=True)
    monkeypatch.setattr(pipeline, "validate_scan_inputs", lambda args: [])
    with pytest.raises(api.ScanError):
        api._run_stages(options, render=False, database=False)
    # Positive control: the stages after the database stage did run.
    assert called == ["finalize"]
    called.clear()
    with pytest.raises(api.ScanError):
        api.scan(options, render=False)
    assert called == ["database", "finalize"]


def test_server_start_prepares_the_database_before_serving(monkeypatch):
    if not pipeline.SERVER_LIB:
        pytest.skip("server-lib is not installed")
    order = []
    monkeypatch.setattr(pipeline, "stage_database", lambda ctx: order.append("database"))
    monkeypatch.setattr(pipeline.simple, "run_server", lambda options: order.append("serve"))
    ctx = pipeline.build_context(api.scan_options(server_mode=True))
    pipeline.start_server_mode(ctx)
    assert order == ["database", "serve"]


def test_server_does_not_start_without_a_database(monkeypatch):
    if not pipeline.SERVER_LIB:
        pytest.skip("server-lib is not installed")
    served = []

    def no_database(ctx):
        raise pipeline.ScanStageError("no database")

    monkeypatch.setattr(pipeline, "stage_database", no_database)
    monkeypatch.setattr(pipeline.simple, "run_server", lambda options: served.append(options))
    ctx = pipeline.build_context(api.scan_options(server_mode=True))
    with pytest.raises(pipeline.ScanStageError):
        pipeline.start_server_mode(ctx)
    assert served == []


def test_query_takes_a_single_severity_name_and_refuses_an_empty_set():
    result = _result_with_vulns("reports", [_vuln("CVE-1", "pkg:pypi/a@1", severity="high")])
    assert [v["id"] for v in api.query(result, severities="high")] == ["CVE-1"]
    assert api.query(result, severities="low") == []
    with pytest.raises(ValueError):
        api.query(result, severities=set())


def test_query_ranks_severity_before_score():
    vuln = {
        "id": "CVE-1",
        "affects": [{"ref": "pkg:pypi/a@1"}],
        "ratings": [{"severity": "critical"}, {"severity": "low", "score": 2.0}],
    }
    result = _result_with_vulns("reports", [vuln])
    assert api.query(result, severities={"critical"}) == [vuln]
    assert api.query(result, severities={"low"}) == []


def test_query_purl_qualifiers_must_match_when_given():
    vuln = _vuln("CVE-1", "pkg:maven/org.a/b@1.0?type=jar")
    result = _result_with_vulns("reports", [vuln])
    assert api.query(result, purl="pkg:maven/org.a/b@1.0?type=jar") == [vuln]
    assert api.query(result, purl="pkg:maven/org.a/b@1.0?type=pom") == []
    # A purl without qualifiers matches any.
    assert api.query(result, purl="pkg:maven/org.a/b@1.0") == [vuln]


def test_unusable_database_raises_scan_error_not_system_exit(scan_calls, monkeypatch, tmp_path):
    def unusable():
        raise vdb_setup.VdbUnusableError("The vulnerability database is empty.")

    monkeypatch.setattr(vdb_setup, "ensure_vdb_usable", unusable)
    bom = Path(__file__).parent / "data" / "bom-js.json"
    options = api.scan_options(bom=str(bom), reports_dir=str(tmp_path), no_banner=True)
    with pytest.raises(api.ScanError, match="database is empty"):
        api.scan(options, render=False)


def test_vdr_file_is_none_when_no_vdr_was_written(scan_calls, monkeypatch, tmp_path):
    class NothingFound:
        def __init__(self, vdr_options):
            pass

        def process(self):
            return _StubVdrResult(None, success=False)

    monkeypatch.setattr(pipeline, "VDRAnalyzer", NothingFound)
    bom = Path(__file__).parent / "data" / "bom-js.json"
    options = api.scan_options(bom=str(bom), reports_dir=str(tmp_path), no_banner=True)
    result = api.scan(options, render=False)
    assert result.types, "the type must still be reported"
    assert all(t.vdr_file is None for t in result.types)
    assert result.vulnerabilities == []


def test_server_scanner_drops_the_console_recording(monkeypatch, tmp_path):
    def records(options, *, render, database):
        pipeline.console.record = True
        pipeline.console.print("recorded during a request")
        recorded.append(len(pipeline.console._record_buffer))
        return _result_with_vulns(tmp_path, [])

    recorded = []

    monkeypatch.setattr(api, "_run_stages", records)
    monkeypatch.setattr(pipeline.console, "record", False)
    scanner = pipeline.build_server_bom_scanner()
    scanner("bom.json", str(tmp_path), "js")
    assert pipeline.console.record is False
    # Positive control: the request did record, and the buffer was emptied.
    assert recorded and recorded[0] > 0
    assert pipeline.console._record_buffer == []


# --- the evidence and projects API ---------------------------------------------------


def _write_scan_directory(tmp_path, project_types=("js",)):
    """A scan directory a load reads back: the manifest the builder writes,
    an inventory BOM per type, a findings file and an empty findings list."""
    from depscan.lib import scan_directory

    reports = tmp_path / "reports"
    reports.mkdir()
    for project_type in project_types:
        _write_bom(reports / f"sbom-{project_type}.cdx.json")
    builder = scan_directory.ScanDirectory(str(reports), depscan_version="7.0.0")
    for project_type in project_types:
        builder.record_stage(
            "inventory",
            "completed",
            project_type=project_type,
            outputs=[
                {
                    "file": f"sbom-{project_type}.cdx.json",
                    "status": "completed",
                }
            ],
        )
        builder.record_stage("matching", "completed", project_type=project_type)
    scan_directory.write_findings(str(reports), [], "7.0.0")
    manifest = builder.build(
        options={},
        database_flavor=None,
        shards_used=[],
    )
    scan_directory.write_manifest(builder, manifest)
    return reports


def _store_records():
    from analysis_lib.evidence import (
        Evidence,
        EvidenceCaveat,
        EvidenceLocation,
        EvidencePathNode,
        EvidenceProducer,
        EvidenceSubject,
        EVIDENCE_SCHEMA_VERSION,
    )

    def record(rid, *, kind="usage", purls=(), locations=(), path=(), source):
        return Evidence(
            schema_version=EVIDENCE_SCHEMA_VERSION,
            id=rid,
            producer=EvidenceProducer(name="atom", version="4.0", report_schema_version="4"),
            kind=kind,
            polarity="positive",
            subject=EvidenceSubject(purls=list(purls)),
            source=source,
            locations=list(locations),
            caveats=[EvidenceCaveat(kind="attributed", detail="dep-scan joined this record")],
            path=list(path),
            discriminator=f"disc-{rid}",
        )

    located = record(
        "ev-located",
        purls=["pkg:npm/semver@7.6.0"],
        locations=[EvidenceLocation(file="lib/version.js", line=12, method="check")],
        path=[EvidencePathNode(file="lib/version.js", line=12, symbol="semver.gt")],
        source="slices/js/web/usages.slices.json",
    )
    callsite = record(
        "ev-callsite",
        kind="callsite",
        purls=["pkg:npm/debug@4.3.4"],
        locations=[EvidenceLocation(file="lib/log.js", line=3)],
        source="slices/js/web/callsites.slices.json",
    )
    return located, callsite


def _store_artifacts():
    return [
        {
            "path": "slices/js/web/usages.slices.json",
            "producer": "cdxgen",
            "repository": "cdxgen",
            "project_type": "js",
            "token": "js_web",
            "kind": "slices",
            "slice_kind": "usages",
            "size": 10,
            "sha256": "a" * 64,
        },
        {
            "path": "slices/js/web/callsites.slices.json",
            "producer": "cdxgen",
            "repository": "cdxgen",
            "project_type": "js",
            "token": "js_web",
            "kind": "slices",
            "slice_kind": "callsites",
            "size": 10,
            "sha256": "b" * 64,
        },
    ]


def test_evidence_answers_by_purl_file_symbol_and_slices_kind(tmp_path):
    from analysis_lib.evidence import store as evidence_store

    reports = _write_scan_directory(tmp_path)
    located, callsite = _store_records()
    evidence_store.build(
        str(reports / "evidence.db"), [located, callsite], artifacts=_store_artifacts()
    )
    result = api.load_scan(str(reports))
    by_purl = api.evidence(result, purl="pkg:npm/semver")
    assert by_purl["total"] == 1
    record = by_purl["records"][0]
    assert record["id"] == "ev-located"
    assert record["locations"][0]["file"] == "lib/version.js"
    assert record["locations"][0]["line"] == 12
    assert record["frames"][0]["symbol"] == "semver.gt"
    assert record["source"] == "slices/js/web/usages.slices.json"
    assert record["artifactToken"] == "js_web"
    by_file = api.evidence(result, file="lib/log.js")
    assert [r["id"] for r in by_file["records"]] == ["ev-callsite"]
    by_slices = api.evidence(
        result, slice_kind="callsites", project={"projectType": "js", "token": "js_web"}
    )
    assert [r["id"] for r in by_slices["records"]] == ["ev-callsite"]
    limited = api.evidence(result, purl="pkg:npm/semver", limit=0)
    assert limited["records"] == [] and limited["total"] == 1


def test_evidence_refuses_a_call_without_a_selector(tmp_path):
    from analysis_lib.evidence import store as evidence_store

    reports = _write_scan_directory(tmp_path)
    located, callsite = _store_records()
    evidence_store.build(
        str(reports / "evidence.db"), [located, callsite], artifacts=_store_artifacts()
    )
    result = api.load_scan(str(reports))
    with pytest.raises(api.ScanError, match="selector"):
        api.evidence(result)


def test_evidence_names_the_rebuild_when_the_store_is_missing(tmp_path):
    reports = _write_scan_directory(tmp_path)
    result = api.load_scan(str(reports))
    with pytest.raises(api.ScanError, match="store rebuild"):
        api.evidence(result, purl="pkg:npm/semver")


def test_projects_answers_the_store_rows_and_the_repositories(tmp_path):
    from analysis_lib.evidence import store as evidence_store

    reports = _write_scan_directory(tmp_path)
    located, callsite = _store_records()
    projects = [
        {
            "repository": "cdxgen",
            "project_type": "js",
            "token": "js_web",
            "name": "js_web",
            "root": "web",
            "bom": "boms/cdxgen/js/js_web/sbom.cdx.json",
            "success": True,
            "reason": None,
        }
    ]
    repositories = [
        {
            "name": "cdxgen",
            "path": "cdxgen",
            "remote": "git@github.com:cdxgen/cdxgen.git",
            "commit": "c" * 40,
            "dirty": False,
        }
    ]
    evidence_store.build(
        str(reports / "evidence.db"),
        [located, callsite],
        artifacts=_store_artifacts(),
        projects=projects,
        repositories=repositories,
    )
    result = api.load_scan(str(reports))
    document = api.projects(result)
    assert [project["token"] for project in document["projects"]] == ["js_web"]
    assert document["projects"][0]["unit"] == "cdxgen"
    assert document["repositories"][0]["remote"] == "git@github.com:cdxgen/cdxgen.git"


def test_projects_answers_the_type_boms_when_no_project_ran(tmp_path):
    """A scan that ran no project of its own answers with one entry per
    type, named after the BOM the manifest settled on."""
    from analysis_lib.evidence import store as evidence_store

    reports = _write_scan_directory(tmp_path, project_types=("js", "python"))
    located, callsite = _store_records()
    evidence_store.build(
        str(reports / "evidence.db"), [located, callsite], artifacts=_store_artifacts()
    )
    result = api.load_scan(str(reports))
    document = api.projects(result)
    assert [(project["project_type"], project["token"]) for project in document["projects"]] == [
        ("js", "root"),
        ("python", "root"),
    ]
    assert document["projects"][0]["bom"] == "sbom-js.cdx.json"
    assert document["repositories"] == []


def _age_store(db_path):
    """Turn a store into the shape an earlier dep-scan wrote: no repository
    table, and no repository or slices columns on the project and artifact
    tables."""
    import sqlite3

    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            DROP TABLE repository;
            CREATE TABLE project_old AS
              SELECT project_type, token, name, root, bom, success, reason FROM project;
            DROP TABLE project;
            ALTER TABLE project_old RENAME TO project;
            ALTER TABLE artifact DROP COLUMN slice_kind;
            ALTER TABLE artifact DROP COLUMN repository;
            """
        )
        conn.commit()
    finally:
        conn.close()


def _scan_with_store(tmp_path, records=None, **build_args):
    from analysis_lib.evidence import store as evidence_store

    reports = _write_scan_directory(tmp_path)
    if records is None:
        records = list(_store_records())
    build_args.setdefault("artifacts", _store_artifacts())
    evidence_store.build(str(reports / "evidence.db"), records, **build_args)
    return reports, api.load_scan(str(reports))


def test_evidence_and_projects_name_the_rebuild_for_an_earlier_store(tmp_path):
    """A store an earlier dep-scan wrote lacks the repository and slices
    columns; the API refuses it with the rebuild command, never a raw
    SQLite error."""
    reports, result = _scan_with_store(tmp_path)
    _age_store(reports / "evidence.db")
    for call in (
        lambda: api.evidence(result, purl="pkg:npm/semver"),
        lambda: api.evidence(result, slice_kind="usages", project={"projectType": "js"}),
        lambda: api.projects(result),
    ):
        with pytest.raises(api.ScanError) as excinfo:
            call()
        message = str(excinfo.value)
        assert f"depscan store rebuild {reports}" in message
        assert "artifact.slice_kind" in message and "the repository table" in message


def test_a_store_a_later_dep_scan_wrote_is_refused_with_its_version(tmp_path):
    """A fresh store carries this version's layout number; one with a higher
    number is refused by name, not read as if it were this layout."""
    import sqlite3

    from analysis_lib.evidence.store import SCHEMA_VERSION

    reports, result = _scan_with_store(tmp_path)
    conn = sqlite3.connect(reports / "evidence.db")
    assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    conn.execute(f"PRAGMA user_version={SCHEMA_VERSION + 1}")
    conn.commit()
    conn.close()
    with pytest.raises(api.ScanError, match=f"layout version {SCHEMA_VERSION + 1}"):
        api.projects(result)


def test_evidence_names_the_rebuild_for_a_damaged_store(tmp_path):
    reports, result = _scan_with_store(tmp_path)
    (reports / "evidence.db").write_bytes(b"not a database at all" * 100)
    with pytest.raises(api.ScanError, match="store rebuild"):
        api.evidence(result, purl="pkg:npm/semver")


def test_evidence_pages_by_record_id(tmp_path, monkeypatch):
    """A page is read in SQL after the last id of the page before, so a page
    decodes only its own records (and the one that says more follow), and
    walking the pages gives the whole answer once, in id order."""
    from analysis_lib.evidence import Evidence, EvidenceLocation

    located, _ = _store_records()
    records = []
    for index in range(5):
        record = Evidence.from_dict(located.to_dict())
        record.id = f"ev-page-{index}"
        record.discriminator = f"disc-page-{index}"
        record.locations = [EvidenceLocation(file="lib/version.js", line=index + 1)]
        records.append(record)
    reports, result = _scan_with_store(tmp_path, records)
    decoded = []
    original = Evidence.from_dict.__func__

    def counting(cls, data):
        decoded.append(data["id"])
        return original(cls, data)

    monkeypatch.setattr(Evidence, "from_dict", classmethod(counting))
    first = api.evidence(result, file="lib/version.js", limit=2)
    assert [r["id"] for r in first["records"]] == ["ev-page-0", "ev-page-1"]
    assert first["total"] == 5 and first["returned"] == 2
    assert first["nextAfter"] == "ev-page-1"
    assert len(decoded) == 3
    seen = list(first["records"])
    after = first["nextAfter"]
    while after:
        page = api.evidence(result, file="lib/version.js", limit=2, after=after)
        assert page["total"] == 5
        seen.extend(page["records"])
        after = page.get("nextAfter")
    assert [r["id"] for r in seen] == [f"ev-page-{index}" for index in range(5)]


def test_evidence_refuses_a_line_without_a_file(tmp_path):
    _, result = _scan_with_store(tmp_path)
    with pytest.raises(api.ScanError, match="line without a file"):
        api.evidence(result, purl="pkg:npm/semver", line=12)


def test_evidence_refuses_a_misspelled_selector_with_the_known_ones(tmp_path):
    """An unknown slices kind, project type or unit would answer nothing;
    the API names what the scan carries instead."""
    _, result = _scan_with_store(tmp_path)
    with pytest.raises(api.ScanError) as excinfo:
        api.evidence(result, slice_kind="usage", project={"projectType": "js"})
    assert "callsites, data-flow, deps, reachables, semantics, usages" in str(excinfo.value)
    with pytest.raises(api.ScanError) as excinfo:
        api.evidence(result, slice_kind="usages", project={"projectType": "jss"})
    assert "js" in str(excinfo.value).split("are:")[1]
    with pytest.raises(api.ScanError) as excinfo:
        api.evidence(result, purl="pkg:npm/semver", project={"unit": "cdxgn"})
    assert "cdxgen" in str(excinfo.value)
    # The documented kinds answer even when the scan holds no file of them.
    empty = api.evidence(result, slice_kind="data-flow", project={"projectType": "js"})
    assert empty["total"] == 0


def test_evidence_withholds_a_source_outside_the_scan_directory(tmp_path):
    """A stored source that is absolute or climbs out with .. is never
    handed to a reader: the record keeps no source and says why."""
    from analysis_lib.evidence import Evidence

    located, callsite = _store_records()
    climbing = Evidence.from_dict(located.to_dict())
    climbing.id = "ev-climbing"
    climbing.discriminator = "disc-climbing"
    climbing.source = "slices/../../etc/passwd"
    absolute = Evidence.from_dict(callsite.to_dict())
    absolute.id = "ev-absolute"
    absolute.discriminator = "disc-absolute"
    absolute.source = "C:\\scans\\usages.slices.json"
    _, result = _scan_with_store(tmp_path, [located, climbing, absolute])
    by_id = {
        record["id"]: record
        for record in api.evidence(result, kind="usage")["records"]
        + api.evidence(result, kind="callsite")["records"]
    }
    assert by_id["ev-located"]["source"] == "slices/js/web/usages.slices.json"
    for rid in ("ev-climbing", "ev-absolute"):
        assert by_id[rid]["source"] is None
        assert "source-outside-scan" in [caveat["kind"] for caveat in by_id[rid]["caveats"]]


def test_projects_lists_a_type_without_project_rows_beside_one_with_them(tmp_path):
    """A type that ran without a per-project run keeps its entries when
    another type has project rows, each with the token its BOM's place in
    the layout names, and no two entries share a key."""
    from analysis_lib.evidence import store as evidence_store
    from depscan.lib import scan_directory

    reports = tmp_path / "reports"
    reports.mkdir()
    boms = {
        "js": ["boms/js/web/sbom-js-web.cdx.json"],
        "python": [
            "boms/python/api/sbom-python-api.cdx.json",
            "boms/python/worker/sbom-python-worker.cdx.json",
        ],
    }
    builder = scan_directory.ScanDirectory(str(reports), depscan_version="7.0.0")
    for project_type, files in boms.items():
        for relative in files:
            (reports / relative).parent.mkdir(parents=True, exist_ok=True)
            _write_bom(reports / relative)
        builder.record_stage(
            "inventory",
            "completed",
            project_type=project_type,
            outputs=[{"file": relative, "status": "completed"} for relative in files],
        )
        builder.record_stage("matching", "completed", project_type=project_type)
    scan_directory.write_findings(str(reports), [], "7.0.0")
    scan_directory.write_manifest(
        builder, builder.build(options={}, database_flavor=None, shards_used=[])
    )
    evidence_store.build(
        str(reports / "evidence.db"),
        [],
        projects=[
            {
                "project_type": "js",
                "token": "web",
                "name": "web",
                "root": "web",
                "bom": "boms/js/web/sbom-js-web.cdx.json",
                "success": True,
                "reason": None,
            }
        ],
    )
    document = api.projects(api.load_scan(str(reports)))
    keys = [(p["unit"], p["project_type"], p["token"]) for p in document["projects"]]
    assert keys == [(None, "js", "web"), (None, "python", "api"), (None, "python", "worker")]
    assert document["projects"][0]["root"] == "web"
    assert document["projects"][2]["bom"] == "boms/python/worker/sbom-python-worker.cdx.json"
