"""End-to-end tests of the decisions options through ``depscan.cli.main``.

The exit codes (0, 2, 3, 4 and 4 winning over 3), the report
re-evaluation, the --fail-on grammar and the VEX input are driven the way a
user drives them: ``sys.argv`` is set, ``main`` runs, and the exit code and
the written files are asserted. The database and matching stages are stubbed
with the pattern of the scan directory tests, and every stub has a positive
control: the assertions read the files the run wrote.
"""

import json
import sys
from typing import Any, Dict
from pathlib import Path

import pytest

from depscan import cli
from depscan.lib import decisions as decisions_lib
from depscan.lib import doctor as doctor_mod
from depscan.lib import pipeline, scan_directory, tomlparse, vdb_setup
from depscan.lib import html_report
from xbom_lib import cdxgen as cdxgen_mod

VULN_REQUESTS = {
    "id": "CVE-2024-1111",
    "bom-ref": "CVE-2024-1111/pkg:pypi/requests@2.32.1",
    "affects": [{"ref": "pkg:pypi/requests@2.32.1"}],
    "ratings": [{"severity": "high", "score": 8.1, "method": "CVSSv31"}],
    "fixed_location": "2.32.2",
}

BOM_DOCUMENT = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "metadata": {"component": {"name": "app", "type": "application"}},
    "components": [
        {
            "name": "requests",
            "version": "2.32.1",
            "purl": "pkg:pypi/requests@2.32.1",
            "bom-ref": "pkg:pypi/requests@2.32.1",
            "type": "library",
        }
    ],
}

#: The advisory shape of the malware the corpus's malware fixture carries:
#: a MAL- id on the version the malicious-packages corpus reports.
VULN_MALWARE = {
    "id": "MAL-2024-1000",
    "bom-ref": "MAL-2024-1000/pkg:npm/custom-solutions@20.8.9",
    "affects": [{"ref": "pkg:npm/custom-solutions@20.8.9"}],
    "ratings": [{"severity": "critical", "score": 9.8, "method": "CVSSv31"}],
}

FULL_VDB_DATA = {
    "present": True,
    "directory": "/tmp/vdb",
    "image": "ghcr.io/appthreat/vdb7-app-only:v7.0.x-xz",
    "flavor": "app-only",
    "shards": {"enabled": False, "present": []},
    "createdUtc": "2026-11-01T00:00:00+00:00",
    "ageHours": 10.0,
    "stale": False,
    "maxAgeHours": 48,
    "cveDataCount": 100,
    "cveIndexCount": 100,
    "extendedMetadataPresent": False,
    "cveMetadataRows": 0,
}


def run_main(monkeypatch, argv):
    """Run ``main`` with ``argv`` after the program name; the exit code."""
    monkeypatch.setattr(sys, "argv", ["depscan", *argv])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    return excinfo.value.code


class _StubVdrResult:
    success = True
    prioritized_pkg_vuln_trees = {}
    exploitability = None

    def __init__(self, pkg_vulnerabilities):
        self.pkg_vulnerabilities = pkg_vulnerabilities


@pytest.fixture
def scan_stubs(monkeypatch):
    """Stub a bom-target scan's database and matching stages."""
    calls = {"matching": [], "database": []}
    monkeypatch.setattr(
        vdb_setup, "resolve_scan_vdb_image", lambda args: ("oras://vdb", False, "app-only")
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
    monkeypatch.setattr(html_report, "render_documents", lambda *a, **k: None)
    monkeypatch.setattr(pipeline.console, "save_text", lambda *a, **k: None)
    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(bom_mod_ref(), "_local_cdxgen_found", lambda logger=None: True)

    class StubVDRAnalyzer:
        def __init__(self, vdr_options):
            calls["matching"].append(vdr_options)
            self.vdr_options = vdr_options

        def process(self):
            from analysis_lib.findings.exploitability import annotate_exploitability

            vulns = [dict(VULN_REQUESTS)]
            result = _StubVdrResult(vulns)
            result.exploitability = annotate_exploitability(
                vulns, self.vdr_options.exploitability_inputs
            )
            return result

    monkeypatch.setattr(pipeline, "VDRAnalyzer", StubVDRAnalyzer)
    monkeypatch.setattr(doctor_mod, "_vdb_status", lambda: dict(FULL_VDB_DATA))
    return calls


@pytest.fixture
def malware_scan_stubs(monkeypatch):
    """The scan stubs, with the matching stage answering a malware advisory.

    Everything but the advisory is the ``scan_stubs`` fixture: the same
    positive controls apply, and the findings the run writes carry the
    MAL- advisory the stub returned."""
    calls = {"matching": [], "database": []}
    monkeypatch.setattr(
        vdb_setup, "resolve_scan_vdb_image", lambda args: ("oras://vdb", False, "app-only")
    )
    monkeypatch.setattr(vdb_setup, "vdb_download_needed", lambda url, d: (False, ""))
    monkeypatch.setattr(vdb_setup, "configure_vdb_readonly", lambda: None)
    monkeypatch.setattr(vdb_setup, "ensure_vdb_usable", lambda: calls["database"].append(1))
    monkeypatch.setattr(pipeline, "get_pkgs_by_scope", lambda pkg_list: {})
    monkeypatch.setattr(
        pipeline,
        "get_pkg_list",
        lambda f: ([{"purl": "pkg:npm/custom-solutions@20.8.9", "name": "custom-solutions"}], []),
    )
    monkeypatch.setattr(html_report, "render_documents", lambda *a, **k: None)
    monkeypatch.setattr(pipeline.console, "save_text", lambda *a, **k: None)
    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(bom_mod_ref(), "_local_cdxgen_found", lambda logger=None: True)

    class StubVDRAnalyzer:
        def __init__(self, vdr_options):
            calls["matching"].append(vdr_options)
            self.vdr_options = vdr_options

        def process(self):
            from analysis_lib.findings.exploitability import annotate_exploitability

            vulns = [dict(VULN_MALWARE)]
            result = _StubVdrResult(vulns)
            result.exploitability = annotate_exploitability(
                vulns, self.vdr_options.exploitability_inputs
            )
            return result

    monkeypatch.setattr(pipeline, "VDRAnalyzer", StubVDRAnalyzer)
    monkeypatch.setattr(doctor_mod, "_vdb_status", lambda: dict(FULL_VDB_DATA))
    return calls


def bom_mod_ref():
    from depscan.lib import bom

    return bom


def _write_bom(path, name="app"):
    bom = dict(BOM_DOCUMENT)
    bom["metadata"] = {"component": {"name": name, "type": "application"}}
    Path(path).write_text(json.dumps(bom))
    return str(path)


def _write(path, text):
    path.write_text(text, encoding="utf-8")
    return str(path)


FAIL_HIGH = "\n".join(
    [
        "[[expect]]",
        'id = "no-high"',
        'description = "No finding of severity high or above"',
        'severity = "high"',
        'action = "fail"',
    ]
)

REQUIRE_REACH = "\n".join(["[[require]]", 'capability = "reachability"'])


def _scan_argv(bom, reports, *extra):
    return ["scan", bom, "--reports-dir", str(reports), "--no-banner", *extra]


# --- exit codes from scan -------------------------------------------------------------


def test_exit_0_without_decisions(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(bom, reports)) == 0
    assert not (reports / scan_directory.EXPECTATIONS_FILE).exists()


def test_exit_3_when_a_fail_expectation_matches(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    decisions = _write(tmp_path / "decisions.toml", FAIL_HIGH)
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--decisions", decisions)) == 3
    document = json.loads((reports / scan_directory.EXPECTATIONS_FILE).read_text())
    assert document["summary"]["fail"] == 1
    assert document["results"][0]["status"] == "fail"


def test_a_default_ci_run_fails_on_a_malware_finding(malware_scan_stubs, tmp_path, monkeypatch):
    """The ci profile carries the default gate: a run of the malware
    advisory the corpus fixture carries, under --profile ci and with no
    policy of its own, stops the build with the policy code. The gate is
    recorded as the profile's default, not as a --fail-on expression the
    user typed."""
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--profile", "ci")) == 3
    document = json.loads((reports / scan_directory.EXPECTATIONS_FILE).read_text())
    assert document["summary"]["fail"] == 1
    result = document["results"][0]
    assert result["id"] == "default-gate:1"
    assert result["status"] == "fail"
    assert "the ci profile's default gate: category=malware" in result["description"]
    assert "--fail-on" not in result["description"]
    record = document["decisions"]
    assert record["defaultGate"] == {"profile": "ci", "failOn": ["category=malware"]}
    assert "failOn" not in record
    manifest = json.loads((reports / "depscan.manifest.json").read_text())
    assert manifest["decisions"]["defaultGate"] == record["defaultGate"]
    assert "failOn" not in manifest["decisions"]
    lines = decisions_lib.block_lines(document, 1)
    assert "Default gate of the ci profile: category=malware" in lines
    assert not any(line.startswith("--fail-on") for line in lines)


#: The directories vdb bound when it was imported: the machine's own
#: database, which the real-run test below reads and never writes. The
#: autouse isolation fixture moves them for every test, so they are kept
#: here before any test runs.
def _real_vdb_directories():
    from vdb.lib import config as vdb_config

    return {
        name: getattr(vdb_config, name)
        for name in (
            "DATA_DIR",
            "CACHE_DIR",
            "VDB_BIN_FILE",
            "VDB_BIN_INDEX",
            "VDB_METADATA_FILE",
            "VDB_SHARDS_DIR",
        )
    }


REAL_VDB = _real_vdb_directories()


def test_a_real_ci_scan_of_the_malware_fixture_fails_the_default_gate(tmp_path, monkeypatch):
    """The whole path with the real tools and no stub: cdxgen reads the
    malware corpus fixture's manifest, the machine's local vulnerability
    database answers the MAL- advisory for custom-solutions 20.8.9, and the
    ci profile's default gate stops the run with exit 3, offline and
    without a download. The same scan without the profile exits 0."""
    import shutil

    from vdb.lib import config as vdb_config
    from vdb.lib import db as vdb_db
    from analysis_lib.search import search_by_purl_like

    if not shutil.which("cdxgen"):
        pytest.skip("cdxgen is not installed; the real-run gate test needs its BOM")
    if not Path(REAL_VDB["VDB_BIN_FILE"]).is_file():
        pytest.skip("no local vulnerability database; the real-run gate test only reads one")
    for name, value in REAL_VDB.items():
        monkeypatch.setattr(vdb_config, name, value)
    monkeypatch.setenv("VDB_HOME", REAL_VDB["DATA_DIR"])
    monkeypatch.setenv("VDB_CACHE", REAL_VDB["CACHE_DIR"])
    vdb_db.reset_connections()
    purl = "pkg:npm/custom-solutions@20.8.9"
    answered = search_by_purl_like(purl, with_data=True) or []
    if not any("MAL-2024-1000" in str(entry.get("cve_id")) for entry in answered):
        pytest.skip("the local vulnerability database holds no MAL-2024-1000 advisory")
    corpus = Path(__file__).parent.parent / "contrib/corpus/fixtures/malware-fixture"
    project = tmp_path / "project"
    shutil.copytree(corpus, project)
    gated = tmp_path / "gated"
    argv = ["scan", str(project), "-t", "js", "--offline", "--no-banner", "--reports-dir"]
    assert run_main(monkeypatch, [*argv, str(gated), "--profile", "ci"]) == 3
    document = json.loads((gated / scan_directory.EXPECTATIONS_FILE).read_text())
    failed = [result for result in document["results"] if result["status"] == "fail"]
    assert [result["id"] for result in failed] == ["default-gate:1"]
    findings = json.loads((gated / "depscan.findings.json").read_text())["findings"]
    malware = [f for f in findings if f["category"] == "malware"]
    assert [(f["rule"], f["components"]) for f in malware] == [("MAL-2024-1000", [purl])]
    # Positive control: the same project and database without the profile.
    assert run_main(monkeypatch, [*argv, str(tmp_path / "ungated")]) == 0


def test_a_malware_finding_without_the_ci_profile_exits_zero(
    malware_scan_stubs, tmp_path, monkeypatch
):
    """Positive control for the default gate: the same run without a gate
    keeps the contract that findings never change the exit code."""
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(bom, reports)) == 0
    assert not (reports / scan_directory.EXPECTATIONS_FILE).exists()


def test_an_explicit_policy_replaces_the_ci_malware_gate(
    malware_scan_stubs, tmp_path, monkeypatch
):
    """An explicit --fail-on replaces the ci profile's default gate: the
    named policy decides, and its selectors here match nothing."""
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    assert (
        run_main(
            monkeypatch,
            _scan_argv(bom, reports, "--profile", "ci", "--fail-on", "category=vulnerability"),
        )
        == 0
    )


WARN_MALWARE = "\n".join(
    ["[[expect]]", 'id = "warn-malware"', 'category = "malware"', 'action = "warn"']
)


def _policy_by_route(route, tmp_path, monkeypatch, body=WARN_MALWARE):
    """A warn-only decisions file put where the named route finds it; the
    scan target to pass. The file states a gate of its own (a warning), so
    the ci profile's default must not join it."""
    if route == "default":
        project = tmp_path / "project"
        (project / ".depscan").mkdir(parents=True)
        _write(project / ".depscan" / "decisions.toml", body)
        return str(project), []
    _write(tmp_path / "policy.toml", body)
    bom = _write_bom(tmp_path / "app.cdx.json")
    if route == "option":
        return bom, ["--decisions", str(tmp_path / "policy.toml")]
    if route == "environment":
        monkeypatch.setenv("DEPSCAN_DECISIONS", str(tmp_path / "policy.toml"))
        return bom, []
    if route == "project-config":
        config = _write(tmp_path / "depscan.toml", '[scan]\ndecisions = "policy.toml"\n')
        return bom, ["--config", config]
    assert route == "user-config"
    user_file = Path(tomlparse.user_config_path())
    user_file.parent.mkdir(parents=True, exist_ok=True)
    _write(
        user_file,
        f'[scan]\ndecisions = "{(tmp_path / "policy.toml").as_posix()}"\n',
    )
    monkeypatch.setenv("DEPSCAN_CONFIG", str(tmp_path / "no-such-project-config.toml"))
    return bom, []


@pytest.mark.parametrize(
    "route", ["option", "environment", "project-config", "user-config", "default"]
)
def test_a_decisions_file_found_any_way_replaces_the_ci_malware_gate(
    route, malware_scan_stubs, tmp_path, monkeypatch
):
    """The project's own policy is the policy: a decisions file with a gate
    of its own replaces the ci profile's default whichever way the scan
    found it, so a repository can opt out of the default in its own tree.
    The file here only warns on malware, so the run exits 0, the file's
    warning is the one gate result, and nothing records the default."""
    target, extra = _policy_by_route(route, tmp_path, monkeypatch)
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(target, reports, "--profile", "ci", *extra)) == 0
    document = json.loads((reports / scan_directory.EXPECTATIONS_FILE).read_text())
    assert [(r["id"], r["status"]) for r in document["results"]] == [("warn-malware", "warn")]
    assert "defaultGate" not in document["decisions"]
    assert document["decisions"]["selectedBy"] in (
        "option",
        "environment",
        "project-config",
        "user-config",
        "default",
    )


TRIAGE_ONLY = "\n".join(
    [
        "[[triage]]",
        'finding = "dsf1:' + "a" * 64 + '"',
        'state = "false_positive"',
        'author = "reviewer"',
    ]
)

ROUTES = ["option", "environment", "project-config", "user-config", "default"]


@pytest.mark.parametrize("route", ROUTES)
def test_a_triage_only_decisions_file_keeps_the_ci_malware_gate(
    route, malware_scan_stubs, tmp_path, monkeypatch
):
    """A file that only holds triage decisions has no gate of its own, so
    committing one decision does not turn the profile's default off."""
    target, extra = _policy_by_route(route, tmp_path, monkeypatch, body=TRIAGE_ONLY)
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(target, reports, "--profile", "ci", *extra)) == 3
    document = json.loads((reports / scan_directory.EXPECTATIONS_FILE).read_text())
    assert [r["id"] for r in document["results"]] == ["default-gate:1"]
    assert document["decisions"]["defaultGate"]["profile"] == "ci"


@pytest.mark.parametrize("route", ROUTES)
def test_an_empty_expect_list_opts_out_of_the_ci_malware_gate(
    route, malware_scan_stubs, tmp_path, monkeypatch
):
    """``expect = []`` declares an empty gate on purpose: the file is the
    policy and the profile's default does not apply."""
    target, extra = _policy_by_route(
        route, tmp_path, monkeypatch, body="expect = []\n" + TRIAGE_ONLY
    )
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(target, reports, "--profile", "ci", *extra)) == 0
    document = json.loads((reports / scan_directory.EXPECTATIONS_FILE).read_text())
    assert document["results"] == []
    assert "defaultGate" not in document["decisions"]


def test_a_directory_without_a_decisions_file_keeps_the_ci_malware_gate(
    malware_scan_stubs, tmp_path, monkeypatch
):
    """Positive control for the route tests: the same directory target with
    no file under .depscan runs the profile's default gate and fails."""
    project = tmp_path / "project"
    project.mkdir()
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(str(project), reports, "--profile", "ci")) == 3


def test_exit_4_when_a_requirement_was_not_assessed(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    decisions = _write(tmp_path / "decisions.toml", REQUIRE_REACH)
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--decisions", decisions)) == 4
    document = json.loads((reports / scan_directory.EXPECTATIONS_FILE).read_text())
    assert document["summary"]["requireNotAssessed"] == 1


def test_exit_4_wins_over_3(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    decisions = _write(tmp_path / "decisions.toml", FAIL_HIGH + "\n\n" + REQUIRE_REACH)
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--decisions", decisions)) == 4
    document = json.loads((reports / scan_directory.EXPECTATIONS_FILE).read_text())
    assert document["summary"]["fail"] == 1
    assert document["summary"]["requireNotAssessed"] == 1


def test_the_default_file_of_the_scanned_directory_applies(scan_stubs, tmp_path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    (project / ".depscan").mkdir()
    _write(project / ".depscan" / "decisions.toml", FAIL_HIGH)
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(str(project), reports)) == 3
    manifest = json.loads((reports / "depscan.manifest.json").read_text())
    assert manifest["decisions"]["selectedBy"] == "default"


def test_a_broken_decisions_file_is_a_usage_error(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    decisions = _write(
        tmp_path / "decisions.toml",
        '[[triage]]\nfinding = "dsf1:' + "a" * 64 + '"\nstate = 3\n',
    )
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--decisions", decisions)) == 2


def test_a_broken_fail_on_is_a_usage_error(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--fail-on", "grade=extreme")) == 2


def test_a_baseline_with_a_wrong_digest_exits_1(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    baseline_dir = tmp_path / "base"
    baseline_dir.mkdir()
    (baseline_dir / scan_directory.FINDINGS_FILE).write_text(
        json.dumps({"schemaVersion": "2", "findings": []}), encoding="utf-8"
    )
    decisions = _write(
        tmp_path / "decisions.toml",
        "\n".join(["[baseline]", 'scan = "base"', 'digest = "%s"' % ("0" * 64)]),
    )
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--decisions", decisions)) == 1


def test_a_warn_action_keeps_exit_0(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    decisions = _write(
        tmp_path / "decisions.toml",
        "\n".join(
            [
                "[[expect]]",
                'id = "warn-high"',
                'severity = "high"',
                'action = "warn"',
            ]
        ),
    )
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--decisions", decisions)) == 0
    document = json.loads((reports / scan_directory.EXPECTATIONS_FILE).read_text())
    assert document["summary"]["warn"] == 1


def test_the_json_output_carries_the_expectations(scan_stubs, tmp_path, monkeypatch, capsys):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    decisions = _write(tmp_path / "decisions.toml", FAIL_HIGH)
    code = run_main(
        monkeypatch,
        _scan_argv(bom, reports, "--decisions", decisions, "--format", "json"),
    )
    assert code == 3
    document = json.loads(capsys.readouterr().out)
    entry = document["scans"][0]
    assert entry["expectations"]["summary"]["fail"] == 1


# --- the --fail-on grammar -------------------------------------------------------------


def test_fail_on_gates_like_the_file(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    assert (
        run_main(
            monkeypatch,
            _scan_argv(bom, reports, "--fail-on", "severity=high,category=vulnerability"),
        )
        == 3
    )
    document = json.loads((reports / scan_directory.EXPECTATIONS_FILE).read_text())
    assert document["results"][0]["id"] == "fail-on:1"
    assert document["summary"]["fail"] == 1


def test_fail_on_and_the_file_agree(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    one = tmp_path / "one"
    two = tmp_path / "two"
    one.mkdir()
    two.mkdir()
    assert run_main(monkeypatch, _scan_argv(bom, one, "--fail-on", "severity=high")) == 3
    decisions = _write(two / "decisions.toml", FAIL_HIGH)
    assert run_main(monkeypatch, _scan_argv(bom, two, "--decisions", decisions)) == 3
    from_file = json.loads((two / scan_directory.EXPECTATIONS_FILE).read_text())
    assert from_file["summary"]["fail"] == 1


# --- report re-evaluation -------------------------------------------------------------


def test_report_reevaluates_after_a_decision_is_added(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(bom, reports)) == 0
    # A decision is recorded after the scan; the re-evaluation takes effect
    # without rescanning and the gate fails on the saved findings.
    decisions = _write(tmp_path / "decisions.toml", FAIL_HIGH)
    assert run_main(monkeypatch, ["report", str(reports), "--decisions", decisions]) == 3
    # Nothing is written into the scan directory without --out.
    assert not (reports / scan_directory.EXPECTATIONS_FILE).exists()


def test_report_reads_the_recorded_decisions_file(scan_stubs, tmp_path, monkeypatch):
    project = tmp_path / "project"
    (project / ".depscan").mkdir(parents=True)
    _write(project / ".depscan" / "decisions.toml", FAIL_HIGH)
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(str(project), reports)) == 3
    # The gate passes now, because the decisions file suppresses nothing yet;
    # triage it and the recorded file makes the re-evaluation differ.
    _write(
        project / ".depscan" / "decisions.toml",
        "\n".join(
            [
                "[[triage]]",
                'advisory = "CVE-2024-1111"',
                'purl = "pkg:pypi/requests"',
                'state = "not_affected"',
                'justification = "code_not_reachable"',
                'author = "alice"',
                "",
                FAIL_HIGH,
            ]
        ),
    )
    assert run_main(monkeypatch, ["report", str(reports)]) == 0


def test_report_out_writes_the_evaluation(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    decisions = _write(tmp_path / "decisions.toml", FAIL_HIGH)
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--decisions", decisions)) == 3
    out = tmp_path / "gate.json"
    assert (
        run_main(
            monkeypatch,
            ["report", str(reports), "--decisions", decisions, "--out", str(out)],
        )
        == 3
    )
    document = json.loads(out.read_text())
    assert document["source"] == "report"
    assert document["summary"]["fail"] == 1


def test_report_with_a_broken_decisions_file_is_a_usage_error(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(bom, reports)) == 0
    decisions = _write(
        tmp_path / "broken.toml",
        '[[triage]]\nfinding = "dsf1:' + "a" * 64 + '"\nstate = 3\n',
    )
    assert run_main(monkeypatch, ["report", str(reports), "--decisions", decisions]) == 2


# --- VEX input ------------------------------------------------------------------------

CYCLONEDX_VEX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
    "metadata": {"component": {"name": "app", "type": "application"}},
    "components": [
        {
            "name": "requests",
            "version": "2.32.1",
            "purl": "pkg:pypi/requests@2.32.1",
            "bom-ref": "pkg:pypi/requests@2.32.1",
            "type": "library",
        }
    ],
    "vulnerabilities": [
        {
            "id": "CVE-2024-1111",
            "affects": [{"ref": "pkg:pypi/requests@2.32.1"}],
            "analysis": {
                "state": "not_affected",
                "justification": "code_not_reachable",
                "detail": "The client never calls the affected route",
            },
        }
    ],
}

OPENVEX_DOCUMENT = {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "id": "https://example.com/vex/doc",
    "version": 1,
    "statements": [
        {
            "vulnerability": {"name": "CVE-2024-1111"},
            "products": [{"id": "pkg:pypi/requests@2.32.1"}],
            "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path",
            "detail": "Not in the executed path",
        },
        {
            "vulnerability": {"name": "CVE-2024-2222"},
            "products": ["git+https://example.com/repo"],
            "status": "not_affected",
        },
    ],
}


def test_a_cyclonedx_vex_document_applies(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    vex = _write(tmp_path / "vex.json", json.dumps(CYCLONEDX_VEX))
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--vex", vex)) == 0
    findings = json.loads((reports / scan_directory.FINDINGS_FILE).read_text())["findings"]
    triaged = [f for f in findings if f.get("triage")]
    assert len(triaged) == 1
    assert triaged[0]["triage"]["state"] == "not_affected"
    assert triaged[0]["triage"]["justification"] == "code_not_reachable"
    # The statements apply at once, with the document named as the author
    # and no proposer, so they stay apart from a person's decisions.
    assert triaged[0]["triage"]["author"] == "VEX document vex.json"
    assert "proposed_by" not in triaged[0]["triage"]
    document = json.loads((reports / scan_directory.EXPECTATIONS_FILE).read_text())
    assert document["summary"]["suppressed"] == 1


def test_an_openvex_document_applies_and_names_the_stale(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    vex = _write(tmp_path / "vex.json", json.dumps(OPENVEX_DOCUMENT))
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--vex", vex)) == 0
    findings = json.loads((reports / scan_directory.FINDINGS_FILE).read_text())["findings"]
    triaged = [f for f in findings if f.get("triage")]
    assert len(triaged) == 1
    assert triaged[0]["triage"]["state"] == "not_affected"
    assert triaged[0]["triage"]["justification"] == "code_not_reachable"
    # The statement that names no package URL is stale, never dropped.
    document = json.loads((reports / scan_directory.EXPECTATIONS_FILE).read_text())
    assert document["summary"]["suppressed"] == 1
    assert len(document["triage"]["stale"]) == 1


def test_a_vex_document_that_is_neither_format_is_a_usage_error(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    vex = _write(tmp_path / "vex.json", json.dumps({"hello": "world"}))
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--vex", vex)) == 2


# --- re-evaluation follows the file as it is now ------------------------------------------

TRIAGE_OK = "\n".join(
    [
        "[[triage]]",
        'advisory = "CVE-2024-1111"',
        'purl = "pkg:pypi/requests"',
        'state = "not_affected"',
        'justification = "code_not_reachable"',
        'author = "alice"',
        "",
    ]
)


def test_report_drops_a_decision_removed_or_expired_since_the_scan(
    scan_stubs, tmp_path, monkeypatch
):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    decisions = _write(tmp_path / "decisions.toml", TRIAGE_OK + FAIL_HIGH)
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--decisions", decisions)) == 0
    # The decision is withdrawn after the scan: the saved triage object no
    # longer suppresses the finding.
    _write(tmp_path / "decisions.toml", FAIL_HIGH)
    assert run_main(monkeypatch, ["report", str(reports), "--decisions", decisions]) == 3
    expired = TRIAGE_OK.replace(
        'author = "alice"', 'author = "alice"\nexpires = "2020-01-01T00:00:00Z"'
    )
    _write(tmp_path / "decisions.toml", expired + FAIL_HIGH)
    out = tmp_path / "gate.json"
    argv = ["report", str(reports), "--decisions", decisions, "--out", str(out)]
    assert run_main(monkeypatch, argv) == 3
    document = json.loads(out.read_text())
    assert document["summary"]["suppressed"] == 0
    assert len(document["triage"]["expired"]) == 1


def test_report_without_a_baseline_clears_the_saved_marks(
    scan_stubs, tmp_path, monkeypatch, capsys
):
    bom = _write_bom(tmp_path / "app.cdx.json")
    base = tmp_path / "base"
    assert run_main(monkeypatch, _scan_argv(bom, base)) == 0
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--baseline", str(base))) == 0
    saved = json.loads((reports / scan_directory.FINDINGS_FILE).read_text())["findings"]
    assert saved[0]["baseline"] == "existing", "the positive control: the scan marked it"
    capsys.readouterr()
    argv = ["report", str(reports), "--fail-on", "severity=high", "--format", "json"]
    assert run_main(monkeypatch, argv) == 3
    document = json.loads(capsys.readouterr().out)
    assert "baseline" not in document["findings"][0]


def test_a_finding_selector_reaches_the_vdr_analysis(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    first = tmp_path / "first"
    assert run_main(monkeypatch, _scan_argv(bom, first)) == 0
    finding_id = json.loads((first / scan_directory.FINDINGS_FILE).read_text())["findings"][0][
        "id"
    ]
    decisions = _write(
        tmp_path / "decisions.toml",
        "\n".join(
            [
                "[[triage]]",
                f'finding = "{finding_id}"',
                'state = "not_affected"',
                'justification = "code_not_reachable"',
                'author = "alice"',
            ]
        ),
    )
    second = tmp_path / "second"
    assert run_main(monkeypatch, _scan_argv(bom, second, "--decisions", decisions)) == 0
    vdr_file = next(path for path in second.iterdir() if path.name.endswith(".vdr.json"))
    analysis = json.loads(vdr_file.read_text())["vulnerabilities"][0].get("analysis")
    assert analysis["state"] == "not_affected"
    assert analysis["justification"] == "code_not_reachable"
    assert analysis["detail"] == "Decided by alice, date unknown"


def test_fail_on_an_alias_gates_the_scan_and_the_report_alike(scan_stubs, tmp_path, monkeypatch):
    vuln: Dict[str, Any] = dict(VULN_REQUESTS)
    vuln["references"] = [{"id": "GHSA-aaaa-bbbb-cccc", "source": {"name": "GitHub"}}]
    monkeypatch.setattr(sys.modules[__name__], "VULN_REQUESTS", vuln)
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    gate = ["--fail-on", "rule=GHSA-aaaa-bbbb-cccc"]
    assert run_main(monkeypatch, _scan_argv(bom, reports, *gate)) == 3
    assert run_main(monkeypatch, ["report", str(reports), *gate]) == 3


def test_a_relative_baseline_resolves_against_the_working_directory(
    scan_stubs, tmp_path, monkeypatch
):
    bom = _write_bom(tmp_path / "app.cdx.json")
    assert run_main(monkeypatch, _scan_argv(bom, tmp_path / "base")) == 0
    (tmp_path / "policy").mkdir()
    decisions = _write(tmp_path / "policy" / "decisions.toml", FAIL_HIGH)
    monkeypatch.chdir(tmp_path)
    argv = _scan_argv(bom, tmp_path / "r1", "--baseline", "base", "--decisions", decisions)
    assert run_main(monkeypatch, argv) == 3
    document = json.loads((tmp_path / "r1" / scan_directory.EXPECTATIONS_FILE).read_text())
    assert document["summary"]["existing"] == 1
    argv = ["report", str(tmp_path / "r1"), "--baseline", "base", "--decisions", decisions]
    assert run_main(monkeypatch, argv) == 3


# --- where the decisions file is found -----------------------------------------------------


def test_the_recorded_path_is_relative_to_the_scan_directory(
    scan_stubs, tmp_path, monkeypatch, capsys
):
    project = tmp_path / "work" / "proj"
    (project / ".depscan").mkdir(parents=True)
    _write(project / ".depscan" / "decisions.toml", FAIL_HIGH)
    monkeypatch.chdir(tmp_path / "work")
    assert run_main(monkeypatch, _scan_argv("proj", "scan1")) == 3
    reports = tmp_path / "work" / "scan1"
    manifest = json.loads((reports / "depscan.manifest.json").read_text())
    assert manifest["decisions"]["file"] == "../proj/.depscan/decisions.toml"
    assert manifest["sourceRoot"] == "../proj"
    expectations = json.loads((reports / scan_directory.EXPECTATIONS_FILE).read_text())
    assert expectations["decisions"]["file"] == "../proj/.depscan/decisions.toml"
    # Another working directory holds an unrelated proj/.depscan/decisions.toml
    # that would pass the gate; the report never reads it.
    other = tmp_path / "other"
    (other / "proj" / ".depscan").mkdir(parents=True)
    _write(other / "proj" / ".depscan" / "decisions.toml", TRIAGE_OK)
    monkeypatch.chdir(other)
    capsys.readouterr()
    assert run_main(monkeypatch, ["report", str(reports)]) == 3
    out = " ".join(capsys.readouterr().out.split())
    assert "changed since the scan" not in out
    assert "../proj/.depscan/decisions.toml, relative to the scan directory" in out


def test_report_on_a_moved_project_finds_the_file_beside_the_scan(
    scan_stubs, tmp_path, monkeypatch
):
    project = tmp_path / "project"
    (project / ".depscan").mkdir(parents=True)
    _write(project / ".depscan" / "decisions.toml", FAIL_HIGH)
    assert run_main(monkeypatch, _scan_argv(str(project), project / "reports")) == 3
    moved = tmp_path / "moved"
    project.rename(moved)
    assert run_main(monkeypatch, ["report", str(moved / "reports")]) == 3


def test_report_on_a_project_moved_with_its_sibling_scan_directory(
    scan_stubs, tmp_path, monkeypatch, capsys
):
    first = tmp_path / "first"
    (first / "proj" / ".depscan").mkdir(parents=True)
    _write(first / "proj" / ".depscan" / "decisions.toml", FAIL_HIGH)
    assert run_main(monkeypatch, _scan_argv(str(first / "proj"), first / "scan")) == 3
    first.rename(tmp_path / "second")
    capsys.readouterr()
    assert run_main(monkeypatch, ["report", str(tmp_path / "second" / "scan")]) == 3
    assert "Warning" not in capsys.readouterr().out


def test_an_environment_file_that_differs_from_the_recorded_one_is_named(
    scan_stubs, tmp_path, monkeypatch, capsys
):
    project = tmp_path / "project"
    (project / ".depscan").mkdir(parents=True)
    _write(project / ".depscan" / "decisions.toml", FAIL_HIGH)
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(str(project), reports)) == 3
    other = _write(tmp_path / "other.toml", TRIAGE_OK)
    monkeypatch.setenv("DEPSCAN_DECISIONS", other)
    capsys.readouterr()
    assert run_main(monkeypatch, ["report", str(reports)]) == 0
    # The warning names absolute paths, which use backslashes on Windows.
    out = "".join(capsys.readouterr().out.split()).replace("\\", "/")
    assert "thisrunevaluatesthedecisionsfile" in out
    assert "other.toml(selectedbyenvironment);thescanused" in out
    assert out.count("project/.depscan/decisions.toml") >= 1


def test_report_exits_1_when_the_recorded_gate_cannot_be_evaluated(
    scan_stubs, tmp_path, monkeypatch, capsys
):
    project = tmp_path / "project"
    (project / ".depscan").mkdir(parents=True)
    _write(project / ".depscan" / "decisions.toml", FAIL_HIGH)
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(str(project), reports)) == 3
    project.rename(tmp_path / "gone")
    (reports / scan_directory.EXPECTATIONS_FILE).unlink()
    capsys.readouterr()
    assert run_main(monkeypatch, ["report", str(reports)]) == 1
    assert "cannot be evaluated" in " ".join(capsys.readouterr().err.split())
    assert run_main(monkeypatch, ["report", str(reports), "--format", "json"]) == 1
    document = json.loads(capsys.readouterr().out)
    assert "cannot be evaluated" in json.dumps(document["error"])


def test_report_applies_the_fail_on_the_scan_recorded(scan_stubs, tmp_path, monkeypatch):
    project = tmp_path / "project"
    (project / ".depscan").mkdir(parents=True)
    # A triage-only file whose decision does not suppress the finding.
    _write(
        project / ".depscan" / "decisions.toml",
        TRIAGE_OK.replace('state = "not_affected"', 'state = "exploitable"').replace(
            'justification = "code_not_reachable"\n', ""
        ),
    )
    reports = tmp_path / "reports"
    argv = _scan_argv(str(project), reports, "--fail-on", "severity=high")
    assert run_main(monkeypatch, argv) == 3
    manifest = json.loads((reports / "depscan.manifest.json").read_text())
    assert manifest["decisions"]["failOn"] == ["severity=high"]
    assert run_main(monkeypatch, ["report", str(reports)]) == 3
    # Without the saved gate result the recorded expression still applies.
    (reports / scan_directory.EXPECTATIONS_FILE).unlink()
    assert run_main(monkeypatch, ["report", str(reports)]) == 3
    # A --fail-on on the report replaces the recorded one.
    assert run_main(monkeypatch, ["report", str(reports), "--fail-on", "severity=critical"]) == 0


def test_report_applies_the_recorded_default_gate_until_a_policy_replaces_it(
    malware_scan_stubs, tmp_path, monkeypatch
):
    """A saved ci scan that ran on the profile's default gate is evaluated
    again with that gate, labelled as the default and not as an expression
    a user typed; a decisions file or a --fail-on given to the report
    replaces it, as they do on a scan."""
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--profile", "ci")) == 3
    # Without the saved gate result the recorded default still applies.
    (reports / scan_directory.EXPECTATIONS_FILE).unlink()
    out = tmp_path / "replayed.json"
    assert run_main(monkeypatch, ["report", str(reports), "--out", str(out)]) == 3
    document = json.loads(out.read_text())
    assert document["results"][0]["id"] == "default-gate:1"
    assert document["decisions"]["defaultGate"]["profile"] == "ci"
    assert "failOn" not in document["decisions"]
    policy = _write(tmp_path / "policy.toml", WARN_MALWARE)
    assert run_main(monkeypatch, ["report", str(reports), "--decisions", policy]) == 0
    assert (
        run_main(monkeypatch, ["report", str(reports), "--fail-on", "category=vulnerability"]) == 0
    )


def test_a_fail_on_scan_keeps_its_gate_beside_a_marking_baseline(
    scan_stubs, tmp_path, monkeypatch
):
    bom = _write_bom(tmp_path / "app.cdx.json")
    assert run_main(monkeypatch, _scan_argv(bom, tmp_path / "base")) == 0
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--fail-on", "severity=high")) == 3
    argv = ["report", str(reports), "--baseline", str(tmp_path / "base")]
    assert run_main(monkeypatch, argv) == 3


def test_report_reapplies_the_vex_documents_the_scan_recorded(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    vex = _write(tmp_path / "vex.json", json.dumps(CYCLONEDX_VEX))
    decisions = _write(tmp_path / "decisions.toml", FAIL_HIGH)
    argv = _scan_argv(bom, reports, "--vex", vex, "--decisions", decisions)
    assert run_main(monkeypatch, argv) == 0
    manifest = json.loads((reports / "depscan.manifest.json").read_text())
    assert manifest["decisions"]["vex"][0]["file"] == "../vex.json"
    assert run_main(monkeypatch, ["report", str(reports), "--decisions", decisions]) == 0


def test_report_keeps_the_saved_gate_when_the_recorded_file_is_gone(
    scan_stubs, tmp_path, monkeypatch, capsys
):
    project = tmp_path / "project"
    (project / ".depscan").mkdir(parents=True)
    _write(project / ".depscan" / "decisions.toml", FAIL_HIGH)
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(str(project), reports)) == 3
    # A CI job downloads the scan directory without the source tree.
    project.rename(tmp_path / "gone")
    capsys.readouterr()
    assert run_main(monkeypatch, ["report", str(reports)]) == 3
    assert "cannot be found" in " ".join(capsys.readouterr().out.split())
    assert run_main(monkeypatch, ["report", str(reports), "--format", "json"]) == 3
    document = json.loads(capsys.readouterr().out)
    assert "cannot be found" in document["expectations"]["warnings"][0]
    assert document["expectations"]["summary"]["fail"] == 1


def test_a_kept_gate_gives_the_block_the_document_and_the_exit_code(
    scan_stubs, tmp_path, monkeypatch, capsys
):
    project = tmp_path / "project"
    (project / ".depscan").mkdir(parents=True)
    _write(project / ".depscan" / "decisions.toml", FAIL_HIGH)
    bom = _write_bom(tmp_path / "app.cdx.json")
    assert run_main(monkeypatch, _scan_argv(bom, tmp_path / "base")) == 0
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(str(project), reports)) == 3
    project.rename(tmp_path / "gone")
    argv = ["report", str(reports), "--baseline", str(tmp_path / "base")]
    capsys.readouterr()
    assert run_main(monkeypatch, argv) == 3
    out = " ".join(capsys.readouterr().out.split())
    assert "Gate FAIL: no-high" in out
    assert "Gate exit code: 3" in out
    assert run_main(monkeypatch, [*argv, "--format", "json"]) == 3
    from analysis_lib.findings.decisions import gate_exit_from_document

    expectations = json.loads(capsys.readouterr().out)["expectations"]
    assert gate_exit_from_document(expectations) == 3
    assert any("were not evaluated" in warning for warning in expectations["warnings"])


def test_report_says_when_the_file_changed_since_the_scan(
    scan_stubs, tmp_path, monkeypatch, capsys
):
    project = tmp_path / "project"
    (project / ".depscan").mkdir(parents=True)
    _write(project / ".depscan" / "decisions.toml", FAIL_HIGH)
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(str(project), reports)) == 3
    _write(project / ".depscan" / "decisions.toml", TRIAGE_OK + FAIL_HIGH)
    capsys.readouterr()
    assert run_main(monkeypatch, ["report", str(reports)]) == 0
    assert "changed since the scan" in " ".join(capsys.readouterr().out.split())


def test_scan_config_names_the_decisions_file(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    (tmp_path / "pol").mkdir()
    _write(tmp_path / "pol" / "decisions.toml", FAIL_HIGH)
    config = _write(tmp_path / "my.toml", '[scan]\ndecisions = "pol/decisions.toml"\n')
    reports = tmp_path / "reports"
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--config", config)) == 3
    manifest = json.loads((reports / "depscan.manifest.json").read_text())
    assert manifest["decisions"]["selectedBy"] == "project-config"
    # The report honours --config the same way.
    assert run_main(monkeypatch, ["report", str(reports), "--config", config]) == 3


# --- the manifest and the console ------------------------------------------------------------


def test_the_decisions_stage_is_recorded_once(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    decisions = _write(tmp_path / "decisions.toml", FAIL_HIGH)
    run_main(monkeypatch, _scan_argv(bom, reports, "--decisions", decisions))
    manifest = json.loads((reports / "depscan.manifest.json").read_text())
    names = [stage["name"] for stage in manifest["stages"]]
    assert names.count("decisions") == 1


def test_the_report_block_prints_what_the_scan_block_prints(
    scan_stubs, tmp_path, monkeypatch, capsys
):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    stale = TRIAGE_OK.replace("CVE-2024-1111", "CVE-2099-0001")
    proposal = "\n".join(
        [
            "[[triage]]",
            'advisory = "CVE-2024-1111"',
            'purl = "pkg:pypi/requests"',
            'state = "in_triage"',
            'proposed_by = "agent x"',
            "",
        ]
    )
    decisions = _write(tmp_path / "decisions.toml", stale + proposal + FAIL_HIGH)
    run_main(monkeypatch, _scan_argv(bom, reports, "--decisions", decisions))
    scan_out = capsys.readouterr().out
    run_main(monkeypatch, ["report", str(reports), "--decisions", decisions])
    report_out = capsys.readouterr().out
    for text in (" ".join(scan_out.split()), " ".join(report_out.split())):
        assert "Stale decision tr-" in text
        assert "Pending proposal tr-" in text
        assert "Gate FAIL: no-high" in text


def test_the_risk_stage_carries_the_supply_chain_capability(scan_stubs, tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    decisions = _write(tmp_path / "decisions.toml", '[[require]]\ncapability = "supply-chain"\n')
    # The audit was not requested, so the requirement names the skipped
    # stage instead of saying no stage records the capability at all.
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--decisions", decisions)) == 4
    manifest = json.loads((reports / "depscan.manifest.json").read_text())
    risk = [stage for stage in manifest["stages"] if stage["name"] == "risk"]
    assert risk and all("supply-chain" in stage["capabilities"] for stage in risk)
    document = json.loads((reports / scan_directory.EXPECTATIONS_FILE).read_text())
    assert "risk (skipped" in document["results"][0]["reason"]
