"""The scan directory: manifest, findings, analyzers, and loading it back.

The scan tests stub the database, the matching stage and the rendering the
way the API tests do, so no test here touches the network or a host
database; every stub records its calls and the tests assert the recording.
The doctor report is real, pointed at fake tools the way the doctor tests
point at them, so the capability entries in a manifest say what a machine
with (or without) those tools would say.

The checked-in fixture under ``test/data/scan-directory`` was written by
api.scan with a stubbed doctor report (cdxgen present, the language tools
and their toolchains missing), over the BOM and a one-flow atom reachables
slice beside it, so its evidence store, index and finding carry a reached
record; the input path was then made relative and the sample config keeps
generic paths in place of the generating machine's. Its manifest is
hand-checked field by field in the compatibility tests.
"""

import dataclasses
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from pathlib import Path

import pytest

from analysis_lib.findings.schemas import validate
from depscan import api
from depscan.lib import cdx_audit, doctor as doctor_mod
from depscan.lib import pipeline, scan_directory, vdb_setup
from depscan.lib import report as report_lib
from analysis_lib.evidence import store as store_module
from depscan.lib import html_report
from depscan.lib.scan_directory import (
    REDACTED,
    atomic_write_json,
    classify_file,
    home_relative,
    option_holds_secret,
    redact_options,
)

DATA_DIR = Path(__file__).parent / "data"

#: The committed blint recordings the findings-file tests build their
#: evidence records from; reading them needs the adapter, not blint itself.
BLINT_DATA = (
    Path(__file__).resolve().parent.parent
    / "packages"
    / "analysis-lib"
    / "tests"
    / "data"
    / "blint"
)
FIXTURE_DIR = DATA_DIR / "scan-directory"
REPORT_VDR_DIR = DATA_DIR / "report-vdr"

VULN_REQUESTS = {
    "id": "CVE-2024-1111",
    "bom-ref": "CVE-2024-1111/pkg:pypi/requests@2.32.1",
    "affects": [{"ref": "pkg:pypi/requests@2.32.1"}],
    "ratings": [{"severity": "high", "score": 8.1, "method": "CVSSv31"}],
    "fixed_location": "2.32.2",
    "advisories": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-1111"}],
    "cwes": [400],
}


def _write_bom(path, name="app"):
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"name": name, "type": "application"}},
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
    path.write_text(json.dumps(bom))
    return str(path)


class _StubVdrResult:
    success = True
    prioritized_pkg_vuln_trees = {}
    exploitability = None
    findings = []

    def __init__(self, pkg_vulnerabilities, success=True):
        self.pkg_vulnerabilities = pkg_vulnerabilities
        self.success = success


@pytest.fixture
def scan_stubs(monkeypatch):
    """Stub the database and matching stages of a scan and record the calls.

    The doctor report stays real, with the database inspection replaced by a
    known state so no test depends on, or touches, the machine's database.
    """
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

    class StubVDRAnalyzer:
        def __init__(self, vdr_options):
            calls["matching"].append(vdr_options)
            self.vdr_options = vdr_options

        def process(self):
            # The stub replaces only the vulnerability search, so it runs the
            # same grading and finding-building steps the real analyzer runs.
            from analysis_lib.findings.exploitability import annotate_exploitability
            from analysis_lib.vdr import build_vuln_findings

            vulns = [dict(VULN_REQUESTS)]
            result = _StubVdrResult(vulns)
            result.exploitability = annotate_exploitability(
                vulns, self.vdr_options.exploitability_inputs
            )
            result.findings = build_vuln_findings(vulns, result.exploitability, self.vdr_options)
            return result

    monkeypatch.setattr(pipeline, "VDRAnalyzer", StubVDRAnalyzer)
    monkeypatch.setattr(doctor_mod, "_vdb_status", lambda: dict(_FULL_VDB_DATA))
    return calls


# The doctor data state the fake tools are evaluated against: a present,
# fresh, populated database.
_FULL_VDB_DATA = {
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

# The tools the reachability capabilities name, with their env overrides and
# the version line the fake prints, exactly as the doctor tests fake them.
FAKE_TOOLS = {
    "cdxgen": ("CDXGEN_CMD", "CycloneDX Generator 13.8.0"),
    "golem": ("GOLEM_CMD", "golem 9.9.9"),
    "rusi": ("RUSI_CMD", "rusi 9.9.9"),
    "dosai": ("DOSAI_CMD", "dosai 9.9.9+deadbeef"),
    "kosi": ("KOSI_CMD", '{"name": "kosi", "version": "9.9.9"}'),
    "go": (None, "go version go9.9.9 test"),
    "dotnet": (None, "9.9.100"),
}


@pytest.fixture
def fake_tools(tmp_path, monkeypatch):
    """Install one fake per tool the capabilities name, then strip the PATH.

    ``remove`` makes one tool unresolvable again, which is how the
    missing-analyzer tests take one analyzer away at a time.
    """
    empty_path = tmp_path / "stripped-path"
    empty_path.mkdir()
    monkeypatch.setenv("PATH", str(empty_path))
    # On Windows cdxgen is also looked up under %APPDATA%\npm.
    monkeypatch.setenv("APPDATA", str(empty_path))
    for var in (
        "CDXGEN_PLUGINS_DIR",
        "CDXGEN_CMD",
        "GOLEM_CMD",
        "DEPSCAN_GOLEM_BINARY",
        "RUSI_CMD",
        "DEPSCAN_RUSI_BINARY",
        "DOSAI_CMD",
        "DEPSCAN_DOSAI_BINARY",
        "KOSI_CMD",
        "DEPSCAN_KOSI_BINARY",
    ):
        monkeypatch.delenv(var, raising=False)

    installed = {}

    def script(name):
        path = tmp_path / f"fake-{name}.py"
        path.write_text(
            f"#!/usr/bin/env python3\nimport sys\nprint({FAKE_TOOLS[name][1]!r})\n",
            encoding="utf-8",
        )
        path.chmod(0o755)
        return str(path)

    real_version_command = doctor_mod._version_command

    def version_command(path, args):
        try:
            with open(path, encoding="utf-8", errors="replace") as fp:
                is_fake = fp.readline().startswith("#!/usr/bin/env python3")
        except OSError:
            is_fake = False
        if is_fake:
            return [sys.executable, str(path), *args]
        return real_version_command(path, args)

    monkeypatch.setattr(doctor_mod, "_version_command", version_command)
    fake_paths = {name: script(name) for name in FAKE_TOOLS}

    def install():
        for name, (env_name, _output) in FAKE_TOOLS.items():
            if env_name:
                monkeypatch.setenv(env_name, fake_paths[name])
            else:
                installed[name] = fake_paths[name]

    def remove(name):
        env_name = FAKE_TOOLS[name][0]
        if env_name:
            monkeypatch.delenv(env_name, raising=False)
        installed.pop(name, None)

    real_find = doctor_mod.find_executable

    def find(name):
        return installed.get(name) or real_find(name)

    monkeypatch.setattr(doctor_mod, "find_executable", find)
    install()
    return {"remove": remove, "paths": fake_paths, "install": install}


def _manifest_of(reports_dir):
    return json.loads((Path(reports_dir) / "depscan.manifest.json").read_text())


# ---------------------------------------------------------------------------
# the round trip: scan, load, report
# ---------------------------------------------------------------------------


def test_round_trip_scan_load_and_report(scan_stubs, tmp_path, capsys):
    """A scan, load_scan and depscan report on the same directory agree.

    The vulnerabilities and the project types the scan returned are what the
    directory loads back, the findings file carries the conversion of the
    same entries, and the report renders them again.
    """
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    result = api.scan(api.scan_options(bom=bom, reports_dir=str(reports), no_banner=True))

    # Positive controls: the stubbed matching stage and database guard ran.
    assert scan_stubs["matching"], "the matching stage never ran"
    assert scan_stubs["database"], "the database stage never ran"

    loaded = api.load_scan(str(reports))
    assert loaded.vulnerabilities == result.vulnerabilities
    assert loaded.project_types == result.project_types == ["bom"]
    assert loaded.types[0].vdr_file == result.types[0].vdr_file
    assert loaded.manifest is not None and result.manifest is not None
    assert loaded.findings == result.findings
    assert len(loaded.findings) == 1
    validate("finding", loaded.findings[0])
    validate("depscan-manifest", loaded.manifest)

    exit_code = report_lib.run_report_command([str(reports)])
    assert exit_code == 0
    output = capsys.readouterr().out
    assert "Vulnerabilities count: 1" in output
    assert "high: 1" in output
    assert "2.32.2" in output, "the fix version of the one advisory is rendered"


def test_report_renders_the_fields_the_vdr_persists(capsys, monkeypatch):
    """The report verb's table carries what the VDR file keeps.

    The scan-time table renders transient fields the VDR writer strips
    before the file is written, so the loaded entries must get them back
    from the persisted form: the advisory id and the affected component in
    the package column, the insights from the ``depscan:insights``
    property, and the fix version from the affects versions. The fixture is
    a cut of a real scan whose VDR was written the normal way.
    """
    monkeypatch.setenv("COLUMNS", "200")
    exit_code = report_lib.run_report_command([str(REPORT_VDR_DIR)])
    assert exit_code == 0
    out = capsys.readouterr().out
    assert "Vulnerabilities count: 1" in out
    assert "CVE-2026-118764" in out
    assert "minimatch@10.2.6" in out
    assert "Indirect dependency" in out
    assert "11.0.1" in out


def test_table_entry_splits_the_insights_the_vdr_writer_joins():
    """One property value holds every plain insight of an entry, joined by
    the backslash-n the VDR writer writes; the rebuilt entry splits them
    back into the list the table renders, and reads the fix version and the
    package prefix from the affects entry."""
    entry = report_lib._table_entry(
        {
            "id": "CVE-2026-118764",
            "affects": [
                {
                    "ref": "pkg:npm/minimatch@10.2.6",
                    "versions": [
                        {"range": "vers:npm/>=7.0.0", "status": "affected"},
                        {"version": "11.0.1", "status": "unaffected"},
                    ],
                }
            ],
            "ratings": [{"severity": "medium", "score": 6.9}],
            "properties": [
                {"name": "depscan:insights", "value": "Indirect dependency\\nKnown Exploits"}
            ],
        }
    )
    assert entry["insights"] == ["Indirect dependency", "Known Exploits"]
    assert entry["fixed_location"] == "11.0.1"
    assert entry["purl_prefix"] == "pkg:npm/minimatch"


def test_findings_are_the_conversion_of_the_vdr_entries(scan_stubs, tmp_path):
    bom = _write_bom(tmp_path / "given.cdx.json")
    result = api.scan(
        api.scan_options(bom=bom, reports_dir=str(tmp_path / "reports"), no_banner=True),
        render=False,
    )
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding["rule"] == "CVE-2024-1111"
    assert finding["components"] == ["pkg:pypi/requests@2.32.1"]
    assert finding["fix"]["fixed_versions"] == ["2.32.2"]
    assert finding["producer"]["name"] == "dep-scan"
    assert finding["coverage"] == {"state": "assessed"}
    assert finding["id"].startswith("dsf1:")
    # The written file carries the same array the result holds.
    written = json.loads((Path(result.reports_dir) / "depscan.findings.json").read_text())
    assert written == {"findings": result.findings}


def test_fingerprints_are_stable_across_runs(scan_stubs, tmp_path):
    bom = _write_bom(tmp_path / "given.cdx.json")
    first = api.scan(
        api.scan_options(bom=bom, reports_dir=str(tmp_path / "r1"), no_banner=True), render=False
    )
    second = api.scan(
        api.scan_options(bom=bom, reports_dir=str(tmp_path / "r2"), no_banner=True), render=False
    )
    assert [f["id"] for f in first.findings] == [f["id"] for f in second.findings]
    assert first.findings == second.findings


def test_the_scan_grades_exploitability_and_the_vdr_carries_the_properties(scan_stubs, tmp_path):
    """The grade the scan computed reaches the findings document and the VDR
    file as the same assessment: axes, grade, rule and sources in the
    findings, depscan:exploitability: properties in the VDR."""
    bom = _write_bom(tmp_path / "given.cdx.json")
    result = api.scan(
        api.scan_options(bom=bom, reports_dir=str(tmp_path / "reports"), no_banner=True),
        render=False,
    )
    (finding,) = result.findings
    exploitability = finding["exploitability"]
    assert exploitability["grade"] == "moderate"
    assert exploitability["rule"] == "assessed"
    assert exploitability["axes"] == {
        "presence": "likely",
        "reach": "not_assessed",
        "exposure": "not_assessed",
        "barrier": "not_assessed",
    }
    # The BOM component was read for presence, but no analyzer reached it.
    assert exploitability["sources"] == {"presence": ["vdb", "cdxgen"]}
    vdr = json.loads((Path(result.reports_dir) / "given.vdr.json").read_text())
    properties = {prop["name"]: prop["value"] for prop in vdr["vulnerabilities"][0]["properties"]}
    assert properties["depscan:exploitability:grade"] == "moderate"
    assert properties["depscan:exploitability:rule"] == "assessed"
    assert properties["depscan:exploitability:axis:presence"] == "likely"
    assert properties["depscan:exploitability:axis:reach"] == "not_assessed"


def test_an_override_rule_table_reaches_the_grading(scan_stubs, tmp_path):
    """A valid --exploitability-rules file replaces the bundled table for the
    whole pipeline: its row's grade and id are what the findings carry."""
    bom = _write_bom(tmp_path / "given.cdx.json")
    rules = tmp_path / "rules.yaml"
    rules.write_text(
        "rules:\n  - id: org-standard\n    match:\n      presence: [likely]\n    grade: low\n",
        encoding="utf-8",
    )
    result = api.scan(
        api.scan_options(
            bom=bom,
            reports_dir=str(tmp_path / "reports"),
            exploitability_rules=str(rules),
            no_banner=True,
        ),
        render=False,
    )
    (finding,) = result.findings
    assert finding["exploitability"]["grade"] == "low"
    assert finding["exploitability"]["rule"] == "org-standard"


# ---------------------------------------------------------------------------
# the checked-in fixture: a scan directory this code wrote
# ---------------------------------------------------------------------------


def test_fixture_is_a_valid_scan_directory():
    """Every field of the checked-in manifest, hand-checked.

    The fixture was written by api.scan (see the module docstring); these
    assertions pin every field so a change to the writer shows up here.
    """
    manifest = _manifest_of(FIXTURE_DIR)
    validate("depscan-manifest", manifest)
    # The fixture was recorded by the layout this manifest names; the
    # current reader reads it by what it contains, never by the version.
    assert manifest["layoutVersion"] == "2.0"
    assert manifest["depscanVersion"] == "7.0.0a1"
    assert manifest["startUtc"].endswith("Z") and "T" in manifest["startUtc"]
    assert manifest["endUtc"].endswith("Z") and "T" in manifest["endUtc"]
    assert manifest["inputs"] == [
        {
            "type": "file",
            "path": "scan-directory/django-app.cdx.json",
            "sha256": "4a1835aeaa14efbb6166958018aba5fd35495858a97a32a1e8ab5185777da13d",
        }
    ]
    assert manifest["tools"] == [
        {
            "name": "cdxgen",
            "path": "~/.local/bin/cdxgen",
            "version": "13.9.0",
            "source": "path",
            "reason": None,
        },
        {
            "name": "rusi",
            "path": None,
            "version": None,
            "source": None,
            "reason": "rusi was not found; set one of RUSI_CMD, DEPSCAN_RUSI_BINARY, "
            "install it on PATH or point CDXGEN_PLUGINS_DIR at a cdxgen plugins directory",
        },
        {
            "name": "golem",
            "path": None,
            "version": None,
            "source": None,
            "reason": "golem was not found; set one of GOLEM_CMD, DEPSCAN_GOLEM_BINARY, "
            "install it on PATH or point CDXGEN_PLUGINS_DIR at a cdxgen plugins directory",
        },
        {
            "name": "go",
            "path": None,
            "version": None,
            "source": None,
            "reason": "the Go toolchain golem needs was not found on PATH",
        },
        {
            "name": "dosai",
            "path": None,
            "version": None,
            "source": None,
            "reason": "dosai was not found; set one of DOSAI_CMD, DEPSCAN_DOSAI_BINARY, "
            "install it on PATH or point CDXGEN_PLUGINS_DIR at a cdxgen plugins directory",
        },
        {
            "name": "dotnet",
            "path": None,
            "version": None,
            "source": None,
            "reason": "the .NET runtime dosai needs was not found on PATH; a "
            "self-contained dosai binary (name containing '-full') would not need it",
        },
        {
            "name": "kosi",
            "path": None,
            "version": None,
            "source": None,
            "reason": "kosi was not found; set one of KOSI_CMD, DEPSCAN_KOSI_BINARY, "
            "install it on PATH or point CDXGEN_PLUGINS_DIR at a cdxgen plugins directory",
        },
    ]
    assert manifest["platform"] == {"os": "darwin", "arch": "arm64", "libc": None}
    names = {capability["name"]: capability for capability in manifest["capabilities"]}
    assert names["vulnerabilities"]["status"] == "available"
    assert names["reachability"]["status"] == "available"
    assert names["reachability:go"]["status"] == "unavailable"
    assert names["memory-safety"]["status"] == "not-implemented"
    assert manifest["database"]["flavorUsed"] == "app-only"
    assert manifest["database"]["shardsUsed"] == []
    assert manifest["database"]["vulnerabilityDatabase"]["present"] is True
    assert manifest["database"]["vulnerabilityDatabase"]["cveIndexCount"] == 1000
    assert manifest["database"]["vulnerabilityDatabase"]["directory"] == "~/.cache/vdb"
    assert manifest["options"]["no_banner"] is True
    assert "spec_version" not in manifest["options"], (
        "the option that chose a CycloneDX version is gone; dep-scan writes 1.7"
    )
    assert manifest["options"]["vdb_image"] is None
    assert manifest["options"]["cdxgen_args"] is None, "unset secrets are recorded as unset"
    assert "bom" not in manifest["options"], "path-valued options are recorded in inputs"
    assert "reports_dir" not in manifest["options"]
    assert "config" not in manifest["options"]

    stage_names = [stage["name"] for stage in manifest["stages"]]
    assert stage_names == [
        "setup",
        "database",
        "inventory",
        "licenses",
        "risk",
        "enrichment",
        "matching",
        "vdr",
    ]
    inventory = manifest["stages"][2]
    assert inventory["projectType"] == "bom"
    assert inventory["status"] == "completed"
    assert inventory["outputs"] == [{"file": "django-app.cdx.json", "status": "completed"}]
    enrichment = manifest["stages"][5]
    assert enrichment["status"] == "completed"
    assert enrichment["capabilities"] == ["reachability"]
    analyzers = {entry["name"]: entry for entry in enrichment["analyzers"]}
    # atom's reachables slice beside the BOM is the one report the scan read,
    # whatever atom version wrote it.
    assert analyzers["atom"] == {
        "name": "atom",
        "capability": "reachability",
        "status": "completed",
    }
    assert analyzers["rusi"]["status"] == "not-assessed"
    assert analyzers["rusi"]["capability"] == "reachability:rust"
    assert "rusi was not found" in analyzers["rusi"]["reason"]
    assert analyzers["golem"]["status"] == "not-assessed"
    assert "tool:go (go: the Go toolchain" in analyzers["golem"]["reason"]
    assert analyzers["dosai"]["status"] == "not-assessed"
    assert "tool:dotnet (dotnet: the .NET runtime" in analyzers["dosai"]["reason"]
    for entry in analyzers.values():
        assert "not a tool this version knows" not in entry.get("reason", "")
    assert enrichment["outputs"] == [{"file": "evidence.jsonl", "status": "completed"}]
    matching = manifest["stages"][6]
    assert matching["status"] == "completed"
    assert matching["capabilities"] == ["vulnerabilities"]
    vdr_stage = manifest["stages"][7]
    assert vdr_stage["outputs"] == [{"file": "django-app.vdr.json", "status": "completed"}]
    assert [stage["name"] for stage in manifest["stages"]].count("matching") == 1

    digests = {entry["path"]: entry for entry in manifest["files"]}
    assert set(digests) == {
        "depscan.findings.json",
        "depscan.toml.sample",
        "django-app.cdx.json",
        "django-app.vdr.json",
        "evidence.jsonl",
        "evidence.index.json",
        "python-reachables.slices.json",
    }
    assert digests["python-reachables.slices.json"]["role"] == "slices"
    assert digests["python-reachables.slices.json"]["producer"] == "cdxgen"
    assert digests["evidence.jsonl"]["role"] == "evidence"
    assert digests["evidence.index.json"]["role"] == "evidence"
    assert digests["evidence.jsonl"]["producer"] == "dep-scan"
    assert digests["depscan.toml.sample"]["role"] == "report"
    assert digests["django-app.cdx.json"]["role"] == "bom"
    assert digests["django-app.cdx.json"]["producer"] == "user"
    assert digests["django-app.vdr.json"]["role"] == "vdr"
    assert digests["django-app.vdr.json"]["producer"] == "dep-scan"
    assert digests["depscan.findings.json"]["role"] == "findings"
    for path, entry in digests.items():
        actual = hashlib.sha256((FIXTURE_DIR / path).read_bytes()).hexdigest()
        assert entry["sha256"] == actual, f"the digest of {path}"

    findings = json.loads((FIXTURE_DIR / "depscan.findings.json").read_text())
    assert len(findings["findings"]) == 1
    finding = findings["findings"][0]
    validate("finding", finding)
    # The fixture predates the SQLite store: a rebuild of the manifest's
    # files gives the directory one, with the same record the scan wrote,
    # and the finding joins it as the witness of its reach.
    from analysis_lib.evidence import query
    from depscan.lib.store_rebuild import rebuild_store

    with tempfile.TemporaryDirectory() as scratch:
        rebuilt = Path(scratch) / "fixture"
        shutil.copytree(FIXTURE_DIR, rebuilt)
        (rebuilt / "evidence.db").unlink(missing_ok=True)
        rebuild_store(str(rebuilt))
        db_path = str(rebuilt / "evidence.db")
        conn = store_module.open_ro(db_path)
        try:
            records = [
                json.loads(row["document"])
                for row in conn.execute("SELECT document FROM evidence ORDER BY id")
            ]
        finally:
            conn.close()
        assert len(records) == 1
        (record,) = records
        validate("evidence", record)
        assert record["producer"]["name"] == "atom"
        assert record["kind"] == "reached-flow"
        assert record["subject"]["purls"] == ["pkg:pypi/requests@2.32.1"]
        assert record["source"] == "python-reachables.slices.json"
        assert len(record["path"]) == 5
        assert query.records_for_purl(db_path, "pkg:pypi/requests@2.32.1"), (
            "the subject rows answer the purl lookup the index served"
        )
        joined = query.records_for_finding(db_path, finding["id"], finding["components"][0])
        assert [r.id for r in joined] == [record["id"]]
    assert finding["exploitability"]["axes"]["reach"] == "likely"
    assert finding["exploitability"]["sources"]["reach"] == ["atom"]
    assert finding["exploitability"]["witness"] == record["id"]
    vdr = json.loads((FIXTURE_DIR / "django-app.vdr.json").read_text())
    assert vdr["bomFormat"] == "CycloneDX"
    assert len(vdr["vulnerabilities"]) == 1


def test_fixture_loads_and_renders(capsys):
    loaded = api.load_scan(str(FIXTURE_DIR))
    assert loaded.project_types == ["bom"]
    assert loaded.types[0].bom_file == str(FIXTURE_DIR / "django-app.cdx.json")
    assert loaded.types[0].vdr_file == str(FIXTURE_DIR / "django-app.vdr.json")
    assert len(loaded.vulnerabilities) == 1
    assert loaded.vulnerabilities[0]["id"] == "CVE-2024-1111"
    assert len(loaded.findings) == 1
    assert loaded.manifest is not None
    assert loaded.manifest["layoutVersion"] == "2.0"

    assert report_lib.run_report_command([str(FIXTURE_DIR)]) == 0
    output = capsys.readouterr().out
    assert "layout" in output and "2.0" in output
    assert "Vulnerabilities count: 1" in output
    assert "high: 1" in output


def _copy_variant(tmp_path, layout_version):
    destination = tmp_path / f"variant-{layout_version.replace('.', '-')}"
    shutil.copytree(FIXTURE_DIR, destination)
    manifest = json.loads((destination / "depscan.manifest.json").read_text())
    manifest["layoutVersion"] = layout_version
    (destination / "depscan.manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return destination


def test_load_accepts_a_higher_minor_layout_version(tmp_path):
    variant = _copy_variant(tmp_path, "2.3")
    loaded = api.load_scan(str(variant))
    assert loaded.vulnerabilities[0]["id"] == "CVE-2024-1111"


def test_load_accepts_a_manifest_of_another_layout_major(tmp_path):
    """No layout version gate: a manifest of any version is read by what it
    contains."""
    variant = _copy_variant(tmp_path, "1.0")
    loaded = api.load_scan(str(variant))
    assert loaded.vulnerabilities[0]["id"] == "CVE-2024-1111"


# ---------------------------------------------------------------------------
# missing analyzers name the capability and the doctor's reason
# ---------------------------------------------------------------------------


def _enrichment_analyzers(manifest):
    for stage in manifest["stages"]:
        if stage["name"] == "enrichment":
            return {entry["name"]: entry for entry in stage["analyzers"]}
    return {}


# The raw report each analyzer reads from a BOM directory. atom's reachables
# slices are its own native output; the language tools' reports are recorded
# plugin and tool output, placed under the names cdxgen and the BOM step use.
ANALYZER_REPORTS = Path(__file__).parent.parent / "packages" / "analysis-lib" / "tests" / "data"

RAW_REPORTS = {
    "atom": ("python-reachables.slices.json", None),
    "rusi": ("rust-semantics.slices.json", ANALYZER_REPORTS / "rusi" / "rusi-reachable-app.json"),
    "golem": ("go-semantics.slices.json", ANALYZER_REPORTS / "golem" / "golem-reachable-app.json"),
    "dosai": (
        "dotnet-semantics.slices.json",
        ANALYZER_REPORTS / "dosai" / "dosai-v5.0.0-reachable-combined.json",
    ),
    "kosi": ("analysis/kosi/kosi.json", ANALYZER_REPORTS / "kosi" / "kosi-resolved-report.json"),
}


def _bom_dir_scan(tmp_path, analyzers_with_reports):
    """A BOM directory scan whose directory holds the given analyzers' raw
    reports."""
    bom_dir = tmp_path / "boms"
    bom_dir.mkdir()
    _write_bom(bom_dir / "sbom-python.cdx.json")
    for name in analyzers_with_reports:
        placed, source = RAW_REPORTS[name]
        destination = bom_dir / placed
        destination.parent.mkdir(parents=True, exist_ok=True)
        if source is None:
            destination.write_text("[]")
        else:
            shutil.copyfile(source, destination)
    return api.scan(
        api.scan_options(
            bom_dir=str(bom_dir),
            reports_dir=str(tmp_path / "reports"),
            no_banner=True,
            reachability_analyzer="SemanticReachability",
        ),
        render=False,
    )


@pytest.mark.parametrize(
    "analyzer,tool_removed,capability,reason_fragment",
    [
        ("atom", "cdxgen", "reachability", "cdxgen"),
        ("rusi", "rusi", "reachability:rust", "rusi was not found"),
        ("golem", "golem", "reachability:go", "golem was not found"),
        ("dosai", "dosai", "reachability:dotnet", "dosai was not found"),
        ("kosi", "kosi", "reachability:kotlin", "kosi was not found"),
    ],
)
def test_a_missing_analyzer_is_not_assessed_with_the_doctor_reason(
    scan_stubs, fake_tools, tmp_path, analyzer, tool_removed, capability, reason_fragment
):
    """The analyzer whose tool is gone found no report and is named with the
    capability and the doctor's reason; every analyzer whose report the
    adapters read stays completed."""
    fake_tools["remove"](tool_removed)
    others = [name for name in RAW_REPORTS if name != analyzer]
    analyzers = _enrichment_analyzers(_bom_dir_scan(tmp_path, others).manifest)
    assert set(analyzers) == set(RAW_REPORTS)
    assert analyzers[analyzer]["status"] == "not-assessed"
    assert analyzers[analyzer]["capability"] == capability
    assert reason_fragment in analyzers[analyzer]["reason"]
    assert capability in analyzers[analyzer]["reason"], "the entry names the capability too"
    for name in others:
        assert analyzers[name]["status"] == "completed", f"{name}: {analyzers[name]}"


def test_a_damaged_report_is_named_even_without_the_tool(scan_stubs, fake_tools, tmp_path):
    """A BOM directory scan reads the reports the directory holds whether or
    not the tool is installed. When dosai is missing on this machine but the
    directory holds a dosai report the adapter cannot read (its methods
    CallGraph is text, not an object), the entry carries the
    adapter's reason for that report, not the doctor's reason that dosai is
    missing."""
    fake_tools["remove"]("dosai")
    bom_dir = tmp_path / "boms"
    bom_dir.mkdir()
    _write_bom(bom_dir / "sbom-python.cdx.json")
    _placed, source = RAW_REPORTS["dosai"]
    report = json.loads(source.read_text(encoding="utf-8"))
    report["methods"]["CallGraph"] = "not a graph"
    (bom_dir / "dotnet-semantics.slices.json").write_text(json.dumps(report))
    result = api.scan(
        api.scan_options(
            bom_dir=str(bom_dir),
            reports_dir=str(tmp_path / "reports"),
            no_banner=True,
            reachability_analyzer="SemanticReachability",
        ),
        render=False,
    )
    dosai = _enrichment_analyzers(result.manifest)["dosai"]
    assert dosai["status"] == "not-assessed"
    assert "CallGraph" in dosai["reason"], dosai["reason"]
    assert "dosai was not found" not in dosai["reason"]


def test_an_installed_analyzer_without_a_report_is_not_reported_as_completed(
    scan_stubs, fake_tools, tmp_path
):
    """Every tool is present, but the BOM directory holds only atom's slices:
    the language analyzers found no report to read and say what they looked
    for, instead of reading as analyses that ran."""
    analyzers = _enrichment_analyzers(_bom_dir_scan(tmp_path, ["atom"]).manifest)
    assert analyzers["atom"]["status"] == "completed"
    for name in ("rusi", "golem", "dosai", "kosi"):
        assert analyzers[name]["status"] == "not-assessed"
        assert analyzers[name]["reason"].startswith(
            f"no {name} report was found in the BOM directory"
        ), analyzers[name]["reason"]


def _warned_analyzers(monkeypatch):
    """The language analyzers the BOM-directory discovery warns about, by
    name."""
    from depscan.lib import bom as bom_module

    warned = []
    original = bom_module.LOG.warning

    def record(message, *args, **kwargs):
        if args and "reachability was not assessed" in message:
            if args[0] in ("rusi", "golem", "kosi", "dosai"):
                warned.append(args[0])
        return original(message, *args, **kwargs)

    monkeypatch.setattr(bom_module.LOG, "warning", record)
    return warned


def test_a_bom_dir_without_a_language_does_not_warn_about_its_tool(
    scan_stubs, fake_tools, tmp_path, monkeypatch
):
    """A Python BOM directory carries nothing for rusi, golem, kosi or dosai:
    the manifest still records each as not assessed, but the console does
    not warn about tools that could never apply."""
    warned = _warned_analyzers(monkeypatch)
    analyzers = _enrichment_analyzers(_bom_dir_scan(tmp_path, ["atom"]).manifest)
    for name in ("rusi", "golem", "dosai", "kosi"):
        assert analyzers[name]["status"] == "not-assessed"
    assert warned == []


def test_a_bom_dir_with_go_components_warns_about_the_missing_golem_report(
    scan_stubs, fake_tools, tmp_path, monkeypatch
):
    """A BOM with a Go module and no golem report is a real gap, so it is
    still a warning; the tools that do not apply stay quiet."""
    warned = _warned_analyzers(monkeypatch)
    bom_dir = tmp_path / "boms"
    bom_dir.mkdir()
    bom_path = bom_dir / "sbom-universal.cdx.json"
    _write_bom(bom_path)
    bom = json.loads(bom_path.read_text())
    bom["components"].append(
        {
            "name": "github.com/gorilla/mux",
            "version": "v1.8.1",
            "purl": "pkg:golang/github.com/gorilla/mux@v1.8.1",
            "bom-ref": "pkg:golang/github.com/gorilla/mux@v1.8.1",
            "type": "library",
        }
    )
    bom_path.write_text(json.dumps(bom))
    api.scan(
        api.scan_options(
            bom_dir=str(bom_dir),
            reports_dir=str(tmp_path / "reports"),
            no_banner=True,
            reachability_analyzer="SemanticReachability",
        ),
        render=False,
    )
    assert warned == ["golem"]


def test_analyzers_are_not_listed_when_reachability_is_off(scan_stubs, fake_tools, tmp_path):
    bom = _write_bom(tmp_path / "given.cdx.json")
    result = api.scan(
        api.scan_options(
            bom=bom,
            reports_dir=str(tmp_path / "reports"),
            no_banner=True,
            reachability_analyzer="off",
        ),
        render=False,
    )
    assert result.manifest is not None
    enrichment = next(s for s in result.manifest["stages"] if s["name"] == "enrichment")
    assert enrichment["status"] == "skipped"
    assert enrichment["analyzers"] == []


# ---------------------------------------------------------------------------
# an interrupted scan still writes a truthful manifest
# ---------------------------------------------------------------------------


def test_interrupted_scan_writes_a_manifest_naming_the_failed_stage(
    scan_stubs, monkeypatch, tmp_path
):
    def stop_the_scan(vdr_options):
        raise pipeline.ScanStageError("the matching stage could not read the database")

    monkeypatch.setattr(pipeline, "VDRAnalyzer", stop_the_scan)
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    with pytest.raises(api.ScanError) as excinfo:
        api.scan(api.scan_options(bom=bom, reports_dir=str(reports), no_banner=True), render=False)
    assert "matching stage" in str(excinfo.value)

    manifest = _manifest_of(reports)
    validate("depscan-manifest", manifest)
    failed = [stage for stage in manifest["stages"] if stage["status"] == "failed"]
    assert len(failed) == 1
    assert failed[0]["name"] == "matching"
    assert failed[0]["reason"] == "the matching stage could not read the database"
    assert (
        "matching"
        not in [stage["name"] for stage in manifest["stages"]][
            [stage["name"] for stage in manifest["stages"]].index("matching") + 1 :
        ]
    ), "no stage after the failed one is recorded"
    # The manifest lists only files that exist, and nothing after the VDR
    # stage ran, so there is no VDR to load.
    for entry in manifest["files"]:
        assert (Path(reports) / entry["path"]).is_file()
    with pytest.raises(api.ScanError) as excinfo:
        api.load_scan(str(reports))
    assert "matching stage did not complete" in str(excinfo.value)


def test_a_requested_risk_audit_records_what_it_could_audit(scan_stubs, monkeypatch, tmp_path):
    """A BOM the audit reads and one holding only packages cdx-audit skips
    both complete: the skip is the audit's own coverage reporting, not
    dep-scan's. A machine without cdx-audit records the requested audit as
    not assessed with its reason, never as "not requested".
    """
    from test.conftest import fake_cdx_audit

    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    calls = {"risk": []}
    fake_cdx_audit(monkeypatch, calls)
    api.scan(
        api.scan_options(bom=bom, reports_dir=str(reports), no_banner=True, risk_audit=True),
        render=False,
    )
    manifest = _manifest_of(reports)
    validate("depscan-manifest", manifest)
    risk = next(stage for stage in manifest["stages"] if stage["name"] == "risk")
    assert risk["status"] == "completed"
    assert calls["risk"], "the audit stub ran"
    outputs = [entry["file"] for entry in risk.get("outputs", [])]
    assert outputs == ["analysis/cdx-audit/bom/root/cdx-audit-bom.json"]

    reports_missing = tmp_path / "reports-missing"
    monkeypatch.setattr(cdx_audit, "find_cdx_audit_cmd", lambda: None)
    api.scan(
        api.scan_options(
            bom=bom, reports_dir=str(reports_missing), no_banner=True, risk_audit=True
        ),
        render=False,
    )
    manifest = _manifest_of(reports_missing)
    validate("depscan-manifest", manifest)
    risk = next(stage for stage in manifest["stages"] if stage["name"] == "risk")
    assert risk["status"] == "not-assessed"
    assert "cdx-audit was not found" in risk["reason"]


def test_interrupted_manifest_write_keeps_the_previous_content(tmp_path, monkeypatch):
    """The manifest goes through a temporary file and a rename, so a crash
    mid-write leaves the previous manifest intact and no debris behind."""
    path = tmp_path / "depscan.manifest.json"
    atomic_write_json(str(path), {"layoutVersion": "1.0"})
    original = json.loads(path.read_text())

    def explode(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(scan_directory.json, "dump", explode)
    with pytest.raises(OSError):
        atomic_write_json(str(path), {"layoutVersion": "9.9"})
    assert json.loads(path.read_text()) == original
    assert list(tmp_path.iterdir()) == [path], "no temporary file is left behind"


# ---------------------------------------------------------------------------
# secrets and paths
# ---------------------------------------------------------------------------


def test_every_parser_dest_is_accounted_for_by_the_secret_rule():
    """The redaction rule and the explicit extras cover every option name.

    A new option holding a secret under a name the rule does not match would
    be recorded verbatim; this sweep keeps that visible.
    """
    from depscan.cli_options import build_parser

    dests = {action.dest for action in build_parser()._actions if action.dest != "help"}
    extras = set(scan_directory._SECRET_OPTIONS)
    named = {dest for dest in dests if option_holds_secret(dest)}
    assert named == extras, (
        f"the rule's name match and the explicit extras disagree: "
        f"rule matched {sorted(named - extras)}, extras unmatched {sorted(extras - named)}"
    )


def test_redaction_records_that_a_secret_was_set_without_recording_it():
    options = {
        "vdb_image": "ghcr.io/user:password-here/vdb7:main",
        "cdxgen_args": "--tocs token-value-here",
        "cdxgen_server": None,
        "profile": "generic",
    }
    redacted = redact_options(options)
    # Positive control: the secret was set before the redaction.
    assert options["vdb_image"]
    assert options["cdxgen_args"]
    assert redacted["vdb_image"] == REDACTED
    assert redacted["cdxgen_args"] == REDACTED
    assert redacted["cdxgen_server"] is None, "an unset secret is recorded as unset"
    assert redacted["profile"] == "generic"
    assert "password" not in json.dumps(redacted)
    assert "token-value" not in json.dumps(redacted)


def test_home_path_stays_out_of_the_manifest_outside_inputs(scan_stubs, tmp_path, monkeypatch):
    """A scan written under a temporary home records the home path only in
    the inputs, and no username anywhere."""
    home = tmp_path / "ahome"
    (home / "project").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    # expanduser reads USERPROFILE on Windows
    monkeypatch.setenv("USERPROFILE", str(home))
    bom = _write_bom(home / "project" / "given.cdx.json")
    reports = home / "project" / "reports"
    result = api.scan(
        api.scan_options(bom=bom, reports_dir=str(reports), no_banner=True), render=False
    )
    document = json.loads((reports / "depscan.manifest.json").read_text())
    assert any(str(home) in entry["path"] for entry in document["inputs"]), (
        "the inputs record paths as given"
    )

    def strings_outside_inputs(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "inputs":
                    continue
                yield from strings_outside_inputs(value)
        elif isinstance(node, list):
            for item in node:
                yield from strings_outside_inputs(item)
        elif isinstance(node, str):
            yield node

    for text in strings_outside_inputs(document):
        assert str(home) not in text, f"the home path leaked outside inputs: {text}"
        assert os.path.basename(home) not in re.split(r"[/\\]", text), (
            f"a path segment named the home: {text}"
        )
    assert "depscan.html" not in {entry["path"] for entry in document["files"]}, (
        "render=False wrote no rendering output"
    )


def test_scan_directory_paths_are_relative_and_forward_slashed(scan_stubs, tmp_path):
    bom = _write_bom(tmp_path / "given.cdx.json")
    result = api.scan(
        api.scan_options(bom=bom, reports_dir=str(tmp_path / "reports"), no_banner=True),
        render=False,
    )
    manifest = result.manifest
    assert manifest is not None
    for entry in manifest["files"]:
        relative = entry["path"]
        assert not relative.startswith("/")
        assert "\\" not in relative
        assert (Path(result.reports_dir) / relative).is_file()


# ---------------------------------------------------------------------------
# a skipped or failed matching stage never loads as clean
# ---------------------------------------------------------------------------


def test_a_manifest_without_a_completed_matching_stage_is_refused(tmp_path):
    manifest = json.loads((FIXTURE_DIR / "depscan.manifest.json").read_text())
    for stage in manifest["stages"]:
        if stage["name"] == "matching":
            stage["status"] = "skipped"
            stage["reason"] = "no packages were found"
    destination = tmp_path / "skipped-matching"
    destination.mkdir()
    for name in ("django-app.cdx.json", "django-app.vdr.json", "depscan.findings.json"):
        (destination / name).write_text((FIXTURE_DIR / name).read_text())
    (destination / "depscan.manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    with pytest.raises(api.ScanError) as excinfo:
        api.load_scan(str(destination))
    assert "matching stage did not complete" in str(excinfo.value)


def test_a_type_whose_matching_did_not_complete_gets_no_result(tmp_path):
    """One type matched and one was skipped: only the first loads, and the
    skipped type never reads as a clean one."""
    manifest = json.loads((FIXTURE_DIR / "depscan.manifest.json").read_text())
    go_stages = [
        {"name": "inventory", "status": "completed", "capabilities": [], "projectType": "go"},
        {
            "name": "matching",
            "status": "skipped",
            "capabilities": ["vulnerabilities"],
            "projectType": "go",
            "reason": "the stage had nothing to do",
        },
    ]
    manifest["stages"].extend(go_stages)
    destination = tmp_path / "two-types"
    destination.mkdir()
    for name in ("django-app.cdx.json", "django-app.vdr.json", "depscan.findings.json"):
        (destination / name).write_text((FIXTURE_DIR / name).read_text())
    (destination / "depscan.manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    loaded = api.load_scan(str(destination))
    assert loaded.project_types == ["bom", "go"]
    assert [tscan.project_type for tscan in loaded.types] == ["bom"]
    assert len(loaded.vulnerabilities) == 1


def test_an_unexpected_error_still_leaves_a_manifest(scan_stubs, monkeypatch, tmp_path):
    """A bug in a stage, not a ScanStageError, propagates unchanged and the
    manifest still names the failed stage."""

    def broken(vdr_options):
        raise KeyError("purl")

    monkeypatch.setattr(pipeline, "VDRAnalyzer", broken)
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    with pytest.raises(KeyError):
        api.scan(api.scan_options(bom=bom, reports_dir=str(reports), no_banner=True), render=False)
    manifest = _manifest_of(reports)
    validate("depscan-manifest", manifest)
    failed = [stage for stage in manifest["stages"] if stage["status"] == "failed"]
    assert [stage["name"] for stage in failed] == ["matching"]
    assert "purl" in failed[0]["reason"]


def test_the_audit_coverage_gaps_reach_the_manifest_with_or_without_findings(
    scan_stubs, monkeypatch, tmp_path
):
    """What the audit could not assess is written on the risk stage as its
    not-assessed reasons. An offline audit of a BOM with nothing to report
    still says that its registry rules assessed none of the packages, so a
    reader of the manifest never takes it for a complete audit.

    Positive control: the same scan with a report that states no gap
    records none.
    """
    from test.conftest import fake_cdx_audit

    gap_report = {
        "version": 1,
        "auditMode": "direct",
        "results": [
            {
                "findings": [],
                "coverage": {
                    "registryMetadata": "offline",
                    "components": 9,
                    "eligible": 4,
                    "answered": 0,
                    "withoutMetadata": 4,
                },
            }
        ],
        "summary": {"totalFindings": 0},
    }
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports-with-gap"
    fake_cdx_audit(monkeypatch, {}, report=gap_report)
    result = api.scan(
        api.scan_options(bom=bom, reports_dir=str(reports), no_banner=True, risk_audit=True),
        render=False,
    )
    assert result.manifest is not None
    validate("depscan-manifest", result.manifest)
    risk = next(stage for stage in result.manifest["stages"] if stage["name"] == "risk")
    assert risk["status"] == "completed"
    # One gap: offline, the per-component count would only repeat it.
    assert len(risk["notAssessed"]) == 1
    assert risk["notAssessed"][0].startswith(
        "cdx-audit did not look up registry metadata because the audit ran offline"
    )
    assert risk["notAssessed"][0].endswith("did not assess 4 npm, PyPI or Cargo component(s)")
    supply = [finding for finding in result.findings if finding["category"] == "supply-chain"]
    assert supply == [], "the report had no finding, and none was invented"

    reports_clean = tmp_path / "reports-clean"
    fake_cdx_audit(monkeypatch, {})
    result = api.scan(
        api.scan_options(bom=bom, reports_dir=str(reports_clean), no_banner=True, risk_audit=True),
        render=False,
    )
    assert result.manifest is not None
    validate("depscan-manifest", result.manifest)
    risk = next(stage for stage in result.manifest["stages"] if stage["name"] == "risk")
    assert risk["status"] == "completed"
    assert not risk.get("notAssessed")


def test_a_failed_risk_audit_is_recorded_while_the_scan_goes_on(scan_stubs, monkeypatch, tmp_path):
    def audit_fails(cmd, args):
        raise cdx_audit.CdxAuditError("cdx-audit wrote no report at all (exit 1)")

    monkeypatch.setattr(cdx_audit, "find_cdx_audit_cmd", lambda: "cdx-audit-fake")
    monkeypatch.setattr(cdx_audit, "cdx_audit_version", lambda cmd: "13.9.0")
    monkeypatch.setattr(cdx_audit, "run_cdx_audit", audit_fails)
    bom = _write_bom(tmp_path / "given.cdx.json")
    result = api.scan(
        api.scan_options(
            bom=bom, reports_dir=str(tmp_path / "reports"), no_banner=True, risk_audit=True
        ),
        render=False,
    )
    assert result.manifest is not None
    risk = next(stage for stage in result.manifest["stages"] if stage["name"] == "risk")
    assert risk["status"] == "failed"
    assert "cdx-audit wrote no report" in risk["reason"]
    matching = next(stage for stage in result.manifest["stages"] if stage["name"] == "matching")
    assert matching["status"] == "completed", "a degraded audit does not stop the scan"


def test_a_bom_that_was_not_created_is_a_failed_inventory(scan_stubs, monkeypatch, tmp_path):
    """cdxgen failing for a type is recorded as failed, not as nothing to scan."""
    monkeypatch.setattr(
        pipeline,
        "_generate_boms",
        lambda ctx, scan: SimpleNamespace(
            success=False, bom_files=[], primary=None, not_assessed=[]
        ),
    )
    src = tmp_path / "app"
    src.mkdir()
    result = api.scan(
        api.scan_options(
            src_dir_image=str(src),
            project_type=["python"],
            reports_dir=str(tmp_path / "reports"),
            no_banner=True,
        ),
        render=False,
    )
    assert result.manifest is not None
    inventory = next(stage for stage in result.manifest["stages"] if stage["name"] == "inventory")
    assert inventory["status"] == "failed"
    assert "the BOM for the python type was not created" in inventory["reason"]


def test_a_scan_whose_every_inventory_failed_writes_no_findings_file(
    scan_stubs, monkeypatch, tmp_path
):
    """A findings file with an empty array means a scan that found nothing,
    so a scan where no type's inventory produced a BOM writes none at all.

    Nothing was assessed: the manifest shows no matching stage completed,
    and an assessed-empty file would read as a clean scan.
    """
    monkeypatch.setattr(
        pipeline,
        "_generate_boms",
        lambda ctx, scan: SimpleNamespace(
            success=False, bom_files=[], primary=None, not_assessed=[]
        ),
    )
    src = tmp_path / "app"
    src.mkdir()
    reports = tmp_path / "reports"
    result = api.scan(
        api.scan_options(
            src_dir_image=str(src),
            project_type=["python"],
            reports_dir=str(reports),
            no_banner=True,
        ),
        render=False,
    )
    assert result.findings == []
    assert not (reports / scan_directory.FINDINGS_FILE).exists(), (
        "a scan whose inventory failed presents no assessed-empty findings file"
    )


def test_a_failed_lifecycle_sub_run_is_named_and_the_written_documents_listed(
    scan_stubs, monkeypatch, tmp_path
):
    """A lifecycle scan whose build stage failed records the sub-run and
    lists the documents it did write.

    The inventory stage used to read completed with empty outputs while the
    surviving BOM files sat on disk unlisted and the failed build run left
    no trace.
    """
    reports = tmp_path / "reports"
    prebuild = reports / "sbom-prebuild-universal.cdx.json"
    postbuild = reports / "sbom-postbuild-universal.cdx.json"
    reports.mkdir()
    for path in (prebuild, postbuild):
        path.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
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
            )
        )
    monkeypatch.setattr(
        pipeline,
        "_generate_boms",
        lambda ctx, scan: SimpleNamespace(
            success=True,
            bom_files=[str(prebuild), str(postbuild)],
            primary=None,
            not_assessed=[
                "cdxgen exited with status 1 while generating the build lifecycle "
                "BOM, so no document was written"
            ],
        ),
    )
    src = tmp_path / "app"
    src.mkdir()
    result = api.scan(
        api.scan_options(
            src_dir_image=str(src),
            reports_dir=str(reports),
            no_banner=True,
            vuln_analyzer="LifecycleAnalyzer",
        ),
        render=False,
    )
    assert result.manifest is not None
    inventory = next(stage for stage in result.manifest["stages"] if stage["name"] == "inventory")
    assert inventory["status"] == "completed"
    assert inventory["outputs"] == [
        {"file": "sbom-postbuild-universal.cdx.json", "status": "completed"},
        {"file": "sbom-prebuild-universal.cdx.json", "status": "completed"},
    ]
    assert any("build lifecycle" in reason for reason in inventory["notAssessed"]), (
        "the failed sub-run is named"
    )


def test_a_failed_blint_review_is_a_failed_analyzer_entry(scan_stubs, monkeypatch, tmp_path):
    """A blint review that failed is recorded as a failed blint entry with
    the reason, next to the inventory that kept going."""
    reason = "blint review failed: [Errno 2] No such file or directory"
    reports = tmp_path / "reports"
    reports.mkdir()
    bom = _write_bom(reports / "sbom-universal.cdx.json")
    monkeypatch.setattr(
        pipeline,
        "_generate_boms",
        lambda ctx, scan: SimpleNamespace(
            success=True,
            bom_files=[bom],
            primary=bom,
            not_assessed=[],
            review_not_assessed=[reason],
        ),
    )
    src = tmp_path / "app"
    src.mkdir()
    result = api.scan(
        api.scan_options(
            src_dir_image=str(src),
            reports_dir=str(reports),
            no_banner=True,
            techniques=["binary-analysis"],
        ),
        render=False,
    )
    assert result.manifest is not None
    assert not any(stage["name"] == "binary-review" for stage in result.manifest["stages"])
    (review,) = [entry for entry in result.manifest["analyzers"] if entry["name"] == "blint"]
    assert review["status"] == "failed"
    assert review["reason"] == reason
    assert review["capability"] == "binary"
    inventory = next(stage for stage in result.manifest["stages"] if stage["name"] == "inventory")
    assert inventory["status"] == "completed"


def test_an_explanation_that_rendered_nothing_names_the_gate(scan_stubs, tmp_path):
    """The explain stage says why nothing was explained instead of reading
    as an explanation that ran and said nothing."""
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    # The explanation runs in the rendering stages, so the scan renders; the
    # fixture's stubs keep the report files off the disk.
    result = api.scan(
        api.scan_options(
            bom=bom,
            reports_dir=str(reports),
            no_banner=True,
            explain=True,
            explanation_mode="EndpointsAndReachables",
        ),
    )
    assert result.manifest is not None
    explain = next(stage for stage in result.manifest["stages"] if stage["name"] == "explain")
    assert explain["status"] == "completed"
    assert explain["notAssessed"] == [
        "the evidence store was read but holds no records; there is nothing to explain"
    ]


def test_a_license_scan_counts_the_packages_without_license_data(
    scan_stubs, tmp_path, monkeypatch
):
    """The licenses stage says how many packages carry no license data.

    A completed licenses stage with no report file and no count read as a
    scan that matched nothing; the report is written whenever the stage ran
    and the count lands on the stage's notAssessed line.
    """
    monkeypatch.setenv("FETCH_LICENSE", "true")
    # The fixture's stub package carries no version; the lookup keys on name
    # and version, so give it a package that keys and states no license.
    monkeypatch.setattr(
        pipeline,
        "get_pkg_list",
        lambda f: (
            [{"purl": "pkg:pypi/requests@2.32.1", "name": "requests", "version": "2.32.1"}],
            [],
        ),
    )
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    result = api.scan(
        api.scan_options(bom=bom, reports_dir=str(reports), no_banner=True),
        render=False,
    )
    assert result.manifest is not None
    licenses = next(stage for stage in result.manifest["stages"] if stage["name"] == "licenses")
    assert licenses["status"] == "completed"
    assert licenses["notAssessed"] == [
        "1 of 1 packages carry no license data at all; their licenses were not assessed"
    ]
    assert (reports / "analysis" / "license" / "bom" / "root" / "license-bom.json").is_file()


def test_a_scan_that_assessed_and_found_nothing_writes_the_empty_findings_file(
    scan_stubs, monkeypatch, tmp_path
):
    """The assessed-empty findings file is the mark of a scan whose matching
    ran and found nothing, and only of that."""
    bom = _write_bom(tmp_path / "given.cdx.json")

    class NothingFound:
        def __init__(self, vdr_options):
            # Record the run the way the fixture's stub does; this class
            # replaces that stub, so it keeps the positive control alive.
            scan_stubs["matching"].append(vdr_options)

        def process(self):
            return _StubVdrResult(None, success=False)

    monkeypatch.setattr(pipeline, "VDRAnalyzer", NothingFound)
    reports = tmp_path / "reports"
    result = api.scan(
        api.scan_options(bom=bom, reports_dir=str(reports), no_banner=True),
        render=False,
    )
    # Positive control: the stubbed matching stage ran.
    assert scan_stubs["matching"], "the matching stage never ran"
    assert result.findings == []
    assert (reports / scan_directory.FINDINGS_FILE).exists()


def test_a_clean_scan_loads_as_empty_because_matching_completed(scan_stubs, tmp_path, monkeypatch):
    class NothingFound:
        def __init__(self, vdr_options):
            pass

        def process(self):
            return _StubVdrResult(None, success=False)

    monkeypatch.setattr(pipeline, "VDRAnalyzer", NothingFound)
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    result = api.scan(
        api.scan_options(bom=bom, reports_dir=str(reports), no_banner=True), render=False
    )
    assert result.vulnerabilities == []
    assert result.findings == []
    loaded = api.load_scan(str(reports))
    assert loaded.vulnerabilities == []
    assert loaded.findings == []
    assert loaded.project_types == ["bom"], "the manifest shows matching completed"


def test_a_directory_without_a_manifest_loads_the_older_layout(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "depscan-universal.vdr.json").write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "vulnerabilities": []})
    )
    loaded = api.load_scan(str(reports))
    assert loaded.manifest is None
    assert loaded.findings == []
    assert loaded.project_types == ["bom"]


def test_a_directory_without_a_manifest_or_a_vdr_is_refused(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    with pytest.raises(api.ScanError) as excinfo:
        api.load_scan(str(reports))
    assert "no VDR file" in str(excinfo.value)


# ---------------------------------------------------------------------------
# the manifest itself
# ---------------------------------------------------------------------------


def test_git_state_reads_the_commit_and_the_dirty_flag(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    env = dict(
        os.environ,
        GIT_AUTHOR_NAME="t",
        GIT_AUTHOR_EMAIL="t@example",
        GIT_COMMITTER_NAME="t",
        GIT_COMMITTER_EMAIL="t@example",
    )

    def git(*args):
        return subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True)

    git("init", "-q")
    (repo / "file.txt").write_text("one")
    git("add", ".")
    git("commit", "-qm", "one")
    clean = scan_directory.git_state(str(repo))
    assert clean is not None
    assert clean == {"commit": git("rev-parse", "HEAD").stdout.decode().strip(), "dirty": False}
    (repo / "file.txt").write_text("two")
    dirty = scan_directory.git_state(str(repo))
    assert dirty is not None
    assert dirty["commit"] == clean["commit"]
    assert dirty["dirty"] is True
    assert scan_directory.git_state(str(tmp_path)) is None


def test_home_relative_keeps_only_the_home_prefix():
    assert home_relative("/opt/tools/atom") == "/opt/tools/atom"
    home = os.path.expanduser("~")
    assert home_relative(os.path.join(home, "bin", "cdxgen")) == "~/bin/cdxgen"
    assert home_relative(home) == "~"
    assert home_relative(None) is None
    assert home_relative("") == ""


def test_classify_file_roles():
    entries = {
        "depscan.manifest.json": None,  # never classified; callers leave it out
        "depscan.findings.json": {"role": "findings", "producer": "dep-scan"},
        "evidence.db": {"role": "evidence", "producer": "dep-scan"},
        "evidence.jsonl": {"role": "evidence", "producer": "dep-scan"},
        # The earlier layout's shallower analysis tree classifies the same way.
        "analysis/rusi/rusi.json": {"role": "raw-report", "producer": "rusi"},
        "analysis/dosai/dotnet-methods.json": {"role": "raw-report", "producer": "dosai"},
        # The current layout names the project on the path.
        "analysis/dosai/dotnet/web/dotnet-methods.json": {
            "role": "raw-report",
            "producer": "dosai",
            "projectType": "dotnet",
            "projectToken": "web",
        },
        "boms/js/web/sbom-js-web.cdx.json": {
            "role": "bom",
            "producer": "cdxgen",
            "projectType": "js",
            "projectToken": "web",
        },
        "boms/python/root/sbom-python.cdx.json.introspection.json": {
            "role": "introspection",
            "producer": "cdxgen",
            "projectType": "python",
            "projectToken": "root",
        },
        "slices/python/root/usages.slices.json": {
            "role": "slices",
            "producer": "cdxgen",
            "projectType": "python",
            "projectToken": "root",
            "sliceKind": "usages",
        },
        "slices/python/root/openapi.json": {
            "role": "openapi",
            "producer": "cdxgen",
            "projectType": "python",
            "projectToken": "root",
        },
        "depscan-universal.vdr.json": {"role": "vdr", "producer": "dep-scan"},
        "sbom-python.vdr.json": {"role": "vdr", "projectType": "python"},
        "sbom-python.cdx.json": {"role": "bom", "producer": "cdxgen", "projectType": "python"},
        "sbom-postbuild-python.cdx.json": {"role": "bom", "producer": "blint"},
        "bom.json": {"role": "bom", "producer": "user"},
        # The top-level names of the earlier layouts keep their answers.
        "python-reachables.slices.json": {"role": "slices", "producer": "cdxgen"},
        "go-reachables.slices.json": {"role": "slices", "producer": "dep-scan"},
        "dotnet-reachables.slices_1.json": {"role": "slices", "producer": "dep-scan"},
        "kosi-reachables.slices.json": {"role": "slices", "producer": "dep-scan"},
        "rust-semantics.slices.json": {"role": "slices", "producer": "cdxgen"},
        "dotnet-semantics.slices.json": {"role": "slices", "producer": "cdxgen"},
        "dotnet-usages.slices.json": {"role": "slices", "producer": "cdxgen"},
        "go-callsites.slices.json": {"role": "slices", "producer": "cdxgen"},
        "python-openapi.json": {"projectType": "python"},
        "report.csaf.json": {"role": "csaf"},
        "license-npm.json": {"role": "report"},
        "cdx-audit-npm.json": {"role": "report"},
        "depscan.toml.sample": {"role": "report"},
        "csaf.toml.sample": {"role": "report"},
        "depscan.html": {"role": "report"},
        # The vex verb's documents are reports whatever their CycloneDX
        # content, so a directory holding one is not read as a user's VDR.
        "depscan.vex.json": {"role": "report", "producer": "dep-scan"},
        "depscan.vex.openvex.json": {"role": "report", "producer": "dep-scan"},
        "unknown.json": {"role": "other"},
    }
    cyclonedx = {"bomFormat": "CycloneDX"}
    for path, expected in entries.items():
        if expected is None:
            continue
        entry = classify_file(path, is_cyclonedx=cyclonedx if path == "bom.json" else None)
        for key, value in expected.items():
            assert entry.get(key) == value, f"{path}: {key}"
    assert classify_file("bom.json").get("role") == "other", (
        "without the parsed document, a user BOM is other, never guessed"
    )


def test_a_boms_producer_is_the_tool_its_metadata_names(tmp_path):
    """A BOM file blint wrote is attributed to blint whatever its name.

    The binary check writes blint's SBOM into the requested ``sbom-<type>``
    path, so the name alone cannot tell the two generators apart; the
    document's own ``metadata.tools`` entry is what names its producer.
    """
    blint_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "group": "owasp-dep-scan",
                        "name": "blint",
                        "version": "4.1.0",
                    }
                ]
            }
        },
        "components": [{"type": "file", "name": "libc.so.6", "purl": "pkg:file/libc.so.6"}],
    }
    cdxgen_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"tools": {"components": [{"type": "application", "name": "cdxgen"}]}},
        "components": [{"type": "library", "name": "requests", "version": "2.32.1"}],
    }
    # The spec 1.5-and-earlier shape, a bare list, names the producer too.
    listed_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"tools": [{"name": "blint", "version": "4.1.0"}]},
    }
    (tmp_path / "sbom-universal.cdx.json").write_text(json.dumps(blint_bom))
    (tmp_path / "sbom-python.cdx.json").write_text(json.dumps(cdxgen_bom))
    (tmp_path / "sbom-postbuild-universal.cdx.json").write_text(json.dumps(listed_bom))
    (tmp_path / "sbom-broken.cdx.json").write_text("not json")
    entries = {entry["path"]: entry for entry in scan_directory.walk_files(str(tmp_path))}
    assert entries["sbom-universal.cdx.json"]["producer"] == "blint"
    assert entries["sbom-python.cdx.json"]["producer"] == "cdxgen"
    assert entries["sbom-postbuild-universal.cdx.json"]["producer"] == "blint"
    # An unreadable document keeps the name-based answer rather than guessing.
    assert entries["sbom-broken.cdx.json"]["producer"] == "cdxgen"


def test_walk_files_hashes_the_scan_files_but_not_the_manifest(tmp_path):
    (tmp_path / "depscan.findings.json").write_text("{}")
    (tmp_path / "evidence.db").write_text("")
    (tmp_path / "slices" / "python" / "root").mkdir(parents=True)
    (tmp_path / "slices" / "python" / "root" / "usages.slices.json").write_text("{}")
    (tmp_path / "boms" / "python" / "root").mkdir(parents=True)
    (tmp_path / "boms" / "python" / "root" / "sbom-python.cdx.json").write_text("{}")
    (tmp_path / "analysis" / "rusi" / "python" / "root").mkdir(parents=True)
    (tmp_path / "analysis" / "rusi" / "python" / "root" / "rusi.json").write_text("{}")
    (tmp_path / "depscan.manifest.json").write_text("{}")
    # A reports directory inside the scanned project, or a user's BOM
    # directory, can hold trees no scan wrote; they are not walked.
    (tmp_path / "node_modules" / "left-pad").mkdir(parents=True)
    (tmp_path / "node_modules" / "left-pad" / "index.js").write_text("")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    entries = scan_directory.walk_files(str(tmp_path))
    assert [entry["path"] for entry in entries] == [
        "analysis/rusi/python/root/rusi.json",
        "boms/python/root/sbom-python.cdx.json",
        "depscan.findings.json",
        "evidence.db",
        "slices/python/root/usages.slices.json",
    ]
    for entry in entries:
        expected = hashlib.sha256((tmp_path / entry["path"]).read_bytes()).hexdigest()
        assert entry["sha256"] == expected
        assert entry["size"] == (tmp_path / entry["path"]).stat().st_size
    assert entries[0]["role"] == "raw-report" and entries[0]["producer"] == "rusi"
    assert entries[0]["projectType"] == "python" and entries[0]["projectToken"] == "root"
    assert entries[1]["role"] == "bom" and entries[1]["projectToken"] == "root"
    assert entries[4]["role"] == "slices" and entries[4]["sliceKind"] == "usages"
    assert entries[3]["role"] == "evidence" and entries[3]["producer"] == "dep-scan"


def _enrichment_entries(report, project_type, results):
    """The enrichment analyzer entries one type of a source scan records,
    with reachability on, for the adapter results given."""
    from argparse import Namespace

    ctx = SimpleNamespace(
        args=Namespace(),
        depscan_options={"reachability_analyzer": "FrameworkReachability"},
        doctor_report=report,
        scan_dir=None,
    )
    scan = pipeline.TypeScan(project_type=project_type)
    scan.adapter_results = dict(results)
    return pipeline._enrichment_analyzer_entries(ctx, scan)


def test_analyzer_entries_follow_the_adapter_results_and_the_doctor(fake_tools, tmp_path):
    from analysis_lib.evidence.adapters import (
        STATUS_COMPLETED,
        AdapterResult,
        not_assessed,
    )

    fake_tools["remove"]("golem")
    fake_tools["remove"]("rusi")
    report = doctor_mod.doctor()
    # rusi read a report; golem has no result at all, so the doctor's reason
    # stands in; dosai's adapter could not assess and gives its own reason.
    results = {
        "atom": AdapterResult(status=STATUS_COMPLETED),
        "rusi": AdapterResult(status=STATUS_COMPLETED),
        "dosai": not_assessed("the report schema version 4.0.0 is not supported"),
    }
    by_name = {entry["name"]: entry for entry in _enrichment_entries(report, "bom", results)}
    assert by_name["atom"]["status"] == "completed"
    assert by_name["rusi"]["status"] == "completed"
    assert by_name["golem"]["status"] == "not-assessed"
    assert by_name["golem"]["capability"] == "reachability:go"
    assert "golem was not found" in by_name["golem"]["reason"], "the doctor reason stands in"
    assert by_name["dosai"]["status"] == "not-assessed"
    assert by_name["dosai"]["reason"] == ("the report schema version 4.0.0 is not supported"), (
        "the adapter's own reason is kept when it gives one"
    )
    python_only = _enrichment_entries(report, "python", results)
    assert [entry["name"] for entry in python_only] == ["atom"]


def test_analyzer_entries_carry_the_producer_caveats(fake_tools, tmp_path):
    from analysis_lib.evidence import EvidenceCaveat
    from analysis_lib.evidence.adapters import STATUS_COMPLETED, AdapterResult

    report = doctor_mod.doctor()
    results = {
        "atom": AdapterResult(
            status=STATUS_COMPLETED,
            caveats=[EvidenceCaveat(kind="budget", detail="two files parsed only partly")],
        ),
    }
    (entry,) = _enrichment_entries(report, "python", results)
    assert entry["caveats"] == [{"kind": "budget", "detail": "two files parsed only partly"}]


def test_capability_reason_reads_the_doctor_table_not_a_copy():
    tools = {
        "cdxgen": doctor_mod.ToolStatus(name="cdxgen", path="/bin/cdxgen", source="path"),
        "golem": doctor_mod.ToolStatus(name="golem", reason="golem was not found"),
        "go": doctor_mod.ToolStatus(name="go", path="/bin/go", source="path"),
    }
    data = {"vulnerabilityDatabase": dict(_FULL_VDB_DATA)}
    reason = doctor_mod.capability_unavailable_reason("reachability:go", tools, data)
    assert reason == (
        "capability reachability:go is unavailable: tool:golem (golem: golem was not found)"
    )
    assert doctor_mod.capability_unavailable_reason("reachability", tools, data) is None
    assert doctor_mod.capability_unavailable_reason("no-such-capability", tools, data)
    assert doctor_mod.capability_unavailable_reason("memory-safety", tools, data)


# ---------------------------------------------------------------------------
# the capability lookup explains a missing report, it never gates a run
# ---------------------------------------------------------------------------


class _FakeAdapter:
    """A stand-in for one language tool's evidence adapter."""

    @staticmethod
    def is_golem_report(report):
        return isinstance(report, dict) and "flows" in report

    @staticmethod
    def extract(
        report,
        *,
        source,
        producer_version="",
        bom_components=None,
        extra_components=None,
        source_root=None,
        scan_root=None,
        evinse_index=None,
    ):
        from analysis_lib.evidence import EvidenceCaveat, EvidenceProducer
        from analysis_lib.evidence.adapters import (
            STATUS_COMPLETED,
            AdapterResult,
            build_record,
            not_assessed,
        )

        if not _FakeAdapter.is_golem_report(report):
            return not_assessed("the report is not a golem report")
        producer = EvidenceProducer(name="golem", version="9.9.9", report_schema_version="1")
        record = build_record(
            source=source,
            producer=producer,
            kind="reached-flow",
            discriminator="fake",
            purls=("pkg:golang/example.com/a@v1.0.0",),
        )
        return AdapterResult(
            status=STATUS_COMPLETED,
            records=[record],
            caveats=[EvidenceCaveat(kind="budget", detail="partial graph")],
        )


def _fake_tool(run_fallback):
    from depscan.lib.bom import ReachabilityTool

    return ReachabilityTool(
        name="golem",
        project_types=("go",),
        default_prefix="go",
        slice_file="go-reachables.slices.json",
        import_adapter=lambda: _FakeAdapter,
        run_fallback=run_fallback,
        no_report_error="No golem report was available.",
        report_names=lambda types: ("go-semantics.slices.json", "analysis/golem/golem.json"),
        fallback_source="analysis/golem/golem.json",
    )


def test_an_unavailable_capability_does_not_stop_a_tool_that_can_run(fake_tools, tmp_path):
    """The doctor says reachability:go is unavailable (no Go toolchain on
    PATH), but the tool still produced a report: the adapter reads it and the
    result is completed, as the run was before the doctor table was consulted."""
    from depscan.lib.bom import _run_reachability_tool
    from analysis_lib.evidence.adapters import STATUS_COMPLETED

    fake_tools["remove"]("go")
    report = doctor_mod.doctor()
    results = {}
    assert _enrichment_entries(report, "go", results)[1]["status"] == "not-assessed"
    bom = _write_bom(tmp_path / "sbom-go.cdx.json")
    ran = []

    def fallback(src_dir, bom_dir, options, is_report_ok, json_load):
        ran.append(src_dir)
        return {"flows": [{"purls": ["pkg:golang/example.com/a@v1.0.0"]}]}

    options = {"project_type": ["go"], "doctor_report": report}
    result = _run_reachability_tool(bom, str(tmp_path), options, _fake_tool(fallback))
    assert result is not None and result.status == STATUS_COMPLETED
    assert ran == [str(tmp_path)]
    assert not (tmp_path / "go-reachables.slices.json").is_file(), (
        "the converted slice is no longer written"
    )
    assert result.records[0].source == "analysis/golem/golem.json", (
        "the records name the raw report the fallback run wrote"
    )


def test_fail_on_error_still_fails_when_the_capability_is_unavailable(fake_tools, tmp_path):
    from depscan.lib.bom import ScanFailureError, _run_reachability_tool
    from analysis_lib.evidence.adapters import STATUS_NOT_ASSESSED

    fake_tools["remove"]("golem")
    options = {
        "project_type": ["go"],
        "doctor_report": doctor_mod.doctor(),
        "fail_on_error": True,
    }
    bom = _write_bom(tmp_path / "sbom-go.cdx.json")
    with pytest.raises(ScanFailureError, match="No golem report"):
        _run_reachability_tool(bom, str(tmp_path), options, _fake_tool(lambda *a: None))
    options["fail_on_error"] = False
    result = _run_reachability_tool(bom, str(tmp_path), options, _fake_tool(lambda *a: None))
    assert result is not None and result.status == STATUS_NOT_ASSESSED


def test_a_tool_run_without_a_report_removes_split_slices(fake_tools, tmp_path):
    """Split parts of an earlier run's slice would otherwise read as this
    run's reachability evidence."""
    from depscan.lib.bom import DOSAI_TOOL, _run_reachability_tool
    from analysis_lib.evidence.adapters import STATUS_NOT_ASSESSED

    fake_tools["remove"]("dosai")
    bom = _write_bom(tmp_path / "sbom-dotnet.cdx.json")
    for name in (
        "dotnet-reachables.slices.json",
        "dotnet-reachables.slices-2.json",
        "dotnet-reachables.slices-notapart.json",
    ):
        (tmp_path / name).write_text("[]")
    tool = dataclasses.replace(DOSAI_TOOL, run_fallback=lambda *a: None)
    options = {"project_type": ["dotnet"], "doctor_report": doctor_mod.doctor()}
    result = _run_reachability_tool(bom, str(tmp_path), options, tool)
    assert result is not None and result.status == STATUS_NOT_ASSESSED
    assert not (tmp_path / "dotnet-reachables.slices.json").exists()
    assert not (tmp_path / "dotnet-reachables.slices-2.json").exists()
    # Only numbered parts are the tool's; anything else is left alone.
    assert (tmp_path / "dotnet-reachables.slices-notapart.json").exists()


def test_a_source_scan_clears_tool_outputs_an_earlier_run_left(tmp_path):
    """A universal rerun into the same reports directory never runs dosai,
    so the earlier .NET run's slices, and the store an earlier scan wrote,
    must not survive into it. The layout directories are removed whole; the
    legacy names of the earlier versions go file by file."""
    from depscan.lib.bom import clear_tool_outputs
    from depscan.lib.scan_directory import EVIDENCE_DB_FILE, EVIDENCE_FILE

    for name in (
        EVIDENCE_DB_FILE,
        EVIDENCE_FILE,
        "dotnet-reachables.slices.json",
        "dotnet-reachables.slices-3.json",
        "go-reachables.slices.json",
        "rust-reachables.slices.json",
        "java-reachables.slices.json",
    ):
        (tmp_path / name).write_text("[]")
    (tmp_path / "slices" / "dotnet" / "web").mkdir(parents=True)
    (tmp_path / "slices" / "dotnet" / "web" / "usages.slices.json").write_text("[]")
    (tmp_path / "boms" / "dotnet" / "web").mkdir(parents=True)
    (tmp_path / "boms" / "dotnet" / "web" / "sbom-dotnet-web.cdx.json").write_text("{}")
    (tmp_path / "analysis" / "dosai" / "dotnet" / "web").mkdir(parents=True)
    (tmp_path / "analysis" / "dosai" / "dotnet" / "web" / "dotnet-methods.json").write_text("{}")
    clear_tool_outputs(str(tmp_path))
    remaining = sorted(p.name for p in tmp_path.glob("*.json"))
    # atom's slices come from cdxgen, which rewrites them; only the language
    # tools' own outputs and the store are cleared.
    assert remaining == ["java-reachables.slices.json"]
    assert not (tmp_path / "slices").exists()
    assert not (tmp_path / "boms").exists()
    assert not (tmp_path / "analysis").exists()


def test_documented_manifest_fields_match_the_schema():
    """The scan directory page carries the generated tables; regenerate them
    with the command in the page when this fails."""
    page = (
        Path(__file__).parent.parent / "documentation" / "docs" / "results" / "scan-directory.mdx"
    )
    assert scan_directory.manifest_fields_markdown() in page.read_text(encoding="utf-8")


def test_a_bom_directory_scan_keeps_its_vdr_in_the_scan_directory(scan_stubs, tmp_path):
    """A BOM directory scan with its own reports directory writes the VDR
    there, never next to the BOMs, and the directory loads with its finding.
    A manifest from an older scan that recorded the VDR as written outside
    the directory still refuses to load as clean."""
    bom_dir = tmp_path / "boms"
    bom_dir.mkdir()
    _write_bom(bom_dir / "a.cdx.json", name="a")
    _write_bom(bom_dir / "b.cdx.json", name="b")
    reports = tmp_path / "elsewhere" / "reports"
    result = api.scan(
        api.scan_options(bom_dir=str(bom_dir), reports_dir=str(reports), no_banner=True),
        render=False,
    )
    assert result.vulnerabilities, "the scan itself found the stubbed vulnerability"
    assert sorted(p.name for p in bom_dir.iterdir()) == ["a.cdx.json", "b.cdx.json"]
    vdr_stage = next(s for s in (result.manifest or {})["stages"] if s["name"] == "vdr")
    assert vdr_stage["outputs"] == [{"file": "depscan-universal.vdr.json", "status": "completed"}]
    assert api.load_scan(str(reports)).vulnerabilities
    # The refusal for an older manifest stays.
    manifest_path = reports / "depscan.manifest.json"
    manifest = json.loads(manifest_path.read_text())
    next(s for s in manifest["stages"] if s["name"] == "vdr")["outputs"] = [
        {"file": "depscan-universal.vdr.json", "status": "not-assessed", "reason": "outside"}
    ]
    manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(api.ScanError, match="outside the scan directory"):
        api.load_scan(str(reports))


def test_a_corrupted_findings_document_is_refused_not_read_as_clean(scan_stubs, tmp_path):
    """A depscan.findings.json that is not valid JSON must not load as a
    scan with no findings: the directory refuses to load and names the
    file and the parse failure."""
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    result = api.scan(
        api.scan_options(bom=bom, reports_dir=str(reports), no_banner=True), render=False
    )
    assert result.findings, "the scan itself found the stubbed vulnerability"
    (Path(result.reports_dir) / "depscan.findings.json").write_text(
        "{not json at all", encoding="utf-8"
    )
    with pytest.raises(api.ScanError) as excinfo:
        api.load_scan(str(reports))
    message = str(excinfo.value)
    assert "depscan.findings.json" in message
    assert "not valid JSON" in message


def test_a_rules_override_is_recorded_as_an_input_with_its_digest(tmp_path):
    """A scan graded with a replacement rule table says which table, so two
    scans with different grades can be told apart from their manifests."""
    rules = tmp_path / "rules.yaml"
    rules.write_text("rules:\n  - id: everything\n    grade: low\n", encoding="utf-8")
    entries = scan_directory.input_entries(
        {"bom": None, "src_dir": str(tmp_path), "exploitability_rules": str(rules)}
    )
    recorded = [entry for entry in entries if entry.get("path") == str(rules)]
    assert recorded == [
        {"type": "file", "path": str(rules), "sha256": scan_directory.sha256_file(str(rules))}
    ]


def test_findings_file_carries_the_blint_check_findings(tmp_path):
    """The findings file builds its binary-hardening findings from the scan's
    blint evidence records: the producer version is the record's own (the
    version the blint-written BOM's metadata.tools names) and the binary
    path is the location's relative spelling."""
    reports = tmp_path / "reports"
    reports.mkdir()
    document = scan_directory.write_findings(
        str(reports),
        findings=scan_directory.build_findings(
            [], converters=("blint",), evidence_records=_blint_review_records()
        ),
    )
    assert len(document["findings"]) == 3, "the three recorded checks become findings"
    finding = next(f for f in document["findings"] if f["rule"] == "CHECK_CANARY")
    assert finding["category"] == "binary-hardening"
    assert finding["producer"] == {"name": "blint", "version": "4.0.1"}
    assert finding["locations"] == [{"binary": "corpus/fortified-libc-demo.elf"}]
    on_disk = json.loads((reports / scan_directory.FINDINGS_FILE).read_text())
    assert on_disk == document


def test_records_are_ignored_without_a_review_request(tmp_path):
    """The review request, not the presence of records, gates the binary
    findings: a scan that did not ask for the review never writes them, the
    records of a report an earlier scan left included."""
    reports = tmp_path / "reports"
    reports.mkdir()
    document = scan_directory.write_findings(
        str(reports),
        findings=scan_directory.build_findings(
            [], converters=(), evidence_records=_blint_review_records()
        ),
    )
    assert document["findings"] == []


def test_a_review_request_without_records_writes_no_binary_findings(tmp_path):
    """A review that was requested but produced no records (a report the
    adapter refused) writes no binary findings rather than failing the
    findings file."""
    reports = tmp_path / "reports"
    reports.mkdir()
    document = scan_directory.write_findings(
        str(reports), findings=scan_directory.build_findings([], converters=("blint",))
    )
    assert document["findings"] == []


def test_the_review_findings_carry_their_grade(tmp_path):
    """A findings write with the scan's rule table grades the blint
    findings: the block names the presence axis blint fills, the grade the
    hardening-present row gives it and the axes blint never measured."""
    from analysis_lib.findings.exploitability import load_rules

    reports = tmp_path / "reports"
    reports.mkdir()
    document = scan_directory.write_findings(
        str(reports),
        findings=scan_directory.build_findings(
            [],
            converters=("blint",),
            evidence_records=_blint_review_records(),
            grading_rules=load_rules(),
        ),
    )
    finding = next(f for f in document["findings"] if f["rule"] == "CHECK_CANARY")
    grade = finding["exploitability"]
    assert grade["axes"]["presence"] == "proven"
    assert grade["grade"] == "moderate"
    assert grade["rule"] == "hardening-present"
    assert grade["unassessed"] == ["reach", "exposure", "barrier"]
    assert grade["sources"] == {"presence": ["blint"]}
    # The same write without rules leaves the findings ungraded, as before.
    ungraded = scan_directory.build_findings(
        [], converters=("blint",), evidence_records=_blint_review_records()
    )
    finding = next(f for f in ungraded if f["rule"] == "CHECK_CANARY")
    assert "exploitability" not in finding


def _blint_review_records():
    """The blint adapter's records over the committed recordings, the way a
    scan that requested the review builds them: the three documents with
    their scan-directory-relative sources, versioned from the blint-written
    BOM's metadata.tools."""
    from analysis_lib.evidence.adapters import blint as blint_adapter

    result = blint_adapter.extract(
        (BLINT_DATA / "findings.json").read_text(encoding="utf-8"),
        source="analysis/blint/findings.json",
        producer_version="4.0.1",
        reviews_document=(BLINT_DATA / "reviews.json").read_text(encoding="utf-8"),
        reviews_source="analysis/blint/reviews.json",
        coverage_document=(BLINT_DATA / "analysis-coverage.json").read_text(encoding="utf-8"),
        coverage_source="analysis/blint/analysis-coverage.json",
    )
    assert result.status == "completed", result.reason
    return result.records


def test_layout_place_reads_the_project_from_the_scan_directory_down(tmp_path):
    """The layout names the project in the segments after the scan
    directory; an absolute path above it that happens to contain a layout
    name, and the producer segment of ``analysis/``, never read as one."""
    from depscan.lib.scan_directory import layout_place

    scan = tmp_path / "analysis" / "boms" / "out"
    assert layout_place("slices/js/app/usages.slices.json") == ("slices", None, "js", "app")
    assert layout_place("boms/go/root/sbom-go.cdx.json") == ("boms", None, "go", "root")
    assert layout_place("analysis/atom/js/app/js-app.atom") == ("analysis", None, "js", "app")
    assert layout_place("analysis/atom/js-app.atom") is None
    assert layout_place("slices/unit/js/app/usages.slices.json") == ("slices", "unit", "js", "app")
    assert layout_place("boms/unit/go/root/sbom-go.cdx.json") == ("boms", "unit", "go", "root")
    assert layout_place("analysis/atom/unit/js/app/js-app.atom") == (
        "analysis",
        "unit",
        "js",
        "app",
    )
    assert layout_place(str(scan / "slices" / "js" / "app" / "usages.slices.json"), str(scan)) == (
        "slices",
        None,
        "js",
        "app",
    )
    assert layout_place(str(scan / "sbom-js.cdx.json"), str(scan)) is None
    assert layout_place(str(scan / "slices" / "js" / "app" / "x.json")) is None
    assert (
        layout_place(str(tmp_path / "elsewhere" / "slices" / "js" / "a" / "x"), str(scan)) is None
    )


def test_a_reports_directory_of_the_users_own_keeps_its_folders(tmp_path):
    """A reports directory that no earlier scan wrote (``-o .`` in a
    repository with its own ``analysis/``, ``boms/`` or ``slices/`` folder
    and ``openapi.json``) loses none of them."""
    from depscan.lib.bom import clear_tool_outputs
    from xbom_lib.cdxgen import remove_stale_slices

    for name in ("analysis", "boms", "slices"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "notes.md").write_text("mine")
    (tmp_path / "openapi.json").write_text("{}")
    (tmp_path / "usages.slices.json").write_text("[]")
    (tmp_path / "python-usages.slices.json").write_text("[]")
    clear_tool_outputs(str(tmp_path))
    remove_stale_slices("python", str(tmp_path), layout=False)
    for name in ("analysis", "boms", "slices"):
        assert (tmp_path / name / "notes.md").read_text() == "mine"
    assert (tmp_path / "openapi.json").exists()
    assert (tmp_path / "usages.slices.json").exists()
    # The prefixed name an earlier layout wrote at the top is the scan's own.
    assert not (tmp_path / "python-usages.slices.json").exists()


def test_a_lifecycle_type_reads_only_its_own_documents(scan_stubs, monkeypatch, tmp_path):
    """Lifecycle mode points the type's BOM directory at the reports
    directory, which holds every other type's documents too (the per-project
    BOMs under boms/ included). The type reads only the documents its own
    generator wrote, so another project's evidence is never read a second
    time without the project root that spells its paths."""
    from analysis_lib.evidence import store as evidence_store

    reports = tmp_path / "reports"
    own = reports / "sbom-prebuild-universal.cdx.json"
    other = reports / "boms" / "js" / "app" / "sbom-js-app.cdx.json"
    other.parent.mkdir(parents=True)

    def bom(name):
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "name": name,
                    "version": "1.0.0",
                    "purl": f"pkg:npm/{name}@1.0.0",
                    "bom-ref": f"pkg:npm/{name}@1.0.0",
                    "type": "library",
                    "evidence": {"occurrences": [{"location": "index.js#3"}]},
                }
            ],
        }

    own.write_text(json.dumps(bom("own")))
    other.write_text(json.dumps(bom("other")))
    monkeypatch.setattr(
        pipeline,
        "_generate_boms",
        lambda ctx, scan: SimpleNamespace(
            success=True, bom_files=[str(own)], primary=None, not_assessed=[]
        ),
    )
    src = tmp_path / "app"
    src.mkdir()
    api.scan(
        api.scan_options(
            src_dir_image=str(src),
            reports_dir=str(reports),
            no_banner=True,
            vuln_analyzer="LifecycleAnalyzer",
        ),
        render=False,
    )
    records = evidence_store.read(str(reports / evidence_store.EVIDENCE_DB_FILE))
    purls = {purl for record in records for purl in record.subject.purls}
    assert "pkg:npm/own@1.0.0" in purls
    assert "pkg:npm/other@1.0.0" not in purls


def test_every_classifiable_role_is_in_the_manifest_schema():
    """The classifier's roles cover every path shape it reads, and the
    manifest schema's role enum must accept all of them, or the MCP tools
    refuse a scan directory whose manifest names a role the schema does
    not know."""

    from analysis_lib.findings.schemas import load_schema

    schema_roles = set(
        load_schema("depscan-manifest")["$defs"]["file"]["properties"]["role"]["enum"]
    )
    shapes = [
        "boms/js/root/sbom-js-root.cdx.json",
        "boms/unit/js/root/sbom-js-root.cdx.json",
        "boms/js/root/sbom-js-root.cdx.json.introspection.json",
        "sbom-js.vdr.json",
        "depscan.findings.json",
        "depscan.expectations.json",
        "evidence.db",
        "evidence.jsonl",
        "depscan-projects.json",
        "slices/js/root/usages.slices.json",
        "slices/unit/js/root/usages.slices.json",
        "slices/js/root/openapi.json",
        "slices/unit/js/root/openapi.json",
        "analysis/atom/js/root/js-root.atom",
        "analysis/atom/unit/js/root/js-root.atom",
        "analysis/blint/js/root/findings.json",
        "analysis/cdx-audit/js/root/cdx-audit-js.json",
        "analysis/rusi/rust/root/rusi.json",
        "report.csaf.json",
        "depscan.html",
        "cdx-audit-input-js.json",
        "license-js.json",
        "notes.md",
    ]
    seen = {scan_directory.classify_file(shape)["role"] for shape in shapes}
    assert seen <= schema_roles, sorted(seen - schema_roles)


# ---------------------------------------------------------------------------
# the analyzer entries are the account of every analyzer the scan asked for
# ---------------------------------------------------------------------------

_TRACEBOM_FIXTURE = (
    Path(__file__).parent.parent
    / "packages"
    / "analysis-lib"
    / "tests"
    / "data"
    / "tracebom"
    / "tracebom.json"
)


def _entries(manifest):
    return {
        (entry["name"], entry.get("projectType")): entry
        for entry in (manifest or {}).get("analyzers") or []
    }


def test_a_bom_directory_without_traces_records_no_tracebom_entry(scan_stubs, tmp_path):
    """dep-scan never runs tracebom, so a BOM directory without a trace BOM
    gives it no entry at all; one with a trace BOM records the entry as
    completed with the trace it read."""
    bom_dir = tmp_path / "boms"
    bom_dir.mkdir()
    _write_bom(bom_dir / "a.cdx.json", name="a")
    result = api.scan(
        api.scan_options(
            bom_dir=str(bom_dir), reports_dir=str(tmp_path / "plain"), no_banner=True
        ),
        render=False,
    )
    names = {name for name, _ in _entries(result.manifest)}
    assert "tracebom" not in names
    assert "vdb" in names

    (bom_dir / "analysis" / "tracebom").mkdir(parents=True)
    shutil.copy2(_TRACEBOM_FIXTURE, bom_dir / "analysis" / "tracebom" / "tracebom.json")
    result = api.scan(
        api.scan_options(
            bom_dir=str(bom_dir), reports_dir=str(tmp_path / "traced"), no_banner=True
        ),
        render=False,
    )
    (trace,) = [e for (name, _), e in _entries(result.manifest).items() if name == "tracebom"]
    assert trace["status"] == "completed"
    assert trace["targets"] == ["analysis/tracebom/tracebom.json"]


def test_a_type_whose_inventory_produced_nothing_accounts_for_its_analyzers(
    scan_stubs, monkeypatch, tmp_path
):
    """A type the inventory produced nothing for never reaches the stages
    that record entries; each analyzer it asked for is still listed as not
    assessed with the inventory's reason."""
    monkeypatch.setattr(pipeline, "stage_inventory", lambda ctx, scan: False)
    src = tmp_path / "app"
    src.mkdir()
    reports = tmp_path / "reports"
    try:
        api.scan(
            api.scan_options(
                src_dir_image=str(src),
                reports_dir=str(reports),
                project_type=["python"],
                reachability_analyzer="FrameworkReachability",
                no_banner=True,
            ),
            render=False,
        )
    except api.ScanError:
        pass
    manifest = scan_directory.read_manifest(str(reports))
    entries = _entries(manifest)
    for name in ("atom", "vdb"):
        entry = entries[(name, "python")]
        assert entry["status"] == "not-assessed", name
        assert entry["reason"].startswith("the inventory produced nothing to analyze"), name


def test_a_stage_that_raises_records_its_analyzer_as_failed(scan_stubs, monkeypatch, tmp_path):
    """A stage that stops the scan records its own analyzer as failed with
    the error, and the analyzers of the stages it never reached as not
    assessed; the stage that restates the entry names the analyzer."""

    def crash(ctx, scan):
        raise RuntimeError("the matcher crashed")

    monkeypatch.setattr(pipeline, "stage_matching", crash)
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    with pytest.raises(RuntimeError, match="the matcher crashed"):
        api.scan(api.scan_options(bom=bom, reports_dir=str(reports), no_banner=True), render=False)
    manifest = scan_directory.read_manifest(str(reports))
    assert manifest is not None
    (vdb,) = [e for (name, _), e in _entries(manifest).items() if name == "vdb"]
    assert vdb["status"] == "failed"
    assert vdb["reason"] == "the matcher crashed"
    matching = next(s for s in manifest["stages"] if s["name"] == "matching")
    assert matching["status"] == "failed" and matching["analyzer"] == "vdb"

    def enrichment_crash(ctx, scan):
        raise RuntimeError("the enrichment crashed")

    monkeypatch.setattr(pipeline, "stage_enrichment", enrichment_crash)

    # The source scan's inventory is stubbed, so the test reaches the
    # enrichment stage whichever cdxgen the machine has, or none.
    def stub_create_bom(bom_file, src_dir, options):
        from depscan.lib.bom import BomResult

        return BomResult(success=True, bom_files=[_write_bom(Path(bom_file))], primary=bom_file)

    monkeypatch.setattr(pipeline, "create_bom", stub_create_bom)
    src = tmp_path / "app"
    src.mkdir()
    reports = tmp_path / "reports-src"
    with pytest.raises(RuntimeError, match="the enrichment crashed"):
        api.scan(
            api.scan_options(
                src_dir_image=str(src),
                reports_dir=str(reports),
                project_type=["python"],
                reachability_analyzer="FrameworkReachability",
                no_banner=True,
            ),
            render=False,
        )
    entries = _entries(scan_directory.read_manifest(str(reports)))
    assert entries[("atom", "python")]["status"] == "failed"
    assert entries[("atom", "python")]["reason"] == "the enrichment crashed"
    assert entries[("vdb", "python")]["status"] == "not-assessed"
    assert entries[("vdb", "python")]["reason"].startswith(
        "the scan stopped before this analyzer ran"
    )


def test_a_scan_records_a_file_input_as_file_and_a_directory_input_as_dir(
    scan_stubs, monkeypatch, tmp_path
):
    """A container image archive is scanned through the same source argument
    as a directory. The manifest records the archive as a file input with its
    digest and the directory as a dir input, so a reader that looks for the
    scanned source directory never takes an archive for one."""

    def stub_create_bom(bom_file, src_dir, options):
        from depscan.lib.bom import BomResult

        return BomResult(success=True, bom_files=[_write_bom(Path(bom_file))], primary=bom_file)

    monkeypatch.setattr(pipeline, "create_bom", stub_create_bom)
    archive = tmp_path / "image.tar"
    archive.write_bytes(b"not a real archive, the BOM stage is stubbed")
    source = tmp_path / "app"
    source.mkdir()

    def recorded(target, name):
        reports = tmp_path / name
        api.scan(
            api.scan_options(
                src_dir_image=str(target),
                reports_dir=str(reports),
                project_type=["python"],
                no_banner=True,
            ),
            render=False,
        )
        manifest = scan_directory.read_manifest(str(reports))
        assert manifest is not None
        return [entry for entry in manifest["inputs"] if entry["path"] == str(target)]

    assert recorded(archive, "reports-file") == [
        {"type": "file", "path": str(archive), "sha256": scan_directory.sha256_file(str(archive))}
    ]
    (entry,) = recorded(source, "reports-dir")
    assert entry["type"] == "dir" and "sha256" not in entry
