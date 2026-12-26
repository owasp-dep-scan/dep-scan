"""End-to-end tests of the ``depscan scan`` verb through ``depscan.cli.main``.

Every scan is driven the way a user drives it: ``sys.argv`` is set, ``main``
runs, the exit code, the reports directory and the output are asserted. The
database, the matching stage, the supply-chain audit and the cdxgen process are
stubbed with recorded calls (the pattern of the scan directory and internals
tests), and every stub has a positive control proving it ran. The doctor
report stays real, with its database inspection replaced by a known state and
the tools faked or hidden through the ``fake_tools`` fixture.

Target detection is also tested directly through ``detect_kind``: one fixture
per kind, each asserting the kind and the evidence its reason names.
"""

import json
import logging
import os
import sys
from pathlib import Path
from argparse import Namespace

import pytest

from depscan import api, cli
from depscan.commands import checks as checks_table
from depscan.commands.output import json_path
from depscan.commands.targets import detect_kind
from depscan.lib import bom as bom_mod
from depscan.lib import doctor as doctor_mod
from depscan.lib import pipeline, scan_directory, vdb_setup
from depscan.lib import report as report_lib
from depscan.lib.logger import LOG, console
from depscan.lib import html_report
from xbom_lib import cdxgen as cdxgen_mod

VULN_REQUESTS = {
    "id": "CVE-2024-1111",
    "bom-ref": "CVE-2024-1111/pkg:pypi/requests@2.32.1",
    "affects": [{"ref": "pkg:pypi/requests@2.32.1"}],
    "ratings": [{"severity": "high", "score": 8.1, "method": "CVSSv31"}],
    "fixed_location": "2.32.2",
}

# The BOM document the fake cdxgen process writes, so a source-directory
# scan proceeds the way it does after a real generation run.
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

# The doctor data state the scans are evaluated against: a present, fresh,
# populated database, as in the scan directory tests.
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


def _write_bom(path, name="app"):
    """Write a small CycloneDX JSON document and return its path."""
    bom = dict(BOM_DOCUMENT)
    bom["metadata"] = {"component": {"name": name, "type": "application"}}
    Path(path).write_text(json.dumps(bom))
    return str(path)


def _manifest_of(reports_dir):
    return json.loads((Path(reports_dir) / "depscan.manifest.json").read_text())


class _StubVdrResult:
    success = True
    prioritized_pkg_vuln_trees = {}
    exploitability = None

    def __init__(self, pkg_vulnerabilities):
        self.pkg_vulnerabilities = pkg_vulnerabilities


@pytest.fixture
def scan_stubs(monkeypatch):
    """Stub a scan's database, matching, supply-chain audit and cdxgen process.

    The doctor report stays real, with the database inspection replaced by a
    known state. The fake cdxgen records the command line it was handed and
    writes the BOM it was asked for, which is what a successful run leaves
    behind.
    """
    calls = {"matching": [], "database": [], "cdxgen": [], "risk": []}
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

    from test.conftest import fake_cdx_audit

    fake_cdx_audit(monkeypatch, calls)

    def fake_exec_tool(args, *a, **k):
        calls["cdxgen"].append(list(args))
        bom_file = args[args.index("-o") + 1]
        Path(bom_file).write_text(json.dumps(BOM_DOCUMENT))
        return cdxgen_mod.BOMResult(success=True, command_output="BOM saved")

    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(cdxgen_mod, "exec_tool", fake_exec_tool)
    monkeypatch.setattr(bom_mod, "_local_cdxgen_found", lambda logger=None: True)

    class StubVDRAnalyzer:
        def __init__(self, vdr_options):
            calls["matching"].append(vdr_options)

        def process(self):
            return _StubVdrResult([dict(VULN_REQUESTS)])

    monkeypatch.setattr(pipeline, "VDRAnalyzer", StubVDRAnalyzer)
    monkeypatch.setattr(doctor_mod, "_vdb_status", lambda: dict(FULL_VDB_DATA))
    return calls


# The tools the reachability capabilities name, with their env overrides and
# the version line the fake prints, exactly as the doctor tests fake them.
FAKE_TOOLS = {
    "cdxgen": ("CDXGEN_CMD", "CycloneDX Generator 13.8.0"),
    "cdx-audit": ("CDX_AUDIT_CMD", "CycloneDX Generator 13.9.0"),
    "golem": ("GOLEM_CMD", "golem 9.9.9"),
    "rusi": ("RUSI_CMD", "rusi 9.9.9"),
    "dosai": ("DOSAI_CMD", "dosai 9.9.9+deadbeef"),
    "go": (None, "go version go9.9.9 test"),
    "dotnet": (None, "9.9.100"),
}


@pytest.fixture
def fake_tools(tmp_path, monkeypatch):
    """Install one fake per tool the capabilities name, then strip the PATH.

    ``remove`` makes one tool unresolvable again, which is how the gate tests
    hide cdxgen.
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
    ):
        monkeypatch.delenv(var, raising=False)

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
    installed = {}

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


@pytest.fixture
def no_license_env(monkeypatch):
    """Keep FETCH_LICENSE unset around a test whose scan may set it.

    The cleanup pops the variable directly: a ``monkeypatch.delenv`` after
    the yield would record the value the scan set and have monkeypatch's
    own teardown put it back, leaking it into every later test.
    """
    monkeypatch.delenv("FETCH_LICENSE", raising=False)
    yield
    os.environ.pop("FETCH_LICENSE", None)


# ---------------------------------------------------------------------------
# one end-to-end scan per runnable kind
# ---------------------------------------------------------------------------


def test_scan_runs_a_source_directory(scan_stubs, monkeypatch, tmp_path):
    """A source directory scans through cdxgen, with the type the user named."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text("import requests\n")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        [
            "scan",
            str(src),
            "-t",
            "python",
            "--bom-engine",
            "CdxgenGenerator",
            "--reports-dir",
            str(reports),
            "--no-banner",
        ],
    )
    assert code == 0
    manifest = _manifest_of(reports)
    assert manifest["options"]["project_type"] == ["python"]
    # Positive controls: the cdxgen process, the matching stage and the
    # database guard all ran, once, for the python type only.
    assert len(scan_stubs["cdxgen"]) == 1, "the cdxgen process never ran"
    types = [a for a in scan_stubs["cdxgen"][0] if a.startswith("--type=")]
    assert types == ["--type=python"]
    assert len(scan_stubs["matching"]) == 1, "the matching stage never ran"
    assert scan_stubs["database"], "the database guard never ran"


def test_a_default_scan_names_its_vdr_like_the_bom_directory_scan(
    scan_stubs, monkeypatch, tmp_path
):
    """The universal BOM's VDR carries the name a BOM directory scan writes."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text("import requests\n")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        ["scan", str(src), "--bom-engine", "CdxgenGenerator", "--reports-dir", str(reports)]
        + ["--no-banner"],
    )
    assert code == 0
    assert (reports / "sbom-universal.cdx.json").is_file()
    assert (reports / "depscan-universal.vdr.json").is_file()
    assert not (reports / "sbom-universal.vdr.json").exists()
    # Positive control: the scan went through cdxgen and matching.
    assert scan_stubs["cdxgen"] and scan_stubs["matching"]
    assert len(api.load_scan(str(reports)).vulnerabilities) == 1


def test_scan_runs_a_bom_file(scan_stubs, monkeypatch, tmp_path):
    """A CycloneDX file scans as the bom kind: no cdxgen, the file's packages."""
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    code = run_main(monkeypatch, ["scan", bom, "--reports-dir", str(reports), "--no-banner"])
    assert code == 0
    assert (reports / "depscan.manifest.json").is_file(), "the scan directory was not written"
    # Positive controls: the inventory used the given file and matching ran.
    assert scan_stubs["matching"], "the matching stage never ran"
    assert scan_stubs["matching"][0].bom_file == bom
    assert scan_stubs["cdxgen"] == [], "a BOM scan must not generate a BOM"


def test_a_bom_without_the_cdx_suffix_is_not_overwritten_by_its_vdr(
    scan_stubs, monkeypatch, tmp_path
):
    """A BOM named bom.json, scanned into its own directory, keeps its
    content: the VDR is bom.vdr.json beside it, not the same file name."""
    bom = _write_bom(tmp_path / "bom.json")
    original = (tmp_path / "bom.json").read_bytes()
    code = run_main(monkeypatch, ["scan", bom, "--reports-dir", str(tmp_path), "--no-banner"])
    assert code == 0
    # Positive control: matching ran on the given file.
    assert scan_stubs["matching"] and scan_stubs["matching"][0].bom_file == bom
    assert (tmp_path / "bom.json").read_bytes() == original
    assert (tmp_path / "bom.vdr.json").is_file()


def test_scan_runs_a_bom_directory(scan_stubs, monkeypatch, tmp_path):
    """A directory of CycloneDX documents scans as the bom-dir kind."""
    bom_dir = tmp_path / "boms"
    bom_dir.mkdir()
    _write_bom(bom_dir / "a.cdx.json", name="a")
    _write_bom(bom_dir / "b.cdx.json", name="b")
    (bom_dir / "notes.txt").write_text("not a BOM, ignored by detection")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch, ["scan", str(bom_dir), "--reports-dir", str(reports), "--no-banner"]
    )
    assert code == 0
    assert (reports / "depscan.manifest.json").is_file()
    # Positive controls: the packages came from the BOM directory and
    # matching ran once for the aggregated bom type.
    assert scan_stubs["matching"], "the matching stage never ran"
    assert scan_stubs["matching"][0].bom_dir == str(bom_dir)
    assert scan_stubs["cdxgen"] == []


def _bom_directory(tmp_path, name="boms"):
    """A directory holding two CycloneDX documents."""
    bom_dir = tmp_path / name
    bom_dir.mkdir()
    _write_bom(bom_dir / "a.cdx.json", name="a")
    _write_bom(bom_dir / "b.cdx.json", name="b")
    return bom_dir


def test_a_lone_bom_directory_target_reuses_itself_as_the_reports_directory(
    scan_stubs, monkeypatch, tmp_path
):
    """A bare `depscan scan <bomdir>` writes its scan directory into the BOM
    directory, as v6's reports-reuse rule did, so the VDR lands inside it and
    the directory loads back."""
    monkeypatch.delenv("DEPSCAN_REPORTS_DIR", raising=False)
    monkeypatch.chdir(tmp_path)
    bom_dir = _bom_directory(tmp_path)
    code = run_main(monkeypatch, ["scan", str(bom_dir), "--no-banner"])
    assert code == 0
    # The scan directory, the VDR and the findings all landed in the BOM
    # directory, and the default <cwd>/reports was never created.
    assert (bom_dir / "depscan.manifest.json").is_file()
    assert (bom_dir / "depscan-universal.vdr.json").is_file()
    assert (bom_dir / "depscan.findings.json").is_file()
    assert not (tmp_path / "reports").exists()
    # The VDR output is recorded as inside the scan directory, not as the
    # not-assessed-outside entry that makes a directory unloadable.
    manifest = _manifest_of(bom_dir)
    vdr_stage = next(stage for stage in manifest["stages"] if stage["name"] == "vdr")
    assert vdr_stage["outputs"] == [{"file": "depscan-universal.vdr.json", "status": "completed"}]
    # Positive control: the scan really ran, and the directory loads back
    # through the API and renders through the report command.
    assert scan_stubs["matching"], "the matching stage never ran"
    loaded = api.load_scan(str(bom_dir))
    assert len(loaded.vulnerabilities) == 1
    assert report_lib.run_report_command([str(bom_dir)]) == 0


def test_a_bom_directory_scan_writes_nothing_into_the_input_directory(
    scan_stubs, monkeypatch, tmp_path
):
    """With --reports-dir the VDR lands in the reports directory, the input
    directory is left as it was, and the scan directory loads back."""
    monkeypatch.delenv("DEPSCAN_REPORTS_DIR", raising=False)
    monkeypatch.chdir(tmp_path)
    bom_dir = _bom_directory(tmp_path)
    before = sorted(entry.name for entry in bom_dir.iterdir())
    reports = tmp_path / "elsewhere"
    code = run_main(
        monkeypatch, ["scan", str(bom_dir), "--reports-dir", str(reports), "--no-banner"]
    )
    assert code == 0
    assert sorted(entry.name for entry in bom_dir.iterdir()) == before
    assert (reports / "depscan-universal.vdr.json").is_file()
    vdr_stage = next(stage for stage in _manifest_of(reports)["stages"] if stage["name"] == "vdr")
    assert vdr_stage["outputs"] == [{"file": "depscan-universal.vdr.json", "status": "completed"}]
    # Positive control: matching ran and the directory loads back with its finding.
    assert scan_stubs["matching"], "the matching stage never ran"
    assert len(api.load_scan(str(reports)).vulnerabilities) == 1


def test_an_explicit_or_shared_reports_dir_beats_the_bom_directory_reuse(
    scan_stubs, monkeypatch, tmp_path
):
    """An explicit --reports-dir keeps writing outside the BOM directory, and
    several targets keep writing their numbered subdirectories, reuse or not."""
    monkeypatch.delenv("DEPSCAN_REPORTS_DIR", raising=False)
    monkeypatch.chdir(tmp_path)
    bom_dir = _bom_directory(tmp_path)
    reports = tmp_path / "elsewhere"
    code = run_main(
        monkeypatch, ["scan", str(bom_dir), "--reports-dir", str(reports), "--no-banner"]
    )
    assert code == 0
    assert (reports / "depscan.manifest.json").is_file()
    assert not (bom_dir / "depscan.manifest.json").exists()

    second = _bom_directory(tmp_path, name="more-boms")
    shared = tmp_path / "shared"
    code = run_main(
        monkeypatch,
        ["scan", str(bom_dir), str(second), "--reports-dir", str(shared), "--no-banner"],
    )
    assert code == 0
    assert (shared / "1-boms" / "depscan.manifest.json").is_file()
    assert (shared / "2-more-boms" / "depscan.manifest.json").is_file()
    assert not (bom_dir / "depscan.manifest.json").exists()
    assert not (second / "depscan.manifest.json").exists()
    # Positive control: two scans ran, one per target.
    assert len(scan_stubs["matching"]) == 3, "three scans ran across the two commands"


def test_scan_runs_a_purl(scan_stubs, monkeypatch, tmp_path):
    """A package URL scans without any BOM generation, with its supply-chain audit."""
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        [
            "scan",
            "pkg:pypi/requests@2.32.1",
            "--reports-dir",
            str(reports),
            "--no-banner",
        ],
    )
    assert code == 0
    assert (reports / "depscan.manifest.json").is_file()
    # Positive controls: matching saw the purl's own package list and the
    # single-purl supply-chain audit ran.
    assert scan_stubs["matching"], "the matching stage never ran"
    assert [pkg["purl"] for pkg in scan_stubs["matching"][0].pkg_list] == [
        "pkg:pypi/requests@2.32.1"
    ]
    assert scan_stubs["risk"], "the single-purl supply-chain audit never ran"
    assert scan_stubs["cdxgen"] == []


# ---------------------------------------------------------------------------
# detection
# ---------------------------------------------------------------------------


@pytest.fixture
def detection_fixtures(tmp_path):
    """One existing path per kind, plus the reference strings."""
    tar = tmp_path / "image.tar"
    tar.write_text("")
    oci = tmp_path / "oci-layout-dir"
    oci.mkdir()
    (oci / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
    apk = tmp_path / "app.apk"
    apk.write_text("an apk is more specific than any executable bit")
    apk.chmod(0o755)
    binary = tmp_path / "tool"
    binary.write_bytes(b"\x7fELF\x02\x01\x01\x00")
    src = tmp_path / "src"
    src.mkdir()
    (src / "main.py").write_text("pass\n")
    return {
        "tar": str(tar),
        "oci": str(oci),
        "apk": str(apk),
        "binary": str(binary),
        "src": str(src),
    }


@pytest.mark.parametrize(
    "target,kind,reason_fragment",
    [
        ("pkg:pypi/requests@2.32.1", "purl", "starts with pkg:"),
        ("https://github.com/owasp/dep-scan", "git", "starts with https://"),
        ("git@github.com:owasp/dep-scan.git", "git", "starts with git@"),
        ("https://example.com/app.tar", "source", "no more specific kind"),
        ("alpine:3.19", "container", "name:tag"),
        ("registry.io/team/app:1.2.3", "container", "registry/name"),
        ("app@" + "sha256:" + "a" * 64, "container", "sha256 digest"),
    ],
)
def test_detect_kind_of_reference_strings(target, kind, reason_fragment):
    """Each reference string maps to its kind with the evidence named."""
    detected, reason = detect_kind(target)
    assert detected == kind
    assert reason_fragment in reason


def test_detect_kind_of_existing_paths(detection_fixtures, tmp_path):
    """Existing paths map to their kind, path kinds before heuristics."""
    bom = _write_bom(tmp_path / "given.json")
    bom_dir = tmp_path / "boms"
    bom_dir.mkdir()
    _write_bom(bom_dir / "one.json")
    expected = [
        (detection_fixtures["tar"], "container", "an existing .tar archive file"),
        (detection_fixtures["oci"], "container", "oci-layout"),
        (bom, "bom", "JSON document is CycloneDX"),
        (str(bom_dir), "bom-dir", "JSON files are all CycloneDX documents"),
        (detection_fixtures["apk"], "android", ".apk file"),
        (detection_fixtures["binary"], "binary", "ELF, PE or Mach-O header"),
        (detection_fixtures["src"], "source", "existing directory"),
    ]
    for target, kind, fragment in expected:
        detected, reason = detect_kind(target)
        assert detected == kind, f"{target}: {detected}"
        assert fragment in reason, f"{target}: {reason}"


def test_a_script_with_the_executable_bit_is_not_a_binary(tmp_path):
    """The header decides, not the executable bit: a shell script is source,
    a PE file is a binary even without the bit (as on Windows)."""
    script = tmp_path / "build.sh"
    script.write_text("#!/bin/sh\n")
    script.chmod(0o755)
    assert detect_kind(str(script))[0] == "source"
    pe = tmp_path / "tool.exe"
    pe.write_bytes(b"MZ\x90\x00")
    pe.chmod(0o644)
    assert detect_kind(str(pe))[0] == "binary"


def test_a_bom_directory_with_slices_and_manifest_is_a_bom_directory(tmp_path):
    """The files cdxgen and dep-scan write beside BOMs do not hide a BOM
    directory, while any other JSON file still makes it a source directory."""
    bom_dir = tmp_path / "boms"
    bom_dir.mkdir()
    _write_bom(bom_dir / "bom.json")
    (bom_dir / "python-reachables.slices.json").write_text("[]")
    (bom_dir / "depscan.manifest.json").write_text("{}")
    (bom_dir / "depscan.findings.json").write_text("{}")
    assert detect_kind(str(bom_dir))[0] == "bom-dir"
    (bom_dir / "package.json").write_text("{}")
    assert detect_kind(str(bom_dir))[0] == "source"
    only_slices = tmp_path / "slices"
    only_slices.mkdir()
    (only_slices / "app.slices.json").write_text("[]")
    assert detect_kind(str(only_slices))[0] == "source"


def test_a_source_tree_with_a_root_bom_json_is_a_source_directory(tmp_path):
    """A project that commits a bom.json next to its sources is a source
    tree: the detection must not send it down the BOM inventory, whatever
    its root JSON files are."""
    proj = tmp_path / "proj"
    (proj / "src").mkdir(parents=True)
    (proj / "src" / "copy.c").write_text(
        "#include <string.h>\nvoid copy(char *in) {\n  char buf[8];\n  strcpy(buf, in);\n}\n"
    )
    _write_bom(proj / "bom.json")
    kind, reason = detect_kind(str(proj))
    assert kind == "source"
    assert "files other than BOM documents" in reason


def test_a_source_tree_with_a_root_bom_json_is_a_source_target_for_explicit_types(tmp_path):
    """An explicit -t other than bom asks for the source scan: the tree is
    a source target even when it holds nothing but BOM documents."""
    bom_dir = tmp_path / "boms"
    bom_dir.mkdir()
    _write_bom(bom_dir / "bom.json")
    assert detect_kind(str(bom_dir))[0] == "bom-dir"
    kind, reason = detect_kind(str(bom_dir), ["c"])
    assert kind == "source"
    assert "explicit --type other than bom" in reason


def test_an_explicit_bom_type_still_detects_a_bom_directory(tmp_path):
    """The one explicit type that keeps a BOM directory a BOM directory is
    bom itself."""
    bom_dir = tmp_path / "boms"
    bom_dir.mkdir()
    _write_bom(bom_dir / "bom.json")
    kind, _reason = detect_kind(str(bom_dir), ["bom"])
    assert kind == "bom-dir"


def test_an_explicit_bom_type_keeps_a_tree_with_sources_a_bom_directory(tmp_path):
    """The user's choice of ``-t bom`` is honoured even when the directory
    also holds sources, the way an explicit other type forces a source scan;
    without the option the same tree is a source tree."""
    tree = tmp_path / "lifecycle"
    (tree / "tests").mkdir(parents=True)
    (tree / "tests" / "t.py").write_text("print(1)\n")
    _write_bom(tree / "bom.json")
    assert detect_kind(str(tree))[0] == "source"
    kind, reason = detect_kind(str(tree), ["bom"])
    assert kind == "bom-dir"
    assert "explicit --type bom" in reason
    assert detect_kind(str(tree), ["BOM "])[0] == "bom-dir"
    assert detect_kind(str(tree), ["c"])[0] == "source"


def test_an_explicit_bom_type_over_a_directory_without_boms_is_a_source_target(tmp_path):
    """``-t bom`` cannot make a directory with no CycloneDX document a BOM
    directory: there would be nothing to read."""
    tree = tmp_path / "plain"
    tree.mkdir()
    (tree / "main.py").write_text("print(1)\n")
    assert detect_kind(str(tree), ["bom"])[0] == "source"


def _tree_with_one_file(tmp_path, relative):
    """A directory with a root CycloneDX bom.json and one other file."""
    tree = tmp_path / "proj"
    tree.mkdir()
    _write_bom(tree / "bom.json")
    path = tree / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x\n")
    return tree


@pytest.mark.parametrize(
    "relative",
    [
        "x.gemspec",
        "foo.cabal",
        "requirements-prod.txt",
        "go.work",
        "Dockerfile",
        "Dockerfile.prod",
        "main.tf",
        "docker-compose.yml",
        ".github/workflows/ci.yml",
        "a/b/c/d/main.go",
        "vendor_like/third_party/deep/x.c",
        "app.csproj",
        "uv.lock",
        "tool.gemspec",
        "WORKSPACE",
        "BUILD.bazel",
        "MODULE.bazel",
        "Chart.yaml",
        "flake.nix",
        "cpanfile",
        "Jenkinsfile",
        ".gitlab-ci.yml",
        ".travis.yml",
        ".circleci/config.yml",
        ".github/dependabot.yml",
        "azure-pipelines.yml",
        "action.yml",
        "kustomization.yaml",
        "notes.unknownext",
        "data/nested.json",
        "CMakeLists.txt",
    ],
)
def test_every_kind_of_source_marker_makes_a_tree_with_a_root_bom_a_source_tree(
    tmp_path, relative
):
    kind, reason = detect_kind(str(_tree_with_one_file(tmp_path, relative)))
    assert kind == "source", relative
    assert "files other than BOM documents" in reason


def test_a_directory_with_only_documents_and_hidden_files_beside_the_boms_stays_a_bom_directory(
    tmp_path,
):
    """The positive control of the marker tests above: the same layout with
    only what the rule allows (plain documents, hidden files, written-back
    output, nested BOMs) is a BOM directory, so the tests above fail for
    the file they add and not for the layout."""
    tree = tmp_path / "proj"
    tree.mkdir()
    _write_bom(tree / "bom.json")
    (tree / "nested").mkdir()
    _write_bom(tree / "nested" / "other.cdx.json")
    for name in ("README.rst", "LICENSE", "CHANGES.md", "notes.txt", ".gitignore", ".DS_Store"):
        (tree / name).write_text("x\n")
    (tree / ".git").mkdir()
    (tree / ".git" / "HEAD").write_text("x\n")
    assert detect_kind(str(tree))[0] == "bom-dir"


def test_the_marker_lists_of_the_project_walk_count_as_source_markers(tmp_path):
    """Every marker the per-type project walk knows makes a tree with a
    root bom.json a source tree, so the two lists cannot drift apart."""
    from depscan.lib.projects import PROJECT_TYPE_MARKERS

    for index, markers in enumerate(PROJECT_TYPE_MARKERS.values()):
        for position, marker in enumerate(markers):
            name = marker.replace("*", "sample")
            tree = tmp_path / f"t{index}-{position}"
            tree.mkdir()
            _write_bom(tree / "bom.json")
            (tree / name).write_text("x\n")
            assert detect_kind(str(tree))[0] == "source", name


def test_a_root_with_only_dependency_directories_is_a_source_tree(tmp_path):
    for name in ("node_modules", ".venv", "venv"):
        tree = tmp_path / name.strip(".")
        (tree / name).mkdir(parents=True)
        _write_bom(tree / "bom.json")
        assert detect_kind(str(tree))[0] == "source", name


def test_a_symlink_to_a_source_directory_is_followed_once_and_loops_end(tmp_path):
    sources = tmp_path / "elsewhere"
    sources.mkdir()
    (sources / "lib.rs").write_text("fn main() {}\n")
    tree = tmp_path / "proj"
    tree.mkdir()
    _write_bom(tree / "bom.json")
    try:
        (tree / "src").symlink_to(sources, target_is_directory=True)
    except OSError:
        pytest.skip("this account cannot create symbolic links")
    assert detect_kind(str(tree))[0] == "source"
    loop = tmp_path / "loop"
    loop.mkdir()
    _write_bom(loop / "bom.json")
    (loop / "back").symlink_to(loop, target_is_directory=True)
    assert detect_kind(str(loop))[0] == "bom-dir"


def test_a_directory_of_boms_with_reports_and_hidden_data_stays_a_bom_directory(tmp_path):
    """The positive control of the marker tests: a BOM directory with the
    files a scan writes beside it, and hidden directories, is still one."""
    tree = tmp_path / "boms"
    tree.mkdir()
    _write_bom(tree / "bom.json")
    for name in ("depscan.report.html", "depscan.console.txt", "scan.log", "notes.md"):
        (tree / name).write_text("x\n")
    (tree / ".git").mkdir()
    (tree / ".git" / "config.py").write_text("x\n")
    assert detect_kind(str(tree))[0] == "bom-dir"


def test_the_source_walk_is_bounded_by_entries_and_depth(tmp_path, monkeypatch):
    """A tree past the entry or depth bound is read as a project tree
    without being walked to the end; below the bound the same layout is a
    BOM directory."""
    from depscan.commands import targets

    wide = tmp_path / "wide"
    wide.mkdir()
    _write_bom(wide / "bom.json")
    for index in range(30):
        (wide / f"notes-{index}.md").write_text("x\n")
    deep = tmp_path / "deep"
    level = deep
    for index in range(5):
        level = level / f"d{index}"
    level.mkdir(parents=True)
    _write_bom(deep / "bom.json")
    assert detect_kind(str(wide))[0] == "bom-dir"
    assert detect_kind(str(deep))[0] == "bom-dir"
    monkeypatch.setattr(targets, "_SOURCE_WALK_MAX_ENTRIES", 10)
    monkeypatch.setattr(targets, "_SOURCE_WALK_MAX_DEPTH", 3)
    assert detect_kind(str(wide))[0] == "source"
    assert detect_kind(str(deep))[0] == "source"


def test_the_written_back_bom_directory_stays_a_bom_directory(tmp_path):
    """A BOM directory a scan reused as its reports directory carries the
    manifest, the findings, the VDR, the console and the HTML beside the
    BOMs; none of that is source content, so the directory still detects
    and loads as BOMs."""
    bom_dir = tmp_path / "boms"
    bom_dir.mkdir()
    _write_bom(bom_dir / "bom.json")
    (bom_dir / "depscan.manifest.json").write_text("{}")
    (bom_dir / "depscan.findings.json").write_text("{}")
    _write_bom(bom_dir / "depscan-universal.vdr.json")
    (bom_dir / "depscan-universal.slices.json").write_text("[]")
    (bom_dir / "depscan.html").write_text("<html></html>")
    (bom_dir / "depscan.txt").write_text("console")
    (bom_dir / "scan.log").write_text("log")
    kind, _reason = detect_kind(str(bom_dir))
    assert kind == "bom-dir"


def test_target_resolution_makes_an_explicit_type_a_source_target(tmp_path):
    """The scan verb resolves a directory with an explicit -t c as a source
    target, so the source analysis runs instead of the BOM inventory."""
    from depscan.commands.scan import _resolve_targets

    bom_dir = tmp_path / "boms"
    bom_dir.mkdir()
    _write_bom(bom_dir / "bom.json")
    args = Namespace(
        offline=False,
        profile=None,
        target_kind=None,
        targets=[str(bom_dir)],
        project_type=["c"],
    )
    entries, refusal = _resolve_targets(args)
    assert entries is not None
    _target, kind, _message = entries[0]
    assert kind == "source"


def test_target_resolution_keeps_a_bom_directory_for_an_explicit_bom_type(tmp_path):
    """``-t bom`` through the scan verb's own resolution keeps a tree that
    also holds sources a BOM directory."""
    from depscan.commands.scan import _resolve_targets

    tree = tmp_path / "lifecycle"
    tree.mkdir()
    (tree / "main.go").write_text("package main\n")
    _write_bom(tree / "bom.json")
    base = dict(offline=False, profile=None, target_kind=None, targets=[str(tree)])
    entries, _refusal = _resolve_targets(Namespace(project_type=["bom"], **base))
    assert entries is not None
    assert entries[0][1] == "bom-dir"
    entries, _refusal = _resolve_targets(Namespace(**base))
    assert entries is not None
    assert entries[0][1] == "source"


@pytest.mark.parametrize("target", ["./missing", "/no/such/dir", "~/app", "Team/App"])
def test_a_missing_path_is_never_an_image_reference(target):
    """Strings that are spelled as paths or break the reference grammar stay
    source targets, so a typo is refused instead of pulled as an image."""
    assert detect_kind(target)[0] == "source"


def test_a_url_to_an_archive_is_refused_with_its_reason(scan_stubs, monkeypatch, caplog, tmp_path):
    """dep-scan does not download archives; the refusal says so."""
    with caplog.at_level(logging.ERROR, logger=LOG.name):
        code = run_main(
            monkeypatch,
            ["scan", "https://example.com/app.tar", "--reports-dir", str(tmp_path / "r")],
        )
    assert code == 1
    assert "does not download" in " ".join(r.getMessage() for r in caplog.records)
    assert scan_stubs["matching"] == []


def _directory_named(parent, name):
    """A directory whose relative path spells an image reference shape.

    The registry/name shapes need their parent directories created too, and
    path separators follow the platform.
    """
    path = parent.joinpath(*name.split("/"))
    path.mkdir(parents=True)
    return path


@pytest.mark.parametrize(
    ("reference_shape", "make_path"),
    [
        # A tag-shaped name cannot exist as a Windows path (a colon is not a
        # legal path character there), so the nested registry/name shape is
        # the ambiguous case every platform can create.
        pytest.param(
            "app:latest",
            lambda p: _directory_named(p, "app:latest"),
            marks=pytest.mark.skipif(
                sys.platform == "win32", reason="a colon cannot appear in a Windows path name"
            ),
        ),
        ("shiftleft/scan-slim", lambda p: _directory_named(p, "shiftleft/scan-slim")),
    ],
)
def test_an_image_reference_that_is_an_existing_path_is_the_path(
    scan_stubs, monkeypatch, caplog, tmp_path, reference_shape, make_path
):
    """A path named like an image reference scans as the path it is."""
    weird = make_path(tmp_path)
    (weird / "main.py").write_text("pass\n")
    reports = tmp_path / "reports"
    with caplog.at_level(logging.DEBUG, logger=LOG.name):
        code = run_main(
            monkeypatch,
            [
                "scan",
                str(weird),
                "--reports-dir",
                str(reports),
                "--no-banner",
                "--bom-engine",
                "CdxgenGenerator",
            ],
        )
    assert code == 0
    # The detection chose the path kind, not the container reference, and
    # said so in its per-target log line; the scan ran as a source scan.
    lines = [record.getMessage() for record in caplog.records]
    assert any("kind source" in line and str(weird) in line for line in lines), lines
    assert not any("kind container" in line for line in lines)
    # Positive control: the scan really ran.
    assert scan_stubs["matching"], "the matching stage never ran"


def test_detection_logs_the_kind_and_reason_for_each_target(
    scan_stubs, monkeypatch, caplog, tmp_path
):
    """The detected kind and its reason are a debug line: the manifest's
    inputs record the target, and the console stays quiet about it."""
    bom = _write_bom(tmp_path / "given.cdx.json")
    with caplog.at_level(logging.DEBUG, logger=LOG.name):
        code = run_main(
            monkeypatch, ["scan", bom, "--reports-dir", str(tmp_path / "reports"), "--no-banner"]
        )
    assert code == 0
    detected = [
        record
        for record in caplog.records
        if bom in record.getMessage()
        and "kind bom" in record.getMessage()
        and "JSON document is CycloneDX" in record.getMessage()
    ]
    assert [record.levelname for record in detected] == ["DEBUG"], caplog.text


# ---------------------------------------------------------------------------
# refusals
# ---------------------------------------------------------------------------


def test_an_ipa_file_is_refused_with_the_mobile_reason(scan_stubs, monkeypatch, caplog, tmp_path):
    ipa = tmp_path / "app.ipa"
    ipa.write_text("an ios archive")
    with caplog.at_level(logging.ERROR, logger=LOG.name):
        code = run_main(
            monkeypatch,
            ["scan", str(ipa), "--reports-dir", str(tmp_path / "reports"), "--no-banner"],
        )
    assert code == 4
    message = " ".join(record.getMessage() for record in caplog.records)
    assert "iOS app" in message
    assert "mobile" in message
    assert "not implemented" in message


def test_target_kind_ios_is_refused(scan_stubs, monkeypatch, caplog, tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    with caplog.at_level(logging.ERROR, logger=LOG.name):
        code = run_main(
            monkeypatch,
            ["scan", str(src), "--target-kind", "ios", "--reports-dir", str(tmp_path / "reports")],
        )
    assert code == 4
    assert "mobile" in " ".join(record.getMessage() for record in caplog.records)


def test_target_kind_firmware_is_refused(scan_stubs, monkeypatch, caplog, tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    with caplog.at_level(logging.ERROR, logger=LOG.name):
        code = run_main(
            monkeypatch,
            [
                "scan",
                str(src),
                "--target-kind",
                "firmware",
                "--reports-dir",
                str(tmp_path / "reports"),
            ],
        )
    assert code == 4
    message = " ".join(record.getMessage() for record in caplog.records).lower()
    assert "firmware" in message
    assert "no inventory path" in message


@pytest.mark.parametrize("kind,fragment", [("firmware", "no inventory path"), ("ios", "mobile")])
def test_a_forced_kind_without_an_inventory_path_is_refused_without_targets(
    scan_stubs, monkeypatch, caplog, tmp_path, kind, fragment
):
    """--target-kind naming a kind this version cannot scan refuses the run
    before any target handling, also when no target was given: without this
    the current directory would be scanned instead."""
    monkeypatch.chdir(tmp_path)
    with caplog.at_level(logging.ERROR, logger=LOG.name):
        code = run_main(monkeypatch, ["scan", "--target-kind", kind])
    assert code == 4
    message = " ".join(record.getMessage() for record in caplog.records).lower()
    assert kind in message
    assert fragment in message
    # Nothing was scanned: no reports directory, no matching, no detection.
    assert not (tmp_path / "reports").exists(), "the refusal must not scan anything"
    assert scan_stubs["matching"] == []
    assert not any("kind" in record.getMessage() for record in caplog.records)


def test_a_missing_source_target_exits_one(scan_stubs, monkeypatch, caplog, tmp_path):
    """A target that is not an existing path and no reference is a source
    target; a nonexistent one is refused with exit 1."""
    monkeypatch.chdir(tmp_path)
    reports = tmp_path / "reports"
    with caplog.at_level(logging.ERROR, logger=LOG.name):
        code = run_main(
            monkeypatch,
            ["scan", "no-such-project", "--reports-dir", str(reports)],
        )
    assert code == 1
    assert "no-such-project" in " ".join(record.getMessage() for record in caplog.records)
    assert not reports.exists(), "no reports directory is written for a refused target"


def test_target_kind_bom_on_a_directory_is_refused_like_the_internal_validation(
    scan_stubs, monkeypatch, caplog, tmp_path
):
    """--target-kind bom on a directory reaches the internal --bom validation,
    which refuses a directory with exit 1."""
    not_a_bom_dir = tmp_path / "plain"
    not_a_bom_dir.mkdir()
    (not_a_bom_dir / "readme.txt").write_text("no json here")
    with caplog.at_level(logging.ERROR, logger=LOG.name):
        code = run_main(
            monkeypatch,
            [
                "scan",
                str(not_a_bom_dir),
                "--target-kind",
                "bom",
                "--reports-dir",
                str(tmp_path / "reports"),
                "--no-banner",
            ],
        )
    assert code == 1
    message = " ".join(record.getMessage() for record in caplog.records)
    assert "is not a file" in message
    assert "--bom-dir" in message


# ---------------------------------------------------------------------------
# the capability gate
# ---------------------------------------------------------------------------


def test_an_explicit_reachability_check_with_cdxgen_hidden_runs_for_a_bom_file(
    scan_stubs, fake_tools, monkeypatch, tmp_path
):
    """A BOM file target never invokes cdxgen, so naming reachability
    explicitly runs the scan and records reachability not assessed with the
    doctor's reason, the same as the default checks do."""
    fake_tools["remove"]("cdxgen")
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        [
            "scan",
            bom,
            "--checks",
            "vulnerabilities,reachability",
            "--reports-dir",
            str(reports),
            "--no-banner",
        ],
    )
    assert code == 0
    assert (reports / "depscan.manifest.json").is_file()
    # Positive control: the scan really ran.
    assert scan_stubs["matching"], "the matching stage never ran"
    manifest = _manifest_of(reports)
    enrichment = next(stage for stage in manifest["stages"] if stage["name"] == "enrichment")
    analyzers = {entry["name"]: entry for entry in enrichment["analyzers"]}
    assert analyzers["atom"]["status"] == "not-assessed"
    assert "cdxgen" in analyzers["atom"]["reason"]


def test_an_explicit_reachability_check_with_cdxgen_hidden_runs_for_a_bom_directory(
    scan_stubs, fake_tools, monkeypatch, tmp_path
):
    """The same for a BOM directory: the slices it needs sit beside the
    inventory, so cdxgen being absent cannot refuse the scan."""
    fake_tools["remove"]("cdxgen")
    bom_dir = tmp_path / "boms"
    bom_dir.mkdir()
    _write_bom(bom_dir / "one.cdx.json")
    _write_bom(bom_dir / "two.cdx.json", name="two")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        [
            "scan",
            str(bom_dir),
            "--checks",
            "vulnerabilities,reachability",
            "--reports-dir",
            str(reports),
            "--no-banner",
        ],
    )
    assert code == 0
    assert (reports / "depscan.manifest.json").is_file()
    # Positive control: the scan really ran.
    assert scan_stubs["matching"], "the matching stage never ran"
    manifest = _manifest_of(reports)
    enrichment = next(stage for stage in manifest["stages"] if stage["name"] == "enrichment")
    analyzers = {entry["name"]: entry for entry in enrichment["analyzers"]}
    assert analyzers["atom"]["status"] == "not-assessed"
    assert "cdxgen" in analyzers["atom"]["reason"]


def test_the_default_checks_are_never_gated(scan_stubs, fake_tools, monkeypatch, tmp_path):
    """Without --checks the same scan runs to exit 0, and reachability is
    recorded not assessed with the doctor's reason, as before."""
    fake_tools["remove"]("cdxgen")
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    code = run_main(monkeypatch, ["scan", bom, "--reports-dir", str(reports), "--no-banner"])
    assert code == 0
    assert (reports / "depscan.manifest.json").is_file()
    # Positive control: the scan really ran.
    assert scan_stubs["matching"], "the matching stage never ran"
    manifest = _manifest_of(reports)
    enrichment = next(stage for stage in manifest["stages"] if stage["name"] == "enrichment")
    analyzers = {entry["name"]: entry for entry in enrichment["analyzers"]}
    assert analyzers["atom"]["status"] == "not-assessed"
    assert "cdxgen" in analyzers["atom"]["reason"]


def test_checks_all_with_cdxgen_hidden_records_the_unavailable_checks(
    scan_stubs, fake_tools, monkeypatch, tmp_path, no_license_env
):
    """--checks all enables what can run, records the rest not assessed with
    the doctor's reason, and turns reachability off for a source target,
    which needs cdxgen to produce the slices."""
    fake_tools["remove"]("cdxgen")
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text("import requests\n")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        [
            "scan",
            str(src),
            "-t",
            "python",
            "--bom-engine",
            "CdxgenGenerator",
            "--checks",
            "all",
            "--reports-dir",
            str(reports),
            "--no-banner",
        ],
    )
    assert code == 0
    assert (reports / "depscan.manifest.json").is_file()
    manifest = _manifest_of(reports)
    stages = {stage["name"]: stage for stage in manifest["stages"]}
    assert stages["check-reachability"]["status"] == "not-assessed"
    assert "cdxgen" in stages["check-reachability"]["reason"]
    assert stages["check-reachability"]["capabilities"] == ["reachability"]
    # Reachability is off for the run.
    assert manifest["options"]["reachability_analyzer"] == "off"
    # The not-implemented checks are named too, never silently absent.
    assert "check-memory-safety" in stages


def test_checks_all_with_cdxgen_hidden_keeps_reachability_for_a_bom_file(
    scan_stubs, fake_tools, monkeypatch, tmp_path, no_license_env
):
    """The all expansion agrees with the gate: a BOM file never runs cdxgen,
    so a missing cdxgen does not turn reachability off. The enrichment stage
    runs and reads whatever slices sit beside the BOM, here none, so the
    atom analyzer is recorded as not assessed."""
    fake_tools["remove"]("cdxgen")
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        ["scan", bom, "--checks", "all", "--reports-dir", str(reports), "--no-banner"],
    )
    assert code == 0
    assert scan_stubs["matching"], "the matching stage never ran"
    manifest = _manifest_of(reports)
    stages = {stage["name"]: stage for stage in manifest["stages"]}
    assert "check-reachability" not in stages
    assert manifest["options"]["reachability_analyzer"] != "off"
    assert stages["enrichment"]["status"] != "skipped"
    analyzers = {entry["name"]: entry for entry in stages["enrichment"]["analyzers"]}
    assert analyzers["atom"]["status"] == "not-assessed"
    # The capabilities that need nothing from cdxgen keep their own reasons.
    assert "check-memory-safety" in stages


# ---------------------------------------------------------------------------
# the license check on targets whose types never carry it
# ---------------------------------------------------------------------------


def _licensed_packages(monkeypatch):
    """Point the package loader at one package with a conditional license."""
    monkeypatch.setattr(
        pipeline,
        "get_pkg_list",
        lambda f: (
            [
                {
                    "purl": "pkg:pypi/requests@2.32.1",
                    "name": "requests",
                    "version": "2.32.1",
                    "licenses": ["CC-BY-NC-4.0"],
                }
            ],
            [],
        ),
    )


def test_the_license_check_runs_the_license_analysis_for_a_bom_target(
    scan_stubs, monkeypatch, tmp_path, no_license_env
):
    """--checks license turns the license analysis on for a BOM target too,
    where the detected type is always ``bom`` and never carries the license
    pseudo type."""
    _licensed_packages(monkeypatch)
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        ["scan", bom, "--checks", "license", "--reports-dir", str(reports), "--no-banner"],
    )
    assert code == 0
    manifest = _manifest_of(reports)
    stages = {stage["name"]: stage for stage in manifest["stages"]}
    assert stages["licenses"]["status"] == "completed", (
        f"the licenses stage was {stages['licenses']['status']}"
    )
    # Positive control: the analysis looked the package's license up and
    # wrote the license report.
    assert (reports / "analysis" / "license" / "bom" / "root" / "license-bom.json").is_file()
    assert os.environ.get("FETCH_LICENSE") == "true"


def test_profile_research_runs_the_license_analysis_for_a_bom_target(
    scan_stubs, fake_tools, monkeypatch, tmp_path, no_license_env
):
    """The research profile names the license check, so a BOM target gets the
    license analysis the same way."""
    _licensed_packages(monkeypatch)
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        ["scan", bom, "--profile", "research", "--reports-dir", str(reports), "--no-banner"],
    )
    assert code == 0
    manifest = _manifest_of(reports)
    stages = {stage["name"]: stage for stage in manifest["stages"]}
    assert stages["licenses"]["status"] == "completed", (
        f"the licenses stage was {stages['licenses']['status']}"
    )
    assert (reports / "analysis" / "license" / "bom" / "root" / "license-bom.json").is_file()


# ---------------------------------------------------------------------------
# checks named alongside the all expansion
# ---------------------------------------------------------------------------


def test_checks_all_probes_the_tools_once(scan_stubs, fake_tools, monkeypatch, tmp_path):
    """The rule table check before the gate reads only the options, so a
    --checks all scan collects one doctor report, not one per resolution."""
    calls = []
    real_doctor = doctor_mod.doctor

    def counting_doctor():
        calls.append(1)
        return real_doctor()

    monkeypatch.setattr(doctor_mod, "doctor", counting_doctor)
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        ["scan", bom, "--checks", "all", "--reports-dir", str(reports), "--no-banner"],
    )
    assert code == 0
    # Positive control: the scan ran.
    assert scan_stubs["matching"], "the matching stage never ran"
    assert len(calls) == 1


@pytest.mark.parametrize(
    ("kinds", "skipped"),
    [
        (["bom"], True),
        (["bom-dir", "bom"], True),
        (["bom", "source"], False),
        (["image"], False),
        ([], False),
    ],
)
def test_only_inventory_targets_skip_the_bom_producer_requirements(kinds, skipped):
    from depscan.commands.scan import _inventory_skip_requirements

    result = _inventory_skip_requirements(kinds)
    assert result == (doctor_mod.BOM_PRODUCER_REQUIREMENTS if skipped else ())


def test_checks_named_alongside_all_run_for_a_bom_inventory(
    scan_stubs, fake_tools, monkeypatch, tmp_path
):
    """A check named next to all is gated like a directly named check, and a
    BOM directory never invokes cdxgen: with cdxgen hidden, all,reachability
    runs with reachability on, and the atom analyzer, which found no slices
    beside the BOMs, is recorded as not assessed."""
    fake_tools["remove"]("cdxgen")
    bom_dir = tmp_path / "boms"
    bom_dir.mkdir()
    _write_bom(bom_dir / "one.cdx.json")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        [
            "scan",
            str(bom_dir),
            "--checks",
            "all,reachability",
            "--reports-dir",
            str(reports),
            "--no-banner",
        ],
    )
    assert code == 0
    manifest = _manifest_of(reports)
    stages = {stage["name"]: stage for stage in manifest["stages"]}
    assert "check-reachability" not in stages
    analyzers = {entry["name"]: entry for entry in stages["enrichment"]["analyzers"]}
    assert analyzers["atom"]["status"] == "not-assessed"
    # Positive control: the scan ran and matched the BOM's packages.
    assert scan_stubs["matching"], "the matching stage never ran"


def test_checks_named_alongside_all_still_gate_a_capability_no_inventory_lifts(
    scan_stubs, fake_tools, monkeypatch, caplog, tmp_path
):
    """The inventory exception covers only the tools that produce BOMs. A
    named check whose capability stays unavailable for a BOM directory, such
    as memory-safety with atom off the path, still refuses the run."""
    fake_tools["remove"]("cdxgen")
    bom_dir = tmp_path / "boms"
    bom_dir.mkdir()
    _write_bom(bom_dir / "one.cdx.json")
    reports = tmp_path / "reports"
    with caplog.at_level(logging.ERROR, logger=LOG.name):
        code = run_main(
            monkeypatch,
            [
                "scan",
                str(bom_dir),
                "--checks",
                "all,memory-safety",
                "--reports-dir",
                str(reports),
                "--no-banner",
            ],
        )
    assert code == 4
    message = " ".join(record.getMessage() for record in caplog.records)
    assert "memory-safety check cannot run on this machine" in message
    assert "tool:atom" in message
    assert not reports.exists(), "the gate must not create the reports directory"
    # Positive control of the hidden-tool stub: the scan never ran.
    assert scan_stubs["matching"] == []


def test_checks_all_plus_a_neutral_check_still_runs(
    scan_stubs, fake_tools, monkeypatch, tmp_path, no_license_env
):
    """all,license runs with cdxgen hidden: the expansion keeps reachability
    for the BOM target, which never needs cdxgen, and the named license check
    needs nothing."""
    fake_tools["remove"]("cdxgen")
    _licensed_packages(monkeypatch)
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        ["scan", bom, "--checks", "all,license", "--reports-dir", str(reports), "--no-banner"],
    )
    assert code == 0
    manifest = _manifest_of(reports)
    stages = {stage["name"]: stage for stage in manifest["stages"]}
    assert "check-reachability" not in stages
    assert stages["enrichment"]["status"] != "skipped"
    # The named check really ran.
    assert stages["licenses"]["status"] == "completed"
    assert (reports / "analysis" / "license" / "bom" / "root" / "license-bom.json").is_file()
    # Positive control: the scan itself ran.
    assert scan_stubs["matching"], "the matching stage never ran"


# ---------------------------------------------------------------------------
# the json format
# ---------------------------------------------------------------------------


def test_json_format_prints_one_document_and_nothing_else(
    scan_stubs, monkeypatch, capfd, tmp_path
):
    """In json mode stdout carries exactly one JSON document, the ``scans``
    object with one entry; the banner, tables and logs move to stderr."""
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    saved_console_file = console.file
    code = run_main(
        monkeypatch,
        ["scan", bom, "--reports-dir", str(reports), "--format", "json"],
    )
    assert code == 0
    # The stdout console was pointed at stderr for the duration and restored.
    assert console.file is saved_console_file
    captured = capfd.readouterr()
    # Parsing the whole of stdout proves nothing else reached it.
    document = json.loads(captured.out)
    assert list(document) == ["scans"]
    assert len(document["scans"]) == 1
    entry = document["scans"][0]
    assert set(entry) == {"target", "kind", "scanDir", "manifest", "findings", "expectations"}
    assert entry["target"] == json_path(bom)
    assert entry["kind"] == "bom"
    assert entry["scanDir"] == str(reports).replace(os.sep, "/")
    assert entry["manifest"]["layoutVersion"] == scan_directory.LAYOUT_VERSION
    assert len(entry["findings"]) == 1
    # Positive control: the scan ran, rendering on the moved console.
    assert scan_stubs["matching"], "the matching stage never ran"


def test_json_format_scanDir_is_absolute_with_slashes(scan_stubs, monkeypatch, capfd, tmp_path):
    """A relative --reports-dir still names an absolute, slash-separated
    scanDir, the root the manifest and the findings' relative paths hang from."""
    monkeypatch.chdir(tmp_path)
    bom = _write_bom(tmp_path / "given.cdx.json")
    code = run_main(monkeypatch, ["scan", bom, "--reports-dir", "reports", "--format", "json"])
    assert code == 0
    entry = json.loads(capfd.readouterr().out)["scans"][0]
    assert entry["scanDir"] == os.path.join(os.getcwd(), "reports").replace(os.sep, "/")
    assert "\\" not in entry["scanDir"]
    assert Path(entry["scanDir"]).is_absolute() and Path(entry["scanDir"]).is_dir()


def test_json_format_with_two_targets_prints_one_object(scan_stubs, monkeypatch, capfd, tmp_path):
    first = _write_bom(tmp_path / "first.cdx.json", name="first")
    second = _write_bom(tmp_path / "second.cdx.json", name="second")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        [
            "scan",
            first,
            second,
            "--reports-dir",
            str(reports),
            "--format",
            "json",
            "--no-banner",
        ],
    )
    assert code == 0
    document = json.loads(capfd.readouterr().out)
    assert list(document) == ["scans"]
    entries = document["scans"]
    assert len(entries) == 2
    assert [entry["target"] for entry in entries] == [json_path(first), json_path(second)]
    assert [entry["kind"] for entry in entries] == ["bom", "bom"]
    assert [entry["scanDir"] for entry in entries] == [
        str(reports / "1-first.cdx.json").replace(os.sep, "/"),
        str(reports / "2-second.cdx.json").replace(os.sep, "/"),
    ]
    for entry in entries:
        assert set(entry) == {"target", "kind", "scanDir", "manifest", "findings", "expectations"}
        assert Path(entry["scanDir"]).is_dir(), "each target writes its own directory"
    # Positive control: two scans ran, one per target.
    assert len(scan_stubs["matching"]) == 2


def test_json_format_keeps_stray_stdout_writes_off_stdout(
    scan_stubs, monkeypatch, capfd, tmp_path
):
    """A library that prints its progress straight to stdout, as the vdb
    download does, must not pollute the one JSON document: in json mode the
    process stdout itself is redirected for the duration of the scans."""

    def noisy_database_guard():
        scan_stubs["database"].append("printed")
        print("vdb download progress: 42%")

    monkeypatch.setattr(vdb_setup, "ensure_vdb_usable", noisy_database_guard)
    bom = _write_bom(tmp_path / "given.cdx.json")
    code = run_main(
        monkeypatch,
        ["scan", bom, "--reports-dir", str(tmp_path / "reports"), "--format", "json"],
    )
    assert code == 0
    # Positive control: the noisy stub really ran, inside the scan.
    assert scan_stubs["database"] == ["printed"]
    captured = capfd.readouterr()
    document = json.loads(captured.out)
    assert document["scans"][0]["manifest"]["layoutVersion"] == scan_directory.LAYOUT_VERSION
    assert "vdb download progress" not in captured.out
    assert "vdb download progress" in captured.err


def test_json_format_follows_the_number_of_targets_given(scan_stubs, monkeypatch, capfd, tmp_path):
    """The ``scans`` array carries one entry per given target whatever
    happened to it: the refused one carries its target, no kind and the
    refusal reason instead of being silently dropped."""
    monkeypatch.chdir(tmp_path)
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        [
            "scan",
            bom,
            "no-such-project",
            "--reports-dir",
            str(reports),
            "--format",
            "json",
            "--no-banner",
        ],
    )
    assert code == 1
    entries = json.loads(capfd.readouterr().out)["scans"]
    assert len(entries) == 2
    assert set(entries[0]) == {"target", "kind", "scanDir", "manifest", "findings", "expectations"}
    assert set(entries[1]) == {"target", "kind", "error"}
    assert entries[1]["target"] == json_path(tmp_path / "no-such-project")
    assert entries[1]["kind"] is None
    assert "does not exist" in entries[1]["error"]
    # Positive control: exactly one scan ran, for the existing target.
    assert len(scan_stubs["matching"]) == 1


def test_a_single_refused_target_prints_the_scans_object(scan_stubs, monkeypatch, capfd, tmp_path):
    """A lone target that does not exist refuses with the same object shape:
    one entry, the refusal reason, exit 1."""
    monkeypatch.chdir(tmp_path)
    code = run_main(
        monkeypatch,
        [
            "scan",
            "no-such-project",
            "--reports-dir",
            str(tmp_path / "reports"),
            "--format",
            "json",
        ],
    )
    assert code == 1
    captured = capfd.readouterr()
    document = json.loads(captured.out)
    assert list(document) == ["scans"]
    entry = document["scans"][0]
    assert set(entry) == {"target", "kind", "error"}
    assert entry["target"] == json_path(tmp_path / "no-such-project")
    assert entry["kind"] is None
    assert "does not exist" in entry["error"]
    assert not (tmp_path / "reports").exists(), "a refused target scans nothing"
    assert scan_stubs["matching"] == []


def test_json_format_zero_targets_scans_the_current_directory(
    scan_stubs, monkeypatch, capfd, tmp_path
):
    """Zero targets is one entry for the current directory, with the scan's
    own kind for it."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("DEPSCAN_SOURCE_DIR_IMAGE", raising=False)
    (tmp_path / "app.py").write_text("import requests\n")
    # The engine pin keeps the stubbed local cdxgen path; auto would pick the
    # image based generator on a machine with docker.
    code = run_main(monkeypatch, ["scan", "--bom-engine", "CdxgenGenerator", "--format", "json"])
    assert code == 0
    document = json.loads(capfd.readouterr().out)
    assert list(document) == ["scans"]
    entry = document["scans"][0]
    assert entry["target"] == os.getcwd().replace(os.sep, "/")
    assert entry["kind"] == "source"
    assert set(entry) == {"target", "kind", "scanDir", "manifest", "findings", "expectations"}
    # Positive control: the scan ran against the current directory.
    assert scan_stubs["matching"], "the matching stage never ran"


# ---------------------------------------------------------------------------
# the json error documents of a refusal that stops the verb
# ---------------------------------------------------------------------------


def test_json_format_unknown_check_prints_the_error_document(monkeypatch, capfd):
    code = run_main(monkeypatch, ["scan", ".", "--checks", "bogus", "--format", "json"])
    assert code == 2
    captured = capfd.readouterr()
    document = json.loads(captured.out)
    assert document["error"]["exitCode"] == 2
    assert document["error"]["verb"] == "scan"
    assert "unknown check bogus" in document["error"]["message"]
    assert document["error"]["details"] == {"unknownChecks": ["bogus"]}
    # The same message goes to stderr as text.
    assert "unknown check bogus" in captured.err


def test_json_format_refused_firmware_kind_prints_the_error_document(
    scan_stubs, monkeypatch, capfd, tmp_path
):
    src = tmp_path / "src"
    src.mkdir()
    code = run_main(
        monkeypatch,
        [
            "scan",
            str(src),
            "--target-kind",
            "firmware",
            "--reports-dir",
            str(tmp_path / "reports"),
            "--format",
            "json",
        ],
    )
    assert code == 4
    captured = capfd.readouterr()
    document = json.loads(captured.out)
    assert document["error"]["exitCode"] == 4
    assert document["error"]["verb"] == "scan"
    assert "no inventory path" in document["error"]["message"]
    assert document["error"]["details"] == {
        "capability": None,
        "reason": "Firmware targets have no inventory path in this version.",
    }
    assert "no inventory path" in captured.err
    assert not (tmp_path / "reports").exists(), "the refusal must not scan anything"
    assert scan_stubs["matching"] == []


def test_json_format_refused_ios_kind_names_the_mobile_capability(
    scan_stubs, monkeypatch, capfd, tmp_path
):
    src = tmp_path / "src"
    src.mkdir()
    code = run_main(
        monkeypatch,
        [
            "scan",
            str(src),
            "--target-kind",
            "ios",
            "--reports-dir",
            str(tmp_path / "reports"),
            "--format",
            "json",
        ],
    )
    assert code == 4
    document = json.loads(capfd.readouterr().out)
    details = document["error"]["details"]
    assert details["capability"] == "mobile"
    assert "not implemented" in details["reason"]
    assert "mobile" in document["error"]["message"]


def test_json_format_gated_check_prints_the_error_document(
    scan_stubs, fake_tools, monkeypatch, capfd, tmp_path
):
    """A named check whose capability cannot run stops the verb with the
    error document: the capability and the doctor's reason in details. A
    source target keeps the refusal, because such a scan needs cdxgen to
    produce the slices at all."""
    fake_tools["remove"]("cdxgen")
    src = tmp_path / "src"
    src.mkdir()
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        [
            "scan",
            str(src),
            "--checks",
            "vulnerabilities,reachability",
            "--reports-dir",
            str(reports),
            "--no-banner",
            "--format",
            "json",
        ],
    )
    assert code == 4
    captured = capfd.readouterr()
    document = json.loads(captured.out)
    assert document["error"]["exitCode"] == 4
    assert document["error"]["verb"] == "scan"
    assert "cannot run on this machine" in document["error"]["message"]
    assert document["error"]["details"]["capability"] == "reachability"
    assert "cdxgen" in document["error"]["details"]["reason"]
    assert "cannot run on this machine" in captured.err
    assert not reports.exists(), "the gate must not create the reports directory"
    # Positive control of the hidden-tool stub: the scan never ran.
    assert scan_stubs["matching"] == []


# ---------------------------------------------------------------------------
# an error that is not the expected one
# ---------------------------------------------------------------------------


def test_json_format_crashed_scan_prints_the_failed_entry(
    scan_stubs, monkeypatch, capfd, caplog, tmp_path
):
    """A scan that stops with an error api.scan does not translate keeps the
    contract: the target's failed entry in the scans object, exit 1, the
    message and its traceback on stderr."""
    monkeypatch.setattr(api, "scan", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    with caplog.at_level(logging.ERROR, logger=LOG.name):
        code = run_main(
            monkeypatch,
            ["scan", bom, "--reports-dir", str(reports), "--format", "json"],
        )
    assert code == 1
    captured = capfd.readouterr()
    document = json.loads(captured.out)  # the whole of stdout is the one document
    entry = document["scans"][0]
    assert set(entry) == {"target", "kind", "error"}
    assert entry["target"] == json_path(bom)
    assert entry["kind"] is None
    assert entry["error"] == "RuntimeError: boom"
    # The rich log console holds the stream it was built with, so the log
    # line is asserted through caplog, as in the refusal tests.
    messages = " ".join(r.getMessage() for r in caplog.records)
    assert "RuntimeError: boom" in messages
    assert "stopped with an unexpected error" in messages


def test_a_crash_in_the_second_target_keeps_the_scans_object(
    scan_stubs, monkeypatch, capfd, caplog, tmp_path
):
    """A target whose scan crashes becomes its failed entry and the
    remaining targets still run: one entry per given target, exit 1."""
    real_scan = api.scan
    calls = []

    def crashing_second(options, *a, **k):
        calls.append(1)
        if len(calls) == 2:
            raise RuntimeError("boom")
        return real_scan(options, *a, **k)

    monkeypatch.setattr(api, "scan", crashing_second)
    first = _write_bom(tmp_path / "first.cdx.json", name="first")
    second = _write_bom(tmp_path / "second.cdx.json", name="second")
    reports = tmp_path / "reports"
    with caplog.at_level(logging.ERROR, logger=LOG.name):
        code = run_main(
            monkeypatch,
            [
                "scan",
                first,
                second,
                "--reports-dir",
                str(reports),
                "--format",
                "json",
                "--no-banner",
            ],
        )
    assert code == 1
    entries = json.loads(capfd.readouterr().out)["scans"]
    assert len(entries) == 2
    assert set(entries[0]) == {"target", "kind", "scanDir", "manifest", "findings", "expectations"}
    assert entries[0]["target"] == json_path(first)
    assert set(entries[1]) == {"target", "kind", "error"}
    assert entries[1]["target"] == json_path(second)
    assert entries[1]["kind"] is None
    assert entries[1]["error"] == "RuntimeError: boom"
    assert "RuntimeError: boom" in " ".join(r.getMessage() for r in caplog.records)
    # Positive control: the first scan ran to matching, the second crashed.
    assert len(scan_stubs["matching"]) == 1


def test_a_crashed_zero_target_scan_prints_the_failed_entry(
    scan_stubs, monkeypatch, capfd, tmp_path
):
    """The same crash with zero targets: one failed entry for the current
    directory, exit 1, and stdout is still the one scans object."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("DEPSCAN_SOURCE_DIR_IMAGE", raising=False)
    (tmp_path / "app.py").write_text("import requests\n")
    monkeypatch.setattr(api, "scan", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    code = run_main(monkeypatch, ["scan", "--bom-engine", "CdxgenGenerator", "--format", "json"])
    assert code == 1
    entry = json.loads(capfd.readouterr().out)["scans"][0]
    assert set(entry) == {"target", "kind", "error"}
    assert entry["target"] == os.getcwd().replace(os.sep, "/")
    assert entry["kind"] is None
    assert entry["error"] == "RuntimeError: boom"


def test_an_unexpected_verb_error_prints_the_error_document(
    scan_stubs, monkeypatch, capfd, caplog, tmp_path
):
    """An error outside the scans, in the resolution the verb builds, stops
    the verb as a whole: the error document on stdout, exit 1."""
    monkeypatch.setattr(
        checks_table,
        "resolve",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("blew up")),
    )
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    with caplog.at_level(logging.ERROR, logger=LOG.name):
        code = run_main(
            monkeypatch,
            ["scan", bom, "--reports-dir", str(reports), "--format", "json"],
        )
    assert code == 1
    captured = capfd.readouterr()
    document = json.loads(captured.out)
    assert document["error"]["exitCode"] == 1
    assert document["error"]["verb"] == "scan"
    assert document["error"]["message"] == "RuntimeError: blew up"
    assert "RuntimeError: blew up" in " ".join(r.getMessage() for r in caplog.records)
    # The same message on stderr as text, next to the document on stdout.
    assert "RuntimeError: blew up" in captured.err
    assert not reports.exists(), "the verb stopped before any scan"


def test_json_format_zero_targets_reports_a_non_path_source_verbatim(
    scan_stubs, monkeypatch, capfd, tmp_path
):
    """A DEPSCAN_SOURCE_DIR_IMAGE that names no path, as an image reference,
    is reported verbatim instead of being turned into a path never scanned."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DEPSCAN_SOURCE_DIR_IMAGE", "registry.example/app:1.0")
    (tmp_path / "app.py").write_text("import requests\n")
    code = run_main(monkeypatch, ["scan", "--bom-engine", "CdxgenGenerator", "--format", "json"])
    assert code == 0
    entry = json.loads(capfd.readouterr().out)["scans"][0]
    assert entry["target"] == "registry.example/app:1.0"
    assert entry["kind"] == "source"
    assert set(entry) == {"target", "kind", "scanDir", "manifest", "findings", "expectations"}
    # Positive control: the scan ran against the configured source.
    assert scan_stubs["matching"], "the matching stage never ran"


def test_text_format_leaves_the_scan_tables_on_stdout(
    scan_stubs, monkeypatch, capfd, tmp_path, no_license_env
):
    """Text mode keeps the rendered tables on stdout, logs on stderr."""
    monkeypatch.setenv("FETCH_LICENSE", "true")
    monkeypatch.setattr(
        pipeline,
        "get_pkg_list",
        lambda f: (
            [
                {
                    "purl": "pkg:npm/demo@1.0.0",
                    "name": "demo",
                    "version": "1.0.0",
                    # A license that is not OSI approved earns the package a
                    # row in the license table printed on stdout.
                    "licenses": ["CC-BY-NC-4.0"],
                }
            ],
            [],
        ),
    )
    bom = _write_bom(tmp_path / "given.cdx.json")
    code = run_main(
        monkeypatch, ["scan", bom, "--reports-dir", str(tmp_path / "reports"), "--no-banner"]
    )
    assert code == 0
    # Positive control: the matching stage ran, so the scan was real.
    assert scan_stubs["matching"], "the matching stage never ran"
    captured = capfd.readouterr()
    assert "CC-BY-NC-4.0" in captured.out
    assert "CC-BY-NC-4.0" not in captured.err


# ---------------------------------------------------------------------------
# profiles
# ---------------------------------------------------------------------------


def test_profile_quick_turns_reachability_off_and_an_explicit_analyzer_wins(
    scan_stubs, monkeypatch, tmp_path
):
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        ["scan", bom, "--profile", "quick", "--reports-dir", str(reports), "--no-banner"],
    )
    assert code == 0
    stages = {stage["name"]: stage for stage in _manifest_of(reports)["stages"]}
    assert _manifest_of(reports)["options"]["reachability_analyzer"] == "off"
    assert stages["enrichment"]["status"] == "skipped"

    overridden = tmp_path / "overridden"
    code = run_main(
        monkeypatch,
        [
            "scan",
            bom,
            "--profile",
            "quick",
            "--reachability-analyzer",
            "FrameworkReachability",
            "--reports-dir",
            str(overridden),
            "--no-banner",
        ],
    )
    assert code == 0
    manifest = _manifest_of(overridden)
    assert manifest["options"]["reachability_analyzer"] == "FrameworkReachability"
    # The explicit option kept the check on: the enrichment stage ran.
    stages = {stage["name"]: stage for stage in manifest["stages"]}
    assert stages["enrichment"]["status"] != "skipped"
    # Positive control: both scans ran.
    assert len(scan_stubs["matching"]) == 2


def test_profile_ci_keeps_explain_on_when_passed_explicitly(
    scan_stubs, fake_tools, monkeypatch, tmp_path
):
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        [
            "scan",
            bom,
            "--profile",
            "ci",
            "--explain",
            "--reports-dir",
            str(reports),
            "--no-banner",
        ],
    )
    assert code == 0
    manifest = _manifest_of(reports)
    assert manifest["options"]["explain"] is True
    stages = {stage["name"]: stage for stage in manifest["stages"]}
    assert stages["explain"]["status"] == "completed"
    # The ci profile alone keeps explain off.
    alone = tmp_path / "alone"
    code = run_main(
        monkeypatch, ["scan", bom, "--profile", "ci", "--reports-dir", str(alone), "--no-banner"]
    )
    assert code == 0
    assert _manifest_of(alone)["options"]["explain"] is False


def _research_scan(monkeypatch, tmp_path, *extra):
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.js").write_text("const leftPad = require('left-pad');\n")
    reports = tmp_path / "reports"
    argv = ["scan", str(src), "-t", "js", "--bom-engine", "CdxgenGenerator"]
    argv += ["--profile", "research", *extra, "--reports-dir", str(reports), "--no-banner"]
    return run_main(monkeypatch, argv), reports


def test_profile_research_implies_the_supply_chain_audit(
    scan_stubs, fake_tools, monkeypatch, tmp_path, no_license_env
):
    """The research profile runs license and semantic reachability with
    cdxgen's research BOM profile, and implies the supply-chain check: the
    audit runs with the source packs beside the crypto check's cbom packs,
    without naming supply-chain in --checks."""
    code, reports = _research_scan(monkeypatch, tmp_path)
    assert code == 0
    manifest = _manifest_of(reports)
    assert manifest["options"]["risk_audit"] is True
    assert manifest["options"]["reachability_analyzer"] == "SemanticReachability"
    assert manifest["options"]["profile"] == "research"
    stages = {stage["name"]: stage for stage in manifest["stages"]}
    assert stages["licenses"]["status"] == "completed"
    assert stages["risk"]["status"] == "completed", "the implied audit ran"
    assert scan_stubs["risk"], "the research profile implies the supply-chain audit"
    categories = scan_stubs["risk"][0][scan_stubs["risk"][0].index("--categories") + 1]
    for pack in ("package-integrity", "cbom-security"):
        assert pack in categories, "the source and cbom packs both audit"
    # Positive control: the scan itself ran.
    assert scan_stubs["cdxgen"], "the cdxgen process never ran"


def test_the_crypto_only_audit_is_the_crypto_capability_and_asks_for_no_registry_lookup(
    scan_stubs, fake_tools, monkeypatch, tmp_path, no_license_env
):
    """The audit a crypto check without the supply-chain check runs for the
    cbom-security pack reads the BOM alone: no registry lookup, no
    predictive pass, and its manifest entry and stage name the crypto
    capability, so a supply-chain gate never reads it as a supply-chain
    assessment."""
    code, reports = _research_scan(monkeypatch, tmp_path, "--checks", "vulnerabilities,crypto")
    assert code == 0
    assert scan_stubs["risk"], "the audit never ran"
    for run in scan_stubs["risk"]:
        assert "--fetch-registry-metadata" not in run
        assert "--direct-bom-audit" in run, "no predictive pass"
        assert run[run.index("--categories") + 1] == "cbom-security,cbom-compliance,cbom-pqc"
    manifest = _manifest_of(reports)
    audit = {a["name"]: a for a in manifest["analyzers"]}["cdx-audit"]
    assert audit["capability"] == "crypto"
    stages = {stage["name"]: stage for stage in manifest["stages"]}
    assert stages["risk"]["capabilities"] == ["crypto"]


def test_the_supply_chain_audit_keeps_its_capability_and_registry_lookups(
    scan_stubs, fake_tools, monkeypatch, tmp_path, no_license_env
):
    code, reports = _research_scan(
        monkeypatch,
        tmp_path,
        "--checks",
        "vulnerabilities,reachability,license,supply-chain,crypto",
    )
    assert code == 0
    assert scan_stubs["risk"], "the audit never ran"
    assert any("--fetch-registry-metadata" in run for run in scan_stubs["risk"])
    manifest = _manifest_of(reports)
    audit = {a["name"]: a for a in manifest["analyzers"]}["cdx-audit"]
    assert audit["capability"] == "supply-chain"
    stages = {stage["name"]: stage for stage in manifest["stages"]}
    assert stages["risk"]["capabilities"] == ["supply-chain"]


@pytest.mark.parametrize(
    "checks, expected", [("vulnerabilities", False), ("vulnerabilities,crypto", True)]
)
def test_include_crypto_reaches_cdxgen_only_with_the_crypto_check(
    scan_stubs, fake_tools, monkeypatch, tmp_path, no_license_env, checks, expected
):
    code, _reports = _research_scan(monkeypatch, tmp_path, "--checks", checks)
    assert code == 0
    assert scan_stubs["cdxgen"], "the cdxgen process never ran"
    assert all(("--include-crypto" in argv) is expected for argv in scan_stubs["cdxgen"])


def test_the_crypto_entry_credits_the_language_of_the_scan_and_sums_no_counts(
    scan_stubs, fake_tools, monkeypatch, tmp_path, no_license_env
):
    code, reports = _research_scan(monkeypatch, tmp_path)
    assert code == 0
    crypto = {a["name"]: a for a in _manifest_of(reports)["analyzers"]}["crypto"]
    assert "recordCount" not in crypto, "the producers keep their own counts"
    producers = crypto["run"]["producers"]
    assert producers["cdxgen"]["status"] == "completed"
    assert producers["cdxgen"]["recordCount"] == 0
    languages = crypto["run"]["coverage"]["languages"]
    assert list(languages) == ["js"], "a js scan names the js key, whatever the spelling"
    assert languages["js"]["status"] == "assessed"
    assert languages["js"]["noneFound"] is True


def test_profile_research_runs_the_audit_when_checks_name_it(
    scan_stubs, fake_tools, monkeypatch, tmp_path, no_license_env
):
    """Naming supply-chain in --checks adds the audit under research, with
    the predictive mode the profile allows, next to the license analysis
    and semantic reachability."""
    code, reports = _research_scan(
        monkeypatch, tmp_path, "--checks", "vulnerabilities,reachability,license,supply-chain"
    )
    assert code == 0
    manifest = _manifest_of(reports)
    assert manifest["options"]["risk_audit"] is True
    assert manifest["options"]["reachability_analyzer"] == "SemanticReachability"
    # The semantic analyzer switches the vulnerability analyzer over.
    assert manifest["options"]["vuln_analyzer"] == "LifecycleAnalyzer"
    stages = {stage["name"]: stage for stage in manifest["stages"]}
    assert stages["licenses"]["status"] == "completed"
    assert stages["risk"]["status"] == "completed"
    assert os.environ.get("FETCH_LICENSE") == "true"
    assert scan_stubs["risk"], "the supply-chain audit never ran"
    assert scan_stubs["cdxgen"], "the cdxgen process never ran"
    # The profile's name reaches the stage, which runs the predictive audit
    # under research only: the BOM holds a PyPI package, so it ran.
    assert any("--direct-bom-audit" not in run for run in scan_stubs["risk"]), (
        "the research profile ran no predictive audit"
    )
    assert "scan_profile" not in (reports / "depscan.toml.sample").read_text()
    # The resolution's markers are not options the user set: the manifest
    # records the checks as stages and leaves them out.
    assert "scan_profile" not in manifest["options"]
    assert "checks_requested" not in manifest["options"]


def test_supply_chain_without_research_runs_no_predictive_audit(
    scan_stubs, fake_tools, monkeypatch, tmp_path, no_license_env
):
    """Outside the research profile the supply-chain check runs the direct
    audit only."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.js").write_text("const leftPad = require('left-pad');\n")
    reports = tmp_path / "reports"
    argv = ["scan", str(src), "-t", "js", "--bom-engine", "CdxgenGenerator", "--no-banner"]
    code = run_main(
        monkeypatch, [*argv, "--checks", "supply-chain", "--reports-dir", str(reports)]
    )
    assert code == 0
    assert scan_stubs["risk"], "the supply-chain audit never ran"
    assert all("--direct-bom-audit" in run for run in scan_stubs["risk"]), scan_stubs["risk"]


def test_research_without_cdx_audit_gates_like_its_checks(
    scan_stubs, fake_tools, monkeypatch, tmp_path, no_license_env
):
    """The research profile carries the supply-chain check, so a machine
    without a usable cdx-audit stops the verb with exit 4, the same gate an
    explicit --checks naming supply-chain hits."""
    # The doctor reads locate_cdx_audit, which is how the beside-cdxgen
    # fallback and the PATH both stay out of the gate; the stage reads
    # find_cdx_audit_cmd, which the scan_stubs fixture has pinned to the
    # fake, so the missing-binary case patches that too.
    from depscan.lib.cdx_audit import CdxAuditLocation, NOT_FOUND_REASON

    monkeypatch.setattr(
        "depscan.lib.cdx_audit.locate_cdx_audit",
        lambda: CdxAuditLocation(reason=NOT_FOUND_REASON),
    )
    monkeypatch.setattr("depscan.lib.cdx_audit.find_cdx_audit_cmd", lambda: None)
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.js").write_text("const leftPad = require('left-pad');\n")
    reports = tmp_path / "reports"
    argv = ["scan", str(src), "-t", "js", "--bom-engine", "CdxgenGenerator", "--no-banner"]
    code = run_main(monkeypatch, [*argv, "--profile", "research", "--reports-dir", str(reports)])
    assert code == 4, "the profile's own supply-chain check is gated like a named one"
    assert scan_stubs["risk"] == [], "no audit ran"

    code = run_main(
        monkeypatch,
        [
            *argv,
            "--profile",
            "research",
            "--checks",
            "vulnerabilities,reachability,license,supply-chain",
            "--reports-dir",
            str(tmp_path / "explicit"),
        ],
    )
    assert code == 4, "a check named in --checks is gated"


@pytest.mark.parametrize(
    "extra",
    [["--deep"], ["--profile", "deep"]],
    ids=["deep-flag", "deep-profile"],
)
def test_the_removed_deep_options_are_usage_errors(monkeypatch, tmp_path, capsys, extra):
    """--deep and the deep profile are gone: the parser refuses both before
    any scan work."""
    code = run_main(monkeypatch, ["scan", str(tmp_path), *extra])
    assert code == 2
    err = capsys.readouterr().err
    assert "--deep" in err or "invalid choice: 'deep'" in err, err


# ---------------------------------------------------------------------------
# excluded types
# ---------------------------------------------------------------------------


def test_exclude_type_through_the_cli_leaves_no_os_scan(scan_stubs, monkeypatch, tmp_path):
    """--exclude-type os drops the os type before any stage and reaches the
    cdxgen command line."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text("import requests\n")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        [
            "scan",
            str(src),
            "-t",
            "os",
            "python",
            "--bom-engine",
            "CdxgenGenerator",
            "--exclude-type",
            "os",
            "--reports-dir",
            str(reports),
            "--no-banner",
        ],
    )
    assert code == 0
    manifest = _manifest_of(reports)
    assert manifest["options"]["project_type"] == ["os", "python"]
    assert manifest["options"]["exclude_types"] == ["os"]
    # Positive controls: cdxgen ran once, for python only, with the excluded
    # type filtered the same way.
    assert len(scan_stubs["cdxgen"]) == 1, "cdxgen must run once, for python"
    args = scan_stubs["cdxgen"][0]
    assert [a for a in args if a.startswith("--type=")] == ["--type=python"]
    assert "-t" not in args
    assert [a for a in args if a.startswith("--exclude-type")] == ["--exclude-type=os"]


# ---------------------------------------------------------------------------
# multi-target
# ---------------------------------------------------------------------------


def test_the_multi_target_exit_code_is_the_highest(scan_stubs, monkeypatch, caplog, tmp_path):
    """A refused target among several counts 1 while the others still scan."""
    monkeypatch.chdir(tmp_path)
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    with caplog.at_level(logging.ERROR, logger=LOG.name):
        code = run_main(
            monkeypatch,
            ["scan", bom, "no-such-project", "--reports-dir", str(reports), "--no-banner"],
        )
    assert code == 1
    assert "no-such-project" in " ".join(record.getMessage() for record in caplog.records)
    # The first target's scan directory was written under its index and name.
    assert (reports / "1-given.cdx.json" / "depscan.manifest.json").is_file()
    assert not (reports / "2-no-such-project").exists()
    # Positive control: exactly one scan ran, for the existing target.
    assert len(scan_stubs["matching"]) == 1


# ---------------------------------------------------------------------------
# the cdxgen BOM profile through the CLI
# ---------------------------------------------------------------------------


def test_bom_profile_license_compliance_runs_the_license_stage(
    scan_stubs, monkeypatch, tmp_path, no_license_env
):
    """--bom-profile license-compliance reaches the internal profile dest and
    the license analysis runs, through the command line as through the API."""
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        [
            "scan",
            bom,
            "--bom-profile",
            "license-compliance",
            "--reports-dir",
            str(reports),
            "--no-banner",
        ],
    )
    assert code == 0
    manifest = _manifest_of(reports)
    assert manifest["options"]["profile"] == "license-compliance"
    stages = {stage["name"]: stage for stage in manifest["stages"]}
    assert stages["licenses"]["status"] == "completed"
    # Positive control: the license analysis really turned on.
    assert os.environ.get("FETCH_LICENSE") == "true"


def test_a_multi_target_directory_name_for_dot_names_the_directory(monkeypatch, tmp_path):
    """ "." and a trailing separator name the directory itself, not "." or ""."""
    from depscan.commands.scan import _target_directory_name

    project = tmp_path / "myproject"
    project.mkdir()
    monkeypatch.chdir(project)
    assert _target_directory_name(".") == "myproject"
    assert _target_directory_name(str(project) + os.sep) == "myproject"
