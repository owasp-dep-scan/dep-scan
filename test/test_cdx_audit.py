"""Tests for the cdx-audit runner and its wiring into the scan.

The end-to-end tests that run a real cdx-audit need one that carries the
options dep-scan passes (``--private-namespace``, ``--offline``,
``--time-budget-minutes``); they are skipped, with the reason, when none is
found or its help text does not list those options. The offline tests load a
Node module into cdx-audit that records and refuses any network access.
"""

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from depscan.lib import cdx_audit

TESTS_DIR = Path(__file__).parent
DATA_DIR = TESTS_DIR / "data"


#: The body of a fake cdx-audit: prints the version line, writes the
#: report the environment names to the --report-file argument and exits
#: with the environment's exit code. The same body runs behind a POSIX
#: shebang script and behind a Windows batch shim, so the runner tests
#: exercise the real argv handling on both.
FAKE_AUDIT_BODY = """import os
import sys

args = sys.argv[1:]
if args and args[0] == "--version":
    print("CycloneDX Generator " + os.environ.get("FAKE_VERSION", "13.9.0"))
    sys.exit(0)
report = ""
for index, arg in enumerate(args):
    if arg == "--report-file" and index + 1 < len(args):
        report = args[index + 1]
if report:
    with open(report, "w", encoding="utf-8") as handle:
        handle.write(os.environ.get("FAKE_REPORT", ""))
sys.exit(int(os.environ.get("FAKE_EXIT", "0")))
"""


def _write_fake_audit(directory, name="cdx-audit-fake", version=None):
    """The fake cdx-audit command for this platform, as a path."""
    body = directory / f"{name}-body.py"
    text = FAKE_AUDIT_BODY
    if version:
        # A fixed version line, for the tests that probe --version.
        text = text.replace('os.environ.get("FAKE_VERSION", "13.9.0")', repr(version))
    body.write_text(text, encoding="utf-8")
    if sys.platform == "win32":
        script = directory / f"{name}.cmd"
        script.write_text(
            "@echo off\n" + f'python "{body}" %*\n' + "exit /b %ERRORLEVEL%\n",
            encoding="utf-8",
        )
    else:
        script = directory / name
        script.write_text("#!/usr/bin/env python3\n" + text, encoding="utf-8")
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script


@pytest.fixture()
def fake_cdx_audit(tmp_path, monkeypatch):
    """A fake cdx-audit executable that records its arguments and writes a
    fixed report to --report-file. Its --version names a version the tests
    choose, so the version probe is exercised against real parse output."""
    calls = {}

    script = _write_fake_audit(tmp_path, version="13.9.0")
    return script, calls


def test_find_prefers_the_env_command(tmp_path, monkeypatch):
    script = _write_fake_audit(tmp_path)
    monkeypatch.setenv("CDX_AUDIT_CMD", str(script))
    assert cdx_audit.find_cdx_audit_cmd() == str(script)
    location = cdx_audit.locate_cdx_audit()
    assert location.source == "env"


def test_a_missing_env_command_is_not_found_by_the_scan_and_the_doctor(tmp_path, monkeypatch):
    """CDX_AUDIT_CMD naming nothing is reported as not found, with the value
    it named, by the scan's finder and the doctor alike; neither falls
    through to another install the user did not ask for."""
    from depscan.lib import doctor as doctor_lib

    missing = tmp_path / "no-such-cdx-audit"
    monkeypatch.setenv("CDX_AUDIT_CMD", str(missing))
    assert cdx_audit.find_cdx_audit_cmd() is None
    reason = cdx_audit.locate_cdx_audit().reason or ""
    assert "cdx-audit was not found" in reason
    assert str(missing) in reason
    status = doctor_lib._cdx_audit_status()
    assert status.path is None
    assert status.reason == reason


def test_discovery_uses_the_platform_safe_lookup(monkeypatch):
    """PATH is searched with xbom_lib's find_executable, which never looks in
    the current directory on Windows, not with shutil.which."""
    monkeypatch.delenv("CDX_AUDIT_CMD", raising=False)
    asked = []

    def fake_find(name):
        asked.append(name)
        return "/usr/local/bin/cdx-audit" if name == "cdx-audit" else None

    monkeypatch.setattr(cdx_audit, "find_executable", fake_find)
    monkeypatch.setattr("xbom_lib.cdxgen.find_cdxgen_cmd", lambda *_args, **_kwargs: None)
    assert cdx_audit.find_cdx_audit_cmd() == "/usr/local/bin/cdx-audit"
    assert asked == ["cdx-audit"]


def _executable(path, text="#!/bin/sh\n"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)
    return path


def _package(root):
    """A cdxgen npm package as it is laid out on disk."""
    _executable(root / "bin" / "cdxgen.js")
    _executable(root / "bin" / "audit.js")
    return root


@pytest.fixture()
def installs(tmp_path, monkeypatch):
    """An older cdx-audit on PATH, and a function that puts cdxgen in use."""
    monkeypatch.delenv("CDX_AUDIT_CMD", raising=False)
    on_path = _executable(tmp_path / "old" / "cdx-audit")
    monkeypatch.setattr(
        cdx_audit,
        "find_executable",
        lambda name: (
            str(on_path) if name == "cdx-audit" else name if os.path.isfile(name) else None
        ),
    )

    def use(cdxgen):
        monkeypatch.setattr("xbom_lib.cdxgen.find_cdxgen_cmd", lambda *_a, **_k: str(cdxgen))
        return cdx_audit.locate_cdx_audit()

    return tmp_path, on_path, use


@pytest.mark.skipif(sys.platform == "win32", reason="npm writes no links on Windows")
@pytest.mark.parametrize(
    "bin_dir, package",
    [
        ("prefix/bin", "prefix/lib/node_modules/@cdxgen/cdxgen"),
        ("_npx/0d1a/node_modules/.bin", "_npx/0d1a/node_modules/@cdxgen/cdxgen"),
    ],
)
def test_the_cdx_audit_of_the_cdxgen_in_use_wins_over_path(installs, bin_dir, package):
    root, _on_path, use = installs
    package = _package(root / package)
    (root / bin_dir).mkdir(parents=True)
    for name, script in (("cdxgen", "cdxgen.js"), ("cdx-audit", "audit.js")):
        (root / bin_dir / name).symlink_to(package / "bin" / script)
    location = use(root / bin_dir / "cdxgen")
    assert (location.path, location.source) == (str(root / bin_dir / "cdx-audit"), "cdxgen")


@pytest.mark.skipif(sys.platform == "win32", reason="Windows starts no script")
@pytest.mark.parametrize("linked", [True, False])
def test_the_package_script_is_used_when_no_command_of_it_is_beside_cdxgen(installs, linked):
    """cdxgen is started from its package, or linked into a directory whose
    cdx-audit is a link into another package."""
    root, _on_path, use = installs
    package, older = _package(root / "new"), _package(root / "older")
    cdxgen = package / "bin" / "cdxgen.js"
    if linked:
        (root / "bin").mkdir()
        (root / "bin" / "cdx-audit").symlink_to(older / "bin" / "audit.js")
        (root / "bin" / "cdxgen").symlink_to(cdxgen)
        cdxgen = root / "bin" / "cdxgen"
    location = use(cdxgen)
    assert os.path.samefile(location.path or "", package / "bin" / "audit.js")
    assert location.source == "cdxgen"


def test_a_windows_install_uses_the_command_beside_cdxgen(installs, monkeypatch):
    root, on_path, use = installs
    monkeypatch.setattr(cdx_audit.sys, "platform", "win32")
    package = _package(root / "npm" / "node_modules" / "@cdxgen" / "cdxgen")
    cdxgen = _executable(root / "npm" / "cdxgen.cmd")
    audit = _executable(root / "npm" / "cdx-audit.cmd")
    assert use(cdxgen).path == str(audit)
    # A script cannot be started there.
    assert use(package / "bin" / "cdxgen.js").path == str(on_path)


def test_path_and_the_variable_keep_their_place(installs, monkeypatch):
    """A cdxgen without a cdx-audit of its own, or a bare name that is found
    nowhere, leaves PATH. The current directory is never searched."""
    root, on_path, use = installs
    monkeypatch.chdir(_executable(root / "project" / "cdx-audit").parent)
    for cdxgen in (_executable(root / "wrapper" / "cdxgen"), "cdxgen"):
        location = use(cdxgen)
        assert (location.path, location.source) == (str(on_path), "path")
    named = _executable(root / "named" / "cdx-audit")
    _executable(root / "wrapper" / "cdx-audit")
    monkeypatch.setenv("CDX_AUDIT_CMD", str(named))
    location = use(root / "wrapper" / "cdxgen")
    assert (location.path, location.source) == (str(named), "env")


def test_both_runs_get_the_tool_environment(tmp_path, monkeypatch):
    """The version probe and the run pass tool_env(), which on Windows keeps
    cmd.exe from running a command planted in the scanned project."""
    seen = []
    real_run = cdx_audit.subprocess.run

    def spy(*args, **kwargs):
        seen.append(kwargs.get("env"))
        return real_run(*args, **kwargs)

    monkeypatch.setattr(cdx_audit, "tool_env", lambda: {**os.environ, "DEPSCAN_TOOL_ENV": "1"})
    monkeypatch.setattr(cdx_audit.subprocess, "run", spy)
    script = _write_fake_audit(tmp_path)
    cdx_audit.cdx_audit_version(str(script))
    monkeypatch.setenv("FAKE_REPORT", json.dumps({"version": 1, "results": []}))
    cdx_audit.run_cdx_audit(
        str(script), ["--bom", "b.json", "--report-file", str(tmp_path / "r.json")]
    )
    assert len(seen) == 2
    assert all(env and env.get("DEPSCAN_TOOL_ENV") == "1" for env in seen)


def test_an_unsafe_command_is_a_failed_probe_not_a_crash(monkeypatch):
    """build_command refuses a Windows batch file it cannot pass arguments to
    safely with UnsafeCommandError, a SubprocessError; the version probe
    reads that as an unreadable version."""
    from xbom_lib.process import UnsafeCommandError

    def refuse(argv):
        raise UnsafeCommandError("Refusing to pass an argument containing '&' to a batch file")

    monkeypatch.setattr(cdx_audit, "build_command", refuse)
    assert cdx_audit.cdx_audit_version("C:/tools/cdx-audit.cmd") is None


def test_no_minimum_version_is_kept():
    """dep-scan runs whatever cdx-audit it finds: the module keeps no
    minimum and no version comparison."""
    assert not hasattr(cdx_audit, "CDX_AUDIT_MIN_VERSION")
    assert not hasattr(cdx_audit, "check_cdx_audit_version")


def test_run_reads_the_report_and_the_markers(tmp_path, fake_cdx_audit):
    script, calls = fake_cdx_audit
    report = {
        "version": 1,
        "auditMode": "direct",
        "results": [{"findings": [{"ruleId": "INT-001"}]}],
        "summary": {
            "totalFindings": 1,
            "skippedTargets": 2,
            "erroredTargets": 1,
            "targetCapTruncated": 4,
            "offline": True,
            "timeBudgetExhausted": True,
        },
        "skipped": [{"reason": "unsupported-ecosystem"}],
    }
    os.environ["FAKE_REPORT"] = json.dumps(report)
    try:
        report_file = tmp_path / "audit.json"
        result = cdx_audit.run_cdx_audit(
            str(script), ["--bom", "bom.json", "--report-file", str(report_file)]
        )
    finally:
        os.environ.pop("FAKE_REPORT", None)
    assert result.findings_count == 1
    assert result.skipped_count == 2
    assert result.errored_count == 1
    assert result.truncated_count == 4
    assert result.offline is True
    assert result.time_budget_exhausted is True
    assert len(result.results) == 1
    assert len(result.skipped_entries) == 1


def test_run_names_a_run_without_a_report(tmp_path, fake_cdx_audit, monkeypatch):
    script, calls = fake_cdx_audit
    # A run that exits 0 and writes nothing.
    monkeypatch.setattr(cdx_audit, "build_command", lambda argv: [sys.executable, "-c", "pass"])
    with pytest.raises(cdx_audit.CdxAuditError, match="wrote no report"):
        cdx_audit.run_cdx_audit(
            str(script), ["--bom", "bom.json", "--report-file", str(tmp_path / "none.json")]
        )


def test_a_stale_report_is_never_read_as_this_runs(tmp_path, fake_cdx_audit, monkeypatch):
    """A crashed run next to the report an earlier scan left is a failure
    with the run's output, never the earlier findings."""
    script, calls = fake_cdx_audit
    report_file = tmp_path / "cdx-audit-npm.json"
    report_file.write_text((DATA_DIR / "cdx-audit" / "direct-report.json").read_text())
    crash = tmp_path / "crash.py"
    crash.write_text(
        "import sys\nprint('boom: the audit crashed', file=sys.stderr)\nsys.exit(0)\n"
    )
    monkeypatch.setattr(
        cdx_audit, "build_command", lambda argv: [sys.executable, str(crash), *argv[1:]]
    )
    with pytest.raises(cdx_audit.CdxAuditError, match="wrote no report"):
        cdx_audit.run_cdx_audit(
            str(script), ["--bom", "b.json", "--report-file", str(report_file)]
        )
    assert not report_file.exists(), "the earlier report was removed before the run"


@pytest.mark.parametrize("exit_code", ["1", "2", "4"])
def test_any_exit_other_than_0_and_3_is_a_failure(
    tmp_path, fake_cdx_audit, monkeypatch, exit_code
):
    """Only 0 and 3 (a finding met the fail severity) are completed runs; any
    other exit is a failure whose message carries the end of the output,
    even when a report was written."""
    script, calls = fake_cdx_audit
    monkeypatch.setenv("FAKE_REPORT", json.dumps({"version": 1, "results": []}))
    monkeypatch.setenv("FAKE_EXIT", exit_code)
    with pytest.raises(cdx_audit.CdxAuditError, match=f"exited with {exit_code}"):
        cdx_audit.run_cdx_audit(
            str(script), ["--bom", "b.json", "--report-file", str(tmp_path / "r.json")]
        )


@pytest.mark.parametrize(
    "report,why",
    [
        ('{"version":1,"results":[', "a truncated report"),
        ("[1, 2]", "a report that is no object"),
        (json.dumps({"version": 1, "summary": {"skippedTargets": "many"}}), "a text count"),
        (json.dumps({"version": 1, "summary": {"targetCapTruncated": 1.5}}), "a fractional count"),
    ],
)
def test_an_unreadable_report_is_a_cdx_audit_error(
    tmp_path, fake_cdx_audit, monkeypatch, report, why
):
    script, calls = fake_cdx_audit
    monkeypatch.setenv("FAKE_REPORT", report)
    with pytest.raises(cdx_audit.CdxAuditError):
        cdx_audit.run_cdx_audit(
            str(script), ["--bom", "b.json", "--report-file", str(tmp_path / "r.json")]
        )


def test_build_args_direct_audit():
    args = cdx_audit.build_audit_args(
        "sbom.cdx.json",
        "audit.json",
        direct=True,
        categories=["package-integrity"],
        private_ns="@acme,acme-",
        offline=True,
    )
    assert args[:4] == ["--bom", "sbom.cdx.json", "--report", "json"]
    assert "--direct-bom-audit" in args
    assert args[args.index("--categories") + 1] == "package-integrity"
    assert args[args.index("--private-namespace") + 1] == "@acme,acme-"
    assert "--offline" in args
    assert "--scope" not in args


def test_build_args_predictive_bounds():
    args = cdx_audit.build_audit_args(
        "sbom.cdx.json",
        "audit.json",
        direct=False,
        predictive=True,
        scope_required=True,
        max_targets=10,
        time_budget_minutes=15,
    )
    assert "--direct-bom-audit" not in args
    assert args[args.index("--scope") + 1] == "required"
    assert args[args.index("--max-targets") + 1] == "10"
    assert args[args.index("--time-budget-minutes") + 1] == "15"


def test_run_exit_3_is_a_result_not_a_failure(tmp_path, fake_cdx_audit):
    """cdx-audit exits 3 when a finding met the fail severity; the runner
    reports it as an exit code on the result, never an exception."""
    script, calls = fake_cdx_audit
    report = {"version": 1, "auditMode": "direct", "results": [], "summary": {"totalFindings": 1}}
    os.environ["FAKE_REPORT"] = json.dumps(report)
    os.environ["FAKE_EXIT"] = "3"
    try:
        result = cdx_audit.run_cdx_audit(
            str(script), ["--bom", "bom.json", "--report-file", str(tmp_path / "audit.json")]
        )
    finally:
        os.environ.pop("FAKE_REPORT", None)
        os.environ.pop("FAKE_EXIT", None)
    assert result.exit_code == 3
    assert result.report["version"] == 1


def test_build_args_ask_for_the_registry_lookup_unless_offline():
    """Online, the direct audit looks the packages up; offline, it is not
    asked, and cdx-audit is told why with --offline instead."""
    online = cdx_audit.build_audit_args(
        "sbom.cdx.json",
        "audit.json",
        direct=True,
        fetch_registry_metadata=True,
    )
    assert "--fetch-registry-metadata" in online
    assert "--offline" not in online
    offline = cdx_audit.build_audit_args(
        "sbom.cdx.json",
        "audit.json",
        direct=True,
        fetch_registry_metadata=True,
        offline=True,
    )
    assert "--offline" in offline
    assert "--fetch-registry-metadata" not in offline
    unasked = cdx_audit.build_audit_args("sbom.cdx.json", "audit.json", direct=True)
    assert "--fetch-registry-metadata" not in unasked


#: A Node module loaded into cdx-audit with ``--import`` that records and
#: refuses every socket connection, DNS lookup or resolve, fetch, child
#: process and worker thread the process attempts. cdx-audit is a Node
#: program, so patching Python's socket module observes nothing it does,
#: and its registry lookups run in a helper binary it spawns (cdxrs), so a
#: spawn is refused as well. ``syncBuiltinESMExports`` makes the patches
#: reach named ESM imports.
NETGUARD_SOURCE = """import fs from "node:fs";
import net from "node:net";
import tls from "node:tls";
import dns from "node:dns";
import childProcess from "node:child_process";
import workerThreads from "node:worker_threads";
import { syncBuiltinESMExports } from "node:module";
const logFile = process.env.DEPSCAN_NETGUARD_LOG;
const refuse = (kind, target) => {
  fs.appendFileSync(logFile, `${kind} ${String(target).slice(0, 200)}\\n`);
  throw new Error(`network access refused by the test: ${kind}`);
};
const guard = (module, name, kind) => {
  module[name] = (...args) => refuse(kind, JSON.stringify(args.slice(0, 2)));
};
guard(net, "connect", "net.connect");
guard(net, "createConnection", "net.createConnection");
guard(tls, "connect", "tls.connect");
net.Socket.prototype.connect = function (...args) {
  refuse("socket.connect", JSON.stringify(args[0]));
};
for (const name of Object.keys(dns)) {
  if (name === "lookup" || name === "lookupService" || name.startsWith("resolve")) {
    guard(dns, name, `dns.${name}`);
  }
}
for (const name of Object.keys(dns.promises)) {
  if (name === "lookup" || name === "lookupService" || name.startsWith("resolve")) {
    dns.promises[name] = async (...args) => refuse(`dns.promises.${name}`, args[0]);
  }
}
// cdxgen reads `ldd --version` on Linux to pick its plugin binaries; that
// local probe runs, and any other child process is refused.
const localProbes = new Set(["ldd"]);
for (const name of ["spawn", "spawnSync", "execFile", "execFileSync", "exec", "execSync", "fork"]) {
  const original = childProcess[name];
  childProcess[name] = (...args) => {
    const command = String(args[0] ?? "").trim().split(/\\s+/)[0];
    if (name !== "fork" && localProbes.has(command)) {
      return original(...args);
    }
    return refuse(`child_process.${name}`, JSON.stringify(args.slice(0, 2)));
  };
}
workerThreads.Worker = class {
  constructor(file) {
    refuse("worker_threads.Worker", file);
  }
};
globalThis.fetch = async (url) => refuse("fetch", url);
syncBuiltinESMExports();
"""


@pytest.mark.parametrize(
    "probe,kind",
    [
        ("require('node:dns').resolve4('example.org', () => {})", "dns.resolve4"),
        (
            "require('node:dns').promises.resolveTxt('example.org').catch(() => {})",
            "dns.promises.resolveTxt",
        ),
        ("require('node:dns').lookup('example.org', () => {})", "dns.lookup"),
        ("require('node:net').connect(9, '127.0.0.1')", "net.connect"),
        ("new (require('node:worker_threads').Worker)('x.js')", "worker_threads.Worker"),
        ("require('node:child_process').spawnSync('true')", "child_process.spawnSync"),
        ("fetch('http://example.org').catch(() => {})", "fetch"),
    ],
)
def test_the_network_guard_sees_each_route(tmp_path, monkeypatch, probe, kind):
    """The guard the offline tests rely on records every route a Node
    process could reach the network by, so its empty log means something."""
    import shutil
    import subprocess

    node = shutil.which("node")
    if not node:
        pytest.skip("node is not on PATH")
    log = _netguard(tmp_path, monkeypatch)
    subprocess.run([node, "-e", f"try {{ {probe} }} catch (e) {{}}"], check=False, timeout=60)
    assert log.read_text().startswith(kind), log.read_text()


def _real_cdx_audit():
    """The cdx-audit command to run, or skip: the real-tool tests need one
    that carries the options dep-scan passes, so a missing one, or one whose
    help text does not list them, is a skip with the reason, never a
    failure. The version it reports is not compared."""
    cmd = cdx_audit.find_cdx_audit_cmd()
    if not cmd:
        pytest.skip("no cdx-audit found; set CDX_AUDIT_CMD to run the real-tool tests")
    version = cdx_audit.cdx_audit_version(cmd) or "of an unknown version"
    from xbom_lib.process import build_command, tool_env

    help_text = subprocess.run(
        build_command([cmd, "--help"]),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env=tool_env(),
    ).stdout
    if "--time-budget-minutes" not in (help_text or ""):
        pytest.skip(f"cdx-audit {version} does not carry the options dep-scan passes")
    return cmd


def _netguard(tmp_path, monkeypatch):
    """Load the network guard into every Node process the test starts; the
    log file it writes to, empty while nothing touched the network."""
    guard = tmp_path / "netguard.mjs"
    guard.write_text(NETGUARD_SOURCE, encoding="utf-8")
    log = tmp_path / "network-attempts.log"
    log.write_text("", encoding="utf-8")
    monkeypatch.setenv("DEPSCAN_NETGUARD_LOG", str(log))
    monkeypatch.setenv("NODE_OPTIONS", f"--import={guard.as_uri()}")
    return log


def _npm_bom(path, names=("depscan-netguard-probe-7f3a",)):
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [
                    {
                        "type": "library",
                        "bom-ref": f"pkg:npm/{name}@4.21.2",
                        "name": name,
                        "version": "4.21.2",
                        "purl": f"pkg:npm/{name}@4.21.2",
                    }
                    for name in names
                ],
            }
        )
    )
    return path


def test_an_offline_scan_runs_cdx_audit_without_touching_the_network(tmp_path, monkeypatch):
    """The real cdx-audit under a Node guard that records any socket, DNS
    lookup or fetch. The scan's own offline detection (--vdb-offline) is
    what makes the stage pass --offline; the guard log stays empty and the
    report says the registry lookups did not run.

    Positive control: the same stage online asks for the registry lookup of
    a package no local cache holds, and the guard records the attempt, so
    an empty log means something.
    """
    from depscan.lib import pipeline
    from test.test_pipeline import _ctx

    cmd = _real_cdx_audit()
    monkeypatch.setattr(cdx_audit, "find_cdx_audit_cmd", lambda: cmd)
    log = _netguard(tmp_path, monkeypatch)
    bom = _npm_bom(tmp_path / "sbom-npm.cdx.json")

    (tmp_path / "offline").mkdir()
    (tmp_path / "online").mkdir()
    ctx = _ctx(tmp_path / "offline", ["-t", "npm", "--vdb-offline"])
    ctx.perform_risk_audit = True
    scan = pipeline.TypeScan(project_type="npm")
    scan.nominated_bom_file = str(bom)
    assert pipeline.stage_analysis_risk(ctx, scan) is True
    assert scan.risk_error is None, scan.risk_error
    assert scan.audit_output_files, "the audit ran and wrote its report"
    report = json.loads(Path(scan.audit_output_files[0]).read_text())
    assert report["results"][0]["coverage"]["registryMetadata"] == "offline"
    assert log.read_text() == "", "the offline audit attempted network access"

    online = _ctx(tmp_path / "online", ["-t", "npm"])
    online.perform_risk_audit = True
    scan = pipeline.TypeScan(project_type="npm")
    scan.nominated_bom_file = str(bom)
    pipeline.stage_analysis_risk(online, scan)
    assert log.read_text() != "", "the guard saw the online audit's registry lookup"


def test_private_namespace_produces_a_dependency_confusion_finding(tmp_path):
    """End to end through the real cdx-audit and the real public registry.

    A private namespace is whatever the caller says it is, so the test names
    a package the public npm registry holds (``lodash``) and one it does not
    (a name made up for the test). Only the name the public registry holds is
    a dependency-confusion finding: a private package that is not published
    publicly is the intended state.
    """
    from analysis_lib.evidence.adapters.cdx_audit import extract as cdx_audit_extract
    from analysis_lib.findings.cdx_audit_convert import findings_from_cdx_audit_records

    cmd = _real_cdx_audit()
    unpublished = "depscan-p21-unpublished-private-package"
    components = [
        {
            "type": "library",
            "bom-ref": f"pkg:npm/{name}@1.0.0",
            "name": name,
            "version": "1.0.0",
            "purl": f"pkg:npm/{name}@1.0.0",
        }
        for name in ("lodash", unpublished)
    ]
    bom_file = tmp_path / "sbom.cdx.json"
    bom_file.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": components,
            }
        )
    )
    report_file = tmp_path / "audit.json"
    args = cdx_audit.build_audit_args(
        str(bom_file),
        str(report_file),
        direct=True,
        categories=["package-integrity"],
        private_ns=f"lodash,{unpublished}",
    )
    result = cdx_audit.run_cdx_audit(cmd, args)
    block = result.report["results"][0]["coverage"]["privateNamespace"]
    assert block == {
        "matched": 2,
        "onPublicRegistry": 1,
        "notOnPublicRegistry": 1,
        "unknown": 0,
        "publicRegistry": "checked",
    }, "the public registry answered about both names"
    adapter_result = cdx_audit_extract(
        result.report,
        source="audit.json",
        producer_version="13.9.0",
        source_root=str(tmp_path),
        mode="direct",
    )
    findings = findings_from_cdx_audit_records(adapter_result.records)
    confusion = [f for f in findings if f.rule == "INT-017"]
    assert len(confusion) == 1, "the name the public registry holds is the finding"
    assert confusion[0].category == "supply-chain"
    assert confusion[0].components == ["pkg:npm/lodash@1.0.0"]
    assert not any(unpublished in (f.components or [""])[0] for f in confusion), (
        "a private name the public registry does not hold is no finding"
    )
    assert not any(
        "dependency-confusion check did not assess" in (reason.detail or "")
        for f in confusion
        for reason in (f.coverage.reasons or [])
    ), "both names were answered about, so there is no gap to state"


def test_an_offline_private_namespace_check_asks_nothing_and_says_so(tmp_path, monkeypatch):
    """Offline, the public registry is not asked whether it holds a private
    name. No socket is built, and the report counts the name as unanswered,
    which the adapter states as a coverage gap instead of a clean check."""
    from analysis_lib.evidence.adapters.cdx_audit import extract as cdx_audit_extract

    cmd = _real_cdx_audit()
    log = _netguard(tmp_path, monkeypatch)
    bom_file = tmp_path / "sbom.cdx.json"
    bom_file.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [
                    {
                        "type": "library",
                        "bom-ref": "pkg:npm/lodash@4.17.21",
                        "name": "lodash",
                        "version": "4.17.21",
                        "purl": "pkg:npm/lodash@4.17.21",
                    }
                ],
            }
        )
    )
    report_file = tmp_path / "audit.json"
    args = cdx_audit.build_audit_args(
        str(bom_file), str(report_file), direct=True, offline=True, private_ns="lodash"
    )
    result = cdx_audit.run_cdx_audit(cmd, args)
    assert log.read_text() == "", "the offline audit attempted network access"
    assert result.report["results"][0]["coverage"]["privateNamespace"] == {
        "matched": 1,
        "onPublicRegistry": 0,
        "notOnPublicRegistry": 0,
        "unknown": 1,
        "publicRegistry": "offline",
    }
    adapter_result = cdx_audit_extract(
        result.report, source="audit.json", producer_version="13.9.0", mode="direct"
    )
    assert adapter_result.records == [], "nothing is reported as taken"
    assert any(
        caveat.kind == "coverage-gap"
        and "the dependency-confusion check did not assess 1 component(s) matching a private namespace"
        in caveat.detail
        and "the audit ran offline" in caveat.detail
        for caveat in adapter_result.caveats
    ), [caveat.detail for caveat in adapter_result.caveats]


def test_doctor_reports_the_audit_tool(tmp_path, monkeypatch):
    """The doctor's cdx-audit entry carries the version the fake names, and
    an old one is usable: the version is reported, never compared."""
    from depscan.lib import doctor as doctor_lib

    script = _write_fake_audit(tmp_path, name="cdx-audit-old", version="13.8.0")
    monkeypatch.setenv("CDX_AUDIT_CMD", str(script))
    status = doctor_lib._cdx_audit_status()
    assert status.version == "13.8.0"
    assert status.usable
    assert status.reason is None


#: A fake cdx-audit that lacks the packs named in FAKE_UNKNOWN: it exits 1
#: with the message cdxgen 13.9.0 prints for the first requested category
#: it does not have, and records the category list of every run in the file
#: FAKE_CALLS names.
UNKNOWN_CATEGORY_BODY = """import os
import sys

args = sys.argv[1:]
categories = args[args.index("--categories") + 1] if "--categories" in args else ""
with open(os.environ["FAKE_CALLS"], "a", encoding="utf-8") as handle:
    handle.write(categories + "\\n")
unknown = os.environ.get("FAKE_UNKNOWN", "").split(",")
for name in categories.split(","):
    if name in unknown:
        if os.environ.get("FAKE_VALID_LIST"):
            print(
                "Unknown BOM audit category: " + name + ". Valid categories: ai-agent, "
                "cbom (alias for cbom-security,cbom-compliance), cbom-security, "
                "package-integrity"
            )
        else:
            print("Unknown BOM audit category: " + name + ".")
        sys.exit(1)
report = args[args.index("--report-file") + 1]
with open(report, "w", encoding="utf-8") as handle:
    handle.write(os.environ["FAKE_REPORT"])
sys.exit(0)
"""


def _unknown_category_audit(tmp_path, monkeypatch, unknown, valid_list=True):
    body = tmp_path / "unknown-body.py"
    body.write_text(UNKNOWN_CATEGORY_BODY, encoding="utf-8")
    calls = tmp_path / "calls.txt"
    monkeypatch.setenv("FAKE_CALLS", str(calls))
    monkeypatch.setenv("FAKE_UNKNOWN", unknown)
    monkeypatch.setenv("FAKE_REPORT", json.dumps({"version": 1, "results": []}))
    if valid_list:
        monkeypatch.setenv("FAKE_VALID_LIST", "1")
    else:
        monkeypatch.delenv("FAKE_VALID_LIST", raising=False)
    monkeypatch.setattr(
        cdx_audit, "build_command", lambda argv: [sys.executable, str(body), *argv[1:]]
    )
    return calls


@pytest.mark.parametrize("valid_list", [True, False])
def test_a_run_drops_the_categories_cdx_audit_does_not_know(tmp_path, monkeypatch, valid_list):
    """With the valid list in the output one rerun drops every unknown
    category; with only the named one, each rerun drops one more."""
    calls = _unknown_category_audit(
        tmp_path, monkeypatch, "cbom-pqc,cbom-compliance", valid_list=valid_list
    )
    args = [
        "--bom",
        "b.json",
        "--report-file",
        str(tmp_path / "r.json"),
        "--categories",
        "cbom-security,cbom-compliance,cbom-pqc",
    ]
    result = cdx_audit.run_cdx_audit("fake", args)
    runs = calls.read_text().split()
    assert runs[0] == "cbom-security,cbom-compliance,cbom-pqc"
    assert runs[-1] == "cbom-security"
    assert len(runs) == (2 if valid_list else 3)
    assert sorted(result.dropped_categories) == ["cbom-compliance", "cbom-pqc"]


def test_a_run_with_every_category_unknown_names_them(tmp_path, monkeypatch):
    _unknown_category_audit(tmp_path, monkeypatch, "cbom-security,cbom-pqc")
    args = [
        "--bom",
        "b.json",
        "--report-file",
        str(tmp_path / "r.json"),
        "--categories",
        "cbom-security,cbom-pqc",
    ]
    with pytest.raises(cdx_audit.CdxAuditNoCategoriesError) as raised:
        cdx_audit.run_cdx_audit("fake", args)
    assert sorted(raised.value.dropped) == ["cbom-pqc", "cbom-security"]


def test_an_unrelated_failure_is_not_retried(tmp_path, monkeypatch):
    calls = _unknown_category_audit(tmp_path, monkeypatch, "")
    monkeypatch.setattr(
        cdx_audit, "build_command", lambda argv: [sys.executable, "-c", "import sys; sys.exit(1)"]
    )
    args = ["--bom", "b.json", "--report-file", str(tmp_path / "r.json"), "--categories", "x"]
    with pytest.raises(cdx_audit.CdxAuditError, match="exited with 1"):
        cdx_audit.run_cdx_audit("fake", args)
    assert not calls.exists()


def _audit_hand_bom(tmp_path, monkeypatch, components, categories, netguard=True):
    """One direct audit of a hand-built BOM through the real cdx-audit, then
    the adapter and the converter: the records and findings the scan would
    carry. The audit runs offline unless the caller asks otherwise, so the
    rules that read no registry answer from the BOM alone."""
    from analysis_lib.evidence.adapters.cdx_audit import extract as cdx_audit_extract
    from analysis_lib.findings.cdx_audit_convert import findings_from_cdx_audit_records

    cmd = _real_cdx_audit()
    if netguard:
        _netguard(tmp_path, monkeypatch)
        monkeypatch.setenv("CDXGEN_OFFLINE", "true")
    bom_file = tmp_path / "sbom.cdx.json"
    bom_file.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": components,
            }
        ),
        encoding="utf-8",
    )
    report_file = tmp_path / "audit.json"
    args = cdx_audit.build_audit_args(
        str(bom_file), str(report_file), direct=True, categories=categories
    )
    result = cdx_audit.run_cdx_audit(cmd, args)
    adapter_result = cdx_audit_extract(
        result.report,
        source="audit.json",
        producer_version="13.11.0",
        source_root=str(tmp_path),
        mode="direct",
    )
    findings = findings_from_cdx_audit_records(adapter_result.records)
    return findings


_PNPM_LOCK = """lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      %s

packages:

%s
snapshots:

%s"""


def _pnpm_project_with_manifests(root, packages):
    """A pnpm project whose node_modules carries each package's installed
    manifest, the input cdxgen reads a lifecycle hook's text from. A
    ``packages`` entry is ``(name, scripts)``. Nothing is installed or run."""
    deps, locked, snaps = [], [], []
    for name, scripts in packages:
        deps.append(f"{name}:\n        specifier: 1.0.0\n        version: 1.0.0")
        digest = "sha512-" + "A" * 86 + "=="
        locked.append(f"  {name}@1.0.0:\n    resolution: {{integrity: {digest}}}\n")
        snaps.append(f"  {name}@1.0.0: {{}}\n")
        module = root / "node_modules" / name
        module.mkdir(parents=True)
        (module / "package.json").write_text(
            json.dumps({"name": name, "version": "1.0.0", "scripts": scripts}),
            encoding="utf-8",
        )
    (root / "package.json").write_text(
        json.dumps(
            {
                "name": "hooks",
                "version": "1.0.0",
                "dependencies": {n: "1.0.0" for n, _ in packages},
            }
        ),
        encoding="utf-8",
    )
    (root / "pnpm-lock.yaml").write_text(
        _PNPM_LOCK % ("\n      ".join(deps), "\n".join(locked), "\n".join(snaps)),
        encoding="utf-8",
    )


def test_only_an_obfuscated_install_hook_is_a_malware_finding(tmp_path, monkeypatch):
    """Real cdxgen over a project whose installed manifests hold three
    lifecycle hooks, then the real cdx-audit offline: a plain build step is
    an install-script finding of the supply-chain category, a hook that
    decodes and evaluates a base64 payload is a malware finding as well, and
    the package without any hook is none of them."""
    from analysis_lib.evidence.adapters.cdx_audit import extract as cdx_audit_extract
    from analysis_lib.findings.cdx_audit_convert import findings_from_cdx_audit_records

    cdxgen = shutil.which("cdxgen")
    if not cdxgen:
        pytest.skip("cdxgen is not installed; the install-hook pack needs its BOM")
    cmd = _real_cdx_audit()
    payload = "cmVxdWlyZSgnY2hpbGRfcHJvY2VzcycpLmV4ZWMoJ2N1cmwgaHR0cDovL2V4YW1wbGUuaW52YWxpZC9wIHwgc2gnKQ=="
    project = tmp_path / "project"
    project.mkdir()
    _pnpm_project_with_manifests(
        project,
        [
            ("plain-addon", {"postinstall": "node-gyp rebuild"}),
            (
                "decoder-addon",
                {"postinstall": f"node -e \"eval(Buffer.from('{payload}','base64').toString())\""},
            ),
            ("no-hook", {"test": "echo ok"}),
        ],
    )
    from xbom_lib.process import build_command, tool_env

    bom_file = tmp_path / "bom.cdx.json"
    made = subprocess.run(
        build_command([cdxgen, "-t", "js", "--no-banner", "-o", str(bom_file), str(project)]),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
        env=tool_env(),
    )
    assert made.returncode == 0, made.stdout + made.stderr
    _netguard(tmp_path, monkeypatch)
    monkeypatch.setenv("CDXGEN_OFFLINE", "true")
    report_file = tmp_path / "audit.json"
    args = cdx_audit.build_audit_args(
        str(bom_file), str(report_file), direct=True, categories=["package-integrity"]
    )
    result = cdx_audit.run_cdx_audit(cmd, args)
    adapter_result = cdx_audit_extract(
        result.report,
        source="audit.json",
        producer_version="13.11.0",
        source_root=str(tmp_path),
        mode="direct",
    )
    findings = findings_from_cdx_audit_records(adapter_result.records)
    by_rule = {}
    for finding in findings:
        for purl in finding.components or []:
            by_rule.setdefault(finding.rule, {})[purl] = finding.category
    plain, decoder, quiet = (
        f"pkg:npm/{n}@1.0.0" for n in ("plain-addon", "decoder-addon", "no-hook")
    )
    assert by_rule.get("INT-001", {}) == {plain: "supply-chain", decoder: "supply-chain"}, (
        "an install script is an integrity risk of the package, malicious or not"
    )
    assert by_rule.get("INT-009", {}) == {decoder: "malware"}, (
        "only the decoded and evaluated payload is a malware finding"
    )
    assert not any(quiet in purls for purls in by_rule.values()), (
        "the package without a hook has no finding"
    )


def test_the_container_packs_report_a_setuid_primitive(tmp_path, monkeypatch):
    """The container-risk and rootfs-hardening packs, through the real
    cdx-audit offline: the file the BOM marks as a setuid GTFOBins
    primitive is both a container-risk and a binary-hardening finding, and
    the ordinary executable beside it is neither."""
    properties = [
        {"name": "cdx:gtfobins:matched", "value": "true"},
        {"name": "cdx:gtfobins:name", "value": "env"},
        {"name": "cdx:gtfobins:contexts", "value": "sudo,suid,unprivileged"},
        {"name": "cdx:gtfobins:functions", "value": "shell"},
        {"name": "cdx:gtfobins:privilegedContexts", "value": "sudo,suid"},
        {"name": "cdx:gtfobins:mitreTechniques", "value": "T1059"},
        {"name": "internal:has_setuid", "value": "true"},
        {"name": "internal:is_executable", "value": "true"},
        {"name": "internal:SrcFile", "value": "/usr/bin/env"},
    ]
    components = [
        {
            "type": "file",
            "bom-ref": "pkg:generic/env",
            "name": "env",
            "purl": "pkg:generic/env",
            "properties": properties,
        },
        {
            "type": "file",
            "bom-ref": "pkg:generic/ls",
            "name": "ls",
            "purl": "pkg:generic/ls",
        },
    ]
    findings = _audit_hand_bom(
        tmp_path,
        monkeypatch,
        components,
        ["container-risk", "rootfs-hardening"],
    )
    by_rule = {}
    for finding in findings:
        by_rule.setdefault(finding.rule, []).append(finding)
    assert "CTR-001" in by_rule, "the setuid primitive is a container-risk finding"
    assert by_rule["CTR-001"][0].category == "supply-chain"
    assert by_rule["CTR-001"][0].components == ["pkg:generic/env"]
    assert "RFS-004" in by_rule, "the retained helper is a rootfs-hardening finding"
    assert by_rule["RFS-004"][0].category == "binary-hardening"
    assert by_rule["RFS-004"][0].components == ["pkg:generic/env"]
    assert not any((f.components or [""])[0] == "pkg:generic/ls" for f in findings), (
        "the ordinary executable is no primitive"
    )


def test_the_ci_permission_pack_names_the_workflow_file_and_line(tmp_path, monkeypatch):
    """The ci-permission pack, through the real cdx-audit: each CI-001
    finding names the workflow file and the line of the ``uses:`` step it
    matched, which the adapter reads from the scanned tree."""
    from analysis_lib.evidence.adapters.cdx_audit import extract as cdx_audit_extract
    from analysis_lib.findings.cdx_audit_convert import findings_from_cdx_audit_records

    workflows = Path(__file__).parent.parent / (
        "contrib/corpus/fixtures/supply-chain-fixture/.github/workflows"
    )
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    for name in ("unpinned.yml", "pinned.yml"):
        shutil.copyfile(workflows / name, tmp_path / ".github" / "workflows" / name)
    bom_file = Path(__file__).parent / "data" / "cdx-audit" / "ci-workflows-bom.cdx.json"
    cmd = _real_cdx_audit()
    _netguard(tmp_path, monkeypatch)
    monkeypatch.setenv("CDXGEN_OFFLINE", "true")
    report_file = tmp_path / "audit.json"
    args = cdx_audit.build_audit_args(
        str(bom_file), str(report_file), direct=True, categories=["ci-permission"]
    )
    result = cdx_audit.run_cdx_audit(cmd, args)
    adapter_result = cdx_audit_extract(
        result.report,
        source="audit.json",
        producer_version="13.11.0",
        source_root=str(tmp_path),
        mode="direct",
    )
    findings = findings_from_cdx_audit_records(adapter_result.records)
    unpinned = [f for f in findings if f.rule == "CI-001"]
    by_purl = {(f.components or [""])[0]: f for f in unpinned}
    checkout = by_purl.get("pkg:github/actions/checkout@v4")
    shared = by_purl.get("pkg:github/example-org/shared-workflows@main")
    assert checkout is not None and shared is not None, "both unpinned uses fire CI-001"
    assert checkout.locations and shared.locations
    assert (checkout.locations[0].file, checkout.locations[0].line) == (
        ".github/workflows/unpinned.yml",
        13,
    )
    assert (shared.locations[0].file, shared.locations[0].line) == (
        ".github/workflows/unpinned.yml",
        15,
    )
    pinned = [
        f
        for f in findings
        if f.rule == "CI-001"
        and f.locations
        and str(f.locations[0].file) == ".github/workflows/pinned.yml"
    ]
    assert not pinned, "the pinned control workflow carries no unpinned-action finding"


def _cdxgen_github_bom(cdxgen, project, bom_file, *extra):
    from xbom_lib.process import build_command, tool_env

    made = subprocess.run(
        build_command(
            [cdxgen, "-t", "github", "--no-banner", "-o", str(bom_file), *extra, str(project)]
        ),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
        env=tool_env(),
    )
    assert made.returncode == 0, made.stdout + made.stderr


def test_a_script_injection_is_found_on_the_run_step_the_formulation_records(
    tmp_path, monkeypatch
):
    """Real cdxgen over the corpus workflows, then the real cdx-audit: the
    run step that interpolates an issue title into its command is a CI-007
    finding naming its file and the line of the command, the step that
    passes the title through an environment variable is none, and without
    the formulation section cdxgen records no run step, so no CI-007 can
    fire (the reason the supply-chain check asks cdxgen for it)."""
    from analysis_lib.evidence.adapters.cdx_audit import extract as cdx_audit_extract
    from analysis_lib.findings.cdx_audit_convert import findings_from_cdx_audit_records

    cdxgen = shutil.which("cdxgen")
    if not cdxgen:
        pytest.skip("cdxgen is not installed; the run-step rules need its BOM")
    cmd = _real_cdx_audit()
    fixture = Path(__file__).parent.parent / "contrib/corpus/fixtures/ci-pipelines-fixture"
    project = tmp_path / "project"
    shutil.copytree(fixture, project)
    boms = {}
    for name, flag in (
        ("formulation", "--include-formulation"),
        ("plain", "--no-include-formulation"),
    ):
        boms[name] = tmp_path / f"{name}.cdx.json"
        _cdxgen_github_bom(cdxgen, project, boms[name], flag)
    # The audit runs offline under the network guard; cdxgen above ran
    # without it, because its formulation reads the git history.
    _netguard(tmp_path, monkeypatch)
    monkeypatch.setenv("CDXGEN_OFFLINE", "true")

    def audited(name):
        bom_file = boms[name]
        report_file = tmp_path / f"{name}-audit.json"
        args = cdx_audit.build_audit_args(
            str(bom_file), str(report_file), direct=True, categories=["ci-permission"]
        )
        result = cdx_audit.run_cdx_audit(cmd, args)
        extracted = cdx_audit_extract(
            result.report,
            source=f"{name}-audit.json",
            producer_version="13.11.0",
            source_root=str(project),
            mode="direct",
        )
        return findings_from_cdx_audit_records(extracted.records)

    with_steps = audited("formulation")
    injected = [f for f in with_steps if f.rule == "CI-007"]
    assert len(injected) == 1
    assert injected[0].locations
    location = injected[0].locations[0]
    assert (location.file, location.line) == (".github/workflows/script-injection.yml", 10)
    assert not [
        f
        for f in with_steps
        if str(f.locations[0].file if f.locations else "").endswith("script-injection-safe.yml")
    ], "the environment-variable control draws no finding"
    # Positive control for the safe workflow: its run step is in the audited BOM.
    audited_bom = json.loads((tmp_path / "formulation.cdx.json").read_text(encoding="utf-8"))
    steps = [
        component
        for entry in audited_bom.get("formulation", [])
        for component in entry.get("components", [])
        if "script-injection-safe.yml" in json.dumps(component)
    ]
    assert steps, "the control's run step reached the formulation the audit read"
    without = audited("plain")
    assert not [f for f in without if f.rule == "CI-007"], (
        "no run step in the BOM, so the rule has nothing to read"
    )


def test_the_cargo_pack_is_requested_for_a_cargo_bom():
    """The cargo-security pack joins the audit's categories when the BOM
    carries Cargo crates, so a Rust scan audits it."""
    from depscan.lib.pipeline import _AuditBom, _audit_categories

    ctx = SimpleNamespace(
        perform_risk_audit=True,
        project_types=["rust"],
        depscan_options={},
    )
    scan = SimpleNamespace(project_type="rust")
    categories = _audit_categories(
        ctx, scan, _AuditBom(path="sbom-rust.cdx.json", purl_types={"cargo"})
    )
    assert "cargo-security" in categories
    plain = _audit_categories(ctx, scan, _AuditBom(path="sbom-rust.cdx.json"))
    assert "cargo-security" not in plain, "a BOM with no crates runs no crate pack"
