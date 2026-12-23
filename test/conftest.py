import os

# Tests compare console and help text, including the help of tools run as
# subprocesses, as plain text. A shell that forces colour (FORCE_COLOR, a
# truecolor COLORTERM, a console colour scheme) would add ANSI escapes to that
# text, so the variables are removed before anything creates a console.
for _colour_variable in ("FORCE_COLOR", "CONSOLE_COLOR_SCHEME", "COLORTERM"):
    os.environ.pop(_colour_variable, None)

import pytest  # noqa: E402

from vdb.lib import config as _vdb_config  # noqa: E402

# The data directory vdb resolved at import: the user's real database. No
# test may write below it; every test runs against a temporary one instead,
# and the guard below fails the run when the real one changed.
_REAL_VDB_DIR = _vdb_config.DATA_DIR


#: The write-ahead log and shared-memory files sqlite keeps beside a database
#: it has open: a read of the database touches them, and they hold no data
#: of their own, so a test that only reads the real database leaves it as it
#: was.
_SQLITE_SIDECARS = ("-shm", "-wal")


def _snapshot(directory):
    """Name, size and mtime of every entry directly in ``directory``, and the
    text of the small marker files, or None when it does not exist."""
    if not os.path.isdir(directory):
        return None
    entries = {}
    for entry in sorted(os.scandir(directory), key=lambda e: e.name):
        if entry.name.endswith(_SQLITE_SIDECARS):
            continue
        stat = entry.stat(follow_symlinks=False)
        content = None
        if entry.is_file(follow_symlinks=False) and stat.st_size < 4096:
            with open(entry.path, encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        entries[entry.name] = (stat.st_size, stat.st_mtime_ns, content)
    return entries


_REAL_VDB_SNAPSHOT = _snapshot(_REAL_VDB_DIR)


def pytest_sessionfinish(session, exitstatus):
    """Fail the run when a test changed the real vulnerability database
    directory (a marker file, a download staging directory, a data file)."""
    after = _snapshot(_REAL_VDB_DIR)
    if after == _REAL_VDB_SNAPSHOT:
        return
    changed = sorted(
        name
        for name in set(after or {}) | set(_REAL_VDB_SNAPSHOT or {})
        if (after or {}).get(name) != (_REAL_VDB_SNAPSHOT or {}).get(name)
    )
    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    message = f"tests changed the real vdb directory {_REAL_VDB_DIR}: {', '.join(changed)}"
    if reporter is not None:
        reporter.write_line(message, red=True)
    session.exitstatus = 1


# vdb's published defaults. vdb reads VDB_DATABASE_URL and
# VDB_APP_ONLY_DATABASE_URL once at import, so clearing the environment alone
# does not undo a value the CI job set.
_VDB_DEFAULT_URL = "ghcr.io/appthreat/vdb7-full:v7.0.x-xz"
_VDB_DEFAULT_APP_ONLY_URL = "ghcr.io/appthreat/vdb7-app-only:v7.0.x-xz"


@pytest.fixture(autouse=True)
def _isolate_vdb_selection(monkeypatch):
    """Keep the database selection a test sees independent of the caller's
    environment. CI jobs pin VDB_DATABASE_URL to a small image for their real
    scans; tests that need a pin set one themselves."""
    from vdb.lib import config as vdb_config

    for name in (
        "VDB_DATABASE_URL",
        "VDB_APP_ONLY_DATABASE_URL",
        "USE_VDB_10Y",
        "VDB_USE_SHARDS",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(vdb_config, "VDB_DATABASE_URL", _VDB_DEFAULT_URL)
    monkeypatch.setattr(vdb_config, "VDB_APP_ONLY_DATABASE_URL", _VDB_DEFAULT_APP_ONLY_URL)


@pytest.fixture(autouse=True)
def _restore_fetch_license():
    """Undo the FETCH_LICENSE value a scan's setup writes into os.environ.

    The license stage turns itself on by setting the variable for cdxgen, and
    ``monkeypatch.delenv(..., raising=False)`` records nothing when it was
    unset, so without this a license test turns the license stage on for
    every scan run after it."""
    import os

    saved = os.environ.get("FETCH_LICENSE")
    yield
    if saved is None:
        os.environ.pop("FETCH_LICENSE", None)
    else:
        os.environ["FETCH_LICENSE"] = saved


@pytest.fixture(autouse=True)
def _isolate_vdb_data_dir(monkeypatch, tmp_path_factory):
    """Point every vdb and dep-scan data location at a per-test directory.

    vdb binds the data, cache and shard directories at import from VDB_HOME,
    VDB_CACHE and VDB_SHARDS_DIR and derives its database file names from
    them, so the module attributes and the environment are both moved. A test
    that wants a particular directory sets it itself, after this fixture."""
    from vdb.lib import config as vdb_config

    home = str(tmp_path_factory.mktemp("vdb-home"))
    cache = str(tmp_path_factory.mktemp("vdb-cache"))
    monkeypatch.setenv("VDB_HOME", home)
    monkeypatch.setenv("VDB_CACHE", cache)
    monkeypatch.delenv("VDB_SHARDS_DIR", raising=False)
    monkeypatch.setattr(vdb_config, "DATA_DIR", home)
    monkeypatch.setattr(vdb_config, "CACHE_DIR", cache)
    monkeypatch.setattr(vdb_config, "VDB_BIN_FILE", os.path.join(home, "data.vdb7"))
    monkeypatch.setattr(vdb_config, "VDB_BIN_INDEX", os.path.join(home, "data.index.vdb7"))
    monkeypatch.setattr(vdb_config, "VDB_METADATA_FILE", os.path.join(home, "vdb.meta"))
    monkeypatch.setattr(vdb_config, "VDB_SHARDS_DIR", os.path.join(home, "shards"))


@pytest.fixture(autouse=True)
def _hermetic_user_config(monkeypatch, tmp_path_factory):
    """Keep a test's configuration independent of the machine it runs on.

    The user's own depscan.toml is read from the home or configuration
    directory (``HOME``, ``XDG_CONFIG_HOME``, or ``APPDATA`` on Windows),
    and the scan options read ``DEPSCAN_*`` and a few older variables, so a
    developer's file or shell would change what a test sees. Every test gets
    an empty home with those directories inside it and none of the variables.
    ``RUSTUP_HOME`` and ``CARGO_HOME`` keep pointing at the real toolchain.
    ``USERPROFILE`` is left alone: Windows resolves its known folders
    (``LOCALAPPDATA`` among them, which vulnerability-db reads at import)
    from the profile, and a profile path that is not a real profile makes
    that lookup fail.
    A test that needs a user file writes one at
    ``depscan.lib.tomlparse.user_config_path()``.
    """
    from depscan.lib import tomlparse

    # Toolchains that keep their state under the real home (rustup's default
    # toolchain, cargo's registry) stay where they are, so a test that runs
    # one of them still finds it.
    for variable, directory in (("RUSTUP_HOME", ".rustup"), ("CARGO_HOME", ".cargo")):
        kept = os.path.join(os.path.expanduser("~"), directory)
        if variable not in os.environ and os.path.isdir(kept):
            monkeypatch.setenv(variable, kept)
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("APPDATA", str(home / "AppData" / "Roaming"))
    internal_variables = ("CDXGEN_INTERNAL_PACKAGE_PREFIX", "CDXGEN_INTERNAL_PACKAGE_PREFIX_FILE")
    for name in [*os.environ, *tomlparse.DEST_TO_ENV.values()]:
        if (
            name.startswith("DEPSCAN_")
            or name in tomlparse.DEST_TO_ENV.values()
            or name in internal_variables
        ):
            monkeypatch.delenv(name, raising=False)
    tomlparse.reset_warnings()
    return home


#: The smallest cdx-audit report a completed direct audit writes: no
#: findings, the shape version the reports carry since dep-scan started
#: reading them.
EMPTY_AUDIT_REPORT = {
    "version": 1,
    "auditMode": "direct",
    "results": [],
    "summary": {"totalFindings": 0, "skippedTargets": 0, "erroredTargets": 0},
}


def fake_cdx_audit(monkeypatch, calls, report=None, version="13.9.0"):
    """Stub the cdx-audit runner the risk stage calls.

    The stage's positive control: a scan whose supply-chain check ran
    records the run in ``calls["risk"]`` with the argument list it handed
    the runner. The stub writes ``report`` (the empty report unless a test
    passes its own) to the ``--report-file`` path the stage chose, exactly
    what a real run leaves behind.
    """
    import json
    from pathlib import Path

    from depscan.lib import cdx_audit as cdx_audit_module

    audit_report: dict = report or EMPTY_AUDIT_REPORT

    def fake_run(cmd, args):
        calls.setdefault("risk", []).append(list(args))
        path = args[args.index("--report-file") + 1]
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps(audit_report))
        return cdx_audit_module.CdxAuditResult(
            report=audit_report,
            findings_count=(audit_report.get("summary") or {}).get("totalFindings", 0),
            results=list(audit_report.get("results") or []),
        )

    monkeypatch.setattr(cdx_audit_module, "find_cdx_audit_cmd", lambda: "cdx-audit-fake")
    monkeypatch.setattr(cdx_audit_module, "cdx_audit_version", lambda cmd: version)
    monkeypatch.setattr(cdx_audit_module, "run_cdx_audit", fake_run)
    return calls


@pytest.fixture(autouse=True)
def _same_console_decision_everywhere(monkeypatch):
    """Make a test's console decision independent of where the suite runs.

    A coding agent, a CI service and a plain terminal each set variables that
    change whether dep-scan draws live output. A test that needs one sets it
    itself, after this fixture has cleared them, so the suite gives the same
    result in all three places. The run mode of an earlier command is reset
    too, because one process normally runs one command.
    """
    from depscan.lib import logger

    for name in (
        *logger.CI_VARIABLES,
        *(variable for variable, _tool in logger.AGENT_MARKERS),
        "DEPSCAN_INTERACTIVE",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(logger, "_run_mode", {"json": False, "quiet": False, "service": ""})


@pytest.fixture
def clean_run(monkeypatch):
    """No CI, agent, colour or override variable, a normal TERM, and a run
    that is plain text on a terminal until a test says otherwise."""
    from depscan.lib import logger

    for name in (
        *logger.CI_VARIABLES,
        *(variable for variable, _tool in logger.AGENT_MARKERS),
        "DEPSCAN_INTERACTIVE",
        "FORCE_COLOR",
        "NO_COLOR",
        "CONSOLE_COLOR_SCHEME",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setattr(logger, "_is_terminal", lambda stream=None: True)
    return monkeypatch
