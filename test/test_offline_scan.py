"""The offline guarantee, held with outbound sockets refused.

An offline scan must answer from the local database and never open a
connection. The scan here runs in process through the scan verb itself, so
``--offline`` goes through the same option resolution as on the command
line, over a BOM fixture and against a small real database built with vdb's
own functions. It also asks for the license check, which needs the network,
with ``FETCH_LICENSE=true`` inherited from the environment, so the run must
record that check as not assessed instead of fetching or skipping it.

While the scan runs, ``socket.socket.connect``, ``connect_ex``, ``sendto``,
``socket.create_connection`` and ``socket.getaddrinfo`` raise; positive
controls prove each patch is armed by letting a deliberate attempt hit it.
The guard covers this Python process only. The tools the scan starts as
child processes (cdxgen, the toolchains it runs, cdx-audit) are covered by
the offline scan workflow, which runs offline scans in the container with
networking disabled and traces every connect the processes make.
"""

import argparse
import json
import os
import shutil
import socket
from datetime import datetime, timezone
from pathlib import Path

import pytest

from depscan.commands import scan as scan_verb

NPM_PURL = "pkg:npm/lodash.isboolean@3.0.3"
PYPI_PURL = "pkg:pypi/django-cors-headers@3.4.0"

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
]


def _ingest_synthetic_db(db_dir):
    """A small full database with npm and pypi rows, built with vdb's own
    source and store, so the offline scan answers from local data."""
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
def offline_vdb(tmp_path, monkeypatch):
    """An isolated database home holding a small real database, so the scan
    answers from local data only."""
    from vdb.lib import config, db as db_lib

    home = tmp_path.resolve() / "vdb-home"
    home.mkdir()
    monkeypatch.setenv("VDB_HOME", str(home))
    monkeypatch.setattr(config, "DATA_DIR", str(home))
    monkeypatch.setattr(config, "VDB_BIN_FILE", str(home / "data.vdb7"))
    monkeypatch.setattr(config, "VDB_BIN_INDEX", str(home / "data.index.vdb7"))
    monkeypatch.setattr(config, "VDB_SHARDS_DIR", str(home / "shards"))
    db_file, index_file = _ingest_synthetic_db(str(tmp_path.resolve() / "full-db"))
    shutil.copy(db_file, str(home / "data.vdb7"))
    shutil.copy(index_file, str(home / "data.index.vdb7"))
    db_lib.reset_connections()
    yield home
    db_lib.reset_connections()


class SocketGuard:
    """Refuse every outbound connection and record the attempts."""

    def __init__(self):
        self.attempts = []


#: The patched entry points: (owner, attribute, a call that reaches it).
_GUARDED = (
    (socket.socket, "connect", lambda s: s.connect(("127.0.0.1", 1))),
    (socket.socket, "connect_ex", lambda s: s.connect_ex(("127.0.0.1", 1))),
    (socket.socket, "sendto", lambda s: s.sendto(b"x", ("127.0.0.1", 1))),
    (socket, "create_connection", lambda s: socket.create_connection(("127.0.0.1", 1))),
    (socket, "getaddrinfo", lambda s: socket.getaddrinfo("example.com", 443)),
)


@pytest.fixture
def socket_guard(monkeypatch):
    guard = SocketGuard()

    def refuse(name):
        def _refuse(*args, **kwargs):
            guard.attempts.append(f"{name}: {args!r}")
            raise AssertionError(f"the offline scan attempted network access via {name}")

        return _refuse

    for owner, attribute, _call in _GUARDED:
        monkeypatch.setattr(owner, attribute, refuse(attribute))
    # Positive controls: with the guard armed, a deliberate attempt through
    # each entry point is refused by the patch, not by the operating system.
    for _owner, attribute, call in _GUARDED:
        attempt = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            with pytest.raises(AssertionError, match=attribute):
                call(attempt)
        finally:
            attempt.close()
    assert len(guard.attempts) == len(_GUARDED), guard.attempts
    guard.attempts.clear()
    return guard


def _write_bom(path: Path) -> str:
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"name": "app", "type": "application"}},
        "components": [
            {
                "name": "lodash.isboolean",
                "version": "3.0.3",
                "purl": NPM_PURL,
                "bom-ref": NPM_PURL,
                "type": "library",
            },
            {
                "name": "django-cors-headers",
                "version": "3.4.0",
                "purl": PYPI_PURL,
                "bom-ref": PYPI_PURL,
                "type": "library",
            },
        ],
    }
    path.write_text(json.dumps(bom), encoding="utf-8")
    return str(path)


def _scan_args(argv):
    """The scan verb's namespace for ``argv``, parsed by its own parser."""
    parser = argparse.ArgumentParser(prog="depscan scan")
    scan_verb.add_scan_options(parser)
    return parser.parse_args(argv)


def test_offline_scan_answers_without_touching_the_network(
    offline_vdb, socket_guard, tmp_path, monkeypatch
):
    """The offline scan verb over a BOM opens no connection, answers from
    the local database, and records the requested license check as not
    assessed although FETCH_LICENSE=true was inherited."""
    monkeypatch.setenv("FETCH_LICENSE", "true")
    monkeypatch.setenv("CDXGEN_FETCH_PKG_METADATA", "true")
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports_dir = tmp_path / "reports"
    args = _scan_args(
        [
            bom,
            "--offline",
            "--checks",
            "vulnerabilities,license",
            "--reports-dir",
            str(reports_dir),
            "--no-vuln-table",
        ]
    )
    exit_code = scan_verb.run(args)
    assert socket_guard.attempts == [], "the offline scan attempted network access: " + "; ".join(
        socket_guard.attempts
    )
    assert exit_code in (0, 1), exit_code
    # Positive control: the scan matched from the local database, so a run
    # that simply did nothing would not pass.
    document = json.loads((reports_dir / "depscan.findings.json").read_text(encoding="utf-8"))
    rules = {finding.get("rule") for finding in document["findings"]}
    assert {"CVE-2024-0001", "CVE-2024-0002"} <= rules, rules
    manifest = json.loads((reports_dir / "depscan.manifest.json").read_text(encoding="utf-8"))
    licenses = [stage for stage in manifest["stages"] if stage.get("name") == "licenses"]
    assert licenses, manifest["stages"]
    assert licenses[0]["status"] == "not-assessed", licenses[0]
    assert "needs network access; --offline was set" in " ".join(
        licenses[0].get("notAssessed") or []
    )
    # The environment the caller gave the process comes back after the scan.
    assert os.environ.get("FETCH_LICENSE") == "true"
    assert os.environ.get("CDXGEN_FETCH_PKG_METADATA") == "true"
