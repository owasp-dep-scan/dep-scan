"""The offline guarantee, held with outbound sockets refused.

An offline scan must answer from the local database and never open a
connection. The scan here runs in process through the Python API over a BOM
fixture, against a small real database built with vdb's own functions, while
``socket.socket.connect`` and ``socket.create_connection`` raise; a positive
control proves the guard is armed by letting a deliberate attempt hit it.
"""

import json
import os
import shutil
import socket
from datetime import datetime, timezone
from pathlib import Path

import pytest

from depscan import api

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


@pytest.fixture
def socket_guard(monkeypatch):
    guard = SocketGuard()

    def refuse(name):
        def _refuse(*args, **kwargs):
            guard.attempts.append(f"{name}: {args!r}")
            raise AssertionError(
                f"the offline scan attempted a network connection via {name}"
            )

        return _refuse

    monkeypatch.setattr(socket.socket, "connect", refuse("socket.connect"))
    monkeypatch.setattr(socket, "create_connection", refuse("create_connection"))
    # Positive control: with the guard armed, a deliberate connection
    # attempt is refused by the patch, not by the operating system.
    attempt = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    with pytest.raises(AssertionError, match="socket.connect"):
        attempt.connect(("127.0.0.1", 1))
    attempt.close()
    assert guard.attempts, "the positive control never reached the guard"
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


def test_offline_scan_answers_without_touching_the_network(
    offline_vdb, socket_guard, tmp_path
):
    """The whole in-process offline scan over a BOM opens no connection and
    still answers from the local database."""
    bom = _write_bom(tmp_path / "given.cdx.json")
    options = api.scan_options(
        bom=bom,
        reports_dir=str(tmp_path / "reports"),
        no_banner=True,
        vdb_offline=True,
        risk_audit=False,
        cdxgen_server=None,
        bom_engine="CdxgenGenerator",
        reachability_analyzer="off",
    )
    result = api.scan(options, render=False)
    # Positive controls: the scan matched from the local database, so a run
    # that simply did nothing would not pass.
    vulnerabilities = [
        vuln
        for tscan in result.types
        for vuln in (tscan.vulnerabilities or [])
    ]
    assert vulnerabilities, "the local database answered nothing"
    assert any(NPM_PURL in json.dumps(v) for v in vulnerabilities)
    assert socket_guard.attempts == [], (
        "the offline scan opened a network connection: "
        + "; ".join(socket_guard.attempts)
    )
