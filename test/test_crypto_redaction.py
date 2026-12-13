import argparse
import base64
import json
import logging
import secrets
import shutil
import textwrap
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    shutil.which("cdxgen") is None,
    reason="cdxgen is not installed on this machine; the live crypto scans need it",
)

PASSWORD = "p32-redaction-password"
API_KEY = "p32-redaction-api-key-7f3b"


def _throwaway_key() -> str:
    """A private-key-shaped PEM block of random bytes, generated for this
    test. Nothing parses it as a key; the test only needs a body no report
    may repeat."""
    body = base64.b64encode(secrets.token_bytes(1190)).decode("ascii")
    lines = textwrap.wrap(body, 64)
    return "-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END PRIVATE KEY-----\n"


def _write_tree(tmp_path, key):
    tree = tmp_path / "redact-src"
    (tree / "keys").mkdir(parents=True)
    (tree / "keys" / "service.pem").write_text(key)
    (tree / ".env").write_text(f"SERVICE_API_KEY={API_KEY}\nSERVICE_URL=https://service.invalid\n")
    (tree / "settings.py").write_text(
        f'DATABASE_URL = (\n    "postgres://service_user:{PASSWORD}@db.invalid:5432/service"\n)\n'
    )
    (tree / "requirements.txt").write_text("idna==3.7\n")
    return tree


def _scanned_bytes(directory: Path):
    """Every file under a directory as (path, bytes), read in Python so the
    search needs no external grep."""
    for path in sorted(directory.rglob("*")):
        if path.is_file():
            yield path, path.read_bytes()


def _holding(directory: Path, needle: str):
    wanted = needle.encode("utf-8")
    return [str(path) for path, data in _scanned_bytes(directory) if wanted in data]


def test_the_three_values_stay_out_of_the_scan_directory(tmp_path, monkeypatch):
    from depscan import api
    from depscan.lib import vdb_setup
    from depscan.commands import build_parser
    from depscan.commands import checks as checks_table
    from depscan.commands.scan import _apply_target_options, detect_kind, scan_namespace

    key = _throwaway_key()
    key_body = [line for line in key.splitlines() if "-----" not in line]
    tree = _write_tree(tmp_path, key)
    # Positive control: each value is in the source tree, so an absent value
    # in the reports means the scan kept it out, not that it was never there.
    assert _holding(tree, PASSWORD) == [str(tree / "settings.py")]
    assert _holding(tree, API_KEY) == [str(tree / ".env")]
    for line in key_body:
        assert _holding(tree, line) == [str(tree / "keys" / "service.pem")]

    # The conftest points the vdb at an empty per-test directory. The crypto
    # reports do not read advisories, so the scan needs a database that
    # opens, not one that holds rows: the usability guard is bypassed and
    # the real database is never touched.
    monkeypatch.setattr(vdb_setup, "ensure_vdb_usable", lambda: None)
    out = tmp_path / "scan-out"
    tokens = [
        "scan",
        str(tree),
        "-t",
        "python",
        "--checks",
        "crypto",
        "--profile",
        "offline",
        "--reports-dir",
        str(out),
    ]
    args = build_parser().parse_args(tokens)
    resolution = checks_table.resolve(args)
    options = argparse.Namespace(**vars(scan_namespace(args, resolution=resolution)))
    kind, _ = detect_kind(str(tree))
    _apply_target_options(options, str(tree), kind, args, resolution)
    options.reports_dir = str(out)
    options.no_banner = True
    from depscan.lib.logger import LOG

    logged = []

    class _Collect(logging.Handler):
        def emit(self, record):
            if record.levelno >= logging.WARNING:
                logged.append((record.levelname, record.getMessage()))

    handler = _Collect(level=logging.WARNING)
    LOG.addHandler(handler)
    try:
        api.scan(options, render=False)
    finally:
        LOG.removeHandler(handler)

    assert any(path.is_file() for path in out.rglob("*")), "the scan wrote no reports"
    assert _holding(out, PASSWORD) == [], (
        "the connection string's password is in the scan directory"
    )
    assert _holding(out, API_KEY) == [], "the .env API key is in the scan directory"
    # The key's body is the value to keep out; its header travels with any
    # PEM the reports legitimately name.
    for line in key_body:
        assert _holding(out, line) == [], "the private key's body is in the scan directory"

    # An offline crypto-only scan completes every stage it ran and logs no
    # error: the audit's registry and upstream gaps belong to the
    # supply-chain check, which this scan did not ask for.
    manifest = json.loads((out / "depscan.manifest.json").read_text(encoding="utf-8"))
    stages = {stage["name"]: stage["status"] for stage in manifest["stages"]}
    assert stages["crypto"] == "completed" and stages["risk"] == "completed"
    assert [entry for entry in logged if entry[0] != "WARNING"] == [], "the scan logged an error"
