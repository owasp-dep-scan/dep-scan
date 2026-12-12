"""The crypto scan writes no key material into its reports.

A tree holding a private key, a password inside a connection string and
an API key in its .env file is scanned with the crypto check, and the
grep command the report records runs over the scan directory: none of the
three values may appear anywhere outside the scanned source itself. The
private key below is a throwaway generated for this test, never a real
one.
"""

import os
import shutil
import subprocess

import pytest

from vdb.lib import config as _vdb_config

#: The machine's own database directory, captured before the session's
#: conftest moves the vdb locations per test.
_REAL_DATA_DIR = str(_vdb_config.DATA_DIR)

pytestmark = pytest.mark.skipif(
    shutil.which("cdxgen") is None,
    reason="cdxgen is not installed on this machine; the live crypto scans need it",
)


@pytest.fixture
def real_vdb(monkeypatch):
    """Point the scan at the machine's own database, undoing the session's
    per-test isolation: the scan under test needs a database that opens,
    not the advisories in it."""
    if not os.path.isfile(os.path.join(_REAL_DATA_DIR, "data.vdb7")):
        pytest.skip("no local vulnerability database; the live crypto scan needs one")
    monkeypatch.setenv("VDB_HOME", _REAL_DATA_DIR)
    monkeypatch.setattr(_vdb_config, "DATA_DIR", _REAL_DATA_DIR)
    monkeypatch.setattr(_vdb_config, "VDB_BIN_FILE", os.path.join(_REAL_DATA_DIR, "data.vdb7"))
    monkeypatch.setattr(
        _vdb_config, "VDB_BIN_INDEX", os.path.join(_REAL_DATA_DIR, "data.index.vdb7")
    )
    monkeypatch.setattr(_vdb_config, "VDB_METADATA_FILE", os.path.join(_REAL_DATA_DIR, "vdb.meta"))

#: A throwaway RSA private key, generated for this test only.
THROWAWAY_KEY = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD0CYB1Az/0uRj9
e6Nq3B3GR6r6AgYMce3rsIQjjOhj7vL8JWjTimP9+KTmaCLQdPomlFCcEUiZbnOf
8xFK0lo52KqnPUizs7in2vu0hgDoaoHDCH0FxKxM1Y0v434dJ7JA5lCY00IlI2TF
07tmz7WuMAExRa8WBRga2L42h+wo6FSgymTvMdF/1Lduz6Ne3Kr6KaFZZdjkN3rx
GKOL8/oOWX/UBlwXI1TXwVm6I1viPt5erBPGTA2hhCtaIgrAzeIOx73WHwqwqPac
bwk1H3VlmzPP9GncAvhFGVQMIFoxZlNMuEwoex7O4ZBeOHQc2NkxancymzClgAQG
XYMZv/6hAgMBAAECggEABLkdewJIn9GAaXlF5mHHSx7oaRNeg2mV8yYa6BrcRXEe
s3zsPX4h6VypYR7YR+ZgMCyGHv+mAvdyciDGy57UrYZ/JsqIsnbsuLW0IfxHFqh3
TYdvv0OdObVXQLtNhcYesOsuOZd64ffwbZRfhd3YtmveHYproRyREOWzkH/O5SOg
kOIkj2yWYAnnQiYjunFCVfxbjrLuM2Gv/4+RIvR2BWH6+AbgfZbFu8IE4cL4aqFn
FESgzbFsG0mm/CreihJ6NMK1XkcPvocSb6kSL2Qh9VnfFTFNtjpmmT/33OsI+keA
XDc/JWku9OYIKX+TmnjsNEu5kK0v+Fy4whSwpDc1gQKBgQD9Rgb5fuP4TlkoShMt
sAR6/oWxJBYgc+cOdX2sJLtuiYsUBMMqR3osN7g/J0LzGzQ+BbPSAvttFzQbz1zh
KYAgf+6vAqzMoDnyw2RPaMVccAEg1Uiha6kWokNnbhHjmTiPiV9If5UVAFj+AiD/
XFuIN1IlDW/922d6zFu8XqbHIQKBgQD2qgVPGy20IeRZUHCfUZb/X/3rcPXZ/iPO
YEhFjOe69gM/gCbaZrn6UYLl08zqdPjJC2T29wgvoCPRY+J0hnQ67BQChgi9HA6S
4Mq6G87d0huvtGap3KDIgnXU0xt+83Wxzpc2JecEdfCIUAwboO4AbB+NOzlpCIkY
D0/VJIvHgQKBgQDJVV57/Nu56oZDWccvHWoiX6vlKfuQ5rG5M7qoGjcI4ru1OSfv
twwulEiZo1s8J9b6qsvMWWSGztg0dz2tG7FnpGsXoje9Hm2SRrK50V56Yerzr7hh
4VRz0p9kXAJKe+WTbK9a0ViwbitQGF8kv8VfXiKlo63wDfaPjl4qOs+3IQKBgD+k
HFyNqZwZRn5Yx8YDWg8nqC7v5S7KaFid9Oek9EEDqlDe8qdU69UO5NQBcpRne6z7
eKBTmlQXYEZtHAdujVyKfpssE+Me8w+oWgXsmNIYnLYXuIlI+F7jch1oHmcBz7MB
l3gMDW/UMiwpYwZZ3i5Tt0xMJILaBe0kPjfDByGBAoGAL4wzIrzHW9cyC4kEdveJ
T9eew/SP4n2mAEdfMCEHx4S/aTM0rF34W4p8a+qkxFmsSzdOZpIgNRq+/IPMMg2R
W8qgYz1bK2hiImPzHLqpUSijkAx+/pZ9w2HLkhj57OytNHGBf96964NN0R/w+yvk
L67piN44+zjkLFnJpMdA5LM=
-----END PRIVATE KEY-----"""

PASSWORD = "p32-redaction-password"
API_KEY = "p32-redaction-api-key-7f3b"


def _write_tree(tmp_path):
    tree = tmp_path / "redact-src"
    (tree / "keys").mkdir(parents=True)
    (tree / "keys" / "service.pem").write_text(THROWAWAY_KEY)
    (tree / ".env").write_text(
        f"SERVICE_API_KEY={API_KEY}\nSERVICE_URL=https://service.invalid\n"
    )
    (tree / "settings.py").write_text(
        "DATABASE_URL = (\n"
        '    "postgres://service_user:{PASSWORD}@db.invalid:5432/service"\n'
        ")\n"
    )
    (tree / "requirements.txt").write_text("idna==3.7\n")
    return tree


def test_the_three_values_stay_out_of_the_scan_directory(tmp_path, real_vdb):
    import argparse

    from depscan import api
    from depscan.commands import build_parser
    from depscan.commands import checks as checks_table
    from depscan.commands.scan import _apply_target_options, detect_kind, scan_namespace

    tree = _write_tree(tmp_path)
    out = tmp_path / "scan-out"
    tokens = [
        "scan", str(tree),
        "-t", "python",
        "--checks", "crypto",
        "--profile", "offline",
        "--reports-dir", str(out),
    ]
    args = build_parser().parse_args(tokens)
    resolution = checks_table.resolve(args)
    options = argparse.Namespace(**vars(scan_namespace(args, resolution=resolution)))
    kind, _ = detect_kind(str(tree))
    _apply_target_options(options, str(tree), kind, args, resolution)
    options.reports_dir = str(out)
    options.no_banner = True
    api.scan(options, render=False)

    for value, name in (
        (PASSWORD, "the connection string's password"),
        (API_KEY, "the .env API key"),
    ):
        run = subprocess.run(
            ["grep", "-rl", value, str(out)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert run.returncode == 1, (
            f"{name} appears in the scan directory: {run.stdout}"
        )
    # The key's body is the value to keep out; its header travels with any
    # PEM the reports legitimately name.
    body = [line for line in THROWAWAY_KEY.splitlines() if "-----" not in line]
    for line in body:
        run = subprocess.run(
            ["grep", "-rlF", line, str(out)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert run.returncode == 1, (
            f"the private key's body appears in the scan directory: {run.stdout}"
        )
