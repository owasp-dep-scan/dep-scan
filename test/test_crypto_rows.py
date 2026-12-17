"""Tests for the row model of the `depscan crypto` view over a real scan.

``test/data/crypto-rows-scan`` is the scan directory `depscan scan --profile
research --checks crypto` wrote for ``contrib/corpus/fixtures/crypto-polyglot-fixture``
with cdxgen, golem, rusi and dosai from their main branches (see the README
beside it for the cuts). A row is one use of one asset at one location in
one project; findings, decisions and reach join on that identity.
"""

import json
import os
import shutil

import pytest

from depscan.lib import crypto_view

DATA = os.path.join(os.path.dirname(__file__), "data", "crypto-rows-scan")


@pytest.fixture
def recorded_scan(tmp_path):
    """A writable copy of the recorded crypto scan directory."""
    target = tmp_path / "scan"
    shutil.copytree(DATA, target)
    return target


def _edit_manifest(scan, edit):
    path = scan / "depscan.manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    edit(manifest)
    path.write_text(json.dumps(manifest), encoding="utf-8")


def _loaded(scan):
    from depscan import api

    result = api.load_scan(str(scan))
    return result, crypto_view.view_for_result(result)


# --- the manifest of a real crypto scan ---------------------------------------


def test_the_manifest_of_a_real_crypto_scan_validates(recorded_scan):
    from analysis_lib.findings.schemas import validate

    manifest = json.loads((recorded_scan / "depscan.manifest.json").read_text(encoding="utf-8"))
    validate("depscan-manifest", manifest)
    entry = next(item for item in manifest["analyzers"] if item["name"] == "crypto")
    assert entry["cbom"] == "depscan.cbom.json"
    assert entry["run"]["coverage"]["languages"]["go"]["status"] == "assessed"
    assert any(item["role"] == "cbom" for item in manifest["files"])


def test_list_crypto_answers_on_a_real_crypto_scan(recorded_scan):
    from depscan.mcp_server import tools

    page, items, _dir = tools.list_crypto_tool(
        {"scan_dir": str(recorded_scan)}, [str(recorded_scan.parent)]
    )
    assert page["total"] > 0 and items
    assert page["coverage"]["go"]["status"] == "assessed"
    findings, _, _ = tools.list_findings_tool(
        {"scan_dir": str(recorded_scan)}, [str(recorded_scan.parent)]
    )
    assert findings
