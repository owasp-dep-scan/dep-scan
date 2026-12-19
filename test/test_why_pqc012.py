"""PQC-012 over a recorded scan.

``test/data/crypto-pqc012-scan`` is the scan directory ``depscan scan
--profile research --checks crypto`` wrote for ``test/data/crypto-pqc012-tree``
(a Go module whose go.mod states ``godebug tlsauth=pq``) with the Go 1.26.12
toolchain on the PATH. cdxgen recorded the godebug setting and the resolved
toolchain on the metadata component, and cdx-audit reported the rule.
"""

import json
import os
import shutil

import pytest

from depscan import api
from depscan.lib import why_crypto, why_render

DATA = os.path.join(os.path.dirname(__file__), "data", "crypto-pqc012-scan")


@pytest.fixture
def recorded_scan(tmp_path):
    target = tmp_path / "scan"
    shutil.copytree(DATA, target)
    return target


def _finding(result):
    findings = [f for f in result.findings if f.get("rule") == "PQC-012"]
    assert len(findings) == 1
    return findings[0]


def test_the_rule_fires_on_the_properties_cdxgen_recorded(recorded_scan):
    result = api.load_scan(str(recorded_scan))
    finding = _finding(result)
    assert finding["category"] == "crypto"
    assert finding["severity"] == "high"
    assert finding["producer"]["name"] == "cdx-audit"
    props = {p["name"]: p["value"] for p in finding.get("properties") or []}
    assert props["cdx-audit:category"] == "cbom-pqc"
    sbom = json.loads((recorded_scan / "sbom-universal.cdx.json").read_text())
    recorded = {p["name"]: p["value"] for p in sbom["metadata"]["component"]["properties"]}
    assert recorded["cdx:go:godebug"] == "tlsauth=pq"
    assert recorded["cdx:go:resolvedToolchain"].startswith("1.26.")


def test_the_finding_belongs_to_the_update_action(recorded_scan):
    result = api.load_scan(str(recorded_scan))
    finding = _finding(result)
    view = api.crypto(result)
    entry = next(f for f in view["findings"] if f["id"] == finding["id"])
    assert entry["pqcAction"] == "update"
    assert entry["kind"] == "migration"


def test_why_explains_the_finding_from_the_rule_data(recorded_scan):
    result = api.load_scan(str(recorded_scan))
    finding = _finding(result)
    document = why_crypto.crypto_document(finding)
    assert document is not None
    assert document["kind"] == "migration"
    assert "tlsauth=pq" in document["matters"]["ruleMessage"]
    assert "go1.27.5" in document["replacement"]["mitigation"]
    assert "cdx:go:resolvedToolchain" in document["citation"]["ruleDescription"]
    text = why_render.render_text(api.why(result, finding["id"]))
    assert "PQC-012" in text
    assert "Move the project to go1.27.5" in text
