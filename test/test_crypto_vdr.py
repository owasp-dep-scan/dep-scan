"""Tests for the crypto entries of the VDR and the readers that load it.

``test/data/crypto-vdr-scan`` is the scan directory ``depscan scan --profile
research --checks crypto --offline`` wrote for a small Go project with a
certificate and a TLS configuration (see the README beside it). Its VDR was
written by the scan, with the entries of the three crypto findings the scan
found (PQC-001 on a key exchange, PQC-002 on a package, PQC-006 on a
certificate), so the tests read real tool output. A hand-built record
appears only where the tools cannot produce the case (an advisory beside
the crypto entries needs a vulnerability database, which an offline scan
has none of, and a decision needs a person), with a comment saying so.
"""

import copy
import json
import os
import shutil

import pytest
from analysis_lib.findings import schemas
from analysis_lib.findings.vdr_write import (
    advisory_entries,
    crypto_entries,
    crypto_component_index,
    is_crypto_entry,
    left_out_text,
    sync_vdr_crypto,
)

from depscan import api

DATA = os.path.join(os.path.dirname(__file__), "data", "crypto-vdr-scan")
VDR = "depscan-universal.vdr.json"


@pytest.fixture
def scan(tmp_path):
    target = tmp_path / "scan"
    shutil.copytree(DATA, target)
    return target


def _json(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _findings(scan):
    return [
        finding
        for finding in _json(os.path.join(str(scan), "depscan.findings.json"))["findings"]
        if finding.get("category") == "crypto"
    ]


def _props(entry):
    return {prop["name"]: prop["value"] for prop in entry.get("properties") or []}


@pytest.fixture
def bare_vdr(scan):
    """The scan's VDR with the crypto entries the scan wrote taken out, so a
    test can run the sync itself."""
    path = os.path.join(str(scan), VDR)
    document = _json(path)
    assert any(is_crypto_entry(entry) for entry in document["vulnerabilities"])
    document["vulnerabilities"] = advisory_entries(document["vulnerabilities"])
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle)
    return path


def test_the_scan_wrote_one_entry_per_finding_with_a_crypto_marker(scan):
    document = _json(os.path.join(str(scan), VDR))
    entries = document["vulnerabilities"]
    assert sorted(entry["id"] for entry in entries) == ["PQC-001", "PQC-002", "PQC-006"]
    refs = [entry["bom-ref"] for entry in entries]
    assert len(set(refs)) == 3 and all(ref.startswith("depscan/crypto/") for ref in refs)
    assert all(is_crypto_entry(entry) for entry in entries)
    assert all(entry["source"]["name"] == "OWASP dep-scan crypto" for entry in entries)
    components = {component["bom-ref"] for component in document["components"]}
    components.add(document["metadata"]["component"]["bom-ref"])
    for entry in entries:
        assert entry["affects"] and all(affect["ref"] in components for affect in entry["affects"])


def test_a_finding_that_names_a_package_affects_the_package(bare_vdr, scan):
    appended, left_out = sync_vdr_crypto(_findings(scan), [bare_vdr])
    assert appended == 3 and left_out == []
    entries = {entry["id"]: entry for entry in _json(bare_vdr)["vulnerabilities"]}
    # PQC-002 names no asset, only the package its purl names.
    assert entries["PQC-002"]["affects"] == [{"ref": "pkg:golang/example.com/t"}]
    # The certificate finding affects the certificate and no algorithm.
    refs = [affect["ref"] for affect in entries["PQC-006"]["affects"]]
    assert len(refs) == 1 and refs[0].startswith("crypto/certificate/")


def test_a_second_sync_adds_nothing_and_leaves_nothing_out(bare_vdr, scan):
    findings = _findings(scan)
    first = sync_vdr_crypto(findings, [bare_vdr])
    second = sync_vdr_crypto(findings, [bare_vdr])
    assert first == (3, [])
    assert second == (0, [])


def test_a_certificate_entry_does_not_call_the_common_name_an_algorithm(scan):
    entries = {
        entry["id"]: entry for entry in _json(os.path.join(str(scan), VDR))["vulnerabilities"]
    }
    # The producer's crypto:algorithm for PQC-006 is the certificate's common name.
    assert "depscan:crypto:algorithm" not in _props(entries["PQC-006"])
    assert _props(entries["PQC-001"])["depscan:crypto:algorithm"] == "x25519"


def test_the_loader_reads_no_rule_id_as_a_vulnerability(scan):
    result = api.load_scan(str(scan))
    assert result.vulnerabilities == []
    assert all(tscan.vulnerabilities == [] for tscan in result.types)


def test_the_loader_keeps_the_advisories_beside_the_crypto_entries(scan):
    # An advisory entry is hand-built: an offline scan has no vulnerability
    # database, so the tools cannot write one beside the crypto entries.
    path = os.path.join(str(scan), VDR)
    document = _json(path)
    advisory = {
        "id": "CVE-2099-0001",
        "affects": [{"ref": "pkg:golang/example.com/t"}],
        "ratings": [{"severity": "high"}],
    }
    document["vulnerabilities"].append(advisory)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle)
    result = api.load_scan(str(scan))
    assert [vuln["id"] for vuln in result.vulnerabilities] == ["CVE-2099-0001"]


def test_the_text_report_prints_no_cve_row_for_a_crypto_rule(scan, capsys):
    from depscan.lib.report import parse_report_args, run_report_args

    code = run_report_args(parse_report_args([str(scan), "--format", "text"]))
    assert code == 0
    output = capsys.readouterr().out
    assert "Vulnerabilities count: 0" in output
    table = output.split("Dependency Scan Results")[1].split("Crypto Findings")[0]
    for rule in ("PQC-001", "PQC-002", "PQC-006"):
        assert rule not in table
    # The crypto findings still print, in their own table.
    assert "Crypto Findings" in output and "PQC-006" in output


def test_a_decision_about_one_asset_does_not_reach_the_entry_of_another(scan):
    # The second finding is the scan's PQC-001 finding about another
    # asset, copied and changed by hand: the project's two key exchanges
    # are one finding each only when both are found, and the decision is
    # a person's, which a scan cannot produce.
    findings = _findings(scan)
    x25519 = next(finding for finding in findings if finding["rule"] == "PQC-001")
    other = copy.deepcopy(x25519)
    other["id"] = "dsf1:other"
    other["assets"] = [
        {"ref": "crypto/algorithm/ECDH@1.3.132.1.12", "identity": "oid=1.3.132.1.12"}
    ]
    other["triage"] = {"state": "not_affected", "owner": "alice"}
    other["exploitability"] = {
        "axes": {"reach": "unlikely", "exposure": "not_assessed"},
        "grade": "low",
    }
    components = [
        {"bom-ref": "crypto/algorithm/x25519@1.3.101.110", "type": "cryptographic-asset"},
        {"bom-ref": "crypto/algorithm/ECDH@1.3.132.1.12", "type": "cryptographic-asset"},
    ]
    entries = {
        entry["affects"][0]["ref"]: entry
        for entry in crypto_entries([x25519, other], crypto_component_index(components))
    }
    assert len(entries) == 2
    undecided = entries["crypto/algorithm/x25519@1.3.101.110"]
    decided = entries["crypto/algorithm/ECDH@1.3.132.1.12"]
    assert _props(decided)["depscan:triage:state"] == "not_affected"
    assert _props(decided)["depscan:triage:owner"] == "alice"
    assert _props(decided)["depscan:crypto:reach"] == "unlikely"
    assert not any(name.startswith("depscan:triage:") for name in _props(undecided))
    assert _props(undecided)["depscan:crypto:reach"] != "unlikely"


def test_a_partly_decided_asset_carries_no_decision_on_its_entry(scan):
    # Two findings about one asset, one decided: a person's decision, so
    # hand-built from the scan's finding. The entry keeps no decision that
    # only some of its findings carry.
    x25519 = next(finding for finding in _findings(scan) if finding["rule"] == "PQC-001")
    second = copy.deepcopy(x25519)
    second["id"] = "dsf1:second"
    second["locations"] = [{"file": "other.go", "line": 3}]
    x25519["triage"] = {"state": "not_affected", "owner": "alice"}
    components = [
        {"bom-ref": "crypto/algorithm/x25519@1.3.101.110", "type": "cryptographic-asset"}
    ]
    (entry,) = crypto_entries([x25519, second], crypto_component_index(components))
    assert not any(name.startswith("depscan:triage:") for name in _props(entry))


def test_the_left_out_findings_are_the_findings_not_the_rule_ids(bare_vdr, scan):
    # A second PQC-001 about an asset the VDR does not have: the rule id is
    # carried by the first finding's entry, the finding is in none. Hand-built
    # from the scan's finding, since the tools only find assets they read.
    findings = _findings(scan)
    x25519 = next(finding for finding in findings if finding["rule"] == "PQC-001")
    stray = copy.deepcopy(x25519)
    stray["id"] = "dsf1:stray"
    stray["assets"] = [{"ref": "crypto/algorithm/none@9.9", "identity": "oid=9.9"}]
    appended, left_out = sync_vdr_crypto([*findings, stray], [bare_vdr])
    assert appended == 3
    assert [finding["id"] for finding in left_out] == ["dsf1:stray"]
    assert "PQC-001 crypto/algorithm/none@9.9" in left_out_text(left_out)


def test_a_finding_with_no_asset_and_no_package_goes_to_the_root_component(bare_vdr, scan):
    # PQC-002 as the scan wrote it names a package the VDR holds; with the
    # purl taken away it falls back to the project's root component.
    findings = _findings(scan)
    pqc002 = next(finding for finding in findings if finding["rule"] == "PQC-002")
    pqc002["components"] = ["pkg:golang/example.com/unknown"]
    sync_vdr_crypto([pqc002], [bare_vdr])
    document = _json(bare_vdr)
    (entry,) = document["vulnerabilities"]
    assert entry["affects"] == [{"ref": document["metadata"]["component"]["bom-ref"]}]


def test_the_view_still_carries_the_crypto_findings_the_loader_skips(scan):
    from depscan.lib import crypto_view

    document = crypto_view.view_for_result(api.load_scan(str(scan)))
    schemas.validate("depscan-crypto", document)
    assert sorted(finding["rule"] for finding in document["findings"]) == [
        "PQC-001",
        "PQC-002",
        "PQC-006",
    ]


def _other_type_vdr(tmp_path):
    """The VDR of a second project type in one scan. Hand-built: the
    recorded scans hold one project type, and the second file only needs a
    root component and a package the finding does not name."""
    path = tmp_path / "depscan-other.vdr.json"
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "metadata": {
                    "component": {"bom-ref": "other-root", "type": "application", "name": "o"}
                },
                "components": [
                    {
                        "bom-ref": "pkg-left",
                        "type": "library",
                        "name": "left",
                        "purl": "pkg:npm/left@1.0.0",
                    }
                ],
                "vulnerabilities": [],
            }
        ),
        encoding="utf-8",
    )
    return str(path)


def test_a_package_finding_lands_only_on_the_files_that_hold_the_package(bare_vdr, scan, tmp_path):
    other = _other_type_vdr(tmp_path)
    appended, left_out = sync_vdr_crypto(_findings(scan), [other, bare_vdr])
    assert left_out == []
    here = {entry["id"] for entry in _json(bare_vdr)["vulnerabilities"]}
    there = [entry for entry in _json(other)["vulnerabilities"]]
    assert "PQC-002" in here
    # The other type's root is not about the Go package, so it carries nothing.
    assert there == []
    assert appended == 3


def test_a_finding_no_file_holds_goes_to_one_root_only(bare_vdr, scan, tmp_path):
    other = _other_type_vdr(tmp_path)
    pqc002 = next(finding for finding in _findings(scan) if finding["rule"] == "PQC-002")
    pqc002["components"] = ["pkg:golang/example.com/unknown"]
    appended, left_out = sync_vdr_crypto([pqc002], [other, bare_vdr])
    assert appended == 1 and left_out == []
    # The first file with a root takes it; the second does not repeat it.
    assert [entry["affects"] for entry in _json(other)["vulnerabilities"]] == [
        [{"ref": "other-root"}]
    ]
    assert _json(bare_vdr)["vulnerabilities"] == []
