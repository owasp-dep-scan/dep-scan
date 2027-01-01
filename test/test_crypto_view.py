"""Tests for the `depscan crypto` migration view and its readiness facts.

Every reader of a cdxgen property is exercised over a real cdxgen CBOM
recorded under ``test/data/crypto-pq-readiness/`` (see its README for
the recording commands and the cuts); hand-built documents appear only
for the states no recording produces (a scan that never ran crypto, a
missing evidence store, a project context ranking).
"""

import io
import json
import os
import re
import shutil

import pytest
from rich.console import Console

from depscan.lib import crypto_view

DATA = os.path.join(os.path.dirname(__file__), "data", "crypto-pq-readiness")


def _document(*parts):
    path = os.path.join(DATA, *parts)
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _view(*parts, **kwargs):
    return crypto_view.view([], [], None, documents=[_document(*parts)], **kwargs)


def _dependency(view, needle):
    for row in view["dependencies"]:
        if needle in str(row.get("component") or ""):
            return row
    raise AssertionError(f"no dependency row names {needle}: {view['dependencies']}")


def _asset(view, name):
    for row in view["assets"]:
        if row["name"] == name:
            return row
    raise AssertionError(f"no asset row named {name}: {[a['name'] for a in view['assets']]}")


# --- the recorded CBOMs, read as cdxgen wrote them -------------------------------


def test_bouncycastle_below_its_first_post_quantum_version():
    view = _view("bouncycastle", "bouncycastle.cbom.json")
    row = _dependency(view, "bcprov-jdk18on")
    assert row["version"] == "1.78.1"
    assert row["pqReadyFrom"] == "1.79"
    assert row["libraryHasPqApi"] == "false"
    assert row["readiness"]["library"]["onPqVersion"] is False
    assert row["step"] == "move to bcprov-jdk18on 1.79 or later"
    assert "update" in row["actions"]
    update = next(a for a in view["actions"] if a["id"] == "update")
    assert update["count"] == 1
    assert update["dependencies"][0]["component"] == row["component"]


def test_an_image_scan_names_its_image_and_a_directory_scan_names_none():
    image = _view("openssl-image", "openssl-image.cbom.json")
    rows = [row for row in image["dependencies"] if row["name"] in ("openssl", "nginx")]
    assert rows and all(row["image"] == "openssl-fixture:3.0" for row in rows)
    # A rootfs directory scan records no image reference and no image
    # configuration, so the directory name is not taken for an image.
    rootfs = _view("openssl-rootfs", "openssl-rootfs.cbom.json")
    assert rootfs["dependencies"]
    assert all("image" not in row for row in rootfs["dependencies"])
    assert all("base image" not in str(row.get("step")) for row in rootfs["dependencies"])


def test_go_override_facts_reach_the_rows():
    godebug = _view("go-godebug", "go-godebug.cbom.json")
    module = _dependency(godebug, "example.com/gd")
    default = module["readiness"]["tlsDefault"]
    assert default["override"] == "godebug:tlsmlkem=0"
    assert default["overrideSources"] == "go.mod:5"
    # The go.work line decides the standard library's version before the
    # module's own go.mod does.
    work = _view("go-work", "go-work.cbom.json")
    stdlib = _dependency(work, "pkg:golang/stdlib")
    assert stdlib["readiness"]["library"]["versionSource"] == "go-directive"
    assert stdlib["readiness"]["library"]["versionFile"] == "go.work"
    module_work = _dependency(work, "example.com/work")
    assert module_work["readiness"]["tlsDefault"]["override"] == "go-work-directive:go1.22"
    plain = _view("go-1.22", "go-1.22.cbom.json")
    assert (
        _dependency(plain, "pkg:golang/stdlib")["readiness"]["library"]["versionFile"] == "go.mod"
    )


def test_configuration_certificate_and_key_facts_reach_the_asset_rows():
    tls = _view("tls-config-image", "tls-config-image.cbom.json")
    sources = {row["name"]: row.get("configSource") for row in tls["assets"]}
    assert sources["openssl.cnf"] == "openssl-cnf"
    assert sources["nginx.conf"] == "nginx"
    keys = _view("keys-js", "keys-js.cbom.json")
    origins = {row.get("keyOrigin") for row in keys["assets"] if row["kind"].endswith("-key")}
    assert "generated" in origins
    ssh = _view("openssh", "openssh.cbom.json")
    assert next(row for row in ssh["assets"] if row.get("protocol") == "ssh")["sshKexAlgorithms"]


def test_a_certificate_row_carries_the_facts_cdxgen_wrote_about_it():
    from depscan import api

    result = api.load_scan(
        os.path.join(os.path.dirname(__file__), "data", "crypto-progress", "tls-baseline")
    )
    view = crypto_view.view_for_result(result)
    certificate = next(row for row in view["assets"] if row["kind"] == "certificate")
    facts = certificate["certificate"]
    assert facts["role"] == "root"
    assert facts["isCA"] == "true"
    assert facts["signatureAlgorithm"] == "SHA256-RSA"
    assert facts["notValidAfter"].startswith("2030-")
    assert len(facts["fingerprint"]) == 64


def test_go_122_defaults_classical_and_go_124_turns_hybrid_without_code_change():
    before = _view("go-1.22", "go-1.22.cbom.json")
    stack = _dependency(before, "example.com/x")
    assert stack["tlsDefault"] == "classical"
    default = stack["readiness"]["tlsDefault"]
    assert default["hybridPqFrom"] == "1.24.0"
    assert "X25519MLKEM768" not in default["groups"]
    assert "tls" in stack["actions"]
    # The toolchain is already 1.27; the go directive holds the build at
    # the classical default, so the step is a go.mod edit.
    assert stack["step"] == (
        "raise the go directive to 1.24.0 or later "
        "(the resolved toolchain 1.27.5 already has the hybrid default)"
    )
    assert default["override"] == "go-directive:go1.22"
    assert default["resolvedToolchain"] == "1.27.5"
    tls_asset = _asset(before, "TLS")
    assert tls_asset["readiness"]["tlsDefault"]["value"] == "classical"
    assert tls_asset["readiness"]["tlsDefault"]["hybridPqFrom"] == "1.24.0"
    # The stack is listed once, under its dependency row: the TLS protocol
    # asset carries no classical configuration of its own, so cdxgen's
    # placement rule (configured or effective exchange) leaves it out.
    assert "tls" not in tls_asset["actions"]
    stdlib = _dependency(before, "stdlib")
    assert stdlib["readiness"]["library"]["hasPqApi"] is False
    assert stdlib["readiness"]["library"]["readyFrom"] == "1.24"

    after = _view("go-1.24", "go-1.24.cbom.json")
    stack = _dependency(after, "example.com/x")
    assert stack["tlsDefault"] == "hybrid-pq"
    assert "X25519MLKEM768" in stack["readiness"]["tlsDefault"]["groups"]
    assert "tls" not in stack["actions"]
    stdlib = _dependency(after, "stdlib")
    assert stdlib["readiness"]["library"]["hasPqApi"] is True
    assert stdlib["readiness"]["library"]["onPqVersion"] is True
    # Nothing left to upgrade: no step is invented for a ready library.
    assert not stdlib.get("step") or "move to" not in stdlib["step"]


def test_openssh_configured_classical_key_exchange_and_classes():
    view = _view("openssh", "openssh.cbom.json")
    protocol = _asset(view, "sshd_config")
    assert protocol["readiness"]["effectiveKex"]["value"] == "classical"
    assert protocol["readiness"]["effectiveKex"]["source"] == "configured"
    ssh = protocol["readiness"]["sshDefault"]
    assert ssh["configuredKexAlgorithms"] == "curve25519-sha256,diffie-hellman-group14-sha256"
    for name in ("x25519", "FFDH-2048"):
        row = _asset(view, name)
        assert row["pqcClass"] == "quantum-vulnerable-key-establishment"
        assert row["cnsaStatus"] == "outside-cnsa"
        assert row["deadline"] == "2035"
        assert "triage" in row["actions"]
    rows = crypto_view.export_rows(view)
    protocol_row = next(r for r in rows if r["component"] == "sshd_config")
    assert protocol_row["algorithm"].startswith("ssh")
    assert "classical" in protocol_row["effectiveKex"]
    assert "curve25519-sha256" in protocol_row["sshDefault"]


def test_openssh_89_default_classical_ssh_key_exchange():
    view = _view("openssh-image", "openssh-image.cbom.json")
    row = _dependency(view, "pkg:deb/ubuntu/openssh-server@1:8.9p1")
    ssh = row["readiness"]["sshDefault"]
    assert ssh["value"] == "curve25519-sha256"
    assert ssh["hybridPq"] is False
    assert ssh["source"] == "openssh@>=8.9,<9.0"
    # The default is classical and the BOM names the release whose default
    # is the hybrid and the notes that say so: the row is an update.
    assert ssh["hybridPqFrom"] == "9.0"
    assert ssh["hybridPqSource"] == "openssh@>=9.0,<9.9"
    assert ssh["hybridPqSourceUrl"] == "https://www.openssh.com/txt/release-9.0"
    assert "cryptoPolicyMayOverride" not in ssh
    assert row["actions"] == ["update"]
    assert row["step"] == (
        "move the base image sshd-fixture:8.9 to one that ships openssh-server 9.0 or later "
        "(https://www.openssh.com/txt/release-9.0)"
    )
    assert crypto_view._fact_summary(row["readiness"], "sshDefault") == (
        "curve25519-sha256 (hybrid from 9.0)"
    )
    protocol = _asset(view, "sshd_config")
    assert protocol["protocol"] == "ssh"
    assert protocol["readiness"]["effectiveKex"]["value"] == "classical"
    assert protocol["readiness"]["sshDefault"]["configuredKexAlgorithms"] == (
        "curve25519-sha256,diffie-hellman-group14-sha256"
    )


def test_agility_absent_is_not_assessed_with_its_issue():
    view = _view("openssh", "openssh.cbom.json")
    agility = _asset(view, "x25519")["readiness"]["agility"]
    assert "notAssessed" in agility
    assert agility["issue"] == "cdxgen#4968"
    assert view["projectAgility"]["issue"] == "cdxgen#4968"


def test_documents_for_scan_reads_the_manifest_path_entries(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "bom.cdx.json").write_text(
        json.dumps(_document("go-1.22", "go-1.22.cbom.json")), encoding="utf-8"
    )
    manifest = {
        "files": [
            {
                "path": "bom.cdx.json",
                "role": "bom",
                "producer": "cdxgen",
                "sha256": "0" * 64,
            }
        ]
    }
    documents = crypto_view.documents_for_scan(str(reports), manifest)
    assert len(documents) == 1
    view = crypto_view.crypto_facts(str(reports), [], manifest)
    dependencies = {row["name"]: row for row in view["dependencies"]}
    assert "stdlib" in dependencies
    assert dependencies["stdlib"]["readiness"]["library"]["readyFrom"] == "1.24"
    assert "example.com/x" in dependencies
    assert dependencies["example.com/x"]["readiness"]["tlsDefault"]["value"] == "classical"


def test_missing_readiness_cells_state_their_reason():
    view = _view("openssh", "openssh.cbom.json")
    row = _asset(view, "x25519")
    assert row["readiness"]["agility"]["issue"] == "cdxgen#4968"
    # An algorithm use has no effective key exchange or TLS default of its own.
    assert "protocol asset" in row["readiness"]["effectiveKex"]["notApplicable"]
    # No library is linked to the asset in this BOM, and the reason says so.
    assert "no providing library" in row["readiness"]["library"]["notAssessed"]
    exported = {item["component"]: item for item in crypto_view.export_rows(view)}
    assert "cdxgen#4968" in exported["x25519"]["agility"]
    assert "not applicable" in exported["x25519"]["effectiveKex"]
    protocol = _asset(view, "sshd_config")["readiness"]
    assert "no effective key exchange" not in str(protocol["effectiveKex"])
    assert protocol["effectiveKex"]["value"] == "classical"
    assert "cdxgen records an SSH implementation default" in protocol["sshDefault"]["notAssessed"]
    assert protocol["sshDefault"]["configuredKexAlgorithms"].startswith("curve25519-sha256")


def test_no_readiness_number_anywhere():
    import re as _re

    for parts in (
        ("bouncycastle", "bouncycastle.cbom.json"),
        ("go-1.22", "go-1.22.cbom.json"),
        ("openssh", "openssh.cbom.json"),
        ("openssh-image", "openssh-image.cbom.json"),
    ):
        text = json.dumps(_view(*parts)).lower()
        for marker in (
            "percent",
            "percentage",
            "readiness%",
            "readiness: 0",
            "readinessscore",
            "readiness score",
            "readiness_score",
            "readiness 0",
        ):
            assert marker not in text
        assert not _re.search(r'"score"\s*:\s*\d', text)
        assert not _re.search(r"\b\d+\s*%\s*(ready|readiness)", text)


def test_malformed_manifest_context_is_stated_not_discarded():
    manifest = {
        "analyzers": [],
        "options": {"crypto": {"impact": "banana"}},
    }
    view = crypto_view.view([], [], manifest)
    assert view["projectContext"] is None
    rows = [row for row in view["notAssessed"] if row["fact"] == "project context"]
    assert rows and "impact" in rows[0]["reason"]
    assert "unusable" in rows[0]["reason"]


def test_dependency_row_is_not_invented_from_a_depends_on_edge():
    document = {
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto/algorithm/SHA-256@2.16.840.1.101.3.4.2.1",
                "name": "SHA-256",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "2.16.840.1.101.3.4.2.1",
                },
            },
            {
                "type": "library",
                "bom-ref": "pkg:npm/consumer@1",
                "name": "consumer",
                "version": "1",
                "purl": "pkg:npm/consumer@1",
                "properties": [
                    {"name": "cdx:crypto:pqc:libraryReadyFrom", "value": "9.9"},
                    {"name": "cdx:crypto:pqc:libraryHasPqApi", "value": "false"},
                ],
            },
        ],
        "dependencies": [
            {
                "ref": "pkg:npm/consumer@1",
                "dependsOn": ["crypto/algorithm/SHA-256@2.16.840.1.101.3.4.2.1"],
            }
        ],
    }
    view = crypto_view.view([], [], None, documents=[document])
    asset = _asset(view, "SHA-256")
    assert asset.get("component") != "pkg:npm/consumer@1"
    assert "pkg:npm/consumer@1" not in (asset.get("purls") or [])
    assert asset["readiness"]["library"].get("readyFrom") != "9.9"


def test_post_quantum_signed_certificate_sits_under_inventory_only():
    certificate = {
        "type": "cryptographic-asset",
        "bom-ref": "crypto/certificate/pq-ca@sha256:" + "ab" * 32,
        "name": "pq-ca",
        "cryptoProperties": {
            "assetType": "certificate",
            "certificateProperties": {
                "notValidAfter": "2036-01-01T00:00:00Z",
                "signatureAlgorithmOid": "2.16.840.1.101.3.4.3.17",
            },
        },
        "properties": [
            {"name": "cdx:crypto:signatureAlgorithmOid", "value": "2.16.840.1.101.3.4.3.17"}
        ],
    }
    algorithm = {
        "type": "cryptographic-asset",
        "bom-ref": "crypto/algorithm/ML-DSA-44@2.16.840.1.101.3.4.3.17",
        "name": "ML-DSA-44",
        "cryptoProperties": {
            "assetType": "algorithm",
            "oid": "2.16.840.1.101.3.4.3.17",
            "algorithmProperties": {"algorithmFamily": "ML-DSA", "primitive": "signature"},
        },
    }
    view = crypto_view.view([], [], None, documents=[{"components": [certificate, algorithm]}])
    row = _asset(view, "pq-ca")
    assert row["actions"] == ["inventory"]
    assert row["pqcAction"] == "inventory"
    assert next(a for a in view["actions"] if a["id"] == "ca")["count"] == 0
    # Without the algorithm component the NIST signature arc still tells.
    only_cert = crypto_view.view([], [], None, documents=[{"components": [certificate]}])
    assert _asset(only_cert, "pq-ca")["actions"] == ["inventory"]


def test_tls_depends_on_reachability_removes_triage_action():
    algorithm = {
        "type": "cryptographic-asset",
        "bom-ref": "crypto/algorithm/x25519@1.3.101.110",
        "name": "x25519",
        "cryptoProperties": {
            "assetType": "algorithm",
            "oid": "1.3.101.110",
            "algorithmProperties": {"primitive": "key-agree"},
        },
        "properties": [
            {"name": "cdx:crypto:pqc:class", "value": "quantum-vulnerable-key-establishment"}
        ],
    }
    tls = {
        "type": "cryptographic-asset",
        "bom-ref": "crypto/protocol/TLS@tls",
        "name": "TLS",
        "cryptoProperties": {
            "assetType": "protocol",
            "protocolProperties": {"type": "tls"},
        },
    }
    document = {
        "components": [algorithm, tls],
        "dependencies": [
            {
                "ref": "crypto/protocol/TLS@tls",
                "dependsOn": ["crypto/algorithm/x25519@1.3.101.110"],
            }
        ],
    }
    view = crypto_view.view([], [], None, documents=[document])
    row = _asset(view, "x25519")
    assert "triage" not in row["actions"]
    assert next(a for a in view["actions"] if a["id"] == "triage")["count"] == 0
    # Without the dependency edge it is key establishment outside TLS.
    view_without = crypto_view.view([], [], None, documents=[{"components": [algorithm, tls]}])
    assert "triage" in _asset(view_without, "x25519")["actions"]


def test_policy_changes_ranking_by_cnsa_status():
    document = {
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto/algorithm/outside@1.2.3.4",
                "name": "outside-asset",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.3.4",
                    "algorithmProperties": {"primitive": "sign"},
                },
                "properties": [
                    {"name": "cdx:crypto:cnsa:status", "value": "outside-cnsa"},
                    {"name": "cdx:crypto:pqc:class", "value": "quantum-vulnerable-signature"},
                ],
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto/algorithm/inside@1.2.3.5",
                "name": "inside-asset",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.3.5",
                    "algorithmProperties": {"primitive": "sign"},
                },
                "properties": [
                    {"name": "cdx:crypto:cnsa:status", "value": "cnsa-2.0"},
                    {"name": "cdx:crypto:pqc:class", "value": "quantum-vulnerable-signature"},
                ],
            },
        ]
    }
    nist = crypto_view.view([], [], None, documents=[document], policy="nist-ir-8547")
    cnsa = crypto_view.view([], [], None, documents=[document], policy="cnsa-2.0")
    assert [a["name"] for a in nist["assets"]] == ["inside-asset", "outside-asset"]
    assert [a["name"] for a in cnsa["assets"]] == ["outside-asset", "inside-asset"]


def test_locations_keep_lines_symbols_and_normalise_windows_paths():
    document = {
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto/algorithm/SHA-1@1.3.14.3.2.26",
                "name": "SHA-1",
                "cryptoProperties": {"assetType": "algorithm", "oid": "1.3.14.3.2.26"},
                "properties": [{"name": "cdx:crypto:sourceLocation", "value": "C:\\src\\a.cs:12"}],
                "evidence": {
                    "occurrences": [
                        {
                            "location": "C:\\src\\a.cs",
                            "line": 12,
                            "symbol": "Hash",
                        },
                        {"location": "C:\\src\\b.cs", "line": 20},
                    ]
                },
            }
        ]
    }
    view = crypto_view.view([], [], None, documents=[document])
    rows = [row for row in view["assets"] if row["name"] == "SHA-1"]
    # One use per occurrence: each row carries its own location.
    assert all(len(row["locations"]) == 1 for row in rows)
    files = {
        (
            row["locations"][0]["file"],
            row["locations"][0].get("line"),
            row["locations"][0].get("symbol"),
        )
        for row in rows
    }
    assert files == {("C:/src/a.cs", 12, "Hash"), ("C:/src/b.cs", 20, None)}
    exported = crypto_view.export_rows(view)
    assert len(exported) == 2
    exported.sort(key=lambda row: row["location"])
    assert exported[0]["location"].startswith("C:/src/a.cs:12")
    assert "(Hash)" in exported[0]["location"]
    assert crypto_view._csv_guard(" =1+1").startswith("'")
    assert crypto_view._csv_guard(" =1+1") == "' =1+1"


def test_one_record_with_two_files_makes_one_row_per_file():
    from analysis_lib.evidence import EvidenceAsset, EvidenceLocation, EvidenceProducer
    from analysis_lib.evidence.adapters import build_record

    record = build_record(
        source="bom.json",
        producer=EvidenceProducer(name="cdxgen", version="1", report_schema_version="unknown"),
        kind="occurrence",
        discriminator="d",
        assets=(EvidenceAsset(type="crypto-asset", identity="oid=1.3.14.3.2.26"),),
        locations=(
            EvidenceLocation(file="src/a.c", line=1),
            EvidenceLocation(file="src/b.c", line=2),
        ),
        attributes={"algorithm": "SHA-1"},
    )
    view = crypto_view.view([record], [], None)
    files = sorted((row["locations"][0]["file"], len(row["locations"])) for row in view["assets"])
    assert files == [("src/a.c", 1), ("src/b.c", 1)]


# --- empty and not-run states -----------------------------------------------------


def _manifest_with_crypto(**entry_overrides):
    entry = {
        "name": "crypto",
        "status": "completed",
        "projectType": "java",
        "run": {
            "coverage": {
                "languages": {
                    "java": {
                        "status": "assessed",
                        "producers": ["cdxgen"],
                        "noneFound": True,
                        "counts": {"cdxgen": 0},
                    }
                }
            }
        },
    }
    entry.update(entry_overrides)
    return {"analyzers": [entry]}


def test_assessed_and_none_found_never_reads_as_nothing_to_migrate():
    view = crypto_view.view([], [], _manifest_with_crypto())
    assert "assessed" in view["emptyState"]
    assert "irrespective" not in view["emptyState"]


def test_not_run_states_the_reason_and_never_clean():
    manifest = {
        "analyzers": [],
        "stages": [
            {
                "name": "crypto",
                "status": "skipped",
                "reason": "the crypto check was not requested; add crypto to --checks",
            }
        ],
    }
    view = crypto_view.view([], [], manifest)
    assert "did not run" in view["emptyState"]
    reasons = [row["reason"] for row in view["notAssessed"]]
    assert any("add crypto to --checks" in reason for reason in reasons)
    assert view["assets"] == [] and view["dependencies"] == []


def test_an_entry_that_assessed_no_language_reads_as_not_assessed():
    manifest = {
        "analyzers": [
            {
                "name": "crypto",
                "status": "not-assessed",
                "projectType": "java",
                "reason": "cdxgen: the supplied BOM carries no cryptographic-asset components",
                "run": {
                    "coverage": {
                        "languages": {
                            "java": {
                                "status": "not-assessed",
                                "reason": "cdxgen: the supplied BOM carries no "
                                "cryptographic-asset components",
                            }
                        }
                    }
                },
            }
        ]
    }
    view = crypto_view.view([], [], manifest)
    assert "not assessed" in view["emptyState"]
    assert "no cryptographic assets were found" not in view["emptyState"].lower()
    reasons = " ".join(row["reason"] for row in view["notAssessed"])
    assert "supplied BOM carries no cryptographic-asset components" in reasons


def test_missing_evidence_store_is_stated_not_silent():
    view = crypto_view.view(
        [],
        [],
        _manifest_with_crypto(),
        evidence_problem="the scan directory holds no evidence store (evidence.db)",
    )
    facts = [row["fact"] for row in view["notAssessed"]]
    assert "crypto evidence" in facts


# --- project context, decisions and ranking ---------------------------------------


def _manifest_with_context() -> dict:
    manifest: dict = _manifest_with_crypto()
    manifest["options"] = {
        "crypto": {
            "data_lifetime_years": 25,
            "impact": "high",
            "owner": "platform-team",
            "internet_facing": True,
            "non_upgradable": [{"path": "legacy/", "reason": "vendor frozen firmware"}],
        }
    }
    return manifest


def test_project_context_from_the_manifest_reaches_the_view():
    view = crypto_view.view(
        [], [], _manifest_with_context(), documents=[_document("openssh", "openssh.cbom.json")]
    )
    context = view["projectContext"]
    assert context["data_lifetime_years"] == 25
    assert context["owner"] == "platform-team"
    row = _asset(view, "x25519")
    assert row["owner"] == "platform-team"
    assert row["dataLifetimeYears"] == 25
    assert row["impact"] == "high"


def test_a_bom_cannot_supply_the_project_context():
    """A BOM that was a scan input is untrusted: its depscan:crypto:*
    properties never become the project context, whatever they say."""
    hostile = {
        "metadata": {
            "component": {
                "type": "application",
                "name": "app",
                "properties": [
                    {"name": "depscan:crypto:owner", "value": "=cmd|' /C calc'!A0"},
                    {"name": "depscan:crypto:dataLifetimeYears", "value": "-5"},
                    {"name": "depscan:crypto:impact", "value": "banana"},
                    {
                        "name": "depscan:crypto:nonUpgradable",
                        "value": json.dumps(
                            [
                                {
                                    "kind": "path",
                                    "subject": "sshd_config",
                                    "reason": "vendor says no",
                                }
                            ]
                        ),
                    },
                ],
            }
        },
        "components": [],
    }
    view = crypto_view.view(
        [], [], None, documents=[hostile, _document("openssh", "openssh.cbom.json")]
    )
    assert view["projectContext"] is None
    assert "projectContextSource" not in view
    for row in view["assets"]:
        assert "owner" not in row and "impact" not in row and not row.get("nonUpgradable")
    csv_text = crypto_view.export_csv(view)
    assert "calc" not in csv_text and "banana" not in csv_text


def test_a_project_context_passed_to_the_view_is_validated():
    view = crypto_view.view(
        [],
        [],
        None,
        documents=[_document("openssh", "openssh.cbom.json")],
        project_context={"impact": "banana", "data_lifetime_years": -5},
    )
    assert view["projectContext"] is None
    assert any(
        row["fact"] == "project context" and "data_lifetime_years" in row["reason"]
        for row in view["notAssessed"]
    )


def test_non_upgradable_paths_land_under_triage_with_their_reason():
    view = crypto_view.view(
        [],
        [],
        _manifest_with_context(),
        documents=[_document("openssh", "openssh.cbom.json")],
        project_context={
            "non_upgradable": [
                {
                    "kind": "path",
                    "path": "sshd_config",
                    "subject": "sshd_config",
                    "reason": "appliance build",
                }
            ]
        },
        context_source="test",
    )
    row = _asset(view, "sshd_config")
    assert row["nonUpgradable"] == "appliance build"
    assert "triage" in row["actions"]


def _finding(decision=None, identity="crypto-asset", ident="oid=1.3.101.110") -> dict:
    finding = {
        "id": "dsf1:" + "a" * 64,
        "category": "crypto",
        "rule": "PQC-001",
        "title": "Quantum-vulnerable key establishment",
        "severity": "medium",
        "coverage": {"state": "assessed"},
        "producer": {"name": "cdx-audit", "version": "13.10.1"},
        "assets": [{"type": "crypto-asset", "identity": ident}],
        "properties": [
            {"name": "crypto.kind", "value": "migration"},
            {"name": "crypto:pqc-action", "value": "tls"},
        ],
    }
    if decision:
        finding["triage"] = decision
    return finding


def test_triage_owner_mitigation_and_due_reach_the_row():
    view = crypto_view.view(
        [],
        [
            _finding(
                decision={
                    "state": "in_triage",
                    "author": "alice",
                    "owner": "netops",
                    "mitigation": "isolated behind the jump host",
                    "due": "2027-01-01T00:00:00Z",
                }
            )
        ],
        _manifest_with_crypto(),
        documents=[_document("openssh", "openssh.cbom.json")],
    )
    row = _asset(view, "x25519")
    assert row["owner"] == "netops"
    assert row["mitigation"] == "isolated behind the jump host"
    assert row["due"] == "2027-01-01T00:00:00Z"
    assert row["decision"]["state"] == "in_triage"
    assert row["findings"][0]["id"].startswith("dsf1:")


def test_ranking_changes_when_the_data_lifetime_changes():
    document = {
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto/algorithm/x25519@1.3.101.110",
                "name": "x25519",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.3.101.110",
                    "algorithmProperties": {"primitive": "key-agree"},
                },
                "properties": [
                    {
                        "name": "cdx:crypto:pqc:class",
                        "value": "quantum-vulnerable-key-establishment",
                    }
                ],
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto/algorithm/rsa2048@1.2.840.113549.1.1.11",
                "name": "rsa2048",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.113549.1.1.11",
                    "algorithmProperties": {"primitive": "signature"},
                },
                "properties": [
                    {"name": "cdx:crypto:pqc:class", "value": "quantum-vulnerable-signature"}
                ],
            },
        ]
    }
    long_view = crypto_view.view(
        [],
        [],
        None,
        documents=[document],
        project_context={"data_lifetime_years": 25},
        context_source="test",
    )
    short_view = crypto_view.view(
        [],
        [],
        None,
        documents=[document],
        project_context={"data_lifetime_years": 2},
        context_source="test",
    )
    assert [row["name"] for row in long_view["assets"]] == ["x25519", "rsa2048"]
    assert [row["name"] for row in short_view["assets"]] == ["rsa2048", "x25519"]


# --- export ------------------------------------------------------------------------


def test_export_columns_start_with_cbom_csv_and_guard_formulas():
    view = _view("openssh", "openssh.cbom.json")
    text = crypto_view.export_csv(view)
    header = text.splitlines()[0]
    assert header.startswith("component,version,algorithm,oid,function,keySize,location,exposure,")
    assert "pqcClass" in header and "effectiveKex" in header
    rows = crypto_view.export_rows(view)
    evil = dict(_asset(view, "x25519"))
    evil["name"] = "=2+2"
    guarded = crypto_view._export_row(evil, "asset")
    assert crypto_view._csv_guard("=2+2") == "'=2+2"
    assert any(row["component"] == "x25519" for row in rows)
    exported = crypto_view.export_document(view)
    assert exported["columns"][0] == "component"
    assert "project" in exported["columns"]
    assert exported["rows"]
    bc_exported = crypto_view.export_document(_view("bouncycastle", "bouncycastle.cbom.json"))
    assert bc_exported["rows"][0]["project"] == "bcprobe"
    assert any(row["rowType"] == "dependency" for row in bc_exported["rows"])


# --- selectors ---------------------------------------------------------------------


def test_new_selectors_match_on_finding_properties():
    from analysis_lib.findings.decisions import (
        finding_matches_selectors,
        parse_fail_on,
    )

    finding = _finding()
    finding["properties"] += [
        {"name": "crypto:primitive", "value": "key-agree"},
        {"name": "crypto:pqc-class", "value": "quantum-vulnerable-key-establishment"},
        {"name": "crypto:cnsa-status", "value": "outside-cnsa"},
        {"name": "crypto:pq-ready-from", "value": "1.79"},
        {"name": "crypto:effective-kex", "value": "classical"},
    ]
    for expression in (
        "crypto_function=key-agree",
        "crypto_class=quantum-vulnerable-key-establishment",
        "cnsa_status=outside-cnsa",
        "pqc_action=tls",
        "pq_ready_from=1.79",
        "effective_kex=classical",
        "crypto_kind=migration,pqc_action=tls",
    ):
        expect = parse_fail_on(expression, index=0)
        assert finding_matches_selectors(finding, expect.selectors), expression
    expect = parse_fail_on("pqc_action=ca", index=0)
    assert not finding_matches_selectors(finding, expect.selectors)


def test_focus_rows_take_reached_exposed_misuse_only():
    from analysis_lib.findings.focus_rules import load_focus_rules

    table = load_focus_rules()
    ids = [row.id for row in table.rows]
    assert "crypto-misuse-exposed-reached" in ids
    assert "crypto-misuse-reached" in ids

    def finding(**axes):
        base = _finding()
        base["properties"] = [{"name": "crypto.kind", "value": "misuse"}]
        base["exploitability"] = {
            "grade": "high",
            "axes": {name: str(value) for name, value in axes.items()},
        }
        return base

    exposed = finding(reach="proven", exposure="proven")
    assert table.rows[ids.index("crypto-misuse-exposed-reached")].matches(exposed)
    quiet = finding(reach="proven", exposure="unknown")
    assert not table.rows[ids.index("crypto-misuse-exposed-reached")].matches(quiet)
    assert not table.rows[ids.index("crypto-misuse-reached")].matches(quiet)
    migration = finding(reach="proven", exposure="proven")
    migration["properties"] = [{"name": "crypto.kind", "value": "migration"}]
    assert not any(row.matches(migration) for row in table.rows if row.id.startswith("crypto-"))


# --- the action table stays in step with the installed cdxgen ----------------------


def test_every_installed_cbom_pqc_rule_is_mapped_to_an_action():
    from analysis_lib.findings.crypto_actions import RULE_ACTIONS

    cdxgen = shutil.which("cdxgen")
    if not cdxgen:
        pytest.skip("cdxgen is not installed; the cbom-pqc pack cannot be read")
    root = os.path.dirname(os.path.dirname(os.path.realpath(cdxgen)))
    pack = os.path.join(root, "data", "rules", "cbom-pqc.yaml")
    if not os.path.isfile(pack):
        pytest.skip(f"the installed cdxgen carries no cbom-pqc pack at {pack}")
    import re

    with open(pack, encoding="utf-8") as handle:
        text = handle.read()
    rule_ids = set(re.findall(r"(?m)^-\s+id:\s+(PQC-\d+)", text))
    assert rule_ids
    unmapped = rule_ids - set(RULE_ACTIONS)
    assert not unmapped, f"cbom-pqc rules with no action in dep-scan's table: {sorted(unmapped)}"


def test_action_ids_and_titles_match_cdxgens():
    import re

    from analysis_lib.findings.crypto_actions import ACTIONS, RULE_ACTIONS

    cdxgen = shutil.which("cdxgen")
    if not cdxgen:
        pytest.skip("cdxgen is not installed; the migration view table cannot be read")
    view_file = os.path.join(
        os.path.dirname(os.path.dirname(os.path.realpath(cdxgen))),
        "lib",
        "inventory",
        "pqcView.js",
    )
    if not os.path.isfile(view_file):
        pytest.skip(f"the installed cdxgen carries no migration view at {view_file}")
    with open(view_file, encoding="utf-8") as handle:
        text = handle.read()
    blocks = re.findall(
        r'\{\s*id:\s*"([^"]+)",\s*title:\s*"([^"]+)",\s*detail:\s*"([^"]+)",?\s*\}',
        text,
    )
    assert blocks
    if "transitionValidityCutoff" in text:
        assert [tuple(block) for block in blocks] == list(ACTIONS)
    else:
        # A cdxgen from before the NIST page on transitions words one detail differently.
        assert [block[:2] for block in blocks] == [action[:2] for action in ACTIONS]
    rules = dict(re.findall(r'"(PQC-\d+)":\s*"([^"]+)"', text))
    # A released cdxgen may lack rules that a later one has.
    assert rules
    assert rules.items() <= RULE_ACTIONS.items()


# --- one builder, every surface ----------------------------------------------------


def _surface_document():
    return crypto_view.view(
        [],
        [_finding(decision={"state": "in_triage", "owner": "netops"})],
        _manifest_with_context(),
        documents=[_document("openssh", "openssh.cbom.json")],
    )


def test_console_short_form_lines():
    document = _surface_document()
    console = Console(width=200, record=True, file=io.StringIO())
    crypto_view.print_short_form(document, console)
    text = console.export_text()
    assert "3. Post-quantum CAs" not in text  # no certificates in this scan
    assert "6. Triage what cannot be upgraded" in text
    assert "x25519" in text


def test_readiness_facts_show_under_tls_and_update_actions():
    text = crypto_view.readiness_text(
        _asset(_view("openssh", "openssh.cbom.json"), "x25519")["readiness"]
    )
    assert "agility: not assessed (cdxgen#4968:" in text
    assert "effective kex" not in text  # an algorithm use has none of its own

    go_console = Console(width=300, record=True, file=io.StringIO())
    crypto_view.print_tables(
        crypto_view.view([], [], None, documents=[_document("go-1.22", "go-1.22.cbom.json")]),
        go_console,
    )
    go_view = crypto_view.view([], [], None, documents=[_document("go-1.22", "go-1.22.cbom.json")])
    go_text = go_console.export_text()
    assert "Readiness" in go_text
    go_stack = _dependency(go_view, "example.com/x")
    readiness = crypto_view.readiness_text(go_stack["readiness"])
    assert "TLS default: classical (hybrid from 1.24.0)" in readiness
    assert "effective kex" not in readiness  # a library has none
    assert "forward secrecy" not in readiness
    assert "agility" not in readiness

    bc_view = _view("bouncycastle", "bouncycastle.cbom.json")
    bc_console = Console(width=300, record=True, file=io.StringIO())
    crypto_view.print_tables(bc_view, bc_console)
    bc_text = bc_console.export_text()
    assert "Readiness" in bc_text
    bc_readiness = crypto_view.readiness_text(bc_view["dependencies"][0]["readiness"])
    assert "library: post-quantum API from 1.79 (has no post-quantum API yet)" in bc_readiness
    assert "agility" not in bc_readiness and "TLS default" not in bc_readiness


def assert_crypto_rows_in_page(html, document):
    """Every item of every action of the view sits in one row of that action's
    table, with its name, place, class, CNSA status, reach, grade, owner, due
    date, mitigation and step. The expected values are read from the view
    itself, not from what the HTML renderer is handed."""
    from html import unescape

    def text(markup):
        return " ".join(unescape(re.sub(r"<[^>]+>", " ", markup)).split())

    number = 0
    for action in document["actions"]:
        number += 1
        items = action.get("items", []) + action.get("dependencies", [])
        if not items:
            continue
        start = html.index(f'<div class="pqc-action" id="pqc-action-{number}">')
        block = html[start : html.index("</table>", start)]
        assert action["title"] in text(block)
        rows = [text(row) for row in re.findall(r"<tr>.*?</tr>", block, re.S)][1:]
        # The class column is left out of a table in which no item states one.
        classified = any(item.get("pqcClass") or item.get("cnsaStatus") for item in items)
        assert len(rows) == min(len(items), crypto_view.HTML_ITEMS_CAP)
        for row, item in zip(rows, items):
            locations = item.get("locations") or [{}]
            place = str(locations[0].get("file") or "")
            if place and isinstance(locations[0].get("line"), int):
                place += f":{locations[0]['line']}"
            cnsa = str(item.get("cnsaStatus") or "")
            expected = [
                item.get("name") or item.get("component"),
                place,
                crypto_view.class_words(item.get("pqcClass")) if classified else "",
                crypto_view.CNSA_WORDS.get(cnsa, cnsa),
                str(item.get("reach") or "").replace("_", " "),
                item.get("grade"),
                item.get("owner"),
                str(item.get("due") or "").removesuffix("T00:00:00Z"),
                item.get("mitigation"),
                item.get("step") or "no step stated by the toolchain",
            ]
            for value in expected:
                if value:
                    assert " ".join(str(value).split()) in row, (value, row)
            if item.get("overdue"):
                assert "overdue" in row


def test_all_surfaces_say_the_same_short_form(tmp_path, monkeypatch):
    """The console, depscan.txt, report --level 2, the HTML section and the
    MCP tool render one view: the text outputs are equal and the HTML and
    MCP carry the same rows and values."""
    from html import unescape
    from types import SimpleNamespace

    from analysis_lib.evidence import store
    from depscan.lib import html_report, pipeline, report as report_lib

    documents = [_document("openssh", "openssh.cbom.json")]
    manifest = _manifest_with_context()
    manifest["files"] = [{"file": "depscan.cbom.json", "role": "cbom"}]
    document = crypto_view.view([], [], manifest, documents=documents)
    lines = [line for section in crypto_view.short_rows(document) for line in section["rows"]]
    assert any("x25519" in line for line in lines)

    # Console (the verb's own rendering).
    console = Console(width=250, record=True, file=io.StringIO())
    crypto_view.print_short_form(document, console)
    console_text = console.export_text()
    for line in lines:
        assert line in console_text

    # depscan.txt at scan time: the pipeline renders the same short form
    # from the live records and the scan's BOM documents.
    scan_dir = SimpleNamespace(analyzers=manifest["analyzers"], stages=[])
    ctx = SimpleNamespace(
        args=SimpleNamespace(no_vuln_table=False),
        scan_dir=scan_dir,
        scans=[SimpleNamespace(bom_files=[os.path.join(DATA, "openssh", "openssh.cbom.json")])],
        evidence_records=[],
        grading_rules=None,
        depscan_options=manifest["options"],
    )
    recorded = Console(width=250, record=True, file=io.StringIO())
    monkeypatch.setitem(pipeline._FINDINGS_WHEN, "crypto", lambda _ctx: True)
    monkeypatch.setattr(pipeline, "_finding_converter_kwargs", lambda _ctx: {})
    pipeline._render_crypto(ctx, target=recorded)
    assert recorded.export_text() == console_text

    # report --level 2: a saved directory rendered through report.
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "depscan.cbom.json").write_text(json.dumps(documents[0]), encoding="utf-8")
    store.build(str(reports / "evidence.db"), [])
    fake_result = SimpleNamespace(
        reports_dir=str(reports),
        manifest=manifest,
        findings=[],
        types=[],
    )
    saved = Console(width=250, record=True, file=io.StringIO())
    monkeypatch.setattr(report_lib, "console", saved)
    report_lib._render_crypto_view(fake_result)
    assert saved.export_text() == console_text

    # The HTML report carries every item of every action in a table row.
    html = html_report.render_documents(
        findings=[],
        manifest={"depscanVersion": "7.0.0"},
        out_path=str(tmp_path / "report.html"),
        crypto=document,
    )
    assert 'id="crypto"' in html
    decoded = unescape(html)
    assert_crypto_rows_in_page(html, document)
    for row in document["notAssessed"]:
        assert str(row["reason"]) in decoded

    # The MCP tool pages the same view: every row and the action counts match.
    from depscan.mcp_server import tools as mcp_tools

    def fake_loaded(_scan_dir, _roots):
        return SimpleNamespace(
            handle="sc-0123456789ab",
            findings=[],
            manifest=manifest,
            reports_dir=str(reports),
        )

    monkeypatch.setattr(mcp_tools, "_loaded_scan", fake_loaded)
    page, items, _dir = mcp_tools.list_crypto_tool(
        {"scan_dir": str(reports), "limit": 50}, (str(tmp_path),)
    )
    assert page["assets"] == document["assets"]
    assert page["dependencies"] == document["dependencies"]
    assert page["findings"] == document["findings"]
    assert page["notAssessed"] == document["notAssessed"]
    assert page["actions"] == [
        {"id": action["id"], "title": action["title"], "count": action["count"]}
        for action in document["actions"]
    ]
    assert items


def test_a_manifest_recording_the_crypto_context_validates():
    from analysis_lib.findings.schemas import validate

    path = os.path.join(
        os.path.dirname(__file__), "data", "scan-directory", "depscan.manifest.json"
    )
    with open(path, encoding="utf-8") as handle:
        manifest = json.load(handle)
    manifest["options"] = {
        "crypto": {
            "data_lifetime_years": 25,
            "impact": "high",
            "owner": "platform-team",
            "internet_facing": True,
            "non_upgradable": [
                {
                    "kind": "path",
                    "path": "legacy/",
                    "subject": "legacy/",
                    "reason": "vendor frozen firmware",
                }
            ],
        }
    }
    validate("depscan-manifest", manifest)


def test_mcp_list_crypto_reads_a_saved_scan_with_context(monkeypatch, saved_crypto_scan):
    from depscan.mcp_server import tools as mcp_tools

    page, items, _dir = mcp_tools.list_crypto_tool(
        {"scan_dir": str(saved_crypto_scan)}, (str(saved_crypto_scan.parent),)
    )
    assert page["projectContext"]["owner"] == "platform-team"
    assert "coverage" in page and "projectAgility" in page
    assert page["project"] == "django-app"
    assert page["actions"]
    assert page["assets"]
    assert items
    assert "grounding" not in page  # attached over the protocol, not by the tool itself


def test_mcp_crypto_pages_every_list_once(tmp_path):
    import shutil
    from pathlib import Path

    from depscan.mcp_server import tools as mcp_tools

    reports = tmp_path / "reports"
    shutil.copytree(Path(__file__).parent / "data" / "crypto-rows-scan", reports)
    seen = {"assets": [], "dependencies": [], "findings": [], "notAssessed": []}
    cursor = None
    page = {}
    for _ in range(200):
        args = {"scan_dir": str(reports), "limit": 1}
        if cursor:
            args["cursor"] = cursor
        page, _items, _dir = mcp_tools.list_crypto_tool(args, (str(tmp_path),))
        for name in seen:
            seen[name].extend(page[name])
        cursor = page.get("nextCursor")
        if not cursor:
            break
    assert not cursor
    assert len(seen["assets"]) == page["total"] > 1
    assert len(seen["dependencies"]) == page["totalDependencies"]
    assert len(seen["findings"]) == page["totalFindings"]
    assert len(seen["notAssessed"]) == page["totalNotAssessed"]
    uses = [
        (row["identity"], row["project"], json.dumps(row["locations"], sort_keys=True))
        for row in seen["assets"]
    ]
    assert len(set(uses)) == len(uses)


def _crypto_cli(monkeypatch, argv):
    import sys

    from depscan import cli

    monkeypatch.setattr(sys, "argv", ["depscan", *argv])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    return excinfo.value.code


@pytest.fixture
def saved_crypto_scan(tmp_path):
    """A loadable saved scan directory carrying the recorded OpenSSH CBOM
    and a project context in its manifest options."""
    target = tmp_path / "scan"
    shutil.copytree(os.path.join(os.path.dirname(__file__), "data", "scan-directory"), target)
    shutil.copy(_openssh_document_path(), target / "depscan.cbom.json")
    manifest = json.loads((target / "depscan.manifest.json").read_text(encoding="utf-8"))
    manifest.setdefault("options", {})["crypto"] = {
        "owner": "platform-team",
        "data_lifetime_years": 25,
    }
    (target / "depscan.manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return target


def _openssh_document_path():
    return os.path.join(DATA, "openssh", "openssh.cbom.json")


def test_an_unknown_crypto_key_is_refused_before_a_scan(monkeypatch, capfd, tmp_path):
    config = tmp_path / "depscan.toml"
    config.write_text('[crypto]\nownr = "platform-team"\n', encoding="utf-8")
    for argv in (
        ["config", "show", "--config", str(config), "--format", "json"],
        ["scan", str(tmp_path), "--config", str(config), "--format", "json"],
    ):
        code = _crypto_cli(monkeypatch, argv)
        assert code == 2
        error = json.loads(capfd.readouterr().out)
        message = error["error"]["message"]
        assert "crypto configuration" in message
        assert "unknown key 'ownr'" in message
        assert "data_lifetime_years" in message


def test_crypto_verb_json_validates_and_action_filters(monkeypatch, capfd, saved_crypto_scan):
    from analysis_lib.findings.schemas import validate

    code = _crypto_cli(monkeypatch, ["crypto", str(saved_crypto_scan), "--format", "json"])
    assert code == 0
    document = json.loads(capfd.readouterr().out)
    validate("depscan-crypto", document)
    assert document["projectContext"]["owner"] == "platform-team"
    counts = {action["id"]: action["count"] for action in document["actions"]}
    assert counts["ca"] == 0 and counts["inventory"] == 3 and counts["triage"] == 2
    assert len(document["assets"]) == 3

    code = _crypto_cli(
        monkeypatch,
        ["crypto", str(saved_crypto_scan), "--action", "triage", "--format", "json"],
    )
    assert code == 0
    narrowed = json.loads(capfd.readouterr().out)
    validate("depscan-crypto", narrowed)
    assert [action["id"] for action in narrowed["actions"]] == ["triage"]
    assert narrowed["assets"]
    assert all("triage" in row["actions"] for row in narrowed["assets"])
    assert all("triage" in row["actions"] for row in narrowed["dependencies"])


def test_crypto_verb_export_policy_since_and_out(monkeypatch, capfd, tmp_path, saved_crypto_scan):
    from analysis_lib.findings.schemas import validate

    code = _crypto_cli(monkeypatch, ["crypto", str(saved_crypto_scan), "--export", "csv"])
    assert code == 0
    csv_text = capfd.readouterr().out
    header = csv_text.splitlines()[0]
    assert header.startswith("component,version,algorithm,oid,function,keySize,location,exposure,")
    assert "pqcClass" in header and "effectiveKex" in header
    assert len(csv_text.splitlines()) >= 3

    out_file = tmp_path / "inventory.csv"
    code = _crypto_cli(
        monkeypatch,
        ["crypto", str(saved_crypto_scan), "--export", "csv", "-o", str(out_file)],
    )
    assert code == 0
    assert capfd.readouterr().out == ""
    assert out_file.read_text(encoding="utf-8") == csv_text

    code = _crypto_cli(monkeypatch, ["crypto", str(saved_crypto_scan), "--export", "json"])
    assert code == 0
    exported = json.loads(capfd.readouterr().out)
    assert exported["columns"][0] == "component"
    assert exported["rows"]

    baseline = os.path.join(os.path.dirname(__file__), "data", "crypto-progress", "baseline")
    code = _crypto_cli(
        monkeypatch,
        [
            "crypto",
            str(saved_crypto_scan),
            "--policy",
            "cnsa-2.0",
            "--since",
            baseline,
            "--format",
            "json",
        ],
    )
    assert code == 0
    document = json.loads(capfd.readouterr().out)
    validate("depscan-crypto", document)
    assert document["policy"] == "cnsa-2.0"
    assert document["since"]["available"] is True
    # The saved OpenSSH scan against the Go baseline shares no use with it.
    assert document["since"]["matched"] == 0
    assert document["since"]["actions"]["inventory"] == {"added": 3, "removed": 1}
    # A baseline that cannot be read is an error, never a clean no-change.
    code = _crypto_cli(
        monkeypatch,
        ["crypto", str(saved_crypto_scan), "--since", "baseline-scan", "--format", "json"],
    )
    assert code == 1
    error = json.loads(capfd.readouterr().out)
    assert error["error"]["exitCode"] == 1
    assert "baseline cannot be read" in error["error"]["message"]

    code = _crypto_cli(
        monkeypatch,
        ["crypto", str(saved_crypto_scan), "--export", "csv", "--format", "json"],
    )
    assert code == 2
    error = json.loads(capfd.readouterr().out)
    assert error["error"]["exitCode"] == 2
    code = _crypto_cli(
        monkeypatch, ["crypto", str(saved_crypto_scan), "--limit", "0", "--format", "json"]
    )
    assert code == 2
    assert json.loads(capfd.readouterr().out)["error"]["exitCode"] == 2


def test_crypto_document_validates_against_its_schema(tmp_path):
    from analysis_lib.findings.schemas import validate

    document = dict(_surface_document())
    document["scanDir"] = str(tmp_path)
    validate("depscan-crypto", document)


def test_report_json_document_carries_the_crypto_view(tmp_path):
    from types import SimpleNamespace

    from analysis_lib.findings.schemas import validate
    from depscan.lib import report as report_lib

    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "depscan.cbom.json").write_text(
        json.dumps(_document("openssh", "openssh.cbom.json")), encoding="utf-8"
    )
    manifest = _manifest_with_context()
    manifest["files"] = [{"file": "depscan.cbom.json", "role": "cbom"}]
    result = SimpleNamespace(
        reports_dir=str(reports), manifest=manifest, findings=[_finding()], types=[]
    )
    captured = {}

    def fake_print(document, stream=None):
        captured.update(document)

    import depscan.lib.report as _report_module

    original = _report_module.print_json_document
    _report_module.print_json_document = fake_print
    try:
        report_lib._run_json_report(result)
    finally:
        _report_module.print_json_document = original
    assert "crypto" in captured
    assert captured["crypto"]["assets"]
    validate(
        "depscan-report-output",
        {
            "scanDir": str(reports),
            "manifest": None,
            "findings": [_finding()],
            "memorySafety": {"components": [], "binaries": [], "notAssessed": []},
            "crypto": captured["crypto"],
        },
    )


def test_crypto_settings_refuse_wrong_types_and_shapes():
    from depscan.lib.crypto_settings import CryptoSettingsError, validate

    for bad in (
        {"impact": "banana"},
        {"data_lifetime_years": True},
        {"data_lifetime_years": "25"},
        {"internet_facing": "yes"},
        {"owner": ""},
        {"non_upgradable": "legacy/"},
        {"non_upgradable": [{"path": 123, "reason": "frozen"}]},
        {"non_upgradable": [{"path": "legacy/"}]},
        {"non_upgradable": [{"reason": "frozen"}]},
        {"non_upgradable": [{"path": "legacy/", "image": "img", "reason": "frozen"}]},
        {"non_upgradable": [{"path": "legacy/", "reason": "frozen", "extra": 1}]},
    ):
        with pytest.raises(CryptoSettingsError):
            validate(bad)


def test_config_show_json_carries_and_validates_the_crypto_table(monkeypatch, capfd, tmp_path):
    from analysis_lib.findings.schemas import validate

    config = tmp_path / "depscan.toml"
    config.write_text(
        '[crypto]\nowner = "platform-team"\nimpact = "high"\n'
        "data_lifetime_years = 25\n\n"
        '[[crypto.non_upgradable]]\npath = "legacy/"\nreason = "vendor frozen"\n',
        encoding="utf-8",
    )
    code = _crypto_cli(
        monkeypatch,
        ["config", "show", "--config", str(config), "--format", "json"],
    )
    assert code == 0
    document = json.loads(capfd.readouterr().out)
    validate("depscan-config-show-output", document)
    assert document["crypto"]["owner"] == "platform-team"
    assert document["crypto"]["non_upgradable"][0]["path"] == "legacy/"


def test_crypto_verb_text_out_limit_and_since_are_honoured(
    monkeypatch, capfd, tmp_path, saved_crypto_scan
):
    out_file = tmp_path / "view.txt"
    code = _crypto_cli(
        monkeypatch,
        ["crypto", str(saved_crypto_scan), "--limit", "1", "-o", str(out_file)],
    )
    assert code == 0
    assert capfd.readouterr().out == ""
    text = out_file.read_text(encoding="utf-8")
    assert "Inventory" in text
    assert "2 more of 3" in text

    code = _crypto_cli(
        monkeypatch,
        ["crypto", str(saved_crypto_scan), "--since", "base-scan"],
    )
    assert code == 1
    captured = capfd.readouterr()
    assert "baseline cannot be read" in captured.err

    baseline = os.path.join(os.path.dirname(__file__), "data", "crypto-progress", "baseline")
    code = _crypto_cli(
        monkeypatch,
        ["crypto", str(saved_crypto_scan), "--since", baseline, "--export", "json"],
    )
    assert code == 0
    exported = json.loads(capfd.readouterr().out)
    assert exported["since"]["available"] is True
    assert exported["since"]["actions"]["triage"] == {"added": 2, "removed": 0}

    code = _crypto_cli(
        monkeypatch,
        [
            "crypto",
            str(saved_crypto_scan),
            "--export",
            "csv",
            "-o",
            str(tmp_path / "missing-dir" / "inventory.csv"),
        ],
    )
    assert code == 1
    captured = capfd.readouterr()
    assert "could not be written" in captured.err

    code = _crypto_cli(
        monkeypatch,
        ["crypto", str(tmp_path / "absent"), "--export", "json", "--format", "text"],
    )
    assert code == 1
    error = json.loads(capfd.readouterr().out)
    assert error["error"]["exitCode"] == 1


def test_surfaces_agree_when_the_crypto_analysis_never_ran(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from analysis_lib.evidence import store
    from depscan.lib import pipeline, report as report_lib

    reports = tmp_path / "reports"
    reports.mkdir()
    store.build(str(reports / "evidence.db"), [])
    fake_result = SimpleNamespace(reports_dir=str(reports), manifest={}, findings=[], types=[])
    saved = Console(width=250, record=True, file=io.StringIO())
    monkeypatch.setattr(report_lib, "console", saved)
    report_lib._render_crypto_view(fake_result)
    report_text = saved.export_text()
    assert "did not run" in report_text
    assert "not assessed" in report_text

    ctx = SimpleNamespace(
        args=SimpleNamespace(no_vuln_table=False),
        scan_dir=SimpleNamespace(analyzers=[], stages=[]),
        scans=[],
        evidence_records=[],
        grading_rules=None,
        depscan_options={},
        findings_list=[],
    )
    recorded = Console(width=250, record=True, file=io.StringIO())
    monkeypatch.setitem(pipeline._FINDINGS_WHEN, "crypto", lambda _ctx: False)
    monkeypatch.setattr(pipeline, "_finding_converter_kwargs", lambda _ctx: {})
    pipeline._render_crypto(ctx, target=recorded)
    assert recorded.export_text() == report_text


def test_pipeline_depscan_txt_keeps_the_triage_decision(monkeypatch):
    from types import SimpleNamespace

    from depscan.lib import pipeline

    finding = _finding(
        decision={
            "state": "in_triage",
            "author": "alice",
            "owner": "netops",
            "mitigation": "isolated behind the jump host",
            "due": "2027-01-01T00:00:00Z",
        }
    )
    ctx = SimpleNamespace(
        args=SimpleNamespace(no_vuln_table=False),
        scan_dir=SimpleNamespace(analyzers=[], stages=[]),
        scans=[SimpleNamespace(bom_files=[_openssh_document_path()])],
        evidence_records=[],
        grading_rules=None,
        depscan_options={},
        findings_list=[finding],
    )
    recorded = Console(width=250, record=True, file=io.StringIO())
    monkeypatch.setitem(pipeline._FINDINGS_WHEN, "crypto", lambda _ctx: True)
    monkeypatch.setattr(pipeline, "_finding_converter_kwargs", lambda _ctx: {})
    pipeline._render_crypto(ctx, target=recorded)
    text = recorded.export_text()
    assert "netops" in text
    assert "isolated behind the jump host" in text
    assert "2027-01-01T00:00:00Z" in text


def test_coverage_merges_assessed_and_not_assessed_entries_for_one_language():
    manifest = {
        "analyzers": [
            {
                "name": "crypto",
                "status": "completed",
                "projectType": "java",
                "run": {
                    "coverage": {
                        "languages": {
                            "java": {
                                "status": "assessed",
                                "producers": ["cdxgen"],
                                "noneFound": True,
                                "counts": {"cdxgen": 0},
                            }
                        }
                    }
                },
            },
            {
                "name": "crypto",
                "status": "not-assessed",
                "projectType": "kotlin",
                "reason": "kosi report missing",
                "run": {
                    "coverage": {
                        "languages": {
                            "java": {"status": "not-assessed", "reason": "kosi report missing"}
                        }
                    }
                },
            },
        ]
    }
    view = crypto_view.view([], [], manifest)
    assert view["coverage"]["java"]["status"] == "assessed"
    reasons = " ".join(row["reason"] for row in view["notAssessed"])
    assert "kosi report missing" in reasons


def test_completed_entry_with_no_language_coverage_has_a_reason():
    manifest = {
        "analyzers": [
            {
                "name": "crypto",
                "status": "completed",
                "projectType": "universal",
                "run": {"coverage": {"languages": {}}},
            }
        ]
    }
    view = crypto_view.view([], [], manifest)
    assert "did not assess any language" in view["emptyState"]
    rows = [row for row in view["notAssessed"] if row["fact"] == "crypto coverage"]
    assert rows and "no language coverage" in rows[0]["reason"]


def test_text_view_shows_project_context_lifetime_and_mitigation():
    document = crypto_view.view(
        [],
        [
            _finding(
                decision={
                    "state": "in_triage",
                    "author": "alice",
                    "owner": "netops",
                    "mitigation": "isolated behind the jump host",
                    "due": "2027-01-01T00:00:00Z",
                }
            )
        ],
        _manifest_with_context(),
        documents=[_document("openssh", "openssh.cbom.json")],
    )
    table_console = Console(width=320, record=True, file=io.StringIO())
    crypto_view.print_tables(document, table_console)
    table_text = " ".join(table_console.export_text().replace("│", " ").split())
    assert "Project context:" in table_text
    assert "data lifetime 25 years" in table_text
    assert "netops" in table_text
    assert "isolated behind the jump host" in table_text
    short_console = Console(width=320, record=True, file=io.StringIO())
    crypto_view.print_short_form(document, short_console)
    short_text = " ".join(short_console.export_text().replace("│", " ").split())
    assert "Project context:" in short_text
    assert "owner netops" in short_text
    assert "mitigation isolated behind the jump host" in short_text


def test_paths_in_bom_documents_are_redacted_and_made_relative():
    document = {
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto/algorithm/SHA-1@1.3.14.3.2.26",
                "name": "SHA-1",
                "cryptoProperties": {"assetType": "algorithm", "oid": "1.3.14.3.2.26"},
                "properties": [
                    {
                        "name": "cdx:crypto:sourceLocation",
                        "value": "/home/alice/project/src/a.java:10",
                    }
                ],
            }
        ]
    }
    unrooted = crypto_view.view([], [], None, documents=[document])
    assert unrooted["assets"][0]["locations"][0]["file"] == "~/project/src/a.java"
    rooted = crypto_view.view(
        [], [], None, documents=[document], source_root="/home/alice/project"
    )
    assert rooted["assets"][0]["locations"][0]["file"] == "src/a.java"


def test_metadata_tls_defaults_do_not_leak_between_documents():
    view = crypto_view.view(
        [],
        [],
        None,
        documents=[
            _document("go-1.22", "go-1.22.cbom.json"),
            _document("openssh", "openssh.cbom.json"),
        ],
    )
    ssh_protocol = _asset(view, "sshd_config")
    assert ssh_protocol["readiness"]["tlsDefault"].get("notApplicable")
    assert "tls" not in ssh_protocol["actions"]
    x25519 = _asset(view, "x25519")
    assert x25519["readiness"]["tlsDefault"].get("notApplicable")


def test_library_readiness_without_has_pq_api_is_not_assessed_for_that_part():
    document = {
        "components": [
            {
                "type": "library",
                "bom-ref": "pkg:vendor/lib@snapshot",
                "name": "lib",
                "version": "snapshot",
                "purl": "pkg:vendor/lib@snapshot",
                "properties": [{"name": "cdx:crypto:pqc:libraryReadyFrom", "value": "1.79"}],
            }
        ]
    }
    view = crypto_view.view([], [], None, documents=[document])
    summary = crypto_view._fact_summary(view["dependencies"][0]["readiness"], "library")
    assert summary is not None
    assert "whether this version has it is not assessed" in summary


def test_crypto_verb_action_filters_dependency_rows(monkeypatch, capfd, tmp_path):
    scan = tmp_path / "go-scan"
    shutil.copytree(os.path.join(os.path.dirname(__file__), "data", "scan-directory"), scan)
    (scan / "depscan.cbom.json").write_text(
        json.dumps(_document("go-1.22", "go-1.22.cbom.json")), encoding="utf-8"
    )
    manifest = json.loads((scan / "depscan.manifest.json").read_text(encoding="utf-8"))
    manifest.setdefault("options", {})["crypto"] = {"owner": "platform-team"}
    (scan / "depscan.manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    code = _crypto_cli(
        monkeypatch,
        ["crypto", str(scan), "--action", "update", "--format", "json"],
    )
    assert code == 0
    update = json.loads(capfd.readouterr().out)
    assert [row["name"] for row in update["dependencies"]] == ["stdlib"]
    assert update["assets"] == []
    code = _crypto_cli(
        monkeypatch,
        ["crypto", str(scan), "--action", "tls", "--format", "json"],
    )
    assert code == 0
    tls = json.loads(capfd.readouterr().out)
    assert {row["name"] for row in tls["dependencies"]} == {"example.com/x"}


def test_a_finding_action_does_not_move_its_asset_and_asset_handle_is_present():
    algorithm = {
        "type": "cryptographic-asset",
        "bom-ref": "crypto/algorithm/x25519@1.3.101.110",
        "name": "x25519",
        "cryptoProperties": {
            "assetType": "algorithm",
            "oid": "1.3.101.110",
            "algorithmProperties": {"primitive": "key-agree"},
        },
        "properties": [
            {"name": "cdx:crypto:pqc:class", "value": "quantum-vulnerable-key-establishment"}
        ],
    }
    finding = {
        "id": "dsf1:" + "b" * 64,
        "category": "crypto",
        "rule": "PQC-001",
        "severity": "medium",
        "producer": {"name": "cdx-audit"},
        "assets": [{"type": "crypto-asset", "identity": "oid=1.3.101.110"}],
        "properties": [
            {"name": "crypto.kind", "value": "migration"},
            {"name": "crypto:pqc-action", "value": "tls"},
        ],
    }
    view = crypto_view.view([], [finding], None, documents=[{"components": [algorithm]}])
    row = _asset(view, "x25519")
    assert row["actions"] == ["inventory", "triage"]
    assert row["handle"] == "crypto-asset/oid=1.3.101.110"
    assert view["findings"][0]["pqcAction"] == "tls"


def test_current_decisions_update_a_saved_scans_crypto_findings(tmp_path, monkeypatch):
    from types import SimpleNamespace

    finding = _finding()
    scan_dir = tmp_path / "reports"
    scan_dir.mkdir()
    decisions_file = tmp_path / "decisions.toml"
    decisions_file.write_text(
        "[[triage]]\n"
        f'finding = "{finding["id"]}"\n'
        'state = "in_triage"\n'
        'author = "alice"\n'
        'owner = "netops"\n'
        'mitigation = "isolated behind the jump host"\n'
        'due = "2027-01-01T00:00:00Z"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("DEPSCAN_DECISIONS", str(decisions_file))
    result = SimpleNamespace(
        reports_dir=str(scan_dir),
        manifest={"stages": [], "analyzers": []},
        findings=[dict(finding)],
        types=[],
    )
    warnings = crypto_view.apply_current_decisions(result)
    assert warnings == []
    triage = result.findings[0]["triage"]
    assert triage["owner"] == "netops"
    assert triage["mitigation"] == "isolated behind the jump host"
    assert triage["due"] == "2027-01-01T00:00:00Z"


def test_a_validated_context_validates_again_unchanged():
    from depscan.lib import crypto_settings

    table = {
        "owner": "team",
        "non_upgradable": [
            {"path": "legacy/", "reason": "frozen"},
            {"purl": "pkg:npm/a@1", "reason": "pinned"},
        ],
    }
    once = crypto_settings.validate(table)
    assert crypto_settings.validate(once) == once
    with pytest.raises(crypto_settings.CryptoSettingsError):
        crypto_settings.validate(
            {"non_upgradable": [{"kind": "path", "subject": "a", "path": "b", "reason": "r"}]}
        )


# --- hard-coded or configurable ----------------------------------------------------


def test_agility_reads_in_plain_words_from_a_real_javascript_cbom():
    view = _view("keys-js", "keys-js.cbom.json")
    stated = [
        row["readiness"]["agility"]
        for row in view["assets"]
        if row["readiness"]["agility"].get("value")
    ]
    assert stated, "the recorded keys-js CBOM carries agility facts"
    for fact in stated:
        assert fact["value"] == "literal" and fact["kinds"] == ["literal"]
        assert fact["hardCoded"] is True
        assert fact["summary"].startswith("hard-coded (the algorithm name is a literal")
        assert "1 call site(s)" in fact["summary"]
        assert "provider can be replaced without code changes" in fact["summary"]
    exported = {
        row["algorithm"]: row["agility"]
        for row in crypto_view.export_rows(view)
        if row["rowType"] == "asset"
    }
    assert any(text.startswith("hard-coded") for text in exported.values())
    stated_row = next(row for row in view["assets"] if row["readiness"]["agility"].get("value"))
    assert crypto_view.readiness_text(stated_row["readiness"]).startswith("agility: hard-coded")


def test_the_project_summary_says_how_many_uses_are_hard_coded_and_how_many_are_not_assessed():
    view = _view("keys-js", "keys-js.cbom.json")
    agility = view["projectAgility"]
    # cdxgen's summary on the metadata component: 5 uses, 3 with a name source.
    assert agility["usesTotal"] == "5" and agility["literalCount"] == "3"
    assert agility["summary"].startswith(
        "3 of 5 use(s) state how the algorithm is chosen: 3 hard-coded"
    )
    assert "2 not assessed (cdxgen#4968" in agility["summary"]
    line = crypto_view.agility_line(view)
    assert line == f"Agility: {agility['summary']}"
    console = Console(width=300, record=True, file=io.StringIO())
    crypto_view.print_short_form(view, console)
    assert line in console.export_text()
    console = Console(width=300, record=True, file=io.StringIO())
    crypto_view.print_tables(view, console)
    assert line in console.export_text()
    assert crypto_view.html_view(view)["agility"] == line
    assert crypto_view.export_document(view)["projectAgility"]["summary"] == agility["summary"]


def test_agility_absent_in_the_cbom_is_not_assessed_with_the_issue_on_every_surface():
    view = _view("openssh", "openssh.cbom.json")
    agility = view["projectAgility"]
    assert agility["issue"] == "cdxgen#4968"
    assert agility["summary"].startswith("not assessed (cdxgen#4968:")
    assert crypto_view.agility_line(view) == f"Agility: {agility['summary']}"
    row = _asset(view, "x25519")["readiness"]["agility"]
    assert row["issue"] == "cdxgen#4968"
    summary = crypto_view._fact_summary({"agility": row}, "agility")
    assert summary is not None
    assert summary.startswith("not assessed (cdxgen#4968:")


def test_an_ssh_default_with_a_crypto_policy_says_the_policy_may_override_it():
    """cdxgen marks an RPM OpenSSH whose system crypto policy may replace
    the upstream default. No recording here is an RPM image, so the one
    field this checks is added to the recorded Ubuntu package."""
    document = _document("openssh-image", "openssh-image.cbom.json")
    package = next(c for c in document["components"] if c["name"] == "openssh-server")
    package["properties"].append(
        {"name": "cdx:crypto:ssh:cryptoPolicyMayOverride", "value": "true"}
    )
    view = crypto_view.view([], [], None, documents=[document])
    row = _dependency(view, "pkg:deb/ubuntu/openssh-server@1:8.9p1")
    ssh = row["readiness"]["sshDefault"]
    assert ssh["cryptoPolicyMayOverride"] is True
    summary = crypto_view._fact_summary(row["readiness"], "sshDefault")
    assert summary and "may override" in summary
    # The recorded package, without the fact, says nothing of the kind.
    plain = _dependency(_view("openssh-image", "openssh-image.cbom.json"), "openssh-server")
    assert "cryptoPolicyMayOverride" not in plain["readiness"]["sshDefault"]


def test_a_lone_sshd_config_shows_why_its_default_is_not_assessed():
    view = _view("openssh-defaults", "openssh-defaults.cbom.json")
    protocol = _asset(view, "sshd_config")
    fact = protocol["readiness"]["sshDefault"]
    assert fact["notAssessed"].startswith("the configuration states no KexAlgorithms")
    assert "no component in this BOM names the OpenSSH implementation" in fact["notAssessed"]
    # Never a value: the reason is not a key exchange, and no effective one
    # was resolved.
    assert "value" not in fact
    assert protocol["readiness"]["effectiveKex"].get("notAssessed")
    assert "value" not in protocol["readiness"]["effectiveKex"]
    assert view["dependencies"] == []
    rows = crypto_view.export_rows(view)
    cell = next(r for r in rows if r["component"] == "sshd_config")["sshDefault"]
    assert cell.startswith("not assessed (the configuration states no KexAlgorithms")


def test_a_configured_ssh_list_is_not_reported_as_an_unknown_default():
    """Negative control: the recording whose KexAlgorithms line resolves
    carries no defaultUnknown fact, and its default is not shown as one."""
    view = _view("openssh", "openssh.cbom.json")
    protocol = _asset(view, "sshd_config")
    assert protocol["readiness"]["effectiveKex"]["value"] == "classical"
    assert "reason" not in str(protocol["readiness"]["sshDefault"].get("notAssessed", ""))
    assert "no component in this BOM" not in str(protocol["readiness"]["sshDefault"])


def test_the_tls_walk_runs_once_for_each_document(monkeypatch):
    """The walk covers a whole document, and what it reaches is the same for
    every asset row."""
    walks = []
    walk = crypto_view.tls_reachable_refs

    def counted(*args):
        walks.append(1)
        return walk(*args)

    monkeypatch.setattr(crypto_view, "tls_reachable_refs", counted)
    documents = [
        _document("tls-config-image", "tls-config-image.cbom.json"),
        _document("keys-js", "keys-js.cbom.json"),
    ]
    view = crypto_view.view([], [], None, documents=documents)
    assert len(view["assets"]) > len(documents)
    assert len(walks) == len(documents)
