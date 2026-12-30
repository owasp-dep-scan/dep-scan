"""The crypto stage's CBOM writer and its coverage block.

The CBOM tests build BOM documents by hand, so the value stripping and the
link filtering are checked against shapes cdxgen could produce, not
against a recorded file; the coverage tests build the run blocks the
stage records.
"""

import json
import os

from depscan.lib.crypto_inventory import (
    build_cbom,
    canonical_language,
    coverage_block,
    write_cbom,
)


def _crypto_component(ref, oid=None, kind="algorithm", material_value=None):
    component = {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": ref.rsplit("@", 1)[0].rsplit("/", 1)[-1],
        "cryptoProperties": {"assetType": kind},
    }
    if oid:
        component["cryptoProperties"]["oid"] = oid
    if material_value is not None:
        component["cryptoProperties"]["relatedCryptoMaterialProperties"] = {
            "type": "privateKey",
            "value": material_value,
        }
    return component


def test_the_cbom_keeps_the_crypto_assets_and_their_providers():
    document = {
        "components": [
            _crypto_component("crypto/algorithm/MD5@1.2.840.113549.2.5", oid="1.2.840.113549.2.5"),
            {
                "type": "library",
                "bom-ref": "pkg:npm/left-pad@1.3.0",
                "name": "left-pad",
                "version": "1.3.0",
                "purl": "pkg:npm/left-pad@1.3.0",
            },
        ],
        "dependencies": [
            {"ref": "crypto/algorithm/MD5@1.2.840.113549.2.5", "provides": []},
            {"ref": "pkg:npm/left-pad@1.3.0", "dependsOn": []},
        ],
    }
    cbom = build_cbom([document])
    assert cbom is not None
    assert cbom is not None
    assert cbom["specVersion"] == "1.7"
    refs = {c["bom-ref"] for c in cbom["components"]}
    assert refs == {"crypto/algorithm/MD5@1.2.840.113549.2.5"}
    # A dependency entry that names no crypto ref stays out.
    assert all(dep["ref"] in refs for dep in cbom.get("dependencies") or [])


def test_the_cbom_carries_the_project_context_on_its_metadata_component():
    document = {
        "metadata": {"component": {"type": "application", "name": "app", "bom-ref": "app"}},
        "components": [
            _crypto_component("crypto/algorithm/MD5@1.2.840.113549.2.5", oid="1.2.840.113549.2.5")
        ],
    }
    cbom = build_cbom(
        [document],
        project_context={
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
        },
    )
    assert cbom is not None
    properties = {
        prop["name"]: prop["value"] for prop in cbom["metadata"]["component"]["properties"]
    }
    assert properties["depscan:crypto:dataLifetimeYears"] == "25"
    assert properties["depscan:crypto:impact"] == "high"
    assert properties["depscan:crypto:owner"] == "platform-team"
    assert properties["depscan:crypto:internetFacing"] == "true"
    stored = json.loads(properties["depscan:crypto:nonUpgradable"])
    assert stored == [{"kind": "path", "reason": "vendor frozen firmware", "subject": "legacy/"}]


def test_the_cbom_carries_the_project_context_without_a_root_component():
    document = {
        "components": [
            _crypto_component("crypto/algorithm/MD5@1.2.840.113549.2.5", oid="1.2.840.113549.2.5")
        ]
    }
    cbom = build_cbom(
        [document], project_context={"owner": "platform-team", "data_lifetime_years": 25}
    )
    assert cbom is not None
    props = {prop["name"]: prop["value"] for prop in cbom["metadata"]["properties"]}
    assert props["depscan:crypto:owner"] == "platform-team"
    assert props["depscan:crypto:dataLifetimeYears"] == "25"
    from depscan.lib import crypto_view

    # The CBOM states the context for a reader of the file; the view
    # never takes its own context back from a document.
    assert not hasattr(crypto_view, "context_from_documents")
    assert crypto_view.view([], [], None, documents=[cbom])["projectContext"] is None


def test_the_cbom_carries_a_crypto_findings_triage_decision():
    algo = "crypto/algorithm/MD5@1.2.840.113549.2.5"
    document = {"components": [_crypto_component(algo, oid="1.2.840.113549.2.5")]}
    findings = [
        {
            "category": "crypto",
            "assets": [{"type": "crypto-asset", "identity": "oid=1.2.840.113549.2.5"}],
            "triage": {
                "state": "in_triage",
                "owner": "netops",
                "mitigation": "isolated behind the jump host",
                "due": "2027-01-01T00:00:00Z",
            },
        }
    ]
    cbom = build_cbom([document], findings=findings)
    assert cbom is not None
    props = {prop["name"]: prop["value"] for prop in cbom["components"][0]["properties"]}
    assert props["depscan:triage:owner"] == "netops"
    assert props["depscan:triage:mitigation"] == "isolated behind the jump host"
    assert props["depscan:triage:due"] == "2027-01-01T00:00:00Z"


def test_the_cbom_writes_no_key_material():
    secret = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCX8s4v"
    document = {
        "components": [
            _crypto_component(
                "crypto/related-crypto-material/privateKey/service-key@sha256:abcd",
                kind="related-crypto-material",
                material_value=secret,
            ),
        ],
    }
    cbom = build_cbom([document])
    assert cbom is not None
    assert cbom is not None
    blob = repr(cbom)
    assert secret not in blob
    material = (
        cbom["components"][0]
        .get("cryptoProperties", {})
        .get("relatedCryptoMaterialProperties", {})
    )
    assert "value" not in material


def test_the_cbom_without_crypto_components_is_none():
    document = {
        "components": [
            {"type": "library", "bom-ref": "pkg:npm/left-pad@1.3.0", "name": "left-pad"}
        ]
    }
    assert build_cbom([document]) is None


def _block(languages, counts=None, **extra):
    return {
        "status": "completed",
        "languages": list(languages),
        "languageCounts": dict(counts or {}),
        **extra,
    }


def test_a_language_reads_assessed_only_where_a_producer_credits_it():
    run = {"cdxgen": _block(["js"], {"js": 2}), "golem": _block(["go"], {"go": 3})}
    block = coverage_block(run, ["universal"], detected={"go", "js", "python"})
    assert block["languages"]["go"]["status"] == "assessed"
    assert block["languages"]["go"]["producers"] == ["golem"]
    assert block["languages"]["js"]["producers"] == ["cdxgen"]
    python = block["languages"]["python"]
    assert python["status"] == "not-assessed"
    assert "no crypto producer read python" in python["reason"]


def test_cdxgen_is_credited_only_for_the_languages_it_names():
    """cdxgen's evidence pass reads one language; a completed cdxgen block
    does not credit the others (the bug read every language as assessed)."""
    run = {"cdxgen": _block(["java"], {"java": 1})}
    block = coverage_block(run, ["universal"], detected={"java", "go", "rust"})
    assert block["languages"]["java"]["status"] == "assessed"
    assert block["languages"]["go"]["status"] == "not-assessed"
    assert block["languages"]["rust"]["status"] == "not-assessed"


def test_a_missing_engine_gives_the_language_its_reason():
    run = {
        "cdxgen": _block([]),
        "golem": {"status": "not-assessed", "reason": "golem is not installed"},
    }
    block = coverage_block(run, ["universal"], detected={"go"})
    go = block["languages"]["go"]
    assert go["status"] == "not-assessed"
    assert go["reason"] == "golem: golem is not installed"


def test_none_found_is_computed_from_the_records_of_the_producers():
    run = {"golem": _block(["go"], {}), "rusi": _block(["rust"], {"rust": 4})}
    block = coverage_block(run, ["universal"])
    assert block["languages"]["go"]["noneFound"] is True
    assert block["languages"]["rust"]["noneFound"] is False


def test_counts_stay_per_producer_and_are_never_summed():
    run = {
        "cdxgen": _block(["java"], {"java": 5}),
        "kosi": _block(["kotlin", "java"], {"java": 2, "kotlin": 1}),
    }
    java = coverage_block(run, ["universal"])["languages"]["java"]
    assert java["counts"] == {"cdxgen": 5, "kosi": 2}
    assert sorted(java["producers"]) == ["cdxgen", "kosi"]


def test_every_spelling_of_a_language_has_one_key():
    for spelling, key in {
        "golang": "go",
        "Go": "go",
        "cargo": "rust",
        "kt": "kotlin",
        "csharp": "dotnet",
        "nuget": "dotnet",
        "nodejs": "js",
        "node": "js",
        "npm": "js",
        "javascript": "js",
        "typescript": "js",
        "py": "python",
        "maven": "java",
    }.items():
        assert canonical_language(spelling) == key, spelling
    run = {"golem": _block(["go"], {"go": 1})}
    assert list(coverage_block(run, ["golang"])["languages"]) == ["go"]
    run = {"cdxgen": _block(["js"], {"js": 1})}
    for token in ("nodejs", "npm", "typescript"):
        assert list(coverage_block(run, [token])["languages"]) == ["js"], token


def test_a_typed_scan_names_its_own_language_only():
    run = {"cdxgen": _block(["go"], {}), "golem": _block(["go"], {"go": 2})}
    block = coverage_block(run, ["go"])
    assert list(block["languages"]) == ["go"]
    assert block["languages"]["go"]["status"] == "assessed"


# ---------------------------------------------------------------------------
# the CBOM document


def _provider(ref, **extra):
    return {"type": "library", "bom-ref": ref, "name": ref, **extra}


def test_the_cbom_copies_the_root_component_and_keeps_every_link_resolvable():
    root = {"type": "application", "bom-ref": "pkg:generic/app@1", "name": "app"}
    algo = "crypto/algorithm/MD5@1.2.840.113549.2.5"
    document = {
        "metadata": {"component": root},
        "components": [_crypto_component(algo, oid="1.2.840.113549.2.5")],
        "dependencies": [
            # The root component provides the algorithm: the link names a
            # ref the CBOM carries as its metadata.component.
            {"ref": "pkg:generic/app@1", "provides": [algo]},
            # A provider the BOM carries nowhere would dangle.
            {"ref": "pkg:npm/ghost@1", "provides": [algo]},
        ],
    }
    cbom = build_cbom([document])
    assert cbom is not None
    assert cbom["metadata"]["component"]["bom-ref"] == "pkg:generic/app@1"
    known = {c["bom-ref"] for c in cbom["components"]} | {"pkg:generic/app@1"}
    for dep in cbom["dependencies"]:
        assert dep["ref"] in known, dep
        for ref in (dep.get("provides") or []) + (dep.get("dependsOn") or []):
            assert ref in known, ref
    assert [dep["ref"] for dep in cbom["dependencies"]] == ["pkg:generic/app@1"]
    # The root is not duplicated among the components.
    assert "pkg:generic/app@1" not in {c["bom-ref"] for c in cbom["components"]}


def test_the_links_of_one_component_in_two_boms_share_one_entry():
    """The BOMs of the lifecycle stages can record different links for a
    component. A CycloneDX document has one entry for each ref."""
    first, second = "crypto/algorithm/MD5@1", "crypto/algorithm/SHA-1@1"
    library = "pkg:maven/org.example/lib@1"
    documents = [
        {
            "components": [
                _crypto_component(first, oid="1.2.840.113549.2.5"),
                _crypto_component(second, oid="1.3.14.3.2.26"),
                _provider(library),
            ],
            "dependencies": [{"ref": library, **links}],
        }
        for links in (
            {"provides": [first]},
            {"provides": [second, first]},
            {"dependsOn": [second]},
        )
    ]
    cbom = build_cbom(documents)
    assert cbom is not None
    assert cbom["dependencies"] == [
        {"ref": library, "dependsOn": [second], "provides": [first, second]}
    ]


def test_the_cbom_carries_a_provider_component_beside_the_assets():
    algo = "crypto/algorithm/SHA-1@1.3.14.3.2.26"
    document = {
        "components": [
            _crypto_component(algo, oid="1.3.14.3.2.26"),
            _provider("pkg:maven/org.example/lib@1"),
        ],
        "dependencies": [{"ref": "pkg:maven/org.example/lib@1", "provides": [algo]}],
    }
    cbom = build_cbom([document])
    assert cbom is not None
    refs = {c["bom-ref"] for c in cbom["components"]}
    assert "pkg:maven/org.example/lib@1" in refs
    assert cbom["dependencies"] == [{"ref": "pkg:maven/org.example/lib@1", "provides": [algo]}]


def test_the_cbom_keeps_a_dependency_that_carries_a_readiness_fact():
    algo = "crypto/algorithm/SHA-1@1.3.14.3.2.26"
    document = {
        "components": [
            _crypto_component(algo, oid="1.3.14.3.2.26"),
            _provider(
                "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1",
                properties=[
                    {"name": "cdx:crypto:pqc:libraryReadyFrom", "value": "1.79"},
                    {"name": "cdx:crypto:pqc:libraryHasPqApi", "value": "false"},
                ],
            ),
        ],
        "dependencies": [],
    }
    cbom = build_cbom([document])
    assert cbom is not None
    refs = {c["bom-ref"] for c in cbom["components"]}
    assert "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1" in refs


def test_the_cbom_redacts_secrets_and_paths_in_properties_and_evidence(tmp_path):
    tree = str(tmp_path / "tree")
    pem = (
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"
    )
    blob = "Zm9vYmFy" * 12
    digest = "ab" * 32
    component = _crypto_component("crypto/key/k@1", kind="related-crypto-material")
    component["properties"] = [
        {"name": "cdx:crypto:keyPath", "value": tree + "/certs/server.key"},
        {"name": "cdx:crypto:privateKey", "value": "hunter2-not-a-pem"},
        {"name": "cdx:crypto:note", "value": pem},
        {"name": "cdx:crypto:blob", "value": blob},
        {"name": "cdx:crypto:spkiSha256", "value": digest},
    ]
    component["evidence"] = {"occurrences": [{"location": tree + "/src/a.go", "line": 3}]}
    cbom = build_cbom([{"components": [component]}], source_root=tree)
    assert cbom is not None
    props = {p["name"]: p["value"] for p in cbom["components"][0]["properties"]}
    assert props["cdx:crypto:keyPath"] == "certs/server.key"
    assert props["cdx:crypto:privateKey"] == "<redacted>"
    assert props["cdx:crypto:note"] == "<redacted material>"
    assert props["cdx:crypto:blob"] == "<redacted material>"
    assert props["cdx:crypto:spkiSha256"] == digest, "a digest is an identity and stays"
    assert cbom["components"][0]["evidence"]["occurrences"][0]["location"] == "src/a.go"
    assert tree not in json.dumps(cbom)


class _Ctx:
    def __init__(self, reports_dir, source_root=None):
        self.reports_dir = str(reports_dir)
        self.source_root = source_root


def _bom_file(path, components):
    path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": components}))
    return str(path)


def test_the_cbom_is_written_whole_and_a_stale_one_is_removed(tmp_path, monkeypatch):
    ctx = _Ctx(tmp_path)
    with_crypto = _bom_file(tmp_path / "a.cdx.json", [_crypto_component("crypto/algorithm/MD5@1")])
    without = _bom_file(
        tmp_path / "b.cdx.json", [{"type": "library", "bom-ref": "x", "name": "x"}]
    )
    target = tmp_path / "depscan.cbom.json"
    assert write_cbom(ctx, None, [with_crypto]) == "depscan.cbom.json"
    first = target.read_text()
    assert json.loads(first)["specVersion"] == "1.7"

    # A write that fails half way leaves the earlier file whole and no
    # temporary file behind.
    def broken_replace(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", broken_replace)
    try:
        write_cbom(ctx, None, [with_crypto])
        raised = False
    except OSError:
        raised = True
    monkeypatch.undo()
    assert raised, "the replace stub never ran"
    assert target.read_text() == first
    assert sorted(path.name for path in tmp_path.iterdir() if "cbom" in path.name) == [
        "depscan.cbom.json"
    ]

    # A scan with no crypto component removes the stale file.
    assert write_cbom(ctx, None, [without]) is None
    assert not target.exists()


def test_the_cbom_file_is_never_read_back_as_a_bom(tmp_path):
    from depscan.lib import pipeline

    (tmp_path / "sbom-js.cdx.json").write_text(json.dumps({"bomFormat": "CycloneDX"}))
    (tmp_path / "depscan.cbom.json").write_text(json.dumps({"bomFormat": "CycloneDX"}))
    names = [os.path.basename(path) for path in pipeline.get_all_bom_files(str(tmp_path))]
    assert names == ["sbom-js.cdx.json"]


def test_a_decision_about_one_use_is_written_for_that_location_only():
    algo = "crypto/algorithm/SHA-1@1.3.14.3.2.26"
    component = _crypto_component(algo, oid="1.3.14.3.2.26")
    component["evidence"] = {
        "occurrences": [
            {"location": "svc-a/a.go", "line": 15},
            {"location": "svc-b/b.go", "line": 9},
        ]
    }
    finding = {
        "category": "crypto",
        "assets": [{"type": "crypto-asset", "identity": "oid=1.3.14.3.2.26"}],
        "locations": [{"file": "svc-a/a.go", "line": 15}],
        "triage": {"state": "in_triage", "owner": "team-a", "mitigation": "A only"},
    }
    cbom = build_cbom([{"components": [component]}], findings=[finding])
    assert cbom is not None
    props = {prop["name"]: prop["value"] for prop in cbom["components"][0]["properties"]}
    assert "depscan:triage:owner" not in props
    assert json.loads(props["depscan:triage:location:svc-a/a.go:15"]) == {
        "mitigation": "A only",
        "owner": "team-a",
    }
    assert not any("svc-b" in name for name in props)
    # A decision that covers every use of the component stays a plain property.
    finding["locations"] = [
        {"file": "svc-a/a.go", "line": 15},
        {"file": "svc-b/b.go", "line": 9},
    ]
    cbom = build_cbom([{"components": [component]}], findings=[finding])
    assert cbom is not None
    props = {prop["name"]: prop["value"] for prop in cbom["components"][0]["properties"]}
    assert props["depscan:triage:owner"] == "team-a"
