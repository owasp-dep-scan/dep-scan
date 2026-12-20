"""The #584 acceptance scans: a Go binary and an Android APK whose SBOM
and findings come from blint 4's own analysis, recorded as real scan
directories (see the README beside each)."""

import hashlib
import json
import os

_HERE = os.path.dirname(os.path.abspath(__file__))
_GO_SCAN = os.path.join(_HERE, "data", "blint4-go-scan")
_APK_SCAN = os.path.join(_HERE, "data", "blint4-apk-scan")


def _manifest(scan_dir):
    with open(os.path.join(scan_dir, "depscan.manifest.json"), encoding="utf-8") as fp:
        return json.load(fp)


def _json(scan_dir, name):
    with open(os.path.join(scan_dir, name), encoding="utf-8") as fp:
        return json.load(fp)


def test_the_recorded_scans_keep_their_manifest_digests():
    """The manifest digests are computed over the files as kept: a fixture
    that drifted from its manifest is a broken fixture, not a pass."""
    for scan_dir in (_GO_SCAN, _APK_SCAN):
        manifest = _manifest(scan_dir)
        kept = {entry["path"] for entry in manifest["files"]}
        assert kept == {"depscan.findings.json", "evidence.db"} | {
            name
            for name in os.listdir(scan_dir)
            if name.startswith("sbom-") and name.endswith(".json")
        }
        for entry in manifest["files"]:
            data = open(os.path.join(scan_dir, entry["path"]), "rb").read()
            assert hashlib.sha256(data).hexdigest() == entry["sha256"], entry["path"]
            assert len(data) == entry["size"], entry["path"]


def test_the_manifest_and_the_evidence_store_agree_on_the_tool_list():
    """The tool list was normalised in both places: the manifest and the
    evidence store's scan row carry one list, and neither names the
    recording machine's checkout."""
    import sqlite3

    for scan_dir in (_GO_SCAN, _APK_SCAN):
        connection = sqlite3.connect(os.path.join(scan_dir, "evidence.db"))
        try:
            stored = json.loads(connection.execute("select tools from scan").fetchone()[0])
        finally:
            connection.close()
        manifest_tools = _manifest(scan_dir)["tools"]
        assert stored == manifest_tools
        assert len(stored) > 20, "positive control: the full tool list is there"
        for entry in stored:
            path = entry.get("path") or ""
            assert "dep-scan-p40a" not in path and not path.startswith("/Users"), entry


def test_the_go_binary_sbom_names_the_module_and_the_advisory_matches():
    """blint's sbom mode read the Go build info: the SBOM carries the
    module purl, and the matching turned it into the x/crypto advisory
    finding. No component of this SBOM carries a non-package version
    source, so none is skipped from matching."""
    from analysis_lib.search import version_source_not_package

    components = _json(_GO_SCAN, "sbom-binary.cdx.json")["components"]
    purls = [c.get("purl") for c in components]
    assert "pkg:golang/golang.org/x/crypto@v0.58.0" in purls
    assert not any(version_source_not_package(c) for c in components)

    findings = _json(_GO_SCAN, "depscan.findings.json")["findings"]
    assert len(findings) == 1
    assert findings[0]["id"].startswith("dsf1:")
    assert "GO-2026-5932" in findings[0]["title"]
    assert "pkg:golang/golang.org/x/crypto@v0.58.0" in findings[0]["components"]
    blint = next(e for e in _manifest(_GO_SCAN)["analyzers"] if e["name"] == "blint")
    assert blint["status"] == "completed"


def test_the_apk_sbom_lists_the_shipped_code_and_the_review_reports():
    """blint opened the APK: the SBOM lists the dex and the native
    libraries with their ABIs, and the review's twelve binary-hardening
    findings name blint as their producer."""
    components = _json(_APK_SCAN, "sbom-apk.cdx.json")["components"]
    names = {c.get("name") for c in components}
    assert "classes" in names
    assert any(name and name.startswith("lib") for name in names)

    findings = _json(_APK_SCAN, "depscan.findings.json")["findings"]
    assert len(findings) == 12
    assert {finding["category"] for finding in findings} == {"binary-hardening"}
    assert all(finding.get("producer", {}).get("name") == "blint" for finding in findings), (
        "the review findings are blint's own"
    )
    blint = next(e for e in _manifest(_APK_SCAN)["analyzers"] if e["name"] == "blint")
    assert blint["status"] == "completed" and blint["findingCount"] == 12


_DOTNET_SBOM = os.path.join(_HERE, "data", "blint4-dotnet-sbom")


def _dotnet_components(name):
    with open(os.path.join(_DOTNET_SBOM, name), encoding="utf-8") as fp:
        return json.load(fp)["components"]


def _vdr_options(pkg_list, coverage, logger=None):
    from analysis_lib.vdr import VdrAnalysisKV

    return VdrAnalysisKV(
        project_type="nuget",
        init_results=[],
        pkg_aliases={},
        purl_aliases={},
        suggest_mode=False,
        scoped_pkgs={},
        no_vuln_table=True,
        bom_file=None,
        pkg_list=list(pkg_list),
        database_coverage=coverage,
        logger=logger,
        fuzzy_search=False,
    )


def _run_vdr(monkeypatch, pkg_list, coverage, logger=None):
    from analysis_lib import vdr as vdr_lib
    from analysis_lib.vdr import VDRAnalyzer

    searched = []

    def fake_find_vulns(_type, pkgs, *args, **kwargs):
        searched.extend(pkgs)
        return [], {}, {}

    monkeypatch.setattr(vdr_lib, "find_vulns", fake_find_vulns)
    VDRAnalyzer(vdr_options=_vdr_options(pkg_list, coverage, logger)).process()
    return searched


def test_real_blint_sbom_of_an_assembly_is_skipped_and_stated(monkeypatch):
    """Real blint output: the SBOM blint wrote for a managed .NET assembly
    (recorded, see the README beside it) marks the assembly and its
    references as carrying assembly versions. The scan searches none of
    them, records each under its version source in the manifest's database
    coverage block and says so on the console, with or without a logger."""
    from analysis_lib.dbcoverage import DatabaseCoverage

    components = _dotnet_components("sbom-without-source-bom.cdx.json")
    assert components, "positive control: the recording holds components"
    sources = {
        prop["value"]
        for c in components
        for prop in c.get("properties", [])
        if prop["name"] == "internal:version_source"
    }
    assert sources == {"assembly_version"}

    coverage = DatabaseCoverage()
    searched = _run_vdr(monkeypatch, components, coverage)
    assert searched == []
    manifest = coverage.to_manifest()
    import jsonschema
    from analysis_lib.findings.schemas import load_schema

    jsonschema.validate(
        manifest,
        {
            "$defs": load_schema("depscan-manifest")["$defs"],
            **load_schema("depscan-manifest")["$defs"]["database"]["properties"]["coverage"],
        },
    )
    assert [entry["versionSource"] for entry in manifest["notPackageVersion"]] == [
        "assembly_version"
    ]
    listed = set(manifest["notPackageVersion"][0]["components"])
    assert listed == {c["purl"] for c in components}
    assert any(
        "Not matched: %d component" % len(listed) in line for line in coverage.summary_lines()
    )


def test_real_blint_sbom_with_a_source_bom_is_matched(monkeypatch):
    """Real blint output: with the build BOM passed as a source BOM, the
    assembly itself carries the package version and the property
    `package_version`. It is searched; only its assembly references are
    skipped."""
    from analysis_lib.dbcoverage import DatabaseCoverage

    components = _dotnet_components("sbom-with-source-bom.cdx.json")
    coverage = DatabaseCoverage()
    searched = _run_vdr(monkeypatch, components, coverage)
    assert [pkg["purl"] for pkg in searched] == ["pkg:nuget/System.Reflection.Metadata@8.0.1"]
    skipped = coverage.to_manifest()["notPackageVersion"][0]["components"]
    assert len(skipped) == len(components) - 1
    assert "pkg:nuget/System.Reflection.Metadata@8.0.1" not in skipped


def test_a_skipped_component_is_stated_without_a_logger_and_with_one(monkeypatch):
    """The skip does not depend on a logger: without one the component is
    still left out of the search and out of the looked-up database
    coverage, and the record names it. A logger adds the info line."""
    import logging

    from analysis_lib.dbcoverage import DatabaseCoverage

    pkg_list = [
        {
            "purl": "pkg:nuget/Assembly@13.0.0.0",
            "version": "13.0.0.0",
            "properties": [{"name": "internal:version_source", "value": "assembly_version"}],
        },
        {"purl": "pkg:nuget/Matched@1.0.0", "version": "1.0.0"},
    ]

    class _RecordingLogger(logging.Logger):
        def __init__(self):
            super().__init__("test-vdr")
            self.infos = []

        def info(self, msg, *args, **kwargs):
            self.infos.append(msg % args)

    for logger in (None, _RecordingLogger()):
        coverage = DatabaseCoverage(flavor="app", shards_connected=False)
        searched = _run_vdr(monkeypatch, pkg_list, coverage, logger)
        assert [pkg["purl"] for pkg in searched] == ["pkg:nuget/Matched@1.0.0"]
        assert coverage.to_manifest()["notPackageVersion"] == [
            {"versionSource": "assembly_version", "components": ["pkg:nuget/Assembly@13.0.0.0"]}
        ]
        assert "pkg:nuget/Assembly@13.0.0.0" not in coverage._bom_purls.values()
        if logger is not None:
            assert any("version_source" in line for line in logger.infos), logger.infos


def test_find_vulns_states_what_it_skips(monkeypatch, caplog):
    """A caller that does not filter first (search, the server) still gets
    the statement: the skipped components land on the coverage sink, or in
    a warning when there is none."""
    import logging

    from analysis_lib import search
    from analysis_lib.dbcoverage import DatabaseCoverage

    monkeypatch.setattr(search, "search_packages_batched", lambda locators, **kw: iter([]))
    pkgs = [
        {
            "purl": "pkg:nuget/Assembly@13.0.0.0",
            "properties": [{"name": "internal:version_source", "value": "version_info"}],
        }
    ]
    coverage = DatabaseCoverage()
    search.find_vulns(
        "nuget", [dict(p, purl="pkg:generic/native@1.2.3.4") for p in pkgs], coverage_sink=coverage
    )
    assert coverage.to_manifest()["notPackageVersion"][0]["versionSource"] == "version_info"
    with caplog.at_level(logging.WARNING, logger="depscan.analysis_lib"):
        search.find_vulns("nuget", [dict(p, purl="pkg:generic/native@1.2.3.4") for p in pkgs])
    assert any("not matched against advisories" in r.getMessage() for r in caplog.records)


def test_blints_own_functions_mark_the_overlay_hit_as_a_package_version():
    """blint's `default_parent` and `upgrade_parent_to_original_filename`
    (the installed blint main) build the native-file parent. Real: those
    functions and the resulting component. Hand-built: the metadata dict,
    which has blint's `version_info` shape (a PE with a VERSIONINFO
    resource is not available here), and the source-BOM overlay map.

    With an overlay hit the parent carries the build BOM's pkg:nuget purl
    and `package_version` (blint 4.2.0, owasp-dep-scan/blint#381), so it is
    matched. Without one it is a pkg:generic file version and is skipped."""
    from analysis_lib.search import version_source_not_package
    from blint.lib.sbom import default_parent, upgrade_parent_to_original_filename

    metadata = {
        "file_path": "/scan/Foo.dll",
        "name": "Foo.dll",
        "version_info": {"strings": {"000004b0": {"OriginalFilename": "Foo.dll"}}},
    }

    def parent(overlay):
        component = default_parent(["/scan/Foo.dll"], overlay)
        upgrade_parent_to_original_filename(component, metadata, overlay)
        return json.loads(component.model_dump_json(by_alias=True, exclude_none=True))

    hit = parent({"pkg:nuget/Foo": "pkg:nuget/Foo@2.3.4"})
    assert hit["purl"] == "pkg:nuget/Foo@2.3.4"
    assert {"name": "internal:version_source", "value": "package_version"} in hit["properties"]
    assert {"name": "internal:version_source", "value": "version_info"} not in hit["properties"]
    assert not version_source_not_package(hit)

    miss = parent(None)
    assert miss["purl"].startswith("pkg:generic/")
    assert {"name": "internal:version_source", "value": "version_info"} in miss["properties"]
    assert version_source_not_package(miss)
