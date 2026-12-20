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


def test_a_scan_that_skips_version_source_components_states_them(monkeypatch):
    """A NuGet component blint marked as carrying an assembly version rides
    in a scan's package list without being matched: the vdr analyzer
    states the skip instead of the result reading as checked and clean,
    and the search the control beside it proves ran holds only the
    matchable component."""
    import logging

    from analysis_lib.vdr import VDRAnalyzer, VdrAnalysisKV
    from analysis_lib import vdr as vdr_lib

    pkg_list = [
        {
            "purl": "pkg:nuget/Assembly@13.0.0.0",
            "version": "13.0.0.0",
            "properties": [{"name": "internal:version_source", "value": "assembly_version"}],
        },
        {"purl": "pkg:nuget/Matched@1.0.0", "version": "1.0.0"},
    ]
    searched = []

    def fake_find_vulns(_type, pkgs, *args, **kwargs):
        searched.extend(pkgs)
        return [], {}, {}

    monkeypatch.setattr(vdr_lib, "find_vulns", fake_find_vulns)

    class _RecordingLogger(logging.Logger):
        def __init__(self):
            super().__init__("test-vdr")
            self.infos = []

        def info(self, msg, *args, **kwargs):
            self.infos.append(msg % args)

    logger = _RecordingLogger()
    options = VdrAnalysisKV(
        project_type="nuget",
        init_results=[],
        pkg_aliases={},
        purl_aliases={},
        suggest_mode=False,
        scoped_pkgs={},
        no_vuln_table=True,
        bom_file=None,
        pkg_list=list(pkg_list),
        database_coverage=None,
        logger=logger,
        fuzzy_search=False,
    )
    VDRAnalyzer(vdr_options=options).process()
    assert [pkg["purl"] for pkg in searched] == ["pkg:nuget/Matched@1.0.0"]
    assert any("version_source" in line for line in logger.infos), logger.infos
