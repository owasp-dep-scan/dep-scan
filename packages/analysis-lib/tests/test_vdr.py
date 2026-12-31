"""Tests for the duplicate filter in VDRAnalyzer.process().

Discussion #527: the filter keyed duplicates on (vulnerability id, fix version)
alone, without the affected component. In a single BOM that contains multiple
versions of the same package (common for transitive npm dependencies), every
occurrence after the first was marked likely_false_positive and dropped from
pkg_vulnerabilities — so dedupe_vdrs never got the chance to merge the extra
affects[].refs and the VDR under-reported the affected components. The filter
must only collapse exact duplicates of the same (CVE, fix version, component),
which is the cross-BOM (--bom-dir) case it was written for.

The later sections cover the rows the export skips (a match that names no
component) and the insight the occurrence builder renders for its fail-safe
path (a direct dependency with known exploits, reach not assessed).
"""

import logging
import json
import os
from types import SimpleNamespace

import pytest
from vdb.lib import config as vdb_config
from vdb.lib import db as vdb_db
from vdb.lib.osv import OSVSource

from analysis_lib import Counts, VdrAnalysisKV
from analysis_lib import vdr as vdr_module
from analysis_lib.output import generate_console_output as real_gco
from analysis_lib.prioritize import process_vuln_occ
from analysis_lib.vdr import VDRAnalyzer

DATA_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)), "data")


def _raw_vdb_result(cve_id, purl, fix_version=""):
    """Build a raw vdb search result shaped like search.py's output for one
    matched component: matched_by carries the full component purl. The
    source_data dict is the plain CVE-5 form vdb 7 returns."""
    cve_record = {
        "containers": {
            "cna": {
                "references": None,
                "metrics": None,
                "descriptions": None,
                "problemTypes": None,
                "affected": None,
            }
        }
    }
    return {
        "cve_id": cve_id,
        "matched_by": purl,
        "matching_vers": "vers:apache/>=0.0.0",
        "purl_prefix": purl.rsplit("@", 1)[0],
        "source_data": cve_record,
        "fix_version": fix_version,
        "type": "npm",
    }


def _run_analyzer(monkeypatch, raw_results, *, bom_file=None, pkg_list=None, fuzzy_search=False):
    def _fake_find_vulns(*_args, **_kwargs):
        return list(raw_results), {}, {}

    monkeypatch.setattr(vdr_module, "find_vulns", _fake_find_vulns)
    options = VdrAnalysisKV(
        project_type="nodejs",
        init_results=[],
        pkg_aliases={},
        purl_aliases={},
        suggest_mode=False,
        scoped_pkgs={"required": [], "optional": []},
        no_vuln_table=True,
        bom_file=bom_file,
        pkg_list=pkg_list or [{"purl": "pkg:npm/demo@1.0.0"}],
        direct_purls={},
        reached_purls={},
        reached_services={},
        endpoint_reached_purls={},
        fuzzy_search=fuzzy_search,
    )
    return VDRAnalyzer(options).process()


def _vdr_refs(vdr):
    return {a["ref"] for a in vdr["affects"]}


# ---------------------------------------------------------------------------
# Discussion #527 — multiple versions of one package in a single BOM must all
# survive the process() filter and merge into one VDR entry per CVE.
# ---------------------------------------------------------------------------


def test_same_cve_and_fix_on_two_components_is_not_a_duplicate(monkeypatch):
    """The exact trigger from the discussion: two versions of postcss share a
    CVE and its fix version. The old key (id|fixed_location) collapsed them;
    the fix must keep both so dedupe_vdrs merges their affects refs."""
    result = _run_analyzer(
        monkeypatch,
        [
            _raw_vdb_result("CVE-2026-41305", "pkg:npm/postcss@8.4.31", "8.4.50"),
            _raw_vdb_result("CVE-2026-41305", "pkg:npm/postcss@8.4.49", "8.4.50"),
        ],
    )

    # pkg_vulnerabilities is None only on failure; the success assert
    # below would flag that before anything indexes vdrs.
    vdrs = result.pkg_vulnerabilities or []
    assert result.success is True
    assert len(vdrs) == 1
    assert _vdr_refs(vdrs[0]) == {"pkg:npm/postcss@8.4.31", "pkg:npm/postcss@8.4.49"}
    # Each component keeps its own unaffected (fix) version entry
    fix_versions = {
        a["ref"]: [v["version"] for v in a["versions"] if v.get("status") == "unaffected"]
        for a in vdrs[0]["affects"]
    }
    assert fix_versions == {
        "pkg:npm/postcss@8.4.31": ["8.4.50"],
        "pkg:npm/postcss@8.4.49": ["8.4.50"],
    }


def test_exact_duplicates_are_still_filtered(monkeypatch):
    """Cross-BOM (--bom-dir) scans surface the same component matched by the
    same CVE with the same fix version more than once. Those exact duplicates
    must still collapse — one affects entry per ref, no repeated versions."""
    result = _run_analyzer(
        monkeypatch,
        [
            _raw_vdb_result("CVE-2026-41305", "pkg:npm/postcss@8.4.31", "8.4.50"),
            # exact duplicate of the first result
            _raw_vdb_result("CVE-2026-41305", "pkg:npm/postcss@8.4.31", "8.4.50"),
            _raw_vdb_result("CVE-2026-41305", "pkg:npm/postcss@8.4.49", "8.4.50"),
        ],
    )

    vdrs = result.pkg_vulnerabilities or []
    assert len(vdrs) == 1
    assert _vdr_refs(vdrs[0]) == {"pkg:npm/postcss@8.4.31", "pkg:npm/postcss@8.4.49"}
    # No duplicate version rows for the twice-seen component
    versions_8431 = next(
        a["versions"] for a in vdrs[0]["affects"] if a["ref"] == "pkg:npm/postcss@8.4.31"
    )
    assert len(versions_8431) == 2  # one affected range + one unaffected fix


def test_mixed_fix_versions_across_components(monkeypatch):
    """A CVE whose fix version differs per matched component already worked
    under the old key; it must keep working under the new one."""
    result = _run_analyzer(
        monkeypatch,
        [
            _raw_vdb_result("CVE-2026-41305", "pkg:npm/postcss@8.4.31", "8.4.50"),
            _raw_vdb_result("CVE-2026-41305", "pkg:npm/postcss@8.4.49", "8.4.50"),
            _raw_vdb_result("CVE-2026-41305", "pkg:npm/postcss@8.5.4", "8.5.5"),
        ],
    )

    vdrs = result.pkg_vulnerabilities or []
    assert len(vdrs) == 1
    assert _vdr_refs(vdrs[0]) == {
        "pkg:npm/postcss@8.4.31",
        "pkg:npm/postcss@8.4.49",
        "pkg:npm/postcss@8.5.4",
    }


def test_multiple_cves_across_multiple_packages(monkeypatch):
    """Two packages, two versions each, both hit by two CVEs — the synthetic
    reproducer offered in the discussion. One merged entry per CVE, each
    carrying every affected component."""
    postcss = ["pkg:npm/postcss@8.4.31", "pkg:npm/postcss@8.4.49"]
    minimatch = ["pkg:npm/minimatch@3.0.4", "pkg:npm/minimatch@3.1.2"]
    raw = []
    for cve, fix in (("CVE-2026-41305", "8.4.50"), ("CVE-2026-41306", "9.0.0")):
        for purl in postcss:
            raw.append(_raw_vdb_result(cve, purl, fix))
        for purl in minimatch:
            raw.append(_raw_vdb_result(cve, purl, fix))

    result = _run_analyzer(monkeypatch, raw)

    vdrs = result.pkg_vulnerabilities or []
    assert len(vdrs) == 2
    by_id = {v["id"]: v for v in vdrs}
    assert set(by_id) == {"CVE-2026-41305", "CVE-2026-41306"}
    for vdr in by_id.values():
        assert _vdr_refs(vdr) == set(postcss) | set(minimatch)


def test_fuzzy_search_surfaces_all_components(monkeypatch):
    """In fuzzy mode likely-false-positive entries are surfaced rather than
    hidden; distinct components sharing a CVE must still merge to one entry."""
    result = _run_analyzer(
        monkeypatch,
        [
            _raw_vdb_result("CVE-2026-41305", "pkg:npm/postcss@8.4.31", "8.4.50"),
            _raw_vdb_result("CVE-2026-41305", "pkg:npm/postcss@8.4.49", "8.4.50"),
        ],
        fuzzy_search=True,
    )

    vdrs = result.pkg_vulnerabilities or []
    assert len(vdrs) == 1
    assert _vdr_refs(vdrs[0]) == {"pkg:npm/postcss@8.4.31", "pkg:npm/postcss@8.4.49"}


# ---------------------------------------------------------------------------
# A database row whose matched_by is empty names no component, so the export
# skips it instead of writing an affects ref that is the empty string.
# ---------------------------------------------------------------------------


class _RecordingLogger(logging.Logger):
    """A stand-in logger that collects the formatted info and debug lines."""

    def __init__(self):
        super().__init__("recording")
        self.lines = []
        self.debug_lines = []

    def info(self, msg, *args, **kwargs):
        self.lines.append(msg % args if args else msg)

    def debug(self, msg, *args, **kwargs):
        self.debug_lines.append(msg % args if args else msg)


def test_a_row_without_matched_by_is_skipped_not_exported_with_an_empty_ref(monkeypatch):
    """A row whose matched_by is empty used to become affects: [{"ref": ""}],
    which the CycloneDX schema rejects. The export must skip such rows and
    log how many were skipped, while the rows that name a component keep
    their affects refs."""
    logger = _RecordingLogger()

    def _fake_find_vulns(*_args, **_kwargs):
        return (
            [
                _raw_vdb_result("CVE-2023-44487", "pkg:npm/postcss@8.4.31", "8.4.50"),
                _raw_vdb_result("CVE-2023-44487", ""),
            ],
            {},
            {},
        )

    monkeypatch.setattr(vdr_module, "find_vulns", _fake_find_vulns)
    options = VdrAnalysisKV(
        project_type="nodejs",
        init_results=[],
        pkg_aliases={},
        purl_aliases={},
        suggest_mode=False,
        scoped_pkgs={"required": [], "optional": []},
        no_vuln_table=True,
        pkg_list=[{"purl": "pkg:npm/postcss@8.4.31"}],
        logger=logger,
    )
    result = VDRAnalyzer(options).process()

    vdrs = result.pkg_vulnerabilities or []
    assert result.success is True
    assert len(vdrs) == 1
    assert _vdr_refs(vdrs[0]) == {"pkg:npm/postcss@8.4.31"}, (
        "the row without a matched_by must not reach the exported affects"
    )
    assert all(a.get("ref") for vdr in vdrs for a in vdr["affects"]), (
        "no affects ref may be the empty string"
    )
    assert result.rows_without_component == 1, (
        "the caller states the skipped count on the scan's coverage"
    )
    # The manifest's matching entry carries the count, so the console line
    # is a debug line.
    assert any("1" in line and "matched_by" in line for line in logger.debug_lines), (
        f"the skipped row must be counted in a debug line; got {logger.debug_lines}"
    )
    assert not any("matched_by" in line for line in logger.lines)


# ---------------------------------------------------------------------------
# The occurrence builder's fail-safe: a direct dependency with known exploits
# and no traced flow is not rendered as reachable.
# ---------------------------------------------------------------------------

_FAIL_SAFE_PURL = "pkg:golang/github.com/satori/go.uuid@v1.2.0"


def _exploit_occurrence(purl):
    """One VulnerabilityOccurrence-shaped dict carrying an exploit-db
    reference, so process_vuln_occ takes its known-exploits branch."""
    return {
        "id": "GHSA-vc85-9fcg-rc3m",
        "problem_type": "CWE-400",
        "cvss_score": 7.5,
        "cvss_v2": None,
        "cvss_v3": {"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
        "package_issue": {
            "affected_location": {
                "vendor": "github.com/satori",
                "package": "go.uuid",
                "version": "v1.2.0",
            },
            "fixed_location": "v1.2.0",
        },
        "short_description": "Predictable UUID generation",
        "long_description": "The package generates predictable UUIDs.",
        "related_urls": ["https://www.exploit-db.com/exploits/49337"],
        "severity": "HIGH",
        "effective_severity": "HIGH",
        "matched_by": f"{purl}|v1.2.0",
        "source_update_time": "2021-01-01T00:00:00",
        "source_orig_time": "2017-01-01T00:00:00",
    }


def test_the_occurrence_fail_safe_direct_insight_names_reach_not_assessed():
    """process_vuln_occ used to label a direct dependency with known
    exploits "Reachable and Exploitable" although no flow was traced. The
    insight must name a direct dependency with known exploits and reach not
    assessed, while the promotion and the count still apply."""
    opts = SimpleNamespace(
        project_type="go",
        pkg_aliases={},
        purl_aliases={"github.com/satori:go.uuid:v1.2.0": _FAIL_SAFE_PURL},
    )
    reached: dict = {}
    counts = Counts()

    _, _, vdr = process_vuln_occ(
        {},
        {_FAIL_SAFE_PURL: 1},
        "",
        [],
        opts,
        reached,
        [],
        _exploit_occurrence(_FAIL_SAFE_PURL),
        counts,
    )

    plain = [
        p["value"] for p in (vdr.get("properties") or []) if p.get("name") == "depscan:insights"
    ]
    rich = "\n".join(vdr.get("insights") or [])
    assert any("Direct dependency with known exploits, reach not assessed" in i for i in plain), (
        f"the fail-safe insight must name the direct dependency; got {plain}"
    )
    assert "Reachable" not in rich and not any("Reachable" in i for i in plain), (
        f"no fail-safe output may claim reach; got {rich!r} and {plain}"
    )
    # Not recorded as reached: a later advisory on the package must not read
    # as Reachable without a traced flow.
    assert reached.get(_FAIL_SAFE_PURL) is None
    assert counts.has_reachable_exploit_count == 1


def _exploit_cve5_record():
    """A CVE-5 record whose cna carries an exploit-db reference and a
    CVSSv3.1 metric, the form vdb 7 returns as source_data."""
    return {
        "containers": {
            "cna": {
                "references": [{"url": "https://www.exploit-db.com/exploits/49337"}],
                "descriptions": [{"lang": "en", "value": "Predictable UUID generation"}],
                "metrics": [
                    {
                        "cvssV3_1": {
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                            "version": "3.1",
                            "baseSeverity": "HIGH",
                            "baseScore": 7.5,
                        }
                    }
                ],
                "problemTypes": None,
                "affected": None,
            }
        },
        "cveMetadata": {"cveId": "CVE-2026-41305"},
    }


@pytest.mark.parametrize(("gap", "direct"), [(False, "false"), (True, None)])
def test_an_entry_says_nothing_about_a_use_that_may_have_been_missed(gap, direct):
    from analysis_lib.prioritize import analyze_cve_vuln

    purl = "pkg:npm/postcss@8.4.31"
    vuln = {
        "cve_id": "CVE-2026-41305",
        "matched_by": purl,
        "matching_vers": "vers:apache/>=0.0.0",
        "purl_prefix": "pkg:npm/postcss",
        "type": "npm",
        "source_data": _exploit_cve5_record(),
        "fix_version": "8.4.50",
    }
    _, vdict, _, _ = analyze_cve_vuln(
        vuln,
        reached_purls={"pkg:npm/other@1.0.0": 1},
        direct_purls={},
        reached_services={},
        endpoint_reached_purls={},
        optional_pkgs=[],
        required_pkgs=[],
        prebuild_purls={},
        build_purls={},
        postbuild_purls={},
        purl_identities={},
        bom_dependency_tree=[],
        counts=Counts(),
        usage_not_assessed={purl: "the analysis ended early"} if gap else {},
    )
    properties = {p["name"]: p["value"] for p in vdict["properties"]}
    assert properties["depscan:usage_data"] == "true"
    assert properties.get("depscan:direct") == direct


def test_the_cve_fail_safe_direct_insight_names_reach_not_assessed():
    """analyze_cve_vuln used to render its fail-safe path (a direct or
    deployed dependency with known exploits, no traced flow) as "Reachable
    and Exploitable" in the console and the HTML. The insight must name
    what it is, while the count and the prioritization stay."""
    from analysis_lib.prioritize import analyze_cve_vuln

    purl = "pkg:npm/postcss@8.4.31"
    vuln = {
        "cve_id": "CVE-2026-41305",
        "matched_by": purl,
        "matching_vers": "vers:apache/>=0.0.0",
        "purl_prefix": "pkg:npm/postcss",
        "type": "npm",
        "source_data": _exploit_cve5_record(),
        "fix_version": "8.4.50",
    }
    reached: dict = {}
    counts = Counts()

    _, vdict, add_to_pkg_group_rows, _ = analyze_cve_vuln(
        vuln,
        reached_purls=reached,
        direct_purls={purl: 1},
        reached_services={},
        endpoint_reached_purls={},
        optional_pkgs=[],
        required_pkgs=[],
        prebuild_purls={},
        build_purls={},
        postbuild_purls={},
        purl_identities={},
        bom_dependency_tree=[],
        counts=counts,
    )

    plain = [
        p["value"] for p in (vdict.get("properties") or []) if p.get("name") == "depscan:insights"
    ]
    rich = "\n".join(vdict.get("insights") or [])
    assert any("Direct dependency with known exploits, reach not assessed" in i for i in plain), (
        f"the fail-safe insight must name the direct dependency; got {plain}"
    )
    assert "Direct dependency with known exploits, reach not assessed" in rich, (
        "the console and the HTML render this wording from the rich insights"
    )
    assert "Reachable" not in rich and not any("Reachable" in i for i in plain), (
        f"no fail-safe output may claim reach; got {rich!r} and {plain}"
    )
    # The fail-safe prioritization itself stays: the finding remains flagged
    # and prioritized. The package is not recorded as reached, so a later
    # advisory on it cannot read as Reachable without a traced flow.
    assert reached == {}
    assert counts.has_reachable_exploit_count == 1
    assert add_to_pkg_group_rows is True
    properties = {p["name"]: p["value"] for p in vdict.get("properties") or []}
    assert properties.get("depscan:prioritized") == "true"


# ---------------------------------------------------------------------------
# Fixture-driven end-to-end test: a single BOM with three versions of postcss
# and two of minimatch (the shape of the reporter's SBOM), scanned through
# VDRAnalyzer with the BOM file feeding lifecycle and dependency-tree parsing.
# ---------------------------------------------------------------------------


def test_multiversion_bom_scan_reports_every_affected_component(monkeypatch):
    bom_file = os.path.join(DATA_DIR, "bom-multiversion-npm.json")
    with open(bom_file, encoding="utf-8") as f:
        bom = json.load(f)
    purls = [c["purl"] for c in bom["components"]]

    # CVE-A hits every postcss version with one shared fix version (the
    # old-key collision). CVE-B hits only the two minimatch versions.
    raw = [_raw_vdb_result("CVE-2026-41305", p, "8.5.0") for p in purls if "postcss" in p]
    raw += [_raw_vdb_result("CVE-2026-52001", p, "3.1.2") for p in purls if "minimatch" in p]

    result = _run_analyzer(monkeypatch, raw, bom_file=bom_file, pkg_list=bom["components"])

    vdrs = result.pkg_vulnerabilities or []
    assert result.success is True
    by_id = {v["id"]: v for v in vdrs}
    assert set(by_id) == {"CVE-2026-41305", "CVE-2026-52001"}
    assert _vdr_refs(by_id["CVE-2026-41305"]) == {
        "pkg:npm/postcss@8.4.31",
        "pkg:npm/postcss@8.4.49",
        "pkg:npm/postcss@8.5.4",
    }
    assert _vdr_refs(by_id["CVE-2026-52001"]) == {
        "pkg:npm/minimatch@3.0.4",
        "pkg:npm/minimatch@3.1.2",
    }


def test_multiversion_bom_fixture_shape():
    """Guard the fixture itself: distinct bom-refs per version so components
    never collapse before the analyzer runs."""
    with open(os.path.join(DATA_DIR, "bom-multiversion-npm.json"), encoding="utf-8") as f:
        bom = json.load(f)
    postcss_versions = sorted(c["version"] for c in bom["components"] if c["name"] == "postcss")
    assert postcss_versions == ["8.4.31", "8.4.49", "8.5.4"]
    minimatch_versions = sorted(
        c["version"] for c in bom["components"] if c["name"] == "minimatch"
    )
    assert minimatch_versions == ["3.0.4", "3.1.2"]
    assert len({c["bom-ref"] for c in bom["components"]}) == 5


def test_merged_multiref_entries_render_in_console_output(monkeypatch):
    """The merged multi-component entries produced after the fix must flow
    through generate_console_output (the #519 KeyError guard) unharmed. The
    table is rendered inside process() before remove_extra_metadata strips the
    transient fields, so capture it there via a wrapper."""
    captured = {}

    def _capture(pkg_vulnerabilities, bom_dependency_tree, include, options, *rest):
        captured["vdrs"] = pkg_vulnerabilities
        captured["include"] = include
        captured["result"] = real_gco(
            pkg_vulnerabilities, bom_dependency_tree, include, options, *rest
        )
        return captured["result"]

    monkeypatch.setattr(vdr_module, "generate_console_output", _capture)
    options = VdrAnalysisKV(
        project_type="nodejs",
        init_results=[],
        pkg_aliases={},
        purl_aliases={},
        suggest_mode=False,
        scoped_pkgs={"required": [], "optional": []},
        no_vuln_table=False,
        pkg_list=[{"purl": "pkg:npm/demo@1.0.0"}],
        direct_purls={},
        reached_purls={},
        reached_services={},
        endpoint_reached_purls={},
    )
    monkeypatch.setattr(
        vdr_module,
        "find_vulns",
        lambda *_a, **_k: (
            [
                _raw_vdb_result("CVE-2026-41305", "pkg:npm/postcss@8.4.31", "8.4.50"),
                _raw_vdb_result("CVE-2026-41305", "pkg:npm/postcss@8.4.49", "8.4.50"),
            ],
            {},
            {},
        ),
    )
    result = VDRAnalyzer(options).process()

    assert result.success is True
    vdrs = captured["vdrs"]
    assert len(vdrs) == 1
    # The merged entry lists every affected component before metadata trimming
    assert {a["ref"] for a in vdrs[0]["affects"]} == {
        "pkg:npm/postcss@8.4.31",
        "pkg:npm/postcss@8.4.49",
    }
    # One console row per affected component, rendered without KeyError
    pkg_group_rows, table = captured["result"]
    assert table.row_count == 2
    # Caption counts (id, affects) pairs plus the unique vulnerability count
    assert table.caption == "Vulnerabilities count: 2 (1 unique)"


# ---------------------------------------------------------------------------
# Issue #543 — KeyError: 'matched_by' while generating the VDR console output.
# A container scan (--profile research, so reachability data marks findings
# prioritized) with two versions of the same npm package hit by one CVE hits
# the dedupe merge inside process(). The merged entry keeps a bom-ref that
# include_pkg_group_rows tracks, but pre-#520 combine_vdrs dropped matched_by,
# so generate_console_output crashed before any report was written.
# ---------------------------------------------------------------------------


def test_prioritized_cve_shared_by_two_components_renders_console_output(monkeypatch):
    """End to end against an in-memory vdb database.

    A BOM carrying fastify 5.2.0 and 4.29.0 matches CVE-2025-32442
    (GHSA-mg2h-6x62-wpwc) once per component; dedupe_vdrs merges the two
    occurrences, and the merged entry must still render through
    generate_console_output (vuln table enabled) with a matched_by that
    belongs to the same component as its bom-ref.

    The advisory fixes 5.3.2 on the 5.x branch but 4.29.1 on 4.29.x. The
    differing fix versions mirror the reported 6.3.0 conditions, where the
    duplicate filter keyed on (id, fix version) only; since #527 the key also
    carries the bom-ref, so distinct components survive it regardless."""
    bom_file = os.path.join(DATA_DIR, "bom-fastify-multiversion.json")
    with open(bom_file, encoding="utf-8") as f:
        bom = json.load(f)
    purls = [c["purl"] for c in bom["components"]]

    with open(os.path.join(DATA_DIR, "osv-fastify-multibranch-fix.json"), encoding="utf-8") as fp:
        records = {d["id"]: d for d in json.load(fp)}

    # monkeypatch restores the start year even if the db setup below raises.
    monkeypatch.setattr(vdb_config, "NVD_START_YEAR", 2002)
    try:
        vdb_db.reset_connections()
        vdb_db.get(":memory:", ":memory:")
        vdb_db.clear_all()
        src = OSVSource()
        src.db_conn, src.index_conn = vdb_db.get()
        src.store(src.convert(records["GHSA-mg2h-6x62-wpwc"]))
        options = VdrAnalysisKV(
            project_type="js",
            init_results=[],
            pkg_aliases={},
            purl_aliases={},
            suggest_mode=False,
            scoped_pkgs={"required": list(purls)},
            no_vuln_table=False,
            bom_file=bom_file,
            pkg_list=[
                {
                    "name": "fastify",
                    "vendor": "npm",
                    "version": c["version"],
                    "purl": c["purl"],
                }
                for c in bom["components"]
            ],
            # Reachability data as populated by --profile research: both
            # components endpoint-reachable marks the CVE for the priority
            # table (include_pkg_group_rows).
            reached_purls={p: 1 for p in purls},
            endpoint_reached_purls={p: 1 for p in purls},
        )
        # Pre-#520 this raised KeyError: 'matched_by' from
        # generate_console_output before any VDR was written.
        result = VDRAnalyzer(options).process()

        assert result.success is True
        vdrs = result.pkg_vulnerabilities or []
        assert len(vdrs) == 1
        assert vdrs[0]["id"] == "CVE-2025-32442"
        assert _vdr_refs(vdrs[0]) == set(purls)
        # The merged entry fed the priority table without crashing, and each
        # row's matched_by names the same component as the bom-ref it is
        # grouped under (bom-ref is "<id>/<matched purl>"), so combine_vdrs
        # must take matched_by from the entry whose bom-ref it kept.
        group_rows = result.prioritized_pkg_vuln_trees
        assert group_rows
        for bom_ref, rows in group_rows.items():
            for row in rows:
                assert row["matched_by"] in purls
                assert bom_ref == f"{row['id']}/{row['matched_by']}"
    finally:
        vdb_db.reset_connections()


# ---------------------------------------------------------------------------
# Issue #540: VDR references must only name equivalent vulnerabilities, in a
# stable order, even when osv.dev merged the alias group of the matched
# advisory with a sibling advisory of a *different* vulnerability.
# ---------------------------------------------------------------------------


def _vdb_keeps_own_advisory():
    """True when the installed vdb stores OSV GHSA records under their own CVE
    and links the GHSA's advisory page (vulnerability-db #282 plus the
    dep-scan #540 follow-up)."""
    try:
        # Capability probe: the symbol only exists in newer vdb releases;
        # the ImportError below is the intended "not supported" answer.
        from vdb.lib.osv import own_cve_from_aliases  # noqa: F401  # pyrefly: ignore[missing-module-attribute]
    except ImportError:
        return False
    with open(os.path.join(DATA_DIR, "osv-node-forge-alias-group.json"), encoding="utf-8") as fp:
        record = next(d for d in json.load(fp) if d["id"] == "GHSA-86w9-cpqp-85rv")
    previous_start_year = vdb_config.NVD_START_YEAR
    vdb_config.NVD_START_YEAR = 2002
    try:
        vulns = OSVSource.to_vuln(record)
    finally:
        vdb_config.NVD_START_YEAR = previous_start_year
    return bool(vulns) and (
        "https://github.com/advisories/GHSA-86w9-cpqp-85rv" in vulns[0].related_urls
    )


VULNCHECK_SLUG = (
    "node-forge-through-1.4.0-rsa-pkcs-1-1.5-signature-forgery-via-nested-digestalgorithm-padding"
)
# Expected references per matched CVE. GHSA-cfm4-qjh2-4765 is linked by the
# CVE-2026-33894 advisory but is not part of osv.dev's alias group, so
# nothing in the record marks it as another vulnerability's advisory.
NODE_FORGE_EXPECTED_REFS = {
    "CVE-2026-85393": ["CVE-2026-85393", VULNCHECK_SLUG, "GHSA-86w9-cpqp-85rv"],
    "CVE-2026-33894": [
        "GHSA-cfm4-qjh2-4765",
        "GHSA-ppp5-5v6c-4jwp",
        "CVE-2026-33894",
        "rfc2313",
        "ietf-msg-5rnE9ZRN1AokBVj3VqblGlP63QE",
        "rfc8017",
    ],
}


@pytest.mark.skipif(
    not _vdb_keeps_own_advisory(),
    reason="requires vdb with the OSV own-advisory fix (6.7.4+)",
)
@pytest.mark.parametrize(
    "version, expected_ids",
    [
        # 1.4.0 fixes CVE-2026-33894 and is affected by CVE-2026-85393 only.
        ("1.4.0", ["CVE-2026-85393"]),
        # 1.3.1 matches both, including the record stored with a description
        # long enough to move into supportingMedia.
        ("1.3.1", ["CVE-2026-85393", "CVE-2026-33894"]),
    ],
)
def test_vdr_references_stay_equivalent_for_merged_alias_groups(version, expected_ids):
    """End to end against an in-memory vdb database.

    osv.dev merges the alias groups of GHSA-86w9-cpqp-85rv (CVE-2026-85393)
    and its incomplete-fix sibling GHSA-ppp5-5v6c-4jwp (CVE-2026-33894), and
    GHSA-86w9's references link GHSA-ppp5. Neither finding may list the
    other's ids as equivalents; each keeps its own GHSA."""
    with open(
        os.path.join(DATA_DIR, "osv-node-forge-alias-group.json"),
        encoding="utf-8",
    ) as fp:
        records = {d["id"]: d for d in json.load(fp)}

    previous_start_year = vdb_config.NVD_START_YEAR
    vdb_config.NVD_START_YEAR = 2002
    vdb_db.reset_connections()
    vdb_db.get(":memory:", ":memory:")
    vdb_db.clear_all()
    src = OSVSource()
    src.db_conn, src.index_conn = vdb_db.get()
    for rid in ("GHSA-86w9-cpqp-85rv", "GHSA-ppp5-5v6c-4jwp"):
        src.store(src.convert(records[rid]))
    try:
        options = VdrAnalysisKV(
            project_type="js",
            init_results=[],
            pkg_aliases={},
            purl_aliases={},
            suggest_mode=False,
            scoped_pkgs={"required": [], "optional": []},
            no_vuln_table=True,
            pkg_list=[
                {
                    "name": "node-forge",
                    "vendor": "npm",
                    "version": version,
                    "purl": f"pkg:npm/node-forge@{version}",
                }
            ],
        )
        result = VDRAnalyzer(options).process()

        assert result.success is True
        vdrs = {v["id"]: v for v in result.pkg_vulnerabilities or []}
        assert sorted(vdrs) == sorted(expected_ids)
        for vid, vdr in vdrs.items():
            assert [r["id"] for r in vdr["references"]] == NODE_FORGE_EXPECTED_REFS[vid]
        if "CVE-2026-85393" in vdrs:
            # The sibling's advisory URL is still reported as an advisory.
            assert any(
                "GHSA-ppp5-5v6c-4jwp" in a["url"] for a in vdrs["CVE-2026-85393"]["advisories"]
            )
    finally:
        vdb_db.reset_connections()
        vdb_config.NVD_START_YEAR = previous_start_year


# ---------------------------------------------------------------------------
# The v7 hydration contract: source_data is a plain dict, and every reader
# that used to walk the pydantic model must still read the fields a scan
# reports. A getattr chain on a dict answers None silently, so a lost field
# would look like missing data, never like a crash.
# ---------------------------------------------------------------------------


def test_converted_readers_read_a_hydrated_v7_result():
    """Run the dict-based readers on a real vdb 7 hydrated search result.

    The result comes from the same hydration path a scan uses
    (search_by_purl_like with_data=True) over an in-memory database built
    from the committed OSV fixture, so source_data is exactly the plain
    CVE-5 dict v7 returns: no model, no .root, no model_dump().
    """
    from types import SimpleNamespace

    from vdb.lib.search import search_by_purl_like

    from analysis_lib.advisory import cve_to_vdr, get_unaffected
    from analysis_lib.prioritize import analyze_cve_vuln

    with open(os.path.join(DATA_DIR, "osv-fastify-multibranch-fix.json"), encoding="utf-8") as fp:
        records = {d["id"]: d for d in json.load(fp)}

    monkeypatched_year = vdb_config.NVD_START_YEAR
    vdb_config.NVD_START_YEAR = 2002
    try:
        vdb_db.reset_connections()
        vdb_db.get(":memory:", ":memory:")
        vdb_db.clear_all()
        src = OSVSource()
        src.db_conn, src.index_conn = vdb_db.get()
        src.store(src.convert(records["GHSA-mg2h-6x62-wpwc"]))
        results = list(search_by_purl_like("pkg:npm/fastify@5.2.0", with_data=True))
        assert len(results) == 1
        r = results[0]
    finally:
        vdb_db.reset_connections()
        vdb_config.NVD_START_YEAR = monkeypatched_year

    # v7 returns the CVE record as a plain dict.
    assert isinstance(r["source_data"], dict)

    # Fixed version: vdb computes it at hydration time and get_unaffected
    # reads it (falling back to source_data's unaffected entry when absent).
    assert r["fix_version"] == "5.3.2"
    assert get_unaffected(r) == "5.3.2"

    # References, CWE and ratings read from containers.cna.
    source, references, advisories, cwes, description, detail, rating, *_ = cve_to_vdr(
        r["source_data"], r["cve_id"]
    )
    assert any(ref["id"] == r["cve_id"] for ref in references)
    assert cwes == [1287]
    assert rating.get("severity") and rating.get("vector")

    # Affected versions flow into the VDR entry: one affected range for the
    # matched component plus the unaffected fix version.
    counts = SimpleNamespace(
        malicious_count=0,
        pkg_attention_count=0,
        fix_version_count=0,
        critical_count=0,
        has_reachable_poc_count=0,
        has_reachable_exploit_count=0,
        has_poc_count=0,
        has_exploit_count=0,
        wont_fix_version_count=0,
        distro_packages_count=0,
        has_os_packages=False,
        ids_seen={},
    )
    _, vdict, _, _ = analyze_cve_vuln(
        r,
        reached_purls={},
        direct_purls={},
        reached_services={},
        endpoint_reached_purls={},
        optional_pkgs=[],
        required_pkgs=[],
        prebuild_purls={},
        build_purls={},
        postbuild_purls={},
        purl_identities={},
        bom_dependency_tree=[],
        counts=counts,
    )
    versions = vdict["affects"][0]["versions"]
    assert {"version": "5.3.2", "status": "unaffected"} in versions
    assert any(v.get("status") == "affected" for v in versions)
    # The VDR entry keeps what cve_to_vdr extracted.
    assert vdict["references"]
    assert vdict["cwes"] == [1287]


@pytest.mark.parametrize(
    "record",
    [{}, {"containers": None}, {"containers": {"cna": None}}, {"containers": []}],
)
def test_converted_readers_tolerate_missing_cna_blocks(record):
    """A record whose containers or cna block is missing or null reads as no
    data instead of raising."""
    from analysis_lib.advisory import cve_to_vdr, get_unaffected

    source, references, *_ = cve_to_vdr(record, "CVE-2024-0001")
    assert references == []
    assert source == {"name": ""}
    assert get_unaffected({"source_data": record, "matching_vers": ""}) == ""


def test_the_cve_fail_safe_insight_for_a_deployed_only_package_says_deployed():
    """A package that is in the post-build inventory but not a direct
    dependency reaches the same fail-safe branch; its insight must not call
    it a direct dependency."""
    from analysis_lib.prioritize import analyze_cve_vuln

    purl = "pkg:npm/postcss@8.4.31"
    vuln = {
        "cve_id": "CVE-2026-41305",
        "matched_by": purl,
        "matching_vers": "vers:apache/>=0.0.0",
        "purl_prefix": "pkg:npm/postcss",
        "type": "npm",
        "source_data": _exploit_cve5_record(),
        "fix_version": "8.4.50",
    }
    _, vdict, _, _ = analyze_cve_vuln(
        vuln,
        reached_purls={},
        direct_purls={},
        reached_services={},
        endpoint_reached_purls={},
        optional_pkgs=[],
        required_pkgs=[],
        prebuild_purls={},
        build_purls={},
        postbuild_purls={purl: 1},
        purl_identities={},
        bom_dependency_tree=[],
        counts=Counts(),
    )
    plain = [
        p["value"] for p in (vdict.get("properties") or []) if p.get("name") == "depscan:insights"
    ]
    assert any("Deployed dependency with known exploits, reach not assessed" in i for i in plain)
    assert not any("Direct dependency with known exploits" in i for i in plain)


@pytest.mark.parametrize("used, label", [(0, "Required dependency"), (2, "Used in 2 locations")])
def test_a_required_package_is_not_called_direct_without_a_recorded_use(used, label):
    """The scope ``required`` covers transitive packages too, so the insight
    and ``depscan:direct`` never contradict each other."""
    from analysis_lib.prioritize import analyze_cve_vuln

    purl = "pkg:npm/postcss@8.4.31"
    vuln = {
        "cve_id": "CVE-2026-41305",
        "matched_by": purl,
        "matching_vers": "vers:apache/>=0.0.0",
        "purl_prefix": "pkg:npm/postcss",
        "type": "npm",
        "source_data": _exploit_cve5_record(),
        "fix_version": "8.4.50",
    }
    _, vdict, _, _ = analyze_cve_vuln(
        vuln,
        reached_purls={"pkg:npm/other@1.0.0": 1},
        direct_purls={purl: used} if used else {},
        reached_services={},
        endpoint_reached_purls={},
        optional_pkgs=[],
        required_pkgs=[purl],
        prebuild_purls={},
        build_purls={},
        postbuild_purls={},
        purl_identities={},
        bom_dependency_tree=[],
        counts=Counts(),
    )
    properties = {p["name"]: p["value"] for p in vdict["properties"]}
    insights = properties["depscan:insights"].split("\\n")
    assert properties["depscan:direct"] == ("true" if used else "false")
    assert label in insights and "Direct dependency" not in insights
