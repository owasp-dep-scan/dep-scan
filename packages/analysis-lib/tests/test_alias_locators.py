"""Tests for hits vdb answers under another name than the component's.

A Composer component can be answered by rows stored under an alias locator
(Magento's metapackage by community-edition, a wpackagist plugin by its
WordPress rows), and by Packagist advisories whose only id starts ``PKSA-``.
"""

from types import SimpleNamespace

import pytest
from vdb.lib import search as vdb_search

from analysis_lib import VdrAnalysisKV
from analysis_lib import vdr as vdr_module
from analysis_lib.advisory import get_unaffected
from analysis_lib.config import project_type_purl_types
from analysis_lib.dbcoverage import DATA_MISSING, DatabaseCoverage
from analysis_lib.findings.sarif_write import log_from_findings
from analysis_lib.matchbasis import DIRECT, FOLDED, IDENTITY_TABLE, basis_sentence, via_of
from analysis_lib.normalize import dedup
from analysis_lib.suggestions import get_suggested_version_map
from analysis_lib.vex.vulnerabilities import build_vulnerability

MAGENTO = "pkg:composer/magento/product-community-edition@2.3.2"
OWN = "pkg:composer/magento/product-community-edition"
ALIAS = "pkg:composer/magento/community-edition"


def _row(prefix, fix, matched_by=MAGENTO, cve="CVE-2019-8121"):
    return {"cve_id": cve, "matched_by": matched_by, "purl_prefix": prefix, "fix_version": fix}


def test_an_alias_row_answers_through_the_identity_table():
    assert via_of(MAGENTO, ALIAS) == IDENTITY_TABLE
    assert via_of(MAGENTO, OWN) == DIRECT
    assert via_of("pkg:composer/a/b@1.0", "pkg:composer/A/B") == FOLDED
    sentence = basis_sentence(
        {"matched_by": MAGENTO, "purl_prefixes": [ALIAS], "match_via": [IDENTITY_TABLE]}
    )
    assert "vdb's identity table for the name" in sentence


@pytest.mark.parametrize("alias_first", [True, False])
def test_two_locators_give_one_row_that_states_the_components_own_fix(alias_first):
    rows = [_row(OWN, "2.3.2-p2"), _row(ALIAS, "2.3.3")]
    if alias_first:
        rows.reverse()
    [kept] = dedup("php", rows)
    assert kept["fix_version"] == "2.3.2-p2"
    assert kept["match_prefixes"] == [ALIAS, OWN]


def test_a_suggested_version_covers_the_own_and_the_alias_rows_together():
    vulns = [
        {"matched_by": MAGENTO, "purl_prefix": OWN, "fixed_location": "2.3.2-p2"},
        {"matched_by": MAGENTO, "purl_prefix": ALIAS, "fixed_location": "2.3.3"},
    ]
    assert get_suggested_version_map(vulns) == {OWN: "2.3.3"}


def test_a_wordpress_row_gives_the_composer_component_its_fix():
    record = {
        "containers": {
            "cna": {
                "affected": [
                    {
                        "packageURL": "pkg:generic/wordpress/plugin/asgaros-forum",
                        "versions": [{"version": "3.1.0", "status": "unaffected"}],
                    }
                ]
            }
        }
    }
    hit = {
        "source_data": record,
        "matched_by": "pkg:composer/wpackagist-plugin/asgaros-forum@1.9.0",
        "purl_prefix": "pkg:generic/wordpress/plugin/asgaros-forum",
    }
    assert get_unaffected(hit) == "3.1.0"


@pytest.mark.parametrize(
    "references",
    [[], [{"url": "https://github.com/advisories/GHSA-2222-3333-4444"}]],
)
def test_a_packagist_advisory_id_reaches_csaf(references):
    ref = "pkg:composer/a/b@1.0.0"
    vuln = {
        "id": "PKSA-y2cr-5h3j-g3ys",
        "affects": [{"ref": ref, "versions": [{"version": "1.0.0", "status": "affected"}]}],
        "advisories": references,
    }
    built = build_vulnerability(vuln, {ref: "P1"}, {})
    assert built is not None and built.ids is not None
    assert built.cve is None
    assert built.ids[0] == {
        "system_name": "Packagist Security Advisories",
        "text": "PKSA-y2cr-5h3j-g3ys",
    }


def test_coverage_asks_once_per_group_of_names(monkeypatch):
    calls = []

    def probe(purl):
        calls.append(purl)
        wordpress = "wpackagist" in purl or "wp-theme" in purl
        return {"status": "no_rows_for_type" if wordpress else "covered"}

    monkeypatch.setattr(vdb_search, "lookup_coverage", probe)
    plain = ["pkg:composer/monolog/monolog@3.0.0", "pkg:composer/twig/twig@3.0.0"]
    plugins = [
        "pkg:composer/wpackagist-plugin/asgaros-forum@1.9.0",
        "pkg:composer/wp-plugin/akismet@5.3",
    ]
    themes = ["pkg:composer/wp-theme/twenty@1.0"]
    coverage = DatabaseCoverage(complete_database=True)
    coverage.record_components([{"purl": p} for p in [plain[0], *plugins, *themes, plain[1]]])
    assert calls == [plain[0], plugins[0], themes[0]]
    assert coverage.not_assessed == dict.fromkeys([*plugins, *themes], DATA_MISSING)


def test_wordpress_code_on_disk_is_asked_apart_from_other_generic_names(monkeypatch):
    """A database can hold generic rows from CPEs and no WordPress plugin
    rows, so one answer cannot stand for both."""
    calls = []

    def probe(purl):
        calls.append(purl)
        return {"status": "no_rows_for_type" if "/plugin/" in purl else "covered"}

    monkeypatch.setattr(vdb_search, "lookup_coverage", probe)
    other = ["pkg:generic/openssl/openssl@3.0.0", "pkg:generic/zlib/zlib@1.3"]
    core = "pkg:generic/wordpress/wordpress@6.4.2"
    plugins = [
        "pkg:generic/wordpress/plugin/akismet@5.3",
        "pkg:generic/wordpress/plugin/hello-dolly@1.7.2",
    ]
    theme = "pkg:generic/wordpress/theme/astra@4.6.0"
    coverage = DatabaseCoverage(complete_database=True)
    coverage.record_components([{"purl": p} for p in [other[0], core, *plugins, theme, other[1]]])
    assert calls == [other[0], core, plugins[0], theme]
    assert coverage.not_assessed == dict.fromkeys(plugins, DATA_MISSING)


def test_a_php_project_carries_wordpress_and_application_purls():
    assert project_type_purl_types("php") == ("composer", "generic", "github")


def test_coverage_of_a_shard_store_needs_the_alias_rows_shard():
    composer = SimpleNamespace(name="composer", types=("composer",), build_id="1", raw={})
    coverage = DatabaseCoverage()
    coverage.note_shard_store([composer], [])
    plugin = "pkg:composer/wpackagist-plugin/asgaros-forum@1.9.0"
    coverage.record_components([{"purl": plugin}, {"purl": "pkg:composer/monolog/monolog@3.0.0"}])
    assert coverage.uncovered == {"generic": {plugin}}
    assert coverage.coverage_for_type("composer") is None
    coverage = DatabaseCoverage()
    coverage.note_shard_store([composer], [])
    coverage.note_search_gap(plugin)
    assert coverage.uncovered == {"generic": {plugin}}


def test_a_packagist_advisory_hit_reaches_the_vdr_and_sarif(monkeypatch):
    component = "pkg:composer/a/b@1.0.0"
    hit = {
        "cve_id": "PKSA-y2cr-5h3j-g3ys",
        "matched_by": component,
        "matching_vers": "vers:composer/>=0.0.0|<1.2.0",
        "purl_prefix": "pkg:composer/a/b",
        "fix_version": "1.2.0",
        "type": "composer",
        "source_data": {
            "containers": {
                "cna": {
                    "affected": None,
                    "references": None,
                    "metrics": None,
                    "descriptions": None,
                    "problemTypes": None,
                }
            }
        },
    }
    monkeypatch.setattr(vdr_module, "find_vulns", lambda *_a, **_k: ([hit], {}, {}))
    options = VdrAnalysisKV(
        project_type="php",
        init_results=[],
        pkg_aliases={},
        purl_aliases={},
        suggest_mode=False,
        scoped_pkgs={"required": [], "optional": []},
        no_vuln_table=True,
        bom_file=None,
        pkg_list=[{"purl": component}],
        direct_purls={},
        reached_purls={},
        reached_services={},
        endpoint_reached_purls={},
    )
    result = vdr_module.VDRAnalyzer(vdr_options=options).process()
    assert result.pkg_vulnerabilities and result.findings
    [vuln] = result.pkg_vulnerabilities
    assert (vuln["id"], vuln["recommendation"]) == (
        "PKSA-y2cr-5h3j-g3ys",
        "Update to version 1.2.0.",
    )
    [log] = log_from_findings(result.findings)
    [run] = log["runs"]
    assert [rule["id"] for rule in run["tool"]["driver"]["rules"]] == ["PKSA-y2cr-5h3j-g3ys"]
