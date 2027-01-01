import json
import os
import subprocess
import sys
from collections import defaultdict
from types import SimpleNamespace
from typing import Any

import pytest

from analysis_lib import VdrAnalysisKV
from analysis_lib import advisory, merge, prioritize
from analysis_lib.config import REF_MAP
from analysis_lib.helpers import is_malware_vuln, max_version
from analysis_lib.output import check_malware_cve, generate_console_output

DATA_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)), "data")


def _make_vdr(
    cve_id,
    purl,
    *,
    fixed_location="",
    insights=None,
    properties=None,
    cwes=None,
    matching_vers="vers:apache/>=0.0.1|<9.0.0",
    ratings=None,
):
    """Build a minimal vdict matching the shape returned by analyze_cve_vuln."""
    versions = [{"range": matching_vers, "status": "affected"}]
    if fixed_location:
        versions.append({"version": fixed_location, "status": "unaffected"})
    return {
        "id": cve_id,
        "matched_by": purl,
        "bom-ref": f"{cve_id}/{purl}",
        "affects": [{"ref": purl, "versions": versions}],
        "recommendation": f"Update to version {fixed_location}." if fixed_location else "",
        "purl_prefix": purl.split("@")[0] if "@" in purl else purl,
        "source": {},
        "references": [],
        "advisories": [],
        "cwes": list(cwes or []),
        "description": "",
        "fixed_location": fixed_location,
        "detail": "",
        "ratings": ratings
        if ratings is not None
        else [{"method": "CVSSv31", "score": 7.5, "severity": "high"}],
        "published": "",
        "updated": "",
        "analysis": "",
        "insights": list(insights or []),
        "p_rich_tree": None,
        "properties": list(properties or []),
    }


def test_is_malware_vuln_uses_native_field_when_present():
    """When the vdb is_malware field is carried on the result, it is authoritative."""
    assert is_malware_vuln({"cve_id": "CVE-2024-1", "is_malware": True}) is True
    assert is_malware_vuln({"cve_id": "MAL-1234", "is_malware": False}) is False
    # is_malware=False wins even though the cve_id has the MAL- prefix
    assert is_malware_vuln({"id": "MAL-9999", "is_malware": False}) is False


def test_is_malware_vuln_falls_back_to_mal_prefix_on_default_db():
    """On the default DB the is_malware key is absent, so the helper falls back
    to the MAL- prefix on whichever id field is present (cve_id or id)."""
    assert is_malware_vuln({"cve_id": "MAL-2024-1"}) is True
    assert is_malware_vuln({"id": "MAL-2024-1"}) is True
    assert is_malware_vuln({"cve_id": "CVE-2024-1"}) is False
    assert is_malware_vuln({"id": "CVE-2024-1"}) is False
    assert is_malware_vuln({}) is False


def test_check_malware_cve_delegates_to_helper():
    """check_malware_cve must detect MAL- ids via the is_malware_vuln helper."""
    assert check_malware_cve(["CVE-2024-1", "MAL-2024-1"]) is True
    assert check_malware_cve(["CVE-2024-1", "GHSA-aaaa"]) is False
    assert check_malware_cve([]) is False
    assert check_malware_cve(None) is False


def test_vuln_meets_severity_floor():
    """--severity keeps findings at or above the floor and drops lower ones."""
    crit = {"ratings": [{"severity": "CRITICAL"}]}
    med = {"ratings": [{"severity": "MEDIUM"}]}
    # No threshold -> everything passes
    assert prioritize.vuln_meets_severity(crit, None) is True
    assert prioritize.vuln_meets_severity(med, "") is True
    # At/above floor passes, below floor drops
    assert prioritize.vuln_meets_severity(crit, "high") is True
    assert prioritize.vuln_meets_severity(med, "high") is False
    assert prioritize.vuln_meets_severity(med, "medium") is True
    # Highest rating across the list wins
    mixed = {"ratings": [{"severity": "LOW"}, {"severity": "CRITICAL"}]}
    assert prioritize.vuln_meets_severity(mixed, "critical") is True


def test_vuln_meets_severity_keeps_unrated():
    """Unrated/unknown findings are kept rather than silently hidden."""
    assert prioritize.vuln_meets_severity({"ratings": []}, "high") is True
    assert prioritize.vuln_meets_severity({"ratings": [{"severity": "unknown"}]}, "high") is True
    assert prioritize.vuln_meets_severity({}, "critical") is True


def test_max_version():
    ret = max_version("1.0.0")
    assert ret == "1.0.0"
    ret = max_version(["1.0.0", "1.0.1", "2.0.0"])
    assert ret == "2.0.0"
    ret = max_version(["1.1.0", "2.1.1", "2.0.0"])
    assert ret == "2.1.1"
    ret = max_version(["2.9.10.1", "2.9.10.4", "2.9.10", "2.8.11.5", "2.8.11", "2.8.11.2"])
    assert ret == "2.9.10.4"
    ret = max_version(["2.9.10", "2.9.10.4"])
    assert ret == "2.9.10.4"


# ---------------------------------------------------------------------------
# Scheme-aware version comparison (vdb.lib.vers.vers_compare)
# ---------------------------------------------------------------------------


def test_vers_scheme_for_purl_uses_vdb_schemes():
    """The scheme comes from vdb's own table; types without a comparator
    degrade to generic, exactly where vers_compare would substitute it."""
    from analysis_lib.helpers import vers_scheme_for_purl

    for purl in (
        "pkg:npm/lodash@4.17.21",
        "pkg:pypi/django@5.0",
        "pkg:maven/org.apache/kafka@3.7.0",
        "pkg:golang/github.com/gin-gonic/gin@1.9.0",
        "pkg:cargo/serde@1.0",
        "pkg:gem/rails@7.0",
        "pkg:nuget/newtonsoft.json@13.0",
        "pkg:composer/monolog/monolog@3.0",
        "pkg:deb/debian/curl@7.88",
        "pkg:rpm/centos/curl@7.61",
        "pkg:apk/alpine/curl@8.0",
        "pkg:swift/alamofire@5.0",
        "pkg:pub/http@1.0",
    ):
        assert vers_scheme_for_purl(purl) == purl.split("pkg:", 1)[1].split("/", 1)[0]
    # No comparator exists for these types, so they fall back to generic.
    for purl in (
        "pkg:conda/numpy@1.0",
        "pkg:cocoapods/afnetworking@4.0",
        None,
        "",
        "not-a-purl",
    ):
        assert vers_scheme_for_purl(purl) == "generic"


def test_version_in_range_bounds_are_inclusive():
    """The interval keeps the closed bounds of the comparison it replaced."""
    from analysis_lib.helpers import version_in_range

    assert version_in_range("2.0.0", "2.0.0", "2.7.9", purl="pkg:npm/lodash")
    assert version_in_range("2.7.9", "2.0.0", "2.7.9", purl="pkg:npm/lodash")
    assert not version_in_range("1.0.0", "2.0.0", "2.7.9", purl="pkg:npm/lodash")
    assert not version_in_range("3.0.0", "2.0.0", "2.7.9", purl="pkg:npm/lodash")
    # A '*' upper bound adds no restriction.
    assert version_in_range("9.1.2", "2.0.0", "*", purl="pkg:npm/lodash")


def test_version_in_range_uses_the_purl_scheme_not_generic():
    """Versions that generic and the ecosystem order differently: the
    ecosystem answer must win, because the purl says which one applies."""
    from analysis_lib.helpers import vers_scheme_for_purl, version_in_range

    # RubyGems reads a letter after the release as a pre-release, so 1.0.sp1
    # sorts BELOW 1.0, while the generic comparator places it above.
    assert vers_scheme_for_purl("pkg:gem/rails") == "gem"
    assert version_in_range("1.0.sp1", "1.0", "1.1", purl="pkg:gem/rails") is False
    assert version_in_range("1.0.sp1", "1.0", "1.1") is True
    # Both agree on a name that always means a pre-release.
    assert version_in_range("1.0.beta1", "1.0", "1.1", purl="pkg:gem/rails") is False
    assert version_in_range("1.0.beta1", "1.0", "1.1") is False

    # A Debian revision: 1.0-1ubuntu1 sorts between 1.0-1 and 1.0-2.
    assert version_in_range("1.0-1ubuntu1", "1.0-1", "1.0-2", purl="pkg:deb/debian/curl") is True
    # Debian epochs follow vdb's search-time rule: they are compared only
    # when both sides carry one, because feeds often omit the epoch on range
    # bounds. With epochs on both sides, dpkg order applies.
    assert version_in_range("1:3.0", "1:1.0", "1:2.0", purl="pkg:deb/debian/curl") is False
    assert version_in_range("2:0.1", "1:1.0", "3:0.1", purl="pkg:deb/debian/curl") is True
    assert version_in_range("1:1.0", "0", "2.0", purl="pkg:deb/debian/curl") is True

    # A Maven qualifier: 1.0-sp1 sorts ABOVE 1.0 (a qualifier orders above the
    # bare release).
    assert version_in_range("1.0-sp1", "1.0", "1.1", purl="pkg:maven/org.apache/kafka") is True


@pytest.mark.parametrize(
    ("version", "low", "high", "expected"),
    [
        ("1.0.post1", "1.0", "1.0.1", True),
        ("1.0.dev1", "1.0", "1.1", False),
    ],
)
def test_version_in_range_follows_pep_440_for_pypi(version, low, high, expected):
    """vulnerability-db orders pypi versions by PEP 440: a post-release sits
    between its release and the next patch release, and a dev release below
    its final release."""
    from analysis_lib.helpers import version_in_range

    assert version_in_range(version, low, high, purl="pkg:pypi/django") is expected


def test_max_version_orders_by_purl_scheme():
    """max_version with a purl uses the ecosystem ordering: RubyGems reads
    1.0.sp1 as a pre-release, unlike the purl-less (generic) answer."""
    assert max_version(["1.0", "1.0.sp1"], purl="pkg:gem/rails") == "1.0"
    assert max_version(["1.0", "1.0.sp1"]) == "1.0.sp1"
    assert max_version(["1.0", "1.0.beta1"]) == "1.0"
    assert max_version(["1.0", "1.0-sp1"], purl="pkg:maven/org.apache/kafka") == "1.0-sp1"
    # A post-release outranks its release under the pypi ordering.
    assert max_version(["1.0", "1.0.post1"], purl="pkg:pypi/django") == "1.0.post1"
    # A patch release is higher than its base, in whichever order they come.
    assert max_version(["4.2.8", "4.2.8p10"]) == "4.2.8p10"
    assert max_version(["4.2.8p10", "4.2.8"]) == "4.2.8p10"
    assert max_version(["", "latest", "1.0"], purl="pkg:nuget/x") in ("latest", "1.0")


def test_get_description_detail_preserves_markdown_structure():
    description, detail = advisory.get_description_detail(
        "## Impact\\n\\n- keeps list items\\n- supports \\`inline code\\`\n\nParagraph two"
    )

    assert description == "Impact"
    assert detail == "## Impact\n\n- keeps list items\n- supports `inline code`\n\nParagraph two"


def test_parse_metrics_does_not_crash_on_missing_cvss_v3_fields():
    metrics = [
        {
            "cvssV3_1": {
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "version": None,
                "baseSeverity": None,
                "baseScore": None,
            }
        }
    ]

    assert advisory.parse_metrics(metrics) == (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSSv3",
        "unknown",
        "",
    )


def test_parse_metrics_prefers_cvss_v31_over_cvss_v30_until_v4_is_found():
    metrics = [
        {
            "cvssV3_0": {
                "vectorString": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
                "version": "3.0",
                "baseSeverity": "MEDIUM",
                "baseScore": 6.5,
            }
        },
        {
            "cvssV3_1": {
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "version": "3.1",
                "baseSeverity": "CRITICAL",
                "baseScore": 9.8,
            }
        },
    ]

    assert advisory.parse_metrics(metrics) == (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSSv31",
        "CRITICAL",
        9.8,
    )


def test_refs_to_vdr_skips_malformed_references_without_crashing():
    references: Any = [
        {"url": None},
        {"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-1234"},
    ]

    advisories, refs, *_rest, source = advisory.refs_to_vdr(references, "cve-2024-1234")

    assert advisories == [
        {"title": "CVE-2024-1234", "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-1234"}
    ]
    assert refs == [
        {
            "id": "CVE-2024-1234",
            "source": {"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-1234", "name": "NVD"},
        }
    ]
    assert source == {"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-1234", "name": "NVD"}


def _references(urls):
    # Reference dicts in the CVE-5 JSON form vdb 7 returns for source_data.
    return [{"url": u} for u in urls]


def _console_output_options() -> VdrAnalysisKV:
    """Minimal real options for generate_console_output, which only reads
    project_type."""
    return VdrAnalysisKV(
        project_type="java",
        init_results=[],
        pkg_aliases={},
        purl_aliases={},
        suggest_mode=False,
        scoped_pkgs={},
        no_vuln_table=True,
    )


# The references of OSV's record for GHSA-86w9-cpqp-85rv (node-forge through
# 1.4.0, CVE-2026-85393). osv.dev merged its alias group with the
# incomplete-fix sibling advisory GHSA-ppp5-5v6c-4jwp (CVE-2026-33894), so
# the references link the sibling's advisory. Issue #540.
VULNCHECK_SLUG = (
    "node-forge-through-1.4.0-rsa-pkcs-1-1.5-signature-forgery-via-nested-digestalgorithm-padding"
)
NODE_FORGE_URLS = [
    "https://nvd.nist.gov/vuln/detail/CVE-2026-85393",
    "https://github.com/digitalbazaar/forge/issues/1149",
    "https://github.com/digitalbazaar/forge/pull/1152",
    "https://github.com/advisories/GHSA-ppp5-5v6c-4jwp",
    f"https://www.vulncheck.com/advisories/{VULNCHECK_SLUG}",
]


def test_refs_to_vdr_keeps_stored_reference_order_and_dedupes():
    urls = [
        "https://github.com/advisories/GHSA-7q4w-2rr3-4q9p",
        "https://nvd.nist.gov/vuln/detail/CVE-2026-1234",
        "https://nvd.nist.gov/vuln/detail/CVE-2026-1234",
        "https://www.vulncheck.com/advisories/node-forge-through-1.4.0-rsa-pkcs-1-1.5-signature-forgery-via-nested-digestalgorithm-padding",
    ]

    advisories, refs, *_rest, source = advisory.refs_to_vdr(_references(urls), "cve-2026-1234")

    # First-seen order, duplicates dropped: a set would iterate in the
    # per-process hash order and reshuffle the VDR between runs (#540).
    assert [r["id"] for r in refs] == [
        "GHSA-7q4w-2rr3-4q9p",
        "CVE-2026-1234",
        VULNCHECK_SLUG,
    ]
    assert [a["url"] for a in advisories] == [urls[0], urls[1], urls[3]]


def test_refs_to_vdr_drops_other_vulnerability_ids_from_references():
    alias_ids = ["CVE-2026-33894", "CVE-2026-85393", "GHSA-ppp5-5v6c-4jwp"]

    advisories, refs, *_rest, source = advisory.refs_to_vdr(
        _references(NODE_FORGE_URLS), "cve-2026-85393", alias_ids
    )

    # GHSA-ppp5-5v6c-4jwp is the advisory of CVE-2026-33894, another member
    # of osv.dev's merged group: not an equivalent. The vulncheck advisory
    # (VulnCheck is the CNA of CVE-2026-85393) is the record's own.
    assert [r["id"] for r in refs] == ["CVE-2026-85393", VULNCHECK_SLUG]
    # The sibling's URL stays reachable as an advisory.
    assert any("GHSA-ppp5-5v6c-4jwp" in a["url"] for a in advisories)


def test_refs_to_vdr_keeps_own_ghsa_in_merged_group():
    """vdb >= 6.7.4 links a renamed record's own advisory page. osv.dev never
    lists a record's own id in its aliases, so that GHSA is not a group
    member and survives the filter, while the sibling GHSA does not."""
    urls = [*NODE_FORGE_URLS, "https://github.com/advisories/GHSA-86w9-cpqp-85rv"]
    alias_ids = ["CVE-2026-33894", "CVE-2026-85393", "GHSA-ppp5-5v6c-4jwp"]

    _advisories, refs, *_rest = advisory.refs_to_vdr(
        _references(urls), "cve-2026-85393", alias_ids
    )

    assert [r["id"] for r in refs] == [
        "CVE-2026-85393",
        VULNCHECK_SLUG,
        "GHSA-86w9-cpqp-85rv",
    ]


def test_refs_to_vdr_merged_group_filter_covers_every_reference_kind():
    """The filter is applied to the finished list, so an id of another group
    member is dropped whichever branch produced it (NVD, cve.org, a repository
    advisory page)."""
    urls = [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-33894",
        "https://www.cve.org/CVERecord?id=CVE-2026-33894",
        "https://github.com/digitalbazaar/forge/security/advisories/GHSA-ppp5-5v6c-4jwp",
        "https://github.com/digitalbazaar/forge/security/advisories/GHSA-86w9-cpqp-85rv",
        "https://nvd.nist.gov/vuln/detail/CVE-2026-85393",
    ]
    alias_ids = ["CVE-2026-33894", "CVE-2026-85393", "GHSA-ppp5-5v6c-4jwp"]

    _advisories, refs, *_rest = advisory.refs_to_vdr(
        _references(urls), "cve-2026-85393", alias_ids
    )

    assert [r["id"] for r in refs] == ["GHSA-86w9-cpqp-85rv", "CVE-2026-85393"]


def test_refs_to_vdr_dedupes_reference_ids_across_hosts():
    urls = [
        "https://github.com/digitalbazaar/forge/security/advisories/GHSA-ppp5-5v6c-4jwp",
        "https://github.com/advisories/GHSA-ppp5-5v6c-4jwp",
    ]

    advisories, refs, *_rest = advisory.refs_to_vdr(_references(urls), "cve-2026-33894")

    assert [r["id"] for r in refs] == ["GHSA-ppp5-5v6c-4jwp"]
    assert [r["source"]["url"] for r in refs] == [urls[0]]
    # Both URLs are still listed as advisories.
    assert [a["url"] for a in advisories] == urls


@pytest.mark.parametrize(
    "url, expected",
    [
        (f"https://www.vulncheck.com/advisories/{VULNCHECK_SLUG}", VULNCHECK_SLUG),
        # A file extension is not part of the id.
        (
            "https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00123.html",
            "intel-sa-00123",
        ),
        ("https://www.rfc-editor.org/rfc/rfc8017.html", "rfc8017"),
    ],
)
def test_advisory_id_keeps_version_dots_and_drops_extensions(url, expected):
    _category, match, _system = advisory.get_ref_summary_helper(url, REF_MAP)
    assert match["id"] == expected


def test_refs_to_vdr_keeps_own_advisory_for_single_cve_group():
    urls = [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-1234",
        "https://github.com/advisories/GHSA-7q4w-2rr3-4q9p",
    ]

    for alias_ids in (["CVE-2026-1234", "GHSA-7q4w-2rr3-4q9p"], None):
        advisories, refs, *_rest, source = advisory.refs_to_vdr(
            _references(urls), "cve-2026-1234", alias_ids
        )
        # One CVE in the group: the advisory is the record's own, an
        # equivalent vulnerability. alias_ids=None is the NVD-record case
        # (no Aliases block in the description).
        assert [r["id"] for r in refs] == ["CVE-2026-1234", "GHSA-7q4w-2rr3-4q9p"]


def test_parse_alias_ids_reads_only_the_aliases_block():
    detail = (
        "# node-forge summary\n"
        "Details about the vulnerability.\n"
        "\n"
        "## Aliases\n"
        "CVE-2026-33894, CVE-2026-85393, GHSA-ppp5-5v6c-4jwp\n"
        "\n"
        "## Related\n"
        "GHSA-cfm4-qjh2-4765\n"
    )

    assert advisory.parse_alias_ids(detail) == [
        "CVE-2026-33894",
        "CVE-2026-85393",
        "GHSA-ppp5-5v6c-4jwp",
    ]
    assert advisory.parse_alias_ids("no aliases block") == []
    assert advisory.parse_alias_ids("") == []


def test_cve_to_vdr_uses_alias_group_from_description():
    cve_record: Any = {
        "containers": {
            "cna": {
                "references": _references(NODE_FORGE_URLS),
                "descriptions": (
                    "# node-forge RSA PKCS#1 v1.5 signature verification\n"
                    "node-forge through 1.4.0 fails to validate element count.\n"
                    "\n"
                    "## Aliases\n"
                    "CVE-2026-33894, CVE-2026-85393, GHSA-ppp5-5v6c-4jwp\n"
                ),
                "metrics": None,
                "problemTypes": None,
                "affected": None,
            }
        },
        "cveMetadata": None,
    }

    source, references, advisories, *_rest = advisory.cve_to_vdr(cve_record, "CVE-2026-85393")

    assert [r["id"] for r in references] == ["CVE-2026-85393", VULNCHECK_SLUG]
    assert source == {
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-85393",
        "name": "NVD",
    }
    assert any("GHSA-ppp5-5v6c-4jwp" in a["url"] for a in advisories)


def test_parse_alias_ids_reads_long_descriptions_from_supporting_media():
    """vdb moves descriptions over 4096 characters into a base64
    supportingMedia item; the Aliases block must still be found there."""
    with open(
        os.path.join(DATA_DIR, "vdb6-node-forge-alias-group-cve5.json"), encoding="utf-8"
    ) as fp:
        records = {r["cveMetadata"]["cveId"]: r for r in json.load(fp)}
    cna = records["CVE-2026-33894"]["containers"]["cna"]
    # Only the published container carries descriptions.
    descriptions = cna.get("descriptions")
    assert descriptions
    assert descriptions[0]["value"] == "Refer to the supporting media"

    assert advisory.parse_alias_ids(advisory.description_full_text(descriptions)) == [
        "CVE-2026-33894",
        "CVE-2026-85393",
        "GHSA-86w9-cpqp-85rv",
    ]


@pytest.mark.parametrize(
    "cve_id, expected_refs, foreign_advisory",
    [
        # Short description: the Aliases block is inline.
        (
            "CVE-2026-85393",
            ["CVE-2026-85393", VULNCHECK_SLUG, "GHSA-86w9-cpqp-85rv"],
            "GHSA-ppp5-5v6c-4jwp",
        ),
        # Long description: the Aliases block is in supportingMedia. The
        # record's own GHSA is kept, deduped across its two links.
        (
            "CVE-2026-33894",
            [
                "GHSA-cfm4-qjh2-4765",
                "GHSA-ppp5-5v6c-4jwp",
                "CVE-2026-33894",
                "rfc2313",
                "ietf-msg-5rnE9ZRN1AokBVj3VqblGlP63QE",
                "rfc8017",
            ],
            None,
        ),
    ],
)
def test_cve_to_vdr_on_stored_cve5_records(cve_id, expected_refs, foreign_advisory):
    """Issue #540 against the CVE 5 records vdb stores for osv.dev's merged
    node-forge group (generated with the vulnerability-db own-id fix). The
    records are the same CVE-5 JSON blobs vdb 7 returns as source_data."""
    with open(
        os.path.join(DATA_DIR, "vdb6-node-forge-alias-group-cve5.json"), encoding="utf-8"
    ) as fp:
        records = {r["cveMetadata"]["cveId"]: r for r in json.load(fp)}

    _source, references, advisories, *_rest = advisory.cve_to_vdr(records[cve_id], cve_id)

    assert [r["id"] for r in references] == expected_refs
    if foreign_advisory:
        assert any(foreign_advisory in a["url"] for a in advisories)


def _cve5_record_with_metrics(base_score):
    """A minimal CVE-5 record whose cna carries one CVSSv3.1 metric; the
    score is whatever the caller passes, as a database row would hold it."""
    return {
        "containers": {
            "cna": {
                "references": None,
                "descriptions": None,
                "problemTypes": None,
                "affected": None,
                "metrics": [
                    {
                        "cvssV3_1": {
                            "vectorString": "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:N/I:N/A:N",
                            "version": "3.1",
                            "baseSeverity": "LOW",
                            "baseScore": base_score,
                        }
                    }
                ],
            }
        },
        "cveMetadata": None,
    }


def test_a_rating_without_a_numeric_score_omits_the_score_field():
    """A database row whose metric carries a vector but no baseScore must
    produce a rating without a ``score`` key: the CycloneDX schema rejects
    the empty string the writer used to emit."""
    rating = advisory.cve_to_vdr(_cve5_record_with_metrics(None), "CVE-2026-114061")[6]
    assert rating["method"] == "CVSSv31"
    assert rating["severity"] == "low"
    assert rating["vector"] == "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:N/I:N/A:N"
    assert "score" not in rating, "an unrated vector must not carry an empty score"


def test_a_rating_with_a_numeric_score_keeps_the_score_field():
    """A metric with a numeric baseScore still reaches the rating unchanged."""
    rating = advisory.cve_to_vdr(_cve5_record_with_metrics(3.1), "CVE-2026-114061")[6]
    assert rating["score"] == 3.1


def test_analyze_cve_vuln_handles_missing_cve_metadata_and_affected():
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

    updated_counts, vdict, add_to_pkg_group_rows, likely_false_positive = (
        prioritize.analyze_cve_vuln(
            {
                "cve_id": "CVE-2024-1234",
                "matched_by": "",
                "matching_vers": "",
                "purl_prefix": "pkg:npm/demo",
                "source_data": cve_record,
            },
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
    )

    assert updated_counts is counts
    assert add_to_pkg_group_rows is False
    assert likely_false_positive is False
    assert vdict["published"] == ""
    assert vdict["updated"] == ""
    assert vdict["references"] == []
    assert vdict["advisories"] == []


# ---------------------------------------------------------------------------
# Issue #504 — dedupe_vdrs must merge VDR entries by vulnerability id so that
# multiple components affected by the same CVE collapse into one entry with
# multiple affects[].ref.
# ---------------------------------------------------------------------------


def test_dedupe_vdrs_merges_two_versions_of_same_cve():
    """Two versions of a package affected by the same CVE produce a single VDR
    entry whose affects references both component purls."""
    v1 = _make_vdr("CVE-2024-9999", "pkg:npm/postcss@8.4.31", fixed_location="8.4.50")
    v2 = _make_vdr("CVE-2024-9999", "pkg:npm/postcss@8.4.49", fixed_location="8.4.50")

    result = merge.dedupe_vdrs([v1, v2])

    assert len(result) == 1
    refs = {a["ref"] for a in result[0]["affects"]}
    assert refs == {"pkg:npm/postcss@8.4.31", "pkg:npm/postcss@8.4.49"}


def test_dedupe_vdrs_preserves_differing_fix_versions():
    """When two versions have different fix versions, each ref retains its own
    unaffected (fix) version in the merged affects."""
    v1 = _make_vdr("CVE-2024-8888", "pkg:npm/demo@1.0.0", fixed_location="2.0.0")
    v2 = _make_vdr("CVE-2024-8888", "pkg:npm/demo@1.5.0", fixed_location="3.0.0")

    result = merge.dedupe_vdrs([v1, v2])

    assert len(result) == 1
    fix_by_ref = {}
    for aff in result[0]["affects"]:
        for ver in aff["versions"]:
            if ver.get("status") == "unaffected":
                fix_by_ref[aff["ref"]] = ver.get("version")
    assert fix_by_ref == {
        "pkg:npm/demo@1.0.0": "2.0.0",
        "pkg:npm/demo@1.5.0": "3.0.0",
    }


def test_dedupe_vdrs_preserves_reachable_insight_and_bom_ref():
    """When only one of two merged versions is reachable, the reachable badge
    survives the merge and the prioritized entry's bom-ref is kept so console
    grouping attributes correctly."""
    v1 = _make_vdr(
        "CVE-2024-7777",
        "pkg:npm/scope/pkg@1.0.0",
        insights=["Has PoC"],
    )
    v2 = _make_vdr(
        "CVE-2024-7777",
        "pkg:npm/scope/pkg@2.0.0",
        insights=[":receipt: Reachable"],
        properties=[{"name": "depscan:prioritized", "value": "true"}],
    )

    result = merge.dedupe_vdrs([v1, v2])

    assert len(result) == 1
    merged = result[0]
    # The reachable badge from v2 must not be shadowed by v1's non-empty insights
    assert ":receipt: Reachable" in merged["insights"]
    assert "Has PoC" in merged["insights"]
    # bom-ref of the prioritized entry is preferred for console grouping
    assert merged["bom-ref"] == "CVE-2024-7777/pkg:npm/scope/pkg@2.0.0"


# ---------------------------------------------------------------------------
# Issue #519 — KeyError: 'matched_by' when a scanned BOM contains two
# components matched to the same CVE. combine_vdrs must propagate
# matched_by so the merged VDR remains consumable by generate_console_output.
# This happens whenever SBOMs are merged (e.g. via cyclonedx-cli merge) from
# multiple applications that share a vulnerable dependency — even at different
# versions, since matching can be CPE- or vers-range-based.
#
# Root cause: combine_vdrs built the merged dict from a hardcoded key set that
# omitted matched_by. The bom-ref of the preferred entry was still preserved,
# so the include_pkg_group_rows check passed, but output.py then crashed with
# KeyError on vdr["matched_by"].
#
# The fix has two layers:
#   1. combine_vdrs propagates matched_by (preferred → v1 → v2 fallback)
#   2. output.py uses vdr.get("matched_by", "") so a missing key degrades
#      gracefully instead of crashing the entire scan.
# ---------------------------------------------------------------------------


def test_combine_vdrs_preserves_matched_by():
    """combine_vdrs must propagate matched_by so the merged VDR retains the
    field that generate_console_output reads unconditionally."""
    v1 = _make_vdr("CVE-2024-5001", "pkg:maven/org.springframework/spring-web@5.3.22")
    v2 = _make_vdr("CVE-2024-5001", "pkg:maven/org.springframework/spring-web@5.0.5.RELEASE")

    merged = merge.combine_vdrs(v1, v2)

    assert "matched_by" in merged
    # preferred is v1 (neither is prioritized), so matched_by comes from v1
    assert merged["matched_by"] == "pkg:maven/org.springframework/spring-web@5.3.22"


def test_combine_vdrs_cwes_keep_first_seen_order():
    """The merged cwes array is written to the VDR document as it is, so its
    order must be deterministic: first the first entry's ids, then the new
    ones of the second, whatever the process hash seed is."""
    v1 = _make_vdr("CVE-2024-5003", "pkg:npm/demo@1.0.0", cwes=[79, 22])
    v2 = _make_vdr("CVE-2024-5003", "pkg:npm/demo@2.0.0", cwes=[89, 79])

    merged = merge.combine_vdrs(v1, v2)

    assert merged["cwes"] == [79, 22, 89]


def test_analyze_cve_vuln_insights_keep_append_order_on_every_hash_seed():
    """The insights dedup used a set, whose iteration order follows the
    string hash, which the interpreter randomizes per process: the same scan
    wrote its VDR and rendered its table with differently ordered insights
    from one run to the next. Two processes with different hash seeds must
    print the same insights, in append order."""
    script = """
import json
from types import SimpleNamespace
from analysis_lib.prioritize import analyze_cve_vuln

counts = SimpleNamespace(
    malicious_count=0, pkg_attention_count=0, fix_version_count=0,
    critical_count=0, has_reachable_poc_count=0, has_reachable_exploit_count=0,
    has_poc_count=0, has_exploit_count=0, wont_fix_version_count=0,
    distro_packages_count=0, has_os_packages=False, ids_seen={},
)
purl = "pkg:npm/left-pad@1.3.0"
vuln = {
    "cve_id": "CVE-2026-1234",
    "matched_by": purl,
    "matching_vers": "vers:npm/<1.3.0",
    "purl_prefix": "pkg:npm/left-pad",
    "source_data": {"containers": {"cna": {}}},
    "fix_version": "*",
    "type": "npm",
}
_, vdict, _, _ = analyze_cve_vuln(
    vuln, {}, {}, {}, {}, [], [purl], {}, {}, {purl: True}, {}, [], counts
)
print(json.dumps(vdict["insights"]))
"""
    outputs = set()
    for seed in ("1", "2", "3"):
        proc = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=180,
            env={**os.environ, "PYTHONHASHSEED": seed},
        )
        assert proc.returncode == 0, proc.stderr
        outputs.add(proc.stdout.strip())
    # Append order: the unmaintained insight comes from the fix branch,
    # the deployed-dependency insight from the usage branch after it.
    assert outputs == {'["Not maintained", ":package: Deployed dependency"]'}


def test_combine_vdrs_matched_by_prefers_prioritized_entry():
    """When the second entry is prioritized, matched_by should come from it to
    stay consistent with the bom-ref that include_pkg_group_rows tracks."""
    v1 = _make_vdr("CVE-2024-5002", "pkg:npm/demo@1.0.0")
    v2 = _make_vdr(
        "CVE-2024-5002",
        "pkg:npm/demo@2.0.0",
        properties=[{"name": "depscan:prioritized", "value": "true"}],
    )

    merged = merge.combine_vdrs(v1, v2)

    assert merged["matched_by"] == "pkg:npm/demo@2.0.0"


def test_dedupe_vdrs_preserves_matched_after_merge():
    """After dedupe_vdrs collapses two components sharing a CVE, the merged
    result must still carry matched_by — otherwise generate_console_output
    crashes with KeyError."""
    v1 = _make_vdr(
        "CVE-2024-5003",
        "pkg:maven/org.springframework/spring-web@5.3.22",
        fixed_location="5.3.30",
    )
    v2 = _make_vdr(
        "CVE-2024-5003",
        "pkg:maven/org.springframework/spring-web@5.0.5.RELEASE",
        fixed_location="5.0.20",
    )

    result = merge.dedupe_vdrs([v1, v2])

    assert len(result) == 1
    assert "matched_by" in result[0]
    assert result[0]["matched_by"] != ""


def test_generate_console_output_survives_missing_matched_by():
    """generate_console_output must not crash when a VDR entry lacks
    matched_by (the pre-fix regression). The defensive .get() should
    degrade gracefully with an empty string."""
    options = _console_output_options()
    # Simulate a merged VDR that lost matched_by (pre-fix combine_vdrs output)
    vdr_no_matched_by = {
        "id": "CVE-2024-5004",
        "bom-ref": "CVE-2024-5004/pkg:maven/demo@1.0.0",
        "affects": [{"ref": "pkg:maven/demo@1.0.0", "versions": []}],
        "matched_by": None,  # explicitly absent / None
        "fixed_location": "2.0.0",
        "p_rich_tree": None,
        "purl_prefix": "pkg:maven/demo",
        "insights": [],
        "ratings": [{"method": "CVSSv31", "score": 7.5, "severity": "high"}],
        "description": "",
        "cwes": [],
    }
    bom_ref = vdr_no_matched_by["bom-ref"]
    # If we remove matched_by entirely, it should still work (belt-and-suspenders)
    del vdr_no_matched_by["matched_by"]
    include = {bom_ref}

    # This call used to raise KeyError: 'matched_by'
    pkg_group_rows, table = generate_console_output(
        [vdr_no_matched_by],
        [],
        include,
        options,
    )

    assert bom_ref in pkg_group_rows
    assert pkg_group_rows[bom_ref][0]["matched_by"] == ""


def test_generate_console_output_with_deduped_duplicate_cves():
    """End-to-end regression: two components sharing a CVE are deduped, and
    generate_console_output should render without crashing even when one of
    them was added to include_pkg_group_rows before the merge."""
    options = _console_output_options()
    v1 = _make_vdr(
        "CVE-2024-5005",
        "pkg:maven/org.springframework/spring-web@5.3.22",
        fixed_location="5.3.30",
        insights=["[bright_red]:exclamation_mark: Exploitable[/bright_red]"],
        properties=[{"name": "depscan:prioritized", "value": "true"}],
    )
    v2 = _make_vdr(
        "CVE-2024-5005",
        "pkg:maven/org.springframework/spring-web@5.0.5.RELEASE",
        fixed_location="5.0.20",
    )
    # Both bom-refs are added to include_pkg_group_rows before dedup
    include = {v1["bom-ref"], v2["bom-ref"]}
    deduped = merge.dedupe_vdrs([v1, v2])

    assert len(deduped) == 1
    # The merged entry carries matched_by and the preferred bom-ref
    assert "matched_by" in deduped[0]

    # This used to raise KeyError: 'matched_by'
    pkg_group_rows, table = generate_console_output(
        deduped,
        [],
        include,
        options,
    )
    # The prioritized bom-ref should be in the group rows
    prioritized_ref = v1["bom-ref"]
    assert prioritized_ref in pkg_group_rows


# ---------------------------------------------------------------------------
# SBOM fixture validation — verifies that the test SBOMs with duplicate
# components are parsed correctly, simulating the merged-BOM scenario from
# the issue report.
# ---------------------------------------------------------------------------


def test_merged_duplicate_cve_bom_has_two_spring_web_versions():
    """The merged-BOM fixture must contain two distinct versions of
    spring-web so that a real scan would produce two VDR entries that
    dedupe_vdrs collapses into one (the trigger for issue #519)."""
    bom_path = os.path.join(
        os.path.dirname(os.path.realpath(__file__)),
        "data",
        "bom-merged-duplicate-cve.json",
    )
    with open(bom_path, encoding="utf-8") as f:
        bom = json.load(f)

    spring_versions = [c["version"] for c in bom["components"] if c.get("name") == "spring-web"]
    assert len(spring_versions) == 2
    assert "5.3.22" in spring_versions
    assert "5.0.5.RELEASE" in spring_versions
    # bom-refs must be distinct (different purls) so they don't collapse
    # before reaching dedupe_vdrs
    bom_refs = {c["bom-ref"] for c in bom["components"]}
    assert len(bom_refs) == 2


def test_syft_duplicate_components_bom_has_overlapping_cves():
    """The syft-style fixture must contain multiple versions of the same
    package so that CPE/vers matching produces overlapping CVEs — the exact
    condition that triggers the dedup path."""
    bom_path = os.path.join(
        os.path.dirname(os.path.realpath(__file__)),
        "data",
        "bom-syft-duplicate-components.json",
    )
    with open(bom_path, encoding="utf-8") as f:
        bom = json.load(f)

    names = defaultdict(list)
    for c in bom["components"]:
        names[c["name"]].append(c["version"])

    # log4j-core has 3 versions — all would match CVE-2021-44228
    assert len(names["log4j-core"]) == 3
    # jackson-databind has 2 versions
    assert len(names["jackson-databind"]) == 2
    # spring-web has 2 versions
    assert len(names["spring-web"]) == 2
    # All bom-refs must be distinct
    bom_refs = [c["bom-ref"] for c in bom["components"]]
    assert len(bom_refs) == len(set(bom_refs))


def test_exploit_on_a_direct_dependency_does_not_mark_the_package_reached(monkeypatch):
    """A direct dependency with known exploits and no reachable flow is
    prioritized and labelled as such, but it is not recorded as reached, so
    a later advisory on the same package does not read as Reachable."""

    def fake_cve_to_vdr(cve_record, vid):
        exploits = cve_record["exploits"]
        rating = {"method": "CVSSv31", "score": 7.5, "severity": "high"}
        return ({}, [], [], [], "", "", rating, [], [], exploits, [], "")

    monkeypatch.setattr(prioritize, "cve_to_vdr", fake_cve_to_vdr)
    purl = "pkg:npm/demo@1.0.0"
    reached_purls = {}
    direct_purls = {purl: 1}

    def analyze(cve_id, exploits):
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
        return prioritize.analyze_cve_vuln(
            {
                "cve_id": cve_id,
                "matched_by": purl,
                "matching_vers": "",
                "purl_prefix": "pkg:npm/demo",
                "source_data": {"exploits": exploits},
            },
            reached_purls=reached_purls,
            direct_purls=direct_purls,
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

    _, first, _, _ = analyze("CVE-2024-0001", ["https://example.com/exploit"])
    assert any(
        "Direct dependency with known exploits, reach not assessed" in i for i in first["insights"]
    )
    assert reached_purls == {}
    _, second, _, _ = analyze("CVE-2024-0002", [])
    assert not any("Reachable" in i for i in second["insights"])
