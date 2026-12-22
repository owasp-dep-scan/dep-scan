"""Tests for the fix version a finding names.

An advisory may list several packages, each with its own fixed versions, and
several release branches of one package. The version a finding says to upgrade
to has to belong to the matched package and be above the installed one.

The records in ``data/advisory-multi-package.json`` are the ``affected``
entries of three phpoffice advisories from the vulnerability database, cut to
all of PhpSpreadsheet's entries and three of PHPExcel's.
"""

import copy
import json
from pathlib import Path

import pytest

from analysis_lib.advisory import get_unaffected, get_version_from_detail, names_one_package
from vdb.lib.config import PLACEHOLDER_FIX_VERSION

RECORDS = json.loads(
    (Path(__file__).parent / "data" / "advisory-multi-package.json").read_text(encoding="utf-8")
)
PHPEXCEL = "pkg:composer/phpoffice/phpexcel"
SPREADSHEET = "pkg:composer/phpoffice/phpspreadsheet"


def _hit(cve, prefix, version, vers="", fix=""):
    return {
        "source_data": copy.deepcopy(RECORDS[cve]),
        "purl_prefix": prefix,
        "matched_by": f"{prefix}@{version}",
        "matching_vers": vers,
        "fix_version": fix,
    }


def _record(*entries):
    return {"containers": {"cna": {"affected": list(entries)}}}


def _entry(purl=None, *fixed, **fields):
    entry = {
        "versions": [{"version": version, "status": "unaffected"} for version in fixed],
        **fields,
    }
    if purl:
        entry["packageURL"] = purl
    return entry


@pytest.mark.parametrize(
    "cve, vers",
    [
        ("CVE-2025-23210", "vers:composer/>=0.0.0|<=1.8.2"),
        ("CVE-2025-23210", "vers:composer/1.8.1"),
        ("CVE-2019-12331", "vers:composer/>=0.0.0|<=1.8.2"),
        ("CVE-2019-12331", "vers:composer/1.8.1"),
    ],
)
def test_another_packages_fix_is_not_reported(cve, vers):
    assert get_unaffected(_hit(cve, PHPEXCEL, "1.8.1", vers)) == ""


def test_the_matched_packages_own_fix_is_reported():
    hit = _hit("CVE-2018-19277", PHPEXCEL, "1.8.1", "vers:composer/1.8.1")
    assert get_unaffected(hit) == "1.8.2"


@pytest.mark.parametrize(
    "installed, expected",
    [("1.0.0", "1.29.9"), ("2.0.5", "2.1.8"), ("2.2.5", "2.3.7"), ("v3.5.0", "3.9.0")],
)
def test_the_lowest_fix_above_the_installed_version_wins(installed, expected):
    assert get_unaffected(_hit("CVE-2025-23210", SPREADSHEET, installed)) == expected


def test_a_database_fix_at_or_below_the_installed_version_is_dropped():
    hit = _hit("CVE-2019-12331", PHPEXCEL, "1.8.1", fix="1.8.0")
    assert get_unaffected(hit) == ""
    assert get_unaffected({**hit, "fix_version": "1.8.1"}) == ""
    assert get_unaffected({**hit, "fix_version": "1.8.2"}) == "1.8.2"
    hit = _hit("CVE-2025-23210", SPREADSHEET, "3.5.0", fix="1.29.9")
    assert get_unaffected(hit) == "3.9.0"


@pytest.mark.parametrize(
    "vers",
    [
        "vers:composer/>=0.0.0|<1.8.0|!=1.8.0",
        "vers:composer/<1.8.0|>=1.8.1",
    ],
)
def test_the_range_fallback_never_names_a_version_at_or_below_the_installed_one(vers):
    hit = {"matched_by": f"{PHPEXCEL}@1.8.1", "purl_prefix": PHPEXCEL, "matching_vers": vers}
    assert get_unaffected(hit) == ""


@pytest.mark.parametrize(
    "purl, installed, fix",
    [
        # Commit hashes and branch names do not order: the answer stands.
        ("pkg:generic/lib", "1.2.0", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"),
        ("pkg:composer/a/b", "dev-master", "1.0.0"),
        # A distro feed leaves out the epoch the installed package carries.
        ("pkg:rpm/redhat/openssl", "1:3.0.7-1.el9", "3.0.7-2.el9"),
        ("pkg:deb/debian/vim", "2:9.0.1378-2", "9.0.1378-3"),
        ("pkg:generic/lib", "1.0.0", PLACEHOLDER_FIX_VERSION),
    ],
)
def test_a_fix_that_cannot_be_compared_or_is_newer_is_kept(purl, installed, fix):
    hit = {"matched_by": f"{purl}@{installed}", "purl_prefix": purl, "fix_version": fix}
    assert get_unaffected(hit) == fix


@pytest.mark.parametrize(
    "prefix, package_url",
    [
        ("pkg:pypi/typing-extensions", "pkg:pypi/Typing_Extensions"),
        ("pkg:npm/@scope/name", "pkg:npm/%40scope/name@1.0.0?a=b"),
        ("pkg:composer/phpoffice/phpexcel", "pkg:composer/PHPOffice/PHPExcel"),
    ],
)
def test_package_urls_match_across_spellings(prefix, package_url):
    record = _record(_entry("pkg:generic/other", "9.0.0"), _entry(package_url, "2.0.0"))
    hit = {"source_data": record, "purl_prefix": prefix, "matched_by": f"{prefix}@1.0.0"}
    assert get_unaffected(hit) == "2.0.0"


def test_an_entry_without_a_package_url():
    hit = {"purl_prefix": "pkg:generic/lib", "matched_by": "pkg:generic/lib@1.0.0"}
    alone = _record(_entry(None, "2.0.0", vendor="someone", product="else"))
    assert get_unaffected({**hit, "source_data": alone}) == "2.0.0"
    two = _record(
        _entry(None, "2.0.0", vendor="someone", product="else"),
        _entry(None, "3.0.0", vendor="someone", product="other"),
    )
    assert get_unaffected({**hit, "source_data": two}) == ""


def test_a_fix_named_in_prose_must_be_above_the_installed_version():
    assert get_version_from_detail("Upgrade to fix, before 2.0.0", "1.0.0") == "2.0.0"
    assert get_version_from_detail("Fixed before 1.8.1", "1.8.1", PHPEXCEL) == ""
    assert names_one_package(RECORDS["CVE-2025-23210"]) is False
    assert names_one_package(_record(_entry(PHPEXCEL), _entry(PHPEXCEL + "@1.0"))) is True


@pytest.mark.parametrize("bound", ["2.14.2+sp999", "1.7.1-sp999", "8.12.1-r15341999", "*"])
def test_a_bound_that_names_no_release_is_not_a_fix(bound):
    purl = "pkg:apk/alpaquita/lib"
    hit = {"purl_prefix": purl, "matched_by": f"{purl}@1.0.0"}
    record = _record(_entry(purl, bound))
    assert get_unaffected({**hit, "source_data": record}) == ""
    assert get_unaffected({**hit, "matching_vers": f"vers:apk/>=1.0.0|<{bound}"}) == ""
    both = _record(_entry(purl, bound, "9.0.0"))
    assert get_unaffected({**hit, "source_data": both}) == "9.0.0"


def test_an_open_range_names_no_fix():
    purl = "pkg:apk/alpaquita/linux-lts"
    hit = {
        "purl_prefix": purl,
        "matched_by": f"{purl}@6.6.1-r0",
        "matching_vers": "vers:apk/>=6.1.193-r0|*",
    }
    assert get_unaffected(hit) == ""
