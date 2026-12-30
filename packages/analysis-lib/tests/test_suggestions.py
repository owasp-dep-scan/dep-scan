"""Tests for the versions suggest mode writes into the VDR recommendations."""

import pytest
from analysis_lib import search, suggestions
from analysis_lib.findings.build import _fixed_versions
from analysis_lib.findings.clusters import build_remedy_clusters
from analysis_lib.merge import dedupe_vdrs
from analysis_lib.suggestions import make_version_suggestions


def _entry(rule, purl, fix="", recommendation=None):
    versions = [{"range": "vers:npm/*", "status": "affected"}]
    if fix:
        versions.append({"version": fix, "status": "unaffected"})
    if recommendation is None:
        recommendation = f"Update to version {fix}." if fix else ""
    return {
        "id": rule,
        "bom-ref": f"{rule}/{purl}",
        "matched_by": purl,
        "purl_prefix": purl.rsplit("@", 1)[0],
        "fixed_location": fix,
        "recommendation": recommendation,
        "affects": [{"ref": purl, "versions": versions}],
    }


def _database(rows_by_version):
    def lookup(eco, purl):
        rows = rows_by_version.get(purl.rsplit("@", 1)[1], [])
        return [{"cve_id": rule, "fix_version": fix} for rule, fix in rows]

    return lookup


def test_the_suggested_version_itself_is_looked_up(monkeypatch):
    searched = []

    def find_vulns(ecosystem, packages, *_args):
        searched.extend((ecosystem, p["purl"], p["version"]) for p in packages)
        if packages[0]["version"] == "0.2.6":
            return [{"cve_id": "CVE-2026-49982", "fix_version": "0.2.7"}], {}, {}
        return [], {}, {}

    monkeypatch.setattr(search, "find_vulns", find_vulns)
    monkeypatch.setattr(suggestions, "database_status", lambda: "ready")
    (vdr,) = make_version_suggestions(
        [_entry("CVE-2026-44705", "pkg:npm/tmp@0.2.5", "0.2.6")], "js"
    )
    assert searched == [
        ("npm", "pkg:npm/tmp@0.2.6", "0.2.6"),
        ("npm", "pkg:npm/tmp@0.2.5", "0.2.5"),
        ("npm", "pkg:npm/tmp@0.2.7", "0.2.7"),
    ]
    assert vdr["fixed_location"] == "0.2.7"
    assert vdr["recommendation"] == (
        "Update to version 0.2.7 to resolve CVE-2026-44705. 0.2.6 is affected by CVE-2026-49982."
    )


def test_each_version_in_use_gets_its_own_suggestion_after_the_merge():
    old, new = "pkg:npm/ws@7.4.6", "pkg:npm/ws@8.18.0"
    vdrs = [
        _entry("CVE-1", old, "7.5.11"),
        _entry("CVE-1", new, "8.21.0"),
        _entry("CVE-2", old, "7.5.10"),
    ]
    merged = dedupe_vdrs(make_version_suggestions(vdrs, "js", db_lookup=_database({})))
    assert [v["recommendation"] for v in merged] == [
        "For 7.4.6: Update to version 7.5.11. For 8.18.0: Update to version 8.21.0.",
        "Update to version 7.5.10 to resolve CVE-2 or update to version 7.5.11 to resolve "
        "additional vulnerabilities for this package.",
    ]
    assert _fixed_versions(merged[0], old) == ["7.5.11"]
    assert _fixed_versions(merged[0], new) == ["8.21.0"]


def test_the_warning_and_the_alternative_match_the_cluster():
    purl = "pkg:npm/glob@13.0.0"
    lookup = _database({"13.0.7": [("CVE-NEW", "14.0.6")]})
    vdrs = make_version_suggestions([_entry("CVE-1", purl, "13.0.7")], "js", db_lookup=lookup)
    warning = (
        "13.0.7 is itself affected by CVE-NEW. "
        "The next major version, 14.0.6, has no known advisories."
    )
    assert vdrs[0]["recommendation"] == f"Update to version 13.0.7. {warning}"
    finding = {
        "id": "dsf1:" + "1" * 64,
        "category": "vulnerability",
        "rule": "CVE-1",
        "components": [purl],
        "fix": {"fixed_versions": _fixed_versions(vdrs[0], purl)},
    }
    (cluster,) = build_remedy_clusters([finding], db_lookup=lookup)
    assert cluster["targetVersion"] == vdrs[0]["fixed_location"] == "13.0.7"
    assert cluster["targets"][0]["targetWarning"] == warning


@pytest.mark.parametrize("stated", ["", "Fix unavailable."])
def test_an_advisory_without_a_fix_is_never_given_one(stated):
    purl = "pkg:npm/handlebars@4.7.8"
    vdrs = [_entry("CVE-1", purl, "4.7.10"), _entry("CVE-2", purl, recommendation=stated)]
    make_version_suggestions(vdrs, "js", db_lookup=_database({}))
    assert _fixed_versions(vdrs[1], purl) == []
    assert vdrs[1]["recommendation"] == (
        (stated or "No recommendation found for CVE-2.")
        + " Updating to version 4.7.10 is recommended nonetheless in order to address "
        "additional vulnerabilities identified for this package."
    )


def test_a_suggestion_the_database_still_matches_is_said():
    lookup = _database({"1.1.0": [("CVE-1", "")]})
    (vdr,) = make_version_suggestions(
        [_entry("CVE-1", "pkg:npm/x@1.0.0", "1.1.0")], "js", db_lookup=lookup
    )
    assert vdr["recommendation"] == (
        "Update to version 1.1.0. The database still lists 1.1.0 as affected by CVE-1."
    )


@pytest.mark.parametrize("name", ["kernel", "openssl", "openssh"])
def test_the_skipped_packages_keep_their_recommendation(name):
    entry = _entry("CVE-1", f"pkg:deb/debian/{name}@1.0", "1.1")

    def never(eco, purl):
        raise AssertionError("a skipped package must not be searched")

    (vdr,) = make_version_suggestions([entry], "os", db_lookup=never)
    assert vdr["recommendation"] == "Update to version 1.1."


def test_without_a_database_the_newest_named_fix_is_suggested(monkeypatch):
    monkeypatch.setattr(suggestions, "database_status", lambda: "missing")
    purl = "pkg:npm/x@1.0.0"
    vdrs = make_version_suggestions(
        [_entry("CVE-1", purl, "1.1.0"), _entry("CVE-2", purl, "1.2.0")], "js"
    )
    assert [v["fixed_location"] for v in vdrs] == ["1.2.0", "1.2.0"]


def test_another_packages_fix_is_not_a_components_fix():
    entry = _entry("CVE-1", "pkg:npm/a@1.0.0", "1.2.0")
    entry["affects"] += _entry("CVE-1", "pkg:npm/b@1.0.0")["affects"]
    assert _fixed_versions(entry, "pkg:npm/a@1.0.0") == ["1.2.0"]
    assert _fixed_versions(entry, "pkg:npm/b@1.0.0") == []
