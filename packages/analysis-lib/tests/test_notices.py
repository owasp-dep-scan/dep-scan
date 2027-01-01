"""Tests for advisories that are marked as notices: the property, the advice
for a package that nobody maintains, and what a merge does with both."""

from copy import deepcopy
from typing import Any

import pytest
from analysis_lib import Counts, suggestions
from analysis_lib.findings.build import COMPONENT_PROPERTIES
from analysis_lib.findings.clusters import (
    apply_cluster_recommendations,
    build_remedy_clusters,
    bundled_sentence,
)
from analysis_lib.findings.decisions import finding_is_fixable
from analysis_lib.merge import component_properties, dedupe_vdrs
from analysis_lib.normalize import dedup
from analysis_lib.notices import (
    BUNDLED_ADVICE,
    INFORMATIONAL_PROPERTY,
    INSIGHTS,
    REASON_UNMAINTAINED,
    REPLACE_ADVICE,
    is_unmaintained,
)
from analysis_lib.output import find_next_steps
from analysis_lib.prioritize import analyze_cve_vuln
from analysis_lib.suggestions import make_version_suggestions
from analysis_lib.vex.vulnerabilities import _build_remediations

PURL = "pkg:cargo/oldcrate@1.0.0"
OTHER = "pkg:cargo/newcrate@1.0.0"
RENAMED = "pkg:npm/%40cyclonedx/cdxgen@12.9.0"
ADVISORY = {
    "cveMetadata": {"cveId": "RUSTSEC-2026-0001"},
    "containers": {"cna": {"descriptions": [{"lang": "en", "value": "oldcrate is unmaintained"}]}},
}
MARK = {"name": INFORMATIONAL_PROPERTY, "value": "unmaintained"}


def _marks(purl, kind, rule="RUSTSEC-2026-0001"):
    ecosystem, name = purl.removeprefix("pkg:").split("@")[0].split("/", 1)
    entry = {
        "id": rule,
        "name": name.replace("%40", "@"),
        "vers": [f"vers:{ecosystem}/>=0.0.0-0"],
        "packages": [],
    }
    if kind:
        entry["informational"] = kind
    return {"affected_packages": [entry]}


def _row(purl=PURL, kind: str | None = "unmaintained", fix="", rule="RUSTSEC-2026-0001"):
    prefix = purl.split("@")[0]
    return {
        "cve_id": rule,
        "matched_by": purl,
        "purl_prefix": prefix,
        "fix_version": fix,
        "matching_vers": "*",
        "override_data": _marks(purl, kind, rule),
    }


def _analyse(row):
    counts, entry, _, _ = analyze_cve_vuln(
        row, {}, {}, {}, {}, [], [], {}, {}, {}, {}, [], Counts()
    )
    return counts, entry


def _marked(entry):
    return [p["value"] for p in entry["properties"] if p["name"] == INFORMATIONAL_PROPERTY]


def _finding(number, purl=PURL, mark=False, fix=""):
    doc: dict[str, Any] = {
        "id": f"dsf1:{number:064d}",
        "category": "vulnerability",
        "rule": f"RUSTSEC-2026-{number:04d}",
        "severity": "low",
        "components": [purl],
        "properties": [MARK] if mark else [],
    }
    if fix:
        doc["fix"] = {"fixed_versions": [fix]}
    return doc


# --- the entry of one component --------------------------------------------


@pytest.mark.parametrize("advisory", [None, ADVISORY])
@pytest.mark.parametrize("kind", ["unmaintained", "unsound", "notice"])
def test_the_mark_becomes_a_property_of_the_component(kind, advisory):
    counts, entry = _analyse(_row(kind=kind) | {"source_data": advisory})
    plain_counts, plain = _analyse(_row(kind=None) | {"source_data": advisory})
    assert _marked(entry) == [kind]
    assert INFORMATIONAL_PROPERTY in COMPONENT_PROPERTIES
    assert vars(counts) == vars(plain_counts)
    assert entry["ratings"] == plain["ratings"]
    if advisory:
        assert INSIGHTS[kind] in entry["insights"]
    assert entry["recommendation"] == (REPLACE_ADVICE if kind == "unmaintained" else "")


@pytest.mark.parametrize("kind", [None, "something-new"])
def test_without_a_known_mark_there_is_no_property(kind):
    _, entry = _analyse(_row(kind=kind))
    assert _marked(entry) == []
    assert entry["recommendation"] == ""


def test_the_mark_of_another_package_is_not_taken():
    _, entry = _analyse(_row() | {"override_data": _marks(OTHER, "unmaintained")})
    assert _marked(entry) == []


def test_a_fixed_version_stays_the_advice():
    counts, entry = _analyse(_row(fix="1.2.0") | {"source_data": ADVISORY})
    assert _marked(entry) == ["unmaintained"]
    assert "1.2.0" in entry["recommendation"]
    assert REPLACE_ADVICE not in entry["recommendation"]
    plain_counts, _ = _analyse(_row(kind=None, fix="1.2.0") | {"source_data": ADVISORY})
    assert vars(counts) == vars(plain_counts)


def test_a_placeholder_version_is_no_fix():
    _, entry = _analyse(_row(fix="*"))
    assert entry["recommendation"] == REPLACE_ADVICE
    _, plain = _analyse(_row(kind=None, fix="*"))
    assert plain["recommendation"] == "Fix unavailable."


def test_a_renamed_package_is_pointed_to_its_new_name():
    _, entry = _analyse(_row(RENAMED))
    assert "It continues as @cdxgen/cdxgen." in entry["recommendation"]
    assert "alternative" not in entry["recommendation"]


# --- rows and entries that are joined --------------------------------------


def test_a_duplicate_row_gives_its_mark_only_to_its_own_advisory():
    bare = _row() | {"override_data": None, "purl_prefix": "pkg:cargo/alias"}
    alias = _row(rule="CVE-2026-0001") | {"override_data": None}
    kept = {r["cve_id"]: r for r in dedup("rust", [bare, alias, _row()])}
    assert _marked(_analyse(kept["RUSTSEC-2026-0001"])[1]) == ["unmaintained"]
    assert _marked(_analyse(kept["CVE-2026-0001"])[1]) == []


def test_a_duplicate_row_for_another_package_marks_nothing():
    bare = _row() | {"override_data": None}
    foreign = _row() | {"override_data": _marks(OTHER, "unmaintained")}
    (kept,) = dedup("rust", [bare, foreign])
    assert _marked(_analyse(kept)[1]) == []


def test_merged_entries_keep_the_mark_with_its_component():
    marked = _analyse(_row())[1]
    defect = _analyse(_row(OTHER, kind=None))[1]
    for order in ([marked, defect], [defect, marked]):
        (merged,) = dedupe_vdrs(deepcopy(order))
        by_component = component_properties(merged)
        assert MARK in by_component[PURL] and MARK not in by_component[OTHER]
        assert not is_unmaintained(merged)
        assert not merged["recommendation"]
    (both,) = dedupe_vdrs([_analyse(_row())[1], _analyse(_row("pkg:cargo/oldcrate@2.0.0"))[1]])
    assert is_unmaintained(both)
    assert both["recommendation"] == REPLACE_ADVICE


def test_an_alias_of_the_notice_stays_a_vulnerability():
    notice = _analyse(_row())[1]
    alias = _analyse(_row(kind=None, rule="CVE-2026-0001"))[1]
    entries = {v["id"]: v for v in dedupe_vdrs([notice, alias])}
    assert is_unmaintained(entries["RUSTSEC-2026-0001"])
    assert not is_unmaintained(entries["CVE-2026-0001"])
    assert not entries["CVE-2026-0001"]["recommendation"]


# --- remedy clusters --------------------------------------------------------


def test_the_cluster_of_a_notice_says_to_replace_the_package():
    findings = [_finding(1, mark=True)]
    (cluster,) = build_remedy_clusters(findings)
    assert cluster["unresolved"][0]["reason"] == REASON_UNMAINTAINED
    assert cluster["adviceNote"] == cluster["recommendation"] == REPLACE_ADVICE
    apply_cluster_recommendations(findings, [cluster])
    assert findings[0]["fix"] == {"recommendation": REPLACE_ADVICE}
    assert not finding_is_fixable(findings[0])


@pytest.mark.parametrize("fix", ["", "1.2.0"])
def test_a_defect_and_a_notice_keep_both_texts(fix):
    findings = [_finding(1, mark=True), _finding(2, fix=fix)]
    (cluster,) = build_remedy_clusters(findings)
    reasons = {u["rule"]: u["reason"] for u in cluster["unresolved"]}
    assert reasons["RUSTSEC-2026-0001"] == REASON_UNMAINTAINED
    assert cluster["recommendation"].endswith(REPLACE_ADVICE)
    if fix:
        assert cluster["recommendation"].startswith("Upgrade cargo/oldcrate from 1.0.0 to 1.2.0")
    else:
        assert reasons["RUSTSEC-2026-0002"] == "no fixed version in the database"
        assert cluster["recommendation"].startswith("No upgrade of cargo/oldcrate")
    apply_cluster_recommendations(findings, [cluster])
    assert findings[0]["fix"]["recommendation"] == REPLACE_ADVICE
    assert REPLACE_ADVICE not in (findings[1].get("fix") or {}).get("recommendation", "")


def test_the_cluster_of_a_renamed_package_names_no_unknown_alternative():
    (cluster,) = build_remedy_clusters([_finding(1, RENAMED, mark=True)])
    assert cluster["recommendation"]
    assert REPLACE_ADVICE not in cluster["recommendation"]


def test_a_bundled_component_cannot_be_replaced_by_the_reader():
    finding = _finding(1, mark=True) | {"bundled_in": ["pkg:npm/tool@1.0.0"]}
    assert bundled_sentence(finding).endswith(BUNDLED_ADVICE)
    finding["properties"] = []
    assert BUNDLED_ADVICE not in bundled_sentence(finding)


# --- texts of the reports ---------------------------------------------------


def test_the_suggested_upgrade_follows_the_notice(monkeypatch):
    monkeypatch.setattr(suggestions, "database_status", lambda: "missing")
    entries = [_analyse(_row())[1], _analyse(_row(kind=None, fix="1.2.0", rule="CVE-1"))[1]]
    notice, defect = make_version_suggestions(entries, "rust")
    assert notice["recommendation"].startswith(f"{REPLACE_ADVICE} Updating to version 1.2.0")
    assert REPLACE_ADVICE not in defect["recommendation"]


def _next_step(rules, insights, fix="", replacement=""):
    return find_next_steps(
        "pkg:cargo/oldcrate",
        rules,
        insights,
        fix,
        {},
        {},
        {},
        {},
        {},
        {},
        {},
        {},
        None,
        replacement,
    )["next_step_str"]


def test_the_next_step_of_the_console():
    old = "No longer maintained"
    assert _next_step(["R-1"], [old]) == REPLACE_ADVICE
    assert "unable to determine" in _next_step(["R-1"], ["Unsound code"])
    both = _next_step(["R-1", "CVE-1"], [old])
    assert "unable to determine" in both and both.endswith(REPLACE_ADVICE)
    assert _next_step(["R-1"], [old], "1.2.0").startswith("Update to version '1.2.0'")
    assert _next_step(["R-1"], [old], "", "npm/b 2.0").startswith(
        "Replace the package with [bold]"
    )
    assert "Malicious" in _next_step(["MAL-1"], [old])
    assert REPLACE_ADVICE not in _next_step(["MAL-1"], [old])


def test_vex_claims_no_vendor_fix_for_an_unmaintained_package():
    (remedy,) = _build_remediations(_analyse(_row())[1], ["p1"])
    assert (remedy["category"], remedy["details"]) == ("none_available", REPLACE_ADVICE)
    (remedy,) = _build_remediations(_analyse(_row(fix="1.2.0"))[1], ["p1"])
    assert remedy["category"] == "vendor_fix"
