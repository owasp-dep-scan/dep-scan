"""Tests for focus rules loading, validation, partitioning and ordering."""

import copy
import json
import random
from pathlib import Path
from typing import Any

import pytest

from analysis_lib.findings.focus_rules import (
    DEFAULT_FOCUS_LIMIT,
    EXCLUSION_REASONS,
    FIXED_FOCUS_RULE_IDS,
    MAX_FOCUS_LIMIT,
    MIN_FOCUS_LIMIT,
    evaluate_focus,
    load_focus_rules,
    validate_focus_limit,
)
from analysis_lib.findings.schemas import SchemaValidationError

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURES = (
    REPO_ROOT / "test" / "data" / "scan-directory" / "depscan.findings.json",
    REPO_ROOT / "test" / "data" / "report-vdr" / "depscan.findings.json",
    REPO_ROOT / "test" / "data" / "research-scan-store" / "depscan.findings.json",
)


def _finding(
    finding_id: str = "dsf1:" + "a" * 64,
    *,
    category: str = "vulnerability",
    rule: str = "CVE-2024-0001",
    severity: str = "high",
    confidence: str | None = None,
    grade: str | None = "moderate",
    reach: str = "unknown",
    barrier: str = "not_assessed",
    presence: str = "likely",
    exposure: str = "not_assessed",
    insights: str | None = None,
    properties: list | None = None,
    triage: dict | None = None,
    coverage_state: str = "assessed",
    components: list | None = None,
    fix: list | None = None,
) -> dict:
    props = list(properties or [])
    if insights:
        props.append({"name": "depscan:insights", "value": insights})
    doc: dict[str, Any] = {
        "id": finding_id,
        "category": category,
        "rule": rule,
        "title": f"{rule} affects pkg:npm/example@1.0.0",
        "severity": severity,
        "coverage": (
            {"state": "assessed"}
            if coverage_state == "assessed"
            else {
                "state": "not_assessed",
                "reasons": [{"capability": "vulnerabilities", "reason": "data-missing"}],
            }
        ),
        "producer": {"name": "dep-scan", "version": "7.0.0"},
        "components": components if components is not None else ["pkg:npm/example@1.0.0"],
    }
    if confidence is not None:
        doc["confidence"] = confidence
    if fix is not None:
        doc["fix"] = {"fixed_versions": fix}
    if grade is not None:
        doc["exploitability"] = {
            "grade": grade,
            "rule": "reached" if reach == "likely" else "not-observed",
            "axes": {
                "presence": presence,
                "reach": reach,
                "exposure": exposure,
                "barrier": barrier,
            },
        }
    if props:
        doc["properties"] = props
    if triage is not None:
        doc["triage"] = triage
    return doc


def test_bundled_table_loads_and_validates():
    rules = load_focus_rules()
    assert rules.source == "bundled"
    assert rules.limit == DEFAULT_FOCUS_LIMIT
    assert len(rules.sha256) == 64
    assert len(rules.rows) == 25
    assert not {"kev-listed", "high-epss-reached"} & {row.id for row in rules.rows}


@pytest.mark.parametrize(
    ("expected_row", "expected_status", "expected_reason", "kwargs", "usage_data"),
    [
        ("malicious-package", "in", None, {"category": "malware", "rule": "MAL-2026-1"}, True),
        (
            "known-exploits-reached",
            "in",
            None,
            {"reach": "likely", "insights": "Reachable and Exploitable"},
            True,
        ),
        (
            "known-exploits-endpoint-reached",
            "in",
            None,
            {"reach": "unknown", "insights": "Endpoint-Reachable and Exploitable"},
            True,
        ),
        (
            "known-exploits-direct",
            "in",
            None,
            {
                "reach": "unknown",
                "insights": "Direct dependency with known exploits, reach not assessed",
            },
            True,
        ),
        (
            "known-exploits-deployed",
            "in",
            None,
            {
                "reach": "unknown",
                "insights": "Deployed dependency with known exploits, reach not assessed",
            },
            True,
        ),
        (
            "known-exploits-no-usage-data",
            "in",
            None,
            {"reach": "not_assessed", "insights": "Known Exploits"},
            False,
        ),
        (
            "poc-reached",
            "in",
            None,
            {"reach": "likely", "severity": "medium", "insights": "Reachable Bounty target"},
            True,
        ),
        (
            "poc-endpoint-reached",
            "in",
            None,
            {
                "reach": "unknown",
                "severity": "medium",
                "insights": "Endpoint-Reachable Bounty target",
            },
            True,
        ),
        (
            "poc-critical",
            "in",
            None,
            {"reach": "unknown", "severity": "critical", "insights": "Has PoC"},
            True,
        ),
        (
            "endpoint-reached-high",
            "in",
            None,
            {"reach": "likely", "severity": "high", "insights": "Endpoint-Reachable"},
            True,
        ),
        (
            "deployed-critical",
            "in",
            None,
            {"reach": "unknown", "severity": "critical", "insights": "Deployed dependency"},
            True,
        ),
        (
            "shielded-by-barrier",
            "excluded",
            "shielded",
            {"reach": "likely", "barrier": "proven", "severity": "medium"},
            True,
        ),
        (
            "unreachable-finding",
            "excluded",
            "unreachable",
            {"reach": "refuted", "severity": "medium"},
            True,
        ),
        (
            "high-grade-vulnerability",
            "in",
            None,
            {"reach": "likely", "grade": "high", "severity": "medium"},
            True,
        ),
        (
            "high-reached-fixable",
            "in",
            None,
            {"reach": "likely", "severity": "high", "fix": ["2.0.8"]},
            True,
        ),
        (
            "critical-fixable",
            "in",
            None,
            {
                "reach": "unknown",
                "grade": "low",
                "severity": "critical",
                "fix": ["2.0.8"],
                "insights": "Direct dependency",
            },
            True,
        ),
        (
            "supply-chain-critical",
            "in",
            None,
            {
                "category": "supply-chain",
                "rule": "CI-007",
                "severity": "critical",
                "confidence": "high",
                "grade": None,
                "properties": [{"name": "cdx-audit:auditMode", "value": "direct"}],
            },
            True,
        ),
        (
            "supply-chain-high",
            "in",
            None,
            {
                "category": "supply-chain",
                "rule": "CI-001",
                "severity": "high",
                "confidence": "high",
                "grade": None,
                "properties": [{"name": "cdx-audit:auditMode", "value": "direct"}],
            },
            True,
        ),
        (
            "memory-safety-high",
            "in",
            None,
            {
                "category": "memory-safety",
                "rule": "MS-ALLOC-002",
                "severity": "high",
                "confidence": "high",
                "grade": "moderate",
            },
            True,
        ),
        (
            "no-matching-rule",
            "excluded",
            "no-matching-rule",
            {
                "category": "memory-safety",
                "rule": "MS-BOUND-002",
                "severity": "high",
                "confidence": "medium",
                "grade": "low",
            },
            True,
        ),
        (
            "isolation-high",
            "in",
            None,
            {
                "category": "isolation",
                "rule": "ISO-POD-HOST-NAMESPACE",
                "severity": "high",
                "grade": "high",
            },
            True,
        ),
        (
            "no-matching-rule",
            "excluded",
            "no-matching-rule",
            {"category": "isolation", "rule": "ISO-POD-HOST-NAMESPACE", "grade": None},
            True,
        ),
        (
            "informational",
            "excluded",
            "informational",
            {"category": "vulnerability", "severity": "info", "grade": "low"},
            True,
        ),
        (
            "no-matching-rule",
            "excluded",
            "no-matching-rule",
            {"category": "vulnerability", "severity": "medium", "reach": "likely"},
            True,
        ),
    ],
)
def test_every_bundled_row_matches_its_finding(
    expected_row, expected_status, expected_reason, kwargs, usage_data
):
    finding = _finding(**kwargs)
    evaluation = evaluate_focus([finding], usage_data=usage_data)
    decision = evaluation.by_index[0]
    assert decision.rule == expected_row
    assert decision.status == expected_status
    assert decision.reason == expected_reason


def test_user_table_replaces_bundled_rules(tmp_path):
    custom = tmp_path / "focus.yaml"
    custom.write_text(
        "limit: 6\n"
        "rules:\n"
        "  - id: only-medium-and-up\n"
        "    match:\n"
        "      severity: medium\n"
        "    action: include\n"
        "  - id: rest-excluded\n"
        "    action: exclude\n"
        "    reason: no-matching-rule\n",
        encoding="utf-8",
    )
    rules = load_focus_rules(str(custom))
    assert rules.source == "override"
    assert rules.limit == 6
    findings = [
        _finding("dsf1:" + "1" * 64, severity="medium", reach="unknown"),
        _finding("dsf1:" + "2" * 64, severity="low", reach="unknown"),
    ]
    evaluation = evaluate_focus(findings, rules)
    assert evaluation.limit == 6
    assert [d.finding["id"] for d in evaluation.focus_items] == ["dsf1:" + "1" * 64]
    assert evaluation.by_index[0].rule == "only-medium-and-up"
    assert evaluation.by_index[1].rule == "rest-excluded"
    assert evaluation.by_index[1].reason == "no-matching-rule"


@pytest.mark.parametrize("reserved_id", FIXED_FOCUS_RULE_IDS)
def test_user_table_cannot_reuse_reserved_ids(tmp_path, reserved_id):
    custom = tmp_path / "focus.yaml"
    custom.write_text(
        f"rules:\n  - id: {reserved_id}\n    action: exclude\n    reason: no-matching-rule\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="fixed exclusion rule"):
        load_focus_rules(str(custom))


def test_malformed_table_refused_with_schema_error(tmp_path):
    custom = tmp_path / "bad.yaml"
    custom.write_text(
        "rules:\n  - id: bad-row\n    action: exclude\n",
        encoding="utf-8",
    )
    with pytest.raises(SchemaValidationError):
        load_focus_rules(str(custom))


def test_cap_bounds_and_below_cap_exclusion():
    assert validate_focus_limit(MIN_FOCUS_LIMIT) == 5
    assert validate_focus_limit(MAX_FOCUS_LIMIT) == 12
    for bad in (0, 4, 13, 100):
        with pytest.raises(ValueError, match="between 5 and 12"):
            validate_focus_limit(bad)

    findings = [
        _finding(f"dsf1:{i:064x}", category="malware", rule=f"MAL-2026-{i:04d}")
        for i in range(1, 15)
    ]
    eval_5 = evaluate_focus(findings, limit=5)
    assert len(eval_5.focus_items) == 5
    assert len(eval_5.candidates) == 14
    below = [d for d in eval_5.excluded if d.reason == "below-cap"]
    assert len(below) == 9
    assert all(d.rule == "below-cap" and d.candidate for d in below)

    eval_12 = evaluate_focus(findings, limit=12)
    assert len(eval_12.focus_items) == 12
    assert sum(1 for d in eval_12.excluded if d.reason == "below-cap") == 2

    eval_few = evaluate_focus(findings[:3], limit=10)
    assert len(eval_few.focus_items) == 3
    assert eval_few.excluded == []


def test_fixed_exclusions_apply_before_any_row():
    triaged = _finding(
        "dsf1:" + "1" * 64,
        category="malware",
        triage={"state": "not_affected", "justification": "code_not_present"},
    )
    unassessed = _finding(
        "dsf1:" + "2" * 64,
        category="malware",
        coverage_state="not_assessed",
    )
    evaluation = evaluate_focus([triaged, unassessed])
    assert evaluation.focus_items == []
    assert evaluation.by_index[0].reason == "triaged"
    assert evaluation.by_index[0].rule == "triaged"
    assert evaluation.by_index[1].reason == "not-assessed"
    assert evaluation.by_index[1].rule == "not-assessed"


def test_partition_invariant_and_part0_reproduction_on_fixtures():
    expected_prioritized = {
        "scan-directory": {
            "dsf1:9485b7ed3b65fe9899bd83bb2e26d753d5bbcbd39d718ea5be2908b54fe9f9a6"
        },
        "report-vdr": set(),
        "research-scan-store": {
            "dsf1:051156050d1997a2cb9f0d66fde02338813c7838215cb72355144d5ffad42828",
            "dsf1:58c46916ab0bc992999b54c20af8aa89e0e10f6f0b606c3831a071226ca46cec",
        },
    }
    for fixture_path in FIXTURES:
        doc = json.loads(fixture_path.read_text(encoding="utf-8"))
        findings = doc["findings"]
        evaluation = evaluate_focus(findings)
        # Partition invariant: every finding is in focus_items or excluded exactly once.
        in_indices = {d.index for d in evaluation.focus_items}
        ex_indices = {d.index for d in evaluation.excluded}
        assert in_indices.isdisjoint(ex_indices)
        assert in_indices | ex_indices == set(range(len(findings)))
        assert all(d.reason in EXCLUSION_REASONS for d in evaluation.excluded)
        # Part 0 reproduction: exact match with today's prioritized set.
        name = fixture_path.parent.name
        candidate_ids = {d.finding["id"] for d in evaluation.candidates}
        assert candidate_ids == expected_prioritized[name], name


def test_order_is_stable_across_shuffles_and_intelligence_moves_finding_up():
    plain = _finding(
        "dsf1:" + "1" * 64,
        rule="CVE-2026-0001",
        severity="high",
        grade="moderate",
        reach="likely",
        insights="Endpoint-Reachable",
    )
    with_kev = _finding(
        "dsf1:" + "2" * 64,
        rule="CVE-2026-0002",
        severity="high",
        grade="moderate",
        reach="likely",
        insights="Endpoint-Reachable",
        properties=[{"name": "depscan:intel:kev", "value": "true"}],
    )
    with_epss = _finding(
        "dsf1:" + "3" * 64,
        rule="CVE-2026-0003",
        severity="high",
        grade="moderate",
        reach="likely",
        insights="Endpoint-Reachable",
        properties=[{"name": "depscan:intel:epss", "value": "0.91"}],
    )
    base = [plain, with_kev, with_epss]
    axes_before = [copy.deepcopy(f["exploitability"]) for f in base]
    first = evaluate_focus(base)
    ids_first = [d.finding["id"] for d in first.focus_items]
    # Among findings that tie on row, grade and severity, KEV and then a
    # high EPSS score move a finding up; grade and axes stay untouched.
    assert ids_first == [with_kev["id"], with_epss["id"], plain["id"]]
    assert first.focus_items[0].moved_by_intelligence == "kev"
    assert first.focus_items[1].moved_by_intelligence == "epss:0.91"
    assert first.focus_items[2].moved_by_intelligence is None
    assert [f["exploitability"] for f in base] == axes_before

    rng = random.Random(42)
    for _ in range(5):
        shuffled = list(base)
        rng.shuffle(shuffled)
        again = evaluate_focus(shuffled)
        assert [d.finding["id"] for d in again.focus_items] == ids_first


def test_intelligence_never_moves_a_finding_above_a_higher_grade_or_severity():
    # One row (endpoint-reached-high) holds all three. The critical-grade
    # finding without intelligence stays first: intelligence only breaks
    # ties that remain after the grade and the severity.
    critical = _finding(
        "dsf1:" + "1" * 64,
        rule="CVE-2026-0001",
        severity="critical",
        grade="critical",
        reach="likely",
        insights="Endpoint-Reachable",
    )
    low_with_kev = _finding(
        "dsf1:" + "2" * 64,
        rule="CVE-2026-0002",
        severity="critical",
        grade="low",
        reach="likely",
        insights="Endpoint-Reachable",
        properties=[{"name": "depscan:intel:kev", "value": "true"}],
    )
    high_with_epss = _finding(
        "dsf1:" + "3" * 64,
        rule="CVE-2026-0003",
        severity="high",
        grade="critical",
        reach="likely",
        insights="Endpoint-Reachable",
        properties=[{"name": "depscan:intel:epss", "value": "0.95"}],
    )
    evaluation = evaluate_focus([low_with_kev, high_with_epss, critical])
    assert {d.rule for d in evaluation.focus_items} == {"endpoint-reached-high"}
    assert [d.finding["id"] for d in evaluation.focus_items] == [
        critical["id"],
        high_with_epss["id"],
        low_with_kev["id"],
    ]


def test_an_epss_score_below_the_threshold_moves_nothing():
    plain = _finding(
        "dsf1:" + "1" * 64, rule="CVE-2026-0001", reach="likely", insights="Endpoint-Reachable"
    )
    low_epss = _finding(
        "dsf1:" + "2" * 64,
        rule="CVE-2026-0002",
        reach="likely",
        insights="Endpoint-Reachable",
        properties=[{"name": "depscan:intel:epss", "value": "0.001"}],
    )
    evaluation = evaluate_focus([low_epss, plain])
    # The tie falls to rank_key (rule, then id), as if neither had a score.
    assert [d.finding["id"] for d in evaluation.focus_items] == [plain["id"], low_epss["id"]]
    assert evaluation.focus_items[1].moved_by_intelligence is None


# --- the prioritization before the focus rules, and the VDR path ---------------------


def _old_and_new(monkeypatch, *, src, purl="pkg:npm/demo@1.0.0", **sets):
    """Run the matching analysis on one advisory and return the
    ``depscan:prioritized`` value it computed the old way, the value the
    VDR path sets, and the value the findings path sets."""
    from types import SimpleNamespace

    from analysis_lib import prioritize
    from analysis_lib.findings.focus_rules import annotate_vdr_prioritized
    from analysis_lib.findings.build import finding_from_entry as finding_from_vdr

    def fake_cve_to_vdr(cve_record, vid):
        rating = {"method": "CVSSv31", "score": 5.0, "severity": cve_record.get("sev", "medium")}
        return (
            {},
            [],
            [],
            [],
            "",
            "",
            rating,
            [],
            cve_record.get("pocs", []),
            cve_record.get("exploits", []),
            cve_record.get("vendors", []),
            "",
        )

    monkeypatch.setattr(prioritize, "cve_to_vdr", fake_cve_to_vdr)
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
    _, vdict, _, _ = prioritize.analyze_cve_vuln(
        {
            "cve_id": "CVE-2024-0001",
            "matched_by": purl,
            "matching_vers": "",
            "purl_prefix": purl.split("@")[0],
            "source_data": src,
        },
        reached_purls=sets.get("reached", {}),
        direct_purls=sets.get("direct", {}),
        reached_services={},
        endpoint_reached_purls=sets.get("endpoint", {}),
        optional_pkgs=[],
        required_pkgs=sets.get("required", []),
        prebuild_purls={},
        build_purls={},
        postbuild_purls=sets.get("postbuild", {}),
        purl_identities={},
        bom_dependency_tree=[],
        counts=counts,
    )
    vdict.pop("p_rich_tree", None)
    props = {p["name"]: p["value"] for p in vdict["properties"]}
    old = props.get("depscan:prioritized")
    finding = finding_from_vdr(vdict, purl, producer_version="").to_dict()
    findings_new = "true" if evaluate_focus([copy.deepcopy(finding)]).candidates else "false"
    vdr = copy.deepcopy(vdict)
    # The VDR property is set from the rules evaluated on the findings the
    # analysis built, so the two paths read the same documents.
    annotate_vdr_prioritized([vdr], findings=[finding])
    vdr_new = {p["name"]: p["value"] for p in vdr["properties"]}.get("depscan:prioritized")
    return old, vdr_new, findings_new


_DEMO = "pkg:npm/demo@1.0.0"
_OTHER = "pkg:npm/other@1"


@pytest.mark.parametrize(
    ("name", "src", "sets"),
    [
        # A: a required package (the "Direct dependency" insight) that the
        # usage slices do not name, in a scan with usage data elsewhere.
        ("A", {"exploits": ["x"]}, {"direct": {_OTHER: 1}, "required": [_DEMO]}),
        ("B", {"exploits": ["x"]}, {}),
        # C: usage data only through another reached package.
        ("C", {"exploits": ["x"]}, {"reached": {_OTHER: 1}}),
        # D: only endpoint-reached packages elsewhere; the old switch did not
        # count them as usage data.
        ("D", {"exploits": ["x"]}, {"endpoint": {_OTHER: 1}}),
        ("E", {"exploits": ["x"]}, {"endpoint": {_DEMO: 1}, "reached": {_OTHER: 1}}),
        ("I", {"sev": "critical"}, {"postbuild": {_DEMO: 1}, "direct": {_DEMO: 1}}),
        ("J", {"sev": "high", "vendors": ["v"]}, {"endpoint": {_DEMO: 1}}),
        # K: endpoint reached and high, but the advisory links no vendor, so
        # the analysis writes no Endpoint-Reachable insight and neither the
        # old code nor endpoint-reached-high prioritizes it.
        ("K", {"sev": "high"}, {"endpoint": {_DEMO: 1}}),
    ],
)
def test_vdr_and_findings_agree_with_the_old_prioritization(monkeypatch, name, src, sets):
    old, vdr_new, findings_new = _old_and_new(monkeypatch, src=src, **sets)
    assert (name, vdr_new) == (name, findings_new)
    assert (name, findings_new) == (name, old)


def test_usage_facts_are_recorded_only_when_measured(monkeypatch):
    from analysis_lib.prioritize import usage_fact_properties

    none = usage_fact_properties(
        _DEMO, [], reached_purls={}, direct_purls={}, endpoint_reached_purls={}, postbuild_purls={}
    )
    assert none == [{"name": "depscan:usage_data", "value": "false"}]
    some = {
        p["name"]: p["value"]
        for p in usage_fact_properties(
            _DEMO,
            ["Endpoint-Reachable"],
            reached_purls={_OTHER: 1},
            direct_purls={},
            endpoint_reached_purls={_DEMO: 1},
            postbuild_purls={_OTHER: 1},
        )
    }
    assert some == {
        "depscan:usage_data": "true",
        "depscan:direct": "false",
        "depscan:endpoint_reached": "true",
        "depscan:deployed": "false",
    }


def test_a_use_that_may_have_been_missed_leaves_direct_unanswered():
    """An analyzer that could not see every use of a package has no answer
    for it. A use that was recorded stands."""
    from analysis_lib.prioritize import usage_fact_properties

    def direct(purl, direct_purls):
        facts = usage_fact_properties(
            purl,
            [],
            reached_purls={_OTHER: 1},
            direct_purls=direct_purls,
            endpoint_reached_purls={},
            postbuild_purls={},
            usage_not_assessed={_DEMO: "the libraries were not installed"},
        )
        return {fact["name"]: fact["value"] for fact in facts}.get("depscan:direct")

    assert direct(_DEMO, {}) is None
    assert direct(_DEMO, {_DEMO: 1}) == "true"
    assert direct(_OTHER, {}) == "false"


def test_usage_data_has_one_definition():
    from analysis_lib.findings.decisions import scan_has_usage_data

    # A reach axis alone is not usage data: the switch is whether the usage
    # analysis produced reached or directly used packages.
    graded_only = _finding(reach="likely")
    assert scan_has_usage_data([graded_only]) is False
    recorded = _finding(properties=[{"name": "depscan:usage_data", "value": "true"}])
    assert scan_has_usage_data([graded_only, recorded]) is True
    recorded_false = _finding(
        properties=[{"name": "depscan:usage_data", "value": "false"}],
        insights="Used in 2 locations",
    )
    assert scan_has_usage_data([recorded_false]) is False
    # A finding written before the property existed answers from the insights
    # only usage data produces; the required-scope "Direct dependency" is not one.
    assert scan_has_usage_data([_finding(insights="Used in 2 locations")]) is True
    assert scan_has_usage_data([_finding(insights="Direct dependency")]) is False


# --- facts the scan did not measure ----------------------------------------------------


def test_unmeasured_facts_match_neither_value():
    from analysis_lib.findings.decisions import finding_matches_selectors

    unmeasured = _finding(insights="Direct dependency")
    for key in ("deployed", "direct", "endpoint_reached"):
        assert not finding_matches_selectors(unmeasured, {key: False}), key
        assert not finding_matches_selectors(unmeasured, {key: True}), key
    measured = _finding(
        properties=[
            {"name": "depscan:deployed", "value": "false"},
            {"name": "depscan:direct", "value": "false"},
            {"name": "depscan:endpoint_reached", "value": "false"},
        ]
    )
    for key in ("deployed", "direct", "endpoint_reached"):
        assert finding_matches_selectors(measured, {key: False}), key


def test_rows_on_unassessed_facts_are_recorded_not_assessed(tmp_path):
    custom = tmp_path / "focus.yaml"
    custom.write_text(
        "rules:\n"
        "  - id: new-high\n"
        "    match: {new: true, severity: high}\n"
        "    action: include\n"
        "  - id: not-deployed\n"
        "    match: {deployed: false, category: vulnerability}\n"
        "    action: exclude\n"
        "    reason: unreachable\n"
        "  - id: no-matching-rule\n"
        "    action: exclude\n"
        "    reason: no-matching-rule\n",
        encoding="utf-8",
    )
    rules = load_focus_rules(str(custom))
    findings = [_finding("dsf1:" + "1" * 64), _finding("dsf1:" + "2" * 64, severity="low")]
    evaluation = evaluate_focus(findings, rules)
    assert all(d.rule == "no-matching-rule" for d in evaluation.excluded)
    assert evaluation.rows_not_assessed == [
        {
            "rule": "new-high",
            "selector": "new",
            "findings": 1,
            "reason": "the scan ran without a baseline, so no finding is new or existing",
        },
        {
            "rule": "not-deployed",
            "selector": "deployed",
            "findings": 2,
            "reason": "the scan read no post-build BOM for these findings",
        },
    ]


# --- the loader -------------------------------------------------------------------------


def test_loader_runs_the_selector_checks_on_each_row(tmp_path):
    custom = tmp_path / "focus.yaml"
    custom.write_text(
        "rules:\n"
        "  - id: a\n"
        "    action: include\n"
        "    match: {purl: 'pkg:npm/tar', version_range: 'not a range!!'}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="not a vers range"):
        load_focus_rules(str(custom))


@pytest.mark.parametrize(
    "row",
    [
        "  - id: no-matching-rule\n    action: include\n    match: {category: vulnerability}\n",
        "  - id: no-matching-rule\n    action: exclude\n    reason: unreachable\n",
        "  - id: no-matching-rule\n    action: exclude\n    reason: no-matching-rule\n"
        "    match: {severity: low}\n",
    ],
)
def test_no_matching_rule_id_is_reserved_for_the_catch_all(tmp_path, row):
    custom = tmp_path / "focus.yaml"
    custom.write_text("rules:\n" + row, encoding="utf-8")
    with pytest.raises(ValueError, match="reserved"):
        load_focus_rules(str(custom))


# --- supply-chain audit mode and fixable ----------------------------------------------


def _reached(number, **kwargs):
    values: dict[str, Any] = {"reach": "likely", "fix": ["2.0.0"], **kwargs}
    return _finding(
        f"dsf1:{number:064x}",
        rule=f"CVE-2026-{number:04d}",
        severity="high",
        **values,
    )


def test_a_high_reached_finding_with_a_fix_is_in_focus_after_the_critical_ones():
    order = [row.id for row in load_focus_rules().rows]
    assert order.index("high-reached-fixable") == order.index("critical-fixable") + 1
    assert evaluate_focus([_reached(1)]).by_index[0].rule == "high-reached-fixable"
    for other in (
        _reached(1, reach="unknown"),
        _reached(1, reach="not_assessed"),
        _reached(1, fix=[]),
        {**_reached(1), "severity": "medium"},
    ):
        assert not evaluate_focus([other]).candidates


def test_critical_findings_of_one_upgrade_leave_room_for_a_reached_one():
    deployed = [{"name": "depscan:deployed", "value": "true"}]
    critical = [
        {**_reached(n, reach="not_assessed", properties=deployed), "severity": "critical"}
        for n in range(1, 13)
    ]
    findings = [*critical, _reached(20)]
    evaluation = evaluate_focus(
        findings, upgrades=lambda: {**dict.fromkeys(range(12), "a"), 12: "b"}
    )
    assert [d.rule for d in evaluation.focus_items] == [
        "deployed-critical",
        "high-reached-fixable",
    ]
    assert len(evaluation.focus_items[0].stands_for) == 11


def test_the_findings_of_one_upgrade_share_a_place():
    findings = [_reached(n) for n in range(1, 31)]
    asked = []

    def upgrades():
        asked.append(1)
        # The last two findings have no upgrade in common with the others.
        return {n: "a" if n % 2 else "b" for n in range(28)}

    evaluation = evaluate_focus(findings, limit=5, upgrades=upgrades)
    assert asked == [1]
    assert [len(d.stands_for) for d in evaluation.focus_items] == [13, 13, 0, 0]
    assert [d.position for d in evaluation.focus_items] == [1, 2, 3, 4]
    assert len(evaluation.candidates) == 30
    shared = [d for d in evaluation.excluded if d.reason == "same-upgrade"]
    assert len(shared) == 26 and all(d.candidate and d.position is None for d in shared)
    assert shared[0].represented_by is evaluation.focus_items[0].finding
    assert shared[0].candidate_position == 1


def test_a_shared_place_past_the_limit_is_below_the_cap():
    malware = [
        _finding(f"dsf1:{n:064x}", category="malware", rule=f"MAL-2026-{n:04d}")
        for n in range(1, 6)
    ]
    findings = [*malware, _reached(8), _reached(9)]
    evaluation = evaluate_focus(findings, limit=5, upgrades=lambda: {5: "a", 6: "a"})
    assert {d.reason for d in evaluation.excluded} == {"below-cap"}
    assert {d.candidate_position for d in evaluation.excluded} == {6}


def test_the_other_rows_keep_one_place_for_each_finding():
    findings = [
        _finding(f"dsf1:{n:064x}", severity="critical", fix=["2.0.0"]) for n in range(1, 5)
    ]
    evaluation = evaluate_focus(findings, upgrades=lambda: pytest.fail("not needed"))
    assert {d.rule for d in evaluation.focus_items} == {"critical-fixable"}
    assert len(evaluation.focus_items) == 4
    # Not even when another row shares places for the same upgrade.
    findings += [_reached(8), _reached(9)]
    evaluation = evaluate_focus(findings, upgrades=lambda: dict.fromkeys(range(6), "a"))
    assert [len(d.stands_for) for d in evaluation.focus_items] == [0, 0, 0, 0, 1]


def test_only_an_include_row_shares_places(tmp_path):
    custom = tmp_path / "focus.yaml"
    custom.write_text(
        "rules:\n  - id: a\n    action: exclude\n    reason: no-matching-rule\n"
        "    one_place_per: upgrade\n",
        encoding="utf-8",
    )
    with pytest.raises(SchemaValidationError):
        load_focus_rules(str(custom))


def test_supply_chain_rows_take_only_direct_audit_mode():
    predictive = _finding(
        category="supply-chain",
        rule="CI-001",
        severity="high",
        confidence="high",
        grade=None,
        properties=[{"name": "cdx-audit:auditMode", "value": "predictive"}],
    )
    decision = evaluate_focus([predictive]).by_index[0]
    assert (decision.rule, decision.reason) == ("no-matching-rule", "no-matching-rule")


def test_critical_fixable_row_comes_before_supply_chain_rows():
    rows = [row.id for row in load_focus_rules().rows]
    assert rows.index("high-grade-vulnerability") < rows.index("critical-fixable")
    assert rows.index("critical-fixable") < rows.index("supply-chain-critical")
    unfixed = _finding(severity="critical", grade="low", reach="unknown")
    assert evaluate_focus([unfixed]).by_index[0].rule == "no-matching-rule"


def test_a_focus_rules_row_cannot_select_on_focus(tmp_path):
    custom = tmp_path / "focus.yaml"
    custom.write_text(
        "rules:\n  - id: a\n    action: include\n    match: {focus: in}\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="query-only selector"):
        load_focus_rules(str(custom))
