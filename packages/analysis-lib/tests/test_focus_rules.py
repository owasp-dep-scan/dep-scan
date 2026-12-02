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
    assert len(rules.rows) == 18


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
            "kev-listed",
            "in",
            None,
            {
                "reach": "unknown",
                "severity": "medium",
                "properties": [{"name": "depscan:intel:kev", "value": "true"}],
            },
            True,
        ),
        (
            "high-epss-reached",
            "in",
            None,
            {
                "reach": "likely",
                "severity": "medium",
                "properties": [{"name": "depscan:intel:epss", "value": "0.82"}],
            },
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
            "supply-chain-critical",
            "in",
            None,
            {
                "category": "supply-chain",
                "rule": "CI-007",
                "severity": "critical",
                "confidence": "high",
                "grade": None,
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
            },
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
        "scan-directory": set(),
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
        severity="medium",
        grade="moderate",
        reach="likely",
        properties=[{"name": "depscan:intel:epss", "value": "0.91"}],
    )
    base = [plain, with_kev, with_epss]
    axes_before = [copy.deepcopy(f["exploitability"]) for f in base]
    first = evaluate_focus(base)
    ids_first = [d.finding["id"] for d in first.focus_items]
    # KEV moves above otherwise-identical plain finding in the same row, while
    # leaving grade and axes untouched.
    assert ids_first[0] == with_kev["id"]
    assert ids_first[1] == plain["id"]
    assert ids_first[2] == with_epss["id"]
    assert first.focus_items[0].moved_by_intelligence == "kev"
    assert first.focus_items[2].moved_by_intelligence == "epss:0.91"
    assert [f["exploitability"] for f in base] == axes_before

    rng = random.Random(42)
    for _ in range(5):
        shuffled = list(base)
        rng.shuffle(shuffled)
        again = evaluate_focus(shuffled)
        assert [d.finding["id"] for d in again.focus_items] == ids_first
