import pytest

from depscan.lib.verdict_words import (
    coverage_sentence,
    exclusion_summary,
    gate_sentence,
    verdict_sentence,
)


def _verdict(**overrides):
    verdict = {
        "total": 0,
        "candidates": 0,
        "focusCount": 0,
        "notAssessedFindings": 0,
        "notAssessedStagesTotal": 0,
        "gate": {"ran": False},
        "baseline": {"used": False},
    }
    verdict.update(overrides)
    return verdict


@pytest.mark.parametrize(
    "overrides, expected",
    [
        ({}, "No findings need your attention: the scan found none."),
        ({"total": 34}, "No findings need your attention, out of 34 found."),
        ({"total": 1, "candidates": 1, "focusCount": 1}, "1 finding needs your attention."),
        ({"total": 34, "candidates": 7, "focusCount": 7}, "7 of 34 findings need your attention."),
        (
            {"total": 1200, "candidates": 30, "focusCount": 20},
            "30 of 1,200 findings need your attention; the first 20 are listed.",
        ),
        (
            {"total": 3, "baseline": {"used": True, "new": 0, "existing": 3}},
            "No findings need your attention, out of 3 found. Nothing is new since the baseline.",
        ),
        (
            {"total": 3, "baseline": {"used": True, "new": 1, "existing": 2}},
            "No findings need your attention, out of 3 found. 1 finding is new since the baseline.",
        ),
        (
            {"total": 3, "notAssessedFindings": 2, "notAssessedStagesTotal": 1},
            "No findings need your attention, out of 3 found. 2 findings were not assessed "
            "and 1 analysis step did not run or was incomplete.",
        ),
        (
            {"notAssessedComponents": 3},
            "No findings need your attention among the components the database checked. "
            "3 components were not checked by the database.",
        ),
        (
            {"total": 2, "notAssessedComponents": 1, "notAssessedStagesTotal": 2},
            "No findings need your attention, out of 2 found. 1 component was not checked by "
            "the database and 2 analysis steps did not run or were incomplete.",
        ),
    ],
)
def test_verdict_sentence_leaves_out_zero_counts(overrides, expected):
    sentence = verdict_sentence(_verdict(**overrides))
    assert sentence == expected
    assert " 0 " not in f" {sentence} "


@pytest.mark.parametrize(
    "gate, expected",
    [
        ({"ran": False}, ""),
        ({"ran": True, "status": "pass", "exitCode": 0}, "The policy gate passed."),
        (
            {"ran": True, "status": "warn", "exitCode": 0, "warned": 2},
            "The policy gate passed with 2 warnings.",
        ),
        (
            {"ran": True, "status": "fail", "exitCode": 3, "failed": 1},
            "The policy gate failed: 1 check did not pass (exit code 3).",
        ),
        (
            {"ran": True, "status": "not-assessed", "exitCode": 4, "requireFailed": 2},
            "The policy gate failed: 2 requirements had no data to check (exit code 4).",
        ),
    ],
)
def test_gate_sentence(gate, expected):
    assert gate_sentence(gate) == expected


def test_coverage_and_exclusions_in_plain_words():
    assert coverage_sentence({"notAssessedFindings": 0, "notAssessedStagesTotal": 0}) == ""
    assert (
        coverage_sentence({"notAssessedFindings": 1, "notAssessedStagesTotal": 0})
        == "1 finding was not assessed."
    )
    assert exclusion_summary({"no-matching-rule": 27, "triaged": 3, "unreachable": 0}) == (
        "27 low priority and 3 triaged"
    )
    assert exclusion_summary({}) == ""
