"""The crypto readiness selectors refuse values no finding could carry and
compare versions with the library's own ecosystem rules."""

import pytest

from analysis_lib.findings.decisions import (
    DecisionsError,
    finding_matches_selectors,
    parse_fail_on,
)


def _finding(properties, components=()):
    return {
        "id": "dsf1:" + "c" * 64,
        "category": "crypto",
        "rule": "PQC-009",
        "severity": "low",
        "components": list(components),
        "properties": [{"name": name, "value": value} for name, value in properties.items()],
    }


@pytest.mark.parametrize("typo", ["clasical", "Classical", "hybrid", "tls"])
def test_a_misspelled_effective_kex_is_refused_not_silently_unmatched(typo):
    with pytest.raises(DecisionsError) as raised:
        parse_fail_on(f"effective_kex={typo}")
    message = str(raised.value)
    assert "effective_kex" in message
    assert "classical" in message and "hybrid-pq" in message


@pytest.mark.parametrize("typo", ["latest", "v", "one.seventy-nine!", "1.79 x"])
def test_a_pq_ready_from_that_is_no_version_is_refused(typo):
    with pytest.raises(DecisionsError) as raised:
        parse_fail_on(f"pq_ready_from={typo}")
    assert "pq_ready_from" in str(raised.value)


def test_effective_kex_matches_the_class_for_tls_and_ssh():
    entry = parse_fail_on("effective_kex=classical")
    assert finding_matches_selectors(
        _finding({"crypto:effective-kex": "classical"}), entry.selectors
    )
    assert not finding_matches_selectors(
        _finding({"crypto:effective-kex": "hybrid-pq"}), entry.selectors
    )
    assert not finding_matches_selectors(_finding({}), entry.selectors)


@pytest.mark.parametrize(
    ("purl", "stated", "asked", "expected"),
    [
        ("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1", "1.79", "1.79", True),
        ("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1", "1.79", "1.79.0", True),
        ("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1", "1.79", "1.80", False),
        ("pkg:golang/stdlib@v1.22.0", "1.24", "1.24.0", True),
        ("pkg:pypi/cryptography@44.0.0", "48.0.0", "48.0", True),
        ("pkg:pypi/cryptography@44.0.0", "48.0.0", "48.0.1", False),
        (None, "1.79", "1.79", True),
    ],
)
def test_pq_ready_from_compares_versions_not_strings(purl, stated, asked, expected):
    entry = parse_fail_on(f"pq_ready_from={asked}")
    finding = _finding({"crypto:pq-ready-from": stated}, [purl] if purl else [])
    assert finding_matches_selectors(finding, entry.selectors) is expected
