"""Tests for the spelling of package names whose case does not count."""

import pytest

from analysis_lib.purls import bom_spelling, folded_purl, spelling_index

LOWER = "pkg:golang/github.com/acme/lib@v1.0.0"
UPPER = "pkg:golang/github.com/Acme/Lib@v1.0.0"


def test_the_bom_spelling_replaces_the_one_of_an_analyzer():
    index = spelling_index([LOWER])
    assert bom_spelling(UPPER + "#sub", index) == LOWER
    assert bom_spelling("pkg:golang/github.com/Acme/Lib", index) == LOWER


def test_no_other_package_takes_the_spelling():
    index = spelling_index([LOWER, "pkg:maven/com.acme/lib@1.0", "pkg:npm/JSONStream@1.0"])
    assert bom_spelling(UPPER.replace("v1.0.0", "v2.0.0"), index) is None
    assert bom_spelling("pkg:maven/com.Acme/lib@1.0", index) is None
    assert bom_spelling("pkg:npm/jsonstream@1.0", index) is None
    assert bom_spelling("text", index) is None


def test_names_that_differ_only_in_case_are_ambiguous():
    index = spelling_index([LOWER, UPPER])
    assert bom_spelling(LOWER, index) is None and bom_spelling(UPPER, index) is None


def test_two_versions_of_one_package_are_not_ambiguous():
    other = LOWER.replace("v1.0.0", "v2.0.0")
    index = spelling_index([LOWER, other])
    assert bom_spelling(UPPER, index) == LOWER
    assert bom_spelling(UPPER.replace("v1.0.0", "v2.0.0"), index) == other


@pytest.mark.parametrize(
    "typed, folded",
    [
        (UPPER.replace("v1", "V1") + "?a=b#c", LOWER.replace("v1", "V1")),
        ("pkg:golang/github.com/Acme/Lib", "pkg:golang/github.com/acme/lib"),
        ("pkg:pypi/Django@4.2RC1", "pkg:pypi/django@4.2RC1"),
        ("pkg:npm/%40Acme/Lib@1.0", "pkg:npm/@Acme/Lib@1.0"),
        ("pkg:maven/com.Acme/Lib@1.0", "pkg:maven/com.Acme/Lib@1.0"),
    ],
)
def test_a_typed_purl_is_folded_where_names_are_lower_case(typed, folded):
    assert folded_purl(typed) == folded
