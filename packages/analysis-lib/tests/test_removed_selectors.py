"""The selector keys v7 removed are refused with the key to use instead."""

import pytest

from analysis_lib.findings.decisions import (
    DecisionsError,
    check_selectors,
    parse_decisions_document,
    parse_fail_on,
)


@pytest.mark.parametrize("key, value", [("kev", "true"), ("epss", "0.7")])
def test_fail_on_names_the_removed_key_and_its_replacement(key, value):
    with pytest.raises(DecisionsError) as excinfo:
        parse_fail_on(f"category=vulnerability,{key}={value}")
    message = str(excinfo.value)
    assert message.startswith("--fail-on: ")
    assert f"{key} was removed in dep-scan v7" in message
    assert "known_exploits" in message


@pytest.mark.parametrize("key, value", [("kev", True), ("epss", 0.7)])
def test_keyword_selectors_name_the_removed_key(key, value):
    with pytest.raises(DecisionsError, match=f"{key} was removed in dep-scan v7"):
        check_selectors({"category": "vulnerability", key: value}, origin="gate")


@pytest.mark.parametrize("key, value", [("kev", "true"), ("epss", "0.7")])
def test_a_decisions_file_names_the_removed_key_on_its_line(key, value):
    text = f'[[expect]]\nid = "no-kev"\naction = "fail"\ncategory = "vulnerability"\n{key} = {value}\n'
    with pytest.raises(DecisionsError) as excinfo:
        parse_decisions_document(text)
    message = str(excinfo.value)
    assert f"line 5: expect/0: {key} was removed in dep-scan v7" in message
    assert "select on known_exploits instead" in message


def test_known_exploits_is_still_a_selector():
    """Positive control: the replacement the message names is accepted."""
    entry = parse_fail_on("category=vulnerability,known_exploits=true")
    assert dict(entry.selectors)["known_exploits"] is True
