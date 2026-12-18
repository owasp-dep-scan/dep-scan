"""The crypto explanation of a ``depscan why`` finding view, over a real
scan.

``test/data/crypto-why-scan`` is the scan directory ``depscan scan
--profile research --checks crypto`` wrote for ``test/data/crypto-why-tree``
with cdxgen master, golem from the plugins and dep-scan from this branch
(see the README beside it). Every crypto rule id of that scan is explained
from the properties the producers wrote: cdxgen's post-quantum facts, the
audit pack's rule mitigation and citations, and golem's recommendation. The
tests assert the block cites its source or says the producer states none,
and that no sentence in it comes from anywhere but the finding's own
properties.
"""

import json
import os
import shutil

import pytest

from depscan import api
from depscan.lib import why_crypto, why_render

DATA = os.path.join(os.path.dirname(__file__), "data", "crypto-why-scan")


@pytest.fixture
def recorded_scan(tmp_path):
    """A writable copy of the recorded crypto scan directory."""
    target = tmp_path / "scan"
    shutil.copytree(DATA, target)
    return target


def _crypto_findings(scan):
    result = api.load_scan(str(scan))
    return result, [f for f in result.findings if f.get("category") == "crypto"]


def _properties(finding):
    return {
        prop["name"]: prop["value"]
        for prop in finding.get("properties") or []
        if isinstance(prop, dict) and prop.get("name")
    }


def test_every_crypto_rule_id_of_the_scan_gets_an_explanation(recorded_scan):
    """The six rule ids the scan carries each carry a crypto block, and the
    rule set of the scan is the one the README names."""
    _, findings = _crypto_findings(recorded_scan)
    rules = sorted({finding["rule"] for finding in findings})
    assert rules == [
        "CBS-007",
        "GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY",
        "GOLEM-CRYPTO-WEAK-MD5",
        "PQC-001",
        "PQC-002",
        "PQC-006",
    ]
    for finding in findings:
        document = why_crypto.crypto_document(finding)
        assert document, finding["rule"]
        assert document.get("kind") in ("misuse", "migration"), finding["rule"]


def test_a_migration_explanation_cites_the_document_the_class_comes_from(recorded_scan):
    """The PQC-001 explanation names the replacement, the transition dates
    and the IR 8547 table the class comes from, each the producer's own
    value."""
    _, findings = _crypto_findings(recorded_scan)
    finding = next(f for f in findings if f["rule"] == "PQC-001")
    document = why_crypto.crypto_document(finding)
    assert document, finding["rule"]
    props = _properties(finding)
    assert document["kind"] == "migration"
    assert document["replacement"]["migratesTo"] == props["crypto:pqc-replacement"]
    assert document["matters"]["transition"] == props["crypto:pqc-transition"]
    assert document["citation"]["classSource"] == props["crypto:pqc-source"]
    assert "NIST IR 8547" in document["citation"]["classSource"]
    assert document["citation"]["ruleStandards"] == props["crypto:standards"]
    assert "reason" not in document["citation"]


def test_an_audit_explanation_carries_the_rule_mitigation_and_citations(recorded_scan):
    """CBS-007's explanation is the audit pack's mitigation and the
    standards it cites, verbatim."""
    _, findings = _crypto_findings(recorded_scan)
    finding = next(f for f in findings if f["rule"] == "CBS-007")
    document = why_crypto.crypto_document(finding)
    assert document, finding["rule"]
    props = _properties(finding)
    assert document["replacement"]["mitigation"] == props["crypto:mitigation"]
    assert document["citation"]["ruleStandards"] == props["crypto:standards"]
    assert "nist-800-53" in document["citation"]["ruleStandards"]


def test_an_engine_explanation_without_a_citation_says_so():
    """A producer weakness whose rule carries neither a recommendation nor
    a mitigation nor a cited document states that no source document is
    given, instead of naming one."""
    finding = {
        "id": "dsf1:test",
        "category": "crypto",
        "rule": "GOLEM-CRYPTO-TLS-LEGACY-VERSION",
        "title": "TLS legacy version negotiated.",
        "producer": {"name": "golem", "version": "4.5.0"},
        "properties": [
            {"name": "crypto.kind", "value": "misuse"},
            {"name": "crypto:algorithm", "value": "TLS"},
        ],
    }
    document = why_crypto.crypto_document(finding)
    assert document, finding["rule"]
    assert document["kind"] == "misuse"
    assert document["matters"]["title"] == "TLS legacy version negotiated."
    assert document["citation"] == {
        "reason": "the producer states no source document for this rule"
    }


def test_every_explanation_value_traces_to_a_property_of_the_finding(recorded_scan):
    """No sentence in the rendered Crypto section comes from dep-scan: the
    part of every line after the label is one of the finding's own
    property values (or its title), with one exception the plan asks for:
    the sentence that says the producer states no source document."""
    result, findings = _crypto_findings(recorded_scan)
    known = set()
    for finding in findings:
        props = _properties(finding)
        known.update(props.values())
        known.add(str(finding.get("title")))
    no_citation = "the producer states no source document for this rule"
    for finding in findings:
        document = api.why(result, finding["id"])
        rendered = why_render.render_text(document)
        section = rendered[rendered.index("Crypto") :]
        section = section[: section.index("\n\n", 1)] if "\n\n" in section else section
        for line in section.splitlines()[1:]:
            text = line.strip("| ").strip()
            if not text or text.startswith("+") or text == no_citation:
                continue
            assert any(value and value in text for value in known), f"unattributed line: {text!r}"


def test_a_finding_of_another_category_carries_no_crypto_block():
    """A finding of another category gets no crypto block: the builder
    answers None for it, and the why document then carries no key."""
    assert why_crypto.crypto_document({"category": "vulnerability"}) is None
    assert why_crypto.crypto_document({"category": "memory-safety"}) is None


def test_the_crypto_section_renders_in_text_and_markdown(recorded_scan):
    result, findings = _crypto_findings(recorded_scan)
    migration = next(f for f in findings if f["rule"] == "PQC-001")
    document = api.why(result, migration["id"])
    text = why_render.render_text(document)
    markdown = why_render.render_markdown(document)
    assert "the class comes from" in text
    assert "the rule cites" in text
    assert "Crypto" in markdown
    skip = next(f for f in findings if f["rule"] == "GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY")
    document = api.why(result, skip["id"])
    text = why_render.render_text(document)
    assert "the producer states no source document for this rule" in text


def test_the_why_document_of_every_crypto_finding_validates(recorded_scan):
    from analysis_lib.findings.schemas import validate

    result, findings = _crypto_findings(recorded_scan)
    for finding in findings:
        document = api.why(result, finding["id"])
        validate("depscan-why", document)


def test_the_recorded_findings_carry_the_explanation_properties(recorded_scan):
    """The fixture is recorded by this branch: the audit findings carry the
    mitigation and standards, and the migration findings the post-quantum
    facts, so the explanations above are read from the scan directory as
    committed."""
    _, findings = _crypto_findings(recorded_scan)
    audit = next(f for f in findings if f["rule"] == "CBS-007")
    props = _properties(audit)
    assert props.get("crypto:mitigation")
    assert props.get("crypto:standards")
    migration = next(f for f in findings if f["rule"] == "PQC-001")
    props = _properties(migration)
    assert props.get("crypto:pqc-source")
    assert props.get("crypto:pqc-replacement")
