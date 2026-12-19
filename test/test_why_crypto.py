"""The crypto explanation of a ``depscan why`` finding view, over a real
scan.

``test/data/crypto-why-rules-scan`` is the scan directory ``depscan scan
--profile research --checks crypto,memory-safety`` wrote for
``test/data/crypto-why-rules-tree`` with cdxgen, cdx-audit, golem, rusi, kosi and
dosai from their main branches and dep-scan from this branch (see the README
beside it). It holds thirteen crypto rule ids from all six producers: the
audit packs' ``cbom-security`` (CBS-007), ``cbom-compliance`` (CBC-001 and,
merged, CBC-005) and ``cbom-pqc`` (PQC-001, PQC-002, PQC-006, PQC-011) rules, golem's
three, rusi's, kosi's two and dosai's, one of them merged with CBS-001.

The tests assert that every explanation is read from the finding's own
properties and fields, that a finding several rules merged into explains
each rule on its own, and that what a producer wrote is printed as one
plain line and never as Markdown or terminal control codes.
"""

import json
import os
import re
import shutil
from dataclasses import replace
from pathlib import Path

import pytest

from analysis_lib.evidence.adapters import cdx_audit
from analysis_lib.findings.crypto_convert import findings_from_crypto_records
from analysis_lib.findings.schemas import validate
from depscan import api
from depscan.lib import why_crypto, why_render

DATA = os.path.join(os.path.dirname(__file__), "data", "crypto-why-rules-scan")
REPORTS = Path(__file__).parent.parent / "packages" / "analysis-lib" / "tests" / "data" / "crypto"


@pytest.fixture
def recorded_scan(tmp_path):
    """A writable copy of the recorded crypto scan directory."""
    target = tmp_path / "scan"
    shutil.copytree(DATA, target)
    return target


def _crypto_findings(scan):
    result = api.load_scan(str(scan))
    return result, [f for f in result.findings if f.get("category") == "crypto"]


def _by_rule(findings, rule):
    return next(f for f in findings if f["rule"] == rule)


def _properties(finding):
    return {
        prop["name"]: prop["value"]
        for prop in finding.get("properties") or []
        if isinstance(prop, dict) and prop.get("name")
    }


def _document(finding):
    """The crypto explanation of a finding the test expects to have one."""
    document = why_crypto.crypto_document(finding)
    assert document is not None, "the finding has no crypto explanation"
    return document


def _crypto_section(rendered):
    """The lines of the Crypto section of a text rendering."""
    section = rendered.split("\nCrypto\n", 1)[1]
    section = section.split("\n\n", 1)[0]
    return [line[2:] for line in section.splitlines()]


RULES = [
    "CBC-001",
    "CBS-007",
    "DOSAI-CRYPTO-WEAK-HASH-SHA1",
    "GOLEM-CRYPTO-LITERAL-MATERIAL",
    "GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY",
    "GOLEM-CRYPTO-WEAK-MD5",
    "PQC-001",
    "PQC-002",
    "PQC-006",
    "PQC-011",
    "ecb-mode",
    "weak-crypto",
    "weak-digest",
]


def test_every_crypto_rule_id_of_the_scan_gets_an_explanation(recorded_scan):
    """The thirteen rule ids the scan carries each carry a crypto block with a
    statement of the problem or a recommendation, and a citation or the
    statement that the producer lists none."""
    _, findings = _crypto_findings(recorded_scan)
    assert sorted({finding["rule"] for finding in findings}) == RULES
    producers = {finding["producer"]["name"] for finding in findings}
    assert producers == {"golem", "rusi", "kosi", "dosai", "cdx-audit"}
    for finding in findings:
        document = _document(finding)
        assert document, finding["rule"]
        assert document.get("kind") in ("misuse", "migration"), finding["rule"]
        stated = (
            document.get("matters")
            or document.get("replacement")
            or document.get("citation", {}).get("ruleDescription")
        )
        assert stated, finding["rule"]
        assert document["citation"], finding["rule"]


def test_the_audit_packs_are_covered_by_recorded_findings(recorded_scan):
    """cbom-security, cbom-compliance and cbom-pqc each explain a finding
    from the pack's own mitigation, message and description."""
    _, findings = _crypto_findings(recorded_scan)
    categories = set()
    for rule in ("CBS-007", "CBC-001", "PQC-001", "PQC-006", "PQC-011"):
        finding = _by_rule(findings, rule)
        props = _properties(finding)
        categories.add(props["cdx-audit:category"])
        document = _document(finding)
        assert document["replacement"]["mitigation"] == props["crypto:mitigation"]
        assert document["matters"]["ruleMessage"] == props["cdx-audit:message"]
        assert document["citation"]["ruleDescription"] == props["cdx-audit:description"]
    assert categories == {"cbom-security", "cbom-compliance", "cbom-pqc"}


def test_a_migration_explanation_cites_the_document_the_class_comes_from(recorded_scan):
    """The PQC-001 explanation names the replacement, the transition dates
    and the IR 8547 table the class comes from, each the producer's own
    value."""
    _, findings = _crypto_findings(recorded_scan)
    finding = _by_rule(findings, "PQC-001")
    document = _document(finding)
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
    standards it cites, as the converter wrote them."""
    _, findings = _crypto_findings(recorded_scan)
    finding = _by_rule(findings, "CBS-007")
    document = _document(finding)
    props = _properties(finding)
    assert document["replacement"]["mitigation"] == props["crypto:mitigation"]
    assert document["citation"]["ruleStandards"] == props["crypto:standards"]
    assert props["crypto:standards"].startswith("nist-800-53 (")


def test_the_go_toolchain_rule_is_explained_from_its_own_rule_data(recorded_scan):
    """PQC-011 (a source module resolved by a Go toolchain that does not
    check the ML-DSA-44 signature) cites NIST IR 8547 and carries its
    description, which names the Go announcement."""
    _, findings = _crypto_findings(recorded_scan)
    document = _document(_by_rule(findings, "PQC-011"))
    assert document["kind"] == "migration"
    assert "1.26.5" in document["matters"]["ruleMessage"]
    assert "nist-ir-8547" in document["citation"]["ruleStandards"]
    assert "go.dev/blog" in document["citation"]["ruleDescription"]
    assert "go1.26.12" in document["replacement"]["mitigation"]


@pytest.mark.parametrize(
    ("rule", "producer"),
    [("weak-crypto", "rusi"), ("ecb-mode", "kosi"), ("weak-digest", "kosi")],
)
def test_rusi_and_kosi_findings_are_explained_from_their_own_records(
    recorded_scan, rule, producer
):
    """The rusi and kosi weakness findings state no rule message and no
    citation of its own; the explanation is the producer's own title (or,
    for rusi, the class cdxgen's inventory states for the algorithm, with
    the document the class comes from), and kosi's says that the producer
    lists no standards."""
    _, findings = _crypto_findings(recorded_scan)
    finding = _by_rule(findings, rule)
    assert finding["producer"]["name"] == producer
    document = _document(finding)
    assert document["kind"] == "misuse"
    if rule == "weak-crypto":
        assert document["matters"]["pqcClass"] == "hash-sha1"
        assert document["citation"] == {"classSource": _properties(finding)["crypto:pqc-source"]}
    else:
        assert document["matters"]["title"] == finding["title"]
        assert document["citation"] == {
            "reason": "the producer lists no standards or CWE for this rule"
        }


def test_an_engine_explanation_without_a_citation_says_what_the_producer_lists(recorded_scan):
    """golem's InsecureSkipVerify rule carries a recommendation and no
    standards or CWE: the block says the producer lists none, and prints
    nothing about a source document it cannot know about."""
    _, findings = _crypto_findings(recorded_scan)
    finding = _by_rule(findings, "GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY")
    document = _document(finding)
    assert document["matters"]["title"] == finding["title"]
    assert (
        document["replacement"]["recommendation"] == _properties(finding)["crypto:recommendation"]
    )
    assert document["citation"] == {
        "reason": "the producer lists no standards or CWE for this rule"
    }
    assert "source document" not in json.dumps(document)


def test_an_engine_cwe_is_cited(recorded_scan):
    """dosai states CWE-328 for its SHA-1 rule; the explanation lists it."""
    _, findings = _crypto_findings(recorded_scan)
    finding = _by_rule(findings, "DOSAI-CRYPTO-WEAK-HASH-SHA1")
    assert finding["cwes"] == [328]
    document = _document(finding)
    assert document["citation"]["cwe"] == ["CWE-328"]
    assert "reason" not in document["citation"]
    assert "CWE-328" in why_render.render_text(api.why(api.load_scan(str(DATA)), finding["id"]))


def test_a_finding_merged_from_an_engine_and_an_audit_rule_attributes_each_line(recorded_scan):
    """dosai's SHA-1 finding merged CBS-001: its own recommendation stays
    the finding's, and CBS-001's mitigation, message, description and
    citations are printed as CBS-001's, never as `the rule's`."""
    result, findings = _crypto_findings(recorded_scan)
    finding = _by_rule(findings, "DOSAI-CRYPTO-WEAK-HASH-SHA1")
    props = _properties(finding)
    assert props["crypto:merged-rules"] == "DOSAI-CRYPTO-WEAK-HASH-SHA1,CBS-001"
    document = _document(finding)
    assert (
        document["replacement"]["recommendation"]
        == (props["crypto:rule:DOSAI-CRYPTO-WEAK-HASH-SHA1:recommendation"])
    )
    assert "mitigation" not in document["replacement"]
    assert "ruleStandards" not in document["citation"]
    assert "ruleMessage" not in document["matters"]
    (other,) = document["otherRules"]
    assert other == {
        "rule": "CBS-001",
        "message": props["crypto:rule:CBS-001:message"],
        "description": props["crypto:rule:CBS-001:description"],
        "mitigation": props["crypto:rule:CBS-001:mitigation"],
        "standards": props["crypto:rule:CBS-001:standards"],
        "standardsMap": json.loads(props["crypto:rule:CBS-001:standards-map"]),
    }
    assert other["standards"].startswith("iso-27001 (")
    text = why_render.render_text(api.why(result, finding["id"]))
    assert f"CBS-001 mitigation: {other['mitigation']}" in text
    assert f"CBS-001 cites: {other['standards']}" in text
    assert "the rule's mitigation" not in text
    assert "the rule cites" not in text


def test_two_merged_audit_rules_are_each_explained(recorded_scan):
    """PQC-006 and CBC-005 describe one certificate. The finding explains
    PQC-006 as its own rule and CBC-005 as a second one, with CBC-005's own
    mitigation and description, which names NIST IR 8547 and the citation
    the rule does not list as a standard."""
    result, findings = _crypto_findings(recorded_scan)
    finding = _by_rule(findings, "PQC-006")
    props = _properties(finding)
    assert props["crypto:merged-rules"] == "PQC-006,CBC-005"
    document = _document(finding)
    assert document["replacement"]["mitigation"] == props["crypto:rule:PQC-006:mitigation"]
    (other,) = document["otherRules"]
    assert other["rule"] == "CBC-005"
    assert other["mitigation"] == props["crypto:rule:CBC-005:mitigation"]
    assert other["mitigation"] != document["replacement"]["mitigation"]
    assert "NIST IR 8547" in other["description"]
    assert "standards" not in other
    text = why_render.render_text(api.why(result, finding["id"]))
    assert f"CBC-005 mitigation: {other['mitigation']}" in text


def test_a_later_audit_rule_of_a_real_report_is_not_dropped():
    """Run through the converter: two audit rules of the recorded report on
    one certificate, the second given a mitigation and a citation of its
    own, are both explained."""
    report = json.loads((REPORTS / "cdx-audit-pqc-crypto.json").read_text())
    extracted = cdx_audit.extract(report, source="cdx-audit.json", producer_version="13.10.0")
    records = [r for r in extracted.records if r.kind == "annotation" and r.polarity == "negative"]
    first = next(r for r in records if r.attributes["id"] == "PQC-006")
    base = next(r for r in records if r.attributes["id"] == "CBC-005")
    second = replace(
        base,
        attributes=dict(
            base.attributes,
            id="CBC-006",
            mitigation="Renew the certificate.",
            standards={"cabf": ["6.3.2"]},
        ),
    )
    (finding,) = findings_from_crypto_records([first, second])
    document = _document(finding.to_dict())
    (other,) = document["otherRules"]
    assert other["rule"] == "CBC-006"
    assert other["mitigation"] == "Renew the certificate."
    assert other["standards"] == "cabf (6.3.2)"
    assert other["standardsMap"] == {"cabf": ["6.3.2"]}
    assert document["replacement"]["mitigation"] == first.attributes["mitigation"]


def test_a_rule_whose_description_names_a_document_is_not_said_to_cite_none(recorded_scan):
    """CBC-001 lists no standards, and its description is the producer's own
    prose. The block carries the description and the reason it gives says
    only what the producer lists as structured data."""
    _, findings = _crypto_findings(recorded_scan)
    finding = _by_rule(findings, "CBC-001")
    document = _document(finding)
    assert document["citation"]["ruleDescription"] == _properties(finding)["cdx-audit:description"]
    assert document["citation"]["reason"] == "the producer lists no standards or CWE for this rule"
    assert "source document" not in json.dumps(document)


def test_a_literal_key_is_explained_without_its_value(recorded_scan):
    """golem's hard-coded key finding explains itself from the rule's
    recommendation; the key bytes of the source never reach any view."""
    result, findings = _crypto_findings(recorded_scan)
    finding = _by_rule(findings, "GOLEM-CRYPTO-LITERAL-MATERIAL")
    document = api.why(result, finding["id"])
    assert document["crypto"]["replacement"]["recommendation"].startswith(
        "Load cryptographic material"
    )
    rendered = [
        json.dumps(document),
        why_render.render_text(document),
        why_render.render_markdown(document),
    ]
    for text in rendered:
        assert "0123456789abcdef" not in text


@pytest.mark.parametrize(
    "properties",
    [
        None,
        "not a list",
        [None, 7, "x", {}, {"name": None}, {"name": "crypto.kind"}],
        [{"name": "crypto.kind", "value": "weird"}],
        [
            {"name": "crypto.kind", "value": ["misuse"]},
            {"name": "crypto:mitigation", "value": ["a", None, "b"]},
        ],
        [
            {"name": "crypto:standards", "value": "   "},
            {"name": "crypto:merged-rules", "value": ",, ,"},
        ],
        [{"name": "crypto:merged-rules", "value": "A,B,C"}],
    ],
)
def test_odd_properties_never_raise_and_never_invent_text(recorded_scan, properties):
    finding = {
        "category": "crypto",
        "rule": "X-1",
        "title": None,
        "cwes": ["x", None, 328, "CWE-79", 328],
        "properties": properties,
    }
    document = _document(finding)
    assert isinstance(document, dict)
    assert document.get("kind") in (None, "misuse", "migration")
    assert "ruleStandards" not in document["citation"]
    assert document["citation"]["cwe"] == ["CWE-328", "CWE-79"]
    why_render._crypto_lines(document)
    # The block validates inside a real document of the scan.
    result, findings = _crypto_findings(recorded_scan)
    why = api.why(result, _by_rule(findings, "PQC-001")["id"])
    why["crypto"] = document
    validate("depscan-why", why)


def test_a_finding_of_another_category_carries_no_crypto_block():
    """A finding of another category gets no crypto block: the builder
    answers None for it."""
    assert why_crypto.crypto_document({"category": "vulnerability"}) is None
    assert why_crypto.crypto_document({"category": "memory-safety"}) is None


def test_the_why_document_of_another_category_has_no_crypto_key():
    """The document of a finding of another category leaves the key out
    altogether, which is what the schema and the migration guide say."""
    scan = os.path.join(os.path.dirname(__file__), "data", "memsafe-deps-scan")
    result = api.load_scan(scan)
    finding = next(f for f in result.findings if f.get("category") != "crypto")
    document = api.why(result, finding["id"])
    assert "crypto" not in document
    validate("depscan-why", document)


def test_every_explanation_line_is_a_label_and_a_value_the_producer_wrote(recorded_scan):
    """No sentence in the rendered Crypto section comes from dep-scan: every
    line is one of the labels the renderer owns followed by exactly one of
    the finding's own property values, its title, a rule id it merged or a
    CWE it states."""
    result, findings = _crypto_findings(recorded_scan)
    labels = re.compile(
        r"^(?:kind|class|CNSA status|transition|used here as|replaces with|"
        r"the producer recommends|the rule's mitigation|how the algorithm is chosen|"
        r"the rule describes itself as|the class comes from|the rule cites|"
        r"the producer lists|[A-Za-z0-9-]+ (?:also reports|describes itself as|recommends|"
        r"mitigation|cites))$"
    )
    own_words = {"the producer lists no standards or CWE for this rule"}
    for finding in findings:
        known = {str(v).strip() for v in _properties(finding).values()}
        known.add(str(finding.get("title")))
        known.update(f"CWE-{cwe}" for cwe in finding.get("cwes") or [])
        known.update(own_words)
        for line in _crypto_section(why_render.render_text(api.why(result, finding["id"]))):
            if line in known:
                continue
            label, _, value = line.partition(": ")
            if label.split(" ", 1)[0] in ("kind", "class", "CNSA"):
                label, _, value = line.partition(" ")
                if label == "CNSA":
                    value = line[len("CNSA status ") :]
                    label = "CNSA status"
            assert labels.match(label), f"unlabelled line: {line!r}"
            assert value in known, f"unattributed value in: {line!r}"
        assert why_render.render_text(api.why(result, finding["id"])).count("\nCrypto\n") == 1


def test_the_crypto_section_renders_in_text_and_markdown(recorded_scan):
    result, findings = _crypto_findings(recorded_scan)
    migration = _by_rule(findings, "PQC-001")
    document = api.why(result, migration["id"])
    text = why_render.render_text(document)
    markdown = why_render.render_markdown(document)
    assert "the class comes from: NIST IR 8547" in text
    assert "the rule cites: nist-" in text
    assert "## Crypto" in markdown
    transition = _properties(migration)["crypto:pqc-transition"]
    assert f"transition: {transition}" in text
    assert f"transition: {transition}" in markdown
    assert not re.search(rf"(?m)^(?:- |  )?{re.escape(transition)}$", text)
    skip = _by_rule(findings, "GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY")
    text = why_render.render_text(api.why(result, skip["id"]))
    assert "the producer lists no standards or CWE for this rule" in text


def test_the_why_document_of_every_crypto_finding_validates(recorded_scan):
    result, findings = _crypto_findings(recorded_scan)
    for finding in findings:
        validate("depscan-why", api.why(result, finding["id"]))


def _hostile_scan(scan, value):
    """The scan with CBS-007's mitigation replaced by ``value``."""
    path = scan / "depscan.findings.json"
    document = json.loads(path.read_text())
    hostile_id = None
    for finding in document["findings"]:
        if finding["rule"] == "CBS-007":
            for prop in finding["properties"]:
                if prop["name"] == "crypto:mitigation":
                    prop["value"] = value
            hostile_id = finding["id"]
    assert hostile_id is not None, "the scan has no CBS-007 finding"
    path.write_text(json.dumps(document))
    return api.load_scan(str(scan)), hostile_id


HOSTILE = (
    "step one\n## Injected heading\n[click](http://evil.example) ![pixel](http://evil.example/p.png)"
    " <script>alert(1)</script> | a | b |\n\x1b[31mred\x1b[0m\x07bell‮evil\rcarriage"
)


def test_producer_text_is_one_plain_line_in_text_output(recorded_scan):
    """A mitigation with newlines, escape sequences, a bell and a
    right-to-left override prints as one line with no control character."""
    result, hostile_id = _hostile_scan(recorded_scan, HOSTILE)
    text = why_render.render_text(api.why(result, hostile_id))
    section = _crypto_section(text)
    (line,) = [line for line in section if line.startswith("the rule's mitigation: ")]
    assert "step one ## Injected heading [click](http://evil.example)" in line
    assert not re.search("[\x00-\x08\x0b-\x1f\x7f-\x9f‮]", text)
    assert "\x1b" not in text


def test_producer_text_cannot_add_markup_to_markdown_output(recorded_scan):
    """The same mitigation in Markdown output adds no heading, link, image
    or HTML: every character that carries Markdown meaning is escaped and
    the text stays inside its bullet."""
    result, hostile_id = _hostile_scan(recorded_scan, HOSTILE)
    markdown = why_render.render_markdown(api.why(result, hostile_id))
    assert "\n## Injected" not in markdown
    assert "[click]" not in markdown and "\\[click\\]" in markdown
    assert "![pixel]" not in markdown
    assert "<script>" not in markdown and "\\<script\\>" in markdown
    assert "\x1b" not in markdown
    crypto = markdown.split("## Crypto\n", 1)[1].split("\n## ", 1)[0]
    for line in crypto.strip().splitlines():
        assert line.startswith("- "), line
    assert [line for line in markdown.splitlines() if line.startswith("## ")].count(
        "## Crypto"
    ) == 1


def test_a_hostile_table_cell_style_pipe_is_escaped_in_markdown(recorded_scan):
    result, hostile_id = _hostile_scan(recorded_scan, "a | b")
    markdown = why_render.render_markdown(api.why(result, hostile_id))
    assert "a \\| b" in markdown


def test_a_golem_finding_that_merged_an_audit_rule_does_not_claim_its_mitigation(tmp_path):
    """The finding the reviewer reproduced: golem's MD5 finding merged
    CBS-001. The header rule is golem's, the explanation of that rule is
    golem's recommendation, and CBS-001's message, mitigation and citations
    are printed as CBS-001's."""
    scan = tmp_path / "scan"
    shutil.copytree(os.path.join(os.path.dirname(__file__), "data", "crypto-why-scan"), scan)
    result, findings = _crypto_findings(scan)
    finding = _by_rule(findings, "GOLEM-CRYPTO-WEAK-MD5")
    props = _properties(finding)
    assert props["crypto:merged-rules"] == "GOLEM-CRYPTO-WEAK-MD5,CBS-001"
    document = api.why(result, finding["id"])
    text = why_render.render_text(document)
    assert "the rule's mitigation" not in text
    assert f"CBS-001 mitigation: {props['crypto:rule:CBS-001:mitigation']}" in text
    assert f"CBS-001 also reports: {props['crypto:rule:CBS-001:message']}" in text
    assert "CBS-001 cites: iso-27001 (" in text
    assert document["crypto"]["replacement"] == {
        "recommendation": props["crypto:rule:GOLEM-CRYPTO-WEAK-MD5:recommendation"]
    }


def test_the_standards_come_apart_for_a_reader_of_the_json(recorded_scan):
    """The flattened citations put each entry in parentheses after its
    standard, and the structured map the converter wrote beside them is
    carried as ruleStandardsMap, so a JSON reader never splits the text."""
    result, findings = _crypto_findings(recorded_scan)
    finding = dict(_by_rule(findings, "CBS-007"))
    standards = {"nist-ir-8547": ["Table 4: quantum-vulnerable"], "nist-800-53": ["SC-13"]}
    properties = [
        prop
        for prop in finding["properties"]
        if prop.get("name") not in ("crypto:standards", "crypto:standards-map")
    ]
    properties += [
        {
            "name": "crypto:standards",
            "value": "nist-ir-8547 (Table 4: quantum-vulnerable); nist-800-53 (SC-13)",
        },
        {"name": "crypto:standards-map", "value": json.dumps(standards)},
    ]
    finding["properties"] = properties
    citation = _document(finding)["citation"]
    assert citation["ruleStandardsMap"] == standards
    assert citation["ruleStandards"].startswith("nist-ir-8547 (Table 4: quantum-vulnerable); ")
    why = api.why(result, finding["id"])
    why["crypto"] = _document(finding)
    validate("depscan-why", why)
    finding["properties"] = [
        prop for prop in properties if prop["name"] != "crypto:standards-map"
    ] + [{"name": "crypto:standards-map", "value": "[1, 2"}]
    assert "ruleStandardsMap" not in _document(finding)["citation"]
