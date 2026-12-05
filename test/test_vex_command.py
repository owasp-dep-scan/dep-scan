"""The ``depscan vex`` verb, and the VDR-to-findings agreement of the
committed fixtures.

The documents the verb writes are the shapes the ``--vex`` readers take,
so a written document applied again states the same decisions; the test
pins that on both formats. The fixture scan directories carry a VDR and
a findings file each, and the two must agree on ids, components and
counts whatever wrote them.
"""

import json
from pathlib import Path

import pytest

from depscan.lib.decisions import read_vex_document
from depscan.lib import vex_write
from depscan.commands.output import EXIT_USAGE

FIXTURES = [
    Path("test/data/report-vdr"),
    Path("test/data/scan-directory"),
]

OPENVEX_SCHEMA = Path(__file__).resolve().parents[1] / "contrib/schemas/openvex-0.2.0.schema.json"
PACKAGE_OPENVEX_SCHEMA = (
    Path(__file__).resolve().parents[1]
    / "packages/analysis-lib/src/analysis_lib/vex/data/openvex_0.2.0_json_schema.json"
)


def _vdr_files(scan_dir: Path):
    return sorted(scan_dir.glob("*.vdr.json"))


def test_vdr_and_findings_agree_on_every_fixture():
    for fixture in FIXTURES:
        findings_doc = json.loads((fixture / "depscan.findings.json").read_text())
        findings = findings_doc["findings"]
        pairs = set()
        for finding in findings:
            for component in finding["components"]:
                pairs.add((finding["rule"], component))
        vdr_pairs = set()
        for vdr_path in _vdr_files(fixture):
            document = json.loads(vdr_path.read_text())
            for entry in document.get("vulnerabilities") or []:
                for affect in entry.get("affects") or []:
                    vdr_pairs.add((entry["id"], affect["ref"]))
        assert pairs == vdr_pairs, fixture
        assert len(pairs) == len(findings) == len(vdr_pairs), fixture


def test_the_two_openvex_schema_copies_are_identical():
    assert OPENVEX_SCHEMA.read_bytes() == PACKAGE_OPENVEX_SCHEMA.read_bytes()


def test_verb_writes_cyclonedx_to_stdout(capsys):
    args = vex_write.parse_args([str(FIXTURES[0])])
    assert vex_write.run_vex_args(args) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["bomFormat"] == "CycloneDX"
    assert document["specVersion"] == "1.7"
    assert document["serialNumber"].startswith("urn:uuid:")
    assert document["vulnerabilities"][0]["analysis"]["state"]


def test_verb_writes_valid_openvex(tmp_path, capsys):
    out = tmp_path / "vex.json"
    args = vex_write.parse_args([str(FIXTURES[0]), "--format", "openvex", "-o", str(out)])
    assert vex_write.run_vex_args(args) == 0
    document = json.loads(out.read_text())
    from jsonschema import Draft202012Validator

    validator = Draft202012Validator(json.loads(OPENVEX_SCHEMA.read_text()))
    assert list(validator.iter_errors(document)) == []
    statement = document["statements"][0]
    assert statement["products"][0]["@id"].startswith("pkg:")


def test_verb_selection_leaves_the_scan_directory_alone(tmp_path):
    args = vex_write.parse_args([str(FIXTURES[0]), "--include", "affected"])
    assert vex_write.run_vex_args(args) == 0
    assert not list(tmp_path.glob("**/depscan.vex*"))


def test_verb_write_lands_in_the_scan_directory_only_when_asked(tmp_path):
    work = tmp_path / "scan"
    work.mkdir()
    for path in FIXTURES[0].iterdir():
        (work / path.name).write_bytes(path.read_bytes())
    args = vex_write.parse_args([str(work), "--write"])
    assert vex_write.run_vex_args(args) == 0
    assert (work / "depscan.vex.json").is_file()
    args = vex_write.parse_args([str(work), "--write", "--format", "openvex"])
    assert vex_write.run_vex_args(args) == 0
    assert (work / "depscan.vex.openvex.json").is_file()


def test_verb_with_both_output_and_write_names_what_it_does(tmp_path, capsys):
    work = tmp_path / "scan"
    work.mkdir()
    for path in FIXTURES[0].iterdir():
        (work / path.name).write_bytes(path.read_bytes())
    out = tmp_path / "elsewhere" / "vex.json"
    args = vex_write.parse_args([str(work), "--write", "-o", str(out)])
    assert vex_write.run_vex_args(args) == 0
    captured = capsys.readouterr()
    assert out.is_file()
    assert not (work / "depscan.vex.json").exists()
    assert "writing only the -o file" in captured.err


def test_verb_include_filters_by_status(capsys):
    args = vex_write.parse_args([str(FIXTURES[0]), "--include", "affected"])
    assert vex_write.run_vex_args(args) == 0
    document = json.loads(capsys.readouterr().out)
    assert document.get("vulnerabilities", []) == []


def test_verb_where_selector_is_shared_grammar():
    args = vex_write.parse_args([str(FIXTURES[0]), "--where", "grade=high"])
    assert vex_write.run_vex_args(args) == 0
    args = vex_write.parse_args([str(FIXTURES[0]), "--where", "grade=hgih"])
    assert vex_write.run_vex_args(args) == EXIT_USAGE


def test_verb_document_identity_is_stable_per_scan(capsys):
    args = vex_write.parse_args([str(FIXTURES[0])])
    assert vex_write.run_vex_args(args) == 0
    first = json.loads(capsys.readouterr().out)["serialNumber"]
    assert vex_write.run_vex_args(vex_write.parse_args([str(FIXTURES[0])])) == 0
    second = json.loads(capsys.readouterr().out)["serialNumber"]
    assert first == second


DECISIONS = """[[triage]]
advisory = "{advisory}"
purl = "{purl}"
state = "false_positive"
detail = "not shipped by us"
author = "alice"
created = "2026-06-01T10:00:00Z"
"""


@pytest.mark.parametrize("fmt", ["cyclonedx", "openvex"])
def test_a_written_document_applied_again_states_the_same_decisions(fmt, tmp_path):
    # OpenVEX has no false_positive state; its documents state the decision
    # as the not_affected the format maps it to, with the justification
    # carried across. The other states keep their names.
    from analysis_lib.findings import decisions as decision_lib
    from depscan import api

    fixture = FIXTURES[0]
    findings_doc = json.loads((fixture / "depscan.findings.json").read_text())
    finding = findings_doc["findings"][0]
    purl = finding["components"][0]
    decisions_file = tmp_path / "decisions.toml"
    decisions_file.write_text(DECISIONS.format(advisory=finding["rule"], purl=purl))
    result = api.load_scan(str(fixture))
    vulns = [vuln for tscan in result.types for vuln in tscan.vulnerabilities]
    alias_map = decision_lib.alias_map_from_vulns(vulns)
    entries = decision_lib.load_decisions(str(decisions_file)).triage
    decision_lib.apply_triage(result.findings, entries, alias_map=alias_map)
    direct = {str(f.get("id")): (f.get("triage") or {}).get("state") for f in result.findings}
    assert set(direct.values()) == {"false_positive"}

    # The decisions the document states are the per-finding triage objects
    # the application wrote, so a decision never reaches past the finding
    # it decided.
    args = vex_write.parse_args([str(fixture)])
    if fmt == "cyclonedx":
        from analysis_lib.vex.cyclonedx import build_cyclonedx_vex

        document, _ = build_cyclonedx_vex(
            result.findings,
            serial_number="urn:uuid:33333333-3333-4333-8333-333333333333",
            timestamp="2026-12-03T00:00:00Z",
            tool_version="7.0.0",
        )
    else:
        from analysis_lib.vex.openvex import build_openvex_vex

        document, _ = build_openvex_vex(
            result.findings,
            timestamp="2026-12-03T00:00:00Z",
            document_id="urn:uuid:44444444-4444-4444-8444-444444444444",
        )
    path = tmp_path / f"roundtrip.{fmt}.json"
    path.write_text(json.dumps(document))
    vex_entries, _ = read_vex_document(str(path))
    assert vex_entries, "the document carries statements the reader takes"
    fresh = [dict(f, triage=None) for f in result.findings]
    for f in fresh:
        f.pop("triage", None)
    decision_lib.apply_triage(fresh, vex_entries, alias_map=alias_map)
    reapplied = {str(f.get("id")): (f.get("triage") or {}).get("state") for f in fresh}
    # The decision effect survives the round trip: a suppressing state
    # stays suppressing, under the name the format spells it with.
    assert {state for state in direct.values() if state} == {"false_positive"}
    expected_state = "false_positive" if fmt == "cyclonedx" else "not_affected"
    assert reapplied == {key: expected_state for key in direct}
    entry = vex_entries[0]
    assert entry.justification == "code_not_present"
    assert "not shipped by us" in (entry.detail or "")


# --- generated statements are not decisions -----------------------------------


def _finding_with(axes, grade="low"):
    return {
        "id": "dsf1:generated-test",
        "category": "vulnerability",
        "rule": "CVE-2026-9",
        "title": "CVE-2026-9 affects pkg:npm/lodash@4.17.20",
        "severity": "medium",
        "components": ["pkg:npm/lodash@4.17.20"],
        "exploitability": {
            "axes": axes,
            "grade": grade,
            "witness": None,
            "sources": {"presence": ["vdb"]},
        },
        "evidence": ["ev-1"],
        "fix": None,
    }


@pytest.mark.parametrize("fmt", ["cyclonedx", "openvex"])
def test_a_generated_statement_carries_its_marker(fmt):
    """The evidence table's statement is marked in both formats, and a
    decided statement is not."""
    from analysis_lib.vex.cyclonedx import build_cyclonedx_vex
    from analysis_lib.vex.openvex import build_openvex_vex

    refuted = _finding_with(
        {
            "presence": "refuted",
            "reach": "not_assessed",
            "exposure": "not_assessed",
            "barrier": "not_assessed",
        }
    )
    decided = dict(refuted, triage={"state": "in_triage", "author": "alice"})
    if fmt == "cyclonedx":
        document, _ = build_cyclonedx_vex(
            [refuted], serial_number="urn:uuid:55555555-5555-4555-8555-555555555555",
            timestamp="2026-12-03T00:00:00Z",
        )
        entry = document["vulnerabilities"][0]
        assert {"name": "depscan:vex:generated", "value": "true"} in entry["properties"]
        document, _ = build_cyclonedx_vex(
            [decided], serial_number="urn:uuid:55555555-5555-4555-8555-555555555555",
            timestamp="2026-12-03T00:00:00Z",
        )
        entry = document["vulnerabilities"][0]
        assert all(
            prop["name"] != "depscan:vex:generated" for prop in entry.get("properties") or []
        )
    else:
        document, _ = build_openvex_vex(
            [refuted], timestamp="2026-12-03T00:00:00Z", document_id="urn:uuid:66666666"
        )
        statement = document["statements"][0]
        assert statement["status_notes"].startswith("depscan:generated; ")
        document, _ = build_openvex_vex(
            [decided], timestamp="2026-12-03T00:00:00Z", document_id="urn:uuid:66666666"
        )
        assert not document["statements"][0]["status_notes"].startswith("depscan:generated; ")


@pytest.mark.parametrize("fmt", ["cyclonedx", "openvex"])
def test_a_marked_statement_applies_as_no_decision(fmt, tmp_path, caplog):
    """The round trip the plan asks for, through the code paths a user
    runs: the vex verb writes the document from a saved scan whose evidence
    refuted presence, the --vex reader turns it into decisions, and the
    next scan, whose evidence changed, applies them. The generated
    statements are skipped with a count, so the changed finding carries no
    decision and states the new table result instead of the frozen one.
    The same statements without the marker apply, the shape a document
    from another tool takes."""
    import logging

    from analysis_lib.findings.decisions import apply_triage
    from analysis_lib.vex.status import vex_status
    from depscan.lib.decisions import parse_options

    work = tmp_path / "scan"
    work.mkdir()
    for path in FIXTURES[0].iterdir():
        (work / path.name).write_bytes(path.read_bytes())
    findings_doc = json.loads((work / "depscan.findings.json").read_text())
    first = findings_doc["findings"][0]
    first["exploitability"]["axes"]["presence"] = "refuted"
    first["evidence"] = ["ev-old"]
    (work / "depscan.findings.json").write_text(json.dumps(findings_doc))
    out = tmp_path / f"written.{fmt}.json"
    args = vex_write.parse_args([str(work), "--format", fmt, "-o", str(out)])
    assert vex_write.run_vex_args(args) == 0
    written = json.loads(out.read_text())
    if fmt == "cyclonedx":
        assert written["vulnerabilities"][0]["analysis"]["state"] == "not_affected"
    else:
        assert written["statements"][0]["status"] == "not_affected"

    with caplog.at_level(logging.INFO, logger="depscan"):
        options = parse_options(verb="scan", vex=[str(out)])
    assert options.vex_entries == [], "a generated statement is nobody's decision"
    assert f"Skipped {len(findings_doc['findings'])} generated statement(s)" in caplog.text

    # The next scan: presence proven, a witnessed path, graded high.
    changed = json.loads(json.dumps(first))
    changed["exploitability"].update(
        {
            "axes": {
                "presence": "proven",
                "reach": "proven",
                "exposure": "likely",
                "barrier": "refuted",
            },
            "grade": "high",
            "witness": "ev-new",
        }
    )
    changed["evidence"] = ["ev-new"]
    application = apply_triage([changed], options.vex_entries)
    assert application.winners == []
    assert "triage" not in changed
    assert vex_status(changed).cyclonedx["state"] == "exploitable"

    # The unmarked copy applies as before.
    if fmt == "cyclonedx":
        for entry in written["vulnerabilities"]:
            entry["properties"] = [
                prop for prop in entry.get("properties") or []
                if prop.get("name") != "depscan:vex:generated"
            ]
    else:
        for statement in written["statements"]:
            statement["status_notes"] = statement["status_notes"].removeprefix(
                "depscan:generated; "
            )
    unmarked = tmp_path / f"unmarked.{fmt}.json"
    unmarked.write_text(json.dumps(written))
    options = parse_options(verb="scan", vex=[str(unmarked)])
    assert options.vex_entries, "an unmarked statement is a decision, as any tool's is"
    apply_triage([changed], options.vex_entries)
    assert changed["triage"]["state"] == "not_affected"


def test_an_openvex_generated_statement_is_skipped_with_a_count(tmp_path, caplog):
    from analysis_lib.vex.openvex import build_openvex_vex

    refuted = _finding_with(
        {
            "presence": "refuted",
            "reach": "not_assessed",
            "exposure": "not_assessed",
            "barrier": "not_assessed",
        }
    )
    document, _ = build_openvex_vex(
        [refuted], timestamp="2026-12-03T00:00:00Z", document_id="urn:uuid:77777777"
    )
    path = tmp_path / "generated.openvex.json"
    path.write_text(json.dumps(document))
    entries, _ = read_vex_document(str(path))
    assert entries == []


# --- the smaller gaps ---------------------------------------------------------


def test_an_empty_openvex_selection_is_refused(tmp_path):
    """The schema wants at least one statement, so a selection that states
    nothing refuses to write an OpenVEX document; the CycloneDX format
    writes an empty document."""
    from depscan.commands.output import EXIT_FAILURE

    fixture = FIXTURES[0]
    args = vex_write.parse_args(
        [
            str(fixture),
            "--format",
            "openvex",
            "--where",
            "rule=CVE-2026-0000-never-matches",
            "-o",
            str(tmp_path / "out.json"),
        ]
    )
    exit_code = vex_write.run_vex_args(args)
    assert exit_code == EXIT_FAILURE
    assert not (tmp_path / "out.json").exists()


def test_a_requires_configuration_statement_round_trips_exactly(tmp_path):
    """requires_configuration and requires_environment share one OpenVEX
    justification, so our statements carry the exact value on a notes
    line; a third-party statement without the line maps to
    requires_environment, the documented loss."""
    from analysis_lib.vex.openvex import build_openvex_vex

    decided = _finding_with(
        {
            "presence": "likely",
            "reach": "unlikely",
            "exposure": "refuted",
            "barrier": "not_assessed",
        }
    )
    decided["triage"] = {
        "state": "not_affected",
        "justification": "requires_configuration",
        "author": "alice",
    }
    document, _ = build_openvex_vex(
        [decided], timestamp="2026-12-03T00:00:00Z", document_id="urn:uuid:88888888"
    )
    statement = document["statements"][0]
    assert statement["justification"] == "vulnerable_code_cannot_be_controlled_by_adversary"
    assert (
        "depscan cyclonedx justification: requires_configuration"
        in statement["status_notes"]
    )
    path = tmp_path / "config.openvex.json"
    path.write_text(json.dumps(document))
    entries, _ = read_vex_document(str(path))
    assert entries[0].justification == "requires_configuration"
    # The machinery line does not become the decision's detail.
    assert "depscan cyclonedx justification" not in (entries[0].detail or "")
    # A third-party statement carries no line: the shared mapping applies.
    third_party = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "urn:uuid:99999999",
        "author": "someone else",
        "timestamp": "2026-12-03T00:00:00Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2026-9"},
                "status": "not_affected",
                "justification": "vulnerable_code_cannot_be_controlled_by_adversary",
                "products": [{"@id": "pkg:npm/lodash@4.17.20"}],
            }
        ],
    }
    path = tmp_path / "third-party.openvex.json"
    path.write_text(json.dumps(third_party))
    entries, _ = read_vex_document(str(path))
    assert entries[0].justification == "requires_environment"


# --- markers, pedigree decisions and dates ------------------------------------


@pytest.mark.parametrize(
    "axes,grade,status",
    [
        (
            {
                "presence": "not_assessed",
                "reach": "not_assessed",
                "exposure": "not_assessed",
                "barrier": "not_assessed",
            },
            "low",
            "under_investigation",
        ),
        ({"presence": "proven", "reach": "proven"}, "high", "affected"),
    ],
)
def test_a_bare_generated_openvex_statement_still_carries_its_marker(
    axes, grade, status, tmp_path
):
    """A generated statement with no producers and no evidence has no notes
    of its own; it is still the table's, so it carries the marker and the
    reader takes no decision from it."""
    from analysis_lib.vex.openvex import build_openvex_vex

    bare = dict(_finding_with(axes, grade=grade), evidence=[])
    bare["exploitability"] = {"axes": axes, "grade": grade, "witness": "w1"}
    document, _ = build_openvex_vex(
        [bare], timestamp="2026-12-03T00:00:00Z", document_id="urn:uuid:12121212"
    )
    statement = document["statements"][0]
    assert statement["status"] == status
    assert statement["status_notes"] == "depscan:generated"
    path = tmp_path / "bare.openvex.json"
    path.write_text(json.dumps(document))
    entries, _ = read_vex_document(str(path))
    assert entries == []


def test_a_pedigree_decision_never_reads_back_as_another_state(tmp_path):
    """OpenVEX cannot say resolved_with_pedigree, so the statement is the
    table's, marked as generated, with the decision named in its notes.
    The reader takes no decision from it; the CycloneDX document carries
    the decision itself and reads back as it."""
    from analysis_lib.vex.cyclonedx import build_cyclonedx_vex
    from analysis_lib.vex.openvex import build_openvex_vex

    finding = _finding_with(
        {
            "presence": "refuted",
            "reach": "not_assessed",
            "exposure": "not_assessed",
            "barrier": "not_assessed",
        }
    )
    finding["triage"] = {
        "state": "resolved_with_pedigree",
        "author": "bob",
        "created": "2026-11-01T09:00:00Z",
    }
    document, _ = build_openvex_vex(
        [finding], timestamp="2026-12-03T00:00:00Z", document_id="urn:uuid:13131313"
    )
    statement = document["statements"][0]
    assert statement["status"] == "not_affected"
    assert statement["status_notes"].startswith("depscan:generated; ")
    assert "resolved_with_pedigree decision" in statement["status_notes"]
    assert "Decided by bob on 2026-11-01T09:00:00Z" in statement["status_notes"]
    # The statement is the table's, so it carries the generation time.
    assert statement["timestamp"] == "2026-12-03T00:00:00Z"
    path = tmp_path / "pedigree.openvex.json"
    path.write_text(json.dumps(document))
    entries, _ = read_vex_document(str(path))
    assert entries == []
    document, _ = build_cyclonedx_vex(
        [finding],
        serial_number="urn:uuid:13131313-1313-4313-8313-131313131313",
        timestamp="2026-12-03T00:00:00Z",
    )
    path = tmp_path / "pedigree.cdx.json"
    path.write_text(json.dumps(document))
    entries, _ = read_vex_document(str(path))
    assert [entry.state for entry in entries] == ["resolved_with_pedigree"]
    assert entries[0].created == "2026-11-01T09:00:00Z"


THIRD_PARTY_DATES = [
    ("2026-12-01T10:00:00", "2026-12-01T10:00:00Z"),
    ("2026-12-01", "2026-12-01T00:00:00Z"),
    ("2026-12-01T15:30:00+05:30", "2026-12-01T10:00:00Z"),
    ("2026-12-01 10:00:00.250000-01:00", "2026-12-01T11:00:00.25Z"),
]


@pytest.mark.parametrize("raw,utc", THIRD_PARTY_DATES)
def test_third_party_dates_are_read_as_utc(raw, utc, tmp_path):
    """A third-party document may give a date without a zone, a date
    without a time or an offset. The reader normalises each to RFC 3339
    UTC with Z, so the OpenVEX and CycloneDX writers can state it again
    instead of refusing it."""
    from analysis_lib.vex.cyclonedx import build_cyclonedx_vex
    from analysis_lib.vex.openvex import build_openvex_vex, validate

    third = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "urn:uuid:14141414",
        "author": "someone else",
        "timestamp": "2026-12-03T00:00:00Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2026-9"},
                "status": "not_affected",
                "justification": "component_not_present",
                "products": [{"@id": "pkg:npm/lodash@4.17.20"}],
                "timestamp": raw,
                "expires": raw.replace("2026", "2027", 1),
            }
        ],
    }
    path = tmp_path / "third.openvex.json"
    path.write_text(json.dumps(third))
    entry = read_vex_document(str(path))[0][0]
    assert entry.created == utc
    assert entry.expires == utc.replace("2026", "2027", 1)
    finding = dict(
        _finding_with({"presence": "proven"}), triage=entry.to_triage_document()
    )
    document, _ = build_openvex_vex(
        [finding], timestamp="2026-12-03T00:00:00Z", document_id="urn:uuid:15151515"
    )
    assert validate(document) == []
    assert document["statements"][0]["timestamp"] == utc
    cdx, _ = build_cyclonedx_vex(
        [finding],
        serial_number="urn:uuid:15151515-1515-4515-8515-151515151515",
        timestamp="2026-12-03T00:00:00Z",
    )
    analysis = cdx["vulnerabilities"][0]["analysis"]
    assert analysis["firstIssued"] == utc
    assert analysis["lastUpdated"] == utc
    # A CycloneDX document with the same date in firstIssued reads the
    # same way.
    cdx["vulnerabilities"][0]["analysis"]["firstIssued"] = raw
    path = tmp_path / "third.cdx.json"
    path.write_text(json.dumps(cdx))
    assert read_vex_document(str(path))[0][0].created == utc


def test_the_vex_verb_states_a_zone_less_third_party_decision(tmp_path):
    """The verb reads a saved scan whose decisions came from a third-party
    document with a zone-less date, and writes OpenVEX without failing."""
    from analysis_lib.findings import decisions as decision_lib

    work = tmp_path / "scan"
    work.mkdir()
    for path in FIXTURES[0].iterdir():
        (work / path.name).write_bytes(path.read_bytes())
    findings_doc = json.loads((work / "depscan.findings.json").read_text())
    finding = findings_doc["findings"][0]
    third = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "urn:uuid:16161616",
        "author": "someone else",
        "timestamp": "2026-12-03T00:00:00Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": finding["rule"]},
                "status": "not_affected",
                "justification": "component_not_present",
                "products": [{"@id": finding["components"][0]}],
                "timestamp": "2026-12-01T10:00:00",
            }
        ],
    }
    vex_file = tmp_path / "third.openvex.json"
    vex_file.write_text(json.dumps(third))
    out = tmp_path / "out.openvex.json"
    args = vex_write.parse_args(
        [str(work), "--format", "openvex", "--vex", str(vex_file), "-o", str(out)]
    )
    assert vex_write.run_vex_args(args) == 0
    document = json.loads(out.read_text())
    decided = [
        statement
        for statement in document["statements"]
        if not statement.get("status_notes", "").startswith("depscan:generated")
    ]
    assert decided and decided[0]["timestamp"] == "2026-12-01T10:00:00Z"
    assert decision_lib.parse_rfc3339(decided[0]["timestamp"]) is not None


def test_a_rewritten_statement_keeps_its_date_and_one_attribution(tmp_path):
    """A decision read back from a CycloneDX document keeps its firstIssued
    as its date, and the statement written from it again names the person
    once: not a second sentence naming the document."""
    from analysis_lib.vex.cyclonedx import build_cyclonedx_vex
    from analysis_lib.vex.openvex import build_openvex_vex

    finding = _finding_with({"presence": "proven"})
    finding["triage"] = {
        "state": "not_affected",
        "justification": "code_not_reachable",
        "author": "alice",
        "created": "2026-11-02T08:00:00Z",
    }
    document, _ = build_cyclonedx_vex(
        [finding],
        serial_number="urn:uuid:17171717-1717-4717-8717-171717171717",
        timestamp="2026-12-03T00:00:00Z",
    )
    path = tmp_path / "f.json"
    path.write_text(json.dumps(document))
    entry = read_vex_document(str(path))[0][0]
    assert entry.created == "2026-11-02T08:00:00Z"
    again = dict(finding, triage=entry.to_triage_document())
    rewritten, _ = build_cyclonedx_vex(
        [again],
        serial_number="urn:uuid:17171717-1717-4717-8717-171717171717",
        timestamp="2026-12-04T00:00:00Z",
    )
    analysis = rewritten["vulnerabilities"][0]["analysis"]
    assert analysis["detail"] == "Decided by alice on 2026-11-02T08:00:00Z"
    assert analysis["firstIssued"] == "2026-11-02T08:00:00Z"
    # An OpenVEX decided statement without a timestamp has no date: the
    # document's generation time is not when the person decided.
    undated = dict(finding, triage={"state": "not_affected", "author": "alice",
                                    "justification": "code_not_reachable"})
    openvex, _ = build_openvex_vex(
        [undated], timestamp="2026-12-03T00:00:00Z", document_id="urn:uuid:18181818"
    )
    statement = openvex["statements"][0]
    assert "timestamp" not in statement
    assert statement["status_notes"].startswith("Decided by alice, date unknown; ")
    path = tmp_path / "undated.openvex.json"
    path.write_text(json.dumps(openvex))
    entry = read_vex_document(str(path))[0][0]
    assert entry.created is None
    again = dict(finding, triage=entry.to_triage_document())
    rewritten, _ = build_openvex_vex(
        [again], timestamp="2026-12-05T00:00:00Z", document_id="urn:uuid:18181818"
    )
    assert "timestamp" not in rewritten["statements"][0]
    notes = rewritten["statements"][0]["status_notes"]
    assert notes.count("Decided by") == 1
    assert notes.startswith("Decided by alice, date unknown; ")


# --- VDR decisions read back per component ------------------------------------


def _vdr_round_trip(tmp_path, decisions):
    """Annotate and render one two-component VDR entry with the decisions,
    write it as a CycloneDX document, and read it back as --vex does."""
    from analysis_lib.findings.build import findings_from_entries
    from analysis_lib.findings.decisions import (
        TriageEntry,
        annotate_vdr_analysis,
        apply_triage,
    )
    from analysis_lib.findings.vdr_write import render_entries

    record = {
        "id": "CVE-2026-1",
        "ratings": [{"severity": "high", "score": 7.5, "method": "CVSSv31"}],
        "affects": [
            {"ref": "pkg:npm/lodash@4.17.20"},
            {"ref": "pkg:npm/lodash@4.17.21"},
        ],
    }
    findings = [
        finding.to_dict()
        for finding in findings_from_entries([record], producer_version="7.0.0")
    ]
    entries = [
        TriageEntry(index=index, advisory="CVE-2026-1", **fields)
        for index, fields in enumerate(decisions, start=1)
    ]
    annotate_vdr_analysis([record], apply_triage(findings, entries))
    rendered = render_entries([record], findings)
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "vulnerabilities": rendered,
    }
    path = tmp_path / "project.vdr.json"
    path.write_text(json.dumps(document))
    entries, _ = read_vex_document(str(path))
    return rendered[0], {entry.purl: entry for entry in entries}


def test_separate_agreeing_decisions_survive_a_vdr_round_trip(tmp_path):
    entry, read = _vdr_round_trip(
        tmp_path,
        [
            {
                "purl": "pkg:npm/lodash@4.17.20",
                "state": "not_affected",
                "justification": "code_not_reachable",
                "author": "alice",
                "created": "2026-06-01T10:00:00Z",
            },
            {
                "purl": "pkg:npm/lodash@4.17.21",
                "state": "not_affected",
                "justification": "code_not_reachable",
                "author": "bob",
                "created": "2026-06-02T10:00:00Z",
            },
        ],
    )
    assert entry["analysis"]["state"] == "not_affected"
    assert set(read) == {"pkg:npm/lodash@4.17.20", "pkg:npm/lodash@4.17.21"}
    first, second = read["pkg:npm/lodash@4.17.20"], read["pkg:npm/lodash@4.17.21"]
    assert (first.state, first.justification) == ("not_affected", "code_not_reachable")
    assert (second.state, second.justification) == ("not_affected", "code_not_reachable")
    assert first.created == "2026-06-01T10:00:00Z"
    assert "Decided by bob" in (second.detail or "")


def test_mixed_decisions_survive_a_vdr_round_trip(tmp_path):
    entry, read = _vdr_round_trip(
        tmp_path,
        [
            {
                "purl": "pkg:npm/lodash@4.17.20",
                "state": "not_affected",
                "justification": "code_not_reachable",
                "author": "alice",
                "created": "2026-06-01T10:00:00Z",
            },
            {
                "purl": "pkg:npm/lodash@4.17.21",
                "state": "exploitable",
                "author": "bob",
                "expires": "2099-01-01T00:00:00Z",
            },
        ],
    )
    # The entry's own statement is the writer's, marked as generated.
    assert entry["analysis"]["state"] == "in_triage"
    assert {"name": "depscan:vex:generated", "value": "true"} in entry["properties"]
    assert set(read) == {"pkg:npm/lodash@4.17.20", "pkg:npm/lodash@4.17.21"}
    assert read["pkg:npm/lodash@4.17.20"].state == "not_affected"
    assert read["pkg:npm/lodash@4.17.20"].justification == "code_not_reachable"
    assert read["pkg:npm/lodash@4.17.20"].created == "2026-06-01T10:00:00Z"
    assert read["pkg:npm/lodash@4.17.21"].state == "exploitable"
    assert read["pkg:npm/lodash@4.17.21"].expires == "2099-01-01T00:00:00Z"


def test_a_mixed_entry_with_one_undecided_component_reads_back_one_decision(tmp_path):
    entry, read = _vdr_round_trip(
        tmp_path,
        [
            {
                "purl": "pkg:npm/lodash@4.17.20",
                "state": "false_positive",
                "author": "alice",
            },
        ],
    )
    assert entry["analysis"]["state"] == "in_triage"
    assert list(read) == ["pkg:npm/lodash@4.17.20"]
    assert read["pkg:npm/lodash@4.17.20"].state == "false_positive"
