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

    winners = {}
    application = decision_lib.apply_triage(result.findings, entries, alias_map=alias_map)
    for f, entry in application.winners:
        for component in f.get("components") or []:
            from analysis_lib.purls import comparable_purl

            winners[(str(f.get("rule") or ""), comparable_purl(str(component)))] = entry
    args = vex_write.parse_args([str(fixture)])
    if fmt == "cyclonedx":
        from analysis_lib.vex.cyclonedx import build_cyclonedx_vex

        document, _ = build_cyclonedx_vex(
            result.findings,
            decisions=winners,
            serial_number="urn:uuid:33333333-3333-4333-8333-333333333333",
            timestamp="2026-12-03T00:00:00Z",
            tool_version="7.0.0",
        )
    else:
        from analysis_lib.vex.openvex import build_openvex_vex

        document, _ = build_openvex_vex(
            result.findings,
            decisions=winners,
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
