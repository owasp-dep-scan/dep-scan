"""The committed fixture scans: what every reader of a VDR takes.

The VDRs a scan of this version writes validate offline at both spec
versions, the fields a Dependency-Track import reads are present and
well formed (no Dependency-Track instance runs here, so the fields it
parses are the stand-in), and no VDR carries an evidence path. The
findings file and the VDR agree on ids, components and counts on every
fixture that carries both.

One fixture stands outside the schema assertions: the scan directory's
own ``django-app.vdr.json`` deliberately carries the vendor extensions an
older scan wrote (``fixed_location``, ``matched_by``), which the strict
schema rejects; ``test_v7_verbs`` documents that and validates with the
schema-clean ``jinja-report.vdr.json`` instead.
"""

import json
from pathlib import Path

import pytest

from analysis_lib.validation import validate_cyclonedx

SCHEMA_CLEAN_FIXTURES = [
    Path("test/data/report-vdr"),
    Path("test/data/jinja-report.vdr.json"),
]

ALL_FIXTURES = [
    Path("test/data/report-vdr"),
    Path("test/data/scan-directory"),
]


def _vdr_documents(fixture: Path):
    if fixture.is_file():
        yield fixture, json.loads(fixture.read_text())
        return
    for vdr_path in sorted(fixture.glob("*.vdr.json")):
        yield vdr_path, json.loads(vdr_path.read_text())


@pytest.mark.parametrize("fixture", SCHEMA_CLEAN_FIXTURES, ids=lambda path: path.name)
def test_vdrs_this_version_writes_validate_at_1_6_and_1_7(fixture):
    for vdr_path, document in _vdr_documents(fixture):
        errors = validate_cyclonedx(document)
        assert errors == [], f"{vdr_path} at {document.get('specVersion')}: {errors[:3]}"
        for spec_version in ("1.6", "1.7"):
            switched = dict(document, specVersion=spec_version)
            errors = validate_cyclonedx(switched)
            assert errors == [], f"{vdr_path} at {spec_version}: {errors[:3]}"


@pytest.mark.parametrize("fixture", ALL_FIXTURES, ids=lambda path: path.name)
def test_the_fields_a_dependency_track_import_reads(fixture):
    # Dependency-Track associates a vulnerability with components through
    # the purl each affects ref names, and reads the ratings; the entries
    # the fixtures carry are shaped for that. A document that carries its
    # components resolves every ref against them; the report fixture was
    # trimmed to the entry and carries none.
    for vdr_path, document in _vdr_documents(fixture):
        purls = {
            component.get("purl")
            for component in document.get("components") or []
            if isinstance(component, dict) and component.get("purl")
        }
        for entry in document.get("vulnerabilities") or []:
            assert entry.get("id"), vdr_path
            affects = entry.get("affects") or []
            assert affects, vdr_path
            for affect in affects:
                ref = affect["ref"]
                assert ref.startswith("pkg:"), (vdr_path, ref)
                if purls:
                    assert ref in purls, (vdr_path, ref)
            assert entry.get("ratings"), (vdr_path, entry.get("id"))


@pytest.mark.parametrize("fixture", ALL_FIXTURES, ids=lambda path: path.name)
def test_no_vdr_carries_an_evidence_path(fixture):
    for vdr_path, document in _vdr_documents(fixture):
        for entry in document.get("vulnerabilities") or []:
            for prop in entry.get("properties") or []:
                if prop.get("name") == "depscan:evidence":
                    ids = json.loads(prop["value"])
                    assert ids and all(
                        isinstance(record_id, str) and "/" not in record_id for record_id in ids
                    ), vdr_path


@pytest.mark.parametrize("fixture", ALL_FIXTURES, ids=lambda path: path.name)
def test_findings_file_agrees_with_the_vdr(fixture):
    findings = json.loads((fixture / "depscan.findings.json").read_text())["findings"]
    pairs = set()
    for finding in findings:
        for component in finding["components"]:
            pairs.add((finding["rule"], component))
    vdr_pairs = set()
    for _, document in _vdr_documents(fixture):
        for entry in document.get("vulnerabilities") or []:
            for affect in entry.get("affects") or []:
                vdr_pairs.add((entry["id"], affect["ref"]))
    assert pairs == vdr_pairs
    assert len(findings) == len(vdr_pairs)
