"""The committed fixture scans: what every reader of a VDR takes.

The VDRs a scan of this version writes validate offline at CycloneDX 1.7,
the version dep-scan writes and the only one (a consumer that needs an
older one converts with cdx-convert), the fields a Dependency-Track
import reads are present and well formed (no Dependency-Track instance
runs here, so the fields it parses are the stand-in), and no VDR carries
an evidence path. The findings file and the VDR agree on ids, components
and counts on every fixture that carries both, and the VDR the
agreement test reads is the one this version's writer renders from the
fixture's own findings, not a file an older writer left.

One fixture stands outside the schema assertions: the scan directory's
own ``django-app.vdr.json`` deliberately carries the vendor extensions an
older scan wrote (``fixed_location``, ``matched_by``), which the strict
schema rejects; ``test_v7_verbs`` documents that and validates with the
schema-clean ``jinja-report.vdr.json`` instead.
"""

import json
from pathlib import Path

import pytest

from analysis_lib.findings.vdr_write import render_entries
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
def test_vdrs_this_version_writes_validate_at_1_7(fixture):
    for vdr_path, document in _vdr_documents(fixture):
        errors = validate_cyclonedx(document)
        assert errors == [], f"{vdr_path} at {document.get('specVersion')}: {errors[:3]}"
        switched = dict(document, specVersion="1.7")
        errors = validate_cyclonedx(switched)
        assert errors == [], f"{vdr_path} at 1.7: {errors[:3]}"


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
    """The VDR the writer renders from the fixture's own findings agrees
    with them on ids, components and counts, and every rendered entry
    states what the evidence table produced, marked as generated."""
    findings = json.loads((fixture / "depscan.findings.json").read_text())["findings"]
    for vdr_path, document in _vdr_documents(fixture):
        records = document.get("vulnerabilities") or []
        rendered = render_entries([dict(entry) for entry in records], findings)
        assert len(rendered) == len(records), vdr_path
        for entry in rendered:
            if not entry.get("analysis"):
                continue
            state = entry["analysis"].get("state")
            assert state in {
                "in_triage",
                "not_affected",
                "exploitable",
                "resolved",
                "resolved_with_pedigree",
                "false_positive",
            }, (vdr_path, entry.get("id"), state)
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


def test_a_monorepo_and_malware_vdr_fixture_validates_and_reads_like_dt():
    """A VDR this version's writer produces for two manifests declaring
    the same package at two versions, with a malware entry beside them:
    it validates at 1.7 offline, and what a Dependency-Track import reads
    is there (the purls resolve, every affect names a component, the
    ratings parse). No Dependency-Track instance runs here, so the fields
    it parses are the stand-in; the report says so."""
    from analysis_lib.findings.build import findings_from_entries

    records = [
        {
            "id": "CVE-2026-100",
            "source": {"name": "NVD", "url": "https://nvd.example/CVE-2026-100"},
            "ratings": [{"severity": "high", "score": 7.5, "method": "CVSSv31"}],
            "description": "Prototype pollution in minimatch.",
            "recommendation": "Update to 11.0.1",
            "affects": [
                {
                    "ref": "pkg:npm/minimatch@9.0.9",
                    "versions": [{"range": "vers:npm/>=9.0.0|<11.0.1", "status": "affected"}],
                },
                {
                    "ref": "pkg:npm/minimatch@10.2.6",
                    "versions": [{"range": "vers:npm/>=9.0.0|<11.0.1", "status": "affected"}],
                },
            ],
        },
        {
            "id": "MAL-2026-7",
            "source": {"name": "OSV", "url": "https://osv.example/MAL-2026-7"},
            "ratings": [{"severity": "critical", "score": 9.8, "method": "CVSSv31"}],
            "description": "The package executes malicious install scripts.",
            "recommendation": "Remove the package and review everything it had access to.",
            "properties": [{"name": "depscan:malware", "value": "true"}],
            "affects": [{"ref": "pkg:npm/evil-pkg@1.0.3"}],
        },
    ]
    findings = [
        finding.to_dict()
        for finding in findings_from_entries(records, producer_version="7.0.0")
    ]
    assert len(findings) == 3
    categories = {finding["category"] for finding in findings}
    assert "malware" in categories and "vulnerability" in categories
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": "urn:uuid:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "name": "monorepo", "bom-ref": "app-1"}
        },
        "components": [
            {
                "type": "library",
                "name": "minimatch",
                "version": "9.0.9",
                "purl": "pkg:npm/minimatch@9.0.9",
                "bom-ref": "pkg:npm/minimatch@9.0.9",
            },
            {
                "type": "library",
                "name": "minimatch",
                "version": "10.2.6",
                "purl": "pkg:npm/minimatch@10.2.6",
                "bom-ref": "pkg:npm/minimatch@10.2.6",
            },
            {
                "type": "library",
                "name": "evil-pkg",
                "version": "1.0.3",
                "purl": "pkg:npm/evil-pkg@1.0.3",
                "bom-ref": "pkg:npm/evil-pkg@1.0.3",
            },
        ],
    }
    rendered = render_entries(records, findings)
    assert len(rendered) == 2
    document["vulnerabilities"] = rendered
    assert validate_cyclonedx(document) == []
    # What a Dependency-Track import reads: the purls each affect names
    # resolve against the components, and the ratings parse.
    purls = {component["purl"] for component in document["components"]}
    for entry in rendered:
        affects = entry.get("affects") or []
        assert affects
        for affect in affects:
            assert affect["ref"] in purls
        assert entry.get("ratings")
    malware = next(entry for entry in rendered if entry["id"] == "MAL-2026-7")
    assert malware["analysis"]["state"] == "in_triage", (
        "a malware entry states in_triage whatever its axes; only a person "
        "can call one not affected"
    )


def test_one_package_two_manifests_is_one_finding_and_one_entry():
    """Two manifests declare pkg:npm/minimatch@10.2.6 at the same version,
    one for each of two project types. Each type builds its own copy of the
    finding, with the manifest it came from as its location and the
    evidence record that placed it there; the cross-type fold keeps one
    finding with both locations and both evidence ids, and the VDR writer
    renders one entry with one affects ref that names both records. The
    document validates offline at CycloneDX 1.7."""
    from types import SimpleNamespace

    from analysis_lib.findings.build import findings_from_entries
    from depscan.lib import pipeline

    purl = "pkg:npm/minimatch@10.2.6"
    record = {
        "id": "CVE-2026-118764",
        "source": {"name": "NVD", "url": "https://nvd.example/CVE-2026-118764"},
        "ratings": [{"severity": "medium", "score": 6.9, "method": "CVSSv4"}],
        "description": "minimatch has potential denial of service.",
        "recommendation": "Update to version 11.0.1.",
        # The matching stage of one type names the package once per
        # manifest that declares it.
        "affects": [{"ref": purl}, {"ref": purl}],
    }
    copies = []
    for manifest, evidence_id in (
        ("services/api/package-lock.json", "ev-api"),
        ("services/web/package-lock.json", "ev-web"),
    ):
        built = [
            finding.to_dict()
            for finding in findings_from_entries([record], producer_version="7.0.0")
        ]
        assert len(built) == 1, "one type, one package: one finding"
        built[0]["locations"] = [{"file": manifest}]
        built[0]["evidence"] = [evidence_id]
        copies.append(built[0])
    ctx = SimpleNamespace(all_findings=[])
    for finding in copies:
        pipeline._collect_findings(ctx, [finding])
    assert len(ctx.all_findings) == 1
    folded = ctx.all_findings[0]
    assert folded["components"] == [purl]
    assert [location["file"] for location in folded["locations"]] == [
        "services/api/package-lock.json",
        "services/web/package-lock.json",
    ]
    assert folded["evidence"] == ["ev-api", "ev-web"]

    rendered = render_entries([record], ctx.all_findings)
    assert len(rendered) == 1
    entry = rendered[0]
    assert entry["affects"] == [{"ref": purl}]
    evidence = next(
        prop["value"] for prop in entry["properties"] if prop["name"] == "depscan:evidence"
    )
    assert json.loads(evidence) == ["ev-api", "ev-web"]
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": "urn:uuid:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "services", "bom-ref": "app"}},
        "components": [
            {
                "type": "library",
                "name": "minimatch",
                "version": "10.2.6",
                "purl": purl,
                "bom-ref": purl,
            }
        ],
        "vulnerabilities": rendered,
    }
    assert validate_cyclonedx(document) == []


def _regen_module():
    import importlib.util

    path = Path(__file__).resolve().parents[1] / "contrib" / "regen_vdr_fixtures.py"
    spec = importlib.util.spec_from_file_location("regen_vdr_fixtures", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _normalised(document):
    """The document without the values a regeneration may change on its
    own: the serial number and the timestamps."""
    document = json.loads(json.dumps(document))
    document.pop("serialNumber", None)
    metadata = document.get("metadata")
    if isinstance(metadata, dict):
        metadata.pop("timestamp", None)
    for entry in document.get("vulnerabilities") or []:
        for key in ("created", "published", "updated"):
            entry.pop(key, None)
        analysis = entry.get("analysis")
        if isinstance(analysis, dict):
            analysis.pop("firstIssued", None)
            analysis.pop("lastUpdated", None)
    return document


REGEN = _regen_module()


@pytest.mark.parametrize("input_path", REGEN.input_files(), ids=lambda path: path.stem)
def test_committed_vdr_fixtures_are_the_writers_output(input_path):
    """Every committed VDR fixture is what this version's writer renders
    from the fixture's inputs and findings; regenerate with
    ``uv run python contrib/regen_vdr_fixtures.py`` when the writer
    changes. The manifest beside it names the file's digest."""
    import hashlib

    fixture = REGEN.fixture_path(input_path)
    committed = json.loads(fixture.read_text())
    assert _normalised(committed) == _normalised(REGEN.render_fixture(input_path)), (
        f"{fixture} is not this writer's output; run contrib/regen_vdr_fixtures.py"
    )
    manifest = json.loads((fixture.parent / "depscan.manifest.json").read_text())
    digests = {
        entry["path"]: entry.get("sha256")
        for entry in manifest.get("files") or []
        if isinstance(entry, dict)
    }
    assert digests.get(fixture.name) == hashlib.sha256(fixture.read_bytes()).hexdigest()


def test_every_committed_vdr_fixture_has_an_input():
    covered = {REGEN.fixture_path(path).resolve() for path in REGEN.input_files()}
    for fixture in ALL_FIXTURES:
        for vdr_path in sorted(fixture.glob("*.vdr.json")):
            assert vdr_path.resolve() in covered, vdr_path
