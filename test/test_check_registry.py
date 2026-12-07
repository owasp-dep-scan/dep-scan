"""The tables derived from the analyzer registry, and a test analyzer that
is picked up everywhere from a fixture registry.

Every table the registry replaces is checked against it here, so editing a
copy by hand fails: the check table, the profile option the registry owns,
the doctor rows, the not-assessed check list, the decisions schema's
requirement enum, the reachability and evidence producer groups, the
findings converters, the store rebuild's raw-report readers, the audit
packs and the scorer's stage map.
"""

import argparse
import json

import pytest

from analysis_lib import analyzers
from analysis_lib.analyzers import AnalyzerSpec, Registry, RunSpec

from depscan import api
from depscan.commands import checks as checks_table
from depscan.lib import doctor as doctor_lib
from depscan.lib import html_report, pipeline, scan_directory, store_rebuild, vdb_setup


def test_checks_match_the_registry():
    assert checks_table.CHECKS == checks_table.build_checks(analyzers.default())
    assert checks_table.CHECK_NAMES == ("all", *checks_table.build_checks(analyzers.default()))


def test_check_names_and_gates():
    assert checks_table.CHECKS["vulnerabilities"].capability is None, (
        "matching is never gated; the database stage owns the database's failure path"
    )
    assert checks_table.CHECKS["reachability"].capability == "reachability"
    assert checks_table.CHECKS["license"].project_type == "license"
    assert checks_table.CHECKS["supply-chain"].risk_audit is True
    assert checks_table.CHECKS["binary"].technique == "binary-analysis"


def test_the_research_profile_option_comes_from_the_registry():
    atom = analyzers.default().by_name("atom")
    assert atom is not None
    analyzer = atom.profiles["research"].analyzer
    assert analyzer == "SemanticReachability"
    assert ("reachability_analyzer", analyzer) in checks_table.PROFILES["research"].options


def test_doctor_capabilities_match_the_registry():
    rows = doctor_lib._capability_rows()
    assert [row.name for row in rows] == [
        name for name, _, _ in analyzers.capability_rows()
    ]
    assert doctor_lib.ANALYZER_CAPABILITIES == {
        spec.name: spec.capability
        for spec in analyzers.default().reachability_analyzers()
        if spec.capability
    }
    crypto = next(row for row in rows if row.name == "crypto")
    assert not crypto.implemented
    memory_safety = next(row for row in rows if row.name == "memory-safety")
    assert not memory_safety.implemented


def test_the_doctor_row_states_the_registry_caveat():
    supply_chain = next(
        row for row in doctor_lib.CAPABILITIES if row.name == "supply-chain"
    )
    assert "cbom-security" in supply_chain.description
    assert "not implemented" in supply_chain.description


def test_unassessed_capabilities_match_the_registry():
    from analysis_lib.findings import decisions as decision_lib

    assert decision_lib.UNASSESSED_CAPABILITIES == analyzers.default().unassessed_checks()


def test_the_decisions_schema_enum_matches_the_registry():
    from analysis_lib.findings.schemas import load_schema

    schema = load_schema("depscan-decisions")
    enum = schema["properties"]["require"]["items"]["properties"]["capability"]["enum"]
    assert enum == list(analyzers.default().implemented_checks())


def test_the_producer_groups_match_the_registry():
    assert analyzers.default().reachability_names() == ("atom", "rusi", "golem", "kosi", "dosai")
    assert analyzers.default().evidence_names() == ("cdxgen", "tracebom", "cdx-audit", "blint")


def test_the_store_rebuild_readers_cover_the_rebuild_specs():
    registry = analyzers.default()
    for spec in registry.specs:
        if not spec.reports.rebuild:
            assert spec.name not in store_rebuild._RAW_REPORT_READERS
            continue
        assert spec.name in store_rebuild._RAW_REPORT_READERS, spec.name


def test_the_audit_packs_match_the_registry():
    cdx_audit = analyzers.default().by_name("cdx-audit")
    assert cdx_audit is not None
    packs = cdx_audit.run.audit_packs
    assert pipeline.DIRECT_AUDIT_CATEGORIES == packs["direct"]
    assert pipeline.CONTAINER_AUDIT_CATEGORIES == (*packs["direct"], *packs["container"])
    assert pipeline.CARGO_AUDIT_CATEGORIES == packs["cargo"]


def test_the_scorer_stage_map_matches_the_registry():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "corpus_score", "contrib/corpus/score.py"
    )
    assert spec is not None and spec.loader is not None
    scorer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scorer)
    assert scorer.STAGE_CATEGORIES == scorer.stage_categories()
    assert scorer.STAGE_CATEGORIES == {
        analyzers_stage: categories
        for analyzers_stage, categories in (
            (entry.corpus.stage, entry.categories)
            for entry in analyzers.default().specs
            if entry.corpus.stage
        )
    }
    assert scorer.STAGE_CATEGORIES["binary-review"] == ("binary-hardening",)


# --- a test analyzer picked up everywhere -------------------------------------


def _probe_spec():
    from analysis_lib.analyzers import CorpusSpec, Docs, ReportSpec

    return AnalyzerSpec(
        name="probe",
        check="probe",
        capability="probe",
        issue=799,
        implemented=True,
        target_kinds=analyzers.TARGET_KINDS,
        run=RunSpec(function="probe_run"),
        reports=ReportSpec(role="raw-report", rebuild=True),
        adapter="probe",
        findings="probe_findings",
        categories=("code",),
        docs=Docs(doctor="Probe analysis."),
        corpus=CorpusSpec(stage="probe-stage"),
    )


def _read_report(bom_dir):
    """The probe report of a BOM directory, or None when there is none."""
    path = bom_dir / "probe-report.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _probe_record(document):
    """One probe evidence record for the report's purls."""
    from analysis_lib.evidence import EvidenceProducer
    from analysis_lib.evidence.adapters import build_record

    producer = EvidenceProducer(name="probe", version="1.0", report_schema_version="1")
    return build_record(
        source="probe-report.json",
        producer=producer,
        kind="usage",
        discriminator="probe-report-1",
        purls=tuple(document.get("purls") or ()),
    )


@pytest.fixture
def probe(tmp_path, monkeypatch):
    """The test analyzer: one registry entry in a fixture registry, an
    adapter that reads ``probe-report.json`` from a BOM directory, and a
    converter that turns its records into findings. The shipped registry is
    never touched."""
    registry = Registry(analyzers.default().specs + (_probe_spec(),))
    monkeypatch.setattr(analyzers, "default", lambda: registry)
    return {"registry": registry, "ran": {"adapter": 0, "rebuild": 0}}


def test_the_test_analyzer_is_picked_up_everywhere(
    probe, monkeypatch, tmp_path
):
    """One registry entry, one adapter and one converter pick the analyzer
    up in all seven places: ``--checks``, the doctor, ``[[require]]``, the
    manifest, the store rebuild, the findings file and the scorer. The
    adapter's positive control is the ran counter."""
    registry = probe["registry"]
    ran = probe["ran"]
    from analysis_lib.evidence.adapters import AdapterResult

    def probe_collector(ctx, scan):
        ran["adapter"] += 1
        from pathlib import Path

        base = scan.bom_dir or ctx.args.bom_dir or ctx.reports_dir
        document = _read_report(Path(base))
        if document is None:
            return None
        # The report joins the scan directory's analysis tree, so the
        # manifest lists it as the producer's raw report and the store
        # rebuild can read it back.
        report_dir = Path(ctx.reports_dir) / "analysis" / "probe" / scan.project_type / "root"
        report_dir.mkdir(parents=True, exist_ok=True)
        (report_dir / "probe-report.json").write_text(json.dumps(document), encoding="utf-8")
        return AdapterResult(status="completed", records=[_probe_record(document)])

    def probe_rebuild_reader(
        scan_dir, files, entry, relative, path, document, source_root, versions, reads
    ):
        ran["rebuild"] += 1
        from analysis_lib.evidence.adapters import AdapterResult as Result

        reads.append((relative, Result(status="completed", records=[_probe_record(document)])))
        return True

    def probe_findings(evidence_records):
        # One finding per probe record, built from the record itself, so a
        # finding in the file proves the converter saw the adapter's record.
        return [
            {
                "id": f"probe-{record.id}",
                "category": "code",
                "rule": "PROBE-001",
                "title": "The probe analyzer read its report",
                "severity": "info",
                "confidence": "high",
                "components": list(record.subject.purls),
            }
            for record in evidence_records or []
            if record.producer.name == "probe"
        ]

    monkeypatch.setitem(pipeline._EVIDENCE_COLLECTORS, "probe", probe_collector)
    monkeypatch.setitem(store_rebuild._RAW_REPORT_READERS, "probe", probe_rebuild_reader)
    monkeypatch.setitem(pipeline._FINDINGS_WHEN, "probe", lambda ctx: ran["adapter"] > 0)
    monkeypatch.setattr(
        analyzers,
        "_FINDINGS_CONVERTER_MODULES",
        {**analyzers._FINDINGS_CONVERTER_MODULES, "probe_findings": "test.test_check_registry"},
    )
    globals()["probe_findings"] = probe_findings

    # 1. --checks picks the check up.
    derived = checks_table.build_checks(registry)
    assert "probe" in derived
    monkeypatch.setattr(checks_table, "CHECKS", derived)
    args = argparse.Namespace(checks=["probe"], profile=None)
    resolution = checks_table.resolve(args, expand=False)
    assert "probe" in resolution.checks

    # 2. doctor lists the capability.
    rows = [row[0] for row in analyzers.capability_rows(registry)]
    assert "probe" in rows
    assert "probe" in [row.name for row in doctor_lib._capability_rows(registry)]

    # 3. [[require]] accepts the capability once the schema is generated.

    from analysis_lib.findings.schemas import schema_text

    generated = analyzers.decisions_schema_text(
        schema_text("depscan-decisions.schema.json"), registry
    )
    match = analyzers._ENUM_LINE_PATTERN.search(generated)
    assert match is not None
    block = match.group(0)
    assert '"probe"' in block.split('"enum": [', 1)[1].split(']', 1)[0]

    # 7 (checked early, before the scan): the scorer's stage map.
    import importlib.util

    scorer_spec = importlib.util.spec_from_file_location(
        "corpus_score", "contrib/corpus/score.py"
    )
    assert scorer_spec is not None and scorer_spec.loader is not None
    scorer = importlib.util.module_from_spec(scorer_spec)
    scorer_spec.loader.exec_module(scorer)
    assert "probe-stage" in scorer.stage_categories(registry)
    assert scorer.stage_categories(registry)["probe-stage"] == ("code",)

    # 4-6. a scan with the fixture registry: the manifest entry, the store
    # rebuild and the findings file.
    from depscan.lib import doctor as doctor_mod

    monkeypatch.setattr(
        vdb_setup, "resolve_scan_vdb_image", lambda args: ("oras://vdb", False, "app-only")
    )
    monkeypatch.setattr(vdb_setup, "vdb_download_needed", lambda url, d: (False, ""))
    monkeypatch.setattr(vdb_setup, "configure_vdb_readonly", lambda: None)
    monkeypatch.setattr(vdb_setup, "ensure_vdb_usable", lambda: None)
    monkeypatch.setattr(pipeline, "get_pkgs_by_scope", lambda pkg_list: {})
    monkeypatch.setattr(
        pipeline,
        "get_pkg_list",
        lambda f: ([{"purl": "pkg:pypi/requests@2.32.1", "name": "requests"}], []),
    )
    monkeypatch.setattr(html_report, "render_documents", lambda *a, **k: None)
    monkeypatch.setattr(pipeline.console, "save_text", lambda *a, **k: None)

    class StubVdrResult:
        success = True
        prioritized_pkg_vuln_trees = {}
        exploitability = None
        findings = []

        def __init__(self, pkg_vulnerabilities):
            self.pkg_vulnerabilities = pkg_vulnerabilities

    class StubVDRAnalyzer:
        def __init__(self, vdr_options):
            self.vdr_options = vdr_options

        def process(self):
            return StubVdrResult([])

    monkeypatch.setattr(pipeline, "VDRAnalyzer", StubVDRAnalyzer)
    monkeypatch.setattr(
        doctor_mod,
        "_vdb_status",
        lambda: {
            "present": True,
            "directory": "/tmp/vdb",
            "image": "ghcr.io/appthreat/vdb7-app-only:v7.0.x-xz",
            "flavor": "app-only",
            "shards": {"enabled": False, "present": []},
            "createdUtc": "2026-11-01T00:00:00+00:00",
            "ageHours": 10.0,
            "stale": False,
            "maxAgeHours": 48,
            "cveDataCount": 100,
            "cveIndexCount": 100,
            "extendedMetadataPresent": False,
            "cveMetadataRows": 0,
        },
    )

    bom_dir = tmp_path / "boms"
    bom_dir.mkdir()
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"name": "app", "type": "application"}},
        "components": [
            {
                "name": "requests",
                "version": "2.32.1",
                "purl": "pkg:pypi/requests@2.32.1",
                "bom-ref": "pkg:pypi/requests@2.32.1",
                "type": "library",
            }
        ],
    }
    (bom_dir / "sbom-python.cdx.json").write_text(json.dumps(bom), encoding="utf-8")
    (bom_dir / "probe-report.json").write_text(
        json.dumps({"purls": ["pkg:pypi/requests@2.32.1"]}), encoding="utf-8"
    )
    options = api.scan_options(
        bom_dir=str(bom_dir),
        reports_dir=str(tmp_path / "reports"),
        no_banner=True,
    )
    monkeypatch.setattr(
        type(options), "checks", getattr(options, "checks", []), raising=False
    )
    options.checks = ["probe", "vulnerabilities"]
    result = api.scan(options, render=False)
    scan_dir = result.reports_dir
    manifest = result.manifest
    assert manifest is not None

    # 4. the manifest carries the probe's entry, and the adapter ran.
    assert ran["adapter"] > 0, "the probe adapter never ran"
    entries = {entry["name"]: entry for entry in manifest.get("analyzers") or []}
    assert "probe" in entries
    assert entries["probe"]["status"] == "completed"
    assert entries["probe"]["recordCount"] == 1
    assert entries["probe"]["capability"] == "probe"

    probe_record_id = _probe_record({"purls": ["pkg:pypi/requests@2.32.1"]}).id

    # 6. the findings file carries the finding the converter built from the
    # probe's record.
    findings_document = scan_directory.read_findings(scan_dir)
    assert findings_document is not None
    probe_findings_written = [
        finding
        for finding in findings_document.get("findings") or []
        if finding.get("rule") == "PROBE-001"
    ]
    assert [finding["id"] for finding in probe_findings_written] == [f"probe-{probe_record_id}"]
    assert probe_findings_written[0]["components"] == ["pkg:pypi/requests@2.32.1"]

    # 5. the store rebuild hands the probe report to its reader, and the
    # rebuilt store holds the probe's record.
    ran["rebuild"] = 0
    store_rebuild.rebuild_store(scan_dir)
    assert ran["rebuild"] > 0, "the rebuild never read the probe report"
    dumped = [
        json.loads(line) for line in store_rebuild.dump_store(scan_dir).splitlines() if line
    ]
    assert probe_record_id in json.dumps(dumped), "the rebuilt store lacks the probe record"

    # The shipped registry never carried the probe.
    assert analyzers.REGISTRY.by_name("probe") is None


def test_every_analyzer_with_an_adapter_or_converter_is_wired_up():
    """A registry entry with an adapter has an evidence collector, or an
    entry in the table that says where its results come from instead; one
    with a findings converter has a run condition (the vulnerability
    matcher builds its findings in the matching stage); one whose raw
    reports the rebuild reads has a reader. A new analyzer cannot be
    skipped silently by any of the three."""
    for spec in analyzers.default().specs:
        if spec.adapter:
            assert (spec.name in pipeline._EVIDENCE_COLLECTORS) != (
                spec.name in pipeline._ADAPTER_RESULTS_ELSEWHERE
            ), f"{spec.name}: its adapter has no collector, or two"
        if spec.findings and spec.name != "vdb":
            assert spec.name in pipeline._FINDINGS_WHEN, f"{spec.name}: no findings condition"
        if spec.reports.rebuild:
            assert spec.name in store_rebuild._RAW_REPORT_READERS, (
                f"{spec.name}: no rebuild reader"
            )
    named = {spec.name for spec in analyzers.default().specs if spec.adapter}
    assert set(pipeline._EVIDENCE_COLLECTORS) <= named
    assert set(pipeline._ADAPTER_RESULTS_ELSEWHERE) <= named
