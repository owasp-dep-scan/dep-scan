"""The tables derived from the analyzer registry, and a test analyzer that
is picked up everywhere from a fixture registry.

Every constant that keeps a derived table for the shipped registry is
compared with the table its function derives from the shipped registry, so
editing a copy by hand fails: the check table and its names, the profiles,
the doctor rows, the reachability capabilities, the not-assessed check list,
the decisions schema's requirement enum, the reachability and evidence
producer groups, the findings converters, the store rebuild's raw-report
readers, the audit packs and the scorer's stage map.
"""

import argparse
import json
import sys
import types

import pytest

from analysis_lib import analyzers
from analysis_lib.analyzers import AnalyzerSpec, Registry

from contrib.corpus import score as corpus_score
from depscan import api
from depscan.commands import checks as checks_table
from depscan.lib import doctor as doctor_lib
from depscan.lib import html_report, pipeline, scan_directory, store_rebuild, vdb_setup


def test_the_check_constants_match_the_registry():
    assert checks_table.CHECKS == checks_table.check_table(analyzers.REGISTRY)
    assert checks_table.CHECK_NAMES == ("all", *analyzers.REGISTRY.checks())
    assert checks_table.PROFILES == checks_table.profiles(analyzers.REGISTRY)
    assert checks_table.PROFILE_NAMES == tuple(checks_table.profiles(analyzers.REGISTRY))


def test_check_names_and_gates():
    assert checks_table.CHECKS["vulnerabilities"].capability is None, (
        "matching is never gated; the database stage owns the database's failure path"
    )
    assert checks_table.CHECKS["reachability"].capability == "reachability"
    assert checks_table.CHECKS["license"].project_type == "license"
    assert checks_table.CHECKS["supply-chain"].risk_audit is True
    assert checks_table.CHECKS["binary"].technique == "binary-analysis"


def test_the_research_profile_option_comes_from_the_registry():
    atom = analyzers.REGISTRY.by_name("atom")
    assert atom is not None
    analyzer = atom.profiles["research"].analyzer
    assert analyzer == "SemanticReachability"
    assert ("reachability_analyzer", analyzer) in checks_table.PROFILES["research"].options


def test_a_registry_without_a_research_engine_sets_no_analyzer_option():
    """The research profile's engine comes only from the registry: without
    one it sets no reachability analyzer, rather than a literal default."""
    bare = Registry(
        tuple(
            spec
            for spec in analyzers.REGISTRY.specs
            if spec.name not in analyzers.REGISTRY.reachability_names()
        )
    )
    options = dict(checks_table.profiles(bare)["research"].options)
    assert "reachability_analyzer" not in options
    assert options["profile"] == "research"


def test_doctor_capabilities_match_the_registry():
    assert doctor_lib.CAPABILITIES == doctor_lib.capabilities(analyzers.REGISTRY)
    assert [row.name for row in doctor_lib.CAPABILITIES] == [
        name for name, _, _ in analyzers.capability_rows(analyzers.REGISTRY)
    ]
    assert doctor_lib.ANALYZER_CAPABILITIES == {
        spec.name: spec.capability
        for spec in analyzers.REGISTRY.reachability_analyzers()
        if spec.capability
    }
    rows = {row.name: row for row in doctor_lib.CAPABILITIES}
    assert rows["crypto"].implemented
    assert rows["crypto"].requirements == ("tool:cdxgen",)
    assert rows["memory-safety"].implemented
    assert rows["memory-safety"].requirements == ("tool:atom",)


def test_the_doctor_row_states_the_registry_caveat():
    supply_chain = next(row for row in doctor_lib.CAPABILITIES if row.name == "supply-chain")
    assert supply_chain.description == (
        "Supply-chain audit through cdxgen's cdx-audit, and malware advisory reporting."
    )
    cdx_audit = analyzers.REGISTRY.by_name("cdx-audit")
    assert cdx_audit is not None
    assert supply_chain.caveats == (
        () if cdx_audit.docs.caveat is None else (cdx_audit.docs.caveat,)
    )


def test_the_requirement_capabilities_match_the_registry():
    from analysis_lib.findings import decisions as decision_lib

    assert decision_lib.UNASSESSED_CAPABILITIES == analyzers.REGISTRY.unassessed_checks()
    assert decision_lib.REQUIRE_CAPABILITIES == analyzers.REGISTRY.implemented_checks()
    assert decision_lib.requirement_capabilities(analyzers.REGISTRY) == (
        analyzers.REGISTRY.implemented_checks(),
        analyzers.REGISTRY.unassessed_checks(),
    )


def test_the_decisions_schema_enum_matches_the_registry():
    from analysis_lib.findings.schemas import load_schema

    schema = load_schema("depscan-decisions")
    enum = schema["properties"]["require"]["items"]["properties"]["capability"]["enum"]
    assert enum == list(analyzers.REGISTRY.implemented_checks())


def test_the_producer_groups_match_the_registry():
    assert analyzers.default().reachability_names() == ("atom", "rusi", "golem", "kosi", "dosai")
    assert analyzers.default().evidence_names() == (
        "cdxgen",
        "tracebom",
        "cdx-audit",
        "blint",
        "crypto",
        "memory-safety",
    )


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
    assert pipeline._AUDIT_PACKS == packs
    # The pack table carries a row per target kind and per engine, and
    # holds the host rows the host target will add; 7.0.0 adds none.
    assert packs["source"] == ("package-integrity", "dependency-source", "ci-permission")
    assert packs["container"] == ("container-risk", "rootfs-hardening", "cbom-security")
    assert packs["cargo"] == ("cargo-security",)
    assert packs["crypto"] == ("cbom-security", "cbom-compliance", "cbom-pqc")
    assert packs["source-golem"] == ("golem-security",)
    assert packs["source-kosi"] == ("kosi-security",)
    assert packs["source-rusi"] == ("rusi-security",)
    assert not any(key.startswith(("host-", "obom", "hbom")) for key in packs)


def test_the_pack_categories_cover_every_pack():
    cdx_audit = analyzers.default().by_name("cdx-audit")
    assert cdx_audit is not None
    categories = cdx_audit.run.pack_categories
    named = {pack for packs in cdx_audit.run.audit_packs.values() for pack in packs}
    # Every pack the table runs names its finding category once.
    assert named <= set(categories)
    assert categories["cbom-security"] == "crypto"
    assert categories["rootfs-hardening"] == "binary-hardening"
    assert categories["golem-security"] == "code"
    assert categories["kosi-security"] == "code"
    assert categories["rusi-security"] == "code"
    # The pack that holds an abuse indicator among ordinary integrity
    # risks names the exception by rule, and no other rule moves.
    assert categories["package-integrity"] == "supply-chain"
    assert dict(cdx_audit.run.rule_categories) == {"INT-009": "malware"}


def test_the_scorer_stage_map_matches_the_registry():
    assert corpus_score.STAGE_CATEGORIES == corpus_score.stage_categories(analyzers.REGISTRY)
    assert corpus_score.STAGE_CATEGORIES == {
        entry.corpus.stage: entry.categories
        for entry in analyzers.REGISTRY.specs
        if entry.corpus.stage
    }
    assert corpus_score.STAGE_CATEGORIES["binary-review"] == ("binary-hardening",)


def test_two_analyzers_sharing_a_stage_gate_the_union_of_their_categories():
    """A stage two analyzers name gates both analyzers' categories, once
    each, instead of the second spec replacing the first."""
    from analysis_lib.analyzers import CorpusSpec

    def spec(name, categories):
        return AnalyzerSpec(
            name=name,
            check=None,
            capability=None,
            issue=None,
            implemented=True,
            categories=categories,
            corpus=CorpusSpec(stage="shared"),
        )

    registry = Registry((spec("one", ("code", "crypto")), spec("two", ("crypto", "mobile"))))
    assert corpus_score.stage_categories(registry) == {"shared": ("code", "crypto", "mobile")}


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
        reports=ReportSpec(role="raw-report", rebuild=True),
        adapter="probe",
        findings="probe_findings",
        categories=("code",),
        docs=Docs(doctor="Probe analysis."),
        corpus=CorpusSpec(stage="probe-stage"),
    )


def _probe_later_spec():
    """A check whose only analyzer is not implemented yet."""
    return AnalyzerSpec(
        name="probe-later",
        check="probe-later",
        capability="probe-later",
        issue=800,
        implemented=False,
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


def test_the_test_analyzer_is_picked_up_everywhere(probe, monkeypatch, tmp_path, capsys):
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
    # The converter lives in a module of its own for the test's lifetime, so
    # the registry imports it by name the way it imports a shipped one.
    converter_module = types.ModuleType("depscan_probe_findings")
    setattr(converter_module, "probe_findings", probe_findings)
    monkeypatch.setitem(sys.modules, converter_module.__name__, converter_module)
    monkeypatch.setitem(
        analyzers._FINDINGS_CONVERTER_MODULES, "probe_findings", converter_module.__name__
    )

    # 1. --checks picks the check up: the scan verb's help and usage check,
    # the resolver, and the all expansion over a doctor report.
    from depscan.commands import build_parser

    parser = build_parser()
    args = parser.parse_args(["scan", str(tmp_path), "--checks", "probe"])
    assert checks_table.unknown_checks(checks_table.parse_checks(args.checks)) == []
    assert "probe" in checks_table.check_names()
    resolution = checks_table.resolve(args, expand=False)
    assert "probe" in resolution.checks
    with monkeypatch.context() as scoped:
        scoped.setattr(analyzers, "default", lambda: analyzers.REGISTRY)
        assert checks_table.unknown_checks(["probe"]) == ["probe"], "positive control"

    # 2. depscan doctor lists the capability, through the command itself.
    # The tool probes are stubbed for this step only: the probe needs none.
    with monkeypatch.context() as scoped:
        scoped.setattr(doctor_lib, "build_tools", lambda: ([doctor_lib._python_status()], {}))
        scoped.setattr(doctor_lib, "_vdb_status", lambda: {"present": False})
        assert doctor_lib.run_doctor_command(["--format", "json", "--require", "probe"]) == 0
        document = json.loads(capsys.readouterr().out)
        rows = {row["name"]: row for row in document["capabilities"]}
        assert rows["probe"]["status"] == "available"
        assert rows["probe"]["description"] == "Probe analysis."
        report = doctor_lib.doctor()
    expanded = checks_table.resolve(
        argparse.Namespace(checks=["all"], profile=None), doctor_report=report
    )
    assert "probe" in expanded.checks

    # 3. [[require]] capability = "probe" loads against the schema the
    # registry generates; the shipped registry refuses it.
    from analysis_lib.findings import decisions as decision_lib

    decisions_file = tmp_path / "decisions.toml"
    decisions_file.write_text('[[require]]\ncapability = "probe"\n', encoding="utf-8")
    loaded = decision_lib.load_decisions(str(decisions_file))
    assert [entry.capability for entry in loaded.requires] == ["probe"]
    with monkeypatch.context() as scoped:
        scoped.setattr(analyzers, "default", lambda: analyzers.REGISTRY)
        with pytest.raises(decision_lib.DecisionsError, match="probe"):
            decision_lib.load_decisions(str(decisions_file))
    later = Registry(registry.specs + (_probe_later_spec(),))
    with monkeypatch.context() as scoped:
        scoped.setattr(analyzers, "default", lambda: later)
        decisions_file.write_text('[[require]]\ncapability = "probe-later"\n', encoding="utf-8")
        with pytest.raises(decision_lib.DecisionsError, match="does not assess probe-later yet"):
            decision_lib.load_decisions(str(decisions_file))

    # 7 (checked early, before the scan): the scorer gates the probe's
    # categories on its stage.
    assert corpus_score.stage_categories()["probe-stage"] == ("code",)
    stage_scan = corpus_score.ItemScan(
        {"scan": {"types": ["python"]}},
        types.SimpleNamespace(
            reports_dir=str(tmp_path),
            findings=[],
            project_types=["python"],
            manifest={
                "stages": [
                    {
                        "name": "probe-stage",
                        "projectType": "python",
                        "status": "failed",
                        "reason": "the probe stage failed",
                    }
                ]
            },
        ),
    )
    category = corpus_score.score_categories(stage_scan, {})["code"]
    assert category["status"] == "not-assessed"
    assert "the probe stage failed" in category["reason"]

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
    dumped = [json.loads(line) for line in store_rebuild.dump_store(scan_dir).splitlines() if line]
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
