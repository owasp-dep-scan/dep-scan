"""The AI inventory pass, its markers, the AI audit packs and the
no-advisory-source coverage record, at the pipeline seam.

The cdxgen pass itself is stubbed at ``depscan.lib.bom.create_bom`` with
a positive control (the stub writes the BOM it was asked for); marker
detection, pack selection and coverage run for real over tmp trees and
hand-built BOMs.
"""

import json
from types import SimpleNamespace

from analysis_lib import analyzers as analyzers_lib
from analysis_lib.dbcoverage import DatabaseCoverage
from analysis_lib.evidence.adapters import AdapterResult
from analysis_lib.evidence.adapters.cdxgen import extract as cdxgen_extract

from depscan.lib import bom as bom_lib
from depscan.lib import pipeline


def _ctx(tmp_path, **overrides):
    ctx = SimpleNamespace(
        src_dir=str(tmp_path),
        reports_dir=str(tmp_path / "reports"),
        depscan_options={},
        project_types=["python"],
        perform_risk_audit=False,
        args=SimpleNamespace(search_purl=None, bom=None, bom_dir=None, exclude_types=[]),
        doctor_report=None,
        database_coverage=DatabaseCoverage(),
        source_root=str(tmp_path),
    )
    for key, value in overrides.items():
        setattr(ctx, key, value)
    return ctx


def _scan(**overrides):
    scan = SimpleNamespace(
        project_type="python",
        bom_files=[],
        bom_documents={},
        ai_bom_file=None,
        ai_markers=[],
        ai_not_assessed=None,
    )
    for key, value in overrides.items():
        setattr(scan, key, value)
    return scan


def test_markers_find_an_mcp_config_and_a_modelfile(tmp_path):
    (tmp_path / ".mcp.json").write_text("{}", encoding="utf-8")
    (tmp_path / "Modelfile").write_text("FROM llama3.2:3b\n", encoding="utf-8")
    nested = tmp_path / "models"
    nested.mkdir()
    (nested / "tiny.gguf").write_bytes(b"GGUF")
    markers = pipeline._ai_markers(_ctx(tmp_path), _scan())
    assert ".mcp.json" in markers
    assert "Modelfile" in markers
    assert "models/tiny.gguf" in markers


def test_a_tree_without_markers_has_none(tmp_path):
    (tmp_path / "app.py").write_text("print('hello')\n", encoding="utf-8")
    skills = tmp_path / "docs"
    skills.mkdir()
    (skills / "SKILL.md").write_text("# a doc, not a skill\n", encoding="utf-8")
    assert pipeline._ai_markers(_ctx(tmp_path), _scan()) == []


def test_a_skill_under_a_skills_directory_is_a_marker(tmp_path):
    skill = tmp_path / "skills" / "demo"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    assert pipeline._ai_markers(_ctx(tmp_path), _scan()) == ["skills/demo/SKILL.md"]


def test_an_ai_sdk_purl_in_the_main_bom_is_a_marker(tmp_path):
    bom_path = tmp_path / "sbom-python.cdx.json"
    bom_path.write_text(
        json.dumps(
            {
                "components": [
                    {"type": "library", "purl": "pkg:pypi/openai@1.0.0"},
                    {"type": "library", "purl": "pkg:pypi/requests@2.0.0"},
                ]
            }
        ),
        encoding="utf-8",
    )
    markers = pipeline._ai_markers(_ctx(tmp_path), _scan(bom_files=[str(bom_path)]))
    assert markers == ["purl:pkg:pypi/openai@1.0.0"]


def test_the_ai_pass_runs_once_and_shares_its_outcome(tmp_path, monkeypatch):
    calls = []

    def fake_create_bom(bom_file, src_dir, options):
        calls.append((bom_file, options["project_type"]))
        with open(bom_file, "w", encoding="utf-8") as handle:
            json.dump({"components": []}, handle)
        return SimpleNamespace(success=True, bom_files=[bom_file], failure_reason=None)

    monkeypatch.setattr(bom_lib, "create_bom", fake_create_bom)
    (tmp_path / "reports").mkdir()
    ctx = _ctx(tmp_path)
    scan = _scan()
    pipeline._run_ai_pass(ctx, scan, [".mcp.json"])
    assert scan.ai_bom_file is not None
    assert calls[0][1] == ["ai", "mcp", "ai-skill"]
    second = _scan()
    pipeline._run_ai_pass(ctx, second, [".mcp.json"])
    assert second.ai_bom_file == scan.ai_bom_file
    assert len(calls) == 1


def test_exclude_type_ai_turns_the_pass_off(tmp_path, monkeypatch):
    def fake_create_bom(*args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("cdxgen must not run")

    monkeypatch.setattr(bom_lib, "create_bom", fake_create_bom)
    ctx = _ctx(tmp_path)
    ctx.args.exclude_types = ["ai"]
    scan = _scan()
    pipeline._run_ai_pass(ctx, scan, [".mcp.json"])
    assert scan.ai_bom_file is None
    assert "exclude-type ai" in scan.ai_not_assessed


def test_no_markers_runs_no_pass(tmp_path, monkeypatch):
    def fake_create_bom(*args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("cdxgen must not run")

    monkeypatch.setattr(bom_lib, "create_bom", fake_create_bom)
    scan = _scan()
    pipeline._run_ai_pass(_ctx(tmp_path), scan, [])
    assert scan.ai_bom_file is None
    assert scan.ai_not_assessed is None


def _audit_bom(ai=False):
    return pipeline._AuditBom(
        path=pipeline.AI_BOM_FILENAME if ai else "sbom-python.cdx.json", ai=ai
    )


def test_the_ai_packs_run_on_the_ai_bom_and_nowhere_else(tmp_path):
    ctx = _ctx(tmp_path, perform_risk_audit=True)
    scan = _scan()
    ai_categories = pipeline._audit_categories(ctx, scan, _audit_bom(ai=True))
    assert "ai-governance" in ai_categories
    assert "mcp-server" in ai_categories
    assert "ci-permission" in ai_categories
    main_categories = pipeline._audit_categories(ctx, scan, _audit_bom(ai=False))
    assert "ai-governance" not in main_categories
    assert "mcp-server" not in main_categories
    assert "ci-permission" in main_categories


def test_the_history_packs_need_the_ai_check_and_a_git_tree(tmp_path):
    (tmp_path / ".git").mkdir()
    scan = _scan(ai_bom_file=str(tmp_path / pipeline.AI_BOM_FILENAME))
    plain = _ctx(tmp_path, perform_risk_audit=False)
    assert "ai-oversight" not in pipeline._audit_categories(plain, scan, _audit_bom(ai=True))
    with_ai = _ctx(tmp_path, perform_risk_audit=False)
    with_ai.depscan_options = {"ai": True}
    categories = pipeline._audit_categories(with_ai, scan, _audit_bom(ai=True))
    assert "ai-oversight" in categories
    assert "ai-provenance" in categories
    assert "package-integrity" not in categories


def test_a_hugging_face_model_reads_no_advisory_source():
    coverage = DatabaseCoverage()
    coverage.note_no_advisory_source_components(
        [
            {
                "type": "machine-learning-model",
                "purl": "pkg:huggingface/org/model",
            },
            {"type": "library", "purl": "pkg:pypi/requests@2.0.0"},
            {"type": "library", "purl": "pkg:generic/tool@1.0.0"},
        ]
    )
    document = coverage.to_manifest()
    assert document["noAdvisorySourceTypes"] == [
        {"type": "huggingface", "components": ["pkg:huggingface/org/model"]}
    ]
    assert coverage.missing_lines() == []
    assert any("No advisory source" in line for line in coverage.summary_lines())
    # The same answer through the loading path a scan takes.
    via_load = DatabaseCoverage()
    via_load.record_components([{"type": "data", "purl": "pkg:generic/local/dataset"}])
    assert via_load.to_manifest()["noAdvisorySourceTypes"] == [
        {"type": "generic", "components": ["pkg:generic/local/dataset"]}
    ]


def test_the_aibom_manifest_entry_states_its_run(tmp_path):
    bom = {
        "components": [
            {
                "type": "machine-learning-model",
                "name": "model",
                "purl": "pkg:huggingface/org/model",
                "properties": [{"name": "cdx:ai:provider", "value": "huggingface"}],
            }
        ],
        "services": [
            {
                "bom-ref": "urn:service:mcp:fs:latest",
                "name": "fs",
                "group": "mcp",
                "properties": [{"name": "cdx:mcp:transport", "value": "stdio"}],
            }
        ],
    }
    result = cdxgen_extract(bom, source="sbom-ai.cdx.json")
    assert result.status == "completed"
    ctx = _ctx(tmp_path)
    ctx.depscan_options = {"ai": True}
    scan = _scan(
        adapter_results={"cdxgen": AdapterResult(status="completed", records=result.records)},
        ai_bom_file=str(tmp_path / pipeline.AI_BOM_FILENAME),
        ai_markers=[".mcp.json"],
        ai_rules_not_assessed=["AIP-001: cdxgen failed to evaluate the rule (test)"],
    )
    spec = analyzers_lib.default().by_name("aibom")
    entry = pipeline._service_ai_entry(ctx, scan, spec, analyzers_lib.TargetInfo(kind="source"))
    assert entry is not None
    assert entry["status"] == "completed"
    assert entry["run"]["bom"] == pipeline.AI_BOM_FILENAME
    assert entry["run"]["markers"] == [".mcp.json"]
    assert entry["run"]["models"] == 1
    assert entry["run"]["mcpServers"] == 1
    assert entry["run"]["notAssessedRules"][0].startswith("AIP-001")


def test_the_aibom_entry_without_markers_is_not_assessed(tmp_path):
    ctx = _ctx(tmp_path)
    ctx.depscan_options = {"ai": True}
    scan = _scan(adapter_results={})
    spec = analyzers_lib.default().by_name("aibom")
    entry = pipeline._service_ai_entry(ctx, scan, spec, analyzers_lib.TargetInfo(kind="source"))
    assert entry is not None
    assert entry["status"] == "not-assessed"
    assert "no AI markers" in entry["reason"]


def test_the_saasbom_entry_counts_its_services(tmp_path):
    bom = {
        "services": [
            {"name": "web", "endpoints": ["/health"]},
            {"name": "bad", "endpoints": "nope"},
        ]
    }
    result = cdxgen_extract(bom, source="sbom-python.cdx.json")
    ctx = _ctx(tmp_path)
    ctx.depscan_options = {"services": True}
    scan = _scan(
        adapter_results={"cdxgen": AdapterResult(status="completed", records=result.records)}
    )
    spec = analyzers_lib.default().by_name("saasbom")
    entry = pipeline._service_ai_entry(ctx, scan, spec, analyzers_lib.TargetInfo(kind="source"))
    assert entry is not None
    assert entry["status"] == "completed"
    assert entry["run"]["services"] == 1
    assert entry["run"]["joinedServices"] == 0
