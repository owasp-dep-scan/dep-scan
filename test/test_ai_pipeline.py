"""The AI inventory pass, its markers, the AI audit packs and the
no-advisory-source coverage record, at the pipeline seam.

The cdxgen pass itself is stubbed at ``depscan.lib.bom.create_bom`` with
a positive control (the stub writes the BOM it was asked for); marker
detection, pack selection and coverage run for real over tmp trees and
hand-built BOMs.
"""

import json
from types import SimpleNamespace

import pytest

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
        depscan_options={"ai": True},
        project_types=["python"],
        perform_risk_audit=False,
        args=SimpleNamespace(
            search_purl=None, bom=None, bom_dir=None, exclude_types=[], fail_on_error=False
        ),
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


def test_vendored_generated_and_excluded_trees_are_not_marker_sources(tmp_path):
    for relative in (
        "vendor/x/AGENTS.md",
        "venv/lib/python3.12/site-packages/foo/CLAUDE.md",
        "lib/site-packages/foo/CLAUDE.md",
        "bower_components/a/CLAUDE.md",
        "dist/a/AGENTS.md",
        "build/a/AGENTS.md",
        "tests/fixtures/a/.mcp.json",
        "third_party/y/Modelfile",
        "target/classes/m.gguf",
        "node_modules/z/AGENTS.md",
        "ignored/by/user/AGENTS.md",
    ):
        path = tmp_path / relative
        path.parent.mkdir(parents=True)
        path.write_text("x", encoding="utf-8")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "AGENTS.md").write_text("# agents\n", encoding="utf-8")
    ctx = _ctx(tmp_path)
    ctx.depscan_options = {"ai": True, "cdxgen_args": "--exclude ignored/**"}
    assert pipeline._ai_markers(ctx, _scan()) == ["pkg/AGENTS.md"]


def test_the_tree_is_walked_once_per_scan(tmp_path):
    (tmp_path / "AGENTS.md").write_text("# agents\n", encoding="utf-8")
    ctx = _ctx(tmp_path)
    assert pipeline._ai_markers(ctx, _scan()) == ["AGENTS.md"]
    (tmp_path / "Modelfile").write_text("FROM x\n", encoding="utf-8")
    assert pipeline._ai_markers(ctx, _scan()) == ["AGENTS.md"]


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


def test_percent_encoded_scoped_npm_sdk_purls_are_markers(tmp_path):
    # cdxgen writes the scope's @ as %40 in an npm purl.
    names = {
        "pkg:npm/%40anthropic-ai/sdk@0.30.0": "@anthropic-ai/sdk",
        "pkg:npm/%40modelcontextprotocol/sdk@1.0.0": "@modelcontextprotocol/sdk",
        "pkg:npm/%40langchain/core@0.3.0": "@langchain/core",
        "pkg:npm/%40ai-sdk/openai@1.0.0": "@ai-sdk/openai",
        "pkg:npm/openai@4.60.0": "openai",
        "pkg:npm/%40types/node@22.0.0": "@types/node",
    }
    for purl, name in names.items():
        assert pipeline._ai_purl_name(purl) == name
    bom_path = tmp_path / "sbom-npm.cdx.json"
    bom_path.write_text(
        json.dumps(
            {
                "components": [
                    {"type": "library", "purl": purl}
                    for purl in (
                        "pkg:npm/%40types/node@22.0.0",
                        "pkg:npm/%40anthropic-ai/sdk@0.30.0",
                    )
                ]
            }
        ),
        encoding="utf-8",
    )
    markers = pipeline._ai_markers(_ctx(tmp_path), _scan(bom_files=[str(bom_path)]))
    assert markers == ["purl:pkg:npm/%40anthropic-ai/sdk@0.30.0"]


def _stub_cdxgen(monkeypatch, calls, success=True):
    def fake_create_bom(bom_file, src_dir, options):
        calls.append((bom_file, options))
        if success:
            with open(bom_file, "w", encoding="utf-8") as handle:
                json.dump({"bomFormat": "CycloneDX", "components": []}, handle)
        return SimpleNamespace(
            success=success,
            bom_files=[bom_file] if success else [],
            failure_reason=None if success else "cdxgen exited with status 1",
        )

    monkeypatch.setattr(bom_lib, "create_bom", fake_create_bom)


def _tree_with_marker(tmp_path):
    (tmp_path / "reports").mkdir()
    (tmp_path / ".mcp.json").write_text("{}", encoding="utf-8")


def test_the_ai_pass_runs_once_and_shares_its_outcome(tmp_path, monkeypatch):
    calls = []
    _stub_cdxgen(monkeypatch, calls)
    _tree_with_marker(tmp_path)
    ctx = _ctx(tmp_path)
    scan = _scan()
    pipeline._run_ai_pass(ctx, scan)
    assert scan.ai_bom_file is not None
    assert scan.ai_bom_shared is False
    assert calls[0][1]["project_type"] == ["ai", "mcp", "ai-skill"]
    second = _scan(project_type="npm")
    pipeline._run_ai_pass(ctx, second)
    assert second.ai_bom_file == scan.ai_bom_file
    assert second.ai_bom_shared is True
    assert len(calls) == 1
    # The later type shares the document without auditing, reading or
    # reporting it again.
    second.nominated_bom_file = None
    second.lifecycle_mode = False
    ctx.bom_dir_mode = False
    assert pipeline._audit_bom_files(ctx, second) == []
    first = _scan(nominated_bom_file=None, lifecycle_mode=False, ai_bom_file=scan.ai_bom_file)
    assert pipeline._audit_bom_files(ctx, first) == [scan.ai_bom_file]


def test_the_ai_pass_needs_the_ai_check_even_with_agent_files(tmp_path, monkeypatch):
    def fake_create_bom(*args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("cdxgen must not run")

    monkeypatch.setattr(bom_lib, "create_bom", fake_create_bom)
    (tmp_path / "AGENTS.md").write_text("# agents\n", encoding="utf-8")
    (tmp_path / ".mcp.json").write_text("{}", encoding="utf-8")
    ctx = _ctx(tmp_path)
    ctx.depscan_options = {}
    scan = _scan()
    pipeline._run_ai_pass(ctx, scan)
    assert scan.ai_bom_file is None
    assert scan.ai_not_assessed is None
    assert scan.ai_markers == []


def test_the_ai_pass_asks_cdxgen_with_its_own_small_option_set(tmp_path, monkeypatch):
    calls = []
    _stub_cdxgen(monkeypatch, calls)
    _tree_with_marker(tmp_path)
    ctx = _ctx(tmp_path)
    ctx.depscan_options = {
        "ai": True,
        "profile": "research",
        "deep": True,
        "include_crypto": True,
        "techniques": ["manifest-analysis"],
        "exclude_types": ["java"],
        "cdxgen_args": "--exclude vendor-code --deep",
        "tools": {"cdxgen": {"args": ["--deep"], "env": {"CDXGEN_TIMEOUT_MS": "9000"}}},
        "install_deps": True,
        "scan_profile": "offline",
    }
    pipeline._run_ai_pass(ctx, _scan())
    options = calls[0][1]
    for inherited in (
        "profile",
        "deep",
        "include_crypto",
        "techniques",
        "exclude_types",
        "cdxgen_args",
        "install_deps",
    ):
        assert inherited not in options
    assert options["project_type"] == ["ai", "mcp", "ai-skill"]
    assert options["scan_profile"] == "offline"
    assert options["tools"] == {"cdxgen": {"env": {"CDXGEN_TIMEOUT_MS": "9000"}}}
    assert options["cdxgen_excludes"] == ["vendor-code"]


def test_exclude_type_removes_the_ai_types_it_names(tmp_path, monkeypatch):
    calls = []
    _stub_cdxgen(monkeypatch, calls)
    _tree_with_marker(tmp_path)
    ctx = _ctx(tmp_path)
    ctx.args.exclude_types = ["mcp"]
    pipeline._run_ai_pass(ctx, _scan())
    assert calls[0][1]["project_type"] == ["ai", "ai-skill"]


def test_exclude_type_ai_turns_the_pass_off(tmp_path, monkeypatch):
    def fake_create_bom(*args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("cdxgen must not run")

    monkeypatch.setattr(bom_lib, "create_bom", fake_create_bom)
    _tree_with_marker(tmp_path)
    ctx = _ctx(tmp_path)
    ctx.args.exclude_types = ["ai"]
    scan = _scan()
    pipeline._run_ai_pass(ctx, scan)
    assert scan.ai_bom_file is None
    assert "exclude-type" in scan.ai_not_assessed
    # Naming all three types turns it off the same way.
    other = _ctx(tmp_path)
    other.args.exclude_types = ["mcp", "ai-skill", "ai"]
    other_scan = _scan()
    pipeline._run_ai_pass(other, other_scan)
    assert other_scan.ai_bom_file is None


def test_no_markers_runs_no_pass(tmp_path, monkeypatch):
    def fake_create_bom(*args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("cdxgen must not run")

    monkeypatch.setattr(bom_lib, "create_bom", fake_create_bom)
    scan = _scan()
    pipeline._run_ai_pass(_ctx(tmp_path), scan)
    assert scan.ai_bom_file is None
    assert scan.ai_not_assessed is None


def test_a_failed_pass_is_recorded_and_the_scan_goes_on(tmp_path, monkeypatch):
    _stub_cdxgen(monkeypatch, [], success=False)
    _tree_with_marker(tmp_path)
    ctx = _ctx(tmp_path)
    scan = _scan()
    pipeline._run_ai_pass(ctx, scan)
    assert scan.ai_bom_file is None
    assert scan.ai_not_assessed == "cdxgen exited with status 1"
    # The manifest entry says so, with the reason.
    spec = analyzers_lib.default().by_name("aibom")
    scan.adapter_results = {}
    entry = pipeline._service_ai_entry(ctx, scan, spec, analyzers_lib.TargetInfo(kind="source"))
    assert entry is not None
    assert entry["status"] == "not-assessed"
    assert entry["reason"] == "cdxgen exited with status 1"


def test_a_failed_pass_stops_the_scan_under_fail_on_error(tmp_path, monkeypatch):
    _stub_cdxgen(monkeypatch, [], success=False)
    _tree_with_marker(tmp_path)
    ctx = _ctx(tmp_path)
    ctx.args.fail_on_error = True
    with pytest.raises(pipeline.ScanStageError, match="fail-on-error"):
        pipeline._run_ai_pass(ctx, _scan())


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
    # The AI inventory BOM holds no packages: the supply-chain source packs
    # do not run over it.
    assert "ci-permission" not in ai_categories
    assert "package-integrity" not in ai_categories
    main_categories = pipeline._audit_categories(ctx, scan, _audit_bom(ai=False))
    assert "ai-governance" not in main_categories
    assert "mcp-server" not in main_categories
    assert "ci-permission" in main_categories


def test_the_ai_check_alone_audits_exactly_the_ai_categories(tmp_path):
    ctx = _ctx(tmp_path, perform_risk_audit=False)
    scan = _scan(ai_bom_file=str(tmp_path / pipeline.AI_BOM_FILENAME))
    # A package BOM has no category the ai check selects: it is not audited.
    assert pipeline._audit_categories(ctx, scan, _audit_bom(ai=False)) == ()
    expected = tuple(pipeline._AUDIT_PACKS["ai"])
    assert pipeline._audit_categories(ctx, scan, _audit_bom(ai=True)) == expected


def test_the_history_packs_need_the_ai_check_and_a_git_tree(tmp_path):
    (tmp_path / ".git").mkdir()
    scan = _scan(ai_bom_file=str(tmp_path / pipeline.AI_BOM_FILENAME))
    plain = _ctx(tmp_path, perform_risk_audit=False)
    plain.depscan_options = {}
    assert "ai-oversight" not in pipeline._audit_categories(plain, scan, _audit_bom(ai=True))
    with_ai = _ctx(tmp_path, perform_risk_audit=False)
    with_ai.depscan_options = {"ai": True}
    categories = pipeline._audit_categories(with_ai, scan, _audit_bom(ai=True))
    assert "ai-oversight" in categories
    assert "ai-provenance" in categories
    assert "package-integrity" not in categories


def test_the_history_packs_run_once_per_scan(tmp_path):
    (tmp_path / ".git").mkdir()
    ai_file = str(tmp_path / pipeline.AI_BOM_FILENAME)
    scan = _scan(ai_bom_file=ai_file)
    ctx = _ctx(tmp_path, perform_risk_audit=True, ai_bom_file=ai_file)
    # With an AI BOM they ride on it and never on a package BOM.
    assert "ai-oversight" not in pipeline._audit_categories(ctx, scan, _audit_bom(ai=False))
    assert "ai-oversight" in pipeline._audit_categories(ctx, scan, _audit_bom(ai=True))
    ctx.ai_history_run = True
    assert "ai-oversight" not in pipeline._audit_categories(ctx, scan, _audit_bom(ai=True))
    # With no AI BOM the first BOM audited carries them.
    bare = _ctx(tmp_path, perform_risk_audit=True)
    assert "ai-oversight" in pipeline._audit_categories(bare, _scan(), _audit_bom(ai=False))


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
    # A model purl spelled under another type (cdxgen's multi-type pass
    # writes pkg:npm for some) is named by its component type, never as an
    # advisory-less npm; a real npm library keeps its own answer.
    spelled = DatabaseCoverage()
    spelled.note_no_advisory_source_components(
        [
            {"type": "machine-learning-model", "purl": "pkg:npm/ai/bert-base-uncased"},
            {"type": "library", "purl": "pkg:npm/openai@4.60.0"},
        ]
    )
    assert spelled.to_manifest()["noAdvisorySourceTypes"] == [
        {"type": "machine-learning-model", "components": ["pkg:npm/ai/bert-base-uncased"]}
    ]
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
