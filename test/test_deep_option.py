"""Tests for the ``deep`` option plumbing (issue #536).

The lifecycle stages pass ``deep`` as the strings "true"/"false", while
depscan's blint fallback and the depscan server pass real booleans. A bare
truthiness test treats the string "false" as enabled, so the pre-build stage
of lifecycle analysis used to hand cdxgen a spurious ``--deep``. Every
generator must normalize the value instead.
"""

from types import SimpleNamespace

import pytest

from depscan.lib import bom as bom_mod
from xbom_lib import cdxgen as cdxgen_mod
from xbom_lib.cdxgen import deep_enabled

# ---------------------------------------------------------------------------
# normalization helper
# ---------------------------------------------------------------------------

ENABLED = (True, "true", "True", "1", " 1 ")
DISABLED = (False, "false", "False", "0", "", None, "no")


@pytest.mark.parametrize("value", ENABLED)
def test_deep_enabled_accepts(value):
    assert deep_enabled({"deep": value}) is True


@pytest.mark.parametrize("value", DISABLED)
def test_deep_enabled_rejects(value):
    assert deep_enabled({"deep": value}) is False


def test_deep_enabled_defaults_off():
    assert deep_enabled({}) is False


# ---------------------------------------------------------------------------
# CdxgenGenerator -- local CLI arguments
# ---------------------------------------------------------------------------


def _capture_cdxgen_args(monkeypatch, tmp_path, options):
    captured = {}

    def fake_exec_tool(args, *a, **k):
        captured["args"] = args
        return cdxgen_mod.BOMResult(success=True)

    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(cdxgen_mod, "exec_tool", fake_exec_tool)
    gen = cdxgen_mod.CdxgenGenerator(
        str(tmp_path), str(tmp_path / "bom.cdx.json"), options=options
    )
    gen.generate()
    return captured["args"]


def test_cli_generator_omits_deep_for_false_string(monkeypatch, tmp_path):
    """The issue #536 regression: lifecycle pre-build passes deep="false"."""
    args = _capture_cdxgen_args(
        monkeypatch, tmp_path, {"project_type": ["dotnet"], "deep": "false"}
    )
    assert "--deep" not in args


def test_cli_generator_passes_deep_for_true_string(monkeypatch, tmp_path):
    args = _capture_cdxgen_args(
        monkeypatch, tmp_path, {"project_type": ["dotnet"], "deep": "true"}
    )
    assert "--deep" in args


def test_cli_generator_passes_deep_for_boolean_true(monkeypatch, tmp_path):
    """The depscan server and the blint fallback set deep to a real boolean."""
    args = _capture_cdxgen_args(monkeypatch, tmp_path, {"project_type": ["dotnet"], "deep": True})
    assert "--deep" in args


def test_cli_generator_omits_deep_for_boolean_false(monkeypatch, tmp_path):
    args = _capture_cdxgen_args(monkeypatch, tmp_path, {"project_type": ["dotnet"], "deep": False})
    assert "--deep" not in args


def test_cli_generator_omits_deep_by_default(monkeypatch, tmp_path):
    args = _capture_cdxgen_args(monkeypatch, tmp_path, {"project_type": ["dotnet"]})
    assert "--deep" not in args


# ---------------------------------------------------------------------------
# CdxgenImageBasedGenerator -- container arguments
# ---------------------------------------------------------------------------


def _container_args(tmp_path, options):
    gen = cdxgen_mod.CdxgenImageBasedGenerator(
        str(tmp_path), str(tmp_path / "bom.cdx.json"), options=options
    )
    _, run_command_args = gen._container_run_cmd()
    return run_command_args


def test_image_generator_omits_deep_for_false_string(tmp_path):
    args = _container_args(tmp_path, {"project_type": ["dotnet"], "deep": "false"})
    assert "--deep" not in args


def test_image_generator_passes_deep_for_true_string(tmp_path):
    args = _container_args(tmp_path, {"project_type": ["dotnet"], "deep": "true"})
    assert "--deep" in args


def test_image_generator_passes_deep_for_boolean_true(tmp_path):
    """The old membership test silently dropped boolean True here."""
    args = _container_args(tmp_path, {"project_type": ["dotnet"], "deep": True})
    assert "--deep" in args


def test_image_generator_omits_deep_for_boolean_false(tmp_path):
    args = _container_args(tmp_path, {"project_type": ["dotnet"], "deep": False})
    assert "--deep" not in args


# ---------------------------------------------------------------------------
# lifecycle analysis -- end to end argument construction
# ---------------------------------------------------------------------------


def test_lifecycle_prebuild_omits_deep_build_keeps_it(tmp_path, monkeypatch):
    """Replay the issue #536 scenario through create_lifecycle_boms with the
    real CdxgenGenerator: the build invocation must carry --deep and the
    pre-build invocation must not."""
    invocations = []

    def fake_exec_tool(args, *a, **k):
        invocations.append(list(args))
        return cdxgen_mod.BOMResult(success=True)

    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(cdxgen_mod, "exec_tool", fake_exec_tool)
    monkeypatch.setattr(bom_mod, "create_blint_bom", lambda *a, **k: False)
    options = {
        "prebuild_bom_file": str(tmp_path / "sbom-prebuild.cdx.json"),
        "build_bom_file": str(tmp_path / "sbom-build.cdx.json"),
        "postbuild_bom_file": str(tmp_path / "sbom-postbuild.cdx.json"),
        "container_bom_file": str(tmp_path / "sbom-container.cdx.json"),
        "project_type": ["java"],
        "reachability_analyzer": "SemanticReachability",
        "profile": "research",
    }
    bom_mod.create_lifecycle_boms(cdxgen_mod.CdxgenGenerator, str(tmp_path), options)
    build_invocations = [a for a in invocations if "--lifecycle=build" in a]
    prebuild_invocations = [a for a in invocations if "--lifecycle=pre-build" in a]
    assert build_invocations, "expected a build lifecycle invocation"
    assert prebuild_invocations, "expected a pre-build lifecycle invocation"
    assert all("--deep" in a for a in build_invocations)
    assert all("--deep" not in a for a in prebuild_invocations)


@pytest.mark.parametrize("build_works", [True, False])
def test_the_source_analyzers_run_in_one_lifecycle_stage(tmp_path, monkeypatch, build_works):
    """The research profile makes cdxgen run golem, atom and the like, for
    minutes on a large project. The pre-build stage leaves that to the build
    stage, and does it when the build stage wrote no BOM."""
    invocations = {}

    def fake_exec_tool(args, *a, **k):
        stage = next(arg for arg in args if arg.startswith("--lifecycle="))
        invocations[stage] = list(args)
        if stage == "--lifecycle=build" and not build_works:
            return cdxgen_mod.BOMResult(success=False)
        (tmp_path / args[args.index("-o") + 1]).write_text("{}", encoding="utf-8")
        return cdxgen_mod.BOMResult(success=True)

    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(cdxgen_mod, "exec_tool", fake_exec_tool)
    monkeypatch.setattr(bom_mod, "create_blint_bom", lambda *a, **k: False)
    options = {
        "prebuild_bom_file": str(tmp_path / "sbom-prebuild.cdx.json"),
        "build_bom_file": str(tmp_path / "sbom-build.cdx.json"),
        "postbuild_bom_file": str(tmp_path / "sbom-postbuild.cdx.json"),
        "project_type": ["go"],
        "reachability_analyzer": "SemanticReachability",
        "profile": "research",
        "include_crypto": True,
    }
    bom_mod.create_lifecycle_boms(cdxgen_mod.CdxgenGenerator, str(tmp_path), options)

    def analyzes(stage):
        args = invocations[stage]
        found = {
            "--profile=research" in args,
            "--include-crypto" in args,
            "--semantics-slices-file" in args,
        }
        assert len(found) == 1, args
        return found.pop()

    assert analyzes("--lifecycle=build")
    assert analyzes("--lifecycle=pre-build") is not build_works


def test_lifecycle_container_stage_is_neither_deep_nor_sliced(tmp_path, monkeypatch):
    """The container stage lists the image's packages without the deep pass
    and without atom slices: a deep oci run parses every installed package's
    source and timed out with no container BOM on dep-scan's own image."""
    invocations = []

    def fake_exec_tool(args, *a, **k):
        invocations.append(list(args))
        return cdxgen_mod.BOMResult(success=True)

    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(cdxgen_mod, "exec_tool", fake_exec_tool)
    monkeypatch.setattr(bom_mod, "create_blint_bom", lambda *a, **k: False)
    monkeypatch.setenv("DEPSCAN_SOURCE_IMAGE", "example/image:tag")
    options = {
        "prebuild_bom_file": str(tmp_path / "sbom-prebuild.cdx.json"),
        "build_bom_file": str(tmp_path / "sbom-build.cdx.json"),
        "postbuild_bom_file": str(tmp_path / "sbom-postbuild.cdx.json"),
        "container_bom_file": str(tmp_path / "sbom-container.cdx.json"),
        "project_type": ["python"],
        "reachability_analyzer": "SemanticReachability",
        "profile": "research",
    }
    bom_mod.create_lifecycle_boms(cdxgen_mod.CdxgenGenerator, str(tmp_path), options)
    container = [a for a in invocations if "example/image:tag" in a]
    build = [a for a in invocations if "--lifecycle=build" in a]
    assert len(container) == 1
    assert "--deep" not in container[0]
    assert not any(arg.endswith("-slices-file") for arg in container[0])
    # The source stages keep their slices.
    assert any("--reachables-slices-file" in a for a in build)


# ---------------------------------------------------------------------------
# golem and rusi fallbacks
# ---------------------------------------------------------------------------


def _skipped_run(captured):
    def fake_run(src_dir, report_path, **kwargs):
        captured.update(kwargs)
        return SimpleNamespace(skipped=True, success=False, command_output="")

    return fake_run


@pytest.mark.parametrize("value, expected", [("false", False), ("true", True), (True, True)])
def test_golem_fallback_reads_deep_through_deep_enabled(monkeypatch, tmp_path, value, expected):
    """The string "false" the lifecycle stages pass is not a deep run."""
    import xbom_lib.golem as golem_mod

    captured = {}
    monkeypatch.setattr(golem_mod, "run_golem", _skipped_run(captured))
    options = {"deep": value}
    assert bom_mod._run_golem_fallback(str(tmp_path), str(tmp_path), options, None, None) is None
    assert captured["deep"] is expected


@pytest.mark.parametrize("deep", [True, "true"])
def test_rusi_fallback_keeps_the_stable_backend_on_a_deep_run(monkeypatch, tmp_path, deep):
    """Only ``--backend compiler`` in the [tools.rusi] arguments selects the
    backend that builds the target; the internal deep option does not."""
    import xbom_lib.rusi as rusi_mod

    captured = {}
    monkeypatch.setattr(rusi_mod, "run_rusi", _skipped_run(captured))
    options = {"deep": deep}
    assert bom_mod._run_rusi_fallback(str(tmp_path), str(tmp_path), options, None, None) is None
    assert captured["backend"] == "stable"
    captured.clear()
    options = {"deep": deep, "tools": {"rusi": {"args": ["--backend", "compiler"]}}}
    assert bom_mod._run_rusi_fallback(str(tmp_path), str(tmp_path), options, None, None) is None
    assert captured["extra_args"] == ["--backend", "compiler"]
