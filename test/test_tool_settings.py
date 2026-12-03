"""The ``[tools.<name>]`` tables of depscan.toml.

The tables give the tools dep-scan runs extra arguments and environment
variables. These tests cover how the tables are read and checked, what each
runner puts on its command line and in its environment, how the cdxgen table
combines with ``--cdxgen-args`` and the exclusion logic, the manifest
redaction, and the removal of the three tool flags the tables replace.
"""

import json
import os
import sys
from argparse import Namespace
from subprocess import CompletedProcess
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from depscan import cli
from depscan.cli_options import build_parser
from depscan.commands import checks as checks_table
from depscan.commands.scan import resolved_namespace
from depscan.lib import bom as bom_mod
from depscan.lib import cdx_audit, pipeline, scan_directory
from depscan.lib.exclusions import ExclusionSet
from xbom_lib import cdxgen as cdxgen_mod
from xbom_lib import dosai as dosai_mod
from xbom_lib import golem as golem_mod
from xbom_lib import kosi as kosi_mod
from xbom_lib import rusi as rusi_mod
from xbom_lib import tool_settings
from xbom_lib.tool_settings import ToolSettingsError


def run_main(monkeypatch, argv):
    """Run ``main`` with ``argv`` after the program name; the exit code."""
    monkeypatch.setattr(sys, "argv", ["depscan", *argv])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    return excinfo.value.code


# --- reading and checking the tables ---------------------------------------------


def test_a_valid_table_is_normalized():
    tools = {
        "golem": {"args": ["--dataflow-max-slices", "500"], "env": {"GOFLAGS": "-mod=mod"}},
        "rusi": {"args": ["--backend", "compiler"]},
    }
    assert tool_settings.validate(tools) == {
        "golem": {
            "args": ("--dataflow-max-slices", "500"),
            "env": {"GOFLAGS": "-mod=mod"},
        },
        "rusi": {"args": ("--backend", "compiler"), "env": {}},
    }


def test_no_tools_configuration_is_empty():
    assert tool_settings.validate(None) == {}
    assert tool_settings.validate({}) == {}
    assert tool_settings.extra_args({}, "golem") == []
    assert tool_settings.extra_env(Namespace(tools=None), "golem") == {}


def test_an_unknown_tool_names_the_known_ones():
    with pytest.raises(ToolSettingsError) as excinfo:
        tool_settings.validate({"gradle": {"args": ["--info"]}})
    message = str(excinfo.value)
    assert "[tools.gradle]" in message
    for tool in tool_settings.KNOWN_TOOLS:
        assert tool in message
    assert "atom" in message


@pytest.mark.parametrize(
    "tools, fragment",
    [
        ("golem", "[tools] must be a table"),
        ({"golem": ["--x"]}, "[tools.golem] must be a table"),
        ({"golem": {"argz": []}}, "unknown key 'argz'"),
        ({"golem": {"args": "--max-slices 5"}}, "must be a list of strings"),
        ({"golem": {"args": ["--ok", 5]}}, "item 2 is int"),
        ({"golem": {"env": ["A=1"]}}, "must be a table of strings"),
        ({"golem": {"env": {"A": 1}}}, "must be a string; got int"),
        ({"golem": {"env": {"A=B": "1"}}}, "unusable variable name"),
        ({"rusi": {"args": ["--backend", "llvm"]}}, "must be one of stable, compiler"),
    ],
)
def test_wrong_shapes_are_refused(tools, fragment):
    with pytest.raises(ToolSettingsError) as excinfo:
        tool_settings.validate(tools)
    assert fragment in str(excinfo.value)


#: One argument dep-scan owns for each tool, in the spellings a user may write.
OWNED_CASES = [
    ("cdxgen", ["-o", "x.json"], "-o"),
    ("cdxgen", ["--output=x.json"], "--output"),
    ("cdxgen", ["--no-install-deps"], "--no-install-deps"),
    ("cdxgen", ["--introspect-json", "x"], "--introspect-json"),
    ("cdxgen", ["--usages-slices-file", "x"], "--usages-slices-file"),
    ("cdx-audit", ["--report-file", "x"], "--report-file"),
    ("cdx-audit", ["--bom-dir=x"], "--bom-dir"),
    ("dosai", ["--path", "x"], "--path"),
    ("dosai", ["--o", "x"], "--o"),
    ("golem", ["--out", "x"], "--out"),
    ("golem", ["-dir", "x"], "-dir"),
    ("golem", ["--format=sarif"], "--format"),
    ("golem", ["--include-all-flows=false"], "--include-all-flows"),
    ("kosi", ["--out", "x"], "--out"),
    ("kosi", ["--backend", "resolved"], "--backend"),
    ("rusi", ["--dir", "x"], "--dir"),
    ("rusi", ["--out=x"], "--out"),
]


@pytest.mark.parametrize("tool, args, flag", OWNED_CASES)
def test_an_argument_dep_scan_owns_is_refused_with_its_name_and_tool(tool, args, flag):
    with pytest.raises(ToolSettingsError) as excinfo:
        tool_settings.validate({tool: {"args": args}})
    message = str(excinfo.value)
    assert flag in message
    assert f"[tools.{tool}]" in message
    assert "set by dep-scan" in message


def test_an_owned_name_is_only_refused_for_its_own_tool():
    # --backend is dep-scan's for kosi and the user's for rusi; --out is
    # golem's and not cdxgen's.
    assert tool_settings.validate({"rusi": {"args": ["--backend", "compiler"]}})
    assert tool_settings.validate({"cdxgen": {"args": ["--out", "x"]}})
    # A value that only looks like a flag is not an argument name.
    assert tool_settings.validate({"golem": {"args": ["--dataflow-max-slices", "5"]}})


def test_environment_variables_that_place_cdxgen_output_are_refused():
    with pytest.raises(ToolSettingsError) as excinfo:
        tool_settings.validate({"cdxgen": {"env": {"ATOM_TOOLS_WORK_DIR": "/x"}}})
    assert "ATOM_TOOLS_WORK_DIR" in str(excinfo.value)


def test_every_known_tool_has_an_owned_table():
    assert set(tool_settings.OWNED_ARGUMENTS) == set(tool_settings.KNOWN_TOOLS)


# --- the config file ---------------------------------------------------------------


TOOLS_TOML = """
severity = "high"

[tools.golem]
args = ["--dataflow-max-slices", "500"]
env = { GOFLAGS = "-mod=mod" }

[tools.cdx-audit]
args = ["--fail-severity", "high"]
"""


def _write_config(tmp_path, text=TOOLS_TOML):
    path = tmp_path / "depscan.toml"
    path.write_text(text)
    return str(path)


def test_the_tools_table_is_not_flattened_into_options(tmp_path):
    parsed = build_parser().parse_args(["--config", _write_config(tmp_path)])
    assert parsed.severity == "high"
    assert parsed.tools == {
        "golem": {"args": ["--dataflow-max-slices", "500"], "env": {"GOFLAGS": "-mod=mod"}},
        "cdx-audit": {"args": ["--fail-severity", "high"]},
    }
    for bogus in ("golem", "args", "env", "cdx_audit", "GOFLAGS"):
        assert not hasattr(parsed, bogus)


def test_without_a_table_tools_is_none(tmp_path):
    parsed = build_parser().parse_args(["--config", _write_config(tmp_path, 'severity = "low"\n')])
    assert parsed.tools is None


def test_scan_refuses_an_unknown_tool_before_any_scan_work(monkeypatch, capsys, tmp_path):
    config = _write_config(tmp_path, '[tools.gradle]\nargs = ["--info"]\n')
    code = run_main(monkeypatch, ["scan", str(tmp_path / "missing"), "--config", config])
    assert code == 2
    err = capsys.readouterr().err
    assert "[tools.gradle]" in err
    assert "cdxgen, cdx-audit, dosai, golem, kosi, rusi" in err


def test_scan_refuses_an_owned_argument_in_json_format(monkeypatch, capsys, tmp_path):
    config = _write_config(tmp_path, '[tools.golem]\nargs = ["--out", "/tmp/x.json"]\n')
    code = run_main(
        monkeypatch,
        ["scan", str(tmp_path), "--config", config, "--format", "json"],
    )
    assert code == 2
    document = json.loads(capsys.readouterr().out)
    assert document["error"]["exitCode"] == 2
    assert "--out" in document["error"]["message"]
    assert "golem" in document["error"]["message"]


def test_config_show_lists_the_tables_and_refuses_a_broken_one(monkeypatch, capsys, tmp_path):
    code = run_main(
        monkeypatch,
        ["config", "show", "--config", _write_config(tmp_path), "--format", "json"],
    )
    assert code == 0
    document = json.loads(capsys.readouterr().out)
    assert document["tools"]["golem"]["env"] == {"GOFLAGS": "-mod=mod"}
    assert "tools" not in document["options"]
    bad = _write_config(tmp_path, '[tools.rusi]\nargs = ["--dir", "x"]\n')
    assert run_main(monkeypatch, ["config", "show", "--config", bad]) == 2
    assert "--dir" in capsys.readouterr().err


def test_the_sample_config_carries_the_tables(tmp_path):
    options = {"severity": "high", "tools": {"golem": {"args": ["--x"], "env": {"A": "b"}}}}
    target = tmp_path / "depscan.toml.sample"
    assert pipeline.write_config_file(options, str(target))
    import tomllib

    written = tomllib.loads(target.read_text())
    assert written["tools"] == {"golem": {"args": ["--x"], "env": {"A": "b"}}}


# --- the removed flags ---------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["--go-analyzer-network", "offline"],
        ["--go-analyzer-cgo"],
        ["--rust-analyzer-backend", "compiler"],
    ],
)
def test_the_removed_tool_flags_are_usage_errors(monkeypatch, capsys, tmp_path, argv):
    assert run_main(monkeypatch, ["scan", str(tmp_path), *argv]) == 2
    assert "unrecognized arguments" in capsys.readouterr().err


@pytest.mark.parametrize(
    "dest", ["go_analyzer_network", "go_analyzer_cgo", "rust_analyzer_backend"]
)
def test_the_removed_options_are_not_defaults_of_the_parser(dest):
    assert not hasattr(build_parser().parse_args([]), dest)


# --- golem ---------------------------------------------------------------------------


@pytest.fixture
def golem_run(monkeypatch, tmp_path):
    """Run golem against a stubbed binary; returns a function that runs it and
    the argument list and environment the tool received."""
    monkeypatch.setattr(golem_mod, "find_golem_binary", lambda logger=None: "/x/golem")
    monkeypatch.setattr(golem_mod, "get_golem_version", lambda binary, logger=None: "2.5.2")
    monkeypatch.setattr(golem_mod, "go_toolchain_available", lambda logger=None: True)
    monkeypatch.setattr(golem_mod, "_peek_report", lambda out_path: (True, "ok"))
    monkeypatch.setattr(golem_mod, "_check_truncation", lambda out_path, logger=None: None)
    for var in ("CGO_ENABLED", "GOFLAGS", "GOPROXY", *golem_mod.CGO_ALLOW_ENV_VARS):
        monkeypatch.delenv(var, raising=False)
    seen: Dict[str, Any] = {}

    def fake_run_tool(args, **kwargs):
        seen["args"] = list(args)
        seen["env"] = kwargs.get("env") or {}
        out = args[args.index("--out") + 1]
        with open(out, "w") as fp:
            fp.write("{}")
        return CompletedProcess(args=args, returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr(golem_mod, "run_tool", fake_run_tool)

    def run(**kwargs):
        result = golem_mod.run_golem(str(tmp_path), str(tmp_path / "golem.json"), **kwargs)
        assert result.success
        return seen

    return run


def test_golem_gets_the_table_arguments_last_and_the_table_environment(golem_run):
    seen = golem_run(
        extra_args=["--dataflow-max-slices", "500"], extra_env={"GOFLAGS": "-mod=mod"}
    )
    args = seen["args"]
    assert args[-2:] == ["--dataflow-max-slices", "500"]
    # dep-scan's own value comes first, so the user's is the last of the two.
    assert args.index("--dataflow-max-slices") < len(args) - 2
    assert seen["env"]["GOFLAGS"] == "-mod=mod"
    assert seen["env"]["CGO_ENABLED"] == "0"


def test_golem_without_a_table_gets_the_hardened_defaults(golem_run):
    seen = golem_run()
    assert "--dataflow-max-slices" in seen["args"]
    assert seen["env"]["GOFLAGS"] == "-mod=readonly"


def test_offline_network_mode_wins_over_the_table_environment(golem_run):
    seen = golem_run(network_mode="offline", extra_env={"GOPROXY": "direct"})
    assert seen["env"]["GOPROXY"] == "off"


def test_the_table_cannot_turn_cgo_on_without_the_opt_in(golem_run, monkeypatch):
    monkeypatch.setenv("CGO_CFLAGS_ALLOW", ".*")
    seen = golem_run(extra_env={"CGO_ENABLED": "1", "CGO_LDFLAGS_ALLOW": ".*"})
    assert seen["env"]["CGO_ENABLED"] == "0"
    assert "CGO_CFLAGS_ALLOW" not in seen["env"]
    assert "CGO_LDFLAGS_ALLOW" not in seen["env"]


def test_the_fallback_hands_the_golem_table_to_the_runner(monkeypatch, tmp_path):
    captured: Dict[str, Any] = {}

    def fake_run_golem(src_dir, report_path, **kwargs):
        captured.update(kwargs)
        return SimpleNamespace(skipped=True, success=False, command_output="")

    monkeypatch.setattr(golem_mod, "run_golem", fake_run_golem)
    options = {
        "tools": {
            "golem": {"args": ["--dataflow-max-slices", "500"], "env": {"GOFLAGS": "-mod=mod"}}
        }
    }
    assert bom_mod._run_golem_fallback(str(tmp_path), str(tmp_path), options, None, None) is None
    assert captured["extra_args"] == ["--dataflow-max-slices", "500"]
    assert captured["extra_env"] == {"GOFLAGS": "-mod=mod"}
    assert captured["allow_cgo"] is False
    assert captured["network_mode"] == "auto"


def test_the_golem_cgo_opt_in_is_the_table_environment(monkeypatch, tmp_path):
    captured: Dict[str, Any] = {}

    def fake_run_golem(src_dir, report_path, **kwargs):
        captured.update(kwargs)
        return SimpleNamespace(skipped=True, success=False, command_output="")

    monkeypatch.setattr(golem_mod, "run_golem", fake_run_golem)
    options = {"tools": {"golem": {"env": {"CGO_ENABLED": "1"}}}}
    bom_mod._run_golem_fallback(str(tmp_path), str(tmp_path), options, None, None)
    assert captured["allow_cgo"] is True


def test_the_offline_profile_still_makes_golem_offline(monkeypatch, tmp_path):
    args = Namespace(profile="offline", checks=None)
    resolution = checks_table.resolve(args, expand=False)
    assert resolution.options["go_analyzer_network"] == "offline"
    cli_args = Namespace(config=str(tmp_path / "none.toml"), profile="offline", checks=None)
    internal, _sources = resolved_namespace(cli_args, resolution)
    captured: Dict[str, Any] = {}

    def fake_run_golem(src_dir, report_path, **kwargs):
        captured.update(kwargs)
        return SimpleNamespace(skipped=True, success=False, command_output="")

    monkeypatch.setattr(golem_mod, "run_golem", fake_run_golem)
    bom_mod._run_golem_fallback(str(tmp_path), str(tmp_path), vars(internal), None, None)
    assert captured["network_mode"] == "offline"


# --- rusi ----------------------------------------------------------------------------


@pytest.fixture
def rusi_run(monkeypatch, tmp_path):
    """Run rusi against a stubbed binary; returns a function that runs it and
    the list of invocations (argument list and environment) the tool got."""
    monkeypatch.setattr(rusi_mod, "find_rusi_binary", lambda logger=None: "/x/rusi")
    monkeypatch.setattr(rusi_mod, "get_rusi_version", lambda binary, logger=None: "2.5.2")
    monkeypatch.setattr(rusi_mod, "_peek_report", lambda out_path: (True, "ok"))
    calls: List[Dict[str, Any]] = []
    state = {"compiler_fails": False}

    def fake_run_tool(args, **kwargs):
        calls.append({"args": list(args), "env": kwargs.get("env") or {}})
        backend = args[args.index("--backend") + 1]
        if backend == "compiler" and state["compiler_fails"]:
            return CompletedProcess(args=args, returncode=1, stdout="build failed", stderr="")
        out = args[args.index("--out") + 1]
        with open(out, "w") as fp:
            fp.write("{}")
        return CompletedProcess(args=args, returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr(rusi_mod, "run_tool", fake_run_tool)

    def run(compiler_fails=False, **kwargs):
        state["compiler_fails"] = compiler_fails
        calls.clear()
        rusi_mod.run_rusi(str(tmp_path), str(tmp_path / "rusi.json"), **kwargs)
        return calls

    return run


def test_rusi_stays_on_the_stable_backend_without_the_table(rusi_run):
    calls = rusi_run()
    assert len(calls) == 1
    assert calls[0]["args"].count("--backend") == 1
    assert calls[0]["args"][calls[0]["args"].index("--backend") + 1] == "stable"


def test_rusi_table_backend_selects_the_compiler_once(rusi_run):
    calls = rusi_run(extra_args=["--backend", "compiler"], extra_env={"RUSTFLAGS": "-Awarnings"})
    assert len(calls) == 1
    args = calls[0]["args"]
    assert args.count("--backend") == 1
    assert args[args.index("--backend") + 1] == "compiler"
    assert calls[0]["env"]["RUSTFLAGS"] == "-Awarnings"


def test_rusi_compiler_failure_retries_on_stable_without_the_table_backend(rusi_run):
    calls = rusi_run(compiler_fails=True, extra_args=["--backend=compiler", "--tests-extra", "1"])
    assert [c["args"][c["args"].index("--backend") + 1] for c in calls] == ["compiler", "stable"]
    for call in calls:
        assert call["args"].count("--backend") == 1
        assert call["args"][-2:] == ["--tests-extra", "1"]


def test_the_rusi_fallback_keeps_stable_unless_the_table_asks(monkeypatch, tmp_path):
    captured: Dict[str, Any] = {}

    def fake_run_rusi(src_dir, report_path, **kwargs):
        captured.clear()
        captured.update(kwargs)
        return SimpleNamespace(skipped=True, success=False, command_output="")

    monkeypatch.setattr(rusi_mod, "run_rusi", fake_run_rusi)
    bom_mod._run_rusi_fallback(str(tmp_path), str(tmp_path), {"deep": True}, None, None)
    assert captured["backend"] == "stable"
    assert captured["extra_args"] == []
    options = {"tools": {"rusi": {"args": ["--backend", "compiler"]}}}
    bom_mod._run_rusi_fallback(str(tmp_path), str(tmp_path), options, None, None)
    assert captured["extra_args"] == ["--backend", "compiler"]


# --- kosi and dosai ------------------------------------------------------------------


def test_kosi_gets_the_table_arguments_and_environment(monkeypatch, tmp_path):
    monkeypatch.setattr(kosi_mod, "find_kosi_binary", lambda logger=None: "/x/kosi")
    monkeypatch.setattr(kosi_mod, "get_kosi_version", lambda binary, logger=None: "4.3.1")
    monkeypatch.setattr(kosi_mod, "_peek_report", lambda out_path: (True, "ok"))
    seen: Dict[str, Any] = {}

    def fake_run_tool(args, **kwargs):
        seen["args"] = list(args)
        seen["env"] = kwargs.get("env")
        out = args[args.index("--out") + 1]
        with open(out, "w") as fp:
            fp.write("{}")
        return CompletedProcess(args=args, returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr(kosi_mod, "run_tool", fake_run_tool)
    result = kosi_mod.run_kosi(
        str(tmp_path),
        str(tmp_path / "kosi.json"),
        extra_args=["--timeout", "9"],
        extra_env={"JAVA_OPTS": "-Xmx2g"},
    )
    assert result.success
    assert seen["args"][-2:] == ["--timeout", "9"]
    assert seen["env"]["JAVA_OPTS"] == "-Xmx2g"


def test_dosai_gets_the_table_arguments_for_both_commands(monkeypatch, tmp_path):
    monkeypatch.setattr(dosai_mod, "find_dosai_binary", lambda logger=None: "/x/dosai")
    monkeypatch.setattr(dosai_mod, "dotnet_runtime_available", lambda **kw: True)
    monkeypatch.setattr(dosai_mod, "get_dosai_version", lambda binary, logger=None: "1.0.0")
    runs: List[Dict[str, Any]] = []

    def fake_run_tool(args, **kwargs):
        runs.append({"args": list(args), "env": kwargs.get("env")})
        out = args[args.index("--o") + 1]
        with open(out, "w") as fp:
            fp.write("{}")
        return CompletedProcess(args=args, returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr(dosai_mod, "run_tool", fake_run_tool)
    result = dosai_mod.run_dosai(
        str(tmp_path),
        str(tmp_path / "out"),
        extra_args=["--verbose"],
        extra_env={"DOTNET_CLI_HOME": "/tmp/h"},
    )
    assert result.success
    assert len(runs) == 2
    for run in runs:
        assert run["args"][-1] == "--verbose"
        assert run["env"]["DOTNET_CLI_HOME"] == "/tmp/h"


# --- cdxgen --------------------------------------------------------------------------


def _generate(monkeypatch, tmp_path, options):
    """Run CdxgenGenerator.generate with a stubbed command; the arguments and
    environment exec_tool received."""
    captured: Dict[str, Any] = {}

    def fake_exec_tool(args, cwd=None, env=None, stdout=None, logger=None):
        captured["args"] = list(args)
        captured["env"] = env
        return cdxgen_mod.BOMResult(success=True, command_output="", returncode=0)

    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(cdxgen_mod, "exec_tool", fake_exec_tool)
    for var in ("CGO_ENABLED", *golem_mod.CGO_ALLOW_ENV_VARS):
        monkeypatch.delenv(var, raising=False)
    generator = cdxgen_mod.CdxgenGenerator(
        str(tmp_path), str(tmp_path / "bom.cdx.json"), options=options
    )
    generator.generate()
    return captured


def test_cdxgen_table_arguments_come_before_cdxgen_args(monkeypatch, tmp_path):
    options = {
        "project_type": ["js"],
        "cdxgen_args": "--exclude **/one/** --required-only",
        "tools": {"cdxgen": {"args": ["--exclude", "**/fixtures/**"]}},
    }
    args = _generate(monkeypatch, tmp_path, options)["args"]
    table = args.index("**/fixtures/**")
    one_off = args.index("**/one/**")
    assert table < one_off
    assert args[table - 1] == "--exclude"
    assert args[one_off - 1] == "--exclude"
    assert args.index("--required-only") > one_off
    # Both come after dep-scan's own arguments and before the source directory.
    assert args.index("--no-install-deps") < table
    assert args.index("--introspect") > args.index("--required-only")


def test_cdxgen_table_environment_merges_over_the_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("NPM_CONFIG_REGISTRY", "https://host.example")
    options = {
        "project_type": ["js"],
        "tools": {
            "cdxgen": {
                "env": {"NPM_CONFIG_REGISTRY": "https://mirror.example", "CGO_ENABLED": "1"}
            }
        },
    }
    env = _generate(monkeypatch, tmp_path, options)["env"]
    assert env["NPM_CONFIG_REGISTRY"] == "https://mirror.example"
    # The cgo rule is applied after the table: only [tools.golem] opts in.
    assert env["CGO_ENABLED"] == "0"


def test_cdxgen_remote_scans_keep_secure_mode_over_the_table(monkeypatch, tmp_path):
    options = {
        "project_type": ["js"],
        "url": "https://example.com/repo.git",
        "tools": {"cdxgen": {"env": {"CDXGEN_SECURE_MODE": "false"}}},
    }
    assert _generate(monkeypatch, tmp_path, options)["env"]["CDXGEN_SECURE_MODE"] == "true"


def test_the_exclusion_set_reads_the_table_and_the_one_off_arguments():
    options = {
        "cdxgen_args": "--exclude **/one/**",
        "tools": {"cdxgen": {"args": ["--exclude", "**/fixtures/**"]}},
    }
    exclusions = ExclusionSet.from_options(options, env={}, cwd="/nonexistent")
    assert exclusions.patterns == ("**/fixtures/**", "**/one/**")
    assert "[tools.cdxgen] args" in exclusions.describe()
    assert exclusions.excludes("a/fixtures/b")
    assert exclusions.excludes("one/b")
    only_table = ExclusionSet.from_options(
        {"tools": {"cdxgen": {"args": ["--exclude=**/fixtures/**"]}}}, env={}, cwd="/nonexistent"
    )
    assert only_table.patterns == ("**/fixtures/**",)


def test_the_container_command_names_table_variables_without_their_values(monkeypatch, tmp_path):
    monkeypatch.setenv("CDXGEN_TEMP_DIR", str(tmp_path))
    options = {
        "project_type": ["js"],
        "tools": {"cdxgen": {"args": ["--exclude", "x"], "env": {"REGISTRY_TOKEN": "s3cret"}}},
    }
    generator = cdxgen_mod.CdxgenImageBasedGenerator(
        str(tmp_path), str(tmp_path / "bom.cdx.json"), options=options
    )
    image, args = generator._container_run_cmd()
    assert "REGISTRY_TOKEN" in args
    assert not any("s3cret" in part for part in args)
    assert args.index("REGISTRY_TOKEN") < args.index(image)
    assert args[args.index("x") - 1] == "--exclude"
    assert generator._container_env()["REGISTRY_TOKEN"] == "s3cret"


def test_the_cdxgen_server_request_never_carries_the_tables(monkeypatch, tmp_path):
    posted: Dict[str, Any] = {}

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def post(self, url, json=None, headers=None):
            posted.update(json or {})
            return SimpleNamespace(status_code=500)

    monkeypatch.setattr(cdxgen_mod.httpx, "Client", FakeClient)
    options = {
        "cdxgen_server": "http://localhost:9090",
        "project_type": ["js"],
        "tools": {"cdxgen": {"env": {"TOKEN": "s3cret"}}},
    }
    cdxgen_mod.CdxgenServerGenerator(
        str(tmp_path), str(tmp_path / "bom.cdx.json"), options=options
    ).generate()
    assert posted
    assert "tools" not in posted


# --- cdx-audit -----------------------------------------------------------------------


def test_run_cdx_audit_merges_the_environment(monkeypatch, tmp_path):
    report = tmp_path / "audit.json"
    seen: Dict[str, Any] = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["env"] = kwargs["env"]
        report.write_text(json.dumps({"summary": {}, "results": []}))
        return CompletedProcess(args=argv, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(cdx_audit.subprocess, "run", fake_run)
    cdx_audit.run_cdx_audit(
        "cdx-audit",
        ["--bom", "b.json", "--report", "json", "--report-file", str(report), "--x"],
        env={"CDX_TOKEN": "t"},
    )
    assert seen["env"]["CDX_TOKEN"] == "t"
    assert seen["env"]["PATH"] == os.environ["PATH"]
    assert seen["argv"][-1] == "--x"


def test_the_audit_stage_appends_the_table_arguments(monkeypatch, tmp_path):
    seen: Dict[str, Any] = {}

    def fake_run_cdx_audit(cmd, args, env=None):
        seen["args"] = args
        seen["env"] = env
        raise cdx_audit.CdxAuditError("stop here")

    monkeypatch.setattr(cdx_audit, "run_cdx_audit", fake_run_cdx_audit)
    ctx = SimpleNamespace(
        depscan_options={
            "tools": {"cdx-audit": {"args": ["--fail-severity", "high"], "env": {"A": "b"}}}
        }
    )
    with pytest.raises(cdx_audit.CdxAuditError):
        pipeline._run_audit(
            "cdx-audit",
            ["--bom", "b.json", "--report-file", "r.json"],
            "r.json",
            name="direct",
            version="13",
            ctx=ctx,
        )
    assert seen["args"] == [
        "--bom",
        "b.json",
        "--report-file",
        "r.json",
        "--fail-severity",
        "high",
    ]
    assert seen["env"] == {"A": "b"}


# --- the manifest --------------------------------------------------------------------


def test_the_manifest_records_which_tools_got_settings_without_values():
    options = {
        "severity": "high",
        "tools": {
            "golem": {"args": ["--x", "s3cret"], "env": {"TOKEN": "s3cret"}},
            "rusi": {"args": ["--backend", "compiler"]},
            "kosi": {},
        },
    }
    recorded = scan_directory.redact_options(options)["tools"]
    assert recorded == {
        "golem": {"args": "<redacted>", "env": "<redacted>"},
        "rusi": {"args": "<redacted>"},
    }
    assert "s3cret" not in json.dumps(recorded)


def test_a_default_run_records_no_tools():
    assert scan_directory.redact_options({"tools": None})["tools"] is None
    assert scan_directory.redact_options({"tools": {}})["tools"] is None


def test_a_retired_tool_variable_names_its_table_entry():
    """The variables the removed flags read are no longer honoured, so a set
    one is named with the [tools] entry that replaces it."""
    from xbom_lib import tool_settings

    messages = tool_settings.retired_env_messages(
        {"DEPSCAN_RUSI_BACKEND": "compiler", "DEPSCAN_GO_ANALYZER_CGO": "", "PATH": "/bin"}
    )
    assert messages == [
        'DEPSCAN_RUSI_BACKEND is no longer read; use [tools.rusi] args = ["--backend", '
        '"<stable|compiler>"] in depscan.toml'
    ]
    assert tool_settings.retired_env_messages({}) == []
