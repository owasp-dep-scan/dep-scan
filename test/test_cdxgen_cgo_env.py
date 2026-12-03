"""Unit tests for the cgo rule on every local cdxgen invocation.

cdxgen may run golem for a Go project, and a cdxgen release before the
matching golem fix passes its whole environment to golem, so every cdxgen
environment dep-scan builds must carry cgo off unless the operator opted in
with CGO_ENABLED in [tools.golem] env. The rule itself lives in xbom_lib.golem.apply_cgo_env;
these tests cover the wiring at each invocation site.
"""

from subprocess import CompletedProcess

from xbom_lib import cdxgen as cdxgen_mod
from xbom_lib.golem import CGO_ALLOW_ENV_VARS


#: The [tools] configuration that opts into cgo.
CGO_OPT_IN = {"golem": {"env": {"CGO_ENABLED": "1"}}}


def _clear_cgo_env(monkeypatch):
    monkeypatch.delenv("CGO_ENABLED", raising=False)
    for var in CGO_ALLOW_ENV_VARS:
        monkeypatch.delenv(var, raising=False)


def _generate_with_captured_env(monkeypatch, tmp_path, options):
    """Run CdxgenGenerator.generate with a stubbed cdxgen command and return
    the environment exec_tool received."""
    captured = {}

    def fake_exec_tool(args, cwd=None, env=None, stdout=None, logger=None):
        captured["env"] = env
        return cdxgen_mod.BOMResult(success=True, command_output="", returncode=0)

    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(cdxgen_mod, "exec_tool", fake_exec_tool)
    gen = cdxgen_mod.CdxgenGenerator(
        str(tmp_path), str(tmp_path / "bom.cdx.json"), options=options
    )
    gen.generate()
    env = captured.get("env")
    assert env is not None, "cdxgen was not started"
    return env


def _container_env_values(run_command_args):
    """The environment arguments handed to ``docker run -e``.

    Each value is either ``NAME`` (forwarded from the host) or
    ``NAME=VALUE`` (explicit).
    """
    values = []
    for i, arg in enumerate(run_command_args):
        if arg == "-e" and i + 1 < len(run_command_args):
            values.append(run_command_args[i + 1])
    return values


def test_cdxgen_env_forces_cgo_off_over_host_env(monkeypatch, tmp_path):
    """The local cdxgen run gets CGO_ENABLED=0 and no CGO_*_ALLOW, even when
    the host environment sets them."""
    _clear_cgo_env(monkeypatch)
    monkeypatch.setenv("CGO_ENABLED", "1")
    monkeypatch.setenv("CGO_CFLAGS_ALLOW", ".*")
    env = _generate_with_captured_env(monkeypatch, tmp_path, {"project_type": ["go"]})
    assert env["CGO_ENABLED"] == "0"
    for var in CGO_ALLOW_ENV_VARS:
        assert var not in env


def test_cdxgen_env_cgo_opt_in_keeps_host_values(monkeypatch, tmp_path):
    """With the [tools.golem] cgo opt-in the run keeps the host's CGO_ENABLED and
    CGO_*_ALLOW values."""
    _clear_cgo_env(monkeypatch)
    monkeypatch.setenv("CGO_ENABLED", "1")
    monkeypatch.setenv("CGO_LDFLAGS_ALLOW", "-Wl,.*")
    env = _generate_with_captured_env(
        monkeypatch, tmp_path, {"project_type": ["go"], "tools": CGO_OPT_IN}
    )
    assert env["CGO_ENABLED"] == "1"
    assert env["CGO_LDFLAGS_ALLOW"] == "-Wl,.*"


def test_version_probe_env_has_cgo_off(monkeypatch):
    """The cdxgen version probe runs with cgo off regardless of the host
    environment; the probe never scans code, so there is no opt-in here."""
    _clear_cgo_env(monkeypatch)
    monkeypatch.setenv("CGO_ENABLED", "1")
    monkeypatch.setenv("CGO_CFLAGS_ALLOW", ".*")
    captured = {}

    def fake_run(full_cmd, **kwargs):
        captured["env"] = kwargs.get("env", {})
        return CompletedProcess(
            args=full_cmd, returncode=0, stdout="CycloneDX Generator v13.8.0", stderr=""
        )

    monkeypatch.setattr("subprocess.run", fake_run)
    cdxgen_mod._version_probe_cache.clear()
    assert cdxgen_mod.cdxgen_version("cdxgen") == "13.8.0"
    assert captured["env"]["CGO_ENABLED"] == "0"
    assert "CGO_CFLAGS_ALLOW" not in captured["env"]


# ---------------------------------------------------------------------------
# The cdxgen container image gets the rule through -e arguments
# ---------------------------------------------------------------------------


def _container_args(monkeypatch, tmp_path, options):
    monkeypatch.setenv("CDXGEN_TEMP_DIR", str(tmp_path))
    gen = cdxgen_mod.CdxgenImageBasedGenerator(
        str(tmp_path), str(tmp_path / "bom.cdx.json"), options=options
    )
    _, run_command_args = gen._container_run_cmd()
    return run_command_args


def test_container_gets_cgo_disabled_by_default(monkeypatch, tmp_path):
    """The default run passes -e CGO_ENABLED=0 into the container exactly
    once and never forwards the host's CGO_*_ALLOW values."""
    _clear_cgo_env(monkeypatch)
    monkeypatch.setenv("CGO_ENABLED", "1")
    monkeypatch.setenv("CGO_CFLAGS_ALLOW", ".*")
    args = _container_args(monkeypatch, tmp_path, {"project_type": ["go"]})
    values = _container_env_values(args)
    assert "CGO_ENABLED=0" in values
    assert sum(1 for v in values if v.split("=")[0] == "CGO_ENABLED") == 1
    for var in CGO_ALLOW_ENV_VARS:
        assert not any(v.split("=")[0] == var for v in values), values


def test_container_cgo_opt_in_forwards_host_values(monkeypatch, tmp_path):
    """With the [tools.golem] cgo opt-in the container receives the host's CGO_ENABLED
    set to 1 and the host's CGO_*_ALLOW variables, forwarded by name."""
    _clear_cgo_env(monkeypatch)
    monkeypatch.setenv("CGO_ENABLED", "1")
    monkeypatch.setenv("CGO_CFLAGS_ALLOW", ".*")
    args = _container_args(
        monkeypatch, tmp_path, {"project_type": ["go"], "tools": CGO_OPT_IN}
    )
    values = _container_env_values(args)
    # The allow variables are forwarded by name, so docker reads the value
    # from the environment and the value never appears on the command line.
    assert "CGO_ENABLED=1" in values
    assert "CGO_CFLAGS_ALLOW" in values
    assert not any(".*" in v for v in values), values


def test_container_cgo_opt_in_defaults_cgo_enabled(monkeypatch, tmp_path):
    """Without a host value the opt-in enables cgo inside the container."""
    _clear_cgo_env(monkeypatch)
    args = _container_args(
        monkeypatch, tmp_path, {"project_type": ["go"], "tools": CGO_OPT_IN}
    )
    assert "CGO_ENABLED=1" in _container_env_values(args)


def _generate_with_captured_args(monkeypatch, tmp_path, options):
    """Run CdxgenGenerator.generate with a stubbed cdxgen command and return
    the argument list exec_tool received."""
    captured = {}

    def fake_exec_tool(args, cwd=None, env=None, stdout=None, logger=None):
        captured["args"] = list(args)
        return cdxgen_mod.BOMResult(success=True, command_output="", returncode=0)

    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(cdxgen_mod, "exec_tool", fake_exec_tool)
    gen = cdxgen_mod.CdxgenGenerator(
        str(tmp_path), str(tmp_path / "bom.cdx.json"), options=options
    )
    gen.generate()
    args = captured.get("args")
    assert args is not None, "cdxgen was not started"
    return args


def test_per_root_run_is_no_recurse_with_its_own_slices_dir(monkeypatch, tmp_path):
    """A per-project run passes --no-recurse and points every slices file
    into the project's own slices directory, so two roots' runs never read
    or overwrite each other's slices."""
    slices_dir = tmp_path / "reports" / "slices" / "js" / "services_web"
    args = _generate_with_captured_args(
        monkeypatch,
        tmp_path,
        {
            "project_type": ["js"],
            "profile": "research",
            "no_recurse": True,
            "slices_prefix": "js-services_web",
            "slices_dir": str(slices_dir),
        },
    )
    assert "--no-recurse" in args
    for kind in ("deps", "usages", "callsites", "data-flow", "reachables", "semantics"):
        assert str(slices_dir / f"{kind}.slices.json") in " ".join(args)


def test_single_root_run_keeps_the_recursive_default(monkeypatch, tmp_path):
    """A scan of a single project keeps today's recursive invocation: the
    argument list carries no --no-recurse and the slices files live in the
    type's slices directory under the token root."""
    slices_dir = tmp_path / "reports" / "slices" / "js" / "root"
    args = _generate_with_captured_args(
        monkeypatch,
        tmp_path,
        {"project_type": ["js"], "profile": "research", "slices_dir": str(slices_dir)},
    )
    assert "--no-recurse" not in args
    assert str(slices_dir / "usages.slices.json") in " ".join(args)
