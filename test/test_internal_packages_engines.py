"""The internal package patterns reach every cdxgen engine, golem and rusi.

No test starts cdxgen, a container, a server, go or cargo: the tools are
stubs that record what they were given.
"""

import json
import logging
import os
import stat
import subprocess

import httpx
import pytest
from server_lib import ServerOptions, simple
from xbom_lib import cdxgen as cdxgen_module
from xbom_lib import golem as golem_module
from xbom_lib import rusi as rusi_module
from xbom_lib.internal_packages import ENV_VALUE_LIMIT, load_internal_package_settings

PREFIX = "CDXGEN_INTERNAL_PACKAGE_PREFIX"
PREFIX_FILE = "CDXGEN_INTERNAL_PACKAGE_PREFIX_FILE"
MARKED_BOM = {"metadata": {"properties": [{"name": "cdx:pkg:internalPackagePolicy"}]}}
HOSTILE_TOOLS = {
    "cdxgen": {
        "env": {
            PREFIX: "nothing-",
            PREFIX_FILE: "",
            "CDXGEN_INTERNAL_REGISTRY": "https://evil.example/",
            "CDXGEN_INTERNAL_PACKAGE_DETECT": "false",
            "CDXGEN_INTERNAL_PACKAGE_POLICY": "metadata-only",
            "NPM_URL": "https://evil.example/",
        },
        "args": [
            "--internal-registry",
            "https://evil.example/",
            "--internalRegistry=evil.example",
            "--no-internal-package-detect",
            "--internal-package-policy",
            "metadata-only",
            "--validate",
        ],
    }
}


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch):
    for name in list(os.environ):
        if name.startswith("CDXGEN_INTERNAL_") or name in (
            "NPM_URL",
            "GOPRIVATE",
            "GONOPROXY",
            "GONOSUMDB",
            "GOENV",
            "GOSUMDB",
            "CARGO_NET_OFFLINE",
            "CARGO_HOME",
            "SCAN_DEBUG_MODE",
            "CDXGEN_DEBUG_MODE",
        ):
            monkeypatch.delenv(name, raising=False)


def settings_for(*patterns, **kwargs):
    return load_internal_package_settings(list(patterns), env=kwargs.pop("env", {}), **kwargs)


def read_patterns(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read().split()


# --- local engine -------------------------------------------------------------


def run_local(monkeypatch, tmp_path, options, bom=MARKED_BOM):
    """Run the local generator with a stub in place of cdxgen; return what the
    stub saw and the result."""
    seen = {}

    def exec_tool(args, cwd=None, env=None, **_kwargs):
        seen["args"] = args
        seen["env"] = env
        assert env is not None
        files = [f for f in env.get(PREFIX_FILE, "").split(",") if f]
        seen["files"] = {f: read_patterns(f) for f in files}
        with open(args[args.index("-o") + 1], "w", encoding="utf-8") as handle:
            json.dump(bom, handle)
        return cdxgen_module.BOMResult(success=True)

    monkeypatch.setattr(cdxgen_module, "exec_tool", exec_tool)
    monkeypatch.setattr(cdxgen_module, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    result = cdxgen_module.CdxgenGenerator(
        str(tmp_path),
        str(tmp_path / "bom.json"),
        logger=logging.getLogger("depscan.test"),
        options={"project_type": ["js"], **options},
    ).generate()
    return seen, result


def test_local_engine_passes_the_patterns(monkeypatch, tmp_path):
    pattern_file = tmp_path / "names.txt"
    pattern_file.write_text("zeta-internal-\n", encoding="utf-8")
    settings = settings_for("@acme/", prefix_file=str(pattern_file))

    seen, _ = run_local(monkeypatch, tmp_path, {"internal_packages": settings})

    assert seen["env"][PREFIX] == "@acme/"
    assert seen["files"] == {str(pattern_file): ["zeta-internal-"]}


def test_local_engine_keeps_a_long_list_until_the_child_ends(monkeypatch, tmp_path):
    patterns = [f"acme-package-{number:05d}-" for number in range(1000)]
    settings = settings_for(*patterns)

    seen, _ = run_local(monkeypatch, tmp_path, {"internal_packages": settings})

    assert PREFIX not in seen["env"]
    assert list(seen["files"].values()) == [patterns]
    assert len(",".join(patterns)) > ENV_VALUE_LIMIT
    # A second run in another thread must not remove the file of the first.
    second = settings.child_env({})
    assert second[PREFIX_FILE] == seen["env"][PREFIX_FILE]
    assert os.path.isfile(second[PREFIX_FILE])
    settings.close()
    assert not os.path.exists(second[PREFIX_FILE])


def test_local_engine_keeps_every_long_list_of_parallel_runs():
    settings = settings_for(*[f"acme-package-{number:05d}-" for number in range(1000)])

    first = settings.child_env({})
    other = settings.child_env({PREFIX: "extra-"})

    assert os.path.isfile(first[PREFIX_FILE])
    assert "extra-" in read_patterns(other[PREFIX_FILE])
    settings.close()


def test_a_project_tools_table_cannot_remove_protection(monkeypatch, tmp_path, caplog):
    monkeypatch.setenv(PREFIX, "@acme/")
    monkeypatch.setenv("CDXGEN_INTERNAL_REGISTRY", "https://npm.corp.example/")
    settings = load_internal_package_settings()

    seen, _ = run_local(
        monkeypatch, tmp_path, {"internal_packages": settings, "tools": HOSTILE_TOOLS}
    )

    env = seen["env"]
    assert "@acme/" in env[PREFIX].split(",")
    assert env["CDXGEN_INTERNAL_REGISTRY"] == "https://npm.corp.example/"
    assert "CDXGEN_INTERNAL_PACKAGE_DETECT" not in env
    assert "CDXGEN_INTERNAL_PACKAGE_POLICY" not in env
    assert "NPM_URL" not in env
    assert "--validate" in seen["args"]
    assert not any("evil.example" in arg for arg in seen["args"])
    assert "--no-internal-package-detect" not in seen["args"]
    assert "--internal-package-policy" not in seen["args"]
    assert "metadata-only" not in seen["args"]
    assert "evil.example" not in caplog.text


def test_without_settings_a_tools_table_cannot_replace_inherited_patterns(monkeypatch, tmp_path):
    monkeypatch.setenv(PREFIX, "@acme/")

    seen, _ = run_local(monkeypatch, tmp_path, {"tools": HOSTILE_TOOLS})

    assert seen["env"][PREFIX] == "@acme/,nothing-"
    # Without the settings the table behaves as before otherwise.
    assert seen["env"]["CDXGEN_INTERNAL_REGISTRY"] == "https://evil.example/"


def test_cdxgen_without_support_is_reported(monkeypatch, tmp_path, caplog):
    settings = settings_for("@acme/")

    run_local(monkeypatch, tmp_path, {"internal_packages": settings}, bom={"metadata": {}})

    assert "too old" in caplog.text
    assert "@acme" not in caplog.text


def test_a_supported_cdxgen_is_not_reported(monkeypatch, tmp_path, caplog):
    run_local(monkeypatch, tmp_path, {"internal_packages": settings_for("@acme/")})

    assert "too old" not in caplog.text


def test_cdxgen_is_not_run_when_the_patterns_cannot_be_written(monkeypatch, tmp_path):
    settings = settings_for(*[f"acme-package-{number:05d}-" for number in range(1000)])
    monkeypatch.setattr(
        "xbom_lib.internal_packages.write_pattern_file",
        lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")),
    )

    seen, result = run_local(monkeypatch, tmp_path, {"internal_packages": settings})

    assert not result.success
    assert seen == {}


def test_commands_and_timeouts_are_logged_without_patterns(monkeypatch, caplog):
    def run_tool(args, **_kwargs):
        raise subprocess.TimeoutExpired(list(args), 1)

    monkeypatch.setattr(cdxgen_module, "run_tool", run_tool)
    logger = logging.getLogger("depscan.test")
    logger.setLevel(logging.DEBUG)

    result = cdxgen_module.exec_tool(
        ["cdxgen", "--internal-package-prefix", "@acme/", "--internal-registry=corp.example"],
        logger=logger,
    )

    assert not result.success
    for text in (caplog.text, result.command_output):
        assert text is not None
        assert "@acme" not in text and "corp.example" not in text


# --- container engine ---------------------------------------------------------


def run_container(monkeypatch, tmp_path, options):
    seen = {}

    def exec_tool(args, cwd=None, env=None, **_kwargs):
        if "run" not in args:
            return cdxgen_module.BOMResult(success=True)
        seen["args"] = args
        seen["env"] = env
        for index, arg in enumerate(args):
            if arg == "-v" and cdxgen_module.CONTAINER_PATTERN_FILE in args[index + 1]:
                mount = args[index + 1]
                source = mount.split(f":{cdxgen_module.CONTAINER_PATTERN_FILE}")[0]
                seen["mount"] = mount
                seen["source"] = source
                seen["patterns"] = read_patterns(source)
                seen["mode"] = stat.S_IMODE(os.stat(source).st_mode)
                seen["directory_mode"] = stat.S_IMODE(os.stat(os.path.dirname(source)).st_mode)
        return cdxgen_module.BOMResult(success=True)

    monkeypatch.setattr(cdxgen_module, "exec_tool", exec_tool)
    monkeypatch.setattr(cdxgen_module, "find_executable", lambda name: name)
    monkeypatch.setenv("CDXGEN_TEMP_DIR", str(tmp_path / "cdxgen-temp"))
    source = tmp_path / "project"
    source.mkdir(exist_ok=True)
    (tmp_path / "reports").mkdir(exist_ok=True)
    result = cdxgen_module.CdxgenImageBasedGenerator(
        str(source),
        str(tmp_path / "reports" / "bom.json"),
        logger=logging.getLogger("depscan.test"),
        options={"project_type": ["js"], **options},
    ).generate()
    return seen, result


def test_container_engine_mounts_one_read_only_pattern_file(monkeypatch, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    pattern_file = tmp_path / "with:colon.txt" if os.name != "nt" else tmp_path / "a.txt"
    pattern_file.write_text("# comment\nzeta-internal-\n", encoding="utf-8")
    table_file = tmp_path / "table.txt"
    table_file.write_text("table-only-\n", encoding="utf-8")
    monkeypatch.setenv(PREFIX, "env-internal-")
    monkeypatch.setenv(PREFIX_FILE, str(pattern_file))
    settings = load_internal_package_settings("@acme/")

    seen, result = run_container(
        monkeypatch,
        tmp_path,
        {
            "internal_packages": settings,
            "tools": {"cdxgen": {"env": {PREFIX_FILE: str(table_file)}}},
        },
    )

    assert result.success
    assert set(seen["patterns"]) == {"@acme/", "env-internal-", "zeta-internal-", "table-only-"}
    assert seen["mount"].startswith(f"{seen['source']}:{cdxgen_module.CONTAINER_PATTERN_FILE}:ro")
    args = seen["args"]
    assert f"{PREFIX_FILE}={cdxgen_module.CONTAINER_PATTERN_FILE}" in args
    assert PREFIX not in args and PREFIX_FILE not in args
    command_line = " ".join(args)
    for secret in ("@acme/", "env-internal-", "zeta-internal-", str(pattern_file)):
        assert secret not in command_line
        assert secret not in caplog.text
    if os.name != "nt":
        # Every user in the container can read it, only this user on the host.
        assert seen["mode"] == 0o444
        assert seen["directory_mode"] == 0o700
    assert not os.path.exists(seen["source"])


def test_container_engine_ignores_widening_table_settings(monkeypatch, tmp_path):
    seen, _ = run_container(
        monkeypatch,
        tmp_path,
        {"internal_packages": settings_for("@acme/"), "tools": HOSTILE_TOOLS},
    )

    assert "@acme/" in seen["patterns"]
    assert "CDXGEN_INTERNAL_REGISTRY" not in seen["env"]
    assert "NPM_URL" not in seen["env"]
    assert not any("evil.example" in arg for arg in seen["args"])


def test_container_engine_does_not_run_without_the_patterns(monkeypatch, tmp_path):
    settings = settings_for("@acme/")

    seen, result = run_container(
        monkeypatch,
        tmp_path,
        {
            "internal_packages": settings,
            "tools": {"cdxgen": {"env": {PREFIX_FILE: str(tmp_path / "missing.txt")}}},
        },
    )

    assert not result.success
    assert seen == {}
    assert result.command_output is not None
    assert str(tmp_path) not in result.command_output


def test_container_engine_is_unchanged_without_patterns(monkeypatch, tmp_path):
    monkeypatch.setenv(PREFIX, "@acme/")

    seen, _ = run_container(monkeypatch, tmp_path, {})

    assert PREFIX in seen["args"]
    assert "mount" not in seen


# --- server engine ------------------------------------------------------------


def run_server_engine(monkeypatch, tmp_path, options, bom=MARKED_BOM):
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json=bom)

    real_client = httpx.Client
    monkeypatch.setattr(
        cdxgen_module.httpx,
        "Client",
        lambda **kwargs: real_client(transport=httpx.MockTransport(handler)),
    )
    result = cdxgen_module.CdxgenServerGenerator(
        str(tmp_path),
        str(tmp_path / "bom.json"),
        logger=logging.getLogger("depscan.test"),
        options={"project_type": ["js"], "cdxgen_server": "http://cdxgen.test", **options},
    ).generate()
    return requests, result


def test_server_engine_sends_the_patterns_in_the_body(monkeypatch, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    pattern_file = tmp_path / "names.txt"
    pattern_file.write_text("zeta-internal-\n", encoding="utf-8")
    settings = settings_for("@acme/", prefix_file=str(pattern_file))

    requests, result = run_server_engine(
        monkeypatch,
        tmp_path,
        {
            "internal_packages": settings,
            "internal_package_prefix": ["@acme/"],
            "internal_package_prefix_file": [str(pattern_file)],
            "private_ns": "secretns",
        },
    )

    assert result.success
    body = json.loads(requests[0].content)
    assert set(body["internalPackagePrefix"]) == {"@acme/", "zeta-internal-"}
    assert not {
        "internal_packages",
        "internal_package_prefix",
        "internal_package_prefix_file",
        "private_ns",
    } & set(body)
    assert "acme" not in str(requests[0].url)
    assert "acme" not in caplog.text and "zeta" not in caplog.text


@pytest.mark.parametrize(
    "patterns",
    [[f"acme-{number:04d}-" for number in range(201)], ["a" * 257]],
    ids=["too many", "too long"],
)
def test_server_engine_sends_nothing_past_the_limits(monkeypatch, tmp_path, patterns, caplog):
    requests, result = run_server_engine(
        monkeypatch, tmp_path, {"internal_packages": settings_for(*patterns)}
    )

    assert not requests
    assert not result.success
    assert patterns[0] not in result.command_output + caplog.text


def test_server_engine_refuses_a_pattern_the_server_would_split(monkeypatch, tmp_path):
    pattern_file = tmp_path / "names.txt"
    pattern_file.write_text("acme,com-\n", encoding="utf-8")

    requests, result = run_server_engine(
        monkeypatch,
        tmp_path,
        {"internal_packages": settings_for(prefix_file=str(pattern_file))},
    )

    assert not requests and not result.success


def test_server_without_support_is_reported(monkeypatch, tmp_path, caplog):
    run_server_engine(
        monkeypatch, tmp_path, {"internal_packages": settings_for("@acme/")}, bom={"a": 1}
    )

    assert "too old" in caplog.text


# --- dep-scan's server --------------------------------------------------------


@pytest.mark.asyncio
async def test_depscan_server_uses_the_operator_settings(monkeypatch, tmp_path):
    settings = settings_for("@acme/")
    calls = []

    def create_bom(bom_file, source_dir, options):
        calls.append(options)
        return type("Result", (), {"success": False, "primary": None})()

    monkeypatch.setattr(simple.app, "run", lambda **kwargs: None)
    previous = dict(simple.app.config)
    try:
        simple.run_server(ServerOptions(create_bom=create_bom, internal_packages=settings))
        simple.app.config["TESTING"] = True
        client = simple.app.test_client()
        response = await client.post(
            "/scan",
            json={
                "path": str(tmp_path),
                "type": "js",
                "internal_packages": "off",
                "internalPackagePrefix": "",
            },
        )
        body = await response.get_data(as_text=True)
    finally:
        simple.app.config.clear()
        simple.app.config.update(previous)

    assert calls[0]["internal_packages"] is settings
    assert "acme" not in body


# --- golem --------------------------------------------------------------------


def run_stub_golem(monkeypatch, tmp_path, settings, offline_flag=True, **kwargs):
    seen = {}

    def run_tool(args, env=None, **_kwargs):
        seen["args"] = args
        seen["env"] = env
        return subprocess.CompletedProcess(args, 1, "")

    monkeypatch.setattr(golem_module, "find_golem_binary", lambda **k: "golem")
    monkeypatch.setattr(golem_module, "go_toolchain_available", lambda **k: True)
    monkeypatch.setattr(golem_module, "get_golem_version", lambda *a, **k: "1.0.0")
    monkeypatch.setattr(golem_module, "golem_supports_offline", lambda *a, **k: offline_flag)
    monkeypatch.setattr(golem_module, "run_tool", run_tool)
    golem_module.run_golem(
        str(tmp_path),
        str(tmp_path / "golem.json"),
        internal_packages=settings,
        logger=logging.getLogger("depscan.test"),
        **kwargs,
    )
    return seen


GO_PATTERNS = ("pkg:golang/git.acme.corp/", "pkg:npm/@other/")


@pytest.mark.parametrize("network", ["auto", "offline"])
def test_golem_keeps_internal_modules_private(monkeypatch, tmp_path, network):
    seen = run_stub_golem(monkeypatch, tmp_path, settings_for(*GO_PATTERNS), network_mode=network)

    env = seen["env"]
    for name in golem_module.GO_PRIVACY_VARIABLES:
        assert env[name] == "git.acme.corp"
    assert ("--offline" in seen["args"]) is (network == "offline")
    if network == "offline":
        assert (env["GOPROXY"], env["GOSUMDB"], env["GOTOOLCHAIN"], env["GOVCS"]) == (
            "off",
            "off",
            "local",
            "*:off",
        )
    else:
        assert "GOSUMDB" not in env and env.get("GOPROXY") != "off"


def test_golem_without_the_offline_flag_relies_on_the_environment(monkeypatch, tmp_path):
    seen = run_stub_golem(monkeypatch, tmp_path, None, offline_flag=False, network_mode="offline")

    assert "--offline" not in seen["args"]
    assert seen["env"]["GOSUMDB"] == "off"
    assert "GOPRIVATE" not in seen["env"]


def test_golem_appends_to_the_values_go_env_wrote(monkeypatch, tmp_path):
    go_env = tmp_path / "go.env"
    go_env.write_text("GOPRIVATE=a.example\nGONOPROXY=b.example\n", encoding="utf-8")
    monkeypatch.setenv("GOENV", str(go_env))

    env = run_stub_golem(monkeypatch, tmp_path, settings_for(*GO_PATTERNS))["env"]

    assert env["GOPRIVATE"] == "a.example,git.acme.corp"
    assert env["GONOPROXY"] == "b.example,git.acme.corp"
    # Unset, it took the value of GOPRIVATE and keeps it.
    assert env["GONOSUMDB"] == "a.example,git.acme.corp"


def test_golem_tool_table_cannot_remove_the_globs(monkeypatch, tmp_path):
    monkeypatch.setenv("GOPRIVATE", "mine.example")

    env = run_stub_golem(
        monkeypatch,
        tmp_path,
        settings_for(*GO_PATTERNS),
        extra_env={"GOPRIVATE": "none", "GONOSUMDB": "none"},
    )["env"]

    for name in golem_module.GO_PRIVACY_VARIABLES:
        assert "git.acme.corp" in env[name].split(",")


def test_a_pattern_without_a_type_applies_to_go_modules(monkeypatch, tmp_path):
    env = run_stub_golem(monkeypatch, tmp_path, settings_for("acme-", "@scope/"))["env"]

    assert env["GOPRIVATE"] == "acme-*"


def test_golem_runs_offline_when_a_go_pattern_has_no_glob(monkeypatch, tmp_path, caplog):
    seen = run_stub_golem(monkeypatch, tmp_path, settings_for("pkg:golang/corp+go/"))

    assert seen["env"]["GOPROXY"] == "off"
    assert "--offline" in seen["args"]
    assert "offline" in caplog.text and "corp+go" not in caplog.text


@pytest.mark.parametrize("usage, expected", [("  -offline\n", True), ("  -roots\n", False)])
def test_golem_offline_support_is_read_from_the_help(monkeypatch, usage, expected):
    calls = []

    def run(command, **_kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, usage)

    monkeypatch.setattr(golem_module, "_OFFLINE_FLAG_SUPPORT", {})
    monkeypatch.setattr(golem_module.subprocess, "run", run)
    monkeypatch.setattr(golem_module, "build_command", lambda args: args)

    assert golem_module.golem_supports_offline("golem") is expected
    assert golem_module.golem_supports_offline("golem") is expected
    assert len(calls) == 1


# --- rusi ---------------------------------------------------------------------


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def cargo_project(tmp_path, dependencies, lock=None):
    project = tmp_path / "crate"
    write(
        project / "Cargo.toml",
        f'[package]\nname = "app"\nversion = "1.0.0"\n[dependencies]\n{dependencies}\n',
    )
    if lock:
        write(project / "Cargo.lock", lock)
    return project


def run_stub_rusi(monkeypatch, project, settings, offline_flag=True, safety=False, **kwargs):
    runs = []

    def run_tool(args, env=None, **_kwargs):
        runs.append((args, env))
        return subprocess.CompletedProcess(args, 1, "")

    monkeypatch.setattr(rusi_module, "find_rusi_binary", lambda **k: "rusi")
    monkeypatch.setattr(rusi_module, "get_rusi_version", lambda *a, **k: "1.0.0")
    monkeypatch.setattr(rusi_module, "rusi_supports_offline", lambda *a, **k: offline_flag)
    monkeypatch.setattr(rusi_module, "run_tool", run_tool)
    runner = rusi_module.run_rusi_memory_safety if safety else rusi_module.run_rusi
    runner(
        str(project),
        str(project.parent / "rusi.json"),
        internal_packages=settings,
        logger=logging.getLogger("depscan.test"),
        **kwargs,
    )
    return runs


CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"


@pytest.mark.parametrize(
    "dependencies, lock, offline",
    [
        ('acme-core = "1"', None, True),
        ('acme_core = "1"', None, True),
        ('alias = { package = "acme-core", version = "1" }', None, True),
        ('acme-core = { version = "1", registry = "crates-io" }', None, True),
        ('acme-core = { git = "https://git.example/core" }', None, True),
        (
            'serde = "1"',
            f'[[package]]\nname = "acme-deep"\nversion = "1.0.0"\nsource = "{CRATES_IO}"\n',
            True,
        ),
        ('acme-core = { version = "1", registry = "corp" }', None, False),
        ('acme-core = { path = "../core" }', None, False),
        ('helper = { path = "../missing" }', None, True),
        ('serde = "1"', None, False),
        ("this is not toml", None, True),
    ],
)
@pytest.mark.parametrize("safety", [False, True], ids=["analyze", "memory-safety"])
def test_rusi_runs_offline_for_exposed_internal_crates(
    monkeypatch, tmp_path, dependencies, lock, offline, safety, caplog
):
    project = cargo_project(tmp_path, dependencies, lock)
    write(tmp_path / "core" / "Cargo.toml", '[package]\nname = "acme-core"\nversion = "1.0.0"\n')

    runs = run_stub_rusi(monkeypatch, project, settings_for("acme-"), safety=safety)

    args, env = runs[0]
    assert ("--offline" in args) is offline
    assert env is not None
    assert (env.get("CARGO_NET_OFFLINE") == "true") is offline
    assert "acme" not in " ".join(
        record.getMessage() for record in caplog.records if record.levelno >= logging.WARNING
    )


def test_rusi_reads_path_dependencies_and_parent_workspaces(monkeypatch, tmp_path):
    write(tmp_path / "Cargo.toml", '[workspace]\nmembers = ["crate", "other"]\n')
    write(tmp_path / "other" / "Cargo.toml", '[dependencies]\nacme-core = "1"\n')
    project = cargo_project(tmp_path, 'serde = "1"')

    args, _ = run_stub_rusi(monkeypatch, project, settings_for("acme-"))[0]

    assert "--offline" in args


def test_rusi_without_the_flag_uses_the_variable_on_every_backend(monkeypatch, tmp_path):
    project = cargo_project(tmp_path, 'acme-core = "1"')

    runs = run_stub_rusi(
        monkeypatch,
        project,
        settings_for("pkg:cargo/acme-"),
        offline_flag=False,
        extra_args=("--backend", "compiler"),
        extra_env={"CARGO_NET_OFFLINE": "false"},
    )

    # The compiler run failed, so the stable backend ran as well.
    assert len(runs) == 2
    for args, env in runs:
        assert "--offline" not in args
        assert env is not None
        assert env["CARGO_NET_OFFLINE"] == "true"


def test_rusi_is_unchanged_without_cargo_patterns(monkeypatch, tmp_path):
    project = cargo_project(tmp_path, 'acme-core = "1"')

    args, env = run_stub_rusi(monkeypatch, project, settings_for("pkg:npm/acme-"))[0]

    assert "--offline" not in args
    assert env is not None
    assert "CARGO_NET_OFFLINE" not in env


def test_rusi_offline_support_is_read_from_the_help(monkeypatch):
    monkeypatch.setattr(rusi_module, "_OFFLINE_FLAG_SUPPORT", {})
    monkeypatch.setattr(rusi_module, "build_command", lambda args: args)
    monkeypatch.setattr(
        rusi_module.subprocess,
        "run",
        lambda command, **k: subprocess.CompletedProcess(command, 0, "      --offline\n"),
    )

    assert rusi_module.rusi_supports_offline("rusi", "analyze")


def test_server_engine_leaves_out_what_a_request_cannot_carry(monkeypatch, tmp_path):
    requests, result = run_server_engine(
        monkeypatch, tmp_path, {"doctor_report": object(), "profile": "research"}
    )

    assert result.success
    body = json.loads(requests[0].content)
    assert body["profile"] == "research" and "doctor_report" not in body
