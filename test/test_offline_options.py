"""The ``--offline`` option: what it applies, what it refuses, and the
checks it records as not assessed.

The offline guarantee is one option that carries the offline profile's
settings on top of any chosen profile. These tests resolve namespaces the
way the scan verb does, so the assertions hold for the CLI, the
``depscan.toml`` key and the MCP input, which all reach this one place.
"""

import argparse
from argparse import Namespace
from types import SimpleNamespace

import pytest

from depscan.commands import checks as checks_table
from depscan.commands.scan import (
    _resolve_targets,
    offline_requested,
    resolved_namespace,
    scan_namespace,
)
from depscan.lib import pipeline


@pytest.fixture(autouse=True)
def preserve_fetch_license():
    """The license fetch flag is set by the scan code itself (not through
    monkeypatch), so it is snapshotted and restored around every test here,
    whichever branch ran."""
    import os

    previous = os.environ.get("FETCH_LICENSE")
    yield
    if previous is None:
        os.environ.pop("FETCH_LICENSE", None)
    else:
        os.environ["FETCH_LICENSE"] = previous


def _cli_args(tmp_path, **kwargs):
    fields = {"config": str(tmp_path / "none.toml"), "checks": None, "profile": None}
    fields.update(kwargs)
    return Namespace(**fields)


def test_offline_applies_the_profile_options_over_a_chosen_profile(tmp_path):
    """--offline with --profile research keeps the research settings the
    offline options do not name, and adds every offline guarantee."""
    args = _cli_args(tmp_path, profile="research", offline=True)
    resolution = checks_table.resolve(args, expand=False)
    internal, sources = resolved_namespace(args, resolution)
    assert internal.vdb_offline is True
    # The research profile implies the supply-chain check, so its audit
    # keeps running; the offline flag makes it an offline audit.
    assert internal.risk_audit is True
    assert internal.cdxgen_server is None
    assert internal.bom_engine == "CdxgenGenerator"
    assert internal.go_analyzer_network == "offline"
    # The chosen profile's own settings stay.
    assert internal.reachability_analyzer == "SemanticReachability"
    assert internal.scan_profile == "research"
    assert internal.offline is True


def test_the_offline_profile_keeps_working(tmp_path):
    """The offline profile alone sets the same options, as before."""
    args = _cli_args(tmp_path, profile="offline")
    resolution = checks_table.resolve(args, expand=False)
    internal, _sources = resolved_namespace(args, resolution)
    assert internal.vdb_offline is True
    assert internal.risk_audit is False
    assert internal.go_analyzer_network == "offline"
    assert offline_requested(args, internal) is True


def test_the_toml_key_applies_the_same_options(tmp_path):
    """`offline = true` in depscan.toml reaches the same application point
    as the command line flag."""
    config = tmp_path / "depscan.toml"
    config.write_text("offline = true\n", encoding="utf-8")
    args = _cli_args(tmp_path, config=str(config))
    resolution = checks_table.resolve(args, expand=False)
    internal, _sources = resolved_namespace(args, resolution)
    assert internal.vdb_offline is True
    assert internal.go_analyzer_network == "offline"
    assert internal.offline is True


def test_offline_does_not_turn_the_license_fetch_on(tmp_path, monkeypatch):
    """A license check under --offline leaves FETCH_LICENSE unset: cdxgen's
    license fetch reads remote registries."""
    monkeypatch.delenv("FETCH_LICENSE", raising=False)
    args = _cli_args(tmp_path, offline=True, checks="license")
    internal = scan_namespace(args)
    import os

    assert os.environ.get("FETCH_LICENSE") != "true"
    assert internal.vdb_offline is True


def test_online_license_check_still_sets_the_fetch(tmp_path, monkeypatch):
    """Positive control: without --offline the license check turns the fetch
    on, as before."""
    monkeypatch.delenv("FETCH_LICENSE", raising=False)
    args = _cli_args(tmp_path, checks="license")
    scan_namespace(args)
    import os

    assert os.environ.get("FETCH_LICENSE") == "true"


def test_an_offline_scan_records_the_license_check_as_not_assessed():
    """A requested license check that offline mode could not fetch says so,
    instead of reading as skipped because it was unrequested."""
    ctx = SimpleNamespace(
        args=Namespace(offline=True, profile="generic"),
        license_not_fetched_offline=True,
    )
    scan = SimpleNamespace(pkg_list=[])
    ran = pipeline.stage_analysis_licenses(ctx, scan)
    assert ran is False
    assert scan.analyzer_entries["license"]["reason"] == (
        "needs network access; --offline was set, so cdxgen fetched "
        "no license data and no package's license was assessed"
    )


def test_finalize_setup_marks_the_offline_license_check(tmp_path):
    """finalize_setup decides the flag while the license pseudo type is
    still on the project type list, and still removes the pseudo type so no
    stage scans a type that names nothing."""
    import os

    from depscan import api

    args = api.scan_options(
        project_type=["npm", "license"],
        reports_dir=str(tmp_path / "reports"),
        no_banner=True,
        quiet=True,
    )
    args.vdb_offline = True
    args.offline = True
    os.makedirs(str(tmp_path / "root"), exist_ok=True)
    ctx = pipeline.build_context(args)
    ctx.src_dir = str(tmp_path / "root")
    ctx.reports_dir = str(tmp_path / "reports")
    ctx.depscan_options = {**vars(args)}
    pipeline.finalize_setup(ctx)
    assert ctx.license_not_fetched_offline is True
    assert "license" not in ctx.project_types
    assert os.environ.get("FETCH_LICENSE") != "true"


def test_finalize_setup_keeps_the_online_license_fetch(tmp_path, monkeypatch):
    """Positive control: online, the same scan turns the fetch on as before."""
    import os

    from depscan import api

    monkeypatch.delenv("FETCH_LICENSE", raising=False)
    args = api.scan_options(
        project_type=["npm", "license"],
        reports_dir=str(tmp_path / "reports"),
        no_banner=True,
        quiet=True,
    )
    os.makedirs(str(tmp_path / "root"), exist_ok=True)
    ctx = pipeline.build_context(args)
    ctx.src_dir = str(tmp_path / "root")
    ctx.reports_dir = str(tmp_path / "reports")
    ctx.depscan_options = {**vars(args)}
    pipeline.finalize_setup(ctx)
    assert ctx.license_not_fetched_offline is False
    assert "license" not in ctx.project_types
    assert os.environ.get("FETCH_LICENSE") == "true"


def test_offline_refuses_a_remote_target_in_target_resolution():
    """A git URL or an image reference cannot be read offline; the target
    resolution refuses it with the reason before any stage runs."""
    args = Namespace(
        offline=True,
        profile=None,
        target_kind=None,
        targets=["https://github.com/example/project.git"],
    )
    entries, refusal = _resolve_targets(args)
    assert entries is not None
    target, kind, message = entries[0]
    assert target == "https://github.com/example/project.git"
    assert kind is None
    assert "--offline was set" in (message or "")


def test_offline_refuses_an_image_reference_target():
    args = Namespace(
        offline=True,
        profile=None,
        target_kind=None,
        targets=["ghcr.io/example/app:latest"],
    )
    entries, _refusal = _resolve_targets(args)
    assert entries is not None
    _target, kind, message = entries[0]
    assert kind is None
    assert "--offline was set" in (message or "")


def test_online_target_resolution_still_accepts_an_image_reference():
    """Positive control: the same image reference scans when offline mode
    was not requested."""
    args = Namespace(
        offline=False,
        profile=None,
        target_kind=None,
        targets=["ghcr.io/example/app:latest"],
    )
    entries, _refusal = _resolve_targets(args)
    assert entries is not None
    _target, kind, _message = entries[0]
    assert kind == "container"


def test_the_setup_stage_stops_on_a_remote_source_offline(tmp_path):
    """The input guard also holds for an offline flag set without the verb's
    target resolution, for example from a config file: stage_setup refuses
    a git URL before the scan reads it."""
    from depscan.lib.pipeline import ScanStageError

    args = Namespace(
        offline=True,
        vdb_offline=True,
        scan_profile=None,
        src_dir_image="https://github.com/example/project",
        bom=None,
        bom_dir=None,
        search_purl=None,
        no_banner=True,
        risk_audit=False,
    )
    ctx = pipeline.build_context(args)
    with pytest.raises(ScanStageError, match="--offline was set"):
        pipeline.stage_setup(ctx)


def test_the_setup_stage_accepts_a_local_path_that_looks_like_a_reference(tmp_path):
    """A path that exists is never remote, whatever it looks like: a local
    directory whose name carries a slash-shaped prefix must not be refused
    as an image reference."""
    from depscan import api

    target = tmp_path / "some-registry" / "ci-fixture"
    target.mkdir(parents=True)
    args = api.scan_options(
        src_dir_image=str(target),
        reports_dir=str(tmp_path / "reports"),
        no_banner=True,
    )
    args.vdb_offline = True
    args.offline = True
    ctx = pipeline.build_context(args)
    pipeline.stage_setup(ctx)
    assert ctx.src_dir == str(target)


def test_mcp_offline_input_maps_to_the_option():
    """The run_scan tool's offline input rides the argv as --offline."""
    from depscan.mcp_server.tools import _scan_argv

    argv = _scan_argv({"target": "/tmp/project", "offline": True})
    assert "--offline" in argv


# --- the supply-chain check ------------------------------------------------------


def test_a_requested_supply_chain_check_keeps_its_audit_offline(tmp_path):
    """--checks supply-chain --offline runs cdx-audit with its own offline
    option instead of recording the check as not requested."""
    args = _cli_args(tmp_path, checks="supply-chain", offline=True)
    internal, _sources = resolved_namespace(args, checks_table.resolve(args, expand=False))
    assert internal.risk_audit is True
    assert internal.vdb_offline is True


def test_the_offline_profile_keeps_a_requested_supply_chain_check(tmp_path):
    args = _cli_args(tmp_path, checks="supply-chain", profile="offline")
    internal, _sources = resolved_namespace(args, checks_table.resolve(args, expand=False))
    assert internal.risk_audit is True


def test_offline_without_the_supply_chain_check_runs_no_audit(tmp_path):
    """Negative control: the offline options still turn an audit off that
    nobody asked for, so the offline profile does what the docs say."""
    args = _cli_args(tmp_path, profile="offline")
    internal, _sources = resolved_namespace(args, checks_table.resolve(args, expand=False))
    assert internal.risk_audit is False


def test_the_offline_audit_names_what_it_could_not_assess(tmp_path, monkeypatch):
    """The risk stage of an offline scan passes --offline to cdx-audit and
    records, first among its caveats, the reason the registry rules did
    not assess anything."""
    from depscan.lib import cdx_audit

    bom = tmp_path / "sbom-js.cdx.json"
    bom.write_text(
        '{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": '
        '[{"name": "a", "version": "1.0.0", "purl": "pkg:npm/a@1.0.0", "type": "library"}]}',
        encoding="utf-8",
    )
    seen = {}

    def fake_run_audit(cmd, run_args, report_file, **kwargs):
        seen["args"] = list(run_args)
        from analysis_lib.evidence.adapters import AdapterResult

        return AdapterResult(status="completed", records=[], caveats=[]), None

    monkeypatch.setattr(cdx_audit, "find_cdx_audit_cmd", lambda: ["cdx-audit"])
    monkeypatch.setattr(cdx_audit, "cdx_audit_version", lambda cmd: "13.9.0")
    monkeypatch.setattr(pipeline, "_run_audit", fake_run_audit)
    monkeypatch.setattr(pipeline, "_audit_bom_files", lambda ctx, scan: [str(bom)])
    ctx = SimpleNamespace(
        args=Namespace(search_purl=None, private_ns=None),
        perform_risk_audit=True,
        depscan_options={"vdb_offline": True, "offline": True, "scan_profile": None},
        reports_dir=str(tmp_path),
        project_types=["js"],
    )
    scan = pipeline.TypeScan(project_type="js")
    scan.bom_dir = str(tmp_path)
    assert pipeline.stage_analysis_risk(ctx, scan) is True
    assert "--offline" in seen["args"]
    assert scan.audit_caveats
    assert scan.audit_caveats[0].startswith("needs network access; --offline was set")


# --- options that reach the network -------------------------------------------------


@pytest.mark.parametrize(
    ("option", "value", "named"),
    [
        ("cdxgen_server", "http://cdxgen.example:9090", "--cdxgen-server"),
        ("bom_engine", "CdxgenServerGenerator", "CdxgenServerGenerator"),
        ("bom_engine", "CdxgenImageBasedGenerator", "CdxgenImageBasedGenerator"),
        ("install_deps", True, "--install-deps"),
    ],
)
def test_offline_refuses_an_option_that_reaches_the_network(tmp_path, option, value, named):
    """An explicit option that would reach the network is a conflict,
    never a silent override of --offline."""
    args = _cli_args(tmp_path, offline=True, **{option: value})
    conflicts = []
    resolved_namespace(args, checks_table.resolve(args, expand=False), conflicts)
    assert len(conflicts) == 1
    assert named in conflicts[0]


def test_a_conflict_from_depscan_toml_is_named(tmp_path):
    """depscan.toml's values are checked before the offline options replace
    them, so a configured cdxgen server conflicts too."""
    config = tmp_path / "depscan.toml"
    config.write_text(
        'offline = true\ncdxgen_server = "http://cdxgen.example:9090"\ninstall_deps = true\n',
        encoding="utf-8",
    )
    args = _cli_args(tmp_path, config=str(config))
    conflicts = []
    resolved_namespace(args, checks_table.resolve(args, expand=False), conflicts)
    assert any("--cdxgen-server" in message for message in conflicts)
    assert any("--install-deps" in message for message in conflicts)


def test_online_options_never_conflict(tmp_path):
    """Positive control: the same options without --offline are accepted."""
    args = _cli_args(tmp_path, cdxgen_server="http://cdxgen.example:9090", install_deps=True)
    conflicts = []
    resolved_namespace(args, checks_table.resolve(args, expand=False), conflicts)
    assert conflicts == []


def test_the_scan_verb_exits_with_a_usage_error_on_a_conflict(tmp_path, capsys):
    """The verb refuses the run before any target resolves or stage runs."""
    from depscan.commands import scan as scan_verb

    parser = argparse.ArgumentParser(prog="depscan scan")
    scan_verb.add_scan_options(parser)
    reports_dir = tmp_path / "reports"
    args = parser.parse_args(
        [
            str(tmp_path),
            "--offline",
            "--install-deps",
            "--reports-dir",
            str(reports_dir),
            "--config",
            str(tmp_path / "none.toml"),
        ]
    )
    assert scan_verb.run(args) == 2
    assert "--offline cannot be combined with --install-deps" in capsys.readouterr().err
    assert not reports_dir.exists()


def test_the_setup_stage_refuses_a_conflict_from_the_api(tmp_path):
    """A caller of the stages that skips the verb is stopped the same way."""
    from depscan import api
    from depscan.lib.pipeline import ScanStageError

    args = api.scan_options(
        src_dir_image=str(tmp_path),
        reports_dir=str(tmp_path / "reports"),
        no_banner=True,
        install_deps=True,
    )
    args.offline = True
    args.vdb_offline = True
    ctx = pipeline.build_context(args)
    with pytest.raises(ScanStageError, match="--install-deps"):
        pipeline.stage_setup(ctx)


def test_mcp_refuses_an_offline_run_with_a_conflicting_config(tmp_path, monkeypatch):
    """The run_scan tool reads depscan.toml as the verb does and refuses an
    offline run whose configuration reaches the network."""
    from depscan.mcp_server import tools

    config = tmp_path / "depscan.toml"
    config.write_text('cdxgen_server = "http://cdxgen.example:9090"\n', encoding="utf-8")
    monkeypatch.setenv("DEPSCAN_CONFIG", str(config))
    with pytest.raises(tools.ToolError, match="--cdxgen-server"):
        tools.run_scan_tool(
            {"target": str(tmp_path), "offline": True, "execute": True},
            (str(tmp_path),),
            allow_scans=True,
        )


# --- local container targets ---------------------------------------------------------


def test_offline_scans_a_local_image_archive_and_layout(tmp_path):
    """A docker-save archive and an OCI layout directory on disk need no
    network; only a reference that names nothing local is refused."""
    archive = tmp_path / "image.tar"
    archive.write_bytes(b"x" * 10)
    layout = tmp_path / "layout"
    layout.mkdir()
    (layout / "oci-layout").write_text("{}", encoding="utf-8")
    for target in (archive, layout):
        args = Namespace(offline=True, profile=None, target_kind=None, targets=[str(target)])
        entries, refusal = _resolve_targets(args)
        assert refusal is None
        assert entries is not None
        _target, kind, message = entries[0]
        assert kind == "container", (target, message)
        assert message is None


def test_offline_from_depscan_toml_refuses_an_image_reference(tmp_path):
    """The resolution takes the offline state the verb computed, so the
    depscan.toml key refuses a remote reference too."""
    args = Namespace(
        offline=False, profile=None, target_kind=None, targets=["ghcr.io/example/app:latest"]
    )
    entries, _refusal = _resolve_targets(args, offline=True)
    assert entries is not None
    assert entries[0][1] is None
    assert "--offline was set" in (entries[0][2] or "")


# --- the environment the tools get ----------------------------------------------------


def test_the_offline_cdxgen_environment(monkeypatch, tmp_path):
    """cdxgen runs with every fetch switch removed and the offline settings
    of cdxgen and the toolchains set, over a preset environment and the
    [tools.cdxgen] table."""
    from test.test_cdxgen_cgo_env import _generate_with_captured_env

    monkeypatch.setenv("FETCH_LICENSE", "true")
    monkeypatch.setenv("CDXGEN_FETCH_PKG_METADATA", "true")
    monkeypatch.setenv("GO_FETCH_VCS", "true")
    monkeypatch.setenv("GOPROXY", "https://proxy.golang.org")
    monkeypatch.setenv("MVN_ARGS", "-s settings.xml")
    monkeypatch.delenv("GRADLE_ARGS", raising=False)
    options = {
        "project_type": ["go", "java"],
        "offline": True,
        "tools": {"cdxgen": {"env": {"SEARCH_MAVEN_ORG": "true"}}},
    }
    env = _generate_with_captured_env(monkeypatch, tmp_path, options)
    for name in ("FETCH_LICENSE", "CDXGEN_FETCH_PKG_METADATA", "GO_FETCH_VCS"):
        assert name not in env
    assert env["GOPROXY"] == "off"
    assert env["GOVCS"] == "*:off"
    assert env["GOTOOLCHAIN"] == "local"
    assert env["SEARCH_MAVEN_ORG"] == "false"
    assert env["CARGO_NET_OFFLINE"] == "true"
    assert env["CDXGEN_ALLOWED_HOSTS"] == "offline.invalid"
    assert env["MVN_ARGS"] == "-s settings.xml --offline"
    assert env["GRADLE_ARGS"] == "--offline"


def test_the_online_cdxgen_environment_is_unchanged(monkeypatch, tmp_path):
    """Positive control: an online run keeps the caller's settings."""
    from test.test_cdxgen_cgo_env import _generate_with_captured_env

    monkeypatch.setenv("FETCH_LICENSE", "true")
    monkeypatch.setenv("GOPROXY", "https://proxy.golang.org")
    monkeypatch.delenv("CDXGEN_ALLOWED_HOSTS", raising=False)
    env = _generate_with_captured_env(monkeypatch, tmp_path, {"project_type": ["go"]})
    assert env["FETCH_LICENSE"] == "true"
    assert env["GOPROXY"] == "https://proxy.golang.org"
    assert "CDXGEN_ALLOWED_HOSTS" not in env


def test_the_container_command_carries_the_offline_settings(monkeypatch, tmp_path):
    """The image engine forwards the offline settings by name and never the
    fetch switches, and its command environment holds the offline values."""
    from test.test_cdxgen_cgo_env import _container_args, _container_env_values

    from xbom_lib import cdxgen as cdxgen_mod

    monkeypatch.setenv("FETCH_LICENSE", "true")
    options = {"project_type": ["go"], "offline": True}
    forwarded = _container_env_values(_container_args(monkeypatch, tmp_path, options))
    assert "FETCH_LICENSE" not in forwarded
    for name in ("GOPROXY", "SEARCH_MAVEN_ORG", "MVN_ARGS", "CDXGEN_ALLOWED_HOSTS"):
        assert name in forwarded
    gen = cdxgen_mod.CdxgenImageBasedGenerator(
        str(tmp_path), str(tmp_path / "bom.cdx.json"), options=options
    )
    env = gen._container_env()
    assert "FETCH_LICENSE" not in env
    assert env["GOPROXY"] == "off"


def test_the_scan_environment_is_offline_only_while_the_scan_runs(monkeypatch):
    """Child processes inherit os.environ, so the scan makes it offline and
    puts the caller's values back afterwards."""
    import os

    from xbom_lib.offline import offline_process_env

    monkeypatch.setenv("FETCH_LICENSE", "true")
    monkeypatch.delenv("GOPROXY", raising=False)
    monkeypatch.setenv("MVN_ARGS", "-q")
    with offline_process_env(True):
        assert "FETCH_LICENSE" not in os.environ
        assert os.environ["GOPROXY"] == "off"
        assert os.environ["MVN_ARGS"] == "-q --offline"
    assert os.environ["FETCH_LICENSE"] == "true"
    assert "GOPROXY" not in os.environ
    assert os.environ["MVN_ARGS"] == "-q"
    with offline_process_env(False):
        assert os.environ["FETCH_LICENSE"] == "true"


def test_mcp_run_environment_respects_offline(monkeypatch):
    """The MCP run environment never turns the license fetch on offline,
    and removes an inherited one for the run."""
    import os

    from depscan.mcp_server.tools import _run_environment

    monkeypatch.setenv("FETCH_LICENSE", "true")
    with _run_environment(True, offline=True):
        assert "FETCH_LICENSE" not in os.environ
    assert os.environ["FETCH_LICENSE"] == "true"
    monkeypatch.delenv("FETCH_LICENSE")
    with _run_environment(True):
        assert os.environ["FETCH_LICENSE"] == "true"
    assert "FETCH_LICENSE" not in os.environ


# --- blintdb ---------------------------------------------------------------------------


def _sqlite_file(path, page_count, actual_pages):
    """A file with a SQLite header claiming ``page_count`` pages of 4096
    bytes, ``actual_pages`` of which are written."""
    header = bytearray(100)
    header[0:16] = b"SQLite format 3\x00"
    header[16:18] = (4096).to_bytes(2, "big")
    header[24:28] = (7).to_bytes(4, "big")
    header[28:32] = page_count.to_bytes(4, "big")
    header[92:96] = (7).to_bytes(4, "big")
    path.write_bytes(bytes(header) + b"\0" * (4096 * actual_pages - 100))
    return path


@pytest.fixture
def blintdb_home(tmp_path, monkeypatch):
    blint_config = pytest.importorskip("blint.config")
    from xbom_lib import blint as blint_lib

    if not blint_lib.BLINT_AVAILABLE:
        pytest.skip("blint is not installed")
    location = tmp_path / "blint.db"
    monkeypatch.setattr(blint_config, "BLINTDB_LOC", str(location))
    monkeypatch.setattr(blint_config, "BLINTDB_REFRESH", False, raising=False)
    monkeypatch.delenv("BLINTDB_REFRESH", raising=False)
    return location


def _blintdb_decision(options):
    from xbom_lib import blint as blint_lib

    reasons = []
    logger = SimpleNamespace(error=lambda message, *args: reasons.append(message % args))
    return blint_lib.effective_use_blintdb(options, logger), reasons


OFFLINE_BLINTDB = {"offline": True, "use_blintdb": True}


def test_offline_uses_a_complete_local_blintdb(blintdb_home):
    _sqlite_file(blintdb_home, page_count=2, actual_pages=2)
    assert _blintdb_decision(OFFLINE_BLINTDB) == (True, [])


def test_offline_skips_an_absent_blintdb_with_the_reason(blintdb_home):
    decided, reasons = _blintdb_decision(OFFLINE_BLINTDB)
    assert decided is False
    assert "not present locally" in reasons[0]
    assert reasons[0].endswith("needs network access; --offline was set")


def test_offline_treats_a_truncated_blintdb_as_absent(blintdb_home):
    """blint downloads a truncated database again on use."""
    _sqlite_file(blintdb_home, page_count=4, actual_pages=2)
    decided, reasons = _blintdb_decision(OFFLINE_BLINTDB)
    assert decided is False
    assert "truncated (8192 of 16384 bytes)" in reasons[0]


def test_offline_does_not_use_blintdb_when_a_refresh_is_asked(blintdb_home, monkeypatch):
    """BLINTDB_REFRESH makes blint download over a present copy."""
    _sqlite_file(blintdb_home, page_count=2, actual_pages=2)
    monkeypatch.setenv("BLINTDB_REFRESH", "true")
    decided, reasons = _blintdb_decision(OFFLINE_BLINTDB)
    assert decided is False
    assert "BLINTDB_REFRESH" in reasons[0]


def test_online_blintdb_stays_requested(blintdb_home):
    """Positive control: online, the requested layer stays on whatever the
    machine holds, and blint itself decides whether to download."""
    assert _blintdb_decision({"offline": False, "use_blintdb": True}) == (True, [])


def test_offline_blint_sbom_names_no_database_image(blintdb_home, monkeypatch, tmp_path):
    """blint downloads when a non-default image is named, so an offline run
    passes none, and the inventory records why blintdb was not used."""
    from xbom_lib import blint as blint_lib

    seen = {}

    def fake_sbom(targets, use_blintdb=False, **kwargs):
        seen.update(kwargs, use_blintdb=use_blintdb)
        return SimpleNamespace(bom=None, coverage={"notes": ["stub"]})

    monkeypatch.setattr(blint_lib, "sbom", fake_sbom)
    options = {**OFFLINE_BLINTDB, "blintdb_image_url": "ghcr.io/example/blintdb:custom"}
    blint_lib.BlintGenerator(str(tmp_path), str(tmp_path / "bom.json"), options=options).generate()
    assert seen["blintdb_image_url"] is None
    assert seen["use_blintdb"] is False
    reason = blint_lib.blintdb_offline_reason(options)
    assert reason is not None
    assert reason.startswith("blintdb is not present")
