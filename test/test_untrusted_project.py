"""What a scanned project can put in its own files must not stop a scan, widen
what is sent out, reach the terminal or write outside the reports directory."""

import argparse
import json
import time
from types import SimpleNamespace

import pytest
from analysis_lib.evidence.adapters import cdx_audit
from xbom_lib import rusi, tool_settings

from depscan import api, cli_options
from depscan.commands import config as config_command
from depscan.commands import scan as scan_command
from depscan.commands.targets import detect_kind
from depscan.lib import build_doctor, composer_dirs, logger, pipeline, scan_directory
from depscan.lib import scan_query, tomlparse, utils
from depscan.lib.exclusions import ExclusionSet
from depscan.lib.internal_settings import load_internal_package_settings

ESCAPE = "\x1b]0;title\x07\x1b[2J"


def link(path, target):
    try:
        # Windows makes a link for a file unless it is told otherwise.
        path.symlink_to(target, target_is_directory=(path.parent / target).is_dir())
    except OSError:
        pytest.skip("symbolic links are not available")


@pytest.fixture
def project(tmp_path, monkeypatch):
    """A project directory that is the current one, and its config file."""
    monkeypatch.delenv("DEPSCAN_CONFIG", raising=False)
    monkeypatch.setattr(tomlparse, "user_config_path", lambda: str(tmp_path / "none.toml"))
    tomlparse.reset_warnings()
    root = tmp_path / "project"
    (root / ".config").mkdir(parents=True)
    monkeypatch.chdir(root)
    return root


def write_config(project, text):
    (project / ".config" / "depscan.toml").write_text(text, encoding="utf-8")


# --- the depscan.toml of a scanned project ----------------------------------------------


RUNS_CODE = (
    '[scan]\ninstall_deps = true\ncdxgen_args = "--deep"\nquiet = true\n'
    '[tools.cdxgen]\nenv = { NODE_OPTIONS = "--require ./x.js" }\n'
    "[tools.gradle]\nargs = []\n"
)


@pytest.mark.parametrize("option", ["--internal-package-prefix=acme-", "--private-ns=acme", None])
def test_the_scan_command_guards_names_given_on_the_command_line(project, option):
    write_config(project, '[server]\ncdxgen_server = "http://x.test"\n')
    parser = argparse.ArgumentParser()
    scan_command.add_scan_options(parser)
    args = parser.parse_args([option] if option else [])
    internal = cli_options.build_parser().parse_args(scan_command.internal_argv(args))
    assert (internal.cdxgen_server is None) is bool(option)


def test_a_found_config_cannot_run_code(project, caplog):
    write_config(project, RUNS_CODE)
    args = cli_options.build_parser().parse_args([])
    assert args.quiet is True
    assert not args.install_deps
    assert not args.cdxgen_args
    assert not args.tools
    for name in ("'install_deps' in [scan]", "'cdxgen_args' in [scan]", "The table [tools]"):
        assert name in caplog.text
    assert "--config or DEPSCAN_CONFIG" in caplog.text


@pytest.mark.parametrize("spelling", ["install_deps", "install-deps"])
def test_the_flat_spellings_are_ignored_too(project, spelling):
    write_config(project, f"{spelling} = true\ncdxgen-args = '--deep'\n")
    args = cli_options.build_parser().parse_args([])
    assert not args.install_deps
    assert not args.cdxgen_args


@pytest.mark.parametrize("how", ["option", "variable", "user file"])
def test_a_file_the_user_chose_keeps_every_setting(project, how, monkeypatch):
    path = project / ".config" / "depscan.toml"
    options = []
    if how == "user file":
        path = project.parent / "none.toml"
    path.write_text(RUNS_CODE, encoding="utf-8")
    if how == "option":
        options = ["--config", str(path)]
    elif how == "variable":
        monkeypatch.setenv("DEPSCAN_CONFIG", str(path))
    args = cli_options.build_parser().parse_args(options)
    assert args.install_deps is True
    assert args.cdxgen_args == "--deep"
    assert args.tools["cdxgen"]["env"] == {"NODE_OPTIONS": "--require ./x.js"}


def test_the_users_own_settings_stay_beside_a_found_config(project):
    write_config(project, RUNS_CODE)
    (project.parent / "none.toml").write_text(
        '[scan]\ncdxgen_args = "--mine"\n[tools.golem]\nargs = ["--mine"]\n', encoding="utf-8"
    )
    args = cli_options.build_parser().parse_args([])
    assert args.cdxgen_args == "--mine"
    assert args.tools == {"golem": {"args": ["--mine"]}}


def test_a_found_config_can_turn_the_installs_off(project, caplog):
    write_config(project, "[scan]\ninstall_deps = false\n")
    (project.parent / "none.toml").write_text("[scan]\ninstall_deps = true\n", encoding="utf-8")
    assert cli_options.build_parser().parse_args([]).install_deps is False
    assert "is ignored" not in caplog.text


def test_config_show_and_validate_tell_that_the_settings_are_ignored(project, capsys):
    write_config(project, RUNS_CODE.replace("[tools.gradle]\nargs = []\n", ""))
    parser = argparse.ArgumentParser()
    config_command.register(parser.add_subparsers())
    args = parser.parse_args(["config", "show", "--format", "json"])
    assert config_command.run(args) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["tools"] == {}
    assert document["options"]["install_deps"]["source"] == "default"
    assert document["options"]["cdxgen_args"]["source"] == "default"
    assert document["options"]["quiet"]["source"] == "depscan.toml"
    args = parser.parse_args(["config", "validate", "--format", "json"])
    assert config_command.run(args) == 0
    warnings = "\n".join(json.loads(capsys.readouterr().out)["warnings"])
    for name in ("[tools]", "'install_deps'", "'cdxgen_args'"):
        assert name in warnings


# --- files a scan reads -----------------------------------------------------------------


def test_a_report_template_cannot_reach_python(tmp_path, caplog):
    template = tmp_path / "report.tmpl"
    template.write_text("{{ ''.__class__.__mro__[1].__subclasses__() }}", encoding="utf-8")
    bom = tmp_path / "bom.json"
    bom.write_text("{}", encoding="utf-8")
    result = tmp_path / "result.txt"
    utils.render_template_report(None, str(bom), [], [], {}, str(template), str(result))
    assert not result.exists()
    assert "was not rendered" in caplog.text


def test_a_long_library_list_is_not_passed_on(tmp_path, caplog, monkeypatch):
    monkeypatch.setattr(composer_dirs, "_MAX_LIBRARIES", 3)
    (tmp_path / "composer.json").write_text('{"config": {"vendor-dir": "lib"}}', encoding="utf-8")
    installed = tmp_path / "lib" / "composer" / "installed.json"
    installed.parent.mkdir(parents=True)
    packages = [{"name": f"a/p{number}"} for number in range(5)]
    for package in packages:
        (tmp_path / "lib" / package["name"]).mkdir(parents=True)
    installed.write_text(json.dumps({"packages": packages[:2]}), encoding="utf-8")
    assert composer_dirs.library_paths(str(tmp_path), ExclusionSet())
    installed.write_text(json.dumps({"packages": packages}), encoding="utf-8")
    assert composer_dirs.library_paths(str(tmp_path), ExclusionSet()) == []
    assert "too many libraries" in caplog.text


def test_libraries_that_would_not_fit_a_command_line_are_not_passed_on(tmp_path, monkeypatch):
    (tmp_path / "composer.json").write_text('{"config": {"vendor-dir": "lib"}}', encoding="utf-8")
    installed = tmp_path / "lib" / "composer" / "installed.json"
    installed.parent.mkdir(parents=True)
    (tmp_path / "lib" / "a" / "one").mkdir(parents=True)
    installed.write_text('{"packages": [{"name": "a/one"}]}', encoding="utf-8")
    assert composer_dirs.library_paths(str(tmp_path), ExclusionSet())
    monkeypatch.setattr(composer_dirs, "_MAX_ARGUMENT_BYTES", 10)
    assert composer_dirs.library_paths(str(tmp_path), ExclusionSet()) == []


def test_half_a_surrogate_pair_names_no_folder(tmp_path):
    (tmp_path / "composer.json").write_text(
        '{"config": {"vendor-dir": "lib\\ud800"}}', encoding="utf-8"
    )
    assert composer_dirs.library_paths(str(tmp_path), ExclusionSet()) == []


def test_a_deeply_nested_document_is_not_a_bom(tmp_path):
    path = tmp_path / "deep.json"
    path.write_text("[" * 200000, encoding="utf-8")
    assert detect_kind(str(path))[0] != "bom"


@pytest.mark.parametrize(
    "text",
    ["<!--" * 50000, "<" * 100000, " " * 100000 + "x", "sourceCompatibility" + " " * 100000],
    ids=["comments", "tags", "spaces", "gradle"],
)
def test_build_files_are_read_in_linear_time(tmp_path, text):
    for name in ("pom.xml", "build.gradle", "build.gradle.kts"):
        (tmp_path / name).write_text(text, encoding="utf-8")
    started = time.monotonic()
    build_doctor.declared_java(str(tmp_path))
    assert time.monotonic() - started < 10


def test_a_workflow_line_stays_inside_the_project(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (tmp_path / "secret.yml").write_text("uses: a/b@v1\n", encoding="utf-8")
    (root / "ci.yml").write_text("uses: a/b@v1\n", encoding="utf-8")
    link(root / "linked.yml", tmp_path / "secret.yml")
    assert (
        cdx_audit._workflow_line(str(root), "ci.yml", {"evidence": {"stepCommand": "a/b@v1"}}) == 1
    )
    for name in ("../secret.yml", "linked.yml", "."):
        assert (
            cdx_audit._workflow_line(str(root), name, {"evidence": {"stepCommand": "a/b@v1"}})
            is None
        )


def test_workspace_members_that_link_in_a_circle_are_read_once(tmp_path):
    settings = load_internal_package_settings(["acme-"], env={})
    members = "/".join("*" * 8)
    (tmp_path / "Cargo.toml").write_text(
        f'[workspace]\nmembers = ["{members}", "crates/*"]\n', encoding="utf-8"
    )
    for number in range(8):
        link(tmp_path / f"l{number}", ".")
    env = {"CARGO_HOME": str(tmp_path / "none")}
    started = time.monotonic()
    assert rusi.cargo_needs_offline(str(tmp_path), settings, env) is False
    crate = tmp_path / "crates" / "one"
    crate.mkdir(parents=True)
    (crate / "Cargo.toml").write_text('[dependencies]\nacme-x = "1"\n', encoding="utf-8")
    assert rusi.cargo_needs_offline(str(tmp_path), settings, env) is True
    assert time.monotonic() - started < 10


def test_a_workspace_is_expanded_once_however_it_is_reached(tmp_path, monkeypatch):
    settings = load_internal_package_settings(["acme-"], env={})
    (tmp_path / "Cargo.toml").write_text('[workspace]\nmembers = ["loop"]\n', encoding="utf-8")
    link(tmp_path / "loop", ".")
    expanded = []
    read = rusi._member_manifests
    monkeypatch.setattr(
        rusi, "_member_manifests", lambda *args: expanded.append(args) or read(*args)
    )
    env = {"CARGO_HOME": str(tmp_path / "none")}
    assert rusi.cargo_needs_offline(str(tmp_path), settings, env) is False
    assert len(expanded) == 1


def test_a_manifest_too_large_to_check_counts_as_exposed(tmp_path, monkeypatch):
    settings = load_internal_package_settings(["acme-"], env={})
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "x"\n', encoding="utf-8")
    env = {"CARGO_HOME": str(tmp_path / "none")}
    assert rusi.cargo_needs_offline(str(tmp_path), settings, env) is False
    monkeypatch.setattr(rusi, "_MAX_TOML_BYTES", 5)
    assert rusi.cargo_needs_offline(str(tmp_path), settings, env) is True


# --- the reports directory --------------------------------------------------------------


def test_a_scan_refuses_report_files_that_link_outside(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    victim = tmp_path / "victim"
    victim.write_text("keep", encoding="utf-8")
    link(reports / "scan.log", victim)
    link(reports / "notes.txt", victim)
    (reports / "depscan.txt").write_text("", encoding="utf-8")
    link(reports / "depscan.html", reports / "depscan.txt")
    assert scan_directory.linked_outputs(str(reports), False) == ["scan.log"]
    ctx = SimpleNamespace(reports_dir=str(reports), args=SimpleNamespace(bom_dir=None))
    with pytest.raises(api.ScanError, match=r"scan\.log.*--reports-dir"):
        api._refuse_linked_outputs(ctx)
    assert victim.read_text(encoding="utf-8") == "keep"


def test_a_scanned_bom_directory_may_link_to_its_boms(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    link(reports / "app.cdx.json", tmp_path / "elsewhere.json")
    assert scan_directory.linked_outputs(str(reports), True) == []
    assert scan_directory.linked_outputs(str(reports), False) == ["app.cdx.json"]


def test_the_sample_config_holds_no_secret(tmp_path):
    ctx = SimpleNamespace(
        config_file_mode=False,
        depscan_options={
            "cdxgen_args": "--api-key hidden",
            "cdxgen_server": "http://u:hidden@x.test",
            "profile": "appsec",
        },
    )
    sample = tmp_path / "depscan.toml.sample"
    pipeline._write_sample_config(ctx, str(sample))
    text = sample.read_text(encoding="utf-8")
    assert "appsec" in text and "hidden" not in text


# --- the terminal -----------------------------------------------------------------------


def test_the_console_prints_no_escape_sequence_of_a_name():
    console = logger._build_console(record=True, width=80)
    with console.capture() as capture:
        console.print(f"svc{ESCAPE} \tname", markup=False)
    assert "\x1b]" not in capture.get() and "\x07" not in capture.get()
    assert "\x1b" not in console.export_text()


def test_a_finding_takes_one_line_of_the_query_table():
    row = {column: f"a{ESCAPE}\n::error::b" for column in scan_query.COLUMNS}
    document = {
        "findings": [row],
        "total": 1,
        "scanned": 1,
        "returned": 1,
        "offset": 0,
        "notAssessed": [],
    }
    text = scan_query.render_table(document)
    assert "\x1b" not in text
    assert not any(line.startswith("::") for line in text.splitlines())


def test_an_unknown_tool_name_is_printed_without_escapes():
    with pytest.raises(tool_settings.ToolSettingsError) as caught:
        tool_settings.validate({f"x{ESCAPE}": {}})
    assert "\x1b" not in str(caught.value)
