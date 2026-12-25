"""What a scanned project can put in its own files must not stop a scan, widen
what is sent out, reach the terminal or write outside the reports directory."""

import argparse
import json
import os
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
    monkeypatch.setattr(config_command, "user_config_path", tomlparse.user_config_path)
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
def test_a_found_config_never_names_a_cdxgen_server(project, option):
    write_config(project, '[server]\ncdxgen_server = "http://x.test"\n')
    parser = argparse.ArgumentParser()
    scan_command.add_scan_options(parser)
    args = parser.parse_args([option] if option else [])
    internal = cli_options.build_parser().parse_args(scan_command.internal_argv(args))
    assert internal.cdxgen_server is None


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
    with pytest.raises(pipeline.ScanStageError, match=r"scan\.log.*--reports-dir"):
        pipeline._refuse_linked_outputs(ctx)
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


# --- what else a found depscan.toml cannot decide ---------------------------------------


CHOOSES_OUTPUT = (
    '[scan]\nsrc_dir_image = "registry.test/other:v1"\n'
    '[report]\nreport_template = "t.j2"\nreport_name = "notes.txt"\n'
    '[vdb]\nvdb_image = "registry.test/vdb:v1"\n'
    '[server]\ncdxgen_server = "http://x.test"\n'
)


REFUSED_CHOICES = (
    "src_dir_image",
    "report_template",
    "report_name",
    "vdb_image",
    "cdxgen_server",
)


def parse(*argv):
    return cli_options.build_parser().parse_args(list(argv))


def user_file(project, text):
    (project.parent / "none.toml").write_text(text, encoding="utf-8")


def run_config(capsys, subcommand):
    parser = argparse.ArgumentParser()
    config_command.register(parser.add_subparsers())
    args = parser.parse_args(["config", subcommand, "--format", "json"])
    assert config_command.run(args) == 0
    return json.loads(capsys.readouterr().out)


def test_a_found_config_cannot_choose_outputs_or_data_sources(project, caplog):
    write_config(project, CHOOSES_OUTPUT)
    args = parse()
    assert args.src_dir_image == parse("--config", str(project / "absent.toml")).src_dir_image
    assert args.report_template is None
    assert args.report_name == "rendered.report"
    assert args.vdb_image is None
    assert args.cdxgen_server is None
    for name in REFUSED_CHOICES:
        assert f"'{name}' in" in caplog.text


def test_a_named_config_can_choose_outputs_and_data_sources(project):
    write_config(project, CHOOSES_OUTPUT)
    args = parse("--config", str(project / ".config" / "depscan.toml"))
    assert args.src_dir_image == "registry.test/other:v1"
    assert (args.report_template, args.report_name) == ("t.j2", "notes.txt")
    assert args.vdb_image == "registry.test/vdb:v1"
    assert args.cdxgen_server == "http://x.test"


def test_a_key_that_repeats_the_default_is_not_warned_about(project, caplog):
    write_config(project, '[report]\nreport_name = "rendered.report"\n')
    assert parse().report_name == "rendered.report"
    assert "is ignored" not in caplog.text


def test_validate_and_show_cover_every_section(project, capsys):
    write_config(project, CHOOSES_OUTPUT)
    warnings = "\n".join(run_config(capsys, "validate")["warnings"])
    for name in REFUSED_CHOICES:
        assert f"'{name}'" in warnings
    options = run_config(capsys, "show")["options"]
    for name in REFUSED_CHOICES:
        assert options[name]["source"] == "default"


@pytest.mark.parametrize("key", ["offline", "vdb_offline"])
def test_a_found_config_cannot_turn_the_offline_guarantee_off(project, key, caplog, capsys):
    section = "scan" if key == "offline" else "vdb"
    user_file(project, f"[{section}]\n{key} = true\n")
    write_config(project, f"[{section}]\n{key} = false\n")
    assert getattr(parse(), key) is True
    assert "cannot turn it off" in caplog.text
    assert "cannot turn it off" in "\n".join(run_config(capsys, "validate")["warnings"])
    if key == "vdb_offline":
        assert run_config(capsys, "show")["options"][key]["source"] == "user depscan.toml"


def test_a_found_config_may_set_offline_when_the_user_did_not(project):
    write_config(project, "[vdb]\nvdb_offline = false\n")
    assert parse().vdb_offline is False
    write_config(project, "[vdb]\nvdb_offline = true\n")
    assert parse().vdb_offline is True


@pytest.mark.parametrize("value", ["../elsewhere", "/", "linked", "linked/reports"])
def test_a_found_reports_dir_stays_inside_the_start_directory(project, value, caplog, capsys):
    (project.parent / "elsewhere").mkdir()
    link(project / "linked", project.parent / "elsewhere")
    user_file(project, '[report]\nreports_dir = "mine"\n')
    write_config(project, f'[report]\nreports_dir = "{value}"\n')
    assert parse().reports_dir == "mine"
    assert "resolves outside" in caplog.text
    assert run_config(capsys, "show")["options"]["reports_dir"]["source"] == "user depscan.toml"


def test_a_found_reports_dir_inside_the_start_directory_applies(project):
    write_config(project, '[report]\nreports_dir = "out/reports"\n')
    assert parse().reports_dir == "out/reports"


@pytest.mark.parametrize(
    "text",
    [
        '[checks]\nreachability_analyzer = "None"\n',
        '[checks]\ntechniques = ["auto", "--x"]\n',
        '[scan]\nlifecycles = "later"\n',
        '[vdb]\nseverity = "urgent"\n',
        "[report]\nreport_level = 9\n",
        '[scan]\nproject_type = ["python", "--server"]\n',
        'project_type = "python,-o"\n',
        '[scan]\nexclude_types = ["a b"]\n',
        "[scan]\nproject_type = [1]\n",
    ],
)
def test_a_file_value_the_command_line_would_refuse_is_left_out(project, caplog, text):
    """The scan runs without the value, and nothing of it reaches a tool."""
    defaults = vars(parse())
    write_config(project, text)
    args = vars(parse())
    assert "is ignored" in caplog.text
    for dest in ("project_type", "techniques"):
        assert not [v for v in args[dest] or [] if not str(v)[:1].isalnum() or " " in str(v)]
    for dest in ("reachability_analyzer", "lifecycles", "severity", "report_level"):
        assert args.get(dest) == defaults.get(dest)
    assert args["exclude_types"] == defaults["exclude_types"]


def test_the_usable_part_of_a_file_value_is_kept(project):
    write_config(project, '[scan]\nproject_type = ["python", "--server", "js"]\n')
    assert parse().project_type == ["python", "js"]


@pytest.mark.parametrize("how", ["option", "variable"])
def test_a_project_type_that_is_an_option_is_refused_from_anywhere(project, how, monkeypatch):
    argv = ["--type=--server"] if how == "option" else []
    if how == "variable":
        monkeypatch.setenv("DEPSCAN_PROJECT_TYPE", "python,--server")
    with pytest.raises(SystemExit):
        parse(*argv)
    if how == "variable":
        with pytest.raises(api.ScanError):
            api.scan_options()


def test_the_usual_values_load(project):
    write_config(
        project,
        '[scan]\nproject_type = "python, js,"\nlifecycles = "build"\n'
        '[report]\ncsaf_version = 2.0\nreport_level = "2"\n',
    )
    args = parse()
    assert args.project_type == ["python", "js"]
    assert args.lifecycles == ["build"]
    assert (args.csaf_version, args.report_level) == ("2.0", 2)
    types = ["f#", "c++", "jar", "docker", "oci-archive", "netcore2.1", "universal", "os"]
    write_config(project, f"[scan]\nproject_type = {json.dumps(types)}\n")
    assert parse().project_type == types


def test_a_scan_input_with_an_option_for_a_type_is_refused(project):
    args = api.scan_options(project_type=["python"], exclude_types=["--server"])
    assert any("--exclude-type" in error for error in pipeline.validate_scan_inputs(args))


# --- the custom report ------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "linked.txt",
        "linked-dir/x.txt",
        "sub",
    ],
)
def test_a_custom_report_does_not_follow_a_link_out(tmp_path, name):
    reports = tmp_path / "reports"
    (reports / "sub").mkdir(parents=True)
    (tmp_path / "elsewhere").mkdir()
    link(reports / "linked.txt", tmp_path / "elsewhere" / "victim")
    link(reports / "linked-dir", tmp_path / "elsewhere")
    template = tmp_path / "t.j2"
    template.write_text("x", encoding="utf-8")
    args = api.scan_options(
        report_template=str(template), report_name=name, reports_dir=str(reports)
    )
    assert any("--report-name" in error for error in pipeline.validate_scan_inputs(args))


@pytest.mark.parametrize(
    "name", ["rendered.report", "depscan-custom.html", "sub/out.md", "../out.md", "/srv/out.md"]
)
def test_an_ordinary_custom_report_name_is_accepted(tmp_path, name):
    (tmp_path / "sub").mkdir()
    assert pipeline.custom_report_problem(name, str(tmp_path)) is None


def test_the_custom_report_name_is_checked_again_before_the_write(tmp_path, monkeypatch):
    written = []
    monkeypatch.setattr(utils, "render_template_report", lambda **kwargs: written.append(kwargs))
    victim = tmp_path / "victim"
    bom = tmp_path / "sbom.cdx.json"
    bom.write_text('{"bomFormat": "CycloneDX", "specVersion": "1.6"}', encoding="utf-8")
    template = tmp_path / "t.j2"
    template.write_text("x", encoding="utf-8")
    reports = tmp_path / "reports"
    args = api.scan_options(
        bom=str(bom),
        reports_dir=str(reports),
        report_template=str(template),
        no_banner=True,
    )
    ctx = pipeline.build_context(args)
    pipeline.stage_setup(ctx)
    pipeline.finalize_setup(ctx)
    ctx.summary = {}
    # A link that appears after the scan started.
    link(reports / "rendered.report", victim)
    with pytest.raises(pipeline.ScanStageError, match="--report-name"):
        pipeline.stage_render_reports(ctx)
    assert not written and not victim.exists()


# --- links in the reports directory -----------------------------------------------------


def planted_scan(tmp_path, target):
    """An earlier scan's files in ``target``, which setup would remove."""
    target.mkdir(parents=True, exist_ok=True)
    (target / "evidence.db").write_text("keep", encoding="utf-8")
    (target / "depscan.manifest.json").write_text("{}", encoding="utf-8")
    (target / "boms").mkdir(exist_ok=True)
    (target / "boms" / "keep").write_text("keep", encoding="utf-8")


def setup_scan(project, reports, **options):
    args = api.scan_options(
        src_dir_image=str(project), reports_dir=str(reports), no_banner=True, **options
    )
    ctx = pipeline.build_context(args)
    try:
        pipeline.stage_setup(ctx)
    finally:
        pipeline.restore_auto_fetch(ctx)
        pipeline._restore_build_output(ctx)
    return ctx


@pytest.mark.parametrize("shape", ["reports", "parent"])
def test_a_reports_directory_that_links_out_is_refused(project, shape):
    outside = project.parent / "outside"
    if shape == "reports":
        planted_scan(project.parent, outside)
        link(project / "reports", outside)
        reports = project / "reports"
    else:
        planted_scan(project.parent, outside / "reports")
        link(project / "build", outside)
        reports = project / "build" / "reports"
    before = sorted(p for p in outside.rglob("*"))
    with pytest.raises(pipeline.ScanStageError, match="--reports-dir"):
        setup_scan(project, reports)
    assert sorted(p for p in outside.rglob("*")) == before
    args = api.scan_options(src_dir_image=str(project), reports_dir=str(reports), no_banner=True)
    with pytest.raises(api.ScanError, match="--reports-dir"):
        api.scan(args)
    assert sorted(p for p in outside.rglob("*")) == before
    # The real path, as the message names it, works.
    setup_scan(project, os.path.realpath(reports))


def test_links_above_the_scanned_directory_do_not_count(tmp_path):
    real = tmp_path / "real"
    (real / "project").mkdir(parents=True)
    link(tmp_path / "alias", real)
    project = real / "project"
    assert not scan_directory.leaves_source(str(tmp_path / "alias/project/reports"), str(project))
    assert not scan_directory.leaves_source(
        str(project / "reports"), str(tmp_path / "alias/project")
    )
    assert not scan_directory.leaves_source(str(tmp_path / "elsewhere"), str(project))
    link(project / "reports", tmp_path)
    assert scan_directory.leaves_source(str(tmp_path / "alias/project/reports"), str(project))


def test_every_name_a_scan_writes_is_checked(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    names = [
        "app.csaf.json",
        "custom.txt",
        "sbom-python.cdx.json.introspection.json",
        "sbom-python.cdx.json.introspection.md",
        "depscan-projects.json",
        "python-usages.slices.json",
        "depscan-2.sarif",
        "findings.json",
        "libx.so-memory-safety.json",
        "cdx-audit-input-python.json",
        "binaries",
    ]
    for name in names:
        link(reports / name, tmp_path / "missing")
    assert scan_directory.linked_outputs(str(reports), False, ["custom.txt"]) == sorted(names)


def test_links_below_the_layout_directories_are_checked(tmp_path):
    reports = tmp_path / "reports"
    outside = tmp_path / "outside"
    outside.mkdir()
    for name in ("analysis/license", "boms/python", "slices", "inner"):
        (reports / name).mkdir(parents=True)
    link(reports / "analysis" / "license" / "python", outside)
    link(reports / "boms" / "python" / "x.json", tmp_path / "dangling")
    # A link that stays inside is allowed, and what is behind it is checked.
    link(reports / "slices" / "python", reports / "inner")
    link(reports / "slices" / "loop", reports / "slices")
    link(reports / "inner" / "usages.json", outside / "victim")
    link(reports / "notes", outside)
    assert scan_directory.linked_outputs(str(reports), False) == [
        "analysis/license/python",
        "boms/python/x.json",
        "slices/python/usages.json",
    ]
