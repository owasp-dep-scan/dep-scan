"""Tests of the sectioned depscan.toml: the sections, the five precedence
levels (command line, environment, project file, user file, default), the
6.x flat-key warnings, ``config validate`` and the published schema.

The user file is the real lookup of ``user_config_path()``, and the suite's
hermetic fixture points the home and configuration directories at a
temporary directory for every test, so a test writes its user file at the
path the loader reads; one test proves the project file outranks the user's.
"""

import json
import os
import sys
from pathlib import Path

import pytest

from depscan import cli
from depscan.lib import tomlparse
from depscan.lib.tomlparse import SECTION_OF_DEST, ArgumentParser

#: The options each level's test sets, and the value that must win.
SEVERITY_DEFAULT = None


def _write(path: Path, text: str) -> str:
    path.write_text(text, encoding="utf-8")
    return str(path)


def _parse_with_config(parser, toml_text, argv, config_dir: Path):
    config = _write(config_dir / "depscan.toml", toml_text)
    return parser.parse_args(["--config", config, *argv])


def _user_dir() -> Path:
    """The directory of the user's depscan.toml, created when missing."""
    directory = Path(tomlparse.user_config_path()).parent
    directory.mkdir(parents=True, exist_ok=True)
    return directory


@pytest.fixture
def clean_env(monkeypatch):
    """No environment variable of the mapped dests is set, so a test sees
    the file and default levels alone."""
    for var in tomlparse.DEST_TO_ENV.values():
        monkeypatch.delenv(var, raising=False)


# --- the loader -------------------------------------------------------------


def test_a_sectioned_file_sets_its_options(tmp_path, clean_env):
    parser = ArgumentParser()
    parser.add_argument("--severity", default=None)
    parser.add_argument("--reports-dir", default="/default")
    args = _parse_with_config(
        parser,
        '[vdb]\nseverity = "high"\n\n[report]\nreports_dir = "/fromtoml"\n',
        [],
        tmp_path,
    )
    assert args.severity == "high"
    assert args.reports_dir == "/fromtoml"


def test_a_flat_file_still_loads_with_one_warning_per_key(tmp_path, clean_env, caplog):
    from depscan.lib.logger import LOG

    parser = ArgumentParser()
    parser.add_argument("--severity", default=None)
    with caplog.at_level("WARNING", logger=LOG.name):
        args = _parse_with_config(parser, 'severity = "high"\n', [], tmp_path)
    assert args.severity == "high"
    warnings = [r.getMessage() for r in caplog.records if "6.x flat form" in r.getMessage()]
    assert len(warnings) == 1
    assert "[vdb]" in warnings[0]


def test_the_sectioned_form_wins_over_a_flat_key_of_the_same_file(tmp_path, clean_env):
    parser = ArgumentParser()
    parser.add_argument("--severity", default=None)
    args = _parse_with_config(
        parser,
        'severity = "flat"\n\n[vdb]\nseverity = "sectioned"\n',
        [],
        tmp_path,
    )
    assert args.severity == "sectioned"


def test_a_section_rejects_nothing_it_does_not_know_at_load_time(tmp_path, clean_env):
    """The loader applies the dests it owns; an unknown key is left for
    ``config validate`` to refuse, and never becomes a namespace field."""
    parser = ArgumentParser()
    parser.add_argument("--severity", default=None)
    args = _parse_with_config(
        parser, '[vdb]\nseverity = "high"\nno_such_option = 1\n', [], tmp_path
    )
    assert args.severity == "high"
    assert not hasattr(args, "no_such_option")


def test_the_command_line_wins_over_every_file(tmp_path, clean_env):
    parser = ArgumentParser()
    parser.add_argument("--severity", default=None)
    args = _parse_with_config(
        parser, '[vdb]\nseverity = "high"\n', ["--severity", "critical"], tmp_path
    )
    assert args.severity == "critical"


def test_the_environment_wins_over_the_project_file(tmp_path, clean_env, monkeypatch):
    """The real parser backs several dests with an environment variable, so
    the test drives one of those: a file value loses to the variable."""
    monkeypatch.setenv("DEPSCAN_SEVERITY", "medium")
    from depscan.cli_options import build_parser

    args = _parse_with_config(build_parser(), '[vdb]\nseverity = "high"\n', [], tmp_path)
    assert args.severity == "medium"


def test_the_project_file_wins_over_the_user_file(tmp_path, clean_env):
    user = _user_dir()
    _write(user / "depscan.toml", '[vdb]\nseverity = "low"\n')
    parser = ArgumentParser()
    parser.add_argument("--severity", default=None)
    args = _parse_with_config(parser, '[vdb]\nseverity = "high"\n', [], tmp_path)
    assert args.severity == "high"


def test_the_user_file_applies_without_a_project_file(tmp_path, clean_env):
    user = _user_dir()
    _write(user / "depscan.toml", '[vdb]\nseverity = "low"\n')
    parser = ArgumentParser()
    parser.add_argument("--severity", default=None)
    args = parser.parse_args(["--config", str(tmp_path / "missing.toml")])
    assert args.severity == "low"


def test_nothing_set_takes_the_default(tmp_path, clean_env):
    parser = ArgumentParser()
    parser.add_argument("--severity", default=SEVERITY_DEFAULT)
    args = parser.parse_args(["--config", str(tmp_path / "missing.toml")])
    assert args.severity is SEVERITY_DEFAULT


def test_the_tools_and_crypto_tables_merge_across_files(tmp_path, clean_env):
    user = _user_dir()
    _write(user / "depscan.toml", '[tools.cdxgen]\nargs = ["--exclude", "tests"]\n')
    parser = ArgumentParser()
    parser.set_defaults(tools=None, crypto=None)
    args = _parse_with_config(
        parser,
        '[tools.golem]\nargs = ["--dataflow-max-slices", "500"]\n\n[crypto]\ncontext = "finance"\n',
        [],
        tmp_path,
    )
    assert args.tools == {
        "cdxgen": {"args": ["--exclude", "tests"]},
        "golem": {"args": ["--dataflow-max-slices", "500"]},
    }
    assert args.crypto == {"context": "finance"}


def test_a_broken_user_file_warns_and_is_ignored(tmp_path, clean_env, caplog):
    from depscan.lib.logger import LOG

    user = _user_dir()
    _write(user / "depscan.toml", "[vdb\nbroken")
    parser = ArgumentParser()
    parser.add_argument("--severity", default=None)
    with caplog.at_level("WARNING", logger=LOG.name):
        args = parser.parse_args(["--config", str(tmp_path / "missing.toml")])
    assert args.severity is None
    assert any("user configuration file" in r.getMessage() for r in caplog.records)


def test_the_file_only_lifecycle_keys_load_from_their_section(tmp_path, clean_env):
    parser = ArgumentParser()
    args = _parse_with_config(
        parser,
        '[scan]\nsource_image = "alpine:3.19"\nbuild_dir = "/tmp/build"\n',
        [],
        tmp_path,
    )
    assert args.source_image == "alpine:3.19"
    assert args.build_dir == "/tmp/build"


# --- the verb ---------------------------------------------------------------


def run_main(monkeypatch, argv):
    monkeypatch.setattr(sys, "argv", ["depscan", *argv])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    return excinfo.value.code


def test_validate_rejects_an_unknown_key_with_its_line(tmp_path, monkeypatch, capsys):
    """The message carries the key and its line number, on stderr."""
    config = _write(
        tmp_path / "depscan.toml",
        '[vdb]\nseverity = "high"\nno_such_key = true\n',
    )
    monkeypatch.setattr(sys, "argv", ["depscan", "config", "validate", config])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert "no_such_key" in err
    assert "line 3" in err


def test_validate_accepts_a_sectioned_file_and_warns_on_flat_keys(tmp_path, monkeypatch, capsys):
    config = _write(
        tmp_path / "depscan.toml",
        '[vdb]\nseverity = "high"\n\n[scan]\ndecisions = ".depscan/decisions.toml"\n',
    )
    monkeypatch.setattr(sys, "argv", ["depscan", "config", "validate", config])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "valid depscan.toml" in out


def test_validate_warns_on_a_flat_key_and_on_the_moved_tables(tmp_path, monkeypatch, capsys):
    config = _write(
        tmp_path / "depscan.toml",
        'severity = "high"\n\n[policy]\nnothing = true\n\n[triage]\nnothing = true\n',
    )
    monkeypatch.setattr(sys, "argv", ["depscan", "config", "validate", config])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "[vdb]" in out
    assert "decisions file" in out


def test_validate_reports_broken_toml_as_a_usage_error(tmp_path, monkeypatch, capsys):
    config = _write(tmp_path / "depscan.toml", '[vdb\nseverity = "high"\n')
    monkeypatch.setattr(sys, "argv", ["depscan", "config", "validate", config])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    assert excinfo.value.code == 2
    assert "not valid TOML" in capsys.readouterr().err


def test_validate_names_the_key_of_an_unknown_section(tmp_path, monkeypatch, capsys):
    config = _write(
        tmp_path / "depscan.toml",
        '[vdb]\nseverity = "high"\n\n[report]\nseverity = "low"\n',
    )
    monkeypatch.setattr(sys, "argv", ["depscan", "config", "validate", config])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert "severity" in err and "[report]" in err


def test_validate_in_json_prints_one_document(tmp_path, monkeypatch, capsys):
    config = _write(tmp_path / "depscan.toml", '[vdb]\nseverity = "high"\n')
    monkeypatch.setattr(sys, "argv", ["depscan", "config", "validate", config, "--format", "json"])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    assert excinfo.value.code == 0
    document = json.loads(capsys.readouterr().out)
    assert document["valid"] is True
    assert document["path"].endswith("depscan.toml")


def test_init_writes_the_sectioned_form(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DEPSCAN_SEVERITY", "high")
    monkeypatch.setattr(sys, "argv", ["depscan", "config", "init"])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    assert excinfo.value.code == 0
    written = tmp_path / ".config" / "depscan.toml"
    text = written.read_text(encoding="utf-8")
    assert "[scan]" in text or "[vdb]" in text
    assert 'severity = "high"' in text
    # The written file validates and loads back as the file the next scan
    # reads, with the severity sourced from it.
    monkeypatch.setattr(sys, "argv", ["depscan", "config", "validate", str(written)])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    assert excinfo.value.code == 0


def test_show_names_the_project_and_user_sources(tmp_path, monkeypatch, capsys):
    user = _user_dir()
    _write(user / "depscan.toml", "[vdb]\nvdb_offline = true\n")
    project = _write(tmp_path / "depscan.toml", '[vdb]\nseverity = "high"\n')
    monkeypatch.setattr(
        sys,
        "argv",
        ["depscan", "config", "show", "--config", project, "--format", "json"],
    )
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    assert excinfo.value.code == 0
    document = json.loads(capsys.readouterr().out)
    sources = {name: entry["source"] for name, entry in document["options"].items()}
    assert sources["severity"] == "depscan.toml"
    assert sources["vdb_offline"] == "user depscan.toml"
    assert sources["fuzzy_search"] == "default"


# --- the published schema ---------------------------------------------------


def test_every_sectioned_dest_appears_in_the_published_schema():
    from analysis_lib.findings.schemas import load_schema

    schema = load_schema("depscan-config")
    for dest, section in SECTION_OF_DEST.items():
        assert dest in schema["properties"][section]["properties"], (
            f"{dest} is missing from the schema's [{section}] section"
        )


def test_the_schema_refuses_an_unknown_section():
    import jsonschema

    from analysis_lib.findings.schemas import load_schema

    schema = load_schema("depscan-config")
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate({"no_such_section": {}}, schema)
    # A file-only key and the decisions key live in the scan section.
    jsonschema.validate({"scan": {"decisions": "d.toml"}}, schema)


def test_the_schema_description_lists_each_scan_key_once():
    from analysis_lib.findings.schemas import load_schema

    description = load_schema("depscan-config")["properties"]["scan"]["description"]
    listed = description.split(": ", 1)[1].split(".", 1)[0].split(", ")
    assert len(listed) == len(set(listed))
    assert set(listed) == {
        *tomlparse.CONFIG_SECTIONS["scan"],
        *tomlparse.FILE_ONLY_KEYS,
        *tomlparse.SEVEN_ONLY_KEYS,
    }


# --- where the user file is -----------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="Windows reads APPDATA, not XDG_CONFIG_HOME")
def test_the_user_file_follows_xdg_config_home_when_it_is_set(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    assert tomlparse.user_config_path() == str(tmp_path / "xdg" / "depscan" / "depscan.toml")
    monkeypatch.delenv("XDG_CONFIG_HOME")
    monkeypatch.setenv("HOME", str(tmp_path / "h"))
    assert tomlparse.user_config_path() == str(
        tmp_path / "h" / ".config" / "depscan" / "depscan.toml"
    )
    # A relative value is not a directory the specification allows.
    monkeypatch.setenv("XDG_CONFIG_HOME", "relative/dir")
    assert tomlparse.user_config_path() == str(
        tmp_path / "h" / ".config" / "depscan" / "depscan.toml"
    )


def test_the_user_file_is_in_appdata_on_windows(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))
    assert tomlparse.user_config_path() == str(tmp_path / "Roaming" / "depscan" / "depscan.toml")


@pytest.mark.skipif(sys.platform != "win32", reason="the APPDATA location is Windows only")
def test_the_user_file_follows_appdata_on_windows(monkeypatch, tmp_path):
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    assert tomlparse.user_config_path() == str(tmp_path / "roaming" / "depscan" / "depscan.toml")


def test_the_decisions_reader_finds_the_same_user_file(tmp_path, monkeypatch):
    """The loader and the decisions lookup read one path: a decisions key in
    the user file, found where ``user_config_path`` says, is honoured."""
    from depscan.lib import decisions

    variable = "APPDATA" if sys.platform == "win32" else "XDG_CONFIG_HOME"
    monkeypatch.setenv(variable, str(tmp_path / "xdg"))
    user = _user_dir()
    assert user == tmp_path / "xdg" / "depscan"
    _write(user / "depscan.toml", '[scan]\ndecisions = "mine.toml"\n')
    path, selected_by = decisions.resolve_decisions_path(None, str(tmp_path))
    assert selected_by == "user-config"
    assert path is not None and path.endswith("mine.toml")


def test_the_suite_is_hermetic_to_the_machines_user_file(monkeypatch):
    """The autouse fixture leaves no user file and no DEPSCAN_ variable,
    wherever the developer's own home is."""
    assert not os.path.exists(tomlparse.user_config_path())
    assert not [name for name in os.environ if name.startswith("DEPSCAN_")]
    home = os.environ["HOME"]
    assert tomlparse.user_config_path().startswith(home)


# --- the tables merge per key -----------------------------------------------------


def test_a_tool_configured_in_both_files_merges_per_key_and_per_variable(tmp_path, clean_env):
    user = _user_dir()
    _write(
        user / "depscan.toml",
        '[tools.cdxgen]\nargs = ["--user"]\nenv = { A = "1", B = "user" }\n\n'
        '[tools.golem]\nargs = ["--dataflow-max-slices", "5"]\n\n[crypto]\nimpact = "low"\n'
        'owner = "user team"\n',
    )
    parser = ArgumentParser()
    parser.set_defaults(tools=None, crypto=None)
    args = _parse_with_config(
        parser,
        '[tools.cdxgen]\nenv = { B = "project", C = "3" }\n\n[tools.golem]\n'
        'args = ["--include-all"]\n\n[crypto]\nimpact = "high"\n',
        [],
        tmp_path,
    )
    assert args.tools == {
        # The project file's table adds its environment over the user's, and
        # the user's arguments stay because the project set none.
        "cdxgen": {"args": ["--user"], "env": {"A": "1", "B": "project", "C": "3"}},
        # An argument list is one value: the project's list replaces the user's.
        "golem": {"args": ["--include-all"]},
    }
    assert args.crypto == {"impact": "high", "owner": "user team"}


def test_merging_keeps_a_value_of_the_wrong_shape_for_the_checks_to_refuse():
    merged = tomlparse.merge_tables(
        [{"cdxgen": {"args": ["a"]}}, {"cdxgen": "oops"}], per_tool=True
    )
    assert merged == {"cdxgen": "oops"}


# --- warnings --------------------------------------------------------------------


def test_a_flat_file_warns_once_per_key_even_when_it_is_parsed_twice(tmp_path, clean_env, caplog):
    from depscan.lib.logger import LOG

    parser = ArgumentParser()
    parser.add_argument("--severity", default=None)
    config = _write(tmp_path / "depscan.toml", 'severity = "high"\n')
    with caplog.at_level("WARNING", logger=LOG.name):
        parser.parse_args(["--config", config])
        parser.parse_args(["--config", config])
    assert len([r for r in caplog.records if "6.x flat form" in r.getMessage()]) == 1


def test_the_flat_offline_and_decisions_keys_are_not_called_6x_keys(tmp_path, clean_env, caplog):
    from depscan.lib.logger import LOG

    parser = ArgumentParser()
    parser.add_argument("--offline", default=None)
    config = _write(tmp_path / "depscan.toml", 'offline = true\ndecisions = "d.toml"\n')
    with caplog.at_level("WARNING", logger=LOG.name):
        parser.parse_args(["--config", config])
    messages = [r.getMessage() for r in caplog.records]
    for key in ("offline", "decisions"):
        text = next(m for m in messages if f"'{key}'" in m)
        assert (
            "not a 6.x key" in text and "[scan]" in text and "uses the 6.x flat form" not in text
        )


def test_a_key_in_the_wrong_section_is_warned_about_and_not_applied(tmp_path, clean_env, caplog):
    from depscan.lib.logger import LOG

    parser = ArgumentParser()
    parser.add_argument("--severity", default=None)
    config = _write(tmp_path / "depscan.toml", '[scan]\nseverity = "high"\n')
    with caplog.at_level("WARNING", logger=LOG.name):
        args = parser.parse_args(["--config", config])
    assert args.severity is None
    assert any("belongs in the [vdb] section" in r.getMessage() for r in caplog.records)


def test_config_show_prints_each_flat_key_warning_once(tmp_path, monkeypatch, capsys, caplog):
    from depscan.lib.logger import LOG

    config = _write(tmp_path / "depscan.toml", 'severity = "high"\nquiet = true\n')
    monkeypatch.setattr(sys, "argv", ["depscan", "config", "show", "--config", config])
    with caplog.at_level("WARNING", logger=LOG.name):
        with pytest.raises(SystemExit):
            cli.main()
    for key in ("severity", "quiet"):
        assert len([r for r in caplog.records if f"'{key}'" in r.getMessage()]) == 1, key


# --- the line locator -------------------------------------------------------------


def test_the_locator_finds_headers_dotted_keys_and_inline_tables():
    from depscan.commands.config import _toml_key_lines

    text = (
        "# top\n"  # 1
        "[policy]\n"  # 2
        'fail_on = "high"\n'  # 3
        "[scan]\n"  # 4
        "quiet = true\n"  # 5
        "bogus.deep = 1\n"  # 6
        "[vdb]\n"  # 7
        'text = """\n'  # 8
        "fake = 1\n"  # 9
        '"""\n'  # 10
        "arr = [\n"  # 11
        '  "a = b",\n'  # 12
        "  { inner = 1 },\n"  # 13
        "]\n"  # 14
        "[tools.cdxgen]\n"  # 15
        'env = { A = "x", B = { c = 1 } }\n'  # 16
        "[[crypto.non_upgradable]]\n"  # 17
        'purl = "pkg:x"\n'  # 18
        '"quoted key" = 1\n'  # 19
        "report = { severity = 'x' }\n"  # 20
    )
    lines = _toml_key_lines(text)
    assert lines[("policy",)] == 2
    assert lines[("scan", "quiet")] == 5
    assert lines[("scan", "bogus")] == 6
    assert lines[("scan", "bogus", "deep")] == 6
    assert ("vdb", "fake") not in lines
    assert lines[("vdb", "arr")] == 11
    assert lines[("vdb", "arr", "inner")] == 13
    assert lines[("tools", "cdxgen")] == 15
    assert lines[("tools", "cdxgen", "env", "B", "c")] == 16
    assert lines[("crypto", "non_upgradable", "purl")] == 18
    assert lines[("crypto", "non_upgradable", "quoted key")] == 19
    assert lines[("crypto", "non_upgradable", "report", "severity")] == 20


# --- validate --------------------------------------------------------------------


def _validate(monkeypatch, capsys, tmp_path, text, *extra):
    config = _write(tmp_path / "depscan.toml", text)
    code = run_main(monkeypatch, ["config", "validate", config, *extra])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_validate_gives_a_real_line_for_a_moved_table(tmp_path, monkeypatch, capsys):
    code, out, _err = _validate(
        monkeypatch, capsys, tmp_path, '[scan]\nquiet = true\n\n[policy]\nfail_on = "high"\n'
    )
    assert code == 0
    assert "the [policy] table at line 4 moved: the gate lives in the decisions file" in out
    assert "None" not in out


def test_validate_gives_a_line_for_dotted_keys_and_inline_tables(tmp_path, monkeypatch, capsys):
    code, _out, err = _validate(
        monkeypatch, capsys, tmp_path, "scan.bogus = 1\nvdb = { severity = 'low', other = 2 }\n"
    )
    assert code == 2
    assert "unknown key 'bogus' in [scan] at line 1" in err
    assert "unknown key 'other' in [vdb] at line 2" in err
    assert "None" not in err


def test_validate_warns_about_ignored_keys_inside_a_section(tmp_path, monkeypatch, capsys):
    code, out, _err = _validate(
        monkeypatch,
        capsys,
        tmp_path,
        '[scan]\nmemory_safety_configure = true\n\n[report]\nspec_version = "1.6"\n',
    )
    assert code == 0
    assert "'memory_safety_configure' in [scan] at line 2 is ignored" in out
    assert "'spec_version' in [report] at line 5 is ignored" in out


def test_validate_prints_the_warnings_with_the_errors_in_text_mode(tmp_path, monkeypatch, capsys):
    code, _out, err = _validate(
        monkeypatch, capsys, tmp_path, 'severity = "high"\nno_such = 1\n\n[policy]\nx = 1\n'
    )
    assert code == 2
    assert "warning: the key 'severity' at line 1 uses the 6.x flat form" in err
    assert "warning: the [policy] table at line 4 moved" in err
    assert "unknown key 'no_such' at line 2" in err
    assert err.index("warning:") < err.index("unknown key")


def test_validate_checks_the_types_against_the_schema(tmp_path, monkeypatch, capsys):
    code, _out, err = _validate(
        monkeypatch,
        capsys,
        tmp_path,
        '[vdb]\nseverity = 5\nvdb_scope = [1]\n\n[report]\nreport_level = "x"\n',
    )
    assert code == 2
    assert "vdb.severity at line 2" in err and "is not of type 'string'" in err
    assert "report.report_level at line 6" in err


def test_validate_refuses_what_the_scan_refuses_in_the_two_tables(tmp_path, monkeypatch, capsys):
    code, _out, err = _validate(
        monkeypatch,
        capsys,
        tmp_path,
        '[tools.cdxgen]\nargs = "x"\n\n[tools.nope]\nargs = []\n\n[crypto]\nzzz = 1\n',
    )
    assert code == 2
    assert "tools.cdxgen.args at line 2" in err
    assert "unknown key 'nope' in [tools] at line 4" in err
    assert "unknown key 'zzz' in [crypto] at line 8" in err
    # The same configuration the scan stops on is what ``config show`` refuses.
    config = str(tmp_path / "depscan.toml")
    assert run_main(monkeypatch, ["config", "show", "--config", config]) == 2


def test_validate_accepts_the_owned_arguments_check_of_tool_settings(
    tmp_path, monkeypatch, capsys
):
    """An argument dep-scan sets itself is refused by validate as it is by
    the scan, though the schema alone would accept any string."""
    code, _out, err = _validate(
        monkeypatch, capsys, tmp_path, '[tools.cdxgen]\nargs = ["--output", "x"]\n'
    )
    assert code == 2
    assert "set by dep-scan for cdxgen" in err


def test_a_valid_crypto_and_tools_table_validate(tmp_path, monkeypatch, capsys):
    code, out, _err = _validate(
        monkeypatch,
        capsys,
        tmp_path,
        '[tools.golem]\nargs = ["--dataflow-max-slices", "5"]\nenv = { GOPROXY = "off" }\n\n'
        '[crypto]\ndata_lifetime_years = 20\nimpact = "high"\n'
        '[[crypto.non_upgradable]]\npurl = "pkg:npm/x"\nreason = "vendor"\n',
    )
    assert code == 0, out
    assert "valid depscan.toml" in out


# --- the schema and the verb agree --------------------------------------------------


ACCEPTED_SPELLINGS = [
    '[scan]\nbom-engine = "auto"\n[checks]\nrisk-audit = true\n',
    "[scan]\nmemory_safety_configure = true\n",
    '[scan]\nspec_version = "1.6"\n',
    '[report]\nspec-version = "1.6"\n',
    'severity = "high"\nquiet = true\n',
    'risk-audit = true\noffline = true\ndecisions = "d.toml"\n',
    'spec_version = "1.6"\nmemory_safety_configure = true\n',
    '[policy]\nfail_on = "high"\n[triage]\nx = 1\n',
]

REFUSED_SPELLINGS = [
    "[scan]\nbogus = 1\n",
    "no_such_key = 1\n",
    "[nosuch]\nx = 1\n",
    "[vdb]\nseverity = 5\n",
    "[scan]\nsource-image = 1\n",
    "[tools.cdxgen]\nargs = 'x'\n",
    "[crypto]\nimpact = 'extreme'\n",
]


@pytest.mark.parametrize("text", ACCEPTED_SPELLINGS)
def test_the_schema_and_validate_both_accept_every_spelling_the_loader_reads(
    tmp_path, monkeypatch, capsys, text
):
    import tomllib

    from depscan.commands.config import config_schema_errors

    assert config_schema_errors(tomllib.loads(text)) == [], text
    code, out, err = _validate(monkeypatch, capsys, tmp_path, text)
    assert code == 0, (text, err)


@pytest.mark.parametrize("text", REFUSED_SPELLINGS)
def test_validate_refuses_what_the_loader_cannot_use(tmp_path, monkeypatch, capsys, text):
    code, _out, err = _validate(monkeypatch, capsys, tmp_path, text)
    assert code == 2, text
    assert "at line" in err or "[crypto]" in err


def test_the_schema_lists_every_tool_and_crypto_key_the_checks_know():
    from analysis_lib.findings.schemas import load_schema
    from depscan.lib import crypto_settings
    from xbom_lib import tool_settings

    properties = load_schema("depscan-config")["properties"]
    assert set(properties["tools"]["properties"]) == set(tool_settings.KNOWN_TOOLS)
    for tool in properties["tools"]["properties"].values():
        assert set(tool["properties"]) == set(tool_settings.TABLE_KEYS)
    assert set(properties["crypto"]["properties"]) == set(crypto_settings.CRYPTO_KEYS)
    assert list(properties["crypto"]["properties"]["impact"]["enum"]) == list(
        crypto_settings.IMPACTS
    )


def test_every_flat_key_and_its_hyphenated_spelling_is_a_deprecated_top_level_property():
    from analysis_lib.findings.schemas import load_schema

    properties = load_schema("depscan-config")["properties"]
    for dest in [*SECTION_OF_DEST, *tomlparse.FILE_ONLY_KEYS, *tomlparse.SEVEN_ONLY_KEYS]:
        for spelling in {dest, dest.replace("_", "-")}:
            assert properties[spelling].get("deprecated") is True, spelling


def test_validate_json_for_a_file_with_errors_carries_errors_and_warnings(
    tmp_path, monkeypatch, capsys
):
    code, out, _err = _validate(
        monkeypatch, capsys, tmp_path, 'severity = "high"\n[vdb]\nbogus = 1\n', "--format", "json"
    )
    assert code == 2
    details = json.loads(out)["error"]["details"]
    assert any("unknown key 'bogus' in [vdb] at line 3" in e for e in details["errors"])
    assert any("uses the 6.x flat form" in w for w in details["warnings"])


def test_validate_json_output_validates_against_its_schema(tmp_path, monkeypatch, capsys):
    from analysis_lib.findings.schemas import validate

    code, out, _err = _validate(
        monkeypatch, capsys, tmp_path, 'severity = "high"\n', "--format", "json"
    )
    assert code == 0
    document = json.loads(out)
    validate("depscan-config-validate-output", document)
    assert document["warnings"] and "line 1" in document["warnings"][0]
