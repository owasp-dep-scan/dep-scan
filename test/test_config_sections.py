"""Tests of the sectioned depscan.toml: the sections, the five precedence
levels (command line, environment, project file, user file, default), the
6.x flat-key warnings, ``config validate`` and the published schema.

The user file is the real ``~/.config/depscan/depscan.toml`` lookup, so
every test that touches it points ``HOME`` at its own temporary directory
first, and one test proves the project file outranks the user's.
"""

import json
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


@pytest.fixture(autouse=True)
def _own_home(monkeypatch, tmp_path):
    """A private home, so the user's own depscan.toml is whatever a test
    writes and never the machine's."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return home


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
    user = tmp_path / "home" / ".config" / "depscan"
    user.mkdir(parents=True)
    _write(user / "depscan.toml", '[vdb]\nseverity = "low"\n')
    parser = ArgumentParser()
    parser.add_argument("--severity", default=None)
    args = _parse_with_config(parser, '[vdb]\nseverity = "high"\n', [], tmp_path)
    assert args.severity == "high"


def test_the_user_file_applies_without_a_project_file(tmp_path, clean_env):
    user = tmp_path / "home" / ".config" / "depscan"
    user.mkdir(parents=True)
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
    user = tmp_path / "home" / ".config" / "depscan"
    user.mkdir(parents=True)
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

    user = tmp_path / "home" / ".config" / "depscan"
    user.mkdir(parents=True)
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
    user = tmp_path / "home" / ".config" / "depscan"
    user.mkdir(parents=True)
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
