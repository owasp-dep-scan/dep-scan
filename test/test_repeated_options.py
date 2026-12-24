"""A list option given more than once adds up."""

from types import SimpleNamespace

import pytest

from depscan.cli_options import build_parser
from depscan.commands import build_parser as build_verb_parser
from depscan.lib import pipeline


def test_repeating_a_list_option_adds_up(monkeypatch):
    monkeypatch.setenv("DEPSCAN_PROJECT_TYPE", "java")
    parser = build_parser()
    args = parser.parse_args(
        ["-t", "php", "--type", "js", "python", "--exclude-types", "os", "--exclude-types", "go"]
    )
    assert args.project_type == ["php", "js", "python"]
    assert args.exclude_types == ["os", "go"]
    # The default is replaced, and stays what the environment said.
    assert parser.parse_args([]).project_type == ["java"]
    assert parser.get_default("project_type") == ["java"]
    assert parser.get_default("exclude_types") == []


def test_the_verbs_add_up_their_list_options():
    parser = build_verb_parser()
    args = parser.parse_args(["scan", ".", "-t", "php", "-t", "js"])
    assert args.project_type == ["php", "js"]
    args = parser.parse_args(["doctor", "--project", ".", "-t", "php", "-t", "js"])
    assert args.project_type == ["php", "js"]


def test_repeating_the_type_option_outranks_the_config_file(tmp_path):
    config = tmp_path / "depscan.toml"
    config.write_text('[scan]\nproject_type = ["ruby"]\n')
    parser = build_parser()
    assert parser.parse_args(["--config", str(config)]).project_type == ["ruby"]
    args = parser.parse_args(["--config", str(config), "-t", "php", "-t", "js"])
    assert args.project_type == ["php", "js"]


def test_a_type_named_twice_is_scanned_once(tmp_path):
    args = SimpleNamespace(
        search_purl=None,
        bom=None,
        bom_dir=None,
        project_type=["php,js", "php"],
        exclude_types=[],
        non_universal_scan=False,
    )
    _pkgs, types = pipeline.set_project_types(args, str(tmp_path))
    assert types == ["php", "js"]


@pytest.mark.parametrize("given", [[""], [","], [" "], ""])
def test_an_empty_type_names_none(tmp_path, given):
    """An unset CI input gives an empty DEPSCAN_PROJECT_TYPE. A scan of no type
    at all would read like a clean result."""
    args = build_parser().parse_args(["--src", str(tmp_path)])
    args.project_type = given

    assert pipeline.set_project_types(args, str(tmp_path))[1] == ["universal"]
