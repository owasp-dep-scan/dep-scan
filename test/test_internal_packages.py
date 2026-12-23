"""The internal package settings: the matcher, its sources and what stays private."""

import copy
import hashlib
import json
import os
import stat
import sys
import threading
import time
from pathlib import Path

import pytest
from xbom_lib import internal_packages
from xbom_lib.internal_packages import (
    PREFIX_ENV,
    PREFIX_FILE_ENV,
    InternalPatternError,
    compile_patterns,
    load_internal_package_settings,
    to_goprivate_globs,
    write_pattern_file,
)

from depscan import api
from depscan.cli_options import build_parser
from depscan.commands import translate
from depscan.commands.serve import run as serve_run
from depscan.lib import internal_settings, pipeline, scan_directory
from test.test_v7_scan import _write_bom, run_main, scan_stubs  # noqa: F401

VECTOR_DIR = Path(__file__).parent / "data" / "purl-patterns"
VECTORS = json.loads((VECTOR_DIR / "purl-patterns.json").read_text(encoding="utf-8"))
SOURCE = json.loads((VECTOR_DIR / "SOURCE.json").read_text(encoding="utf-8"))

#: A name no output may hold.
CANARY = "zzcanary"


def _ids(vectors):
    return [vector["description"] for vector in vectors]


def _settings(**kwargs):
    kwargs.setdefault("env", {})
    return load_internal_package_settings(**kwargs)


def _purl(purl_type, name, namespace=""):
    return {"type": purl_type, "namespace": namespace, "name": name}


# --- the vectors ---------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(SOURCE["files"]))
def test_the_vector_files_are_unchanged_copies(name):
    digest = hashlib.sha256((VECTOR_DIR / name).read_bytes()).hexdigest()
    assert digest == SOURCE["files"][name], (
        f"{name} differs from the copy of {SOURCE['package']} {SOURCE['version']}"
    )


def test_every_vector_group_is_run():
    assert set(VECTORS) == {
        "$schema",
        "version",
        "matches",
        "invalid",
        "warnings",
        "goPrivateGlobs",
    }


@pytest.mark.parametrize("vector", VECTORS["matches"], ids=_ids(VECTORS["matches"]))
def test_match_vectors(vector):
    assert compile_patterns(vector["patterns"]).matches(vector["identifier"]) is vector["matches"]


@pytest.mark.parametrize("vector", VECTORS["invalid"], ids=_ids(VECTORS["invalid"]))
def test_invalid_vectors(vector):
    with pytest.raises(InternalPatternError) as raised:
        compile_patterns(vector["patterns"])
    assert [{"index": p.index, "code": p.code} for p in raised.value.problems] == vector[
        "problems"
    ]
    assert raised.value.code == vector["problems"][0]["code"]


@pytest.mark.parametrize("vector", VECTORS["warnings"], ids=_ids(VECTORS["warnings"]))
def test_warning_vectors(vector):
    warnings = compile_patterns(vector["patterns"]).warnings
    assert [{"index": w.index, "code": w.code} for w in warnings] == vector["warnings"]


@pytest.mark.parametrize("vector", VECTORS["goPrivateGlobs"], ids=_ids(VECTORS["goPrivateGlobs"]))
def test_goprivate_vectors(vector):
    assert to_goprivate_globs(compile_patterns(vector["patterns"])) == vector["globs"]


# --- errors and warnings hold no text ------------------------------------------


def test_errors_give_code_position_and_origin_and_no_text():
    with pytest.raises(InternalPatternError) as raised:
        _settings(prefix=["fine-", f"{CANARY}@1.0"], env={PREFIX_ENV: f"{CANARY}//x"})
    error = raised.value
    assert (error.code, error.index) == ("E_PATTERN_EXTRA_PARTS", 1)
    assert error.origin == "--internal-package-prefix entry 2"
    assert [p.origin for p in error.problems][1] == f"{PREFIX_ENV} entry 1"
    assert error.__context__ is None or CANARY not in str(error.__context__)
    for shown in (str(error), repr(error), repr(error.problems)):
        assert CANARY not in shown


def test_an_empty_entry_is_an_error_on_the_command_line_and_nothing_in_the_environment():
    with pytest.raises(InternalPatternError) as raised:
        _settings(prefix=["acme-,"])
    assert raised.value.code == "E_PATTERN_EMPTY"
    assert _settings(env={PREFIX_ENV: ""}).active is False
    assert _settings(env={PREFIX_ENV: "one-\n\n two-"}).all_patterns == ("one-", "two-")


def test_warnings_and_reprs_hold_no_text():
    settings = _settings(prefix=[f"{CANARY}-", "ab", "*"])
    assert [w.code for w in settings.warnings] == ["W_PATTERN_SHORT", "W_PATTERN_EVERYTHING"]
    shown = [repr(settings), str(settings), repr(settings.patterns)]
    shown += [w.message() for w in settings.warnings] + [repr(settings.warnings)]
    assert not any(CANARY in text for text in shown)
    assert settings.counts() == {"patterns": 3}


def test_the_settings_are_frozen_and_survive_a_deep_copy():
    settings = _settings(prefix="acme-")
    with pytest.raises(AttributeError):
        settings.pattern_files = ("x",)
    with pytest.raises(TypeError):
        vars(settings)
    assert copy.deepcopy({"internal_packages": settings})["internal_packages"] is settings


# --- --private-ns --------------------------------------------------------------


def test_a_trailing_comma_in_private_ns_does_not_match_everything():
    settings = _settings(private_ns="acme, ,")
    assert settings.counts() == {"patterns": 1}
    assert settings.is_internal("pkg:pypi/acme@1") is True
    assert settings.is_internal("pkg:pypi/requests@1") is False


def test_a_private_ns_value_stops_at_a_name_boundary():
    settings = _settings(private_ns=" acme ")
    for purl in (
        "pkg:npm/acme@1",
        "pkg:npm/acme-client",
        "pkg:npm/%40acme/billing",
        "pkg:pypi/Acme_Tools",
        "pkg:cargo/acme_core",
        "pkg:maven/acme/core",
    ):
        assert settings.is_internal(purl) is True, purl
    for purl in (
        "pkg:npm/acmeish",
        "pkg:npm/%40acmeish/billing",
        "pkg:npm/%40acme-tools/billing",
        "pkg:pypi/acmeish",
        "pkg:cargo/acmeish",
    ):
        assert settings.is_internal(purl) is False, purl


@pytest.mark.parametrize(
    "value, purl, expected",
    [
        ("@acme", "pkg:npm/%40acme/billing", True),
        ("@acme", "pkg:npm/%40acmecorp/x", False),
        ("@acme", "pkg:npm/acme", False),
        ("@acme/internal", "pkg:npm/%40acme/internal-ui", True),
        ("@acme/internal", "pkg:npm/%40acme/internals", False),
        ("@acme/internal-", "pkg:npm/%40acme/internal-ui", True),
        ("acme.", "pkg:pypi/acme-tools", True),
        ("com.acme", "pkg:maven/com.acme.billing/core", True),
        ("com.acme", "pkg:maven/com.acmeinc/tools", False),
    ],
)
def test_private_ns_values_keep_their_meaning(value, purl, expected):
    assert _settings(private_ns=value).is_internal(purl) is expected


def test_private_ns_is_handed_to_cdxgen_as_a_pattern_that_matches_at_least_as_much():
    settings = _settings(private_ns="acme,@corp,@corp2/lib")
    assert settings.all_patterns == ("acme", "pkg:npm/@corp/", "pkg:npm/@corp2/lib")
    exported = compile_patterns(settings.all_patterns)
    for purl in ("pkg:npm/acme", "pkg:npm/%40acme/x", "pkg:npm/%40corp2/lib-a"):
        assert exported.matches(purl) is True


def test_private_ns_from_the_environment_adds_to_the_option():
    settings = _settings(private_ns="one", env={"PKG_PRIVATE_NAMESPACE": "two"})
    assert settings.is_internal("pkg:npm/one") and settings.is_internal("pkg:npm/two")


# --- sources -------------------------------------------------------------------


def test_every_source_adds(tmp_path):
    cli_file = tmp_path / "cli.txt"
    cli_file.write_bytes(b"\xef\xbb\xbf# comment\r\n\r\nfile-one-\r\n")
    env_file = tmp_path / "env.txt"
    env_file.write_text("file-two-\n")
    settings = _settings(
        prefix=["cli-"],
        prefix_file=[str(cli_file)],
        env={PREFIX_ENV: "env-", PREFIX_FILE_ENV: str(env_file)},
        config_prefix=["config-"],
    )
    for name in ("cli-a", "env-a", "config-a", "file-one-a", "file-two-a"):
        assert settings.is_internal(f"pkg:gem/{name}"), name
    assert settings.pattern_files == (str(cli_file), str(env_file))
    assert settings.inline_patterns == ("cli-", "env-", "config-")
    assert settings.patterns_for("gem") == (
        "cli-",
        "env-",
        "config-",
        "file-one-",
        "file-two-",
    )


def test_patterns_for_a_type_leaves_other_types_out():
    settings = _settings(prefix="pkg:golang/git.acme.example/,pkg:npm/@acme/,shared-")
    assert settings.patterns_for("golang") == ("pkg:golang/git.acme.example/", "shared-")
    assert to_goprivate_globs(settings.patterns) == ["git.acme.example", "shared-*"]


@pytest.mark.parametrize("kind", ["missing", "directory", "large"])
def test_a_pattern_file_that_cannot_be_used_is_an_error_without_its_path(
    tmp_path, monkeypatch, kind
):
    path = tmp_path / f"{CANARY}.txt"
    if kind == "directory":
        path.mkdir()
    elif kind == "large":
        monkeypatch.setattr(internal_packages, "MAX_PATTERN_FILE_BYTES", 4)
        path.write_text("acme-acme-\n")
    with pytest.raises(InternalPatternError) as raised:
        _settings(prefix_file=[str(path)])
    expected = "E_PATTERN_FILE_TOO_LARGE" if kind == "large" else "E_PATTERN_FILE_UNREADABLE"
    assert raised.value.code == expected
    assert raised.value.origin == "--internal-package-prefix-file file 1"
    assert CANARY not in str(raised.value)
    assert raised.value.__cause__ is None and raised.value.__suppress_context__ or kind == "large"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs a named pipe")
def test_a_pipe_is_read_once_and_handed_on_by_value(tmp_path):
    fifo = tmp_path / "patterns.fifo"
    os.mkfifo(fifo)
    writer = threading.Thread(target=lambda: fifo.write_text("piped-\n"))
    writer.start()
    settings = _settings(prefix_file=str(fifo))
    writer.join()
    assert settings.pattern_files == ()
    assert settings.inline_patterns == ("piped-",)
    env = settings.child_env({PREFIX_FILE_ENV: str(fifo)})
    assert env == {PREFIX_ENV: "piped-"}
    # A depscan.toml may belong to the scanned project, so it names files only.
    with pytest.raises(InternalPatternError):
        _settings(config_prefix_file=[str(fifo)])


# --- matching ------------------------------------------------------------------


def test_a_component_is_internal_by_its_property_or_its_names():
    marked = {"name": "x", "properties": [{"name": "cdx:pkg:internal", "value": "true"}]}
    assert _settings().is_internal_component(marked) is True
    settings = _settings(prefix="pkg:npm/@acme/")
    assert settings.is_internal_component({"name": "billing", "group": "@acme"}) is True
    assert settings.is_internal_component(
        {"type": "library", "name": "alias", "purl": "pkg:npm/%40acme/billing@1"}
    )
    assert not settings.is_internal_component({"name": "billing", "purl": "pkg:npm/billing@1"})


@pytest.mark.parametrize(
    "purl",
    [
        "",
        "pkg:",
        "pkg:npm",
        "pkg:npm/",
        "pkg:///",
        "pkg:npm/%",
        "pkg:npm/%ff%fe",
        "pkg:oci/a@b?repository_url=%",
        "pkg:pypi/" + "a[" * 10,
        None,
        7,
        {"type": 1, "name": []},
        {"name": None, "purl": 12, "properties": "nope"},
    ],
)
def test_a_malformed_purl_never_raises(purl):
    settings = _settings(prefix="acme-,pkg:npm/*a*b*c")
    assert settings.is_internal(purl) is False
    assert settings.patterns.matches(purl) is False


def test_hostile_purls_are_matched_in_linear_time():
    settings = _settings(prefix="*a*a*a*b,pkg:npm/*a*a*z,a-*-a-*-b", private_ns="acme")
    hostile = [
        "pkg:npm/" + "a" * 500_000,
        "pkg:pypi/" + "-_." * 200_000 + "a",
        "pkg:npm/" + "%40" * 100_000 + "@" * 100_000,
        "pkg:golang/" + "a/" * 200_000 + "a",
        "pkg:oci/a?repository_url=" + "a.a/" * 100_000,
    ]
    started = time.perf_counter()
    for purl in hostile:
        settings.is_internal(purl)
    assert time.perf_counter() - started < 10


# --- the child environment -----------------------------------------------------


def test_child_env_sets_both_variables_and_keeps_what_was_there(tmp_path):
    listed = tmp_path / "list.txt"
    listed.write_text("listed-\n")
    settings = _settings(prefix="acme-", prefix_file=str(listed))
    base = {"PATH": "p", PREFIX_ENV: "tool-,acme-", PREFIX_FILE_ENV: "other.txt"}
    env = settings.child_env(base)
    assert env["PATH"] == "p"
    assert env[PREFIX_ENV] == "acme-,tool-"
    assert env[PREFIX_FILE_ENV] == f"{listed},{os.path.abspath('other.txt')}"
    assert base[PREFIX_ENV] == "tool-,acme-"


def test_child_env_without_patterns_changes_nothing():
    base = {PREFIX_ENV: "tool-"}
    assert _settings().child_env(base) == base


def test_a_long_list_goes_to_a_private_file_that_close_removes():
    patterns = [f"{CANARY}-{number:05d}-" for number in range(1000)]
    settings = _settings(prefix=patterns)
    env = settings.child_env({})
    assert PREFIX_ENV not in env
    path = Path(env[PREFIX_FILE_ENV])
    assert path.read_text(encoding="utf-8").splitlines() == patterns
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    again = Path(settings.child_env({})[PREFIX_FILE_ENV])
    assert again.exists() and (again == path or not path.exists())
    settings.close()
    assert not again.exists()


def test_the_temporary_file_is_removed_with_the_settings():
    settings = _settings(prefix=[f"{CANARY}-{number:05d}-" for number in range(1000)])
    path = Path(settings.child_env({})[PREFIX_FILE_ENV])
    del settings
    assert not path.exists()


def test_write_pattern_file(tmp_path):
    path = write_pattern_file(["a-", "b-"], str(tmp_path))
    assert compile_patterns(Path(path).read_text()).texts() == ("a-", "b-")


# --- depscan.toml --------------------------------------------------------------


def _from_argv(argv):
    return internal_settings.settings_from_options(build_parser().parse_args(argv))


def test_a_project_config_adds_patterns_and_never_replaces_them(tmp_path, monkeypatch):
    user = Path(os.environ["XDG_CONFIG_HOME"]) / "depscan" / "depscan.toml"
    if sys.platform == "win32":
        user = Path(os.environ["APPDATA"]) / "depscan" / "depscan.toml"
    user.parent.mkdir(parents=True)
    user.write_text('[scan]\ninternal_package_prefix = "user-"\nprivate_ns = "userns"\n')
    (tmp_path / "project.txt").write_text("listed-\n")
    project = tmp_path / "depscan.toml"
    project.write_text(
        '[scan]\ninternal_package_prefix = ["project-"]\n'
        'internal_package_prefix_file = "project.txt"\nprivate_ns = ""\n'
    )
    monkeypatch.setenv(PREFIX_ENV, "env-")
    monkeypatch.setenv("PKG_PRIVATE_NAMESPACE", "envns")
    settings = _from_argv(["--config", str(project), "--internal-package-prefix", "cli-"])
    for name in ("cli-a", "env-a", "user-a", "project-a", "listed-a", "envns", "userns"):
        assert settings.is_internal(f"pkg:gem/{name}"), name
    assert settings.pattern_files == (str(tmp_path / "project.txt"),)


def test_empty_project_values_do_not_remove_patterns(tmp_path, monkeypatch):
    project = tmp_path / "depscan.toml"
    project.write_text("[scan]\ninternal_package_prefix = []\ninternal_package_prefix_file = []\n")
    monkeypatch.setenv(PREFIX_ENV, "env-")
    settings = _from_argv(["--config", str(project), "--internal-package-prefix", "cli-"])
    assert settings.all_patterns == ("cli-", "env-")


def test_an_invalid_config_value_is_an_error_without_the_text(tmp_path):
    project = tmp_path / "depscan.toml"
    project.write_text(f'[scan]\ninternal_package_prefix = "{CANARY}?"\n')
    with pytest.raises(InternalPatternError) as raised:
        _from_argv(["--config", str(project)])
    assert raised.value.origin == "depscan.toml internal_package_prefix entry 1"
    assert CANARY not in str(raised.value)


def test_config_validate_accepts_the_keys_and_does_not_quote_a_wrong_value(
    tmp_path, monkeypatch, capsys
):
    good = tmp_path / "good.toml"
    good.write_text(
        '[scan]\ninternal_package_prefix = ["a-"]\ninternal_package_prefix_file = "f"\n'
    )
    assert run_main(monkeypatch, ["config", "validate", str(good)]) == 0
    bad = tmp_path / "bad.toml"
    bad.write_text(f'[scan]\nprivate_ns = ["{CANARY}"]\n')
    assert run_main(monkeypatch, ["config", "validate", str(bad)]) == 2
    captured = capsys.readouterr()
    assert CANARY not in captured.out + captured.err


# --- the command line ----------------------------------------------------------


def test_a_v6_command_line_with_the_new_option_is_still_translated():
    assert translate.translate(["--internal-package-prefix", "a-", "-i", "."]) is not None


@pytest.mark.parametrize("verb", [["scan"], ["config", "show"]])
def test_an_invalid_pattern_stops_the_verb_before_any_tool_runs(
    verb, tmp_path, monkeypatch, capsys
):
    def no_tools(*_args, **_kwargs):
        raise AssertionError("a tool was probed")

    monkeypatch.setattr("depscan.lib.doctor.doctor", no_tools)
    code = run_main(monkeypatch, [*verb, "--internal-package-prefix", f"{CANARY}@1"])
    captured = capsys.readouterr()
    assert code == 2
    assert "E_PATTERN_EXTRA_PARTS" in captured.err
    assert CANARY not in captured.out + captured.err


def test_serve_refuses_an_invalid_pattern(monkeypatch):
    monkeypatch.setattr(
        pipeline, "start_server_mode", lambda *a, **k: pytest.fail("the server started")
    )
    monkeypatch.setenv(PREFIX_ENV, f"{CANARY}@1")
    from depscan.commands import build_parser as verbs

    assert serve_run(verbs().parse_args(["serve"])) == 2


def test_config_show_shows_the_patterns_of_every_source(tmp_path, monkeypatch, capsys):
    config = tmp_path / "depscan.toml"
    config.write_text('[scan]\ninternal_package_prefix = "config-"\n')
    monkeypatch.setenv(PREFIX_ENV, "env-")
    argv = ["config", "show", "--config", str(config), "--format", "json"]
    argv += ["--internal-package-prefix", "cli-"]
    assert run_main(monkeypatch, argv) == 0
    options = json.loads(capsys.readouterr().out)["options"]
    assert options["internal_package_prefix"] == {
        "value": ["cli-", "env-", "config-"],
        "source": "command line",
    }


def test_the_mcp_dry_run_does_not_show_the_names():
    from depscan.mcp_server import tools

    scan_args = tools._parsed_scan_args(["depscan", "scan", "."])
    os.environ["PKG_PRIVATE_NAMESPACE"] = CANARY
    try:
        document = tools._options_document(scan_args)
    finally:
        del os.environ["PKG_PRIVATE_NAMESPACE"]
    assert document["options"]["private_ns"]["value"] == "<redacted>"
    assert CANARY not in json.dumps(document, default=str)


# --- outputs -------------------------------------------------------------------


def test_redaction_of_the_manifest_options(tmp_path):
    options = {
        "private_ns": CANARY,
        "internal_package_prefix": [CANARY],
        "internal_package_prefix_file": [CANARY],
        "internal_packages": _settings(prefix=CANARY),
        "internal_packages_config": object(),
    }
    recorded = scan_directory.redact_options(options)
    assert recorded == {
        "private_ns": "<redacted>",
        "internal_package_prefix": "<redacted>",
        "internal_package_prefix_file": "<redacted>",
        "internal_packages": 1,
    }
    written = tmp_path / "depscan.toml"
    assert pipeline.write_config_file({**options, "severity": "high"}, str(written))
    assert CANARY not in written.read_text()


def test_a_scan_writes_no_name_and_hands_the_settings_to_the_bom_step(
    scan_stubs,  # noqa: F811
    tmp_path,
    monkeypatch,
    capsys,
):
    seen = []
    real_create_bom = pipeline.create_bom

    def spy(bom_file, src_dir=".", options=None):
        seen.append((options or {})["internal_packages"])
        return real_create_bom(bom_file, src_dir, options)

    monkeypatch.setattr(pipeline, "create_bom", spy)
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.32.1\n")
    listed = tmp_path / f"{CANARY}-list.txt"
    listed.write_text(f"{CANARY}-file-\n")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        [
            "scan",
            str(project),
            "--type",
            "python",
            "--reports-dir",
            str(reports),
            "--reachability-analyzer",
            "off",
            "--internal-package-prefix",
            f"{CANARY}-cli-",
            "--internal-package-prefix-file",
            str(listed),
            "--private-ns",
            f"{CANARY}-ns",
        ],
    )
    captured = capsys.readouterr()
    assert code == 0
    assert seen and seen[0].counts() == {"patterns": 3}
    manifest = json.loads((reports / "depscan.manifest.json").read_text())
    assert manifest["options"]["internal_packages"] == 3
    assert manifest["options"]["private_ns"] == "<redacted>"
    assert (reports / "depscan.toml.sample").is_file()
    for path in reports.rglob("*"):
        if path.is_file():
            assert CANARY.encode() not in path.read_bytes(), path.name
    assert CANARY not in captured.out + captured.err


def test_the_api_raises_a_scan_error_without_the_text(tmp_path):
    options = api.scan_options(
        bom=_write_bom(tmp_path / "bom.json"),
        reports_dir=str(tmp_path / "reports"),
        internal_package_prefix=f"{CANARY}@1",
        no_banner=True,
    )
    with pytest.raises(api.ScanError) as raised:
        api.scan(options, render=False)
    assert "E_PATTERN_EXTRA_PARTS" in str(raised.value)
    assert CANARY not in str(raised.value)
