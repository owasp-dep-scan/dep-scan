"""Values from a caller, a config file or the scanned tree stay values of
their option on the cdxgen and dosai command lines."""

import pytest
from xbom_lib import BOMResult, cdxgen
from xbom_lib.cdxgen import CdxgenGenerator, CdxgenImageBasedGenerator
from xbom_lib.dosai import _build_dosai_args

HOSTILE = ["--install-deps", "--scalasem-command=./p.js", "-t", "a b --server", "", "x\n"]
GLOBS = ["--install-deps", "--scalasem-command=./p.js", "a b/**"]


def _local_args(monkeypatch, tmp_path, options):
    calls = []
    monkeypatch.setattr(cdxgen, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(
        cdxgen, "exec_tool", lambda args, *a, **k: calls.append(args) or BOMResult(success=True)
    )
    result = CdxgenGenerator(str(tmp_path), str(tmp_path / "bom.json"), options=options).generate()
    return result, calls


def _container_args(monkeypatch, tmp_path, options):
    monkeypatch.setenv("CDXGEN_TEMP_DIR", str(tmp_path / "temp"))
    generator = CdxgenImageBasedGenerator(
        str(tmp_path), str(tmp_path / "bom.json"), options=options
    )
    _, args = generator._container_run_cmd()
    return args


OPTIONS = {
    "project_type": ["js", "c++", "f#", "netcore2.1"],
    "exclude_types": ["os"],
    "techniques": ["manifest-analysis"],
    "profile": "research",
    "lifecycles": ["build"],
    "cdxgen_excludes": GLOBS,
}
BOUND = [
    "--type=js",
    "--type=c++",
    "--type=f#",
    "--type=netcore2.1",
    "--exclude-type=os",
    "--technique=manifest-analysis",
    "--profile=research",
    "--lifecycle=build",
    *[f"--exclude={glob}" for glob in GLOBS],
]


def _check_bound(args):
    assert set(BOUND) <= set(args)
    for element in ("-t", "--type", "--technique", "--exclude-type", "--exclude", "--profile"):
        assert element not in args
    assert "--lifecycle" not in args
    # A glob appears only as the bound value of --exclude.
    assert not set(GLOBS) & set(args)


def test_local_generator_binds_every_value(monkeypatch, tmp_path):
    result, calls = _local_args(monkeypatch, tmp_path, dict(OPTIONS))
    assert result.success
    _check_bound(calls[0])


def test_container_generator_binds_every_value(monkeypatch, tmp_path):
    _check_bound(_container_args(monkeypatch, tmp_path, dict(OPTIONS)))


@pytest.mark.parametrize("key", ["project_type", "exclude_types", "techniques", "lifecycles"])
@pytest.mark.parametrize("value", HOSTILE)
@pytest.mark.parametrize("generator", [CdxgenGenerator, CdxgenImageBasedGenerator])
def test_a_value_that_is_not_a_name_is_refused(monkeypatch, tmp_path, generator, key, value):
    calls = []
    monkeypatch.setenv("CDXGEN_TEMP_DIR", str(tmp_path / "temp"))
    monkeypatch.setattr(cdxgen, "exec_tool", lambda *a, **k: calls.append(a))
    result = generator(
        str(tmp_path), str(tmp_path / "bom.json"), options={key: [value]}
    ).generate()
    assert not result.success
    assert "not a plain name" in result.command_output
    assert not calls


@pytest.mark.parametrize("generator", [CdxgenGenerator, CdxgenImageBasedGenerator])
def test_a_profile_that_is_not_a_name_is_refused(monkeypatch, tmp_path, generator):
    monkeypatch.setenv("CDXGEN_TEMP_DIR", str(tmp_path / "temp"))
    options = {"profile": "--server"}
    result = generator(str(tmp_path), str(tmp_path / "bom.json"), options=options).generate()
    assert not result.success
    assert "profile" in result.command_output


def test_a_source_that_reads_as_an_option_is_refused(monkeypatch, tmp_path):
    monkeypatch.setattr(cdxgen, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    result = CdxgenGenerator("--server", str(tmp_path / "bom.json"), options={}).generate()
    assert not result.success


def test_dosai_binds_exclude_patterns(tmp_path):
    args = _build_dosai_args(str(tmp_path), str(tmp_path / "o.json"), "methods", exclude=GLOBS)
    assert [f"--exclude={glob}" for glob in GLOBS] == [a for a in args if "--exclude" in a]
    assert not set(GLOBS) & set(args)


@pytest.mark.parametrize("source", ["evil/image:tag", "https://git.example/a/b"])
def test_the_container_engine_never_takes_the_source_for_its_image(monkeypatch, tmp_path, source):
    monkeypatch.setenv("CDXGEN_TEMP_DIR", str(tmp_path / "temp"))
    generator = CdxgenImageBasedGenerator(source, str(tmp_path / "bom.json"), options={})
    image, args = generator._container_run_cmd()
    assert args.count(source) == 1
    assert args[-1] == source and args.index(image) < args.index("-o") < len(args) - 1


def test_the_container_generator_refuses_a_source_that_is_an_option(monkeypatch, tmp_path):
    monkeypatch.setattr(cdxgen, "find_executable", lambda *a, **k: "docker")
    monkeypatch.setattr(cdxgen, "exec_tool", lambda *a, **k: pytest.fail("the engine ran"))
    generator = CdxgenImageBasedGenerator("--privileged", str(tmp_path / "bom.json"), options={})
    result = generator.generate()
    assert not result.success and "starts with '-'" in str(result.command_output)
