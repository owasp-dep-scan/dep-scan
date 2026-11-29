"""Unit tests for the per-run output directory of a per-project cdxgen run.

cdxgen writes atom's database as ``<language>-app.atom`` in the directory of
its ``-o`` file. The projects of one type share the reports directory and may
run side by side, so each run writes its output to a directory of its own;
the slices files keep their explicit paths in the reports directory.
"""

import os

from xbom_lib import cdxgen as cdxgen_mod


def _value_after(args, flag):
    return args[args.index(flag) + 1]


def _fake_cdxgen(captured):
    """An exec_tool stand-in that writes what cdxgen would beside ``-o``."""

    def fake_exec_tool(args, cwd=None, env=None, stdout=None, logger=None):
        captured.append(list(args))
        out = _value_after(args, "-o")
        out_dir = os.path.dirname(out)
        for name in (
            os.path.basename(out),
            f"{os.path.basename(out)}.introspection.json",
            f"{os.path.basename(out)}.introspection.md",
            "js-app.atom",
            "flowsummary-0a28.json",
        ):
            with open(os.path.join(out_dir, name), "w", encoding="utf-8") as fp:
                fp.write("{}")
        return cdxgen_mod.BOMResult(success=True, command_output="", returncode=0)

    return fake_exec_tool


def _generate(monkeypatch, tmp_path, name, captured, **extra):
    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(cdxgen_mod, "exec_tool", _fake_cdxgen(captured))
    reports = tmp_path / "reports"
    reports.mkdir(exist_ok=True)
    options = {
        "project_type": ["js"],
        "profile": "research",
        "slices_prefix": f"js-{name}",
        "no_recurse": True,
        **extra,
    }
    gen = cdxgen_mod.CdxgenGenerator(
        str(tmp_path), str(reports / f"sbom-js-{name}.cdx.json"), options=options
    )
    return gen.generate(), reports


def test_isolated_runs_never_share_the_atom_database(monkeypatch, tmp_path):
    """Two runs of one type write ``-o`` into two different directories,
    and their slices files stay in the reports directory under per-run
    names."""
    captured = []
    _generate(monkeypatch, tmp_path, "a", captured, isolate_output=True)
    _generate(monkeypatch, tmp_path, "b", captured, isolate_output=True)
    reports = str(tmp_path / "reports")
    out_dirs = [os.path.dirname(_value_after(args, "-o")) for args in captured]
    assert out_dirs[0] != out_dirs[1]
    for args, out_dir in zip(captured, out_dirs):
        assert os.path.dirname(out_dir) == reports
        assert _value_after(args, "--introspect-json").startswith(out_dir + os.sep)
        assert os.path.dirname(_value_after(args, "--usages-slices-file")) == reports
    assert os.path.basename(_value_after(captured[0], "--usages-slices-file")) == (
        "js-a-usages.slices.json"
    )


def test_isolated_run_moves_its_documents_and_drops_the_rest(monkeypatch, tmp_path):
    """The BOM and its introspection reports land in the reports directory;
    atom's database and side files go with the run's own directory."""
    result, reports = _generate(monkeypatch, tmp_path, "a", [], isolate_output=True)
    assert result.success
    assert sorted(os.listdir(reports)) == [
        "sbom-js-a.cdx.json",
        "sbom-js-a.cdx.json.introspection.json",
        "sbom-js-a.cdx.json.introspection.md",
    ]


def test_isolated_run_cleans_up_when_cdxgen_raises(monkeypatch, tmp_path):
    """A run that fails part way leaves no private directory behind."""
    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")

    def boom(*args, **kwargs):
        raise RuntimeError("cdxgen crashed")

    monkeypatch.setattr(cdxgen_mod, "exec_tool", boom)
    reports = tmp_path / "reports"
    reports.mkdir()
    gen = cdxgen_mod.CdxgenGenerator(
        str(tmp_path),
        str(reports / "sbom-js-a.cdx.json"),
        options={"project_type": ["js"], "isolate_output": True},
    )
    try:
        gen.generate()
    except RuntimeError:
        pass
    assert os.listdir(reports) == []


def test_a_plain_run_writes_beside_its_output(monkeypatch, tmp_path):
    """Without the option, ``-o`` is the BOM path itself, as before."""
    captured = []
    _generate(monkeypatch, tmp_path, "a", captured)
    assert _value_after(captured[0], "-o") == str(tmp_path / "reports" / "sbom-js-a.cdx.json")


def test_container_run_keeps_the_per_project_shape(monkeypatch, tmp_path):
    """The image engine passes --no-recurse, per-project slices and OpenAPI
    names, and writes ``-o`` through a second mount of the run's own
    directory."""
    monkeypatch.setenv("CDXGEN_TEMP_DIR", str(tmp_path))
    reports = tmp_path / "reports"
    run_dir = reports / ".cdxgen-run-x"
    run_dir.mkdir(parents=True)
    gen = cdxgen_mod.CdxgenImageBasedGenerator(
        str(tmp_path),
        str(reports / "sbom-js-a.cdx.json"),
        options={
            "project_type": ["js"],
            "profile": "research",
            "slices_prefix": "js-a",
            "no_recurse": True,
        },
    )
    _, args = gen._container_run_cmd(str(run_dir))
    assert "--no-recurse" in args
    assert _value_after(args, "-o") == "/reports-run/sbom-js-a.cdx.json"
    assert _value_after(args, "--usages-slices-file") == "/reports/js-a-usages.slices.json"
    assert "ATOM_TOOLS_OPENAPI_FILENAME=js-a-openapi.json" in args
    assert f"{os.path.realpath(run_dir)}:/reports-run:rw" in args
