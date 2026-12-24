"""Unit tests for the places a per-project cdxgen run writes to.

cdxgen writes atom's database as ``<language>-app.atom`` beside its ``-o``
file, with the flowsummary sidecars next to it. The projects of one type
each write in their own place in the layout (``boms/<type>/<token>/``), so
side-by-side runs never share a database file, and the files atom can only
write beside its output are collected into
``analysis/atom/<type>/<token>/`` after the run.
"""

import os

import pytest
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
    # The scan creates the run's directories before the generator runs.
    (reports / "boms" / "js" / name).mkdir(parents=True, exist_ok=True)
    options = {
        "project_type": ["js"],
        "profile": "research",
        "slices_prefix": f"js-{name}",
        "no_recurse": True,
        "slices_dir": str(reports / "slices" / "js" / name),
        "side_files_dir": str(reports / "analysis" / "atom" / "js" / name),
        **extra,
    }
    gen = cdxgen_mod.CdxgenGenerator(
        str(tmp_path),
        str(reports / "boms" / "js" / name / f"sbom-js-{name}.cdx.json"),
        options=options,
    )
    return gen.generate(), reports


def test_runs_of_one_type_never_share_the_atom_database(monkeypatch, tmp_path):
    """Two runs of one type write their BOMs into two different project
    directories, and their slices files stay in each run's slices
    directory under the kind's name."""
    captured = []
    _generate(monkeypatch, tmp_path, "a", captured)
    _generate(monkeypatch, tmp_path, "b", captured)
    reports = str(tmp_path / "reports")
    out_dirs = [os.path.dirname(_value_after(args, "-o")) for args in captured]
    assert out_dirs[0] != out_dirs[1]
    for args, out_dir in zip(captured, out_dirs):
        assert os.path.dirname(out_dir).startswith(reports + os.sep)
        assert _value_after(args, "--introspect-json").startswith(out_dir + os.sep)
        assert os.path.dirname(_value_after(args, "--usages-slices-file")).startswith(
            reports + os.sep
        )
    assert os.path.basename(_value_after(captured[0], "--usages-slices-file")) == (
        "usages.slices.json"
    )


def test_a_run_collects_atom_side_files_into_their_place(monkeypatch, tmp_path):
    """The BOM and its introspection reports stay in the project's own
    directory; atom's database and the flowsummary sidecars are collected
    into analysis/atom/<type>/<token>/."""
    result, reports = _generate(monkeypatch, tmp_path, "a", [])
    assert result.success
    bom_dir = reports / "boms" / "js" / "a"
    assert sorted(os.listdir(bom_dir)) == [
        "sbom-js-a.cdx.json",
        "sbom-js-a.cdx.json.introspection.json",
        "sbom-js-a.cdx.json.introspection.md",
    ]
    side = reports / "analysis" / "atom" / "js" / "a"
    assert sorted(os.listdir(side)) == ["flowsummary-0a28.json", "js-app.atom"]


def test_a_run_that_fails_part_way_deletes_nothing(monkeypatch, tmp_path):
    """A run whose cdxgen raises keeps whatever was written: nothing is
    deleted on the way out."""
    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")

    def boom(*args, **kwargs):
        raise RuntimeError("cdxgen crashed")

    monkeypatch.setattr(cdxgen_mod, "exec_tool", boom)
    reports = tmp_path / "reports"
    reports.mkdir()
    gen = cdxgen_mod.CdxgenGenerator(
        str(tmp_path),
        str(reports / "boms" / "js" / "a" / "sbom-js-a.cdx.json"),
        options={"project_type": ["js"], "side_files_dir": str(reports / "analysis" / "atom")},
    )
    try:
        gen.generate()
    except RuntimeError:
        pass
    assert sorted(os.listdir(reports)) == ["analysis", "boms"]


def test_a_plain_run_writes_to_the_path_its_caller_named(monkeypatch, tmp_path):
    """``-o`` is the BOM path the caller passed."""
    captured = []
    _generate(monkeypatch, tmp_path, "a", captured)
    assert _value_after(captured[0], "-o") == str(
        tmp_path / "reports" / "boms" / "js" / "a" / "sbom-js-a.cdx.json"
    )


def test_container_run_mounts_the_scan_directory_once(monkeypatch, tmp_path):
    """The image engine passes --no-recurse, the kind-named slices paths and
    the OpenAPI name, and writes ``-o`` through the one mount of the scan
    directory, at the file's place in the layout."""
    monkeypatch.setenv("CDXGEN_TEMP_DIR", str(tmp_path))
    reports = tmp_path / "reports"
    reports.mkdir()
    gen = cdxgen_mod.CdxgenImageBasedGenerator(
        str(tmp_path),
        str(reports / "boms" / "js" / "a" / "sbom-js-a.cdx.json"),
        options={
            "project_type": ["js"],
            "profile": "research",
            "slices_prefix": "js-a",
            "no_recurse": True,
            "reports_dir": str(reports),
            "slices_dir": str(reports / "slices" / "js" / "a"),
        },
    )
    _, args = gen._container_run_cmd()
    assert "--no-recurse" in args
    # The scan directory itself is the mount, not the BOM's own directory:
    # every path below is relative to it.
    mounts = [args[i + 1] for i, a in enumerate(args) if a == "-v" and ":/reports:" in args[i + 1]]
    assert mounts == [f"{os.path.realpath(reports)}:/reports:rw"]
    assert _value_after(args, "-o") == "/reports/boms/js/a/sbom-js-a.cdx.json"
    assert _value_after(args, "--usages-slices-file") == "/reports/slices/js/a/usages.slices.json"
    assert "ATOM_TOOLS_OPENAPI_FILENAME=openapi.json" in args
    assert "ATOM_TOOLS_WORK_DIR=/reports/slices/js/a" in args
    assert _value_after(args, "--introspect-json") == (
        "/reports/boms/js/a/sbom-js-a.cdx.json.introspection.json"
    )


def test_a_run_finds_the_scripts_beside_the_python_that_runs_it(monkeypatch, tmp_path):
    """atom starts atom-tools from PATH, and dep-scan's own environment need
    not be activated. The caller's PATH keeps its precedence."""
    seen = {}

    class Stop(Exception):
        pass

    def fake_exec_tool(args, cwd=None, env=None, stdout=None, logger=None):
        seen.update(env or {})
        raise Stop

    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(cdxgen_mod, "exec_tool", fake_exec_tool)
    monkeypatch.setattr(cdxgen_mod, "interpreter_scripts_dirs", lambda: ["scripts"])
    monkeypatch.setenv("PATH", "first")
    generator = cdxgen_mod.CdxgenGenerator(
        str(tmp_path),
        str(tmp_path / "bom.json"),
        options={"project_type": ["js"], "profile": "research", "slices_dir": str(tmp_path)},
    )
    with pytest.raises(Stop):
        generator.generate()
    assert seen["PATH"].split(os.pathsep) == ["first", "scripts"]
