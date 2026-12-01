"""The build state a scan's tools write: moved out of the scanned tree
through the environment where the tools allow it, and otherwise removed
only where the scan's own run created it.

The removal is deliberately narrow: a directory a tool of the project's
type creates, directly at a project root the scan ran, absent when that
run started. Everything else stays, the reports directory and its
ancestors, dependency trees and virtual environments, links, and every
directory of a scan that asked for installs or ran no tool in the tree.
"""

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from depscan import api
from depscan.lib import pipeline
from depscan.lib.bom import absent_build_state_dirs
from xbom_lib.cdxgen import build_output_env


def _ctx(src, reports, **args):
    defaults = {"install_deps": False, "bom": None, "bom_dir": None, "search_purl": None}
    defaults.update(args)
    return SimpleNamespace(
        args=SimpleNamespace(**defaults),
        src_dir=str(src),
        reports_dir=str(reports),
        build_state_candidates=[],
    )


def test_the_environment_moves_cargo_gradle_and_swift_output_out_of_the_tree(tmp_path):
    values = build_output_env(str(tmp_path), env={})
    assert values["CARGO_TARGET_DIR"] == str(tmp_path / "cargo-target")
    assert values["GRADLE_ARGS"] == f"--project-cache-dir {tmp_path / 'gradle-project-cache'}"
    assert values["SWIFT_PACKAGE_ARGS"].startswith("--scratch-path ")
    assert values["SWIFT_BUILD_ARGS"].startswith("--scratch-path ")
    # The caller's own values stay: an absolute target directory, a flag
    # already present, and the arguments it already passes.
    kept = build_output_env(
        str(tmp_path),
        env={
            "CARGO_TARGET_DIR": str(tmp_path / "elsewhere" / "target"),
            "GRADLE_ARGS": "--offline --project-cache-dir=/x",
            "SWIFT_PACKAGE_ARGS": "--jobs 2",
        },
    )
    assert "CARGO_TARGET_DIR" not in kept
    assert "GRADLE_ARGS" not in kept
    assert kept["SWIFT_PACKAGE_ARGS"].startswith("--jobs 2 --scratch-path ")
    # A relative CARGO_TARGET_DIR would land in the project, so it is replaced.
    assert "CARGO_TARGET_DIR" in build_output_env(str(tmp_path), env={"CARGO_TARGET_DIR": "t"})


def test_only_the_types_own_names_at_the_root_are_candidates(tmp_path):
    (tmp_path / "bin").mkdir()
    assert absent_build_state_dirs(str(tmp_path), "js") == []
    assert absent_build_state_dirs(str(tmp_path), "rust") == []
    assert absent_build_state_dirs(str(tmp_path), "java") == [str(tmp_path / "build")]
    # A directory that already exists is never a candidate.
    assert absent_build_state_dirs(str(tmp_path), "dotnet") == [str(tmp_path / "obj")]


@pytest.mark.parametrize(
    "relative, reports, args, removable",
    [
        ("build", "reports", {}, True),
        # The reports directory, an ancestor of it, and anything inside it.
        ("build", "build", {}, False),
        ("build", "build/x", {}, False),
        ("reports/boms/js/bin", "reports", {}, False),
        # Dependency trees and virtual environments.
        ("node_modules/esbuild/bin", "reports", {}, False),
        ("node_modules/sharp/build", "reports", {}, False),
        (".venv/lib/build", "reports", {}, False),
        # A scan that asked for installs, and scans that ran no tool here.
        ("build", "reports", {"install_deps": True}, False),
        ("build", "reports", {"bom": "x.json"}, False),
        ("build", "reports", {"search_purl": "pkg:npm/x@1"}, False),
    ],
)
def test_the_removal_stays_inside_its_limits(tmp_path, relative, reports, args, removable):
    src = tmp_path / "proj"
    path = src / relative
    path.mkdir(parents=True)
    ctx = _ctx(src, src / reports, **args)
    assert pipeline._removable_build_state(ctx, str(path)) is removable


def test_a_link_and_a_path_outside_the_tree_are_never_removed(tmp_path):
    src = tmp_path / "proj"
    src.mkdir()
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (src / "build").symlink_to(outside, target_is_directory=True)
    ctx = _ctx(src, tmp_path / "reports")
    assert pipeline._removable_build_state(ctx, str(src / "build")) is False
    assert pipeline._removable_build_state(ctx, str(outside)) is False
    ctx.build_state_candidates = [str(src / "build"), str(outside)]
    assert pipeline.remove_new_build_state(ctx) == []
    assert outside.is_dir()


@pytest.mark.parametrize("kind", ["bom", "search_purl"])
def test_a_bom_or_purl_scan_records_nothing_of_the_working_directory(tmp_path, monkeypatch, kind):
    """A BOM or purl scan never walks src_dir, which defaults to the working
    directory, and never changes the environment."""
    monkeypatch.chdir(tmp_path)
    bom = tmp_path / "bom.json"
    bom.write_text('{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}')
    walked = []
    monkeypatch.setattr(pipeline, "find_chen_dirs", lambda root: walked.append(root) or set())
    value = str(bom) if kind == "bom" else "pkg:npm/left-pad@1.3.0"
    options = api.scan_options(**{kind: value}, reports_dir=str(tmp_path / "out"), no_banner=True)
    ctx = pipeline.build_context(options)
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    pipeline.stage_setup(ctx)
    assert walked == []
    assert ctx.chen_dirs_before is None
    assert "CARGO_TARGET_DIR" not in os.environ
    pipeline.restore_scanned_tree(ctx)


def test_a_source_scan_restores_the_environment_it_changed(tmp_path, monkeypatch):
    src = tmp_path / "proj"
    src.mkdir()
    monkeypatch.setenv("GRADLE_ARGS", "--offline")
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    options = api.scan_options(
        src_dir_image=str(src), reports_dir=str(tmp_path / "out"), no_banner=True
    )
    ctx = pipeline.build_context(options)
    pipeline.stage_setup(ctx)
    base = ctx.build_output_dir
    assert base and os.environ["CARGO_TARGET_DIR"].startswith(base)
    assert os.environ["GRADLE_ARGS"].startswith("--offline --project-cache-dir ")
    pipeline.restore_scanned_tree(ctx)
    assert "CARGO_TARGET_DIR" not in os.environ
    assert os.environ["GRADLE_ARGS"] == "--offline"
    assert not Path(base).exists()
