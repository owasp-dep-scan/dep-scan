"""The memory-safety scan's argument list, run shape and tree facts.

The argument list is built in code, and the flags it carries are this
module's decisions: ``--no-build-tools``, ``--cache-dir`` and
``--bom-file`` are always on, ``--project-config`` and
``--include-system-headers`` are never passed, and no flag depends on the
version of the atom that runs.
"""

import json
import os
import subprocess
import sys

import pytest

from depscan.lib import memory_safety as memory_safety_lib

_OPTIONS = memory_safety_lib.MemorySafetyOptions()


def _args(**kwargs):
    defaults = {
        "language": "c",
        "tree": "/tree",
        "findings_file": "/out/findings.json",
        "atom_file": "/out/app.atom",
        "parse_report_file": "/out/parse.json",
        "bom_file": "/out/no-bom.json",
        "cache_dir": "/out/cache",
        "options": _OPTIONS,
    }
    defaults.update(kwargs)
    return memory_safety_lib.build_atom_args(**defaults)


def test_the_builder_always_carries_no_build_tools_and_names_outputs():
    args = _args()
    assert "--no-build-tools" in args
    assert args[args.index("--slice-outfile") + 1] == os.path.abspath("/out/findings.json")
    assert args[args.index("--parse-report") + 1] == os.path.abspath("/out/parse.json")
    assert args[args.index("-o") + 1] == os.path.abspath("/out/app.atom")


def test_the_builder_always_names_the_cache_and_the_bom():
    """Without ``--cache-dir`` atom reads and writes ``<input>/.chen``, and
    without ``--bom-file`` it reads a ``bom.json`` the project ships."""
    args = _args()
    assert args[args.index("--cache-dir") + 1] == os.path.abspath("/out/cache")
    assert args[args.index("--bom-file") + 1] == os.path.abspath("/out/no-bom.json")


def test_excludes_pass_as_one_comma_list_without_comma_paths():
    args = _args(excludes=["/tree/node_modules", "/tree/a,b/site-packages", "/tree/reports"])
    assert args[args.index("--exclude") + 1] == ",".join(
        [os.path.abspath("/tree/node_modules"), os.path.abspath("/tree/reports")]
    )
    assert "--exclude" not in _args()


def test_a_sarif_render_reuses_the_atom_and_writes_no_parse_report():
    args = _args(output_format="sarif", reuse_atom=True, parse_report_file=None)
    assert args[args.index("--format") + 1] == "sarif"
    assert "--reuse-atom" in args
    assert "--parse-report" not in args


def test_the_builder_never_carries_project_config_or_system_headers():
    args = _args()
    assert "--project-config" not in args
    assert "--include-system-headers" not in args


def test_the_builder_names_the_language_and_the_tree_last():
    args = _args(language="cpp", tree="/mixed/tree")
    assert args[args.index("-l") + 1] == "cpp"
    assert args[-1] == os.path.abspath("/mixed/tree")


def test_edg_fallback_only_when_the_doctor_found_edga():
    assert "--c-frontend" not in _args()
    assert _args(with_edga=True)[_args(with_edga=True).index("--c-frontend") + 1] == "edg-fallback"


def test_auto_defines_only_without_a_compilation_database():
    args = _args(compile_commands="/tree/build/compile_commands.json")
    assert "--auto-defines" not in args
    assert args[args.index("--compile-commands") + 1] == os.path.abspath(
        "/tree/build/compile_commands.json"
    )
    without = _args()
    assert "--auto-defines" in without
    assert "--compile-commands" not in without


def test_bom_and_option_flags_pass_through():
    options = memory_safety_lib.MemorySafetyOptions(
        min_confidence="high",
        external_paths="third_party/",
        memory_api_config="/cfg/memory-apis.json",
        memory_api_profiles="glib,apr",
        build_contexts="all",
    )
    args = _args(bom_file="/scan/bom.json", options=options)
    assert args[args.index("--bom-file") + 1] == os.path.abspath("/scan/bom.json")
    assert args[args.index("--external-paths") + 1] == "third_party/"
    assert args[args.index("--memory-api-config") + 1] == os.path.abspath("/cfg/memory-apis.json")
    assert args[args.index("--memory-api-profiles") + 1] == "glib,apr"
    assert args[args.index("--c-build-contexts") + 1] == "all"
    assert args[args.index("--min-confidence") + 1] == "high"


def test_the_default_build_context_stays_out_of_the_arguments():
    assert "--c-build-contexts" not in _args()


def test_no_version_decides_anything():
    """The reuse decision reads no version: the module has no version
    parser and no minimum version."""
    for name in ("accepts_reuse_atom", "atom_version_tuple", "REUSE_ATOM_MIN_VERSION"):
        assert not hasattr(memory_safety_lib, name)


def test_reuse_atom_is_passed_only_when_the_caller_decided():
    assert "--reuse-atom" not in _args()
    assert "--reuse-atom" in _args(reuse_atom=True)


def test_atom_timeout_reads_the_environment(monkeypatch):
    monkeypatch.delenv("ATOM_TIMEOUT", raising=False)
    assert memory_safety_lib.atom_timeout_ms() == 20 * 60 * 1000
    monkeypatch.setenv("ATOM_TIMEOUT", "45000")
    assert memory_safety_lib.atom_timeout_ms() == 45000
    monkeypatch.setenv("ATOM_TIMEOUT", "0")
    assert memory_safety_lib.atom_timeout_ms() == 20 * 60 * 1000


def test_find_native_sources_reads_c_and_cpp_and_headers(tmp_path):
    (tmp_path / "a.c").write_text("int f(void) { return 0; }\n")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.cpp").write_text("int g(void) { return 0; }\n")
    (tmp_path / "sub" / "h.hpp").write_text("#pragma once\n")
    (tmp_path / "sub" / "other.py").write_text("x = 1\n")
    sources = memory_safety_lib.find_native_sources(str(tmp_path))
    assert sources.languages() == ("c", "cpp")
    assert sources.files["c"] == ["a.c"]
    assert sources.files["cpp"] == ["sub/b.cpp", "sub/h.hpp"]


def test_find_native_sources_keeps_ignored_directories_out(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "a.c").write_text("int f(void) { return 0; }\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "b.c").write_text("int f(void) { return 0; }\n")
    assert memory_safety_lib.find_native_sources(str(tmp_path)).count() == 0


def test_find_compile_commands_finds_the_database_without_running_anything(tmp_path):
    build = tmp_path / "build"
    build.mkdir()
    (build / "compile_commands.json").write_text("[]")
    found = memory_safety_lib.find_compile_commands(str(tmp_path))
    assert found is not None and found.endswith("compile_commands.json")
    assert memory_safety_lib.find_compile_commands(str(tmp_path / "empty")) is None


def test_the_configure_step_is_not_part_of_the_arguments():
    """A configure step runs only when the caller called the export itself:
    the argument list carries the database the tree already has, and the
    scan's default never runs CMake."""
    args = _args(compile_commands="/tree/build/compile_commands.json")
    assert "cmake" not in args


def test_the_configure_export_writes_outside_the_tree(tmp_path):
    """The export builds into the directory the caller names, outside the
    scanned tree, and reports no database when cmake is missing."""
    build_dir = tmp_path / "cmake-build"
    assert (
        memory_safety_lib.export_compile_commands_cmake(str(tmp_path), str(build_dir), 60000)
        is None
    )
    assert not list(tmp_path.glob("CMakeCache.txt"))


def test_find_native_sources_of_a_package_reads_its_whole_tree(tmp_path):
    """A package's ``src``, ``dist`` or ``deps`` directory is where its
    native code lives, whatever the application walk ignores; only nested
    install directories stay out."""
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "a.c").write_text("int f(void) { return 0; }\n")
    (tmp_path / "node_modules" / "other").mkdir(parents=True)
    (tmp_path / "node_modules" / "other" / "b.c").write_text("int g(void) { return 0; }\n")
    sources = memory_safety_lib.find_native_sources(str(tmp_path), package=True)
    assert sources.files == {"c": ["dist/a.c"]}
    assert memory_safety_lib.find_native_sources(str(tmp_path)).count() == 0


def test_the_run_language_is_cpp_when_any_cpp_is_present(tmp_path):
    (tmp_path / "a.c").write_text("int f(void) { return 0; }\n")
    assert memory_safety_lib.find_native_sources(str(tmp_path)).language() == "c"
    (tmp_path / "b.cpp").write_text("int g() { return 0; }\n")
    assert memory_safety_lib.find_native_sources(str(tmp_path)).language() == "cpp"


def test_install_dirs_stop_at_the_outermost_install_directory(tmp_path):
    (tmp_path / "node_modules" / "a" / "node_modules" / "b").mkdir(parents=True)
    (tmp_path / ".venv" / "lib" / "python3.12" / "site-packages").mkdir(parents=True)
    (tmp_path / "src").mkdir()
    assert memory_safety_lib.install_dirs(str(tmp_path)) == sorted(
        [
            str(tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"),
            str(tmp_path / "node_modules"),
        ]
    )


def _native(directory, name="x.c"):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text("char *f(void) { return 0; }\n")


def _component(purl, *, occurrences=(), properties=()):
    component = {"purl": purl, "name": purl.split("/")[-1].split("@")[0]}
    if occurrences:
        component["evidence"] = {"occurrences": [{"location": loc} for loc in occurrences]}
    if properties:
        component["properties"] = [{"name": n, "value": v} for n, v in properties]
    return component


def _purls(tree, *components):
    packages = memory_safety_lib.package_dirs_with_native_sources(
        [{"components": list(components)}], str(tree)
    )
    return [
        (p.purl, os.path.relpath(p.directory, os.path.realpath(tree)).replace(os.sep, "/"))
        for p in packages
    ]


def test_package_dirs_come_from_occurrences_inside_the_tree(tmp_path):
    _native(tmp_path / "site-packages" / "nativepkg", "_accel.c")
    (tmp_path / "site-packages" / "purepy").mkdir(parents=True)
    (tmp_path / "site-packages" / "purepy" / "mod.py").write_text("x = 1\n")
    assert _purls(
        tmp_path,
        _component("pkg:pypi/nativepkg@0.1", occurrences=["site-packages/nativepkg/_accel.c"]),
        _component("pkg:pypi/purepy@1.0", occurrences=["site-packages/purepy/mod.py"]),
    ) == [("pkg:pypi/nativepkg@0.1", "site-packages/nativepkg")]


def test_a_tree_without_installs_names_no_package(tmp_path):
    assert (
        _purls(
            tmp_path,
            _component("pkg:pypi/nativepkg@0.1", occurrences=["site-packages/nativepkg/_accel.c"]),
        )
        == []
    )


def test_the_installed_package_json_cdxgen_records_names_the_package(tmp_path):
    """The shape a real ``cdxgen -t js --no-install-deps`` run writes for
    installed packages: ``internal:SrcFile`` names the installed
    ``package.json``, and nothing in ``evidence.occurrences``."""
    _native(tmp_path / "node_modules" / "nativepkg" / "src", "a.c")
    _native(tmp_path / "node_modules" / "parent" / "node_modules" / "nested" / "src", "b.c")
    (tmp_path / "node_modules" / "parent" / "package.json").write_text("{}")
    assert _purls(
        tmp_path,
        _component(
            "pkg:npm/parent@2.0.0",
            properties=[("internal:SrcFile", "node_modules/parent/package.json")],
        ),
        _component(
            "pkg:npm/nested@3.0.0",
            properties=[
                ("internal:SrcFile", "node_modules/parent/node_modules/nested/package.json")
            ],
        ),
        _component(
            "pkg:npm/nativepkg@1.0.0",
            properties=[("internal:SrcFile", "node_modules/nativepkg/package.json")],
        ),
    ) == [
        # The parent carries no C of its own; its nested dependency's code
        # belongs to the nested package, never to the parent.
        ("pkg:npm/nested@3.0.0", "node_modules/parent/node_modules/nested"),
        ("pkg:npm/nativepkg@1.0.0", "node_modules/nativepkg"),
    ]


def test_pnpm_and_scoped_layouts_name_the_package_after_the_last_marker(tmp_path):
    store = tmp_path / "node_modules" / ".pnpm" / "@scope+addon@1.0.0" / "node_modules"
    _native(store / "@scope" / "addon" / "src", "a.c")
    assert _purls(
        tmp_path,
        _component(
            "pkg:npm/%40scope/addon@1.0.0",
            occurrences=[
                "node_modules/.pnpm/@scope+addon@1.0.0/node_modules/@scope/addon/package.json"
            ],
        ),
    ) == [
        (
            "pkg:npm/%40scope/addon@1.0.0",
            "node_modules/.pnpm/@scope+addon@1.0.0/node_modules/@scope/addon",
        )
    ]


def test_a_wheel_s_dist_info_names_the_directories_its_record_installed(tmp_path):
    """The shape cdxgen writes for a package it read from a virtual
    environment: ``internal:SrcFile`` names the wheel's METADATA."""
    site = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"
    _native(site / "cext" / "src", "m.c")
    dist_info = site / "cext-1.0.dist-info"
    dist_info.mkdir(parents=True)
    (dist_info / "METADATA").write_text("Name: cext\nVersion: 1.0\n")
    (dist_info / "RECORD").write_text(
        "cext/__init__.py,,\ncext/src/m.c,,\ncext-1.0.dist-info/METADATA,,\n../../../bin/x,,\n"
    )
    assert _purls(
        tmp_path,
        _component(
            "pkg:pypi/cext@1.0",
            properties=[
                (
                    "internal:SrcFile",
                    ".venv/lib/python3.12/site-packages/cext-1.0.dist-info/METADATA",
                )
            ],
        ),
    ) == [("pkg:pypi/cext@1.0", ".venv/lib/python3.12/site-packages/cext")]


def test_a_file_dependency_s_resolved_path_is_the_package_directory(tmp_path):
    _native(tmp_path / "packages" / "addon", "a.c")
    assert _purls(
        tmp_path,
        _component("pkg:npm/addon@1.0.0", properties=[("cdx:npm:resolvedPath", "packages/addon")]),
    ) == [("pkg:npm/addon@1.0.0", "packages/addon")]


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need privileges on Windows")
def test_a_package_directory_whose_real_path_leaves_the_tree_is_never_read(tmp_path):
    outside = tmp_path / "outside"
    _native(outside, "a.c")
    tree = tmp_path / "tree"
    (tree / "node_modules").mkdir(parents=True)
    os.symlink(outside, tree / "node_modules" / "escape")
    assert (
        _purls(
            tree,
            _component("pkg:npm/escape@1.0.0", occurrences=["node_modules/escape/a.c"]),
            _component("pkg:npm/dotdot@1.0.0", occurrences=["../outside/a.c"]),
            _component("pkg:npm/abs@1.0.0", properties=[("cdx:npm:resolvedPath", str(outside))]),
        )
        == []
    )


def test_the_timeout_shows_as_exit_124_or_atom_s_line():
    assert memory_safety_lib.atom_timed_out(124, "")
    assert memory_safety_lib.atom_timed_out(
        1, "atom: stopped after exceeding ATOM_TIMEOUT (1000 ms)."
    )
    assert not memory_safety_lib.atom_timed_out(1, "some other failure")
    assert not memory_safety_lib.atom_timed_out(0, "")


def _fake_atom(tmp_path, monkeypatch, body):
    """An ``atom`` on the PATH that runs ``body`` with this Python."""
    script = tmp_path / "fake_atom.py"
    script.write_text(body)
    if sys.platform == "win32":
        pytest.skip("the fake atom shim is a POSIX script")
    shim = tmp_path / "atom"
    shim.write_text(f'#!/bin/sh\nexec {sys.executable} {script} "$@"\n')
    shim.chmod(0o755)
    monkeypatch.setattr(memory_safety_lib, "find_atom", lambda: str(shim))


def test_run_atom_sets_the_supervision_environment_and_the_work_dir(tmp_path, monkeypatch):
    out = tmp_path / "out.json"
    _fake_atom(
        tmp_path,
        monkeypatch,
        "import json, os, sys\n"
        f"json.dump({{'pid': os.environ.get('ATOM_PARENT_PID'), "
        f"'timeout': os.environ.get('ATOM_TIMEOUT'), 'cwd': os.getcwd()}}, open({str(out)!r}, 'w'))\n",
    )
    work = tmp_path / "work"
    work.mkdir()
    run = memory_safety_lib.run_atom(["memory-safety"], work_dir=str(work), timeout_ms=5000)
    assert run.returncode == 0 and not run.timed_out
    seen = json.loads(out.read_text())
    assert seen["pid"] == str(os.getpid())
    assert seen["timeout"] == "5000"
    assert os.path.realpath(seen["cwd"]) == os.path.realpath(work)


def test_atom_s_own_timeout_exit_is_a_timeout(tmp_path, monkeypatch):
    _fake_atom(
        tmp_path,
        monkeypatch,
        "import sys\nprint('atom: stopped after exceeding ATOM_TIMEOUT (5 ms).', file=sys.stderr)\n"
        "sys.exit(124)\n",
    )
    run = memory_safety_lib.run_atom(["memory-safety"], work_dir=str(tmp_path), timeout_ms=5)
    assert run.timed_out
    assert run.returncode == 124


@pytest.mark.skipif(sys.platform == "win32", reason="process groups are POSIX sessions here")
def test_a_run_past_its_wait_is_killed_with_its_children(tmp_path):
    marker = tmp_path / "child.pid"
    script = (
        "import subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"open({str(marker)!r}, 'w').write(str(child.pid))\n"
        "time.sleep(60)\n"
    )
    run = memory_safety_lib.run_process(
        [sys.executable, "-c", script], cwd=str(tmp_path), env=dict(os.environ), timeout_s=2
    )
    assert run.killed
    child = int(marker.read_text())
    for _ in range(50):
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            break
        import time

        time.sleep(0.1)
    else:
        raise AssertionError("the child of the killed run is still alive")


def test_an_unsafe_command_is_reported_not_raised(monkeypatch):
    from xbom_lib.process import UnsafeCommandError

    def refuse(args):
        raise UnsafeCommandError("argument cmd.exe would interpret")

    monkeypatch.setattr(memory_safety_lib, "build_command", refuse)
    monkeypatch.setattr(memory_safety_lib, "find_atom", lambda: "atom.bat")
    run = memory_safety_lib.run_atom(["memory-safety"], work_dir=".", timeout_ms=1000)
    assert run.returncode == 127
    assert "could not be started" in run.output
    assert not run.timed_out
    assert isinstance(UnsafeCommandError("x"), subprocess.SubprocessError)


def test_the_empty_bom_is_a_cyclonedx_document_with_no_component(tmp_path):
    path = memory_safety_lib.write_empty_bom(str(tmp_path / "no-bom.json"))
    document = json.loads(open(path, encoding="utf-8").read())
    assert document["bomFormat"] == "CycloneDX"
    assert document["components"] == []
