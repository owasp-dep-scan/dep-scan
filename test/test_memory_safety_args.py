"""The memory-safety scan's argument list, run shape and tree facts.

The argument list is built in code, and the flags it carries are this
module's decisions: ``--no-build-tools`` is always on, ``--project-config``
and ``--include-system-headers`` are never passed, and the version gate on
``--reuse-atom`` follows atom 4.0.4's change. The installed atom's help
names every flag the builder passes; the builder is tested against the
behaviour atom 4.0.3 and 4.0.4 differ in, not only against the version on
this machine.
"""

import os

from depscan.lib import memory_safety as memory_safety_lib

_OPTIONS = memory_safety_lib.MemorySafetyOptions()


def _args(**kwargs):
    defaults = {
        "language": "c",
        "tree": "/tree",
        "findings_file": "/out/findings.json",
        "atom_file": "/out/app.atom",
        "parse_report_file": "/out/parse.json",
        "bom_file": None,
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


def test_the_version_gate_accepts_a_foreign_atom_from_4_0_4():
    assert not memory_safety_lib.accepts_reuse_atom("4.0.3")
    assert memory_safety_lib.accepts_reuse_atom("4.0.4")
    assert memory_safety_lib.accepts_reuse_atom("4.0.7")
    assert memory_safety_lib.accepts_reuse_atom("4.1.0")
    assert not memory_safety_lib.accepts_reuse_atom("")
    assert not memory_safety_lib.accepts_reuse_atom("unknown")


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


def test_package_dirs_come_from_occurrences_inside_the_tree(tmp_path):
    site = tmp_path / "site-packages" / "nativepkg"
    site.mkdir(parents=True)
    (site / "_accel.c").write_text("char *f(void) { return 0; }\n")
    bom = {
        "components": [
            {
                "purl": "pkg:pypi/nativepkg@0.1",
                "name": "nativepkg",
                "evidence": {
                    "occurrences": [
                        {"location": "site-packages/nativepkg/_accel.c", "line": 1}
                    ]
                },
            },
            {
                "purl": "pkg:pypi/purepy@1.0",
                "name": "purepy",
                "evidence": {"occurrences": [{"location": "site-packages/purepy/mod.py"}]},
            },
        ]
    }
    packages = memory_safety_lib.package_dirs_with_native_sources([bom], str(tmp_path))
    assert [p.purl for p in packages] == ["pkg:pypi/nativepkg@0.1"]


def test_a_tree_without_installs_names_no_package(tmp_path):
    bom = {
        "components": [
            {
                "purl": "pkg:pypi/nativepkg@0.1",
                "name": "nativepkg",
                "evidence": {"occurrences": [{"location": "site-packages/nativepkg/_accel.c"}]},
            }
        ]
    }
    assert memory_safety_lib.package_dirs_with_native_sources([bom], str(tmp_path)) == []
