"""The C and C++ memory-safety scan: atom's arguments, run and tree facts.

dep-scan calls ``atom memory-safety`` directly, with an argument list built
here, when the ``memory-safety`` check is on and the project has C or C++
sources. cdxgen does not run that command, by design, so every flag here is
this module's decision and the manifest records it.

The scanned project is untrusted, so the argument list always carries
``--no-build-tools`` and never ``--project-config``, which would read an
``atom.json`` from the project, and never ``--include-system-headers``:
from atom 4.0.4 the command drops findings located outside the analysed
directory by itself, and a second filter here could only hide project
findings. Every file atom writes or reads on its own is named here, so
nothing comes from or lands in the scanned tree: the findings file with
``-s`` (without it atom writes ``slices.json`` into the tree), the AST
cache with ``--cache-dir`` (without it atom reads and writes ``.chen``
inside the tree, so a cache the project ships would stand in for its
sources), and the BOM with ``--bom-file`` (without it atom reads a
``bom.json`` the project ships and attributes findings to the components
that file names). A scan with no BOM of its own passes an empty one.

The run sits under ``ATOM_TIMEOUT``, the same budget cdxgen gives its own
atom runs: the value the environment sets, else twenty minutes. atom's own
wrapper enforces the budget, prints ``stopped after exceeding ATOM_TIMEOUT``
and exits 124 when it stopped atom; either sign makes the run timed out.
The wait here is the budget plus a grace period as the last resort, so a
run the budget stopped is reported as not assessed instead of half-read.
"""

import json
import os
import signal
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import unquote

from analysis_lib.purls import comparable_purl

from depscan.lib.exclusions import ExclusionSet, project_roots, walk_kept
from depscan.lib.projects import SKIPPED_DIRS
from xbom_lib.process import build_command, tool_env

#: The source extensions the memory-safety scan reads, per atom language.
C_SOURCES = (".c",)
CPP_SOURCES = (".cc", ".cpp", ".cxx", ".c++")
#: Headers count as native sources too: a header-only library is analysed
#: as part of the first unit that includes it, or on its own.
C_HEADERS = (".h",)
CPP_HEADERS = (".hh", ".hpp", ".hxx")

#: The source and header extensions atom's C and C++ frontends read.
NATIVE_EXTS = C_SOURCES + CPP_SOURCES + C_HEADERS + CPP_HEADERS

#: The default ``ATOM_TIMEOUT`` for dep-scan's own atom runs, in
#: milliseconds: the budget cdxgen gives a tool run when nothing is set.
DEFAULT_ATOM_TIMEOUT_MS = 20 * 60 * 1000

#: How long past ``ATOM_TIMEOUT`` dep-scan waits for the atom wrapper to
#: stop atom and exit before killing the run itself.
TIMEOUT_GRACE_MS = 40_000

#: The exit status atom's wrapper uses when ``ATOM_TIMEOUT`` stopped atom,
#: and the line it prints then.
ATOM_TIMEOUT_EXIT = 124
ATOM_TIMEOUT_LINE = "stopped after exceeding ATOM_TIMEOUT"

#: The compilation database files the scan looks for, in look-up order.
COMPILE_COMMANDS_NAMES = ("compile_commands.json",)

#: Directories a CMake build commonly writes the database into, beside the
#: tree root.
CMAKE_BUILD_DIRS = ("build", "out", ".build", "cmake-build-debug", "cmake-build-release")

#: The directory names package managers install dependencies into. Their
#: contents are other packages' code: the application run excludes them,
#: and the dependency runs read them one package at a time.
INSTALL_DIR_NAMES = ("node_modules", "site-packages", "dist-packages")

#: The most dependency packages one scan runs atom on, and the share of
#: ``ATOM_TIMEOUT`` all of them together may spend. A package past the cap,
#: or one that would start after the shared budget is spent, is not
#: assessed, and the scan names it.
MAX_DEPENDENCY_PACKAGES = 25
DEPENDENCY_BUDGET_FACTOR = 1

#: The shortest budget a dependency run is started with; less than this
#: is not enough for atom to start, so the package is reported as cut by
#: the budget instead.
MIN_PACKAGE_BUDGET_MS = 30_000


def atom_timeout_ms() -> int:
    """The ``ATOM_TIMEOUT`` budget in milliseconds: the environment's value
    when it sets one above zero, else the default."""
    raw = os.environ.get("ATOM_TIMEOUT", "").strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return DEFAULT_ATOM_TIMEOUT_MS


@dataclass
class NativeSources:
    """The C and C++ sources of one tree, per atom language."""

    #: Files per language token (``c``, ``cpp``), relative to the tree root
    #: with forward slashes, sorted.
    files: Dict[str, List[str]] = field(default_factory=dict)

    def languages(self) -> Tuple[str, ...]:
        """The languages the tree holds, in atom's order."""
        return tuple(lang for lang in ("c", "cpp") if self.files.get(lang))

    def language(self) -> str:
        """The one language a run of this tree passes with ``-l``: ``cpp``
        when any C++ file is present (the C++ front end reads C too), else
        ``c``."""
        return "cpp" if self.files.get("cpp") else "c"

    def count(self) -> int:
        return sum(len(files) for files in self.files.values())


def _native_language(name: str) -> Optional[str]:
    lowered = name.lower()
    if lowered.endswith(C_SOURCES + C_HEADERS):
        return "c"
    if lowered.endswith(CPP_SOURCES + CPP_HEADERS):
        return "cpp"
    return None


def find_native_sources(tree: str, max_files: int = 0, *, package: bool = False) -> NativeSources:
    """The C and C++ sources of ``tree``.

    An application tree is walked like the inventory's own walk: ignored
    directories and dot directories stay out. A dependency package
    (``package`` True) is walked whole, because its ``src`` or ``build``
    directory is where its native code lives. In both walks the install
    directories, which hold other packages, stay out: their native code is
    the dependency runs' to read.

    ``max_files`` stops the walk once that many files were found (a
    presence check), with the languages the files seen so far named.
    """
    from depscan.lib.utils import filter_ignored_dirs

    sources = NativeSources()
    for root, dirs, files in os.walk(tree):
        dirs[:] = [d for d in dirs if d not in INSTALL_DIR_NAMES]
        if not package:
            filter_ignored_dirs(dirs)
        for name in files:
            language = _native_language(name)
            if not language:
                continue
            path = os.path.relpath(os.path.join(root, name), tree).replace(os.sep, "/")
            sources.files.setdefault(language, []).append(path)
            if max_files and sources.count() >= max_files:
                return sources
    for files in sources.files.values():
        files.sort()
    return sources


def has_native_sources(tree: str, *, package: bool = False) -> bool:
    """Whether ``tree`` holds any C or C++ source or header."""
    return bool(find_native_sources(tree, max_files=1, package=package).count())


def has_rust_sources(tree: str) -> bool:
    """Whether ``tree`` holds a Rust workspace or crate: a ``Cargo.toml`` at
    the root, or a Rust source file inside. The walk stops at the first
    sign of one and never enters the install directories."""
    if os.path.isfile(os.path.join(tree, "Cargo.toml")):
        return True
    for root, dirs, files in os.walk(tree):
        dirs[:] = [d for d in dirs if d not in INSTALL_DIR_NAMES]
        if any(name.lower().endswith(".rs") for name in files):
            return True
    return False


#: Directories the crate and Kotlin source searches never enter: installed
#: packages, and what dep-scan's own search for project roots skips.
_SOURCE_SKIP_DIRS = tuple(dict.fromkeys((*INSTALL_DIR_NAMES, *SKIPPED_DIRS)))

#: The file ``cargo vendor`` writes into every crate it copies.
_VENDORED_CRATE_FILE = ".cargo-checksum.json"


def _workspace_table(crate: str) -> Optional[dict]:
    """The ``[workspace]`` table of the manifest in ``crate``, or None when
    it has none or cannot be read."""
    try:
        with open(os.path.join(crate, "Cargo.toml"), "rb") as fp:
            table = tomllib.load(fp).get("workspace")
    except (OSError, ValueError, RecursionError):
        return None
    return table if isinstance(table, dict) else None


def find_rust_crates(tree: str, exclusions: Optional[ExclusionSet] = None) -> List[str]:
    """The directories to run rusi on so that every crate of ``tree`` is
    read once, as absolute paths, sorted.

    A run on a workspace reads all its members, so a crate below a
    workspace root gets no run of its own unless it is a workspace itself
    or the root's ``exclude`` list names it. A crate below a package that
    is no workspace gets its own run. Crates ``cargo vendor`` copied are
    dependencies and are left out, and so is what ``exclusions`` matches.
    """
    crates: Dict[str, Optional[dict]] = {}
    for crate in sorted(
        project_roots(
            tree,
            exclusions or ExclusionSet(),
            ("Cargo.toml",),
            _SOURCE_SKIP_DIRS,
            stop_below_roots=False,
        )
    ):
        if os.path.isfile(os.path.join(crate, _VENDORED_CRATE_FILE)):
            continue
        workspace = _workspace_table(crate)
        if workspace is None:
            parent = max((c for c in crates if crate.startswith(c + os.sep)), key=len, default="")
            table = crates.get(parent)
            if table is not None:
                excluded = table.get("exclude")
                relative = os.path.relpath(crate, parent).replace(os.sep, "/") + "/"
                if not any(
                    relative.startswith(str(name).strip("/") + "/")
                    for name in (excluded if isinstance(excluded, list) else [])
                ):
                    continue
        crates[crate] = workspace
    return list(crates)


def crate_above(tree: str) -> bool:
    """Whether a directory above ``tree`` holds a ``Cargo.toml``, which
    cargo reads for a tree that is a part of a crate."""
    directory = os.path.abspath(tree)
    while (parent := os.path.dirname(directory)) != directory:
        directory = parent
        if os.path.isfile(os.path.join(directory, "Cargo.toml")):
            return True
    return False


def has_kotlin_sources(tree: str, exclusions: Optional[ExclusionSet] = None) -> bool:
    """Whether ``tree`` holds a Kotlin source file. A Gradle script
    (``.kts``) is no source of the project's own."""
    return any(
        name.lower().endswith(".kt")
        for _root, _dirs, files, _pruned in walk_kept(
            tree, exclusions or ExclusionSet(), _SOURCE_SKIP_DIRS
        )
        for name in files
    )


def install_dirs(tree: str) -> List[str]:
    """The install directories under ``tree``, as absolute paths, sorted.

    Every ``node_modules``, ``site-packages`` and ``dist-packages``
    directory is one entry, and the walk does not descend into one, so a
    nested ``node_modules`` is covered by its outermost ancestor. A
    symbolic link is not followed.
    """
    found = []
    for root, dirs, _files in os.walk(tree):
        kept = []
        for name in dirs:
            if name in INSTALL_DIR_NAMES:
                found.append(os.path.abspath(os.path.join(root, name)))
            else:
                kept.append(name)
        dirs[:] = kept
    return sorted(found)


@dataclass
class MemorySafetyOptions:
    """The scan options the argument list is built from.

    The names match the internal namespace dests the scan verb sets; a
    value of None leaves the flag out.
    """

    min_confidence: Optional[str] = "medium"
    external_paths: Optional[str] = None
    memory_api_config: Optional[str] = None
    memory_api_profiles: Optional[str] = "auto"
    build_contexts: Optional[str] = None
    allow_configure: bool = False


def find_compile_commands(tree: str) -> Optional[str]:
    """A compilation database the tree already carries: one at the tree
    root or in a common build directory. Nothing is run to find it."""
    candidates = [os.path.join(tree, name) for name in COMPILE_COMMANDS_NAMES]
    for build_dir in CMAKE_BUILD_DIRS:
        candidates.append(os.path.join(tree, build_dir, COMPILE_COMMANDS_NAMES[0]))
    for candidate in candidates:
        if os.path.isfile(candidate):
            return candidate
    return None


@dataclass
class ProcessRun:
    """One child process, as :func:`run_process` reports it."""

    returncode: int
    output: str
    #: Whether the wait ran out and the process group was killed.
    killed: bool = False
    #: Why the process could not be started, when it could not.
    start_error: Optional[str] = None


def _kill_group(proc: subprocess.Popen) -> None:
    """Kill ``proc`` and every process it started in its group."""
    try:
        if sys.platform == "win32":
            proc.kill()
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        try:
            proc.kill()
        except OSError:
            pass


def run_process(
    args: Sequence[str], *, cwd: str, env: Dict[str, str], timeout_s: float
) -> ProcessRun:
    """Run ``args`` in a process group of its own, under ``timeout_s``.

    The child starts a new session (a new process group on Windows), so a
    run that outlives the wait is killed with every process it started:
    a CMake configure's compilers, atom's Java runtime. Output is the
    combined stdout and stderr, kept for the log. A command that cannot
    be built or started is reported through ``start_error``; nothing here
    raises.
    """
    try:
        command = build_command(list(args))
    except (OSError, subprocess.SubprocessError) as exc:
        # UnsafeCommandError is a SubprocessError: a Windows batch file
        # that would receive an argument cmd.exe interprets is not run.
        return ProcessRun(returncode=127, output="", start_error=str(exc))
    windows = sys.platform == "win32"
    try:
        proc = subprocess.Popen(
            command,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
            shell=False,
            encoding="utf-8",
            errors="replace",
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if windows else 0,
            start_new_session=not windows,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return ProcessRun(returncode=127, output="", start_error=str(exc))
    try:
        output, _ = proc.communicate(timeout=timeout_s)
        return ProcessRun(returncode=proc.returncode, output=output or "")
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        try:
            output, _ = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            output = ""
        return ProcessRun(returncode=ATOM_TIMEOUT_EXIT, output=output or "", killed=True)


def export_compile_commands_cmake(tree: str, build_dir: str, timeout_ms: int) -> Optional[str]:
    """A compilation database CMake exports for ``tree``, or None.

    This runs the project's CMake configure, which the user allows with
    the configure option on the command line or in the environment; the
    caller checks that before calling. The configure runs in ``build_dir``
    and writes there, outside the scanned tree, in a process group of its
    own so a configure that outlives the timeout is stopped with the
    compilers it started. A CMake that is missing, fails or runs past the
    timeout leaves None behind, and the scan says the database was not
    built.
    """
    from depscan.lib.logger import LOG

    os.makedirs(build_dir, exist_ok=True)
    run = run_process(
        ["cmake", "-S", tree, "-B", build_dir, "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"],
        cwd=build_dir,
        env=tool_env(),
        timeout_s=timeout_ms / 1000,
    )
    database = os.path.join(build_dir, COMPILE_COMMANDS_NAMES[0])
    if run.start_error or run.killed or run.returncode != 0 or not os.path.isfile(database):
        LOG.debug(
            "The CMake configure for %s produced no compilation database (exit %s%s).",
            tree,
            run.returncode,
            f", {run.start_error}" if run.start_error else "",
        )
        return None
    return database


@dataclass
class AtomRun:
    """One atom process, as the stage reports it."""

    returncode: int
    output: str
    timed_out: bool


def find_atom() -> Optional[str]:
    """The atom command the scan runs, found the way the doctor finds it:
    on the PATH. cdxgen runs the atom it bundles for its own analysis; the
    memory-safety check is the one check that calls atom directly, and the
    doctor's report is where the requirement is stated."""
    from xbom_lib.process import find_executable

    return find_executable("atom")


def atom_timed_out(returncode: int, output: str) -> bool:
    """Whether an atom run's exit status or output says ``ATOM_TIMEOUT``
    stopped it."""
    return returncode == ATOM_TIMEOUT_EXIT or ATOM_TIMEOUT_LINE in (output or "")


def run_atom(args: List[str], *, work_dir: str, timeout_ms: int) -> AtomRun:
    """Run ``atom`` with the subcommand and flags ``args`` name, under
    ``timeout_ms``.

    ``work_dir`` is the directory the run's outputs land in, never the
    scanned tree: a relative path atom resolves on its own lands there.
    The child sees the scan's tool environment with ``ATOM_TIMEOUT`` set
    to the budget, so atom's wrapper stops the run and exits 124 when the
    budget is spent, and ``ATOM_PARENT_PID`` set to this process, so atom
    stops when dep-scan goes away. The wait here is the budget plus the
    grace period; a run still going then is killed with its process group
    and reported timed out. The command's combined output is kept for the
    log, never for the findings.
    """
    atom_path = find_atom()
    if not atom_path:
        return AtomRun(
            returncode=127,
            output="atom was not found on the PATH; the memory-safety check needs it",
            timed_out=False,
        )
    env = tool_env()
    env["ATOM_TIMEOUT"] = str(timeout_ms)
    env["ATOM_PARENT_PID"] = str(os.getpid())
    run = run_process(
        [atom_path, *args],
        cwd=work_dir,
        env=env,
        timeout_s=(timeout_ms + TIMEOUT_GRACE_MS) / 1000,
    )
    if run.start_error:
        return AtomRun(
            returncode=127, output=f"atom could not be started: {run.start_error}", timed_out=False
        )
    return AtomRun(
        returncode=run.returncode,
        output=run.output,
        timed_out=run.killed or atom_timed_out(run.returncode, run.output),
    )


#: The empty CycloneDX document a run passes with ``--bom-file`` when the
#: scan has no BOM of its own, so atom never falls back to a BOM in the
#: scanned tree.
EMPTY_BOM = {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1, "components": []}


def write_empty_bom(path: str) -> str:
    """Write :data:`EMPTY_BOM` at ``path`` and return the path."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fp:
        json.dump(EMPTY_BOM, fp)
    return path


def build_atom_args(
    *,
    language: str,
    tree: str,
    findings_file: str,
    atom_file: str,
    parse_report_file: Optional[str],
    bom_file: str,
    cache_dir: str,
    options: MemorySafetyOptions,
    excludes: Iterable[str] = (),
    output_format: str = "json",
    reuse_atom: bool = False,
    with_edga: bool = False,
    compile_commands: Optional[str] = None,
) -> List[str]:
    """The argument list of one ``atom memory-safety`` run.

    The list always carries ``--no-build-tools``, ``--cache-dir`` and
    ``--bom-file``, and names every output with an explicit path, so atom
    neither reads from nor writes into the scanned tree beyond its
    sources. It never carries ``--project-config``, which reads the
    project's ``atom.json``, nor ``--include-system-headers``, whose
    findings atom drops by itself from 4.0.4. ``excludes`` are absolute
    directories atom leaves out of the analysis (the install directories
    and a reports directory inside the tree); a path with a comma cannot
    ride in atom's comma-separated list and is left to the caller.
    ``--c-frontend edg-fallback`` is passed only when the scan's doctor
    report found edga, ``--compile-commands`` only when a database exists
    (or CMake exported one, which the caller arranged), ``--auto-defines``
    only when none does, and ``--c-build-contexts all`` only when the
    scan's configuration chose it. ``--reuse-atom`` reads the atom file at
    ``atom_file`` instead of building one; the caller decides it.
    ``parse_report_file`` None leaves the parse report out, for a render
    of an atom whose parse report the first run already wrote.
    """
    args = [
        "memory-safety",
        "-l",
        language,
        "--format",
        output_format,
        "--no-build-tools",
        "-o",
        os.path.abspath(atom_file),
        "--slice-outfile",
        os.path.abspath(findings_file),
        "--cache-dir",
        os.path.abspath(cache_dir),
        "--bom-file",
        os.path.abspath(bom_file),
    ]
    if parse_report_file:
        args.extend(["--parse-report", os.path.abspath(parse_report_file)])
    if reuse_atom:
        args.append("--reuse-atom")
    excluded = [os.path.abspath(path) for path in excludes if path and "," not in path]
    if excluded:
        args.extend(["--exclude", ",".join(excluded)])
    if with_edga:
        args.extend(["--c-frontend", "edg-fallback"])
    if compile_commands:
        args.extend(["--compile-commands", os.path.abspath(compile_commands)])
    else:
        args.append("--auto-defines")
    if options.external_paths:
        args.extend(["--external-paths", options.external_paths])
    if options.memory_api_config:
        args.extend(["--memory-api-config", os.path.abspath(options.memory_api_config)])
    if options.memory_api_profiles:
        args.extend(["--memory-api-profiles", options.memory_api_profiles])
    if options.build_contexts and options.build_contexts != "first":
        args.extend(["--c-build-contexts", options.build_contexts])
    if options.min_confidence:
        args.extend(["--min-confidence", options.min_confidence])
    args.append(os.path.abspath(tree))
    return args


@dataclass
class NativePackage:
    """One installed dependency directory that carries C or C++ sources."""

    purl: str
    directory: str
    #: The component's own name, for the log and the manifest.
    name: str = ""


#: The BOM properties that name where a component is installed or read
#: from, as cdxgen writes them: the manifest a package was read from
#: (``internal:SrcFile``, an installed ``package.json`` or a wheel's
#: ``METADATA``), the installed ``package.json`` files of an npm package,
#: and the directory a ``file:`` dependency resolves to.
LOCATION_PROPERTIES = (
    "internal:SrcFile",
    "SrcFile",
    "cdx:npm:package_json",
    "cdx:npm:resolvedPath",
)

#: The property whose value is the package directory itself, not a file in
#: it.
_DIRECTORY_PROPERTIES = ("cdx:npm:resolvedPath",)


def _within(path: str, root: str) -> bool:
    """Whether the real path ``path`` lies inside the real path ``root``."""
    try:
        return os.path.commonpath([path, root]) == root and path != root
    except ValueError:
        return False


def _dist_info_dirs(dist_info: str) -> List[str]:
    """The top-level directories a wheel installed, from its ``RECORD`` (or
    ``top_level.txt`` when the record is missing), beside the
    ``.dist-info`` directory."""
    site = os.path.dirname(dist_info)
    names: List[str] = []
    record = os.path.join(dist_info, "RECORD")
    top_level = os.path.join(dist_info, "top_level.txt")
    try:
        if os.path.isfile(record):
            with open(record, encoding="utf-8", errors="replace") as fp:
                for line in fp:
                    path = line.split(",", 1)[0].strip().replace("\\", "/")
                    first = path.split("/", 1)[0]
                    if "/" not in path or not first or first.startswith((".", "..")):
                        continue
                    if first.endswith((".dist-info", ".data")) or first == "__pycache__":
                        continue
                    if first not in names:
                        names.append(first)
        elif os.path.isfile(top_level):
            with open(top_level, encoding="utf-8", errors="replace") as fp:
                for line in fp:
                    name = line.strip()
                    if name and "/" not in name and not name.startswith(".") and name not in names:
                        names.append(name)
    except OSError:
        return []
    return [os.path.join(site, name) for name in names]


def _package_dirs_for_location(location: str, tree: str, directory: bool) -> List[str]:
    """The installed package directories one install location names.

    A location inside an install directory names its package by the
    segment after the last ``node_modules``, ``site-packages`` or
    ``dist-packages`` segment, with a scope segment (``@scope/name``) kept,
    so a nested ``node_modules`` and pnpm's
    ``node_modules/.pnpm/<name>@<version>/node_modules/<name>`` both name
    the package itself and never its parent. A wheel's ``.dist-info``
    directory names the directories its ``RECORD`` installed. A
    ``directory`` location (``cdx:npm:resolvedPath``) is the package
    directory itself. Anything else names no installed package.
    """
    normalised = location.replace("\\", "/").strip()
    if not normalised:
        return []
    path = normalised if os.path.isabs(normalised) else os.path.join(tree, normalised)
    parts = os.path.normpath(os.path.relpath(path, tree)).replace(os.sep, "/").split("/")
    if not parts or parts[0] == "..":
        return []
    for index in range(len(parts) - 1, -1, -1):
        if parts[index].endswith(".dist-info"):
            return _dist_info_dirs(os.path.join(tree, *parts[: index + 1]))
    marker = None
    for index in range(len(parts) - 1, -1, -1):
        if parts[index] in INSTALL_DIR_NAMES:
            marker = index
            break
    if marker is None:
        if directory:
            return [os.path.join(tree, *parts)]
        return []
    rest = parts[marker + 1 :]
    if not rest or not rest[0] or rest[0].startswith("."):
        return []
    # A name that is a file directly inside the install directory (a
    # ``six.py``) is dropped by the caller's directory check.
    if rest[0].startswith("@"):
        if len(rest) < 2 or not rest[1]:
            return []
        return [os.path.join(tree, *parts[: marker + 3])]
    return [os.path.join(tree, *parts[: marker + 2])]


def _component_locations(component: dict) -> List[Tuple[str, bool]]:
    """The install locations of one component, as (location, is directory)
    pairs: its evidence occurrences and its location properties."""
    locations: List[Tuple[str, bool]] = []
    evidence = component.get("evidence")
    occurrences = evidence.get("occurrences") if isinstance(evidence, dict) else None
    for occurrence in occurrences if isinstance(occurrences, list) else []:
        if isinstance(occurrence, dict) and occurrence.get("location"):
            locations.append((str(occurrence["location"]), False))
    for prop in component.get("properties") or []:
        if not isinstance(prop, dict):
            continue
        name = str(prop.get("name") or "")
        value = str(prop.get("value") or "")
        if name in LOCATION_PROPERTIES and value:
            locations.append((value, name in _DIRECTORY_PROPERTIES))
    return locations


def package_dirs_with_native_sources(bom_documents: List[dict], tree: str) -> List[NativePackage]:
    """The installed dependency directories of ``bom_documents`` that carry
    C or C++ sources, in the BOM's component order.

    The locations come from cdxgen's own records of where a package sits:
    the components' ``evidence.occurrences`` and their location properties
    (:data:`LOCATION_PROPERTIES`), resolved against ``tree``. A directory
    whose real path leaves the tree (a symbolic link to elsewhere on the
    machine) is never read. A package directory is scanned once even when
    several components point into it; the first component names it. The
    package is walked whole for its sources, without the application's
    ignore list. Nothing is installed, downloaded or built to get here: a
    tree without installs yields nothing.
    """
    real_tree = os.path.realpath(tree)
    packages: Dict[str, NativePackage] = {}
    for document in bom_documents:
        if not isinstance(document, dict):
            continue
        for component in document.get("components") or []:
            if not isinstance(component, dict):
                continue
            purl = str(component.get("purl") or "")
            if not purl:
                continue
            for location, directory in _component_locations(component):
                for package_dir in _package_dirs_for_location(location, tree, directory):
                    real_dir = os.path.realpath(package_dir)
                    if real_dir in packages or not _within(real_dir, real_tree):
                        continue
                    if not os.path.isdir(real_dir):
                        continue
                    if not has_native_sources(real_dir, package=True):
                        continue
                    packages[real_dir] = NativePackage(
                        purl=purl,
                        directory=real_dir,
                        name=str(component.get("name") or ""),
                    )
    return list(packages.values())


def install_path_index(bom_documents: List[dict], tree: str) -> Dict[str, str]:
    """The installed package directories of ``bom_documents``, as
    ``directory relative to tree -> component purl``.

    The locations come from cdxgen's own records of where a package sits:
    the components' ``evidence.occurrences`` and their location properties
    (:data:`LOCATION_PROPERTIES`), resolved against ``tree``, the same
    records :func:`package_dirs_with_native_sources` reads without the
    native-sources walk. An npm component names the directory the npm
    layout installs it at, ``node_modules/<@scope>/<name>``, when that
    directory exists in the tree and its own ``package.json`` does not name
    another version; that directory settles first and belongs to the
    package whatever an occurrence says, because cdxgen's occurrences can
    name the file that requires a package (the platform package of an N-API
    module lists the wrapper's ``index.js``). A directory that leaves
    ``tree`` or does not exist contributes nothing. A directory that two
    components with different purls name through their occurrences (a
    namespace package two wheels install into) belongs to neither and is
    left out, so a binary inside it is never attributed to the wrong package.
    """
    real_tree = os.path.realpath(tree)
    index: Dict[str, str] = {}
    #: The directories two components named, which belong to neither: a
    #: namespace package two wheels install into, or a directory two
    #: versions of one package both name.
    ambiguous: set = set()

    def claim(relative: str, purl: str) -> None:
        held = index.setdefault(relative, purl)
        if comparable_purl(held) != comparable_purl(purl):
            ambiguous.add(relative)

    components: List[Tuple[str, dict]] = []
    for document in bom_documents:
        if not isinstance(document, dict):
            continue
        for component in document.get("components") or []:
            if isinstance(component, dict) and component.get("purl"):
                components.append((str(component["purl"]), component))
    # An npm package's own directory follows from its name: the layout puts
    # it at ``node_modules/<@scope>/<name>``. cdxgen's occurrences can name
    # the file that requires a package instead (the platform package of an
    # N-API module lists the wrapper's ``index.js``), so the directory the
    # name gives settles first, when it exists in the tree and its own
    # manifest does not name another version, and an occurrence never takes
    # it from the package it belongs to.
    named: set = set()
    for purl, _component in components:
        npm_dir = _npm_install_dir(purl)
        if npm_dir and os.path.isdir(os.path.join(tree, npm_dir)):
            if _manifest_agrees(os.path.join(tree, npm_dir), purl):
                claim(npm_dir, purl)
                named.add(npm_dir)
    for purl, component in components:
        for location, directory in _component_locations(component):
            try:
                package_dirs = _package_dirs_for_location(location, tree, directory)
                real_dirs = [os.path.realpath(package_dir) for package_dir in package_dirs]
            except (OSError, ValueError):
                # A location no file system can hold (an embedded NUL, a
                # path on another drive) names no directory; it never stops
                # the scan that reads the index.
                continue
            for real_dir in real_dirs:
                if not _within(real_dir, real_tree) or not os.path.isdir(real_dir):
                    continue
                relative = _relative_dir(real_dir, real_tree)
                if relative and relative not in named:
                    claim(relative, purl)
    for relative in ambiguous:
        index.pop(relative, None)
    return index


def _manifest_agrees(directory: str, purl: str) -> bool:
    """Whether the ``package.json`` in ``directory`` does not contradict the
    purl: no readable manifest, no version in the purl or no version in the
    manifest all agree; a manifest that names another version does not."""
    path = os.path.join(directory, "package.json")
    try:
        with open(path, encoding="utf-8") as fp:
            manifest = json.load(fp)
    except (OSError, ValueError):
        return True
    if not isinstance(manifest, dict):
        return True
    head = purl.split("#", 1)[0].split("?", 1)[0]
    last = head.rsplit("/", 1)[-1]
    purl_version = unquote(last.rpartition("@")[2]) if "@" in last else ""
    version = manifest.get("version")
    if not purl_version or not isinstance(version, str) or not version:
        return True
    return version == purl_version


def _npm_install_dir(purl: str) -> Optional[str]:
    """The directory the npm layout installs a ``pkg:npm`` purl's package
    at: ``node_modules/<@scope>/<name>`` for a scoped package,
    ``node_modules/<name>`` otherwise, or None for any other purl type or
    one that does not name a package."""
    if not purl.lower().startswith("pkg:npm/"):
        return None
    head = purl.split("#", 1)[0].split("?", 1)[0]
    path = head.partition(":")[2].lstrip("/")
    # The purl path is ``npm/<namespace>/name@version``; the npm type
    # segment goes, and a scope keeps its own one.
    if not path.lower().startswith("npm/"):
        return None
    path = path[4:]
    if not path or path.count("/") > 1:
        return None
    last = path.rsplit("/", 1)[-1]
    name = last.rsplit("@", 1)[0] if "@" in last else last
    name = unquote(path[: len(path) - len(last)] + name)
    if not name or name.startswith("."):
        return None
    return f"node_modules/{name}"


def _relative_dir(path: str, root: str) -> str:
    """``path`` below ``root`` in forward slashes, or the empty string when
    it is the root itself or cannot be spelled below it."""
    try:
        relative = os.path.relpath(path, root)
    except ValueError:
        return ""
    relative = relative.replace(os.sep, "/")
    if relative in ("", ".") or relative.startswith("../"):
        return ""
    return relative
