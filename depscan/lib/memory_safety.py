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
findings. The findings file is named with ``-s`` at a path inside the scan
directory; without it atom writes ``slices.json`` into the scanned tree.

The run sits under ``ATOM_TIMEOUT``, the same budget cdxgen gives its own
atom runs: the value the environment sets, else twenty minutes. atom's own
wrapper enforces the budget and exits 124 when it stopped atom, and the
wait here is the budget plus a grace period as the last resort, so a run
the budget stopped is reported as not assessed instead of half-read.
"""

import os
import subprocess
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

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

#: The atom version that accepts an atom file another command built, for
#: the ``--reuse-atom`` decision.
REUSE_ATOM_MIN_VERSION = (4, 0, 4)

#: The compilation database files the scan looks for, in look-up order.
COMPILE_COMMANDS_NAMES = ("compile_commands.json",)

#: Directories a CMake build commonly writes the database into, beside the
#: tree root.
CMAKE_BUILD_DIRS = ("build", "out", ".build", "cmake-build-debug", "cmake-build-release")


def atom_version_tuple(version: str) -> Optional[Tuple[int, ...]]:
    """The numeric parts of an atom version string, or None.

    ``4.0.7`` is ``(4, 0, 7)``; a version that carries no numbers, or one
    the run never read, decides nothing and the caller keeps the safe
    path (a separate build).
    """
    parts = []
    for token in str(version or "").strip().split("."):
        if token.isdigit():
            parts.append(int(token))
        else:
            break
    return tuple(parts) if parts else None


def accepts_reuse_atom(version: str) -> bool:
    """Whether the atom of ``version`` accepts ``--reuse-atom`` on an atom
    file another command built: 4.0.4 and later do."""
    parts = atom_version_tuple(version)
    if parts is None:
        return False
    return parts >= REUSE_ATOM_MIN_VERSION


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

    def count(self) -> int:
        return sum(len(files) for files in self.files.values())


def _native_language(name: str) -> Optional[str]:
    lowered = name.lower()
    if lowered.endswith(C_SOURCES + C_HEADERS):
        return "c"
    if lowered.endswith(CPP_SOURCES + CPP_HEADERS):
        return "cpp"
    return None


def find_native_sources(tree: str, max_files: int = 0) -> NativeSources:
    """The C and C++ sources of ``tree``, walked like the inventory's own
    walk: ignored directories and dot directories stay out.

    ``max_files`` stops the walk once that many files were found (a
    presence check), with the languages the files seen so far named.
    """
    from depscan.lib.utils import filter_ignored_dirs

    sources = NativeSources()
    for root, dirs, files in os.walk(tree):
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


def has_native_sources(tree: str) -> bool:
    """Whether ``tree`` holds any C or C++ source or header."""
    return bool(find_native_sources(tree, max_files=1).count())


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


def export_compile_commands_cmake(
    tree: str, build_dir: str, timeout_ms: int
) -> Optional[str]:
    """A compilation database CMake exports for ``tree``, or None.

    This runs the project's CMake configure, which the user allows with
    the configure option; the caller checks that before calling. The
    configure writes into ``build_dir``, outside the scanned tree, and the
    database it names carries the tree's own source paths. A CMake that is
    missing, fails or runs past the timeout leaves None behind, and the
    scan says the database was not built.
    """
    from depscan.lib.logger import LOG

    cmd = build_command(
        ["cmake", "-S", tree, "-B", build_dir, "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"]
    )
    try:
        completed = subprocess.run(
            cmd,
            cwd=tree,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=tool_env(),
            shell=False,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout_ms / 1000,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        LOG.debug("The CMake configure for %s could not run: %s", tree, exc)
        return None
    database = os.path.join(build_dir, COMPILE_COMMANDS_NAMES[0])
    if completed.returncode != 0 or not os.path.isfile(database):
        LOG.debug(
            "The CMake configure for %s exited %s; no compilation database was exported.",
            tree,
            completed.returncode,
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


def run_atom(
    args: List[str], *, work_dir: str, timeout_ms: int
) -> AtomRun:
    """Run ``atom`` with the subcommand and flags ``args`` name, under
    ``timeout_ms``.

    The child sees the scan's tool environment with ``ATOM_TIMEOUT`` set to
    the budget, so atom's own wrapper stops the run and exits 124 when the
    budget is spent; the wait here is the budget plus the grace period, and
    a run still going then is killed and reported timed out. The command's
    combined output is kept for the log, never for the findings.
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
    try:
        completed = subprocess.run(
            build_command([atom_path, *args]),
            cwd=work_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
            shell=False,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=(timeout_ms + TIMEOUT_GRACE_MS) / 1000,
        )
        return AtomRun(returncode=completed.returncode, output=completed.stdout or "", timed_out=False)
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or ""
        if isinstance(output, bytes):
            output = output.decode("utf-8", errors="replace")
        return AtomRun(returncode=124, output=output, timed_out=True)
    except OSError as exc:
        return AtomRun(returncode=127, output=f"atom could not be started: {exc}", timed_out=False)


def build_atom_args(
    *,
    language: str,
    tree: str,
    findings_file: str,
    atom_file: str,
    parse_report_file: str,
    bom_file: Optional[str],
    options: MemorySafetyOptions,
    reuse_atom: bool = False,
    with_edga: bool = False,
    compile_commands: Optional[str] = None,
) -> List[str]:
    """The argument list of one ``atom memory-safety`` run.

    The list always carries ``--no-build-tools`` and names every output
    with an explicit path, so atom never writes into the scanned tree. It
    never carries ``--project-config``, which reads the project's
    ``atom.json``, nor ``--include-system-headers``, whose findings atom
    drops by itself from 4.0.4. ``--c-frontend edg-fallback`` is passed
    only when the scan's doctor report found edga, ``--compile-commands``
    only when a database exists (or CMake exported one, which the caller
    arranged), ``--auto-defines`` only when none does, and
    ``--c-build-contexts all`` only when the scan's configuration chose
    it. ``--reuse-atom`` is passed when the caller decided the atom file
    at ``atom_file`` can be reused, which an atom before 4.0.4 refuses,
    so the caller leaves the flag off there.
    """
    args = [
        "memory-safety",
        "-l",
        language,
        "--format",
        "json",
        "--no-build-tools",
        "-o",
        os.path.abspath(atom_file),
        "--slice-outfile",
        os.path.abspath(findings_file),
        "--parse-report",
        os.path.abspath(parse_report_file),
    ]
    if reuse_atom:
        args.append("--reuse-atom")
    if with_edga:
        args.extend(["--c-frontend", "edg-fallback"])
    if compile_commands:
        args.extend(["--compile-commands", os.path.abspath(compile_commands)])
    else:
        args.append("--auto-defines")
    if bom_file:
        args.extend(["--bom-file", os.path.abspath(bom_file)])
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


def _installed_package_dir(location: str, tree: str) -> Optional[str]:
    """The installed package directory one occurrence's location names, or
    None.

    A location inside an installed dependency tree names its package
    directory: the nearest ``node_modules`` segment for a Node package,
    ``site-packages`` (or ``dist-packages``) for a Python one, and the
    location's own directory otherwise. A location outside ``tree``, or
    one that names no installed directory, gives None: a tree without
    installs has no native packages to run, and the scan says so.
    """
    root = os.path.abspath(tree)
    path = os.path.abspath(os.path.join(root, location.replace("\\", "/")))
    if os.path.commonpath([path, root]) != root or path == root:
        return None
    parts = path[len(root) + 1 :].split(os.sep) if path.startswith(root + os.sep) else None
    if parts is None:
        return None
    for index, part in enumerate(parts):
        marker = part.lower()
        if marker in ("node_modules", "site-packages", "dist-packages") and index + 1 < len(parts):
            # The first segment after the marker is the package directory;
            # a scoped name keeps its namespace segment with it.
            package_parts = parts[: index + 2]
            if index + 2 < len(parts) and parts[index + 2] and not parts[index + 2].endswith(
                tuple(NATIVE_EXTS)
            ) and parts[index + 1].startswith("@"):
                package_parts = parts[: index + 3]
            return os.path.join(root, *package_parts)
    return None


def package_dirs_with_native_sources(
    bom_documents: List[dict], tree: str, max_packages: int = 0
) -> List[NativePackage]:
    """The installed dependency directories of ``bom_documents`` that carry
    C or C++ sources.

    The packages come from cdxgen's evidence: every component's
    ``evidence.occurrences`` locations resolved against ``tree``, and the
    component's own purl and name. A package directory is scanned once
    even when several components' occurrences point into it (a scoped
    package and its child). Nothing is installed, downloaded or built to
    get here: the occurrences name what is already on disk, and a tree
    without installs yields nothing.
    """
    packages: Dict[str, NativePackage] = {}
    for document in bom_documents:
        if not isinstance(document, dict):
            continue
        for component in document.get("components") or []:
            if not isinstance(component, dict):
                continue
            purl = str(component.get("purl") or "")
            evidence = component.get("evidence")
            occurrences = evidence.get("occurrences") if isinstance(evidence, dict) else None
            if not purl or not isinstance(occurrences, list):
                continue
            for occurrence in occurrences:
                if not isinstance(occurrence, dict):
                    continue
                location = str(occurrence.get("location") or "")
                if not location:
                    continue
                package_dir = _installed_package_dir(location, tree)
                if not package_dir or not os.path.isdir(package_dir):
                    continue
                if package_dir in packages:
                    continue
                if not has_native_sources(package_dir):
                    continue
                packages[package_dir] = NativePackage(
                    purl=purl,
                    directory=package_dir,
                    name=str(component.get("name") or ""),
                )
                if max_packages and len(packages) >= max_packages:
                    return list(packages.values())
    return list(packages.values())
