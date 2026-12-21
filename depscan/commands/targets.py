"""Target kind detection for the ``depscan scan`` verb.

:func:`detect_kind` maps one target string to the inventory path the scan
uses for it: a package URL, a git URL, a container archive or reference, a
CycloneDX BOM file or directory, an app package, a binary, or a plain source
directory. Every result carries a short reason naming the evidence, which the
scan verb logs on stderr for each target.

The order is settled: existence checks for path kinds beat the reference
heuristics, and among path kinds the container archive and OCI layout come
first, then the BOM file, the BOM directory, the app extensions, the
executable header and finally the source fallback. A string that is both a
possible image reference and an existing path is the path, whatever kind the
path itself gives. A directory that holds source files or manifests is a
source directory even when its root JSON files are all CycloneDX, and an
explicit ``-t`` other than ``bom`` makes a directory a source target, while
an explicit ``-t bom`` keeps a directory of CycloneDX documents a BOM
directory whatever else it holds.
"""

import json
import os
import re
from functools import lru_cache
from typing import Optional, Tuple

from depscan.lib.projects import PROJECT_TYPE_MARKERS

#: The kinds a target can be detected as; also the values ``--target-kind``
#: uses to force one of them.
TARGET_KINDS = (
    "purl",
    "git",
    "container",
    "bom",
    "bom-dir",
    "binary",
    "android",
    "ios",
    "source",
)

#: The values ``--target-kind`` accepts beyond the detectable kinds. Firmware
#: has no inventory path in this version, so naming it is refused with exit 4
#: rather than scanned.
FORCE_TARGET_KINDS = TARGET_KINDS + ("firmware",)

#: The URL prefixes that make a target a remote source (the prefixes
#: ``is_remote_source`` in xbom_lib's cdxgen module treats as remote).
_GIT_URL_PREFIXES = ("http://", "https://", "git://", "ssh://", "git@")

#: Archive extensions: a URL ending in one of these names a file to fetch,
#: not a repository to clone.
_ARCHIVE_EXTENSIONS = (".tar", ".tar.gz", ".tgz", ".zip")

#: Files cdxgen or dep-scan writes beside the BOMs of a BOM directory, besides
#: the ``*.slices.json`` reachability slices.
_BOM_COMPANION_NAMES = ("depscan.manifest.json", "depscan.findings.json")

#: Manifest and lockfile names that mark a directory as a source tree, so a
#: root ``bom.json`` beside them never makes it a BOM directory. The names
#: the per-type project walk already knows
#: (:data:`depscan.lib.projects.PROJECT_TYPE_MARKERS`) count too; this list
#: adds the names that walk does not need.
_SOURCE_MANIFEST_NAMES = frozenset(
    (
        "package.json",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lockb",
        "deno.lock",
        "requirements.txt",
        "requirements-dev.txt",
        "Pipfile",
        "Pipfile.lock",
        "poetry.lock",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
        "build.sbt",
        "go.mod",
        "go.sum",
        "go.work",
        "Gopkg.lock",
        "Cargo.toml",
        "Cargo.lock",
        "composer.json",
        "composer.lock",
        "Gemfile",
        "Gemfile.lock",
        "packages.lock.json",
        "paket.dependencies",
        "conanfile.txt",
        "conanfile.py",
        "conan.lock",
        "vcpkg.json",
        "vcpkg-configuration.json",
        "CMakeLists.txt",
        "meson.build",
        "Makefile",
        "pubspec.yaml",
        "pubspec.lock",
        "cabal.project.freeze",
        "stack.yaml",
        "mix.exs",
        "mix.lock",
        "deps.edn",
        "project.clj",
        "Package.swift",
        "Cartfile",
        "Podfile",
        "shard.yml",
    )
)

_SOURCE_MANIFEST_NAMES_LOWER = frozenset(name.lower() for name in _SOURCE_MANIFEST_NAMES)

#: Manifest names matched by suffix, project file extensions a fixed list
#: cannot enumerate (every .csproj has its project's name).
_SOURCE_MANIFEST_SUFFIXES = (
    ".gemspec",
    ".cabal",
    ".tf",
    ".jar",
    ".hpi",
    ".dockerfile",
    ".podspec",
    ".csproj",
    ".vbproj",
    ".fsproj",
    ".sln",
)

#: Manifest names matched by prefix and suffix together: the requirements
#: files of every environment (``requirements-prod.txt``), the Dockerfiles
#: of every stage (``Dockerfile.prod``) and the compose files.
_SOURCE_MANIFEST_PATTERNS = (
    ("requirements", ".txt"),
    ("dockerfile", ""),
    ("containerfile", ""),
    ("docker-compose", ".yml"),
    ("docker-compose", ".yaml"),
    ("compose", ".yml"),
    ("compose", ".yaml"),
)

#: Directories whose presence marks a project tree: dependencies a package
#: manager installed or a virtual environment. A directory holding one is a
#: source tree whatever else it holds.
_DEPENDENCY_DIRS = frozenset(("node_modules", ".venv", "venv"))

#: The most directory entries the source-content walk reads, and the deepest
#: directory level it enters. A BOM directory is small; a tree past either
#: bound is a project tree, and detection stops reading it.
_SOURCE_WALK_MAX_ENTRIES = 20000
_SOURCE_WALK_MAX_DEPTH = 12

#: File extensions that mark a directory as a source tree.
_SOURCE_FILE_EXTENSIONS = (
    ".c",
    ".cc",
    ".cpp",
    ".cxx",
    ".h",
    ".hh",
    ".hpp",
    ".hxx",
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".jsx",
    ".ts",
    ".tsx",
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".kts",
    ".scala",
    ".sc",
    ".groovy",
    ".rb",
    ".php",
    ".cs",
    ".vb",
    ".fs",
    ".swift",
    ".m",
    ".mm",
    ".dart",
    ".ex",
    ".exs",
    ".clj",
    ".cljs",
    ".hs",
    ".lua",
    ".proto",
    ".graphql",
    ".sql",
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".vue",
    ".svelte",
)

#: Directories the source-content walk never descends into: version control
#: internals and caches that carry no project sources of their own. Every
#: other hidden directory is skipped too, except ``.github/workflows``,
#: which a scan audits.
_SOURCE_WALK_PRUNED_DIRS = frozenset((".git", ".hg", ".svn", ".jj", "__pycache__"))

#: The four-byte headers of ELF, Mach-O (both byte orders, 32 and 64 bits)
#: and Mach-O universal files; PE files start with ``MZ``.
_EXECUTABLE_MAGICS = (
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)

# A registry/name reference as the distribution reference grammar spells it:
# an optional registry host (with an optional port), lowercase path
# components separated by single dots, underscores or dashes, and an
# optional tag. Paths such as ./app, /srv/app, ~/app or C:\app never match.
_PATH_REFERENCE_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]+)?/)?"
    r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
    r"(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*"
    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?$"
)

# An image digest reference, ``name@sha256:<64 hex>``.
_DIGEST_REFERENCE_RE = re.compile(r"^\S+@sha256:[0-9a-fA-F]{64}$")
# A bare ``name:tag`` reference without a registry slash. A single letter
# before the colon is a Windows drive, not a one-character repository name.
_TAG_REFERENCE_RE = re.compile(r"^(?![A-Za-z]:)[^\s/:@]+:[^\s/:@]+$")


def detect_kind(target: str, explicit_types=None) -> Tuple[str, str]:
    """Detect the kind of one target; returns ``(kind, reason)``.

    The reason names the evidence behind the kind, for the scan's per-target
    log line. ``explicit_types`` is the project type list the invocation
    passed as ``-t``, when it passed one: a directory an explicit type other
    than ``bom`` names is a source target, because the caller asked for the
    source scan of that type, not for its BOMs.
    """
    if target.startswith("pkg:"):
        return "purl", "starts with pkg:"
    if os.path.exists(target):
        return _detect_existing_path(target, explicit_types)
    git_reason = _git_url_reason(target)
    if git_reason:
        return "git", git_reason
    reference_reason = _image_reference_reason(target)
    if reference_reason:
        return "container", reference_reason
    return "source", "not an existing path and no more specific kind matched"


def _detect_existing_path(target: str, explicit_types=None) -> Tuple[str, str]:
    """Classify a target that exists on this machine."""
    if os.path.isfile(target):
        return _detect_existing_file(target)
    if os.path.isdir(target):
        return _detect_existing_directory(target, explicit_types)
    return "source", "an existing path that is neither a file nor a directory"


def _detect_existing_file(target: str) -> Tuple[str, str]:
    """Classify an existing file: archive, BOM, app package, executable."""
    lowered = target.lower()
    for extension in (".tar.gz", ".tar"):
        if lowered.endswith(extension):
            return "container", f"an existing {extension} archive file"
    if _is_cyclonedx_document(target):
        return "bom", "an existing file whose JSON document is CycloneDX"
    # The app extensions run before the executable check: the extension names
    # a more specific inventory path and the executable bit is noisy.
    for extension in (".apk", ".aab"):
        if lowered.endswith(extension):
            return "android", f"an existing {extension} file"
    if lowered.endswith(".ipa"):
        return "ios", "an existing .ipa file"
    if _has_executable_header(target):
        return "binary", "an existing file with an ELF, PE or Mach-O header"
    return "source", "an existing file no more specific kind names"


def _detect_existing_directory(target: str, explicit_types=None) -> Tuple[str, str]:
    """Classify an existing directory: OCI layout, BOM directory, source.

    A directory whose every direct JSON file is a CycloneDX document is a
    BOM directory only when it holds no source content: a project that
    commits a ``bom.json`` next to its sources is a source tree, whatever
    JSON sits at its root. The files a BOM scan itself writes into the
    directory (the manifest, the findings, the slices) are companions that
    never turn it into a source tree. An explicit ``-t`` decides before the
    content check: ``bom`` keeps the directory a BOM directory, and any list
    without ``bom`` asks for the source scan.
    """
    if os.path.isfile(os.path.join(target, "oci-layout")):
        return "container", "a directory holding an oci-layout file"
    explicit = [str(t).strip().lower() for t in explicit_types or []]
    if explicit and "bom" not in explicit:
        return "source", "an explicit --type other than bom implies a source target"
    json_files = [path for path in _direct_json_files(target) if not _is_bom_companion(path)]
    if json_files and all(_is_cyclonedx_document(path) for path in json_files):
        if "bom" in explicit:
            return "bom-dir", "an explicit --type bom over a directory of CycloneDX documents"
        if _has_source_content(target):
            return "source", "a directory holding source files or manifests"
        return "bom-dir", "a directory whose JSON files are all CycloneDX documents"
    return "source", "an existing directory"


def _has_source_content(target: str) -> bool:
    """Whether the directory holds anything a source scan would use.

    The walk looks for a manifest, a lockfile or a source-code file at any
    depth, for a dependency directory (``node_modules``, a virtual
    environment) and for a workflow file under ``.github/workflows``. It
    follows a symlink to a directory once, skips version control data and
    other hidden directories, and is bounded: past
    :data:`_SOURCE_WALK_MAX_ENTRIES` entries or
    :data:`_SOURCE_WALK_MAX_DEPTH` levels the directory counts as a project
    tree, because no directory of BOM documents is that large.
    """
    workflows = os.path.join(target, ".github", "workflows")
    if os.path.isdir(workflows):
        try:
            if any(entry.lower().endswith((".yml", ".yaml")) for entry in os.listdir(workflows)):
                return True
        except OSError:
            pass
    budget = _SOURCE_WALK_MAX_ENTRIES
    seen = set()
    pending = [(target, 0)]
    while pending:
        directory, depth = pending.pop()
        real = os.path.realpath(directory)
        if real in seen:
            continue
        seen.add(real)
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError:
            continue
        for entry in entries:
            budget -= 1
            if budget < 0:
                return True
            if entry.is_dir():
                if entry.name in _DEPENDENCY_DIRS:
                    return True
                if entry.name in _SOURCE_WALK_PRUNED_DIRS or entry.name.startswith("."):
                    continue
                if depth + 1 >= _SOURCE_WALK_MAX_DEPTH:
                    return True
                pending.append((entry.path, depth + 1))
            elif _is_source_file(entry.name.lower()):
                return True
    return False


def _is_source_file(lowered_name: str) -> bool:
    """Whether a file name is a source file or a manifest a scan reads."""
    return lowered_name.endswith(_SOURCE_FILE_EXTENSIONS) or _is_source_manifest(lowered_name)


@lru_cache(maxsize=1)
def _project_marker_names() -> Tuple[frozenset, Tuple[str, ...]]:
    """The exact names and the ``*.ext`` suffixes of the per-type project
    markers, lower-cased for comparison with a lower-cased file name."""
    exact, suffixes = set(), set()
    for markers in PROJECT_TYPE_MARKERS.values():
        for marker in markers:
            if marker.startswith("*"):
                suffixes.add(marker[1:].lower())
            else:
                exact.add(marker.lower())
    return frozenset(exact), tuple(sorted(suffixes))


def _is_source_manifest(lowered_name: str) -> bool:
    """Whether a file name is a manifest or lockfile a source scan reads."""
    exact, suffixes = _project_marker_names()
    if lowered_name in _SOURCE_MANIFEST_NAMES_LOWER or lowered_name in exact:
        return True
    if lowered_name.endswith(_SOURCE_MANIFEST_SUFFIXES + suffixes):
        return True
    return any(
        lowered_name.startswith(prefix) and lowered_name.endswith(suffix)
        for prefix, suffix in _SOURCE_MANIFEST_PATTERNS
    )


def _direct_json_files(target: str) -> list:
    """The JSON files directly inside ``target``, as absolute paths."""
    return [
        os.path.join(target, entry)
        for entry in sorted(os.listdir(target))
        if entry.endswith(".json") and os.path.isfile(os.path.join(target, entry))
    ]


def _is_bom_companion(path: str) -> bool:
    """Whether the file is one cdxgen or dep-scan writes next to its BOMs.

    Reachability slices and dep-scan's own manifest and findings files sit
    beside the BOMs in a directory cdxgen or an earlier scan produced; they
    are not CycloneDX documents and must not make the directory a source
    directory.
    """
    name = os.path.basename(path)
    return name.endswith(".slices.json") or name in _BOM_COMPANION_NAMES


def _has_executable_header(path: str) -> bool:
    """Whether the file starts with an ELF, PE or Mach-O header.

    The header decides rather than the executable bit, which every file has
    on Windows and which shell scripts carry elsewhere. A Java class file
    shares the Mach-O universal magic, so ``.class`` files never count.
    """
    if path.lower().endswith(".class"):
        return False
    try:
        with open(path, "rb") as fp:
            header = fp.read(4)
    except OSError:
        return False
    return header.startswith(b"MZ") or header in _EXECUTABLE_MAGICS


def _is_cyclonedx_document(path: str) -> bool:
    """Whether the file parses as a JSON document with a CycloneDX format.

    A file that cannot be read or parsed is simply not a BOM; detection never
    fails on an unreadable candidate.
    """
    try:
        with open(path, "rb") as fp:
            document = json.load(fp)
    except (OSError, ValueError):
        return False
    return isinstance(document, dict) and document.get("bomFormat") == "CycloneDX"


def _git_url_reason(target: str) -> Optional[str]:
    """Why the target is a git URL, or None when it is not one."""
    prefix = next((p for p in _GIT_URL_PREFIXES if target.startswith(p)), None)
    if prefix is None:
        return None
    if target.lower().endswith(_ARCHIVE_EXTENSIONS):
        return None
    return f"starts with {prefix} and does not name an archive file"


def _image_reference_reason(target: str) -> Optional[str]:
    """Why the target looks like a container image reference, or None."""
    if _DIGEST_REFERENCE_RE.match(target):
        return "no path and carries a sha256 digest"
    if _TAG_REFERENCE_RE.match(target):
        return "no path and looks like name:tag"
    if "/" in target and _PATH_REFERENCE_RE.match(target):
        return "no path and looks like registry/name"
    return None
