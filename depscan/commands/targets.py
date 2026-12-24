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
path itself gives. A directory is a BOM directory only when its tree holds
nothing but CycloneDX documents, what dep-scan itself wrote back, hidden
files and plain documentation; anything else makes it a source directory
even when its root JSON files are all CycloneDX. An explicit ``-t`` other
than ``bom`` makes a directory a source target, while an explicit ``-t bom``
keeps a directory holding a CycloneDX document a BOM directory whatever else
it holds.
"""

import json
import os
import re
from functools import lru_cache
from typing import Optional, Tuple

from xbom_lib.cdxgen import SLICES_FILE_RE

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

#: Files dep-scan writes into a directory it scanned, beside the BOMs: every
#: name that starts with ``depscan`` (the manifest, findings, expectations,
#: VDR, reports and projects list), the scan log and the evidence store.
_WRITTEN_BACK_PREFIX = "depscan"
_WRITTEN_BACK_NAMES = frozenset(("scan.log", "evidence.db", "evidence.jsonl"))

#: Plain documentation files that never make a directory a source tree: a
#: README or LICENSE of any extension, Markdown and plain text (a
#: ``requirements*.txt`` is a manifest, and is checked first).
_DOC_PREFIXES = ("readme", "license", "licence")
_DOC_SUFFIXES = (".md", ".txt")

#: Manifest and lockfile names that are never plain documentation, even where
#: they end in ``.txt`` (``CMakeLists.txt``, ``conanfile.txt``): they are
#: checked before the documentation rule. Every other file of a source tree
#: fails the BOM-directory rule on its own. The names the per-type project
#: walk already knows (:data:`depscan.lib.projects.PROJECT_TYPE_MARKERS`)
#: count too.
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

#: Directories the source-content walk never descends into: version control
#: internals and caches that carry no project sources of their own. Every
#: other hidden directory is skipped too, except the pipeline directories
#: below, which a scan audits.
_SOURCE_WALK_PRUNED_DIRS = frozenset((".git", ".hg", ".svn", ".jj", "__pycache__"))

#: Hidden directories that hold pipeline definitions: a YAML file in one of
#: them (``.circleci/config.yml``, ``.github/dependabot.yml``) is a source
#: file, so these directories are walked for YAML.
_PIPELINE_DIRS = frozenset(
    (".github", ".circleci", ".gitlab", ".buildkite", ".azuredevops", ".drone", ".woodpecker")
)

#: Hidden files with one of these extensions are configuration, not noise
#: (``.gitlab-ci.yml``, ``.travis.yml``), so the general file rules apply to
#: them.
_HIDDEN_CONFIG_SUFFIXES = (".yml", ".yaml", ".toml", ".json", ".lock", ".xml")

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
    BOM directory only when nothing else is in its tree (see
    :func:`_has_source_content`): a project that commits a ``bom.json`` next
    to its sources, or beside any manifest of any ecosystem, is a source
    tree. The files a BOM scan itself writes into the directory are
    companions that never turn it into a source tree. An explicit ``-t``
    decides before the content check: ``bom`` keeps a directory with a
    CycloneDX document a BOM directory, and any list without ``bom`` asks for
    the source scan.
    """
    if os.path.isfile(os.path.join(target, "oci-layout")):
        return "container", "a directory holding an oci-layout file"
    explicit = [str(t).strip().lower() for t in explicit_types or []]
    if explicit and "bom" not in explicit:
        return "source", "an explicit --type other than bom implies a source target"
    json_files = [path for path in _direct_json_files(target) if not _is_bom_companion(path)]
    documents = [path for path in json_files if _is_cyclonedx_document(path)]
    if "bom" in explicit and documents:
        return "bom-dir", "an explicit --type bom over a directory with CycloneDX documents"
    if documents and len(documents) == len(json_files):
        if _has_source_content(target):
            return "source", "a directory holding files other than BOM documents"
        return "bom-dir", "a directory whose JSON files are all CycloneDX documents"
    return "source", "an existing directory"


def _has_source_content(target: str) -> bool:
    """Whether the directory holds anything but BOM documents.

    The rule is inverted: a directory is a BOM directory only when its tree
    holds nothing but CycloneDX JSON documents, what dep-scan itself wrote
    back (see :func:`_is_written_back`), hidden files and directories, and
    plain documentation (see :func:`_is_plain_document`). Any other file, in
    any ecosystem and under any name, means source, as does a dependency
    directory (``node_modules``, a virtual environment), a hidden
    configuration file (``.gitlab-ci.yml``) and a YAML file in a pipeline
    directory (``.github/workflows``, ``.circleci``). The walk follows a symlink to a directory
    once, skips version control data and other hidden directories, and is
    bounded: past :data:`_SOURCE_WALK_MAX_ENTRIES` entries or
    :data:`_SOURCE_WALK_MAX_DEPTH` levels the directory counts as a project
    tree, because no directory of BOM documents is that large.
    """
    budget = _SOURCE_WALK_MAX_ENTRIES
    seen = set()
    pending = [(target, 0, False)]
    while pending:
        directory, depth, pipeline = pending.pop()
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
                hidden = entry.name.startswith(".")
                if entry.name in _SOURCE_WALK_PRUNED_DIRS or (
                    hidden and entry.name not in _PIPELINE_DIRS
                ):
                    continue
                if depth + 1 >= _SOURCE_WALK_MAX_DEPTH:
                    return True
                pending.append((entry.path, depth + 1, hidden))
            elif pipeline:
                if entry.name.lower().endswith((".yml", ".yaml")):
                    return True
            elif not _is_bom_directory_file(entry.path, entry.name):
                return True
    return False


def _is_bom_directory_file(path: str, name: str) -> bool:
    """Whether a file may sit in a BOM directory without making it source."""
    lowered = name.lower()
    if lowered.startswith(".") and not lowered.endswith(_HIDDEN_CONFIG_SUFFIXES):
        return True
    if _is_source_manifest(lowered):
        return False
    if lowered.endswith(".json"):
        return _is_bom_companion(path) or _is_cyclonedx_document(path)
    return _is_written_back(lowered) or _is_plain_document(lowered)


def _is_written_back(lowered_name: str) -> bool:
    """Whether a file name is one dep-scan writes into a scanned directory."""
    return lowered_name.startswith(_WRITTEN_BACK_PREFIX) or lowered_name in _WRITTEN_BACK_NAMES


def _is_plain_document(lowered_name: str) -> bool:
    """Whether a file name is plain documentation: a README or LICENSE,
    Markdown or plain text. ``requirements*.txt`` and the other manifests
    that end in ``.txt`` are tested before this."""
    return lowered_name.startswith(_DOC_PREFIXES) or lowered_name.endswith(_DOC_SUFFIXES)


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

    Reachability slices and dep-scan's own manifest, findings and other
    ``depscan*`` files sit beside the BOMs in a directory cdxgen or an earlier
    scan produced; they are not CycloneDX documents and must not make the
    directory a source directory.
    """
    name = os.path.basename(path).lower()
    return bool(SLICES_FILE_RE.search(name)) or _is_written_back(name)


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
    except (OSError, ValueError, RecursionError):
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
