"""Project roots of one project type inside a scanned tree.

A scan that runs the evidence path for a type with several projects in the
tree runs cdxgen once per project, from that project's directory, so the
BOM it writes carries the evidence for exactly that project's components
(the invocation matrix behind this module ran the commands by hand on the
cdxgen, dosai and cdxgen-plugins-bin trees). The marker file names below are
the ones cdxgen's own builders walk per ecosystem, so the roots found here
are the projects cdxgen would find; the walk is dep-scan's own so ``--exclude``
patterns and the directory skip list behave like every other dep-scan walk.

Some shapes are not plain manifest walks:

- Cargo workspaces resolve as one project: the topmost ``Cargo.toml`` is the
  root and its members come with it (``cargo metadata`` from any member
  returns the whole workspace).
- Gradle builds resolve as one build: the directory holding the
  ``settings.gradle*`` file is the root, and so is a directory holding a
  ``build.gradle*`` with no settings file of its own above it. The build
  files and lockfiles of the subprojects are not separate roots, and neither
  is an sbt build nested in another sbt build.
- Workspace members are part of the workspace that declares them: the
  modules a ``pom.xml`` lists, the members of an npm, yarn, bun or pnpm
  workspace, the modules a ``go.work`` file next to a ``go.mod`` uses and
  the members of a uv workspace. The run at the workspace root reads them,
  so they are not separate roots.
- A ``go.work`` file with no ``go.mod`` beside it is not a root. cdxgen
  reads ``go.mod`` files only, so a run there writes no BOM; each module
  the file uses is its own root, and ``go`` finds the workspace from there.
- ``.sln`` directories are not roots. A ``--no-recurse`` cdxgen run at a
  solution root produces no language components (its introspection names the
  ecosystem absent), so the ``*.csproj`` directories are the roots a scan
  starts from.
"""

import hashlib
import json
import os
import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from depscan.lib.exclusions import ExclusionSet, project_roots
from depscan.lib.workspace import (
    Repository,
    is_fixture_path,
    pytest_test_paths,
    relative_path,
    tracked_directories,
)

#: The manifest and lockfile names of each project type, matching the
#: patterns cdxgen's builders walk (docs/BOM_PIPELINE.md, lib/cli/*.js).
#: A name starting with ``.`` matches any file name with that suffix.
PROJECT_TYPE_MARKERS: Dict[str, Tuple[str, ...]] = {
    "js": (
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "deno.lock",
        "npm-shrinkwrap.json",
    ),
    "python": (
        "pyproject.toml",
        "poetry.lock",
        "Pipfile",
        "requirements.txt",
        "uv.lock",
        "setup.py",
    ),
    "java": ("pom.xml", "build.sbt", "gradle.lockfile"),
    "gradle": (
        "settings.gradle",
        "settings.gradle.kts",
        "build.gradle",
        "build.gradle.kts",
    ),
    "go": ("go.mod",),
    "rust": ("Cargo.toml",),
    "php": ("composer.json",),
    "ruby": ("Gemfile", "*.gemspec"),
    "dotnet": ("*.csproj", "*.vbproj", "*.fsproj"),
    "swift": ("Package.swift",),
}

#: Types whose walk stops below the first root found.
TOPMOST_TYPES = ("rust", "gradle")

#: Directory names no walk of dep-scan's own enters: VCS data, dependency
#: caches and vendored trees (``node_modules``, ``vendor``, virtualenvs,
#: ``bower_components``, Gradle's cache) and the two build-output trees whose
#: layouts cannot hold a project manifest (a Cargo ``target/`` and a dotnet
#: ``obj/``). A manifest inside one of these belongs to a dependency, not to
#: a project of the tree.
SKIPPED_DIRS = (
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "bower_components",
    "vendor",
    ".venv",
    "venv",
    ".tox",
    ".nox",
    ".gradle",
    "target",
    "obj",
)


def type_project_roots(
    src_dir: str,
    project_type: str,
    exclusions: ExclusionSet,
    tracked_dirs: Optional[Set[str]] = None,
    tracked_files: Optional[frozenset] = None,
) -> List[str]:
    """The project directories of ``project_type`` below ``src_dir``.

    The list is sorted, absolute and deduplicated; a type with no markers
    (a type dep-scan does not run per project, such as ``bom`` or
    ``universal``) gives an empty list. When ``tracked_dirs`` and
    ``tracked_files`` carry a repository's tracked directories and files
    (relative forward-slash paths), the walk never enters a directory with
    no tracked file and considers only tracked files for the markers.
    """
    ptype = str(project_type or "").lower()
    if ptype not in PROJECT_TYPE_MARKERS:
        return []
    stop = ptype in TOPMOST_TYPES
    roots = set(
        project_roots(
            src_dir,
            exclusions,
            PROJECT_TYPE_MARKERS[ptype],
            SKIPPED_DIRS,
            stop_below_roots=stop,
            tracked_dirs=tracked_dirs,
            tracked_files=tracked_files,
        )
    )
    if ptype == "java":
        # A Gradle build is one project: its settings directory joins the pom
        # and sbt roots, and the lockfiles and nested builds of its
        # subprojects are not roots of their own. An sbt build nested in
        # another sbt build is a subproject too.
        gradle = set(
            project_roots(
                src_dir,
                exclusions,
                PROJECT_TYPE_MARKERS["gradle"],
                SKIPPED_DIRS,
                stop_below_roots=True,
                tracked_dirs=tracked_dirs,
                tracked_files=tracked_files,
            )
        )
        roots = {root for root in roots if not _below_any(root, gradle)} | gradle
        sbt = {root for root in roots if os.path.isfile(os.path.join(root, "build.sbt"))}
        roots = {root for root in roots if not (root in sbt and _below_any(root, sbt))}
    members: Set[str] = set()
    for root in roots:
        members.update(_workspace_members(root, ptype))
    roots = {root for root in roots if os.path.normcase(root) not in members}
    return sorted(roots)


def _below_any(path: str, roots: Iterable[str]) -> bool:
    """Whether ``path`` sits strictly below one of ``roots``."""
    return any(path != root and path.startswith(root + os.sep) for root in roots)


def _read_text(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fp:
            return fp.read()
    except OSError:
        return ""


def _expand_members(root: str, patterns: Iterable[str]) -> Set[str]:
    """The directories below ``root`` that workspace ``patterns`` name, as
    normalized absolute paths. A pattern is a path relative to ``root``
    with ``*`` and ``**`` wildcards; a ``!`` pattern excludes, and a member
    that is not a directory is ignored."""
    include: List[str] = []
    exclude: List[str] = []
    for pattern in patterns:
        text = str(pattern or "").strip().replace("\\", "/").strip("/")
        if text.startswith("./"):
            text = text[2:]
        if not text:
            continue
        (exclude if text.startswith("!") else include).append(text.lstrip("!"))
    if not include:
        return set()
    found: Set[str] = set()
    for directory, dirs, _files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIPPED_DIRS]
        rel = os.path.relpath(directory, root).replace(os.sep, "/")
        if rel == ".":
            continue
        if any(_matches(rel, pattern) for pattern in include) and not any(
            _matches(rel, pattern) for pattern in exclude
        ):
            found.add(os.path.normcase(directory))
    return found


def _matches(rel: str, pattern: str) -> bool:
    """Whether the relative directory ``rel`` matches a workspace pattern,
    where ``*`` stays within one path segment and ``**`` crosses them."""
    regex = ""
    i = 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            regex += ".*"
            i += 2
        elif pattern[i] == "*":
            regex += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            regex += "[^/]"
            i += 1
        else:
            regex += re.escape(pattern[i])
            i += 1
    return re.fullmatch(regex, rel) is not None


def _workspace_members(root: str, ptype: str) -> Set[str]:
    """The member directories a workspace manifest at ``root`` declares,
    normalized with :func:`os.path.normcase`; empty when ``root`` declares
    no workspace."""
    if ptype == "js":
        patterns: List[str] = []
        try:
            with open(os.path.join(root, "package.json"), encoding="utf-8") as fp:
                manifest = json.load(fp)
        except (OSError, ValueError):
            manifest = None
        if isinstance(manifest, dict):
            workspaces = manifest.get("workspaces")
            if isinstance(workspaces, dict):
                workspaces = workspaces.get("packages")
            if isinstance(workspaces, list):
                patterns.extend(str(item) for item in workspaces if isinstance(item, str))
        patterns.extend(_pnpm_workspace_patterns(os.path.join(root, "pnpm-workspace.yaml")))
        return _expand_members(root, patterns)
    if ptype == "java":
        text = _read_text(os.path.join(root, "pom.xml"))
        modules = re.findall(r"<module>\s*([^<]+?)\s*</module>", text)
        return {
            os.path.normcase(os.path.normpath(os.path.join(root, module))) for module in modules
        }
    if ptype == "go":
        text = _read_text(os.path.join(root, "go.work"))
        uses: List[str] = []
        for block in re.findall(r"^use\s*\(([^)]*)\)", text, flags=re.MULTILINE):
            uses.extend(line.split("//", 1)[0].strip() for line in block.splitlines())
        uses.extend(re.findall(r"^use\s+([^\s(][^\s]*)", text, flags=re.MULTILINE))
        return {
            os.path.normcase(os.path.normpath(os.path.join(root, use.strip('"'))))
            for use in uses
            if use and os.path.normpath(use) != "."
        }
    if ptype == "python":
        text = _read_text(os.path.join(root, "pyproject.toml"))
        match = re.search(
            r"^\[tool\.uv\.workspace\]\s*$(.*?)(?=^\[|\Z)", text, flags=re.MULTILINE | re.DOTALL
        )
        if not match:
            return set()
        section = match.group(1)
        members = re.search(r"^members\s*=\s*\[(.*?)\]", section, flags=re.MULTILINE | re.DOTALL)
        excludes = re.search(r"^exclude\s*=\s*\[(.*?)\]", section, flags=re.MULTILINE | re.DOTALL)
        patterns = re.findall(r"[\"']([^\"']+)[\"']", members.group(1)) if members else []
        if excludes:
            patterns += ["!" + item for item in re.findall(r"[\"']([^\"']+)[\"']", excludes.group(1))]
        return _expand_members(root, patterns)
    return set()


def _pnpm_workspace_patterns(path: str) -> List[str]:
    """The ``packages`` list of a ``pnpm-workspace.yaml``: the items of the
    block list under the top-level ``packages:`` key."""
    patterns: List[str] = []
    in_packages = False
    for line in _read_text(path).splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            in_packages = line.split("#", 1)[0].strip() == "packages:"
            continue
        item = line.strip()
        if in_packages and item.startswith("-"):
            patterns.append(item[1:].split("#", 1)[0].strip().strip("'\""))
    return patterns


def safe_root_name(root: str, src_dir: str) -> str:
    """A file-name-safe token for one project root, stable for a given tree.

    The root's path below ``src_dir`` with every separator and unsafe
    character made ``_``; the scan root itself gives ``root``. Two roots can
    give the same token (``a/b_c`` and ``a_b/c``): :func:`per_project_roots`
    makes the tokens of one scan unique.
    """
    rel = os.path.relpath(os.path.abspath(root), os.path.abspath(src_dir))
    if rel == ".":
        return "root"
    name = rel.replace(os.sep, "_")
    return "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in name) or "root"


@dataclass(frozen=True)
class ProjectRoot:
    """One project root a per-project scan runs, with its unit.

    ``unit`` is the name of the workspace repository the root sits in, and
    None when the scanned tree is a single repository or a plain project
    tree (the layout then has no unit level). ``fixture`` marks a root the
    repository holds as a test fixture: recorded with the fixture scope and
    not scanned unless the scan asks for fixtures.
    """

    root: str
    token: str
    unit: Optional[str] = None
    fixture: bool = False


def _type_roots_of_unit(
    src_dir: str,
    project_type: str,
    exclusions: ExclusionSet,
    repository: Optional[Repository],
) -> List[str]:
    """The project directories of one type below ``src_dir``, filtered by
    the repository's tracked files when the unit is a repository whose
    tracked set is known.

    The walk then never enters a directory that holds no tracked file: a
    path the repository's .gitignore ignores is not tracked, and a scratch
    or output directory holds no tracked file, so neither is walked. A
    repository whose tracked set is unknown (git could not be asked) and a
    tree that is no repository walk as they stand."""
    if repository is None or repository.tracked is None:
        return type_project_roots(src_dir, project_type, exclusions)
    tracked_dirs = tracked_directories(repository.tracked)
    tracked = repository.tracked
    return type_project_roots(
        src_dir,
        project_type,
        exclusions,
        tracked_dirs=tracked_dirs,
        tracked_files=tracked,
    )


def per_project_roots(
    src_dir: str,
    project_type: str,
    exclusions: ExclusionSet,
    workspace=None,
) -> List[ProjectRoot]:
    """The project roots of one type, in scan order, with fixture roots
    marked.

    When ``workspace`` is None the scan root is walked as one tree, as
    every earlier scan did; a unit's roots are discovered inside that unit
    and carry its name. Fixture roots (a path whose segments name a test,
    fixtures or repotest directory, or the repository's own pytest
    testpaths) are discovered with the rest and returned with
    ``fixture=True``; whether the scan runs them is the caller's decision.
    The tokens are unique within the list, the scan root's own token
    included, and unique across the units of a workspace: a token that
    repeats gets a suffix taken from the hash of the root's path below the
    scanned tree.
    """
    if workspace is not None:
        units = [
            (repository, repository.path)
            for repository in workspace.repositories
            if os.path.isdir(repository.path)
        ]
    else:
        units = [(None, src_dir)]
    pairs: List[Tuple[str, str, Optional[str], bool]] = []
    for repository, base in units:
        found = _type_roots_of_unit(base, project_type, exclusions, repository)
        test_paths: Tuple[str, ...] = ()
        if repository is not None:
            test_paths = tuple(pytest_test_paths(base))
        for root in found:
            rel_below_base = relative_path(base, root) or ""
            fixture = bool(
                repository is not None and is_fixture_path(base, rel_below_base, test_paths)
            )
            rel = relative_path(src_dir, root) or "."
            unit = repository.name if repository is not None else None
            pairs.append((root, rel, unit, fixture))
    names = [safe_root_name(pair[0], src_dir) for pair in pairs]
    counts: Dict[str, int] = {}
    for name in names:
        counts[name] = counts.get(name, 0) + 1
    roots: List[ProjectRoot] = []
    for (root, rel, unit, fixture), name in zip(pairs, names):
        if rel != "." and (counts[name] > 1 or name == "root"):
            digest = hashlib.sha256(rel.encode("utf-8")).hexdigest()[:8]
            name = f"{name}-{digest}"
        roots.append(ProjectRoot(root=root, token=name, unit=unit, fixture=fixture))
    roots.sort(key=lambda root: (root.unit or "", root.root))
    return roots


def markers_for_type(project_type: str) -> Sequence[str]:
    """The marker file names of one project type, empty when it has none."""
    return PROJECT_TYPE_MARKERS.get(str(project_type or "").lower(), ())
