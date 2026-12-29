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
  ecosystem absent), so the ``*.csproj``, ``*.vbproj`` and ``*.fsproj``
  directories are the roots a scan starts from.
"""

import hashlib
import json
import os
import re
from dataclasses import dataclass, replace
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from depscan.lib.atom_coverage import php_files
from depscan.lib.composer_dirs import cdxgen_patterns, relative_libraries
from depscan.lib.exclusions import ExclusionSet, project_roots
from depscan.lib.workspace import (
    Repository,
    fixture_test_paths,
    is_fixture_path,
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
    exclusion_root: Optional[str] = None,
) -> List[str]:
    """The project directories of ``project_type`` below ``src_dir``.

    The list is sorted, absolute and deduplicated; a type with no markers
    (a type dep-scan does not run per project, such as ``bom`` or
    ``universal``) gives an empty list. When ``tracked_dirs`` and
    ``tracked_files`` carry a repository's tracked directories and files
    (relative forward-slash paths), the walk never enters a directory with
    no tracked file and considers only tracked files for the markers.
    ``exclusion_root`` is the scan root the ``--exclude`` patterns are
    anchored at, when ``src_dir`` is a unit below it.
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
            exclusion_root=exclusion_root,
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
                exclusion_root=exclusion_root,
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
            patterns += [
                "!" + item for item in re.findall(r"[\"']([^\"']+)[\"']", excludes.group(1))
            ]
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
    not scanned unless the scan asks for fixtures. ``recursive`` marks a
    root cdxgen walks whole (a workspace unit scanned for a type with no
    marker table), and ``excludes`` carries the cdxgen ``--exclude``
    patterns, relative to the root, that keep that walk out of the unit's
    fixtures, ignored paths and nested units.
    """

    root: str
    token: str
    unit: Optional[str] = None
    fixture: bool = False
    recursive: bool = False
    excludes: Tuple[str, ...] = ()
    #: The Composer libraries below the root that are kept out of the code
    #: analysis (see :mod:`depscan.lib.composer_dirs`), relative to it.
    libraries: Tuple[str, ...] = ()
    #: For the run over the PHP files outside every project folder: those
    #: files, relative to ``root``, the top of the tree or of a repository.
    outside_files: Tuple[str, ...] = ()


@dataclass(frozen=True)
class TreeInventory:
    """What a per-project scan of one type does with the run that lists the
    packages of the whole tree (see :func:`tree_inventory_runs`)."""

    #: The packages of the type whose reach the projects' runs answer for.
    purl_prefix: str
    #: A package no project's own run lists, named when the run fails.
    missed_example: str
    #: Why a package only this run lists has no reach.
    unread_reason: str
    #: True when atom gives the type its reach, so the gap is stated only by a
    #: scan that asked for atom. Otherwise any reachability analysis states it.
    atom_reach: bool


#: The project types whose per-project scan also lists the whole tree.
TREE_INVENTORIES: Dict[str, TreeInventory] = {
    "php": TreeInventory(
        purl_prefix="pkg:composer/",
        missed_example="a WordPress plugin with its own composer.json",
        unread_reason="no project lists the package, so no run looked for a use of it",
        atom_reach=True,
    ),
    "dotnet": TreeInventory(
        purl_prefix="pkg:nuget/",
        missed_example="a package recorded only in a paket.lock at the solution root",
        unread_reason=(
            "no project's BOM lists this version of the package, so the projects' own runs "
            "do not answer for its use"
        ),
        atom_reach=False,
    ),
}


#: The token of the run over the files outside every project, and the ``kind``
#: of its entry in the projects file.
OUTSIDE_PROJECTS = "outside-projects"

#: How that run is named where the projects of a scan are listed.
OUTSIDE_PROJECTS_NAME = "PHP files outside every project"


def outside_project_runs(
    src_dir: str,
    exclusions: ExclusionSet,
    projects: Sequence[ProjectRoot],
    scanned: Sequence[ProjectRoot],
    workspace=None,
    skipped_paths: Iterable[str] = (),
) -> List[ProjectRoot]:
    """One run for the PHP files that sit in no project folder: from the top
    of the tree, or of each repository of a workspace with a ``scanned``
    project. A top folder that is itself a project needs none, its run reads
    everything below it.

    ``projects`` are all the discovered ones, fixtures included, and their
    files are left to them."""
    src_dir = os.path.abspath(src_dir)
    taken = {root.token.lower() for root in projects}
    project_dirs = [os.path.abspath(root.root) for root in projects]
    runs: List[ProjectRoot] = []
    for repository, base in _unit_bases(src_dir, workspace):
        unit = repository.name if repository is not None else None
        if not any(root.unit == unit for root in scanned):
            continue
        if any(os.path.normcase(root) == os.path.normcase(base) for root in project_dirs):
            continue
        nested = repository.nested if repository is not None else ()
        files = tuple(
            php_files(
                src_dir,
                base,
                exclusions,
                [*skipped_paths, *project_dirs, *(os.path.join(base, path) for path in nested)],
                repository.tracked if repository is not None else None,
            )
        )
        if not files:
            continue
        token = OUTSIDE_PROJECTS
        if token in taken:
            rel = relative_path(src_dir, base) or "."
            token = f"{token}-{hashlib.sha256(rel.encode('utf-8')).hexdigest()[:8]}"
        taken.add(token)
        runs.append(ProjectRoot(root=base, token=token, unit=unit, outside_files=files))
    return runs


def tree_inventory_runs(
    src_dir: str,
    exclusions: ExclusionSet,
    scanned: Sequence[ProjectRoot],
    fixtures: Sequence[ProjectRoot] = (),
    workspace=None,
    include_fixtures: bool = False,
    libraries: Sequence[str] = (),
) -> List[ProjectRoot]:
    """The runs that list the packages of a per-project scan: the whole tree,
    or each repository of a workspace with a ``scanned`` project, with the
    excludes a single run of it would get.

    A project's own run starts in its folder, so what is recognised only from
    above it (a WordPress plugin with its own ``composer.json``) or recorded
    outside every project folder (a ``paket.lock`` at a solution root, the .NET
    SDK's ``artifacts/obj``) is not in any project's BOM. ``fixtures`` are the projects
    the scan leaves out, which a run of one repository names; a workspace
    finds its own unless ``include_fixtures`` asks for them."""
    if workspace is None:
        top = ProjectRoot(
            root=os.path.abspath(src_dir),
            token="root",
            recursive=True,
            excludes=unit_walk_excludes(
                src_dir, src_dir, exclusions, [fixture.root for fixture in fixtures]
            ),
        )
        return [leave_out_libraries(top, src_dir, exclusions, libraries)]
    tops, _fixtures = per_unit_roots(
        src_dir,
        workspace,
        exclusions,
        include_fixtures=include_fixtures,
        libraries=libraries,
    )
    units = {root.unit for root in scanned}
    return [
        leave_out_libraries(top, src_dir, exclusions, libraries)
        for top in tops
        if top.unit in units
    ]


def leave_out_libraries(
    pair: ProjectRoot, scan_root: str, exclusions: ExclusionSet, paths: Iterable[str]
) -> ProjectRoot:
    """``pair`` with the Composer library ``paths`` below its root excluded
    from its run. The excludes go on cdxgen's command line, so a root that
    had none gets the user's patterns repeated with them."""
    libraries = relative_libraries(pair.root, paths)
    if not libraries:
        return pair
    excludes = pair.excludes or unit_walk_excludes(pair.root, scan_root, exclusions)
    return replace(
        pair,
        excludes=(*excludes, *cdxgen_patterns(libraries)),
        libraries=tuple(libraries),
    )


def _outside(roots: Iterable[str], libraries: Iterable[str]) -> List[str]:
    """The roots that are not a Composer library or a part of one."""
    libraries = set(libraries)
    return [root for root in roots if root not in libraries and not _below_any(root, libraries)]


def _unit_bases(src_dir: str, workspace) -> List[Tuple[Optional[Repository], str]]:
    if workspace is not None:
        return [
            (repository, repository.path)
            for repository in workspace.repositories
            if os.path.isdir(repository.path)
        ]
    return [(None, src_dir)]


def _type_roots_of_unit(
    src_dir: str,
    project_type: str,
    exclusions: ExclusionSet,
    repository: Optional[Repository],
    scan_root: Optional[str] = None,
) -> List[str]:
    """The project directories of one type below ``src_dir``, filtered by
    the repository's files when the unit is a repository whose file set is
    known.

    The walk then never enters a directory that holds no listed file: a
    path the repository's .gitignore ignores is not listed, a scratch or
    output directory holds no listed file, and a nested unit's files belong
    to that unit, so none of them is walked. A repository whose file set is
    unknown (git could not be asked) and a tree that is no repository walk
    as they stand. The ``--exclude`` patterns are matched against the path
    below ``scan_root`` (the scanned tree), where the user anchored them;
    a unit the patterns exclude whole holds no root."""
    anchor = scan_root or src_dir
    if exclusions.excludes_path(anchor, src_dir):
        return []
    if repository is None or repository.tracked is None:
        return type_project_roots(src_dir, project_type, exclusions, exclusion_root=anchor)
    return type_project_roots(
        src_dir,
        project_type,
        exclusions,
        tracked_dirs=tracked_directories(repository.tracked),
        tracked_files=repository.tracked,
        exclusion_root=anchor,
    )


def _unique_tokens(
    src_dir: str, pairs: List[Tuple[str, str, Optional[str], bool]]
) -> List[ProjectRoot]:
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


def per_project_roots(
    src_dir: str,
    project_type: str,
    exclusions: ExclusionSet,
    workspace=None,
    libraries: Sequence[str] = (),
) -> List[ProjectRoot]:
    """The project roots of one type, in scan order, with fixture roots
    marked.

    When ``workspace`` is None the scan root is walked as one tree, as
    every earlier scan did; a unit's roots are discovered inside that unit
    and carry its name. Fixture roots (a path whose segments below the
    repository, or below the scan root of a single-repository scan, name a
    test, fixtures or repotest directory, or that sit below the test paths
    of the pytest configuration that do not name a project directory) are
    discovered with the rest and returned with ``fixture=True``; whether the
    scan runs them is the caller's decision. The tokens are unique within
    the list, the scan root's own token included, and unique across the
    units of a workspace: a token that repeats gets a suffix taken from the
    hash of the root's path below the scanned tree.
    """
    pairs: List[Tuple[str, str, Optional[str], bool]] = []
    for repository, base in _unit_bases(src_dir, workspace):
        found = _outside(
            _type_roots_of_unit(base, project_type, exclusions, repository, src_dir), libraries
        )
        test_paths = fixture_test_paths(base)
        for root in found:
            rel_below_base = relative_path(base, root) or ""
            fixture = is_fixture_path(base, rel_below_base, test_paths)
            rel = relative_path(src_dir, root) or "."
            unit = repository.name if repository is not None else None
            pairs.append((root, rel, unit, fixture))
    return _unique_tokens(src_dir, pairs)


def fixture_roots_of_any_type(
    src_dir: str, exclusions: ExclusionSet, workspace=None, libraries: Sequence[str] = ()
) -> List[ProjectRoot]:
    """The fixture project roots of every type dep-scan has a marker table
    for, each directory once: the projects a scan of a type with no marker
    table of its own (``universal``) keeps out of its walk and lists with
    the fixture scope."""
    all_markers = tuple(
        dict.fromkeys(marker for markers in PROJECT_TYPE_MARKERS.values() for marker in markers)
    )
    pairs: List[Tuple[str, str, Optional[str], bool]] = []
    for repository, base in _unit_bases(src_dir, workspace):
        if exclusions.excludes_path(src_dir, base):
            continue
        tracked = None if repository is None else repository.tracked
        found = project_roots(
            base,
            exclusions,
            all_markers,
            SKIPPED_DIRS,
            stop_below_roots=False,
            tracked_dirs=tracked_directories(tracked) if tracked is not None else None,
            tracked_files=tracked,
            exclusion_root=src_dir,
        )
        test_paths = fixture_test_paths(base)
        fixtures = [
            root
            for root in _outside(sorted(found), libraries)
            if is_fixture_path(base, relative_path(base, root) or "", test_paths)
        ]
        # A fixture project below another fixture project is part of it.
        fixtures = [root for root in fixtures if not _below_any(root, fixtures)]
        for root in fixtures:
            rel = relative_path(src_dir, root) or "."
            unit = repository.name if repository is not None else None
            pairs.append((root, rel, unit, True))
    return _unique_tokens(src_dir, pairs)


#: The most ignored paths one unit's walk excludes by name: past this the
#: command line grows long enough to fail on some systems, and the tool's
#: own default ignore list still applies.
MAX_IGNORED_EXCLUDES = 500


def _glob_escape(path: str) -> str:
    return re.sub(r"([*?\[\]{}])", r"[\1]", path)


def unit_walk_excludes(
    unit_root: str,
    scan_root: str,
    exclusions: ExclusionSet,
    fixtures: Iterable[str] = (),
    repository: Optional[Repository] = None,
) -> Tuple[str, ...]:
    """The cdxgen ``--exclude`` patterns a whole-tree walk from ``unit_root``
    needs to read exactly what the scan reads there.

    They name, relative to ``unit_root``: the fixture project directories
    the scan does not run, the submodules and nested repositories that are
    units of their own, the paths the repository's ignore rules name, and
    the user's ``--exclude`` patterns rebased from the scan root to the
    unit. A pattern passed on cdxgen's command line replaces the ones it
    would read from ``CDXGEN_EXCLUDE`` and its config file, so the user's
    patterns are repeated whatever their source.
    """
    from depscan.lib.workspace import ignored_paths

    patterns: List[str] = []

    def add(pattern: str) -> None:
        if pattern and pattern not in patterns:
            patterns.append(pattern)

    for fixture in fixtures:
        rel = relative_path(unit_root, fixture)
        if rel:
            add(f"{_glob_escape(rel)}/**")
    if repository is not None:
        for nested in repository.nested:
            add(f"{_glob_escape(nested)}/**")
        ignored = ignored_paths(unit_root) if repository.tracked is not None else []
        for entry in ignored[:MAX_IGNORED_EXCLUDES]:
            if entry.endswith("/"):
                add(f"{_glob_escape(entry.rstrip('/'))}/**")
            else:
                add(_glob_escape(entry))
    unit_rel = relative_path(scan_root, unit_root) or ""
    for pattern in exclusions.rebased(unit_rel) if unit_rel else exclusions.patterns:
        add(pattern)
    return tuple(patterns)


def per_unit_roots(
    src_dir: str,
    workspace,
    exclusions: ExclusionSet,
    include_fixtures: bool = False,
    libraries: Sequence[str] = (),
) -> Tuple[List[ProjectRoot], List[ProjectRoot]]:
    """The roots a workspace scan of a type with no marker table runs: one
    per unit, from the unit's root, walked whole, with the excludes of
    :func:`unit_walk_excludes`; and the fixture roots of the units, which
    the walks leave out unless ``include_fixtures`` asks for them.

    A unit the ``--exclude`` patterns exclude whole runs nothing."""
    fixtures = fixture_roots_of_any_type(src_dir, exclusions, workspace, libraries)
    roots: List[ProjectRoot] = []
    taken: Set[str] = set()
    for repository in workspace.repositories:
        if not os.path.isdir(repository.path) or exclusions.excludes_path(
            src_dir, repository.path
        ):
            continue
        unit_fixtures = (
            []
            if include_fixtures
            else [fixture.root for fixture in fixtures if fixture.unit == repository.name]
        )
        token = safe_root_name(repository.path, src_dir)
        if token in taken:
            token = f"{token}-{hashlib.sha256(repository.path.encode()).hexdigest()[:8]}"
        taken.add(token)
        roots.append(
            ProjectRoot(
                root=repository.path,
                token=token,
                unit=repository.name,
                recursive=True,
                excludes=unit_walk_excludes(
                    repository.path, src_dir, exclusions, unit_fixtures, repository
                ),
            )
        )
    return roots, fixtures


def markers_for_type(project_type: str) -> Sequence[str]:
    """The marker file names of one project type, empty when it has none."""
    return PROJECT_TYPE_MARKERS.get(str(project_type or "").lower(), ())
