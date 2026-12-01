"""The units of a scanned tree that is not itself one repository.

A developer's workspace holds separate git repositories (clones and
worktrees, a worktree marked by its ``.git`` file), scratch and output
directories that are no repository at all, and inside the repositories the
fixture projects the tests carry. None of that is one project tree: a scan
of a directory that holds git repositories (as children, or deeper below
directories that are no repository) treats each repository as its own scan
unit, and never walks a directory no repository backs.

A directory that git places inside a work tree is not a workspace, whatever
it holds: a scan of a monorepo's subdirectory is a scan of that one
repository, scoped to the subdirectory. Inside a unit, a submodule and a
nested repository are units of their own, and the unit that holds them
does not walk into them.

Two units of the same repository at the same commit, both with no local
change, are one checkout twice: the second is recorded as a duplicate of
the first and not scanned again. Units at different commits, and a checkout
with local changes, are different checkouts, and each is scanned.

What this module never decides is what a project is: the per-type project
roots below a unit are :mod:`depscan.lib.projects`' business, which asks
this module for the unit list and the files of each unit.
"""

import configparser
import fnmatch
import hashlib
import os
import re
import shlex
import subprocess
import tomllib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from depscan.lib.scan_directory import git_state

#: Directory names whose projects are fixtures of the repository that holds
#: them: deliberately vulnerable sample projects, test scaffolding and the
#: trees a repository's repotest workflows clone. A project below a path
#: with one of these segments, or one ending in ``-repotest``, is recorded
#: with the fixture scope and not scanned unless the scan asks for fixtures.
FIXTURE_DIR_NAMES = frozenset({"test", "tests", "__tests__", "fixtures", "testdata"})

#: The suffix that marks a repotest directory.
FIXTURE_DIR_SUFFIX = "-repotest"

#: How many directory levels below the scanned tree the search for
#: repositories descends through directories that are no repository.
MAX_DISCOVERY_DEPTH = 6

#: Directory names the search for repositories never enters: dependency
#: trees and virtual environments hold other people's repositories.
_NEVER_ENTERED = frozenset({"node_modules", "bower_components", "vendor", "venv", ".venv"})

#: The reason recorded for a directory of the scanned tree that holds no
#: git repository, so nothing inside it is walked.
_NOT_A_REPOSITORY = "not a git repository; its files are not walked"

#: The reason recorded for a project file that sits outside every
#: repository of the workspace.
_OUTSIDE_FILE = "a project file outside every git repository; not scanned"

#: The reason recorded for a unit that repeats a repository the scan already
#: holds, at the same commit.
_DUPLICATE_REASON = "the same repository as {other} at the same commit {commit}; not scanned again"

#: The characters a unit name keeps; every other one becomes ``_``.
_UNIT_NAME_UNSAFE = re.compile(r"[^A-Za-z0-9._-]")

_GIT = ["git", "-c", "core.fsmonitor=false", "--no-optional-locks"]


@dataclass(frozen=True)
class Repository:
    """One git repository of the scanned tree: a scan unit.

    ``name`` is the unit name, a single path segment of ``[A-Za-z0-9._-]``
    safe to use in the scan directory's layout. ``path`` is the absolute
    directory. ``remote`` is the repository's origin URL, empty when it has
    none. ``commit`` is the checked out ``HEAD``, empty for a repository
    with no commit yet. ``tracked`` holds the repository's files (the files
    git tracks and the untracked files no ignore rule names), relative to
    the repository with forward slashes, without the submodules and nested
    repositories that are units of their own; it is None when git could
    not be asked (git missing, a damaged repository): the scan then walks
    the tree as it stands, the way it walks a tree that is no repository.
    ``nested`` lists those submodules and nested repositories as paths
    relative to the repository.
    """

    name: str
    path: str
    remote: str = ""
    commit: str = ""
    dirty: bool = False
    tracked: Optional[frozenset] = None
    nested: Tuple[str, ...] = ()

    def to_dict(self, root: str) -> Dict:
        """The manifest's form of one unit: its path below the scanned
        tree ``root``."""
        relative = relative_path(root, self.path)
        return {
            "name": self.name,
            "path": relative or self.name,
            "remote": self.remote,
            "commit": self.commit,
            "dirty": self.dirty,
        }


@dataclass
class Workspace:
    """The units of one scanned tree, and what was left out.

    ``repositories`` are the units the scan runs, in name order.
    ``duplicates`` records each further checkout of a repository the list
    already holds, with the unit it repeats. ``excluded`` records every
    directory of the scanned tree no unit covers, and every project file
    outside the units, with the reason nothing there was scanned.
    """

    root: str
    repositories: List[Repository] = field(default_factory=list)
    duplicates: List[Dict] = field(default_factory=list)
    excluded: List[Dict] = field(default_factory=list)

    def repository_by_name(self, name: str) -> Optional[Repository]:
        for repository in self.repositories:
            if repository.name == name:
                return repository
        return None

    def to_dict(self) -> Dict:
        """The manifest's ``repositories`` section: the units, the
        duplicates with the unit each repeats, and the excluded
        directories with their reasons."""
        return {
            "repositories": [repository.to_dict(self.root) for repository in self.repositories],
            "duplicates": [
                {
                    "name": duplicate["name"],
                    "path": relative_path(self.root, duplicate["path"]) or duplicate["name"],
                    "remote": duplicate["remote"],
                    "commit": duplicate["commit"],
                    "duplicateOf": duplicate["duplicateOf"],
                    "reason": duplicate["reason"],
                }
                for duplicate in self.duplicates
            ],
            "excludedDirectories": list(self.excluded),
        }


def _path_digest(path: str) -> str:
    return hashlib.sha256(os.path.abspath(path).replace(os.sep, "/").encode()).hexdigest()[:8]


def safe_unit_name(name: str, path: str, taken: Optional[Set[str]] = None) -> str:
    """A unit name usable as one layout path segment.

    ``name`` is the unit's path below the scanned tree (a single directory
    name for a child of it); its separators become ``_`` and so does every
    character outside ``[A-Za-z0-9._-]``. A name that had to change in any
    other way than its separators, and a name ``taken`` already holds, gets
    a short suffix from the hash of the directory's path, so the name stays
    stable for the directory and unique in the scan. A name with nothing
    usable left (empty, ``.`` or ``..``) is ``unit-<hash>``.
    """
    joined = "_".join(part for part in str(name or "").replace("\\", "/").split("/") if part)
    clean = _UNIT_NAME_UNSAFE.sub("_", joined)
    if clean in ("", ".", "..") or "\0" in joined:
        return f"unit-{_path_digest(path)}"
    if clean != joined or (taken is not None and clean in taken):
        return f"{clean}-{_path_digest(path)}"
    return clean


def is_link(path: str) -> bool:
    """Whether ``path`` is a symbolic link, or a junction on Windows."""
    if os.path.islink(path):
        return True
    isjunction = getattr(os.path, "isjunction", None)
    return bool(isjunction and isjunction(path))


def is_git_repository(path: str) -> bool:
    """Whether ``path`` is the top of a git work tree: it holds a ``.git``
    directory (a repository clone) or a ``.git`` file (a worktree of
    another, or a submodule)."""
    return os.path.exists(os.path.join(path, ".git"))


def _git(path: str, args: List[str], timeout: int) -> Optional[subprocess.CompletedProcess]:
    try:
        return subprocess.run(
            [*_GIT, "-C", path, *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def work_tree_top(path: str, timeout: int = 10) -> str:
    """The top directory of the git work tree ``path`` sits in, as a real
    absolute path; empty when ``path`` is in no work tree or git cannot be
    asked."""
    result = _git(path, ["rev-parse", "--show-toplevel"], timeout)
    if result is None or result.returncode != 0:
        return ""
    top = result.stdout.strip()
    return os.path.realpath(top) if top else ""


@dataclass(frozen=True)
class RepositoryFiles:
    """What git says one work tree holds: its files (tracked, and untracked
    with no ignore rule naming them) and the submodules and nested
    repositories below it, all relative with forward slashes."""

    files: frozenset
    nested: Tuple[str, ...]


def repository_files(path: str, timeout: int = 30) -> Optional[RepositoryFiles]:
    """The files of the work tree at ``path`` and the repositories nested in
    it, or None when git could not be asked.

    ``git ls-files --cached --others --exclude-standard`` answers both
    questions the walk has: a path .gitignore ignores is not listed, and a
    directory with no listed file below it holds nothing the scan reads.
    An untracked file no ignore rule names is listed, so a project not yet
    committed is still scanned, and a repository with no commit yet lists
    what it holds. git lists an untracked nested repository as one
    ``dir/`` entry and a submodule as one gitlink entry (mode 160000); both
    are returned as nested repositories and left out of the files. The
    invocations carry ``-c core.fsmonitor=false`` and
    ``--no-optional-locks`` so a scanned repository's own configuration can
    neither start a monitor process nor take index locks while the scan
    reads it.
    """
    listed = _git(path, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], timeout)
    if listed is None or listed.returncode != 0:
        return None
    staged = _git(path, ["ls-files", "-z", "--stage"], timeout)
    gitlinks: Set[str] = set()
    if staged is not None and staged.returncode == 0:
        for entry in staged.stdout.split("\0"):
            meta, _, name = entry.partition("\t")
            if name and meta.startswith("160000 "):
                gitlinks.add(name)
    files: Set[str] = set()
    nested: Set[str] = set(gitlinks)
    for entry in listed.stdout.split("\0"):
        if not entry:
            continue
        if entry.endswith("/"):
            nested.add(entry.rstrip("/"))
        elif entry not in gitlinks:
            files.add(entry)
    return RepositoryFiles(files=frozenset(files), nested=tuple(sorted(nested)))


def tracked_files(path: str, timeout: int = 30) -> Optional[frozenset]:
    """The files of the work tree at ``path`` (see :func:`repository_files`),
    relative to it with forward slashes, or None when git could not be
    asked."""
    found = repository_files(path, timeout=timeout)
    return None if found is None else found.files


def ignored_paths(path: str, timeout: int = 30) -> List[str]:
    """The paths of the work tree at ``path`` its ignore rules name, as git
    lists them with ``--directory``: an ignored directory once, with a
    trailing ``/``, and an ignored file by its path. Empty when git cannot
    be asked."""
    result = _git(
        path,
        ["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory"],
        timeout,
    )
    if result is None or result.returncode != 0:
        return []
    return sorted(entry for entry in result.stdout.split("\0") if entry)


def remote_url(path: str, timeout: int = 10) -> str:
    """The origin URL of the repository at ``path``, empty for one without
    an origin or whose git cannot be asked."""
    result = _git(path, ["remote", "get-url", "origin"], timeout)
    if result is None or result.returncode != 0:
        return ""
    return result.stdout.strip()


def common_git_dir(path: str, timeout: int = 10) -> str:
    """The repository the work tree at ``path`` shares its objects with,
    as a real absolute path: a worktree's own git directory is a child of
    the common one, and a plain clone's common directory is its own. Empty
    when git cannot be asked."""
    result = _git(path, ["rev-parse", "--path-format=absolute", "--git-common-dir"], timeout)
    if result is None or result.returncode != 0:
        return ""
    directory = result.stdout.strip()
    return os.path.realpath(directory) if directory else ""


def _is_project_file(name: str) -> bool:
    """Whether a file name is a manifest or lockfile of a project type
    dep-scan discovers per project."""
    from depscan.lib.projects import PROJECT_TYPE_MARKERS

    for markers in PROJECT_TYPE_MARKERS.values():
        for marker in markers:
            if marker.startswith("*") and name.endswith(marker[1:]):
                return True
            if marker == name:
                return True
    return False


def _find_repositories(root: str, workspace: Workspace, found: List[str]) -> None:
    """Search ``root`` for repositories through the directories that are
    no repository, recording what the search does not walk.

    A directory that is a repository is a candidate unit and is not entered
    here. A symbolic link or junction, a dependency tree, a hidden
    directory and a directory deeper than :data:`MAX_DISCOVERY_DEPTH` are
    recorded and not entered. A directory with no repository below it is
    recorded once, as a whole; a project file sitting in a directory the
    search passes through is recorded by its path.
    """

    def search(directory: str, depth: int) -> bool:
        any_repository = False
        try:
            entries = sorted(os.listdir(directory))
        except OSError as e:
            workspace.excluded.append(
                {
                    "path": relative_path(root, directory) or ".",
                    "reason": f"could not be listed ({e.strerror or e}); not walked",
                }
            )
            return False
        for entry in entries:
            path = os.path.join(directory, entry)
            relative = relative_path(root, path) or entry
            if is_link(path):
                if os.path.isdir(path):
                    workspace.excluded.append(
                        {"path": relative, "reason": "a symbolic link; not walked"}
                    )
                continue
            if not os.path.isdir(path):
                if os.path.isfile(path) and _is_project_file(entry):
                    workspace.excluded.append({"path": relative, "reason": _OUTSIDE_FILE})
                continue
            if is_git_repository(path):
                found.append(path)
                any_repository = True
                continue
            if entry in _NEVER_ENTERED:
                workspace.excluded.append(
                    {"path": relative, "reason": "a dependency directory; not walked"}
                )
                continue
            if entry.startswith("."):
                workspace.excluded.append(
                    {"path": relative, "reason": "a hidden directory; not walked"}
                )
                continue
            if depth + 1 >= MAX_DISCOVERY_DEPTH:
                workspace.excluded.append(
                    {
                        "path": relative,
                        "reason": f"deeper than {MAX_DISCOVERY_DEPTH} directory levels below "
                        "the scanned tree; not walked",
                    }
                )
                continue
            mark = len(workspace.excluded)
            if search(path, depth + 1):
                any_repository = True
            else:
                # Nothing below holds a repository: the directory is
                # recorded once, whatever its own subtree recorded.
                del workspace.excluded[mark:]
                workspace.excluded.append({"path": relative, "reason": _NOT_A_REPOSITORY})
        return any_repository

    search(root, 0)


def discover(src_dir: str) -> Optional[Workspace]:
    """The workspace the scanned directory holds, or None.

    None when the scanned directory is a git repository or sits inside a
    work tree (a single-repository scan, scoped to the directory, keeps the
    layout without a unit level), and when it holds no repository at all
    (a plain project tree scans as one unit-less tree). Otherwise every
    repository the search finds, through directories that are no
    repository, becomes a unit, and so does every submodule and nested
    repository below a unit. The first of two clean units that name the
    same repository at the same commit is scanned, the second is recorded
    as its duplicate; a directory or project file outside every unit is
    recorded with the reason nothing there was walked.
    """
    src_dir = os.path.abspath(src_dir)
    if not os.path.isdir(src_dir) or is_git_repository(src_dir) or work_tree_top(src_dir):
        return None
    workspace = Workspace(root=src_dir)
    candidates: List[str] = []
    _find_repositories(src_dir, workspace, candidates)
    # A tree with no repository of its own to run is a plain project tree:
    # it walks as one tree, the way every scan before the workspace model
    # walked it, whatever directories it holds that no repository backs.
    if not candidates:
        return None
    seen: Dict[Tuple[str, str], str] = {}
    names: Set[str] = set()
    queue = sorted(candidates)
    index = 0
    while index < len(queue):
        path = queue[index]
        index += 1
        relative = relative_path(src_dir, path) or os.path.basename(path)
        state = git_state(path) or {}
        remote = remote_url(path)
        commit = str(state.get("commit") or "")
        dirty = bool(state.get("dirty"))
        files = repository_files(path)
        nested: Tuple[str, ...] = files.nested if files is not None else ()
        name = safe_unit_name(relative, path, names)
        repository = Repository(
            name=name,
            path=path,
            remote=remote,
            commit=commit,
            dirty=dirty,
            tracked=files.files if files is not None else None,
            nested=nested,
        )
        # One repository twice: two clean checkouts that share the
        # repository's common git directory (a worktree of a local clone)
        # or that name the same origin at the same commit (two clones) are
        # one checkout scanned twice, and the second is recorded as a
        # duplicate. A checkout at another commit, one with local changes
        # and one with no commit yet are their own checkouts.
        if commit and not dirty:
            origin = remote or os.path.normcase(common_git_dir(path) or path)
            identity = (origin, commit)
            first = seen.get(identity)
            if first is not None:
                workspace.duplicates.append(
                    {
                        "name": repository.name,
                        "path": repository.path,
                        "remote": repository.remote,
                        "commit": repository.commit,
                        "duplicateOf": first,
                        "reason": _DUPLICATE_REASON.format(other=first, commit=commit),
                    }
                )
                continue
            seen[identity] = repository.name
        names.add(repository.name)
        workspace.repositories.append(repository)
        # A submodule or nested repository is a unit of its own; one that
        # is not checked out holds nothing to walk.
        for child in nested:
            child_path = os.path.join(path, *child.split("/"))
            if (
                os.path.isdir(child_path)
                and not is_link(child_path)
                and is_git_repository(child_path)
            ):
                queue.append(child_path)
            else:
                workspace.excluded.append(
                    {
                        "path": relative_path(src_dir, child_path) or child,
                        "reason": "a submodule that is not checked out; nothing to walk",
                    }
                )
    workspace.repositories.sort(key=lambda repository: repository.name)
    return workspace


def unit_of(workspace: Optional[Workspace], path: str) -> Optional[Repository]:
    """The unit a directory below the scanned tree belongs to, or None.

    The directory itself is a unit when it is one; a project below a unit
    answers with that unit, and with the innermost one when units nest (a
    submodule below the repository that holds it)."""
    if workspace is None:
        return None
    best: Optional[Repository] = None
    target = os.path.normcase(os.path.abspath(path))
    for repository in workspace.repositories:
        if target == os.path.normcase(repository.path) or relative_path(repository.path, path):
            if best is None or len(repository.path) > len(best.path):
                best = repository
    return best


def relative_path(root: str, path: str) -> Optional[str]:
    """``path`` below ``root`` with forward slashes, or None when it is not
    below it. Comparison ignores case where the filesystem does."""
    try:
        relative = os.path.relpath(os.path.abspath(path), os.path.abspath(root))
    except ValueError:  # another drive on Windows
        return None
    if relative == os.curdir or relative.split(os.sep)[0] == os.pardir:
        return None
    return relative.replace(os.sep, "/")


def tracked_directories(tracked: frozenset) -> Set[str]:
    """Every directory a tracked file sits below, itself included, as
    forward-slash relative paths; the repository root is the empty string.
    A directory outside this set holds no tracked file, so the walk never
    enters it. Computed once per unit and asked for every directory of the
    walk."""
    directories = {""}
    for file_path in tracked:
        parts = file_path.split("/")
        for index in range(1, len(parts)):
            directories.add("/".join(parts[:index]))
    return directories


def is_tracked_file(tracked: Optional[frozenset], relative: str) -> bool:
    """Whether the relative path names a file the tracked set holds, or
    names a directory when ``tracked`` is None (the tracked set is
    unknown), so the walk behaves as it does for a tree that is no
    repository."""
    return tracked is None or relative in tracked


def directory_has_tracked(directory_set: Set[str], relative: str) -> bool:
    """Whether a directory holds at least one tracked file, by the
    directory set :func:`tracked_directories` computed. The repository root
    counts as holding the repository."""
    return relative in directory_set


#: The pytest configuration files, in pytest's own order, each with the
#: section that holds its options; ``None`` marks pytest.ini, which pytest
#: takes even with no ``[pytest]`` section.
_PYTEST_CONFIGS = (
    ("pytest.ini", "pytest"),
    ("pyproject.toml", "tool.pytest.ini_options"),
    ("tox.ini", "pytest"),
    ("setup.cfg", "tool:pytest"),
)


def _ini_testpaths(path: str, section: str) -> Optional[List[str]]:
    """The ``testpaths`` of an ini-style file's section: None when the file
    has no such section, an empty list when the section sets none."""
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            parser.read_file(handle)
    except (OSError, configparser.Error):
        return None
    if not parser.has_section(section):
        return None
    value = parser.get(section, "testpaths", fallback="")
    try:
        return shlex.split(value)
    except ValueError:
        return value.split()


def _toml_testpaths(path: str, section: str) -> Optional[List[str]]:
    try:
        with open(path, "rb") as handle:
            document = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError):
        return None
    node = document
    for key in section.split("."):
        if not isinstance(node, dict) or key not in node:
            return None
        node = node[key]
    if not isinstance(node, dict):
        return None
    value = node.get("testpaths")
    if isinstance(value, str):
        return value.split()
    if isinstance(value, list):
        return [str(item) for item in value if isinstance(item, str)]
    return []


def pytest_test_paths(repo_root: str) -> List[str]:
    """The ``testpaths`` entries of the repository's pytest configuration,
    as the configured spellings, empty when none.

    pytest takes the first configuration file it finds, in this order:
    ``pytest.ini`` (even with no ``[pytest]`` section), ``pyproject.toml``
    with a ``[tool.pytest.ini_options]`` table, ``tox.ini`` with a
    ``[pytest]`` section, ``setup.cfg`` with a ``[tool:pytest]`` section.
    The first file that qualifies answers for the repository, whether it
    sets ``testpaths`` or not. Values are read the way pytest reads them: a
    TOML list, or the whitespace-separated words of an ini value spread
    over any number of lines.
    """
    for name, section in _PYTEST_CONFIGS:
        path = os.path.join(repo_root, name)
        if not os.path.isfile(path):
            continue
        if name.endswith(".toml"):
            found = _toml_testpaths(path, section)
        else:
            found = _ini_testpaths(path, section)
            if found is None and name == "pytest.ini":
                return []
        if found is not None:
            return [entry for entry in found if entry]
    return []


def _holds_project_file(directory: str) -> bool:
    try:
        names = os.listdir(directory)
    except OSError:
        return False
    return any(_is_project_file(name) for name in names)


def fixture_test_paths(repo_root: str) -> Tuple[str, ...]:
    """The ``testpaths`` entries that mark fixtures, as normalised relative
    paths (globs kept).

    An entry never marks fixtures when it names the repository root (``.``
    or empty), climbs out of the repository, or names a directory that
    holds a project manifest or lockfile at its top: such a directory is a
    project the scan runs, not a fixture tree, the way ``testpaths =
    ["src", "tests"]`` names a project's own source for its doctests.
    """
    kept: List[str] = []
    for entry in pytest_test_paths(repo_root):
        parts = [part for part in entry.replace("\\", "/").split("/") if part and part != "."]
        if not parts or ".." in parts or os.path.isabs(entry):
            continue
        if not any(char in "*?[" for char in entry) and _holds_project_file(
            os.path.join(repo_root, *parts)
        ):
            continue
        kept.append("/".join(parts))
    return tuple(kept)


def is_fixture_path(repo_root: str, relative: str, test_paths: Tuple[str, ...] = ()) -> bool:
    """Whether a project at ``relative`` below the repository is one of its
    fixtures: a path segment names a fixture directory, a segment ends in
    ``-repotest``, or the project sits below (or at) a directory one of the
    ``test_paths`` (from :func:`fixture_test_paths`) names, globs
    matched one segment at a time."""
    parts = [part for part in relative.replace(os.sep, "/").split("/") if part]
    if not parts:
        return False
    for part in parts:
        if part in FIXTURE_DIR_NAMES or part.endswith(FIXTURE_DIR_SUFFIX):
            return True
    for configured in test_paths:
        configured_parts = [part for part in configured.replace(os.sep, "/").split("/") if part]
        if not configured_parts or len(configured_parts) > len(parts):
            continue
        if all(
            fnmatch.fnmatchcase(part, pattern) for part, pattern in zip(parts, configured_parts)
        ):
            return True
    return False


def directory_is_fixture(path: str) -> bool:
    """Whether a directory name marks fixtures, without a repository:
    a fixture directory name or a ``-repotest`` suffix."""
    return path in FIXTURE_DIR_NAMES or path.endswith(FIXTURE_DIR_SUFFIX)


__all__ = [
    "FIXTURE_DIR_NAMES",
    "FIXTURE_DIR_SUFFIX",
    "Repository",
    "RepositoryFiles",
    "Workspace",
    "common_git_dir",
    "directory_has_tracked",
    "directory_is_fixture",
    "discover",
    "fixture_test_paths",
    "ignored_paths",
    "is_fixture_path",
    "is_git_repository",
    "is_link",
    "is_tracked_file",
    "pytest_test_paths",
    "relative_path",
    "repository_files",
    "safe_unit_name",
    "tracked_directories",
    "tracked_files",
    "unit_of",
    "work_tree_top",
]
