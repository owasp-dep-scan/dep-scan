"""The units of a scanned tree that is not itself one repository.

A developer's workspace holds separate git repositories (clones and
worktrees, a worktree marked by its ``.git`` file), scratch and output
directories that are no repository at all, and inside the repositories the
fixture projects the tests carry. None of that is one project tree: a scan
of a directory whose children include git repositories treats each child
repository as its own scan unit, and never walks a directory that holds no
tracked file.

Two units of the same repository at the same commit are one checkout twice:
the second is recorded as a duplicate of the first and not scanned again.
Units at different commits are different checkouts, and both are scanned.

What this module never decides is what a project is: the per-type project
roots below a unit are :mod:`depscan.lib.projects`' business, which asks
this module for the unit list and the tracked files of each unit.
"""

import os
import subprocess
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

#: The reason recorded for a directory of the scanned tree that holds no
#: git repository, so nothing inside it is walked.
_NOT_A_REPOSITORY = "not a git repository; its files are not walked"

#: The reason recorded for a unit that repeats a repository the scan already
#: holds, at the same commit.
_DUPLICATE_REASON = (
    "the same repository as {other} at the same commit {commit}; not scanned again"
)


@dataclass(frozen=True)
class Repository:
    """One git repository of the scanned tree: a scan unit.

    ``name`` is the unit name, a single directory name safe to use as one
    path segment of the scan directory's layout. ``path`` is the absolute
    directory. ``remote`` is the repository's origin URL, empty when it has
    none. ``commit`` is the checked out ``HEAD``. ``tracked`` holds the
    repository's tracked file paths, relative to the repository with
    forward slashes, and is None when git could not be asked (git missing,
    a damaged repository): the scan then walks the tree as it stands, the
    way it walks a tree that is no repository.
    """

    name: str
    path: str
    remote: str = ""
    commit: str = ""
    dirty: bool = False
    tracked: Optional[frozenset] = None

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
    child directory of the scanned tree that is no git repository, with the
    reason nothing inside it was walked.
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


def safe_unit_name(name: str, path: str) -> str:
    """A directory name usable as one layout path segment, or a fallback
    built from the path's hash when the name is not.

    The rule is the one a project token is checked with: no ``.``, ``..``,
    separator or NUL character in the value. Two units with the same name
    cannot arise from one directory's children, so the fallback only ever
    fires for a name that is not a usable segment; the hash keeps it stable
    and unique to the directory.
    """
    import hashlib

    value = str(name or "")
    if value in (".", "..") or "/" in value or "\\" in value or "\0" in value or not value:
        digest = hashlib.sha256(os.path.abspath(path).replace(os.sep, "/").encode()).hexdigest()[:8]
        return f"unit-{digest}"
    return value


def is_git_repository(path: str) -> bool:
    """Whether ``path`` is a git work tree: it holds a ``.git`` directory
    (a repository clone) or a ``.git`` file (a worktree of another)."""
    return os.path.exists(os.path.join(path, ".git"))


def tracked_files(path: str, timeout: int = 30) -> Optional[frozenset]:
    """The tracked file paths of the work tree at ``path``, relative to it
    with forward slashes, or None when git could not be asked.

    One ``git ls-files`` run per repository answers both questions the walk
    has: a path .gitignore ignores is not tracked, and a directory with no
    tracked file below it holds nothing the scan reads. The two invocations
    carry ``-c core.fsmonitor=false`` and ``--no-optional-locks`` so a
    scanned repository's own configuration can neither start a monitor
    process nor take index locks while the scan reads it.
    """
    argv = ["git", "-c", "core.fsmonitor=false", "--no-optional-locks", "-C", path]
    try:
        result = subprocess.run(
            [*argv, "ls-files", "-z"],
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
    if result.returncode != 0:
        return None
    return frozenset(line for line in result.stdout.split("\0") if line)


def remote_url(path: str, timeout: int = 10) -> str:
    """The origin URL of the repository at ``path``, empty for one without
    an origin or whose git cannot be asked."""
    try:
        result = subprocess.run(
            [
                "git",
                "-c",
                "core.fsmonitor=false",
                "--no-optional-locks",
                "-C",
                path,
                "remote",
                "get-url",
                "origin",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if result.returncode != 0:
        return ""
    return result.stdout.strip()


def common_git_dir(path: str, timeout: int = 10) -> str:
    """The repository the work tree at ``path`` shares its objects with,
    as a real absolute path: a worktree's own git directory is a child of
    the common one, and a plain clone's common directory is its own. Empty
    when git cannot be asked."""
    try:
        result = subprocess.run(
            [
                "git",
                "-c",
                "core.fsmonitor=false",
                "--no-optional-locks",
                "-C",
                path,
                "rev-parse",
                "--path-format=absolute",
                "--git-common-dir",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if result.returncode != 0:
        return ""
    directory = result.stdout.strip()
    return os.path.realpath(directory) if directory else ""


def discover(src_dir: str) -> Optional[Workspace]:
    """The workspace the scanned directory holds, or None.

    None when the scanned directory is itself a git repository (a
    single-repository scan keeps the layout without a unit level) or holds
    no repository at all (a plain project tree scans as one unit-less
    tree). Otherwise every child directory that is a repository becomes a
    unit: the first of two units that name the same repository at the same
    commit is scanned, the second is recorded as its duplicate, and a child
    directory that is no repository is recorded with the reason nothing
    inside it was walked.
    """
    src_dir = os.path.abspath(src_dir)
    if not os.path.isdir(src_dir) or is_git_repository(src_dir):
        return None
    workspace = Workspace(root=src_dir)
    seen: Dict[Tuple[str, str], str] = {}
    for entry in sorted(os.listdir(src_dir)):
        path = os.path.join(src_dir, entry)
        if not os.path.isdir(path):
            continue
        if os.path.islink(path):
            workspace.excluded.append(
                {"path": entry, "reason": "a symbolic link; not walked"}
            )
            continue
        if not is_git_repository(path):
            workspace.excluded.append({"path": entry, "reason": _NOT_A_REPOSITORY})
            continue
        state = git_state(path) or {}
        remote = remote_url(path)
        commit = str(state.get("commit") or "")
        repository = Repository(
            name=safe_unit_name(entry, path),
            path=path,
            remote=remote,
            commit=commit,
            dirty=bool(state.get("dirty")),
            tracked=tracked_files(path),
        )
        # One repository twice: two checkouts that share the repository's
        # common git directory (a worktree of a local clone) or that name
        # the same origin at the same commit (two clones) are one checkout
        # scanned twice, and the second is recorded as a duplicate. A
        # checkout at another commit is another checkout, whatever it
        # shares.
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
                    "reason": _DUPLICATE_REASON.format(other=first, commit=commit or "unknown"),
                }
            )
            continue
        seen[identity] = repository.name
        workspace.repositories.append(repository)
    # A tree with no repository of its own to run is a plain project tree:
    # it walks as one tree, the way every scan before the workspace model
    # walked it, whatever directories it holds that no repository backs.
    if not workspace.repositories:
        return None
    return workspace


def unit_of(workspace: Optional[Workspace], path: str) -> Optional[Repository]:
    """The unit a directory below the scanned tree belongs to, or None.

    The directory itself is a unit when it is one; a project below a unit
    answers with that unit."""
    if workspace is None:
        return None
    for repository in workspace.repositories:
        if os.path.normcase(os.path.abspath(path)) == os.path.normcase(repository.path):
            return repository
        relative = relative_path(repository.path, path)
        if relative:
            return repository
    return None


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


def pytest_test_paths(repo_root: str) -> List[str]:
    """The ``testpaths`` entries of the repository's pytest configuration,
    as the configured spellings, empty when none.

    The files pytest itself reads, in its own order of precedence:
    ``pyproject.toml`` under ``[tool.pytest.ini_options]``, then
    ``pytest.ini``, then ``tox.ini`` under ``[pytest]``; the first file
    that sets ``testpaths`` answers for the repository, as pytest takes the
    first configuration file it finds. Paths are read as the project names
    them, relative to the repository root.
    """
    import re

    chosen: List[str] = []
    for name, section_header in (
        ("pyproject.toml", r"^\[tool\.pytest\.ini_options\]"),
        ("pytest.ini", r"^\[pytest\]"),
        ("tox.ini", r"^\[pytest\]"),
    ):
        path = os.path.join(repo_root, name)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError:
            continue
        section = re.search(section_header + r"(.*?)(?=^\[|\Z)", text, re.MULTILINE | re.DOTALL)
        if not section:
            continue
        match = re.search(r"^testpaths\s*=\s*(.+?)(?=^\w|\Z)", section.group(1), re.MULTILINE | re.DOTALL)
        if not match:
            continue
        chosen = re.findall(r"['\"]([^'\"]+)['\"]", match.group(1))
        if chosen:
            break
    return chosen


def is_fixture_path(repo_root: str, relative: str, test_paths: Tuple[str, ...] = ()) -> bool:
    """Whether a project at ``relative`` below the repository is one of its
    fixtures: a path segment names a fixture directory, a segment ends in
    ``-repotest``, or the project sits below a directory the repository's
    pytest configuration names in ``testpaths``."""
    parts = [part for part in relative.replace(os.sep, "/").split("/") if part]
    if not parts:
        return False
    for part in parts:
        if part in FIXTURE_DIR_NAMES or part.endswith(FIXTURE_DIR_SUFFIX):
            return True
    for configured in test_paths:
        configured_parts = [part for part in configured.replace(os.sep, "/").split("/") if part]
        if parts[: len(configured_parts)] == configured_parts:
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
    "Workspace",
    "common_git_dir",
    "directory_has_tracked",
    "directory_is_fixture",
    "discover",
    "is_fixture_path",
    "is_git_repository",
    "is_tracked_file",
    "pytest_test_paths",
    "relative_path",
    "tracked_directories",
    "tracked_files",
    "unit_of",
]
