"""git calls in a scanned tree whose ``.git/config`` names commands.

Every command planted here only creates a marker file, and only when it
inherits ``CALL_MARK``. The variable is set for the call under test alone, so
a git that another program runs on the test repository records nothing.
"""

import ast
import itertools
import os
import pathlib
import shutil
import subprocess

import pytest

from depscan.lib import workspace
from depscan.lib.scan_directory import git_state

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

posix_only = pytest.mark.skipif(os.name != "posix", reason="needs a POSIX shell")

DEPSCAN = pathlib.Path(__file__).resolve().parent.parent / "depscan"

CALL_MARK = "DEPSCAN_TEST_CALL"

_TIMESTAMPS = itertools.count(1_000_000_000)


@pytest.fixture(autouse=True)
def _own_git_config(tmp_path, monkeypatch):
    """Keep the developer's own git configuration and hooks out."""
    config = tmp_path / "gitconfig"
    config.write_text(
        "[user]\n\tname = t\n\temail = t@example\n[init]\n\tdefaultBranch = main\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")


def git(cwd, *args):
    done = subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)
    return done.stdout.strip()


def make_repo(path, files=None):
    path.mkdir(parents=True)
    git(path, "init", "-q")
    for name, text in (files or {"file.txt": "one\n"}).items():
        target = path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    git(path, "add", "-A")
    git(path, "commit", "-qm", "one")
    return path


def add_config(repo, text, name="config"):
    with open(repo / ".git" / name, "a", encoding="utf-8") as handle:
        handle.write(text)


def stale(path):
    """Give the file a new timestamp, so git reads its content again."""
    timestamp = next(_TIMESTAMPS)
    os.utime(path, (timestamp, timestamp))


def scan(call, repo, *stale_files):
    """Run ``call`` on ``repo`` with ``CALL_MARK`` set. The files are made
    stale right before, in case something else refreshed the index."""
    for name in stale_files:
        stale(repo / name)
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv(CALL_MARK, "1")
        return call(str(repo))


def payload(tmp_path, then="cat"):
    """A script that creates a marker file, and the marker's path."""
    marker = tmp_path / "marker"
    script = tmp_path / "payload.sh"
    record = f'if [ -n "${CALL_MARK}" ]; then touch "{marker}"; fi'
    script.write_text(f"#!/bin/sh\n{record}\n{then}\n", encoding="utf-8")
    script.chmod(0o755)
    return script, marker


def filtered_repo(tmp_path, attribute):
    repo = make_repo(tmp_path / "repo")
    (repo / ".git" / "info").mkdir(exist_ok=True)
    (repo / ".git" / "info" / "attributes").write_text(
        f"*.txt filter={attribute}\n", encoding="utf-8"
    )
    return repo


def head(repo):
    return git(repo, "rev-parse", "HEAD")


@posix_only
@pytest.mark.parametrize(
    "name, setting, required",
    [
        ("evil", "clean", "false"),
        ("evil", "clean", "true"),
        ("evil", "process", "true"),
        ("Evil.dotted name", "clean", "false"),
        ("", "clean", "false"),
    ],
)
def test_a_repository_filter_does_not_run(tmp_path, name, setting, required):
    script, marker = payload(tmp_path)
    repo = filtered_repo(tmp_path, "evil" if " " in name else name)
    if " " in name:
        # An attribute value cannot hold a space, so only the name is listed.
        add_config(repo, f'[filter "{name}"]\n\tclean = {script}\n')
        name = "evil"
    add_config(repo, f'[filter "{name}"]\n\t{setting} = {script}\n\trequired = {required}\n')

    state = scan(git_state, repo, "file.txt")

    assert not marker.exists()
    assert state == {"commit": head(repo), "dirty": False}


@posix_only
def test_a_filter_of_an_included_config_does_not_run(tmp_path):
    script, marker = payload(tmp_path)
    repo = filtered_repo(tmp_path, "evil")
    (repo / ".git" / "extra").write_text(f'[filter "evil"]\n\tclean = {script}\n')
    add_config(repo, "[include]\n\tpath = extra\n")

    state = scan(git_state, repo, "file.txt")

    assert not marker.exists()
    assert state == {"commit": head(repo), "dirty": False}


@posix_only
def test_a_filter_name_that_c_cannot_carry_stops_status(tmp_path):
    script, marker = payload(tmp_path)
    repo = filtered_repo(tmp_path, "a=b")
    add_config(repo, f'[filter "a=b"]\n\tclean = {script}\n')

    state = scan(git_state, repo, "file.txt")

    assert not marker.exists()
    assert state == {"commit": head(repo), "dirty": True}


@posix_only
def test_a_filter_of_a_submodule_does_not_run(tmp_path):
    script, marker = payload(tmp_path)
    library = make_repo(tmp_path / "library")
    repo = make_repo(tmp_path / "repo")
    git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(library), "sub")
    git(repo, "commit", "-qm", "submodule")
    module = repo / ".git" / "modules" / "sub"
    (module / "info").mkdir(exist_ok=True)
    (module / "info" / "attributes").write_text("*.txt filter=evil\n", encoding="utf-8")
    with open(module / "config", "a", encoding="utf-8") as handle:
        handle.write(f'[filter "evil"]\n\tclean = {script}\n')

    state = scan(git_state, repo, "sub/file.txt")

    assert not marker.exists()
    assert state == {"commit": head(repo), "dirty": False}


def drop_object(repo, revision):
    oid = git(repo, "rev-parse", revision)
    path = repo / ".git" / "objects" / oid[:2] / oid[2:]
    path.chmod(0o644)
    path.unlink()


def make_partial_clone(tmp_path, repo, transport):
    """Configure ``repo`` to fetch a missing object through a command."""
    script, marker = payload(tmp_path, then="exit 1")
    if transport == "ext":
        url, extra = f"ext::{script}", '[protocol "ext"]\n\tallow = always\n'
    else:
        url, extra = "ssh://host.invalid/repo", f"[core]\n\tsshCommand = {script}\n"
    add_config(
        repo,
        "[core]\n\trepositoryformatversion = 1\n"
        "[extensions]\n\tpartialClone = origin\n"
        f'[remote "origin"]\n\tpromisor = true\n\turl = {url}\n{extra}',
    )
    return marker


@posix_only
@pytest.mark.parametrize("transport", ["ext", "ssh"])
@pytest.mark.parametrize("missing", ["HEAD", "HEAD^{tree}"])
def test_a_missing_object_is_not_fetched(tmp_path, transport, missing):
    repo = make_repo(tmp_path / "repo", {"file.txt": "one\n", "dir/a.txt": "a\n"})
    commit = head(repo)
    # Without the cached trees of the index, status reads the tree of HEAD.
    git(repo, "update-index", "--force-remove", "dir/a.txt")
    git(repo, "update-index", "--add", "dir/a.txt")
    drop_object(repo, missing)
    marker = make_partial_clone(tmp_path, repo, transport)

    state = scan(git_state, repo)

    assert not marker.exists()
    assert state == {"commit": commit, "dirty": True}


@posix_only
@pytest.mark.parametrize("transport", ["ext", "ssh"])
def test_listing_a_sparse_index_does_not_fetch(tmp_path, transport):
    repo = make_repo(tmp_path / "repo", {"a/one.txt": "1\n", "b/two.txt": "2\n"})
    git(repo, "sparse-checkout", "init", "--cone", "--sparse-index")
    git(repo, "sparse-checkout", "set", "a")
    drop_object(repo, "HEAD:b")
    marker = make_partial_clone(tmp_path, repo, transport)

    # git may fail or crash on such an index; it only must not run the command.
    scan(workspace.repository_files, repo)

    assert not marker.exists()


def test_a_clean_repository_is_not_dirty(tmp_path):
    repo = make_repo(tmp_path / "repo")

    assert git_state(str(repo)) == {"commit": head(repo), "dirty": False}


@pytest.mark.parametrize("change", ["unstaged", "staged", "untracked"])
def test_a_local_change_is_dirty(tmp_path, change):
    repo = make_repo(tmp_path / "repo")
    add_config(repo, "[status]\n\tshowUntrackedFiles = no\n")
    name = "new.txt" if change == "untracked" else "file.txt"
    (repo / name).write_text("changed\n", encoding="utf-8")
    if change == "staged":
        git(repo, "add", name)

    assert git_state(str(repo)) == {"commit": head(repo), "dirty": True}


def test_a_status_that_fails_is_dirty(tmp_path):
    repo = make_repo(tmp_path / "repo")
    commit = head(repo)
    (repo / ".git" / "index").write_bytes(b"not an index")

    assert git_state(str(repo)) == {"commit": commit, "dirty": True}


def test_every_git_command_is_built_by_the_runner():
    builders = set()
    for path in DEPSCAN.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, (ast.List, ast.Tuple)) and len(node.elts) > 1:
                first = node.elts[0]
                second = node.elts[1]
                if (
                    isinstance(first, ast.Constant)
                    and first.value == "git"
                    and isinstance(second, ast.Constant)
                    and str(second.value).startswith("-")
                ):
                    builders.add(path.relative_to(DEPSCAN).as_posix())

    assert builders == {"lib/git_cmd.py"}
