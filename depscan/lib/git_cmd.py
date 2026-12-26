"""Run git inside a tree that dep-scan does not trust.

A scanned tree may arrive as a tarball or a copied checkout, so its
``.git/config`` belongs to whoever made it, and git runs commands that file
names. Every git call dep-scan makes in such a tree goes through
:func:`run_git`, which turns off the file system monitor, the optional index
writes, the lazy fetch of missing objects and every transport.

That does not cover content filters: ``git status`` runs a filter's
``clean`` or ``process`` command to compare a file, so a caller of ``status``
also passes the options of :func:`filter_overrides`.

The user's own global and system configuration stays in place, because
settings such as ``safe.directory`` matter inside containers.
"""

import os
import subprocess
from typing import List, Optional

from xbom_lib.process import build_command, tool_env

#: The environment settings of every git call. ``GIT_NO_LAZY_FETCH`` stops a
#: partial clone from fetching a missing object, and ``GIT_ALLOW_PROTOCOL``
#: refuses every transport, also with a git that ignores the first setting.
_GIT_ENV = {
    "GIT_NO_LAZY_FETCH": "1",
    "GIT_ALLOW_PROTOCOL": "none",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_OPTIONAL_LOCKS": "0",
}


def run_git(path: str, args: List[str], timeout: int) -> Optional[subprocess.CompletedProcess]:
    """Run ``git <args>`` on the directory ``path``.

    Returns the completed process, whatever its exit code, or None when git
    could not be started or did not finish within ``timeout`` seconds. The
    directory is passed with ``-C`` and is never the working directory of the
    new process, so Windows does not look for git inside it.
    """
    argv = ["git", "-c", "core.fsmonitor=false", "--no-optional-locks", "-C", path, *args]
    try:
        return subprocess.run(
            build_command(argv),
            env=tool_env({**os.environ, **_GIT_ENV}),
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


def filter_overrides(path: str, timeout: int) -> Optional[List[str]]:
    """The ``-c`` options that switch off every content filter git would see
    in ``path``.

    The filter names come from all configuration scopes and included files.
    Global filters are switched off too, because a filter such as git-lfs
    runs further commands that the repository's configuration names. Returns
    None when the names cannot be listed, or when one of them cannot be
    written as a ``-c`` option; ``git status`` must not run then.
    """
    listed = run_git(
        path, ["config", "--null", "--name-only", "--get-regexp", r"^filter\."], timeout
    )
    # git config exits with 1 when no key matches.
    if listed is None or listed.returncode not in (0, 1):
        return None
    names = set()
    for key in listed.stdout.split("\0"):
        section, _, rest = key.partition(".")
        name, dot, _ = rest.rpartition(".")
        if section == "filter" and dot:
            names.add(name)
    options: List[str] = []
    for name in sorted(names):
        if "=" in name or "\n" in name:
            return None
        for setting in ("clean=", "process=", "required=false"):
            options += ["-c", f"filter.{name}.{setting}"]
    return options
