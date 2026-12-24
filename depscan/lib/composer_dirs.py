"""Composer libraries kept in a folder that is not named ``vendor``.

Composer's ``config.vendor-dir`` can name any folder. cdxgen, atom and the
walks of dep-scan keep dependencies apart from the application by the folder
name ``vendor``, so a library under any other name reads as application code:
an unused library gets reach from its own files, the application's calls are
not credited to a used one, and each library becomes a project of its own.
This module names what Composer installed there, so a scan can leave exactly
that out. Application code kept beside the libraries stays in the analysis.

Everything read here comes from the scanned tree and is untrusted. A value
that is unreadable, malformed or points outside the tree names nothing.
"""

import json
import os
import re
from typing import Any, Iterable, List, Optional, Sequence, Set

from depscan.lib.exclusions import ExclusionSet, walk_kept
from depscan.lib.logger import LOG
from xbom_lib.events import clean_line

_MAX_MANIFEST_BYTES = 5 * 1024 * 1024
_MAX_PACKAGE_LIST_BYTES = 50 * 1024 * 1024

#: The most libraries one project may name, and how much of the command line
#: and of one environment variable all of them may take. Linux refuses to
#: start a program with a variable over 128 KiB, and Windows one with a command
#: line over 32 KiB. Projects stay far below both.
_MAX_LIBRARIES = 5000
_MAX_ARGUMENT_BYTES = 24 * 1024 if os.name == "nt" else 96 * 1024
#: What ``--exclude`` and the brackets of a pattern add to a path.
_ARGUMENT_OVERHEAD = 20

_PACKAGE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*")


def library_paths(
    src_dir: str, exclusions: ExclusionSet, skip_dirs: Iterable[str] = ()
) -> List[str]:
    """The directories and files below ``src_dir`` that hold the libraries of
    a ``composer.json`` whose ``vendor-dir`` no walk skips by name.

    ``skip_dirs`` are the directory names every walk already skips; a
    library folder with such a name in its path needs nothing more. Each
    such folder is named on the log once per call. Libraries that would not
    fit on cdxgen's command line are not left out, and the log says so.
    """
    root = os.path.abspath(src_dir)
    skip = set(skip_dirs)
    found: Set[str] = set()
    room = _MAX_ARGUMENT_BYTES
    for directory, _dirs, files, _pruned in walk_kept(root, exclusions, skip):
        if "composer.json" not in files or _under_any(directory, found):
            continue
        manifest = _read_json(os.path.join(directory, "composer.json"), _MAX_MANIFEST_BYTES)
        folder = _library_folder(manifest, directory, root, skip)
        if not folder:
            continue
        paths = _left_out(manifest, directory, folder, root)
        size = sum(
            len(os.fsencode(_posix(path, root))) + _ARGUMENT_OVERHEAD for path in paths or []
        )
        if paths is None or size > room:
            LOG.warning(
                "%s names too many libraries in %s to leave out: they are analysed as "
                "application code, so reach can be overstated.",
                _shown(os.path.join(directory, "composer.json"), root),
                _shown(folder, root),
            )
        elif paths:
            room -= size
            found.update(paths)
            LOG.info(
                "Composer's library folder for %s is %s: its libraries are left out of the "
                "code analysis and stay in the BOM.",
                _shown(os.path.join(directory, "composer.json"), root),
                _shown(folder, root),
            )
    return sorted(path for path in found if not _under_any(os.path.dirname(path), found))


def is_installed(project: str, root: str, name: str) -> bool:
    """Whether the package ``name`` of the ``composer.json`` in ``project`` is
    installed inside the scanned tree ``root``, in ``vendor`` or in the
    configured ``vendor-dir``."""
    manifest = _read_json(os.path.join(project, "composer.json"), _MAX_MANIFEST_BYTES)
    config = manifest.get("config") if isinstance(manifest, dict) else None
    configured = config.get("vendor-dir") if isinstance(config, dict) else None
    folder = _inside(project, configured) or os.path.join(project, "vendor")
    path = _named_path(folder, name)
    return (
        bool(path)
        and _within(os.path.realpath(path), os.path.realpath(root))
        and (os.path.isdir(path))
    )


def relative_libraries(run_root: str, paths: Iterable[str]) -> List[str]:
    """The ``paths`` below ``run_root``, as forward-slash paths relative to it."""
    run_root = os.path.abspath(run_root)
    return [_posix(path, run_root) for path in paths if _below(path, run_root)]


def cdxgen_patterns(relatives: Iterable[str]) -> List[str]:
    """One ``--exclude`` pattern for each relative library path.

    cdxgen also tells atom to skip every directory that carries the name of
    a literal segment of a pattern, so ``lib/symfony/mailer/**`` would drop an
    application folder called ``mailer``. A bracket expression in every
    segment keeps the pattern exact; atom gets the paths themselves.
    """
    patterns = []
    for relative in relatives:
        pattern = "/".join(_bracketed(segment) for segment in relative.split("/"))
        # A name ending in .php is Composer's autoload.php or a package
        # directory, which Composer allows to be called that: name both.
        if relative.endswith(".php"):
            patterns.append(pattern)
        patterns.append(f"{pattern}/**")
    return patterns


def _bracketed(segment: str) -> str:
    """``segment`` as a glob that matches only itself and holds a bracket."""
    if re.search(r"[*?\[\]{}!]", segment):
        return re.sub(r"([*?\[\]{}])", r"[\1]", segment)
    for index, char in enumerate(segment):
        if char.isalnum():
            return f"{segment[:index]}[{char}]{segment[index + 1 :]}"
    return segment


def _read_json(path: str, limit: int) -> Any:
    """The parsed file, or None for anything but a readable JSON file of at
    most ``limit`` bytes."""
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > limit:
            return None
        with open(path, encoding="utf-8-sig") as fp:
            return json.load(fp)
    except (OSError, ValueError, RecursionError):
        return None


def _inside(base: str, value: Any) -> str:
    """``value``, a relative path written in a Composer file, joined to
    ``base``; empty for anything else, absolute and home paths included."""
    if not isinstance(value, str):
        return ""
    text = value.strip().replace("\\", "/")
    if not text or text.startswith(("/", "~")) or "$" in text or "\0" in text:
        return ""
    if re.match(r"[A-Za-z]:", text):
        return ""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        # JSON can spell half a surrogate pair. Windows would accept it in a
        # file name, but no tool the name is passed to could read it.
        return ""
    return os.path.normpath(os.path.join(base, text))


def _within(path: str, parent: str) -> bool:
    """Whether ``path`` is ``parent`` or sits below it."""
    return path == parent or _below(path, parent)


def _below(path: str, parent: str) -> bool:
    return path.startswith(parent.rstrip(os.sep) + os.sep)


def _under_any(path: str, parents: Set[str]) -> bool:
    """Whether ``path`` is one of ``parents`` or sits below one."""
    while path not in parents:
        above = os.path.dirname(path)
        if above == path:
            return False
        path = above
    return True


def _shown(path: str, root: str) -> str:
    """``path`` relative to ``root``, safe to print on a terminal."""
    return clean_line(_posix(path, root))


def _posix(path: str, root: str) -> str:
    return os.path.relpath(path, root).replace(os.sep, "/")


def _library_folder(manifest: Any, project: str, root: str, skip: Set[str]) -> str:
    """The configured ``vendor-dir`` of one manifest as a path inside the
    scanned tree, when no walk skips it already."""
    config = manifest.get("config") if isinstance(manifest, dict) else None
    folder = _inside(project, config.get("vendor-dir") if isinstance(config, dict) else None)
    if not folder or not _within(folder, root):
        return ""
    if not _within(os.path.realpath(folder), os.path.realpath(root)):
        return ""
    if skip.intersection(_posix(folder, root).split("/")):
        return ""
    return folder


def _autoload_roots(manifest: dict, project: str) -> List[str]:
    """The paths the project's own ``autoload`` and ``autoload-dev`` name."""
    values: List[Any] = []
    for key in ("autoload", "autoload-dev"):
        section = manifest.get(key)
        if not isinstance(section, dict):
            continue
        for kind, entries in section.items():
            if kind in ("psr-4", "psr-0") and isinstance(entries, dict):
                entries = list(entries.values())
            if not isinstance(entries, list):
                continue
            for entry in entries:
                values.extend(entry if isinstance(entry, list) else [entry])
    # An empty psr-4 path is the project directory.
    return [path for path in (_inside(project, value or ".") for value in values) if path]


def _installed_paths(folder: str) -> List[str]:
    """Where ``installed.json`` says each package is, inside ``folder``."""
    state = os.path.join(folder, "composer")
    document = _read_json(os.path.join(state, "installed.json"), _MAX_PACKAGE_LIST_BYTES)
    # Composer 1 writes a bare list and installs every package by its name.
    packages = document.get("packages") if isinstance(document, dict) else document
    paths = []
    for package in packages if isinstance(packages, list) else []:
        if not isinstance(package, dict):
            continue
        if "install-path" in package:
            path = _inside(state, package["install-path"])
        else:
            path = _named_path(folder, package.get("name"))
        # An installer plugin can put a package elsewhere in the project,
        # where the default layout analyses it as application code too.
        # Only what is there needs leaving out, and the list can name anything.
        if path and _below(path, folder) and os.path.exists(path):
            paths.append(path)
            if len(paths) > _MAX_LIBRARIES:
                break
    return paths


def _named_path(folder: str, name: Any) -> str:
    if isinstance(name, str) and _PACKAGE_NAME.fullmatch(name):
        return os.path.join(folder, *name.split("/"))
    return ""


def _locked_paths(project: str, folder: str) -> List[str]:
    """Where the packages of ``composer.lock`` are installed inside ``folder``."""
    lock = _read_json(os.path.join(project, "composer.lock"), _MAX_PACKAGE_LIST_BYTES)
    paths = []
    for key in ("packages", "packages-dev"):
        packages = lock.get(key) if isinstance(lock, dict) else None
        for package in packages if isinstance(packages, list) else []:
            if isinstance(package, dict):
                paths.append(_named_path(folder, package.get("name")))
    return [path for path in paths if path]


def _collapsed(packages: Sequence[str], folder: str) -> List[str]:
    """``packages`` with a ``<vendor-dir>/<vendor>`` directory in place of
    its packages when it holds nothing else. It never goes higher, so the
    paths atom is given keep two segments and name no unrelated folder."""
    kept = set(packages)
    for parent in {os.path.dirname(path) for path in kept}:
        if os.path.dirname(parent) != folder or os.path.islink(parent):
            continue
        try:
            entries = {os.path.join(parent, name) for name in os.listdir(parent)}
        except OSError:
            continue
        if entries and entries <= kept:
            kept = (kept - entries) | {parent}
    return sorted(kept)


def _left_out(manifest: dict, project: str, folder: str, root: str) -> Optional[List[str]]:
    """What to leave out for one project whose libraries are in ``folder``, or
    None when the project names more than :data:`_MAX_LIBRARIES`."""
    packages = _installed_paths(folder) or _locked_paths(project, folder)
    own = [os.path.join(folder, "composer"), os.path.join(folder, "autoload.php")]
    if packages:
        paths = _collapsed([*packages, own[0]], folder) + [own[1]]
    elif not os.path.exists(folder):
        # cdxgen may install the libraries while the scan runs.
        paths = [folder]
    else:
        return []
    protected = [root, project, *_autoload_roots(manifest, project)]
    if max(len(packages), len(protected)) > _MAX_LIBRARIES:
        return None
    # atom matches a path at any depth, so a short one must not also name a
    # folder of the project's own autoload paths.
    owned = [f"/{_posix(path, project)}/" for path in protected[2:]]
    return [
        path
        for path in paths
        if "," not in _posix(path, root)
        and not any(_within(own_path, path) for own_path in protected)
        and not any(f"/{_posix(path, project)}/" in own_path for own_path in owned)
    ]
