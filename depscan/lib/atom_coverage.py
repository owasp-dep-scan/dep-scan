"""Say when atom read none of a project's source.

atom exits successfully and writes empty slices when it cannot parse a
language, for instance PHP without a parser. Empty slices and an analysis that
found nothing look the same, so a scan that asked for atom's slices checks
them against the source tree.
"""

import os
import re
from typing import AbstractSet, Iterable, Iterator, Optional

from analysis_lib.source_files import PHP_SHARED_EXTENSIONS, PHP_SOURCE_EXTENSIONS
from depscan.lib.exclusions import ExclusionSet

#: The languages atom analyses from source: the name a reason uses, the
#: project types that select it, and the file suffixes of its sources. A type
#: another analyzer covers (Go, Rust, Kotlin, .NET, Scala) is not listed.
_ATOM_LANGUAGES = (
    ("PHP", ("php", "composer", "wordpress"), PHP_SOURCE_EXTENSIONS),
    (
        "Python",
        ("py", "python", "pypi", "pip", "poetry", "uv", "pdm", "pixi", "rye", "hatch", "conda"),
        (".py",),
    ),
    (
        "JavaScript or TypeScript",
        (
            "js",
            "javascript",
            "node",
            "nodejs",
            "npm",
            "pnpm",
            "yarn",
            "rush",
            "bun",
            "deno",
            "ts",
            "tsx",
            "typescript",
            "svelte",
            "sveltekit",
        ),
        (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte"),
    ),
    ("Java", ("java", "jvm", "maven", "mvn", "gradle", "bazel", "quarkus"), (".java",)),
    ("Ruby", ("ruby", "rb", "gems", "rubygems", "bundler", "gemspec"), (".rb",)),
    (
        "C or C++",
        ("c", "cpp", "c++", "conan", "cmake", "meson", "vcpkg", "collider"),
        (".c", ".cc", ".cpp", ".cxx"),
    ),
)

#: Directories whose files are not the project's own source.
_SKIPPED_DIRS = frozenset(
    ("node_modules", "vendor", "site-packages", "venv", "__pycache__", "dist", "build", "target")
)

#: Directories that hold libraries a PHP run does not read. Unlike
#: :data:`_SKIPPED_DIRS`, ``build``, ``dist`` and ``target`` are not here: atom
#: reads them, and applications keep code in them.
_PHP_LIBRARY_DIRS = frozenset(("vendor", "node_modules", "bower_components"))

#: The most files one check looks at.
_MAX_FILES = 200_000

#: How much of a file with a shared extension is read to find a PHP open tag,
#: the same amount atom reads to decide it.
_PHP_PREFIX_BYTES = 64 * 1024

#: The largest file searched for a class use.
_MAX_USE_BYTES = 4 * 1024 * 1024

_PHP_CLASS_USE = re.compile(rb"->|::|\\|\b(?:new|use|extends|implements)\b", re.IGNORECASE)

#: A name with at least one namespace separator, which a string doubles.
_PHP_QUALIFIED = re.compile(r"[^\W\d]\w{0,200}(?:\\{1,2}[^\W\d]\w{0,200}){0,30}\\{0,2}")

_PHP_OPEN_TAG = re.compile(rb"<\?(?:php|=)", re.IGNORECASE)


def _has_php_open_tag(path: str) -> bool:
    """Whether the start of a regular file holds a PHP open tag. A file that
    cannot be read holds none."""
    try:
        if not os.path.isfile(path):
            return False
        with open(path, "rb") as fp:
            return bool(_PHP_OPEN_TAG.search(fp.read(_PHP_PREFIX_BYTES)))
    except OSError:
        return False


def _languages_of(project_type: str):
    """The atom languages a project type selects; every one for a universal
    scan."""
    name = str(project_type or "").lower()
    if name == "universal":
        return _ATOM_LANGUAGES
    # python312, java17 and nodejs20 name the language before the version.
    names = (name, re.sub(r"[\d.]+$", "", name))
    return tuple(entry for entry in _ATOM_LANGUAGES if any(n in entry[1] for n in names))


def source_languages(
    project_type: str,
    src_dir: str,
    exclusions: Optional[ExclusionSet] = None,
    skipped_paths: Iterable[str] = (),
) -> list:
    """The atom languages of ``project_type`` that have source files in
    ``src_dir``, outside dependency, build and hidden directories, excluded
    paths and ``skipped_paths``. Empty for a type atom does not analyse."""
    wanted = _languages_of(project_type)
    found = set()
    skipped = {os.path.realpath(path) for path in skipped_paths}
    seen = 0
    for directory, subdirs, files in os.walk(src_dir):
        subdirs[:] = [
            sub
            for sub in subdirs
            if not sub.startswith(".")
            and sub not in _SKIPPED_DIRS
            and os.path.realpath(os.path.join(directory, sub)) not in skipped
            and not (
                exclusions and exclusions.excludes_path(src_dir, os.path.join(directory, sub))
            )
        ]
        for file_name in files:
            seen += 1
            lowered = file_name.lower()
            for label, _types, suffixes in wanted:
                if label not in found and lowered.endswith(suffixes):
                    path = os.path.join(directory, file_name)
                    if exclusions and exclusions.excludes_path(src_dir, path):
                        continue
                    if (
                        label == "PHP"
                        and lowered.endswith(PHP_SHARED_EXTENSIONS)
                        and not _has_php_open_tag(path)
                    ):
                        continue
                    found.add(label)
        if len(found) == len(wanted) or seen > _MAX_FILES:
            break
    return [label for label, _types, _suffixes in wanted if label in found]


def _is_php_file(path: str, name: str) -> bool:
    """Whether atom reads the file as PHP: by its extension, or by an open tag
    when the extension is shared with other languages or there is none."""
    lowered = name.lower()
    if lowered.endswith(PHP_SHARED_EXTENSIONS) or not os.path.splitext(lowered)[1]:
        return _has_php_open_tag(path)
    return lowered.endswith(PHP_SOURCE_EXTENSIONS)


def php_files(
    scan_root: str,
    directory: str,
    exclusions: Optional[ExclusionSet] = None,
    skipped_paths: Iterable[str] = (),
    tracked: Optional[AbstractSet[str]] = None,
) -> Iterator[str]:
    """The PHP files below ``directory``, relative to it with forward slashes,
    outside library and hidden directories, excluded paths and
    ``skipped_paths``.

    ``exclusions`` are anchored at ``scan_root``. ``tracked``, the files of a
    repository relative to ``directory``, keeps the others out. Symbolic links
    are not followed, so no file outside the tree is named and none is named
    twice."""
    scan_root, directory = os.path.abspath(scan_root), os.path.abspath(directory)
    skipped = {os.path.normcase(os.path.realpath(path)) for path in skipped_paths}

    def kept(path: str) -> bool:
        return os.path.normcase(os.path.realpath(path)) not in skipped and not (
            exclusions and exclusions.excludes_path(scan_root, path)
        )

    for current, subdirs, files in os.walk(directory):
        subdirs[:] = sorted(
            sub
            for sub in subdirs
            if not sub.startswith(".")
            and sub not in _PHP_LIBRARY_DIRS
            and kept(os.path.join(current, sub))
        )
        for name in sorted(files):
            path = os.path.join(current, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            relative = os.path.relpath(path, directory).replace(os.sep, "/")
            if tracked is not None and relative not in tracked:
                continue
            if _is_php_file(path, name) and kept(path):
                yield relative


def php_names(path: str) -> set:
    """The qualified names a PHP file writes, in lower case, with single
    backslashes and no leading one. A name before a group (``use A\\{B, C}``)
    keeps its trailing backslash. Empty for a file that cannot be read; no
    more than the first :data:`_MAX_USE_BYTES` are read."""
    try:
        with open(path, "rb") as fp:
            text = fp.read(_MAX_USE_BYTES).decode("utf-8", "replace")
    except OSError:
        return set()
    return {
        re.sub(r"\\+", r"\\", match.group()).casefold()
        for match in _PHP_QUALIFIED.finditer(text)
        if "\\" in match.group()
    }


def may_use_a_class(path: str) -> bool:
    """Whether a PHP file holds anything that could use a library's class: a
    qualified name, an import, a construction, a member or a static call.

    atom writes no record for a file that only returns an array or prints a
    template, so its silence about such a file is no gap. A file that is very
    large or cannot be read counts as one that may."""
    try:
        with open(path, "rb") as fp:
            text = fp.read(_MAX_USE_BYTES + 1)
    except OSError:
        return True
    return len(text) > _MAX_USE_BYTES or bool(_PHP_CLASS_USE.search(text))


def unread_source_reason(languages: list, hints: Iterable[str] = ()) -> str:
    """Why empty or missing atom slices are not a result for ``languages``.

    ``hints`` are what the doctor reports about tools atom needs."""
    named = " and ".join(languages)
    reason = (
        f"atom wrote no usage, flow or call-site records although the project has {named} "
        "source files, so reachability was not assessed for them"
    )
    hints = [hint for hint in hints if hint]
    return f"{reason}; {'; '.join(hints)}" if hints else reason
