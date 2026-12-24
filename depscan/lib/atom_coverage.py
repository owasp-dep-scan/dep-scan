"""Say when atom read none of a project's source.

atom exits successfully and writes empty slices when it cannot parse a
language, for instance PHP without a parser. Empty slices and an analysis that
found nothing look the same, so a scan that asked for atom's slices checks
them against the source tree.
"""

import os
import re
from typing import AbstractSet, Iterable, Iterator, Optional, Tuple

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

#: How much of a PHP file is searched for names and calls.
_MAX_PHP_BYTES = 4 * 1024 * 1024

#: The tags that open a PHP block atom reads.
_PHP_BLOCK = re.compile(r"<\?(?:php\b|=)", re.IGNORECASE)

_PHP_COMMENT_END = re.compile(r"[\r\n]|\?>")

_PHP_STRING_END = {
    quote: re.compile(rf"[^{quote}\\]*(?:\\.[^{quote}\\]*)*{quote}", re.DOTALL) for quote in "'\"`"
}

#: What atom writes a usage record for and a library can answer: a
#: construction, a method or static call, and a call to a namespaced function.
_PHP_LIBRARY_CALL = re.compile(
    r"\bnew\s+[\\\w$(]|(?:->|::)\s*\$?\w{1,200}\s*\(|\\\w{1,200}\s*\(", re.IGNORECASE
)

#: A name with at least one namespace separator, which a string doubles.
_PHP_QUALIFIED = re.compile(r"[^\W\d]\w{0,200}(?:\\{1,2}[^\W\d]\w{0,200}){0,30}\\{0,2}")

#: A namespace declaration, or the declaration of a class or its like.
_PHP_DECLARATION = re.compile(
    r"\bnamespace\s+([\w\\]{1,300})\s*[;{]"
    r"|(?<![\w$>:\\])(?:class|interface|trait|enum)\s+([^\W\d]\w{0,200})",
    re.IGNORECASE,
)

#: Where the code of a PHP block stops being plain code: its end, a comment, a
#: string or a heredoc.
_PHP_TOKEN = re.compile(
    r"""\?>|\#(?!\[)|//|/\*|["'`]|<<<[ \t]*(["']?)([^\W\d]\w{0,200})\1[ \t]*\r?\n"""
)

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


def _php_code(path: str) -> Optional[Tuple[str, list]]:
    """The code of a PHP file without its comments, strings and the text
    outside its PHP blocks, and the strings it holds. None for a file that
    cannot be read; no more than the first :data:`_MAX_PHP_BYTES` are read.

    Each construct is looked for once and one that never ends takes the rest
    of the file, so the work grows with the size of the file alone."""
    try:
        with open(path, "rb") as fp:
            text = fp.read(_MAX_PHP_BYTES).decode("utf-8", "replace")
    except OSError:
        return None
    code: list = []
    strings: list = []
    position = 0
    while block := _PHP_BLOCK.search(text, position):
        position = block.end()
        code.append("\n")
        while token := _PHP_TOKEN.search(text, position):
            code.append(text[position : token.start()])
            position, kind = token.end(), token.group()
            if kind == "?>":
                break
            if kind in ("#", "//"):
                end = _PHP_COMMENT_END.search(text, position)
                position = end.start() if end else len(text)
                continue
            if kind == "/*":
                end_at = text.find("*/", position)
                position = end_at + 2 if end_at >= 0 else len(text)
                code.append(" ")
                continue
            if kind.startswith("<<<"):
                end = re.compile(rf"^[ \t]*{token.group(2)}\b", re.MULTILINE).search(
                    text, position
                )
            else:
                end = _PHP_STRING_END[kind].match(text, position)
            content = (
                text[position : end.start() if kind.startswith("<<<") else end.end() - 1]
                if end
                else text[position:]
            )
            position = end.end() if end else len(text)
            strings.append(content)
            # A call inside an interpolated string is code too.
            interpolated = kind != "'" and token.group(1) != "'" and "{$" in content
            code.append(f" {content} " if interpolated else "''")
        else:
            code.append(text[position:])
            break
    return "".join(code), strings


def php_names(path: str) -> Tuple[set, set]:
    """The qualified names a PHP file uses and the classes it declares, both
    in lower case, with single backslashes and no leading one. A name before a
    group (``use A\\{B, C}``) keeps its trailing backslash. Names in strings
    count, since a class can be built from one; comments and the file's own
    namespace line do not."""
    parsed = _php_code(path)
    if parsed is None:
        return set(), set()
    code, strings = parsed
    declared = set()
    namespace = ""
    for match in _PHP_DECLARATION.finditer(code):
        if match.group(1):
            namespace = match.group(1).strip("\\") + "\\"
        else:
            declared.add((namespace + match.group(2)).casefold())
    code = _PHP_DECLARATION.sub(" ", code)
    names = {
        re.sub(r"\\+", r"\\", match.group()).casefold()
        for text in (code, *strings)
        for match in _PHP_QUALIFIED.finditer(text)
        if "\\" in match.group()
    }
    return names, declared


def may_call_a_library(path: str) -> bool:
    """Whether a PHP file holds a call that atom records and a library can
    answer: a construction, a method or static call, or a call to a namespaced
    function.

    atom writes no record for a file that only returns an array, prints a
    template or names a constant, so its silence about such a file is no gap.
    A file that cannot be read counts as one that may."""
    parsed = _php_code(path)
    return parsed is None or bool(_PHP_LIBRARY_CALL.search(parsed[0]))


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
