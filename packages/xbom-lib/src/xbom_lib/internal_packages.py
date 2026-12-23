"""Which package names belong to the organization.

This is the Python port of the pattern matcher of ``@cdxgen/cdx-purl`` 0.0.7
(``patterns.js``) and of the way cdxgen reads its internal package settings.
Both sides are tested against the same vector file, so a pattern means the
same in cdxgen and in dep-scan.

A pattern is a prefix of a package name such as ``acme-``, or has to match the
whole name when it contains ``*``. ``pkg:npm/@acme/`` applies to one purl type
and a pattern without ``pkg:`` to every type.

Patterns are confidential. No error, warning or ``repr`` of this module holds
the text of a pattern or the path of a pattern file.

Only the standard library is used.
"""

import os
import re
import stat
import tempfile
import threading
import weakref
from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Tuple, Union

PREFIX_ENV = "CDXGEN_INTERNAL_PACKAGE_PREFIX"
PREFIX_FILE_ENV = "CDXGEN_INTERNAL_PACKAGE_PREFIX_FILE"
PRIVATE_NS_ENV = "PKG_PRIVATE_NAMESPACE"

#: The component property cdxgen writes on an internal component.
INTERNAL_PROPERTY = "cdx:pkg:internal"

#: The largest pattern file that is read.
MAX_PATTERN_FILE_BYTES = 4 * 1024 * 1024

#: The longest value :meth:`InternalPackageSettings.child_env` puts in one
#: environment variable. Windows allows 32,767 characters for the whole
#: environment block and Linux 128 KiB for one variable.
ENV_VALUE_LIMIT = 8192

_MIN_PATTERN_LENGTH = 3
_TEMP_FILE_LOCK = threading.Lock()
_DOCKER_HUB_HOSTS = ("docker.io", "index.docker.io", "registry-1.docker.io", "hub.docker.com")
_DOCKER_OFFICIAL_PREFIX = "library/"
_OUTER_WHITESPACE = (" ", "\xa0", "\ufeff")
#: The characters JavaScript's ``String.prototype.trim`` removes.
_JS_WHITESPACE = (
    "\t\n\v\f\r \xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008"
    "\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
)
_NAME_SEPARATORS = "-_./"

#: The purl types a typed pattern may name, those of cdx-purl 0.0.7.
_PURL_TYPES = frozenset(
    "alpm apk bazel bitbucket bitnami cargo chrome-extension cocoapods composer conan conda "
    "cpan cran deb docker gem generic github golang hackage hex huggingface julia luarocks "
    "maven mlflow npm nuget oci opam otp pub pypi qpkg rpm swid swift vscode-extension "
    "yocto".split()
)

#: CycloneDX component types, which a component's ``type`` holds instead of a
#: purl type.
_COMPONENT_TYPES = frozenset(
    (
        "application",
        "framework",
        "library",
        "container",
        "platform",
        "operating-system",
        "device",
        "device-driver",
        "firmware",
        "file",
        "machine-learning-model",
        "data",
        "cryptographic-asset",
    )
)

_PROBLEM_ADVICE = {
    "E_PATTERN_NOT_STRING": "is not a string",
    "E_PATTERN_EMPTY": "is empty or has only characters that its type ignores, remove it or write more of the name",
    "E_PATTERN_WHITESPACE": "starts or ends with whitespace or contains a control character, remove it",
    "E_PATTERN_UNKNOWN_TYPE": "has no purl type known after pkg:, use a known type or remove pkg: and the type",
    "E_PATTERN_MISSING_NAME": "has only a type, add a name or write * after the type and a slash for the whole type",
    "E_PATTERN_EXTRA_PARTS": "has more than a namespace and a name, remove the version, qualifiers, subpath or ?",
    "E_PATTERN_DOUBLE_SLASH": "has two slashes in a row, write one slash or leave out the scheme of a URL such as https://",
    "E_PATTERN_BAD_ESCAPE": "has an incomplete or invalid escape, correct it",
    "E_PATTERN_FILE_UNREADABLE": "cannot be read, check that it is a readable file",
    "E_PATTERN_FILE_TOO_LARGE": "is larger than 4 MiB, shorten it",
    "E_PATTERNS_NOT_ARRAY": "must be a list of strings or the text of a pattern file",
}

_WARNING_ADVICE = {
    "W_PATTERN_EVERYTHING": "matches every package",
    "W_PATTERN_ALL_GO_MODULES": "makes every Go module private to the Go tools",
    "W_PATTERN_SHORT": "has fewer than three characters and may match many packages",
}


class PatternProblem(NamedTuple):
    """One rejected entry: its position in the list, why, and where it came from."""

    index: int
    code: str
    origin: str


class PatternWarning(NamedTuple):
    """One accepted entry that deserves a second look."""

    index: int
    code: str
    origin: str

    def message(self) -> str:
        return f"Internal package pattern, {self.origin}: it {_WARNING_ADVICE[self.code]}."


class InternalPatternError(ValueError):
    """Patterns that cannot be used.

    ``code``, ``index`` and ``origin`` are those of the first problem and
    ``problems`` lists all of them. No attribute holds the text of a pattern or
    the path of a file.
    """

    def __init__(self, problems: Sequence[PatternProblem]):
        self.problems: Tuple[PatternProblem, ...] = tuple(problems)
        first = self.problems[0]
        self.code, self.index, self.origin = first.code, first.index, first.origin
        shown = "; ".join(
            f"{problem.origin} {_PROBLEM_ADVICE[problem.code]} ({problem.code})"
            for problem in self.problems[:10]
        )
        super().__init__(f"Invalid internal package pattern. {shown}")


# --- folding -------------------------------------------------------------------


def _lowercase(text: str) -> str:
    # Per character, so that a sigma at the end of a word folds like any other.
    return "".join(character.lower() for character in text)


_ESCAPE_RUN = re.compile(r"(?:%[0-9A-Fa-f]{2})+")


def _decode_run(run: str) -> str:
    return bytes.fromhex(run.replace("%", "")).decode("utf-8")


def _decode_escapes(text: str) -> Optional[str]:
    """``decodeURIComponent``: None for an incomplete or invalid escape."""
    if "%" in _ESCAPE_RUN.sub("", text):
        return None
    try:
        return _ESCAPE_RUN.sub(lambda match: _decode_run(match.group(0)), text)
    except UnicodeDecodeError:
        return None


def _decode_valid_escapes(text: str) -> str:
    def decode(match: "re.Match[str]") -> str:
        try:
            return _decode_run(match.group(0))
        except UnicodeDecodeError:
            return match.group(0)

    return _ESCAPE_RUN.sub(decode, text)


_PYPI_SEPARATORS = re.compile(r"[-_.]+")
_HACKAGE_SEPARATORS = re.compile(r"[^A-Za-z0-9]+")
_PUB_OTHERS = re.compile(r"[^a-z0-9]")
_GO_ESCAPE = re.compile(r"!([a-z])")

_FOLD_BY_TYPE = {
    "cargo": lambda text: _lowercase(text).replace("_", "-"),
    "golang": lambda text: _lowercase(_GO_ESCAPE.sub(r"\1", text)),
    "hackage": lambda text: _lowercase(
        _HACKAGE_SEPARATORS.sub("-", text).removeprefix("-").removesuffix("-")
    ),
    "maven": lambda text: _lowercase(text).replace(":", "/"),
    "npm": lambda text: _lowercase(_decode_valid_escapes(text)),
    "pub": lambda text: _PUB_OTHERS.sub("_", _lowercase(text)),
    "pypi": lambda text: _PYPI_SEPARATORS.sub("-", _lowercase(text)),
}
_OTHER_TYPES = ""


def _fold_text(purl_type: str, text: str) -> str:
    return _FOLD_BY_TYPE.get(purl_type, _lowercase)(text)


def _drop_pypi_extras(parts: Sequence[str]) -> List[str]:
    return [part.partition("[")[0] for part in parts]


def _share_separators(parts: Sequence[str]) -> List[str]:
    # acme-*-core has to match acme--core, which is acme-core after folding.
    ends_with_separator = False
    shared_parts = []
    for part in parts:
        shared = part[1:] if ends_with_separator and part.startswith("-") else part
        if shared:
            ends_with_separator = shared.endswith("-")
        shared_parts.append(shared)
    return shared_parts


def _fold_parts(purl_type: str, parts: Sequence[str]) -> Optional[List[str]]:
    """None when folding leaves no text, since that would match every package."""
    if purl_type == "pypi":
        folded = _share_separators(
            [_fold_text(purl_type, part) for part in _drop_pypi_extras(parts)]
        )
    else:
        folded = [_fold_text(purl_type, part) for part in parts]
    if any(parts) and not any(folded):
        return None
    return folded


# --- patterns ------------------------------------------------------------------


class _Rule(NamedTuple):
    """The folded text between the ``*`` of one pattern.

    A ``boundary`` rule has one part, which the name has to equal or continue
    after a separator. No pattern can be written that way; it keeps the meaning
    of a ``--private-ns`` value.
    """

    parts: Tuple[str, ...]
    boundary: bool = False

    def matches(self, name: str) -> bool:
        parts = self.parts
        first = parts[0]
        if not name.startswith(first):
            return False
        if self.boundary:
            return (
                len(name) == len(first)
                or first[-1:] in _NAME_SEPARATORS
                or name[len(first)] in _NAME_SEPARATORS
            )
        if len(parts) == 1:
            return True
        position = len(first)
        for part in parts[1:-1]:
            found = name.find(part, position)
            if found < 0:
                return False
            position = found + len(part)
        last = parts[-1]
        return len(name) - len(last) >= position and name.endswith(last)

    def matches_scope(self, scope: str) -> bool:
        """Whether an untyped rule names an npm scope, written without ``@``."""
        first = self.parts[0]
        if first.startswith("@"):
            return False
        if self.boundary:
            return scope == first or (first[-1:] in _NAME_SEPARATORS and scope.startswith(first))
        return self.matches(scope)


def _has_stray_whitespace(text: str) -> bool:
    return (
        text[0] in _OUTER_WHITESPACE
        or text[-1] in _OUTER_WHITESPACE
        or any(character < " " or character == "\x7f" for character in text)
    )


def _has_extra_parts(purl_type: str, text: str) -> bool:
    has_maven_version = purl_type == "maven" and len(text.split(":")) > 2
    return text.find("@", 1) >= 0 or "?" in text or "#" in text or has_maven_version


class _Read(NamedTuple):
    purl_type: str = _OTHER_TYPES
    parts: Sequence[str] = ()
    problem: Optional[str] = None


def _read_typed_pattern(pattern: str) -> _Read:
    path = pattern[len("pkg:") :].lstrip("/")
    head, slash, rest = path.partition("/")
    purl_type = _lowercase(head)
    text = (slash + rest).lstrip("/")
    if purl_type not in _PURL_TYPES:
        return _Read(problem="E_PATTERN_UNKNOWN_TYPE")
    if not text:
        return _Read(problem="E_PATTERN_MISSING_NAME")
    if _has_extra_parts(purl_type, text):
        return _Read(problem="E_PATTERN_EXTRA_PARTS")
    if "//" in text:
        return _Read(problem="E_PATTERN_DOUBLE_SLASH")

    written = text.split("*")
    decoded = [_decode_escapes(part) for part in written]
    if any(part is None for part in decoded) or (
        purl_type == "golang" and any(re.search(r"!(?![a-z])", part or "") for part in decoded)
    ):
        return _Read(problem="E_PATTERN_BAD_ESCAPE")
    parts = _fold_parts(purl_type, written if purl_type == "npm" else [p or "" for p in decoded])
    if parts is None:
        return _Read(problem="E_PATTERN_EMPTY")
    return _Read(purl_type, parts)


def _read_pattern(pattern: Any) -> _Read:
    if not isinstance(pattern, str):
        return _Read(problem="E_PATTERN_NOT_STRING")
    if not pattern:
        return _Read(problem="E_PATTERN_EMPTY")
    if _has_stray_whitespace(pattern):
        return _Read(problem="E_PATTERN_WHITESPACE")
    if pattern[:4].lower() == "pkg:":
        return _read_typed_pattern(pattern)
    if _has_extra_parts(_OTHER_TYPES, pattern):
        return _Read(problem="E_PATTERN_EXTRA_PARTS")
    if "//" in pattern:
        return _Read(problem="E_PATTERN_DOUBLE_SLASH")
    return _Read(_OTHER_TYPES, pattern.split("*"))


def _warning_codes(purl_type: str, parts: Sequence[str]) -> List[str]:
    codes = []
    if len("".join(_fold_parts(purl_type, parts) or ())) < _MIN_PATTERN_LENGTH:
        codes.append("W_PATTERN_SHORT")
    if purl_type in (_OTHER_TYPES, "golang") and parts[0] == "":
        codes.append("W_PATTERN_ALL_GO_MODULES")
    return codes


class _Entry(NamedTuple):
    """One pattern as given, with where it came from.

    ``boundary`` is set for a ``--private-ns`` value that has to end at a
    separator. ``pattern`` is then what a tool that only knows the pattern
    grammar is given, which matches at least as much.
    """

    pattern: Any
    origin: str
    boundary: bool = False


class CompiledPatterns:
    """Patterns ready to match, made by :func:`compile_patterns`."""

    __slots__ = ("_typed", "_untyped", "_exports", "warnings")

    def __init__(self, entries: Sequence[_Entry]):
        typed: Dict[str, List[_Rule]] = {}
        untyped: Dict[str, List[_Rule]] = {t: [] for t in (_OTHER_TYPES, *_FOLD_BY_TYPE)}
        problems: List[PatternProblem] = []
        warnings: List[PatternWarning] = []
        exports: Dict[Tuple[str, str], None] = {}
        for index, entry in enumerate(entries):
            read = _read_pattern(entry.pattern)
            if read.problem is not None:
                problems.append(PatternProblem(index, read.problem, entry.origin))
                continue
            if read.purl_type == _OTHER_TYPES:
                for rule_type, rules in untyped.items():
                    folded = _fold_parts(rule_type, read.parts)
                    if folded is not None:
                        rules.append(_Rule(tuple(folded), entry.boundary))
            else:
                typed.setdefault(read.purl_type, []).append(
                    _Rule(tuple(read.parts), entry.boundary)
                )
            exports[(read.purl_type, entry.pattern)] = None
            warnings.extend(
                PatternWarning(index, code, entry.origin)
                for code in _warning_codes(read.purl_type, read.parts)
            )
        if problems:
            raise InternalPatternError(problems)
        self._typed = typed
        self._untyped = untyped
        self._exports = tuple(exports)
        self.warnings: Tuple[PatternWarning, ...] = tuple(warnings)

    def __len__(self) -> int:
        return len(self._exports)

    def __repr__(self) -> str:
        return f"CompiledPatterns(patterns={len(self)})"

    def _untyped_rules(self, purl_type: str) -> List[_Rule]:
        return self._untyped.get(purl_type, self._untyped[_OTHER_TYPES])

    @property
    def typed_types(self) -> Tuple[str, ...]:
        """The purl types that typed patterns name."""
        return tuple(self._typed)

    def patterns_for(self, purl_type: str) -> Tuple[str, ...]:
        """The text of the patterns that apply to one purl type, the untyped
        ones included, in the pattern grammar cdxgen reads."""
        wanted = (_OTHER_TYPES, _lowercase(purl_type))
        return tuple(dict.fromkeys(text for t, text in self._exports if t in wanted))

    def texts(self) -> Tuple[str, ...]:
        """The text of every pattern, in the pattern grammar cdxgen reads."""
        return tuple(dict.fromkeys(text for _, text in self._exports))

    def matches(self, purl_or_parts: Union[str, Mapping[str, Any]]) -> bool:
        """Whether any pattern matches a package name.

        ``purl_or_parts`` is a purl string, or a mapping with ``type``,
        ``name`` and optionally ``namespace``, ``registry`` and
        ``qualifiers``. ``registry`` is used for ``docker`` and ``oci`` only.
        Anything that names no package matches nothing.
        """
        parts = parse_purl(purl_or_parts) if isinstance(purl_or_parts, str) else purl_or_parts
        identifier = _read_identifier(parts)
        if identifier is None:
            return False
        purl_type, namespace, name, registry = identifier
        names = _canonical_names(purl_type, namespace, name, registry)
        rules = [*self._typed.get(purl_type, ()), *self._untyped_rules(purl_type)]
        if any(rule.matches(candidate) for rule in rules for candidate in names):
            return True
        if purl_type != "npm":
            return False
        scoped = next((n for n in names if n.startswith("@") and "/" in n), None)
        if scoped is None:
            return False
        scope = scoped[1 : scoped.index("/")]
        return any(rule.matches_scope(scope) for rule in self._untyped["npm"])

    def _golang_prefixes(self) -> List[str]:
        rules = [*self._typed.get("golang", ()), *self._untyped_rules("golang")]
        return [rule.parts[0] for rule in rules]


def _file_entries(text: str, label: str) -> List[_Entry]:
    """The patterns of the text of a pattern file: one per line, with blank
    lines and lines that start with ``#`` left out."""
    entries = []
    for number, line in enumerate(text.removeprefix("\ufeff").split("\n"), start=1):
        pattern = line.strip(_JS_WHITESPACE)
        if pattern and not pattern.startswith("#"):
            entries.append(_Entry(pattern, f"{label}line {number}"))
    return entries


def compile_patterns(lines_or_text: Union[str, Iterable[Any]]) -> CompiledPatterns:
    """Compile internal package patterns.

    A string is read as the text of a pattern file: one pattern per line, with
    a byte order mark, CRLF line endings, blank lines and ``#`` comments
    accepted. Any other iterable lists one pattern per item, taken as written.

    :raises InternalPatternError: For every entry that is not a valid pattern.
    """
    if isinstance(lines_or_text, str):
        entries = _file_entries(lines_or_text, "")
    elif isinstance(lines_or_text, (bytes, Mapping)) or not isinstance(lines_or_text, Iterable):
        raise InternalPatternError([PatternProblem(0, "E_PATTERNS_NOT_ARRAY", "the patterns")])
    else:
        entries = [_Entry(item, f"entry {i}") for i, item in enumerate(lines_or_text, start=1)]
    return CompiledPatterns(entries)


def _to_go_private_glob(text: str) -> Optional[str]:
    if not text:
        return "*"
    # No Go module path has other characters or starts with a slash.
    if not re.fullmatch(r"[a-z0-9\-._~][a-z0-9\-._~/]*", text):
        return None
    closed = text.endswith("/")
    host, *elements = (text[:-1] if closed else text).split("/")
    # GOPRIVATE is case-sensitive, and only the host is always lowercase.
    any_case = [
        re.sub(r"[a-z]", lambda m: f"[{m.group(0)}{m.group(0).upper()}]", element)
        for element in elements
    ]
    return "/".join([host, *any_case]) + ("" if closed else "*")


def to_goprivate_globs(patterns: CompiledPatterns) -> List[str]:
    """Globs for Go's ``GOPRIVATE`` from compiled patterns.

    The globs match at least every module the patterns match, and often more,
    because ``*`` in ``GOPRIVATE`` stops at ``/``. A pattern that starts with
    ``*`` becomes ``*``, which makes every module private.
    """
    globs = dict.fromkeys(_to_go_private_glob(text) for text in patterns._golang_prefixes())
    return [glob for glob in globs if glob is not None]


# --- identifiers ---------------------------------------------------------------


def _decode_segment(segment: str) -> str:
    decoded = _decode_escapes(segment)
    return segment if decoded is None else decoded


def parse_purl(purl: Any) -> Optional[Dict[str, Any]]:
    """The parts of a purl string, read without validating it, or None when it
    names no package."""
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    text, _, _subpath = purl[len("pkg:") :].partition("#")
    text, _, query = text.partition("?")
    # The version starts at the first @ that does not start a path segment,
    # which is where an unencoded npm scope has its @.
    version = re.search(r"(?<=[^/])@", text)
    if version:
        text = text[: version.start()]
    segments = [_decode_segment(segment) for segment in text.split("/") if segment]
    if len(segments) < 2:
        return None
    qualifiers = {}
    for item in query.split("&"):
        key, equals, value = item.partition("=")
        if equals:
            qualifiers[key.lower()] = _decode_segment(value)
    return {
        "type": segments[0].lower(),
        "namespace": "/".join(segments[1:-1]),
        "name": segments[-1],
        "qualifiers": qualifiers,
    }


def _read_identifier(identifier: Any) -> Optional[Tuple[str, str, str, str]]:
    if not isinstance(identifier, Mapping):
        return None
    purl_type = identifier.get("type")
    name = identifier.get("name")
    namespace = identifier.get("namespace") or ""
    registry = identifier.get("registry") or ""
    if not registry:
        qualifiers = identifier.get("qualifiers")
        if isinstance(qualifiers, Mapping):
            registry = qualifiers.get("repository_url") or ""
    values = (purl_type, namespace, name, registry)
    if not all(isinstance(value, str) for value in values) or not purl_type or not name:
        return None
    return _lowercase(purl_type), namespace, name, registry


# The same rule as splitDockerDomain in github.com/distribution/reference.
def _starts_with_registry(repository: str) -> bool:
    slash = repository.find("/")
    if slash <= 0:
        return False
    first = repository[:slash]
    return first == "localhost" or "." in first or ":" in first or first != first.lower()


def _image_spellings(registry: str, image: str) -> List[str]:
    if registry not in _DOCKER_HUB_HOSTS:
        return [image, f"{registry}/{image}"]
    short = image.removeprefix(_DOCKER_OFFICIAL_PREFIX)
    spellings = [image] if "/" in short else [short, f"{_DOCKER_OFFICIAL_PREFIX}{short}"]
    return [
        candidate
        for spelling in spellings
        for candidate in (spelling, *(f"{host}/{spelling}" for host in _DOCKER_HUB_HOSTS))
    ]


def _image_names(path: str, name: str, registry: str) -> List[str]:
    scheme_end = registry.find("://")
    written = registry if scheme_end < 0 else registry[scheme_end + 3 :]
    location = "/".join(segment for segment in written.split("/") if segment)
    if "/" in location and not _starts_with_registry(location):
        location = f"{_DOCKER_HUB_HOSTS[0]}/{location}"
    repositories = []
    if _starts_with_registry(path):
        repositories.append(path.split("/", 1))
    if location:
        host, _, image = f"{location}/{path}".partition("/")
        repositories.append([host, image])
    if _lowercase(location).endswith(_lowercase(f"/{name}")):
        host, _, image = location.partition("/")
        repositories.append([host, image])
    if not repositories:
        repositories.append([_DOCKER_HUB_HOSTS[0], path])
    return [path] + [s for host, image in repositories for s in _image_spellings(host, image)]


def _canonical_names(purl_type: str, namespace: str, name: str, registry: str) -> List[str]:
    prefix = "/".join(segment for segment in namespace.split("/") if segment)
    path = f"{prefix}/{name}" if prefix else name
    if purl_type in ("docker", "oci"):
        return [_fold_text(purl_type, image) for image in _image_names(path, name, registry)]
    if purl_type == "pypi":
        return [_fold_text(purl_type, _drop_pypi_extras([path])[0])]
    folded = _fold_text(purl_type, path)
    if purl_type == "npm" and prefix and not folded.startswith("@"):
        return [folded, f"@{folded}"]
    return [folded]


def _component_names(component: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Every way a component names its package: its purl, and its own
    namespace and name."""
    from_purl = parse_purl(component.get("purl"))
    names = [from_purl] if from_purl else []
    name = component.get("name")
    if name:
        own_type = component.get("type")
        if not own_type or own_type in _COMPONENT_TYPES:
            own_type = from_purl["type"] if from_purl else None
        names.append(
            {
                "type": str(own_type) if own_type else None,
                "namespace": str(component.get("namespace") or component.get("group") or ""),
                "name": str(name),
                "registry": str(component.get("registry") or ""),
                "qualifiers": component.get("qualifiers")
                or (from_purl["qualifiers"] if from_purl else None),
            }
        )
    return names


def _is_marked_internal(component: Mapping[str, Any]) -> bool:
    properties = component.get("properties")
    return isinstance(properties, (list, tuple)) and any(
        isinstance(item, Mapping)
        and item.get("name") == INTERNAL_PROPERTY
        and str(item.get("value")).lower() == "true"
        for item in properties
    )


# --- settings ------------------------------------------------------------------


def write_pattern_file(patterns: Iterable[str], directory: Optional[str] = None) -> str:
    """Write patterns to a new private file, one per line, and return its path.

    The file is readable and writable by the current user only (mode 0600 on
    POSIX). The caller removes it.
    """
    descriptor, path = tempfile.mkstemp(
        prefix="depscan-internal-", suffix=".patterns", dir=directory
    )
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
        handle.writelines(f"{pattern}\n" for pattern in patterns)
    return path


def _remove_files(paths: List[str]) -> None:
    while paths:
        try:
            os.unlink(paths.pop())
        except OSError:
            pass


def _unique(values: Iterable[str]) -> Tuple[str, ...]:
    return tuple(dict.fromkeys(values))


def _split_values(value: str) -> List[str]:
    """The entries of an environment value or of a list given as one value,
    where blank lines and an empty value are nothing."""
    return [
        entry.strip(_JS_WHITESPACE)
        for line in value.split("\n")
        if line.strip(_JS_WHITESPACE)
        for entry in line.split(",")
    ]


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


def _option_entries(value: Any, label: str) -> List[_Entry]:
    """The patterns of an option value. A value that lists several, separated by
    commas or newlines, is split. A single pattern is passed on as written, so
    that stray whitespace and an empty value are reported."""
    patterns: List[Any] = []
    for item in _as_list(value):
        if isinstance(item, str) and ("," in item or "\n" in item):
            patterns.extend(_split_values(item))
        else:
            patterns.append(item)
    return [_Entry(pattern, f"{label} entry {i}") for i, pattern in enumerate(patterns, start=1)]


def _private_ns_entry(value: str, origin: str) -> _Entry:
    """The internal pattern of one ``--private-ns`` value.

    The pattern matches at least what the value named: an npm scope
    (``@acme``), or a name that is the value or continues it after a ``-``,
    ``_``, ``.`` or ``/``, so ``acme`` does not match ``acmeish``. A bare value
    also names the npm scope of the same name.
    """
    if value[:4].lower() == "pkg:":
        return _Entry(value, origin)
    if value in ("@", "@/"):
        raise InternalPatternError([PatternProblem(0, "E_PATTERN_EMPTY", origin)])
    if value.startswith("@"):
        if "/" not in value:
            return _Entry(f"pkg:npm/{value}/*" if "*" in value else f"pkg:npm/{value}/", origin)
        boundary = "*" not in value and value[-1] not in _NAME_SEPARATORS
        return _Entry(f"pkg:npm/{value}", origin, boundary)
    boundary = "*" not in value and value[-1] not in _NAME_SEPARATORS
    return _Entry(value, origin, boundary)


def _private_ns_entries(value: Any, label: str) -> List[_Entry]:
    values: List[str] = []
    for item in _as_list(value):
        if not isinstance(item, str):
            raise InternalPatternError([PatternProblem(0, "E_PATTERN_NOT_STRING", label)])
        values.extend(entry.strip(_JS_WHITESPACE) for entry in re.split(r"[,\n]", item))
    return [
        _private_ns_entry(entry, f"{label} entry {i}")
        for i, entry in enumerate(values, start=1)
        if entry
    ]


def _read_pattern_file(path: str, label: str, regular_only: bool) -> Tuple[str, bool]:
    """The text of a pattern file, and whether another process can read it
    again from the same path."""

    def fail(code: str) -> InternalPatternError:
        return InternalPatternError([PatternProblem(0, code, label)])

    try:
        regular = stat.S_ISREG(os.stat(path).st_mode)
        if regular_only and not regular:
            raise fail("E_PATTERN_FILE_UNREADABLE")
        with open(path, "rb") as handle:
            data = handle.read(MAX_PATTERN_FILE_BYTES + 1)
    except (OSError, ValueError):
        # The operating system's message holds the path, so it is not chained.
        raise fail("E_PATTERN_FILE_UNREADABLE") from None
    if len(data) > MAX_PATTERN_FILE_BYTES:
        raise fail("E_PATTERN_FILE_TOO_LARGE")
    return data.decode("utf-8", errors="replace"), regular


class InternalPackageSettings:
    """The internal package patterns of one scan. It cannot be changed.

    ``repr`` and ``str`` show only the number of patterns.

    ``inline_patterns`` and ``pattern_files`` together hold every pattern:
    those given directly, ``--private-ns`` values included, and the absolute
    paths of the pattern files another process can read.
    """

    __slots__ = (
        "patterns",
        "inline_patterns",
        "pattern_files",
        "_consumed",
        "_temp",
        "_written",
        "__weakref__",
    )

    patterns: CompiledPatterns
    inline_patterns: Tuple[str, ...]
    pattern_files: Tuple[str, ...]
    _consumed: "frozenset[str]"
    _temp: List[str]
    _written: Dict[Tuple[str, ...], str]

    def __init__(
        self,
        patterns: Optional[CompiledPatterns] = None,
        inline_patterns: Iterable[str] = (),
        pattern_files: Iterable[str] = (),
        consumed_files: Iterable[str] = (),
    ):
        temp_files: List[str] = []
        for name, value in (
            ("patterns", patterns if patterns is not None else CompiledPatterns(())),
            ("inline_patterns", _unique(inline_patterns)),
            ("pattern_files", _unique(pattern_files)),
            ("_consumed", frozenset(consumed_files)),
            ("_temp", temp_files),
            ("_written", {}),
        ):
            object.__setattr__(self, name, value)
        weakref.finalize(self, _remove_files, temp_files)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("InternalPackageSettings is frozen")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("InternalPackageSettings is frozen")

    def __repr__(self) -> str:
        return f"InternalPackageSettings(patterns={len(self.patterns)})"

    def __copy__(self) -> "InternalPackageSettings":
        return self

    def __deepcopy__(self, memo: Dict[int, Any]) -> "InternalPackageSettings":
        return self

    @property
    def active(self) -> bool:
        """Whether there is at least one pattern."""
        return len(self.patterns) > 0

    @property
    def warnings(self) -> Tuple[PatternWarning, ...]:
        return self.patterns.warnings

    @property
    def all_patterns(self) -> Tuple[str, ...]:
        """The text of every pattern, those of the files included."""
        return self.patterns.texts()

    def patterns_for(self, purl_type: str) -> Tuple[str, ...]:
        """The text of the patterns that apply to one purl type."""
        return self.patterns.patterns_for(purl_type)

    def counts(self) -> Dict[str, int]:
        """What may be recorded about the settings."""
        return {"patterns": len(self.patterns)}

    def is_internal(self, purl: Union[str, Mapping[str, Any]]) -> bool:
        """Whether a purl, a parts mapping or a bare package name is internal.

        A mapping is read as :meth:`is_internal_component` reads it. This never
        raises; a failure to decide counts as internal.
        """
        if isinstance(purl, Mapping):
            return self.is_internal_component(purl)
        try:
            if not self.active or not isinstance(purl, str):
                return False
            if not purl.startswith("pkg:"):
                return self.patterns.matches({"type": "generic", "name": purl})
            return self.patterns.matches(purl)
        except Exception:  # noqa: BLE001 - unsure means internal
            return self.active

    def is_internal_component(self, component: Mapping[str, Any]) -> bool:
        """Whether a CycloneDX component is internal: a pattern matches its
        purl or its group and name, or it carries the property
        ``cdx:pkg:internal`` set to true."""
        if not isinstance(component, Mapping):
            return False
        try:
            if _is_marked_internal(component):
                return True
            if not self.active:
                return False
            for names in _component_names(component):
                # A component without a purl could be of any type a pattern names.
                types = (
                    (names["type"],) if names["type"] else ("generic", *self.patterns.typed_types)
                )
                if any(self.patterns.matches({**names, "type": t}) for t in types):
                    return True
            return False
        except Exception:  # noqa: BLE001 - unsure means internal
            return self.active

    def child_env(self, base_env: Mapping[str, str]) -> Dict[str, str]:
        """A copy of ``base_env`` that hands the patterns to a cdxgen child.

        ``CDXGEN_INTERNAL_PACKAGE_PREFIX`` and
        ``CDXGEN_INTERNAL_PACKAGE_PREFIX_FILE`` hold these settings and
        whatever ``base_env`` already held. Paths are absolute, so the child's
        working directory does not matter. A list too long for one variable
        goes to a private temporary file, which this object owns: it is removed
        by :meth:`close`, when the object is garbage collected, or when the
        process exits, so keep the object until the child has finished.
        Without patterns the copy is returned unchanged.
        """
        env = dict(base_env)
        if not self.active:
            return env
        own = set(self.all_patterns)
        inline = list(self.inline_patterns)
        inline += [
            p for p in _split_values(env.get(PREFIX_ENV, "")) if p not in own and p not in inline
        ]
        files = list(self.pattern_files)
        for path in _split_values(env.get(PREFIX_FILE_ENV, "")):
            path = os.path.abspath(path) if path else path
            if path and path not in self._consumed and path not in files:
                files.append(path)
        joined = ",".join(inline)
        if len(joined.encode("utf-8", errors="replace")) > ENV_VALUE_LIMIT or any(
            "," in pattern or "\n" in pattern for pattern in inline
        ):
            files.append(self._inline_file(inline))
            joined = ""
        for variable, value in ((PREFIX_ENV, joined), (PREFIX_FILE_ENV, ",".join(files))):
            if value:
                env[variable] = value
            else:
                env.pop(variable, None)
        return env

    def _inline_file(self, patterns: Sequence[str]) -> str:
        # Several children can run at once, so a file that was handed out stays
        # until close(), and a call with the same list gets the same file.
        key = tuple(patterns)
        with _TEMP_FILE_LOCK:
            path = self._written.get(key)
            if path is None or not os.path.exists(path):
                path = write_pattern_file(patterns)
                self._temp.append(path)
                self._written[key] = path
            return path

    def close(self) -> None:
        """Remove the temporary files :meth:`child_env` wrote, if it wrote any."""
        with _TEMP_FILE_LOCK:
            self._written.clear()
            _remove_files(self._temp)


def load_internal_package_settings(
    prefix: Any = None,
    prefix_file: Any = None,
    private_ns: Any = None,
    env: Optional[Mapping[str, str]] = None,
    *,
    config_prefix: Any = None,
    config_prefix_file: Any = None,
    config_private_ns: Any = None,
) -> InternalPackageSettings:
    """The settings of one scan. Every source adds patterns; none replaces
    another.

    :param prefix: ``--internal-package-prefix``: a value or a list of values,
        each of which may list several patterns separated by commas.
    :param prefix_file: ``--internal-package-prefix-file``: a path or a list.
    :param private_ns: ``--private-ns``, comma separated.
    :param env: The environment, ``os.environ`` by default. The variables
        ``CDXGEN_INTERNAL_PACKAGE_PREFIX``,
        ``CDXGEN_INTERNAL_PACKAGE_PREFIX_FILE`` and ``PKG_PRIVATE_NAMESPACE``
        are read.
    :param config_prefix: ``internal_package_prefix`` of the depscan.toml files.
    :param config_prefix_file: ``internal_package_prefix_file`` of those
        files. The files may belong to the scanned project, so only a regular
        file is accepted.
    :param config_private_ns: ``private_ns`` of those files.
    :raises InternalPatternError: For an invalid pattern, or a pattern file that
        cannot be read.
    """
    env = os.environ if env is None else env
    env_patterns = _split_values(env.get(PREFIX_ENV, ""))
    entries = [
        *_option_entries(prefix, "--internal-package-prefix"),
        *(_Entry(p, f"{PREFIX_ENV} entry {i}") for i, p in enumerate(env_patterns, start=1)),
        *_option_entries(config_prefix, "depscan.toml internal_package_prefix"),
    ]
    private_entries: List[_Entry] = []
    for value, label in (
        (private_ns, "--private-ns"),
        (env.get(PRIVATE_NS_ENV), PRIVATE_NS_ENV),
        (config_private_ns, "depscan.toml private_ns"),
    ):
        private_entries += _private_ns_entries(value, label)
    entries += private_entries

    sources = [
        (_as_list(prefix_file), "--internal-package-prefix-file", False),
        (_split_values(env.get(PREFIX_FILE_ENV, "")), PREFIX_FILE_ENV, False),
        (_as_list(config_prefix_file), "depscan.toml internal_package_prefix_file", True),
    ]
    file_entries: List[_Entry] = []
    pattern_files: List[str] = []
    consumed: List[str] = []
    unshared: List[str] = []
    read: Dict[str, None] = {}
    for paths, label, regular_only in sources:
        for number, path in enumerate(paths, start=1):
            name = f"{label} file {number}"
            if not isinstance(path, (str, os.PathLike)) or not str(path):
                raise InternalPatternError([PatternProblem(0, "E_PATTERN_FILE_UNREADABLE", name)])
            absolute = os.path.abspath(path)
            if absolute in read:
                continue
            read[absolute] = None
            text, regular = _read_pattern_file(absolute, name, regular_only)
            found = _file_entries(text, f"{name} ")
            file_entries += found
            # A pipe cannot be read twice, and the variable a child reads is
            # split at commas and newlines, so such a file is passed by value.
            if (
                regular
                and "," not in absolute
                and "\n" not in absolute
                and absolute == absolute.strip(_JS_WHITESPACE)
            ):
                pattern_files.append(absolute)
            else:
                consumed.append(absolute)
                unshared += [entry.pattern for entry in found]

    compiled = CompiledPatterns(entries + file_entries)
    # "*" alone is deliberate, so it gets one warning that says what it does.
    everything = {i for i, entry in enumerate(entries + file_entries) if entry.pattern == "*"}
    if everything:
        compiled.warnings = tuple(
            warning._replace(code="W_PATTERN_EVERYTHING")
            if warning.index in everything and warning.code == "W_PATTERN_SHORT"
            else warning
            for warning in compiled.warnings
            if not (warning.index in everything and warning.code == "W_PATTERN_ALL_GO_MODULES")
        )
    return InternalPackageSettings(
        compiled,
        [entry.pattern for entry in entries] + unshared,
        pattern_files,
        consumed,
    )
