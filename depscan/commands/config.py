"""The ``depscan config`` verb: show effective options, write a config file,
validate one.

``config show`` accepts the scan options, builds the internal namespace the
same way the scan verb will (the v6 parser's environment-backed defaults,
the user's depscan.toml (:func:`depscan.lib.tomlparse.user_config_path`), the project's
``depscan.toml``), and prints every internal option with its value and
where the value came from: the command line, ``--checks`` or ``--profile``,
the environment, the project's ``depscan.toml``, the user's
``depscan.toml``, or the default. Precedence: command line, then the
checks and profile, then the environment, then the project file, then the
user file, then defaults.

``config init`` writes the file the next scan reads by default, which is
``$DEPSCAN_CONFIG`` when that variable is set and ``.config/depscan.toml``
under the current directory otherwise, creating its directory when needed.
The content is the same a scan writes to ``depscan.toml.sample``, grouped
into the sections of the published ``depscan-config`` schema, and the
command refuses to overwrite an existing file.

``config validate`` reads one depscan.toml (the path given, or the file the
next scan here would read; the user's file only when its path is given).
It reports unknown keys and keys in the wrong section with their line
number, values of the wrong type against the published schema, the
``[tools]`` and ``[crypto]`` tables as a scan checks them, a 6.x flat key
or an ignored key as a warning, and a ``[policy]`` or ``[triage]`` table as
moved to the decisions file. It exits 0 when the file loads and carries no
error, 2 when it does.

In json format each subcommand writes exactly one document to stdout:
``{"options": ..., "tools": ...}`` for show (``tools`` is the ``[tools.<name>]``
tables of the config file, which are no scan options), ``{"written": ...}``
for init, and ``{"path": ..., "valid": ...}`` for validate, with ``show``'s
values verbatim, as the scan receives them. A failure writes the error
document instead, with the unknown check names, the failed path or the
unknown keys in ``details``, and carries the same message on stderr as
text.
"""

import argparse
import bisect
import json
import os
import sys
import tomllib
from typing import Dict, List, Optional, Tuple

from xbom_lib.events import clean_line
from xbom_lib.internal_packages import PREFIX_ENV, PREFIX_FILE_ENV

from depscan.cli_options import build_parser
from depscan.commands import checks as checks_table
from depscan.commands.output import (
    EXIT_FAILURE,
    EXIT_USAGE,
    json_path,
    print_error_document,
    print_json_document,
)
from depscan.commands.scan import (
    add_scan_options,
    internal_argv,
    resolved_namespace,
    tools_error,
)
from depscan.lib import pipeline
from depscan.lib.scan_directory import CONFIDENTIAL_OPTIONS

from depscan.lib.tomlparse import (  # noqa: F401 - DEST_TO_ENV re-exported for ``config show``
    CRYPTO_TABLE,
    CONFIG_SECTIONS,
    CLI_ONLY_KEYS,
    DEST_TO_ENV,
    FILE_ONLY_KEYS,
    IGNORED_KEYS,
    MOVED_TABLES,
    NAME_THE_FILE,
    NOT_FROM_PROJECT_KEYS,
    SECTION_OF_DEST,
    SEVEN_ONLY_KEYS,
    TOOLS_TABLE,
    UNITED_KEYS,
    USER_ONLY_KEYS,
    found_file_refusal,
    guarantees_on,
    is_found_project_config,
    key_status,
    option_values,
    user_config_path,
)

SOURCE_COMMAND_LINE = "command line"
SOURCE_CHECKS = "checks or profile"
SOURCE_ENVIRONMENT = "environment"
SOURCE_CONFIG_FILE = "depscan.toml"
SOURCE_USER_FILE = "user depscan.toml"
SOURCE_DEFAULT = "default"


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "config",
        help="Show the effective scan options, write a config file, or validate one.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)
    show = sub.add_parser(
        "show",
        help="Print every scan option with its value and its source.",
    )
    add_scan_options(show)
    init = sub.add_parser(
        "init",
        help=(
            "Write the effective scan options to the file a scan reads by default: "
            "$DEPSCAN_CONFIG, or .config/depscan.toml in the current directory."
        ),
    )
    init.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="text for people, json for scripts (default: text)",
    )
    validate = sub.add_parser(
        "validate",
        help=(
            "Check a depscan.toml: unknown keys with their line number are "
            "errors, a 6.x flat key is a warning naming its section."
        ),
    )
    validate.add_argument(
        "path",
        nargs="?",
        default=None,
        help=(
            "The file to validate. Default: the file the next scan here "
            "reads ($DEPSCAN_CONFIG, or .config/depscan.toml in the "
            "current directory)."
        ),
    )
    validate.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="text for people, json for scripts (default: text)",
    )


def run(args: argparse.Namespace) -> int:
    if args.subcommand == "init":
        return _run_init(args)
    if args.subcommand == "validate":
        return _run_validate(args)
    return _run_show(args)


def _internal_dests() -> list:
    """The internal option dests, in the internal parser's registration order.

    The help action's dest never receives a value, so dests the parsed
    namespace does not carry are dropped along with it.
    """
    parser = build_parser()
    namespace = parser.parse_args([])
    return [
        action.dest
        for action in parser._actions
        if action.dest != argparse.SUPPRESS and hasattr(namespace, action.dest)
    ]


def _file_data(path) -> dict:
    """One depscan.toml as a table, empty when it is missing or unreadable."""
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, "rb") as fp:
            return tomllib.load(fp)
    except (OSError, tomllib.TOMLDecodeError):
        return {}


def _file_dests(path, protected: Optional[set] = None) -> set:
    """The option dests one depscan.toml sets, in sectioned or flat form.

    ``protected`` is given for the file found in the directory the scan starts
    in, and leaves out the values the loader ignores there."""
    data = _file_data(path)
    tables = [data, *(data[name] for name in CONFIG_SECTIONS if isinstance(data.get(name), dict))]
    dests = {
        str(key).replace("-", "_")
        for table in tables
        for key, value in table.items()
        if not isinstance(value, dict)
    }
    if protected is not None:
        dests -= {
            dest
            for dest, value in option_values(data).items()
            if found_file_refusal(dest, value, protected)
        }
    return dests & set(SECTION_OF_DEST)


def _toml_dests(internal) -> set:
    """The dests the project's TOML file has set."""
    return _file_dests(getattr(internal, "config", None))


def _env_produced(argv: list, dest: str, env_var: str, internal) -> bool:
    """Whether ``env_var`` produced ``dest``'s value in the internal parse.

    The internal namespace is parsed again with the variable removed; when
    the dest's value changes, the variable produced it. Transformations the
    parser applies to the raw value (splitting, boolean parsing) are covered
    by the comparison for free.
    """
    original = os.environ.pop(env_var, None)
    try:
        without = build_parser().parse_args(list(argv))
    finally:
        if original is not None:
            os.environ[env_var] = original
    return getattr(without, dest, None) != getattr(internal, dest, None)


def _united_entry(args: argparse.Namespace, internal, dest: str, set_by: dict) -> dict:
    """The values of an internal package option from every source, which add to
    each other, with the highest ranking source that gave one."""
    command_line = getattr(internal, dest, None) if set_by.get(dest) else None
    env_var = {
        "internal_package_prefix": PREFIX_ENV,
        "internal_package_prefix_file": PREFIX_FILE_ENV,
    }[dest]
    environment = os.environ.get(env_var)
    config = getattr(internal, "internal_packages_config", None)
    from_files = config.get(dest) if config is not None else []
    values = [*(command_line or []), *([environment] if environment else []), *from_files]
    if command_line:
        source = SOURCE_COMMAND_LINE
    elif environment:
        source = SOURCE_ENVIRONMENT
    elif from_files:
        source = SOURCE_CONFIG_FILE if dest in _toml_dests(internal) else SOURCE_USER_FILE
    else:
        source = SOURCE_DEFAULT
    return {"value": values or None, "source": source}


def _option_sources(args: argparse.Namespace, internal, set_by: dict) -> dict:
    """Every internal option with its value and its source, named in the
    order the levels rank: the command line, the checks and profile, the
    environment, the project's depscan.toml, the user's depscan.toml and
    the defaults."""
    found = not getattr(args, "config", None) and is_found_project_config(internal.config or "")
    protected = guarantees_on(_file_data(user_config_path())) if found else None
    project_dests = _file_dests(internal.config, protected)
    user_dests = _file_dests(user_config_path()) - project_dests
    entries = {}
    for dest in _internal_dests():
        if dest in UNITED_KEYS:
            entries[dest] = _united_entry(args, internal, dest, set_by)
            continue
        if set_by.get(dest) == "command line":
            source = SOURCE_COMMAND_LINE
        elif dest in set_by:
            source = SOURCE_CHECKS
        elif (
            dest in DEST_TO_ENV
            and os.environ.get(DEST_TO_ENV[dest]) is not None
            and _env_produced(internal_argv(args), dest, DEST_TO_ENV[dest], internal)
        ):
            source = SOURCE_ENVIRONMENT
        elif dest in USER_ONLY_KEYS:
            # A project's file cannot set it.
            own = getattr(internal, dest) and dest in _file_dests(user_config_path())
            source = SOURCE_USER_FILE if own else SOURCE_DEFAULT
        elif dest in project_dests:
            source = SOURCE_CONFIG_FILE
        elif dest in user_dests:
            source = SOURCE_USER_FILE
        else:
            source = SOURCE_DEFAULT
        entries[dest] = {"value": getattr(internal, dest), "source": source}
    return entries


#: The bundled rule table's published location, as config show names it.
BUNDLED_RULES_LOCATION = "analysis_lib/data/exploitability_rules.yaml"
BUNDLED_FOCUS_RULES_LOCATION = "analysis_lib/data/focus_rules.yaml"


def _rules_origin(internal) -> dict:
    """Where the exploitability rule table of the next scan comes from."""
    path = getattr(internal, "exploitability_rules", None)
    if path:
        return {"source": "override", "path": str(path)}
    return {"source": "bundled", "path": BUNDLED_RULES_LOCATION}


def _focus_rules_origin(internal) -> dict:
    """Where the focus rule table of the next scan comes from."""
    path = getattr(internal, "focus_rules", None)
    if path:
        return {"source": "override", "path": str(path)}
    return {"source": "bundled", "path": BUNDLED_FOCUS_RULES_LOCATION}


def _crypto_origin(internal) -> dict:
    """Where the ``[crypto]`` table of the next scan comes from: the
    depscan.toml file that carries it, or nowhere when no table is set."""
    table = getattr(internal, "crypto", None) or {}
    path = getattr(internal, "config", None)
    if table and path and os.path.isfile(path):
        return {"source": SOURCE_CONFIG_FILE, "path": str(path).replace(os.sep, "/")}
    if table:
        return {"source": SOURCE_CHECKS}
    return {"source": "not set"}


def _run_show(args: argparse.Namespace) -> int:
    names = checks_table.parse_checks(getattr(args, "checks", None))
    unknown = checks_table.unknown_checks(names)
    if unknown:
        message = (
            f"depscan config show: unknown check {', '.join(unknown)}; known checks: "
            f"{', '.join(checks_table.CHECK_NAMES)}"
        )
        if args.format == "json":
            print_error_document(EXIT_USAGE, "config", message, {"unknownChecks": list(unknown)})
        else:
            print(message, file=sys.stderr)
        return EXIT_USAGE
    internal, set_by = resolved_namespace(args, checks_table.resolve(args))
    tools_message = tools_error(internal, "config show")
    if tools_message:
        if args.format == "json":
            print_error_document(EXIT_USAGE, "config", tools_message, None)
        else:
            print(tools_message, file=sys.stderr)
        return EXIT_USAGE
    from depscan.commands.scan import crypto_error

    crypto_message = crypto_error(internal, "config show")
    if crypto_message:
        if args.format == "json":
            print_error_document(EXIT_USAGE, "config", crypto_message, None)
        else:
            print(crypto_message, file=sys.stderr)
        return EXIT_USAGE
    from depscan.commands.scan import internal_packages_of

    _settings, internal_message = internal_packages_of(internal, "config show")
    if internal_message:
        if args.format == "json":
            print_error_document(EXIT_USAGE, "config", internal_message, None)
        else:
            print(internal_message, file=sys.stderr)
        return EXIT_USAGE
    entries = _option_sources(args, internal, set_by)
    tools = getattr(internal, "tools", None) or {}
    crypto_table = getattr(internal, "crypto", None) or {}
    crypto_origin = _crypto_origin(internal)
    origin = _rules_origin(internal)
    focus_origin = _focus_rules_origin(internal)
    if args.format == "json":
        print_json_document(
            {
                "options": entries,
                "tools": tools,
                "crypto": crypto_table,
                "cryptoSource": crypto_origin,
                "exploitabilityRules": origin,
                "focusRules": focus_origin,
            }
        )
        return 0
    name_width = max(len(dest) for dest in entries)
    source_width = max(len(entry["source"]) for entry in entries.values())
    print(f"{'option':<{name_width}}  {'source':<{source_width}}  value")
    for dest, entry in entries.items():
        value = json.dumps(entry["value"], default=str)
        source = entry["source"]
        print(f"{dest:<{name_width}}  {source:<{source_width}}  {value}")
    for tool, table in tools.items():
        print(f"[tools.{tool}] {json.dumps(table, default=str)}")
    if crypto_table:
        print(f"[crypto] {json.dumps(crypto_table, default=str)}")
    detail = f" ({crypto_origin['path']})" if crypto_origin.get("path") else ""
    print(f"Crypto table: {crypto_origin['source']}{detail}")
    print(f"Exploitability rules: {origin['path']} ({origin['source']})")
    print(f"Focus rules: {focus_origin['path']} ({focus_origin['source']})")
    return 0


#: The tables a depscan.toml may carry that name no option: the tool and
#: crypto tables are settings of their own, and the decisions file's tables
#: moved there (:data:`depscan.lib.tomlparse.MOVED_TABLES`).
_KNOWN_TABLES = frozenset(CONFIG_SECTIONS) | {TOOLS_TABLE, CRYPTO_TABLE}


class _KeyLocator:
    """Scans the text of a TOML document for the line each key sits on.

    tomllib keeps no positions, and ``config validate`` names the line of
    every problem, so the text is read beside the parse: the scanner follows
    table headers, dotted keys and inline tables to any depth, and steps over
    strings (basic, literal and multi-line), comments, arrays and scalars so
    a ``key =`` inside a value is never taken for a key. The text has already
    parsed as TOML, so the scanner assumes it is well formed and stops at the
    first surprise with what it found so far.
    """

    _BARE = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")

    def __init__(self, text: str) -> None:
        self.text = text
        self.size = len(text)
        self._starts = [0] + [index + 1 for index, char in enumerate(text) if char == "\n"]
        self.lines: Dict[Tuple[str, ...], int] = {}

    def _line_of(self, index: int) -> int:
        return bisect.bisect_right(self._starts, index)

    def _record(self, path: Tuple[str, ...], index: int) -> None:
        line = self._line_of(index)
        for length in range(1, len(path) + 1):
            self.lines.setdefault(path[:length], line)

    def _skip(self, index: int, newlines: bool) -> int:
        text, size = self.text, self.size
        while index < size:
            char = text[index]
            if char in " \t" or (newlines and char in "\r\n"):
                index += 1
            elif char == "#":
                while index < size and text[index] != "\n":
                    index += 1
            else:
                break
        return index

    def _string(self, index: int) -> Tuple[str, int]:
        """The string that starts at ``index`` and the index after it."""
        text = self.text
        quote = text[index]
        if text.startswith(quote * 3, index):
            end = index + 3
            while end < self.size:
                if quote == '"' and text[end] == "\\":
                    end += 2
                    continue
                if text.startswith(quote * 3, end):
                    # Up to two further quotes belong to the string.
                    end += 3
                    while end < self.size and text[end] == quote:
                        end += 1
                    return text[index + 3 : end - 3], end
                end += 1
            return text[index + 3 :], self.size
        end = index + 1
        while end < self.size and text[end] != quote and text[end] != "\n":
            end += 2 if quote == '"' and text[end] == "\\" else 1
        return text[index + 1 : end], min(end + 1, self.size)

    def _key(self, index: int) -> Tuple[List[str], int]:
        """A possibly dotted key at ``index``: its parts and the index after."""
        parts: List[str] = []
        while True:
            index = self._skip(index, False)
            if index >= self.size:
                break
            if self.text[index] in "\"'":
                part, index = self._string(index)
            else:
                start = index
                while index < self.size and self.text[index] in self._BARE:
                    index += 1
                part = self.text[start:index]
            parts.append(part)
            index = self._skip(index, False)
            if index < self.size and self.text[index] == ".":
                index += 1
                continue
            break
        return parts, index

    def _value(self, index: int, path: Tuple[str, ...]) -> int:
        """Step over one value, recording the keys of the inline tables in it
        under ``path``, and return the index after it."""
        text = self.text
        if index >= self.size:
            return index
        char = text[index]
        if char in "\"'":
            return self._string(index)[1]
        if char == "[":
            index += 1
            while True:
                index = self._skip(index, True)
                if index >= self.size:
                    return index
                if text[index] == "]":
                    return index + 1
                if text[index] == ",":
                    index += 1
                    continue
                before = index
                index = self._value(index, path)
                if index == before:
                    index += 1
        if char == "{":
            index += 1
            while True:
                index = self._skip(index, True)
                if index >= self.size:
                    return index
                if text[index] == "}":
                    return index + 1
                if text[index] == ",":
                    index += 1
                    continue
                start = index
                parts, index = self._key(index)
                index = self._skip(index, False)
                if not parts or index >= self.size or text[index] != "=":
                    index = max(index, start + 1)
                    continue
                inner = path + tuple(parts)
                self._record(inner, start)
                index = self._skip(index + 1, False)
                index = self._value(index, inner)
        while index < self.size and text[index] not in ",]}#\r\n":
            index += 1
        return index

    def locate(self) -> Dict[Tuple[str, ...], int]:
        """``{key path: first line}`` for every table, key and dotted prefix."""
        text, index, current = self.text, 0, ()
        while index < self.size:
            index = self._skip(index, True)
            if index >= self.size:
                break
            start = index
            if text[index] == "[":
                width = 2 if text.startswith("[[", index) else 1
                parts, index = self._key(index + width)
                current = tuple(parts)
                self._record(current, start)
                while index < self.size and text[index] != "]":
                    index += 1
                index += width
                continue
            parts, index = self._key(index)
            index = self._skip(index, False)
            if parts and index < self.size and text[index] == "=":
                path = current + tuple(parts)
                self._record(path, start)
                index = self._value(self._skip(index + 1, False), path)
            else:
                index = max(index, start + 1)
        return self.lines


def _toml_key_lines(text: str) -> Dict[Tuple[str, ...], int]:
    """The first line each table and key of a TOML document sits on, keyed by
    the full path of names (``("tools", "cdxgen", "args")``), whether it was
    written as a header, a dotted key or an inline table."""
    return _KeyLocator(text).locate()


def _line_note(key_lines: dict, path: Tuple[str, ...]) -> str:
    """`` at line N`` for the deepest part of ``path`` the text locates, or
    nothing when none is found."""
    for length in range(len(path), 0, -1):
        line = key_lines.get(tuple(path[:length]))
        if line:
            return f" at line {line}"
    return ""


def _validate_document(data: dict, key_lines: dict, path: str) -> Tuple[List[str], List[str]]:
    """The errors and warnings of one parsed depscan.toml.

    The key names come from the loader's own rules
    (:func:`depscan.lib.tomlparse.key_status`): an unknown key or a key in
    the wrong section is an error with its line number, while a 6.x flat
    key, a key this version ignores and a table that moved to the decisions
    file are warnings the file still loads with. The values come from the
    published schema, and the ``[tools]`` and ``[crypto]`` tables from the
    checks a scan makes of them before it starts."""
    errors: List[str] = []
    warnings: List[str] = []
    if os.path.realpath(path) != os.path.realpath(user_config_path()):
        for table in (data, data.get("scan")):
            for key in table if isinstance(table, dict) else ():
                reason = USER_ONLY_KEYS.get(str(key).replace("-", "_"))
                if reason:
                    warnings.append(f"the key '{key}' is ignored in this file: {reason}")
    if is_found_project_config(path):
        if data.get(TOOLS_TABLE):
            warnings.append(
                f"the table [{TOOLS_TABLE}] is ignored when a scan finds this file by itself: "
                f"it can run code of the project; {NAME_THE_FILE}"
            )
        protected = guarantees_on(_file_data(user_config_path()))
        sections = [data.get(name) for name in CONFIG_SECTIONS]
        for table in (data, *sections):
            for key, value in table.items() if isinstance(table, dict) else ():
                if isinstance(value, dict):
                    continue
                reason = found_file_refusal(str(key).replace("-", "_"), value, protected)
                if reason:
                    warnings.append(
                        f"the key '{key}' is ignored when a scan finds this file by itself: "
                        f"{reason}"
                    )
    for key, value in data.items():
        where = _line_note(key_lines, (str(key),))
        if key in MOVED_TABLES:
            warnings.append(
                f"the [{key}] table{where} moved: {MOVED_TABLES[key]}; its keys do nothing here"
            )
            continue
        if key in _KNOWN_TABLES:
            if not isinstance(value, dict):
                errors.append(f"[{key}]{where} must be a table; got {type(value).__name__}")
            continue
        if isinstance(value, dict):
            errors.append(
                f"unknown table [{key}]{where}; the known sections are "
                f"{', '.join(CONFIG_SECTIONS)}"
            )
            continue
        status, text = key_status(key, None)
        if status == "unknown":
            errors.append(f"unknown key '{key}'{where}")
        else:
            warnings.append(f"the key '{key}'{where} {text}")
    for section, values in data.items():
        if section not in CONFIG_SECTIONS or not isinstance(values, dict):
            continue
        for key in values:
            where = _line_note(key_lines, (str(section), str(key)))
            status, text = key_status(key, section)
            if status == "unknown":
                holds = list(CONFIG_SECTIONS[section])
                if section == "scan":
                    holds += [*FILE_ONLY_KEYS, *SEVEN_ONLY_KEYS]
                errors.append(
                    f"unknown key '{key}' in [{section}]{where}; this section holds "
                    f"{', '.join(dict.fromkeys(holds))}"
                )
            elif status == "misplaced":
                errors.append(f"the key '{key}' in [{section}]{where} {text}")
            elif status == "ignored":
                warnings.append(f"the key '{key}' in [{section}]{where} {text}")
    flagged = set()
    for error in config_schema_errors(data):
        location = tuple(str(part) for part in error.absolute_path)
        if error.validator == "additionalProperties":
            # The top level and the sections report their unknown names
            # above, with the keys each section holds.
            if len(location) == 0 or (len(location) == 1 and location[0] in CONFIG_SECTIONS):
                continue
            known = list(error.schema.get("properties", ()))
            for name in error.instance:
                if name not in known:
                    errors.append(
                        f"unknown key '{name}' in [{'.'.join(location)}]"
                        f"{_line_note(key_lines, (*location, str(name)))}; the keys are "
                        f"{', '.join(known)}"
                    )
            flagged.add(location[:1])
            continue
        flagged.add(location[:1])
        label = ".".join(location) if location else "the file"
        message = error.message
        if any(part.replace("-", "_") in CONFIDENTIAL_OPTIONS for part in location):
            # The schema's own message quotes the value.
            message = "the value has the wrong type"
        errors.append(f"{label}{_line_note(key_lines, location)}: {message}")
    for table, check in ((TOOLS_TABLE, _tools_problem), (CRYPTO_TABLE, _crypto_problem)):
        if table in data and (table,) not in flagged:
            problem = check(data[table])
            if problem:
                errors.append(f"{problem}{_line_note(key_lines, (table,))}")
    return errors, warnings


def config_schema_errors(data: dict) -> list:
    """The violations of the published ``depscan-config`` schema, sorted."""
    from analysis_lib.findings import schemas

    return schemas.validation_errors("depscan-config", data)


def _tools_problem(value) -> Optional[str]:
    """Why a ``[tools]`` table is unusable, or None."""
    from xbom_lib import tool_settings

    try:
        tool_settings.validate(value)
    except tool_settings.ToolSettingsError as exc:
        return str(exc)
    return None


def _crypto_problem(value) -> Optional[str]:
    """Why a ``[crypto]`` table is unusable, or None."""
    from depscan.lib import crypto_settings

    try:
        crypto_settings.validate(value)
    except crypto_settings.CryptoSettingsError as exc:
        return str(exc)
    return None


def _run_validate(args: argparse.Namespace) -> int:
    path = args.path or default_config_path()
    if not os.path.isfile(path):
        message = f"depscan config validate: {path} does not exist."
        if args.format == "json":
            print_error_document(EXIT_USAGE, "config", message, {"path": json_path(path)})
        else:
            print(message, file=sys.stderr)
        return EXIT_USAGE
    try:
        with open(path, "rb") as fp:
            text = fp.read().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        message = f"depscan config validate: {path} could not be read: {exc}"
        if args.format == "json":
            print_error_document(EXIT_USAGE, "config", message, {"path": json_path(path)})
        else:
            print(message, file=sys.stderr)
        return EXIT_USAGE
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        message = f"depscan config validate: {path} is not valid TOML: {exc}"
        if args.format == "json":
            print_error_document(EXIT_USAGE, "config", message, {"path": json_path(path)})
        else:
            print(message, file=sys.stderr)
        return EXIT_USAGE
    key_lines = _toml_key_lines(text)
    errors, warnings = _validate_document(data, key_lines, path)
    shown = path.replace(os.sep, "/")
    if errors:
        message = (
            f"depscan config validate: {path.replace(os.sep, '/')} is not a valid depscan.toml."
        )
        if args.format == "json":
            print_error_document(
                EXIT_USAGE,
                "config",
                message,
                {"path": json_path(path), "errors": errors, "warnings": warnings},
            )
        else:
            print(message, file=sys.stderr)
            for warning in warnings:
                print(f"{shown}: warning: {clean_line(warning)}", file=sys.stderr)
            for error in errors:
                print(f"{shown}: {clean_line(error)}", file=sys.stderr)
        return EXIT_USAGE
    if args.format == "json":
        print_json_document({"path": json_path(path), "valid": True, "warnings": warnings})
    else:
        print(f"{shown} is a valid depscan.toml.")
        for warning in warnings:
            print(f"{shown}: warning: {clean_line(warning)}")
    return 0


def default_config_path() -> str:
    """The configuration file a scan reads when ``--config`` is not given.

    This mirrors the ``--config`` default of the internal parser, so the file
    ``config init`` writes is the one the next scan in the same directory and
    environment loads.
    """
    return os.path.abspath(
        os.getenv("DEPSCAN_CONFIG") or os.path.join(os.getcwd(), ".config", "depscan.toml")
    )


def _run_init(args: argparse.Namespace) -> int:
    path = default_config_path()
    if os.path.exists(path):
        message = f"depscan config init: {path} already exists; not overwriting it."
        if args.format == "json":
            print_error_document(EXIT_FAILURE, "config", message, {"path": json_path(path)})
        else:
            print(message, file=sys.stderr)
        return EXIT_FAILURE
    internal = build_parser().parse_args(internal_argv(args))
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
    except OSError:
        written = False
    else:
        written = pipeline.write_config_file(vars(internal), path)
    if not written:
        message = f"depscan config init: {path} could not be written."
        if args.format == "json":
            print_error_document(EXIT_FAILURE, "config", message, {"path": json_path(path)})
        else:
            print(message, file=sys.stderr)
        return EXIT_FAILURE
    if args.format == "json":
        print_json_document({"written": json_path(path)})
    else:
        print(f"Wrote the effective scan options to {path.replace(os.sep, '/')}.")
    return 0
