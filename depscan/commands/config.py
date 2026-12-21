"""The ``depscan config`` verb: show effective options, write a config file,
validate one.

``config show`` accepts the scan options, builds the internal namespace the
same way the scan verb will (the v6 parser's environment-backed defaults,
the user's ``~/.config/depscan/depscan.toml``, the project's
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
next scan here would read), and reports unknown keys with their line
number, a 6.x flat key as one warning naming the section it moved to, and
a ``[policy]`` or ``[triage]`` table as moved to the decisions file. It
exits 0 when the file loads and carries no error, 2 when it does.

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
import json
import os
import sys
import tomllib
from typing import Dict, List, Tuple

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

from depscan.lib.tomlparse import (  # noqa: F401 - DEST_TO_ENV re-exported for ``config show``
    CRYPTO_TABLE,
    CONFIG_SECTIONS,
    CLI_ONLY_KEYS,
    DEST_TO_ENV,
    FILE_ONLY_KEYS,
    IGNORED_KEYS,
    SECTION_OF_DEST,
    TOOLS_TABLE,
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


def _file_dests(path) -> set:
    """The option dests one depscan.toml sets, in sectioned or flat form."""
    if not path or not os.path.isfile(path):
        return set()
    try:
        with open(path, "rb") as fp:
            data = tomllib.load(fp)
    except (OSError, tomllib.TOMLDecodeError):
        return set()
    dests = set()
    for key, value in data.items():
        if isinstance(value, dict) and key in CONFIG_SECTIONS:
            dests.update(str(sub).replace("-", "_") for sub in value)
        elif not isinstance(value, dict):
            dests.add(key.replace("-", "_"))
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


def _option_sources(args: argparse.Namespace, internal, set_by: dict) -> dict:
    """Every internal option with its value and its source, named in the
    order the levels rank: the command line, the checks and profile, the
    environment, the project's depscan.toml, the user's depscan.toml and
    the defaults."""
    project_dests = _toml_dests(internal)
    user_dests = _file_dests(user_config_path()) - project_dests
    entries = {}
    for dest in _internal_dests():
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
#: moved there.
_KNOWN_TABLES = frozenset(CONFIG_SECTIONS) | {TOOLS_TABLE, CRYPTO_TABLE}

#: The tables a 6.x or an early 7.0 depscan.toml may still carry, with
#: where their keys live now. A moved table is a warning, not an error: the
#: file loads and the keys it carries do nothing.
_MOVED_TABLES = {
    "policy": (
        "the gate lives in the decisions file (.depscan/decisions.toml) as "
        "[[expect]] and [[require]] entries, or on the command line as --fail-on"
    ),
    "triage": (
        "the triage decisions live in the decisions file "
        "(.depscan/decisions.toml) as [[triage]] entries, or are written by "
        "the depscan triage verb"
    ),
}


def _toml_key_lines(text: str) -> dict:
    """The first line each key of a TOML document sits on, as
    ``{(table, key): line}`` with the table spelled as the key's own
    parent (``""`` at the top level, ``tools`` inside ``[tools.cdxgen]``).

    tomllib keeps no line numbers, and ``config validate`` rejects an
    unknown key with its line, so the text is scanned beside the parse:
    headers name the current table and a ``key =`` line records the key.
    A line inside a multi-line array or string that happens to look like
    ``key =`` records a wrong line for that key, which only softens the
    message's pointer, never the verdict."""
    lines: Dict[Tuple[str, str], int] = {}
    current = ""
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            end = line.find("]")
            if end == -1:
                continue
            current = line[1:end].strip().strip('"')
            continue
        if "=" in line:
            key = line.split("=", 1)[0].strip().strip('"').strip("'")
            table = current.rsplit(".", 1)[0] if "." in current else current
            lines.setdefault((table, key), number)
    return lines


def _validate_document(data: dict, key_lines: dict, path: str) -> Tuple[List[str], List[str]]:
    """The errors and warnings of one parsed depscan.toml.

    An unknown key is an error with its line number; a 6.x flat option
    key, a key this version ignores, and a table that moved to the
    decisions file are warnings the file still loads with."""
    errors: List[str] = []
    warnings: List[str] = []
    for key, value in data.items():
        if isinstance(value, dict):
            if key in _KNOWN_TABLES or key in _MOVED_TABLES:
                if key in _MOVED_TABLES:
                    line = key_lines.get(("", key))
                    warnings.append(
                        f"the [{key}] table at line {line} moved to {_MOVED_TABLES[key]}; "
                        "its keys do nothing here"
                    )
                continue
            errors.append(
                f"unknown table [{key}] at line {key_lines.get(('', key))}; the known "
                f"sections are {', '.join(CONFIG_SECTIONS)}"
            )
            continue
        dest = str(key).replace("-", "_")
        line = key_lines.get(("", str(key)))
        if dest in IGNORED_KEYS:
            warnings.append(f"the key '{key}' at line {line} is ignored: {IGNORED_KEYS[dest]}")
            continue
        if dest in CLI_ONLY_KEYS:
            warnings.append(f"the key '{key}' at line {line} is ignored: {CLI_ONLY_KEYS[dest]}")
            continue
        if dest in SECTION_OF_DEST:
            warnings.append(
                f"the key '{key}' at line {line} uses the 6.x flat form; move it to "
                f"the [{SECTION_OF_DEST[dest]}] section. The flat form still loads"
            )
            continue
        if dest in FILE_ONLY_KEYS:
            warnings.append(
                f"the key '{key}' at line {line} uses the 6.x flat form; move it to "
                f"the [{FILE_ONLY_KEYS[dest]}] section. The flat form still loads"
            )
            continue
        if dest == "decisions":
            warnings.append(
                f"the key '{key}' at line {line} uses the 6.x flat form; move it to "
                "the [scan] section. The flat form still loads"
            )
            continue
        errors.append(f"unknown key '{key}' at line {line}")
    for section, values in data.items():
        if (
            not isinstance(values, dict)
            or section in (TOOLS_TABLE, CRYPTO_TABLE)
            or section in _MOVED_TABLES
        ):
            continue
        allowed = set(CONFIG_SECTIONS.get(section, ()))
        if section == "scan":
            allowed.update(FILE_ONLY_KEYS)
            allowed.add("decisions")
        for key in values:
            dest = str(key).replace("-", "_")
            line = key_lines.get((str(section), str(key)))
            if dest in IGNORED_KEYS or dest in CLI_ONLY_KEYS:
                continue
            if dest not in allowed:
                errors.append(
                    f"unknown key '{key}' in [{section}] at line {line}; this section "
                    f"holds {', '.join(CONFIG_SECTIONS.get(section, ()))}"
                )
    return errors, warnings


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
            for error in errors:
                print(f"{path.replace(os.sep, '/')}: {error}", file=sys.stderr)
        return EXIT_USAGE
    if args.format == "json":
        print_json_document({"path": json_path(path), "valid": True, "warnings": warnings})
    else:
        print(f"{path.replace(os.sep, '/')} is a valid depscan.toml.")
        for warning in warnings:
            print(f"{path.replace(os.sep, '/')}: {warning}")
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
