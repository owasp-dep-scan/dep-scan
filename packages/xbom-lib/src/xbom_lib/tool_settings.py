"""Per-tool settings from the ``[tools.<name>]`` tables of ``depscan.toml``.

A table gives one external tool extra command line arguments and environment
variables::

    [tools.golem]
    args = ["--dataflow-max-slices", "500"]
    env = { GOFLAGS = "-mod=mod" }

dep-scan appends ``args`` after its own arguments for that tool and merges
``env`` over the tool's environment. This module holds the one definition of
which tools take a table, which arguments dep-scan owns for each of them
(they are refused, so a report cannot end up where the adapters do not look),
and how the settings are read back out of a scan's options. The runners call
:func:`extra_args` and :func:`extra_env`; the scan verb calls :func:`validate`
before any scan work starts.

atom is not a tool of its own here: cdxgen runs it, and it is reached through
cdxgen's arguments. blint runs inside dep-scan's process and has no command
line to extend.
"""

import os
from typing import Any, Dict, List, Mapping, Optional, Tuple

from xbom_lib.events import clean_line

#: The tools dep-scan launches, and so the names a ``[tools.<name>]`` table
#: may use.
KNOWN_TOOLS: Tuple[str, ...] = ("cdxgen", "cdx-audit", "dosai", "golem", "kosi", "rusi")

#: The table keys a tool's table accepts.
TABLE_KEYS: Tuple[str, ...] = ("args", "env")

#: The arguments dep-scan builds itself for each tool, by name without the
#: leading dashes, with the reason each is refused. A name matches every
#: spelling of the flag (``-dir``, ``--dir``, ``--dir=value``), because Go
#: flag parsers accept both dash counts.
OWNED_ARGUMENTS: Dict[str, Dict[str, str]] = {
    "cdxgen": {
        "o": "the BOM path",
        "output": "the BOM path",
        "t": "the project types",
        "type": "the project types",
        "spec-version": "the CycloneDX version (dep-scan reads CycloneDX 1.x BOMs and "
        "writes 1.7; convert with cdx-convert for another version)",
        "profile": "the BOM profile (use --profile of depscan)",
        "lifecycle": "the lifecycle stage",
        "technique": "the techniques (use --technique of depscan)",
        "exclude-type": "the excluded types (use --exclude-type of depscan)",
        "introspect": "the introspection report",
        "introspect-json": "the introspection report path",
        "install-deps": "whether dependencies are installed (use --install-deps of depscan)",
        "no-install-deps": "whether dependencies are installed (use --install-deps of depscan)",
        "fail-on-error": "the failure mode (use --fail-on-error of depscan)",
        "no-recurse": "the project walk of a multi-project scan",
    },
    "cdx-audit": {
        "bom": "the input BOM",
        "bom-dir": "the input BOM directory",
        "report": "the report format",
        "report-file": "the report path",
        "direct-bom-audit": "the audit mode",
        "categories": "the rule categories",
        "private-namespace": "the private namespace (use --private-ns of depscan)",
        "offline": "the offline mode",
    },
    "dosai": {
        "path": "the input directory",
        "o": "the report path",
        "pattern-packs": "the pattern packs",
    },
    "golem": {
        "dir": "the input directory",
        "out": "the report path",
        "format": "the report format",
        "include-all-flows": "the flows dependency reachability needs",
        "roots": "the entry points",
        "reachable-symbols": "the symbols to trace",
        "max-paths-per-symbol": "the symbols to trace",
    },
    "kosi": {
        "dir": "the input directory",
        "out": "the report path",
        "backend": "the analysis backend",
        "callgraph": "the call graph mode",
        "dataflow": "the data flow mode",
    },
    "rusi": {
        "dir": "the input directory",
        "out": "the report path",
        "tests": "the test code scope",
    },
}

#: Argument name endings that are owned too. cdxgen writes one slices file per
#: kind (``--usages-slices-file`` and the others) at the places dep-scan reads.
OWNED_ARGUMENT_SUFFIXES: Dict[str, Tuple[str, ...]] = {"cdxgen": ("-slices-file",)}

#: The environment variables dep-scan sets for a tool to place its output,
#: refused in a table.
OWNED_ENV: Dict[str, Dict[str, str]] = {
    "cdxgen": {
        "ATOM_TOOLS_WORK_DIR": "the directory the OpenAPI document is written to",
        "ATOM_TOOLS_OPENAPI_FILENAME": "the name of the OpenAPI document",
        "CDXGEN_TEMP_DIR": "the temporary directory of the run",
    },
}

#: The ``--backend`` values rusi accepts.
RUSI_BACKENDS: Tuple[str, ...] = ("stable", "compiler")

#: The Go variable that opts golem and cdxgen's golem run into cgo.
CGO_ENV = "CGO_ENABLED"


class ToolSettingsError(ValueError):
    """The ``[tools]`` configuration is not usable; the message says why."""


def _flag_name(token: str) -> Optional[str]:
    """The name of an option token without its dashes and value, or None for
    a token that is not an option (a value)."""
    if not token.startswith("-") or token in ("-", "--"):
        return None
    return token.lstrip("-").split("=", 1)[0]


def owned_reason(tool: str, token: str) -> Optional[str]:
    """Why dep-scan owns the argument ``token`` for ``tool``, or None."""
    name = _flag_name(token)
    if name is None:
        return None
    reason = OWNED_ARGUMENTS.get(tool, {}).get(name)
    if reason:
        return reason
    for suffix in OWNED_ARGUMENT_SUFFIXES.get(tool, ()):
        if name.endswith(suffix):
            return "the slices file location"
    return None


def known_tools_text() -> str:
    """The known tool names for an error message."""
    return ", ".join(KNOWN_TOOLS)


def _check_args(tool: str, args: Any) -> Tuple[str, ...]:
    where = f"[tools.{tool}] args"
    if isinstance(args, str) or not isinstance(args, (list, tuple)):
        raise ToolSettingsError(
            f"{where} must be a list of strings, for example "
            f'args = ["--flag", "value"]; got {type(args).__name__}'
        )
    for index, item in enumerate(args):
        if not isinstance(item, str):
            raise ToolSettingsError(
                f"{where} must hold only strings; item {index + 1} is {type(item).__name__}"
            )
        if "\x00" in item:
            raise ToolSettingsError(f"{where} item {index + 1} contains a NUL character")
        reason = owned_reason(tool, item)
        if reason:
            raise ToolSettingsError(
                f"{where}: {item.split('=', 1)[0]} is set by dep-scan for {tool} "
                f"({reason}) and cannot be passed here"
            )
    if tool == "rusi":
        backend, _rest = split_option(tuple(args), "backend")
        if backend is not None and backend not in RUSI_BACKENDS:
            raise ToolSettingsError(
                f"{where}: --backend must be one of {', '.join(RUSI_BACKENDS)}; got {backend!r}"
            )
    return tuple(args)


def _check_env(tool: str, env: Any) -> Dict[str, str]:
    where = f"[tools.{tool}] env"
    if not isinstance(env, Mapping):
        raise ToolSettingsError(
            f'{where} must be a table of strings, for example env = {{ NAME = "value" }}; '
            f"got {type(env).__name__}"
        )
    checked: Dict[str, str] = {}
    for name, value in env.items():
        if not isinstance(name, str) or not name or "=" in name or "\x00" in name:
            raise ToolSettingsError(f"{where} has the unusable variable name {name!r}")
        if not isinstance(value, str):
            raise ToolSettingsError(
                f"{where}.{name} must be a string; got {type(value).__name__}. "
                f'Quote the value, for example {name} = "1".'
            )
        if "\x00" in value:
            raise ToolSettingsError(f"{where}.{name} contains a NUL character")
        reason = OWNED_ENV.get(tool, {}).get(name)
        if reason:
            raise ToolSettingsError(
                f"{where}: {name} is set by dep-scan for {tool} ({reason}) and cannot be set here"
            )
        checked[name] = value
    return checked


def validate(tools: Any) -> Dict[str, Dict[str, Any]]:
    """Check a ``tools`` configuration and return it normalized.

    The result maps each tool that has a table to ``{"args": tuple, "env":
    dict}``, with both keys present. An empty or missing configuration gives
    an empty dict.

    :raises ToolSettingsError: for a configuration that is not a table of
        tables, an unknown tool (the message lists the known ones), an unknown
        key, a value of the wrong type, an argument dep-scan owns for the tool
        or an environment variable it owns.
    """
    if tools is None:
        return {}
    if not isinstance(tools, Mapping):
        raise ToolSettingsError(
            f"[tools] must be a table with one [tools.<name>] table per tool; "
            f"got {type(tools).__name__}"
        )
    normalized: Dict[str, Dict[str, Any]] = {}
    for tool, table in tools.items():
        if tool not in KNOWN_TOOLS:
            raise ToolSettingsError(
                f"[tools.{clean_line(str(tool))}] is not a tool dep-scan runs; the known tools are "
                f"{known_tools_text()}. atom is reached through the cdxgen arguments."
            )
        if not isinstance(table, Mapping):
            raise ToolSettingsError(
                f"[tools.{tool}] must be a table with the keys {', '.join(TABLE_KEYS)}; "
                f"got {type(table).__name__}"
            )
        unknown = [key for key in table if key not in TABLE_KEYS]
        if unknown:
            raise ToolSettingsError(
                f"[tools.{tool}] has the unknown key {unknown[0]!r}; "
                f"the keys are {', '.join(TABLE_KEYS)}"
            )
        normalized[tool] = {
            "args": _check_args(tool, table.get("args", ())),
            "env": _check_env(tool, table.get("env", {})),
        }
    return normalized


def settings(options: Any) -> Dict[str, Dict[str, Any]]:
    """The validated settings of a scan's options (a dict or a namespace)."""
    if options is None:
        return {}
    tools = options.get("tools") if hasattr(options, "get") else getattr(options, "tools", None)
    return validate(tools)


def extra_args(options: Any, tool: str) -> List[str]:
    """The arguments the ``tools`` configuration adds for ``tool``."""
    return list(settings(options).get(tool, {}).get("args", ()))


def extra_env(options: Any, tool: str) -> Dict[str, str]:
    """The environment variables the ``tools`` configuration adds for ``tool``."""
    return dict(settings(options).get(tool, {}).get("env", {}))


def cgo_opt_in(options: Any) -> bool:
    """Whether the configuration asks for cgo while golem loads Go packages.

    The opt-in is ``CGO_ENABLED = "1"`` in the environment of ``[tools.golem]``.
    cgo stays off for every run that does not carry it.
    """
    return extra_env(options, "golem").get(CGO_ENV) == "1"


def split_option(args: Tuple[str, ...], name: str) -> Tuple[Optional[str], Tuple[str, ...]]:
    """Take the option ``name`` (``--name value`` or ``--name=value``) out of
    ``args``. Returns the value of its last occurrence, or None, and the
    arguments without any occurrence.
    """
    value: Optional[str] = None
    rest: List[str] = []
    index = 0
    while index < len(args):
        token = args[index]
        if _flag_name(token) == name:
            if "=" in token:
                value = token.split("=", 1)[1]
            elif index + 1 < len(args):
                value = args[index + 1]
                index += 1
            index += 1
            continue
        rest.append(token)
        index += 1
    return value, tuple(rest)


#: Environment variables that chose a tool setting before the [tools]
#: tables existed, with the table entry that replaces each.
RETIRED_ENV: Dict[str, str] = {
    "DEPSCAN_RUSI_BACKEND": '[tools.rusi] args = ["--backend", "<stable|compiler>"]',
    "DEPSCAN_GO_ANALYZER_NETWORK": '[tools.golem] env = { GOPROXY = "off" } for no network',
    "DEPSCAN_GO_ANALYZER_CGO": '[tools.golem] env = { CGO_ENABLED = "1" }',
}


def retired_env_messages(environ: Optional[Mapping[str, str]] = None) -> List[str]:
    """One message for each retired variable that is set, naming the table
    entry that replaces it, because dep-scan no longer reads it."""
    environ = os.environ if environ is None else environ
    return [
        f"{name} is no longer read; use {replacement} in depscan.toml"
        for name, replacement in RETIRED_ENV.items()
        if environ.get(name)
    ]


def describe(options: Any) -> Dict[str, Dict[str, bool]]:
    """Which tools received extra arguments or environment, without values.

    The manifest records this: ``{"golem": {"args": true, "env": false}}``
    for a tool with arguments and no environment. A tool with neither is left
    out. An unusable configuration describes as empty.
    """
    try:
        current = settings(options)
    except ToolSettingsError:
        return {}
    described = {}
    for tool, table in current.items():
        entry = {"args": bool(table["args"]), "env": bool(table["env"])}
        if entry["args"] or entry["env"]:
            described[tool] = entry
    return described
