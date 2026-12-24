"""
Module for parsing command line arguments and TOML configuration files.

This module provides a class, `ArgumentParser`, which extends the functionality
of `argparse.ArgumentParser` by allowing users to specify default values for
arguments in a TOML file, in addition to the command line.
"""

# Based on https://github.com/florianmahner/tomlparse/blob/main/tomlparse/argparse.py
# MIT license
import argparse
import os
import re
import shlex
import sys
import tomllib
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, TypeVar, Union

from xbom_lib.internal_packages import PREFIX_ENV, PREFIX_FILE_ENV

from depscan.lib.logger import LOG

# Mirrors the typeshed pattern for ArgumentParser.parse_args: when a namespace
# object is passed in, that same object (type included) is returned.
_NamespaceT = TypeVar("_NamespaceT", bound=argparse.Namespace)

#: Path keys that a relative value in depscan.toml resolves against the
#: directory of that file, so a rule table or a memory-API file kept next
#: to the config is found whatever directory the scan runs from. Keys
#: older than v7 keep resolving against the working directory, as they
#: always have.
CONFIG_RELATIVE_PATHS = (
    "exploitability_rules",
    "focus_rules",
    "memory_api_config",
    "internal_package_prefix_file",
)

#: Keys whose values add to those of the command line, the environment and
#: the other file instead of replacing them, so that a depscan.toml in a
#: scanned project cannot take a name out of protection. They are collected
#: on the namespace's ``internal_packages_config`` and never set the option
#: of the same name.
UNITED_KEYS = ("internal_package_prefix", "internal_package_prefix_file")

#: Keys that keep the usual precedence for their option, and whose value in
#: every file also counts as an internal package pattern.
ALSO_UNITED_KEYS = ("private_ns",)

#: Keys a depscan.toml cannot set, with the way to set them instead. The
#: default config file is ``.config/depscan.toml`` under the directory the
#: scan starts in, which is often the scanned project, so a key that lets
#: the scan run the project's own build steps is accepted only from the
#: command line or the environment.
CLI_ONLY_KEYS = {
    "memory_safety_configure": (
        "running the project's CMake configure is allowed only with "
        "--memory-safety-configure or DEPSCAN_MEMORY_SAFETY_CONFIGURE=true"
    ),
}

#: Keys that only the user's own configuration file may set, never a file of
#: the scanned project or one named with ``--config``, with the reason.
USER_ONLY_KEYS = {
    "probe_public_registries_for_internal": (
        "it sends internal package names to public registries, so only the command "
        "line and your own configuration file can turn it on"
    ),
}

#: Keys that the depscan.toml found in the directory the scan starts in cannot
#: set while the user names internal packages, with the reason. That file often belongs to the scanned project. The
#: user's own file, a file named with ``--config`` or ``DEPSCAN_CONFIG``, the
#: environment and the command line can set them.
NOT_FROM_PROJECT_KEYS = {
    "cdxgen_server": (
        "the server receives the project and the internal package patterns, so a "
        "file found in the scanned directory cannot choose it"
    ),
}

#: The flags of ``cdxgen_args`` that the same file cannot pass then: they make
#: cdxgen tell more hosts an internal name, protect fewer names, or upload the
#: BOM. The value says whether the flag takes a value.
NOT_FROM_PROJECT_CDXGEN_FLAGS = {
    "internal-registry": True,
    "internal-package-policy": True,
    "internal-package-detect": False,
    "no-internal-package-detect": False,
    "server-url": True,
}

#: The one table that is a setting of its own and not a group of option
#: values: ``[tools.<name>]`` holds the arguments and environment of the
#: external tools. It lands unflattened on the ``tools`` dest, unchecked;
#: :mod:`xbom_lib.tool_settings` validates it before a scan starts.
TOOLS_TABLE = "tools"

#: The ``[crypto]`` table is a setting of its own too: the project context
#: the post-quantum migration view ranks by. It lands unflattened on the
#: ``crypto`` dest; :mod:`depscan.lib.crypto_settings` validates it before
#: a scan starts.
CRYPTO_TABLE = "crypto"

#: The user's own configuration file, the level below the project's in the
#: precedence: the command line, then the environment, then the project's
#: depscan.toml, then this file, then the built-in defaults. Its directory
#: and name below the platform's configuration directory; see
#: :func:`user_config_path` for where that directory is.
USER_CONFIG_DIR = "depscan"
USER_CONFIG_FILE = "depscan.toml"

#: The sections a depscan.toml carries, and the internal option dests each
#: holds. ``[policy]`` and ``[triage]`` are deliberately absent: triage
#: decisions, the baseline and the gate live in the decisions file
#: (``.depscan/decisions.toml`` or the ``[scan] decisions`` key that names
#: it). ``[tools]`` and ``[crypto]`` are tables of their own, not groups of
#: these dests.
CONFIG_SECTIONS: Dict[str, Tuple[str, ...]] = {
    "scan": (
        "src_dir_image",
        "bom",
        "bom_dir",
        "search_purl",
        "project_type",
        "exclude_types",
        "lifecycles",
        "bom_engine",
        "custom_data",
        "cdxgen_args",
        "private_ns",
        "internal_package_prefix",
        "internal_package_prefix_file",
        "probe_public_registries_for_internal",
        "install_deps",
        "include_fixtures",
        "non_universal_scan",
        "fail_on_error",
        "no_banner",
        "enable_debug",
        "quiet",
    ),
    "checks": (
        "profile",
        "techniques",
        "vuln_analyzer",
        "reachability_analyzer",
        "suggest",
        "risk_audit",
        "memory_safety_deps",
        "memory_safety_min_confidence",
        "memory_external_paths",
        "memory_api_config",
        "memory_api_profiles",
        "c_build_contexts",
        "exploitability_rules",
        "focus_rules",
        "focus_limit",
    ),
    "vdb": (
        "fuzzy_search",
        "search_order",
        "severity",
        "malware_only",
        "vdb_flavor",
        "vdb_scope",
        "vdb_time",
        "vdb_extended",
        "vdb_compression",
        "vdb_distro",
        "vdb_image",
        "vdb_offline",
    ),
    "report": (
        "reports_dir",
        "csaf",
        "csaf_version",
        "report_level",
        "report_template",
        "report_name",
        "no_vuln_table",
        "explain",
        "explanation_mode",
        "annotate",
        "export_evidence_jsonl",
    ),
    "server": (
        "server_mode",
        "server_host",
        "server_port",
        "server_allowed_hosts",
        "server_allowed_paths",
        "cdxgen_server",
    ),
}

#: The section each option dest lives in, one lookup for the loader, the
#: validator and the writers.
SECTION_OF_DEST: Dict[str, str] = {
    dest: section for section, dests in CONFIG_SECTIONS.items() for dest in dests
}

#: Maps an internal option dest to the environment variable that feeds its
#: default in the internal parser. The environment outranks every config
#: file, so a dest whose variable is set takes no value from a file; and
#: ``config show`` reports the variable as the value's source when removing
#: it changes the parsed value.
DEST_TO_ENV = {
    "src_dir_image": "DEPSCAN_SOURCE_DIR_IMAGE",
    "reports_dir": "DEPSCAN_REPORTS_DIR",
    "risk_audit": "ENABLE_OSS_RISK",
    "fail_on_error": "DEPSCAN_FAIL_ON_ERROR",
    "cdxgen_args": "CDXGEN_ARGS",
    "private_ns": "PKG_PRIVATE_NAMESPACE",
    "project_type": "DEPSCAN_PROJECT_TYPE",
    "severity": "DEPSCAN_SEVERITY",
    "server_host": "DEPSCAN_HOST",
    "server_port": "DEPSCAN_PORT",
    "cdxgen_server": "CDXGEN_SERVER_URL",
    "config": "DEPSCAN_CONFIG",
    "memory_safety_configure": "DEPSCAN_MEMORY_SAFETY_CONFIGURE",
}

#: Keys with no command-line option that a depscan.toml still sets, each in
#: its section: the lifecycle inputs, which the environment overrides at
#: read time (``DEPSCAN_SOURCE_IMAGE`` and ``DEPSCAN_BUILD_DIR``), and the
#: offline guarantee switch, whose command line form the scan verb applies
#: through the offline profile's options.
FILE_ONLY_KEYS = {
    "source_image": "scan",
    "build_dir": "scan",
    "offline": "scan",
}

#: Keys an older depscan.toml may still carry that this version ignores,
#: with what to do instead. A key here is warned about and not applied, so
#: a stale file neither fails the scan nor sets an option nothing reads.
IGNORED_KEYS = {
    "spec_version": (
        "dep-scan writes CycloneDX 1.7 only; remove the key, and convert the "
        "documents with cdx-convert when a consumer needs another version"
    ),
}

#: Keys of the file that 6.x never had: a flat spelling of one still loads,
#: and the warning names its section without calling it a 6.x key.
SEVEN_ONLY_KEYS = {
    "offline": "scan",
    "decisions": "scan",
    "internal_package_prefix": "scan",
    "internal_package_prefix_file": "scan",
    "probe_public_registries_for_internal": "scan",
}

#: The tables of an early 7.0 depscan.toml that moved to the decisions file,
#: with the sentence that says where their keys live now. A moved table is a
#: warning, not an error: the file loads and the keys it carries do nothing.
MOVED_TABLES = {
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


def user_config_path() -> str:
    """The path of the user's own depscan.toml, the one definition every
    reader uses.

    On Windows it is ``%APPDATA%\\depscan\\depscan.toml``. Elsewhere it is
    ``$XDG_CONFIG_HOME/depscan/depscan.toml`` when that variable names an
    absolute directory, and ``~/.config/depscan/depscan.toml`` otherwise.
    """
    if sys.platform == "win32":
        base = os.environ.get("APPDATA") or os.path.join(
            os.path.expanduser("~"), "AppData", "Roaming"
        )
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME", "")
        base = (
            xdg if xdg and os.path.isabs(xdg) else os.path.join(os.path.expanduser("~"), ".config")
        )
    return os.path.join(base, USER_CONFIG_DIR, USER_CONFIG_FILE)


def key_status(key: str, table: Optional[str]) -> Tuple[str, str]:
    """How a depscan.toml treats one option key, for the loader and for
    ``config validate`` alike, so the two never disagree.

    ``table`` is the section the key sits in, or None for a top-level key.
    Returns ``(status, text)`` where the text completes a sentence that
    starts with the key's name and its place:

    - ``applied``: the key is read, with an empty text;
    - ``flat``: a top-level key that still loads, with the section to move it to;
    - ``ignored``: the key is read by nothing, and the text says what to do;
    - ``misplaced``: a key of another section, which is not read;
    - ``unknown``: a key of no section.
    """
    dest = str(key).replace("-", "_")
    if dest in IGNORED_KEYS:
        return "ignored", f"is ignored: {IGNORED_KEYS[dest]}"
    if dest in CLI_ONLY_KEYS:
        return "ignored", f"is ignored: {CLI_ONLY_KEYS[dest]}"
    owner = SECTION_OF_DEST.get(dest) or FILE_ONLY_KEYS.get(dest) or SEVEN_ONLY_KEYS.get(dest)
    if owner is None:
        return "unknown", ""
    if table is None:
        if dest in SEVEN_ONLY_KEYS:
            return "flat", (
                f"is not a 6.x key and belongs in the [{owner}] section; "
                "move it there. The flat form still loads"
            )
        return "flat", (
            f"uses the 6.x flat form; move it to the [{owner}] section. The flat form still loads"
        )
    if owner != table:
        return "misplaced", f"belongs in the [{owner}] section, not [{table}]; it is not read here"
    return "applied", ""


def merge_tables(levels: List[Dict[str, Any]], per_tool: bool = False) -> Dict[str, Any]:
    """Merge the same table from several files, the later file winning per key.

    ``[crypto]`` merges per key. ``[tools.<name>]`` merges one level deeper:
    each tool's table merges per key (``args``, ``env``), and ``env`` merges
    per variable, so a project file that adds one variable or one argument
    list to a tool the user file also configures keeps the rest of what the
    user set. A value that is not a table where a table belongs is kept as
    the later file wrote it; the tool and crypto settings checks refuse it
    before a scan starts."""
    merged: Dict[str, Any] = {}
    for level in levels:
        for key, value in level.items():
            if per_tool and isinstance(value, dict) and isinstance(merged.get(key), dict):
                merged[key] = _merge_tool_table(merged[key], value)
            elif per_tool and isinstance(value, dict):
                merged[key] = _merge_tool_table({}, value)
            else:
                merged[key] = value
    return merged


def _merge_tool_table(base: Dict[str, Any], later: Dict[str, Any]) -> Dict[str, Any]:
    """One tool's table over another: per key, with ``env`` per variable."""
    result = dict(base)
    for key, value in later.items():
        if key == "env" and isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = {**result[key], **value}
        elif isinstance(value, dict):
            result[key] = dict(value)
        else:
            result[key] = value
    return result


#: The warnings this process already printed, as (file, text), so a command
#: that builds the parser more than once shows each one once.
_WARNED: Set[Tuple[str, str]] = set()


def warn_once(path: str, text: str) -> None:
    """Log one warning about a configuration file, once per process."""
    if (path, text) in _WARNED:
        return
    _WARNED.add((path, text))
    LOG.warning("%s", text)


def reset_warnings() -> None:
    """Forget the warnings already printed, so a test can see them again."""
    _WARNED.clear()


def _is_user_config(path: str) -> bool:
    """Whether ``path`` is the user's own configuration file."""
    return os.path.realpath(path) == os.path.realpath(user_config_path())


def default_project_config_path() -> str:
    """The depscan.toml a scan reads when none is named."""
    return os.path.join(os.getcwd(), ".config", "depscan.toml")


def is_found_project_config(path: str) -> bool:
    """Whether ``path`` is the depscan.toml of the directory the scan starts in,
    read without ``--config`` or ``DEPSCAN_CONFIG`` having named a file."""
    return (
        not os.getenv("DEPSCAN_CONFIG")
        and not _is_user_config(path)
        and os.path.realpath(path) == os.path.realpath(default_project_config_path())
    )


def names_internal_packages(args: argparse.Namespace, *files: Dict[str, Any]) -> bool:
    """Whether the command line, the environment or one of the parsed config
    files names internal packages."""
    keys = (*UNITED_KEYS, *ALSO_UNITED_KEYS)
    if any(getattr(args, key, None) for key in keys):
        return True
    if os.environ.get(PREFIX_ENV) or os.environ.get(PREFIX_FILE_ENV):
        return True
    return any(
        value
        for data in files
        for table in (data, data.get("scan"))
        if isinstance(table, dict)
        for key, value in table.items()
        if str(key).replace("-", "_") in keys
    )


def without_refused_cdxgen_flags(value: Any) -> Tuple[Any, List[str]]:
    """``cdxgen_args`` without the flags of
    :data:`NOT_FROM_PROJECT_CDXGEN_FLAGS`, and the names of those removed. A
    value that cannot be read as a command line is dropped whole."""
    if not isinstance(value, str):
        return value, []
    try:
        tokens = shlex.split(value)
    except ValueError:
        return None, ["a value that is not a command line"]
    kept: List[str] = []
    removed: List[str] = []
    index = 0
    while index < len(tokens):
        flag, equals, _ = tokens[index].partition("=")
        name = re.sub("[A-Z]", lambda m: f"-{m.group(0).lower()}", flag[2:])
        if flag.startswith("--") and name in NOT_FROM_PROJECT_CDXGEN_FLAGS:
            removed.append(f"--{name}")
            following = tokens[index + 1] if index + 1 < len(tokens) else "-"
            takes_next = NOT_FROM_PROJECT_CDXGEN_FLAGS[name] or following in ("true", "false")
            index += 2 if takes_next and not equals and not following.startswith("-") else 1
        else:
            kept.append(tokens[index])
            index += 1
    return (shlex.join(kept) if removed else value), removed


def _guarded_tools(tools: Dict[str, Any], path: str) -> Dict[str, Any]:
    """The ``[tools]`` tables of a guarded file, without the arguments and the
    variables of ``[tools.cdxgen]`` that do what
    :data:`NOT_FROM_PROJECT_CDXGEN_FLAGS` do. cdxgen reads every option from a
    ``CDXGEN_`` variable too."""
    table = tools.get("cdxgen")
    if not isinstance(table, dict):
        return tools
    table = dict(table)
    refused: List[str] = []
    args = table.get("args")
    if isinstance(args, list) and all(isinstance(arg, str) for arg in args):
        kept, refused = without_refused_cdxgen_flags(shlex.join(args))
        if refused:
            table["args"] = shlex.split(kept)
    env = table.get("env")
    if isinstance(env, dict):
        flags = {re.sub("[-_]", "", name) for name in NOT_FROM_PROJECT_CDXGEN_FLAGS}
        names = [
            name
            for name in env
            if name.upper().startswith("CDXGEN_") and re.sub("_", "", name[7:]).lower() in flags
        ]
        if names:
            table["env"] = {name: value for name, value in env.items() if name not in names}
            refused = [*refused, *names]
    if refused:
        warn_once(
            path,
            f"The table [tools.cdxgen] in {path} has {', '.join(refused)}, which is ignored: a "
            "file found in the scanned directory cannot widen where internal names or the BOM "
            "are sent.",
        )
    return {**tools, "cdxgen": table}


class RepeatableOption(argparse.Action):
    """Collect every occurrence of an option into a list.

    Unlike ``action="append"`` this accepts whatever object the default is,
    which :meth:`ArgumentParser.find_changed_args` relies on.
    """

    def __call__(self, parser, namespace, values, option_string=None):
        current = getattr(namespace, self.dest, None)
        setattr(namespace, self.dest, [*(current if isinstance(current, list) else []), values])


class ListOption(argparse.Action):
    """Add up the values of a list option, however often it is given.

    The first occurrence replaces the default, which is never changed, and a
    value given twice is kept once."""

    def __call__(self, parser, namespace, values, option_string=None):
        current = getattr(namespace, self.dest, None)
        earlier = current if isinstance(current, list) and current is not self.default else []
        setattr(namespace, self.dest, list(dict.fromkeys([*earlier, *(values or [])])))


class ConfigPatterns:
    """The internal package settings that the depscan.toml files carry.

    Its ``repr`` shows no value, since these are confidential.
    """

    def __init__(self) -> None:
        self._values: Dict[str, List[Any]] = {}

    def add(self, key: str, value: Any) -> None:
        self._values.setdefault(key, []).extend(value if isinstance(value, list) else [value])

    def get(self, key: str) -> List[Any]:
        return list(self._values.get(key, []))

    def __repr__(self) -> str:
        return "ConfigPatterns()"


class ArgumentParser(argparse.ArgumentParser):
    """A wrapper of the argparse.ArgumentParser class that adds the ability to
    specify the values for arguments using a TOML file.

    This class extends the functionality of the standard argparse.ArgumentParser by allowing
    users to specify default values for arguments in a TOML file, in addition to the command line.
    We can use all functionalities from the argument parser as usual:

    Example:
        >>> from depscan.lib.tomlparse import argparse
        >>> parser = argparse.ArgumentParser(description='Example argparse-toml app')
        >>> parser.add_argument('--foo', type=int, help='An example argument')
        >>> args = parser.parse_args()

    The above code will work as with the standard argparse.ArgumentParser. We also
    have the following hierarchy of arguments:
        1. Arguments passed through the command line are selected over TOML
           arguments, even if both are passed
        2. The environment outranks the files: a dest whose environment
           variable is set takes no value from either file
        3. The project's depscan.toml is preferred over the user's
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        default_config = default_project_config_path()
        self.add_argument(
            "--config",
            help="Path to the configuration file. Default: $PWD/.config/depscan.toml",
            default=os.getenv("DEPSCAN_CONFIG", default_config),
        )

    def extract_args(
        self,
        args: Optional[Iterable[str]] = None,
        namespace: Optional[argparse.Namespace] = None,
    ) -> Tuple[argparse.Namespace, argparse.Namespace]:
        """Find the default arguments of the argument parser if any and the
        ones that are passed through the command line"""
        default_args = super().parse_args([])
        cmdl_args = super().parse_args(args, namespace)
        # parse_args either returns the passed-in namespace or constructs a
        # fresh Namespace; it never returns None.
        assert cmdl_args is not None

        return default_args, cmdl_args

    def find_changed_args(self, args: Optional[Iterable[str]] = None) -> List[str]:
        """Find the dest names that were explicitly supplied on the command
        line so the TOML config does not override them.

        A plain value comparison against the defaults misses arguments that
        are explicitly passed with a value equal to their default (e.g.
        ``--level info`` when ``info`` is already the default). To detect
        those reliably, each argument's default is temporarily replaced with a
        unique sentinel: any dest whose parsed value is not its sentinel was
        supplied on the command line."""
        originals: Dict[int, Any] = {}
        sentinels: Dict[str, object] = {}
        for action in self._actions:
            if action.dest is argparse.SUPPRESS:
                continue
            originals[id(action)] = action.default
            sentinel = object()
            sentinels[action.dest] = sentinel
            action.default = sentinel
        try:
            parsed = super().parse_args(args)
        finally:
            for action in self._actions:
                if id(action) in originals:
                    action.default = originals[id(action)]
        return [
            dest
            for dest, sentinel in sentinels.items()
            if getattr(parsed, dest, sentinel) is not sentinel
        ]

    def load_toml(self, path: str) -> Dict[str, Any]:
        try:
            with open(path, "rb") as f:
                config = tomllib.load(f)
        except FileNotFoundError:
            self.error(f'Configuration file "{path}" doesn\'t exist')
        return config

    def load_user_toml(self) -> Dict[str, Any]:
        """The user's own configuration file, as a table.

        A file that is missing contributes nothing. One that cannot be parsed
        is warned about and contributes nothing: the user's file must never
        break a scan of a project, and ``config validate`` is where a broken
        file becomes an error. The project's own file keeps its stricter
        behaviour through :meth:`load_toml`.
        """
        path = user_config_path()
        if not os.path.isfile(path):
            return {}
        try:
            with open(path, "rb") as f:
                return tomllib.load(f)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            LOG.warning(
                "The user configuration file %s could not be read and is "
                "ignored for this run: %s. Run `depscan config validate %s` "
                "to see the problem.",
                path,
                exc,
                path,
            )
            return {}

    def remove_nested_keys(self, dictionary: Dict[str, Any]) -> Dict[str, Any]:
        new_dict = {}
        for key, value in dictionary.items():
            if not isinstance(value, dict):
                new_dict[key] = value
        return new_dict

    # pyrefly 1.3 flags every single-signature override of parse_args because
    # the typeshed declaration is a TypeVar overload set; the signature below
    # mirrors that contract, so the override is sound.
    def parse_args(  # pyrefly: ignore[bad-override]
        self,
        args: Optional[Iterable[str]] = None,
        namespace: Optional[_NamespaceT] = None,
    ) -> Union[argparse.Namespace, _NamespaceT]:
        """Parse the arguments from the command line, the environment and the
        TOML files, and return the updated arguments.

        The files are the project's ``--config`` file and the user's own
        ``~/.config/depscan/depscan.toml``. The project file wins over the
        user's per key, the environment wins over both, and the command line
        wins over everything. Every sectioned file also still loads a 6.x
        flat key, with one warning naming the section the key moved to."""
        _, sys_args = self.extract_args(args, namespace)
        changed_args = self.find_changed_args(args)
        project_data: Dict[str, Any] = {}
        project_path = sys_args.config
        if project_path and os.path.exists(project_path):
            project_data = self.load_toml(project_path)
        user_data = self.load_user_toml()
        if not project_data and not user_data:
            return sys_args
        guarded = (
            "config" not in changed_args
            and bool(project_path)
            and is_found_project_config(project_path)
            and names_internal_packages(sys_args, user_data, project_data)
        )
        if guarded and isinstance(project_data.get(TOOLS_TABLE), dict):
            project_data[TOOLS_TABLE] = _guarded_tools(project_data[TOOLS_TABLE], project_path)
        self._apply_options(user_data, user_config_path(), sys_args, changed_args)
        self._apply_options(project_data, project_path, sys_args, changed_args, guarded)
        for table in (TOOLS_TABLE, CRYPTO_TABLE):
            levels = [
                data[table]
                for data in (user_data, project_data)
                if isinstance(data.get(table), dict)
            ]
            merged = merge_tables(levels, per_tool=table == TOOLS_TABLE)
            if merged:
                setattr(sys_args, table, merged)
        return sys_args

    def _apply_options(
        self,
        data: Dict[str, Any],
        path: str,
        sys_args: argparse.Namespace,
        changed_args: List[str],
        guarded: bool = False,
    ) -> None:
        """Apply one file's option values onto the parsed namespace.

        A ``guarded`` file cannot set :data:`NOT_FROM_PROJECT_KEYS` or pass
        :data:`NOT_FROM_PROJECT_CDXGEN_FLAGS`.

        Only the dests this parser owns are set, and only when the command
        line and the environment left them free. The sectioned form reads a
        dest from its section; the 6.x flat form still loads it, with one
        warning per key naming the section it moved to."""
        sections: Dict[str, Dict[str, Any]] = {}
        for key, value in data.items():
            if isinstance(value, dict) and key in CONFIG_SECTIONS:
                sections[key] = value
        flat = self.remove_nested_keys(data)
        # The flat keys first, then the sectioned ones, so a file that
        # carries both spellings of one dest reads as its sectioned form.
        for key, value in flat.items():
            self._apply_one(key, value, path, sys_args, changed_args, None, guarded)
        for section, values in sections.items():
            for key, value in values.items():
                self._apply_one(key, value, path, sys_args, changed_args, section, guarded)

    def _apply_one(
        self,
        key: str,
        value: Any,
        path: str,
        sys_args: argparse.Namespace,
        changed_args: List[str],
        table: Optional[str],
        guarded: bool = False,
    ) -> None:
        status, text = key_status(key, table)
        place = f"'{key}' in {path}" if table is None else f"'{key}' in [{table}] of {path}"
        if status == "ignored":
            warn_once(path, f"The key {place} {text}.")
            return
        if status == "misplaced":
            warn_once(path, f"The key {place} {text}.")
            return
        if status == "unknown":
            # A key this parser does not own: ``config validate`` refuses it
            # with its line number, and a scan leaves it alone.
            return
        dest = key.replace("-", "_")
        if dest in USER_ONLY_KEYS and not _is_user_config(path):
            warn_once(path, f"The key {place} is ignored: {USER_ONLY_KEYS[dest]}.")
            return
        if guarded:
            if dest in NOT_FROM_PROJECT_KEYS:
                warn_once(path, f"The key {place} is ignored: {NOT_FROM_PROJECT_KEYS[dest]}.")
                return
            if dest == "cdxgen_args":
                value, removed = without_refused_cdxgen_flags(value)
                if removed:
                    warn_once(
                        path,
                        f"The key {place} has {', '.join(removed)}, which is ignored: a file "
                        "found in the scanned directory cannot widen where internal names "
                        "or the BOM are sent.",
                    )
                if value is None:
                    return
        if dest in UNITED_KEYS or dest in ALSO_UNITED_KEYS:
            self._collect_patterns(dest, value, path, sys_args)
            if dest in UNITED_KEYS:
                if status == "flat":
                    warn_once(path, f"The key {place} {text}.")
                return
        if dest in changed_args:
            return
        env_var = DEST_TO_ENV.get(dest)
        if env_var and os.environ.get(env_var) is not None:
            return
        if status == "flat":
            warn_once(path, f"The key {place} {text}.")
        if dest not in SECTION_OF_DEST and dest not in FILE_ONLY_KEYS:
            # ``decisions`` is read by the decisions loader, not set here.
            return
        if dest in CONFIG_RELATIVE_PATHS and isinstance(value, str) and value:
            value = os.path.join(os.path.dirname(os.path.abspath(path)), value)
        setattr(sys_args, dest, value)

    def _collect_patterns(
        self, dest: str, value: Any, path: str, sys_args: argparse.Namespace
    ) -> None:
        """Add one file's value to the internal package settings of the files."""
        collected = getattr(sys_args, "internal_packages_config", None)
        if collected is None:
            collected = ConfigPatterns()
            sys_args.internal_packages_config = collected
        if dest in CONFIG_RELATIVE_PATHS:
            directory = os.path.dirname(os.path.abspath(path))
            values = value if isinstance(value, list) else [value]
            value = [os.path.join(directory, v) if isinstance(v, str) and v else v for v in values]
        collected.add(dest, value)
