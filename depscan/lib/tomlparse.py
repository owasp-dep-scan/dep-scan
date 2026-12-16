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
import tomllib
from typing import Any, Dict, Iterable, List, Optional, Tuple, TypeVar, Union

from depscan.lib.logger import LOG

# Mirrors the typeshed pattern for ArgumentParser.parse_args: when a namespace
# object is passed in, that same object (type included) is returned.
_NamespaceT = TypeVar("_NamespaceT", bound=argparse.Namespace)


#: Path keys that a relative value in depscan.toml resolves against the
#: directory of that file, so a rule table or a memory-API file kept next
#: to the config is found whatever directory the scan runs from. Keys
#: older than v7 keep resolving against the working directory, as they
#: always have.
CONFIG_RELATIVE_PATHS = ("exploitability_rules", "focus_rules", "memory_api_config")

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


#: Keys an older depscan.toml may still carry that this version ignores,
#: with what to do instead. A key here is warned about and not applied, so
#: a stale file neither fails the scan nor sets an option nothing reads.
IGNORED_KEYS = {
    "spec_version": (
        "dep-scan writes CycloneDX 1.7 only; remove the key, and convert the "
        "documents with cdx-convert when a consumer needs another version"
    ),
}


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

    The above code will work as with the standard argparse.ArgumentParser class. We can also
    specify the default values for the arguments in a TOML file. For this the TOML ArgumentParser
    has one additional argument: `--config`. The `--config` argument is used
    to specify the path to the TOML file.

    We have the following hierarchy of arguments:
        1. Arguments passed through the command line are selected over TOML
           arguments, even if both are passed
        2. Arguments from the TOML file are preferred over the default arguments
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        default_config = os.path.join(os.getcwd(), ".config", "depscan.toml")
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
        """Parse the arguments from the command line and the TOML file
        and return the updated arguments. Same functionality as the
        `argparse.ArgumentParser.parse_args` method."""
        _, sys_args = self.extract_args(args, namespace)
        config = sys_args.config
        # These are the default arguments options updated by the command line
        if not config or not os.path.exists(config):
            return sys_args

        # If a config file is passed, update the cmdl args with the config file unless
        # the argument is already specified in the command line
        toml_data = self.load_toml(config)
        changed_args = self.find_changed_args(args)
        toml_args = self.remove_nested_keys(toml_data)

        # Replaced unchanged command line arguments with arguments from
        # the TOML file.
        for key, value in toml_args.items():
            # ``changed_args`` holds argparse dest names, which are normalized
            # to underscores (e.g. ``risk_audit``). TOML keys may mirror the
            # hyphenated CLI flags (e.g. ``risk-audit``), so normalize the key
            # to the argparse dest and use it for both the precedence check and
            # the assignment, keeping the documented precedence where
            # command-line arguments win over the TOML config.
            dest = key.replace("-", "_")
            if dest in IGNORED_KEYS:
                LOG.warning("The key '%s' in %s is ignored: %s.", key, config, IGNORED_KEYS[dest])
                continue
            if dest in CLI_ONLY_KEYS:
                LOG.warning("The key '%s' in %s is ignored: %s.", key, config, CLI_ONLY_KEYS[dest])
                continue
            if dest not in changed_args:
                if dest in CONFIG_RELATIVE_PATHS and isinstance(value, str) and value:
                    value = os.path.join(os.path.dirname(os.path.abspath(config)), value)
                setattr(sys_args, dest, value)
        if TOOLS_TABLE in toml_data:
            setattr(sys_args, TOOLS_TABLE, toml_data[TOOLS_TABLE])
        if CRYPTO_TABLE in toml_data:
            setattr(sys_args, CRYPTO_TABLE, toml_data[CRYPTO_TABLE])

        return sys_args
