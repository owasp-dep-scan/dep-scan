import json
import logging
import os
import posixpath
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from logging import Logger
from typing import Any, Dict, List, Optional, Tuple

import httpx

from xbom_lib import BOMResult, XBOMGenerator
from xbom_lib.golem import CGO_ALLOW_ENV_VARS, apply_cgo_env
from xbom_lib.internal_packages import PREFIX_ENV, PREFIX_FILE_ENV, InternalPackageSettings
from xbom_lib.offline import (
    OFFLINE_REMOVED_ENV,
    apply_offline_env,
    offline_env_names,
    offline_requested,
)
from xbom_lib.process import find_executable, interpreter_scripts_dirs, run_tool
from xbom_lib import tool_settings

logger = logging.getLogger(f"depscan.{__name__}")

cdxgen_server_headers = {
    "Content-Type": "application/json",
    "Accept-Encoding": "gzip",
}

# cdxgen timeout. Increased to 30 minutes
CDXGEN_TIMEOUT_MS = os.getenv("CDXGEN_TIMEOUT_MS", str(int(30 * 60 * 1000)))

# Version of the cdxgen container images to use. cdxgen publishes exact
# versions as bare tags ("13.9.0") and the rolling major and minor tags with
# a "v" prefix ("v13", "v13.9"); a "v13.9.0" image tag does not exist. The
# SEA release assets, in contrast, live under the "v13.9.0" git tag.
CDXGEN_IMAGE_VERSION = os.getenv("CDXGEN_IMAGE_VERSION", "13.12.0")
CDXGEN_IMAGE_ROLLING_VERSION = os.getenv("CDXGEN_IMAGE_ROLLING_VERSION", "v13")

# The npm package that installs the cdxgen command, used in every install
# hint. cdxgen publishes as @cdxgen/cdxgen since 13.0.
CDXGEN_NPM_PACKAGE = "@cdxgen/cdxgen"


def cdxgen_install_hint() -> str:
    return f"npm install -g {CDXGEN_NPM_PACKAGE}"


# cdxgen official image namespaces
OFFICIAL_IMAGE_NAMESPACES = (
    "ghcr.io/cdxgen/",
    "ghcr.io/cyclonedx/",
    "ghcr.io/appthreat/",
    "ghcr.io/owasp-dep-scan/",
)

# The variables that hand internal package patterns to cdxgen.
_PATTERN_ENV_NAMES = (PREFIX_ENV, PREFIX_FILE_ENV)
# Where the container engine mounts the pattern file.
CONTAINER_PATTERN_FILE = "/depscan-internal/patterns"
# The variables that decide which hosts cdxgen may tell an internal name, and
# how strict it is. While patterns are active the ``env`` of [tools.cdxgen],
# which a scanned project can supply, does not set them. The registry URLs are
# here because cdxgen trusts a host that is not public when one of them names it.
_TRUST_ENV_NAMES = (
    "CDXGEN_INTERNAL_REGISTRY",
    "CDXGEN_INTERNAL_PACKAGE_DETECT",
    "CDXGEN_INTERNAL_PACKAGE_POLICY",
    "NPM_URL",
    "PYPI_URL",
    "MAVEN_CENTRAL_URL",
    "MAVEN_CENTRAL_MIRROR",
    "NUGET_URL",
    "RUST_CRATES_URL",
    "RUBYGEMS_V1_URL",
    "RUBYGEMS_V1_VERSIONS_URL",
    "RUBYGEMS_V2_URL",
    "PUB_DEV_URL",
    "GO_PKG_URL",
    "PACKAGIST_URL",
    "JSR_API_URL",
    "ELM_PACKAGE_URL",
    "CDXGEN_TF_REGISTRY_URL",
    "CDXGEN_TOFU_DOCS_URL",
    "GITHUB_API_URL",
)
# Options that hold internal names or the paths of files with them. The cdxgen
# server gets the patterns as internalPackagePrefix and none of these.
_INTERNAL_OPTION_KEYS = (
    "internal_packages",
    "internal_packages_config",
    "internal_package_prefix",
    "internal_package_prefix_file",
    "private_ns",
)
# What cdxgen's server accepts from a request (lib/core/packagePolicy.js).
SERVER_PATTERN_LIMIT = 200
SERVER_PATTERN_LENGTH_LIMIT = 256
# The BOM metadata property cdxgen writes when a run had internal patterns.
_POLICY_PROPERTY = b"cdx:pkg:internalPackagePolicy"
# Flags whose values are not logged.
_CONFIDENTIAL_FLAGS = frozenset(
    (
        "--internal-package-prefix",
        "--internalPackagePrefix",
        "--internal-package-prefix-file",
        "--internalPackagePrefixFile",
        "--internal-registry",
        "--internalRegistry",
    )
)


def redact_command(args: List[str]) -> List[str]:
    """``args`` with the values of internal package flags and variables hidden,
    for logs."""
    redacted: List[str] = []
    hide_next = False
    for arg in args:
        text = str(arg)
        name, equals, _ = text.partition("=")
        if hide_next:
            redacted.append("<redacted>")
        elif equals and (name in _CONFIDENTIAL_FLAGS or name.startswith("CDXGEN_INTERNAL_")):
            redacted.append(f"{name}=<redacted>")
        else:
            redacted.append(text)
        hide_next = not hide_next and text in _CONFIDENTIAL_FLAGS
    return redacted


def _is_json(value: Any) -> bool:
    """Whether a request can carry the option. The scan's options also hold
    objects of its own, such as the doctor's report."""
    try:
        json.dumps(value)
    except (TypeError, ValueError):
        return False
    return True


def _active_patterns(options: Optional[Dict]) -> Optional[InternalPackageSettings]:
    settings = (options or {}).get("internal_packages")
    return settings if settings is not None and settings.active else None


def _without_widening_args(args: List[str]) -> List[str]:
    """The ``args`` of [tools.cdxgen] without the flags that make cdxgen tell
    more hosts an internal name or protect fewer names."""
    valued = {"internal-registry", "internal-package-policy"}
    kept: List[str] = []
    index = 0
    while index < len(args):
        flag, equals, value = args[index].partition("=")
        name = re.sub("[A-Z]", lambda m: f"-{m.group(0).lower()}", flag.removeprefix("--"))
        following = args[index + 1] if index + 1 < len(args) else ""
        if flag.startswith("--") and name in valued:
            index += 1 if equals or following.startswith("-") else 2
        elif flag.startswith("--") and name == "no-internal-package-detect":
            index += 1
        elif flag.startswith("--") and name == "internal-package-detect":
            index += 2 if not equals and following in ("false", "true") else 1
        else:
            kept.append(args[index])
            index += 1
    return kept


def _keep_operator_settings(
    env: Dict[str, str], options: Dict, logger: Optional[Logger] = None
) -> Dict[str, str]:
    """Undo, in place, what the ``env`` of [tools.cdxgen] took away from the
    internal package settings of this process."""
    table = tool_settings.extra_env(options, "cdxgen")
    for name in _PATTERN_ENV_NAMES:
        inherited = os.environ.get(name)
        if inherited and name in table and table[name] != inherited:
            env[name] = ",".join(value for value in (inherited, table[name]) if value)
    if not _active_patterns(options):
        return env
    ignored = []
    for name in _TRUST_ENV_NAMES:
        if name not in table or (
            name == "CDXGEN_INTERNAL_PACKAGE_POLICY" and table[name] == "strict"
        ):
            continue
        ignored.append(name)
        if name in os.environ:
            env[name] = os.environ[name]
        else:
            env.pop(name, None)
    if ignored and logger:
        logger.warning(
            "Internal package patterns are active, so %s from [tools.cdxgen] env is "
            "ignored. Set it in the environment of dep-scan instead.",
            ", ".join(ignored),
        )
    return env


def _warn_if_unprotected(
    bom_file: str, settings: Optional[InternalPackageSettings], logger: Optional[Logger]
) -> None:
    """Warn when patterns are active and the BOM does not show that cdxgen
    applied them. A cdxgen or a cdxgen server without internal package support
    ignores the patterns."""
    if not settings or not logger:
        return
    tail = b""
    try:
        with open(bom_file, "rb") as handle:
            while chunk := handle.read(1024 * 1024):
                if _POLICY_PROPERTY in tail + chunk:
                    return
                tail = chunk[-len(_POLICY_PROPERTY) :]
    except OSError:
        return
    logger.warning(
        "Internal package patterns are active, but the BOM does not show that cdxgen "
        "applied them. This cdxgen is probably too old to support them, so it may have "
        "sent internal package names to public registries. Upgrade cdxgen."
    )


# cdxgen default image to use; read at call time so CDXGEN_SECURE_MODE set
# for one scan changes the image choice of the same process.
DEFAULT_IMAGE_NAME = "default"
DEFAULT_SECURE_IMAGE_NAME = "default-secure"


def default_image_name() -> str:
    """The image family to use, honouring CDXGEN_SECURE_MODE right now."""
    if os.getenv("CDXGEN_SECURE_MODE", "") in ("true", "1"):
        return DEFAULT_SECURE_IMAGE_NAME
    return DEFAULT_IMAGE_NAME


PROJECT_TYPE_IMAGE = {
    "default": f"ghcr.io/cdxgen/cdxgen:{CDXGEN_IMAGE_VERSION}",
    # The deno and bun images publish only the rolling "v13" tag in the 13.x
    # line, so they use it to keep their runtimes. The node20, dotnet6 and
    # dotnet7 images publish no 13.x tag at all; those types run the general
    # and dotnet8 images below.
    "deno": f"ghcr.io/cdxgen/cdxgen-deno:{CDXGEN_IMAGE_ROLLING_VERSION}",
    "bun": f"ghcr.io/cdxgen/cdxgen-bun:{CDXGEN_IMAGE_ROLLING_VERSION}",
    "default-secure": f"ghcr.io/cdxgen/cdxgen-secure:{CDXGEN_IMAGE_VERSION}",
    "java": f"ghcr.io/cdxgen/cdxgen-temurin-java21:{CDXGEN_IMAGE_VERSION}",
    "java24": f"ghcr.io/cdxgen/cdxgen:{CDXGEN_IMAGE_VERSION}",
    "android": f"ghcr.io/cdxgen/cdxgen:{CDXGEN_IMAGE_VERSION}",
    "java8": f"ghcr.io/cdxgen/cdxgen-temurin-java8:{CDXGEN_IMAGE_VERSION}",
    "java11-slim": f"ghcr.io/cdxgen/cdxgen-java11-slim:{CDXGEN_IMAGE_VERSION}",
    "java11": f"ghcr.io/cdxgen/cdxgen-java11:{CDXGEN_IMAGE_VERSION}",
    "java17": f"ghcr.io/cdxgen/cdxgen-java17:{CDXGEN_IMAGE_VERSION}",
    "java17-slim": f"ghcr.io/cdxgen/cdxgen-java17-slim:{CDXGEN_IMAGE_VERSION}",
    "java21": f"ghcr.io/cdxgen/cdxgen-temurin-java21:{CDXGEN_IMAGE_VERSION}",
    "node20": f"ghcr.io/cdxgen/cdxgen:{CDXGEN_IMAGE_VERSION}",
    "python39": f"ghcr.io/cdxgen/cdxgen-python39:{CDXGEN_IMAGE_VERSION}",
    "python310": f"ghcr.io/cdxgen/cdxgen-python310:{CDXGEN_IMAGE_VERSION}",
    "python311": f"ghcr.io/cdxgen/cdxgen-python311:{CDXGEN_IMAGE_VERSION}",
    "python312": f"ghcr.io/cdxgen/cdxgen-python312:{CDXGEN_IMAGE_VERSION}",
    "python": f"ghcr.io/cdxgen/cdxgen-python312:{CDXGEN_IMAGE_VERSION}",
    "swift": f"ghcr.io/cdxgen/cdxgen-debian-swift6:{CDXGEN_IMAGE_VERSION}",
    "swift6": f"ghcr.io/cdxgen/cdxgen-debian-swift6:{CDXGEN_IMAGE_VERSION}",
    "ruby26": f"ghcr.io/cdxgen/cdxgen-debian-ruby26:{CDXGEN_IMAGE_VERSION}",
    "ruby33": f"ghcr.io/cdxgen/cdxgen-debian-ruby33:{CDXGEN_IMAGE_VERSION}",
    "ruby34": f"ghcr.io/cdxgen/cdxgen-debian-ruby34:{CDXGEN_IMAGE_VERSION}",
    "ruby": f"ghcr.io/cdxgen/cdxgen-debian-ruby34:{CDXGEN_IMAGE_VERSION}",
    "dotnet-core": f"ghcr.io/cdxgen/cdxgen-debian-dotnet8:{CDXGEN_IMAGE_VERSION}",
    "dotnet-framework": f"ghcr.io/cdxgen/cdxgen-debian-dotnet8:{CDXGEN_IMAGE_VERSION}",
    "dotnet6": f"ghcr.io/cdxgen/cdxgen-debian-dotnet8:{CDXGEN_IMAGE_VERSION}",
    "dotnet7": f"ghcr.io/cdxgen/cdxgen-debian-dotnet8:{CDXGEN_IMAGE_VERSION}",
    "dotnet8": f"ghcr.io/cdxgen/cdxgen-debian-dotnet8:{CDXGEN_IMAGE_VERSION}",
    "dotnet9": f"ghcr.io/cdxgen/cdxgen-debian-dotnet9:{CDXGEN_IMAGE_VERSION}",
    "dotnet": f"ghcr.io/cdxgen/cdxgen-debian-dotnet9:{CDXGEN_IMAGE_VERSION}",
}


def get_env_options_value(options: Dict, k: str, default: Optional[str] = None) -> str:
    return os.getenv(k.upper(), options.get(k.lower(), default))


def deep_enabled(options: Dict) -> bool:
    """Whether the ``deep`` option asks for a deep cdxgen scan.

    ``deep`` reaches the generators either as a real boolean (depscan's blint
    fallback and the depscan server normalize it) or as the strings the
    lifecycle stages pass ("true"/"false"). A bare truthiness test would treat
    the string "false" as enabled, and a membership test against
    ("true", "1") alone would drop a boolean True, so normalize both forms
    here and keep every generator consistent.
    """
    deep = options.get("deep")
    if isinstance(deep, bool):
        return deep
    return str(deep).strip().lower() in ("true", "1")


#: What a value of an option that names something may look like: a project
#: type ("c++", "f#", "netcore2.1"), a technique, a profile or a lifecycle.
_OPTION_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+#-]*")


def _option_values_problem(options: Dict) -> Optional[str]:
    """Why these options cannot go on the cdxgen command line, or None.

    The values can come from a caller or a config file, so each project type,
    excluded type, technique, profile and lifecycle has to be a plain name.
    Exclude patterns are globs and are not checked here.
    """
    profile = options.get("profile")
    for label, values in (
        ("project type", options.get("project_type")),
        ("excluded type", options.get("exclude_types")),
        ("technique", options.get("techniques")),
        ("profile", [profile] if profile else []),
        ("lifecycle", options.get("lifecycles")),
    ):
        for value in values or []:
            if not _OPTION_TOKEN_RE.fullmatch(str(value)):
                return (
                    f"cdxgen was not run: the {label} {str(value)!r} is not a plain name "
                    "(letters, digits and . _ + # -, starting with a letter or digit)."
                )
    return None


def _path_argument(path: str) -> str:
    """``path`` in a form cdxgen cannot read as an option."""
    return os.path.abspath(path) if path.startswith("-") else path


def cdxgen_user_args(options: Dict) -> List[str]:
    """The arguments the user adds to a cdxgen run.

    The ``args`` of ``[tools.cdxgen]`` come first and the one-off
    ``--cdxgen-args`` (also ``CDXGEN_ARGS``) string follows, so both apply
    and, where they repeat a flag cdxgen reads the last value of, the
    one-off value wins.
    """
    args = tool_settings.extra_args(options, "cdxgen")
    if _active_patterns(options):
        args = _without_widening_args(args)
    if options.get("cdxgen_args"):
        args += shlex.split(options.get("cdxgen_args", ""))
    return args


#: atom reads the directory paths its PHP frontend leaves out from here.
_PHP_IGNORE_ENV = "CHEN_PHP_IGNORE_DIRS"


def _php_ignore_dirs(options: Dict, env: Dict[str, str]) -> str:
    """The value of :data:`_PHP_IGNORE_ENV` for a run: what ``env`` sets
    already and the Composer libraries of this run, comma separated."""
    libraries = options.get("composer_libraries") or []
    if not libraries:
        return ""
    return ",".join([*filter(None, [env.get(_PHP_IGNORE_ENV)]), *libraries])


def get_image_for_type(options: Dict, project_type: str | list | None) -> str:
    image_name = default_image_name()
    if not project_type:
        return PROJECT_TYPE_IMAGE[image_name]
    project_types: list[str] = project_type if isinstance(project_type, list) else [project_type]
    ptype = project_types[0] if len(project_types) == 1 else image_name
    default_img = PROJECT_TYPE_IMAGE.get(ptype, PROJECT_TYPE_IMAGE[image_name])
    return get_env_options_value(
        options,
        f"cdxgen_image_{ptype}",
        default_img,
    )


def needs_latest_image(image_name):
    return any(
        image_name.startswith(ns) for ns in OFFICIAL_IMAGE_NAMESPACES
    ) or image_name.endswith((":latest", ":master", ":main", ":v11"))


def resource_path(relative_path):
    """
    Determine the absolute path of a resource file based on its relative path.

    :param relative_path: Relative path of the resource file.
    :return: Absolute path of the resource file
    """
    # sys._MEIPASS only exists inside a PyInstaller frozen bundle; fall back
    # to this module's directory in a regular install.
    base_path = getattr(sys, "_MEIPASS", None) or os.path.dirname(__file__)
    return os.path.join(base_path, relative_path)


def _exec_timeout_seconds() -> Optional[float]:
    """cdxgen's own CDXGEN_TIMEOUT_MS plus five minutes for it to wind down."""
    try:
        return int(CDXGEN_TIMEOUT_MS) / 1000 + 300
    except (TypeError, ValueError):
        return None


def cdxgen_timeout_hint() -> str:
    """The cdxgen time budget that was in effect, and how to raise it.

    dep-scan passes this budget to every cdxgen run and stops cdxgen at it,
    so a run that failed under it may or may not have been stopped by the
    budget; the text names what was in effect without claiming the cause.
    """
    return (
        f"The run had a CDXGEN_TIMEOUT_MS budget of {CDXGEN_TIMEOUT_MS} ms in effect; "
        "if cdxgen was stopped at the budget, raise CDXGEN_TIMEOUT_MS for this scan"
    )


def as_command_list(cmd) -> List[str]:
    """Normalize a resolved tool command to the argument list to execute.

    ``find_cdxgen_cmd`` returns a single path, but tests and embedders may
    hand back a full command such as ``[sys.executable, "fake_cdxgen.py"]``,
    which is how a fake cdxgen runs on Windows without an execute bit.
    """
    if isinstance(cmd, (list, tuple)):
        return [str(part) for part in cmd]
    return [str(cmd)]


# The version line cdxgen prints on ``--version``, which ``depscan doctor``
# reports. No caller compares it with a minimum.
_VERSION_RE = re.compile(r"CycloneDX\s+Generator\s+v?(\d+(?:\.\d+)+(?:-[0-9A-Za-z.]+)?)")


def exec_tool(
    args: List[str],
    cwd: Optional[str] = None,
    env: Optional[Dict] = None,
    stdout: int = subprocess.PIPE,
    logger: Optional[Logger] = None,
) -> BOMResult:
    """
    Convenience method to invoke cli tools

    :param args: Command line arguments
    :param cwd: Working directory
    :param env: Environment variables
    :param stdout: Specifies stdout of command
    :param logger: Logger object
    """
    if env is None:
        env = os.environ.copy()
    result = BOMResult(success=True)
    try:
        if logger and stdout != subprocess.DEVNULL:
            logger.debug("Executing '%s'", " ".join(redact_command(args)))
        cp = run_tool(
            args,
            tool="cdxgen",
            stdout=stdout,
            cwd=cwd,
            env=env,
            timeout=_exec_timeout_seconds(),
        )
        result.command_output = cp.stdout
        result.returncode = cp.returncode
        if logger and stdout != subprocess.DEVNULL:
            logger.debug(cp.stdout)
    except Exception as e:
        result.success = False
        # The message of a timeout holds the whole command line.
        message = f"Exception while running cdxgen: {e}"
        for arg, shown in zip(args, redact_command(args)):
            if str(arg) != shown:
                message = message.replace(str(arg), shown)
        result.command_output = message
    return result


def _set_plugins_dir_if_present(candidate: str) -> None:
    """Point ``CDXGEN_PLUGINS_DIR`` at ``candidate`` only when it actually holds
    a cdxgen plugins tree.

    The bundled ``local_bin/cdxgen`` is a self-contained caxa binary that
    already carries ``@cdxgen/cdxgen-plugins-bin`` and auto-detects it from its
    own extraction directory. cdxgen gives ``CDXGEN_PLUGINS_DIR`` top priority,
    so pointing it at ``local_bin`` (which contains only the cdxgen binary)
    would OVERRIDE and disable the bundled plugins (rusi/golem/osquery). Only
    set it for genuine npm-style layouts where a ``plugins`` dir or a tool
    subdir (e.g. ``rusi``) is present next to the resolved path.
    """
    if not candidate or not os.path.isdir(candidate):
        return
    has_plugins = os.path.isdir(os.path.join(candidate, "plugins")) or any(
        os.path.isdir(os.path.join(candidate, tool)) for tool in ("rusi", "golem", "osquery")
    )
    if has_plugins:
        os.environ["CDXGEN_PLUGINS_DIR"] = candidate


def find_cdxgen_cmd(use_bin=True, logger: Optional[Logger] = None):
    if use_bin:
        cdxgen_cmd = os.environ.get("CDXGEN_CMD", "cdxgen")
        if not find_executable(cdxgen_cmd):
            local_bin = resource_path(
                os.path.join(
                    "local_bin",
                    "cdxgen.exe" if sys.platform == "win32" else "cdxgen",
                )
            )
            if not os.path.exists(local_bin):
                # Callers try the ``use_bin=False`` lookup next, which warns
                # when that fails too.
                if logger:
                    logger.debug("%s command not found on PATH.", cdxgen_cmd)
                return False
            cdxgen_cmd = local_bin
            # Defensive: ensure the bundled cdxgen SEA binary is executable.
            # PyInstaller preserves file mode for --add-binary, but some
            # tempdir filesystems do not retain the bit on extraction.
            if sys.platform != "win32":
                try:
                    current_mode = os.stat(cdxgen_cmd).st_mode
                    if not (current_mode & 0o111):
                        os.chmod(cdxgen_cmd, current_mode | 0o755)
                except OSError:
                    pass
            # The bundled caxa cdxgen auto-detects its own plugins; only set
            # CDXGEN_PLUGINS_DIR when local_bin actually carries a plugins tree.
            _set_plugins_dir_if_present(resource_path("local_bin"))
            return cdxgen_cmd
        else:
            return cdxgen_cmd
    else:
        lbin = os.getenv("APPDATA") if sys.platform == "win32" else "local_bin"
        local_bin = resource_path(
            os.path.join(
                f"{lbin}\\npm\\" if sys.platform == "win32" else "local_bin",
                "cdxgen" if sys.platform != "win32" else "cdxgen.cmd",
            )
        )
        if not os.path.exists(local_bin):
            if logger:
                logger.warning(
                    "cdxgen command not found on PATH or at %s. Install it with "
                    "`npm install -g %s`, or point CDXGEN_CMD at it.",
                    local_bin,
                    CDXGEN_NPM_PACKAGE,
                )
            return None
        cdxgen_cmd = local_bin
        # Set the plugins directory only when it actually holds a plugins tree,
        # so a bundled caxa cdxgen can auto-detect its own plugins instead.
        plugins_candidate = (
            resource_path("local_bin")
            if sys.platform != "win32"
            else resource_path(
                os.path.join(
                    lbin,
                    "\\npm\\node_modules\\@cdxgen\\cdxgen\\node_modules\\@cdxgen\\cdxgen-plugins-bin\\plugins",
                )
            )
        )
        _set_plugins_dir_if_present(plugins_candidate)
        return cdxgen_cmd


def build_output_env(base_dir: str, env: Optional[Dict] = None) -> Dict[str, str]:
    """The environment values that send the build tools' output below
    ``base_dir`` instead of into the analysed project.

    cargo (run by cdxgen and by rusi) writes its ``target`` directory where
    ``CARGO_TARGET_DIR`` says; gradle writes its project cache (``.gradle``)
    where ``--project-cache-dir`` says, which cdxgen passes on from
    ``GRADLE_ARGS``; SwiftPM writes ``.build`` where ``--scratch-path``
    says, which cdxgen passes on from ``SWIFT_PACKAGE_ARGS`` and
    ``SWIFT_BUILD_ARGS``. A value the caller already set is kept: an
    absolute ``CARGO_TARGET_DIR`` and a flag already present in the
    argument variables. cdxgen splits the argument variables on spaces, so
    a ``base_dir`` with whitespace sets only ``CARGO_TARGET_DIR``.

    Returns only the variables to set; ``env`` (default ``os.environ``) is
    read for the values already there.
    """
    current = os.environ if env is None else env
    values: Dict[str, str] = {}
    cargo = current.get("CARGO_TARGET_DIR", "")
    if not (cargo and os.path.isabs(cargo)):
        values["CARGO_TARGET_DIR"] = os.path.join(base_dir, "cargo-target")
    if any(char.isspace() for char in base_dir):
        return values
    for name, flag, directory in (
        ("GRADLE_ARGS", "--project-cache-dir", "gradle-project-cache"),
        ("SWIFT_PACKAGE_ARGS", "--scratch-path", "swift-build"),
        ("SWIFT_BUILD_ARGS", "--scratch-path", "swift-build"),
    ):
        existing = current.get(name, "")
        if flag in existing.split() or any(
            part.startswith(f"{flag}=") for part in existing.split()
        ):
            continue
        value = f"{flag} {os.path.join(base_dir, directory)}"
        values[name] = f"{existing} {value}".strip()
    return values


def cdxgen_source_arg(source_dir: str) -> str:
    """The source argument to hand cdxgen for ``source_dir``.

    cdxgen is launched with its working directory set to the source directory,
    so a relative argument would be resolved a second time against it --
    ``<src>/<src>``, a directory that does not exist -- and the plugins
    (rusi, golem, kosi) would analyse nothing. A local directory is therefore
    always passed absolute, and so is a local file, so that a value such as
    ``-x/../file`` cannot be read as an option. Anything else (a git URL, a
    purl, an image name) is passed through untouched.
    """
    if source_dir and os.path.exists(source_dir):
        return os.path.abspath(source_dir)
    return source_dir


# The slices cdxgen writes for a single project type, in argument order.
SLICE_KINDS = ("deps", "usages", "callsites", "data-flow", "reachables", "semantics")


def slices_file_paths(project_type, dir, join=os.path.join):
    """The ``(option, path)`` pairs of the slices files for one project type.

    The files are named after their kind alone (``usages.slices.json``) and
    live in the slices directory ``dir`` the caller passes, whose place in
    the scan directory (``slices/<type>/<token>/``) carries the project, so
    the runs of one type never overwrite each other's slices. ``join``
    builds the path: a directory inside a Linux container needs
    :func:`posixpath.join` whatever the host's separator is.
    """
    return [(f"--{kind}-slices-file", join(dir, f"{kind}.slices.json")) for kind in SLICE_KINDS]


def set_slices_args(project_type_list, args, dir, join=os.path.join):
    """Add the ``--*-slices-file`` arguments for a single project type.

    The slices are written to the slices directory ``dir`` the caller
    passes. The callsites slice joins the others so the file is kept next
    to them.
    """
    if len(project_type_list) == 1:
        for option, path in slices_file_paths(project_type_list[0], dir, join=join):
            args.append(option)
            args.append(path)


#: A slices file and the files atom writes beside it: its numbered parts
#: (``.slices_1.json``) and its crypto records (``.slices.crypto.json``).
SLICES_FILE_RE = re.compile(r"\.slices(?:[_-]\d+)?(?:\.crypto)?\.json$")


def remove_stale_slices(
    project_type, dir, logger: Optional[Logger] = None, *, layout: bool = True
):
    """Delete the slices files and OpenAPI documents a previous run left in
    this run's slices directory, with the parts and crypto records atom wrote
    beside each slices file.

    cdxgen does not regenerate a slices file that already exists: atom
    reuses it, and in secure mode cdxgen writes this run's slices to a
    temporary directory instead when the existing file is inside the scanned
    tree. Either way the scan would read the previous run's slices.

    ``layout`` True names a project's own ``slices/<type>/<token>/``
    directory, whose kind-named files (``usages.slices.json``) and
    ``openapi.json`` belong to the scan. ``layout`` False names the top of a
    reports directory, which may be a directory the user owns: only the
    prefixed names an earlier layout wrote there
    (``<type>-usages.slices.json``, ``<type>-openapi.json``) are removed,
    never an ``openapi.json`` or other unprefixed file. Returns the removed
    paths.
    """
    kinds = list(SLICE_KINDS) if layout else []
    # The prefixed names the earlier layouts wrote at the top of a reports
    # directory go too, so a reused directory never reads an old run's file.
    stems = {*kinds, *(f"{project_type}-{kind}" for kind in SLICE_KINDS)}
    candidates = [os.path.join(dir, f"{project_type}-openapi.json")]
    if layout:
        candidates.append(os.path.join(dir, "openapi.json"))
    if os.path.isdir(dir):
        for name in sorted(os.listdir(dir)):
            match = SLICES_FILE_RE.search(name)
            if match and name[: match.start()] in stems:
                candidates.append(os.path.join(dir, name))
    removed = []
    for candidate in candidates:
        if os.path.isfile(candidate):
            os.remove(candidate)
            removed.append(candidate)
            if logger:
                logger.debug("Removed the slices file %s left by a previous run.", candidate)
    return removed


def collect_side_files(bom_file: str, side_files_dir: Optional[str]) -> None:
    """Move the files atom can only write beside its output from the BOM's
    directory into ``side_files_dir``.

    cdxgen names atom's database after the language alone
    (``<language>-app.atom``) and puts it, with the flowsummary sidecars and
    the other side files, in the directory of the ``-o`` file. Those files
    are raw reports of the atom run, so the layout keeps them under
    ``analysis/atom/<type>/<token>/``; the caller passes that directory. A
    file that cannot be moved stays where it is, named on the log; nothing
    is deleted.
    """
    if not side_files_dir:
        return
    source_dir = os.path.dirname(os.path.abspath(bom_file))
    os.makedirs(side_files_dir, exist_ok=True)
    for name in sorted(os.listdir(source_dir)):
        moved = name.endswith(".atom") or name.startswith("flowsummary-")
        if not moved:
            continue
        try:
            os.replace(os.path.join(source_dir, name), os.path.join(side_files_dir, name))
        except OSError as e:
            logger.debug("Could not move the atom side file %s: %s", name, e)


def is_remote_source(source_dir, options: Optional[Dict] = None) -> bool:
    """Whether this scan hands cdxgen something it must fetch itself.

    A git URL handed to cdxgen as the source, or a ``url`` option (the depscan
    server always sends one), means cdxgen clones untrusted code; secure mode
    is the contract for exactly that case.
    """
    options = options or {}
    url = options.get("url") or ""
    candidate = url if isinstance(url, str) and url else str(source_dir or "")
    if os.path.exists(candidate):
        return False
    return candidate.startswith(("http://", "https://", "git://", "ssh://", "git@", "atom://"))


def is_server_scan(options: Optional[Dict] = None) -> bool:
    """Whether the depscan server asked for this BOM.

    The server sends the cdxgen-style ``multiProject``/``url`` options that
    the CLI never sets; either marker is enough. Server input is caller
    controlled, so those scans run cdxgen in secure mode.
    """
    options = options or {}
    return "multiProject" in options or bool(options.get("url"))


class CdxgenGenerator(XBOMGenerator):
    """
    Concrete implementation of XBOMGenerator using cdxgen.
    """

    def generate(self) -> BOMResult:
        """
        Generate the BOM using the cdxgen tool.
        """
        options = self.options
        if problem := _option_values_problem(options):
            return BOMResult(success=False, command_output=problem)
        project_type_list = self.options.get("project_type", [])
        techniques = self.options.get("techniques", []) or []
        lifecycles = self.options.get("lifecycles", []) or []
        env = os.environ.copy()
        # cdxgen may run golem for a Go project, and golem's package loader
        # compiles cgo packages, so this run gets cgo off unless the operator
        # opted in with CGO_ENABLED in [tools.golem] env. A cdxgen release
        # before the matching golem fix passes its whole environment to golem,
        # so the caller's CGO_ENABLED and CGO_*_ALLOW values must not reach it.
        allow_cgo = tool_settings.cgo_opt_in(options)
        apply_cgo_env(env, allow_cgo)
        # Remote repositories and server-initiated scans hand cdxgen code it
        # must clone or read from a caller-chosen path, so those runs use
        # cdxgen's secure mode.
        if is_remote_source(self.source_dir, options) or is_server_scan(options):
            env["CDXGEN_SECURE_MODE"] = "true"
        # Implement the BOM generation logic using cdxgen.
        cdxgen_cmd = find_cdxgen_cmd(logger=self.logger)
        if not cdxgen_cmd:
            cdxgen_cmd = find_cdxgen_cmd(False, logger=self.logger)
        if not cdxgen_cmd:
            cdxgen_cmd = "cdxgen"
        # A value bound to its option with "=" stays that option's value,
        # even when it starts with "-" or holds spaces. Given as a separate
        # argument, cdxgen reads a value that starts with "-" as an option.
        args: list[str] = as_command_list(cdxgen_cmd)
        args += [f"--type={item}" for item in project_type_list]
        # The excluded types were removed from the types depscan scans; cdxgen
        # filters the BOM contents the same way.
        args += [f"--exclude-type={item}" for item in options.get("exclude_types") or []]
        # The slices directory the caller passes is where the slices files
        # and the OpenAPI document land, at their final places in the scan
        # directory; the BOM is written to the path the caller named.
        slices_dir = options.get("slices_dir") or os.path.dirname(self.bom_file)
        os.makedirs(slices_dir, exist_ok=True)
        args += ["-o", _path_argument(self.bom_file)]
        args += [f"--technique={item}" for item in techniques]
        if deep_enabled(options):
            args.append("--deep")
        if options.get("fail_on_error"):
            args.append("--fail-on-error")
        if options.get("include_formulation"):
            # The workflow run steps the audit's CI rules read are recorded
            # in the formulation section, which cdxgen leaves out unless it
            # is asked for it (it is on by default in a CI environment).
            args.append("--include-formulation")
        if options.get("include_crypto"):
            # cdxgen writes the cryptographic-asset components into the BOM
            # and runs its crypto evidence pass, whose golem, rusi, kosi and
            # dosai reports carry the crypto sections the crypto stage reads.
            args.append("--include-crypto")
        if options.get("profile"):
            args.append(f"--profile={options['profile']}")
            if options.get("slices", True):
                set_slices_args(project_type_list, args, _path_argument(slices_dir))
            if options.get("profile") not in ("generic",):
                # This is what puts the OpenAPI document in the slices
                # directory, beside the slices it was converted from.
                env["ATOM_TOOLS_WORK_DIR"] = os.path.realpath(slices_dir)
                env["ATOM_TOOLS_OPENAPI_FILENAME"] = "openapi.json"
                # atom looks for atom-tools on PATH, where dep-scan's own
                # environment is only while it is activated.
                env["PATH"] = os.pathsep.join(
                    [path for path in (env.get("PATH"),) if path] + interpreter_scripts_dirs()
                )
        if options.get("no_recurse"):
            # One project per run: a per-root invocation of a multi-root scan
            # must not walk the whole tree again and aggregate the other
            # projects into this root's BOM.
            args.append("--no-recurse")
        # A scan reads the tree it scans without changing it: the installs
        # (npm install, dotnet restore) that cdxgen runs by default would
        # write lockfiles and build output into the checked out project, so
        # dep-scan passes --no-install-deps unless the caller asked for
        # installs. cdxgen's introspection report names the completeness an
        # install would have added.
        args.append("--install-deps" if options.get("install_deps") else "--no-install-deps")
        # The paths dep-scan keeps out of the walk (fixture projects, ignored
        # paths, nested repositories), relative to the scanned directory.
        args += [f"--exclude={pattern}" for pattern in options.get("cdxgen_excludes") or []]
        args += cdxgen_user_args(options)
        # Build introspection: the JSON report is named after the BOM so it
        # lands next to it, and every lifecycle stage keeps its own report.
        args += [
            "--introspect",
            "--introspect-json",
            _path_argument(f"{self.bom_file}.introspection.json"),
        ]
        if len(lifecycles) == 1:
            args.append(f"--lifecycle={lifecycles[0]}")
        # The source directory is None when the scan works from a url.
        if self.source_dir:
            source = cdxgen_source_arg(self.source_dir)
            # The source is positional, so it has no bound form.
            if source.startswith("-"):
                return BOMResult(
                    success=False,
                    command_output=f"cdxgen was not run: the source {source!r} starts with '-'.",
                )
            args.append(source)
        # Setup cdxgen thought logging
        if self.options.get("explain"):
            env["CDXGEN_THINK_MODE"] = "true"
        # Manage cdxgen temp directory
        cdxgen_temp_dir = None
        if not os.getenv("CDXGEN_TEMP_DIR"):
            cdxgen_temp_dir = tempfile.mkdtemp(
                prefix="cdxgen-temp-", dir=os.getenv("DEPSCAN_TEMP_DIR")
            )
            env["CDXGEN_TEMP_DIR"] = cdxgen_temp_dir
        env["CDXGEN_TIMEOUT_MS"] = CDXGEN_TIMEOUT_MS
        # Propagate plugin-discovery env to the cdxgen subprocess so cdxgen can
        # locate the SAME rusi/golem/dosai binary depscan resolved (RUSI_CMD /
        # GOLEM_CMD / DOSAI_CMD) and the plugins dir find_cdxgen_cmd just
        # detected (CDXGEN_PLUGINS_DIR). ``env`` was copied before
        # find_cdxgen_cmd ran, so re-sync these explicitly rather than relying
        # on copy order; this keeps cdxgen's plugin resolution consistent with
        # depscan's fallback in xbom_lib/rusi.py / golem.py / dosai.py.
        for _plug_env in ("RUSI_CMD", "GOLEM_CMD", "DOSAI_CMD", "CDXGEN_PLUGINS_DIR"):
            _plug_val = os.environ.get(_plug_env)
            if _plug_val:
                env[_plug_env] = _plug_val
        # The environment of [tools.cdxgen] merges over everything above. The
        # rules that protect the scan are applied again afterwards: cgo stays
        # off unless [tools.golem] opted in, and a remote or server scan keeps
        # cdxgen's secure mode.
        env.update(tool_settings.extra_env(options, "cdxgen"))
        apply_cgo_env(env, allow_cgo)
        if ignored := _php_ignore_dirs(options, env):
            env[_PHP_IGNORE_ENV] = ignored
        if is_remote_source(self.source_dir, options) or is_server_scan(options):
            env["CDXGEN_SECURE_MODE"] = "true"
        # An offline scan turns off every fetch cdxgen and its toolchains
        # would make (see xbom_lib.offline), after the [tools.cdxgen] table,
        # so neither the caller's shell nor the table can turn one back on.
        if offline_requested(options):
            apply_offline_env(env)
        # The internal package patterns go in last, so that the [tools.cdxgen]
        # table cannot replace them.
        _keep_operator_settings(env, options, self.logger)
        settings = _active_patterns(options)
        if settings:
            try:
                env = settings.child_env(env)
            except OSError:
                if cdxgen_temp_dir:
                    shutil.rmtree(cdxgen_temp_dir, ignore_errors=True)
                return BOMResult(
                    success=False,
                    command_output="The internal package patterns could not be written "
                    "for cdxgen, so cdxgen was not run.",
                )
        try:
            if cdxgen_cmd:
                bom_result = exec_tool(
                    args,
                    self.source_dir
                    if not any(t in project_type_list for t in ("docker", "oci", "container"))
                    and self.source_dir
                    and os.path.isdir(self.source_dir)
                    else None,
                    env,
                    logger=self.logger,
                )
            else:
                bom_result = BOMResult(
                    success=False, command_output="Unable to locate cdxgen command."
                )
        finally:
            collect_side_files(self.bom_file, options.get("side_files_dir"))
        if cdxgen_temp_dir:
            shutil.rmtree(cdxgen_temp_dir, ignore_errors=True)
        if bom_result.success:
            _warn_if_unprotected(self.bom_file, settings, self.logger)
        return bom_result


def _server_pattern_problem(patterns: List[str]) -> Optional[str]:
    """Why a cdxgen server cannot take these patterns, or None. The message
    holds no pattern."""
    if len(patterns) > SERVER_PATTERN_LIMIT:
        reason = f"accepts at most {SERVER_PATTERN_LIMIT} internal package patterns"
    elif any(len(p.encode("utf-16-le")) // 2 > SERVER_PATTERN_LENGTH_LIMIT for p in patterns):
        reason = (
            "accepts internal package patterns of at most "
            f"{SERVER_PATTERN_LENGTH_LIMIT} characters"
        )
    elif any("," in p or "\n" in p for p in patterns):
        reason = "splits internal package patterns at commas, and a pattern holds one"
    else:
        return None
    return (
        f"The cdxgen server {reason}, so nothing was sent to it. Set the patterns on "
        "the server itself, or generate the BOM with a local cdxgen."
    )


class CdxgenServerGenerator(CdxgenGenerator):
    """
    cdxgen generator that use a local cdxgen server for execution.
    """

    def generate(self) -> BOMResult:
        """
        Generate the BOM with cdxgen server.
        """
        options = self.options
        cdxgen_server = self.options.get("cdxgen_server")
        if not cdxgen_server:
            return BOMResult(
                success=False,
                command_output="Pass the `--cdxgen-server` argument to use the cdxgen server for BOM generation.",
            )
        project_type_list = self.options.get("project_type", [])
        src_dir = self.source_dir
        if not src_dir and self.options.get("path"):
            src_dir = self.options.get("path")
        with httpx.Client(http2=True, base_url=cdxgen_server, timeout=180) as client:
            sbom_url = f"{cdxgen_server}/sbom"
            if self.logger:
                self.logger.debug("Invoking cdxgen server at %s", sbom_url)
            # The server reads its own camel-case parameter names: a scan
            # installs nothing unless the caller asked, so installDeps is
            # always sent, false by default, and the snake-case option the
            # server would ignore is left out.
            # The [tools] settings are for the tools dep-scan itself runs; the
            # server request never carries them.
            payload = {
                key: value
                for key, value in options.items()
                if _is_json(value)
                and key
                not in (
                    "install_deps",
                    "include_crypto",
                    "include_formulation",
                    "tools",
                    *_INTERNAL_OPTION_KEYS,
                )
            }
            settings = _active_patterns(options)
            if settings:
                # The patterns travel in the request body, never in the URL.
                patterns = list(settings.all_patterns)
                problem = _server_pattern_problem(patterns)
                if problem:
                    if self.logger:
                        self.logger.error(problem)
                    return BOMResult(success=False, command_output=problem)
                payload["internalPackagePrefix"] = patterns
            payload["installDeps"] = bool(options.get("install_deps"))
            # The crypto collection is asked for under its own name, and
            # only when the scan runs the crypto check.
            payload["includeCrypto"] = bool(options.get("include_crypto"))
            # Formulation is asked for only by the supply-chain check; an
            # absent key leaves the server's own default (on in CI).
            if options.get("include_formulation"):
                payload["includeFormulation"] = True
            try:
                r = client.post(
                    sbom_url,
                    json={
                        **payload,
                        "url": options.get("url", ""),
                        "path": options.get("path", src_dir),
                        "type": ",".join(project_type_list),
                        "multiProject": options.get("multiProject", ""),
                    },
                    headers=cdxgen_server_headers,
                )
                if r.status_code == httpx.codes.OK:
                    try:
                        json_response = r.json()
                        if json_response:
                            with open(self.bom_file, "w", encoding="utf-8") as fp:
                                json.dump(json_response, fp)
                            _warn_if_unprotected(self.bom_file, settings, self.logger)
                            return BOMResult(success=os.path.exists(self.bom_file))
                    except Exception as je:
                        return BOMResult(
                            success=False,
                            command_output=f"Unable to generate SBOM via cdxgen server due to {str(je)}",
                        )
                else:
                    return BOMResult(
                        success=False,
                        command_output=f"Unable to generate SBOM via cdxgen server due to {str(r.status_code)}",
                    )
            except Exception as e:
                if self.logger:
                    self.logger.error(e)
        return BOMResult(
            success=False,
            command_output="Unable to generate SBOM with cdxgen server. Trying to generate one locally.",
        )


class CdxgenImageBasedGenerator(CdxgenGenerator):
    """
    cdxgen generator that use container images for execution.
    """

    def __init__(
        self,
        source_dir: str,
        bom_file: str,
        logger: Optional[Logger] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(source_dir, bom_file, logger, options)
        cdxgen_temp_dir = os.getenv("CDXGEN_TEMP_DIR")
        if not cdxgen_temp_dir:
            cdxgen_temp_dir = tempfile.mkdtemp(
                prefix="cdxgen-temp-", dir=os.getenv("DEPSCAN_TEMP_DIR")
            )
            os.environ["CDXGEN_TEMP_DIR"] = cdxgen_temp_dir
        self.cdxgen_temp_dir = cdxgen_temp_dir
        # The private directory of the pattern file of one run.
        self._pattern_dir: Optional[str] = None

    def _write_container_patterns(self, settings: InternalPackageSettings) -> str:
        """Write every pattern of this run to one file for the container and
        return its path.

        Any user in the container can read the file, whatever user the image
        runs as. On the host only the current user can reach it, because its
        directory is private.
        """
        env = settings.child_env(self._container_env())
        patterns = list(settings.all_patterns)
        patterns += env.get(PREFIX_ENV, "").split(",")
        # What [tools.cdxgen] added: the files of the settings are read already.
        for path in env.get(PREFIX_FILE_ENV, "").split(","):
            path = path.strip()
            if path and path not in settings.pattern_files:
                with open(path, encoding="utf-8-sig", errors="replace") as handle:
                    patterns += handle.read().split("\n")
        lines = dict.fromkeys(p.strip() for p in patterns)
        self._pattern_dir = tempfile.mkdtemp(
            prefix="depscan-internal-", dir=os.getenv("DEPSCAN_TEMP_DIR")
        )
        pattern_file = os.path.join(self._pattern_dir, "patterns")
        with open(pattern_file, "x", encoding="utf-8", newline="\n") as handle:
            handle.writelines(f"{p}\n" for p in lines if p and not p.startswith("#"))
        if sys.platform != "win32":
            os.chmod(pattern_file, 0o444)
        return pattern_file

    def _container_run_cmd(self, work_dir: Optional[str] = None) -> Tuple[str, List[str]]:
        """
        Generate a container run command for the given project type, source directory, and output file

        The scan directory is mounted once at ``/reports``, so every path the
        container is given (the BOM, the slices files, the OpenAPI
        document's directory) is the file's place in the scan directory
        spelled from ``/reports``; the layout is the same on the host and in
        the container. ``work_dir`` is accepted and unused, kept so callers
        of the earlier layout keep working.
        """
        project_type_list = self.options.get("project_type", []) or []
        techniques = self.options.get("techniques") or []
        lifecycles = self.options.get("lifecycles") or []
        image_output_dir = "/reports"
        image_run_dir = image_output_dir
        app_input_dir = "/app"
        container_tmp_dir = "/tmp"
        container_command = get_env_options_value(self.options, "DOCKER_CMD", "docker")
        image_name = get_image_for_type(self.options, project_type_list)
        # The mount root: the scan directory whose layout the container sees.
        # A BOM written outside it (a caller with no scan directory) mounts
        # its own directory instead, so the -o path always lies under the
        # mount.
        bom_dir = os.path.realpath(os.path.dirname(os.path.abspath(self.bom_file)))
        reports_dir = os.path.realpath(self.options.get("reports_dir") or bom_dir)
        try:
            bom_inside = not os.path.relpath(bom_dir, reports_dir).startswith("..")
        except ValueError:
            bom_inside = False
        if not bom_inside:
            reports_dir = bom_dir

        def image_path(host_path: str) -> str:
            """A host path under the scan directory as the container names
            it, ``/reports/<relative>``; a path outside the scan directory
            keeps its base name (the run cannot place it, and the BOM or
            slices of a caller outside the layout are that caller's own)."""
            try:
                relative = os.path.relpath(os.path.realpath(host_path), reports_dir)
            except ValueError:
                return posixpath.join(image_output_dir, os.path.basename(host_path))
            if relative.startswith(".."):
                return posixpath.join(image_output_dir, os.path.basename(host_path))
            return posixpath.join(image_output_dir, *relative.replace(os.sep, "/").split("/"))

        run_command_args = [
            container_command,
            "run",
            "--rm",
            "--quiet",
            "--workdir",
            app_input_dir,
        ]
        output_dir = reports_dir
        # Setup environment variables
        # A remote repository or a server-initiated scan runs cdxgen in
        # secure mode, whatever CDXGEN_SECURE_MODE says in this environment.
        force_secure = is_remote_source(self.source_dir, self.options) or is_server_scan(
            self.options
        )
        offline = offline_requested(self.options)
        settings = _active_patterns(self.options)
        for k, _ in os.environ.items():
            # The pattern variables hold the patterns or host paths. The
            # container gets them from the mounted file instead.
            if settings and k in _PATTERN_ENV_NAMES:
                continue
            if force_secure and k == "CDXGEN_SECURE_MODE":
                continue
            if offline and k in OFFLINE_REMOVED_ENV:
                continue
            # CDXGEN_TEMP_DIR is forwarded below with the in-container path:
            # the value in this environment is the host path of the temp
            # directory, which does not exist inside the container, and the
            # image's cdxgen dies creating it there.
            if k == "CDXGEN_TEMP_DIR":
                continue
            if k.startswith("CDXGEN_") or k.startswith("GIT") or k in ("FETCH_LICENSE",):
                run_command_args += ["-e", k]
        run_command_args += ["-e", f"CDXGEN_TIMEOUT_MS={CDXGEN_TIMEOUT_MS}"]
        # Pass the cgo rule into the container: cdxgen inside the image may
        # run golem for a Go project, and a cdxgen release before the
        # matching golem fix passes its whole environment to golem. The loop
        # above forwards only CDXGEN_*, GIT* and FETCH_LICENSE variables, so
        # the host's CGO_*_ALLOW values do not travel with it; the opt-in
        # forwards them by name, as that loop does, so their values stay off
        # the command line.
        if tool_settings.cgo_opt_in(self.options):
            # The opt-in value is 1; it is no secret, so it is spelled out.
            run_command_args += ["-e", "CGO_ENABLED=1"]
            for var in CGO_ALLOW_ENV_VARS:
                if os.environ.get(var) is not None:
                    run_command_args += ["-e", var]
        else:
            run_command_args += ["-e", "CGO_ENABLED=0"]
        if force_secure:
            run_command_args += ["-e", "CDXGEN_SECURE_MODE=true"]
        # Enabling license fetch will improve metadata such as tags and description
        # These will help with semantic reachability analysis
        slices_dir = self.options.get("slices_dir") or os.path.dirname(self.bom_file)
        image_slices_dir = image_path(slices_dir)
        if self.options.get("profile") not in ("generic",):
            # This is what puts the OpenAPI document in the slices
            # directory, beside the slices it was converted from.
            run_command_args += ["-e", f"ATOM_TOOLS_WORK_DIR={image_slices_dir}"]
            run_command_args += ["-e", "ATOM_TOOLS_OPENAPI_FILENAME=openapi.json"]
        run_command_args += ["-e", "CDXGEN_IN_CONTAINER=true"]
        configured = {**os.environ, **tool_settings.extra_env(self.options, "cdxgen")}
        if ignored := _php_ignore_dirs(self.options, configured):
            run_command_args += ["-e", f"{_PHP_IGNORE_ENV}={ignored}"]
        # The environment of [tools.cdxgen]: the names go on the command line
        # and the values stay in the environment of the container command
        # (see _container_env), so no value shows in a process listing. The
        # variables the cgo rule and the secure mode own are not forwarded.
        for name in tool_settings.extra_env(self.options, "cdxgen"):
            if name == "CGO_ENABLED" or (name.startswith("CGO_") and name.endswith("_ALLOW")):
                continue
            if force_secure and name == "CDXGEN_SECURE_MODE":
                continue
            if settings and name in _PATTERN_ENV_NAMES:
                continue
            run_command_args += ["-e", name]
        # The offline settings travel by name, as the variables above do,
        # and _container_env supplies their values; MVN_ARGS and the other
        # argument lists keep whatever the caller put in them.
        if offline:
            for name in offline_env_names():
                run_command_args += ["-e", name]
        # Do not repeat the sponsorship banner. Please note that cdxgen and depscan are separate projects, so they ideally require separate sponsorships.
        run_command_args += ["-e", "CDXGEN_NO_BANNER=true"]
        # Do not repeat the CDXGEN_DEBUG_MODE environment variable
        if os.getenv("SCAN_DEBUG_MODE") == "debug" and not os.getenv("CDXGEN_DEBUG_MODE"):
            run_command_args += ["-e", "CDXGEN_DEBUG_MODE=debug"]
        # Extra args like --platform=linux/amd64
        if os.getenv("DEPSCAN_DOCKER_ARGS"):
            run_command_args += os.getenv("DEPSCAN_DOCKER_ARGS", "").split(" ")
        # Setup volume mounts
        # Mount source directory as /app
        if os.path.isdir(self.source_dir):
            run_command_args += [
                "-v",
                f"{os.path.realpath(self.source_dir)}:{app_input_dir}:rw",
            ]
        # The temp directory is mounted at /tmp, so the environment the
        # container sees must name /tmp: the host path cannot resolve inside
        # the container, and the image's cdxgen creates its temp directory
        # with a mkdir that cannot reach through the mount.
        run_command_args += ["-v", f"{self.cdxgen_temp_dir}:{container_tmp_dir}:rw"]
        run_command_args += ["-e", f"CDXGEN_TEMP_DIR={container_tmp_dir}"]
        run_command_args += [
            "-v",
            f"{output_dir}:{image_output_dir}:rw",
        ]
        if settings:
            # The label lets a confined container read the file under SELinux.
            relabel = ",z" if os.path.exists("/sys/fs/selinux/enforce") else ""
            run_command_args += [
                "-v",
                f"{self._write_container_patterns(settings)}:{CONTAINER_PATTERN_FILE}:ro{relabel}",
                "-e",
                f"{PREFIX_FILE_ENV}={CONTAINER_PATTERN_FILE}",
            ]
        # Mount the home directory as /root. Can be used for performance reasons.
        if self.options.get("insecure_mount_home"):
            run_command_args += ["-v", f"""{os.path.expanduser("~")}:/root:r"""]
        run_command_args.append(image_name)
        # output file mapped inside the image, at its place in the layout
        run_command_args += ["-o", image_path(self.bom_file)]
        # cdxgen args
        # Bound with "=", as in the local generator.
        run_command_args += [f"--technique={item}" for item in techniques]
        run_command_args += [f"--type={item}" for item in project_type_list]
        run_command_args += [
            f"--exclude-type={item}" for item in self.options.get("exclude_types") or []
        ]
        if self.options.get("profile"):
            run_command_args.append(f"--profile={self.options['profile']}")
            if self.options.get("slices", True):
                set_slices_args(
                    project_type_list,
                    run_command_args,
                    image_slices_dir,
                    join=posixpath.join,
                )
        # Build introspection report next to the BOM inside /reports, which
        # the volume mount maps onto the host scan directory.
        run_command_args += [
            "--introspect",
            "--introspect-json",
            f"{image_path(self.bom_file)}.introspection.json",
        ]
        if len(lifecycles) == 1:
            run_command_args.append(f"--lifecycle={lifecycles[0]}")
        if deep_enabled(self.options):
            run_command_args.append("--deep")
        if self.options.get("fail_on_error"):
            run_command_args.append("--fail-on-error")
        if self.options.get("include_crypto"):
            run_command_args.append("--include-crypto")
        if self.options.get("no_recurse"):
            run_command_args.append("--no-recurse")
        # Install behaviour follows the local generator: off unless the
        # caller asked for it, though an image scan installs nothing anyway.
        run_command_args.append(
            "--install-deps" if self.options.get("install_deps") else "--no-install-deps"
        )
        run_command_args += [
            f"--exclude={pattern}" for pattern in self.options.get("cdxgen_excludes") or []
        ]
        run_command_args += cdxgen_user_args(self.options)
        # A source that is not a directory, such as an image reference or a
        # URL, is an argument of cdxgen. Ahead of the image name, the container
        # engine would take it for the image to run.
        if self.source_dir and not os.path.isdir(self.source_dir):
            run_command_args.append(self.source_dir)
        return image_name, run_command_args

    def _container_env(self) -> Dict[str, str]:
        """The environment of the container command: this process's
        environment with the ``env`` of ``[tools.cdxgen]`` merged over it, so
        the ``-e NAME`` forwards pick the values up."""
        env = {**os.environ, **tool_settings.extra_env(self.options, "cdxgen")}
        if offline_requested(self.options):
            apply_offline_env(env)
        return _keep_operator_settings(env, self.options)

    def generate(self) -> BOMResult:
        """
        Generate the BOM with official container images.
        """
        if problem := _option_values_problem(self.options):
            return BOMResult(success=False, command_output=problem)
        if (self.source_dir or "").startswith("-") and not os.path.isdir(self.source_dir):
            return BOMResult(
                success=False,
                command_output=f"cdxgen was not run: the source {self.source_dir!r} starts with '-'.",
            )
        container_command = get_env_options_value(self.options, "DOCKER_CMD", "docker")
        if not find_executable(container_command):
            return BOMResult(
                success=False,
                command_output=f"{container_command} command not found. Pass `--bom-engine CdxgenGenerator` to force depscan to use the local cdxgen CLI.",
            )
        try:
            try:
                image_name, run_command_args = self._container_run_cmd()
            except OSError:
                if not _active_patterns(self.options):
                    raise
                return BOMResult(
                    success=False,
                    command_output="The internal package patterns could not be written "
                    "for the container, so cdxgen was not run.",
                )
            # Warn about a setting of [tools.cdxgen] that is ignored.
            _keep_operator_settings(dict(os.environ), self.options, self.logger)
            # Should we pull the most recent image
            if needs_latest_image(image_name):
                if self.logger:
                    self.logger.debug(f"Pulling the image {image_name} using {container_command}.")
                exec_tool([container_command, "pull", "--quiet", image_name], logger=self.logger)
            if self.logger:
                self.logger.debug(f"Executing {' '.join(redact_command(run_command_args))}")
            bom_result = exec_tool(
                run_command_args, cwd=None, env=self._container_env(), logger=self.logger
            )
        finally:
            if self._pattern_dir:
                shutil.rmtree(self._pattern_dir, ignore_errors=True)
                self._pattern_dir = None
            collect_side_files(self.bom_file, self.options.get("side_files_dir"))
        if self.cdxgen_temp_dir:
            shutil.rmtree(self.cdxgen_temp_dir, ignore_errors=True)
        if bom_result.success:
            _warn_if_unprotected(self.bom_file, _active_patterns(self.options), self.logger)
        return bom_result
