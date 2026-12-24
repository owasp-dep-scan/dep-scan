"""rusi (Rust Source Inspector) binary discovery and invocation.

rusi is a Rust analysis engine shipped prebuilt via cdxgen-plugins-bin. It
emits a call graph + interprocedural source->sink dataflow slices with PURL
attribution. dep-scan's rusi adapter reads that report into the evidence store (see
:mod:`analysis_lib.evidence.adapters.rusi`) so the purl-keyed reachability
pipeline lights up with zero analyzer changes.

Binary resolution order (mirrors cdxgen's ``resolvePluginBinary`` so the
fallback finds the SAME binary cdxgen uses):
  1. ``RUSI_CMD`` env var (cdxgen's primary plugin override).
  2. ``DEPSCAN_RUSI_BINARY`` env var (depscan convenience override).
  3. ``find_executable("rusi")`` (PATH lookup -- local installs / plugins-bin PATH).
  4. ``CDXGEN_PLUGINS_DIR`` bundled layout
     (or the plugins directory found beside the cdxgen install, see
     :func:`xbom_lib.plugins.discover_plugins_dir`)
     ``<pluginsDir>/rusi/rusi-<platform>-<arch><extn>`` using cdxgen's
     platform/arch/musl tokens.
  5. Not found -> graceful skip with a diagnostic (never crash).

Safety gate (per rusi THREAT_MODEL): the default backend is ``stable``
(syn-based, parsing only, safe on untrusted repos). The ``compiler`` backend
embeds nightly rustc and runs ``cargo``/``rustc`` on the target, so it is
only enabled when the user opts in with an explicit
``--backend compiler`` in the ``args`` of ``[tools.rusi]``. On the ``stable`` backend, rusi does
not build the target, but it runs ``cargo metadata``, which can ask a
registry about the dependencies (see :func:`cargo_needs_offline`).
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import subprocess
import tomllib
from dataclasses import dataclass
from logging import Logger
from typing import Optional, Sequence

from xbom_lib.internal_packages import InternalPackageSettings
from xbom_lib.plugins import bundled_plugin_path, find_bundled_plugin, get_plugins_bin_target
from xbom_lib.process import build_command, find_executable, run_tool, tool_env
from xbom_lib.tool_settings import split_option


# ---------------------------------------------------------------------------
# Constants -- mirrored in depscan/lib/config.py for the CLI layer.
# ---------------------------------------------------------------------------

# env override for the binary path
RUSI_BINARY_ENV = "DEPSCAN_RUSI_BINARY"

# cdxgen's plugin override env for rusi (see cdxgen's
# PLUGIN_ENV_COMMAND_NAMES). Honored FIRST so depscan's fallback resolves the
# same binary cdxgen itself uses (and which produced the persisted report).
RUSI_CMD_ENV = "RUSI_CMD"

# Default invocation. ``stable`` backend = syn-based parsing, no cargo build.
# ``security-deps`` is the richest dataflow mode that still works on stable
# (it only escalates to full dep-body analysis under ``compiler`` mode).
DEFAULT_BACKEND = "stable"
DEFAULT_CALLGRAPH_MODE = "static"
DEFAULT_DATAFLOW_MODE = "security-deps"

# Wall-clock cap so a stuck rusi process can never block a scan indefinitely.
# Generous for large workspaces on the stable (parsing-only) backend; override
# via ``DEPSCAN_RUSI_TIMEOUT`` (seconds).
DEFAULT_TIMEOUT = int(os.environ.get("DEPSCAN_RUSI_TIMEOUT", "1800") or 1800)

# The most manifests or directories read to decide whether cargo would ask
# crates.io about an internal crate. A larger tree counts as if it would.
_MAX_MANIFESTS = 2000
_MAX_DIRECTORIES = 50000
_MAX_TOML_BYTES = 16 * 1024 * 1024
_DEPENDENCY_TABLES = (
    "dependencies",
    "dev-dependencies",
    "dev_dependencies",
    "build-dependencies",
    "build_dependencies",
)
_CRATES_IO_SOURCE = re.compile(r"github\.com/rust-lang/crates\.io-index|index\.crates\.io")

_OFFLINE_WARNING = (
    "rusi runs cargo offline, because an internal crate would otherwise be looked up on "
    "crates.io or the Cargo files could not be checked. Give each internal dependency a "
    "registry key. Crates that are not in the local cargo cache are not analysed."
)


@dataclass
class RusiResult:
    """Outcome of a rusi run. ``report_path`` is set only on success."""

    success: bool = False
    report_path: Optional[str] = None
    skipped: bool = False
    command_output: str = ""
    version: Optional[str] = None
    timed_out: bool = False


# ---------------------------------------------------------------------------
# Binary discovery
# ---------------------------------------------------------------------------


def bundled_rusi_path(plugins_dir: Optional[str], target: Optional[dict] = None) -> Optional[str]:
    """Return the expected rusi binary path inside a cdxgen-plugins-bin dir.

    Mirrors cdxgen's ``resolveBundledPluginBinary`` for the ``rusi`` tool::

        <pluginsDir>/rusi/rusi-<platform>-<arch><extn>

    Returns the path only when it exists on disk; otherwise ``None``. ``None``
    is also returned when ``plugins_dir`` is empty so callers can chain.
    """
    return bundled_plugin_path(plugins_dir, "rusi", target or get_plugins_bin_target())


def find_rusi_binary(logger: Optional[Logger] = None) -> Optional[str]:
    """Locate the rusi binary, matching cdxgen's resolution.

    Resolution order:
      1. ``RUSI_CMD`` env (cdxgen's primary plugin override).
      2. ``DEPSCAN_RUSI_BINARY`` env (depscan convenience override).
      3. ``find_executable("rusi")`` (PATH).
      4. ``CDXGEN_PLUGINS_DIR`` bundled layout, then the plugins directory
         discovered from the cdxgen install (see :func:`bundled_rusi_path`
         and :func:`xbom_lib.plugins.discover_plugins_dir`).

    Returns an absolute path string or ``None`` (graceful skip).
    """
    # 1. env overrides -- RUSI_CMD first so we match the binary cdxgen uses,
    #    then the depscan-specific override.
    for env_name in (RUSI_CMD_ENV, RUSI_BINARY_ENV):
        env_path = os.environ.get(env_name, "").strip()
        if env_path:
            if os.path.isfile(env_path):
                return env_path
            if logger:
                logger.debug(
                    "%s=%s does not point to a file; continuing resolution",
                    env_name,
                    env_path,
                )

    # 2. PATH lookup -- covers local installs and the cdxgen-plugins-bin PATH entry
    found = find_executable("rusi")
    if found:
        return found

    # 3. cdxgen-plugins-bin bundled layout: <pluginsDir>/rusi/rusi-<platform>-<arch><extn>
    return find_bundled_plugin("rusi", get_plugins_bin_target())


def get_rusi_version(binary: str, logger: Optional[Logger] = None) -> Optional[str]:
    """Return the rusi version string (``rusi --version``), or ``None``."""
    try:
        cp = subprocess.run(
            build_command([binary, "--version"]),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=tool_env(),
            shell=False,
            encoding="utf-8",
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as e:
        if logger:
            logger.debug("rusi --version failed: %s", e)
        return None
    out = (cp.stdout or "").strip()
    # output shape: "rusi 2.5.2"
    for tok in out.split():
        if tok and tok[0].isdigit():
            return tok
    return None


# ---------------------------------------------------------------------------
# Internal crates
# ---------------------------------------------------------------------------

_OFFLINE_FLAG_SUPPORT: dict = {}


def rusi_supports_offline(binary: str, command: str, logger: Optional[Logger] = None) -> bool:
    """Return True if ``rusi <command>`` documents ``--offline``. The answer
    is remembered per binary path and command."""
    key = (binary, command)
    if key in _OFFLINE_FLAG_SUPPORT:
        return _OFFLINE_FLAG_SUPPORT[key]
    supported = False
    try:
        cp = subprocess.run(
            build_command([binary, command, "--help"]),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=tool_env(),
            shell=False,
            encoding="utf-8",
            check=False,
            timeout=30,
        )
        supported = bool(re.search(r"(^|\s)--offline(\s|$)", cp.stdout or "", re.M))
    except (OSError, subprocess.SubprocessError) as e:
        if logger:
            logger.debug("rusi %s --help failed: %s", command, e)
    _OFFLINE_FLAG_SUPPORT[key] = supported
    return supported


def _read_toml(path: str) -> dict:
    if not os.path.isfile(path):
        raise ValueError("not a regular file")
    with open(path, "rb") as handle:
        content = handle.read(_MAX_TOML_BYTES + 1)
    if len(content) > _MAX_TOML_BYTES:
        raise ValueError("too large to check")
    return tomllib.loads(content.decode("utf-8"))


def _member_manifests(directory: str, member: str) -> list:
    """The manifests a ``members`` entry of a workspace names.

    Directories that are the same place, which links can make, are looked at
    once, so the work stays within ``_MAX_DIRECTORIES`` for every level of the
    pattern.
    """
    found = {os.path.realpath(directory): directory}
    for part in member.replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        matched: dict = {}
        looked_at = 0
        for parent in found.values():
            if not any(character in part for character in "*?["):
                names = [part]
            elif os.path.isdir(parent):
                names = [name for name in os.listdir(parent) if fnmatch.fnmatch(name, part)]
            else:
                names = []
            for name in names:
                looked_at += 1
                if looked_at > _MAX_DIRECTORIES:
                    raise ValueError("too many files to check")
                path = os.path.join(parent, name)
                matched.setdefault(os.path.realpath(path), path)
        found = matched
    manifests = (os.path.join(path, "Cargo.toml") for path in found.values())
    return [path for path in manifests if os.path.exists(path)]


def _ancestors(directory: str):
    while True:
        parent = os.path.dirname(directory)
        if parent == directory:
            return
        directory = parent
        yield directory


def _cargo_roots(src_dir: str) -> list:
    """``src_dir``, and the directories above it whose manifest cargo reads:
    workspace roots, and the nearest manifest when ``src_dir`` has none."""
    roots = [src_dir]
    needs_manifest = not os.path.isfile(os.path.join(src_dir, "Cargo.toml"))
    for directory in _ancestors(src_dir):
        manifest = os.path.join(directory, "Cargo.toml")
        if not os.path.isfile(manifest):
            continue
        if needs_manifest or "workspace" in _read_toml(manifest):
            roots.append(directory)
        needs_manifest = False
    return roots


def _cargo_files(src_dir: str) -> tuple:
    """The ``(manifests, lock files)`` of the projects cargo would resolve."""
    manifests, locks, visited = [], [], 0
    for root in _cargo_roots(src_dir):
        # A root above src_dir is walked for its members as well.
        for directory, subdirectories, names in os.walk(root):
            visited += 1
            if visited > _MAX_DIRECTORIES or len(manifests) > _MAX_MANIFESTS:
                raise ValueError("too many files to check")
            subdirectories[:] = [
                name for name in subdirectories if name not in ("target", "node_modules", ".git")
            ]
            if "Cargo.toml" in names:
                manifests.append(os.path.join(directory, "Cargo.toml"))
            if "Cargo.lock" in names:
                locks.append(os.path.join(directory, "Cargo.lock"))
    return manifests, locks


def _dependency_tables(document: dict):
    for scope in [document, *document.get("target", {}).values()]:
        for name in _DEPENDENCY_TABLES:
            yield scope.get(name, {})
    yield document.get("workspace", {}).get("dependencies", {})
    yield document.get("replace", {})
    yield from document.get("patch", {}).values()


def _config_adds_crates(src_dir: str, env: dict) -> bool:
    """Whether a cargo configuration file patches or includes, which brings in
    crates whose manifests are not read."""
    home = env.get("CARGO_HOME") or os.path.join(
        env.get("HOME") or env.get("USERPROFILE") or os.path.expanduser("~"), ".cargo"
    )
    directories = [os.path.join(d, ".cargo") for d in (src_dir, *_ancestors(src_dir))]
    for directory in [*directories, os.path.join(src_dir, home)]:
        for name in ("config", "config.toml"):
            path = os.path.join(directory, name)
            if os.path.isfile(path) and {"patch", "paths", "include"} & set(_read_toml(path)):
                return True
    return False


def cargo_needs_offline(
    src_dir: str, settings: Optional[InternalPackageSettings], env: dict
) -> bool:
    """Whether cargo, resolving the project in ``src_dir``, could ask crates.io
    about an internal crate. Only files are read; cargo is not run.

    A dependency with its own registry is asked of that registry. Source
    replacement is not taken into account, and anything that cannot be read
    counts as exposed.
    """
    if settings is None or not settings.active or not settings.patterns_for("cargo"):
        return False

    def internal(name):
        return settings.is_internal({"type": "cargo", "name": str(name)})

    try:
        src_dir = os.path.abspath(src_dir)
        manifests, locks = _cargo_files(src_dir)
        if not manifests:
            return False
        if _config_adds_crates(src_dir, env):
            return True
        locked_git = set()
        for lock in locks:
            for entry in _read_toml(lock).get("package", []):
                source = str(entry.get("source", ""))
                if source.startswith("git+"):
                    locked_git.add(entry.get("name"))
                elif source.startswith(("registry+", "sparse+")):
                    if _CRATES_IO_SOURCE.search(source) and internal(entry.get("name")):
                        return True
        seen = set()
        expanded = set()
        queue = list(manifests)
        while queue:
            manifest = os.path.normpath(queue.pop())
            if manifest in seen:
                continue
            seen.add(manifest)
            if len(seen) > _MAX_MANIFESTS:
                return True
            document = _read_toml(manifest)
            directory = os.path.dirname(manifest)
            members = document.get("workspace", {}).get("members", [])
            # A member that links back to its workspace names the same members
            # again, by a longer path each time.
            workspace = os.path.realpath(directory) if members else ""
            if workspace not in expanded:
                expanded.add(workspace)
                for member in members:
                    queue.extend(_member_manifests(directory, member))
            for table in _dependency_tables(document):
                for key, spec in table.items():
                    detail = spec if isinstance(spec, dict) else {}
                    if detail.get("workspace"):
                        continue
                    name = detail.get("package") or key.split(":")[0]
                    if detail.get("path"):
                        queue.append(os.path.join(directory, detail["path"], "Cargo.toml"))
                    elif detail.get("git"):
                        # What it depends on is only known from a lock file.
                        if internal(name) and name not in locked_git:
                            return True
                    elif internal(name):
                        registry = detail.get("registry")
                        if not detail.get("registry-index") and registry in (None, "crates-io"):
                            return True
        return False
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        return True


def _offline_arguments(
    binary: str,
    command: str,
    offline: bool,
    env: dict,
    extra_args: Sequence[str],
    logger: Optional[Logger],
) -> list:
    """Make one rusi run offline: set the variable every release honours in
    ``env`` and return the flag for releases that have it."""
    if not offline:
        return []
    env["CARGO_NET_OFFLINE"] = "true"
    if "--offline" not in extra_args and rusi_supports_offline(binary, command, logger=logger):
        return ["--offline"]
    return []


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


def run_rusi(
    src_dir: str,
    out_path: str,
    *,
    backend: str = DEFAULT_BACKEND,
    callgraph_mode: str = DEFAULT_CALLGRAPH_MODE,
    dataflow_mode: str = DEFAULT_DATAFLOW_MODE,
    include_tests: bool = False,
    extra_args: Sequence[str] = (),
    extra_env: Optional[dict] = None,
    internal_packages: Optional[InternalPackageSettings] = None,
    logger: Optional[Logger] = None,
    timeout: Optional[int] = DEFAULT_TIMEOUT,
) -> RusiResult:
    """Run ``rusi analyze`` on ``src_dir`` and write the report to ``out_path``.

    Returns a :class:`RusiResult`. When the binary is missing the result is
    ``skipped=True, success=False`` -- callers should treat that as a soft
    fallback (warn, continue without rusi reachability), never an error.

    The ``compiler`` backend builds the target (rustc/cargo invocation) and
    MUST only be requested for trusted/local input -- callers enforce the
    opt-in; this function just forwards the value. When a ``compiler`` run
    fails to produce a report (the target does not build), this function
    automatically retries ONCE on the ``stable`` backend and logs a warning,
    so reachability degrades instead of being lost entirely.

    ``extra_args`` and ``extra_env`` are the ``args`` and ``env`` of
    ``[tools.rusi]``. A ``--backend`` among the arguments selects the backend
    (the value of the last one wins over ``backend``) and is not passed twice,
    so the retry on ``stable`` is not undone by it; the other arguments follow
    dep-scan's own on every invocation.

    ``internal_packages``: when cargo could ask crates.io about an internal
    crate, every backend runs offline (see :func:`cargo_needs_offline`); the
    ``stable`` backend runs ``cargo metadata`` too.
    """
    table_backend, extra_args = split_option(tuple(extra_args), "backend")
    if table_backend:
        backend = table_backend
    binary = find_rusi_binary(logger=logger)
    if not binary:
        if logger:
            # dep-scan warns once, with the doctor's reason, when this skips a scan.
            logger.debug(
                "rusi binary not found (set %s or install cdxgen-plugins-bin). "
                "Rust reachability via rusi will be skipped.",
                RUSI_BINARY_ENV,
            )
        return RusiResult(success=False, skipped=True, command_output="rusi binary not found")

    version = get_rusi_version(binary, logger=logger)
    if version and logger:
        logger.debug("rusi version: %s", version)

    abs_src_dir = os.path.abspath(src_dir)
    offline = cargo_needs_offline(
        abs_src_dir, internal_packages, {**os.environ, **(extra_env or {})}
    )
    if offline and logger:
        logger.warning(_OFFLINE_WARNING)

    result = _run_rusi_once(
        binary,
        abs_src_dir,
        out_path,
        backend=backend,
        callgraph_mode=callgraph_mode,
        dataflow_mode=dataflow_mode,
        include_tests=include_tests,
        extra_args=extra_args,
        extra_env=extra_env,
        offline=offline,
        logger=logger,
        timeout=timeout,
        version=version,
    )

    # Compiler-backend fallback: if the compiler run failed to emit a
    # report (the target does not build under the embedded rustc), retry once
    # on the parsing-only ``stable`` backend so reachability degrades instead
    # of being lost. We do NOT retry a stable run (it would just repeat), and
    # we do NOT retry timeouts (a stable run would likely time out too on a
    # pathological workspace).
    if not result.success and not result.timed_out and backend and backend != DEFAULT_BACKEND:
        if logger:
            logger.warning(
                "rusi '%s' backend did not produce a report; retrying once on "
                "the '%s' backend so Rust reachability degrades gracefully. "
                "Remove the backend from [tools.rusi] args to silence this.",
                backend,
                DEFAULT_BACKEND,
            )
        result = _run_rusi_once(
            binary,
            abs_src_dir,
            out_path,
            backend=DEFAULT_BACKEND,
            callgraph_mode=callgraph_mode,
            dataflow_mode=dataflow_mode,
            include_tests=include_tests,
            extra_args=extra_args,
            extra_env=extra_env,
            offline=offline,
            logger=logger,
            timeout=timeout,
            version=version,
        )

    if not result.success or not result.report_path:
        return result

    # schema/version sanity (soft): warn but keep the file, so the evidence
    # adapter can still read what it understands and record the rest as
    # caveats.
    report_ok, schema_msg = _peek_report(result.report_path)
    if logger and not report_ok:
        logger.warning(
            "rusi report at %s did not validate: %s. The evidence it yields may be incomplete.",
            result.report_path,
            schema_msg,
        )
    return result


def _run_rusi_once(
    binary: str,
    abs_src_dir: str,
    out_path: str,
    *,
    backend: str,
    callgraph_mode: str,
    dataflow_mode: str,
    include_tests: bool,
    extra_args: Sequence[str],
    extra_env: Optional[dict],
    offline: bool,
    logger: Optional[Logger],
    timeout: Optional[int],
    version: Optional[str],
) -> RusiResult:
    """Execute a single ``rusi analyze`` invocation. Does NOT retry."""
    args = [
        binary,
        "analyze",
        "--dir",
        abs_src_dir,
        "--backend",
        backend,
        "--callgraph",
        callgraph_mode,
        "--dataflow",
        dataflow_mode,
        "--out",
        out_path,
    ]
    if include_tests:
        args.append("--tests")
    args += list(extra_args)

    env = os.environ.copy()
    env.update(extra_env or {})
    args += _offline_arguments(binary, "analyze", offline, env, extra_args, logger)

    if logger:
        logger.debug("Executing '%s'", " ".join(args))
    try:
        cp = run_tool(
            args,
            tool="rusi",
            cwd=abs_src_dir if os.path.isdir(abs_src_dir) else None,
            env=env,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return RusiResult(
            success=False,
            command_output=f"rusi timed out after {timeout}s",
            version=version,
            timed_out=True,
        )
    except (OSError, subprocess.SubprocessError) as e:
        return RusiResult(
            success=False,
            command_output=f"rusi invocation failed: {e}",
            version=version,
        )

    out = cp.stdout or ""
    if cp.returncode != 0 or not os.path.exists(out_path):
        if logger:
            logger.debug("rusi '%s' backend produced no report (rc=%s).", backend, cp.returncode)
            logger.debug(out)
        return RusiResult(success=False, command_output=out, version=version)

    return RusiResult(success=True, report_path=out_path, command_output=out, version=version)


def _peek_report(out_path: str):
    """Cheap validation of the produced report. Returns (ok, message).

    Detection is by structural SHAPE, not the ``schema_version`` URL prefix: a
    rusi report is a dict carrying its producer identity (``tool``/``runtime``)
    alongside at least one analysis section (``call_graph``/``data_flow``).
    """
    try:
        with open(out_path, encoding="utf-8") as fp:
            data = json.load(fp)
    except (OSError, ValueError) as e:
        return False, f"unreadable JSON ({e})"
    if not isinstance(data, dict):
        return False, "report is not a JSON object"
    has_producer = isinstance(data.get("tool"), dict) or isinstance(data.get("runtime"), dict)
    has_section = isinstance(data.get("call_graph"), dict) or isinstance(
        data.get("data_flow"), dict
    )
    if not (has_producer and has_section):
        return False, "missing rusi producer (tool/runtime) and section (call_graph/data_flow)"
    return True, "ok"


def run_rusi_memory_safety(
    src_dir: str,
    out_path: str,
    *,
    min_confidence: Optional[str] = None,
    extra_args: Sequence[str] = (),
    extra_env: Optional[dict] = None,
    internal_packages: Optional[InternalPackageSettings] = None,
    logger: Optional[Logger] = None,
    timeout: Optional[int] = DEFAULT_TIMEOUT,
) -> RusiResult:
    """Run ``rusi memory-safety`` on ``src_dir`` and write the findings to
    ``out_path``.

    The subcommand writes a bare JSON array of the shared memory-safety
    finding contract, not the full ``analyze`` report. The ``stable`` backend
    is always passed: it parses the source without building it, while
    the default ``compiler`` backend builds the target and runs only for
    input the caller trust-checked. ``min_confidence`` forwards the
    ``--min-confidence`` flag when given.

    Returns a :class:`RusiResult`; a missing binary is ``skipped=True`` like
    :func:`run_rusi`, never an error.
    """
    binary = find_rusi_binary(logger=logger)
    if not binary:
        if logger:
            logger.debug(
                "rusi binary not found (set %s or install cdxgen-plugins-bin). "
                "Rust memory-safety findings will not be collected.",
                RUSI_BINARY_ENV,
            )
        return RusiResult(success=False, skipped=True, command_output="rusi binary not found")

    version = get_rusi_version(binary, logger=logger)
    if version and logger:
        logger.debug("rusi version: %s", version)

    abs_src_dir = os.path.abspath(src_dir)
    args = [
        binary,
        "memory-safety",
        "--dir",
        abs_src_dir,
        # The compiler backend builds the untrusted project; the stable
        # backend reads it and never builds it.
        "--backend",
        "stable",
        "--format",
        "json",
        "--out",
        out_path,
    ]
    if min_confidence:
        args += ["--min-confidence", min_confidence]
    args += list(extra_args)

    env = os.environ.copy()
    env.update(extra_env or {})
    offline = cargo_needs_offline(abs_src_dir, internal_packages, env)
    if offline and logger:
        logger.warning(_OFFLINE_WARNING)
    args += _offline_arguments(binary, "memory-safety", offline, env, extra_args, logger)

    if logger:
        logger.debug("Executing '%s'", " ".join(args))
    try:
        cp = run_tool(
            args,
            tool="rusi",
            cwd=abs_src_dir if os.path.isdir(abs_src_dir) else None,
            env=env,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return RusiResult(
            success=False,
            command_output=f"rusi timed out after {timeout}s",
            version=version,
            timed_out=True,
        )
    except (OSError, subprocess.SubprocessError) as e:
        return RusiResult(
            success=False,
            command_output=f"rusi invocation failed: {e}",
            version=version,
        )

    out = cp.stdout or ""
    if cp.returncode != 0 or not os.path.exists(out_path):
        if logger:
            logger.debug("rusi memory-safety produced no findings (rc=%s).", cp.returncode)
            logger.debug(out)
        return RusiResult(success=False, command_output=out, version=version)

    return RusiResult(success=True, report_path=out_path, command_output=out, version=version)
