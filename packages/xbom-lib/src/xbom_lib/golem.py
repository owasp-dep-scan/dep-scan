"""golem (Go Source Inspector) binary discovery and invocation.

golem is a Go static-analysis engine shipped prebuilt via cdxgen-plugins-bin.
It emits a call graph + interprocedural source->sink dataflow slices with
PURL attribution, API endpoints, crypto evidence, and supply-chain metadata.
dep-scan's golem adapter reads that report into the evidence store (see
:mod:`analysis_lib.evidence.adapters.golem`) so the purl-keyed reachability
pipeline lights up with zero analyzer changes.

Binary resolution order (mirrors cdxgen's ``resolvePluginBinary`` so the
fallback finds the SAME binary cdxgen uses):
  1. ``GOLEM_CMD`` env var (cdxgen's primary plugin override).
  2. ``DEPSCAN_GOLEM_BINARY`` env var (depscan convenience override).
  3. ``find_executable("golem")`` (PATH lookup -- local installs / plugins-bin PATH).
  4. ``CDXGEN_PLUGINS_DIR`` bundled layout
     (or the plugins directory found beside the cdxgen install, see
     :func:`xbom_lib.plugins.discover_plugins_dir`)
     ``<pluginsDir>/golem/golem-<platform>-<arch><extn>`` using cdxgen's
     platform/arch/musl tokens (reused from :mod:`xbom_lib.rusi`).
  5. Not found -> graceful skip with a diagnostic (never crash).

Safety gate (per golem THREAT_MODEL): golem has a single backend -- it loads
packages via ``golang.org/x/tools/go/packages`` with full type/SSA info. It
does NOT run the program and does NOT run ``go:generate``. BUT package loading
uses the **local Go toolchain**, and loading in this mode runs ``go list
-compiled``, which compiles cgo packages: the machine's C compiler runs with
flags taken from the scanned code (``#cgo`` directives, ``.syso`` files,
``#cgo pkg-config:`` lines). Module downloads **can occur** depending on the
user's Go env (proxy/module cache). This is the analog of rusi's "compiler
backend builds the target".

Plan:
  - Require a Go toolchain (``go version``) before invoking golem; skip
    gracefully with a diagnostic if absent (never crash).
  - Run golem with a hardened Go env by default: ``GOFLAGS=-mod=readonly``.
  - Force cgo off: ``CGO_ENABLED=0`` and no ``CGO_*_ALLOW`` variables, even
    when the caller's environment sets them (see :func:`apply_cgo_env`, which
    the cdxgen generators share). Packages that need cgo are not loaded and
    their reachability is missing. ``CGO_ENABLED = "1"`` in the ``env`` of
    ``[tools.golem]`` opts in, keeps the caller's cgo environment, and warns
    about the C compiler and about toolchains older than go1.26.11 /
    go1.27.4.
  - The offline scan profile sets ``GOPROXY=off`` to forbid downloads
    entirely (requires a warm module cache). Default ``auto``.
  - The ``args`` and ``env`` of ``[tools.golem]`` are appended to the
    command line and merged over the environment (see
    :mod:`xbom_lib.tool_settings`). golem keeps the last value of a repeated
    flag, so ``--dataflow-max-slices`` in ``args`` replaces dep-scan's.
  - ``--include-all-flows`` is ALWAYS passed: without it, golem drops
    call-graph edges and dataflow slices rooted entirely in the module cache
    (``/go/pkg/mod/...``) -- exactly the dependency-CVE reachability flows
    we need. This is a non-negotiable correctness requirement.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from logging import Logger
from typing import Optional, Sequence

from xbom_lib.internal_packages import (
    InternalPackageSettings,
    compile_patterns,
    to_goprivate_globs,
)
from xbom_lib.plugins import bundled_plugin_path, find_bundled_plugin, get_plugins_bin_target
from xbom_lib.process import build_command, find_executable, run_tool, tool_env


# ---------------------------------------------------------------------------
# Constants -- mirrored in depscan/lib/config.py for the CLI layer.
# ---------------------------------------------------------------------------

# env override for the binary path (depscan convenience)
GOLEM_BINARY_ENV = "DEPSCAN_GOLEM_BINARY"

# cdxgen's plugin override env for golem (see cdxgen's PLUGIN_ENV_COMMAND_NAMES).
# Honored FIRST so depscan's fallback resolves the same binary cdxgen itself
# uses (and which produced the persisted report).
GOLEM_CMD_ENV = "GOLEM_CMD"

# Default invocation modes. ``static`` call graph + ``all`` dataflow gives
# the richest reachability signal (mirror cdxgen's research profile defaults).
DEFAULT_CALLGRAPH_MODE = "static"
DEFAULT_DATAFLOW_MODE = "all"

# ``--include-all-flows`` is REQUIRED for dependency-CVE reachability. By
# default golem drops call-graph edges and dataflow slices rooted entirely in
# the module cache -- exactly the flows we need to prove a vulnerable
# dependency is reached. This is always on; no override.
INCLUDE_ALL_FLOWS = True

# Entry points golem measures reachability from, passed as ``--roots`` only
# when a caller asks. By default no ``--roots`` is passed, so golem's own root
# set applies: it adds framework registrations, cobra ``Run`` functions and
# goroutine targets to the walk, and a library with ``ServeHTTP`` methods is
# reported as skipped rather than reduced to its handlers. Naming roots
# explicitly would drop those. The set golem used is recorded in the report's
# ``callGraph.roots``.
DEFAULT_ROOTS: tuple = ()

# Witness paths per requested symbol, passed as ``--max-paths-per-symbol``
# whenever symbols are requested. Matches golem's own default.
DEFAULT_MAX_PATHS_PER_SYMBOL = 3

# Wall-clock cap so a stuck golem process can never block a scan indefinitely.
# Generous for large Go workspaces; override via ``DEPSCAN_GOLEM_TIMEOUT``
# (seconds).
DEFAULT_TIMEOUT = int(os.environ.get("DEPSCAN_GOLEM_TIMEOUT", "1800") or 1800)

# The variables that keep a module path away from the module proxy and the
# checksum database.
GO_PRIVACY_VARIABLES = ("GOPRIVATE", "GONOPROXY", "GONOSUMDB")

# The longest list of globs put in one of them: Windows allows 32,767
# characters for the whole environment.
_GO_GLOBS_LIMIT = 30000

# The environment variables that re-enable #cgo flags Go refuses for safety.
# A scanned package's ``#cgo`` directives, ``.syso`` files or
# ``#cgo pkg-config:`` lines can make the C compiler or linker run code on the
# machine that loads the package, and these variables re-allow the refused
# flags for every package in the build. golem's package loader compiles cgo
# packages, so none of them may pass through to golem by default.
CGO_ALLOW_ENV_VARS = (
    "CGO_CFLAGS_ALLOW",
    "CGO_CPPFLAGS_ALLOW",
    "CGO_CXXFLAGS_ALLOW",
    "CGO_FFLAGS_ALLOW",
    "CGO_LDFLAGS_ALLOW",
)

# The Go releases that closed the cgo flag holes, per release line. A
# toolchain older than these (or older than the whole 1.26 line) still lets a
# package's flags reach the C compiler when cgo is on.
GO_CGO_PATCHED_RELEASES = {"1.26": (1, 26, 11), "1.27": (1, 27, 4)}

# ``go version`` prints ``go version go1.26.10 X:boringcrypto linux/amd64``;
# the second token carries the release (``go1.26.10``, ``go1.28rc1``,
# ``go1.29beta1``) or the word ``devel`` for a source build.
_GO_RELEASE_RE = re.compile(r"^go(\d+)\.(\d+)(?:\.(\d+))?(?:(?:rc|beta)\d+)?$")


@dataclass
class GolemResult:
    """Outcome of a golem run. ``report_path`` is set only on success."""

    success: bool = False
    report_path: Optional[str] = None
    skipped: bool = False
    command_output: str = ""
    version: Optional[str] = None
    timed_out: bool = False
    #: The ``--roots`` specifiers a caller asked for; empty when none were
    #: passed (the default) or the golem binary predates the flag. Golem's
    #: own default root set then applies and is recorded in the report's
    #: ``callGraph.roots``.
    roots: tuple = ()


# ---------------------------------------------------------------------------
# Binary discovery
# ---------------------------------------------------------------------------


def bundled_golem_path(plugins_dir: Optional[str], target: Optional[dict] = None) -> Optional[str]:
    """Return the expected golem binary path inside a cdxgen-plugins-bin dir.

    Mirrors cdxgen's ``resolveBundledPluginBinary`` for the ``golem`` tool::

        <pluginsDir>/golem/golem-<platform>-<arch><extn>

    Returns the path only when it exists on disk; otherwise ``None``.
    """
    return bundled_plugin_path(plugins_dir, "golem", target or get_plugins_bin_target())


def find_golem_binary(logger: Optional[Logger] = None) -> Optional[str]:
    """Locate the golem binary, matching cdxgen's resolution.

    Resolution order:
      1. ``GOLEM_CMD`` env (cdxgen's primary plugin override).
      2. ``DEPSCAN_GOLEM_BINARY`` env (depscan convenience override).
      3. ``find_executable("golem")`` (PATH).
      4. ``CDXGEN_PLUGINS_DIR`` bundled layout, then the plugins directory
         discovered from the cdxgen install (see :func:`bundled_golem_path`
         and :func:`xbom_lib.plugins.discover_plugins_dir`).

    Returns an absolute path string or ``None`` (graceful skip).
    """
    for env_name in (GOLEM_CMD_ENV, GOLEM_BINARY_ENV):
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

    found = find_executable("golem")
    if found:
        return found

    return find_bundled_plugin("golem", get_plugins_bin_target())


def get_golem_version(binary: str, logger: Optional[Logger] = None) -> Optional[str]:
    """Return the golem version string (``golem --version``), or ``None``."""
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
            logger.debug("golem --version failed: %s", e)
        return None
    out = (cp.stdout or "").strip()
    # output shape: "golem 2.5.2"
    for tok in out.split():
        if tok and tok[0].isdigit():
            return tok
    return None


_ROOTS_FLAG_SUPPORT: dict = {}


def golem_supports_roots(binary: str, logger: Optional[Logger] = None) -> bool:
    """Return True if ``binary`` accepts ``--roots`` and ``--reachable-symbols``.

    Releases before the call-graph rework reject both flags and abort, so the
    flags are only passed after ``golem analyze -h`` lists them. Asking the
    binary is more reliable than comparing version strings, since a source
    build reports ``dev``. The answer is remembered per binary path.
    """
    if binary in _ROOTS_FLAG_SUPPORT:
        return _ROOTS_FLAG_SUPPORT[binary]
    supported = False
    try:
        cp = subprocess.run(
            build_command([binary, "analyze", "-h"]),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=tool_env(),
            shell=False,
            encoding="utf-8",
            check=False,
            timeout=30,
        )
        text = cp.stdout or ""
        supported = bool(re.search(r"^\s+-{1,2}roots\b", text, re.M)) and bool(
            re.search(r"^\s+-{1,2}reachable-symbols\b", text, re.M)
        )
    except (OSError, subprocess.SubprocessError) as e:
        if logger:
            logger.debug("golem analyze -h failed: %s", e)
    _ROOTS_FLAG_SUPPORT[binary] = supported
    return supported


_OFFLINE_FLAG_SUPPORT: dict = {}


def golem_supports_offline(binary: str, logger: Optional[Logger] = None) -> bool:
    """Return True if ``golem analyze`` documents ``--offline``. Older
    releases reject the flag, so they rely on the environment alone. The answer
    is remembered per binary path."""
    if binary in _OFFLINE_FLAG_SUPPORT:
        return _OFFLINE_FLAG_SUPPORT[binary]
    supported = False
    try:
        cp = subprocess.run(
            build_command([binary, "analyze", "-h"]),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=tool_env(),
            shell=False,
            encoding="utf-8",
            check=False,
            timeout=30,
        )
        supported = bool(re.search(r"^\s+-{1,2}offline\b", cp.stdout or "", re.M))
    except (OSError, subprocess.SubprocessError) as e:
        if logger:
            logger.debug("golem analyze -h failed: %s", e)
    _OFFLINE_FLAG_SUPPORT[binary] = supported
    return supported


# ---------------------------------------------------------------------------
# Internal Go modules
# ---------------------------------------------------------------------------


def _persisted_go_env(env: dict, cwd: Optional[str] = None) -> dict:
    """The values ``go env -w`` wrote, read from the file the go command run
    in ``cwd`` under ``env`` would read. go itself is not run."""
    path = env.get("GOENV")
    if path == "off":
        return {}
    if not path:
        home = env.get("USERPROFILE" if sys.platform == "win32" else "HOME") or os.path.expanduser(
            "~"
        )
        if sys.platform == "win32":
            base = env.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
        elif sys.platform == "darwin":
            base = os.path.join(home, "Library", "Application Support")
        else:
            base = env.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
        path = os.path.join(base, "go", "env")
    try:
        full = os.path.join(cwd or os.getcwd(), path)
        if not os.path.isfile(full):
            return {}
        with open(full, encoding="utf-8", errors="replace") as handle:
            text = handle.read(1024 * 1024)
    except OSError:
        return {}
    values: dict = {}
    for line in text.splitlines():
        name, equals, value = line.partition("=")
        if equals and not name.startswith("#"):
            values[name] = f"{values[name]},{value}" if name in values else value
    return values


def go_internal_globs(settings: Optional[InternalPackageSettings]) -> tuple:
    """``(globs, complete)`` for the patterns that apply to Go modules,
    patterns without a type included. ``complete`` is False when GOPRIVATE
    cannot express them all, or not in one environment variable."""
    if settings is None or not settings.active:
        return [], True
    globs = to_goprivate_globs(settings.patterns)
    complete = len(",".join(globs)) <= _GO_GLOBS_LIMIT
    # A pattern without a type that gives no glob is a name no Go module can
    # have, such as an npm scope. A golang pattern that gives none was meant
    # for Go.
    for text in settings.patterns_for("golang"):
        if text.lower().startswith("pkg:golang/"):
            complete = complete and bool(to_goprivate_globs(compile_patterns([text])))
    return globs, complete


def _add_go_privacy(env: dict, globs: list, cwd: Optional[str] = None) -> None:
    """Append ``globs`` to GOPRIVATE, GONOPROXY and GONOSUMDB, after the
    values in force, those of the ``go env -w`` file included."""
    persisted = _persisted_go_env(env, cwd)

    def current(name):
        return env.get(name) or persisted.get(name, "")

    # Unset, the other two take the value of GOPRIVATE.
    private = current("GOPRIVATE")
    values = {name: current(name) or private for name in GO_PRIVACY_VARIABLES}
    for name, value in values.items():
        entries = [entry for entry in value.split(",") if entry] + globs
        env[name] = ",".join(dict.fromkeys(entries))


# ---------------------------------------------------------------------------
# Go toolchain check (safety gate)
# ---------------------------------------------------------------------------


def go_toolchain_available(logger: Optional[Logger] = None) -> bool:
    """Return True if a Go toolchain is available (``go version`` succeeds).

    golem loads packages via ``golang.org/x/tools/go/packages`` which
    delegates to the local Go toolchain. Without ``go`` on PATH, golem cannot
    function. We check this explicitly so we can skip gracefully with a clear
    diagnostic rather than letting golem fail with an opaque error.
    """
    return go_toolchain_release_probe(logger=logger)[0]


def go_toolchain_release_probe(logger: Optional[Logger] = None) -> tuple:
    """Run ``go version`` once and return ``(available, release)``.

    ``available`` is True when a Go toolchain answered, whether or not its
    output could be parsed. ``release`` is the token naming the release, such
    as ``go1.26.10``, ``go1.28rc1`` or ``go1.29beta1``; a source build reports
    ``devel`` and an unparseable report reports ``None``.
    """
    try:
        cp = subprocess.run(
            build_command(["go", "version"]),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=tool_env(),
            shell=False,
            encoding="utf-8",
            check=False,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        if logger:
            logger.debug("go version invocation failed or 'go' not on PATH")
        return False, None
    if cp.returncode != 0:
        if logger:
            logger.debug("go version returned rc=%s", cp.returncode)
        return False, None
    for tok in (cp.stdout or "").split():
        if tok == "devel" or _GO_RELEASE_RE.match(tok):
            return True, tok
    return True, None


def go_toolchain_version(logger: Optional[Logger] = None) -> Optional[str]:
    """Return the Go release token from ``go version``, or ``None``."""
    return go_toolchain_release_probe(logger=logger)[1]


def go_toolchain_has_cgo_fixes(release: Optional[str]) -> bool:
    """Return True if the Go release named by ``release`` includes the cgo
    flag fixes.

    The fixes landed in go1.26.11 and go1.27.4, so anything newer on those
    lines and every release candidate of a later line counts as fixed. A
    ``devel`` build or a release that cannot be parsed returns False: it
    cannot be dated, so the operator who enabled cgo is warned rather than
    reassured.
    """
    if not release or release == "devel":
        return False
    match = _GO_RELEASE_RE.match(release)
    if not match:
        return False
    major, minor = int(match.group(1)), int(match.group(2))
    # A release candidate carries no patch number and counts as patch 0.
    patch = int(match.group(3) or 0)
    threshold = GO_CGO_PATCHED_RELEASES.get(f"{major}.{minor}")
    if threshold is not None:
        return (major, minor, patch) >= threshold
    # A release candidate of a line newer than the fixed ones carries the
    # fixes from the start.
    return (major, minor) > max(
        tuple(int(p) for p in key.split(".")) for key in GO_CGO_PATCHED_RELEASES
    )


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


def apply_cgo_env(env: dict, allow_cgo: bool) -> dict:
    """Apply the cgo rule to ``env`` in place and return it.

    With ``allow_cgo`` the caller's ``CGO_ENABLED`` is kept, defaulting to 1.
    Without it, ``CGO_ENABLED`` is forced to 0 and every ``CGO_*_ALLOW``
    variable is removed even when the caller's environment sets them. This is
    the one place that knows the rule; the golem runner and the cdxgen
    generators both call it, because cdxgen can also end up running golem for
    a Go project.
    """
    if allow_cgo:
        # The operator opted in: keep their CGO_ENABLED, defaulting to 1 so a
        # plain environment still loads cgo packages.
        env.setdefault("CGO_ENABLED", "1")
    else:
        env["CGO_ENABLED"] = "0"
        for var in CGO_ALLOW_ENV_VARS:
            env.pop(var, None)
    return env


def _build_hardened_go_env(
    network_mode: str,
    allow_cgo: bool = False,
    extra_env: Optional[dict] = None,
    internal_packages: Optional[InternalPackageSettings] = None,
    cwd: Optional[str] = None,
) -> dict:
    """Build a hardened Go environment for golem's subprocess.

    - Default: ``GOFLAGS=-mod=readonly`` (prevents go from rewriting go.mod
      during package loading on untrusted repos).
    - ``offline``: additionally sets ``GOPROXY=off``, ``GOVCS=*:off``,
      ``GOSUMDB=off`` and ``GOTOOLCHAIN=local`` to forbid downloads entirely.
      Requires a warm module cache (``GOMODCACHE``); golem will error on
      missing modules instead of downloading them.
    - ``internal_packages``: the globs of the patterns that apply to Go
      modules are appended to GOPRIVATE, GONOPROXY and GONOSUMDB in every
      network mode, after ``extra_env``, so the table cannot remove them.
    - Respects the user's existing ``GOFLAGS``/``GOPROXY``/``GONOSUMCHECK``
      only when they are already set; our defaults do not override explicit
      user configuration.
    - cgo is the exception to that rule and is always forced off (see
      :func:`apply_cgo_env`): golem's package loader compiles cgo packages,
      and a package's ``#cgo`` directives would otherwise run flags on the C
      compiler with the caller's ``CGO_ENABLED`` and ``CGO_*_ALLOW`` values
      applied. Those are removed even when the caller's environment sets
      them, because many CI images export ``CGO_ENABLED=1`` for their own
      builds and that choice must not silently turn cgo on for a scan of
      untrusted code. Pass ``allow_cgo=True`` only for an explicit operator
      opt-in (``CGO_ENABLED = "1"`` in ``[tools.golem] env``).
    - ``extra_env`` (the ``env`` of ``[tools.golem]``) is merged over the
      defaults above. The offline setting and the cgo rule are applied after
      it, so a table cannot turn either of them back on.
    """
    env = os.environ.copy()
    # Harden module resolution: never let go rewrite go.mod on untrusted input
    # unless the user explicitly set GOFLAGS.
    if "GOFLAGS" not in env:
        env["GOFLAGS"] = "-mod=readonly"
    env.update(extra_env or {})
    if network_mode == "offline":
        # GOPROXY=off forbids all module downloads. golem will fail rather
        # than silently fetch code from the network. GOVCS=*:off stops the
        # direct version-control fetches GOPRIVATE modules would still make,
        # and GOTOOLCHAIN=local stops a toolchain download a go.mod asks for.
        env["GOPROXY"] = "off"
        env["GOVCS"] = "*:off"
        env["GOTOOLCHAIN"] = "local"
        env["GOSUMDB"] = "off"
    globs, _complete = go_internal_globs(internal_packages)
    if globs:
        # Offline, an over-long list adds nothing and could stop golem from
        # starting.
        if network_mode != "offline" or len(",".join(globs)) <= _GO_GLOBS_LIMIT:
            _add_go_privacy(env, globs, cwd)
    return apply_cgo_env(env, allow_cgo)


def _dataflow_worker_count() -> int:
    """Return the worker count mirroring cdxgen's ``appendGolemDataFlowArgs``:
    ``min(cpu_count, 4)``, at least 1.
    """
    try:
        import multiprocessing

        return max(1, min(multiprocessing.cpu_count(), 4))
    except Exception:
        return 1


def _build_golem_args(
    src_dir: str,
    out_path: str,
    *,
    callgraph_mode: str,
    dataflow_mode: str,
    deep: bool,
    roots: Optional[tuple] = None,
    reachable_symbols_file: Optional[str] = None,
    max_paths_per_symbol: int = DEFAULT_MAX_PATHS_PER_SYMBOL,
    extra_args: Sequence[str] = (),
    offline: bool = False,
) -> list:
    """Build the ``golem analyze`` argument list.

    Mirrors cdxgen's ``runGolemAnalysis`` + ``appendGolemDataFlowArgs`` so the
    direct-golem fallback produces the same report shape cdxgen would.
    ``--include-all-flows`` is ALWAYS included (non-negotiable for dependency
    reachability -- see module docstring).

    ``roots`` becomes ``--roots`` (comma-separated) and
    ``reachable_symbols_file`` becomes ``--reachable-symbols`` with
    ``--max-paths-per-symbol``. Both default to off so callers that talk to an
    older golem build never pass flags it rejects; :func:`run_golem` decides.
    """
    workers = _dataflow_worker_count()
    # A deep run (the internal ``deep`` option) trades breadth for per-slice
    # depth (fewer, deeper slices), mirroring cdxgen. ``DEPSCAN_GOLEM_MAX_SLICES`` overrides either default.
    max_slices = 250 if deep else 1000
    env_max_slices = os.environ.get("DEPSCAN_GOLEM_MAX_SLICES", "").strip()
    if env_max_slices.isdigit() and int(env_max_slices) > 0:
        max_slices = int(env_max_slices)
    args = [
        "analyze",
        "--dir",
        os.path.abspath(src_dir),
        "--format",
        "json",
        "--callgraph",
        callgraph_mode,
        "--out",
        out_path,
        # REQUIRED: without this, flows rooted entirely in the module cache
        # (dependency-internal call stacks) are silently dropped.
        "--include-all-flows",
        "--dataflow",
        dataflow_mode,
        "--dataflow-callgraph",
        "static",
        "--dataflow-pattern-packs",
        "all",
        "--dataflow-max-slices",
        str(max_slices),
        "--dataflow-workers",
        str(workers),
        "--max-procs",
        str(workers),
        "--dataflow-large-repo-functions",
        "1000",
        "--dataflow-max-function-instructions",
        "200",
        "--dataflow-max-trace-nodes",
        "64",
        "--dataflow-max-trace-edges",
        "128",
        "--dataflow-skip-generated",
        "--dataflow-skip-tests",
    ]
    if roots:
        args += ["--roots", ",".join(roots)]
    if reachable_symbols_file:
        args += [
            "--reachable-symbols",
            reachable_symbols_file,
            "--max-paths-per-symbol",
            str(max_paths_per_symbol),
        ]
    # The user's arguments come last, so a repeated tuning flag takes their
    # value.
    args += list(extra_args)
    # Last, so that no user argument switches it off again.
    if offline:
        args.append("--offline")
    return args


def run_golem(
    src_dir: str,
    out_path: str,
    *,
    callgraph_mode: str = DEFAULT_CALLGRAPH_MODE,
    dataflow_mode: str = DEFAULT_DATAFLOW_MODE,
    network_mode: str = "auto",
    deep: bool = False,
    allow_cgo: bool = False,
    roots: Optional[tuple] = None,
    reachable_symbols: Optional[list] = None,
    extra_args: Sequence[str] = (),
    extra_env: Optional[dict] = None,
    internal_packages: Optional[InternalPackageSettings] = None,
    logger: Optional[Logger] = None,
    timeout: Optional[int] = DEFAULT_TIMEOUT,
) -> GolemResult:
    """Run ``golem analyze`` on ``src_dir`` and write the report to ``out_path``.

    Returns a :class:`GolemResult`. When the binary or Go toolchain is missing
    the result is ``skipped=True, success=False`` -- callers should treat that
    as a soft fallback (warn, continue without golem reachability), never an
    error.

    ``network_mode``: ``"auto"`` (default) allows golem's package loader to
    download missing modules per the user's Go env. ``"offline"`` sets
    ``GOPROXY=off`` to forbid all downloads (requires a warm module cache).

    ``allow_cgo``: cgo stays off by default, so packages that need cgo are
    not loaded and their reachability is missing. With ``allow_cgo=True``
    (the ``CGO_ENABLED = "1"`` opt-in) the package loader compiles cgo
    packages with the caller's ``CGO_ENABLED`` and ``CGO_*_ALLOW`` values,
    which means the C compiler runs with flags taken from the scanned code
    and its dependencies; the toolchain release is checked and warned about
    when it predates the Go releases that refuse those flags.

    ``roots``: an explicit entry-point set for ``--roots``; by default none
    is passed and golem's own root set applies (see :data:`DEFAULT_ROOTS`),
    which the report's ``callGraph.roots`` records. ``reachable_symbols``: names (case-insensitive substrings of a
    node id or label) to emit witness paths for, such as the vulnerable
    functions of matched advisories. Both are skipped, with a debug message,
    when the golem binary does not know the flags.

    ``extra_args`` and ``extra_env`` are the ``args`` and ``env`` of
    ``[tools.golem]``: the arguments follow dep-scan's own, and the
    environment is merged over the hardened one (the offline setting and the
    cgo rule still apply afterwards).

    ``internal_packages``: the modules these patterns name are kept from the
    module proxy and the checksum database. When GOPRIVATE cannot express the
    patterns, golem runs offline.
    """
    binary = find_golem_binary(logger=logger)
    if not binary:
        if logger:
            # dep-scan warns once, with the doctor's reason, when this skips a scan.
            logger.debug(
                "golem binary not found (set %s or install cdxgen-plugins-bin). "
                "Go reachability via golem will be skipped.",
                GOLEM_BINARY_ENV,
            )
        return GolemResult(success=False, skipped=True, command_output="golem binary not found")

    if not go_toolchain_available(logger=logger):
        if logger:
            # dep-scan warns once, with the doctor's reason, when this skips a scan.
            logger.debug(
                "Go toolchain ('go') not found on PATH. golem requires a local "
                "Go installation to load packages. Go reachability will be skipped."
            )
        return GolemResult(success=False, skipped=True, command_output="go toolchain not found")

    if allow_cgo and logger:
        logger.warning(
            "cgo is enabled for this golem run ([tools.golem] env CGO_ENABLED): the C "
            "compiler will run with flags taken from the scanned code and its "
            "dependencies. Use this only for input you trust."
        )
        release = go_toolchain_version(logger=logger)
        if not go_toolchain_has_cgo_fixes(release):
            logger.warning(
                "Go %s is not known to refuse unsafe cgo flags (go1.26.11 "
                "and go1.27.4 fixed these). Upgrade the Go toolchain to "
                "go1.26.11, go1.27.4 or newer before scanning untrusted input "
                "with cgo enabled.",
                release or "(unrecognised release)",
            )

    version = get_golem_version(binary, logger=logger)
    if version and logger:
        logger.debug("golem version: %s", version)

    abs_src_dir = os.path.abspath(src_dir)
    used_roots: tuple = ()
    symbols_file: Optional[str] = None
    if roots or reachable_symbols:
        if golem_supports_roots(binary, logger=logger):
            used_roots = tuple(roots or ())
            symbols = sorted({str(s).strip() for s in (reachable_symbols or []) if str(s).strip()})
            if symbols:
                symbols_file = out_path + ".symbols.txt"
                with open(symbols_file, "w", encoding="utf-8") as fp:
                    fp.write("\n".join(symbols) + "\n")
        elif logger:
            logger.debug(
                "golem %s does not support --roots/--reachable-symbols; "
                "its default root set applies.",
                version or binary,
            )
    globs, complete = go_internal_globs(internal_packages)
    if not complete and network_mode != "offline":
        network_mode = "offline"
        if logger:
            logger.warning(
                "The internal package patterns for Go modules cannot all be written as "
                "GOPRIVATE globs, so golem runs offline and reads only the module cache."
            )
    args = _build_golem_args(
        abs_src_dir,
        out_path,
        callgraph_mode=callgraph_mode,
        dataflow_mode=dataflow_mode,
        deep=deep,
        roots=used_roots,
        reachable_symbols_file=symbols_file,
        extra_args=extra_args,
        offline=network_mode == "offline" and golem_supports_offline(binary, logger=logger),
    )
    full_cmd = [binary] + args

    if logger:
        logger.debug("Executing '%s'", " ".join(full_cmd))

    env = _build_hardened_go_env(
        network_mode,
        allow_cgo=allow_cgo,
        extra_env=extra_env,
        internal_packages=internal_packages,
        cwd=abs_src_dir if os.path.isdir(abs_src_dir) else None,
    )
    try:
        cp = run_tool(
            full_cmd,
            tool="golem",
            cwd=abs_src_dir if os.path.isdir(abs_src_dir) else None,
            env=env,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return GolemResult(
            success=False,
            command_output=f"golem timed out after {timeout}s",
            version=version,
            timed_out=True,
        )
    except (OSError, subprocess.SubprocessError) as e:
        return GolemResult(
            success=False,
            command_output=f"golem invocation failed: {e}",
            version=version,
        )

    out = cp.stdout or ""
    if cp.returncode != 0 or not os.path.exists(out_path):
        if logger:
            logger.debug("golem produced no report (rc=%s).", cp.returncode)
            logger.debug(out)
        return GolemResult(success=False, command_output=out, version=version)

    # Warn on truncation so partial results are visible.
    _check_truncation(out_path, logger=logger)

    # schema/version sanity (soft): warn but keep the file so the adapter
    # can still try.
    report_ok, schema_msg = _peek_report(out_path)
    if logger and not report_ok:
        logger.warning(
            "golem report at %s did not validate: %s. Extraction may be incomplete.",
            out_path,
            schema_msg,
        )
    return GolemResult(
        success=True,
        report_path=out_path,
        command_output=out,
        version=version,
        roots=used_roots,
    )


def _check_truncation(out_path: str, logger: Optional[Logger] = None) -> None:
    """Read ``dataFlow.stats.truncated`` / ``truncationReasons[]`` and warn."""
    try:
        with open(out_path, encoding="utf-8") as fp:
            data = json.load(fp)
    except (OSError, ValueError):
        return
    if not isinstance(data, dict):
        return
    df = data.get("dataFlow")
    if not isinstance(df, dict):
        return
    stats = df.get("stats")
    if not isinstance(stats, dict):
        return
    if stats.get("truncated"):
        reasons = stats.get("truncationReasons") or []
        reason_str = ", ".join(str(r) for r in reasons) if reasons else "unknown"
        if logger:
            logger.warning(
                "golem dataflow was truncated (%s). Reachability results may "
                "be partial; increase --dataflow-max-slices via the "
                "DEPSCAN_GOLEM_MAX_SLICES env or reduce scope.",
                reason_str,
            )


def _peek_report(out_path: str):
    """Cheap validation of the produced report. Returns (ok, message).

    Detection is by structural SHAPE, not ``schemaVersion``: a golem report
    is a dict carrying its producer identity (``tool``/``runtime``) alongside
    at least one analysis section (``callGraph``/``dataFlow``). This is the
    same strategy as :func:`xbom_lib.rusi._peek_report` but with camelCase
    section keys (golem JSON is lowerCamelCase).
    """
    try:
        with open(out_path, encoding="utf-8") as fp:
            data = json.load(fp)
    except (OSError, ValueError) as e:
        return False, f"unreadable JSON ({e})"
    if not isinstance(data, dict):
        return False, "report is not a JSON object"
    has_producer = isinstance(data.get("tool"), dict) or isinstance(data.get("runtime"), dict)
    has_section = isinstance(data.get("callGraph"), dict) or isinstance(data.get("dataFlow"), dict)
    if not (has_producer and has_section):
        return False, "missing golem producer (tool/runtime) and section (callGraph/dataFlow)"
    return True, "ok"
