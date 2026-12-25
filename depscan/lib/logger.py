import logging
import os
import random
import re
import sys
import threading
from typing import NamedTuple

from analysis_lib.terminal import clean
from rich._emoji_codes import EMOJI as _RICH_EMOJI_CODES
from rich.console import Console
from rich.highlighter import RegexHighlighter
from rich.logging import RichHandler
from rich.theme import Theme


class CustomHighlighter(RegexHighlighter):
    base_style = "depscan."
    highlights = [
        r"(?P<method>([\w-]+\.)+[\w-]+[^<>:(),]?)",
        r"(?P<path>(\w+\/.*\.[\w:]+))",
        r"(?P<params>[(]([\w,-]+\.)+?[\w-]+[)]$)",
        r"(?P<opers>(unresolvedNamespace|unresolvedSignature|init|operators|operator|clinit))",
    ]


custom_theme = Theme(
    {
        "depscan.path": "#7c8082",
        "depscan.params": "#5a7c90",
        "depscan.opers": "#7c8082",
        "depscan.method": "#FF753D",
        "info": "#5A7C90",
        "warning": "#FF753D",
        "danger": "bold red",
    }
)

IS_CI = os.getenv("CI") or os.getenv("CONTINUOUS_INTEGRATION")

# rich only accepts these color-system names (or None); anything else raises
# KeyError while constructing the Console, i.e. at import time.
VALID_COLOR_SYSTEMS = ("auto", "standard", "256", "truecolor", "windows")


def _color_arguments():
    """Decide the colour arguments for the dep-scan consoles.

    Colour follows the stream unless the user asked otherwise. NO_COLOR set to
    any non-empty value turns colour off on every stream, including a real
    terminal. FORCE_COLOR set to any non-empty value, or a CONSOLE_COLOR_SCHEME
    set to a named scheme or an unknown value, turns colour on even when the
    stream is not a terminal: the named scheme when valid, otherwise rich's
    own detection of the best colour system. Setting the scheme to ``auto``
    asks rich to detect support without forcing colour, so a redirected
    stream stays plain unless FORCE_COLOR is also set. With none of the
    variables set, rich detects colour support per stream, so a file or a
    pipe receives plain text.
    """
    if os.getenv("NO_COLOR", ""):
        return {"color_system": None}
    scheme = os.getenv("CONSOLE_COLOR_SCHEME") or ""
    if scheme and scheme in VALID_COLOR_SYSTEMS:
        # The scheme goes to rich directly and bypasses detection, so a named
        # scheme holds for redirected streams too, on a Windows pipe included,
        # where rich needs the terminal forced and the legacy Windows writer
        # off before it emits the codes. ``auto`` is the value that keeps
        # detection per stream.
        if scheme == "auto":
            return {"color_system": "auto"}
        return {"color_system": scheme, "force_terminal": True, "legacy_windows": False}
    if not scheme and not os.getenv("FORCE_COLOR", ""):
        return {"color_system": "auto"}
    term = os.getenv("TERM", "").strip().lower()
    if not term or term in ("dumb", "unknown"):
        # rich detects no colour support without a TERM to read (a Windows
        # pipe) or on a terminal that calls itself dumb, but the request for
        # colour here is explicit, so keep a plain 16-colour system instead
        # of none.
        return {
            "color_system": "standard",
            "force_terminal": True,
            "legacy_windows": False,
        }
    return {"color_system": "auto", "force_terminal": True, "legacy_windows": False}


def _is_terminal(stream=None):
    """Whether the given stream (stderr by default) is a terminal.

    ``isatty`` raises ValueError on a closed stream, which happens during test
    teardown; a closed stream is not a terminal.
    """
    if stream is None:
        stream = sys.stderr
    try:
        return stream.isatty()
    except ValueError:
        return False


def _emoji_enabled(file):
    """Whether emoji shortcodes render on the console for ``file``.

    Emoji follow DISABLE_CONSOLE_EMOJI and are also off when the stream is
    not a terminal: an emoji pasted into a redirected stream is noise for the
    agent or script reading it.
    """
    if os.getenv("DISABLE_CONSOLE_EMOJI", "") in ("true", "1"):
        return False
    if not _is_terminal(file):
        return False
    return not (sys.platform == "win32" and IS_CI)


# What an emoji shortcode becomes when emoji are off. A code that carries
# meaning gets a short plain-text form; every other known code is dropped,
# together with the one space that followed it, because the words beside it
# already say the same thing.
_PLAIN_EMOJI = {
    "left_arrow": "<-",
    "cross_mark": "(x)",
    "white_heavy_check_mark": "(ok)",
    "white_check_mark": "(ok)",
}
_EMOJI_CODE = re.compile(r":([a-z0-9][a-z0-9_+\-]*):( ?)")


def strip_emoji_codes(text):
    """Replace the emoji shortcodes of ``text`` with plain text.

    Only names rich itself knows as emoji are touched, so ``12:30:45`` or a
    path with colons stays as it is.
    """

    def replace(match):
        name = match.group(1)
        if name in _PLAIN_EMOJI:
            return _PLAIN_EMOJI[name] + match.group(2)
        if name in _RICH_EMOJI_CODES:
            return ""
        return match.group(0)

    return _EMOJI_CODE.sub(replace, text)


class _PlainEmojiConsole(Console):
    """A console that never prints a literal emoji shortcode.

    Rich leaves ``:left_arrow:`` in the text when emoji are off, which
    reads as noise in a pipe, a log file or a saved report. Every string the
    console renders, whether printed, put in a table or panel, or exported to
    HTML or text, goes through ``render_str``, so the codes are replaced there.
    """

    def render_str(self, text, *args, emoji=None, **kwargs):
        if isinstance(text, str) and not (self._emoji if emoji is None else emoji):
            text = strip_emoji_codes(text)
        if isinstance(text, str):
            # Names from a scanned project reach the console through here.
            text = clean(text)
        return super().render_str(text, *args, emoji=emoji, **kwargs)


def _build_console(file=None, **overrides) -> Console:
    """Build a rich console with dep-scan's colour, emoji and width rules.

    Both dep-scan consoles go through this builder so they always agree on
    the colour, emoji and CI-width rules. A console built without ``file``
    pins no stream: rich writes to the current ``sys.stdout`` on every call,
    so a harness that replaces that stream after import (pytest's capsys,
    for example) keeps capturing the console's output. The emoji decision is
    still made here, against ``sys.stdout``, and does not follow the
    replacement.
    """
    kwargs = dict(
        file=file,
        log_time=False,
        log_path=False,
        theme=custom_theme,
        width=140 if IS_CI else None,
        highlight=not IS_CI,
        tab_size=2,
        highlighter=CustomHighlighter(),
        emoji=_emoji_enabled(file if file is not None else sys.stdout),
    )
    kwargs.update(_color_arguments())
    kwargs.update(overrides)
    return _PlainEmojiConsole(**kwargs)


# The stdout console pins no file, so it follows the current sys.stdout at
# write time; the stderr console below is built with its stream and stays on
# it.
console = _build_console(record=sys.platform == "win32")

# Logs, warnings and progress print on stderr so the stdout console carries
# only rendered output (tables, summaries, explanations) and its HTML and
# text exports stay free of log lines. The same theme and colour rules apply;
# this console records nothing because no report exports it.
#
# DEPSCAN_INTERACTIVE=1 also tells rich the stream is a terminal, so a forced
# live display animates instead of printing one final frame; set_run_mode
# takes that back for a JSON run and the MCP server, which stay plain.
_FORCED_TERMINAL = os.getenv("DEPSCAN_INTERACTIVE", "").strip().lower() in (
    "1",
    "true",
    "yes",
    "on",
)
log_console = _build_console(sys.stderr, **({"force_terminal": True} if _FORCED_TERMINAL else {}))


#: The environment variables that mark a continuous integration run.
CI_VARIABLES = (
    "CI",
    "CONTINUOUS_INTEGRATION",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "BUILDKITE",
    "TF_BUILD",
    "JENKINS_URL",
)

#: The environment variables that mark a coding agent, with where each is
#: set. A marker is listed only when the tool's own code shows that it sets
#: the variable. An empty value never counts.
AGENT_MARKERS = (
    # Claude Code builds its shell environment with CLAUDECODE=1; the string
    # is in the installed claude binary.
    ("CLAUDECODE", "Claude Code"),
    # The same binary also sets AI_AGENT, to a value that starts with
    # "claude-code" and names the version.
    ("AI_AGENT", "an agent that sets AI_AGENT"),
    # The generic marker. The installed opencode binary sets AGENT=1 for
    # every command it runs; other agents may follow the same convention.
    # Any non-empty value counts.
    ("AGENT", "an agent that sets AGENT"),
    # The same opencode binary sets OPENCODE=1 as well.
    ("OPENCODE", "opencode"),
    # The Gemini CLI sets GEMINI_CLI=1 in the shell commands it runs. This
    # one has not been checked against an installed copy of the tool.
    ("GEMINI_CLI", "Gemini CLI"),
)

_TRUE_VALUES = ("1", "true", "yes", "on")
_FALSE_VALUES = ("0", "false", "no", "off")


class Interactive(NamedTuple):
    """Whether this run may draw live output, and why.

    ``live`` is the decision, ``reason`` a short sentence a debug line and
    ``depscan doctor`` print, and ``code`` a stable name for the cause:
    ``terminal``, ``override``, ``json``, ``service``, ``quiet``, ``ci``,
    ``agent``, ``dumb-terminal`` or ``not-a-terminal``.
    """

    live: bool
    reason: str
    code: str

    def __bool__(self):
        return self.live


#: What the current run is, as the verb that started it knows it. The scan
#: verb sets ``json`` for ``--format json``, the pipeline sets ``quiet``, and
#: ``serve`` and ``mcp`` set ``service``.
_run_mode = {"json": False, "quiet": False, "service": ""}
_run_mode_lock = threading.Lock()


def set_run_mode(*, json=None, quiet=None, service=None):
    """Tell the interactive decision what kind of run this is.

    ``service`` is ``"mcp"`` or ``"serve"`` for those commands and an empty
    value otherwise. Each argument left as None keeps its current value. A
    scan that finishes does not reset the mode: one process runs one
    command.
    """
    with _run_mode_lock:
        if json is not None:
            _run_mode["json"] = bool(json)
        if quiet is not None:
            _run_mode["quiet"] = bool(quiet)
        if service is not None:
            _run_mode["service"] = service or ""
        plain = _run_mode["json"] or _run_mode["service"] == "mcp"
        log_console._force_terminal = None if plain or not _FORCED_TERMINAL else True  # noqa: SLF001


def _env_choice(name):
    """True or False when ``name`` is set to a recognised value, else None."""
    value = os.getenv(name, "").strip().lower()
    if value in _TRUE_VALUES:
        return True
    if value in _FALSE_VALUES:
        return False
    return None


def agent_marker(environ=None):
    """The name of the coding agent that started this process, or None."""
    environ = os.environ if environ is None else environ
    for variable, name in AGENT_MARKERS:
        if environ.get(variable, "").strip():
            return f"{name} ({variable})"
    return None


def interactive(stream=None) -> Interactive:
    """Decide once whether this run draws live output, and say why.

    Every part of dep-scan that animates, redraws or decorates its output
    asks this function. A run is interactive only when stderr is a
    terminal, ``TERM`` is not ``dumb``, the run is not in continuous
    integration, no coding agent started it, ``--quiet`` is not set, the
    output is not JSON, and the command is not ``depscan mcp`` or
    ``depscan serve``.

    ``DEPSCAN_INTERACTIVE=1`` forces live output on and
    ``DEPSCAN_INTERACTIVE=0`` forces it off, ahead of every other rule except
    ``--format json`` and the MCP server, which stay plain whatever the
    override says.
    """
    with _run_mode_lock:
        mode = dict(_run_mode)
    if mode["json"]:
        return Interactive(False, "the output is JSON", "json")
    if mode["service"] == "mcp":
        return Interactive(False, "depscan mcp talks to a client", "service")
    override = _env_choice("DEPSCAN_INTERACTIVE")
    if override is True:
        return Interactive(True, "DEPSCAN_INTERACTIVE=1", "override")
    if override is False:
        return Interactive(False, "DEPSCAN_INTERACTIVE=0", "override")
    if mode["service"]:
        return Interactive(False, "depscan serve runs a server", "service")
    if mode["quiet"]:
        return Interactive(False, "--quiet is set", "quiet")
    for variable in CI_VARIABLES:
        # CI=false, which some setups use to turn CI behaviour off, is not CI.
        value = os.getenv(variable, "").strip()
        if value and value.lower() not in _FALSE_VALUES:
            return Interactive(False, f"continuous integration ({variable} is set)", "ci")
    agent = agent_marker()
    if agent:
        return Interactive(False, f"started by {agent}", "agent")
    if os.getenv("TERM", "").strip().lower() == "dumb":
        return Interactive(False, "TERM is dumb", "dumb-terminal")
    if not _is_terminal(stream):
        return Interactive(False, "stderr is not a terminal", "not-a-terminal")
    return Interactive(True, "stderr is a terminal", "terminal")


def spinners_enabled(stream=None):
    """Whether progress bars and spinners may draw.

    A spinner animates by erasing and redrawing itself, which only an
    interactive terminal run can do; see :func:`interactive`.
    """
    return bool(interactive(stream))


class _QuietStatus:
    """Stand-in for a rich spinner when the run is not interactive.

    The context yields itself, and ``update``, ``start`` and ``stop`` accept
    the same arguments as the rich status object without drawing anything,
    so callers keep working unchanged.
    """

    def update(self, *args, **kwargs):
        pass

    def start(self):
        pass

    def stop(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False


def console_status(*args, **kwargs):
    """Show a status message with a spinner on stderr, outside a scan.

    A scan shows its work through the shared live display instead (see
    :mod:`depscan.lib.progress`); this is the same spinner for a caller that
    runs outside one. When the run is not interactive nothing is drawn, and
    when a live display is already running nothing is drawn either, because
    rich allows one live display at a time.
    """
    if spinners_enabled() and not _live_display_running():
        return log_console.status(*args, **kwargs)
    return _QuietStatus()


def _live_display_running():
    """Whether a live display owns ``log_console`` right now."""
    return bool(getattr(log_console, "_live_stack", None))


class _PlainFormatter(logging.Formatter):
    """``LEVEL message``, one line per record, no colour and no box drawing.

    Lines are never wrapped. A message that spans lines is joined onto one,
    except at debug level, where the full text of a tool's output is the point
    of the record.
    """

    def format(self, record):
        message = clean(record.getMessage())
        if record.levelno > logging.DEBUG:
            message = " | ".join(part for part in message.splitlines() if part.strip()) or message
        text = f"{record.levelname} {message}"
        if record.exc_info:
            text = f"{text}\n{self.formatException(record.exc_info)}"
        if record.stack_info:
            text = f"{text}\n{self.formatStack(record.stack_info)}"
        return text


class _PlainHandler(logging.Handler):
    """Writes plain log lines to the current ``sys.stderr``."""

    def __init__(self):
        super().__init__()
        self.setFormatter(_PlainFormatter())

    def emit(self, record):
        try:
            stream = sys.stderr
            stream.write(self.format(record) + "\n")
            stream.flush()
        except Exception:  # noqa: BLE001
            self.handleError(record)


class _CleanRichHandler(RichHandler):
    """A rich log handler whose messages carry no control characters."""

    def render_message(self, record, message):
        return super().render_message(record, clean(message))


class _DispatchHandler(logging.Handler):
    """Logs through rich on an interactive run and as plain lines otherwise.

    The decision is made per record, so the format follows the run: a scan
    that is forced interactive or plain by an option changes it at once.
    Rich handles a record that arrives while the live display runs by
    printing it above the display. Markup is off for every message, so a
    bracket in a tool's output is never read as a style; a message that is
    meant to carry markup passes ``extra={"markup": True}``.
    """

    def __init__(self):
        super().__init__()
        self._rich = _CleanRichHandler(
            console=log_console,
            markup=False,
            show_time=False,
            show_path=False,
            enable_link_path=False,
            rich_tracebacks=os.getenv("SCAN_DEBUG_MODE") == "debug",
        )
        self._plain = _PlainHandler()

    def emit(self, record):
        if getattr(record, "file_only", False):
            # A record for the run's log file alone: the live display already
            # shows what it says.
            if interactive():
                return
        # Colour that was asked for by name (FORCE_COLOR, a colour scheme)
        # keeps the coloured format on a plain run too.
        if interactive() or _color_arguments().get("force_terminal"):
            self._rich.emit(record)
        else:
            self._plain.emit(record)


class _RunCounter(logging.Handler):
    """Counts the warnings and errors one run logged."""

    def __init__(self):
        super().__init__(level=logging.WARNING)
        self.warnings = 0
        self.errors = 0

    def emit(self, record):
        if record.levelno >= logging.ERROR:
            self.errors += 1
        else:
            self.warnings += 1


class _EventLogHandler(logging.Handler):
    """Forwards each record to the run observers as a log event."""

    def emit(self, record):
        from xbom_lib import events

        if events.has_observers():
            events.emit_log(record.levelname, record.getMessage())


logging.basicConfig(
    level=logging.INFO,
    format="%(message)s",
    datefmt="[%X]",
    handlers=[_DispatchHandler()],
)
LOG = logging.getLogger(__name__)
LOG.addHandler(_EventLogHandler())

# Set logging level
if os.getenv("SCAN_DEBUG_MODE") == "debug":
    LOG.setLevel(logging.DEBUG)

DEBUG = logging.DEBUG
for log_name, log_obj in logging.Logger.manager.loggerDict.items():
    # loggerDict also contains PlaceHolder entries for intermediate dotted
    # names (e.g. "depscan.lib" when only "depscan.lib.a" was ever created);
    # those cannot be muted and must be skipped.
    if not log_name.startswith("depscan") and isinstance(log_obj, logging.Logger):
        log_obj.disabled = True

SPINNER = os.getenv(
    "DEPSCAN_SPINNER",
    random.choice(
        [
            "pong",
            "arrow3",
            "bouncingBall",
            "dots2",
            "material",
            "shark",
            "simpleDotsScrolling",
            "toggle9",
        ]
    ),
)

# Support for thought logging
tlogger = None


def thought_log(s):
    if s and tlogger and tlogger.isEnabledFor(DEBUG):
        s = re.sub(r"([.!?])?$", ".", s)
        tlogger.debug(s)


def thought_begin():
    thought_log("<think>")


def thought_end():
    thought_log("</think>")


if os.getenv("DEPSCAN_THINK_MODE", "") in ("true", "1"):
    tlogger = logging.getLogger("depscan_thoughts")
    tlogger.setLevel(DEBUG)
    file_handler = logging.FileHandler(
        os.getenv("DEPSCAN_THOUGHT_LOG", os.path.join(os.getcwd(), "depscan-thoughts.log"))
    )
    file_handler.setLevel(DEBUG)
    formatter = logging.Formatter("%(message)s")
    file_handler.setFormatter(formatter)
    tlogger.addHandler(file_handler)
