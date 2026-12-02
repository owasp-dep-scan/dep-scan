"""The one decision whether a run is interactive, and the two log formats."""

import io
import logging
import re
from pathlib import Path

import pytest
from rich.console import Console

from depscan.lib import doctor as doctor_lib
from depscan.lib import logger
from test.test_v7_scan import _write_bom, run_main, scan_stubs  # noqa: F401


ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


CASES = [
    # (id, environment, tty, run mode, live, code)
    ("terminal", {}, True, {}, True, "terminal"),
    ("not-a-terminal", {}, False, {}, False, "not-a-terminal"),
    ("term-dumb", {"TERM": "dumb"}, True, {}, False, "dumb-terminal"),
    ("quiet", {}, True, {"quiet": True}, False, "quiet"),
    ("json", {}, True, {"json": True}, False, "json"),
    ("serve", {}, True, {"service": "serve"}, False, "service"),
    ("mcp", {}, True, {"service": "mcp"}, False, "service"),
    *[(f"ci-{name}", {name: "1"}, True, {}, False, "ci") for name in logger.CI_VARIABLES],
    *[
        (f"agent-{name}", {name: "1"}, True, {}, False, "agent")
        for name in [variable for variable, _tool in logger.AGENT_MARKERS]
    ],
    ("agent-marker-empty", {"CLAUDECODE": ""}, True, {}, True, "terminal"),
    # DEPSCAN_INTERACTIVE wins over everything except JSON and the MCP server.
    ("override-on-without-a-terminal", {"DEPSCAN_INTERACTIVE": "1"}, False, {}, True, "override"),
    ("override-on-in-ci", {"DEPSCAN_INTERACTIVE": "1", "CI": "1"}, True, {}, True, "override"),
    (
        "override-on-under-an-agent",
        {"DEPSCAN_INTERACTIVE": "1", "CLAUDECODE": "1"},
        True,
        {},
        True,
        "override",
    ),
    (
        "override-on-with-dumb-term",
        {"DEPSCAN_INTERACTIVE": "1", "TERM": "dumb"},
        True,
        {},
        True,
        "override",
    ),
    ("override-on-quiet", {"DEPSCAN_INTERACTIVE": "1"}, True, {"quiet": True}, True, "override"),
    ("override-off", {"DEPSCAN_INTERACTIVE": "0"}, True, {}, False, "override"),
    ("override-on-json", {"DEPSCAN_INTERACTIVE": "1"}, True, {"json": True}, False, "json"),
    ("override-on-mcp", {"DEPSCAN_INTERACTIVE": "1"}, True, {"service": "mcp"}, False, "service"),
    (
        "override-on-serve",
        {"DEPSCAN_INTERACTIVE": "1"},
        False,
        {"service": "serve"},
        True,
        "override",
    ),
    ("override-unknown-value", {"DEPSCAN_INTERACTIVE": "maybe"}, True, {}, True, "terminal"),
]


@pytest.mark.parametrize(
    "environment,tty,mode,live,code",
    [case[1:] for case in CASES],
    ids=[case[0] for case in CASES],
)
def test_the_interactive_decision(clean_run, environment, tty, mode, live, code):
    for name, value in environment.items():
        clean_run.setenv(name, value)
    clean_run.setattr(logger, "_is_terminal", lambda stream=None: tty)
    logger.set_run_mode(**mode)
    decision = logger.interactive()
    assert decision.live is live
    assert bool(decision) is live
    assert decision.code == code
    assert decision.reason, "every decision names its reason"
    assert logger.spinners_enabled() is live


def test_the_reason_names_the_cause(clean_run):
    clean_run.setenv("CI", "1")
    assert "CI" in logger.interactive().reason
    clean_run.delenv("CI")
    clean_run.setenv("CLAUDECODE", "1")
    assert "Claude Code" in logger.interactive().reason


def test_every_agent_marker_is_documented_in_the_table():
    names = [variable for variable, _tool in logger.AGENT_MARKERS]
    assert {"CLAUDECODE", "GEMINI_CLI", "AGENT"} <= set(names)
    lines = Path(logger.__file__).read_text(encoding="utf-8").splitlines()
    for variable in names:
        index = next(
            i for i, line in enumerate(lines) if line.strip().startswith(f'("{variable}"')
        )
        # Each row is preceded by the comment that names where the tool
        # sets the variable.
        assert lines[index - 1].strip().startswith("#"), variable


def test_doctor_says_whether_the_terminal_is_interactive(clean_run):
    assert doctor_lib.output_line() == "  live output: interactive (stderr is a terminal)"
    clean_run.setenv("CLAUDECODE", "1")
    line = doctor_lib.output_line()
    assert line.startswith("  live output: plain (started by Claude Code")


def test_the_plain_formatter_is_level_and_message_on_one_line():
    formatter = logger._PlainFormatter()
    record = logging.LogRecord(
        "x",
        logging.WARNING,
        __file__,
        1,
        "tool said [bold]x[/bold]\nline two\n\nx" + "y" * 400,
        (),
        None,
    )
    text = formatter.format(record)
    assert text.startswith("WARNING tool said [bold]x[/bold] | line two | xyyy")
    assert "\n" not in text and len(text) > 400
    assert not ANSI.search(text)


def test_the_rich_handler_never_reads_a_bracket_as_markup(clean_run):
    stream = io.StringIO()
    clean_run.setattr(logger, "log_console", Console(file=stream, force_terminal=True, width=120))
    clean_run.setattr(
        logger, "interactive", lambda stream=None: logger.Interactive(True, "t", "terminal")
    )
    handler = logger._DispatchHandler()
    record = logging.LogRecord(
        "x", logging.ERROR, __file__, 1, "cdxgen said [/bold] and [red]unclosed", (), None
    )
    handler.emit(record)
    text = ANSI.sub("", stream.getvalue())
    assert "cdxgen said [/bold] and [red]unclosed" in text
    assert "ERROR" in text
    # No time and no path column.
    assert ".py" not in text and not re.search(r"\d\d:\d\d:\d\d", text)


def test_the_dispatch_handler_is_plain_when_the_run_is_not_interactive(clean_run, capsys):
    clean_run.setattr(logger, "_is_terminal", lambda stream=None: False)
    handler = logger._DispatchHandler()
    handler.emit(logging.LogRecord("x", logging.INFO, __file__, 1, "hello", (), None))
    err = capsys.readouterr().err
    assert err == "INFO hello\n"


def test_the_run_counter_counts_warnings_and_errors():
    counter = logger._RunCounter()
    log = logging.getLogger("test_the_run_counter")
    log.propagate = False
    log.setLevel(logging.DEBUG)
    log.addHandler(counter)
    log.info("not counted")
    log.warning("one")
    log.warning("two")
    log.error("three")
    assert (counter.warnings, counter.errors) == (2, 1)


def test_a_forced_terminal_is_taken_back_for_json_and_mcp(monkeypatch):
    """DEPSCAN_INTERACTIVE=1 makes the log console a terminal, but a JSON run
    and the MCP server stay plain: no colour codes on stderr."""
    monkeypatch.setattr(logger, "_FORCED_TERMINAL", True)
    try:
        logger.set_run_mode(json=False, service="")
        assert logger.log_console.is_terminal
        logger.set_run_mode(json=True)
        assert logger.log_console._force_terminal is None
        logger.set_run_mode(json=False, service="mcp")
        assert logger.log_console._force_terminal is None
    finally:
        monkeypatch.setattr(logger, "_FORCED_TERMINAL", False)
        logger.set_run_mode(json=False, service="")


def test_the_plain_log_line_keeps_the_stack():
    formatter = logger._PlainFormatter()
    record = logging.LogRecord("depscan", logging.WARNING, __file__, 1, "where", None, None)
    record.stack_info = "Stack (most recent call last):\n  frame"
    assert formatter.format(record) == "WARNING where\nStack (most recent call last):\n  frame"


def test_a_run_counts_the_warnings_of_every_dep_scan_logger(tmp_path):
    """Warnings from analysis_lib and xbom_lib reach the count and scan.log
    as well as the logger module's own."""
    from types import SimpleNamespace

    from depscan.lib import progress

    reporter = progress.RunReporter(SimpleNamespace(scan_dir=None), report=True)
    reporter.start()
    reporter.open_log(str(tmp_path))
    try:
        for name in ("depscan.lib.logger", "depscan.analysis_lib", "xbom_lib.cdxgen"):
            logging.getLogger(name).warning("warning from %s", name)
    finally:
        counter = reporter.counter
        reporter.finish()
    assert counter.warnings == 3
    log_text = (tmp_path / "scan.log").read_text(encoding="utf-8")
    assert "warning from xbom_lib.cdxgen" in log_text
    assert "warning from depscan.analysis_lib" in log_text


@pytest.mark.parametrize("value,ci", [("true", True), ("1", True), ("false", False), ("0", False)])
def test_ci_set_to_false_is_not_ci(monkeypatch, value, ci):
    monkeypatch.setenv("CI", value)
    decision = logger.interactive()
    assert (decision.code == "ci") is ci


def test_the_workspace_package_loggers_are_not_silenced():
    """A package imported before depscan.lib.logger keeps logging; another
    library's logger is muted."""
    own = [logging.getLogger(n) for n in ("xbom_lib.probe", "analysis_lib.vex.probe", "server_lib.probe")]
    other = logging.getLogger("someother_lib.probe")
    try:
        logger.silence_external_loggers()
        assert [log.disabled for log in own] == [False, False, False]
        assert other.disabled
    finally:
        other.disabled = False
