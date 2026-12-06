"""The console of a scan: the live display, the plain stage lines and the
end-of-run summary."""

import io
import logging
import re
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from rich.console import Console

from depscan.lib import html_report, logger, pipeline, progress, rich_views
from test.test_bom_per_root import _CreateBomSpy, _make_roots, _options
from test.test_v7_scan import _write_bom, run_main, scan_stubs  # noqa: F401
from xbom_lib import events


ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

#: Timestamps a rendered report carries but the property under test does
#: not care about.
REPORT_TIME = re.compile(rb"\d{4}-\d{2}-\d{2}T[0-9:.+-]+Z?")

# The reports the scan stage writes, captured before the stubs of the scan
# fixture replace them.
REAL_HTML_RENDERER = html_report.render_documents


REAL_SAVE_TEXT = pipeline.console.save_text


class StubLive:
    """Stands in for ``rich.live.Live`` and records whether it started."""

    started = []
    stopped = []

    def __init__(self, *args, get_renderable=None, **kwargs):
        self.get_renderable = get_renderable

    def start(self):
        StubLive.started.append(self)

    def stop(self):
        # The display draws the state it ended with without raising.
        assert self.get_renderable is not None
        Console(file=io.StringIO(), width=100).print(self.get_renderable())
        StubLive.stopped.append(self)


@pytest.fixture
def stub_live(monkeypatch):
    import rich.live

    StubLive.started = []
    StubLive.stopped = []
    monkeypatch.setattr(rich.live, "Live", StubLive)
    return StubLive


def _reporter(report=True):
    return progress.RunReporter(SimpleNamespace(scan_dir=None, reports_dir=None), report=report)


NO_LIVE = [
    ("ci", {"CI": "true"}, True, {}),
    ("github-actions", {"GITHUB_ACTIONS": "true"}, True, {}),
    ("claude-code", {"CLAUDECODE": "1"}, True, {}),
    ("gemini-cli", {"GEMINI_CLI": "1"}, True, {}),
    ("agent", {"AGENT": "amp"}, True, {}),
    ("term-dumb", {"TERM": "dumb"}, True, {}),
    ("quiet", {}, True, {"quiet": True}),
    ("json", {}, True, {"json": True}),
    ("not-a-terminal", {}, False, {}),
    ("mcp", {}, True, {"service": "mcp"}),
    ("mcp-with-the-override", {"DEPSCAN_INTERACTIVE": "1"}, True, {"service": "mcp"}),
    ("json-with-the-override", {"DEPSCAN_INTERACTIVE": "1"}, True, {"json": True}),
]


@pytest.mark.parametrize(
    "environment,tty,mode", [case[1:] for case in NO_LIVE], ids=[case[0] for case in NO_LIVE]
)
def test_no_live_display_starts(clean_run, stub_live, environment, tty, mode):
    for name, value in environment.items():
        clean_run.setenv(name, value)
    clean_run.setattr(logger, "_is_terminal", lambda stream=None: tty)
    logger.set_run_mode(**mode)
    reporter = _reporter()
    reporter.start()
    try:
        assert stub_live.started == []
        assert reporter.display is None
        assert any(isinstance(o, progress.StageLines) for o in events._observers)
    finally:
        reporter.finish()


def test_a_live_display_starts_on_an_interactive_terminal(clean_run, stub_live):
    """The positive control for the cases above: the same stub does start."""
    reporter = _reporter()
    reporter.start()
    try:
        assert len(stub_live.started) == 1
        assert reporter.display is not None
        assert events.streaming_enabled()
    finally:
        reporter.finish()
    assert len(stub_live.stopped) == 1
    assert not events.has_observers(), "the run removes its observers"
    assert not events.streaming_enabled()


def test_a_scan_that_writes_no_directory_reports_nothing(clean_run, stub_live):
    reporter = _reporter(report=False)
    reporter.start()
    try:
        assert stub_live.started == []
        assert not events.has_observers()
    finally:
        reporter.finish()


class _Collector:
    def __init__(self):
        self.events = []

    def on_event(self, event):
        self.events.append(event)


def test_stage_events_fire_without_a_scan_directory():
    from depscan import api

    collector = _Collector()
    events.add_observer(collector)
    ctx = SimpleNamespace(scan_dir=None)
    assert api._stage(ctx, "inventory", lambda: True, project_type="js") is True
    assert api._stage(ctx, "risk", lambda: False, project_type="js", skipped_reason="off") is False

    def boom():
        raise RuntimeError("no BOM")

    try:
        with pytest.raises(RuntimeError):
            api._stage(ctx, "vdr", boom, project_type="js")
    finally:
        events.remove_observer(collector)
    stage_events = [
        (e.phase, e.name, e.project_type, e.status, e.reason) for e in collector.events
    ]
    assert stage_events == [
        ("start", "inventory", "js", None, None),
        ("end", "inventory", "js", "completed", None),
        ("start", "risk", "js", None, None),
        ("end", "risk", "js", "skipped", "off"),
        ("start", "vdr", "js", None, None),
        ("end", "vdr", "js", "failed", "no BOM"),
    ]


def test_the_plain_stage_lines_have_no_ansi_and_one_line_each(clean_run, caplog):
    caplog.set_level(logging.INFO)
    clean_run.setattr(logger.LOG, "disabled", False)
    lines = progress.StageLines()
    lines.on_event(events.StageEvent("start", "inventory", "js"))
    lines.on_event(events.StageEvent("end", "inventory", "js", status="completed"))
    lines.on_event(events.StageEvent("end", "database", None, status="completed"))
    lines.on_event(
        events.StageEvent(
            "end",
            "risk",
            "js",
            status="skipped",
            reason="the supply-chain\naudit was not requested",
        )
    )
    lines.on_event(events.StageEvent("end", "vdr", "js", status="failed", reason="no\nBOM"))
    messages = [r.getMessage() for r in caplog.records]
    # A skipped stage asks nothing of the reader, so it prints no line.
    assert messages == [
        "stage inventory js completed",
        "stage database - completed",
        "stage vdr js failed: no BOM",
    ]
    assert all(r.levelno == logging.INFO for r in caplog.records)
    assert not any(ANSI.search(m) for m in messages)


def test_the_summary_rows_group_stages_by_type_and_reason():
    stages = [
        {"name": "setup", "status": "completed"},
        {"name": "database", "status": "completed"},
        {"name": "inventory", "status": "completed", "projectType": "js"},
        {"name": "licenses", "status": "skipped", "projectType": "js", "reason": "off"},
        {"name": "risk", "status": "skipped", "projectType": "js", "reason": "off"},
        {"name": "vdr", "status": "failed", "projectType": "js", "reason": "no\nBOM"},
        {"name": "inventory", "status": "not-assessed", "projectType": "go", "reason": "no go"},
        {"name": "render", "status": "completed"},
    ]
    assert progress.summary_rows(stages) == [
        ("run", "completed", "setup, database, render"),
        ("js", "completed", "inventory"),
        ("js", "failed", "vdr (no BOM)"),
        ("go", "not-assessed", "inventory (no go)"),
    ]


def test_a_workspace_summary_fits_one_screen():
    stages = [{"name": "setup", "status": "completed"}]
    for project_type in ("js", "python", "go", "java", "rust"):
        for name in ("inventory", "licenses", "risk", "enrichment", "matching", "vdr", "explain"):
            skipped = name in ("licenses", "risk", "explain")
            stages.append(
                {
                    "name": name,
                    "projectType": project_type,
                    "status": "skipped" if skipped else "completed",
                    **({"reason": f"{name} was not requested"} if skipped else {}),
                }
            )
    stages.append({"name": "render", "status": "completed"})
    rows = progress.summary_rows(stages)
    assert len(rows) <= 15


def _counts(stub_live):
    return len(stub_live.started)


def test_a_scan_writes_scan_log_and_prints_the_summary(scan_stubs, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(logger.LOG, "disabled", False)
    monkeypatch.setattr(logger.LOG, "level", logging.INFO)
    monkeypatch.setattr(logger, "_is_terminal", lambda stream=None: False)
    for name in ("FORCE_COLOR", "NO_COLOR", "CONSOLE_COLOR_SCHEME"):
        monkeypatch.delenv(name, raising=False)
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    code = run_main(monkeypatch, ["scan", bom, "--reports-dir", str(reports), "--no-banner"])
    assert code == 0
    err = capsys.readouterr().err
    assert not ANSI.search(err)
    assert "\nStages\n" in "\n" + err
    assert re.search(r"^  bom +completed +inventory", err, re.M)
    assert f"Full log: {reports / 'scan.log'}" in err
    assert re.search(r"^0 warnings\.", err, re.M)
    log = (reports / "scan.log").read_text(encoding="utf-8")
    assert "stage inventory bom completed" in log
    # The log is the run's own and the manifest does not list it.
    import json

    manifest = json.loads((reports / "depscan.manifest.json").read_text())
    assert "scan.log" not in {entry["path"] for entry in manifest["files"]}


def test_quiet_prints_no_stage_lines_and_no_summary(scan_stubs, monkeypatch, tmp_path, capsys):
    # --quiet switches the shared consoles and the logger off for the process;
    # the monkeypatch puts them back.
    monkeypatch.setattr(logger.console, "quiet", False)
    monkeypatch.setattr(logger.log_console, "quiet", False)
    monkeypatch.setattr(logger.LOG, "disabled", False)
    monkeypatch.setenv("SCAN_DEBUG_MODE", "info")
    monkeypatch.setenv("CDXGEN_DEBUG_MODE", "info")
    monkeypatch.setitem(logger._run_mode, "quiet", False)
    monkeypatch.setattr(logger, "_is_terminal", lambda stream=None: False)
    bom = _write_bom(tmp_path / "given.cdx.json")
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch, ["scan", bom, "--reports-dir", str(reports), "--no-banner", "--quiet"]
    )
    assert code == 0
    err = capsys.readouterr().err
    assert "stage " not in err and "Stages" not in err and "Full log" not in err
    assert not (reports / "scan.log").exists()


def test_json_stderr_carries_no_json_and_stdout_stays_one_document(
    scan_stubs, monkeypatch, tmp_path, capsys
):
    import json

    monkeypatch.setitem(logger._run_mode, "json", False)
    bom = _write_bom(tmp_path / "given.cdx.json")
    code = run_main(
        monkeypatch,
        ["scan", bom, "--reports-dir", str(tmp_path / "reports"), "--format", "json"],
    )
    captured = capsys.readouterr()
    assert code == 0
    document = json.loads(captured.out)
    assert "scans" in document
    assert "\x1b[" not in captured.err


def _stage_table_printer(monkeypatch):
    """Make the matching stage print a table on the stdout console, which the
    text and HTML reports record."""
    from rich.table import Table as RichTable

    real = pipeline.stage_matching

    def matching(ctx, scan):
        result = real(ctx, scan)
        pipeline.console.record = True
        table = RichTable("Package", "Grade")
        table.add_row("requests", "[bold red]critical[/bold red]")
        pipeline.console.print(table)
        return result

    monkeypatch.setattr(pipeline, "stage_matching", matching)


def test_recorded_reports_do_not_depend_on_the_live_display(
    scan_stubs, monkeypatch, tmp_path, stub_live
):
    """A scan run with the live display forced on writes depscan.txt and
    depscan.html with the bytes of the same scan without it. The HTML is
    rendered from the scan's documents, so only its timestamps may differ."""
    monkeypatch.setattr(logger.console, "quiet", False)
    monkeypatch.setattr(logger.log_console, "quiet", False)
    monkeypatch.setattr(logger.LOG, "disabled", False)
    monkeypatch.setattr(html_report, "render_documents", REAL_HTML_RENDERER)
    monkeypatch.setattr(pipeline.console, "save_text", REAL_SAVE_TEXT)
    monkeypatch.setenv("COLUMNS", "120")
    _stage_table_printer(monkeypatch)
    exports = {}
    for name, live in (("run-plain", False), ("run-live", True)):
        monkeypatch.setattr(
            logger,
            "interactive",
            lambda stream=None, live=live: logger.Interactive(live, "test", "override"),
        )
        pipeline.console.record = True
        pipeline.console.export_text(clear=True)
        pipeline.console.record = False
        bom = _write_bom(tmp_path / f"{name}.cdx.json")
        reports = tmp_path / name
        code = run_main(monkeypatch, ["scan", bom, "--reports-dir", str(reports), "--no-banner"])
        assert code == 0
        exports[name] = [
            (reports / file).read_bytes().replace(name.encode(), b"run")
            for file in ("depscan.txt", "depscan.html")
        ]
    assert _counts(stub_live) == 1, "the live run started one display and the plain run none"
    text_plain, html_plain = exports["run-plain"]
    assert b"requests" in text_plain and b"critical" in text_plain, "the table was recorded"
    assert b"<details" in html_plain, "the html is the rendered report"
    assert exports["run-live"][0] == text_plain, "depscan.txt has the same bytes"
    html_live = REPORT_TIME.sub(b"TS", exports["run-live"][1])
    assert html_live == REPORT_TIME.sub(b"TS", html_plain)


def test_parallel_roots_share_one_live_display(clean_run, tmp_path_factory):
    """Three roots run at once on a terminal; one Live starts, and each root
    has its own line while the roots run."""
    import rich.live
    from depscan.lib import bom as bom_lib

    clean_run.setenv("DEPSCAN_PROJECT_WORKERS", "4")
    starts = []
    real_live = rich.live.Live

    class CountingLive(real_live):
        def start(self, *args, **kwargs):
            starts.append(self)
            return super().start(*args, **kwargs)

    clean_run.setattr(rich.live, "Live", CountingLive)
    stream = io.StringIO()
    console = Console(file=stream, force_terminal=True, width=100)
    display = progress.LiveDisplay(console=console, spinner="line")
    barrier = threading.Barrier(3, timeout=20)
    mid_run = {}

    class BarrierSpy(_CreateBomSpy):
        def _run(self, bom_file, src_dir, options=None):
            # All three roots are inside their tool at once here.
            barrier.wait()
            if len(mid_run) == 0:
                mid_run["frame"] = _frame(display)
                mid_run["tools"] = sorted(
                    s.project.rsplit("/", 1)[-1] for s in display.tools.values()
                )
            barrier.wait()
            return _CreateBomSpy.__call__(self, bom_file, src_dir, options)

        def __call__(self, bom_file, src_dir, options=None):  # noqa: F811
            # The real create_bom announces its own cdxgen run; the stand-in
            # does the same, around the barrier.
            with progress.tool_activity("cdxgen", bom_lib._project_label(src_dir)):
                return self._run(bom_file, src_dir, options)

    spy = BarrierSpy()
    clean_run.setattr(bom_lib, "create_bom", spy)
    roots = _make_roots(tmp_path_factory.mktemp("roots"))
    events.add_observer(display, streaming=True)
    display.start()
    try:
        result = bom_lib.create_boms_per_root(
            str(tmp_path_factory.mktemp("src")),
            roots,
            str(tmp_path_factory.mktemp("reports")),
            _options(roots[0].root),
        )
    finally:
        display.stop()
        events.remove_observer(display)
    assert result.success and len(result.bom_files) == 3
    assert len(spy.calls) == 3, "every root ran"
    assert len(starts) == 1, "one display, not one per root"
    assert mid_run["tools"] == ["services_a", "services_b", "services_c"]
    for name in mid_run["tools"]:
        assert name in mid_run["frame"]
    assert display.tools == {}, "every root's line ended"


def _frame(display) -> str:
    console = Console(file=io.StringIO(), width=100, record=True, force_terminal=True)
    console.print(display.render())
    return ANSI.sub("", console.export_text())


def test_the_display_draws_the_stage_the_tools_and_the_bar():
    now = [0.0]
    display = progress.LiveDisplay(console=Console(file=io.StringIO()), clock=lambda: now[0])
    display.on_event(events.PlanEvent(stages=8, project_types=("js",)))
    display.on_event(events.StageEvent("start", "inventory", "js"))
    display.on_event(events.ToolEvent("start", 1, "cdxgen", "web"))
    display.on_event(events.ToolEvent("start", 2, "blint", "api"))
    now[0] = 75.0
    display.on_event(events.ToolEvent("output", 1, "cdxgen", "web", line="Resolving 120 packages"))
    frame = _frame(display)
    assert "inventory (js)" in frame
    assert "0/8 stages" in frame and "1:15" in frame
    assert re.search(r"cdxgen web 1:15\s+Resolving 120 packages", frame)
    assert re.search(r"blint api 1:15", frame)
    display.on_event(events.ToolEvent("end", 1, "cdxgen", "web", exit_status=0))
    display.on_event(events.ToolEvent("end", 2, "blint", "api", exit_status=2))
    display.on_event(events.StageEvent("end", "inventory", "js", status="completed"))
    frame = _frame(display)
    assert "1/8 stages" in frame
    # A tool that exited non-zero says so in the stage line.
    assert "ok inventory (js) completed  [cdxgen x1, blint (exit 2) x1]" in frame
    assert "cdxgen web" not in frame, "finished tools collapse into the stage line"


def test_a_long_tool_line_is_trimmed_to_the_width():
    display = progress.LiveDisplay(console=Console(file=io.StringIO()))
    display.on_event(events.ToolEvent("start", 1, "cdxgen", "web"))
    display.on_event(events.ToolEvent("output", 1, "cdxgen", "web", line="x" * 300))
    frame = _frame(display)
    assert all(len(line) <= 100 for line in frame.splitlines())


@pytest.mark.parametrize(
    "name",
    [
        "pong",
        "arrow3",
        "bouncingBall",
        "dots2",
        "material",
        "shark",
        "simpleDotsScrolling",
        "toggle9",
    ],
)
def test_every_spinner_the_logger_may_pick_fits_its_column(name):
    """The spinner column is as wide as the spinner's widest frame, so no
    frame is cut to an ellipsis."""
    from rich.spinner import Spinner

    display = progress.LiveDisplay(console=Console(file=io.StringIO(), width=100), spinner=name)
    display.on_event(events.StageEvent("start", "inventory", "js"))
    first = Spinner(name).frames[0]
    console = Console(file=io.StringIO(), width=100, record=True, force_terminal=False)
    console.print(display.render())
    head = console.export_text().splitlines()[0]
    assert head.startswith(first), (head, first)
    assert "\u2026" not in head


@pytest.mark.parametrize("module", [progress, rich_views, logger])
def test_the_console_modules_import_rich_live_only_when_a_display_starts(module):
    """rich.live and rich.progress load inside the functions that draw, never
    at import: a module-level import would cost every command their import
    time. (httpx's command line imports them too in an environment with all
    extras, so a fresh-interpreter check cannot tell the two apart.)"""
    import ast

    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    top_level = []
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            top_level.append(node.module or "")
        elif isinstance(node, ast.Import):
            top_level.extend(alias.name for alias in node.names)
    assert not [name for name in top_level if name in ("rich.live", "rich.progress")]


def test_a_type_whose_inventory_is_skipped_leaves_the_plan(collector_events):
    """A type that produced no BOM runs none of its later stages, so the plan
    drops them and the bar still ends full."""
    from types import SimpleNamespace

    reporter = progress.RunReporter(SimpleNamespace(scan_dir=None), report=False)
    reporter.plan(2, ("js", "python"), database=True, render=True, decisions=False)
    reporter.drop_type_stages()
    plans = [e.stages for e in collector_events if e.kind == "plan"]
    per_type = len(progress.TYPE_STAGES) + 1
    assert plans == [2 * per_type + 2, per_type + 3]


@pytest.fixture
def collector_events():
    seen = []

    class Observer:
        def on_event(self, event):
            seen.append(event)

    observer = Observer()
    events.add_observer(observer)
    yield seen
    events.remove_observer(observer)
