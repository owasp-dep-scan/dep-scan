"""What a person sees while a scan runs, and what everyone sees when it ends.

The stages and the tool runners announce themselves through
:mod:`xbom_lib.events`. Two observers listen, and nothing else reads the events:

* :class:`LiveDisplay` draws one ``rich.live.Live`` display on the log console
  of an interactive run: an overall bar, one line per running tool and the
  stage that just finished.
* :class:`StageLines` logs one plain line per ended stage, ``stage <name>
  <type> <status>``, for every other run. An interactive run writes the same
  lines into ``scan.log`` only.

:class:`RunReporter` owns both for the length of one scan: it picks the
observer from :func:`depscan.lib.logger.interactive`, counts the run's
warnings, writes ``scan.log`` into the scan directory, and prints the stage
summary and where the outputs are when the run ends. The summary is a
rendering of the manifest's stage records, so it never disagrees with the
manifest.

``rich.live`` is imported only when a live display starts.
"""

from __future__ import annotations

import contextlib
import logging
import os
import sys
import threading
import time
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from xbom_lib import events

from depscan.lib import logger as logger_lib
from depscan.lib.logger import LOG, SPINNER, log_console
from depscan.lib.scan_directory import SCAN_LOG_FILE


#: Stages a project type goes through, in the order the pipeline runs them;
#: the overall bar counts them. ``explain`` runs only when the scan renders.
TYPE_STAGES = (
    "inventory",
    "licenses",
    "risk",
    "enrichment",
    "crypto",
    "memory-safety",
    "matching",
    "vdr",
)

#: The longest list of running tools the display draws before it folds the
#: rest into a count.
MAX_TOOL_ROWS = 8

_STATUS_STYLE = {
    "completed": "green",
    "skipped": "yellow",
    "not-assessed": "yellow",
    "failed": "bold red",
}
_STATUS_MARK = {"completed": "ok", "skipped": "-", "not-assessed": "?", "failed": "x"}


def planned_stages(types: int, *, database: bool, render: bool, decisions: bool) -> int:
    """How many stages a run with ``types`` project types will take."""
    per_type = len(TYPE_STAGES) + (1 if render else 0)
    return types * per_type + int(database) + int(render) + int(decisions)


def _spinner_width(name: str) -> int:
    """The widest frame of the spinner ``name``, at least two cells; a column
    narrower than a frame would cut it."""
    from rich.cells import cell_len
    from rich.spinner import Spinner

    return max([2, *(cell_len(frame) for frame in Spinner(name).frames)])


def format_elapsed(seconds: float) -> str:
    """``m:ss``, or ``h:mm:ss`` past an hour."""
    seconds = max(0, int(seconds))
    minutes, secs = divmod(seconds, 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}:{minutes:02d}:{secs:02d}"
    return f"{minutes}:{secs:02d}"


def one_line(text: Optional[str]) -> str:
    """``text`` on a single line, with runs of white space made one space."""
    return " ".join(str(text or "").split())


def shown(status: Optional[str]) -> bool:
    """Whether a stage with this status is printed on the console.

    A skipped stage was not requested or had nothing to do, so it says
    nothing a person has to act on. The manifest still records it, with the
    option that turns it on, for ``why`` and for scripts.
    """
    return status != "skipped"


def stage_line(event: "events.StageEvent") -> str:
    """The plain line for an ended stage."""
    line = f"stage {event.name} {event.project_type or '-'} {event.status}"
    if event.status != "completed" and event.reason:
        line += f": {one_line(event.reason)}"
    return line


class StageLines:
    """Logs one line per ended stage.

    On a plain run the line is an ordinary INFO record on stderr. On an
    interactive run (``file_only``) the record only reaches ``scan.log``,
    because the live display already shows the stage.
    """

    def __init__(self, file_only: bool = False):
        self.file_only = file_only

    def on_event(self, event) -> None:
        if event.kind != "stage" or event.phase != "end" or not shown(event.status):
            return
        LOG.info(stage_line(event), extra={"file_only": True} if self.file_only else None)


class _ToolState:
    __slots__ = ("tool", "project", "started", "line", "stage")

    def __init__(self, tool, project, started, stage):
        self.tool = tool
        self.project = project
        self.started = started
        self.line = ""
        self.stage = stage


class LiveDisplay:
    """The live display of one interactive run.

    The display keeps its state from the events it receives, under a lock,
    because tool events arrive from worker threads. :meth:`render` draws the
    current state and is what ``rich.live.Live`` calls on every refresh, so
    a test or a report can draw any moment of a run by feeding events and
    printing ``render()`` on a recording console.
    """

    def __init__(self, console=None, clock=time.monotonic, spinner: str = SPINNER):
        self.console = console or log_console
        self.clock = clock
        self.spinner_name = spinner
        self._lock = threading.RLock()
        self._live = None
        self.started = clock()
        self.total: Optional[int] = None
        self.done = 0
        self.stage: Optional[Tuple[str, Optional[str], float]] = None
        self.tools: Dict[int, _ToolState] = {}
        self.stage_tools: Counter = Counter()
        self.finished: Optional[str] = None
        self.finished_style = "green"

    # -- the observer interface -------------------------------------------------

    def on_event(self, event) -> None:
        with self._lock:
            kind = event.kind
            if kind == "plan":
                self.total = event.stages
            elif kind == "stage":
                self._on_stage(event)
            elif kind == "tool":
                self._on_tool(event)

    def _on_stage(self, event) -> None:
        if event.phase == "start":
            self.stage = (event.name, event.project_type, self.clock())
            self.stage_tools = Counter()
            return
        self.done += 1
        self.stage = None
        if not shown(event.status):
            return
        label = event.name + (f" ({event.project_type})" if event.project_type else "")
        mark = _STATUS_MARK.get(event.status or "", "?")
        line = f"{mark} {label} {event.status}"
        if event.status != "completed" and event.reason:
            line += f": {one_line(event.reason)}"
        if self.stage_tools:
            line += "  [" + ", ".join(f"{tool} x{n}" for tool, n in self.stage_tools.items()) + "]"
        self.finished = line
        self.finished_style = _STATUS_STYLE.get(event.status or "", "white")

    def _on_tool(self, event) -> None:
        if event.phase == "start":
            stage = self.stage[0] if self.stage else None
            self.tools[event.run_id] = _ToolState(event.tool, event.project, self.clock(), stage)
        elif event.phase == "output":
            state = self.tools.get(event.run_id)
            if state is not None:
                state.line = event.line or ""
        elif event.phase == "end":
            state = self.tools.pop(event.run_id, None)
            if state is not None:
                if event.timed_out:
                    suffix = " (timed out)"
                elif event.exit_status:
                    suffix = f" (exit {event.exit_status})"
                else:
                    suffix = ""
                failed = event.timed_out or bool(event.exit_status)
                self.stage_tools[f"{state.tool}{suffix}" if failed else state.tool] += 1

    # -- drawing ----------------------------------------------------------------

    def render(self):
        """The renderable for the current state."""
        from rich.console import Group
        from rich.progress_bar import ProgressBar
        from rich.spinner import Spinner
        from rich.table import Table
        from rich.text import Text

        with self._lock:
            now = self.clock()
            elapsed = format_elapsed(now - self.started)
            stage = self.stage
            total, done = self.total, self.done
            finished, finished_style = self.finished, self.finished_style
            tools = sorted(self.tools.values(), key=lambda state: state.started)

        # The head row has the run's spinner, whose frames can be wide; the
        # rows below it have two cells for their own one-cell spinners.
        top = Table.grid(padding=(0, 1), expand=True)
        top.add_column(width=_spinner_width(self.spinner_name), no_wrap=True)
        top.add_column(no_wrap=True, overflow="ellipsis", ratio=1)
        grid = Table.grid(padding=(0, 1), expand=True)
        grid.add_column(width=2, no_wrap=True)
        grid.add_column(no_wrap=True, overflow="ellipsis", ratio=1)
        head = Text(no_wrap=True, overflow="ellipsis")
        if stage:
            head.append(stage[0], style="bold")
            if stage[1]:
                head.append(f" ({stage[1]})")
        else:
            head.append("dep-scan", style="bold")
        if total:
            head.append(f"  {min(done, total)}/{total} stages")
        else:
            head.append(f"  {done} stages done")
        head.append(f"  {elapsed}", style="dim")
        top.add_row(Spinner(self.spinner_name, style="cyan"), head)
        if total:
            bar = ProgressBar(total=total, completed=min(done, total), width=32)
            grid.add_row("", bar)
        if finished:
            grid.add_row(
                "", Text(finished, style=finished_style, no_wrap=True, overflow="ellipsis")
            )
        for state in tools[:MAX_TOOL_ROWS]:
            row = Text(no_wrap=True, overflow="ellipsis")
            row.append(state.tool, style="bold cyan")
            if state.project:
                row.append(f" {state.project}", style="magenta")
            row.append(f" {format_elapsed(now - state.started)}", style="dim")
            if state.line:
                row.append(f"  {state.line}", style="dim")
            grid.add_row(Spinner("dots", style="cyan"), row)
        if len(tools) > MAX_TOOL_ROWS:
            grid.add_row("", Text(f"+{len(tools) - MAX_TOOL_ROWS} more running", style="dim"))
        return Group(top, grid)

    def start(self) -> None:
        """Start the shared live display on the log console."""
        from rich.live import Live

        # Text printed on stdout while the display is up goes through the
        # display, so it lands above the live region instead of tearing it.
        # That only helps when stdout is the same terminal; a stdout that is
        # a file or a pipe keeps receiving its own output untouched.
        try:
            stdout_is_terminal = sys.stdout.isatty()
        except (ValueError, AttributeError):
            stdout_is_terminal = False
        self._live = Live(
            get_renderable=self.render,
            console=self.console,
            transient=True,
            refresh_per_second=8,
            redirect_stdout=stdout_is_terminal,
            redirect_stderr=True,
        )
        self._live.start()

    def stop(self) -> None:
        live, self._live = self._live, None
        if live is not None:
            with contextlib.suppress(Exception):
                live.stop()


# -- the end of a run -----------------------------------------------------------


def summary_rows(stages: List[Dict[str, Any]]) -> List[Tuple[str, str, str]]:
    """The stage summary as ``(label, status, text)`` rows.

    ``stages`` are the manifest's stage records. Rows are grouped by project
    type in order of appearance (stages that belong to no type are the
    ``run`` group), then by status, and stages of one status that share a
    reason share a row. A row that carries a reason names it once. Skipped
    stages are left out (see :func:`shown`).
    """
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for record in stages:
        groups.setdefault(str(record.get("projectType") or "run"), []).append(record)
    rows: List[Tuple[str, str, str]] = []
    for label, records in groups.items():
        for status in ("completed", "not-assessed", "failed"):
            same = [r for r in records if r.get("status") == status]
            if not same:
                continue
            by_reason: Dict[str, List[str]] = {}
            for record in same:
                reason = one_line(record.get("reason")) if status != "completed" else ""
                by_reason.setdefault(reason, []).append(str(record.get("name")))
            parts = []
            for reason, names in by_reason.items():
                joined = ", ".join(dict.fromkeys(names))
                parts.append(f"{joined} ({reason})" if reason else joined)
            rows.append((label, status, "; ".join(parts)))
    return rows


def output_names(reports_dir: str, names=None) -> List[str]:
    """The main files of the scan directory that exist, for the end line."""
    names = names or (
        "depscan.manifest.json",
        "depscan.findings.json",
        "depscan.focus.json",
        "depscan.html",
        "depscan.txt",
        SCAN_LOG_FILE,
    )
    return [name for name in names if os.path.isfile(os.path.join(reports_dir, name))]


class RunReporter:
    """Everything one scan shows about its own run.

    ``start`` picks the observer for the run and ``finish`` ends it and prints
    the summary. A scan that writes no scan directory (a server request)
    reports nothing: ``report`` is false for it.
    """

    def __init__(self, ctx, *, report: bool = True):
        self.ctx = ctx
        self.report = report
        self.decision = logger_lib.interactive()
        self.display: Optional[LiveDisplay] = None
        self.observer: Any = None
        self.counter = logger_lib._RunCounter()
        self.file_handler: Optional[logging.Handler] = None
        self.log_path: Optional[str] = None
        self._started = False

    def start(self) -> None:
        LOG.debug(
            "Interactive output is %s: %s.",
            "on" if self.decision.live else "off",
            self.decision.reason,
        )
        # On the root logger, so the warnings of every dep-scan package
        # logger (analysis_lib, xbom_lib) are counted and written too.
        logging.getLogger().addHandler(self.counter)
        self._started = True
        if not self.report:
            return
        if self.decision.live:
            self.display = LiveDisplay()
            self.observer = self.display
            events.add_observer(self.display, streaming=True)
            self.display.start()
            self.file_lines = StageLines(file_only=True)
            events.add_observer(self.file_lines)
        else:
            self.observer = StageLines()
            events.add_observer(self.observer)

    def open_log(self, reports_dir: Optional[str]) -> None:
        """Write the run's log into ``scan.log`` in the scan directory."""
        if not (self.report and reports_dir) or LOG.disabled or self.file_handler is not None:
            return
        path = os.path.join(reports_dir, SCAN_LOG_FILE)
        try:
            os.makedirs(reports_dir, exist_ok=True)
            handler = logging.FileHandler(path, mode="w", encoding="utf-8")
        except OSError as e:
            LOG.debug("Could not open %s: %s", path, e)
            return
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logging.getLogger().addHandler(handler)
        self.file_handler = handler
        self.log_path = path

    def plan(self, types: int, project_types=(), *, database: bool, render: bool, decisions: bool):
        self._planned = planned_stages(
            types, database=database, render=render, decisions=decisions
        )
        self._project_types = tuple(project_types)
        self._per_type = len(TYPE_STAGES) + (1 if render else 0)
        events.emit(events.PlanEvent(self._planned, self._project_types))

    def drop_type_stages(self) -> None:
        """A type whose inventory did not complete runs none of its other
        stages: take them out of the plan, so the bar still ends full."""
        if getattr(self, "_planned", None) is None:
            return
        self._planned = max(0, self._planned - (self._per_type - 1))
        events.emit(events.PlanEvent(self._planned, self._project_types))

    def finish(self) -> None:
        if not self._started:
            return
        self._started = False
        for observer in (self.observer, getattr(self, "file_lines", None)):
            if observer is not None:
                events.remove_observer(observer)
        if self.display is not None:
            self.display.stop()
        logging.getLogger().removeHandler(self.counter)
        if self.file_handler is not None:
            logging.getLogger().removeHandler(self.file_handler)
        try:
            if self.report and not log_console.quiet:
                self._print_summary()
            elif log_console.quiet:
                self._print_quiet_warning()
        finally:
            if self.file_handler is not None:
                self.file_handler.close()

    def _print_summary(self) -> None:
        scan_dir = getattr(self.ctx, "scan_dir", None)
        stages = list(getattr(scan_dir, "stages", None) or [])
        reports_dir = getattr(self.ctx, "reports_dir", None)
        rows = summary_rows(stages)
        out = output_names(reports_dir) if reports_dir else []
        warnings, errors = self.counter.warnings, self.counter.errors
        log_note = f" Full log: {self.log_path}" if self.log_path else ""
        counts = f"{warnings} warning{'s' if warnings != 1 else ''}"
        if errors:
            counts += f", {errors} error{'s' if errors != 1 else ''}"
        width = max((len(label) for label, _s, _t in rows), default=0)
        focus_doc = getattr(self.ctx, "focus_document", None)
        # No verdict under --quiet (no summary at all) or JSON output, where
        # the verdict is in the document on stdout.
        verdict_text = (
            str((focus_doc.get("verdict") or {}).get("sentence") or "")
            if isinstance(focus_doc, dict) and self.decision.code != "json"
            else ""
        )
        database_lines = self._database_summary_lines()
        if self.decision.live:
            from rich.text import Text

            if rows:
                log_console.print(Text("Stages", style="bold"))
            for label, status, text in rows:
                line = Text(no_wrap=False)
                line.append(f"  {label:<{width}}  ")
                line.append(f"{status:<13}", style=_STATUS_STYLE.get(status, ""))
                line.append(text)
                log_console.print(line)
            if verdict_text:
                log_console.print(Text(f"Verdict: {verdict_text}"), soft_wrap=True)
            if reports_dir:
                # Paths are never broken at the terminal width: a person
                # copies them.
                log_console.print(
                    Text(
                        f"Outputs: {reports_dir} ({', '.join(out)})"
                        if out
                        else f"Outputs: {reports_dir}"
                    ),
                    soft_wrap=True,
                )
            log_console.print(Text(f"{counts}.{log_note}"), soft_wrap=True)
            # The database coverage lines close the summary: a scan whose
            # database could not check components must not end on a count
            # that reads clean.
            for db_line in database_lines:
                log_console.print(Text(db_line), soft_wrap=True)
            return
        lines = []
        if rows:
            lines.append("Stages")
        for label, status, text in rows:
            lines.append(f"  {label:<{width}}  {status:<13}{text}")
        if verdict_text:
            lines.append(f"Verdict: {verdict_text}")
        if reports_dir:
            lines.append(
                f"Outputs: {reports_dir} ({', '.join(out)})" if out else f"Outputs: {reports_dir}"
            )
        lines.append(f"{counts}.{log_note}")
        # The database coverage lines close the summary: a scan whose
        # database could not check components must not end on a count that
        # reads clean.
        lines.extend(database_lines)
        stream = sys.stderr
        stream.write("\n".join(lines) + "\n")
        stream.flush()

    def _print_quiet_warning(self) -> None:
        """The one line a quiet run still prints when the database could
        not check some components: no findings must not read as clean."""
        coverage = getattr(self.ctx, "database_coverage", None)
        if coverage is None:
            return
        count = len(coverage.unchecked_components())
        if not count:
            return
        noun = "component was" if count == 1 else "components were"
        sys.stderr.write(
            f"Warning: {count:,} {noun} not checked by the vulnerability database, "
            "so the absence of findings for them is not a clean result. "
            "Run without --quiet for the reasons.\n"
        )
        sys.stderr.flush()

    def _database_summary_lines(self) -> List[str]:
        """The coverage conditions of the vulnerability database, one line
        per condition, each naming its count and the command that fixes it.

        Missing data and old data are different conditions and get separate
        lines, so neither can read as the other or as clean."""
        coverage = getattr(self.ctx, "database_coverage", None)
        if coverage is None:
            return []
        return coverage.summary_lines()


# -- tools outside the stages' own runners -----------------------------------------


@contextlib.contextmanager
def tool_activity(tool: str, project: Optional[str] = None):
    """Announce a tool run that has no subprocess of its own to announce.

    blint runs in this process, and the cdxgen library call wraps its own
    subprocesses; both are shown as one line on the live display for the
    project they run for. A subprocess runner called inside the block
    reports its output lines and exit status into the same line.
    """
    with events.project_scope(project) if project else contextlib.nullcontext():
        with events.tool_run(tool, project) as run:
            yield run
