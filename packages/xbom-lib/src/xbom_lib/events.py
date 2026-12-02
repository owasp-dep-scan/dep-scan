"""Run events: what a scan reports about itself while it runs.

A scan announces four kinds of events, and an observer is any object with an
``on_event(event)`` method that is registered with :func:`add_observer`.
Nothing in the stages or the tool runners knows who listens. The live
display and the plain stage lines are two observers; an event file that a
terminal UI tails would be a third, written without touching the stages.

The events, all frozen dataclasses with a ``kind`` class attribute:

``PlanEvent`` (``kind == "plan"``)
    The run knows how many stages it will take: ``stages`` and the
    ``project_types`` that were detected.
``StageEvent`` (``kind == "stage"``)
    A stage started (``phase == "start"``) or ended (``phase == "end"``).
    ``name`` is the stage name, ``project_type`` says which type it ran for
    (None for a stage of the whole run; a stage runs for a type, across
    every unit of a workspace), and an ``end`` carries the
    manifest's ``status`` (``completed``, ``skipped``, ``failed`` or
    ``not-assessed``) and the ``reason`` when it did not complete.
``ToolEvent`` (``kind == "tool"``)
    A tool run started (``phase == "start"``), printed a line
    (``"output"``, with ``line``) or ended (``"end"``, with
    ``exit_status`` and ``timed_out``). ``run_id`` ties the three together;
    ``tool`` is ``cdxgen``, ``atom``, ``blint``, ``dosai``, ``rusi``,
    ``golem``, ``kosi``, ``cdx-audit`` or another tool's name, and
    ``project`` is the project the run is for.
``LogEvent`` (``kind == "log"``)
    One log record: ``level`` (a level name) and ``message``.

Every event also has ``time``, the :func:`time.monotonic` value at which it
was created, and ``wall``, the Unix time. Events fire whether or not the run
writes a scan directory. Observers are called on the thread that raised the
event, which can be a worker thread when several project roots run at once,
so an observer must guard its own state. An exception an observer raises is
swallowed: an observer can never stop a scan.
"""

from __future__ import annotations

import contextlib
import contextvars
import itertools
import re
import threading
from time import monotonic as _monotonic
from time import time as _wall_time
from dataclasses import dataclass, field
from typing import Any, Iterator, List, Optional

__all__ = [
    "LogEvent",
    "PlanEvent",
    "StageEvent",
    "ToolEvent",
    "ToolRun",
    "add_observer",
    "clean_line",
    "current_project",
    "emit_log",
    "emit",
    "has_observers",
    "project_scope",
    "remove_observer",
    "streaming_enabled",
    "tool_run",
]

#: The longest tool output line an event carries, in characters.
MAX_LINE_CHARS = 400


_ESCAPES = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_CONTROLS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def clean_line(line: str) -> str:
    """``line`` without escape sequences and control characters, trimmed.

    A tool's own colour codes and cursor moves must never reach the display
    or an event file, and a carriage return keeps only the text after it, as a
    terminal would show it.
    """
    if "\r" in line:
        line = line.rstrip("\r\n").rsplit("\r", 1)[-1]
    return _CONTROLS.sub("", _ESCAPES.sub("", line)).strip()


@dataclass(frozen=True)
class PlanEvent:
    """The run's plan: how many stages it will take, once the types are known."""

    stages: int
    project_types: tuple = ()
    time: float = field(default_factory=_monotonic)
    wall: float = field(default_factory=_wall_time)
    kind: str = "plan"


@dataclass(frozen=True)
class StageEvent:
    """A stage started or ended."""

    phase: str
    name: str
    project_type: Optional[str] = None
    status: Optional[str] = None
    reason: Optional[str] = None
    time: float = field(default_factory=_monotonic)
    wall: float = field(default_factory=_wall_time)
    kind: str = "stage"


@dataclass(frozen=True)
class ToolEvent:
    """A tool run started, printed a line or ended."""

    phase: str
    run_id: int
    tool: str
    project: Optional[str] = None
    exit_status: Optional[int] = None
    timed_out: bool = False
    line: Optional[str] = None
    time: float = field(default_factory=_monotonic)
    wall: float = field(default_factory=_wall_time)
    kind: str = "tool"


@dataclass(frozen=True)
class LogEvent:
    """One log record."""

    level: str
    message: str
    time: float = field(default_factory=_monotonic)
    wall: float = field(default_factory=_wall_time)
    kind: str = "log"


_lock = threading.Lock()
_observers: List[Any] = []
_run_ids = itertools.count(1)
#: Whether a consumer wants a tool's output line by line as it runs.
_streaming = False
#: The ids of the registered observers that asked for streamed output.
_streaming_observers: set = set()
_project: contextvars.ContextVar = contextvars.ContextVar("depscan_event_project", default=None)
_current_run: contextvars.ContextVar = contextvars.ContextVar("depscan_event_run", default=None)


def add_observer(observer: Any, *, streaming: bool = False) -> None:
    """Register ``observer``; it receives every event from now on.

    ``streaming`` asks the tool runners to stream a child's output line by
    line (``ToolEvent`` ``output`` events) while any observer that asked for it is
    registered; without it the output is captured whole, as before.
    """
    global _streaming
    with _lock:
        if observer not in _observers:
            _observers.append(observer)
        if streaming:
            _streaming_observers.add(id(observer))
        else:
            _streaming_observers.discard(id(observer))
        _streaming = any(id(o) in _streaming_observers for o in _observers)


def remove_observer(observer: Any) -> None:
    """Unregister ``observer``; an observer that is not registered is ignored."""
    global _streaming
    with _lock:
        with contextlib.suppress(ValueError):
            _observers.remove(observer)
        _streaming_observers.discard(id(observer))
        _streaming = any(id(o) in _streaming_observers for o in _observers)


def has_observers() -> bool:
    """Whether any observer is registered."""
    return bool(_observers)


def streaming_enabled() -> bool:
    """Whether a registered observer asked for streamed tool output."""
    return _streaming


def emit(event: Any) -> None:
    """Deliver ``event`` to every observer, ignoring what they raise."""
    with _lock:
        observers = list(_observers)
    for observer in observers:
        try:
            observer.on_event(event)
        except Exception:  # noqa: BLE001, S110 - an observer never stops a scan
            pass


@contextlib.contextmanager
def project_scope(project: Optional[str]) -> Iterator[None]:
    """Name the project that tool runs on this thread are for."""
    token = _project.set(project)
    try:
        yield
    finally:
        _project.reset(token)


def current_project() -> Optional[str]:
    """The project the current thread's tool runs are for, if scoped."""
    return _project.get()


class ToolRun:
    """One tool run in progress; ``tool_run`` creates it.

    A runner calls :meth:`output` for each line and sets ``exit_status`` and
    ``timed_out`` before the context exits, which emits the ``end`` event.
    A run started while another is open on the same thread (a runner called
    inside an activity that a caller opened) reports into that open run
    instead of starting a second line: its output lines and its worst exit
    status are the outer run's.
    """

    def __init__(self, tool: str, project: Optional[str], parent: "Optional[ToolRun]" = None):
        self.tool = tool
        self.project = project
        self.parent = parent
        self.run_id = parent.run_id if parent is not None else next(_run_ids)
        self.exit_status: Optional[int] = None
        self.timed_out = False

    def output(self, line: str) -> None:
        text = clean_line(line)
        if not text:
            return
        emit(ToolEvent("output", self.run_id, self.tool, self.project, line=text[:MAX_LINE_CHARS]))

    def finish(self, exit_status: Optional[int], timed_out: bool = False) -> None:
        """Record how the run ended; a failure of any run in the scope wins."""
        if exit_status is not None and (not self.exit_status or exit_status != 0):
            self.exit_status = exit_status
        self.timed_out = self.timed_out or timed_out


@contextlib.contextmanager
def tool_run(tool: str, project: Optional[str] = None) -> Iterator[ToolRun]:
    """Announce one tool run: ``start``, then ``end`` when the block exits.

    ``project`` defaults to the :func:`project_scope` of the thread. A nested
    call returns the open run's own object, so callers can always report to
    the object they got. Another tool started inside a run is a run of its
    own, with its own events and exit status.
    """
    parent = _current_run.get()
    if parent is not None and parent.tool == tool:
        # The same tool reporting from inside its own run (a runner that
        # wraps a call that wraps the process) is one run.
        yield parent
        return
    run = ToolRun(tool, project if project is not None else _project.get())
    token = _current_run.set(run)
    emit(ToolEvent("start", run.run_id, tool, run.project))
    try:
        yield run
    finally:
        _current_run.reset(token)
        emit(
            ToolEvent(
                "end",
                run.run_id,
                tool,
                run.project,
                exit_status=run.exit_status,
                timed_out=run.timed_out,
            )
        )


def emit_log(level: str, message: str) -> None:
    """Deliver one log record as a ``LogEvent``."""
    if _observers:
        emit(LogEvent(level, message))
