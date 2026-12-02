"""The run events and the streamed tool runner."""

import subprocess
import sys
import threading

import pytest

from xbom_lib import events
from xbom_lib.process import run_tool


class Collector:
    def __init__(self):
        self.events = []
        self.lock = threading.Lock()

    def on_event(self, event):
        with self.lock:
            self.events.append(event)


@pytest.fixture
def collector():
    observer = Collector()
    events.add_observer(observer)
    yield observer
    events.remove_observer(observer)


def test_an_observer_that_raises_never_stops_the_run(collector):
    class Broken:
        def on_event(self, event):
            raise RuntimeError("observer bug")

    broken = Broken()
    events.add_observer(broken)
    try:
        events.emit(events.StageEvent("start", "x"))
    finally:
        events.remove_observer(broken)
    assert [e.name for e in collector.events] == ["x"]


def test_a_nested_tool_run_reports_into_the_open_one(collector):
    with events.tool_run("cdxgen", "web") as outer:
        with events.tool_run("cdxgen") as inner:
            assert inner is outer
            inner.output("\x1b[32mresolving\x1b[0m packages")
            inner.finish(1)
        outer.finish(0)
    phases = [(e.phase, e.tool, e.project, e.exit_status, e.line) for e in collector.events]
    assert phases == [
        ("start", "cdxgen", "web", None, None),
        ("output", "cdxgen", "web", None, "resolving packages"),
        ("end", "cdxgen", "web", 1, None),
    ]


PYTHON_CHILD = (
    "import sys\n"
    "print('first', flush=True)\n"
    "print('\\x1b[31msecond\\x1b[0m', file=sys.stderr, flush=True)\n"
    "print('', flush=True)\n"
    "print('last', flush=True)\n"
    "sys.exit(3)\n"
)


def test_streaming_captures_the_same_output_and_exit_status(collector):
    command = [sys.executable, "-c", PYTHON_CHILD]
    captured = run_tool(command, tool="probe")
    starts = [e for e in collector.events if e.kind == "tool" and e.phase == "output"]
    assert starts == [], "without a streaming observer the output is captured whole"
    collector.events.clear()
    events.add_observer(collector, streaming=True)
    try:
        streamed = run_tool(command, tool="probe")
    finally:
        events.remove_observer(collector)
        events.add_observer(collector)
    assert streamed.stdout == captured.stdout
    assert streamed.returncode == captured.returncode == 3
    lines = [e.line for e in collector.events if e.kind == "tool" and e.phase == "output"]
    # Positive control: the lines arrived while streaming, stripped of codes
    # and without the empty one. Windows keeps the capture, so no line
    # arrives there.
    assert lines == ([] if sys.platform == "win32" else ["first", "second", "last"])
    end = [e for e in collector.events if e.kind == "tool" and e.phase == "end"][-1]
    assert (end.exit_status, end.timed_out) == (3, False)


def test_streaming_keeps_the_timeout(collector):
    command = [sys.executable, "-c", "import time; print('start', flush=True); time.sleep(30)"]
    events.add_observer(collector, streaming=True)
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            run_tool(command, tool="probe", timeout=1)
    finally:
        events.remove_observer(collector)
        events.add_observer(collector)
    end = [e for e in collector.events if e.kind == "tool" and e.phase == "end"][-1]
    assert end.timed_out is True
    assert end.exit_status is None
    lines = [e.line for e in collector.events if e.kind == "tool" and e.phase == "output"]
    assert lines == ([] if sys.platform == "win32" else ["start"])


def test_streamed_output_equals_what_subprocess_run_captures():
    """The captured text, the exit code and the line endings are those of a
    plain ``subprocess.run`` in text mode."""
    child = (
        "import sys\n"
        "sys.stdout.buffer.write(b'one\\r\\ntwo\\rthree\\nlast without newline')\n"
        "sys.stdout.flush()\n"
        "sys.exit(7)\n"
    )
    command = [sys.executable, "-c", child]
    expected = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
        check=False,
    )
    seen = Collector()
    events.add_observer(seen, streaming=True)
    try:
        streamed = run_tool(command, tool="probe")
    finally:
        events.remove_observer(seen)
    assert streamed.stdout == expected.stdout
    assert streamed.returncode == expected.returncode == 7
    assert streamed.stdout == "one\ntwo\nthree\nlast without newline"
