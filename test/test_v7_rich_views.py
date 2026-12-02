"""The terminal views of why, query and diff."""

import io
import re

from rich.console import Console

from depscan.lib import rich_views
from depscan.lib.why_render import Section, Table
from test.test_v7_scan import _write_bom, run_main, scan_stubs  # noqa: F401


ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def test_the_rich_views_are_off_for_a_pipe(clean_run):
    assert rich_views.enabled(io.StringIO()) is False

    class Tty(io.StringIO):
        def isatty(self):
            return True

    assert rich_views.enabled(Tty()) is True
    clean_run.setenv("CI", "1")
    assert rich_views.enabled(Tty()) is False


def test_the_rich_view_colours_grades_and_wraps_columns():
    stream = io.StringIO()
    console = Console(file=stream, force_terminal=True, color_system="standard", width=60)
    sections = [
        Section(
            "Findings",
            [
                Table(
                    ["finding", "grade", "reach", "title"],
                    [
                        ["f-1", "critical", "proven", "a long title " * 6],
                        ["f-2", "shielded", None, "short"],
                    ],
                ),
                "  a plain line",
            ],
        )
    ]
    rich_views.print_sections("scan sc-1", sections, console=console)
    raw = stream.getvalue()
    plain = ANSI.sub("", raw)
    assert "\x1b[1;31mcritical" in raw or "\x1b[1;31m critical" in raw
    assert "\x1b[32mshielded" in raw
    assert "scan sc-1" in plain and "Findings" in plain and "a plain line" in plain
    assert "-" in plain, "an empty cell prints a dash as in the text view"
    assert all(len(line) <= 60 for line in plain.splitlines())
    assert plain.count("a long title") >= 2, "the title wrapped over lines"


def test_the_query_view_keeps_the_summary_lines():
    stream = io.StringIO()
    console = Console(file=stream, force_terminal=True, color_system="standard", width=200)
    document = {
        "findings": [{"id": "f-1", "grade": "high", "reach": "likely", "components": ["a", "b"]}],
        "total": 3,
        "scanned": 9,
        "returned": 1,
        "offset": 0,
        "notAssessed": [{"selector": "reach", "reason": "no analyzer ran"}],
    }
    rich_views.print_query(document, ("id", "grade", "reach", "components"), console=console)
    plain = ANSI.sub("", stream.getvalue())
    assert "3 of 9 findings matched (1 shown from offset 0)" in plain
    assert "not assessed (reach): no analyzer ran" in plain
    assert "a;b" in plain


QUERY_COLUMNS = (
    "id",
    "category",
    "rule",
    "severity",
    "grade",
    "reach",
    "triage",
    "components",
    "title",
)


QUERY_ROW = {
    "id": "dsf1:" + "a1" * 32,
    "category": "vulnerability",
    "rule": "CVE-2021-23337",
    "severity": "high",
    "grade": "moderate",
    "reach": "not_assessed",
    "triage": "",
    "components": ["pkg:npm/lodash@4.17.20"],
    "title": "CVE-2021-23337 affects pkg:npm/lodash@4.17.20",
}


def _query_text(width):
    stream = io.StringIO()
    console = Console(file=stream, force_terminal=True, color_system="standard", width=width)
    document = {
        "findings": [QUERY_ROW],
        "total": 1,
        "scanned": 1,
        "returned": 1,
        "offset": 0,
        "notAssessed": [],
    }
    rich_views.print_query(document, QUERY_COLUMNS, console=console)
    return ANSI.sub("", stream.getvalue())


def test_a_narrow_terminal_keeps_every_value_of_a_query_row():
    """A table that cannot fit the width is stacked, so no column falls off
    the right edge."""
    plain = _query_text(80)
    assert all(len(line) <= 80 for line in plain.splitlines())
    squashed = "".join(plain.split())
    for key in ("id", "category", "rule", "severity", "grade", "reach", "components", "title"):
        value = QUERY_ROW[key]
        value = "".join(value) if isinstance(value, list) else value
        assert "".join(value.split()) in squashed, key
    assert "1 of 1 findings matched" in plain


def test_a_wide_terminal_draws_one_table_without_the_empty_column():
    plain = _query_text(320)
    lines = [line for line in plain.splitlines() if line.strip()]
    assert "category" in lines[0] and "triage" not in lines[0]
    assert QUERY_ROW["id"] in lines[2]
