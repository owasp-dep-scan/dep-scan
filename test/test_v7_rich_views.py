"""The terminal views of why, query and diff."""

import io
import re

import pytest

from rich.console import Console

from depscan.lib import rich_views
from depscan.lib.why_render import Section, Table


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
    console = Console(
        file=stream, force_terminal=True, color_system="standard", width=60, _environ={}
    )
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
    row_two = next(line for line in plain.splitlines() if "f-2" in line)
    assert re.search(r"shielded\s+-\s+short", row_two), "an empty cell prints a dash"
    assert all(len(line) <= 60 for line in plain.splitlines())
    title_lines = [line for line in plain.splitlines() if "a long title" in line]
    assert len(title_lines) >= 2 and "f-1" not in title_lines[1], "the title wrapped over lines"


def test_the_query_view_keeps_the_summary_lines():
    stream = io.StringIO()
    console = Console(
        file=stream, force_terminal=True, color_system="standard", width=200, _environ={}
    )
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
    console = Console(
        file=stream, force_terminal=True, color_system="standard", width=width, _environ={}
    )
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


# rich 15 reads the real terminal size for a forced terminal and ignores the
# width argument, so the fake consoles pin an empty environment: the width
# argument is then the only size source, and the output stays deterministic.
def _render(headers, rows, width):
    stream = io.StringIO()
    console = Console(
        file=stream, force_terminal=True, color_system=None, width=width, _environ={}
    )
    rich_views.print_sections("head", [Section("S", [Table(headers, rows)])], console=console)
    return stream.getvalue()


@pytest.mark.parametrize(
    "headers,rows",
    [
        (
            ["finding", "severity", "grade", "reach"],
            [
                ["dsf1:" + "a" * 64, "unknown", "moderate", "not_assessed"],
                ["dsf1:" + "b" * 64, "high", "low", "unknown"],
            ],
        ),
        (
            ["handle", "status", "component"],
            [["cmp-漢字パッケージ0123", "completed", "pkg:npm/漢字パッケージ@1.0.0"]],
        ),
    ],
)
def test_no_cell_is_cut_at_any_width_near_the_one_a_table_needs(headers, rows):
    """The fit check counts the indent, the rules and the cell widths of
    wide characters, so a table is either drawn whole or stacked, never
    drawn with a value cut short."""
    keep = list(range(len(headers)))
    needed = rich_views._needed_width([[str(v) for v in r] for r in rows], headers, keep)
    for width in range(needed - 4, needed + 5):
        text = _render(headers, rows, width)
        words = set(re.findall(r"\S+", text))
        compact = re.sub(r"\s", "", text)
        for row in rows:
            for header, value in zip(headers, row):
                if rich_views._wraps(header):
                    # A wrapping column (the last one here) may fold a value
                    # over lines, but never drops a character of it.
                    assert value in compact, (width, value)
                else:
                    assert value in words, (width, value)


def test_the_stacked_layout_names_every_value_it_shows():
    text = _render(["grade", "severity", "rule"], [["-", "high", "CI-014"]], 22)
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    assert "grade  -" in lines
    assert "severity  high" in lines and "rule  CI-014" in lines


def test_long_free_text_columns_wrap_instead_of_stacking():
    why = "the old scan has the same component version and did not report it; " * 3
    text = _render(
        ["grade", "severity", "rule", "component", "why"],
        [["-", "high", "CI-014", "npm/a@1", why]],
        120,
    )
    header = next(line for line in text.splitlines() if "severity" in line)
    assert "rule" in header and "why" in header, "drawn as a table, not stacked"


def test_markup_in_data_prints_literally():
    text = _render(
        ["finding", "title"],
        [["f-[/]", "[bold red]not bold[/] [link=x]y :smile:"]],
        200,
    )
    assert "f-[/]" in text and "[bold red]not bold[/] [link=x]y :smile:" in text


def test_the_verbs_print_plain_text_to_a_pipe_and_the_rich_view_to_a_terminal(
    monkeypatch, tmp_path, capsys
):
    """The wiring in the why command: with stdout not a terminal the bytes
    are the text renderer's; with the rich view on, the same facts are drawn."""
    from depscan import api
    from depscan.commands import why as why_command
    from depscan.lib import why_render
    from test.scan_fixtures import LODASH_ADVISORY, workspace_scan

    scan = workspace_scan(tmp_path / "scan")
    document = api.why(api.load_scan(str(scan)), LODASH_ADVISORY)
    expected = why_render.render_text(document)
    monkeypatch.setattr(rich_views, "enabled", lambda stream=None: False)
    why_command.run(why_command_args(scan, LODASH_ADVISORY))
    assert capsys.readouterr().out == expected
    drawn = []
    monkeypatch.setattr(rich_views, "enabled", lambda stream=None: True)
    monkeypatch.setattr(
        rich_views, "print_sections", lambda head, parts, console=None: drawn.append((head, parts))
    )
    why_command.run(why_command_args(scan, LODASH_ADVISORY))
    assert drawn and drawn[0][0] == expected.splitlines()[0]
    assert capsys.readouterr().out == ""


def why_command_args(scan, subject):
    import argparse

    return argparse.Namespace(
        subject=subject, scan_dir=str(scan), format="text", limit=None, component=None
    )


def test_the_focus_summary_on_a_terminal_fits_100_columns_like_the_plain_text(monkeypatch):
    """The terminal view of the focus set and clusters shows what the plain
    text shows (the parent line included) in about as many lines, within
    100 columns, instead of one stacked block per row."""
    from depscan.lib import focus as focus_lib
    from depscan.lib import focus_render

    findings = [
        {
            "id": f"dsf1:{i:064x}",
            "category": "vulnerability",
            "rule": f"CVE-2026-{i:04d}",
            "title": f"t{i}",
            "severity": "critical",
            "coverage": {"state": "assessed"},
            "producer": {"name": "dep-scan", "version": "7.0.0"},
            "components": [f"pkg:npm/@scope/package-number-{i}@1.0.0"],
            "fix": {"fixed_versions": ["2.0.0"]},
            "properties": [{"name": "depscan:intel:kev", "value": "true"}],
        }
        for i in range(10)
    ]
    doc = focus_lib.build_focus(findings)
    doc["clusters"][0]["directParents"] = [
        {
            "purl": "pkg:npm/parent-app@3.1.0",
            "handle": "cmp-0123456789ab",
            "path": "",
            "projects": [],
        }
    ]
    doc["clusters"][0]["directParentsTotal"] = 1
    plain = focus_render.render_focus_text(doc, level=1)
    stream = io.StringIO()
    console = Console(
        file=stream, width=100, force_terminal=True, color_system="truecolor", _environ={}
    )
    monkeypatch.setattr(rich_views, "enabled", lambda stream=None: True)
    focus_render.print_focus(doc, level=1, head="dep-scan summary", console=console)
    drawn = ANSI.sub("", stream.getvalue())
    lines = drawn.splitlines()
    assert all(len(line) <= 100 for line in lines)
    assert len(lines) <= len(plain.splitlines()) + 10
    assert "via parent npm/parent-app@3.1.0" in drawn
    for item in doc["items"]:
        assert item["id"] in drawn
    for cluster in doc["clusters"][: focus_render.MAX_TEXT_CLUSTERS]:
        assert cluster["id"] in drawn
        assert cluster["id"] in plain
