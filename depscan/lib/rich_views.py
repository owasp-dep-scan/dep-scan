"""The terminal views of ``why``, ``query`` and ``diff``.

On an interactive terminal the text view of a document is drawn with rich
tables, grade and reach colours and wrapped columns. It is the same document
and the same sections the plain text printer prints: this module chooses
styles and widths and never adds or drops a fact. Anywhere else (a pipe, a
file, a CI log, a coding agent's shell) the verbs print exactly the plain text they always
printed, so a recorded example matches byte for byte. ``NO_COLOR`` keeps
the layout and drops the colours.
"""

from __future__ import annotations

import sys
from typing import Any, Dict, List, Optional, Sequence

from depscan.lib import logger as logger_lib
from depscan.lib.why_render import Section, Table, _cell

#: Styles for the exploitability grades.
GRADE_STYLES = {
    "critical": "bold red",
    "high": "red",
    "moderate": "yellow",
    "low": "cyan",
    "shielded": "green",
    "unassessed": "dim",
}

#: Styles for the reach values.
REACH_STYLES = {
    "proven": "bold red",
    "likely": "red",
    "possible": "yellow",
    "unlikely": "green",
    "none": "green",
    "not_assessed": "dim",
}

#: Severity words use the grade colours of the same name.
SEVERITY_STYLES = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
    "info": "dim",
    "unknown": "dim",
}

_COLUMN_STYLES = {
    "grade": GRADE_STYLES,
    "reach": REACH_STYLES,
    "severity": SEVERITY_STYLES,
}

#: Columns that may wrap onto several lines; the others keep to one line.
_WRAPPING = {"title", "component", "components", "projects", "units", "reason", "rule"}


#: The width a wrapping column keeps at least, in characters.
_MIN_WRAPPED_WIDTH = 16


def enabled(stream=None) -> bool:
    """Whether a verb draws the terminal view: the run is interactive and the
    output stream, stdout by default, is a terminal too."""
    stream = sys.stdout if stream is None else stream
    try:
        is_tty = stream.isatty()
    except (ValueError, AttributeError):
        is_tty = False
    return bool(logger_lib.interactive()) and is_tty


def _style_for(column: str, value: str) -> Optional[str]:
    return _COLUMN_STYLES.get(column.lower(), {}).get(value.strip().lower())


def _rich_table(headers: Sequence[str], rows: Sequence[Sequence[Any]], cell=_cell, console=None):
    """The rich table of one document table, or the stacked layout of it when
    the terminal is too narrow for the columns.

    Columns that are empty in every row are left out of the table, since
    they carry no fact. A table that does not fit the width even after its
    wrapping columns shrink would lose columns at the right edge, so such a
    table is printed as one block per row instead: the first column on a line
    of its own and one ``name  value`` line for each other value.
    """
    from rich import box
    from rich.table import Table as RichTable
    from rich.text import Text

    console = console or logger_lib.console
    texts = [[cell(value) for value in row] for row in rows]
    keep = [i for i in range(len(headers)) if any(str(r[i]).strip() for r in texts if i < len(r))]
    keep = keep or list(range(len(headers)))
    table = RichTable(box=box.SIMPLE_HEAD, header_style="bold", pad_edge=False, expand=False)
    for i in keep:
        header = str(headers[i])
        wraps = header.lower() in _WRAPPING
        table.add_column(
            header,
            overflow="fold",
            no_wrap=not wraps,
            min_width=min(len(header), _MIN_WRAPPED_WIDTH),
        )
    for row in texts:
        table.add_row(
            *(Text(row[i], style=_style_for(str(headers[i]), row[i]) or "") for i in keep)
        )
    if _needed_width(texts, headers, keep) <= console.width:
        return table
    return _stacked([headers[i] for i in keep], [[r[i] for i in keep] for r in texts])


def _needed_width(texts, headers, keep) -> int:
    """The least width the table needs: a column that does not wrap takes its
    longest cell, a wrapping one takes a few characters, and each column has
    three characters of padding and rule."""
    total = 0
    for i in keep:
        longest = max([len(str(headers[i])), *(len(r[i]) for r in texts)])
        wraps = str(headers[i]).lower() in _WRAPPING
        total += min(longest, _MIN_WRAPPED_WIDTH) if wraps else longest
        total += 3
    return total


def _stacked(headers: Sequence[str], texts: Sequence[Sequence[str]]):
    """One block per row for a terminal too narrow for a table."""
    from rich.console import Group
    from rich.text import Text

    blocks: List[Any] = []
    for row in texts:
        lines = [Text(row[0], style="bold")]
        for header, value in zip(headers[1:], row[1:]):
            if not value.strip():
                continue
            line = Text(f"  {header}  ", style="dim")
            line.append(value, style=_style_for(str(header), value) or "")
            lines.append(line)
        blocks.append(Group(*lines))
        blocks.append(Text(""))
    return Group(*blocks)


def print_sections(head: str, parts: Sequence[Section], console=None) -> None:
    """Draw ``parts`` under ``head`` on the stdout console, as
    :func:`depscan.lib.why_render.text_of` prints them as plain text."""
    from rich.padding import Padding
    from rich.text import Text

    console = console or logger_lib.console
    console.print(Text(head, style="bold"))
    for section in parts:
        console.print()
        console.print(Text(section.title, style="bold cyan"))
        for line in section.lines:
            if isinstance(line, Table):
                console.print(
                    Padding(_rich_table(line.headers, line.rows, console=console), (0, 0, 0, 2))
                )
            else:
                console.print(Padding(Text(str(line)), (0, 0, 0, 2)))


def print_query(document: Dict[str, Any], columns: Sequence[str], console=None) -> None:
    """Draw the findings table of a query document and its summary lines."""
    from rich.text import Text

    console = console or logger_lib.console
    rows = [
        [
            ";".join(str(v) for v in row.get(c)) if isinstance(row.get(c), list) else row.get(c)
            for c in columns
        ]
        for row in document["findings"]
    ]
    if rows:
        console.print(
            _rich_table(columns, rows, cell=lambda v: "" if v is None else str(v), console=console)
        )
    summary = f"{document['total']} of {document['scanned']} findings matched"
    if document["returned"] < document["total"]:
        summary += f" ({document['returned']} shown from offset {document['offset']})"
    console.print(Text(summary, style="bold"))
    for item in document["notAssessed"]:
        console.print(Text(f"not assessed ({item['selector']}): {item['reason']}", style="yellow"))
