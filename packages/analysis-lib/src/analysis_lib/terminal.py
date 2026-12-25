"""Cleaning of untrusted text before it reaches a terminal or a report.

Names, purls, paths, titles and descriptions come from a scanned project, a
BOM or a saved scan directory. A control character in one of them can move
the cursor, rewrite a line or open a hyperlink, a bidirectional control can
reorder what is read, and a square bracket can be taken for rich markup.
Ordinary text passes through unchanged.
"""

import re
from typing import Any

from rich.markup import escape

#: The C0 and C1 control characters other than tab and line feed, the line
#: and paragraph separators, the bidirectional controls and the zero-width
#: characters. Every escape sequence starts with one of the controls.
UNSAFE_CHARS = (
    "\\x00-\\x08\\x0b-\\x1f\\x7f-\\x9f\\u061c\\u200b-\\u200f\\u2028-\\u202e"
    "\\u2060\\u2066-\\u2069\\ufeff"
)

_UNSAFE = re.compile(f"[{UNSAFE_CHARS}]")
_LINE_BREAKS = re.compile(r"[\r\n]+")


def clean(value: Any) -> str:
    """``value`` as text without the unsafe characters. Tabs and line feeds
    stay."""
    return _UNSAFE.sub("", str(value))


def markup_safe(value: Any) -> str:
    """``value`` cleaned and escaped, for a string that rich reads as markup:
    a console line, a table cell or a tree label."""
    return escape(clean(value))


def clean_document(value: Any) -> Any:
    """A copy of a parsed document with every string cleaned and kept to one
    line, for a writer that lays out its lines itself."""
    if isinstance(value, str):
        return clean(_LINE_BREAKS.sub(" ", value))
    if isinstance(value, dict):
        return {clean_document(key): clean_document(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [clean_document(item) for item in value]
    return value
