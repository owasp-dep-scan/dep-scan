"""Tests that keep every documentation page reachable from the sidebar.

``documentation/sidebars.ts`` lists pages by id, so a new page is not shown
until it is added there.
"""

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = REPO_ROOT / "documentation" / "docs"
SIDEBARS = REPO_ROOT / "documentation" / "sidebars.ts"


def test_every_page_is_in_the_sidebar():
    listed = set(re.findall(r"'([\w-]+(?:/[\w-]+)+)'", SIDEBARS.read_text(encoding="utf-8")))
    pages = {
        path.relative_to(DOCS_DIR).with_suffix("").as_posix() for path in DOCS_DIR.rglob("*.md*")
    }
    assert pages == listed
