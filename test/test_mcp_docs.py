"""The MCP documentation names the tools the server registers.

The page's tool table, its count and the lesson's tool listing are read
against the server's own tool list, so a tool added, renamed or removed
without the pages moving fails here.
"""

import re
from pathlib import Path

from depscan.mcp_server import tools

ROOT = Path(__file__).resolve().parent.parent
MCP_PAGE = ROOT / "documentation" / "docs" / "integrate" / "mcp.mdx"
AGENTS_PAGE = ROOT / "documentation" / "docs" / "integrate" / "agents.mdx"
LESSON = ROOT / "documentation" / "docs" / "lessons" / "08-agent-workflow.mdx"

NUMBERS = {
    "twenty": 20,
    "twenty-one": 21,
    "twenty-two": 22,
    "twenty-three": 23,
    "twenty-four": 24,
    "twenty-five": 25,
    "twenty-six": 26,
}
WORDS = {number: word for word, number in NUMBERS.items()}


def registered() -> list:
    return [spec.name for spec in tools.TOOL_SPECS]


def test_the_tool_table_lists_every_registered_tool_once():
    text = MCP_PAGE.read_text(encoding="utf-8")
    start = text.index("| Tool |")
    rows = []
    for line in text[start:].splitlines():
        if not line.startswith("|"):
            break
        match = re.match(r"\| `([a-z_]+)` \|", line)
        if match:
            rows.append(match.group(1))
    assert sorted(rows) == sorted(registered())
    assert len(rows) == len(set(rows))


def test_the_pages_state_the_registered_tool_count():
    word = WORDS[len(registered())]
    page = MCP_PAGE.read_text(encoding="utf-8")
    assert f"{word} tools over stdio" in page
    assert f"{word.capitalize()} tools are registered" in page
    assert f"through its {word} tools" in AGENTS_PAGE.read_text(encoding="utf-8")
    lesson = LESSON.read_text(encoding="utf-8")
    assert f"The server offers {word} tools" in lesson
    assert f"tools: {len(registered())}\n" in lesson
    assert f"through {word} tools with published schemas" in lesson


def test_the_lesson_listing_names_the_read_tools_the_server_registers():
    lesson = LESSON.read_text(encoding="utf-8")
    match = re.search(r"read tools \((\d+)\): ([a-z_, ]+)\n", lesson)
    assert match
    listed = match.group(2).split(", ")
    assert int(match.group(1)) == len(listed)
    assert sorted(listed + ["run_scan", "propose_triage"]) == sorted(registered())


PLUGIN = ROOT / "agent-plugin"
TOOL_SHAPED = re.compile(
    r"`((?:list|get)_[a-z_]+|use_scan|scan_summary|crypto_plan|diff_scans|vdb_status|"
    r"run_scan|propose_triage|explain_finding)`"
)


def test_every_mcp_tool_the_plugin_names_is_registered():
    """A skill or agent that tells the model to call a tool the server does
    not have sends it down a dead end, so each tool-shaped name in the
    plugin's Markdown must be one the server registers."""
    names = set(registered())
    unknown = {}
    for path in sorted(PLUGIN.rglob("*.md")):
        for name in TOOL_SHAPED.findall(path.read_text(encoding="utf-8")):
            if name not in names:
                unknown.setdefault(name, []).append(str(path.relative_to(ROOT)))
    assert not unknown
