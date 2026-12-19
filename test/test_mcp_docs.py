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


def _frontmatter(path):
    import yaml

    text = path.read_text(encoding="utf-8")
    return yaml.safe_load(text.split("---", 2)[1])


def test_the_planner_can_call_the_tools_its_steps_name_and_cannot_edit():
    path = PLUGIN / "agents" / "crypto-migration-planner.md"
    data = _frontmatter(path)
    allowed = [item.strip() for item in data["tools"].split(",")]
    assert "mcp__plugin_depscan_depscan__*" in allowed
    assert {"Write", "Edit", "NotebookEdit"} <= {
        item.strip() for item in data["disallowedTools"].split(",")
    }
    body = path.read_text(encoding="utf-8")
    for name in ("use_scan", "list_crypto", "crypto_plan"):
        assert f"`{name}`" in body and name in registered()


def test_the_readme_lists_every_agent_and_skill_count():
    readme = (PLUGIN / "README.md").read_text(encoding="utf-8")
    for agent in sorted((PLUGIN / "agents").glob("*.md")):
        assert f"agents/{agent.name}" in readme, agent.name
    skills = len([d for d in (PLUGIN / "skills").iterdir() if d.is_dir()])
    words = {14: "fourteen", 15: "fifteen", 16: "sixteen", 17: "seventeen", 18: "eighteen"}
    assert f"the {words[skills]} dep-scan skills" in readme
