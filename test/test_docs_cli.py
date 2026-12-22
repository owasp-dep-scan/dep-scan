"""Tests that keep the documentation's command line pages true to the code.

The usage page embeds the top-level help and the scan help exactly as the
built parsers print them, the README embeds the top-level help the same way,
and the migration guide embeds the generated v6 to v7 option table between
markers, so none of them can drift from the code. The
remaining tests sweep every page under ``documentation/``: no fenced command
block may show a v6 (options-first) ``depscan`` invocation, and the removed
``depscan-vdb`` and ``depscan-validate`` console scripts may be named only in
the migration entry that documents their removal (the ``.depscan-vdb-image``
marker file keeps its name). Published schema names such as
``depscan-vdb-info-output`` name schema files, not the removed commands, so
the sweep strips them from a line before checking it. When one of these
fails, fix the page or regenerate the embedded block, not the test. The
exit code table on the usage page and the agents page is the generated one
from the exit code constant, checked the same way.
"""

import argparse
import re
import shlex
from pathlib import Path

import pytest

from analysis_lib.findings.schemas import schema_names
from depscan.commands import VERBS, build_parser
from depscan.commands.translate import option_table_markdown

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = REPO_ROOT / "documentation"
USAGE_PAGE = DOCS_DIR / "docs" / "reference" / "cli.mdx"
MIGRATION_PAGE = DOCS_DIR / "docs" / "upgrade" / "migrate-v6-to-v7.mdx"
AGENTS_PAGE = DOCS_DIR / "docs" / "integrate" / "agents.mdx"
README = REPO_ROOT / "README.md"

#: Fenced block languages that hold shell commands.
COMMAND_LANGUAGES = frozenset({"bash", "sh", "shell", "zsh"})

TABLE_START = "<!-- v6-to-v7 option table start -->"
TABLE_END = "<!-- v6-to-v7 option table end -->"

VERB_TABLE_START = "<!-- verb table start -->"
VERB_TABLE_END = "<!-- verb table end -->"

EXIT_TABLE_START = "<!-- exit code table start -->"
EXIT_TABLE_END = "<!-- exit code table end -->"

#: The migration entry that names the removed console scripts; it is the one
#: place the old names may appear, because saying what was removed is its job.
CONSOLE_SCRIPT_ENTRY = "- **The `depscan-vdb` and `depscan-validate` console scripts are gone.**"

#: The marker file the code writes; its name contains a console-script name
#: but names a file, not a command (``VDB_IMAGE_MARKER_FILE`` in the config).
MARKER_FILE = ".depscan-vdb-image"

#: The published schema names, which may carry a console-script substring
#: (``depscan-vdb-download-output`` names a schema file, not a command); the
#: sweep strips them from a line before checking the line.
SCHEMA_NAMES = tuple(schema_names())

#: The text files under ``documentation/`` the console-script sweep reads;
#: images and other binaries are skipped, and so are the generated build
#: output and cache, which mirror the sources but are not editable.
TEXT_SUFFIXES = frozenset({".mdx", ".md", ".ts", ".js", ".json", ".yaml", ".yml", ".txt", ".css"})
SKIPPED_DIRS = frozenset({"build", ".docusaurus", "node_modules"})


def _sweep_files():
    """Every text file under ``documentation/`` the sweep reads."""
    for path in sorted(DOCS_DIR.rglob("*")):
        if not path.is_file() or path.suffix not in TEXT_SUFFIXES:
            continue
        if SKIPPED_DIRS & set(path.relative_to(DOCS_DIR).parts):
            continue
        yield path


def _read(path: Path) -> str:
    """The page text with line endings normalised, as text mode reads."""
    return path.read_text(encoding="utf-8")


def scan_help_text() -> str:
    """The scan subparser's help, found through the built registry."""
    parser = build_parser()
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction) and "scan" in action.choices:
            return action.choices["scan"].format_help()
    raise AssertionError("the verb registry registered no scan subparser")


def fenced_blocks(text: str, languages):
    """``(start_line, body_lines)`` of every fenced block in ``languages``.

    ``start_line`` is the 1-based line of the first body line. The info
    string may carry further words after the language, so a block tagged
    ``bash runnable`` (executed by ``test_docs_runnable``) is a bash block
    for these sweeps too.
    """
    lines = text.split("\n")
    blocks = []
    index = 0
    while index < len(lines):
        match = re.match(r"^\s*```(\w+)(?:[ \t]+\w+)*\s*$", lines[index])
        if match and match.group(1) in languages:
            start = index + 2
            body = []
            index += 1
            while index < len(lines) and not lines[index].lstrip().startswith("```"):
                body.append(lines[index])
                index += 1
            blocks.append((start, body))
        index += 1
    return blocks


def logical_commands(body_lines, start_line):
    """``(line_number, tokens)`` per command, continuations joined.

    A line ending in a backslash continues on the next line; the command
    carries the line it started on. Comment and empty lines between commands
    are skipped.
    """
    commands = []
    line_number = None
    tokens: list = []
    for offset, raw in enumerate(body_lines):
        stripped = raw.strip()
        if not tokens and (not stripped or stripped.startswith("#")):
            continue
        if not tokens:
            line_number = start_line + offset
        tokens.extend(stripped.removesuffix("\\").split())
        if not raw.rstrip().endswith("\\"):
            commands.append((line_number, tokens))
            tokens = []
    if tokens:
        commands.append((line_number, tokens))
    return commands


def _normalized_help(text: str) -> str:
    """Help text comparable across the supported Python versions.

    Two renderings differ between 3.11 and 3.13: the width argparse wraps at
    comes from the terminal, and 3.13 stopped repeating a short option's
    value placeholder in the option list (``-o, --reports-dir REPORTS_DIR``
    where 3.11 prints ``-o REPORTS_DIR, --reports-dir REPORTS_DIR``). The
    page is generated at a fixed wide ``COLUMNS`` with the modern rendering;
    the comparison normalizes both sides to it.
    """
    return re.sub(
        r"-([a-zA-Z]) ([A-Z_]+)((?: \[[A-Z_ ]+\.\.\.\])?)(, --[a-z][a-z0-9-]*) \2\3",
        r"-\1\4 \2\3",
        text,
    )


#: The agent plugin's `depscan-vdb` skill, written as a backticked name or
#: as its slash command, is not the removed console script.
SKILL_NAME_FORMS = re.compile(r"`depscan-vdb`|/depscan:depscan-vdb\b")


def test_usage_page_embeds_the_built_help(monkeypatch):
    """The two usage blocks are the parsers' own output at a fixed width."""
    monkeypatch.setenv("COLUMNS", "200")
    blocks = [
        body
        for _, body in fenced_blocks(_read(USAGE_PAGE), {"text"})
        if body and body[0].startswith("usage: depscan")
    ]
    assert len(blocks) == 2, "the usage page must carry exactly the top-level and the scan help"
    tops = [block for block in blocks if block[0].startswith("usage: depscan scan")]
    assert len(tops) == 1, "one of the two blocks must be the scan help"
    whole = [block for block in blocks if block not in tops]
    assert _normalized_help("\n".join(whole[0]) + "\n") == _normalized_help(
        build_parser().format_help()
    )
    assert _normalized_help("\n".join(tops[0]) + "\n") == _normalized_help(scan_help_text())


def test_readme_embeds_the_built_help(monkeypatch):
    """The README's one help block is the top-level parser's own output."""
    monkeypatch.setenv("COLUMNS", "200")
    blocks = [
        body
        for _, body in fenced_blocks(_read(README), {"text"})
        if body and body[0].startswith("usage: depscan")
    ]
    assert len(blocks) == 1, "the README must carry exactly the top-level help block"
    assert _normalized_help("\n".join(blocks[0]) + "\n") == _normalized_help(
        build_parser().format_help()
    )


def test_migration_page_embeds_the_generated_option_table():
    """The region between the markers is option_table_markdown() exactly."""
    text = _read(MIGRATION_PAGE)
    start = text.find(TABLE_START + "\n")
    end = text.find(TABLE_END)
    assert start != -1 and end != -1, "the migration page must carry both table markers"
    region = text[start + len(TABLE_START) + 1 : end]
    assert region == option_table_markdown()


def verb_table_markdown() -> str:
    """The verb table as the built parser itself lists its verbs."""
    parser = build_parser()
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            rows = "\n".join(
                f"| `{choice.dest}` | {choice.help} |" for choice in action._choices_actions
            )
            return "| Verb | What it does |\n| --- | --- |\n" + rows
    raise AssertionError("the verb registry registered no subparsers")


def test_usage_page_embeds_the_generated_verb_table():
    """The verbs table between its markers is the parser's own list."""
    text = _read(USAGE_PAGE)
    start = text.find(VERB_TABLE_START + "\n")
    end = text.find(VERB_TABLE_END)
    assert start != -1 and end != -1, "the usage page must carry both verb table markers"
    region = text[start + len(VERB_TABLE_START) + 1 : end]
    assert region == verb_table_markdown() + "\n", (
        "the verb table drifted from the registry; regenerate it from "
        "build_parser()'s subparser list"
    )


@pytest.mark.parametrize(
    "page",
    [USAGE_PAGE, AGENTS_PAGE, DOCS_DIR / "docs" / "integrate" / "ci.mdx"],
    ids=["cli-usage", "agents", "ci"],
)
def test_exit_code_table_matches_the_constant(page):
    """The region between the markers is exit_code_table_markdown() exactly."""
    # Imported here and not at module level: the exit code constant and its
    # table helper land with the output contract, and this file's other
    # tests must keep collecting on a tree without them.
    from depscan.commands.output import exit_code_table_markdown

    text = _read(page)
    start = text.find(EXIT_TABLE_START + "\n")
    end = text.find(EXIT_TABLE_END)
    assert start != -1 and end != -1, f"{page.name} must carry both exit code table markers"
    region = text[start + len(EXIT_TABLE_START) + 1 : end]
    assert region == exit_code_table_markdown()


def test_flavor_tables_match_the_config():
    """The database page's flavor tables are the config module's own output."""
    from depscan.lib.config import flavor_table_markdown, legacy_flavor_table_markdown

    text = _read(DOCS_DIR / "docs" / "start" / "vulnerability-database.mdx")
    for start_marker, end_marker, table in (
        ("<!-- flavor table start -->", "<!-- flavor table end -->", flavor_table_markdown()),
        (
            "<!-- legacy flavor table start -->",
            "<!-- legacy flavor table end -->",
            legacy_flavor_table_markdown(),
        ),
    ):
        start = text.find(start_marker + "\n")
        end = text.find(end_marker)
        assert start != -1 and end != -1, (
            f"the database page must carry the {start_marker} markers"
        )
        region = text[start + len(start_marker) + 1 : end]
        assert region == "\n" + table, (
            "the flavor table drifted from VDB_FLAVORS; regenerate it from "
            "depscan.lib.config.flavor_table_markdown"
        )


def test_schema_table_matches_the_registry():
    """The schemas page's table is the schema registry's own output."""
    from analysis_lib.findings.schemas import schema_table_markdown

    text = _read(DOCS_DIR / "docs" / "reference" / "schemas.mdx")
    start = text.find("<!-- schema table start -->\n")
    end = text.find("<!-- schema table end -->")
    assert start != -1 and end != -1, "the schemas page must carry the table markers"
    region = text[start + len("<!-- schema table start -->\n") : end]
    assert region == "\n" + schema_table_markdown(), (
        "the schema table drifted from the registry; regenerate it from "
        "analysis_lib.findings.schemas.schema_table_markdown"
    )


def test_no_v6_invocations_remain_in_the_docs():
    """Every depscan command in a fenced block starts with a verb.

    The first token after ``depscan`` must be a registered verb or a help
    flag; prefixes such as ``uv run``, ``docker run ...`` or environment
    assignments in front of ``depscan`` change nothing.
    """
    allowed_heads = set(VERBS) | {"-h", "--help", "version"}
    problems = []
    pages = sorted((DOCS_DIR / "docs").rglob("*.mdx"))
    assert pages, "the documentation pages were not found"
    for page in pages:
        for start_line, body in fenced_blocks(_read(page), COMMAND_LANGUAGES):
            for line_number, tokens in logical_commands(body, start_line):
                if "depscan" not in tokens:
                    continue
                rest = tokens[tokens.index("depscan") + 1 :]
                if not rest:
                    continue
                if rest[0] not in allowed_heads:
                    relative = page.relative_to(REPO_ROOT)
                    problems.append(f"{relative}:{line_number}: {' '.join(tokens)}")
    assert not problems, "v6-shaped depscan invocations left in the docs:\n" + "\n".join(problems)


def test_no_console_script_names_remain_in_the_docs():
    """The removed console scripts are named only where their removal is
    documented, where a schema names the verb's document, and where the
    agent plugin names its skill: the skill `depscan-vdb` is a skill, not
    the removed `depscan-vdb` console script, and the same text is both."""
    problems = []
    for path in _sweep_files():
        for line_number, line in enumerate(_read(path).split("\n"), start=1):
            if "depscan-vdb" not in line and "depscan-validate" not in line:
                continue
            if MARKER_FILE in line:
                continue
            without_schema_names = SKILL_NAME_FORMS.sub("", line)
            for name in SCHEMA_NAMES:
                without_schema_names = without_schema_names.replace(name, "")
            if (
                "depscan-vdb" not in without_schema_names
                and "depscan-validate" not in without_schema_names
            ):
                continue
            if path == MIGRATION_PAGE and line.strip().startswith(CONSOLE_SCRIPT_ENTRY):
                continue
            problems.append(f"{path.relative_to(REPO_ROOT)}:{line_number}: {line.strip()}")
    assert not problems, "stale console script references in the docs:\n" + "\n".join(problems)


def test_manifest_field_tables_match_the_schema():
    """The scan-directory page's manifest tables are the generator's output."""
    from depscan.lib.scan_directory import manifest_fields_markdown

    text = _read(DOCS_DIR / "docs" / "results" / "scan-directory.mdx")
    start = text.find("<!-- manifest fields start -->\n")
    end = text.find("<!-- manifest fields end -->")
    assert start != -1 and end != -1, "the scan-directory page must carry the table markers"
    region = text[start + len("<!-- manifest fields start -->\n") : end]
    assert region == "\n" + manifest_fields_markdown() + "\n", (
        "the manifest field tables drifted from the schema; regenerate them from "
        "depscan.lib.scan_directory.manifest_fields_markdown"
    )


#: A ``depscan`` command up to the end of its line or the next shell operator.
_COMMAND_RE = re.compile(r"(?<![\w./-])depscan[ \t]+([^\n|;&<>`)]*(?:<[^\n>]*>[^\n|;&<>`)]*)*)")
_INLINE_CODE_RE = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")


def _code_spans(text: str):
    """Every fenced block, its continued lines joined, and every inline code span."""
    fenced: list = []
    prose: list = []
    block = None
    for line in text.split("\n"):
        if line.lstrip().startswith("```"):
            if block is None:
                block = []
            else:
                fenced.append("\n".join(block).replace("\\\n", " "))
                block = None
            continue
        (prose if block is None else block).append(line)
    yield from fenced
    yield from _INLINE_CODE_RE.findall("\n".join(prose))


def _subcommands(parser) -> dict:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action.choices
    return {}


def _unknown_flags(arguments: str) -> list:
    """The ``--flags`` of one command line that its verb's parser rejects."""
    try:
        tokens = shlex.split(arguments, comments=True)
    except ValueError:
        tokens = arguments.split()
    if not tokens or tokens[0] not in VERBS:
        return []
    parser = _subcommands(build_parser())[tokens[0]]
    known = set(parser._option_string_actions)
    rest = tokens[1:]
    while rest and rest[0] in _subcommands(parser):
        parser = _subcommands(parser)[rest.pop(0)]
        known |= set(parser._option_string_actions)
    if tokens[0] == "mcp" and "--method" in rest:
        # An MCP inspector command line: what follows the server is its own.
        rest = rest[: rest.index("--method")]
    unknown = []
    previous = ""
    for token in rest:
        flag = token.split("=", 1)[0]
        # The value of --cdxgen-args is itself a cdxgen command line.
        is_value = " " in token or previous == "--cdxgen-args"
        if token.startswith("--") and len(token) > 2 and not is_value and flag not in known:
            unknown.append(flag)
        previous = token
    return unknown


@pytest.mark.parametrize(
    "command",
    ["query --exposure likely", "vdb download --nope", "scan . --no-such-option=1"],
)
def test_unknown_flags_are_detected(command):
    assert _unknown_flags(command), command


def test_documented_flags_exist_on_their_verb():
    """Every option a page shows after ``depscan <verb>`` is one the parser takes."""
    checked = 0
    wrong = []
    for path in [README, *sorted(DOCS_DIR.rglob("*.md*"))]:
        if "node_modules" in path.parts:
            continue
        for span in _code_spans(path.read_text(encoding="utf-8")):
            for match in _COMMAND_RE.finditer(span):
                arguments = match.group(1)
                checked += "--" in arguments
                wrong.extend(
                    f"{path.relative_to(REPO_ROOT).as_posix()}: depscan {arguments.strip()}: {flag}"
                    for flag in _unknown_flags(arguments)
                )
    assert checked > 50, "the sweep found too few commands to mean anything"
    assert not wrong, "\n".join(wrong)


def test_migration_guide_lists_every_verb():
    text = MIGRATION_PAGE.read_text(encoding="utf-8")
    sentence = next(line for line in text.split("\n") if "commands start with a verb" in line)
    assert set(re.findall(r"`depscan ([a-z]+)`", sentence)) == set(VERBS)
