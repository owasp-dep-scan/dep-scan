"""Runs every command block the documentation marks runnable.

A fenced block tagged `` ```bash runnable `` holds commands that must work
on any machine with dep-scan installed and no network, no vulnerability
database and no scanned project at hand. This test runs each of them from
the repository root and fails when one stops exiting 0, so a page can
never show a command the tool no longer accepts. Blocks that need a
database, a toolchain or a target stay plain `` ```bash `` blocks: the
lessons workflow runs those against their pinned inputs instead.
"""

import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = REPO_ROOT / "documentation"

#: The fenced-block tag that opts a block into being executed here.
RUNNABLE_TAG = "runnable"

RUNNABLE_BLOCK_RE = re.compile(
    r"^```bash runnable\s*\n(.*?)^```\s*$", re.MULTILINE | re.DOTALL
)

#: One command may run for this long; the doctor probes every tool it
#: knows under a ten-second timeout each, so it needs headroom.
COMMAND_TIMEOUT_SEC = 300


def runnable_blocks():
    """``(path, line, body)`` of every runnable block under the docs."""
    for path in sorted(DOCS_DIR.rglob("*.mdx")):
        text = path.read_text(encoding="utf-8")
        for match in RUNNABLE_BLOCK_RE.finditer(text):
            line = text[: match.start()].count("\n") + 2
            yield path, line, match.group(1)


def commands_of(body: str):
    """``(line_number, tokens)`` per command, continuations joined.

    A trailing comment introduced by unquoted whitespace and ``#`` is
    dropped, the way the shell drops it.
    """
    commands = []
    line_number = None
    tokens: list = []
    for offset, raw in enumerate(body.split("\n")):
        stripped = raw.strip()
        if not tokens and (not stripped or stripped.startswith("#")):
            continue
        comment = re.search(r"\s#", raw)
        effective = raw[: comment.start()] if comment else raw
        if not tokens:
            line_number = offset + 1
        tokens.extend(shlex.split(effective.removesuffix("\\")))
        if not raw.rstrip().endswith("\\"):
            if tokens:
                commands.append((line_number, tokens))
            tokens = []
    if tokens:
        commands.append((line_number, tokens))
    return commands


def test_runnable_blocks_exist():
    """The convention is in use; a number above zero, from real pages."""
    blocks = list(runnable_blocks())
    assert blocks, "no ```bash runnable block exists under documentation/"
    pages = {path.name for path, _, _ in blocks}
    assert len(pages) >= 3, (
        f"runnable blocks live only on {sorted(pages)}; the doctor, schema, "
        "agents and configuration pages should keep theirs"
    )


@pytest.mark.parametrize(
    "path,line,body",
    [
        (path, line, body)
        for path, line, body in runnable_blocks()
    ],
    ids=lambda value: (
        f"{value.name}:{value}"
        if isinstance(value, Path)
        else (f"line-{value}" if isinstance(value, int) else "")
    ),
)
def test_runnable_command_block(path, line, body, tmp_path):
    """Every command in a runnable block exits 0 from the repository root."""
    env = dict(os.environ)
    scripts = str(Path(sys.executable).parent)
    env["PATH"] = os.pathsep.join([scripts, env.get("PATH", "")])
    # A runnable block must not touch the user's own configuration, and
    # must not find a database some machine happens to hold: neither is
    # part of the contract the page states.
    env["XDG_CONFIG_HOME"] = str(tmp_path)
    env["APPDATA"] = str(tmp_path)
    env["DEPSCAN_CONFIG"] = str(tmp_path / "absent-depscan.toml")
    for command_line, tokens in commands_of(body):
        result = subprocess.run(
            tokens,
            cwd=REPO_ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            timeout=COMMAND_TIMEOUT_SEC,
        )
        assert result.returncode == 0, (
            f"{path.relative_to(REPO_ROOT)}:{line + command_line - 1}: "
            f"{' '.join(tokens)} exited {result.returncode}\n{result.stderr[-2000:]}"
        )
