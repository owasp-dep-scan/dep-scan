#!/usr/bin/env python3
"""gen_decisions_schema.py: write the decisions schema's generated parts
from the analyzer registry.

The ``require.capability`` property of
``depscan-decisions.schema.json`` lists the checks a ``[[require]]`` entry
may name and says which checks dep-scan does not assess yet. Both come from
the analyzer registry (:mod:`analysis_lib.analyzers`):
:func:`analysis_lib.analyzers.decisions_schema_text` rewrites that one
property in the checked-in file and leaves every other byte as it is, so a
second run changes nothing.

Usage:
    python -m contrib.gen_decisions_schema           # write the file
    python -m contrib.gen_decisions_schema --check   # exit 1 when the file differs

Exit codes:
    0: the file written, or up to date with --check
    1: --check found the file differs from the generated output
    2: internal error
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

for _src in ("analysis-lib", "xbom-lib"):
    _path = str(REPO_ROOT / "packages" / _src / "src")
    if _path not in sys.path:
        sys.path.insert(0, _path)

from analysis_lib import analyzers  # noqa: E402

#: The schema file, relative to the repository root.
SCHEMA_FILE = Path(
    "packages",
    "analysis-lib",
    "src",
    "analysis_lib",
    "findings",
    "schemas",
    "depscan-decisions.schema.json",
)


def render(current: str) -> str:
    """The schema text with the enum and description the shipped registry
    generates."""
    return analyzers.decisions_schema_text(current, analyzers.REGISTRY)


def run(argv: list[str]) -> int:
    path = REPO_ROOT / SCHEMA_FILE
    # Read and write bytes as text without newline translation, so the
    # comparison sees the file exactly as git stores it on every platform.
    with open(path, encoding="utf-8", newline="") as fp:
        current = fp.read()
    generated = render(current)
    if "--check" in argv:
        if generated != current:
            print(
                f"{SCHEMA_FILE.as_posix()} differs from the analyzer registry; run "
                "`python -m contrib.gen_decisions_schema`",
                file=sys.stderr,
            )
            return 1
        print("The decisions schema is up to date.")
        return 0
    if generated == current:
        print("The decisions schema is already up to date.")
        return 0
    with open(path, "w", encoding="utf-8", newline="") as fp:
        fp.write(generated)
    print(f"wrote {SCHEMA_FILE.as_posix()}")
    return 0


def main() -> int:
    try:
        return run(sys.argv[1:])
    except Exception as err:  # noqa: BLE001 - the CLI reports and exits 2
        print(err, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
