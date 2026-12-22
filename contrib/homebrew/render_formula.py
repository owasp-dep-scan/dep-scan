#!/usr/bin/env python3
"""Render the Homebrew formula of a dep-scan release from the template.

The sha256 of each binary is read from the ``<asset>.sha256`` files of the
release. With ``--current`` naming the formula the tap has now, the tool
refuses to go back to an older version.

Usage:
    python3 contrib/homebrew/render_formula.py --tag v7.0.0 \\
        --assets-dir assets --current tap/Formula/dep-scan.rb --output dep-scan.rb
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

TEMPLATE = Path(__file__).resolve().parent / "dep-scan.rb"

#: The binaries the formula installs, with the placeholder of each sha256.
ASSETS = {
    "depscan-darwin-arm64": "__SHA256_DARWIN_ARM64__",
    "depscan-linux-arm64": "__SHA256_LINUX_ARM64__",
    "depscan-linux-amd64": "__SHA256_LINUX_AMD64__",
}

#: Exit code for a formula that would move the tap to an older version.
EXIT_OLDER = 3

FINAL_TAG_RE = re.compile(r"v(\d+)\.(\d+)\.(\d+)")
FORMULA_VERSION_RE = re.compile(r'^\s*version "(\d+)\.(\d+)\.(\d+)"\s*$', re.MULTILINE)


def final_version(tag: str) -> tuple[int, int, int]:
    match = FINAL_TAG_RE.fullmatch(tag)
    if not match:
        raise SystemExit(f"{tag!r} is not a final release tag (vX.Y.Z)")
    major, minor, patch = (int(part) for part in match.groups())
    return major, minor, patch


def sha256_of(path: Path, asset: str) -> str:
    fields = path.read_text(encoding="utf-8").split()
    if len(fields) != 2 or fields[1].lstrip("*") != asset:
        raise SystemExit(f"{path.name} is not the sha256 line of {asset}")
    if not re.fullmatch(r"[0-9a-f]{64}", fields[0]):
        raise SystemExit(f"{path.name} holds no sha256")
    return fields[0]


def render(tag: str, assets_dir: Path, template: str) -> str:
    final_version(tag)
    text = template.replace("__DEPSCAN_VERSION__", tag.removeprefix("v"))
    for asset, placeholder in ASSETS.items():
        if placeholder not in template:
            raise SystemExit(f"the template has no {placeholder}")
        text = text.replace(placeholder, sha256_of(assets_dir / f"{asset}.sha256", asset))
    left = re.search(r"__[A-Z0-9_]+__", text)
    if left:
        raise SystemExit(f"the formula still holds the placeholder {left.group(0)}")
    return text


def is_older(tag: str, current_formula: str) -> str | None:
    """The version of ``current_formula`` when it is newer than ``tag``."""
    match = FORMULA_VERSION_RE.search(current_formula)
    if not match:
        raise SystemExit("the formula in the tap has no version line to compare with")
    current = tuple(int(part) for part in match.groups())
    if final_version(tag) < current:
        return ".".join(match.groups())
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--tag", required=True)
    parser.add_argument("--assets-dir", required=True, type=Path)
    parser.add_argument("--current", type=Path, help="The formula the tap has now")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)

    text = render(args.tag, args.assets_dir, TEMPLATE.read_text(encoding="utf-8"))
    if args.current and args.current.is_file():
        newer = is_older(args.tag, args.current.read_text(encoding="utf-8"))
        if newer:
            print(f"The tap is at {newer}, which is newer than {args.tag}.")
            return EXIT_OLDER
    args.output.write_text(text, encoding="utf-8", newline="\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
