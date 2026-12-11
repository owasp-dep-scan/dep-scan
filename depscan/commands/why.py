"""The ``depscan why`` verb: explain one subject of a saved scan.

``depscan why <subject> [scan-dir]`` answers "why this grade", "why is this
package here", "what uses this file" and "what is this project made of" from a
scan directory alone. The subject is anything :func:`depscan.api.resolve`
accepts: a finding id, an advisory id, a purl, a package name, a handle, a
unit, a project, a file path. A subject that fits more than one thing prints
the candidates and exits 2, so a script never acts on a guess, and so does one
that fits nothing.

The document is built once by :func:`depscan.api.why`; ``text`` and
``markdown`` are renderings of it and ``json`` is the document itself, which
validates against the published ``depscan-why`` schema.

Exit codes: 0 the subject was explained, 1 the scan directory could not be
read, 2 the subject fits several things or none, or the command line is wrong.
"""

import argparse
import os
import sys

from analysis_lib.findings import handles
from depscan import api
from depscan.commands.output import (
    EXIT_FAILURE,
    EXIT_SUCCESS,
    EXIT_USAGE,
    print_error_document,
    print_json_document,
)
from depscan.lib import rich_views, why_render

#: The directory a scan writes to when none is named, as ``depscan scan``
#: chooses it.
DEFAULT_SCAN_DIR_NAME = "reports"


def default_scan_dir() -> str:
    """The scan directory a command without one reads: DEPSCAN_REPORTS_DIR,
    else ``reports`` below the working directory."""
    return os.getenv("DEPSCAN_REPORTS_DIR") or os.path.join(os.getcwd(), DEFAULT_SCAN_DIR_NAME)


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "why",
        help="Explain one finding, component, asset, file, project or unit of a saved scan.",
        description=(
            "Explain one subject of a saved scan from the scan directory alone: why a "
            "finding has its grade, why a package is in the scan and where it is used, "
            "what a file uses, or what a project or a unit is made of. Every claim "
            "cites a record id; a fact the scan could not establish is stated as not "
            "assessed with the reason."
        ),
    )
    parser.add_argument(
        "subject",
        help="A finding id (dsf1:...), an advisory id or alias, a purl, a package name, a "
        "handle (cmp-..., sc-..., unit:..., project:..., file:..., ev-...), a unit or "
        "project name, or a file path. More than one match prints the candidates and "
        "exits 2.",
    )
    parser.add_argument(
        "scan_dir",
        nargs="?",
        default=None,
        help="The scan directory a depscan scan wrote (default: DEPSCAN_REPORTS_DIR, else "
        "./reports).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "markdown", "json"),
        default="text",
        help="text for people, markdown for a pull request comment, json for scripts "
        "(default: text)",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="How many items each list carries (default 10, at most 50). The full count "
        "is always shown beside a list.",
    )
    parser.add_argument(
        "--component",
        default=None,
        metavar="HANDLE",
        help="A component handle (cmp-...) that chooses among findings which share an id: one "
        "advisory on two versions of a package is two findings with one fingerprint.",
    )


def _render(document, fmt: str) -> str:
    if fmt == "markdown":
        return why_render.render_markdown(document)
    return why_render.render_text(document)


def run(args: argparse.Namespace) -> int:
    json_output = args.format == "json"
    if args.component is not None and handles.handle_kind(args.component) != "component":
        message = (
            f"--component must be a cmp- handle with at least {handles.HANDLE_DIGEST_LENGTH} "
            f"hex digits, not {args.component!r}"
        )
        if json_output:
            print_error_document(EXIT_USAGE, "why", message)
        else:
            print(f"depscan why: {message}", file=sys.stderr)
        return EXIT_USAGE
    if args.limit is not None and not 1 <= args.limit <= 50:
        message = "--limit is from 1 to 50; each list keeps its full count beside it"
        if json_output:
            print_error_document(EXIT_USAGE, "why", message)
        else:
            print(f"depscan why: {message}", file=sys.stderr)
        return EXIT_USAGE
    scan_dir = args.scan_dir or default_scan_dir()
    try:
        result = api.load_scan(scan_dir)
    except api.ScanError as exc:
        message = str(exc)
        if json_output:
            print_error_document(EXIT_FAILURE, "why", message)
        else:
            print(f"depscan why: {message}", file=sys.stderr)
        return EXIT_FAILURE
    try:
        document = api.why(result, args.subject, limit=args.limit, component=args.component)
    except Exception as exc:  # noqa: BLE001 - one failure becomes the verb's failure
        message = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        if json_output:
            print_error_document(EXIT_FAILURE, "why", message)
        else:
            print(f"depscan why: {message}", file=sys.stderr)
        return EXIT_FAILURE
    unresolved = document["kind"] in ("candidates", "no-match")
    if json_output:
        if unresolved:
            print_error_document(EXIT_USAGE, "why", document["reason"], details=document)
            return EXIT_USAGE
        print_json_document(document)
        return EXIT_SUCCESS
    if args.format == "text" and rich_views.enabled():
        rich_views.print_sections(f"scan {document.get('scan')}", why_render.sections(document))
    else:
        sys.stdout.write(_render(document, args.format))
    if unresolved:
        print(f"depscan why: {document['reason']}", file=sys.stderr)
        return EXIT_USAGE
    return EXIT_SUCCESS
