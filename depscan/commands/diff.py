"""The ``depscan diff`` verb: compare two saved scans by finding fingerprint.

``depscan diff <old> <new>`` takes two scan directories, or two
``depscan.findings.json`` files, and lists what is new, what is fixed (with the
reason when the scans show one), what changed (each changed field with both
values) and how many findings are unchanged. For two workspace scans it also
says which units were added, removed, moved to another commit or became dirty,
and groups the findings by unit; a finding that is gone because its unit was
not scanned is not called fixed. Two scans that looked at different things (a
database of another flavor or build, other analyzers, other units) are said to
before anything else, because a finding can appear or disappear for those
reasons alone.

The document is built once by :meth:`depscan.api.ScanDiff.document`; ``text``
and ``markdown`` are renderings of it and ``json`` is the document itself,
which validates against the published ``depscan-diff`` schema. ``--narrate``
adds a short plain-language summary built from templates over the document,
never from a language model, so the same two scans always give the same text.

A diff reviews; it does not gate. Gating stays with the decisions file and
``--fail-on``.

Exit codes: 0 the diff ran, whatever it found; 1 an input could not be read as
a scan directory or a findings file; 2 the command line is wrong.
"""

import argparse
import sys

from depscan import api
from depscan.commands.output import (
    EXIT_FAILURE,
    EXIT_SUCCESS,
    EXIT_USAGE,
    print_error_document,
    print_json_document,
)
from depscan.lib import rich_views, scan_diff_render

#: How many findings each list carries unless ``--limit`` says otherwise.
DEFAULT_LIMIT = 50


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "diff",
        help="Compare two saved scans: what is new, fixed and changed.",
        description=(
            "Compare two saved scans by finding fingerprint (the dsf1 id baselines and "
            "decisions use): the findings that are new, the ones that are fixed with the "
            "reason when the scans show one, the ones whose grade, severity, reach, "
            "exposure, triage state or gate result changed, and a count of the rest. The "
            "crypto inventory of the two scans is compared on the asset identity and the "
            "place: uses added and removed, hybrid groups added or removed, classical "
            "key exchanges, re-issued keys and certificates. Two "
            "scans that looked at different things (database, analyzers, units) are "
            "named first. The exit code is 0 whatever the diff finds; use a decisions file "
            "or --fail-on to gate."
        ),
    )
    parser.add_argument(
        "old",
        help="The earlier scan: a scan directory or a depscan.findings.json file.",
    )
    parser.add_argument(
        "new",
        help="The later scan: a scan directory or a depscan.findings.json file.",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="List the unchanged findings too; they are counted either way.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_LIMIT,
        help=f"At most this many findings in each list (default {DEFAULT_LIMIT}; 0 lists every "
        "finding). The full count is always shown beside a list.",
    )
    parser.add_argument(
        "--narrate",
        action="store_true",
        help="Start with a short plain-language summary, built from templates so the same two "
        "scans always give the same text.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "markdown", "json"),
        default="text",
        help="text for people, markdown for a pull request comment, json for scripts "
        "(default: text)",
    )


def run(args: argparse.Namespace) -> int:
    json_output = args.format == "json"
    if args.limit < 0:
        message = "depscan diff: --limit is zero or more; 0 lists every finding"
        if json_output:
            print_error_document(EXIT_USAGE, "diff", message)
        else:
            print(message, file=sys.stderr)
        return EXIT_USAGE
    try:
        diff = api.diff(args.old, args.new)
        document = diff.document(
            limit=args.limit or None, include_unchanged=args.all, narrate=args.narrate
        )
    except api.ScanError as exc:
        message = str(exc)
        if json_output:
            print_error_document(EXIT_FAILURE, "diff", message)
        else:
            print(f"depscan diff: {message}", file=sys.stderr)
        return EXIT_FAILURE
    if json_output:
        print_json_document(document)
    elif args.format == "markdown":
        sys.stdout.write(scan_diff_render.render_markdown(document))
    elif rich_views.enabled():
        rich_views.print_sections("depscan diff", scan_diff_render.sections(document))
    else:
        sys.stdout.write(scan_diff_render.render_text(document))
    return EXIT_SUCCESS
