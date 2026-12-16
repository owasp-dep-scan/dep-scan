"""The ``depscan crypto`` verb: the post-quantum migration view of a
saved scan.

``depscan crypto [scan-dir]`` lays a scan out under the advisory's six
actions in cdxgen's ids and titles, ranked by function, exposure, data
lifetime from the project's ``[crypto]`` table, and deadline, each item
with the next step the toolchain states and the handle for
``depscan why``. It reads the saved scan only; it runs no producer.

``--action`` shows one action; ``--policy`` selects the profile the
ranking and deadlines follow; ``--since`` is accepted and states that
the comparison is not available until the progress view; ``--export``
writes the inventory, one row per algorithm use, as CSV or JSON with
cdxgen's ``cbomCsv`` column names first and dep-scan's after them.

Exit codes: 0 the view was built (a scan with no crypto assets, or one
whose crypto analysis did not run, still builds its view and says so in
the not-assessed rows), 1 the scan directory could not be read, 2 the
command line is wrong.
"""

import argparse
import os
import sys

from analysis_lib.findings.crypto_actions import ACTION_IDS

from depscan import api
from depscan.commands.output import (
    EXIT_FAILURE,
    EXIT_SUCCESS,
    EXIT_USAGE,
    json_path,
    print_error_document,
    print_json_document,
)
from depscan.lib import crypto_view

DEFAULT_SCAN_DIR_NAME = "reports"


def default_scan_dir() -> str:
    """The scan directory the verb reads when none is named:
    DEPSCAN_REPORTS_DIR, else ``reports`` below the working directory,
    as ``depscan why`` chooses it."""
    return os.getenv("DEPSCAN_REPORTS_DIR") or os.path.join(os.getcwd(), DEFAULT_SCAN_DIR_NAME)


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "crypto",
        help="Show the post-quantum migration view of a saved scan.",
        description=(
            "Lay a saved scan out under the six post-quantum migration actions: "
            "inventory, TLS, certificate authorities, re-issuing and re-signing, "
            "software updates, and what cannot be upgraded. Each item shows its "
            "function, reach, IR 8547 class and CNSA status, its readiness facts, "
            "and the next step the toolchain states. Facts a producer did not "
            "assess are listed as not assessed, never as empty."
        ),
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
        choices=("text", "json"),
        default="text",
        help="text for people, json for scripts: the view document, which validates "
        "against the published depscan-crypto schema (default: text)",
    )
    parser.add_argument(
        "--action",
        choices=ACTION_IDS,
        default=None,
        help="Show only this migration action: inventory, tls, ca, resign, update or triage.",
    )
    parser.add_argument(
        "--policy",
        choices=crypto_view.POLICIES,
        default=crypto_view.DEFAULT_POLICY,
        help="The policy profile the view is built under and its JSON and export "
        "carry (default: nist-ir-8547). The findings are those the scan's own "
        "cbom-pqc run produced for its policy.",
    )
    parser.add_argument(
        "--since",
        default=None,
        metavar="BASELINE",
        help="Compare against a baseline scan. Accepted now; the comparison is "
        "stated as not available until the progress view.",
    )
    parser.add_argument(
        "--export",
        choices=("csv", "json"),
        default=None,
        help="Write the inventory export instead of the view: one row per algorithm "
        "use, as CSV or JSON. cdxgen's cbomCsv columns come first, dep-scan's after.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=10,
        help="How many items each action table shows in text form (default 10). "
        "The full count is always shown beside a table.",
    )
    parser.add_argument(
        "--out",
        "-o",
        dest="out",
        default=None,
        help="With --export, the file the export is written to instead of stdout.",
    )


def _one_action(document: dict, action_id: str) -> dict:
    """The view restricted to one action: that action's entry with its
    items and dependencies, and the assets and dependency readiness rows
    under it. ``--policy`` and ``--since`` still apply, and the findings
    and not-assessed rows ride unchanged."""
    narrowed = dict(document)
    narrowed["actions"] = [
        action for action in document.get("actions") or [] if action.get("id") == action_id
    ]
    narrowed["assets"] = [
        row for row in document.get("assets") or [] if action_id in (row.get("actions") or [])
    ]
    narrowed["dependencies"] = [
        row
        for row in document.get("dependencies") or []
        if action_id in (row.get("actions") or [])
    ]
    return narrowed


def _write_out(path: str, content: str) -> None:
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(content)


def run(args: argparse.Namespace) -> int:
    json_output = args.format == "json" and args.export != "csv"
    if args.limit is not None and args.limit < 1:
        message = "--limit is at least 1; each table keeps its full count beside it"
        if json_output:
            print_error_document(EXIT_USAGE, "crypto", message)
        else:
            print(f"depscan crypto: {message}", file=sys.stderr)
        return EXIT_USAGE
    if getattr(args, "export", None) == "csv" and args.format == "json":
        message = "--export csv writes CSV on stdout and cannot be combined with --format json"
        print_error_document(EXIT_USAGE, "crypto", message)
        return EXIT_USAGE
    scan_dir = args.scan_dir or default_scan_dir()
    try:
        result = api.load_scan(scan_dir)
    except api.ScanError as exc:
        message = str(exc)
        if json_output:
            print_error_document(EXIT_FAILURE, "crypto", message)
        else:
            print(f"depscan crypto: {message}", file=sys.stderr)
        return EXIT_FAILURE
    try:
        document = crypto_view.view_for_result(result, policy=args.policy, since=args.since)
    except Exception as exc:  # noqa: BLE001 - one failure becomes the verb's failure
        message = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        if json_output:
            print_error_document(EXIT_FAILURE, "crypto", message)
        else:
            print(f"depscan crypto: {message}", file=sys.stderr)
        return EXIT_FAILURE
    if args.action:
        document = _one_action(document, args.action)
    if args.export == "csv":
        content = crypto_view.export_csv(document)
        if args.out:
            _write_out(str(args.out), content)
        else:
            sys.stdout.write(content)
        return EXIT_SUCCESS
    if args.export == "json":
        exported = crypto_view.export_document(document)
        if args.out:
            import json

            _write_out(str(args.out), json.dumps(exported, indent=2) + "\n")
        else:
            print_json_document(exported)
        return EXIT_SUCCESS
    if json_output:
        document = dict(document)
        document.setdefault("scanDir", json_path(result.reports_dir))
        if args.out:
            import json

            _write_out(str(args.out), json.dumps(document, indent=2) + "\n")
        else:
            print_json_document(document)
        return EXIT_SUCCESS
    from depscan.lib.logger import console

    if args.action:
        item = next((a for a in document.get("actions") or [] if a.get("id") == args.action), None)
        narrowed = dict(document)
        narrowed["actions"] = [item] if item else []
        crypto_view.print_tables(narrowed, console)
    else:
        crypto_view.print_tables(document, console)
    return EXIT_SUCCESS
