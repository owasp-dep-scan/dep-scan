"""The ``depscan crypto`` verb: the post-quantum migration view of a
saved scan.

``depscan crypto [scan-dir]`` lays a scan out under the advisory's six
actions in cdxgen's ids and titles, ranked by function, exposure, data
lifetime from the project's ``[crypto]`` table, and deadline, each item
with the next step the toolchain states and the handle for
``depscan why``. It reads the saved scan only; it runs no producer.

``--action`` shows one action; ``--policy`` selects the profile the
ranking and deadlines follow; ``--since`` compares against a baseline
scan directory and shows how each action moved; ``--export`` writes the
inventory, one row per algorithm use, as CSV or JSON with cdxgen's
``cbomCsv`` column names first and dep-scan's after them; ``--plan``
writes the migration plan instead of the view: ordered steps in six
kinds, ranked as the guidance ranks them, each naming the cdxgen fact it
rests on and the findings it closes, with the conflicts flagged. The plan
is built from one scan under one policy; ``--since``, ``--action``,
``--export`` and several scan directories are refused with it, because
none of them describes a single plan. dep-scan never edits files; a
person or an agent with consent applies the plan and re-scans.

Exit codes: 0 the view was built (a scan with no crypto assets, or one
whose crypto analysis did not run, still builds its view and says so in
the not-assessed rows), 1 the scan directory could not be read, 2 the
command line is wrong.
"""

import argparse
import os
import sys
from typing import List, Optional

from analysis_lib.findings.crypto_actions import ACTION_IDS
from rich.console import Console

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


class SinceError(Exception):
    """The baseline a ``--since`` comparison names cannot be read; the
    message says why."""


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
        nargs="*",
        default=None,
        help="The scan directory a depscan scan wrote, or several: one view per "
        "project, rolled up per action, owner, oldest open item and next "
        "deadline, with counts kept per project and never summed across them. "
        "A directory that holds scan directories instead of a scan is read as "
        "their workspace. The default is DEPSCAN_REPORTS_DIR, else ./reports.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="text for people, json for scripts: the view document, which validates "
        "against the published depscan-crypto schema, markdown with --plan for a "
        "ticket (default: text)",
    )
    parser.add_argument(
        "--plan",
        action="store_true",
        default=False,
        help="Write the migration plan instead of the view: ordered steps in six "
        "kinds, ranked as the guidance ranks them, each naming the cdxgen fact it "
        "rests on and the findings it closes, with the conflicts flagged. The plan "
        "reads one scan directory, follows --policy, and is refused with --since, "
        "--action, --export and several directories. dep-scan never edits files; a "
        "person or an agent with consent applies the plan.",
    )
    parser.add_argument(
        "--action",
        choices=ACTION_IDS,
        default=None,
        help="Show only this migration action: inventory, tls, ca, resign, update, triage or unassessed.",
    )
    parser.add_argument(
        "--policy",
        choices=crypto_view.POLICIES,
        default=crypto_view.DEFAULT_POLICY,
        help="The policy profile the view is built under (default: nist-ir-8547). It "
        "selects which assets the migration actions list: nist-ir-8547 by IR 8547 class "
        "(an asset whose class is post-quantum or hybrid is not listed), cnsa-2.0 by "
        "CNSA status (an asset already CNSA 2.0 is not listed). Assets the policy does "
        "not select stay in the inventory, and the view states how many. cnsa-2.0 also "
        "ranks assets outside CNSA 2.0 first and nist-ir-8547 ranks by the IR 8547 "
        "deadline.",
    )
    parser.add_argument(
        "--since",
        default=None,
        metavar="BASELINE",
        help="Compare against a baseline scan directory: each of the actions "
        "shows what was added and what was removed since it, matched on the "
        "asset identity and the place, never on a bom-ref. A baseline that "
        "cannot be read is an error, never a clean no-change.",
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
        help="How many rows each console table shows (default 10): the action tables "
        "of the view, the project and owner tables of a roll-up, or the steps of "
        "--plan. The JSON, Markdown and export renderings are never cut, and the "
        "console says how many rows it left out.",
    )
    parser.add_argument(
        "--out",
        "-o",
        dest="out",
        default=None,
        help="The file the output is written to instead of stdout: the export, the "
        "plan (any of its formats), the view or the roll-up.",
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


def _error(message: str, json_output: bool, code: int = EXIT_FAILURE) -> int:
    if json_output:
        print_error_document(code, "crypto", message)
    else:
        print(f"depscan crypto: {message}", file=sys.stderr)
    return code


def _run_plan(
    document: dict, args: argparse.Namespace, json_output: bool, scan_dir: Optional[str] = None
) -> int:
    """Build the plan once from the view document and render it the way
    the command line asked: JSON against the published schema, Markdown
    for a ticket, or the console tables. ``--out`` names the file any of
    them is written to instead of stdout."""
    from analysis_lib.findings import schemas

    from depscan.lib import crypto_plan

    plan = crypto_plan.build_plan(document)
    if scan_dir:
        plan["scanDir"] = scan_dir
    try:
        schemas.validate("depscan-crypto-plan", plan)
    except ValueError as exc:
        return _error(f"the plan this scan produced fails its own schema: {exc}", json_output)
    try:
        if args.format == "markdown":
            content = crypto_plan.plan_markdown(plan)
            if args.out:
                _write_out(str(args.out), content)
            else:
                sys.stdout.write(content)
            return EXIT_SUCCESS
        if json_output:
            if args.out:
                import json

                _write_out(str(args.out), json.dumps(plan, indent=2) + "\n")
            else:
                print_json_document(plan)
            return EXIT_SUCCESS
    except OSError as exc:
        return _error(f"the output file could not be written: {exc}", json_output)
    from depscan.lib.logger import console

    if args.out:
        import io

        buffer = io.StringIO()
        target = Console(file=buffer, width=160, color_system=None)
        crypto_plan.print_plan(plan, target, limit=args.limit)
        try:
            _write_out(str(args.out), buffer.getvalue())
        except OSError as exc:
            return _error(f"the output file could not be written: {exc}", False)
    else:
        crypto_plan.print_plan(plan, console, limit=args.limit)
    return EXIT_SUCCESS


def _scan_dirs(args: argparse.Namespace) -> List[str]:
    """The scan directories the verb reads: the ones named, the default
    when none is, and the scans inside a workspace directory when the one
    named holds scan directories instead of a scan of its own."""
    named = args.scan_dir or [default_scan_dir()]
    if len(named) > 1 or not os.path.isdir(named[0]):
        return [str(path) for path in named]
    base = named[0]
    if os.path.isfile(os.path.join(base, "depscan.manifest.json")):
        return [base]
    found = []
    for entry in sorted(os.listdir(base)):
        if os.path.isfile(os.path.join(base, entry, "depscan.manifest.json")):
            found.append(os.path.join(base, entry))
    return found or [base]


def _rolls_up(args: argparse.Namespace, dirs: List[str]) -> bool:
    """Whether the verb answers with the roll-up: several scan directories,
    or one directory that holds scan directories instead of being one, even
    when it holds a single scan, so the shape of the answer does not depend
    on how many scans a workspace happens to hold."""
    if len(dirs) > 1:
        return True
    named = args.scan_dir or [default_scan_dir()]
    return len(named) == 1 and os.path.isdir(named[0]) and str(named[0]) != dirs[0]


def _roll_up_cause(args: argparse.Namespace, dirs: List[str]) -> str:
    """Why the verb is rolling up, in the words of what was given: several
    scan directories, or one workspace directory and how many scans it holds."""
    named = args.scan_dir or [default_scan_dir()]
    count = len(dirs)
    if len(named) > 1:
        return f"{len(named)} scan directories were given"
    scans = f"{count} scan director{'y' if count == 1 else 'ies'}"
    return f"{named[0]} is a workspace directory that holds {scans}"


def _apply_since(document: dict, baseline_dir: str, args: argparse.Namespace) -> dict:
    """Fill the view document's ``since`` object with the change since a
    baseline: per action, what was added and removed, matched on the
    asset identity and the place. The baseline's decisions apply first,
    the way the view's own do."""
    from depscan.lib import crypto_diff

    try:
        baseline = api.load_scan(baseline_dir)
    except api.ScanError as exc:
        raise SinceError(f"the baseline cannot be read: {exc}") from exc
    from depscan.lib.logger import LOG

    for warning in crypto_view.apply_current_decisions(baseline):
        LOG.warning("depscan crypto: %s", warning)
    baseline_view = crypto_view.view_for_result(baseline, policy=args.policy)
    section = crypto_diff.compare_sides(
        crypto_diff.side_view(baseline_view, "baseline"),
        crypto_diff.side_view(document, "current"),
        labels=("baseline", "current"),
    )
    assessed = section["assessed"]
    reasons = section["notAssessed"]
    actions = {action_id: {"added": 0, "removed": 0} for action_id in ACTION_IDS}
    for use in section["added"]["uses"]:
        for action in use.get("actions") or ["inventory"]:
            if action in actions:
                actions[action]["added"] += 1
    for use in section["removed"]["uses"]:
        for action in use.get("actions") or ["inventory"]:
            if action in actions:
                actions[action]["removed"] += 1
    since = {
        "baseline": str(baseline_dir),
        "available": bool(assessed["old"] and assessed["new"]),
        "assessed": {"baseline": assessed["old"], "current": assessed["new"]},
        "matched": section["matched"],
        "actions": actions,
        "movements": section["movements"],
        "added": section["added"],
        "removed": section["removed"],
        "changed": section["changed"],
        "reIssued": section["reIssued"],
        "notAssessed": reasons,
        "baselineProject": baseline_view.get("project"),
    }
    if not since["available"]:
        since["reason"] = "; ".join(row["reason"] for row in reasons)
    return since


def _run_rollup(dirs: List[str], args: argparse.Namespace, json_output: bool) -> int:
    """The roll-up over several scan directories: one view per project
    from its own scan, then one document that lays them beside each
    other, counts per project and never summed across them."""
    from analysis_lib.findings import schemas

    from depscan.lib import crypto_rollup

    entries = []
    for scan_dir in dirs:
        try:
            result = api.load_scan(scan_dir)
        except api.ScanError as exc:
            return _error(f"{scan_dir} cannot be read as a scan directory: {exc}", json_output)
        from depscan.lib.logger import LOG

        for warning in crypto_view.apply_current_decisions(result):
            LOG.warning("depscan crypto: %s", warning)
        try:
            view_document = crypto_view.view_for_result(result, policy=args.policy)
        except Exception as exc:  # noqa: BLE001 - one failure becomes the verb's failure
            message = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
            return _error(f"{scan_dir}: {message}", json_output)
        entries.append({"scanDir": json_path(result.reports_dir), "view": view_document})
    document = crypto_rollup.rollup(entries)
    document["policy"] = args.policy
    try:
        schemas.validate("depscan-crypto-rollup", document)
    except ValueError as exc:
        return _error(
            f"the roll-up this scan set produced fails its own schema: {exc}", json_output
        )
    try:
        if json_output:
            if args.out:
                import json

                _write_out(str(args.out), json.dumps(document, indent=2) + "\n")
            else:
                print_json_document(document)
            return EXIT_SUCCESS
    except OSError as exc:
        return _error(f"the output file could not be written: {exc}", json_output)
    from depscan.lib.logger import console

    if args.out:
        import io

        buffer = io.StringIO()
        target = Console(file=buffer, width=160, color_system=None)
        crypto_rollup.print_rollup(document, target, limit=args.limit)
        try:
            _write_out(str(args.out), buffer.getvalue())
        except OSError as exc:
            return _error(f"the output file could not be written: {exc}", False)
    else:
        crypto_rollup.print_rollup(document, console, limit=args.limit)
    return EXIT_SUCCESS


def run(args: argparse.Namespace) -> int:
    json_output = args.format == "json" or args.export == "json"
    if args.limit is not None and args.limit < 1:
        return _error(
            "--limit is at least 1; each table keeps its full count beside it",
            json_output,
            EXIT_USAGE,
        )
    if getattr(args, "export", None) == "csv" and args.format == "json":
        return _error(
            "--export csv writes CSV on stdout and cannot be combined with --format json",
            True,
            EXIT_USAGE,
        )
    if getattr(args, "export", None) and getattr(args, "plan", False):
        return _error(
            "--export writes the inventory export and cannot be combined with --plan",
            args.format == "json",
            EXIT_USAGE,
        )
    if getattr(args, "plan", False) and getattr(args, "action", None):
        return _error(
            "--action narrows the view; the plan is built from the whole scan",
            args.format == "json",
            EXIT_USAGE,
        )
    if getattr(args, "plan", False) and getattr(args, "since", None):
        return _error(
            "--since compares two scans; the plan is built from one scan, so --plan and "
            "--since cannot be combined (run `depscan crypto --since` for the comparison)",
            args.format == "json",
            EXIT_USAGE,
        )
    if args.format == "markdown" and not getattr(args, "plan", False):
        return _error(
            "--format markdown renders the migration plan; pass --plan with it",
            False,
            EXIT_USAGE,
        )
    dirs = _scan_dirs(args)
    rolls_up = _rolls_up(args, dirs)
    if rolls_up and getattr(args, "plan", False):
        return _error(
            f"the plan is built from one scan, and {_roll_up_cause(args, dirs)}; run "
            "`depscan crypto --plan` on each scan directory",
            json_output,
            EXIT_USAGE,
        )
    if rolls_up and (getattr(args, "since", None) or getattr(args, "export", None)):
        return _error(
            f"{_roll_up_cause(args, dirs)}, so the verb states the counts per project; "
            "--since and --export read one scan directory",
            json_output,
            EXIT_USAGE,
        )
    if rolls_up and getattr(args, "action", None):
        return _error(
            f"{_roll_up_cause(args, dirs)}, so the verb lays the projects beside each other; "
            "--action reads one scan directory",
            json_output,
            EXIT_USAGE,
        )
    if rolls_up:
        return _run_rollup(dirs, args, json_output)
    scan_dir = dirs[0]
    try:
        result = api.load_scan(scan_dir)
    except api.ScanError as exc:
        return _error(str(exc), json_output)
    from depscan.lib.logger import LOG

    for warning in crypto_view.apply_current_decisions(result):
        LOG.warning("depscan crypto: %s", warning)
    try:
        document = crypto_view.view_for_result(result, policy=args.policy)
        if args.since:
            try:
                document["since"] = _apply_since(document, str(args.since), args)
            except SinceError as exc:
                return _error(str(exc), json_output)
    except Exception as exc:  # noqa: BLE001 - one failure becomes the verb's failure
        message = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        return _error(message, json_output)
    if getattr(args, "plan", False):
        return _run_plan(document, args, json_output, json_path(result.reports_dir))
    if args.action:
        document = _one_action(document, args.action)
    try:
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
    except OSError as exc:
        return _error(f"the output file could not be written: {exc}", json_output)
    from depscan.lib.logger import console

    if args.out:
        import io

        buffer = io.StringIO()
        target = Console(file=buffer, width=160, color_system=None)
        crypto_view.print_tables(document, target, limit=args.limit)
        try:
            _write_out(str(args.out), buffer.getvalue())
        except OSError as exc:
            return _error(f"the output file could not be written: {exc}", False)
    else:
        crypto_view.print_tables(document, console, limit=args.limit)
    return EXIT_SUCCESS
