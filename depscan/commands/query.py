"""The ``depscan query`` verb: filter the findings of a saved scan.

``depscan query [scan-dir]`` is the command-line form of
:func:`depscan.api.query`. It reads, it does not explain: ``depscan why``
explains one subject. The filters are the selectors the decisions file's
``[[expect]]`` entries and ``--fail-on`` use, matched by the same code, so a
query and a gate that say the same thing select the same findings,
except that the gate leaves out the findings a decision suppresses (``not_affected``, ``false_positive`` and ``resolved``), which a query lists with their triage state. They
combine by AND.

``--where`` takes the gate's own expression (``"grade=high,reach=reached"``),
and each selector also has an option. An answer with no finding exits 0 and,
when a filter could not decide some findings, says so on its last lines, so an
empty list is never mistaken for a clean scan.

Formats: ``table`` for people, ``json`` (the published ``depscan-query``
document), ``jsonl`` (one finding per line) and ``csv``.

Exit codes: 0 the query ran, whatever it matched; 1 the scan directory could
not be read; 2 a filter the grammar does not know or a value it refuses.
"""

import argparse
import sys

from analysis_lib.findings.decisions import (
    CONFIDENCE_ORDER,
    GRADE_ORDER,
    SEVERITY_ORDER,
    TRIAGE_STATES,
)
from analysis_lib.findings.assets import ASSET_TYPES
from analysis_lib.findings.fingerprint import CATEGORIES

from depscan import api
from depscan.commands.output import (
    EXIT_FAILURE,
    EXIT_SUCCESS,
    EXIT_USAGE,
    print_error_document,
)
from depscan.commands.why import default_scan_dir
from depscan.lib import rich_views, scan_query


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "query",
        help="Filter the findings of a saved scan, for scripts and agents.",
        description=(
            "Filter the findings of a saved scan with the selectors the decisions file's "
            "[[expect]] entries and --fail-on use. It reads, it does not explain: use "
            "`depscan why` for one subject. Filters combine by AND. An empty answer exits 0."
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
        "--where",
        metavar="SELECTORS",
        help="The gate's expression, key=value pairs joined by commas, for example "
        '"grade=high,reach=reached". Same grammar as --fail-on.',
    )
    parser.add_argument("--category", choices=CATEGORIES, help="Findings of this category.")
    parser.add_argument(
        "--severity",
        choices=SEVERITY_ORDER,
        help="A floor: this severity or more severe.",
    )
    parser.add_argument(
        "--grade", choices=GRADE_ORDER, help="A floor on the exploitability grade."
    )
    parser.add_argument(
        "--grades",
        help="A set of exploitability grades, comma separated, not a floor; for example "
        "high,moderate.",
    )
    parser.add_argument(
        "--reach",
        choices=("reached", "not_reached", "not_assessed"),
        help="reached is proven or likely, not_reached unlikely or refuted.",
    )
    parser.add_argument(
        "--rule",
        action="append",
        help="An advisory id, an alias of one or an analyzer rule id. Repeatable.",
    )
    parser.add_argument(
        "--purl",
        help="A package, compared with comparable_purl; a version pins it.",
    )
    parser.add_argument(
        "--version-range", dest="version_range", help="A vers range; needs --purl."
    )
    parser.add_argument(
        "--confidence", choices=CONFIDENCE_ORDER, help="A floor on the producer's confidence."
    )
    parser.add_argument("--unit", help="Findings that live in this unit of a workspace scan.")
    parser.add_argument(
        "--project",
        help="Findings that live in this project: its token, type/token or unit/type/token.",
    )
    state = parser.add_mutually_exclusive_group()
    state.add_argument(
        "--new",
        action="store_true",
        default=None,
        help="Findings new against the scan's baseline.",
    )
    state.add_argument(
        "--existing",
        action="store_true",
        default=None,
        help="Findings the baseline already holds.",
    )
    parser.add_argument("--malware", action="store_true", default=None, help="Malware findings.")
    parser.add_argument(
        "--asset-type",
        choices=ASSET_TYPES,
        help="Findings that name an asset of this type, the finding schema's asset types.",
    )
    parser.add_argument(
        "--asset",
        help='Findings that name this asset, by ref or identity, for example "oid=1.2.840.113549.2.5".',
    )
    parser.add_argument(
        "--cwe", action="append", type=int, help="A CWE number, for example 79. Repeatable."
    )
    parser.add_argument(
        "--triage",
        action="append",
        choices=(*TRIAGE_STATES, "none"),
        help="A triage state; none selects findings no decision selects. Repeatable.",
    )
    parser.add_argument("--component", help="A component handle (cmp-...).")
    parser.add_argument("--scan", help="A scan handle (sc-...); it must be this scan's.")
    parser.add_argument(
        "--focus",
        choices=scan_query.FOCUS_VALUES,
        help="Focus set membership (in, candidate or excluded). Query-only; not valid in a gate.",
    )
    parser.add_argument("--limit", type=int, help="At most this many findings.")
    parser.add_argument("--offset", type=int, default=0, help="Skip this many matching findings.")
    parser.add_argument(
        "--format",
        choices=scan_query.FORMATS,
        default="table",
        help="table for people; json, jsonl or csv for scripts (default: table).",
    )


def _new_state(args: argparse.Namespace):
    if args.new:
        return True
    if args.existing:
        return False
    return None


def run(args: argparse.Namespace) -> int:
    json_output = args.format == "json"
    scan_dir = args.scan_dir or default_scan_dir()
    try:
        result = api.load_scan(scan_dir)
    except api.ScanError as exc:
        message = str(exc)
        if json_output:
            print_error_document(EXIT_FAILURE, "query", message)
        else:
            print(f"depscan query: {message}", file=sys.stderr)
        return EXIT_FAILURE
    grades = [g.strip() for g in args.grades.split(",") if g.strip()] if args.grades else None
    try:
        document = api.query(
            result,
            where=args.where,
            category=args.category,
            severity=args.severity,
            grade=args.grade,
            grades=grades,
            reach=args.reach,
            rule=args.rule,
            purl=args.purl,
            version_range=args.version_range,
            confidence=args.confidence,
            unit=args.unit,
            project=args.project,
            new=_new_state(args),
            malware=args.malware,
            asset_type=args.asset_type,
            asset=args.asset,
            cwe=args.cwe,
            triage=args.triage,
            component=args.component,
            scan=args.scan,
            focus=args.focus,
            limit=args.limit,
            offset=args.offset,
        )
    except ValueError as exc:
        message = f"depscan query: {exc}"
        if json_output:
            print_error_document(EXIT_USAGE, "query", message)
        else:
            print(message, file=sys.stderr)
        return EXIT_USAGE
    if args.format == "table" and rich_views.enabled():
        rich_views.print_query(document, scan_query.COLUMNS)
    else:
        sys.stdout.write(scan_query.render(document, args.format))
    return EXIT_SUCCESS
