"""The ``depscan vex`` implementation: a VEX document of a saved scan.

The verb loads the scan through :func:`depscan.api.load_scan`, applies the
current decisions the way the report verb does, filters the findings with
the selectors the query verb accepts, and hands them to the document
builders in :mod:`analysis_lib.vex.cyclonedx` and
:mod:`analysis_lib.vex.openvex`. It never scans again and writes nothing
into the scan directory unless ``--write`` is given, which leaves the
document there under its format's name.
"""

import argparse
import hashlib
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from analysis_lib.findings import decisions as decision_lib
from analysis_lib.purls import comparable_purl
from analysis_lib.validation import validate_cyclonedx
from analysis_lib.vex.cyclonedx import SPEC_VERSION, build_cyclonedx_vex
from analysis_lib.vex.openvex import build_openvex_vex, validate as validate_openvex
from analysis_lib.vex.status import decision_of, vex_status

from depscan import api
from depscan.commands.output import (
    EXIT_FAILURE,
    EXIT_SUCCESS,
    EXIT_USAGE,
    print_json_document,
)
from depscan.lib import decisions as decisions_lib
from depscan.lib import placement as placement_lib
from depscan.lib import scan_query

#: The CycloneDX VEX document a ``--write`` leaves in the scan directory.
CYCLONEDX_FILE = "depscan.vex.json"

#: The OpenVEX document a ``--write`` leaves in the scan directory.
OPENVEX_FILE = "depscan.vex.openvex.json"

#: The statuses ``--include`` selects by, the OpenVEX names both formats
#: share. All of them are included by default.
INCLUDE_STATUSES = ("affected", "fixed", "not_affected", "under_investigation")

#: The formats ``--format`` selects between, and the files ``--write`` uses.
FORMATS = {
    "cyclonedx": CYCLONEDX_FILE,
    "openvex": OPENVEX_FILE,
}


def register_arguments(parser: argparse.ArgumentParser) -> None:
    """Add the vex options to ``parser``."""
    parser.add_argument("scan_dir", help="The scan directory a depscan scan wrote.")
    parser.add_argument(
        "--format",
        choices=tuple(FORMATS),
        default="cyclonedx",
        help="cyclonedx writes the CycloneDX VEX document, openvex an "
        "OpenVEX 0.2.0 document (default: cyclonedx).",
    )
    parser.add_argument(
        "-o",
        dest="output",
        help="File the document is written to. Without it the document prints on stdout.",
    )
    parser.add_argument(
        "--include",
        action="append",
        choices=INCLUDE_STATUSES,
        dest="include",
        metavar="STATUS",
        help="Include the findings whose VEX status is this: not_affected, "
        "affected, under_investigation or fixed. Repeatable; every status "
        "is included by default.",
    )
    parser.add_argument(
        "--where",
        metavar="SELECTORS",
        help="The gate's expression, key=value pairs joined by commas, for "
        'example "grade=high,unit=web". Same grammar as --fail-on.',
    )
    parser.add_argument("--category", help="Findings of this category.")
    parser.add_argument("--severity", help="A floor: this severity or more severe.")
    parser.add_argument("--grade", help="A floor on the exploitability grade.")
    parser.add_argument("--grades", help="A set of exploitability grades, comma separated.")
    parser.add_argument(
        "--reach",
        choices=("reached", "not_reached", "not_assessed"),
        help="reached is proven or likely, not_reached unlikely or refuted.",
    )
    parser.add_argument(
        "--rule",
        action="append",
        dest="rule",
        help="An advisory id, an alias of one or an analyzer rule id. Repeatable.",
    )
    parser.add_argument(
        "--purl", help="A package, compared with comparable_purl; a version pins it."
    )
    parser.add_argument(
        "--version-range", dest="version_range", help="A vers range; needs --purl."
    )
    parser.add_argument("--confidence", help="A floor on the producer's confidence.")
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
        "--decisions",
        help="Path to the decisions file to apply to the saved findings. "
        "Default: DEPSCAN_DECISIONS, then the decisions key of the "
        "configuration files, then the file the scan's manifest records, "
        "resolved against the scan directory. A file other than the "
        "recorded one is named in a warning.",
    )
    parser.add_argument(
        "--config",
        help="Path to the configuration file whose [scan] decisions key names "
        "a decisions file. Default: DEPSCAN_CONFIG, then "
        "$PWD/.config/depscan.toml.",
    )
    parser.add_argument(
        "--baseline",
        help="Reference scan (a scan directory or a depscan.findings.json "
        "path, relative to the working directory) that marks every finding "
        "new or existing for this run, instead of the [baseline] the "
        "decisions file names.",
    )
    parser.add_argument(
        "--vex",
        action="append",
        metavar="FILE",
        help="Load a CycloneDX VEX or OpenVEX document as triage decisions "
        "that apply at once, with the document named as their author. "
        "Repeatable.",
    )
    parser.add_argument(
        "--write",
        action="store_true",
        default=False,
        help="Write the document into the scan directory, under its "
        "format's name. Without it nothing in the scan directory changes.",
    )


def parse_args(argv: List[str]) -> argparse.Namespace:
    """Parse the arguments after ``vex``."""
    parser = argparse.ArgumentParser(
        prog="depscan vex",
        description="Write the VEX document of a saved scan, with the "
        "current decisions applied. It never scans again and changes "
        "nothing in the scan directory unless --write is given.",
    )
    register_arguments(parser)
    return parser.parse_args(argv)


def _document_name(digest: str, fmt: str) -> str:
    """The document identity of one scan and format: a ``urn:uuid:`` derived
    from the digest of the findings it states, so the same scan gives the
    same name twice and a different scan gives a different one."""
    return "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, f"depscan:vex:{fmt}:{digest}"))


def _findings_digest(result) -> str:
    """The digest of the findings the document states."""
    payload = json.dumps(result.findings, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()


def _apply_decisions(
    args: argparse.Namespace, result
) -> Tuple[Dict[Tuple[str, str], Any], List[str]]:
    """The decisions this run applies to the saved findings, as a map from
    finding id to its winning decision, and the warnings to show.

    The decisions resolve and apply the way the report verb does, minus the
    gate: a missing recorded file does not stop the document, because the
    saved findings keep the application their scan made and the document
    can state that. The winners come from
    :func:`analysis_lib.findings.decisions.apply_triage`, the function the
    scan's decisions stage calls."""
    winners: Dict[Tuple[str, str], Any] = {}
    warnings: List[str] = []
    try:
        options = decisions_lib.parse_options(
            verb="vex",
            decisions=getattr(args, "decisions", None),
            fail_on=(),
            vex=getattr(args, "vex", None) or (),
            baseline=getattr(args, "baseline", None),
            config=getattr(args, "config", None),
        )
        run = decisions_lib.load_for_saved_scan(options, result.manifest, result.reports_dir)
    except decisions_lib.GateUnavailableError as exc:
        warnings.append(
            f"the decisions the scan applied cannot be read and the saved "
            f"application stands: {exc}"
        )
        return winners, warnings
    warnings.extend(run.warnings)
    if not run.active:
        return winners, warnings
    vulns = (vuln for tscan in result.types for vuln in tscan.vulnerabilities)
    alias_map = decision_lib.alias_map_from_vulns(vulns)
    baseline_ids = None
    if run.baseline is not None:
        baseline_ids = decision_lib.read_baseline(run.baseline, base_dir=run.baseline_dir)
    decision_lib.apply_baseline(result.findings, baseline_ids)
    application = decision_lib.apply_triage(result.findings, run.triage, alias_map=alias_map)
    for finding, entry in application.winners:
        # One id names every version of one package the same advisory
        # hits, so the decision is keyed by the advisory and the versioned
        # package it decided, the pair the selectors match.
        for component in finding.get("components") or []:
            key = (str(finding.get("rule") or ""), comparable_purl(str(component)))
            winners[key] = entry
    return winners, warnings


def _decision_of(finding: Dict[str, Any], winners: Dict[Tuple[str, str], Any]) -> Optional[Any]:
    """The decision a finding is stated through: the winner the decisions
    application chose for its advisory and package, or the saved triage
    object the scan recorded."""
    for component in finding.get("components") or []:
        key = (str(finding.get("rule") or ""), comparable_purl(str(component)))
        if key in winners:
            return winners[key]
    return decision_of(dict(finding))


def _selected_findings(
    args: argparse.Namespace, result, alias_map, winners
) -> List[Dict[str, Any]]:
    """The findings the selectors and the ``--include`` statuses keep."""
    where = getattr(args, "where", None)
    new = getattr(args, "new", None)
    existing = getattr(args, "existing", None)
    selectors = scan_query.build_selectors(
        where=where,
        category=getattr(args, "category", None),
        severity=getattr(args, "severity", None),
        grade=getattr(args, "grade", None),
        reach=getattr(args, "reach", None),
        rule=getattr(args, "rule", None),
        purl=getattr(args, "purl", None),
        version_range=getattr(args, "version_range", None),
        confidence=getattr(args, "confidence", None),
        unit=getattr(args, "unit", None),
        project=getattr(args, "project", None),
        new=new if new is not None else (False if existing else None),
        malware=getattr(args, "malware", None),
    )
    grades: Optional[List[str]] = None
    if getattr(args, "grades", None):
        grades = [part.strip() for part in str(args.grades).split(",") if part.strip()]
        bad = [grade for grade in grades if grade not in decision_lib.GRADE_ORDER]
        if bad:
            raise scan_query.QueryError(
                f"{bad[0]!r} is not a grade; valid values: {', '.join(decision_lib.GRADE_ORDER)}"
            )
        grades = list(dict.fromkeys(grades))
    has_baseline = any(finding.get("baseline") for finding in result.findings)
    placement = placement_lib.from_store(result.reports_dir)
    included: Optional[Set[str]] = set(args.include) if getattr(args, "include", None) else None
    kept: List[Dict[str, Any]] = []
    for finding in result.findings:
        if included is not None:
            status = vex_status(dict(finding), _decision_of(finding, winners)).openvex_status
            if status not in included:
                continue
        if not decision_lib.finding_matches_selectors(
            finding,
            selectors,
            alias_map=alias_map,
            has_baseline=has_baseline,
            placement=placement,
        ):
            continue
        if grades is not None and (scan_query.grade_of(finding) or "unassessed") not in grades:
            continue
        kept.append(dict(finding))
    return kept


def run_vex_args(args: argparse.Namespace) -> int:
    """Run the vex command from parsed arguments; the exit code.

    A scan directory that cannot be loaded exits 1 with the reason, a
    selector or an option combination that cannot be used exits 2. The
    summary line, the counts per status and the findings left out for
    naming no package, prints on stderr, so stdout carries exactly the
    document.
    """
    try:
        result = api.load_scan(args.scan_dir)
    except api.ScanError as exc:
        print(f"depscan vex: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    except Exception as exc:  # pragma: no cover - surfaced, not swallowed
        print(f"depscan vex: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    try:
        winners, warnings = _apply_decisions(args, result)
        vulns = (vuln for tscan in result.types for vuln in tscan.vulnerabilities)
        alias_map = decision_lib.alias_map_from_vulns(vulns)
        findings = _selected_findings(args, result, alias_map, winners)
    except (decisions_lib.DecisionsUsageError, scan_query.QueryError) as exc:
        print(f"depscan vex: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except decision_lib.BaselineError as exc:
        print(f"depscan vex: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    except Exception as exc:  # pragma: no cover - surfaced, not swallowed
        print(f"depscan vex: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    digest = _findings_digest(result)
    fmt = args.format
    # The decisions warnings come out before anything can stop the run, so a
    # schema failure below never hides what the decisions application said.
    for warning in warnings:
        print(f"depscan vex: {warning}", file=sys.stderr)
    document: Dict[str, Any]
    if fmt == "cyclonedx":
        document, counts = build_cyclonedx_vex(
            findings,
            decisions=winners,
            spec_version=SPEC_VERSION,
            serial_number=_document_name(digest, fmt),
            timestamp=now,
            tool_version=_driver_version(),
        )
        errors = validate_cyclonedx(document)
        if errors:
            # A document that fails its schema is a bug in the builder,
            # not an input problem: name it and stop rather than write it.
            print(
                "depscan vex: the document does not validate against the "
                f"CycloneDX {SPEC_VERSION} schema: " + "; ".join(errors[:5]),
                file=sys.stderr,
            )
            return EXIT_FAILURE
    else:
        document, counts = build_openvex_vex(
            findings,
            decisions=winners,
            author=f"OWASP dep-scan {_driver_version()}",
            timestamp=now,
            document_id=_document_name(digest, fmt),
        )
        if document["statements"]:
            errors = validate_openvex(document)
            if errors:
                # A document that fails its schema is a bug in the builder,
                # not an input problem: name it and stop rather than write
                # it. An empty document skips the check, because the schema
                # wants at least one statement and a selection that matched
                # nothing still gets the document that says so.
                print(
                    "depscan vex: the document does not validate against the "
                    "OpenVEX 0.2.0 schema: " + "; ".join(errors[:5]),
                    file=sys.stderr,
                )
                return EXIT_FAILURE
    stated = sum(count for key, count in counts.items() if key != "without_purl")
    # Findings that state the same thing share one statement in the
    # OpenVEX document, so the document may hold fewer than the findings
    # stated.
    written = len(document.get("statements") or document.get("vulnerabilities") or [])
    print(
        f"depscan vex: {written} statement(s) of {stated} finding(s), "
        f"{len(result.findings)} in the scan: "
        + ", ".join(f"{key} {count}" for key, count in sorted(counts.items()) if count)
        + f"; format {fmt}",
        file=sys.stderr,
    )
    payload = json.dumps(document, indent=2) + "\n"
    output = getattr(args, "output", None)
    if output:
        if getattr(args, "write", False):
            print(
                "depscan vex: both -o and --write were given; writing only the "
                "-o file and leaving the scan directory alone",
                file=sys.stderr,
            )
        parent = os.path.dirname(os.path.abspath(output))
        os.makedirs(parent, exist_ok=True)
        with open(output, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
    elif getattr(args, "write", False):
        name = FORMATS[fmt]
        path = os.path.join(result.reports_dir, name)
        from depscan.lib.scan_directory import atomic_write_json

        atomic_write_json(path, document)
        print(f"depscan vex: wrote {name} into the scan directory", file=sys.stderr)
    else:
        print_json_document(document)
    return EXIT_SUCCESS


def _driver_version() -> str:
    """The dep-scan version the document's tool names."""
    from depscan import get_version

    return get_version()


def run_vex_command(argv: List[str]) -> int:
    """Run the vex command from raw arguments."""
    return run_vex_args(parse_args(argv))
