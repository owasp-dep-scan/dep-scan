"""The ``depscan report`` command: render a saved scan directory again.

The command reads only the scan directory, through
:func:`depscan.api.load_scan`. It never generates BOMs, never runs
analyzers and never opens the vulnerability database: everything it shows
was written by the scan it renders. When the directory does not hold what a
rendering needs, the message names what is missing and the command exits
non-zero rather than printing something the scan did not produce.

Every format renders from the saved files, and the HTML report adds the
page the scan wrote. The command also re-evaluates the decisions: the
current decisions file is applied to the saved findings and the gate runs
again, so a decision made after the scan takes effect without rescanning,
one removed or expired since stops applying, and a CI job can gate a scan
made earlier. When the
decisions file the scan recorded cannot be found, the gate result the scan
saved is kept, with a warning, instead of passing silently. The
re-evaluation writes no gate result into the scan directory unless ``--out``
names a file. With ``--format sarif`` it writes no gate result at all:
there ``--out`` is where the SARIF goes, and the exit code carries the gate.
``--format html`` writes only the page, to ``--out`` or by default to
``depscan.html`` in the scan directory.
"""

import argparse
import os
import sys
from typing import List, Optional, Tuple

from analysis_lib.terminal import clean, markup_safe
from analysis_lib import VdrAnalysisKV
from analysis_lib.component_roles import finding_roles
from analysis_lib.dbcoverage import unchecked_component_count, without_purl_lines
from analysis_lib.findings import decisions as decision_lib
from analysis_lib.findings.clusters import saved_replacements
from analysis_lib.output import (
    affects_fix_version,
    exploitability_grade_stats,
    generate_console_output,
    pkg_sub_tree,
    purl_prefix_from_ref,
    summary_stats,
)

from depscan import api
from depscan.lib import (
    binary_review,
    crypto_review,
    crypto_view,
    decisions as decisions_lib,
    focus_render,
    memory_safety_review,
    service_ai_review,
    supply_chain_review,
)
from depscan.lib import placement as placement_lib
from depscan.commands.output import (
    EXIT_FAILURE,
    EXIT_USAGE,
    json_path,
    print_error_document,
    print_json_document,
)
from depscan.lib.logger import LOG, console
from depscan.lib.verdict_words import no_vulnerabilities_line


def register_arguments(parser: argparse.ArgumentParser) -> None:
    """Add the report options to ``parser``."""
    parser.add_argument("scan_dir", help="The scan directory a depscan scan wrote.")
    parser.add_argument(
        "--explain",
        action="store_true",
        default=False,
        help="Also render the explanation of the analysis, reading the "
        "slices and OpenAPI specifications the scan directory holds.",
    )
    parser.add_argument(
        "--explanation-mode",
        choices=("Endpoints", "EndpointsAndReachables", "NonReachables", "LLMPrompts"),
        default="EndpointsAndReachables",
        dest="explanation_mode",
        help="Style of explanation needed. Defaults to Endpoints and Reachables.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown", "sarif", "html", "cbom"),
        default="text",
        help="text renders the report, markdown writes a pull-request summary, "
        "sarif writes a SARIF 2.1.0 log of the findings for code scanning, "
        "html writes the self-contained HTML report, cbom writes the scan's "
        "cryptographic bill of materials with dep-scan's reach, exposure and "
        "grade properties and its findings as annotations (CycloneDX 1.7), "
        "json prints the scan directory's documents as one JSON object "
        "(default: text)",
    )
    parser.add_argument(
        "--report-url",
        default=None,
        dest="report_url",
        help="Link to the full report artifact included in --format markdown "
        "output. Only an http or https URL with a host is accepted; anything "
        "else is a usage error (exit 2).",
    )
    parser.add_argument(
        "--level",
        type=int,
        choices=focus_render.REPORT_LEVELS,
        default=None,
        help="Report detail level: 0 verdict, 1 adds focus set, remedy clusters "
        "and coverage panel, 2 adds the excluded findings and (in text) the "
        "per-category tables and sections, 3 adds evidence ids and rule rows "
        "behind each focus item. Default: 2 for text, 1 for markdown, or the "
        "level of --audience. An explicit level bounds the sections whatever "
        "the audience. Not accepted with --format json.",
    )
    parser.add_argument(
        "--audience",
        choices=focus_render.AUDIENCES,
        default=None,
        help="Audience preset choosing default level and section order: "
        "developer (level 1, led by clusters), analyst (level 2, led by "
        "excluded counts and coverage), release (level 0 with gate and coverage). "
        "Not accepted with --format json.",
    )
    parser.add_argument(
        "--focus-rules",
        default=None,
        dest="focus_rules",
        help="Path to a replacement focus rule table (YAML), validated against "
        "the depscan-focus-rules schema before rendering.",
    )
    parser.add_argument(
        "--focus-limit",
        type=int,
        default=None,
        dest="focus_limit",
        help="Maximum number of findings in the focus set (5 to 12).",
    )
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
        "--fail-on",
        action="append",
        dest="fail_on",
        metavar="SELECTORS",
        help="Gate for this evaluation, as key=value selector pairs joined by "
        'commas, for example "category=vulnerability,reach=reached". Same grammar '
        "as the decisions file's [[expect]] entries. Replaces the --fail-on "
        "expressions the scan recorded, which apply again otherwise.",
    )
    parser.add_argument(
        "--vex",
        action="append",
        metavar="FILE",
        help="Load a CycloneDX VEX or OpenVEX document as triage decisions "
        "that apply at once, with the document named as their author. "
        "Repeatable. Replaces the VEX documents the scan recorded, which "
        "apply again otherwise.",
    )
    parser.add_argument(
        "--out",
        "-o",
        dest="out",
        help="With --format sarif, where the log is written and nothing else: "
        "a file name ending in .sarif or .sarif.json the documents are "
        "numbered from when a scan spans several files (name.sarif, "
        "name-2.sarif), or a directory that takes the scan's own names "
        "inside, replacing the depscan-N.sarif files an earlier run left "
        "there; the gate result is then only the exit code. With "
        "--format html, the file the page is written to; the default is "
        "depscan.html inside the scan directory, the place the scan itself "
        "writes it. With --format cbom, the file the CBOM is written to; "
        "without it the CBOM prints on stdout. With any other format, the "
        "file the re-evaluated gate result is written to, as "
        "depscan.expectations.json would be. Without it the evaluation "
        "writes no gate result, the SARIF prints on stdout and --format "
        "html writes depscan.html into the scan directory.",
    )


def parse_report_args(argv: List[str]) -> argparse.Namespace:
    """Parse the arguments after ``report``."""
    parser = argparse.ArgumentParser(
        prog="depscan report",
        description="Render the reports of a saved scan directory.",
    )
    register_arguments(parser)
    return parser.parse_args(argv)


#: The property that carries an entry's plain insights, joined into one
#: value by the backslash-n the VDR writer writes.
INSIGHTS_PROPERTY = "depscan:insights"
INSIGHTS_SEPARATOR = "\\n"


def _table_entry(vuln):
    """One VDR entry as the input the table renderer expects.

    The renderer reads the transient fields the scan's analysis attaches to
    its entries, which the VDR writer strips before the file is written, so
    each is rebuilt from the fields the file persists: the insights from the
    ``depscan:insights`` property, the fix version and the package prefix
    from the first affects entry, and the package column as a single-node
    tree that names the advisory the way the scan-time tree does. Entries
    that name no affects ref keep the renderer's empty forms.
    """
    entry = dict(vuln)
    entry.setdefault("id", "unknown")
    entry.setdefault("bom-ref", entry.get("purl") or entry["id"])
    insights = []
    for prop in entry.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") == INSIGHTS_PROPERTY:
            insights.extend(
                markup_safe(part)
                for part in str(prop.get("value") or "").split(INSIGHTS_SEPARATOR)
                if part
            )
    entry["insights"] = insights
    affects = [
        affect
        for affect in entry.get("affects") or []
        if isinstance(affect, dict) and affect.get("ref")
    ]
    if not affects:
        entry["purl_prefix"] = ""
        entry["fixed_location"] = ""
        entry["p_rich_tree"] = None
        return entry
    ref = str(affects[0]["ref"])
    entry["purl_prefix"] = purl_prefix_from_ref(ref)
    # The affects versions are where the scan's writer puts the fix; an
    # entry that instead carries the transient field itself (a hand-made or
    # stub-written VDR) keeps it.
    entry["fixed_location"] = affects_fix_version(affects[0]) or str(
        entry.get("fixed_location") or ""
    )
    rating = (entry.get("ratings") or [{}])[0]
    _, entry["p_rich_tree"] = pkg_sub_tree(
        ref,
        ref.replace(":", "/"),
        {},
        pkg_severity=rating.get("severity") or "unknown",
        as_tree=True,
        extra_text=f":left_arrow: {entry['id']}",
    )
    return entry


def _graded_pairs(findings, vulnerabilities):
    """The (advisory id, component) -> exploitability map of one project
    type, read from the scan directory's findings.

    The findings document records each component's own grade; the VDR only
    holds the most severe grade of a merged entry. Only pairs this type's VDR
    carries are kept. A pair two project types graded shows the assessment
    the findings kept (the one that assessed more axes), which may be the
    other type's.
    """
    wanted = {
        (str(vuln.get("id") or ""), str(affect.get("ref")))
        for vuln in vulnerabilities
        if isinstance(vuln, dict)
        for affect in vuln.get("affects") or []
        if isinstance(affect, dict) and affect.get("ref")
    }
    pairs = {}
    for finding in findings or []:
        if not isinstance(finding, dict) or not isinstance(finding.get("exploitability"), dict):
            continue
        for component in finding.get("components") or []:
            key = (str(finding.get("rule") or ""), str(component))
            if key in wanted:
                pairs[key] = finding["exploitability"]
    return pairs


def _render_results(tscan, findings=None, manifest=None) -> None:
    """Print the results table and summary stats of one project type.

    The table is the one the scan itself printed, rendered from the VDR the
    scan wrote. The dependency tree column shows the single affected
    component instead of the tree, because the scan directory does not carry
    the BOM's dependency tree. The table renderer expects the fields the
    scan's analysis attaches to its entries, so each entry is rebuilt from
    the persisted VDR fields rather than trusted.
    """
    vulnerabilities = [_table_entry(vuln) for vuln in tscan.vulnerabilities]
    options = VdrAnalysisKV(
        tscan.project_type,
        init_results=[],
        pkg_aliases={},
        purl_aliases={},
        suggest_mode=False,
        scoped_pkgs={},
        no_vuln_table=False,
        console=console,
        logger=LOG,
    )
    graded = _graded_pairs(findings, tscan.vulnerabilities)
    _rows, table = generate_console_output(
        vulnerabilities,
        {},
        set(),
        options,
        graded,
        saved_replacements(findings or []),
        finding_roles(findings or []),
    )
    if table is not None:
        console.print(table)
    stats = summary_stats(tscan.vulnerabilities)
    if stats:
        console.print(
            "Summary for project type '{}': {}".format(
                markup_safe(tscan.project_type),
                markup_safe(
                    ", ".join(f"{name.lower()}: {count}" for name, count in stats.items() if count)
                ),
            )
        )
    grade_stats = exploitability_grade_stats(graded)
    if grade_stats:
        console.print(
            "Exploitability grades for project type '{}': {}".format(
                markup_safe(tscan.project_type),
                markup_safe(", ".join(f"{name}: {count}" for name, count in grade_stats.items())),
            )
        )
    if not tscan.vulnerabilities:
        console.print(markup_safe(_no_vulnerabilities_line(tscan.project_type, manifest)))


def _no_vulnerabilities_line(project_type, manifest) -> str:
    """The result line of a type without a vulnerability finding, with what
    the manifest says its inventory and the database left unchecked. The
    manifest counts the unchecked components of the whole scan only."""
    stage = next(
        (
            entry
            for entry in (manifest or {}).get("stages") or []
            if entry.get("name") == "inventory" and entry.get("projectType") == project_type
        ),
        {},
    )
    coverage = ((manifest or {}).get("database") or {}).get("coverage")
    return no_vulnerabilities_line(
        project_type,
        searchable=stage.get("searchableComponents"),
        unchecked=None if unchecked_component_count(coverage) else 0,
        failure=stage.get("inventoryFailure"),
    )


def _render_binary_review(result) -> None:
    """Print the binary review's findings and coverage of a saved directory.

    The rows come from the binary-hardening findings of the directory's
    ``depscan.findings.json``, so the table's count agrees with that file,
    the way the scan's own rendering counts them, and the coverage line
    from blint's ``analysis-coverage.json`` under ``analysis/blint/``. A
    directory that holds neither, because no review ran, prints nothing
    here; a review that ran states its coverage, clean or not, so a clean
    one never reads as a scan that found nothing to check.
    """
    rows = binary_review.hardening_rows(result.findings)
    coverage_file = binary_review.coverage_path(result.reports_dir)
    has_coverage = os.path.isfile(coverage_file)
    if not rows and not has_coverage:
        return
    if rows:
        console.print(binary_review.binary_hardening_table(rows))
    units = binary_review.read_coverage_units(coverage_file) if has_coverage else None
    console.print(
        binary_review.coverage_summary(len(rows), units, binary_review.COVERAGE_RELATIVE_PATH)
    )


def _render_supply_chain(result) -> None:
    """Print the supply-chain findings of a saved directory, the rows the
    directory's ``depscan.findings.json`` holds with cdx-audit as producer."""
    rows = supply_chain_review.supply_chain_rows(result.findings)
    if rows:
        console.print(supply_chain_review.supply_chain_table(rows))


def _render_crypto(result) -> None:
    """Print the crypto findings of a saved directory, the rows its
    ``depscan.findings.json`` holds with the category ``crypto``."""
    rows = crypto_review.crypto_rows(result.findings)
    if rows:
        console.print(crypto_review.crypto_table(rows))


def _crypto_posture(result) -> dict:
    """The crypto migration view of a saved directory, from its evidence
    store, its BOM documents, its findings and its manifest."""
    return crypto_view.view_for_result(result)


def _render_crypto_view(result) -> None:
    """Print the crypto migration short form of a saved directory: the
    same lines the scan's own ``depscan.txt`` printed, from the same
    builder over the saved records. A directory that never ran the crypto
    analysis prints the not-assessed short form with the reason, so the
    text report never reads as an empty clean section."""
    crypto_view.print_short_form(_crypto_posture(result), console)


def _render_services_ai(result) -> None:
    """Print the services and AI inventory tables of a saved directory,
    from its evidence store and the findings its file holds."""
    records = service_ai_review.records_for_scan(result.reports_dir)
    rows = service_ai_review.service_rows(records, result.findings)
    if rows:
        console.print(service_ai_review.services_table(rows))
    inventory = service_ai_review.ai_inventory_rows(records)
    if not service_ai_review.ai_inventory_is_empty(inventory):
        console.print(service_ai_review.ai_inventory_table(inventory))


def _memory_safety_posture(result) -> dict:
    """The posture document of a saved directory, from its evidence store,
    its findings file and its manifest."""
    return memory_safety_review.memory_safety_facts(
        result.reports_dir, result.findings, result.manifest
    )


def _render_memory_safety_posture(result) -> None:
    """Print the memory-safety posture tables of a saved directory. A
    directory whose manifest carries no memory-safety entry and whose
    evidence holds no memory-safety fact prints nothing here."""
    document = _memory_safety_posture(result)
    entries = [
        entry
        for entry in (result.manifest or {}).get("analyzers") or []
        if isinstance(entry, dict) and entry.get("name") == "memory-safety"
    ]
    if not entries and memory_safety_review.posture_is_empty(document):
        return
    memory_safety_review.print_tables(document, console)


def _run_json_report(
    result,
    expectations: Optional[dict] = None,
    focus_document: Optional[dict] = None,
) -> int:
    """Print the loaded scan directory as one JSON document on stdout.

    ``scanDir`` carries the absolute, slash-separated form of the scan
    directory, as every path in a json document does outside the manifest
    and the findings; the manifest and the findings keep the
    scan-directory-relative paths their schemas define, with ``scanDir`` as
    their root. ``expectations`` is the re-evaluated gate result, carried
    when the run applied decisions. ``focus`` is the ``depscan-focus``
    document. ``memorySafety`` is the memory-safety posture document:
    per-component facts, per-binary coverage and hardening, and the
    explicit not-assessed list, never a score.
    """
    document = {
        "scanDir": json_path(result.reports_dir),
        "manifest": result.manifest,
        "findings": result.findings,
        "memorySafety": _memory_safety_posture(result),
        "crypto": _crypto_posture(result),
    }
    if expectations is not None:
        document["expectations"] = expectations
    if focus_document is not None:
        document["focus"] = focus_document
    print_json_document(document)
    return 0


def _unexpected_failure(json_output: bool, exc: Exception) -> int:
    """Report a run that stopped with an error nothing above translates.

    The message and its traceback go on stderr as text; in json format the
    error document follows on stdout, so the stream never carries nothing.
    The exit code is 1, the "could not run" code of the exit table.
    """
    message = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
    LOG.exception("The report stopped with an unexpected error: %s", message)
    if json_output:
        print_error_document(EXIT_FAILURE, "report", message)
    return EXIT_FAILURE


def _reevaluate(args: argparse.Namespace, result) -> Tuple[Optional[dict], int]:
    """The decisions applied to the saved findings, as a gate result.

    The decisions resolve through :func:`depscan.lib.decisions.load_for_saved_scan`
    and apply through :func:`depscan.lib.decisions.apply_run_decisions`, the
    function the scan's decisions stage calls. The findings are changed in
    place, so the renderings and the JSON document show the decisions as
    they stand now; the saved files keep the scan's own application. When a
    file the scan recorded cannot be found, the gate result the scan saved
    is the result: the findings keep the scan's application, and the
    console block, the JSON document and the exit code all come from that
    saved document, with the warnings added.

    :returns: The expectations document, None when there is nothing to
        evaluate and the scan saved no gate result, and the gate's exit code.
    :raises DecisionsUsageError: When a decisions option cannot be used.
    :raises GateUnavailableError: When the scan recorded a gate that can no
        longer be evaluated.
    :raises analysis_lib.findings.decisions.BaselineError: When the baseline
        cannot be read.
    """
    options = decisions_lib.parse_options(
        verb="report",
        decisions=getattr(args, "decisions", None),
        fail_on=getattr(args, "fail_on", None) or (),
        vex=getattr(args, "vex", None) or (),
        baseline=getattr(args, "baseline", None),
        config=getattr(args, "config", None),
    )
    saved = _saved_expectations(result.reports_dir)
    run = decisions_lib.load_for_saved_scan(options, result.manifest, result.reports_dir, saved)
    document = None
    if run.saved is not None:
        document = dict(run.saved)
        document["warnings"] = list(document.get("warnings") or []) + list(run.warnings)
    elif run.active:
        from depscan.lib.scan_directory import gate_entries

        document = decisions_lib.apply_run_decisions(
            run,
            result.findings,
            stages=gate_entries(result.manifest),
            vulns=(vuln for tscan in result.types for vuln in tscan.vulnerabilities),
            source="report",
            scan_dir=result.reports_dir,
            placement=lambda: placement_lib.from_store(result.reports_dir),
        )
    # With --format sarif, --out names the SARIF destination, with
    # --format html the page's destination and with --format cbom the
    # CBOM's; none of them writes the gate result.
    out = (
        getattr(args, "out", None)
        if getattr(args, "format", None) not in ("sarif", "html", "cbom")
        else None
    )
    if out and document is not None:
        from depscan.lib.scan_directory import atomic_write_json

        atomic_write_json(str(out), document)
    return document, decisions_lib.gate_exit(document)


def _run_sarif_report(
    result,
    expectations: Optional[dict],
    gate_exit_code: int,
    out: Optional[str] = None,
) -> int:
    """Print the SARIF log of a saved scan on stdout, or write it with -o.

    The findings are the saved ones with the decisions this run applied, so
    a result whose triage suppresses it carries a suppression. A scan whose
    findings span several files counts the documents, not the runs: with
    -o every document is written, numbered from the given name, and
    without one stdout carries the first and stderr says how many files an
    upload needs.

    A name ending in ``.sarif`` or ``.sarif.json``, or an existing file, is
    the first file, and its numbered siblings an earlier run left are
    removed; anything else is a directory, created when missing, that
    takes the scan's own names after its earlier ``depscan.sarif`` and
    ``depscan-N.sarif`` files are removed, so no stale file is uploaded
    beside the new ones."""
    from depscan import get_version
    from depscan.lib import sarif as sarif_lib

    documents, files_needed = sarif_lib.saved_scan_documents(
        result, result.findings, driver_version=get_version()
    )
    if out:
        from depscan.lib.scan_directory import atomic_write_json

        directory, stem, suffix = _sarif_destination(str(out))
        os.makedirs(directory, exist_ok=True)
        _clear_numbered(directory, stem, suffix)
        for index, document in enumerate(documents):
            name = f"{stem}{suffix}" if index == 0 else f"{stem}-{index + 1}{suffix}"
            atomic_write_json(os.path.join(directory, name), document)
        if files_needed > 1:
            LOG.warning(
                "Wrote %d SARIF files under %s, one document each", len(documents), directory
            )
        return gate_exit_code
    if files_needed > 1:
        LOG.warning(
            "The findings span %d SARIF files; stdout carries the first. Pass "
            "-o to write all of them, numbered from the given name.",
            files_needed,
        )
    print_json_document(documents[0])
    return gate_exit_code


#: The suffixes that make an -o value a SARIF file name rather than a
#: directory, longest first.
_SARIF_SUFFIXES = (".sarif.json", ".sarif")


def _is_same_file(candidate: str, own: str) -> bool:
    """Whether two paths name one file. An existing pair is compared with
    ``os.path.samefile``, which sees through links, hard links and the
    case folding of macOS and Windows file systems; a path that does not
    exist yet cannot be the existing file, so it is compared by its
    resolved, case-normalised spelling."""
    if os.path.exists(candidate) and os.path.exists(own):
        try:
            return os.path.samefile(candidate, own)
        except OSError:
            pass
    return os.path.normcase(os.path.realpath(candidate)) == os.path.normcase(os.path.realpath(own))


def _run_cbom_report(result, out: Optional[str], gate_exit_code: int) -> int:
    """Write the scan's CBOM with dep-scan's additions, as CycloneDX 1.7.

    The document is the scan's CBOM built again from its BOM documents,
    so the triage decisions applied now are the stamped ones, with the
    reach, exposure and grade of every asset use as ``depscan:crypto:*``
    properties and the crypto findings as annotations. ``--out`` names
    the file it is written to; without one it prints on stdout. The gate
    result is only the exit code, as with SARIF and the HTML page. A scan
    that holds no CBOM is an error, never an empty document, and a path
    that is the scan's own ``depscan.cbom.json`` is refused: the manifest's
    digest covers that file, and the next ``depscan crypto`` reads it.
    """
    from depscan.lib import crypto_cbom
    from depscan.lib.scan_directory import CBOM_FILE

    reports_dir = getattr(result, "reports_dir", None)
    if out and reports_dir:
        if _is_same_file(str(out), os.path.join(str(reports_dir), CBOM_FILE)):
            print(
                f"depscan report: {out} is the CBOM the scan wrote, which the scan manifest "
                "records by digest; write to another path",
                file=sys.stderr,
            )
            return EXIT_FAILURE

    try:
        document, warnings = crypto_cbom.report_cbom(result)
    except crypto_cbom.CryptoBomUnavailable as exc:
        print(f"depscan report: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    except Exception as exc:  # noqa: BLE001 - one failure becomes the rendering's failure
        return _unexpected_failure(False, exc)
    for warning in warnings:
        LOG.warning("depscan report: %s", warning)
    try:
        if out:
            from depscan.lib.scan_directory import atomic_write_json

            atomic_write_json(str(out), document)
            LOG.info("The CBOM is written to %s", out)
        else:
            print_json_document(document)
    except OSError as exc:
        print(f"depscan report: cannot write the CBOM to {out}: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    return gate_exit_code


def _sarif_destination(out: str) -> Tuple[str, str, str]:
    """The directory, the stem and the suffix the SARIF files of ``-o`` are
    written as: a name with a SARIF suffix, or an existing file, is the
    first file; anything else is a directory that takes the scan's own
    names."""
    path = os.path.abspath(out)
    if not os.path.isdir(path):
        name = os.path.basename(path)
        for suffix in _SARIF_SUFFIXES:
            if name.lower().endswith(suffix) and len(name) > len(suffix):
                return os.path.dirname(path), name[: -len(suffix)], name[-len(suffix) :]
        if os.path.exists(path):
            return os.path.dirname(path), name, ""
    return path, "depscan", ".sarif"


def _clear_numbered(directory: str, stem: str, suffix: str) -> None:
    """Remove the files an earlier write of the same name left in the
    directory: the first file and its numbered siblings, nothing else."""
    import re

    pattern = re.compile(rf"^{re.escape(stem)}(?:-\d+)?{re.escape(suffix)}$")
    try:
        names = os.listdir(directory)
    except OSError:
        return
    for name in names:
        path = os.path.join(directory, name)
        if pattern.match(name) and os.path.isfile(path):
            try:
                os.unlink(path)
            except OSError:
                pass


def _saved_expectations(reports_dir: str) -> Optional[dict]:
    """The gate result the scan saved, or None when it saved none."""
    import json

    from depscan.lib.scan_directory import EXPECTATIONS_FILE

    try:
        with open(os.path.join(reports_dir, EXPECTATIONS_FILE), encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return None
    return document if isinstance(document, dict) else None


def _usage_problem(args: argparse.Namespace) -> Optional[str]:
    """The reason the options cannot be used together, or None.

    ``--level`` and ``--audience`` shape the text and Markdown renderings;
    the JSON document always carries the whole scan and focus document and
    the SARIF log always carries the whole scan, so they are refused with
    ``--format json`` and ``--format sarif`` rather than ignored. A
    ``--report-url`` that is not an http or https URL with a host is refused
    rather than dropped.
    """
    if args.format in ("json", "sarif", "html", "cbom"):
        given = [
            flag
            for flag, value in (
                ("--level", getattr(args, "level", None)),
                ("--audience", getattr(args, "audience", None)),
            )
            if value is not None
        ]
        if given:
            verb = "shape" if len(given) > 1 else "shapes"
            whole = {
                "json": "the whole scan and focus document",
                "sarif": "the whole scan's SARIF log",
                "html": "the whole scan's HTML report",
                "cbom": "the whole scan's CBOM",
            }[args.format]
            return (
                f"{' and '.join(given)} {verb} the text and markdown renderings and "
                f"cannot be used with --format {args.format}, which always renders "
                f"{whole}"
            )
    report_url = getattr(args, "report_url", None)
    if report_url is not None:
        from depscan.lib import markdown_report

        try:
            markdown_report.validate_report_url(report_url)
        except markdown_report.ReportUrlError as exc:
            return str(exc)
    return None


def run_report_args(args: argparse.Namespace) -> int:
    """Run the report command from parsed arguments; the exit code.

    A directory that cannot be loaded, or an explanation whose inputs the
    directory does not hold, is reported with the reason on stderr and
    exits 1; in json format the reason is also the error document on
    stdout, with ``report`` as its verb. In text mode the tables go to
    stdout through the same console the scan renders on; in json mode
    stdout carries exactly one JSON document and nothing else.

    The decisions, when the run has any, are applied to the saved findings
    and the gate runs again before anything renders: the decisions and gate
    block prints ahead of the full tables, and the exit code carries the
    gate, 4 over 3, beside the codes the exit table always had. A baseline
    that cannot be read, or whose digest does not match, stops the run with
    exit 1 and the reason, exactly as a scan stops, and so does a scan whose
    recorded gate can no longer be evaluated (the files it recorded and the
    gate result it saved are all gone). A decisions option that cannot be
    used is a usage error and exits 2.
    """
    json_output = args.format in ("json", "sarif")
    usage = _usage_problem(args)
    if usage:
        if json_output:
            print_error_document(EXIT_USAGE, "report", usage)
        else:
            print(f"depscan report: {usage}", file=sys.stderr)
        return EXIT_USAGE
    try:
        result = api.load_scan(args.scan_dir)
    except api.ScanError as exc:
        message = str(exc)
        if json_output:
            print_error_document(EXIT_FAILURE, "report", message)
        else:
            print(f"depscan report: {message}", file=sys.stderr)
        return EXIT_FAILURE
    except Exception as exc:
        return _unexpected_failure(json_output, exc)
    try:
        expectations, gate_exit_code = _reevaluate(args, result)
    except decisions_lib.DecisionsUsageError as exc:
        message = str(exc)
        if json_output:
            print_error_document(EXIT_USAGE, "report", message)
        else:
            print(message, file=sys.stderr)
        return EXIT_USAGE
    except (decision_lib.BaselineError, decisions_lib.GateUnavailableError) as exc:
        message = str(exc)
        if json_output:
            print_error_document(EXIT_FAILURE, "report", message)
        else:
            print(f"depscan report: {message}", file=sys.stderr)
        return EXIT_FAILURE
    except Exception as exc:
        return _unexpected_failure(json_output, exc)
    if args.format == "sarif":
        return _run_sarif_report(result, expectations, gate_exit_code, getattr(args, "out", None))
    if args.format == "cbom":
        return _run_cbom_report(result, getattr(args, "out", None), gate_exit_code)
    effective_level = focus_render.resolve_level(
        getattr(args, "level", None), getattr(args, "audience", None), default=2
    )
    audience = getattr(args, "audience", None)
    # The audience preset's extras apply only when --level was not given.
    preset = getattr(args, "level", None) is None and audience is not None
    try:
        focus_document = api.focus(
            result,
            focus_rules=getattr(args, "focus_rules", None),
            limit=getattr(args, "focus_limit", None),
            expectations=expectations,
            reapply_decisions=False,
        )
    except ValueError as exc:
        message = f"depscan report: {exc}"
        if json_output:
            print_error_document(EXIT_USAGE, "report", message)
        else:
            print(message, file=sys.stderr)
        return EXIT_USAGE
    except Exception as exc:
        return _unexpected_failure(json_output, exc)
    if json_output:
        # The text rendering prints the warnings in the decisions block; the
        # json document carries them, and stderr names them for a reader.
        for warning in (expectations or {}).get("warnings") or []:
            LOG.warning("depscan report: %s", warning)
        _run_json_report(result, expectations, focus_document)
        return gate_exit_code
    if args.format == "html":
        # The findings carry the decisions this run applied (they were
        # changed in place), so the page shows the gate as it stands now,
        # the way the markdown summary does.
        from depscan.lib import html_report, markdown_report, reach_view

        diff_doc = markdown_report.compute_baseline_diff(
            result, expectations, cli_baseline=getattr(args, "baseline", None)
        )
        target = getattr(args, "out", None) or os.path.join(
            str(result.reports_dir), "depscan.html"
        )
        from jinja2 import TemplateError

        try:
            services, ai_inventory = html_report.service_ai_facts(
                str(result.reports_dir), result.findings
            )
            html_report.render_documents(
                findings=result.findings,
                focus=focus_document,
                expectations=expectations,
                manifest=result.manifest,
                out_path=target,
                diff=diff_doc,
                dependencies=html_report.dependency_facts(
                    str(result.reports_dir), result.findings, manifest=result.manifest
                ),
                services=services,
                ai_inventory=ai_inventory,
                memory_safety=_memory_safety_posture(result),
                crypto=_crypto_posture(result),
                evidence=reach_view.evidence_facts(
                    str(result.reports_dir), result.findings, manifest=result.manifest
                ),
            )
        except (OSError, TemplateError) as exc:
            print(
                f"depscan report: cannot write the HTML report to {target}: {exc}",
                file=sys.stderr,
            )
            return EXIT_FAILURE
        LOG.info("The HTML report is written to %s", target)
        return gate_exit_code
    if args.format == "markdown":
        from depscan.lib import markdown_report

        md_level = focus_render.resolve_level(
            getattr(args, "level", None), getattr(args, "audience", None), default=1
        )
        diff_doc = markdown_report.compute_baseline_diff(
            result, expectations, cli_baseline=getattr(args, "baseline", None)
        )
        rendered = markdown_report.render_markdown_report(
            focus_document,
            level=md_level,
            audience=audience,
            preset=preset,
            expectations=expectations,
            diff_doc=diff_doc,
            report_url=getattr(args, "report_url", None),
        )
        sys.stdout.write(rendered)
        sys.stdout.flush()
        return gate_exit_code
    manifest = result.manifest or {}
    header = (
        f"Scan of {result.reports_dir}: dep-scan "
        f"{manifest.get('depscanVersion', 'unknown')}, layout "
        f"{manifest.get('layoutVersion', 'unknown')}"
    )
    # Render levels 0/1 (and level 3 focus details) via the shared focus renderer.
    focus_render.print_focus(
        focus_document,
        level=effective_level,
        audience=audience,
        head=header,
        console=console,
        preset=preset,
    )
    decisions_lib.print_block(expectations, len(result.findings))
    if effective_level >= 2:
        for tscan in result.types:
            _render_results(tscan, result.findings, result.manifest)
        coverage = (manifest.get("database") or {}).get("coverage")
        for line in without_purl_lines(coverage):
            console.print(markup_safe(line))
        _render_binary_review(result)
        _render_supply_chain(result)
        _render_crypto(result)
        _render_crypto_view(result)
        _render_services_ai(result)
        _render_memory_safety_posture(result)
    if args.explain:
        try:
            text = api.explain(result, mode=args.explanation_mode)
        except api.ScanError as exc:
            print(f"depscan report: {exc}", file=sys.stderr)
            return EXIT_FAILURE
        # The explanation is rendered text already, so a bracket in it is
        # not markup.
        console.print(clean(text), markup=False)
    return gate_exit_code


def run_report_command(argv: List[str]) -> int:
    """Run the report command from a raw argv; returns the process exit code."""
    return run_report_args(parse_report_args(argv))
