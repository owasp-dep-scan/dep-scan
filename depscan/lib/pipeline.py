"""The scan pipeline: one stage function per phase of a depscan run.

``depscan.api.scan`` builds a :class:`ScanContext` and calls the stages in
order. Each stage is a plain function over the context (plus the
per-project-type :class:`TypeScan` for the loop stages); the context is plain
data with no stage methods on it, so a later task can persist and re-run
single stages.

Stage order, which reproduces the order the previous single function used:

1. ``configure_output`` - console, quiet and debug handling
2. ``start_server_mode`` - server mode returns before any scan stage runs
3. ``stage_setup`` - banner, input validation, search order, directories,
   the option dictionary
4. ``stage_database`` - image resolution, shards, download, the empty
   database guard, custom data
5. ``finalize_setup`` - project types detection, report file paths, the
   license pseudo type, the sample config
6. per project type: ``stage_inventory`` (BOM generation or loading),
   ``stage_analysis_licenses`` and ``stage_analysis_risk`` (the analysis
   steps that run before the search), ``announce_scan_targets``,
   ``stage_enrichment`` (reachability), ``stage_memory_safety`` (the C and
   C++ memory-safety scan), ``stage_matching`` (the vulnerability
   lookup), ``stage_analysis_vdr`` (the VDR file and summary),
   ``stage_render_explain`` (explanation and CSAF export)
7. ``stage_render_reports`` - the text export, template reports and VDR
   annotations; ``finish_scan_directory`` then writes the HTML report from
   the finished documents

A stage that must stop the scan logs the message the scan always printed and
raises :class:`ScanStageError` with the same message; the caller turns that
into the same exit code. Stages never call ``sys.exit`` themselves.
"""

import contextlib
import dataclasses
import glob
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time
from dataclasses import dataclass, field, replace
from urllib.parse import unquote
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Set,
    Tuple,
)

if TYPE_CHECKING:
    from analysis_lib.evidence.adapters import AdapterResult

    from depscan.lib.projects import ProjectRoot

from analysis_lib import ReachabilityAnalysisKV, VdrAnalysisKV
from analysis_lib import get_all_bom_files as _all_bom_files
from analysis_lib import analyzers as analyzers_lib
from analysis_lib.output import (
    exploitability_grade_stats,
    licenses_risk_table,
    summary_stats,
)
from analysis_lib.component_roles import ComponentRoles, read_component_roles
from analysis_lib.packages import get_all_pkg_list, get_pkg_list
from analysis_lib.evidence import store as evidence_store
from analysis_lib.evidence.adapters import AdapterResult, bom_tool_version, path_below
from analysis_lib.findings import decisions as decision_lib
from analysis_lib.findings.vdr_write import render_entries
from analysis_lib.function_reach import function_match
from analysis_lib.purls import component_identity
from analysis_lib.reachability import get_reachability_impl
from analysis_lib.search import get_pkgs_by_scope, is_searchable
from analysis_lib.terminal import markup_safe
from analysis_lib.vdr import VDRAnalyzer
from analysis_lib.vex.emit import export_csaf
from custom_json_diff.lib.utils import file_write, json_load
from rich.panel import Panel
from vdb.lib import config, search
from vdb.lib.utils import parse_purl
from xbom_lib import tool_settings
from xbom_lib.cdxgen import remove_stale_slices
from xbom_lib.events import clean_line
from xbom_lib.internal_packages import (
    INTERNAL_PROPERTY,
    InternalPackageSettings,
    InternalPatternError,
)

from depscan import get_version
from depscan.lib import (
    binary_review,
    cdx_audit,
    internal_audit,
    crypto_review,
    crypto_settings,
    crypto_view,
    explainer,
    memory_safety_review,
    service_ai_review,
    supply_chain_review,
    utils,
)
from depscan.lib import composer_dirs
from depscan.lib.exclusions import ExclusionSet
from depscan.lib.projects import SKIPPED_DIRS, type_project_roots
from depscan.lib import doctor as doctor_lib
from depscan.lib import internal_settings
from depscan.lib import html_report
from depscan.lib import reach_view
from depscan.lib import logger as logger_lib
from depscan.lib import decisions as decisions_mod
from depscan.lib import scan_directory, tomlparse, vdb_setup
from depscan.lib.bom import (
    ScanFailureError,
    absent_build_state_dirs,
    annotate_vdr,
    bom_spec_version_error,
    blint_reviews_requested,
    clear_tool_outputs,
    create_bom,
    create_boms_per_root,
    create_tree_inventory_boms,
    create_empty_vdr,
    discover_reachability_reports,
    export_bom,
    reachability_slice_files,
)
from depscan.cli_options import DEFAULT_SPEC_VERSION
from depscan.lib.config import (
    DEPSCAN_DEFAULT_VDR_FILE,
    UNIVERSAL_SCAN_TYPE,
    VDB_USE_SHARDS,
    license_data_dir,
    spdx_license_list,
    write_vdb_image_marker,
)
from depscan.lib.license import build_license_data, bulk_lookup, packages_without_license_data
from depscan.lib.logger import DEBUG, LOG, console, log_console
from depscan.lib import boundary_inventory
from depscan.lib import memory_safety as memory_safety_lib
from depscan.lib.progress import tool_activity
from depscan.lib.verdict_words import no_vulnerabilities_line


def get_all_bom_files(from_dir):
    """The BOM files under ``from_dir``, without the CBOM the crypto stage
    wrote there: it holds crypto components only and is an output of the
    scan, never an input of the next one."""
    return [
        path
        for path in _all_bom_files(from_dir)
        if os.path.basename(path) != scan_directory.CBOM_FILE
    ]


LOGO = """
  _|  _  ._   _  _  _. ._
 (_| (/_ |_) _> (_ (_| | |
         |
"""

SERVER_LIB = None
try:
    from server_lib import ServerOptions, simple

    SERVER_LIB = simple
except ImportError:
    pass


class ScanStageError(RuntimeError):
    """A stage decided the scan must stop.

    The stage has already logged every message the scan prints for this
    condition and passes the same message to this error, so the caller can
    report why the scan stopped; the CLI verb dispatch catches this error and
    exits with code 1.
    """


class ServerRequirementError(RuntimeError):
    """The server cannot start: a package or a requirement is missing.

    :func:`start_server_mode` raises it instead of returning False, so the
    caller always holds the reason to report.
    """


@dataclass
class TypeScan:
    """The per-project-type state the loop stages pass to each other.

    One instance is created per project type. The fields reset per type
    (BOM paths, package list, results) deliberately live here rather than on
    the context so a second type cannot inherit the first type's values.
    """

    project_type: str
    vuln_analyzer: Optional[str] = None
    bom_dir: Optional[str] = None
    lifecycle_mode: bool = False
    prebuild_bom_file: Optional[str] = None
    build_bom_file: Optional[str] = None
    postbuild_bom_file: Optional[str] = None
    container_bom_file: Optional[str] = None
    operations_bom_file: Optional[str] = None
    target_bom_file: Optional[str] = None
    # Why the supply-chain audit failed when it ran and degraded; the scan
    # goes on. The cdx-audit analyzer entry carries it to the manifest.
    risk_error: Optional[str] = None
    #: The cdx-audit report files this type's audit wrote, for the risk
    #: stage's manifest outputs and the cdx-audit entry's targets.
    audit_output_files: List[str] = field(default_factory=list)
    #: The BOM a purl search built for the audit to read: an output of the
    #: risk stage, but an input of the audit, so never one of its targets.
    audit_built_files: List[str] = field(default_factory=list)
    #: What the audit could not assess, in its own words: skipped or failed
    #: targets, a target cap or time budget that cut the queue, registry
    #: lookups that did not run or did not answer. Recorded on the risk
    #: stage as its not-assessed reasons.
    audit_caveats: List[str] = field(default_factory=list)
    #: How many supply-chain findings dep-scan writes from the audit.
    audit_findings_count: int = 0
    #: The finding ids each counting analyzer's converter built for this
    #: type, keyed by analyzer name. The final findings list decides the
    #: counts the manifest and the console state (see
    #: :func:`sync_finding_counts`); these ids say which of its findings
    #: belong to this type when a scan has several.
    converter_finding_ids: Dict[str, Set[str]] = field(default_factory=dict)
    #: The console line the audit prints once the final findings exist:
    #: the stage title and the cdx-audit version.
    audit_console: Optional[Tuple[str, str]] = None
    #: The documents the generator wrote for this type, before a lifecycle
    #: run widens ``bom_files`` to the whole reports directory; the
    #: supply-chain audit reads only this type's own.
    generated_bom_files: List[str] = field(default_factory=list)
    #: Why the requested explanation rendered nothing, named by the
    #: explainer (a missing input or the rendering gates); None when
    #: something was rendered or no explanation was requested.
    explain_not_assessed: Optional[str] = None
    #: This type's manifest analyzer entries, keyed by analyzer name in the
    #: order they were first recorded. They are the one account of what each
    #: analyzer did for the type: the manifest lists the same dictionaries,
    #: and the licenses, risk and matching stages take their status, reason
    #: and notAssessed lines from them (see :func:`put_analyzer_entry`).
    analyzer_entries: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    #: The blint report directory this type's adapter read, so a directory
    #: another type already accounted for is not counted twice.
    blint_report_dir: Optional[str] = None
    #: The per-binary memory-safety documents the blint collector read, as
    #: ``(source, result)`` pairs: the memory-safety stage grades their
    #: weakness records, also when the review's own result was refused.
    blint_memsafe_reads: List[Any] = field(default_factory=list)
    #: The build-state directories the type's single run from the scan root
    #: could create there and that did not exist when it started.
    build_state_candidates: List[str] = field(default_factory=list)
    # Why BOM generation failed for this type; the scan goes on to the next.
    inventory_error: Optional[str] = None
    #: Why the inventory failed in whole or in part, although the scan may go
    #: on with the components other documents list.
    inventory_failure: Optional[str] = None
    bom_files: List[str] = field(default_factory=list)
    nominated_bom_file: Optional[str] = None
    bom_file: Optional[str] = None
    pkg_list: List[Dict] = field(default_factory=list)
    #: The scanned project and the components that npm packages bundle, as
    #: the loaded BOM documents state them.
    component_roles: Optional[ComponentRoles] = None
    scoped_pkgs: Dict = field(default_factory=dict)
    reachability_analyzer: Optional[str] = None
    reachability_options: Optional[ReachabilityAnalysisKV] = None
    direct_purls: Dict = field(default_factory=dict)
    reached_purls: Dict = field(default_factory=dict)
    reached_services: Dict = field(default_factory=dict)
    endpoint_reached_purls: Dict = field(default_factory=dict)
    #: True once the reachability engine ran and returned a result for this
    #: type; slices on disk alone do not make the analysis succeeded.
    reachability_succeeded: bool = False
    #: The evidence adapter result of every producer that produced records or
    #: read a report for this type, keyed by producer name: the reachability
    #: analyzers from the BOM step and this stage, and the evidence producers
    #: (blint, cdxgen, tracebom) from this stage. The analyzer entries read
    #: only the reachability names; the store write and the exploitability
    #: inputs read them all.
    adapter_results: Dict[str, "AdapterResult"] = field(default_factory=dict)
    #: cdxgen's adapter result of each BOM document, keyed by the path the
    #: inventory stage listed it under.
    cdxgen_reads: Dict[str, "AdapterResult"] = field(default_factory=dict)
    #: For each BOM document in ``cdxgen_reads``, the keys (``bom-ref``, else
    #: purl) and the comparable purls of the components of that document the
    #: loaders keep, assessed or refused alike. A document whose result was
    #: not completed owes every loaded package these name a reason in
    #: ``ScanContext.usage_not_assessed``.
    cdxgen_document_keys: Dict[str, Tuple[Set[str], Set[str]]] = field(default_factory=dict)
    #: Why atom could not have seen every use of a package, by comparable
    #: purl. Set through :func:`_mark_reach_gap`; a package something reached
    #: keeps its reach.
    reach_gaps: Dict[str, str] = field(default_factory=dict)
    #: The Composer packages whose use cdxgen could not have seen, by what
    #: they lack and the advice that goes with it (see
    #: :func:`_mark_classmap_gaps`).
    classmap_gaps: Dict[Tuple[str, str], List[str]] = field(default_factory=dict)
    #: How many cdxgen usage records of this type matched no loaded component
    #: and therefore graded nothing; the matching stage's manifest entry
    #: carries the count as a not-assessed line.
    ungraded_usage_records: int = 0
    #: A per-project PHP or .NET scan also lists the packages of the whole
    #: tree: the runs to make and the documents they wrote, by repository.
    inventory_trees: List[Any] = field(default_factory=list)
    inventory_boms: Dict[Optional[str], str] = field(default_factory=dict)
    #: The BOM documents cdxgen wrote with an introspection score below its
    #: gate (exit status 4); their fidelity tier is logged from the
    #: introspection records.
    introspection_gate_missed: List[str] = field(default_factory=list)
    #: Each BOM document of this type parsed once, keyed by path: the parsed
    #: value, or the text when it is not JSON, or None when it is unreadable.
    #: Emptied once the type's evidence producers have read them.
    bom_documents: Dict[str, Any] = field(default_factory=dict, repr=False)
    results: List = field(default_factory=list)
    vdr_result: Optional[object] = None
    vdr_file: Optional[str] = None
    summary: Dict = field(default_factory=dict)
    #: Reasons parts of this type's analysis did not run, such as an atom run
    #: that ATOM_TIMEOUT stopped. Kept on the scan so a later stage can write
    #: them out instead of counting the affected parts as clean.
    not_assessed: List[str] = field(default_factory=list)
    #: The project roots this type runs per project, in scan order; empty
    #: when the type did not run per project.
    project_roots: List[Any] = field(default_factory=list)
    #: The fixture roots the type's discovery named: recorded in the
    #: projects file with the fixture scope, never run, unless the scan
    #: asked for fixtures, which moves them to ``project_roots``.
    fixture_roots: List[Any] = field(default_factory=list)
    #: The cdxgen ``--exclude`` patterns the type's single run from the scan
    #: root passes, so the fixture projects stay out of its walk.
    cdxgen_excludes: List[str] = field(default_factory=list)
    #: The Composer libraries that single run keeps out of the code analysis,
    #: relative to the scan root.
    composer_libraries: List[str] = field(default_factory=list)
    #: One outcome per project root of a per-project run, in scan order, as
    #: the BOM step reported them. Empty when the type did not run per
    #: project.
    root_results: List[Any] = field(default_factory=list)


@dataclass
class ScanContext:
    """Plain data shared by the stages of one scan.

    ``scans`` holds one :class:`TypeScan` per project type that produced
    results. ``summary`` and ``vdr_file`` carry the last matched type's
    values for the report rendering, ``bom_file`` the BOM of the last type
    whose BOMs were produced, and the vulnerability lists aggregate every
    type.
    """

    args: Any
    src_dir: str = ""
    #: The directory the reachability reports' file paths are relative to,
    #: or None when the scan does not know it. A scan that ran the tools
    #: knows: it is the source directory they scanned. A scan of stored BOMs
    #: and slices knows only when the user named the source directory.
    source_root: Optional[str] = None
    reports_dir: str = ""
    depscan_options: Dict = field(default_factory=dict)
    #: The internal package settings of this scan
    #: (xbom_lib.internal_packages.InternalPackageSettings), also in
    #: ``depscan_options["internal_packages"]`` for the BOM step.
    internal_packages: Optional[Any] = None
    perform_risk_audit: bool = False
    #: Whether this scan already warned that the requested supply-chain
    #: audit cannot run, so a scan of several types warns once.
    audit_unavailable_warned: bool = False
    #: Whether the supply-chain audit runs only because a bare purl search
    #: turns it on, not because a check or profile asked for it; a tool it
    #: cannot run is then an info line, not a warning.
    audit_automatic: bool = False
    user_bom_dir: Optional[str] = None
    bom_dir_mode: bool = False
    config_file_mode: bool = False
    # Whether this run writes a scan directory. The server's per-request
    # scans leave it off: their output is the response, not a directory.
    write_scan_dir: bool = False
    # The doctor report collected once per scan, and the scan directory
    # builder the stages record their manifest entries into.
    doctor_report: Optional[doctor_lib.DoctorReport] = None
    scan_dir: Optional[scan_directory.ScanDirectory] = None
    # Database selection for this scan.
    scan_vdb_url: Optional[str] = None
    vdb_user_pinned: bool = False
    vdb_flavor: Optional[str] = None
    shards_connected: List[str] = field(default_factory=list)
    project_types: List[str] = field(default_factory=list)
    # The package list a --purl scan searches; empty for every other mode.
    purl_pkg_list: List[Dict] = field(default_factory=list)
    scans: List[TypeScan] = field(default_factory=list)
    # Report file paths and the rendering aggregates.
    html_report_file: Optional[str] = None
    txt_report_file: Optional[str] = None
    llm_prompt_file: Optional[str] = None
    all_pkg_vulnerabilities: List = field(default_factory=list)
    #: The findings the project type scans built, one document per advisory
    #: and affected component, merged across types by the same precedence
    #: rule the exploitability map folds with.
    all_findings: List = field(default_factory=list)
    #: The (advisory id, affects ref) -> Exploitability map the project type
    #: scans graded, for the findings document; a pair whose reach was
    #: assessed keeps the assessment over a later unassessed one.
    exploitability: Dict = field(default_factory=dict)
    #: The evidence records this scan's adapters built, in arrival order, so
    #: a scan of several project types rewrites the store once per type
    #: holding every type's records without reading the previous file back.
    #: A record that arrives again is kept again; the store's write rules
    #: fold the copies (and merge their caveats) at write time.
    evidence_records: List = field(default_factory=list)
    #: Whether a blint review of this scan completed, and the coverage
    #: reports it wrote, so the rendering states the review's coverage
    #: whatever the inventory outcome of the type that ran it was.
    blint_review_ran: bool = False
    #: Whether the memory-safety stage read atom's findings or the boundary
    #: inventory, so a C tree whose inventory found no packages still
    #: writes its findings file.
    memory_safety_ran: bool = False
    #: Whether the crypto stage read the CBOM producers' reports, so a tree
    #: whose inventory found no packages still writes its findings file
    #: when the crypto check ran.
    crypto_ran: bool = False
    #: The trees the crypto stage already ran the dosai crypto pass on, by
    #: real path, with the project type whose entry accounts for the run:
    #: one dosai run per tree per scan, whatever the number of project
    #: types.
    crypto_dosai_trees: Dict[str, str] = field(default_factory=dict)
    #: The BOM documents the crypto stage has seen, so the CBOM it writes
    #: at each type's pass carries every type's crypto components.
    crypto_bom_files: Set[str] = field(default_factory=set)
    blint_coverage_files: List[str] = field(default_factory=list)
    #: The blint report directories an analyzer entry already accounts
    #: for: a type that reads another type's review gets no entry of its
    #: own, so one review is one entry.
    blint_entry_dirs: Set[str] = field(default_factory=set)
    #: The Python object ids of the records already in ``evidence_records``,
    #: so a result shared by several types is added once.
    evidence_record_objects: Set[int] = field(default_factory=set)
    #: Why a package's usage evidence was not assessed, keyed by comparable
    #: purl: the reason cdxgen's adapter gave for not assessing a BOM
    #: document that names the package. Every graded finding of such a
    #: package carries the reason in its coverage, proven presence included,
    #: so a finding that graded on another BOM's records still names the BOM
    #: that was not read.
    usage_not_assessed: Dict[str, str] = field(default_factory=dict)
    #: What the vulnerability database could and could not check for this
    #: scan (analysis_lib.dbcoverage.DatabaseCoverage): the purl types no
    #: local data covers and their components, the lagging shards that
    #: answered components of the scan, and the features the metadata
    #: tables gate. The database stage starts it, the matching stage and the
    #: search path fill it, and the manifest's database block and the
    #: database stage's not-assessed lines read it.
    database_coverage: Optional[Any] = None
    #: The ``VDB_AUTO_FETCH`` environment value and vdb's config value an
    #: offline database stage replaced, put back by restore_auto_fetch when
    #: the scan ends; None when nothing was replaced.
    saved_auto_fetch: Optional[Tuple[Optional[str], Any]] = None
    #: Whether the license check was requested but offline mode left the
    #: license fetch off. finalize_setup decides this while the pseudo type
    #: is still on the project type list; the licenses stage reads it,
    #: because removing the pseudo type there aliases the parsed
    #: namespace's own list.
    license_not_fetched_offline: bool = False
    #: The workspace the scanned tree holds (depscan.lib.workspace.Workspace),
    #: or None when the tree is one repository or holds no repository: the
    #: units a multi-repository scan runs, the duplicates it skipped and
    #: the directories it did not walk.
    workspace: Optional[Any] = None
    #: The Composer libraries outside a ``vendor`` folder, read once per scan.
    composer_library_paths: Optional[List[str]] = None
    #: The atom AST cache directories (``.chen``) that existed under the
    #: scanned tree before the scan ran, so the finisher removes exactly the
    #: ones this run's tools created and never a cache that was already
    #: there. atom offers a cache directory option, but no environment
    #: variable of cdxgen's reaches it, so the cache of every run lands in
    #: the scanned tree and the scan removes it again.
    chen_dirs_before: Optional[Set[str]] = None
    #: The directory the build tools' output goes to instead of the scanned
    #: tree (cargo's target directory, gradle's project cache, SwiftPM's
    #: scratch path), and the environment values the scan replaced to send
    #: it there, restored when the scan finishes.
    build_output_dir: Optional[str] = None
    build_output_saved_env: Dict[str, Optional[str]] = field(default_factory=dict)
    #: The build-state directories a scanned project root did not hold when
    #: its cdxgen run started (gradle ``build``, SwiftPM ``.swiftpm``,
    #: dotnet ``obj`` and ``bin``, the ones no environment value moves out
    #: of the tree). The finisher removes those that exist when it runs,
    #: within the limits :func:`_removable_build_state` sets.
    build_state_candidates: List[str] = field(default_factory=list)
    #: Whether :func:`restore_scanned_tree` already ran for this scan.
    tree_restored: bool = False
    #: atom's adapter results, one per group of atom output files read
    #: together, keyed by the group's sorted resolved paths. A file is read
    #: once per scan, by the first project type whose enrichment finds it,
    #: with that type's run markers (an atom timeout) as caveats; later types
    #: reuse the group's records instead of reading the file again.
    atom_results: Dict[Tuple[str, ...], "AdapterResult"] = field(default_factory=dict)
    #: When the scan started, as a ``time.time()`` value. The memory-safety
    #: stage reuses an atom file only when this scan's cdxgen run wrote it,
    #: which a file older than this cannot be.
    started_at: float = field(default_factory=time.time)
    #: The trees the memory-safety stage already ran atom on, by real path,
    #: with the project type whose entry accounts for the run: one atom run
    #: per tree per scan, whatever the number of project types.
    memory_safety_trees: Dict[str, str] = field(default_factory=dict)
    #: The rule table this scan grades with, loaded once before matching.
    grading_rules: Optional[Any] = None
    #: The focus rule table and optional limit override, loaded once in setup.
    focus_rules: Optional[Any] = None
    focus_limit: Optional[int] = None
    #: The built depscan-focus document, written to depscan.focus.json.
    focus_document: Optional[Dict[str, Any]] = None
    #: Set by the render stage: finish_scan_directory writes depscan.html
    #: and prints the verdict once the scan's documents are final.
    render_pending: bool = False
    #: BOM declaration facts the remedy clusters use, loaded once so the
    #: recommendations written on findings and the focus document agree.
    focus_declarations: Optional[Dict[str, Any]] = None
    #: Recording-only console used to keep full level-2 tables in depscan.txt
    #: when the terminal prints level 0 or 1.
    record_console: Optional[Any] = None
    #: The decisions this scan applies (depscan.lib.decisions.RunDecisions):
    #: the decisions file, the VEX statements, the command-line expectations
    #: and the baseline; None for a scan without decisions work. It travels
    #: on the context and never through the options, whose every value the
    #: manifest copies.
    decisions: Optional[Any] = None
    #: pending until the decisions stage ran, then done, or failed with the
    #: reason on a baseline that could not be read; the manifest writer on a
    #: stopped scan reads it to skip the work that already failed.
    decisions_outcome: str = "pending"
    #: The gate result the decisions stage wrote, the
    #: depscan.expectations.json document the render stage prints.
    expectations: Optional[Dict[str, Any]] = None
    #: The findings this scan built, kept for the manifest writer.
    findings_list: List = field(default_factory=list)
    all_pkg_group_rows: Dict = field(default_factory=dict)
    summary: Optional[Dict] = None
    vdr_file: Optional[str] = None
    bom_file: Optional[str] = None


def build_context(args) -> ScanContext:
    """Create the scan context from the parsed CLI options."""
    from analysis_lib.dbcoverage import DatabaseCoverage

    ctx = ScanContext(args=args)
    # Every scan carries one coverage record, whatever stage resolves the
    # database: the server prepares the database once for all requests, so
    # the record cannot start in the database stage alone.
    ctx.database_coverage = DatabaseCoverage()
    ctx.perform_risk_audit = args.risk_audit
    return ctx


def configure_output(ctx):
    """Apply quiet/debug console settings and print the CI donation panel."""
    args = ctx.args
    logger_lib.set_run_mode(quiet=bool(args.quiet))
    if (
        os.getenv("CI")
        # The panel is for a plain continuous integration log; a JSON run,
        # --quiet and the servers print no decoration.
        and logger_lib.interactive().code not in ("json", "service", "quiet")
        and not os.getenv("GITHUB_REPOSITORY", "").lower().startswith("owasp")
        and not args.no_banner
        and not os.getenv("INPUT_THANK_YOU", "") == "I have sponsored OWASP-dep-scan."
    ):
        log_console.print(
            Panel(
                "OWASP foundation relies on donations to fund our projects.\nPlease donate at: https://owasp.org/donate/?reponame=www-project-dep-scan&title=OWASP+depscan",
                title="Donate to the OWASP Foundation",
                expand=False,
            )
        )
    # Should we be quiet
    if args.quiet:
        args.explain = False
        LOG.disabled = True
        args.enable_debug = False
        os.environ["SCAN_DEBUG_MODE"] = "off"
        os.environ["CDXGEN_DEBUG_MODE"] = "off"
        console.quiet = True
        log_console.quiet = True
        args.no_vuln_table = True
    # Should we enable debug
    if args.enable_debug:
        os.environ["SCAN_DEBUG_MODE"] = "debug"
        os.environ["CDXGEN_DEBUG_MODE"] = "debug"
        LOG.setLevel(DEBUG)


def build_server_bom_scanner(database_ctx=None):
    """Build the BOM scanner the depscan server injects into its requests.

    The server package cannot import depscan (depscan depends on it), so it
    receives this callable through ``ServerOptions`` the same way it receives
    ``create_bom``. It scans one BOM file through the API with the
    rendering off and returns the VDR vulnerabilities for the response; a
    scan that stops early raises, so a failed request can never come back
    looking like a scan with no vulnerabilities.

    Requests skip the database stage. :func:`start_server_mode` runs it once,
    with the options the server was started with, before the server accepts
    requests. Running it per request would download or replace the database
    inside a request whenever it aged past ``VDB_AGE_HOURS``, or whenever the
    server's database options differed from the defaults the request uses.
    ``database_ctx`` is the startup context that stage ran on; each request
    starts from its flavor, shards and database coverage state.

    ``depscan.api`` imports this module, so the import is done here at call
    time rather than at module level to keep the import graph acyclic.
    """

    from depscan import api

    def scan_bom(bom_file, reports_dir, project_type, *, suggest_mode=False, fuzzy_search=False):
        options = api.scan_options(
            bom=bom_file,
            reports_dir=reports_dir,
            project_type=[project_type],
            no_banner=True,
            no_vuln_table=True,
            reachability_analyzer="off",
            risk_audit=False,
            fail_on_error=False,
            # The server always searched without an explicit order, which is
            # the batched search path; the CLI default would switch it.
            search_order=None,
            suggest=suggest_mode,
            fuzzy_search=fuzzy_search,
        )
        # The server's own settings, built once when it started.
        options.internal_packages = getattr(database_ctx, "internal_packages", None)
        recording = console.record
        try:
            result = api._run_stages(
                options, render=False, database=False, database_from=database_ctx
            )
        finally:
            # The enrichment stage turns on console recording for the text
            # report, which a request never writes. Drop what was recorded so
            # a long-running server does not keep every request's output.
            if not recording and console.record:
                console.export_text(clear=True)
                console.record = False
        return result.vulnerabilities

    return scan_bom


#: How long the startup announcement waits for the server's listening socket
#: to accept a connection, in seconds. The bind happens moments after the
#: server package's startup hooks run; the deadline only bounds a start that
#: never comes up, where nothing is announced at all.
ANNOUNCE_TIMEOUT_SECONDS = 30.0

#: The response header that marks every answer this process's server gives.
#: The announcement probe reads it to tell the server it started from
#: whatever else may already hold the port.
_SERVING_MARKER_HEADER = "X-Depscan-Instance"


def _listener_candidates(host):
    """The addresses the startup announcement may probe.

    The configured host comes first; the loopback forms follow, for a
    wildcard or IPv6-any host whose socket also accepts loopback
    connections. Duplicates and empty names are dropped, order kept.
    """
    seen = set()
    ordered = []
    for candidate in (host, "127.0.0.1", "::1", "localhost"):
        if candidate and candidate not in seen:
            seen.add(candidate)
            ordered.append(candidate)
    return ordered


def _carries_marker(response: bytes, marker: str) -> bool:
    """Whether an HTTP response head carries this process's marker header."""
    head = response.split(b"\r\n\r\n", 1)[0]
    for line in head.split(b"\r\n"):
        name, _, value = line.partition(b":")
        if name.strip().lower() == _SERVING_MARKER_HEADER.lower().encode():
            return value.strip().decode("latin-1") == marker
    return False


def _answers_with_marker(host, port, marker: str) -> bool:
    """Whether the server answering this port carries this process's marker.

    A successful connection proves only that something listens; when the
    port was already held by another process, the bind that follows fails.
    This process's server stamps every response, whatever its status, with
    the marker header, so the probe can tell the server it started from a
    squatter or from another dep-scan server.
    """
    try:
        port_number = int(port)
    except (TypeError, ValueError):
        return False
    try:
        with socket.create_connection((host, port_number), timeout=0.25) as probe:
            probe.settimeout(1.0)
            probe.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
            response = b""
            while len(response) < 4096:
                chunk = probe.recv(1024)
                if not chunk:
                    break
                response += chunk
                if b"\r\n\r\n" in response:
                    break
    except OSError:
        return False
    return _carries_marker(response, marker)


def _wait_until_listening(
    host, port, marker: str, announce: Callable[[], None], cancelled
) -> None:
    """Announce once the server answering the port carries this process's marker.

    The thread returns without announcing when the cancellation event is set
    or the deadline passes, so a server that never binds, or whose port is
    held by something else, announces nothing.
    """
    deadline = time.monotonic() + ANNOUNCE_TIMEOUT_SECONDS
    while time.monotonic() < deadline and not cancelled.is_set():
        for candidate in _listener_candidates(host):
            if _answers_with_marker(candidate, port, marker):
                if not cancelled.is_set():
                    announce()
                return
        time.sleep(0.05)


def _announce_once_listening(app, host, port, announce: Callable[[], None]):
    """Run ``announce`` through a hook the server calls once it serves.

    The server package's startup hooks run before it binds its socket, so
    announcing from the hook alone would print before the server is
    listening, and announcing on the first successful connection alone
    would announce for whatever already holds the port when the bind later
    fails. The hook therefore stamps the app's responses with a
    per-process marker header and starts a daemon thread that polls the
    port for a server answering with that marker: only the server this
    process started can carry it, so the announcement names a server that
    is listening and is ours. The returned event cancels the thread.
    """
    cancelled = threading.Event()
    marker = f"dep-scan-{secrets.token_hex(8)}"

    def mark_response(response):
        response.headers[_SERVING_MARKER_HEADER] = marker
        return response

    def start_hook():
        threading.Thread(
            target=_wait_until_listening,
            args=(host, port, marker, announce, cancelled),
            daemon=True,
        ).start()

    app.after_request(mark_response)
    app.before_serving(start_hook)
    return cancelled


def start_server_mode(ctx, started_hook: Optional[Callable[[], None]] = None):
    """Prepare the database once, then start the depscan server.

    No other scan stage runs here. A database that cannot be prepared raises
    :class:`ScanStageError`, so the server never starts without one. A server
    whose packages are missing, or that refuses its requirements, raises
    :class:`ServerRequirementError` with the reason.

    ``started_hook``, when given, runs once the server's listening socket
    accepts connections; the announce reason is described in
    :func:`_announce_once_listening`.
    """
    args = ctx.args
    if SERVER_LIB:
        if ctx.internal_packages is None:
            load_internal_packages(ctx)
        stage_database(ctx)
        # Flask compares the request content length against this value,
        # so it must be an int (bytes); the raw env str would raise
        # TypeError on every upload instead of returning 413.
        max_content_length = None
        if raw_max_length := os.getenv("DEPSCAN_SERVER_MAX_CONTENT_LENGTH", ""):
            try:
                max_content_length = int(raw_max_length)
            except ValueError:
                LOG.warning(
                    "Ignoring non-numeric DEPSCAN_SERVER_MAX_CONTENT_LENGTH %r",
                    raw_max_length,
                )
        server_options = ServerOptions(
            server_host=args.server_host,
            server_port=args.server_port,
            cdxgen_server=args.cdxgen_server,
            allowed_hosts=args.server_allowed_hosts,
            allowed_paths=args.server_allowed_paths,
            console=log_console,
            logger=LOG,
            debug=args.enable_debug or os.environ.get("SCAN_DEBUG_MODE") == "debug",
            create_bom=create_bom,
            scan_bom=build_server_bom_scanner(ctx),
            max_content_length=max_content_length,
            custom_data_directory=args.custom_data,
            internal_packages=ctx.internal_packages,
        )
        cancelled = None
        if started_hook is not None:
            cancelled = _announce_once_listening(
                simple.app, args.server_host, args.server_port, started_hook
            )
        try:
            started = simple.run_server(server_options)
        finally:
            if cancelled is not None:
                cancelled.set()
        if started is False:
            # run_server returns False only when it refuses a non-local bind
            # without an API key; the same refusal is logged by the server.
            raise ServerRequirementError(
                "The server cannot bind to a non-local host without "
                "DEPSCAN_SERVER_API_KEY or DEPSCAN_SERVER_ALLOW_UNAUTHENTICATED_BIND=true."
            )
        return started
    raise ServerRequirementError(
        "The required packages for server mode are unavailable. Reinstall depscan "
        "using `pip install owasp-depscan[all]`."
    )


def validate_scan_inputs(args):
    """Validate the scan input arguments before any expensive work begins.

    ``--bom``, ``--bom-dir`` and ``--purl`` are mutually exclusive at the
    argparse level, but values supplied via a TOML config file bypass that
    group. Worse, a path that simply did not exist used to be ignored
    silently: ``--bom missing.json`` fell through to generating a brand new
    BOM and ``--bom-dir missing/`` aggregated zero packages, both of which are
    indistinguishable from a clean scan in the output.

    :param args: Parsed CLI arguments.
    :returns: A list of human readable error messages. Empty when the inputs
        are usable.
    """
    errors = []
    provided = [
        (name, value)
        for name, value in (
            ("--bom", args.bom),
            ("--bom-dir", args.bom_dir),
            ("--purl", args.search_purl),
        )
        if value
    ]
    if len(provided) > 1:
        errors.append(
            "The arguments {} are mutually exclusive. Pass only one of them.".format(
                ", ".join(f"`{name}`" for name, _ in provided)
            )
        )
    if args.bom:
        if not os.path.exists(args.bom):
            errors.append(
                f"The BOM file `{args.bom}` passed via `--bom` does not exist. "
                "Generate one with cdxgen, or drop the argument to let depscan create it."
            )
        elif not os.path.isfile(args.bom):
            errors.append(
                f"The path `{args.bom}` passed via `--bom` is not a file. "
                "Use `--bom-dir` to scan a directory of BOM files."
            )
        elif bom_error := _bom_format_error(args.bom) or bom_spec_version_error(
            args.bom, " passed via `--bom`"
        ):
            errors.append(bom_error)
    if args.bom_dir:
        if not os.path.exists(args.bom_dir):
            errors.append(
                f"The BOM directory `{args.bom_dir}` passed via `--bom-dir` does not exist."
            )
        elif not os.path.isdir(args.bom_dir):
            errors.append(
                f"The path `{args.bom_dir}` passed via `--bom-dir` is not a directory. "
                "Use `--bom` to scan a single BOM file."
            )
        else:
            for bom_file in get_all_bom_files(args.bom_dir):
                if bom_error := bom_spec_version_error(bom_file, " in `--bom-dir`"):
                    errors.append(bom_error)
    errors.extend(_project_type_errors(args))
    if getattr(args, "report_template", None) and (reports_dir := _reports_dir_of(args)):
        if problem := custom_report_problem(args.report_name, reports_dir):
            errors.append(problem)
    return errors


def _project_type_errors(args) -> List[str]:
    """The project types that are not names. Each one follows an option on the
    cdxgen command line, so a value such as ``--server`` would be an option."""
    errors = []
    for dest, option in (("project_type", "--type"), ("exclude_types", "--exclude-type")):
        values = getattr(args, dest, None) or []
        for value in values if isinstance(values, list) else [values]:
            for name in (part.strip() for part in str(value).split(",")):
                if name and not tomlparse.PROJECT_TYPE_NAME.fullmatch(name):
                    errors.append(
                        f"{name!r} given with `{option}` is not a project type name; a name "
                        "starts with a letter or a digit and holds letters, digits and . _ + # -"
                    )
    return errors


def _reports_dir_of(args) -> Optional[str]:
    """The absolute reports directory of a scan of ``args``."""
    reports_dir = getattr(args, "reports_dir", None)
    # User has not provided an explicit reports_dir. Reuse the bom_dir
    if not reports_dir and getattr(args, "bom_dir", None):
        reports_dir = os.path.realpath(args.bom_dir)
    return os.path.abspath(reports_dir) if reports_dir else None


def custom_report_problem(report_name, reports_dir: str) -> Optional[str]:
    """Why a custom report cannot be written as ``report_name``, or None.

    Only the user can choose the name, so a name that leads out of the
    reports directory by itself is theirs to give. A name inside it must not
    reach another place through a link, which a scanned project can carry.
    """
    if not report_name or not isinstance(report_name, str):
        return f"--report-name {report_name!r} is not a file name."
    directory = os.path.abspath(reports_dir)
    path = os.path.abspath(os.path.join(directory, report_name))
    if os.path.isdir(path):
        return f"--report-name {report_name!r} names a directory, not a file."
    root = os.path.realpath(directory).rstrip(os.sep) + os.sep
    if path.startswith(directory.rstrip(os.sep) + os.sep) and not os.path.realpath(
        path
    ).startswith(root):
        return (
            f"--report-name {report_name!r} is a link, or lies below one, that leads outside the "
            f"reports directory {reports_dir}. Remove the link or choose another name."
        )
    return None


def _refuse_linked_outputs(ctx) -> None:
    """Stop a scan whose reports would be written through links, before
    anything in the reports directory is deleted or written."""
    reports_dir = str(ctx.reports_dir or "")
    if not reports_dir:
        return
    args = ctx.args
    src_dir = getattr(ctx, "src_dir", None)
    source = _root_directory(src_dir) if src_dir and os.path.exists(src_dir) else None
    sources = [source] if source else []
    # A scan of part of a checkout, such as one of several targets, started at
    # its top, reads that checkout.
    cwd = os.getcwd()
    if source and os.path.exists(os.path.join(cwd, ".git")):
        real_cwd = os.path.realpath(cwd)
        if os.path.realpath(source).startswith(real_cwd.rstrip(os.sep) + os.sep):
            sources.append(cwd)
    message = None
    for root in sources:
        if scan_directory.leaves_source(reports_dir, root):
            real = os.path.realpath(reports_dir)
            message = (
                f"The reports directory {reports_dir} is a link, or lies below one, that leads "
                f"out of {root}, which the scan reads. To write there, pass the real path: "
                f"--reports-dir {real}"
            )
            break
    if message is None:
        bom_dir = getattr(args, "bom_dir", None)
        holds_input = bool(bom_dir) and os.path.realpath(bom_dir) == os.path.realpath(reports_dir)
        custom = [args.report_name] if getattr(args, "report_template", None) else []
        linked = scan_directory.linked_outputs(reports_dir, holds_input, custom)
        if linked:
            message = (
                f"The reports directory {reports_dir} has links that lead out of it where the "
                f"scan writes its files: {', '.join(clean_line(name) for name in linked)}. "
                "Remove them, or choose another directory with --reports-dir."
            )
    if message:
        LOG.error("%s", clean_line(message))
        raise ScanStageError(clean_line(message))


def _bom_format_error(bom_path):
    """Describe why ``bom_path`` cannot be read as a CycloneDX JSON BOM.

    Only the start of the file is read. The package reader parses JSON only,
    so an XML or other document would otherwise yield zero packages and a
    scan that looks clean.

    :returns: An error message, or None when the file starts like JSON.
    """
    try:
        with open(bom_path, "rb") as fp:
            head = fp.read(4096)
    except OSError as e:
        return f"The BOM file `{bom_path}` passed via `--bom` cannot be read: {e}"
    head = head.removeprefix(b"\xef\xbb\xbf").lstrip()
    if head.startswith(b"{"):
        return None
    if head.startswith(b"<"):
        return (
            f"The BOM file `{bom_path}` passed via `--bom` is XML. depscan reads "
            "CycloneDX JSON only; generate a JSON BOM with cdxgen."
        )
    return f"The BOM file `{bom_path}` passed via `--bom` is not a CycloneDX JSON document."


def _check_search_order(args):
    """Reject search orders that cannot work for this scan's inputs."""
    search_order = args.search_order
    if not search_order:
        return
    if search_order.startswith("c") and not args.bom and not args.bom_dir:
        LOG.warning(
            "To perform CPE-based searches, the SBOM must include a CPE identifier for each component. Generate the SBOM using a compatible tool such as Syft or Trivy, and invoke depscan with the --bom or --bom-dir argument."
        )
        LOG.info(
            "Alternatively, run depscan without the `--search-order` argument to perform PURL-based searches. This method is more accurate and recommended."
        )
        raise ScanStageError(
            "CPE-based searches need a BOM with CPE identifiers; pass --bom or "
            "--bom-dir or drop the --search-order argument."
        )
    if search_order.startswith("u") and not os.getenv("FETCH_LICENSE"):
        LOG.warning(
            "To perform URL-based searches, the SBOM must include externalReferences with a URL. Set the environment variable `FETCH_LICENSE=true` to force cdxgen to populate this attribute."
        )
        LOG.info(
            "Alternatively, include the project type `-t license` to ensure this attribute is populated."
        )


def _depscan_offline(args) -> bool:
    """Whether the scan runs under the offline guarantee: the ``--offline``
    option, the ``offline`` key of ``depscan.toml`` (both land on the
    internal namespace), or the ``offline`` profile."""
    profile = getattr(args, "scan_profile", None)
    return bool(
        getattr(args, "offline", False)
        or getattr(args, "vdb_offline", False)
        or profile == "offline"
    )


def _remote_input(target: Optional[str]) -> bool:
    """Whether a scan target is something only the network can read: a git
    URL cdxgen would clone, or a container image reference it would pull.

    A target that exists as a local path is never remote, whatever it looks
    like: ``test/data/ci-fixture`` carries a slash and is a directory."""
    from depscan.commands.targets import _image_reference_reason
    from xbom_lib.cdxgen import is_remote_source

    if not target or os.path.exists(target):
        return False
    return is_remote_source(target) or _image_reference_reason(target) is not None


def load_internal_packages(ctx):
    """Build the internal package settings of ``ctx`` from its options, before
    any tool runs; invalid settings raise :class:`ScanStageError`."""
    try:
        ctx.internal_packages = internal_settings.settings_from_options(ctx.args)
    except InternalPatternError as exc:
        LOG.error("%s", exc)
        raise ScanStageError(str(exc)) from None
    internal_settings.log_warnings(ctx.internal_packages)
    internal_settings.note_private_ns_deprecation(ctx.args)
    if getattr(ctx.args, internal_audit.PROBE_DEST, False) and not _depscan_offline(ctx.args):
        _warn_probe()


def stage_setup(ctx):
    """Validate the inputs and resolve the scan's directories and options."""
    args = ctx.args
    # The banner is for a person at a terminal; a pipe, a CI log and a coding
    # agent's transcript get none.
    if not args.no_banner and logger_lib.interactive():
        with contextlib.suppress(UnicodeEncodeError):
            print(LOGO)
    # Fail fast on unusable scan inputs. Silently ignoring them produces an
    # empty-looking but successful scan, which is worse than no scan at all.
    input_errors = validate_scan_inputs(args)
    if input_errors:
        for input_error in input_errors:
            LOG.error(input_error)
        raise ScanStageError("\n".join(input_errors))
    load_internal_packages(ctx)
    # An input only the network can read cannot be scanned offline; stop
    # here, before any stage touches it.
    if _depscan_offline(args) and _remote_input(args.src_dir_image):
        message = (
            f"The target {args.src_dir_image} cannot be read without network access; "
            "--offline was set. Clone the repository or pull the image first and "
            "pass the local path."
        )
        LOG.error(message)
        raise ScanStageError(message)
    # Options that reach the network break the offline guarantee. The scan
    # verb refuses them before it gets here; this stops any other caller of
    # the stages, such as the API, the same way.
    if _depscan_offline(args):
        from depscan.commands.scan import offline_conflicts

        conflicts = offline_conflicts(args)
        if conflicts:
            for message in conflicts:
                LOG.error(message)
            raise ScanStageError(" ".join(conflicts))
    _check_search_order(args)
    src_dir = args.src_dir_image
    if not src_dir or src_dir == ".":
        if src_dir == "." or args.search_purl:
            src_dir = os.getcwd()
        # Try to infer from the bom file
        elif args.bom and os.path.exists(args.bom):
            src_dir = os.path.dirname(os.path.realpath(args.bom))
        elif args.bom_dir and os.path.exists(args.bom_dir):
            src_dir = os.path.realpath(args.bom_dir)
        else:
            src_dir = os.getcwd()
    ctx.src_dir = src_dir
    # A relative value resolves against this process's working directory for
    # dep-scan's own writes, but the BOM path rides into the cdxgen argument
    # list, and cdxgen resolves it against the directory it analyses, which
    # puts the BOM inside the scanned tree. A scan must not write into the
    # project it scans, so the reports directory is absolute from here on.
    reports_dir = _reports_dir_of(args) or os.getcwd()
    ctx.reports_dir = reports_dir
    # Before the first removal or write in that directory.
    _refuse_linked_outputs(ctx)
    # Are we running for a BOM directory the *user* supplied? This must be
    # captured before the lifecycle branch in stage_inventory repurposes the
    # bom dir as an output directory, otherwise the two modes become
    # indistinguishable.
    ctx.user_bom_dir = args.bom_dir
    ctx.bom_dir_mode = bool(ctx.user_bom_dir and os.path.isdir(ctx.user_bom_dir))
    ctx.source_root = _source_root(args, src_dir)
    # A tree that holds git repositories of its own is a workspace: every
    # project type then discovers its projects inside those repositories,
    # and the manifest and the projects file record the units, the
    # duplicates the scan skipped and the directories it did not walk. A
    # scan of a BOM, a BOM directory or a purl runs no project of the tree,
    # so it learns no workspace either.
    from depscan.lib import workspace as workspace_lib

    if _is_source_scan(args) and os.path.isdir(str(src_dir)):
        ctx.workspace = workspace_lib.discover(ctx.src_dir)
        # Only a scan whose tools run in the tree records what the tree
        # held: a BOM, BOM directory or purl scan never touches src_dir,
        # which then defaults to the working directory.
        ctx.chen_dirs_before = find_chen_dirs(src_dir)
        _redirect_build_output(ctx)
    if not (args.bom_dir or getattr(args, "bom", None) or args.search_purl):
        # A source scan generates its BOM and the language tools' slices in
        # the reports directory; files an earlier run left there would read
        # as this scan's reachability and exposure evidence.
        clear_tool_outputs(reports_dir)
    _clear_evidence_store(reports_dir)
    # Are we running with a config file
    ctx.config_file_mode = args.config and os.path.exists(args.config)
    ctx.depscan_options = {**vars(args), "src_dir": src_dir, "reports_dir": reports_dir}
    ctx.depscan_options["internal_packages"] = ctx.internal_packages
    # depscan owns the malware-exclusion filter (vdb also reads this env var,
    # but we translate it here so build_search_filters receives an explicit
    # option).
    ctx.depscan_options["exclude_malware"] = os.getenv("OSV_EXCLUDE_MALWARE", "") in (
        "true",
        "1",
    )
    # Is the user looking for semantic analysis?
    # We can default to this when run against a BOM directory
    if (
        args.reachability_analyzer == "SemanticReachability"
    ) and args.vuln_analyzer != "LifecycleAnalyzer":
        LOG.debug("Automatically switching to the `LifecycleAnalyzer` for vulnerability analysis.")
        ctx.depscan_options["vuln_analyzer"] = "LifecycleAnalyzer"
        args.vuln_analyzer = "LifecycleAnalyzer"
    # The exploitability rule table is loaded once, before any matching: an
    # override file that fails its schema stops the scan here, carrying the
    # schema error, instead of grading on a table nobody validated. The scan
    # verb reports the same failure as a usage error before the scan starts;
    # this path covers the server and the API.
    from analysis_lib.findings.exploitability import load_rules
    from analysis_lib.findings.focus_rules import load_focus_rules, validate_focus_limit

    try:
        ctx.grading_rules = load_rules(ctx.depscan_options.get("exploitability_rules"))
    except ValueError as e:
        raise ScanStageError(str(e)) from e
    # A relative --focus-rules resolves against the working directory the
    # scan started in, once, so the manifest records the file that was read.
    focus_rules_path = ctx.depscan_options.get("focus_rules")
    if focus_rules_path:
        focus_rules_path = os.path.abspath(os.path.expanduser(str(focus_rules_path)))
    try:
        focus_limit: Any = ctx.depscan_options.get("focus_limit")
        ctx.focus_limit = validate_focus_limit(focus_limit)
        ctx.focus_rules = load_focus_rules(focus_rules_path)
    except ValueError as e:
        raise ScanStageError(str(e)) from e
    _start_scan_directory(ctx)
    if ctx.scan_dir is not None:
        from depscan.lib import focus as focus_lib

        ctx.scan_dir.focus_rules_record = focus_lib.rules_record(
            ctx.focus_rules, str(ctx.reports_dir)
        )


def _reads_stored_analysis(args) -> bool:
    """Whether the scan reads BOMs and slices an earlier run wrote (a BOM
    directory or a BOM file) instead of running cdxgen and the tools."""
    return bool(getattr(args, "bom_dir", None) or getattr(args, "bom", None))


def _source_root(args, src_dir) -> Optional[str]:
    """The source directory the reports' file paths are relative to.

    A scan that runs cdxgen scans ``src_dir``, so that is the root. A scan
    of stored BOMs and slices was not run here: the source directory option
    defaults to the working directory, which says nothing about where the
    data was generated, so the root is known only when the user named it,
    on the command line or through ``DEPSCAN_SOURCE_DIR_IMAGE``. Without a
    root the adapters keep each path in their outside-root form, and dosai
    uses the input path its report states. A ``--src`` that names the
    working directory itself reads the same as no ``--src``. The root is
    absolute: a relative ``--src`` resolves against the working directory,
    the directory the tools resolved it against. A target that is a single
    file (a binary) is reported by the directory that holds it, so the root
    is that directory and the file is spelled by its base name.
    """
    if not _reads_stored_analysis(args):
        return _root_directory(src_dir)
    given = args.src_dir_image
    if os.getenv("DEPSCAN_SOURCE_DIR_IMAGE") or given == ".":
        return _root_directory(src_dir)
    if given and os.path.abspath(given) != os.getcwd():
        return _root_directory(src_dir)
    return None


def _root_directory(src_dir) -> Optional[str]:
    """``src_dir`` as an absolute directory: the directory that holds it
    when it names a file."""
    if not src_dir:
        return None
    root = os.path.abspath(src_dir)
    return os.path.dirname(root) if os.path.isfile(root) else root


def _clear_evidence_store(reports_dir) -> None:
    """Remove the evidence store and its index an earlier scan left in the
    reports directory.

    The store is written from this scan's adapter results alone, by the
    enrichment stage of each project type. A scan where no type reaches that
    stage (every type skipped inventory, say) writes no store, and the
    files of an earlier scan must not then be indexed and listed in the
    manifest as this scan's evidence. Every scan mode clears them, the BOM
    directory modes included, because the reports directory of those is
    often the BOM directory an earlier scan wrote into.
    """
    if not reports_dir:
        return
    for name in (scan_directory.EVIDENCE_DB_FILE, scan_directory.EVIDENCE_FILE):
        path = os.path.join(str(reports_dir), name)
        try:
            os.remove(path)
        except FileNotFoundError:
            continue
        except OSError as e:
            raise ScanStageError(
                f"The evidence store {path} an earlier scan left could not be removed: {e}"
            ) from e


def _is_source_scan(args) -> bool:
    """Whether the scan runs its tools in a source tree: not a BOM, BOM
    directory or purl scan."""
    return not (
        getattr(args, "bom_dir", None)
        or getattr(args, "bom", None)
        or getattr(args, "search_purl", None)
    )


def _redirect_build_output(ctx) -> None:
    """Send the build tools' output out of the scanned tree for this scan.

    The values :func:`xbom_lib.cdxgen.build_output_env` names are set in
    this process's environment, which cdxgen and the language tools dep-scan
    starts itself inherit, pointing at a temporary directory; the values
    they replaced are restored, and the directory removed, when the scan
    finishes. A scan that asked for installs is building the project on
    purpose and keeps the tools' own defaults.
    """
    import tempfile

    from xbom_lib.cdxgen import build_output_env

    if getattr(ctx.args, "install_deps", False):
        return
    try:
        base = tempfile.mkdtemp(prefix="depscan-build-", dir=os.getenv("DEPSCAN_TEMP_DIR"))
    except OSError as e:
        LOG.debug("Could not create the build output directory: %s", e)
        return
    ctx.build_output_dir = base
    for name, value in build_output_env(base).items():
        ctx.build_output_saved_env[name] = os.environ.get(name)
        os.environ[name] = value


def _restore_build_output(ctx) -> None:
    for name, value in (getattr(ctx, "build_output_saved_env", None) or {}).items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value
    ctx.build_output_saved_env = {}
    if getattr(ctx, "build_output_dir", None):
        shutil.rmtree(ctx.build_output_dir, ignore_errors=True)
        ctx.build_output_dir = None


#: Directories a build-state removal never reaches into: dependency trees
#: and virtual environments hold build output that is not the scan's.
_NEVER_CLEANED_BELOW = frozenset({"node_modules", ".venv", "venv", "vendor", "bower_components"})


def _removable_build_state(ctx, path: str) -> bool:
    """Whether the finisher may remove a build-state directory a scanned
    project root did not hold when its run started.

    Never when the scan asked for installs or is no source scan, never a
    symbolic link or junction, never the reports directory, one of its
    ancestors or anything inside it, never outside the scanned tree, and
    never below a dependency tree or virtual environment."""
    from depscan.lib.workspace import is_link, relative_path

    args = ctx.args
    if getattr(args, "install_deps", False) or not _is_source_scan(args):
        return False
    if is_link(path) or not os.path.isdir(path):
        return False
    real = os.path.realpath(path)
    reports = os.path.realpath(str(ctx.reports_dir or ""))
    if reports and (
        real == reports or reports.startswith(real + os.sep) or real.startswith(reports + os.sep)
    ):
        return False
    relative = relative_path(str(ctx.src_dir), path)
    if relative is None:
        return False
    return not any(part in _NEVER_CLEANED_BELOW for part in relative.split("/")[:-1])


def remove_new_build_state(ctx) -> List[str]:
    """Remove the build-state directories the scan's runs created at the
    project roots they ran in, and return the paths removed."""
    removed: List[str] = []
    for path in sorted(set(getattr(ctx, "build_state_candidates", None) or [])):
        if _removable_build_state(ctx, path):
            shutil.rmtree(path, ignore_errors=True)
            removed.append(path)
    return removed


def find_chen_dirs(root: str) -> Set[str]:
    """The atom AST cache directories (``.chen``) below ``root``, absolute,
    as a set for the before-and-after comparison. Never follows symlinks."""
    found: Set[str] = set()
    if not root or not os.path.isdir(root):
        return found
    for directory, dirs, _files in os.walk(root):
        if ".chen" in dirs:
            found.add(os.path.join(directory, ".chen"))
            dirs.remove(".chen")
    return found


def remove_new_chen_dirs(root: str, before: Set[str]) -> List[str]:
    """Remove the ``.chen`` directories below ``root`` that ``before`` does
    not name, and return the paths removed.

    atom writes its AST cache into the analysed tree: ``--cache-dir`` exists
    on the atom command line, but no option or environment variable of
    cdxgen's reaches it, so a scan that runs cdxgen's evidence path writes
    the cache into the tree it scans. Removing the run's own caches keeps a
    source scan read-only for a tree whose checkout must stay untouched;
    the caches that existed before the scan stay untouched too."""
    removed: List[str] = []
    for path in sorted(find_chen_dirs(root)):
        if path in before:
            continue
        shutil.rmtree(path, ignore_errors=True)
        removed.append(path)
    return removed


def _start_scan_directory(ctx):
    """Collect the doctor report once and open the scan directory's manifest.

    Every stage records its entry into the builder from here on; the manifest
    itself is written when the scan finishes, after every other file. Server
    requests write no scan directory, so they collect no doctor report either.
    A scan handed a report through :func:`depscan.api.scan` reuses it: the
    report never travels through the options namespace, whose every value the
    manifest and the sample config copy.
    """
    if not ctx.write_scan_dir:
        return
    if ctx.doctor_report is None:
        ctx.doctor_report = doctor_lib.doctor()
    ctx.scan_dir = scan_directory.ScanDirectory(
        ctx.reports_dir,
        depscan_version=get_version(),
        doctor_report=ctx.doctor_report,
    )
    # The manifest repeats the workspace record the setup stage discovered,
    # so a scan directory read back lists the units it ran without the
    # projects file.
    if getattr(ctx, "workspace", None) is not None:
        record = ctx.workspace.to_dict()
        ctx.scan_dir.repositories_record = record
        from depscan.lib.scan_directory import write_workspace

        try:
            write_workspace(ctx.reports_dir, record)
        except OSError as e:
            LOG.warning("Could not record the workspace units: %s", e)
    ctx.scan_dir.record_stage("setup", "completed")


def restore_scanned_tree(ctx) -> None:
    """Remove what this run's tools wrote into the scanned tree.

    Runs once per scan, whether or not the scan writes a scan directory,
    before the manifest names the scan done: a source scan leaves the tree
    it scanned as it found it. A caller that never ran the setup stage
    records no before set, so nothing is removed.
    """
    if getattr(ctx, "tree_restored", False):
        return
    ctx.tree_restored = True
    chen_before = getattr(ctx, "chen_dirs_before", None)
    if chen_before is not None:
        removed = remove_new_chen_dirs(ctx.src_dir, chen_before)
        if removed:
            LOG.info(
                "Removed %d atom cache director(ies) this run wrote into the scanned tree.",
                len(removed),
            )
    removed = remove_new_build_state(ctx)
    if removed:
        LOG.info(
            "Removed %d build-state director(ies) this run's tools wrote into the scanned tree.",
            len(removed),
        )
    _restore_build_output(ctx)


#: When each findings converter runs, keyed by analyzer name in the order
#: its findings are written. The registry decides which analyzers carry a
#: converter; this table says what in the scan's state turns each one on.
_FINDINGS_WHEN = {
    "blint": lambda ctx: _scan_requested_blint_reviews(ctx),
    "cdx-audit": lambda ctx: _audit_requested(ctx),
    "crypto": lambda ctx: bool(ctx.depscan_options.get("include_crypto")) or _audit_requested(ctx),
    "memory-safety": lambda ctx: bool(ctx.depscan_options.get("memory_safety")),
    "saasbom": lambda ctx: bool(ctx.depscan_options.get("services")),
    "aibom": lambda ctx: bool(ctx.depscan_options.get("ai")),
}


def _finding_converters(ctx) -> Tuple[str, ...]:
    """The analyzers whose findings converters a findings write runs, from
    the registry: every converter-carrying analyzer whose run condition
    above holds. The order is the write order, which the conditions table
    fixes."""
    registry = analyzers_lib.default()
    return tuple(
        name
        for name in _FINDINGS_WHEN
        if (spec := registry.by_name(name)) is not None
        and spec.findings
        and _FINDINGS_WHEN[name](ctx)
    )


def build_findings_args(ctx):
    """The findings document array for a write outside the decisions stage:
    the analyzer's findings plus the converters the scan turned on, with
    the component handles attached. The audit's crypto-pack findings always
    belong to the crypto converter, which merges them with the engine
    findings on the same algorithm, so their ids and fingerprints do not
    depend on which checks the scan named."""
    return scan_directory.build_findings(
        getattr(ctx, "all_findings", []),
        converters=_finding_converters(ctx),
        evidence_records=ctx.evidence_records,
        grading_rules=getattr(ctx, "grading_rules", None),
        converter_kwargs=_finding_converter_kwargs(ctx),
    )


def _finding_converter_kwargs(ctx) -> Dict[str, Dict[str, Any]]:
    """The per-converter arguments a findings write runs with. The cdx-audit
    converter leaves the crypto packs' annotations to the crypto converter
    in every scan; the aibom converter grades its flow findings with the
    scan's rule table."""
    return {
        "cdx-audit": {"skip_crypto_packs": True},
        "aibom": {"grading_rules": getattr(ctx, "grading_rules", None)},
    }


def _final_count_filter(name: str):
    """The test a final finding must pass to count for the analyzer
    ``name``: the crypto analyzer counts the findings of the crypto
    category, whoever produced them, and cdx-audit those it produced."""
    if name == "crypto":
        return lambda finding: finding.get("category") == "crypto"
    return lambda finding: (finding.get("producer") or {}).get("name") == name


def sync_finding_counts(ctx, findings) -> None:
    """Make the finding counts of the crypto and cdx-audit analyzer entries,
    and the audit's console line, come from the scan's final findings list.

    The converters count before the findings of every producer have been
    merged and before decisions apply, so their counts could differ from
    ``depscan.findings.json``. The entries are completed in place, and the
    manifest, the console and the findings file then agree. A scan with
    several project types counts, for each type, the final findings whose
    ids that type's converter built."""
    final = [f for f in findings or [] if isinstance(f, dict)]
    for name in ("crypto", "cdx-audit"):
        wanted = _final_count_filter(name)
        mine = [f for f in final if wanted(f)]
        entries = [
            (scan, scan.analyzer_entries[name])
            for scan in ctx.scans
            if name in (getattr(scan, "analyzer_entries", None) or {})
            and "findingCount" in scan.analyzer_entries[name]
        ]
        for scan, entry in entries:
            ids = getattr(scan, "converter_finding_ids", {}).get(name)
            if len(entries) > 1 and ids is not None:
                entry["findingCount"] = sum(1 for f in mine if f.get("id") in ids)
            else:
                entry["findingCount"] = len(mine)
    for scan in ctx.scans:
        console_line = getattr(scan, "audit_console", None)
        entry = (getattr(scan, "analyzer_entries", None) or {}).get("cdx-audit")
        if not console_line or entry is None:
            continue
        title, version = console_line
        caveats = len(scan.audit_caveats or [])
        log_console.print(
            f"[green]{title}[/green] ({scan.project_type}): "
            f"{entry.get('findingCount', 0)} finding(s) from cdx-audit {version}"
            + (f", {caveats} coverage caveat(s)" if caveats else "")
        )


def finish_scan_directory(ctx) -> Optional[Dict[str, Any]]:
    """Rebuild the evidence store one last time and write the manifest.

    The findings file and, when a gate ran, ``depscan.expectations.json``
    are written earlier, by :func:`stage_decisions`, so the render stage can
    show the gate result; this function then rebuilds the store with the
    findings joined to the records, and writes the manifest listing
    everything. A scan without decisions work keeps the old
    order: its findings are built and written here. A scan that stopped
    before the decisions stage also builds them here, from whatever the
    stages produced on the way, and a stage whose baseline failed leaves the
    findings alone.

    The store's final build carries the scan, project, artifact, component
    and finding rows beside the records, so it lands after the findings
    exist and after every raw file sits in its place. The manifest is
    written last, through a temporary file and a rename, so it lists only
    files that exist, the store included. A scan that stopped partway still
    gets one, carrying the failed stage and its reason. When the render
    stage ran, depscan.html is rendered from the manifest just built, the
    findings, the focus document and the gate result, then the manifest is
    written listing it, and the verdict prints from the same focus document.

    A scan where no project type produced a result (every type's inventory
    failed or listed no packages) and no blint review ran writes no findings
    file: an empty findings array is the mark of a scan whose matching ran
    and found nothing, and nothing here was matched. Cdxgen's own evidence
    records do not change that. A completed blint review still writes the
    file, because its binary-hardening findings are findings even when the
    BOM it reviewed lists no components to scan. The
    manifest it still writes shows no matching stage completed, which is
    what refuses the directory at load time. Returns the manifest, the
    findings array and the expectations document, or None when this run
    writes no scan directory.
    """
    # A scan that writes no scan directory (a server request) still leaves
    # the tree it read as it found it.
    restore_scanned_tree(ctx)
    scan_dir = ctx.scan_dir
    if scan_dir is None:
        return None
    # A scan that stopped before the decisions stage records its database
    # coverage here; a finished one already did, and this call repeats it.
    record_database_coverage(ctx)
    findings: List = getattr(ctx, "findings_list", [])
    decisions = getattr(ctx, "decisions", None)
    if decisions is not None:
        scan_dir.decisions_record = decisions.record_for(str(ctx.reports_dir))
    if getattr(ctx, "decisions_outcome", "pending") == "pending" and (
        ctx.scans
        or ctx.blint_review_ran
        or getattr(ctx, "memory_safety_ran", False)
        or getattr(ctx, "crypto_ran", False)
    ):
        findings_document = scan_directory.write_findings(
            ctx.reports_dir,
            build_findings_args(ctx),
        )
        raw_findings = (
            findings_document.get("findings") if isinstance(findings_document, dict) else None
        )
        findings = raw_findings if isinstance(raw_findings, list) else []
        if findings and all(isinstance(f, dict) for f in findings):
            from depscan.lib import focus as focus_lib

            focus_lib.apply_focus_to_findings(
                findings,
                rules=getattr(ctx, "focus_rules", None),
                vulns=ctx.all_pkg_vulnerabilities,
                placement=(
                    _scan_placement(ctx)
                    if ctx.reports_dir and os.path.isdir(str(ctx.reports_dir))
                    else None
                ),
                declarations=_focus_declarations(ctx, findings),
                verify_with_db=True,
            )
            if ctx.reports_dir and os.path.isfile(
                os.path.join(str(ctx.reports_dir), scan_directory.FINDINGS_FILE)
            ):
                scan_directory.write_findings(ctx.reports_dir, findings=findings)
        ctx.findings_list = findings
    sync_finding_counts(ctx, findings)
    if findings:
        from depscan.lib import focus as focus_lib

        focus_lib.sync_vdr_prioritized(
            findings, ctx.all_pkg_vulnerabilities, [scan.vdr_file for scan in ctx.scans]
        )
        # The crypto findings' entries join the VDR files here too: they
        # are only all known once the findings document is, and each file
        # gains the entries its own crypto components can name.
        from analysis_lib.findings.vdr_write import left_out_text, sync_vdr_crypto

        crypto_appended, crypto_left_out = sync_vdr_crypto(
            findings, [scan.vdr_file for scan in ctx.scans]
        )
        if crypto_appended:
            LOG.info("Added %d crypto finding entries to the VDR files.", crypto_appended)
        if crypto_left_out:
            LOG.warning(
                "Left %d crypto finding(s) out of the VDR files: no component the files "
                "carry names them; they stay in the findings document: %s.",
                len(crypto_left_out),
                left_out_text(crypto_left_out),
            )
    # The SARIF files render from the final findings, decisions included;
    # the manifest lists them among the reports.
    if (
        ctx.scans
        or ctx.blint_review_ran
        or getattr(ctx, "memory_safety_ran", False)
        or getattr(ctx, "crypto_ran", False)
        or findings
    ):
        from depscan.lib import sarif as sarif_lib

        sarif_files = sarif_lib.write_scan_sarif(
            str(ctx.reports_dir),
            findings,
            getattr(ctx, "all_pkg_vulnerabilities", []),
            driver_version=get_version(),
            source_root=str(getattr(ctx, "source_root", "") or ""),
            warnings=sarif_lib.inventory_warnings(
                {"stages": getattr(scan_dir, "stages", None) or []}
            ),
        )
        if hasattr(scan_dir, "record_stage"):
            scan_dir.record_stage(
                "sarif",
                "completed",
                capabilities=[],
                outputs=[{"file": name, "status": "completed"} for name in sarif_files],
            )
    elif ctx.reports_dir:
        # This scan writes no SARIF, so the files an earlier scan of the
        # same directory wrote must not pass for this one's.
        from depscan.lib import sarif as sarif_lib

        sarif_lib.clear_stale_files(str(ctx.reports_dir))
    evidence_db = os.path.join(str(ctx.reports_dir), scan_directory.EVIDENCE_DB_FILE)
    if os.path.isfile(evidence_db) or ctx.evidence_records:
        _build_final_store(ctx, evidence_db, findings)
        if ctx.depscan_options.get("export_evidence_jsonl"):
            evidence_store.export(
                evidence_db, os.path.join(str(ctx.reports_dir), scan_directory.EVIDENCE_FILE)
            )
    focus_doc = None
    if (
        (
            ctx.scans
            or ctx.blint_review_ran
            or getattr(ctx, "memory_safety_ran", False)
            or getattr(ctx, "crypto_ran", False)
            or findings
        )
        and ctx.reports_dir
        and os.path.isdir(str(ctx.reports_dir))
    ):
        from depscan.lib import focus as focus_lib

        database_coverage = getattr(ctx, "database_coverage", None)
        focus_doc = focus_lib.build_focus(
            findings,
            manifest={
                "stages": list(getattr(scan_dir, "stages", None) or []),
                "analyzers": list(getattr(scan_dir, "analyzers", None) or []),
                "decisions": getattr(scan_dir, "decisions_record", None),
                "database": {
                    "coverage": database_coverage.to_manifest()
                    if database_coverage is not None
                    else {}
                },
            },
            expectations=getattr(ctx, "expectations", None),
            vulns=ctx.all_pkg_vulnerabilities,
            rules=getattr(ctx, "focus_rules", None),
            limit=getattr(ctx, "focus_limit", None),
            reports_dir=str(ctx.reports_dir),
            decisions_digest=(
                (getattr(scan_dir, "decisions_record", None) or {}).get("sha256")
                if isinstance(getattr(scan_dir, "decisions_record", None), dict)
                else None
            ),
            declarations=_focus_declarations(ctx, findings),
            verify_with_db=True,
        )
        scan_directory.atomic_write_json(
            os.path.join(str(ctx.reports_dir), scan_directory.FOCUS_FILE), focus_doc
        )
        ctx.focus_document = focus_doc
    manifest = scan_dir.build(
        options=ctx.depscan_options,
        database_flavor=ctx.vdb_flavor,
        shards_used=ctx.shards_connected,
        database_coverage=getattr(ctx, "database_coverage", None),
    )
    render = bool(getattr(ctx, "render_pending", False))
    if render:
        _write_html_report(ctx, manifest, findings, focus_doc)
    scan_directory.write_manifest(scan_dir, manifest)
    if render and prints_focus_summary() and focus_doc is not None:
        # The verdict and focus set (levels 0 and 1 by default) print once
        # the focus document is final, from the same document the page and
        # depscan.focus.json carry.
        from depscan.lib import focus_render

        level = _report_level(ctx)
        focus_render.print_focus(focus_doc, level=level, console=console)
        if level < 2 and ctx.expectations:
            decisions_mod.print_block(ctx.expectations, len(findings), target=console)
    return {
        "manifest": manifest,
        "findings": findings,
        "expectations": getattr(ctx, "expectations", None),
        "focus": focus_doc,
    }


def _baseline_diff(ctx, manifest, findings) -> Optional[Dict[str, Any]]:
    """The comparison with the baseline this scan used, for the HTML page,
    or None when it used none.

    The baseline resolves the way the decisions stage read it (a
    ``--baseline`` against the working directory, a decisions file's
    against that file's directory), and the comparison is the one
    ``depscan report --format html`` and the Markdown summary compute.
    """
    run = getattr(ctx, "decisions", None)
    spec = getattr(run, "baseline", None)
    if spec is None or not getattr(spec, "scan", None):
        return None
    from depscan import api
    from depscan.lib import markdown_report

    path = str(spec.scan)
    if not os.path.isabs(path):
        path = os.path.join(getattr(run, "baseline_dir", None) or os.getcwd(), path)
    result = api.ScanResult(
        reports_dir=str(ctx.reports_dir),
        project_types=list(ctx.project_types),
        manifest=manifest,
        findings=list(findings or []),
        expectations=getattr(ctx, "expectations", None),
    )
    return markdown_report.compute_baseline_diff(
        result, getattr(ctx, "expectations", None), cli_baseline=path
    )


def _write_html_report(ctx, manifest, findings, focus_doc) -> None:
    """Render depscan.html from the finished scan's documents.

    The page reads the manifest just built, so its stage list and finish
    time are the ones the manifest file records. The manifest's file list
    then names the page as it was written. A page that cannot be written
    marks the render stage failed, writes the manifest with that reason and
    stops the scan, rather than leaving an earlier scan's page in place.
    """
    target = ctx.html_report_file
    if not target:
        return
    try:
        # The sections below read the same finished evidence store.
        with evidence_store.shared_reads():
            services, ai_inventory = html_report.service_ai_facts(str(ctx.reports_dir), findings)
            memory_safety = memory_safety_review.memory_safety_facts(
                str(ctx.reports_dir), findings, manifest
            )
            crypto_doc = crypto_view.crypto_facts(str(ctx.reports_dir), findings, manifest)
            html_report.render_documents(
                findings=findings,
                focus=focus_doc,
                expectations=getattr(ctx, "expectations", None),
                manifest=manifest,
                out_path=target,
                diff=_baseline_diff(ctx, manifest, findings),
                dependencies=html_report.dependency_facts(
                    str(ctx.reports_dir), findings, manifest=manifest
                ),
                services=services,
                ai_inventory=ai_inventory,
                memory_safety=memory_safety,
                crypto=crypto_doc,
                evidence=reach_view.evidence_facts(
                    str(ctx.reports_dir), findings, manifest=manifest
                ),
            )
    except Exception as exc:  # noqa: BLE001 - any failure stops the scan with its reason
        reason = f"the HTML report could not be written to {target}: {exc}"
        for stage in reversed(ctx.scan_dir.stages):
            if stage.get("name") == "render":
                stage["status"] = "failed"
                stage["reason"] = reason
                break
        scan_directory.write_manifest(ctx.scan_dir, manifest)
        LOG.error("The %s", reason)
        raise ScanStageError(f"The {reason}") from exc
    reports_dir = os.path.abspath(str(ctx.reports_dir))
    if os.path.dirname(os.path.abspath(target)) != reports_dir:
        return
    name = os.path.basename(target)
    entry = scan_directory.classify_file(name)
    try:
        entry["sha256"] = scan_directory.sha256_file(target)
        entry["size"] = os.path.getsize(target)
    except OSError:
        return
    files = [item for item in manifest.get("files") or [] if item.get("path") != name]
    files.append(entry)
    files.sort(key=lambda item: item["path"])
    manifest["files"] = files


def _focus_declarations(ctx, findings) -> Dict[str, Any]:
    """BOM declaration facts for the remedy clusters, loaded once per scan.

    Every scan-time cluster build (the recommendations written on findings,
    the cached focus document and the console) uses the same facts, so their
    recommendation texts agree."""
    cached = getattr(ctx, "focus_declarations", None)
    if cached is not None:
        return cached
    reports_dir = str(ctx.reports_dir) if ctx.reports_dir else None
    if not findings or not reports_dir or not os.path.isdir(reports_dir):
        return {}
    from depscan.lib import focus as focus_lib

    declarations = focus_lib.declarations_for_scan(
        reports_dir,
        findings,
        manifest={"files": scan_directory.walk_files(reports_dir)},
    )
    ctx.focus_declarations = declarations
    return declarations


def annotate_type_decisions(ctx, tscan) -> None:
    """Write the live triage decisions into one project type's findings and
    VDR entries.

    This runs between the matching and VDR stages, so the VDR file, the
    CSAF export and the annotated rendering all carry the analysis objects.
    The decisions apply to the findings the analysis built, and the same
    application annotates the entries the CSAF export reads, so the findings
    file and the VDR name the same winner.
    """
    triage = ctx.decisions.triage if ctx.decisions is not None else []
    vdr_result = tscan.vdr_result
    if not triage or vdr_result is None or not vdr_result.pkg_vulnerabilities:
        return
    vulns = vdr_result.pkg_vulnerabilities
    alias_map = decision_lib.alias_map_from_vulns(vulns)
    findings = vdr_result.findings or []
    if not findings:
        # The analysis built no findings for these entries (every affects
        # ref was skipped on the way in), so no finding carries a decision
        # and there is nothing to annotate.
        LOG.debug("No findings to apply the triage decisions of %s to", tscan.project_type)
        return
    application = decision_lib.apply_triage(findings, triage, alias_map=alias_map)
    annotated = decision_lib.annotate_vdr_analysis(vulns, application)
    if annotated:
        LOG.info(
            "Applied triage decisions to %d of the %s findings",
            annotated,
            tscan.project_type,
        )


def stage_decisions(ctx) -> bool:
    """Build the findings, apply the decisions and evaluate the gate.

    The stage runs once, after every project type and before the reports
    render, so the console block can show the triage counts and the gate
    result. The findings file and ``depscan.expectations.json`` are written
    here; :func:`finish_scan_directory` then indexes the findings and writes
    the manifest. A baseline that cannot be read, or whose digest does not
    match, fails the stage and stops the scan: a run whose baseline is
    missing never turns every finding into a new one.

    Suppressed findings stay in the findings file with their triage state,
    and a proposal changes nothing. The caller runs the stage only for a
    scan with decisions work, so a scan without it keeps its manifest
    unchanged.
    """
    scan_dir = ctx.scan_dir
    if scan_dir is None or ctx.decisions is None or ctx.decisions_outcome != "pending":
        return False
    wrote_findings = bool(
        ctx.scans
        or ctx.blint_review_ran
        or getattr(ctx, "memory_safety_ran", False)
        or getattr(ctx, "crypto_ran", False)
    )
    findings: List[Dict[str, Any]] = []
    if wrote_findings:
        findings = scan_directory.build_findings(
            ctx.all_findings,
            converters=_finding_converters(ctx),
            evidence_records=ctx.evidence_records,
            grading_rules=getattr(ctx, "grading_rules", None),
            converter_kwargs=_finding_converter_kwargs(ctx),
        )
    try:
        document = decisions_mod.apply_run_decisions(
            ctx.decisions,
            findings,
            stages=scan_directory.gate_entries(
                {"stages": scan_dir.stages, "analyzers": getattr(scan_dir, "analyzers", None)}
            ),
            vulns=ctx.all_pkg_vulnerabilities,
            source="scan",
            scan_dir=str(ctx.reports_dir),
            placement=lambda: _scan_placement(ctx),
        )
    except decision_lib.BaselineError as exc:
        ctx.decisions_outcome = "failed"
        raise ScanStageError(str(exc)) from exc
    if wrote_findings:
        from depscan.lib import focus as focus_lib

        focus_lib.apply_focus_to_findings(
            findings,
            rules=ctx.focus_rules,
            vulns=ctx.all_pkg_vulnerabilities,
            placement=_scan_placement(ctx),
            declarations=_focus_declarations(ctx, findings),
            verify_with_db=True,
        )
        scan_directory.write_findings(ctx.reports_dir, findings=findings)
    ctx.findings_list = findings
    if getattr(ctx, "crypto_ran", False) and getattr(ctx, "crypto_bom_files", None):
        from depscan.lib import crypto_inventory

        crypto_inventory.write_cbom(
            ctx,
            None,
            sorted(ctx.crypto_bom_files),
            findings=findings,
        )
    scan_directory.atomic_write_json(
        os.path.join(str(ctx.reports_dir), scan_directory.EXPECTATIONS_FILE), document
    )
    scan_dir.record_stage(
        "expectations",
        "completed",
        capabilities=[],
        outputs=[{"file": scan_directory.EXPECTATIONS_FILE, "status": "completed"}],
    )
    ctx.expectations = document
    ctx.decisions_outcome = "done"
    return True


def _scan_placement(ctx):
    """The placement of this scan's findings, read from the BOMs the scan
    wrote and the repositories it ran: the store that normally answers it
    is built after the gate runs."""
    from depscan.lib import placement as placement_lib

    files = scan_directory.walk_files(str(ctx.reports_dir))
    workspace = getattr(ctx, "workspace", None)
    repositories = workspace.to_dict().get("repositories") or [] if workspace is not None else []
    return placement_lib.from_rows(_component_rows(str(ctx.reports_dir), files), repositories)


def stage_database(ctx):
    """Resolve, download and verify the vulnerability database."""
    args = ctx.args
    # Resolve the vdb image for this scan.
    try:
        scan_vdb_url, user_pinned, flavor = vdb_setup.resolve_scan_vdb_image(args)
    except ValueError as e:
        LOG.error("%s", e)
        raise ScanStageError(str(e)) from e
    ctx.scan_vdb_url, ctx.vdb_user_pinned, ctx.vdb_flavor = (
        scan_vdb_url,
        user_pinned,
        flavor,
    )
    if ctx.database_coverage is None:
        # A context built without build_context (a direct stage call in a
        # test) still carries a record.
        from analysis_lib.dbcoverage import DatabaseCoverage

        ctx.database_coverage = DatabaseCoverage()
    ctx.database_coverage.flavor = flavor
    # Opt-in shard mode replaces the complete database with the type shards
    # serving the scan's purl types, but only when those types are known
    # before matching. Offline mode never sets shards up: the setup does a
    # freshness check, a refresh over the network and a marker write, none of
    # which the offline promise allows, so the local complete database is
    # used as it is.
    ctx.shards_connected = []
    if args.vdb_offline:
        # The offline promise: vdb's opt-in auto-fetch (VDB_AUTO_FETCH)
        # must never reach for the network mid-scan, whatever the
        # environment says. The config value was captured at import time,
        # so the module attribute is patched alongside the environment,
        # the way configure_vdb_readonly patches its own import-time
        # capture.
        import vdb.lib.config as vdb_lib_config

        # The previous values come back when the scan ends, so a later scan
        # in the same process, an MCP or API caller's, sees its own
        # environment again.
        save_auto_fetch(ctx)
        os.environ["VDB_AUTO_FETCH"] = "false"
        vdb_lib_config.VDB_AUTO_FETCH = False
    if VDB_USE_SHARDS and args.vdb_offline:
        LOG.warning(
            "VDB_USE_SHARDS is set but the offline mode was requested; using "
            "the local complete database as it is, without refreshing shards."
        )
    elif VDB_USE_SHARDS:
        shard_types = vdb_setup.collect_purl_types(args, ctx.src_dir)
        if shard_types:
            try:
                ctx.shards_connected = vdb_setup.setup_shards_for_scan(
                    shard_types, coverage_sink=ctx.database_coverage
                )
            except vdb_setup.VdbUnusableError as e:
                raise ScanStageError(str(e)) from e
        else:
            LOG.warning(
                "VDB_USE_SHARDS is set but this scan's purl types are not known "
                "before matching; using a complete database instead."
            )
    if not ctx.shards_connected and not args.vdb_offline:
        # Should we download the latest vdb. Offline mode uses the database
        # as it is: no freshness check, no download, no marker write. The
        # unusable-database guard below still runs, so a missing or empty
        # database stops the scan instead of looking like a clean one.
        should_download, dl_reason = vdb_setup.vdb_download_needed(scan_vdb_url, config.DATA_DIR)
        if should_download:
            LOG.info(
                "Downloading the latest vulnerability database to %s. Please wait ...",
                config.DATA_DIR,
            )
            with tool_activity("vdb download", "vulnerability database"):
                # The download raises once every retry has failed. The layer
                # that fails varies (vdb's own errors, urllib3 IncompleteRead,
                # requests ChunkedEncodingError), so any exception stops the
                # scan with a message instead of a traceback.
                try:
                    vdb_setup.download_vdb_with_retries(scan_vdb_url)
                except Exception as e:  # noqa: BLE001
                    LOG.error(
                        "Could not download the vulnerability database %s into %s: %s. "
                        "Check the network or proxy settings, or download it first "
                        "with `depscan vdb download` and run the scan again.",
                        scan_vdb_url,
                        config.DATA_DIR,
                        e,
                    )
                    raise ScanStageError(
                        f"Could not download the vulnerability database "
                        f"{scan_vdb_url} into {config.DATA_DIR}: {e}."
                    ) from e
                # Record the variant so a future switch forces a re-download
                # even when the DB is still within the age window.
                write_vdb_image_marker(scan_vdb_url, config.DATA_DIR)
    # Apply read-only SQLite tuning for the scan. Done after the download
    # so the vdb update path is never opened immutable.
    vdb_setup.configure_vdb_readonly()
    # A database with no rows answers nothing; a scan must not report zero
    # findings from zero data.
    try:
        vdb_setup.ensure_vdb_usable()
    except vdb_setup.VdbUnusableError as e:
        raise ScanStageError(str(e)) from e
    if not ctx.shards_connected:
        # A complete database is connected and usable: from here vdb is asked,
        # per component, whether it could check it.
        ctx.database_coverage.complete_database = True
    ctx.database_coverage.build_date = _database_build_date()


def save_auto_fetch(ctx) -> None:
    """Keep the auto-fetch settings an offline scan is about to turn off,
    once per scan, for :func:`restore_auto_fetch`."""
    if ctx.saved_auto_fetch is not None:
        return
    import vdb.lib.config as vdb_lib_config

    ctx.saved_auto_fetch = (os.environ.get("VDB_AUTO_FETCH"), vdb_lib_config.VDB_AUTO_FETCH)


def restore_auto_fetch(ctx) -> None:
    """Put back the auto-fetch settings an offline scan turned off.

    The offline database stage sets ``VDB_AUTO_FETCH`` and vdb's import-time
    copy of it for the process; a process that runs several scans (the MCP
    server, an API caller) must not carry one scan's offline promise into
    the next scan's settings.
    """
    saved = getattr(ctx, "saved_auto_fetch", None)
    if saved is None:
        return
    import vdb.lib.config as vdb_lib_config

    env_value, config_value = saved
    if env_value is None:
        os.environ.pop("VDB_AUTO_FETCH", None)
    else:
        os.environ["VDB_AUTO_FETCH"] = env_value
    vdb_lib_config.VDB_AUTO_FETCH = config_value
    ctx.saved_auto_fetch = None


def _database_build_date() -> Optional[str]:
    """The build time the connected database's metadata records, or None
    when the metadata file is absent or unreadable."""
    from vdb.lib import db as vdb_db

    try:
        metadata = vdb_db.get_db_file_metadata() or {}
    except (OSError, ValueError):
        return None
    created = metadata.get("created_utc")
    return str(created) if created else None


def searchable_count(ctx, scan) -> int:
    """How many components of this scan, the scanned project included, have
    an identifier the database is searched by."""
    order = (getattr(ctx, "depscan_options", None) or {}).get("search_order")
    packages = [*(getattr(scan, "pkg_list", None) or []), *_unlisted_projects(scan)]
    return sum(1 for pkg in packages if is_searchable(pkg, order))


def _unchecked_count(ctx, scan) -> int:
    """How many components of this scan's packages the database could not
    check; zero when the scan carries no coverage record."""
    coverage = getattr(ctx, "database_coverage", None)
    if coverage is None:
        return 0
    from analysis_lib.dbcoverage import package_key

    keys = [package_key(pkg) for pkg in (getattr(scan, "pkg_list", None) or [])]
    return len(coverage.unchecked_components(key for key in keys if key))


def record_database_coverage(ctx) -> None:
    """Write the scan's database coverage onto the database stage's
    manifest entry, once the matching of every project type has run.

    The conditions are scan-wide, so they are attached once, one line per
    condition: a purl type with no data, a component a complete database
    said it cannot check, a lagging shard that answered components of the
    scan, a feature the metadata tables gate. Missing data marks the stage
    not assessed, which a ``[[require]]`` entry for the vulnerabilities
    capability fails on; old data is a caveat on a completed stage,
    because the stale shard's matches are kept. A scan whose database
    stage ran elsewhere (a server request) gets an entry of its own.
    Calling this again replaces what an earlier call wrote.
    """
    from analysis_lib.dbcoverage import MATCHING_CAPABILITY

    coverage = getattr(ctx, "database_coverage", None)
    scan_dir = getattr(ctx, "scan_dir", None)
    if coverage is None or scan_dir is None:
        return
    missing = coverage.missing_lines() + coverage.not_assessed_lines()
    caveats = coverage.stale_lines() + coverage.metadata_lines()
    entry = next(
        (
            stage
            for stage in scan_dir.stages
            if stage.get("name") == "database" and not stage.get("projectType")
        ),
        None,
    )
    if entry is None:
        if not (missing or caveats):
            return
        scan_dir.record_stage("database", "completed", capabilities=[MATCHING_CAPABILITY])
        entry = scan_dir.stages[-1]
    if missing and entry.get("status") in ("completed", "not-assessed"):
        entry["status"] = "not-assessed"
        entry["reason"] = "; ".join(missing)
        # Without a type to name, every requirement stays relevant.
        project_types = _project_types_with_gaps(ctx, coverage)
        if project_types:
            entry["projectTypes"] = project_types
        else:
            entry.pop("projectTypes", None)
    else:
        entry.pop("projectTypes", None)
    if caveats:
        entry["notAssessed"] = caveats
    else:
        entry.pop("notAssessed", None)


def _project_types_with_gaps(ctx, coverage) -> List[str]:
    """The project types whose packages include a component the database
    had no data for or said it cannot check, so a requirement naming
    another type is not failed by a gap that is not its own. The match is
    on the packages' purls, so a cpp project is named whether its
    components arrived as pkg:conan, pkg:vcpkg, pkg:generic or pkg:github."""
    gapped = set()
    document = coverage.to_manifest()
    for entry in document.get("uncoveredTypes") or []:
        gapped.update(entry.get("components") or [])
    for entry in document.get("notAssessedComponents") or []:
        purl = entry.get("purl")
        if isinstance(purl, str):
            gapped.add(purl)
    found = set()
    for tscan in getattr(ctx, "scans", None) or []:
        purls = {pkg.get("purl") for pkg in (getattr(tscan, "pkg_list", None) or [])}
        if purls & gapped:
            found.add(tscan.project_type)
    return sorted(found)


def _search_metadata_available() -> bool:
    """Whether the database's search metadata tables are present.

    The severity push-down reads the same signal
    ``analysis_lib.search.build_search_filters`` uses, so the manifest's
    statement about the feature agrees with what the search actually did.
    """
    from analysis_lib.search import _extended_metadata_available

    return _extended_metadata_available()


def _excluded_types(args) -> Set[str]:
    """The excluded project types, whatever form the option carries.

    A single comma-separated string is accepted next to the list so a caller
    reusing the environment-variable spellings works unchanged.
    """
    raw = getattr(args, "exclude_types", None) or []
    if isinstance(raw, str):
        raw = raw.split(",")
    return {item.strip() for item in raw if isinstance(item, str) and item.strip()}


def set_project_types(args, src_dir):
    """Detect the project types and perform the right type of scan.

    Types named in the ``exclude_types`` option are removed before the list
    is returned, so no stage ever sees an excluded type: the per-type loop
    scans nothing for it and cdxgen is never asked for its inventory.

    :param args: cli arguments
    :param src_dir: source directory

    :return: A tuple containing the package list, the parsed package URL object,
        and the list of project types.
    """
    pkg_list, purl_obj = [], {}
    project_types_list: List[str] = []
    types = args.project_type or []
    # An empty type, as an unset CI input gives, names none.
    given = [
        name.strip()
        for value in (types if isinstance(types, list) else [types])
        for name in str(value).split(",")
        if name.strip()
    ]
    if args.search_purl:
        purl_obj = parse_purl(args.search_purl)
        purl_obj["purl"] = args.search_purl
        purl_obj["vendor"] = purl_obj.get("namespace")
        if purl_obj.get("type"):
            project_types_list = [purl_obj.get("type", "")]
        pkg_list = [purl_obj]
    elif args.bom or args.bom_dir:
        project_types_list = ["bom"]
    elif given:
        # A type named twice, by an option or a file, runs once.
        project_types_list = list(dict.fromkeys(given))
    elif not args.non_universal_scan:
        project_types_list = [UNIVERSAL_SCAN_TYPE]
    else:
        project_types_list = utils.detect_project_type(src_dir)
    excluded = _excluded_types(args)
    if excluded:
        project_types_list = [ptype for ptype in project_types_list if ptype not in excluded]
        if not project_types_list:
            # A scan with no project type left runs zero type scans and its
            # manifest shows no matching, which reads exactly like a clean
            # result. Stop with the reason instead.
            raise ScanStageError(
                "Every project type of this scan was excluded, so there is "
                "nothing to scan. Pass at least one project type that is not "
                f"excluded; the excluded types are {', '.join(sorted(excluded))}."
            )
    return pkg_list, project_types_list


def finalize_setup(ctx):
    """Finish setup once the database is ready: types, paths, sample config."""
    args = ctx.args
    pkg_list, project_types_list = set_project_types(args, ctx.src_dir)
    if args.custom_data:
        # The manifest's inputs record the custom data path and its digest.
        LOG.debug("Loading custom vulnerability data from %s", args.custom_data)
        search.load_custom_data(args.custom_data)
    ctx.purl_pkg_list = pkg_list
    exclusions = ExclusionSet.from_options(ctx.depscan_options)
    if exclusions:
        # The patterns bound dep-scan's own walks as well as cdxgen's; naming
        # them (and where they came from) shows what a scan left out. The
        # manifest does not record them (``--cdxgen-args`` is redacted there),
        # so this line stays on the console.
        LOG.info("Exclude patterns applied to this scan's walks: %s", exclusions.describe())
    if args.search_purl and not getattr(args, "checks_requested", False):
        # A purl search with no --checks and no --profile audits the
        # package's supply chain too; a scan that named its checks runs
        # exactly those.
        if not ctx.perform_risk_audit:
            ctx.audit_automatic = True
        ctx.perform_risk_audit = True
    ctx.project_types = project_types_list
    # Construct the various report files
    ctx.html_report_file = ctx.depscan_options.get(
        "html_report_file", os.path.join(ctx.reports_dir, "depscan.html")
    )
    ctx.txt_report_file = ctx.depscan_options.get(
        "txt_report_file", os.path.join(ctx.reports_dir, "depscan.txt")
    )
    ctx.llm_prompt_file = ctx.depscan_options.get(
        "llm_prompt_file", os.path.join(ctx.reports_dir, "depscan-prompts.md")
    )
    run_config_file = os.path.join(ctx.reports_dir, "depscan.toml.sample")
    ctx.depscan_options["html_report_file"] = ctx.html_report_file
    ctx.depscan_options["txt_report_file"] = ctx.txt_report_file
    ctx.depscan_options["llm_prompt_file"] = ctx.llm_prompt_file
    # Create reports directory
    if ctx.reports_dir and not os.path.exists(ctx.reports_dir):
        os.makedirs(ctx.reports_dir, exist_ok=True)
    if len(ctx.project_types) > 1:
        LOG.debug("Multiple project types found: %s", ctx.project_types)
    # Enable license scanning
    license_asked = "license" in ctx.project_types or "license" in args.profile
    # A BOM, BOM directory or purl scan never detects project types, so the
    # check's pseudo type is read from the options as well: the online path
    # turns the check on through FETCH_LICENSE in the scan verb, and the
    # offline path must still record it.
    if _depscan_offline(args) and (
        license_asked or "license" in (getattr(args, "project_type", None) or [])
    ):
        # cdxgen's license fetch reads remote registries, so the offline
        # run leaves FETCH_LICENSE unset; the licenses stage records the
        # requested check as not assessed with the reason. The pseudo type
        # names no scan of its own and is removed here exactly as the
        # online path removes it below.
        ctx.license_not_fetched_offline = True
        if "license" in ctx.project_types:
            ctx.project_types.remove("license")
    elif license_asked:
        os.environ["FETCH_LICENSE"] = "true"
        # The license pseudo type names no scan of its own; it only turns the
        # license analysis on. A profile can name license without the type
        # having been detected, so remove it only when it is there.
        if "license" in ctx.project_types:
            ctx.project_types.remove("license")
        LOG.info("License audit is enabled for this scan.")
    _write_sample_config(ctx, run_config_file)


#: The options no written config carries (see
#: :data:`scan_directory.INTERNAL_OPTIONS`).
UNWRITTEN_OPTIONS = scan_directory.INTERNAL_OPTIONS


def write_config_file(options: Dict[str, Any], run_config_file: str) -> bool:
    """Write an options dict as a TOML config file, without the internal
    options in :data:`UNWRITTEN_OPTIONS`, the keys a config file cannot
    set (:data:`depscan.lib.tomlparse.CLI_ONLY_KEYS`) and the confidential
    values in :data:`depscan.lib.scan_directory.CONFIDENTIAL_OPTIONS`.

    The sample config a scan writes and the file ``depscan config init``
    writes are the same document: the effective options minus those,
    grouped into the sections the published ``depscan-config`` schema
    names, in the section order of :data:`CONFIG_SECTIONS`. An option no
    section names (a 6.x leftover) stays at the top level. Options whose
    value is None are dropped by the TOML encoder.
    Returns False when the file could not be written.
    """
    from depscan.lib.tomlparse import (
        CLI_ONLY_KEYS,
        CONFIG_SECTIONS,
        SECTION_OF_DEST,
        USER_ONLY_KEYS,
    )

    # The file's own path is never a key of the file: it is how this run
    # found it, and writing it back would name a file inside itself.
    run_config = {
        key: value
        for key, value in options.items()
        if key not in UNWRITTEN_OPTIONS
        and key not in CLI_ONLY_KEYS
        and key not in USER_ONLY_KEYS
        and key not in scan_directory.CONFIDENTIAL_OPTIONS
        and key != "config"
    }
    document: Dict[str, Any] = {}
    for key, value in run_config.items():
        if key in SECTION_OF_DEST:
            section = document.setdefault(SECTION_OF_DEST[key], {})
            if isinstance(section, dict):
                section[key] = value
        else:
            document[key] = value
    ordered: Dict[str, Any] = {}
    for section in CONFIG_SECTIONS:
        if section in document:
            ordered[section] = document.pop(section)
    ordered.update(document)
    try:
        import toml as _toml

        with open(run_config_file, "w") as _fh:
            _fh.write(_toml.dumps(ordered))
    except OSError as exc:
        LOG.debug("Could not write config to %s: %s", run_config_file, exc)
        return False
    LOG.debug(f"Created a depscan config file at '{run_config_file}'.")
    return True


def _write_sample_config(ctx, run_config_file):
    """Write a sample configuration file based on the options in use."""
    if ctx.config_file_mode:
        return
    # The reports directory is shared more freely than a config file, so the
    # options the manifest redacts are left out.
    options = {
        name: value
        for name, value in ctx.depscan_options.items()
        if not scan_directory.option_holds_secret(name)
    }
    write_config_file(options, run_config_file)


def _prepare_lifecycle_paths(ctx, scan):
    """Decide whether this type runs lifecycle analysis and where its BOMs go.

    Lifecycle analysis writes up to five per-stage documents into the reports
    directory and repurposes an empty ``bom_dir`` as that directory.
    """
    args = ctx.args
    scan.vuln_analyzer = args.vuln_analyzer
    # Reset every per-iteration path. These used to leak from one project
    # type to the next, so a second type could be handed the first type's
    # lifecycle BOM paths.
    scan.bom_dir = ctx.user_bom_dir
    scan.lifecycle_mode = False
    scan.prebuild_bom_file = scan.build_bom_file = scan.postbuild_bom_file = None
    scan.container_bom_file = scan.operations_bom_file = None
    # Are we performing a lifecycle analysis. A per-project type keeps its
    # own shape: its per-root runs are the analysis input.
    if getattr(scan, "project_roots", None):
        scan.vuln_analyzer = args.vuln_analyzer
        return
    if not args.search_purl and (
        scan.vuln_analyzer == "LifecycleAnalyzer"
        or (scan.vuln_analyzer == "auto" and ctx.bom_dir_mode)
    ):
        scan.lifecycle_mode = True
        if args.reachability_analyzer == "SemanticReachability":
            if not scan.bom_dir:
                LOG.info(
                    "Semantic reachability analysis for project type '%s'.", scan.project_type
                )
            else:
                LOG.info("Semantic reachability analysis using the data at '%s'.", scan.bom_dir)
        else:
            # A BOM directory scan picks lifecycle analysis on its own, so
            # saying so on every such scan is noise.
            log = LOG.debug if ctx.bom_dir_mode else LOG.info
            log("Lifecycle-based vulnerability analysis for project type '%s'.", scan.project_type)
        reports_dir = ctx.reports_dir
        scan.prebuild_bom_file = os.path.join(
            reports_dir, f"sbom-prebuild-{scan.project_type}.cdx.json"
        )
        scan.build_bom_file = os.path.join(reports_dir, f"sbom-build-{scan.project_type}.cdx.json")
        scan.postbuild_bom_file = os.path.join(
            reports_dir, f"sbom-postbuild-{scan.project_type}.cdx.json"
        )
        # We support only one container SBOM per project.
        # Projects that rely on docker compose and multiple services require some thinking
        scan.container_bom_file = os.path.join(
            reports_dir, f"sbom-container-{scan.project_type}.cdx.json"
        )
        scan.operations_bom_file = os.path.join(
            reports_dir, f"sbom-operations-{scan.project_type}.cdx.json"
        )
        if scan.vuln_analyzer == "auto":
            scan.vuln_analyzer = "LifecycleAnalyzer"
            ctx.depscan_options["vuln_analyzer"] = "LifecycleAnalyzer"
        # We need to set the following two values to make the rest of the code correctly use
        # the generated BOM files after lifecycle analysis
        ctx.depscan_options["lifecycle_analysis_mode"] = True
        if not scan.bom_dir:
            scan.bom_dir = os.path.realpath(reports_dir)


def _generate_boms(ctx, scan):
    """Ask the BOM generator for this type's documents and report what ran.

    ``--fail-on-error`` turns a generator failure into a stopped scan; every
    other path keeps its degrade-and-continue behaviour.
    """
    from depscan.lib.bom import analysis_producer_dir, slices_output_dir

    for bom_dir in {
        os.path.dirname(path)
        for path in (
            scan.target_bom_file,
            scan.prebuild_bom_file,
            scan.build_bom_file,
            scan.postbuild_bom_file,
            scan.container_bom_file,
            scan.operations_bom_file,
        )
        if path
    }:
        remove_stale_slices(scan.project_type, bom_dir, logger=LOG, layout=False)
        # Tool slices carry the tool's name rather than a project type, so a
        # scan of another type would otherwise read an old one.
        for tool_slice in reachability_slice_files().values():
            tool_slice_path = os.path.join(bom_dir, tool_slice)
            if os.path.isfile(tool_slice_path):
                os.remove(tool_slice_path)
                LOG.debug("Removed the tool slice %s left by a previous run.", tool_slice_path)
    # The single run's slices files and OpenAPI document live in the type's
    # slices directory under the token root; a stale file there must not
    # survive into this run.
    slices_dir = slices_output_dir(str(ctx.reports_dir), scan.project_type)
    remove_stale_slices(scan.project_type, slices_dir, logger=LOG)
    if not ctx.depscan_options.get("install_deps") and os.path.isdir(str(ctx.src_dir)):
        scan.build_state_candidates = absent_build_state_dirs(str(ctx.src_dir), scan.project_type)
    try:
        return create_bom(
            scan.target_bom_file,
            ctx.src_dir,
            {
                **ctx.depscan_options,
                "project_type": [scan.project_type],
                "bom_file": scan.target_bom_file,
                "prebuild_bom_file": scan.prebuild_bom_file,
                "build_bom_file": scan.build_bom_file,
                "postbuild_bom_file": scan.postbuild_bom_file,
                "container_bom_file": scan.container_bom_file,
                "operations_bom_file": scan.operations_bom_file,
                "slices_dir": slices_dir,
                "project_token": None,
                # The fixture projects the discovery found below the scan
                # root stay out of the single run's walk.
                "cdxgen_excludes": list(getattr(scan, "cdxgen_excludes", None) or []),
                "composer_libraries": list(getattr(scan, "composer_libraries", None) or []),
                "side_files_dir": analysis_producer_dir(
                    str(ctx.reports_dir), "atom", scan.project_type
                ),
                # The reachability runners consult the doctor's capability
                # table through this report instead of probing the tools
                # a second time.
                "doctor_report": ctx.doctor_report,
            },
        )
    except ScanFailureError as e:
        # Only raised when --fail-on-error is set; every other path keeps
        # its degrade-and-continue behaviour.
        LOG.error("%s --fail-on-error is set; aborting the scan.", e)
        raise ScanStageError(f"{e} --fail-on-error is set; aborting the scan.") from e


#: The project types whose evidence path a per-project scan runs for: a type
#: the root discovery has no marker table for (``bom``, ``universal``) keeps
#: the single invocation from the scan root.
def _root_display(root: str, src_dir: str) -> str:
    """A project root as the console names it: below the scan root, with
    forward slashes."""
    try:
        rel = os.path.relpath(os.path.abspath(root), os.path.abspath(src_dir))
    except ValueError:
        return os.path.basename(root)
    if rel == ".":
        return "the scan root"
    return rel.replace(os.sep, "/")


#: The directory a per-project document's paths are spelled from when the
#: scan does not know where the source was (a BOM-directory scan with no
#: source directory named): a relative path keeps its project directory, and
#: an absolute one keeps its outside-root form. It never reaches a record.
_UNNAMED_SOURCE_ROOT = os.path.abspath(os.path.join(os.sep, "depscan-source"))


def _tree_root(ctx) -> str:
    """The scanned tree the per-project documents' paths are spelled from."""
    return ctx.source_root or _UNNAMED_SOURCE_ROOT


def _projects_from_scan_dir(ctx, scan, scan_dir: str) -> List[Any]:
    """The projects a per-project scan recorded in ``scan_dir``, for a scan
    that reads that directory back: each with its directory below the
    scanned tree and the BOM it wrote there. Only this type's projects, or
    every type's for a BOM-directory scan of all types."""
    from depscan.lib.bom import ProjectRootResult
    from depscan.lib.config import UNIVERSAL_SCAN_TYPE
    from depscan.lib.projects import OUTSIDE_PROJECTS
    from depscan.lib.scan_directory import read_scanned_projects

    recorded = read_scanned_projects(scan_dir)
    if scan.project_type in recorded:
        recorded = {scan.project_type: recorded[scan.project_type]}
    elif scan.project_type not in ("bom", UNIVERSAL_SCAN_TYPE):
        return []
    projects = []
    for project_type, entries in sorted(recorded.items()):
        for entry in entries:
            rel = entry["path"]
            root = (
                _tree_root(ctx) if rel == "." else os.path.join(_tree_root(ctx), *rel.split("/"))
            )
            bom_files = [
                os.path.join(scan_dir, *name.split("/"))
                for name in entry.get("boms") or []
                if isinstance(name, str)
            ]
            unit = entry.get("unit")
            projects.append(
                ProjectRootResult(
                    root=root,
                    safe_name=entry["name"],
                    label=rel if rel != "." else "the scan root",
                    project_type=project_type,
                    unit=str(unit) if isinstance(unit, str) and unit else None,
                    fixture=bool(entry.get("scope") == "fixture"),
                    success=bool(entry.get("assessed", True)) and bool(bom_files),
                    bom_files=bom_files,
                    outside=entry.get("kind") == OUTSIDE_PROJECTS,
                    not_assessed=[r for r in entry.get("notAssessed") or [] if isinstance(r, str)],
                )
            )
    return projects


def _record_projects(ctx, scan) -> None:
    """Write this type's projects to the scan directory's projects file:
    the roots the scan ran, then the fixture roots it discovered and did
    not run, each with the fixture scope. The run over the files outside
    every project is marked with its ``kind``."""
    from depscan.lib.projects import OUTSIDE_PROJECTS
    from depscan.lib.scan_directory import recorded_path, write_projects

    entries = []
    for root_result in scan.root_results:
        rel = os.path.relpath(os.path.abspath(root_result.root), os.path.abspath(ctx.src_dir))
        entry = {
            "name": root_result.safe_name,
            "path": rel.replace(os.sep, "/"),
            "assessed": bool(root_result.success),
            "boms": [recorded_path(path, str(ctx.reports_dir)) for path in root_result.bom_files],
            "packages": root_result.package_count,
            "notAssessed": list(root_result.not_assessed),
        }
        if root_result.unit:
            entry["unit"] = root_result.unit
        if root_result.outside:
            entry["kind"] = OUTSIDE_PROJECTS
        if root_result.fixture:
            entry["scope"] = "fixture"
            entry["included"] = True
        entries.append(entry)
    for fixture in getattr(scan, "fixture_roots", None) or []:
        rel = os.path.relpath(os.path.abspath(fixture.root), os.path.abspath(ctx.src_dir))
        entries.append(
            {
                "name": fixture.token,
                "path": rel.replace(os.sep, "/"),
                "unit": fixture.unit,
                "scope": "fixture",
                "assessed": False,
                "boms": [],
                "packages": None,
                "notAssessed": [],
            }
        )
    try:
        write_projects(
            ctx.reports_dir,
            scan.project_type,
            entries,
            inventories=[
                {
                    **({"unit": tree.unit} if tree.unit else {}),
                    "assessed": tree.unit in scan.inventory_boms,
                }
                for tree in getattr(scan, "inventory_trees", None) or []
            ],
        )
    except OSError as e:
        LOG.warning("Could not record the %s projects: %s", scan.project_type, e)


def _project_root_for(scan, path: str, scan_dir: Optional[str] = None) -> Optional[str]:
    """The project directory a per-project document belongs to, or None.

    A per-project run of the current layout writes each root's files in its
    own directories (``boms/<type>/<token>/``, ``slices/<type>/<token>/``,
    ``analysis/<producer>/<type>/<token>/``), so the token on the path names
    the project; a workspace scan carries the repository one level above
    the type (``boms/<unit>/<type>/<token>/``) and the unit names with it.
    An absolute path is read relative to ``scan_dir``. A document left by a
    scan of the earlier layout is named after the root
    (``sbom-<type>-<name>.cdx.json``, ``<type>-<name>-usages.slices.json``);
    the names are unique within the type, and the longest one that prefixes
    the file name wins, so a root named ``lib`` never claims the files of
    ``lib-1234abcd``. A document of a scan that did not run per project
    gives None.
    """
    root_results = getattr(scan, "root_results", None) or []
    if not root_results or not path:
        return None
    real = os.path.realpath(path)
    for root_result in root_results:
        if any(os.path.realpath(document) == real for document in root_result.bom_files):
            return root_result.root
    place = scan_directory.layout_place(str(path), scan_dir)
    if place is not None:
        _, unit, layout_type, token = place
        for root_result in root_results:
            if (
                root_result.safe_name == token
                and (root_result.unit or None) == unit
                and (root_result.project_type or scan.project_type) == layout_type
            ):
                return root_result.root
        return None
    name = os.path.basename(path)
    for root_result in sorted(root_results, key=lambda r: len(r.safe_name), reverse=True):
        stem = f"{root_result.project_type or scan.project_type}-{root_result.safe_name}"
        if name.startswith(f"{stem}-") or name.startswith(f"sbom-{stem}."):
            return root_result.root
    return None


def _recorded_project_root(ctx, recorded, path: str, base: str) -> Optional[str]:
    """The directory of the project a file's place in the layout names, from
    the projects the scan recorded in ``depscan-projects.json``; None for a
    file outside the layout or a project the file does not name."""
    place = scan_directory.layout_place(str(path), base)
    if place is None:
        return None
    _, unit, project_type, token = place
    for entry in (recorded or {}).get(project_type) or []:
        if str(entry.get("name")) != token:
            continue
        entry_unit = entry.get("unit")
        if (str(entry_unit) if isinstance(entry_unit, str) and entry_unit else None) != unit:
            continue
        relative = str(entry.get("path") or ".")
        if relative in ("", "."):
            return _tree_root(ctx)
        return os.path.join(_tree_root(ctx), *relative.split("/"))
    return None


#: Project types whose scan reads no source tree, so no project discovery
#: or unit split applies to them.
_TREELESS_TYPES = frozenset(
    {"docker", "podman", "oci", "container", "os", "hardware", "binary", "apk", "bom"}
)


def _composer_library_paths(ctx) -> List[str]:
    """The Composer libraries of the scanned tree that sit in a folder no
    walk skips by name (see :mod:`depscan.lib.composer_dirs`). The tree is
    read once per scan."""
    tree = str(getattr(ctx, "src_dir", None) or getattr(ctx, "source_root", None) or "")
    if not tree or not os.path.isdir(tree):
        return []
    if getattr(ctx, "composer_library_paths", None) is None:
        ctx.composer_library_paths = composer_dirs.library_paths(
            tree, ExclusionSet.from_options(ctx.depscan_options), SKIPPED_DIRS
        )
    return ctx.composer_library_paths


def _per_project_roots(ctx, scan) -> List["ProjectRoot"]:
    """The project roots this type runs per project, when the per-project
    rule applies.

    A scan of a BOM directory, a BOM file or a purl never runs per project:
    there is nothing to generate. In a workspace every type runs per
    project, whatever the reachability analyzer: a type with a marker table
    runs each project of every unit it finds, and a type without one
    (``universal``) runs each unit once from the unit's root, walked whole
    with the unit's fixtures, ignored paths and nested units excluded.
    Outside a workspace the rule applies to a type whose reachability is on
    and whose discovery finds several projects below the scan root; a
    single project keeps the single invocation, the same command a
    per-project run of one root would give, with the fixture projects the
    discovery found passed to cdxgen as excludes.

    The fixture roots are recorded on the scan with the fixture scope and
    never returned here, unless the scan asked for fixtures.
    """
    args = ctx.args
    scan.cdxgen_excludes = []
    scan.composer_libraries = []
    scan.inventory_trees = []
    if not _is_source_scan(args) or scan.project_type in _TREELESS_TYPES:
        return []
    if not ctx.src_dir or not os.path.isdir(ctx.src_dir):
        return []
    from depscan.lib.exclusions import ExclusionSet
    from depscan.lib.projects import (
        TREE_INVENTORIES,
        fixture_roots_of_any_type,
        leave_out_libraries,
        outside_project_runs,
        per_project_roots,
        per_unit_roots,
        tree_inventory_runs,
        unit_walk_excludes,
    )

    exclusions = ExclusionSet.from_options(ctx.depscan_options)
    include_fixtures = bool(getattr(args, "include_fixtures", False))
    workspace = getattr(ctx, "workspace", None)
    libraries = _composer_library_paths(ctx)

    def exclude_from_the_single_run() -> None:
        scan.composer_libraries = composer_dirs.relative_libraries(ctx.src_dir, libraries)
        if scan.fixture_roots or scan.composer_libraries:
            scan.cdxgen_excludes = [
                *unit_walk_excludes(
                    ctx.src_dir,
                    ctx.src_dir,
                    exclusions,
                    [fixture.root for fixture in scan.fixture_roots],
                ),
                *composer_dirs.cdxgen_patterns(scan.composer_libraries),
            ]

    if not _type_has_markers(scan.project_type):
        if workspace is not None:
            roots, fixtures = per_unit_roots(
                ctx.src_dir,
                workspace,
                exclusions,
                include_fixtures=include_fixtures,
                libraries=libraries,
            )
            roots = [
                leave_out_libraries(root, ctx.src_dir, exclusions, libraries) for root in roots
            ]
        else:
            roots = []
            fixtures = fixture_roots_of_any_type(ctx.src_dir, exclusions, None, libraries)
        scan.fixture_roots = [] if include_fixtures else fixtures
        _record_fixture_roots(ctx, scan)
        if workspace is None:
            exclude_from_the_single_run()
        elif roots:
            LOG.info(
                "The %s scan runs once per repository: %d units below %s.",
                scan.project_type,
                len(roots),
                ctx.src_dir,
            )
        return roots
    discovered = per_project_roots(
        ctx.src_dir,
        scan.project_type,
        exclusions,
        workspace=workspace,
        libraries=libraries,
    )
    fixtures = [root for root in discovered if root.fixture]
    scanned = discovered if include_fixtures else [root for root in discovered if not root.fixture]
    scan.fixture_roots = [] if include_fixtures else fixtures
    _record_fixture_roots(ctx, scan)
    # In a workspace every project of every unit runs as its own root,
    # however few there are and whatever the reachability analyzer: one
    # invocation from the workspace root would walk every unit, aggregate
    # the whole workspace into one BOM and read the fixtures of every
    # repository. A type whose roots are all fixtures returns no scanned
    # root here, and the caller skips it with that reason instead.
    if workspace is None and (
        len(scanned) < 2 or ctx.depscan_options.get("reachability_analyzer") in (None, "off")
    ):
        exclude_from_the_single_run()
        return []
    LOG.info(
        "The %s scan runs per project: %d projects below %s.",
        scan.project_type,
        len(scanned),
        ctx.src_dir,
    )
    if getattr(args, "vuln_analyzer", None) == "LifecycleAnalyzer":
        LOG.info(
            "The %s projects run once each, so the scan writes no pre-build or "
            "post-build documents for them.",
            scan.project_type,
        )
    runs = [leave_out_libraries(root, ctx.src_dir, exclusions, libraries) for root in scanned]
    if scan.project_type not in TREE_INVENTORIES:
        return runs
    scan.inventory_trees = tree_inventory_runs(
        ctx.src_dir,
        exclusions,
        scanned,
        fixtures=scan.fixture_roots,
        workspace=workspace,
        include_fixtures=include_fixtures,
        libraries=libraries,
    )
    if scan.project_type != "php" or getattr(args, "reachability_analyzer", None) in (None, "off"):
        return runs
    outside = outside_project_runs(
        ctx.src_dir,
        exclusions,
        discovered,
        scanned,
        workspace=workspace,
        skipped_paths=[str(ctx.reports_dir), *libraries],
    )
    if outside:
        LOG.info(
            "PHP files outside the project folders, read in a run of their own: %d.",
            sum(len(run.outside_files) for run in outside),
        )
    return runs + outside


def _record_fixture_roots(ctx, scan) -> None:
    """Write a type's fixture roots into the projects file when the type
    runs no project of its own, so the fixtures of a type the scan skipped
    are listed all the same. A type with projects of its own records its
    fixtures beside them when its projects are written."""
    from depscan.lib.scan_directory import write_projects

    if not getattr(scan, "fixture_roots", None):
        return
    from depscan.lib.scan_directory import read_projects

    if read_projects(ctx.reports_dir).get(scan.project_type):
        # The type's projects are written later, fixtures included.
        return
    entries = []
    for fixture in scan.fixture_roots:
        rel = os.path.relpath(os.path.abspath(fixture.root), os.path.abspath(ctx.src_dir))
        entry = {
            "name": fixture.token,
            "path": rel.replace(os.sep, "/"),
            "scope": "fixture",
            "assessed": False,
            "boms": [],
            "packages": None,
            "notAssessed": [],
        }
        if fixture.unit:
            entry["unit"] = fixture.unit
        entries.append(entry)
    try:
        write_projects(ctx.reports_dir, scan.project_type, entries)
    except OSError as e:
        LOG.warning("Could not record the %s fixtures: %s", scan.project_type, e)


def _bom_purls(bom_files: Iterable[str]) -> Set[str]:
    """The comparable purls of the packages the BOMs list."""
    from analysis_lib.purls import comparable_purl

    purls: Set[str] = set()
    for bom_file in bom_files:
        packages, _ = get_pkg_list(bom_file)
        for pkg in packages:
            purl = pkg.get("purl")
            if isinstance(purl, str) and purl:
                purls.add(comparable_purl(purl))
    return purls


def _mark_root_usage_gaps(ctx, scan) -> None:
    """Name the packages of a per-project root whose analysis did not fully
    run.

    A root whose BOM was written but whose evidence did not complete (a
    dependency tree that did not resolve, an atom run a timeout stopped)
    owes the packages only it names the reason, so their findings never
    claim an assessment the root could not back. A package another root
    assessed without a gap keeps that root's assessment. A root whose BOM
    was not written names no package; the scan and the console carry its
    reason instead.
    """
    from depscan.lib.bom import ATOM_TIMEOUT_REASON
    from depscan.lib.projects import TREE_INVENTORIES

    root_results = [r for r in getattr(scan, "root_results", None) or [] if r.success]
    clean: Set[str] = set()
    stopped: List[Tuple[Any, Set[str]]] = []
    gapped: List[Tuple[Any, Set[str]]] = []
    for root_result in root_results:
        purls = _bom_purls(root_result.bom_files)
        if any(ATOM_TIMEOUT_REASON in reason for reason in root_result.not_assessed):
            stopped.append((root_result, purls))
        if root_result.not_assessed:
            gapped.append((root_result, purls))
        else:
            clean |= purls
    inventory_boms = getattr(scan, "inventory_boms", None)
    inventory = TREE_INVENTORIES.get(scan.project_type)
    if (
        inventory
        and inventory_boms
        and (
            _atom_gap_applies(ctx.args)
            if inventory.atom_reach
            else getattr(ctx.args, "reachability_analyzer", None) not in (None, "off")
        )
    ):
        # No project's run answers for a library that only the inventory of
        # the tree lists, so a finding on it is not assessed rather than
        # unused. A reach an analyzer did record for it stands.
        unread = _bom_purls(inventory_boms.values()) - _bom_purls(
            path for r in scan.root_results for path in r.bom_files
        )
        _mark_reach_gap(
            ctx,
            scan,
            [purl for purl in unread if purl.startswith(inventory.purl_prefix)],
            inventory.unread_reason,
        )
    for root_result, purls in gapped:
        detail = root_result.not_assessed[0]
        for purl in sorted(purls - clean):
            ctx.usage_not_assessed.setdefault(purl, detail)
    # A stopped atom run may have missed a use, so reach is not assessed
    # either, whichever other project declares the package.
    for root_result, purls in stopped:
        _mark_reach_gap(
            ctx,
            scan,
            purls,
            f"project {root_result.label}: {ATOM_TIMEOUT_REASON}",
        )


def _mark_reach_gap(ctx, scan, purls: Iterable[str], reason: str) -> None:
    """Record that no analyzer could have seen every use of ``purls``, so a
    finding on one of them that nothing reached is graded as not assessed and
    states ``reason``. The first reason recorded for a package stays."""
    from analysis_lib.purls import comparable_purl

    for purl in sorted({comparable_purl(purl) for purl in purls}):
        scan.reach_gaps.setdefault(purl, reason)
        ctx.usage_not_assessed.setdefault(purl, reason)


def _mark_analyzer_gaps(ctx, scan) -> None:
    """Mark the packages an analyzer says it could not follow and nothing
    reached."""
    from analysis_lib.purls import comparable_purl
    from analysis_lib.reachability import counts_as_reached

    results = scan.adapter_results.values()
    gaps = {purl: reason for result in results for purl, reason in result.reach_gaps.items()}
    if not gaps:
        return
    reached = {
        comparable_purl(purl)
        for result in results
        for record in result.records
        if counts_as_reached(record)
        for purl in record.subject.purls
    }
    for purl, reason in gaps.items():
        if purl not in reached:
            _mark_reach_gap(ctx, scan, [purl], reason)


def _declared_without_use(component) -> bool:
    """Whether cdxgen recorded no use of the component: no occurrence, or only
    ones that name the Composer file declaring it."""
    evidence = component.get("evidence")
    occurrences = evidence.get("occurrences") if isinstance(evidence, dict) else None
    for occurrence in occurrences if isinstance(occurrences, list) else []:
        location = occurrence.get("location") if isinstance(occurrence, dict) else None
        if isinstance(location, str):
            name = location.split("#", 1)[0].replace("\\", "/").rsplit("/", 1)[-1]
            if name not in ("composer.lock", "composer.json"):
                return False
    return True


def _composer_name(purl: str) -> str:
    """The ``vendor/package`` name of a Composer purl, or the empty string."""
    if not purl.startswith("pkg:composer/"):
        return ""
    return unquote(purl[len("pkg:composer/") :].split("?", 1)[0].split("#", 1)[0].split("@", 1)[0])


def _mark_classmap_gaps(ctx, scan) -> None:
    """Mark the Composer packages whose use cdxgen could not have seen.

    A package with an autoload namespace is recognised by it and is no gap,
    also when it loads a few more files by path: that is how most libraries
    ship a helper or a polyfill, and a grade must not rise for it.

    For a package without one (classmap or files autoload), cdxgen's
    ``cdx:composer:namesFrom`` says where its names come from. Guessed or
    unknown names mean the package was not installed, and a partial list that
    not all of its names could be read: either way it is a reach gap when
    nothing reached it. Names read from the installed files are complete.

    Without that property, such a package is recognised by its class names
    only when it is installed. With
    no recorded use it is a reach gap when it is not installed in a project
    that declares it, or when the scan ran per project, where a call from
    another project cannot be tied to it."""
    if not _atom_gap_applies(ctx.args) or not scan.bom_files:
        return
    from analysis_lib.purls import comparable_purl
    from analysis_lib.reachability import (
        COMPOSER_NAMES_FROM_PROPERTY,
        COMPOSER_NAMESPACES_PROPERTY,
        NAMES_FROM_INSTALLED_FILES,
        NAMES_FROM_INSTALLED_FILES_PARTIAL,
        component_property,
    )

    tree = ctx.source_root if ctx.source_root and os.path.isdir(ctx.source_root) else None
    single_roots: Optional[List[str]] = None
    declared: Dict[str, List[str]] = {}
    used: Set[str] = set()
    with_use: Set[str] = set()
    sources: Dict[str, Set[str]] = {}
    for bom_file in scan.bom_files:
        for component in _bom_components(_bom_document(scan, bom_file)):
            purl = str(component.get("purl") or "")
            if not _composer_name(purl):
                continue
            key = comparable_purl(purl)
            has_namespace = bool(component_property(component, COMPOSER_NAMESPACES_PROPERTY))
            names_from = (
                []
                if has_namespace
                else component_property(component, COMPOSER_NAMES_FROM_PROPERTY)
            )
            sources.setdefault(key, set()).update(names_from)
            if not _declared_without_use(component):
                with_use.add(key)
                used.add(key)
                continue
            if has_namespace or NAMES_FROM_INSTALLED_FILES in names_from:
                used.add(key)
                continue
            project = _project_root_for(scan, bom_file, scan.bom_dir or ctx.reports_dir)
            declared.setdefault(key, []).append(project or "")
    incomplete = {
        key for key, names_from in sources.items() if names_from - {NAMES_FROM_INSTALLED_FILES}
    }
    for key in sorted(incomplete):
        name = _composer_name(key)
        if sources[key] - {NAMES_FROM_INSTALLED_FILES, NAMES_FROM_INSTALLED_FILES_PARTIAL}:
            lacking = "no installed libraries to read class names from"
            advice = (
                "so a use may be missed; install the libraries (composer install) and scan again"
            )
            reason = (
                f"the libraries of {name} were not installed when its BOM was written, so its "
                "class names are not known; install them (composer install) and scan again"
            )
        else:
            lacking = "names that could not all be read"
            advice = "so a use may be missed"
            reason = f"the names {name} declares could not all be read, so a use may be missed"
        if key in with_use:
            # Only a finding that nothing reached reads the gap. A recorded
            # use keeps the package's usage evidence as assessed.
            scan.reach_gaps.setdefault(key, reason)
            continue
        scan.classmap_gaps.setdefault((lacking, advice), []).append(name)
        _mark_reach_gap(ctx, scan, [key], reason)
    per_project = len(getattr(scan, "root_results", None) or []) > 1
    for key, projects in sorted(declared.items()):
        if key in used or key in incomplete:
            continue
        name = _composer_name(key)
        if tree and any(not project for project in projects) and single_roots is None:
            single_roots = [
                tree,
                *type_project_roots(tree, "php", ExclusionSet.from_options(ctx.depscan_options)),
            ]
        installed = bool(tree) and all(
            any(
                composer_dirs.is_installed(root, tree, name)
                for root in ([project] if project else single_roots or [])
            )
            for project in projects
        )
        if not installed:
            advice = (
                "so its use is recognised only when it is installed, and it is not installed "
                "in the scanned tree; install the libraries (composer install) and scan again"
            )
        elif per_project:
            advice = "so a call from another project of the scan cannot be tied to it"
        else:
            continue
        scan.classmap_gaps.setdefault(("no namespace", advice), []).append(name)
        _mark_reach_gap(ctx, scan, [key], f"{name} has no namespace, {advice}")


def _classmap_caveats(scan) -> List[Any]:
    """One coverage caveat for each kind of gap of :func:`_mark_classmap_gaps`,
    naming up to three of its packages."""
    from analysis_lib.evidence import EvidenceCaveat

    caveats = []
    for (lacking, advice), names in sorted(scan.classmap_gaps.items()):
        named = ", ".join(names[:3]) + (", ..." if len(names) > 3 else "")
        counted = "1 package has" if len(names) == 1 else f"{len(names)} packages have"
        each = advice if len(names) == 1 else f"and for each of them {advice}"
        caveats.append(
            EvidenceCaveat(kind="coverage-gap", detail=f"{counted} {lacking} ({named}), {each}")
        )
    return caveats


def _type_has_markers(project_type: str) -> bool:
    """Whether the type is one dep-scan discovers per project (it has a
    marker table). Universal and BOM types have none, and a workspace scan
    of one of those keeps its aggregate run from the scan root."""
    from depscan.lib.projects import markers_for_type

    return bool(markers_for_type(project_type))


#: The AI inventory pass cdxgen runs, and the document it writes in the
#: reports directory. The pass is separate from the scan's own BOMs so
#: the multi-type purl rewrite cdxgen applies there cannot touch a
#: model purl in the main inventory.
AI_BOM_FILENAME = "sbom-ai.cdx.json"
AI_PROJECT_TYPES = ("ai", "mcp", "ai-skill")

#: The package names that mark a tree as carrying AI components when
#: the main BOM already names them: the LLM SDKs, the MCP SDKs and the
#: model hubs the inventory collectors read.
AI_SDK_PURL_NAMES = frozenset(
    {
        "openai",
        "anthropic",
        "@anthropic-ai/sdk",
        "transformers",
        "huggingface_hub",
        "huggingface-hub",
        "ollama",
        "mistralai",
        "cohere",
        "groq",
        "litellm",
        "mcp",
        "@modelcontextprotocol/sdk",
        "ai",
        "@google/genai",
        "google-genai",
        "@huggingface/inference",
        "@huggingface/transformers",
        "pydantic_ai",
        "pydantic-ai",
        "crewai",
        "dspy",
        "llama_index",
        "llama-index",
        "vllm",
        "sglang",
    }
)
AI_SDK_PURL_PREFIXES = ("@modelcontextprotocol/", "@ai-sdk/", "@langchain/", "langchain")

#: The directory names the marker walk never descends into: version control
#: data, tool caches, dependency and vendored trees, build output and test
#: fixtures, none of which can hold the project's own AI markers. The
#: project walks' own list (:data:`depscan.lib.projects.SKIPPED_DIRS`) is the
#: base, so the two never disagree about what a dependency tree is.
_AI_WALK_SKIP_DIRS = frozenset(
    {
        *SKIPPED_DIRS,
        ".chen",
        "__pycache__",
        "third_party",
        "site-packages",
        "dist-packages",
        "dist",
        "build",
        "fixtures",
        "__fixtures__",
        "test-fixtures",
        "testdata",
    }
)

#: The file names that mark a tree as carrying AI components wherever
#: they sit, and the directory names that do the same. A ``SKILL.md``
#: under a ``skills/`` directory and the Copilot instructions file are
#: matched on their relative path instead.
AI_MARKER_FILENAMES = frozenset(
    {
        "Modelfile",
        ".mcp.json",
        "mcp.json",
        "claude_desktop_config.json",
        "AGENTS.md",
        "CLAUDE.md",
    }
)
AI_MARKER_SUFFIXES = (".gguf", ".safetensors")
AI_MARKER_DIRS = frozenset({".claude", ".cursor"})


def _ai_purl_name(purl: Any) -> str:
    """The package name a purl carries, version and qualifiers removed and
    percent-encoding decoded, as the marker list spells it (a scoped npm name
    keeps its scope)."""
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return ""
    rest = purl[4:].split("/", 1)[-1] if "/" in purl[4:] else ""
    # cdxgen spells a scoped npm purl with the scope's @ percent-encoded
    # (pkg:npm/%40anthropic-ai/sdk@0.30.0).
    rest = unquote(rest.split("?", 1)[0].split("#", 1)[0])
    # The version separator is the @ after the name; a leading @ is the
    # scope of an npm purl, not a version.
    if rest.startswith("@"):
        tail = rest[1:].rsplit("@", 1)
        return "@" + tail[0] if len(tail) == 2 else rest
    return rest.rsplit("@", 1)[0]


def _ai_tree_markers(ctx) -> List[str]:
    """The marker paths the scanned tree holds, in walk order and capped
    so a manifest stays small: a Modelfile, a model artifact file, an MCP
    or agent configuration file or directory, or a skill under a
    ``skills/`` directory. The walk keeps out of the directories in
    :data:`_AI_WALK_SKIP_DIRS` and of every path the scan's exclude
    patterns name, and runs once per scan."""
    cached = getattr(ctx, "ai_tree_markers", None)
    if cached is not None:
        return list(cached)
    markers: List[str] = []
    src_dir = str(getattr(ctx, "src_dir", "") or "")
    if src_dir and os.path.isdir(src_dir):
        exclusions = ExclusionSet.from_options(ctx.depscan_options)
        libraries = set(_composer_library_paths(ctx))

        def note(marker: str) -> None:
            if marker not in markers and len(markers) < 20:
                markers.append(marker)

        for root, dirs, files in os.walk(src_dir):
            relative_root = os.path.relpath(root, src_dir).replace(os.sep, "/")

            def kept(name: str) -> bool:
                relative = name if relative_root == "." else f"{relative_root}/{name}"
                return not exclusions.excludes(relative)

            dirs[:] = sorted(
                name
                for name in dirs
                if name not in _AI_WALK_SKIP_DIRS
                and kept(name)
                and os.path.abspath(os.path.join(root, name)) not in libraries
            )
            for dirname in dirs:
                if dirname in AI_MARKER_DIRS:
                    note(dirname if relative_root == "." else f"{relative_root}/{dirname}/")
            for filename in sorted(files):
                if not kept(filename):
                    continue
                relative = filename if relative_root == "." else f"{relative_root}/{filename}"
                lowered = filename.lower()
                if (
                    filename in AI_MARKER_FILENAMES
                    or lowered.endswith(AI_MARKER_SUFFIXES)
                    or relative == ".github/copilot-instructions.md"
                    or (filename == "SKILL.md" and "skills" in relative.split("/")[:-1])
                ):
                    note(relative)
            if len(markers) >= 20:
                break
    ctx.ai_tree_markers = list(markers)
    return markers


def _ai_markers(ctx, scan) -> List[str]:
    """Why this tree carries AI components: the marker paths and SDK
    purls that say so, capped so a manifest stays small.

    Two sources. The scanned tree itself (:func:`_ai_tree_markers`), and
    the main BOMs the scan already generated, whose components name an AI
    or MCP SDK package. An empty list means no pass runs.
    """
    markers = _ai_tree_markers(ctx)

    def note(marker: str) -> None:
        if marker not in markers and len(markers) < 20:
            markers.append(marker)

    for bom_file in scan.bom_files or []:
        document = _bom_document(scan, bom_file)
        if not isinstance(document, dict):
            continue
        for component in document.get("components") or []:
            if not isinstance(component, dict):
                continue
            name = _ai_purl_name(component.get("purl")).lower()
            if name in AI_SDK_PURL_NAMES or name.startswith(AI_SDK_PURL_PREFIXES):
                note(f"purl:{component.get('purl')}")
                if len(markers) >= 20:
                    break
    return markers


def _ai_pass_types(ctx) -> List[str]:
    """The cdxgen types the AI pass asks for: ``ai``, ``mcp`` and
    ``ai-skill`` less the ones ``--exclude-type`` names. Naming ``ai`` (or
    its aliases ``aibom`` and ``ai-bom``) turns the whole pass off."""
    excluded = _excluded_types(ctx.args)
    if excluded & {"ai", "aibom", "ai-bom"}:
        return []
    return [item for item in AI_PROJECT_TYPES if item not in excluded]


def _ai_pass_options(ctx, scan, ai_file: str, types: List[str]) -> Dict[str, Any]:
    """The options of the AI pass's cdxgen run: its own small set, never
    the scan's. The pass asks for the AI types into one document, so none
    of the scan's profile, deep, evidence, crypto, technique or lifecycle
    options belong in it; what it keeps is what must hold for every cdxgen
    run (offline and secure-mode settings, the user's tool configuration,
    the doctor's report, the paths left out of the walk) and the
    ``--fail-on-error`` flag."""
    options = ctx.depscan_options
    kept = {
        key: options[key]
        for key in (
            "offline",
            "vdb_offline",
            "scan_profile",
            "url",
            "fail_on_error",
            "reports_dir",
            "internal_packages",
        )
        if options.get(key) is not None
    }
    # The user's tool environment applies to every cdxgen run; the tool
    # arguments are the main scan's own (a --deep or a technique among them
    # would undo the small option set), so only the environment is kept.
    tools = options.get("tools")
    if isinstance(tools, dict):
        kept["tools"] = {
            name: {"env": config["env"]}
            for name, config in tools.items()
            if isinstance(config, dict) and config.get("env")
        }
    # The paths the scan leaves out stay out of the pass: the fixture
    # projects the discovery set aside, and the user's --exclude patterns.
    excludes = list(getattr(scan, "cdxgen_excludes", None) or [])
    excludes += [
        pattern
        for pattern in ExclusionSet.from_options(options).patterns
        if pattern not in excludes
    ]
    return {
        **kept,
        "project_type": list(types),
        "bom_file": ai_file,
        "lifecycle_analysis_mode": False,
        "lifecycles": [],
        "reachability_analyzer": "off",
        "skip_blint_review": True,
        "project_token": None,
        "cdxgen_excludes": excludes,
        "doctor_report": ctx.doctor_report,
    }


def _record_ai_not_assessed(ctx, scan, reason: str, markers: List[str]) -> None:
    scan.ai_not_assessed = reason
    ctx.ai_not_assessed = reason
    scan.ai_bom_file = None
    ctx.ai_bom_file = None
    scan.ai_markers = list(markers)
    ctx.ai_markers = list(markers)
    LOG.warning("No AI inventory pass: %s.", reason)


def _run_ai_pass(ctx, scan) -> None:
    """Run the separate AI inventory pass when the ``ai`` check is selected
    and the tree has markers.

    One pass per scan, from the scan root, asking cdxgen for the ai, mcp and
    ai-skill types into ``sbom-ai.cdx.json`` with a small option set of its
    own (:func:`_ai_pass_options`). The document is evidence and audit
    input, never loaded as packages. A failed pass is recorded on the scan
    as not assessed with its reason and the scan goes on, unless
    ``--fail-on-error`` is set, which stops the scan the way a failed
    producer does. ``--exclude-type`` removes the types it names, and the
    whole pass when it names ``ai`` or all three.

    A later type of the same scan shares the outcome of the first: its scan
    records the document and the reason, and ``ai_bom_shared`` marks it as
    not the one that audits and reads the document.
    """
    scan.ai_bom_file = None
    scan.ai_bom_shared = False
    scan.ai_markers = []
    scan.ai_not_assessed = None
    if not ctx.depscan_options.get("ai"):
        return
    if getattr(ctx, "ai_pass_attempted", False):
        # An earlier type of this scan already ran the pass (or tried):
        # share its outcome instead of running cdxgen once per type.
        scan.ai_bom_file = getattr(ctx, "ai_bom_file", None)
        scan.ai_bom_shared = scan.ai_bom_file is not None
        scan.ai_markers = list(getattr(ctx, "ai_markers", []) or [])
        scan.ai_not_assessed = getattr(ctx, "ai_not_assessed", None)
        return
    markers = _ai_markers(ctx, scan)
    scan.ai_markers = list(markers)
    if not markers:
        # Nothing says the tree holds AI components yet; a later type's
        # BOM may still name an AI SDK.
        return
    ctx.ai_pass_attempted = True
    types = _ai_pass_types(ctx)
    if not types:
        reason = "the AI inventory pass was turned off by --exclude-type"
        scan.ai_not_assessed = reason
        ctx.ai_not_assessed = reason
        ctx.ai_bom_file = None
        ctx.ai_markers = list(markers)
        LOG.info("No AI inventory pass: %s.", reason)
        return
    ai_file = os.path.join(str(ctx.reports_dir), AI_BOM_FILENAME)
    LOG.info("AI inventory pass (markers: %s).", ", ".join(markers[:5]))
    try:
        from depscan.lib.bom import create_bom

        result = create_bom(ai_file, str(ctx.src_dir), _ai_pass_options(ctx, scan, ai_file, types))
    except ScanFailureError as exc:
        # Only raised when --fail-on-error is set.
        LOG.error("%s --fail-on-error is set; aborting the scan.", exc)
        raise ScanStageError(f"{exc} --fail-on-error is set; aborting the scan.") from exc
    except Exception as exc:  # noqa: BLE001 - a failed pass never stops the scan
        _fail_ai_pass(
            ctx,
            scan,
            f"the AI inventory pass could not run: {type(exc).__name__}: {exc}",
            markers,
        )
        return
    if result is not None and result.success and os.path.isfile(ai_file):
        scan.ai_bom_file = ai_file
        ctx.ai_bom_file = ai_file
        # The inventory's model purls have no advisory source: say so in
        # the database coverage record a scan without AI markers never
        # gains, instead of letting them read as matched and clean.
        coverage = getattr(ctx, "database_coverage", None)
        if coverage is not None:
            document = _bom_document(scan, ai_file)
            if isinstance(document, dict):
                coverage.note_no_advisory_source_components(document.get("components") or [])
        scan.ai_markers = list(markers)
        ctx.ai_markers = list(markers)
        return
    reason = getattr(result, "failure_reason", None) or (
        "cdxgen wrote no AI inventory BOM (sbom-ai.cdx.json)"
    )
    _fail_ai_pass(ctx, scan, reason, markers)


def _fail_ai_pass(ctx, scan, reason: str, markers: List[str]) -> None:
    """Record a failed AI pass as not assessed, or stop the scan when
    ``--fail-on-error`` is set, as for any other producer failure."""
    _record_ai_not_assessed(ctx, scan, reason, markers)
    if ctx.args.fail_on_error:
        LOG.error("--fail-on-error is set; aborting the scan because the AI inventory failed.")
        raise ScanStageError(
            f"The AI inventory pass failed ({reason}) and --fail-on-error is set."
        )


def _produce_boms(ctx, scan):
    """Generate or collect the BOM documents for this project type.

    :return: True when the type has documents or packages to scan; False when
        the loop should move on to the next type.
    """
    args = ctx.args
    # If the user opts out of lifecycle analysis, we need to maintain multiple SBOMs based on the project type.
    # This is where we *ask* for a BOM to be written. It is an input to the
    # generator, never evidence that a document exists, so nothing below
    # reads it - `bom_files` holds what was actually produced.
    scan.target_bom_file = os.path.join(ctx.reports_dir, f"sbom-{scan.project_type}.cdx.json")
    # Every BOM document available for this project type. An empty list is
    # a normal state (purl scans), not a failure.
    scan.bom_files = []
    scan.generated_bom_files = []
    scan.ai_bom_file = None
    scan.ai_markers = []
    scan.ai_not_assessed = None
    # The document a producer explicitly nominates as the project's BOM.
    # Lifecycle runs nominate nothing: no one of their per-stage documents
    # represents the project.
    scan.nominated_bom_file = None
    # Only the source-scan branch below fills this in; the failure path
    # after the chain reads it through getattr, which tolerates None.
    bom_result = None
    # Are we scanning a single purl
    if args.search_purl:
        creation_status = True
    # Are we scanning a bom file
    ###################
    # Note to students and researchers benchmarking depscan:
    #   we’ve seen attempts to run depscan using SBOMs generated by tools like Syft, Trivy, etc.
    # It’s important to understand that not all SBOMs contain the same level of detail.
    # Component PURLs can differ slightly, especially in qualifiers.
    #
    # For container SBOMs, qualifiers like distro_name and distro_version are critical for accurate results.
    # Tools like Syft and Trivy often include internal metadata—such as vendor IDs or fabricated CPE strings—to brute-force vulnerability matches.
    # Because of these inconsistencies, it’s not possible to achieve identical results with depscan when using a non-cdxgen or non-blint SBOM.
    # If in doubt, speak to us before benchmarking depscan. Don’t run depscan with default settings and expect magic.
    # SCA and xBOM are complex domains that require understanding, configuration, and continuous learning.
    ###################
    elif args.bom:
        # Existence was validated up front by validate_scan_inputs.
        scan.bom_files = [args.bom]
        scan.nominated_bom_file = args.bom
        creation_status = True
    # Are we scanning a bom directory
    elif ctx.bom_dir_mode:
        creation_status = True
        # No tool runs for a BOM directory: every adapter looks for its known
        # raw report names in the directory before giving up as not assessed.
        # The projects a per-project scan recorded there spell their
        # documents' paths from the scanned tree, as that scan did.
        scan.root_results = _projects_from_scan_dir(ctx, scan, scan.bom_dir or ctx.reports_dir)
        scan.adapter_results = discover_reachability_reports(
            scan.bom_dir or ctx.reports_dir,
            [scan.project_type],
            {**ctx.depscan_options, "doctor_report": ctx.doctor_report},
            bom_files=get_all_bom_files(scan.bom_dir) if scan.bom_dir else [],
            source_root=ctx.source_root,
            projects=scan.root_results,
            scan_root=_tree_root(ctx),
        )
    else:
        # A type with several projects below the scan root runs cdxgen once
        # per project, from that project's directory, so every root's BOM
        # carries the evidence for exactly that root's components. A type
        # with a single project (or one the per-project rule does not
        # apply to) keeps the single invocation from the scan root.
        roots = getattr(scan, "project_roots", None) or []
        if (
            not roots
            and getattr(ctx, "workspace", None) is not None
            and _is_source_scan(args)
            and scan.project_type not in _TREELESS_TYPES
        ):
            # A workspace holds no scanned project of this type: every
            # project the discovery found is a fixture, or every unit is
            # excluded. Running one invocation from the workspace root
            # would aggregate every unit into one BOM and read the
            # repositories' fixtures, so the type is skipped instead and
            # its fixtures stay listed in the projects file with the
            # fixture scope.
            scan.fixture_roots = getattr(scan, "fixture_roots", None) or []
            scan.inventory_error = (
                f"the workspace holds no {scan.project_type} project outside the "
                "fixture paths; the fixtures are listed in depscan-projects.json "
                "and were not scanned (pass --include-fixtures to scan them)"
                if scan.fixture_roots
                else f"the workspace holds no {scan.project_type} project to scan"
            )
            LOG.info("No BOM for project type '%s': %s", scan.project_type, scan.inventory_error)
            return False
        if roots:
            # The per-project run is the invocation matrix's shape: one
            # research-profile cdxgen run per root, no per-root lifecycle
            # stages. The per-root documents are the type's analysis input;
            # the lifecycle BOMs a single-project scan writes would
            # aggregate the whole tree again and the evidence work the
            # per-project split does would be lost.
            per_root_options = {
                **ctx.depscan_options,
                "project_type": [scan.project_type],
                "bom_file": scan.target_bom_file,
                "lifecycle_analysis_mode": False,
                "lifecycles": [],
                # The reachability runners consult the doctor's capability
                # table through this report instead of probing the tools
                # a second time.
                "doctor_report": ctx.doctor_report,
            }
            workspace = getattr(ctx, "workspace", None)
            if workspace is not None:
                per_root_options["unit_paths"] = {
                    repository.name: repository.path for repository in workspace.repositories
                }
            per_root_options.pop("prebuild_bom_file", None)
            per_root_options.pop("build_bom_file", None)
            per_root_options.pop("postbuild_bom_file", None)
            per_root_options.pop("container_bom_file", None)
            per_root_options.pop("operations_bom_file", None)
            bom_result = create_boms_per_root(
                ctx.src_dir, roots, ctx.reports_dir, per_root_options
            )
            scan.root_results = list(bom_result.root_results)
            trees = getattr(scan, "inventory_trees", None)
            if bom_result.success and trees:
                scan.inventory_boms, gaps = create_tree_inventory_boms(
                    trees, ctx.reports_dir, per_root_options
                )
                # Last, so that a package a project lists is loaded from
                # that project's document.
                bom_result = dataclasses.replace(
                    bom_result,
                    bom_files=[*bom_result.bom_files, *scan.inventory_boms.values()],
                    not_assessed=[*bom_result.not_assessed, *gaps],
                )
            _record_projects(ctx, scan)
            _mark_root_usage_gaps(ctx, scan)
        else:
            # Create a bom for each project type. The generator reports back the
            # documents it wrote, which is not necessarily the path we asked for:
            # lifecycle analysis writes per-stage documents instead.
            bom_result = _generate_boms(ctx, scan)
        creation_status = bom_result.success
        scan.bom_files = list(bom_result.bom_files)
        scan.generated_bom_files = list(bom_result.bom_files)
        scan.nominated_bom_file = bom_result.primary
        scan.not_assessed = list(getattr(bom_result, "not_assessed", None) or [])
        scan.inventory_failure = getattr(bom_result, "inventory_failure", None)
        scan.introspection_gate_missed = list(
            getattr(bom_result, "introspection_gate_missed", None) or []
        )
        scan.adapter_results = dict(getattr(bom_result, "adapter_results", None) or {})
        review_failures = list(getattr(bom_result, "review_not_assessed", None) or [])
        if review_failures:
            # The review ran during the BOM step and failed; its entry is
            # recorded now, so a type whose inventory fails still has it.
            record_blint_failure(ctx, scan, review_failures)
    if not creation_status:
        # The generator's own reason, when it gave one, says more than the
        # generic line: a cdxgen failure names its exit status and the
        # CDXGEN_TIMEOUT_MS budget that was in effect. This is the one error
        # line for the failed BOM; the generator does not log the reason too.
        failure_reason = getattr(bom_result, "failure_reason", None)
        scan.inventory_error = (
            failure_reason
            or f"the BOM for the {scan.project_type} type was not created; the type's "
            "packages were not scanned"
        )
        scan.inventory_failure = scan.inventory_error
        LOG.error(
            "No BOM for project type '%s': %s%s",
            scan.project_type,
            scan.inventory_error,
            "" if failure_reason else ". Rerun with --debug to see why.",
        )
        if ctx.args.fail_on_error:
            LOG.error("--fail-on-error is set; aborting the scan because BOM generation failed.")
            raise ScanStageError(
                "The BOM file was not created successfully and --fail-on-error is set."
            )
        return False
    # A BOM directory supersedes whatever a single run produced: it is the
    # aggregate view, and in lifecycle mode it is where the per-stage
    # documents were written.
    if scan.bom_dir and scan.lifecycle_mode and not ctx.bom_dir_mode:
        # Lifecycle mode repurposed the reports directory as the BOM
        # directory. Every other type's documents share it (the per-project
        # BOMs under boms/ included), and reading them here would assess
        # those packages a second time under this type and read their
        # evidence without the project roots that spell its paths. The
        # type's own per-stage documents are the ones its generator wrote.
        scan.bom_files = sorted(
            {os.path.realpath(path) for path in scan.generated_bom_files if os.path.isfile(path)}
        )
        if args.bom and os.path.realpath(args.bom) not in map(os.path.realpath, scan.bom_files):
            scan.bom_files.insert(0, args.bom)
    elif scan.bom_dir:
        scan.bom_files = get_all_bom_files(scan.bom_dir)
        # Lifecycle mode points bom_dir at the reports directory, which need
        # not hold the BOM the user passed with --bom.
        if args.bom and os.path.realpath(args.bom) not in scan.bom_files:
            scan.bom_files.insert(0, args.bom)
    # The BOM document for this scan: whichever a producer nominated, or -
    # when only one document is available at all - that one, since a lone
    # document is the project's BOM however it got here. None only when
    # several documents exist and none of them is nominated, as with a
    # lifecycle run's per-stage documents.
    scan.bom_file = scan.nominated_bom_file or (
        scan.bom_files[0] if len(scan.bom_files) == 1 else None
    )
    # The report template receives the BOM of the last type that got this
    # far, even when that type is skipped later for having no packages.
    ctx.bom_file = scan.bom_file
    if _is_source_scan(args):
        # The separate AI inventory pass, when the ai check is selected and
        # the tree carries markers (see _run_ai_pass). A BOM, BOM-directory
        # or purl scan has no tree to walk, so it never runs one; a scan
        # without the ai check is unchanged whatever its tree holds.
        _run_ai_pass(ctx, scan)
    return True


def _component_key(component) -> Optional[str]:
    """The key the package loader tells components apart by: the
    ``bom-ref``, else the purl."""
    key = component.get("bom-ref") or component.get("purl")
    return key if isinstance(key, str) and key else None


def _document_component_keys(document) -> Tuple[Set[str], Set[str]]:
    """The keys and the comparable purls of the components of one BOM
    document the loaders keep.

    A document the cdxgen adapter did not assess still names the packages
    it would have contributed, and the loaded packages it names are the
    ones its refusal owes a reason to; the walk is the loader's own filter,
    so the named set is exactly what a load of the document would keep. A
    document that is not a JSON object names nothing."""
    from analysis_lib.purls import comparable_purl
    from analysis_lib.packages import bom_components

    keys = set()
    purls = set()
    for component in bom_components(document):
        key = _component_key(component)
        if key:
            keys.add(key)
        purl = component.get("purl")
        if isinstance(purl, str) and purl:
            purls.add(comparable_purl(purl))
    return keys, purls


def _load_packages(ctx, scan):
    """Load the package list for this type from its BOM documents.

    :return: True when the type has packages to scan; False when the loop
        should move on to the next type.
    """
    scan.pkg_list = list(ctx.purl_pkg_list)
    # We have a BOM directory. Let’s aggregate all packages from every file within it.
    if scan.bom_dir:
        LOG.debug(
            "Collecting components from all the BOM files at %s",
            scan.bom_dir,
        )
        scan.pkg_list = get_all_pkg_list(scan.bom_dir)
        if ctx.args.bom and os.path.realpath(ctx.args.bom) not in get_all_bom_files(scan.bom_dir):
            seen = {_component_key(pkg) for pkg in scan.pkg_list}
            user_pkgs, _ = get_pkg_list(ctx.args.bom)
            appended = [pkg for pkg in user_pkgs if _component_key(pkg) not in seen]
            scan.pkg_list += appended
    # We are working with a single BOM file and will collect all packages from it accordingly.
    elif scan.bom_file:
        LOG.debug("Scanning using the bom file %s", scan.bom_file)
        scan.pkg_list, _ = get_pkg_list(scan.bom_file)
    elif scan.bom_files:
        # A per-project run wrote one BOM per project root and nominates
        # none: the scan loads every root's packages, in root order, with a
        # component the roots share kept once (the first root that lists it).
        # A package two projects declare is loaded once; it is required
        # when any project requires it, so a dev-only use in one project
        # never hides a runtime use in another.
        loaded: Dict[str, Dict] = {}
        for bom_file in scan.bom_files:
            root_pkgs, _ = get_pkg_list(bom_file)
            for pkg in root_pkgs:
                key = _component_key(pkg)
                if key and key in loaded:
                    kept = loaded[key]
                    if kept.get("scope") in ("optional", "excluded") and pkg.get("scope") in (
                        None,
                        "",
                        "required",
                    ):
                        kept["scope"] = pkg.get("scope") or "required"
                    continue
                if key:
                    loaded[key] = pkg
                scan.pkg_list.append(pkg)
        LOG.debug(
            "Collected %d packages from %d project BOMs", len(scan.pkg_list), len(scan.bom_files)
        )
    # An empty package list is reported whatever its source. Matching zero
    # packages would check nothing at all.
    if not scan.pkg_list:
        if ctx.args.fail_on_error:
            LOG.error(
                "No packages were found in the project and --fail-on-error is set; "
                "aborting the scan instead of skipping project type '%s'.",
                scan.project_type,
            )
            raise ScanStageError(
                f"No packages were found for project type '{scan.project_type}' "
                "and --fail-on-error is set."
            )
        LOG.warning(
            "No packages were found for project type '%s'%s. Generate the BOM separately "
            "and pass it as the target, or try `--bom-engine CdxgenImageBasedGenerator`.",
            scan.project_type,
            f": {scan.inventory_failure}" if scan.inventory_failure else "",
        )
        for name in _component_roles(ctx, scan).projects:
            LOG.info(
                "The scanned project %s is not matched against advisories: "
                "the BOM lists no components.",
                clean_line(name),
            )
        return False
    # Depending on the SBOM tool used, there may be details about component usage and scopes. Let’s analyze and interpret that information.
    scan.scoped_pkgs = get_pkgs_by_scope(scan.pkg_list)
    scan.component_roles = _component_roles(ctx, scan)
    return True


def _component_roles(ctx, scan) -> ComponentRoles:
    """The scanned project and the bundled components of the BOM documents
    :func:`_load_packages` read.

    An npm project marked ``private`` cannot be published, so a package of
    its name is somebody else's and the project is not matched. Only a scan
    of a folder can tell; a BOM does not carry the mark."""
    if scan.bom_dir:
        documents = list(get_all_bom_files(scan.bom_dir))
        if ctx.args.bom and os.path.realpath(ctx.args.bom) not in documents:
            documents.append(ctx.args.bom)
    else:
        documents = [scan.bom_file] if scan.bom_file else list(scan.bom_files or [])
    roles = read_component_roles(documents)
    for name, reason in roles.left_out.items():
        LOG.info(
            "The scanned project %s is not matched against advisories: %s.",
            clean_line(name),
            clean_line(reason),
        )
    if not roles.projects:
        return roles
    folders = [ctx.src_dir, *(root.root for root in getattr(scan, "project_roots", None) or [])]
    private = {name for folder in folders if (name := _private_npm_name(folder))}
    for key in list(roles.projects):
        if (
            key.startswith("pkg:npm/")
            and decision_lib._split_purl(key)[0].removeprefix("pkg:npm/") in private
        ):
            LOG.info("%s is a private project, so it is not matched against advisories.", key)
            del roles.projects[key]
    return roles


def _private_npm_name(folder: Optional[str]) -> str:
    """The name in the folder's ``package.json`` when that marks the project
    as private, or an empty string."""
    text = _read_report_text(os.path.join(folder, "package.json")) if folder else None
    try:
        manifest = json.loads(text) if text else None
    except (ValueError, RecursionError):
        return ""
    if not isinstance(manifest, dict) or manifest.get("private") is not True:
        return ""
    return str(manifest.get("name") or "")


def _unlisted_projects(scan) -> List[Dict]:
    """The scanned projects that are not components of the scan as well."""
    from analysis_lib.purls import comparable_purl

    roles = getattr(scan, "component_roles", None)
    if roles is None:
        return []
    listed = {
        comparable_purl(pkg["purl"])
        for pkg in scan.pkg_list or []
        if isinstance(pkg.get("purl"), str)
    }
    return [root for key, root in roles.projects.items() if key not in listed]


def stage_inventory(ctx, scan):
    """Produce the BOM documents and package list for one project type.

    :return: True when the type has something to scan; False when the loop
        should move on to the next type.
    """
    # The per-project decision comes before the lifecycle paths: a
    # multi-project type runs the matrix's one-research-run-per-project
    # shape, whose per-root documents are the type's analysis input, and a
    # lifecycle scan's directory-wide BOM set would aggregate the tree
    # again and lose that.
    scan.project_roots = _per_project_roots(ctx, scan)
    if scan.project_roots:
        scan.lifecycle_mode = False
        scan.bom_dir = None
    _prepare_lifecycle_paths(ctx, scan)
    loaded = False
    try:
        if not _produce_boms(ctx, scan):
            return False
        loaded = _load_packages(ctx, scan)
        if loaded:
            _mark_classmap_gaps(ctx, scan)
        return loaded
    finally:
        ctx.build_state_candidates.extend(getattr(scan, "build_state_candidates", None) or [])
        for root_result in getattr(scan, "root_results", None) or []:
            ctx.build_state_candidates.extend(root_result.build_state_candidates)
        _collect_inventory_evidence(ctx, scan, write_store=not loaded)


def _collect_inventory_evidence(ctx, scan, write_store: bool) -> None:
    """Run the evidence producers' adapters over what the inventory stage
    produced, right after it ran.

    cdxgen's BOMs, blint's review reports and the trace BOMs are read here
    rather than in the enrichment stage, so a type that never reaches
    enrichment (a blint-written BOM listing no components, a failed BOM
    generation) still has its review findings and records. ``write_store``
    writes the evidence store at once for such a type; otherwise the
    enrichment stage writes it with the reachability records and releases
    the parsed BOM documents once atom's adapter has read its version from
    them. A failure here is logged and never replaces the error that
    stopped the stage.
    """
    try:
        _collect_evidence_records(ctx, scan)
        if write_store and any(
            scan.adapter_results.get(name) is not None and scan.adapter_results[name].records
            for name in analyzers_lib.default().evidence_names()
        ):
            _write_evidence_store(
                ctx,
                os.path.join(ctx.reports_dir, scan_directory.EVIDENCE_DB_FILE),
                scan.adapter_results,
            )
    except Exception as e:  # noqa: BLE001 - the stage's own outcome wins
        LOG.warning(
            "The evidence of project type '%s' could not be collected: %s", scan.project_type, e
        )
    if write_store:
        # No enrichment stage follows to read the parsed documents.
        scan.bom_documents = {}


def _unit_package_keys(scan) -> Dict[str, Set[str]]:
    """The license lookup keys of the packages each workspace unit's BOMs
    name, keyed by unit; empty for a scan with no unit."""
    from depscan.lib.license import license_lookup_key

    units: Dict[str, Set[str]] = {}
    documents = [
        (root_result.unit, root_result.bom_files)
        for root_result in getattr(scan, "root_results", None) or []
    ]
    documents += [
        (unit, [path]) for unit, path in (getattr(scan, "inventory_boms", None) or {}).items()
    ]
    for unit, bom_files in documents:
        if not unit:
            continue
        keys = units.setdefault(unit, set())
        for bom_file in bom_files:
            packages, _ = get_pkg_list(bom_file)
            for package in packages:
                key = license_lookup_key(package)
                if key:
                    keys.add(key)
    return units


def stage_analysis_licenses(ctx, scan) -> bool:
    """Look up license risks, before any security-related analysis.

    Returns False when license analysis was not requested, so the scan's
    manifest can record the stage as skipped rather than silent. When it
    ran, the report file is written whatever the lookup matched (see
    :func:`licenses_risk_table`), and the packages whose BOM entries stated
    no license are counted in a caveat on the license analyzer entry, so
    the manifest can say they were never assessed rather than clean. A
    license check that offline mode could not fetch data for records the
    entry as not assessed.
    """
    args = ctx.args
    # Is the user interested in seeing license risks? Handle that first before any security-related analysis.
    if os.getenv("FETCH_LICENSE", "") not in (True, "1", "true") and "license" not in args.profile:
        if getattr(ctx, "license_not_fetched_offline", False):
            # The license check was requested, but offline mode left
            # FETCH_LICENSE unset: cdxgen's license fetch reads remote
            # registries. The stage was not skipped as unrequested; it
            # could not run, and the reason is an error line, so the
            # condition is impossible to miss in a CI log.
            reason = (
                "needs network access; --offline was set, so cdxgen fetched "
                "no license data and no package's license was assessed"
            )
            LOG.error("%s", reason)
            record_licenses_analyzers(ctx, scan, ran=False, reason=reason)
        return False
    licenses_results = bulk_lookup(
        build_license_data(license_data_dir, spdx_license_list),
        pkg_list=scan.pkg_list,
    )
    without, total = packages_without_license_data(scan.pkg_list, licenses_results)
    gap = (
        f"{without} of {total} packages carry no license data at all; "
        "their licenses were not assessed"
        if without
        else None
    )
    from depscan.lib.bom import analysis_producer_dir

    units = _unit_package_keys(scan)
    if units:
        # A workspace writes one report per unit, so each report names the
        # repository whose packages it lists; the console table covers the
        # type as a whole.
        for unit, keys in sorted(units.items()):
            licenses_risk_table(
                scan.project_type,
                {key: value for key, value in licenses_results.items() if key in keys},
                os.path.join(
                    analysis_producer_dir(
                        str(ctx.reports_dir), "license", scan.project_type, None, unit
                    ),
                    f"license-{scan.project_type}.json",
                ),
            )
        ltable = licenses_risk_table(scan.project_type, licenses_results)
    else:
        license_report_file = os.path.join(
            analysis_producer_dir(str(ctx.reports_dir), "license", scan.project_type),
            f"license-{scan.project_type}.json",
        )
        ltable = licenses_risk_table(scan.project_type, licenses_results, license_report_file)
    if ltable and not args.no_vuln_table:
        console.print(ltable)
    record_licenses_analyzers(ctx, scan, ran=True, gap=gap)
    return True


def _cdx_audit_packs() -> Mapping[str, Tuple[str, ...]]:
    """The cdx-audit analyzer's audit packs, from its registry entry."""
    spec = analyzers_lib.default().by_name("cdx-audit")
    return spec.run.audit_packs if spec else {}


#: The audit pack table, per target kind and per engine, from the
#: registry. Source and BOM scans audit the package-level packs that
#: replace the retired registry audit; container scans add the image
#: hardening packs to them; a BOM that carries Cargo crates adds the crate
#: pack; the crypto check adds the cbom packs to every target kind; and a
#: source tree of an engine's language adds that engine's security pack
#: when the engines run. The host rows land with the host target and are
#: not in 7.0.0.
_AUDIT_PACKS = _cdx_audit_packs()

#: The project types that name a container image or root filesystem: the
#: aliases cdxgen accepts for its ``oci`` type (``lib/core/env.js``
#: ``PROJECT_TYPE_ALIASES``) and the type dep-scan's container target runs
#: as (``docker``).
CONTAINER_PROJECT_TYPES = frozenset(
    ("docker", "image", "oci", "container", "podman", "rootfs", "oci-dir")
)

#: The purl types the predictive audit selects targets from. A BOM with none
#: of them gives the predictive audit nothing to do, so it is not run.
PREDICTIVE_PURL_TYPES = ("npm", "pypi", "cargo")

#: The predictive audit runs under the research profile only, and only when
#: ``--checks`` names supply-chain, since the profile's own checks leave the
#: audit out. It covers the required dependencies, bounded by a target cap
#: and a time budget so a scan stays finite. It runs once per type, over all
#: of the type's BOMs together, so both bounds hold for the type in total.
PREDICTIVE_PROFILES = ("research",)
PREDICTIVE_MAX_TARGETS = 25
PREDICTIVE_TIME_BUDGET_MINUTES = 30

#: The prefix of every file the supply-chain stage writes: its reports and
#: the input document of a purl scan. Nothing that reads BOMs from a
#: directory picks these up (see ``analysis_lib.get_all_bom_files``).
AUDIT_OUTPUT_PREFIX = "cdx-audit-"


@dataclass
class _AuditBom:
    """One BOM the supply-chain stage audits, with what it holds."""

    path: str
    container: bool = False
    #: Whether this is the separate AI inventory BOM, whose services and
    #: components the AI and MCP packs read.
    ai: bool = False
    purl_types: Set[str] = field(default_factory=set)
    #: The engines whose evidence the BOM carries, by name: a component
    #: property prefixed with the engine's own namespace means the engine
    #: ran for this scan and wrote its answer into the BOM.
    engine_evidence: Set[str] = field(default_factory=set)
    #: Whether a component carries an internal package mark.
    internal_marks: bool = False


#: The property namespaces that name the engine that wrote them.
_ENGINE_PROPERTY_PREFIXES = (
    ("cdx:golem:", "golem"),
    ("cdx:rusi:", "rusi"),
    ("cdx:kosi:", "kosi"),
)


def _read_audit_bom(scan, path: str) -> _AuditBom:
    """What one BOM holds that decides how it is audited: whether its root
    component is a container, the purl types of its components, and the
    engines whose evidence properties it carries."""
    document = _bom_document(scan, path)
    info = _AuditBom(path=path)
    if not isinstance(document, dict):
        return info
    metadata = document.get("metadata")
    root = metadata.get("component") if isinstance(metadata, dict) else None
    if isinstance(root, dict) and root.get("type") == "container":
        info.container = True
    ai_file = getattr(scan, "ai_bom_file", None)
    if os.path.basename(str(path)) == AI_BOM_FILENAME or (
        ai_file and os.path.realpath(str(path)) == os.path.realpath(str(ai_file))
    ):
        info.ai = True
    from analysis_lib.packages import bom_components

    for component in bom_components(document):
        purl = component.get("purl")
        if isinstance(purl, str) and purl.startswith("pkg:") and "/" in purl:
            info.purl_types.add(purl[4:].split("/", 1)[0].lower())
        for prop in component.get("properties") or []:
            name = str(prop.get("name") or "") if isinstance(prop, dict) else ""
            if name in (INTERNAL_PROPERTY, "cdx:pkg:lookalikeOfInternal"):
                info.internal_marks = True
            for prefix, engine in _ENGINE_PROPERTY_PREFIXES:
                if name.startswith(prefix):
                    info.engine_evidence.add(engine)
    return info


def _engine_security_pack_keys(ctx, scan, bom: _AuditBom) -> tuple:
    """The source-tree security packs of the engines that ran for this
    scan.

    The golem, kosi and rusi security packs run when their engines ran:
    their rules read the evidence properties the engine wrote into the
    BOM, so the BOM carrying an engine's properties is what says the pack
    has something to read. An engine that ran but wrote no properties, or
    one that never ran, yields no findings from its pack either way; a
    pack the installed cdx-audit lacks is reported as dropped, the way
    every audit pack is."""
    return tuple(
        f"source-{engine}"
        for engine in ("golem", "rusi", "kosi")
        if engine in bom.engine_evidence and f"source-{engine}" in _AUDIT_PACKS
    )


def _audit_categories(ctx, scan, bom: _AuditBom) -> tuple:
    """The audit categories for one BOM of this type scan, from the
    registry's pack table.

    A container scan (any alias of the container type, or a BOM whose root
    component is a container) audits the source packs plus the image packs.
    A BOM that carries Cargo crates also gets the cargo-security pack,
    which holds the crate rules (vendored native libraries, alternate
    registries, proc-macro crates) the package-integrity pack lacks. The
    crypto check adds the cbom packs to every target kind whatever the
    supply-chain check's own pack list: its findings are the crypto misuse
    and certificate findings, and one audit run carries them, so the
    container scans that already had the pack see it once. A source tree of
    an engine's language gets that engine's security pack when the engines
    run. The AI inventory BOM gets the AI and MCP packs and nothing else;
    a BOM with no AI content runs none of them. The commit-history packs of
    the ai check run once per scan. An empty tuple means no category applies
    to the BOM, and the audit does not run it."""
    types = {str(ptype).lower() for ptype in [*ctx.project_types, scan.project_type]}
    crypto_on = bool(ctx.depscan_options.get("include_crypto"))
    supply_chain = ctx.perform_risk_audit
    ai_on = bool(ctx.depscan_options.get("ai"))
    categories: List[str] = []
    if bom.ai:
        # The AI inventory BOM holds services and AI components, not the
        # scan's packages: it gets the AI and MCP packs and nothing the
        # supply-chain, crypto or engine checks add for a package BOM.
        categories += list(_AUDIT_PACKS.get("ai", ()))
    else:
        if supply_chain:
            categories += list(_AUDIT_PACKS.get("source", ()))
            if bom.container or types & CONTAINER_PROJECT_TYPES:
                categories += [
                    pack for pack in _AUDIT_PACKS.get("container", ()) if pack not in categories
                ]
            if "cargo" in bom.purl_types:
                categories += [
                    pack for pack in _AUDIT_PACKS.get("cargo", ()) if pack not in categories
                ]
        if crypto_on:
            categories += [
                pack for pack in _AUDIT_PACKS.get("crypto", ()) if pack not in categories
            ]
        if supply_chain:
            for key in _engine_security_pack_keys(ctx, scan, bom):
                categories += [
                    pack for pack in _AUDIT_PACKS.get(key, ()) if pack not in categories
                ]
    settings = _internal_settings_of(ctx)
    if supply_chain and (bom.internal_marks or (settings is not None and settings.active)):
        categories += list(_AUDIT_PACKS.get("internal", ()))
    if ai_on and _carries_history_packs(ctx, bom):
        categories += [
            pack for pack in _AUDIT_PACKS.get("ai-history", ()) if pack not in categories
        ]
    return tuple(categories)


def _carries_history_packs(ctx, bom: _AuditBom) -> bool:
    """Whether this BOM's audit run carries the commit-history packs
    (ai-oversight, ai-provenance). They read the tree's git history, not a
    BOM, so one run per scan covers them: the AI inventory BOM's when the
    pass wrote one, else the first BOM audited. ``ai_history_run`` is set
    once a run that carried them finished."""
    if getattr(ctx, "ai_history_run", False):
        return False
    if not os.path.exists(os.path.join(str(ctx.src_dir), ".git")):
        return False
    if getattr(ctx, "ai_bom_file", None):
        return bom.ai
    return True


def _purl_bom_file(ctx, scan) -> Optional[str]:
    """A minimal CycloneDX document holding the scan's packages, for a purl
    scan that generated no BOM. cdx-audit reads a BOM, not a package list;
    the document names each package's purl as a component so the audit has
    something to read. Its name carries the stage's output prefix, so no
    BOM directory scan of the reports directory reads it back as input.
    Returns None when the scan holds no packages."""
    packages = scan.pkg_list or ctx.purl_pkg_list
    if not packages:
        return None
    components = []
    for pkg in packages:
        purl = pkg.get("purl") if isinstance(pkg, dict) else None
        if not purl:
            continue
        components.append(
            {
                "type": "library",
                "bom-ref": purl,
                "name": pkg.get("name", purl),
                "version": pkg.get("version", ""),
                "purl": purl,
            }
        )
    if not components:
        return None
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": DEFAULT_SPEC_VERSION,
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "purl-scan"}},
        "components": components,
    }
    path = os.path.join(ctx.reports_dir, f"{AUDIT_OUTPUT_PREFIX}input-{scan.project_type}.json")
    file_write(path, json.dumps(bom, indent=2))
    return path


def _is_audit_output(path: str) -> bool:
    """Whether ``path`` is a file the supply-chain stage itself wrote."""
    return os.path.basename(str(path)).startswith(AUDIT_OUTPUT_PREFIX)


def _audit_bom_files(ctx, scan) -> List[str]:
    """The BOMs cdx-audit audits for this type scan.

    A purl scan audits the minimal document built from its packages. A
    document a producer nominated (``--bom``, or the BOM a source scan
    generated) is audited alone. A BOM directory scan audits every BOM in
    the directory. A lifecycle run audits the per-stage documents this type
    produced, never another type's documents that share the reports
    directory. The stage's own outputs, and JSON files that are no CycloneDX
    BOM, are never input."""
    if getattr(ctx.args, "search_purl", None):
        purl_bom = _purl_bom_file(ctx, scan)
        return [purl_bom] if purl_bom else []
    if scan.nominated_bom_file:
        candidates = [scan.nominated_bom_file]
    elif scan.lifecycle_mode and not ctx.bom_dir_mode:
        candidates = list(scan.generated_bom_files)
    else:
        candidates = list(scan.bom_files or [])
    # The AI inventory BOM audits beside the scan's own BOMs: its packs
    # read the services and components the main BOMs do not hold.
    # A later type of the scan shares the document and leaves it to the
    # type that ran the pass, so it is audited once per scan.
    ai_file = getattr(scan, "ai_bom_file", None)
    if ai_file and not getattr(scan, "ai_bom_shared", False) and os.path.isfile(str(ai_file)):
        candidates.append(ai_file)
    selected = []
    seen = set()
    for bom_file in candidates:
        if not bom_file or _is_audit_output(bom_file) or not os.path.isfile(bom_file):
            continue
        document = _bom_document(scan, bom_file)
        if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
            # A JSON file the BOM globs match that is no CycloneDX document
            # (cdxgen's *.introspection.json beside each BOM, say) is no
            # input cdx-audit can read.
            LOG.debug("The supply-chain audit skips %s: it is no CycloneDX BOM.", bom_file)
            continue
        real = os.path.realpath(bom_file)
        if real not in seen:
            seen.add(real)
            selected.append(bom_file)
    return selected


def _safe_name(text: str) -> str:
    """``text`` with every character a file name on Windows or POSIX could
    misread replaced by ``_``."""
    return "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in text)


def _audit_report_suffixes(bom_files: List[str]) -> Dict[str, str]:
    """A unique, stable report-name suffix for each of several BOMs.

    The suffix is the BOM's path relative to the directory the BOMs share,
    without the ``.cdx.json`` or ``.json`` extension, so no report name ends
    in ``.cdx.json``, and with separators and unsafe characters made ``_``
    (``a/bom.json`` and ``a/bom.cdx.json`` both give ``a_bom``). Two BOMs that still spell the same name get a short
    hash of their relative path added, so no report overwrites another and
    a rescan of the same directory writes the same names."""
    import hashlib

    parents = [os.path.dirname(os.path.abspath(path)) for path in bom_files]
    try:
        base = os.path.commonpath(parents) if parents else ""
    except ValueError:
        # Different drives on Windows share no directory.
        base = ""
    relative = {
        path: (
            os.path.relpath(os.path.abspath(path), base) if base else os.path.basename(path)
        ).replace("\\", "/")
        for path in bom_files
    }
    stems = {}
    for path, rel in relative.items():
        # The report must not end in .cdx.json, or every *.cdx.json glob
        # (cdxgen evinse, other tools, a later scan) reads it as a BOM.
        stem = rel
        for extension in (".cdx.json", ".json"):
            if stem.lower().endswith(extension):
                stem = stem[: -len(extension)]
                break
        stems[path] = _safe_name(stem.replace("/", "_"))
    counts: Dict[str, int] = {}
    for stem in stems.values():
        counts[stem] = counts.get(stem, 0) + 1
    suffixes = {}
    for path, stem in stems.items():
        if counts[stem] > 1:
            digest = hashlib.sha256(relative[path].encode("utf-8")).hexdigest()[:8]
            stem = f"{stem}-{digest}"
        suffixes[path] = stem
    return suffixes


def _audit_report_file(
    ctx,
    scan,
    suffix: Optional[str],
    kind: str = "",
    bom_path: Optional[str] = None,
    place: Optional[Tuple[Optional[str], Optional[str]]] = None,
) -> str:
    """The report file of one run: ``cdx-audit-<type>.json`` for a type
    with one BOM, and the BOM's suffix added when the type has several.

    The report sits in ``analysis/cdx-audit/<type>/<token>/`` (one level
    deeper, ``analysis/cdx-audit/<unit>/<type>/<token>/``, in a workspace),
    where the unit and the token are those of the project whose BOM it
    audits when that BOM sits at a project's place in the layout, and
    ``root`` otherwise. ``place`` gives the ``(unit, token)`` directly, for a
    run over several BOMs of one unit."""
    from depscan.lib.bom import analysis_producer_dir

    name = f"{AUDIT_OUTPUT_PREFIX}{kind}{scan.project_type}"
    if suffix:
        name += f"-{suffix}"
    unit, token = place if place is not None else (None, None)
    if bom_path and place is None:
        found = scan_directory.layout_place(str(bom_path), str(ctx.reports_dir))
        if found is not None and found[0] == scan_directory.BOMS_DIR:
            unit, token = found[1], found[3]
    directory = analysis_producer_dir(
        str(ctx.reports_dir), "cdx-audit", scan.project_type, token, unit
    )
    return os.path.join(directory, f"{name}.json")


def _warn_audit_unavailable(ctx, reason: str) -> None:
    """One console line per scan when the audit cannot run: a warning when
    a check or profile asked for it, an info line for the audit a bare purl
    search turns on by itself. The manifest records the reason either way."""
    if ctx.audit_unavailable_warned:
        return
    ctx.audit_unavailable_warned = True
    if ctx.audit_automatic:
        LOG.info("The supply-chain audit cannot run: %s.", reason)
    else:
        LOG.warning("The supply-chain audit cannot run: %s.", reason)


def _run_audit(
    cmd,
    args,
    run_report_file,
    *,
    name,
    version,
    ctx,
    project_root=None,
    rewrite=None,
    probe=False,
):
    """Run one cdx-audit and read its report through the adapter; the
    adapter result. Raises CdxAuditError for a run that failed or a report
    the adapter could not read. The report is read whatever version it
    names."""
    from analysis_lib.evidence.adapters import STATUS_COMPLETED
    from analysis_lib.evidence.adapters.cdx_audit import extract as cdx_audit_extract

    # The [tools.cdx-audit] arguments follow dep-scan's own, and its
    # environment merges over the process environment.
    options = ctx.depscan_options
    tool_env_table = tool_settings.extra_env(options, "cdx-audit")
    if probe:
        # The [tools.cdx-audit] arguments could add internal settings, which
        # would hold the listed names back.
        run_args = list(args)
        env = internal_audit.probe_env(tool_env_table)
    else:
        run_args = [*args, *tool_settings.extra_args(options, "cdx-audit")]
        env = internal_audit.child_env(_internal_settings_of(ctx), tool_env_table)
    result = (
        cdx_audit.run_cdx_audit(cmd, run_args, env=env)
        if env
        else cdx_audit.run_cdx_audit(cmd, run_args)
    )
    if rewrite is not None:
        result.report = internal_audit.rewrite_report(run_report_file, result.report, rewrite)
        result.results = result.report.get("results") or []
    # The record source names the report at its place in the layout, the
    # way every adapter's source names its artifact.
    try:
        source = scan_directory.recorded_path(run_report_file, str(ctx.reports_dir))
    except ValueError:
        source = os.path.basename(run_report_file)
    adapter_result = cdx_audit_extract(
        result.report,
        source=source,
        producer_version=version,
        source_root=project_root or ctx.source_root or ctx.src_dir,
        scan_root=_tree_root(ctx) if project_root else None,
        mode=name,
    )
    if adapter_result.status != STATUS_COMPLETED:
        # A report the adapter could not read is never an audit with
        # nothing to report.
        raise cdx_audit.CdxAuditError(adapter_result.reason or "unreadable report")
    return adapter_result, result


def _internal_settings_of(ctx):
    """The scan's internal package settings; without any, settings that still
    honour the ``cdx:pkg:internal`` mark."""
    return getattr(ctx, "internal_packages", None) or InternalPackageSettings()


def _write_bom_copy(directory: str, name: str, document: Dict[str, Any]) -> str:
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle)
    return path


def _run_predictive_audit(ctx, scan, cmd, version, bom_files, records, caveats):
    """Run the predictive audit once per unit, over every BOM the unit holds.

    A lifecycle or BOM directory scan holds several BOMs that name the same
    dependencies, so they go to one cdx-audit run as one ``--bom-dir`` of
    copies: each upstream target is planned, cloned and audited once, and
    the target cap and time budget bound the type as a whole. A failure is
    a coverage caveat with one warning, never a failure of the stage, since
    the direct audit already completed."""
    # A workspace audits each unit's BOMs on their own, so every report
    # names the repository (and the project, when the unit's BOMs are one
    # project's) its findings belong to.
    by_unit: Dict[Optional[str], List[str]] = {}
    tokens_by_unit: Dict[Optional[str], Set[Optional[str]]] = {}
    for bom_file in bom_files:
        found = scan_directory.layout_place(str(bom_file), str(ctx.reports_dir))
        if found is not None and found[0] == scan_directory.BOMS_DIR:
            unit, token = found[1], found[3]
        else:
            unit, token = None, None
        by_unit.setdefault(unit, []).append(bom_file)
        tokens_by_unit.setdefault(unit, set()).add(token)
    for unit in sorted(by_unit, key=lambda name: name or ""):
        tokens = tokens_by_unit[unit]
        token = next(iter(tokens)) if len(tokens) == 1 else None
        _run_predictive_audit_once(
            ctx, scan, cmd, version, by_unit[unit], records, caveats, (unit, token)
        )


def _run_predictive_audit_once(ctx, scan, cmd, version, bom_files, records, caveats, place):
    """One predictive audit run over ``bom_files``, its report at the
    ``(unit, token)`` place. It is given no internal component: it looks its
    targets up in public registries and clones their repositories."""
    import shutil
    import tempfile

    from analysis_lib.evidence import EvidenceCaveat

    report_file = _audit_report_file(ctx, scan, None, kind="predictive-", place=place)
    input_dir = None
    try:
        # Copies live in a directory of their own outside the scan directory,
        # so no later BOM directory scan reads them back.
        inputs: List[Tuple[str, Optional[Dict[str, Any]]]] = []
        for bom_file in bom_files:
            document = _bom_document(scan, bom_file)
            split = internal_audit.split_bom(document, _internal_settings_of(ctx))
            if split.external is document:
                inputs.append((bom_file, None))
                continue
            if not _predictive_targets(split.external):
                continue
            inputs.append((bom_file, split.external))
        if not inputs:
            return
        paths: Dict[str, str] = {}
        if len(inputs) == 1 and inputs[0][1] is None:
            bom_input, as_dir = inputs[0][0], False
        else:
            input_dir = tempfile.mkdtemp(prefix="depscan-predictive-")
            for index, (bom_file, document) in enumerate(inputs):
                name = f"bom-{index}.json"
                if document is None:
                    copy = os.path.join(input_dir, name)
                    shutil.copyfile(bom_file, copy)
                else:
                    copy = _write_bom_copy(input_dir, name, document)
                for spelling in (os.path.realpath(copy), copy):
                    paths[spelling] = bom_file
            as_dir = len(inputs) > 1
            bom_input = input_dir if as_dir else os.path.join(input_dir, "bom-0.json")
        args = cdx_audit.build_audit_args(
            bom_input,
            report_file,
            direct=False,
            predictive=True,
            scope_required=True,
            max_targets=PREDICTIVE_MAX_TARGETS,
            time_budget_minutes=PREDICTIVE_TIME_BUDGET_MINUTES,
            bom_dir=as_dir,
        )
        adapter_result, _result = _run_audit(
            cmd,
            args,
            report_file,
            name="predictive",
            version=version,
            ctx=ctx,
            rewrite=(lambda report: internal_audit.restore_paths(report, paths))
            if paths
            else None,
        )
    except (cdx_audit.CdxAuditError, subprocess.SubprocessError, OSError) as e:
        from analysis_lib.evidence.adapters import SourcePaths

        redactor = SourcePaths([ctx.source_root or ctx.src_dir, ctx.reports_dir, input_dir])
        detail = redactor.redact(str(e)).splitlines()[0] if str(e) else type(e).__name__
        names = ", ".join(os.path.basename(path) for path in bom_files)
        caveats.append(
            EvidenceCaveat(
                kind="coverage-gap",
                detail=f"the predictive audit of {names} did not complete, so no upstream "
                f"finding was assessed: {detail}",
            )
        )
        LOG.warning("The predictive supply-chain audit of %s did not complete: %s", names, detail)
        return
    finally:
        if input_dir:
            shutil.rmtree(input_dir, ignore_errors=True)
    scan.audit_output_files.append(report_file)
    records.extend(adapter_result.records)
    caveats.extend(adapter_result.caveats)


def _predictive_targets(document: Dict[str, Any]) -> bool:
    """Whether a BOM holds anything the predictive audit selects from."""
    from analysis_lib.packages import bom_components

    return any(
        str(component.get("purl") or "").startswith(
            tuple(f"pkg:{kind}/" for kind in PREDICTIVE_PURL_TYPES)
        )
        for component in bom_components(document)
    )


def _run_direct_audits(ctx, scan, cmd, version, bom, categories, report_file, suffix, options):
    """The direct audit of one BOM, as one or two cdx-audit runs.

    Returns the list of ``(report file, adapter result, run result)`` of the
    runs that completed, and the keys of the internal components the
    networked run was not given. Offline, one run reads the whole BOM. With
    network access, a BOM with internal components is split: the run that
    looks packages up gets a copy without them, and an offline run over the
    internal components alone assesses them with the rules that need no
    registry."""
    import shutil
    import tempfile

    offline, supply_chain = options["offline"], options["supply_chain"]
    document = _bom_document(scan, bom.path)
    project_root = _project_root_for(scan, bom.path, scan.bom_dir or ctx.reports_dir)

    def run(bom_input, out_file, names, *, run_offline, rewrite=None):
        args = cdx_audit.build_audit_args(
            bom_input,
            out_file,
            direct=True,
            categories=names,
            fetch_registry_metadata=supply_chain,
            offline=run_offline,
        )
        adapter_result, result = _run_audit(
            cmd,
            args,
            out_file,
            name="direct",
            version=version,
            ctx=ctx,
            project_root=project_root,
            rewrite=rewrite,
        )
        return out_file, adapter_result, result

    if offline:
        return [run(bom.path, report_file, categories, run_offline=True)], set()
    if internal_audit.needs_offline_only(document):
        LOG.warning(
            "%s is a CycloneDX 2.0 document, which dep-scan cannot split, so cdx-audit "
            "reads it without network access.",
            os.path.basename(bom.path),
        )
        return [run(bom.path, report_file, categories, run_offline=True)], set()
    split = internal_audit.split_bom(document, _internal_settings_of(ctx))
    if split.external is document:
        return [run(bom.path, report_file, categories, run_offline=False)], set()
    workdir = tempfile.mkdtemp(prefix="depscan-audit-")
    try:

        def copy_run(name, content, out_file, names, *, run_offline, rewrite=None):
            path = _write_bom_copy(workdir, name, content)
            paths = {os.path.realpath(path): bom.path, path: bom.path}

            def restore(report):
                report = internal_audit.restore_paths(report, paths)
                return rewrite(report) if rewrite else report

            return run(path, out_file, names, run_offline=run_offline, rewrite=restore)

        runs = [copy_run("bom.json", split.external, report_file, categories, run_offline=False)]
        if split.internal is not None:
            history = set(_AUDIT_PACKS.get("ai-history", ()))
            runs.append(
                copy_run(
                    "internal-bom.json",
                    split.internal,
                    _audit_report_file(ctx, scan, suffix, kind="internal-", bom_path=bom.path),
                    [name for name in categories if name not in history],
                    run_offline=True,
                    rewrite=internal_audit.as_internal_report,
                )
            )
        return runs, split.names
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _warn_probe(count: Optional[int] = None) -> None:
    """Say that names are about to leave the network."""
    subject = (
        "the names of the listed internal packages"
        if count is None
        else (f"the names of {count} listed internal package(s)")
    )
    LOG.warning(
        "%s is set: %s are sent to the public registries (registry.npmjs.org, pypi.org "
        "and crates.io), which can record them.",
        internal_audit.PROBE_OPTION,
        subject,
    )


def _run_probe_audit(ctx, scan, cmd, version, boms, records, caveats) -> Set[str]:
    """Ask the public registries about the packages the user listed, in a run
    of their own that holds those packages only. Returns their purls."""
    import shutil
    import tempfile

    from analysis_lib.evidence import EvidenceCaveat

    namespaces = internal_audit.probe_namespaces(ctx.args)
    documents = [_bom_document(scan, bom.path) for bom in boms if not bom.ai]
    document, purls = internal_audit.probe_bom(documents, namespaces)
    if document is None:
        LOG.info(
            "%s: no package of the %s scan matches a listed name, so nothing was sent.",
            internal_audit.PROBE_OPTION,
            scan.project_type,
        )
        return set()
    report_file = _audit_report_file(ctx, scan, None, kind="probe-")
    workdir = tempfile.mkdtemp(prefix="depscan-probe-")
    try:
        path = _write_bom_copy(workdir, "bom.json", document)
        paths = {os.path.realpath(path): boms[0].path, path: boms[0].path}
        args = cdx_audit.build_audit_args(
            path,
            report_file,
            direct=True,
            categories=list(internal_audit.PROBE_CATEGORIES),
            private_ns=",".join(dict.fromkeys(n.value for n in namespaces)),
        )
        _warn_probe(len(purls))
        adapter_result, result = _run_audit(
            cmd,
            args,
            report_file,
            name="direct",
            version=version,
            ctx=ctx,
            probe=True,
            rewrite=lambda report: internal_audit.as_probe_report(
                internal_audit.restore_paths(report, paths)
            ),
        )
    except (cdx_audit.CdxAuditError, subprocess.SubprocessError, OSError) as e:
        detail = (
            f"the public registry check of the listed names did not complete: {type(e).__name__}"
        )
        caveats.append(EvidenceCaveat(kind="coverage-gap", detail=detail))
        LOG.warning("%s.", detail[:1].upper() + detail[1:])
        return set()
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    if not any("privateNamespace" in coverage for coverage in result.coverage):
        caveats.append(
            EvidenceCaveat(
                kind="coverage-gap",
                detail="this cdx-audit did not report a public registry check for the "
                "listed names, so they were not assessed",
            )
        )
    scan.audit_output_files.append(report_file)
    records.extend(adapter_result.records)
    caveats.extend(adapter_result.caveats)
    return purls


def _missing_packs_caveat(dropped):
    """The coverage gap for audit packs the installed cdx-audit lacks."""
    from analysis_lib.evidence import EvidenceCaveat

    names = ", ".join(dict.fromkeys(dropped))
    return EvidenceCaveat(
        kind="coverage-gap",
        detail=f"the installed cdx-audit does not have the audit packs {names}, so they did "
        "not run and their findings were not assessed",
    )


def _supply_chain_gap(detail: str) -> bool:
    """Whether a cdx-audit coverage line is about the registry lookups or
    the upstream audit, the parts of the audit only the supply-chain check
    runs."""
    text = str(detail or "").lower()
    return "registry" in text or "upstream" in text


def stage_analysis_risk(ctx, scan) -> bool:
    """Run cdxgen's cdx-audit over this type scan's BOMs.

    The direct audit always runs under the supply-chain check, once per BOM
    the type audits, with the categories that fit that BOM. It looks the
    BOM's npm, PyPI and Cargo components up in their registries first, so
    its registry rules (deprecation, yanked releases, missing versions,
    package age, native binaries) can evaluate a BOM generated without that
    metadata. The predictive audit runs only under the research profile,
    which reaches this stage only when ``--checks`` names supply-chain. It
    runs once per type over all of its BOMs that hold npm, PyPI or Cargo
    packages, so each upstream target is audited once, inside a target cap
    and a time budget. An offline
    scan passes ``--offline`` to the direct audit and asks for no registry
    lookup, so it makes no registry, git or OCI request at all; the
    report's coverage block then says the registry rules did not assess
    the scan's packages, and that reaches the caveats.

    Returns False when the audit did not run. A missing cdx-audit or a scan
    with no BOM to audit records why on the cdx-audit analyzer entry as not
    assessed, rather than reading as a clean result, with one console
    warning per scan when the tool is the reason. The cdx-audit version is
    passed on as provenance and never compared. A direct run that fails
    records the entry as failed and keeps the findings of the runs that
    completed. A predictive run that fails after the direct audit
    completed is a coverage caveat, not a failure. The report's skipped and
    failed targets and its shortfalls (a target cap or time budget that cut
    the queue) become coverage caveats on every record, so the findings
    never read as a complete audit.
    """
    args = ctx.args
    if not _audit_requested(ctx):
        return False
    cmd = cdx_audit.find_cdx_audit_cmd()
    if not cmd:
        reason = cdx_audit.locate_cdx_audit().reason or cdx_audit.NOT_FOUND_REASON
        _warn_audit_unavailable(ctx, reason)
        record_risk_analyzers(ctx, scan, not_assessed=f"{reason}; check `depscan doctor`")
        return False
    version = cdx_audit.cdx_audit_version(cmd) or ""
    bom_files = _audit_bom_files(ctx, scan)
    if not bom_files:
        record_risk_analyzers(
            ctx,
            scan,
            not_assessed=(
                "the audit was requested, but the "
                f"{scan.project_type} scan produced no BOM and holds no packages to build one from"
            ),
        )
        return False
    if getattr(args, "search_purl", None):
        # The purl search built this BOM for the audit: the stage wrote it,
        # and the audit read it.
        scan.audit_built_files.extend(bom_files)
    scan_profile = ctx.depscan_options.get("scan_profile")
    offline = bool(scan_profile == "offline" or ctx.depscan_options.get("vdb_offline", False))
    # The predictive audit and the registry lookups are the supply-chain
    # check's; an audit that runs for the crypto packs alone reads the BOM
    # and nothing else.
    supply_chain = bool(ctx.perform_risk_audit)
    predictive = supply_chain and scan_profile in PREDICTIVE_PROFILES and not offline
    probe = bool(getattr(args, internal_audit.PROBE_DEST, False))
    if probe and not (supply_chain and not offline):
        LOG.warning(
            "%s has no effect: it needs the supply-chain check and network access.",
            internal_audit.PROBE_OPTION,
        )
        probe = False
    left_out: Set[str] = set()
    suffixes = _audit_report_suffixes(bom_files) if len(bom_files) > 1 else {}
    boms = [_read_audit_bom(scan, bom_file) for bom_file in bom_files]
    records = []
    caveats = []
    failures = []
    unassessed = []
    ran = 0
    predictive_boms = [
        bom for bom in boms if predictive and bom.purl_types & set(PREDICTIVE_PURL_TYPES)
    ]
    for bom in boms:
        categories = list(_audit_categories(ctx, scan, bom))
        if not categories:
            # cdx-audit reads no category list as every category, so a BOM
            # no selected check has a pack for is not audited at all.
            unassessed.append(
                f"{os.path.basename(bom.path)}: no audit category applies to this BOM "
                "for the selected checks"
            )
            continue
        report_file = _audit_report_file(ctx, scan, suffixes.get(bom.path), bom_path=bom.path)
        try:
            runs, names = _run_direct_audits(
                ctx,
                scan,
                cmd,
                version,
                bom,
                categories,
                report_file,
                suffixes.get(bom.path),
                {"offline": offline, "supply_chain": supply_chain},
            )
        except cdx_audit.CdxAuditNoCategoriesError as e:
            caveats.append(_missing_packs_caveat(e.dropped))
            unassessed.append(f"{os.path.basename(bom.path)}: {e}" if suffixes else str(e))
            continue
        except (cdx_audit.CdxAuditError, subprocess.SubprocessError, OSError) as e:
            failures.append(f"{os.path.basename(bom.path)}: {e}" if suffixes else str(e))
            continue
        left_out |= names
        # Only a cdx-audit run result reports dropped packs; a runner that
        # returns no result dropped none.
        dropped = list(
            dict.fromkeys(
                name
                for _report_file, _adapter_result, run_result in runs
                for name in getattr(run_result, "dropped_categories", None) or ()
            )
        )
        if dropped:
            caveats.append(_missing_packs_caveat(dropped))
            LOG.warning(
                "The installed cdx-audit does not have the audit packs %s, so they did not run.",
                ", ".join(dropped),
            )
        for _report_file, _adapter_result, _result in runs:
            # A rule cdxgen could not evaluate (the ai-performance pack's
            # numeric casts over a missing property) produced no finding and
            # no record: its failure is stated where the AI packs are
            # reported, as not assessed, never hidden behind the pack's
            # other findings.
            for failed in re.findall(
                r"Failed to evaluate rule ([A-Za-z0-9_-]+): ([^\n]+)",
                getattr(_result, "output", "") or "",
            ):
                note = f"{failed[0]}: cdxgen failed to evaluate the rule ({failed[1].strip()})"
                noted = getattr(scan, "ai_rules_not_assessed", None)
                if not isinstance(noted, list):
                    noted = []
                    scan.ai_rules_not_assessed = noted
                if note not in noted:
                    from analysis_lib.evidence import EvidenceCaveat

                    noted.append(note)
                    LOG.warning("Not assessed (%s): %s.", os.path.basename(bom.path), note)
                    caveats.append(
                        EvidenceCaveat(
                            kind="coverage-gap",
                            detail=f"the {failed[0]} audit rule was not assessed: {note}",
                        )
                    )
        ran += 1
        if set(_AUDIT_PACKS.get("ai-history", ())) & set(categories):
            ctx.ai_history_run = True
        for out_file, adapter_result, _result in runs:
            scan.audit_output_files.append(out_file)
            records.extend(adapter_result.records)
            caveats.extend(adapter_result.caveats)
    if predictive_boms:
        _run_predictive_audit(
            ctx,
            scan,
            cmd,
            version,
            [bom.path for bom in predictive_boms],
            records,
            caveats,
        )
    probed: Set[str] = set()
    if probe:
        probed = _run_probe_audit(ctx, scan, cmd, version, boms, records, caveats)
    if left_out and supply_chain:
        from analysis_lib.evidence import EvidenceCaveat

        asked = len(left_out & probed)
        detail = (
            f"{len(left_out)} internal package(s) were not looked up in public registries "
            "or audited upstream, so the rules that need that did not assess them and they "
            "are not reported as free of risk"
        )
        if asked:
            detail += (
                f"; {asked} of them were asked about by name only, for the public registry check"
            )
        LOG.warning("Supply-chain audit (%s): %s.", scan.project_type, detail)
        caveats.append(EvidenceCaveat(kind="coverage-gap", detail=detail))
    if not supply_chain:
        # The registry rules and the upstream audit belong to the
        # supply-chain check; a run for the crypto packs alone never asked
        # for them, so their gaps are not its own.
        caveats = [caveat for caveat in caveats if not _supply_chain_gap(caveat.detail)]
    # Kept in the order the reports stated them, so a rescan of the same
    # tree writes the same list.
    scan.audit_caveats = list(dict.fromkeys(caveat.detail for caveat in caveats))
    if offline and supply_chain:
        # The audit ran, but only the part of it that reads the BOM alone.
        # What it left out is said first, in the words every offline gap
        # uses, and at error level, so the run never reads as a full audit.
        offline_gap = (
            "needs network access; --offline was set, so cdx-audit looked up no "
            "registry metadata and its rules that read it assessed no package"
            + (
                ", and the predictive audit of upstream sources did not run"
                if scan_profile in PREDICTIVE_PROFILES
                else ""
            )
        )
        scan.audit_caveats.insert(0, offline_gap)
        LOG.error("Supply-chain audit (%s): %s", scan.project_type, offline_gap)
    if records or caveats:
        from analysis_lib.evidence.adapters import AdapterResult, STATUS_COMPLETED

        scan.adapter_results["cdx-audit"] = AdapterResult(
            status=STATUS_COMPLETED, records=records, caveats=caveats
        )
    from analysis_lib.findings.cdx_audit_convert import findings_from_cdx_audit_records

    audit_findings = findings_from_cdx_audit_records(records, skip_crypto_packs=True)
    scan.audit_findings_count = len(audit_findings)
    scan.converter_finding_ids["cdx-audit"] = {f.id for f in audit_findings}
    if unassessed and not ran and not failures:
        # Every requested pack is missing from this cdx-audit: nothing was
        # assessed, which is a limitation and not a failed run.
        record_risk_analyzers(ctx, scan, not_assessed="; ".join(dict.fromkeys(unassessed)))
        return True
    if failures:
        scan.risk_error = "the supply-chain audit was not successful: " + "; ".join(failures)
        LOG.error(
            "The supply-chain audit of the %s scan was not successful: %s",
            scan.project_type,
            "; ".join(failures),
        )
        record_risk_analyzers(ctx, scan)
        return True
    scan.audit_console = ("Supply-chain audit" if supply_chain else "Crypto audit", str(version))
    for detail in scan.audit_caveats:
        LOG.debug("Audit coverage caveat: %s", detail)
    record_risk_analyzers(ctx, scan)
    return True


def announce_scan_targets(ctx, scan):
    """Log what is about to be searched for this project type."""
    args = ctx.args
    # Remote npm advisory audit was removed: the npmjs security endpoints
    # (/-/npm/v1/security/audits and /-/npm/v1/security/advisories) were
    # permanently retired upstream, so vdb's NpmSource.bulk_search now
    # returns nothing. Those advisories are served from the local VDB via
    # the purl search path instead.
    if len(scan.pkg_list) > 1:
        LOG.debug(
            "Scanning %s with type %s",
            args.bom or scan.bom_dir or ctx.src_dir,
            scan.project_type,
        )
    # `bom_files` was resolved once, above, from what actually exists.
    if not scan.pkg_list and not scan.bom_files:
        LOG.debug("Empty package search attempted!")
    elif scan.bom_files:
        LOG.debug("Scanning %d bom files for issues", len(scan.bom_files))
    else:
        LOG.debug("Scanning %d oss dependencies for issues", len(scan.pkg_list))


def stage_enrichment(ctx, scan):
    """Run the reachability adapters, write their records into the evidence
    store, and let the engine count the reached purl maps from it.

    There are many ways to perform reachability analysis.
    Most tools—including commercial ones—rely on a vulnerability database with affected modules (sinks) to detect reachable flows.
    This has several downsides:
    1. These databases are often incomplete and manually maintained.
    2. If a CVE or ADP enhancement isn’t available yet, reachability won’t be detected.

    In contrast, depscan computes reachable flows (via atom) without relying on vulnerability data upfront.
    It then identifies a smaller subset of those flows that are actually vulnerable.
    From there, we can further narrow it down to flows that are Endpoint-Reachable, Exploitable, Container-Escapable, etc.
    """
    reachability_analyzer = ctx.depscan_options.get("reachability_analyzer")
    reachability_options = None
    evidence_file = os.path.join(ctx.reports_dir, scan_directory.EVIDENCE_DB_FILE)
    adapters_run = bool(reachability_analyzer) and reachability_analyzer != "off"
    if (reachability_analyzer and reachability_analyzer != "off") or ctx.depscan_options.get(
        "profile"
    ) != "generic":
        # The store lives at the top of the scan directory, so the manifest
        # lists it and a later read finds it where the scan wrote it.
        reachability_options = ReachabilityAnalysisKV(
            project_types=[scan.project_type],
            src_dir=ctx.src_dir,
            bom_dir=scan.bom_dir or ctx.reports_dir,
            require_multi_usage=ctx.depscan_options.get("require_multi_usage", False),
            source_tags=ctx.depscan_options.get("source_tags"),
            sink_tags=ctx.depscan_options.get("sink_tags"),
            evidence_file=evidence_file,
            source_root=ctx.source_root,
        )
    if adapters_run and reachability_options is not None:
        # atom's slices are its own native output; its adapter runs here, over
        # the slices and OpenAPI files the scan holds. The language tools'
        # results are already on the type scan from the BOM step.
        scan.adapter_results["atom"] = _attribute_atom_result(
            ctx, scan, _atom_adapter_result(ctx, scan, reachability_options)
        )
        _mark_named_elsewhere(ctx, scan, scan.adapter_results["atom"])
        _mark_analyzer_gaps(ctx, scan)
    # The evidence producers ran in the inventory stage whatever the
    # reachability setting: the BOM's own usage evidence drives the presence
    # axis even when nothing grades reach, so a scan with reachability off
    # still writes a store holding the inventory records, and never one
    # holding a reachability producer's.
    _write_evidence_store(ctx, evidence_file, scan.adapter_results)
    scan.bom_documents = {}
    scan.reachability_analyzer = reachability_analyzer
    scan.reachability_options = reachability_options
    # We now have reachability results, OpenAPI endpoints, BOMs, and component scope information.
    reach_result = get_reachability_impl(reachability_analyzer, reachability_options).process()
    if reach_result and reach_result.success:
        scan.reachability_succeeded = True
        scan.direct_purls = reach_result.direct_purls
        scan.reached_purls = reach_result.reached_purls
        scan.reached_services = reach_result.reached_services
        scan.endpoint_reached_purls = reach_result.endpoint_reached_purls
    console.record = True
    record_enrichment_analyzers(ctx, scan)


# --- the memory-safety stage ---------------------------------------------------


#: How many per-file parse-report caveats one atom run adds to the analyzer
#: entry before the rest fold into a count. A project with thousands of
#: partly-read files still names the first ones a reader can act on.
MEMORY_SAFETY_FILE_CAVEAT_CAP = 200

_PROFILES_LINE_RE = re.compile(r"MemoryApiPass: memory-api profiles:\s*(.+)")
_DEFINES_LINE_RE = re.compile(r"Macro census:\s*(.+)")

#: The name cdxgen gives the atom file of a C or C++ project: it runs atom
#: with ``-l c`` for both, and :func:`xbom_lib.cdxgen.collect_side_files`
#: moves the file under ``analysis/atom/<type>/<token>/``.
CDXGEN_ATOM_FILE = "c-app.atom"


def _memory_safety_options(ctx) -> "memory_safety_lib.MemorySafetyOptions":
    """The scan's memory-safety options, from the internal namespace."""
    return memory_safety_lib.MemorySafetyOptions(
        min_confidence=ctx.depscan_options.get("memory_safety_min_confidence") or "medium",
        external_paths=ctx.depscan_options.get("memory_external_paths"),
        memory_api_config=ctx.depscan_options.get("memory_api_config"),
        memory_api_profiles=ctx.depscan_options.get("memory_api_profiles") or "auto",
        build_contexts=ctx.depscan_options.get("c_build_contexts"),
        allow_configure=bool(ctx.depscan_options.get("memory_safety_configure")),
    )


def _file_digest(path: str) -> Optional[str]:
    """The SHA-256 hex digest of a file, or None when it cannot be read."""
    import hashlib

    try:
        with open(path, "rb") as fp:
            return hashlib.sha256(fp.read()).hexdigest()
    except OSError:
        return None


@dataclass
class _MemorySafetyRoot:
    """One directory the memory-safety stage runs atom on."""

    root: str
    #: The root's path below the scan root, as reasons name it.
    label: str
    #: The root's token in the layout (``root`` for the scan root).
    token: str
    #: The workspace repository the root belongs to, or None.
    unit: Optional[str] = None
    #: The BOM documents written for this root, the first of which atom
    #: reads with ``--bom-file``.
    bom_files: List[str] = field(default_factory=list)


def _memory_safety_tree(ctx) -> Tuple[Optional[str], Optional[str]]:
    """The tree the memory-safety stage analyses, or None with the reason.

    A scan that ran cdxgen analyses the directory it scanned. A scan of
    stored BOMs ran nothing in a tree, and the source directory option
    defaults to the working directory, which says nothing about where the
    BOM came from: the stage analyses a tree only when the user named the
    source directory, and otherwise says why nothing was analysed."""
    args = getattr(ctx, "args", None)
    if args is not None and _reads_stored_analysis(args):
        root = getattr(ctx, "source_root", None)
        if root and os.path.isdir(root):
            return root, None
        return None, (
            "the scan read stored BOMs and named no source directory, so atom had no tree to "
            "analyse; scan the source directory with --target-kind source (or name it with "
            "DEPSCAN_SOURCE_DIR_IMAGE) to run the memory-safety analysis"
        )
    src_dir = getattr(ctx, "src_dir", None)
    if not src_dir or not os.path.isdir(src_dir):
        return None, "the scan target is not a directory, so atom had no tree to analyse"
    return src_dir, None


def _memory_safety_root_runs(ctx, scan) -> List[_MemorySafetyRoot]:
    """The directories the memory-safety stage runs on.

    A scan that ran one project per root runs the stage on each of them,
    the way the reachability step read their slices; any other scan runs
    the tree :func:`_memory_safety_tree` names once.
    """
    root_results = getattr(scan, "root_results", None) or []
    if root_results:
        runs = []
        for result in root_results:
            # The run over the files outside every project has the whole tree as
            # its root, and the projects below it have runs of their own.
            if not getattr(result, "success", False) or getattr(result, "outside", False):
                continue
            runs.append(
                _MemorySafetyRoot(
                    root=result.root,
                    label=result.label or "the scan root",
                    token=result.safe_name or "root",
                    unit=getattr(result, "unit", None),
                    bom_files=list(getattr(result, "bom_files", None) or []),
                )
            )
        return runs
    tree, _reason = _memory_safety_tree(ctx)
    if not tree:
        return []
    return [
        _MemorySafetyRoot(
            root=tree,
            label="the scan root",
            token="root",
            bom_files=list(getattr(scan, "bom_files", None) or []),
        )
    ]


def _memory_safety_bom_components(scan) -> List[dict]:
    """The components of the scan's BOM documents, for the vendored-path
    index; a BOM that cannot be read contributes nothing and the entries
    built without it name the gap."""
    components: List[dict] = []
    for bom_file in getattr(scan, "bom_files", None) or []:
        document = _bom_document(scan, bom_file)
        if not isinstance(document, dict):
            continue
        metadata = document.get("metadata")
        if isinstance(metadata, dict) and isinstance(metadata.get("component"), dict):
            components.append(metadata["component"])
        for component in document.get("components") or []:
            if isinstance(component, dict):
                components.append(component)
    return components


def _parse_report_gaps(subject: str, document: Any, tree: Optional[str] = None):
    """The parse report atom wrote for one run, as (file, outcome, message)
    triples, with the reason the report itself could not be read.

    ``subject`` names the run in the reason (``the c run``, a package's
    purl); ``document`` is the parsed report, or None when it could not be
    read or parsed. With ``tree``, the directory atom read, the files are
    named relative to it."""
    from analysis_lib.evidence.adapters import memory_safety as memory_safety_adapter

    if not isinstance(document, dict):
        return (), f"the parse report of {subject} could not be read"
    gaps = memory_safety_adapter.parse_gaps(document, tree)
    if not gaps and ("records" not in document or "total" not in document):
        # A report with no record is a complete parse; a document that is
        # not the parse report's shape is not, and says so.
        return (), f"the parse report of {subject} is not the parse report's shape"
    return gaps, None


def _parse_gap_caveats(prefix: str, gaps) -> List[Dict[str, str]]:
    """The coverage-gap caveats of one run's parse gaps, capped at
    :data:`MEMORY_SAFETY_FILE_CAVEAT_CAP` with the other files counted."""
    from analysis_lib.evidence.adapters import memory_safety as memory_safety_adapter

    return [
        {"kind": "coverage-gap", "detail": detail}
        for detail in memory_safety_adapter.parse_gap_statements(
            gaps, MEMORY_SAFETY_FILE_CAVEAT_CAP, prefix
        )
    ]


def _read_json_file(path: str) -> Any:
    """The parsed JSON at ``path``, or None when it cannot be read or parsed."""
    text = _read_report_text(path)
    if text is None:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def _plugin_memsafe_results(
    ctx,
    scan,
    tree: Optional[str],
    options: "memory_safety_lib.MemorySafetyOptions",
    caveats: List[Dict[str, str]],
    targets: List[str],
    not_assessed: List[str],
    run_info: Dict[str, Any],
) -> List["AdapterResult"]:
    """The rusi, golem and kosi memory-safety findings of this scan as
    evidence results, and the not-assessed entries the runs state about
    themselves.

    The reports are read where the scan keeps them: the documents cdxgen
    persisted and the scan's own direct runs wrote under ``analysis/``, the
    lookup the boundary inventory uses. A rusi report carries the findings
    only when its memory-safety pass attached them, so for a tree with Rust
    sources the stage also runs ``rusi memory-safety`` itself on each crate,
    with the ``stable`` backend that reads the crate and never builds it,
    and reads the findings arrays it wrote. A report that states a gap of its own (a
    kosi whose tier runs no memory-safety passes, a rusi whose compiler
    backend could not run or whose skipped-rule list names rules) states it
    here as a not-assessed entry, never as a clean run, and a BOM whose
    properties say a tool ran its memory-safety pass names the missing
    report the same way.
    """
    from analysis_lib.evidence.adapters import memsafe_contract as contract_adapter

    results: List[AdapterResult] = []
    producer_runs: List[Dict[str, Any]] = []
    places = boundary_inventory.scan_report_places(ctx, scan, prefer_memory_safety=True)
    bom_components = _memory_safety_bom_components(scan)
    token, unit = boundary_inventory._project_places(scan)[0]
    for producer in contract_adapter.PRODUCER_NAMES:
        version = _doctor_analyzer_version(producer, ctx)
        found = list(places.get(producer, []))
        pass_key = f"{producer}:{os.path.realpath(tree)}" if tree else ""
        if (
            producer == "rusi"
            and tree
            and pass_key not in ctx.memory_safety_trees
            and not _has_memsafe_findings([document for document, _path in found])
        ):
            # One pass per tree: another type of the same scan that reads
            # the same tree already ran it and holds its findings.
            ctx.memory_safety_trees[pass_key] = str(scan.project_type or "")
            stated = len(not_assessed)
            document, runs = _run_rusi_memsafe_pass(
                ctx, scan, tree, options, token, unit, not_assessed
            )
            # What the pass says about itself is the entry's caveat as well
            # as the scan's not-assessed line, so an entry that read other
            # records still carries it.
            caveats.extend(
                {"kind": "coverage-gap", "detail": statement}
                for statement in not_assessed[stated:]
            )
            producer_runs.extend(runs)
            if document is not None:
                findings_path = next(
                    (str(run["findings"]) for run in runs if run.get("findings")),
                    "memory-safety.json",
                )
                found = [(document, findings_path)]
        elif pass_key in ctx.memory_safety_trees and not found:
            owner = ctx.memory_safety_trees[pass_key]
            if owner != str(scan.project_type or ""):
                # The entry names where the tree's findings went, so an entry
                # with none from the producer does not read as a clean run.
                caveats.append(
                    {
                        "kind": "coverage-gap",
                        "detail": (
                            f"{producer}'s memory-safety pass over this tree ran once, for the "
                            f"{owner or 'first'} type; its findings and statements are "
                            "that type's"
                        ),
                    }
                )
        for document, path in found:
            report_producer = contract_adapter.producer_of(document) or producer
            result = contract_adapter.extract(
                document,
                source=path,
                producer=report_producer,
                producer_version=version,
                source_root=tree,
                bom_components=bom_components,
            )
            if result.status == "completed":
                results.append(result)
            else:
                caveats.append({"kind": "coverage-gap", "detail": result.reason or ""})
                not_assessed.append(f"{producer} memory-safety: {result.reason}")
            for gap in contract_adapter.coverage_gaps(document):
                not_assessed.append(f"{producer} memory-safety: {gap}")
                caveats.append({"kind": "coverage-gap", "detail": gap})
        if not found and _bom_names_memsafe_run(scan, producer):
            detail = (
                f"the BOM's properties say {producer} ran its memory-safety pass, and its "
                "report was not available to read; the findings are not assessed"
            )
            not_assessed.append(f"{producer} memory-safety: {detail}")
            caveats.append({"kind": "coverage-gap", "detail": detail})
    if producer_runs:
        run_info["pluginRuns"] = [*run_info.get("pluginRuns", []), *producer_runs]
    return results


def _blint_memsafe_results(ctx, scan, not_assessed: List[str], caveats: List[Dict[str, str]]):
    """The binary memory-safety records of this type as one result for the
    memory-safety stage, with the statements the documents make about what
    they left out, and the count of findings blint's safe-language gate
    suppressed.

    The review's per-binary memory-safety documents are read by the blint
    collector from the review directory it resolved; the weakness records
    among them are the memory-safety analyzer's to grade and count, so
    they join this stage's results and the entry states them. The review's
    own records (the checks and the hardening facts) stay with the blint
    entry. The documents are read whether the review's own result stood or
    was refused: a findings document the adapter could not read says
    nothing about the memory-safety documents beside it.

    A document's gaps (a binary no rule ran over, the places the pipeline
    could not assess) and a document that could not be read are the
    memory-safety entry's not-assessed lines and caveats. The memory-safety
    check asks the review for blint's memory-safety pipeline with every
    run; a blint release without the pipeline reviews the binaries and
    writes no memory-safety document, which the entry states too instead
    of a clean run. A scan that reads an earlier run's reports runs no
    review, so the installed blint says nothing about those.

    Returns ``(results, suppressed_count)``. The count is what the
    documents state under ``suppressed[]``, summed over them: a
    suppressed finding is no finding, and the entry counts it so a
    held-back finding never reads as a clean one.
    """
    from analysis_lib.evidence.adapters.blint_memory_safety import COVERAGE_MARKER

    records = []
    suppressed_count = 0
    for _source, result in getattr(scan, "blint_memsafe_reads", None) or []:
        if result.status == "completed":
            # The weakness records are the findings; the per-document
            # coverage annotation rides beside them so a binary blint
            # assessed (or could not assess) is stated in the store even
            # when it produced no finding.
            records.extend(
                record
                for record in result.records
                if record.producer.name == "blint"
                and (
                    record.kind == "weakness"
                    or (
                        record.kind == "annotation"
                        and isinstance(record.attributes, dict)
                        and record.attributes.get("inventory") == COVERAGE_MARKER
                    )
                )
            )
            for record in result.records:
                attributes = record.attributes if isinstance(record.attributes, dict) else {}
                count = attributes.get("suppressedCount")
                if isinstance(count, int) and not isinstance(count, bool):
                    suppressed_count += count
        else:
            not_assessed.append(f"blint memory-safety: {result.reason}")
        for caveat in result.caveats or []:
            if caveat.kind == "coverage-gap":
                not_assessed.append(caveat.detail)
                caveats.append({"kind": caveat.kind, "detail": caveat.detail})
    reason = _blint_memsafe_unavailable(ctx, scan)
    if reason:
        not_assessed.append(reason)
        caveats.append({"kind": "coverage-gap", "detail": reason})
    if not records:
        return [], suppressed_count
    return [AdapterResult(status="completed", records=records)], suppressed_count


def _memsafe_assessed(result) -> bool:
    """Whether a result's records show that a memory-safety analysis ran
    over something: any record a producer wrote, except a blint coverage
    record whose coverage names no rule that ran (a binary no rule
    assessed, which states what it left out and is no clean run)."""
    from analysis_lib.evidence.adapters.blint_memory_safety import COVERAGE_MARKER

    for record in result.records:
        attributes = record.attributes if isinstance(record.attributes, dict) else {}
        if (
            record.producer.name == "blint"
            and record.kind == "annotation"
            and attributes.get("inventory") == COVERAGE_MARKER
        ):
            coverage = attributes.get("coverage")
            if any(
                isinstance(entry, dict) and entry.get("rulesRun")
                for entry in (coverage if isinstance(coverage, list) else [])
            ):
                return True
            continue
        return True
    return False


def _blint_memsafe_unavailable(ctx, scan) -> Optional[str]:
    """Why the binaries of this type were not analysed for memory-safety
    defects, or None when the review could have written their documents."""
    if ctx.bom_dir_mode or not _blint_requested(ctx, scan):
        return None
    from xbom_lib.blint import blint_memory_safety_supported

    if blint_memory_safety_supported():
        return None
    return (
        "blint memory-safety: the installed blint has no memory-safety pipeline; the "
        "binary memory-safety analysis is not assessed"
    )


#: The BOM property cdxgen writes on a component or the metadata component
#: when a plugin's memory-safety pass ran over the project.
_MEMSAFE_RUN_PROPERTY = "memorySafety:findingCount"


def _bom_names_memsafe_run(scan, producer: str) -> bool:
    """Whether one of the scan's BOM documents carries a
    ``cdx:<producer>:memorySafety:findingCount`` property, cdxgen's own
    statement that the pass ran."""
    prefix = f"cdx:{producer}:"
    for bom_file in getattr(scan, "bom_files", None) or []:
        document = _bom_document(scan, bom_file)
        if not isinstance(document, dict):
            continue
        for component in [
            document.get("metadata", {}).get("component")
            if isinstance(document.get("metadata"), dict)
            else None,
            *(component for component in document.get("components") or []),
        ]:
            if not isinstance(component, dict):
                continue
            for prop in component.get("properties") or []:
                if (
                    isinstance(prop, dict)
                    and str(prop.get("name") or "").startswith(prefix)
                    and str(prop.get("name") or "").endswith(_MEMSAFE_RUN_PROPERTY)
                ):
                    return True
    return False


def _has_memsafe_findings(documents: List[Any]) -> bool:
    """Whether one of ``documents`` already carries the memory-safety
    findings list, so the stage need not run the pass again."""
    return any(
        isinstance(document, dict)
        and isinstance(
            document.get("memory_safety_findings", document.get("memorySafetyFindings")),
            list,
        )
        for document in documents
    )


def _run_rusi_memsafe_pass(
    ctx,
    scan,
    tree: str,
    options: "memory_safety_lib.MemorySafetyOptions",
    token: str,
    unit: Optional[str],
    not_assessed: List[str],
) -> Tuple[Optional[Any], List[Dict[str, Any]]]:
    """Run ``rusi memory-safety`` on every crate of a tree with Rust sources
    and return the findings document and one manifest run record per crate,
    or ``(None, [])`` when the tree holds no Rust.

    cargo looks for a manifest in the directory it is given and above it,
    never below, so each crate :func:`memory_safety_lib.find_rust_crates`
    names gets its own run. The runs use the ``stable`` backend and share
    one atom budget. Their findings go into one ``memory-safety.json`` in
    rusi's own analysis directory for the project, which is where the next
    reader of the scan looks for it, with every file named from ``tree``.
    """
    if not memory_safety_lib.has_rust_sources(tree):
        return None, []
    from xbom_lib.rusi import run_rusi_memory_safety

    from depscan.lib.bom import _project_label, analysis_producer_dir

    exclusions = ExclusionSet.from_options(ctx.depscan_options)
    crates = memory_safety_lib.find_rust_crates(tree, exclusions)
    if not crates:
        if memory_safety_lib.find_rust_crates(tree):
            # The user left every crate out, which is no gap.
            return None, []
        if not memory_safety_lib.crate_above(tree):
            not_assessed.append(
                "rusi memory-safety: the tree holds Rust sources and no Cargo.toml outside its "
                "dependency and build directories, so rusi had no crate to read"
            )
            return None, []
        crates = [tree]
    producer_dir = analysis_producer_dir(
        str(ctx.reports_dir), "rusi", str(scan.project_type), token, unit
    )
    findings_file = os.path.join(producer_dir, "memory-safety.json")
    timeout_ms = memory_safety_lib.atom_timeout_ms()
    deadline = time.monotonic() + timeout_ms / 1000
    runs: List[Dict[str, Any]] = []
    documents: List[Any] = []
    unstated_rules = 0
    not_started: List[str] = []
    for crate in crates:
        directory = _relative_path(crate, tree) or "."
        label = "" if directory == "." else f" on {directory}"
        remaining = int(deadline - time.monotonic())
        run: Dict[str, Any] = {
            "producer": "rusi",
            "command": "memory-safety",
            "backend": "stable",
            "minConfidence": options.min_confidence or None,
            "directory": directory,
        }
        runs.append(run)
        if runs[1:] and remaining < 1:
            run["status"] = "timed-out"
            run["reason"] = "the budget the crates share was spent"
            not_started.append(directory)
            continue
        with contextlib.suppress(OSError):
            os.remove(findings_file)
        lock_file = os.path.join(crate, "Cargo.lock")
        had_lock = os.path.lexists(lock_file)
        try:
            with tool_activity("rusi", _project_label(crate)):
                result = run_rusi_memory_safety(
                    crate,
                    findings_file,
                    min_confidence=options.min_confidence or None,
                    timeout=max(1, remaining),
                    internal_packages=getattr(ctx, "internal_packages", None),
                    logger=LOG,
                )
        finally:
            # cargo metadata writes the lock file a crate does not have, and
            # a scan leaves the tree as it found it.
            if not had_lock:
                with contextlib.suppress(OSError):
                    os.remove(lock_file)
        document, reason = _rusi_memsafe_document(result, findings_file, crate)
        if result.skipped:
            run["status"] = "skipped"
            run["reason"] = reason
            not_assessed.append(f"rusi memory-safety: the pass was skipped ({reason})")
            # rusi is missing for every other crate too.
            break
        if result.timed_out:
            run["status"] = "timed-out"
            not_assessed.append(
                f"rusi memory-safety: the pass{label} did not finish within its budget "
                f"({timeout_ms} ms) and was stopped; its findings are not assessed"
            )
            continue
        if document is None:
            run["status"] = "failed"
            run["reason"] = reason
            not_assessed.append(
                f"rusi memory-safety: the pass{label} failed ({reason}); "
                "its findings are not assessed"
            )
            continue
        run["status"] = "completed"
        run["findings"] = _scan_relative(ctx, findings_file)
        if not (isinstance(document, dict) and isinstance(document.get("skipped_rules"), list)):
            unstated_rules += 1
        documents.append(_findings_from_tree(document, directory, tree))
    if not_started:
        shown = ", ".join(not_started[:5])
        more = f" and {len(not_started) - 5} more" if len(not_started) > 5 else ""
        not_assessed.append(
            f"rusi memory-safety: the budget ({timeout_ms} ms) was spent before the pass "
            f"reached {len(not_started)} of {len(crates)} crates ({shown}{more}); "
            "their findings are not assessed"
        )
    if unstated_rules:
        # The stable backend never runs the rules that need the compiler
        # backend, and this rusi's findings array does not list them, so a
        # crate with no finding is not a crate those rules passed.
        subject = "the crate is" if len(crates) == 1 else f"{unstated_rules} crates are"
        not_assessed.append(
            "rusi memory-safety: the stable backend ran, so the rules that need the compiler "
            f"backend did not run, and this rusi does not list them; {subject} not assessed "
            "for the defects those rules find"
        )
    with contextlib.suppress(OSError):
        os.remove(findings_file)
    if not documents:
        return None, runs
    merged = _merge_rusi_documents(documents)
    with open(findings_file, "w", encoding="utf-8") as fp:
        json.dump(merged, fp)
    return merged, runs


def _rusi_memsafe_document(result, findings_file: str, crate: str) -> Tuple[Optional[Any], str]:
    """The findings document one rusi run wrote, or None with the reason."""
    from analysis_lib.evidence.adapters.memory_safety import relative_in_text

    if result.skipped or not result.success:
        # What rusi printed names the crate by its full path.
        output = " ".join(relative_in_text(str(result.command_output or ""), crate).split())
        fallback = "rusi is not installed" if result.skipped else "no reason"
        return None, output or fallback
    document = _read_json_file(findings_file)
    if document is None:
        return None, "the findings document could not be read"
    if _memsafe_findings_list(document) is None:
        return None, "the findings document holds no findings list"
    return document, ""


def _memsafe_findings_list(document: Any) -> Optional[List[Any]]:
    """The findings list of a rusi document: the document itself, or the
    list its report carries. None when it has neither."""
    if isinstance(document, dict):
        document = document.get("memory_safety_findings", document.get("memorySafetyFindings"))
    return document if isinstance(document, list) else None


def _findings_from_tree(document: Any, directory: str, tree: str) -> Any:
    """``document`` with the files its findings name spelled from ``tree``.

    rusi names a file from the crate it ran on, ``directory`` below the
    tree, and a file of a path dependency outside that crate by its full
    path."""
    from analysis_lib.evidence.adapters import is_absolute_path
    from analysis_lib.evidence.adapters.memory_safety import relative_to_tree

    def renamed(item: Any) -> Any:
        if not isinstance(item, dict):
            return item
        item = dict(item)
        file = item.get("file")
        if isinstance(file, str) and file:
            if is_absolute_path(file):
                item["file"] = relative_to_tree(file, tree).replace("\\", "/")
            elif directory != ".":
                item["file"] = f"{directory}/{file}"
        if isinstance(item.get("flow"), list):
            item["flow"] = [renamed(step) for step in item["flow"]]
        return item

    findings = [renamed(item) for item in _memsafe_findings_list(document) or []]
    if isinstance(document, list):
        return findings
    return {
        **{key: value for key, value in document.items() if key != "memorySafetyFindings"},
        "memory_safety_findings": findings,
    }


def _merge_rusi_documents(documents: List[Any]) -> Any:
    """One document of the findings of every crate's run.

    A crate another one names by path is read by both runs, so a finding at
    the same rule and place is kept once."""
    findings: List[Any] = []
    seen = set()
    for item in (item for doc in documents for item in _memsafe_findings_list(doc) or []):
        if isinstance(item, dict):
            key = json.dumps([item.get(k) for k in ("ruleId", "file", "line", "column")])
            if key in seen:
                continue
            seen.add(key)
        findings.append(item)
    reports = [doc for doc in documents if isinstance(doc, dict)]
    if not reports:
        return findings
    merged = {**reports[0], "memory_safety_findings": findings}
    for key in ("skipped_rules", "diagnostics"):
        entries: List[Any] = []
        for report in reports:
            values = report.get(key)
            entries.extend(v for v in values or [] if v not in entries)
        if entries or key in merged:
            merged[key] = entries
    return merged


def _run_kosi_memsafe_pass(
    ctx, scan, tree: Optional[str], not_assessed: List[str]
) -> List[Dict[str, Any]]:
    """Run kosi for a tree with Kotlin sources whose scan holds no kosi
    report, and return the manifest run records.

    The BOM step runs kosi only for a scan with reachability on, so a scan
    of the memory-safety check alone has no report to read. The report goes
    to kosi's analysis directory for the project, where the boundary
    inventory and the findings adapter read it. The run uses the
    ``resolved`` tier, the one that runs the memory-safety passes; it reads
    the sources and the jars the tree holds, and starts no build.
    """
    from depscan.lib.bom import (
        KOSI_TOOL,
        _fallback_target,
        _is_report_ok,
        _project_label,
        _tool_table_arguments,
        analysis_producer_dir,
    )

    if not tree or not boundary_inventory._tool_types(KOSI_TOOL, str(scan.project_type or "")):
        return []
    key = "kosi:" + os.path.realpath(tree)
    if key in ctx.memory_safety_trees or boundary_inventory.scan_report_places(ctx, scan).get(
        "kosi"
    ):
        return []
    exclusions = ExclusionSet.from_options(ctx.depscan_options)
    from analysis_lib.evidence.adapters.memory_safety import relative_in_text
    from xbom_lib.kosi import RESOLVED_BACKEND, run_kosi

    runs: List[Dict[str, Any]] = []
    timeout_ms = memory_safety_lib.atom_timeout_ms()
    deadline = time.monotonic() + timeout_ms / 1000
    for root in _memory_safety_root_runs(ctx, scan):
        if not memory_safety_lib.has_kotlin_sources(root.root, exclusions):
            continue
        ctx.memory_safety_trees[key] = str(scan.project_type or "")
        directory = _relative_path(root.root, tree) or "."
        label = "" if directory == "." else f" on {directory}"
        run: Dict[str, Any] = {
            "producer": "kosi",
            "command": "analyze",
            "backend": RESOLVED_BACKEND,
            "directory": directory,
        }
        runs.append(run)
        target, reason = _fallback_target(KOSI_TOOL, root.root, ctx.depscan_options)
        status = "skipped"
        if not reason:
            report_file = os.path.join(
                analysis_producer_dir(
                    str(ctx.reports_dir), "kosi", str(scan.project_type), root.token, root.unit
                ),
                "kosi.json",
            )
            with tool_activity("kosi", _project_label(target)):
                result = run_kosi(
                    target,
                    report_file,
                    backend=RESOLVED_BACKEND,
                    timeout=max(1, int(deadline - time.monotonic())),
                    logger=LOG,
                    **_tool_table_arguments(ctx.depscan_options, "kosi"),
                )
            if result.success and _is_report_ok(KOSI_TOOL)(_read_json_file(report_file)):
                run["status"] = "completed"
                run["findings"] = _scan_relative(ctx, report_file)
                continue
            if result.timed_out:
                status = "timed-out"
                reason = f"it did not finish within its budget ({timeout_ms} ms)"
            elif result.success:
                status = "failed"
                reason = "its report could not be read"
            else:
                status = "skipped" if result.skipped else "failed"
                # The JVM's warnings about its own internals are no reason.
                lines = [
                    line
                    for line in str(result.command_output or "").splitlines()
                    if line.strip() and not line.startswith("WARNING:")
                ]
                reason = relative_in_text(" ".join(lines), target) or "it gave no reason"
        run["status"] = status
        run["reason"] = reason
        verb = "was skipped" if status == "skipped" else "failed"
        not_assessed.append(
            f"kosi memory-safety: the pass{label} {verb} ({reason}); "
            "the Kotlin code is not assessed"
        )
    return runs


def _inside(path: str, root: str) -> bool:
    """Whether ``path`` lies inside ``root``, comparing real paths."""
    real_path = os.path.realpath(path)
    real_root = os.path.realpath(root)
    try:
        return os.path.commonpath([real_path, real_root]) == real_root
    except ValueError:
        return False


def _memory_safety_excludes(ctx, tree: str) -> Tuple[List[str], List[str]]:
    """The directories atom leaves out of one tree's run, and the ones it
    could not be told to leave out.

    The install directories under the tree hold dependencies, which the
    dependency runs read one package at a time and attribute to their
    package; the application run must not read them as the application's
    code. The reports directory is left out when it sits inside the tree,
    as the default ``./reports`` of a scan started in the tree does. atom
    takes the list comma-separated, so a directory whose path carries a
    comma is returned as the second list instead."""
    excludes = memory_safety_lib.install_dirs(tree)
    reports_dir = str(getattr(ctx, "reports_dir", "") or "")
    if reports_dir and os.path.isdir(reports_dir) and _inside(reports_dir, tree):
        excludes.append(os.path.abspath(reports_dir))
    kept = [path for path in excludes if "," not in path]
    refused = [path for path in excludes if "," in path]
    return kept, refused


#: File times on some filesystems (NTFS among them) come from a coarser clock
#: than time.time(), so a file written just after the scan started can carry
#: a time a little before it. Two seconds covers that and is far shorter
#: than any earlier scan could be.
_MTIME_SLACK = 2.0


def _cdxgen_atom_file(ctx, scan, root: "_MemorySafetyRoot") -> Optional[str]:
    """The atom file this scan's own cdxgen run wrote for ``root``, or None.

    cdxgen builds the atom of a C or C++ project when it runs atom for
    the reachability slices, and the scan moves it to
    ``analysis/atom/<type>/<token>/c-app.atom``. The file is looked up by
    that path only, for this scan's project types, and only when this scan
    ran cdxgen and wrote the file after it started: a file an earlier scan
    left in the reports directory is never read as this one's. Nothing
    reads the version of the atom that built it; a file ``--reuse-atom``
    cannot load falls back to a fresh build."""
    from depscan.lib.scan_directory import ANALYSIS_DIR

    args = getattr(ctx, "args", None)
    if args is not None and _reads_stored_analysis(args):
        return None
    reports_dir = str(getattr(ctx, "reports_dir", "") or "")
    if not reports_dir:
        return None
    types = [str(scan.project_type or "")] + [
        str(ptype) for ptype in getattr(ctx, "project_types", None) or [] if ptype
    ]
    started = float(getattr(ctx, "started_at", 0) or 0)
    for ptype in dict.fromkeys(t for t in types if t):
        parts = [reports_dir, ANALYSIS_DIR, "atom"]
        if root.unit:
            parts.append(root.unit)
        parts += [ptype, root.token, CDXGEN_ATOM_FILE]
        candidate = os.path.join(*parts)
        try:
            if os.path.isfile(candidate) and os.path.getmtime(candidate) >= started - _MTIME_SLACK:
                return candidate
        except OSError:
            continue
    return None


@dataclass
class _AtomRunReport:
    """One atom memory-safety run over one directory, as the stage records
    it."""

    #: The adapter result, or None when the run gave nothing to read.
    result: Optional["AdapterResult"] = None
    caveats: List[Dict[str, str]] = field(default_factory=list)
    targets: List[str] = field(default_factory=list)
    #: Why the directory's files are not assessed, when they are not.
    reason: Optional[str] = None
    #: ``completed``, ``timed-out``, ``failed`` or ``unreadable``.
    outcome: str = "completed"
    #: The facts of the run for the manifest entry's ``run`` object.
    run: Dict[str, Any] = field(default_factory=dict)
    #: atom's usages and callsites records over the atom file this run
    #: built, when the scan held no usage slices of its own.
    usages: Optional["AdapterResult"] = None


def _scan_relative(ctx, path: Optional[str]) -> Optional[str]:
    """``path`` relative to the scan directory, or None outside it."""
    return _relative_path(path, ctx.reports_dir) if path else None


def _scan_relative_arg(ctx, arg: str) -> str:
    """One command-line argument for the manifest: a path under the scan
    directory is written relative to it, and any other absolute path (the
    scanned tree) is written as its base name, so the record carries no
    machine path."""
    if not os.path.isabs(arg):
        return arg
    relative = _scan_relative(ctx, arg)
    return relative or os.path.basename(arg.rstrip(os.sep)) or arg


def _remove_stale(*paths: str) -> None:
    """Remove the outputs an earlier run left at these paths, so a run that
    writes nothing is never read as one that wrote them."""
    for path in paths:
        try:
            if os.path.isfile(path):
                os.remove(path)
        except OSError:
            pass


def _memory_safety_atom(
    ctx,
    scan,
    *,
    tree: str,
    producer_dir: str,
    stem: str,
    subject: str,
    options: "memory_safety_lib.MemorySafetyOptions",
    atom_version: str,
    with_edga: bool,
    bom_file: Optional[str],
    excludes: List[str],
    timeout_ms: int,
    language: str,
    purl: Optional[str] = None,
    reuse_from: Optional[str] = None,
    compile_commands: Optional[str] = None,
    bom_components: Optional[List[dict]] = None,
) -> _AtomRunReport:
    """One ``atom memory-safety`` run over ``tree``, read into an adapter
    result.

    Every file the run writes or reads on its own lands in
    ``producer_dir``, never in the scanned tree: the atom file, the
    findings JSON, the parse report, the SARIF, the AST cache and, when
    the scan has no BOM, the empty BOM atom reads instead of one in the
    tree. ``reuse_from`` names an atom file this scan's cdxgen run built;
    atom loads it with ``--reuse-atom`` and a run that cannot is repeated
    as a fresh build. A run ``ATOM_TIMEOUT`` stopped, a run that failed,
    and a findings document that cannot be read leave the directory not
    assessed, with the reason. A complete run reads the findings by shape,
    turns the parse report's files into coverage gaps, keeps the report's
    per-unit settings for the manifest, and renders atom's SARIF from the
    same atom file for the scan directory.

    ``purl`` attributes every finding the vendored paths do not to that
    package, as a dependency run does.
    """

    report = _AtomRunReport()
    atom_file = os.path.join(producer_dir, f"{stem}.atom")
    findings_file = os.path.join(producer_dir, f"{stem}-memory-safety.json")
    parse_report_file = os.path.join(producer_dir, f"{stem}-parse-report.json")
    sarif_file = os.path.join(producer_dir, f"{stem}-memory-safety.sarif")
    cache_dir = os.path.join(producer_dir, f"{stem}-cache")
    _remove_stale(atom_file, findings_file, parse_report_file, sarif_file)
    if not bom_file:
        bom_file = memory_safety_lib.write_empty_bom(os.path.join(producer_dir, "no-bom.json"))
    run: Dict[str, Any] = {
        "inputName": os.path.basename(os.path.abspath(tree)),
        "language": language,
        "budgetMs": timeout_ms,
        "findings": _scan_relative(ctx, findings_file),
    }
    if purl:
        run["purl"] = purl
    report.run = run
    started = time.monotonic()

    def _atom(reuse: Optional[str], budget_ms: int, output_format: str = "json"):
        args = memory_safety_lib.build_atom_args(
            language=language,
            tree=tree,
            findings_file=findings_file if output_format == "json" else sarif_file,
            atom_file=reuse or atom_file,
            parse_report_file=parse_report_file if output_format == "json" else None,
            bom_file=bom_file,
            cache_dir=cache_dir,
            options=options,
            excludes=excludes,
            output_format=output_format,
            reuse_atom=bool(reuse),
            with_edga=with_edga,
            compile_commands=compile_commands,
        )
        return memory_safety_lib.run_atom(args, work_dir=producer_dir, timeout_ms=budget_ms)

    used_atom = atom_file
    result = None
    if reuse_from:
        result = _atom(reuse_from, timeout_ms)
        if result.timed_out or result.returncode == 0:
            used_atom = reuse_from
            run["atom"] = "reused"
            run["reusedFrom"] = _scan_relative(ctx, reuse_from)
        else:
            run["reuseFailed"] = f"atom exited {result.returncode} on --reuse-atom"
            _remove_stale(findings_file, parse_report_file)
            result = None
    if result is None:
        elapsed = int((time.monotonic() - started) * 1000)
        # The fresh build gets what the failed reuse attempt left of the
        # budget; a spent budget ends as a timeout, never as extra time.
        result = _atom(None, max(timeout_ms - elapsed, 1))
        run["atom"] = "built"
    try:
        return _read_atom_run(
            ctx,
            report,
            result,
            subject=subject,
            purl=purl,
            timeout_ms=timeout_ms,
            findings_file=findings_file,
            parse_report_file=parse_report_file,
            sarif_file=sarif_file,
            atom_file=atom_file,
            used_atom=used_atom,
            tree=tree,
            atom_version=atom_version,
            bom_components=bom_components,
            render_sarif=lambda budget: _atom(used_atom, budget, output_format="sarif"),
            started=started,
        )
    finally:
        # The AST cache served this run only; the scan directory keeps the
        # outputs, not the cache.
        shutil.rmtree(cache_dir, ignore_errors=True)


def _read_atom_run(
    ctx,
    report: _AtomRunReport,
    result,
    *,
    subject: str,
    purl: Optional[str],
    timeout_ms: int,
    findings_file: str,
    parse_report_file: str,
    sarif_file: str,
    atom_file: str,
    used_atom: str,
    tree: str,
    atom_version: str,
    bom_components: Optional[List[dict]],
    render_sarif: Callable[[int], Any],
    started: float,
) -> _AtomRunReport:
    """The outcome of one atom run, read into ``report``: see
    :func:`_memory_safety_atom`."""
    from analysis_lib.evidence.adapters import memory_safety as memory_safety_adapter

    run = report.run
    run["exitCode"] = result.returncode
    for name, pattern in (("profiles", _PROFILES_LINE_RE), ("defines", _DEFINES_LINE_RE)):
        match = pattern.search(result.output or "")
        if match:
            run[name] = match.group(1).strip()
    if result.timed_out:
        run["status"] = report.outcome = "timed-out"
        report.caveats.append(
            {
                "kind": "timeout" if not purl else "budget",
                "detail": (
                    f"the memory-safety run of {subject} did not finish within its "
                    f"budget ({timeout_ms} ms) and was stopped"
                ),
            }
        )
        report.reason = (
            f"the memory-safety run of {subject} did not finish within its budget and was "
            "stopped; its files are not assessed"
        )
        return report
    if result.returncode != 0:
        run["status"] = report.outcome = "failed"
        report.caveats.append(
            {
                "kind": "coverage-gap",
                "detail": (
                    f"the memory-safety run of {subject} exited {result.returncode}; its "
                    "findings are not assessed"
                ),
            }
        )
        report.reason = (
            f"the memory-safety run of {subject} exited {result.returncode}; its files are "
            "not assessed"
        )
        return report
    findings_text = _read_report_text(findings_file)
    if findings_text is None:
        run["status"] = report.outcome = "unreadable"
        report.caveats.append(
            {
                "kind": "coverage-gap",
                "detail": f"the findings document of {subject} could not be read",
            }
        )
        report.reason = (
            f"the findings document of {subject} could not be read; its files are not assessed"
        )
        return report
    parse_report = _read_json_file(parse_report_file)
    adapter_result = memory_safety_adapter.extract(
        findings_text,
        source=_scan_relative(ctx, findings_file) or os.path.basename(findings_file),
        producer_version=atom_version or "",
        source_root=tree,
        bom_components=bom_components,
        parse_report=parse_report if isinstance(parse_report, dict) else None,
        attribution_purl=purl,
    )
    if adapter_result.status != "completed":
        run["status"] = report.outcome = "unreadable"
        report.caveats.append(
            {
                "kind": "coverage-gap",
                "detail": adapter_result.reason or f"the findings of {subject} were not assessed",
            }
        )
        report.reason = adapter_result.reason or (
            f"the findings of {subject} could not be read; its files are not assessed"
        )
        return report
    run["status"] = "completed"
    report.result = adapter_result
    report.caveats.extend(
        {"kind": caveat.kind, "detail": caveat.detail}
        for caveat in adapter_result.caveats or []
        if caveat.kind == "record-skipped"
    )
    gaps, gap_problem = _parse_report_gaps(subject, parse_report, tree)
    if gap_problem:
        report.caveats.append({"kind": "coverage-gap", "detail": gap_problem})
    report.caveats.extend(_parse_gap_caveats(f"{purl} " if purl else "", gaps))
    units = memory_safety_adapter.parse_units(parse_report, source_root=tree)
    if units is not None:
        run["units"] = units
    if os.path.isfile(parse_report_file):
        run["parseReport"] = _scan_relative(ctx, parse_report_file)
    if os.path.isfile(used_atom) and used_atom == atom_file:
        run["atomFile"] = _scan_relative(ctx, atom_file)
    # atom writes one format per run, so the SARIF is a second render of
    # the same atom file: the overlay atom already ran is read back, not
    # run again, when atom built the file here.
    remaining = timeout_ms - int((time.monotonic() - started) * 1000)
    if remaining < memory_safety_lib.MIN_PACKAGE_BUDGET_MS:
        run["sarif"] = "not written: the run's budget was spent"
    else:
        sarif_run = render_sarif(remaining)
        if sarif_run.returncode == 0 and not sarif_run.timed_out and os.path.isfile(sarif_file):
            run["sarif"] = _scan_relative(ctx, sarif_file)
        else:
            _remove_stale(sarif_file)
            ending = (
                "ran out of budget" if sarif_run.timed_out else f"exited {sarif_run.returncode}"
            )
            run["sarif"] = f"not written: the SARIF render {ending}"
    for path in (findings_file, parse_report_file, sarif_file, atom_file):
        if os.path.isfile(path):
            report.targets.append(_scan_relative(ctx, path) or os.path.basename(path))
    return report


def _memory_safety_root_run(
    ctx,
    scan,
    root: "_MemorySafetyRoot",
    options: "memory_safety_lib.MemorySafetyOptions",
    atom_version: str,
    with_edga: bool,
) -> Tuple[_AtomRunReport, "memory_safety_lib.NativeSources"]:
    """The atom run of one application root: ``-l cpp`` when the root
    holds any C++ (the C++ front end reads C too), else ``-l c``; the
    root's compilation database when it carries one, or one CMake exports
    when the user allowed the configure step; the atom file this scan's
    cdxgen run built when there is one and nothing atom would have to
    leave out of it; and the install directories and an in-tree reports
    directory excluded."""
    from depscan.lib.bom import analysis_producer_dir

    sources = memory_safety_lib.find_native_sources(root.root)
    language = sources.language()
    timeout_ms = memory_safety_lib.atom_timeout_ms()
    producer_dir = analysis_producer_dir(
        str(ctx.reports_dir), "memory-safety", str(scan.project_type), root.token, root.unit
    )
    stem = f"{language}-{root.token}"
    excludes, refused = _memory_safety_excludes(ctx, root.root)
    compile_commands = memory_safety_lib.find_compile_commands(root.root)
    compile_source = "found" if compile_commands else None
    if not compile_commands and options.allow_configure:
        compile_commands = memory_safety_lib.export_compile_commands_cmake(
            root.root,
            os.path.join(producer_dir, f"{stem}-cmake-build"),
            min(timeout_ms, 10 * 60 * 1000),
        )
        compile_source = "exported" if compile_commands else "configure-failed"
    # The cdxgen atom was built without dep-scan's exclusions and with the
    # tree's own AST cache, so it is reused only for a tree where neither
    # matters: no install or reports directory to leave out, and no .chen
    # directory the tree held before the scan.
    reuse_from = _cdxgen_atom_file(ctx, scan, root)
    reuse_refused = None
    if reuse_from:
        chen_before = getattr(ctx, "chen_dirs_before", None)
        if excludes or refused:
            reuse_refused = "the tree holds directories the run excludes"
        elif chen_before is None or any(_inside(path, root.root) for path in chen_before):
            reuse_refused = "the tree held an atom cache (.chen) before the scan"
        if reuse_refused:
            reuse_from = None
    bom_file = root.bom_files[0] if root.bom_files else None
    report = _memory_safety_atom(
        ctx,
        scan,
        tree=root.root,
        producer_dir=producer_dir,
        stem=stem,
        subject=root.label,
        options=options,
        atom_version=atom_version,
        with_edga=with_edga,
        bom_file=bom_file,
        excludes=excludes,
        timeout_ms=timeout_ms,
        language=language,
        reuse_from=reuse_from,
        compile_commands=compile_commands,
        bom_components=_memory_safety_bom_components(scan),
    )
    report.run["directory"] = root.label
    report.run["compileCommands"] = compile_source or "none, --auto-defines"
    if reuse_refused:
        report.run["reuseRefused"] = reuse_refused
    if excludes:
        report.run["excluded"] = sorted(
            _relative_path(path, root.root) or os.path.basename(path) for path in excludes
        )
    if refused:
        report.caveats.append(
            {
                "kind": "coverage-gap",
                "detail": (
                    f"{len(refused)} install or reports director(ies) under {root.label} have a "
                    "comma in their path, which atom's exclude list cannot carry; their files "
                    "were analysed as the application's"
                ),
            }
        )
    atom_file = os.path.join(producer_dir, f"{stem}.atom")
    if (
        report.result is not None
        and report.run.get("atom") == "built"
        and os.path.isfile(atom_file)
        and not _has_usage_evidence(ctx, scan, root)
    ):
        _memory_safety_usages(
            ctx,
            scan,
            report,
            root=root,
            atom_file=atom_file,
            producer_dir=producer_dir,
            stem=stem,
            language=language,
            timeout_ms=timeout_ms,
            atom_version=atom_version,
        )
    return report, sources


def _has_usage_evidence(ctx, scan, root: "_MemorySafetyRoot") -> bool:
    """Whether the scan already holds atom usage slices for this root.

    The inventory stage's cdxgen run writes them under
    ``slices/<type>/<token>/``, and the reachability step reads them into
    the type's atom result; either one means the call evidence exists and
    atom is not asked for it a second time.
    """
    atom = scan.adapter_results.get("atom")
    if atom is not None and atom.status == "completed" and atom.records:
        return True
    parts = [str(ctx.reports_dir), scan_directory.SLICES_DIR]
    if root.unit:
        parts.append(root.unit)
    parts += [str(scan.project_type), root.token]
    directory = os.path.join(*parts)
    try:
        names = os.listdir(directory)
    except OSError:
        return False
    return any(
        "usages.slices" in name and os.path.getsize(os.path.join(directory, name)) > 0
        for name in names
    )


def _memory_safety_usages(
    ctx,
    scan,
    report: _AtomRunReport,
    *,
    root: "_MemorySafetyRoot",
    atom_file: str,
    producer_dir: str,
    stem: str,
    language: str,
    timeout_ms: int,
    atom_version: str,
) -> None:
    """atom's usages and callsites slices over the atom file the
    memory-safety run built, read by the atom adapter.

    A tree with no package manifest never reaches the inventory stage, so
    cdxgen wrote no slices and the reach join has no calls to read. atom
    loads its own atom file (``--reuse-atom``), so the graph is not parsed
    again; the usages slices go to ``<stem>-usages.slices.json`` and the
    callsites slices to ``<stem>-callsites.slices.json`` beside it. The run
    is recorded under the atom run's ``usages`` key with its arguments and
    outcome, and a failure is a not-assessed reason, never a lost
    memory-safety result. atom states a call only when an argument carries
    data from a parameter or a local, so a call written with a literal or
    an index expression as its argument has no edge in these slices.
    """
    from analysis_lib.evidence.adapters import atom as atom_adapter

    usages_file = os.path.join(producer_dir, f"{stem}-usages.slices.json")
    callsites_file = os.path.join(producer_dir, f"{stem}-callsites.slices.json")
    cache_dir = os.path.join(producer_dir, f"{stem}-usages-cache")
    _remove_stale(usages_file, callsites_file)
    args = [
        "usages",
        "-l",
        language,
        "--reuse-atom",
        "--no-build-tools",
        "-o",
        os.path.abspath(atom_file),
        "-s",
        os.path.abspath(usages_file),
        "--also-callsites",
        os.path.abspath(callsites_file),
        "--cache-dir",
        os.path.abspath(cache_dir),
        os.path.abspath(root.root),
    ]
    run: Dict[str, Any] = {
        "command": "atom " + " ".join(_scan_relative_arg(ctx, arg) for arg in args),
        "usages": _scan_relative(ctx, usages_file),
        "callsites": _scan_relative(ctx, callsites_file),
    }
    report.run["usages"] = run
    budget_ms = max(timeout_ms // 4, memory_safety_lib.MIN_PACKAGE_BUDGET_MS)
    try:
        result = memory_safety_lib.run_atom(args, work_dir=producer_dir, timeout_ms=budget_ms)
    finally:
        shutil.rmtree(cache_dir, ignore_errors=True)
    run["exitCode"] = result.returncode
    reason = None
    if result.timed_out:
        run["status"] = "timed-out"
        reason = (
            f"the usages run of {root.label} did not finish within its budget; "
            "the reach of its memory-safety findings is not assessed"
        )
    elif result.returncode != 0:
        run["status"] = "failed"
        reason = (
            f"the usages run of {root.label} exited {result.returncode}; "
            "the reach of its memory-safety findings is not assessed"
        )
    elif not os.path.isfile(usages_file):
        run["status"] = "unreadable"
        reason = (
            f"the usages run of {root.label} wrote no slices; "
            "the reach of its memory-safety findings is not assessed"
        )
    if reason:
        _remove_stale(usages_file, callsites_file)
        run["reason"] = reason
        report.caveats.append({"kind": "coverage-gap", "detail": reason})
        report.run["usages"] = run
        return
    paths = [path for path in (usages_file, callsites_file) if os.path.isfile(path)]
    adapted = atom_adapter.extract(
        [],
        producer_version=atom_version or "unknown",
        usages_files=[usages_file],
        callsites_files=[callsites_file] if os.path.isfile(callsites_file) else None,
        scan_dir=str(ctx.reports_dir),
        source_root=root.root,
    )
    if adapted.status != "completed":
        run["status"] = "unreadable"
        run["reason"] = adapted.reason or "the usages slices could not be read"
        report.caveats.append(
            {
                "kind": "coverage-gap",
                "detail": (
                    f"the usages slices of {root.label} could not be read ({run['reason']}); "
                    "the reach of its memory-safety findings is not assessed"
                ),
            }
        )
        return
    run["status"] = "completed"
    report.usages = adapted
    # The slices count as read for this scan: the reachability step's own
    # read of the slices under the scan directory skips these paths.
    ctx.atom_results[tuple(os.path.realpath(path) for path in paths)] = adapted
    for path in paths:
        report.targets.append(_scan_relative(ctx, path) or os.path.basename(path))


def stage_memory_safety(ctx, scan) -> bool:
    """Run the C and C++ memory-safety scan for this project type, when the
    check was requested.

    The stage runs atom's ``memory-safety`` command directly (cdxgen does
    not run it), once per tree per scan whatever the number of project
    types, maps its findings into ``memory-safety`` findings, and turns
    every file atom left out or partly read into a not-assessed entry.
    With ``--memory-safety-deps`` it also runs atom on every installed
    dependency directory that carries C or C++ sources, whether or not
    the application has any, each package under its own budget and all of
    them under a shared one. The unsafe-boundary inventory of the scan's
    BOM documents is read here too, as informational findings a policy can
    filter out, whatever the tree's languages.

    The binaries are blint's. A binary target, or a source tree whose scan
    asked for the binary check, is read here through the memory-safety
    documents the review wrote, and the statements they make about what
    they left out are the entry's; atom never runs for a binary target.

    Returns False when the check was not requested, so the manifest records
    the stage as skipped rather than silent. The entry's status comes from
    what the runs read: ``completed`` when every run that applied finished
    and was read, a clean run included; ``failed`` when an application
    run did not finish or could not be read but other records were;
    ``not-assessed`` when nothing was read, with the reason; and
    ``not-applicable`` when the tree holds no C or C++ source, no
    dependency run was asked for, the BOM carries no boundary and no
    binary's memory-safety document was read. How
    each run was configured goes to the entry's ``run`` object, never to
    its caveats, which state only what was not assessed.
    """
    if not ctx.depscan_options.get("memory_safety"):
        return False
    registry = analyzers_lib.default()
    spec = registry.by_name("memory-safety")
    if spec is None:  # pragma: no cover - the shipped registry carries it
        return False
    bom_files = list(getattr(scan, "bom_files", None) or [])
    tree, no_tree_reason = _memory_safety_tree(ctx)
    not_assessed: List[str] = []
    # Before the boundary inventory, which reads the report kosi writes.
    kosi_runs = _run_kosi_memsafe_pass(ctx, scan, tree, not_assessed)
    boundary = boundary_inventory.boundary_result(ctx, scan, bom_files)
    target = _scan_target_info(ctx, scan)
    options = _memory_safety_options(ctx)
    atom_version = _doctor_analyzer_version("atom", ctx)
    with_edga = False
    if ctx.doctor_report is not None:
        edga = ctx.doctor_report.tools_by_name().get("edga")
        with_edga = bool(edga and edga.usable)
    deps_requested = bool(ctx.depscan_options.get("memory_safety_deps"))
    results: List[AdapterResult] = []
    caveats: List[Dict[str, str]] = _gap_caveats(not_assessed)
    targets: List[str] = []
    atom_runs: List[Dict[str, Any]] = []
    usage_results: List[AdapterResult] = []
    run_info: Dict[str, Any] = {"pluginRuns": kosi_runs} if kosi_runs else {}
    applies = registry.applies_to(spec, target)
    if boundary is not None:
        caveats.extend(
            {"kind": caveat.kind, "detail": caveat.detail} for caveat in boundary.caveats
        )
        if boundary.records:
            results.append(boundary)
    results.extend(
        _plugin_memsafe_results(ctx, scan, tree, options, caveats, targets, not_assessed, run_info)
    )
    # A kosi run with no finding and no gap is a clean result, which leaves
    # no record to show for it.
    kosi_assessed = any(run["status"] == "completed" for run in kosi_runs) and not any(
        reason.startswith("kosi memory-safety:") for reason in not_assessed
    )
    blint_results, suppressed_count = _blint_memsafe_results(ctx, scan, not_assessed, caveats)
    results.extend(blint_results)
    if no_tree_reason and (target.kind in ("bom", "bom-dir")):
        # A scan of stored BOMs reads the boundary inventory from them, but
        # atom has no tree: that is a gap, never "no C or C++ sources".
        not_assessed.append(no_tree_reason)
        caveats.append({"kind": "coverage-gap", "detail": no_tree_reason})
    elif not (applies or deps_requested or kosi_assessed or any(r.records for r in results)):
        gaps = boundary_inventory.gap_details(boundary)
        # The plugins' own statements about their runs join the reason, so a
        # stage whose every producer said why it did not assess the code
        # never reads as not applicable to it.
        gaps.extend(reason for reason in not_assessed if reason)
        entry = _manifest_entry(
            ctx,
            scan,
            spec,
            status="not-assessed" if gaps else "not-applicable",
            reason="; ".join(gaps)
            if gaps
            else (
                "the scan's tree holds no C or C++ sources, which gives the "
                "memory-safety analyzer nothing to read"
            ),
            caveats=caveats,
        )
        if run_info:
            entry["run"] = run_info
        put_analyzer_entry(ctx, scan, entry)
        scan.not_assessed.extend(not_assessed)
        return True
    root_failures: List[str] = []
    covered_by = None
    # atom reads sources. A binary target applies to the analyzer through
    # the documents blint's pipeline wrote, and runs no atom pass.
    reads_sources = analyzers_lib.memory_safety_reads_sources(target)
    if applies and reads_sources and not no_tree_reason:
        for root in _memory_safety_root_runs(ctx, scan):
            key = os.path.realpath(root.root)
            earlier = ctx.memory_safety_trees.get(key)
            if earlier is not None:
                covered_by = earlier
                continue
            if not memory_safety_lib.has_native_sources(root.root):
                continue
            ctx.memory_safety_trees[key] = str(scan.project_type or "")
            report, _sources = _memory_safety_root_run(
                ctx, scan, root, options, atom_version, with_edga
            )
            atom_runs.append(report.run)
            caveats.extend(report.caveats)
            targets.extend(report.targets)
            if report.result is not None:
                results.append(report.result)
            if report.usages is not None:
                usage_results.append(report.usages)
            if report.reason:
                not_assessed.append(f"{root.label}: {report.reason}")
                root_failures.append(f"{root.label}: {report.reason}")
    if deps_requested and reads_sources and tree and not no_tree_reason:
        deps_key = "deps:" + os.path.realpath(tree)
        earlier = ctx.memory_safety_trees.get(deps_key)
        if earlier is not None:
            covered_by = covered_by or earlier
        else:
            ctx.memory_safety_trees[deps_key] = str(scan.project_type or "")
            run_info["dependencies"] = _memory_safety_deps_run(
                ctx,
                scan,
                tree,
                options,
                atom_version,
                with_edga,
                results,
                caveats,
                targets,
                not_assessed,
                atom_runs,
            )
    if atom_runs:
        run_info["atomRuns"] = atom_runs
    if options.memory_api_config and atom_runs:
        run_info["memoryApiConfig"] = {
            "name": os.path.basename(options.memory_api_config),
            "sha256": _file_digest(options.memory_api_config) or "unreadable",
        }
    ran_anything = bool(atom_runs) or kosi_assessed or any(r.records for r in results)
    if covered_by is not None and not ran_anything and not not_assessed:
        put_analyzer_entry(
            ctx,
            scan,
            _manifest_entry(
                ctx,
                scan,
                spec,
                status="not-applicable",
                reason=(
                    f"the memory-safety analysis of this tree ran once for the scan, and the "
                    f"{covered_by} project type's entry accounts for it"
                ),
                caveats=caveats,
            ),
        )
        return True
    read_results = [result for result in results if result is not None]
    completed_runs = [run for run in atom_runs if run.get("status") == "completed"]
    if not (
        completed_runs
        or kosi_assessed
        or any(_memsafe_assessed(result) for result in read_results)
    ):
        reason = "; ".join(not_assessed) or (
            "the memory-safety analysis produced no readable findings document"
        )
        entry = _manifest_entry(
            ctx, scan, spec, status="not-assessed", reason=reason, caveats=caveats
        )
        if run_info:
            entry["run"] = run_info
        put_analyzer_entry(ctx, scan, entry)
        scan.not_assessed.extend(not_assessed)
        return True
    from analysis_lib.findings import memory_safety_convert as memory_safety_convert_lib

    records = [record for result in read_results for record in result.records]
    combined = AdapterResult(status="completed", records=records)
    scan.adapter_results["memory-safety"] = combined
    if usage_results and scan.adapter_results.get("atom") is None:
        # The call evidence the reach join reads: atom's usages over the
        # atom file this stage built, for a tree the inventory never read.
        scan.adapter_results["atom"] = AdapterResult(
            status="completed",
            records=[record for result in usage_results for record in result.records],
            caveats=[caveat for result in usage_results for caveat in result.caveats or []],
        )
    ctx.memory_safety_ran = True
    _write_evidence_store(
        ctx,
        os.path.join(ctx.reports_dir, scan_directory.EVIDENCE_DB_FILE),
        scan.adapter_results,
    )
    findings = memory_safety_convert_lib.findings_from_memory_safety_records(records)
    status = "failed" if root_failures else "completed"
    entry = _manifest_entry(
        ctx,
        scan,
        spec,
        status=status,
        reason="; ".join(root_failures) if root_failures else None,
        findings=len(findings),
        targets=sorted(set(targets)),
        caveats=caveats,
    )
    entry["recordCount"] = len(records)
    if suppressed_count:
        # Findings blint's safe-language gate held back: not findings, and
        # not a clean result either, so the entry counts them.
        entry["suppressedCount"] = suppressed_count
    if run_info:
        entry["run"] = run_info
    put_analyzer_entry(ctx, scan, entry)
    scan.not_assessed.extend(not_assessed)
    return True


def _crypto_findings_count(scan, combined) -> int:
    """How many crypto findings the converter builds from this type's
    records: the producers' own and the cdx-audit crypto packs' annotations,
    merged where they describe the same algorithm at the same place. This
    is the count before the scan's final findings exist; the manifest keeps
    the count of the final list (see :func:`sync_finding_counts`)."""
    from analysis_lib.findings import crypto_convert as crypto_convert_lib

    records = list(combined.records)
    audit = scan.adapter_results.get("cdx-audit")
    if audit is not None:
        records.extend(audit.records)
    built = crypto_convert_lib.findings_from_crypto_records(records)
    scan.converter_finding_ids["crypto"] = {f.id for f in built}
    return len(built)


def stage_crypto(ctx, scan) -> bool:
    """Run the crypto inventory and findings pass for this project type,
    when the check was requested.

    The stage reads what the CBOM producers reported: the cryptographic
    components of the type's BOM documents, the crypto sections of the
    golem, rusi and kosi reports this scan wrote, and the ``dosai crypto``
    pass, run once per tree whatever the number of project types. It writes
    ``depscan.cbom.json`` from the scan's BOM documents, puts the records in
    the evidence store, and records the manifest entry with the
    per-producer and per-language coverage: a language a producer read is
    assessed, ``assessed, none found`` included, and every other language
    is not assessed with a reason.

    Returns False when the check was not requested, so the manifest records
    the stage as skipped rather than silent.
    """
    if not ctx.depscan_options.get("include_crypto"):
        return False
    from depscan.lib import crypto_inventory

    registry = analyzers_lib.default()
    spec = registry.by_name("crypto")
    if spec is None:  # pragma: no cover - the shipped registry carries it
        return False
    target = _scan_target_info(ctx, scan)
    bom_files = list(getattr(scan, "bom_files", None) or [])
    caveats: List[Dict[str, str]] = []
    if not bom_files and target.kind in ("bom", "bom-dir", "purl"):
        caveats.append(
            {
                "kind": "coverage-gap",
                "detail": "the scan's BOM documents could not be read, so no crypto "
                "inventory was kept",
            }
        )
    if scan.adapter_results.get("atom") is None:
        # The flow answers read atom's records, and a scan with reachability
        # off has none, because enrichment skipped the adapter. The slices
        # cdxgen wrote for the research BOM profile are already on disk, so
        # the adapter reads them here rather than leaving every flow answer
        # unanchored; a scan whose cdxgen wrote no slices keeps the
        # not-assessed reason it always gave.
        reachability_options = ReachabilityAnalysisKV(
            project_types=[scan.project_type],
            src_dir=ctx.src_dir,
            bom_dir=scan.bom_dir or ctx.reports_dir,
            require_multi_usage=ctx.depscan_options.get("require_multi_usage", False),
            source_tags=ctx.depscan_options.get("source_tags"),
            sink_tags=ctx.depscan_options.get("sink_tags"),
            evidence_file=os.path.join(ctx.reports_dir, scan_directory.EVIDENCE_DB_FILE),
            source_root=ctx.source_root,
        )
        scan.adapter_results["atom"] = _attribute_atom_result(
            ctx, scan, _atom_adapter_result(ctx, scan, reachability_options)
        )
    combined, run, stage_caveats, detected = crypto_inventory.crypto_result(ctx, scan, bom_files)
    caveats.extend(stage_caveats)
    completed = [
        name
        for name, block in run.items()
        if isinstance(block, dict) and block.get("status") == "completed"
    ]
    hard_failures = [
        name
        for name, block in run.items()
        if isinstance(block, dict) and block.get("status") == "failed"
    ]
    if combined is not None:
        scan.adapter_results["crypto"] = combined
        ctx.crypto_ran = True
        _write_evidence_store(
            ctx,
            os.path.join(ctx.reports_dir, scan_directory.EVIDENCE_DB_FILE),
            scan.adapter_results,
        )
    cbom = crypto_inventory.write_cbom(ctx, scan, sorted(ctx.crypto_bom_files | set(bom_files)))
    ctx.crypto_bom_files.update(bom_files)
    findings_count = None
    if combined is not None:
        findings_count = _crypto_findings_count(scan, combined)
    if completed:
        status = "completed"
        reason = None
    elif hard_failures:
        status = "failed"
        reason = "; ".join(
            f"{name}: {run[name].get('reason')}"
            for name in hard_failures
            if run[name].get("reason")
        )
    else:
        status = "not-assessed"
        reason = (
            "; ".join(
                f"{name}: {block.get('reason') or 'produced nothing readable'}"
                for name, block in sorted(run.items())
                if isinstance(block, dict)
            )
            or "no crypto producer ran for this scan"
        )
    entry = _manifest_entry(
        ctx,
        scan,
        spec,
        status=status,
        reason=reason,
        findings=findings_count,
        caveats=caveats,
    )
    entry["run"] = {
        "producers": run,
        "coverage": crypto_inventory.coverage_block(run, [str(scan.project_type or "")], detected),
    }
    if cbom:
        entry["cbom"] = cbom
    put_analyzer_entry(ctx, scan, entry)
    return True


def _memory_safety_deps_run(
    ctx,
    scan,
    tree: str,
    options: "memory_safety_lib.MemorySafetyOptions",
    atom_version: str,
    with_edga: bool,
    results: List["AdapterResult"],
    caveats: List[Dict[str, str]],
    targets: List[str],
    not_assessed: List[str],
    atom_runs: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Run the memory-safety scan on the installed dependency directories
    of ``tree`` that carry C or C++ sources, and extend the stage's
    collections. Returns the dependency facts for the entry's ``run``
    object.

    The packages come from cdxgen's records of where each one is installed
    (:func:`memory_safety_lib.package_dirs_with_native_sources`); the scan
    never installs anything to get here, and a tree without installs
    reports its native dependencies as not assessed. At most
    :data:`memory_safety_lib.MAX_DEPENDENCY_PACKAGES` packages run, in the
    BOM's order, and together they share a budget of
    ``ATOM_TIMEOUT`` times
    :data:`memory_safety_lib.DEPENDENCY_BUDGET_FACTOR`: each package is
    given an equal share of what is left, at most ``ATOM_TIMEOUT``, and a
    package left with less than
    :data:`memory_safety_lib.MIN_PACKAGE_BUDGET_MS` is not started. A
    package past the cap, a package the shared budget did not reach and a
    package whose run its budget stopped are budget cuts; a run that
    failed is a coverage gap of its own. Every finding a package run yields
    belongs to the package's purl unless atom named another.
    """
    from depscan.lib.bom import analysis_producer_dir

    documents = [
        document
        for document in (
            _bom_document(scan, bom_file) for bom_file in getattr(scan, "bom_files", None) or []
        )
        if isinstance(document, dict)
    ]
    packages = memory_safety_lib.package_dirs_with_native_sources(documents, tree)
    per_package_ms = memory_safety_lib.atom_timeout_ms()
    total_ms = per_package_ms * memory_safety_lib.DEPENDENCY_BUDGET_FACTOR
    summary: Dict[str, Any] = {
        "packagesFound": len(packages),
        "packageCap": memory_safety_lib.MAX_DEPENDENCY_PACKAGES,
        "budgetMs": total_ms,
    }
    if not packages:
        not_assessed.append(
            "native dependencies: the tree carries no installed dependency directory with "
            "C or C++ sources, so the native code inside dependencies is not assessed"
        )
        return summary
    to_run = packages[: memory_safety_lib.MAX_DEPENDENCY_PACKAGES]
    capped = packages[memory_safety_lib.MAX_DEPENDENCY_PACKAGES :]
    producer_dir = analysis_producer_dir(
        str(ctx.reports_dir), "memory-safety", str(scan.project_type), "deps"
    )
    cuts: List[str] = []
    failed = 0
    remaining = total_ms
    started_runs = 0
    stems: Set[str] = set()
    for index, package in enumerate(to_run):
        budget = min(per_package_ms, remaining // max(len(to_run) - index, 1))
        if budget < memory_safety_lib.MIN_PACKAGE_BUDGET_MS:
            budget = min(per_package_ms, remaining)
        if budget < memory_safety_lib.MIN_PACKAGE_BUDGET_MS:
            cuts.append(package.purl)
            not_assessed.append(
                f"{package.purl}: the dependency runs' shared budget was spent before this "
                "package's run; its files are not assessed"
            )
            continue
        stem = _safe_name(package.purl)
        if stem in stems:
            stem = f"{stem}-{index}"
        stems.add(stem)
        language = memory_safety_lib.find_native_sources(
            package.directory, package=True
        ).language()
        started = time.monotonic()
        started_runs += 1
        report = _memory_safety_atom(
            ctx,
            scan,
            tree=package.directory,
            producer_dir=producer_dir,
            stem=stem,
            subject=package.purl,
            options=options,
            atom_version=atom_version,
            with_edga=with_edga,
            bom_file=None,
            excludes=memory_safety_lib.install_dirs(package.directory),
            timeout_ms=budget,
            language=language,
            purl=package.purl,
        )
        remaining -= int((time.monotonic() - started) * 1000)
        report.run["directory"] = (
            _relative_path(package.directory, os.path.realpath(tree)) or package.name
        )
        atom_runs.append(report.run)
        caveats.extend(report.caveats)
        targets.extend(report.targets)
        if report.result is not None:
            results.append(report.result)
        if report.reason:
            not_assessed.append(f"{package.purl}: {report.reason}")
            if report.outcome == "timed-out":
                cuts.append(package.purl)
            else:
                failed += 1
    for package in capped:
        cuts.append(package.purl)
    if capped:
        shown = ", ".join(package.purl for package in capped[:5])
        more = f" and {len(capped) - 5} more" if len(capped) > 5 else ""
        not_assessed.append(
            f"native dependencies: {len(capped)} package(s) past the cap of "
            f"{memory_safety_lib.MAX_DEPENDENCY_PACKAGES} were not assessed: {shown}{more}"
        )
    summary["packagesRun"] = started_runs
    if cuts:
        summary["budgetCuts"] = len(cuts)
        caveats.append(
            {
                "kind": "budget",
                "detail": (
                    f"{len(cuts)} dependency package(s) were cut by the per-package budget, "
                    "the shared budget or the package cap, and their files are not assessed"
                ),
            }
        )
    if failed:
        summary["failed"] = failed
    return summary


def _attribute_atom_result(ctx, scan, result):
    """atom's adapter result with dep-scan's attributed usage records added.

    atom's usage records name no package. When the scan's BOM documents
    carry evinse evidence, the join is the one that evidence states: an
    occurrence cdxgen recorded in the project's BOM at the usage's own
    location (:func:`analysis_lib.reachability.attribute_atom_usages_evinse`),
    per project root. Without evidence, the join falls back to the module
    names of the records' files and packages
    (:func:`analysis_lib.reachability.attribute_atom_usages`), the only join
    a scan without evidence has. A usage record both joins left without
    purls is joined by its import or module name when exactly one component
    of its own project carries that name
    (:func:`analysis_lib.reachability.attribute_atom_usages_unique_module`);
    an ambiguous name is no join, and the record stays without purls and is
    counted. The declared version of a package whose BOM entry only
    inferred a version (:func:`analysis_lib.reachability.version_aliases`)
    is the purl any join carries. The result the adapter returned may be
    shared with another project type's scan, so a new result is returned
    and the original is not changed.
    """
    from analysis_lib.evidence import EvidenceCaveat
    from analysis_lib.evidence.adapters import AdapterResult
    from analysis_lib.evidence.adapters.evinse import build_evinse_index
    from analysis_lib.reachability import (
        alias_records,
        attribute_atom_usages,
        attribute_atom_usages_evinse,
        attribute_atom_usages_namespace,
        attribute_atom_usages_unique_module,
        attribute_php_registrations,
        composer_dev_only_purls,
        declared_component_names,
        declared_modules,
        leave_out_test_use_of_dev_packages,
        load_documents,
        version_aliases,
    )

    if result is None or result.status != "completed":
        return result
    cdxgen = scan.adapter_results.get("cdxgen")
    if cdxgen is None:
        return result
    documents = load_documents(getattr(scan, "bom_files", None))
    aliases = version_aliases(documents)
    # The evinse evidence of the scan's BOMs, one index per project root of
    # a per-project scan (keyed by the root directory) and one for every
    # other scan (keyed by the empty string), spelled the way the records
    # are: from the scanned tree.
    indexes: Dict[str, Any] = {}
    name_indexes: Dict[str, Any] = {}
    combined = None
    combined_names: Any = {}
    for bom_file in getattr(scan, "bom_files", None) or []:
        try:
            with open(bom_file, encoding="utf-8") as fp:
                document = json.load(fp)
        except (OSError, ValueError, RecursionError):
            continue
        if not isinstance(document, dict):
            continue
        project_root = _project_root_for(scan, bom_file, scan.bom_dir or ctx.reports_dir)
        names = declared_component_names([document], aliases)
        if project_root:
            combined_names.update(
                {name: set(purls) for name, purls in names.items() if name not in combined_names}
            )
        else:
            # Several BOMs of one scan that both answer for a name make the
            # name ambiguous: the purl sets are united, never replaced, so
            # the unique-module join sees every candidate.
            for name, purls in names.items():
                combined_names.setdefault(name, set()).update(purls)
        index = build_evinse_index(
            document,
            source_root=project_root or ctx.source_root,
            scan_root=_tree_root(ctx) if project_root else None,
        )
        if project_root:
            name_indexes[project_root] = names
        if index is None:
            continue
        if project_root:
            indexes[project_root] = index
        elif combined is None:
            combined = index
        else:
            combined.merge(index)
    if combined is not None:
        indexes[""] = combined
    # A per-project PHP scan also credits the packages another project
    # declares, by the autoload namespace of the class a call names.
    scan_dir = scan.bom_dir or ctx.reports_dir
    projects, project_of, declared_types = scan_directory.composer_namespace_projects(
        scan_dir, getattr(scan, "bom_files", None) or [], aliases
    )
    across, ambiguous = attribute_atom_usages_namespace(
        result.records, projects, project_of, declared_types
    )
    credited = {str(record.discriminator).split(":", 1)[1] for record in across}
    for file_name, name, purls in ambiguous:
        _mark_reach_gap(
            ctx,
            scan,
            purls,
            f"{_printable(file_name)} calls {name}, and more than one declared package answers for the call",
        )
    attributed = []
    missed: List[Any] = []
    if indexes:
        # A record's source names the slices file it came from, and the
        # file's name names its project, whose index answers for it.
        records = [*cdxgen.records, *result.records]
        attributed, _unmatched = attribute_atom_usages_evinse(
            records,
            lambda record: indexes.get(
                _project_root_for(scan, record.source, scan.bom_dir or ctx.reports_dir) or ""
            ),
            aliases,
            missed,
        )
        missed = [record for record in missed if record.id not in credited]
        if missed:
            result = AdapterResult(
                status=result.status,
                reason=result.reason,
                records=result.records,
                caveats=[
                    *result.caveats,
                    EvidenceCaveat(
                        kind="record-skipped",
                        detail=(
                            f"{len(missed)} atom usage records name no package in the BOM's "
                            "evinse evidence at their lines and were left unattributed "
                            f"rather than joined by module name{_in_files(missed)}"
                        ),
                    ),
                ],
            )
    else:
        modules = declared_modules(documents, aliases)
        attributed = attribute_atom_usages(
            alias_records([*cdxgen.records, *result.records], aliases), modules
        )
    # The records both joins left without purls get the import and module
    # name join, against the components of the record's own project only,
    # and only when exactly one component answers for the name. A record
    # whose attributed copy exists is not joined again: two copies of one
    # usage would differ only in their caveats.
    already = {
        str(record.discriminator)[len("attributed:") :]
        for record in attributed
        if record.discriminator and str(record.discriminator).startswith("attributed:")
    }
    remaining = [
        record
        for record in result.records
        if record.producer.name == "atom" and record.id not in already
    ]

    def names_for(record):
        root = _project_root_for(scan, record.source, scan.bom_dir or ctx.reports_dir)
        if root and root in name_indexes:
            return name_indexes[root]
        # A scan that ran no project of its own has the one BOM's names; a
        # per-project scan never joins a record whose project it cannot
        # name, because the rule joins against the record's own project.
        if getattr(scan, "root_results", None):
            return None
        return combined_names or None

    def file_purls(record):
        index = indexes.get(
            _project_root_for(scan, record.source, scan.bom_dir or ctx.reports_dir) or ""
        ) or indexes.get("")
        if index is None or not record.locations:
            return ()
        return index.purls_in_file(record.locations[0].file)

    missed = []
    module_joined, _module_unmatched = attribute_atom_usages_unique_module(
        remaining, names_for, aliases, file_purls, missed
    )
    missed = [record for record in missed if record.id not in credited]
    if missed:
        result = AdapterResult(
            status=result.status,
            reason=result.reason,
            records=result.records,
            caveats=[
                *result.caveats,
                EvidenceCaveat(
                    kind="record-skipped",
                    detail=(
                        f"{len(missed)} atom usage records name no module that exactly "
                        "one component of their project carries and stayed unattributed"
                        f"{_in_files(missed)}"
                    ),
                ),
            ],
        )
    joined = leave_out_test_use_of_dev_packages(
        [*result.records, *attributed, *module_joined, *across],
        composer_dev_only_purls(documents, aliases),
    )
    # The registrations with a framework of packages nothing else reached.
    documents_of = scan_directory.composer_documents_of(
        scan_dir, getattr(scan, "bom_files", None) or []
    )
    joined = [
        *joined,
        *attribute_php_registrations(joined, cdxgen.records, documents_of, aliases),
    ]
    if joined == result.records:
        return result
    return AdapterResult(
        status=result.status,
        reason=result.reason,
        records=joined,
        caveats=list(result.caveats),
    )


def _printable(name: str) -> str:
    """A name from the scanned tree with its control characters replaced, so
    that a message naming it cannot steer a terminal."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", "?", name)


def _in_files(records) -> str:
    """Up to three of the files of some records, to end a caveat with."""
    files = sorted({record.locations[0].file for record in records if record.locations})
    return f", in {_printable(', '.join(files[:3]))}" if files else ""


def _atom_adapter_result(ctx, scan, options):
    """atom's adapter result for this project type.

    atom's slices are its native output: every reachables slices file the
    language tools do not claim is atom's, as are the usages and callsites
    slices and the OpenAPI documents. The producer version comes from the
    atom that wrote the slices (:func:`_atom_producer_version`). Each
    record's ``source`` is the file's path
    relative to the directory the slices were found in, the BOM directory
    the other adapters' sources are relative to too, and the file names atom
    wrote are made relative to the scan's source root
    (:func:`_source_root`); without one, and for a path outside it, the
    adapter keeps its outside-root form, never an absolute path.
    When the scan holds no atom output at all the
    result is not assessed, with the doctor's reason when the capability is
    unavailable on this machine and the adapter's otherwise.

    Each file is read once per scan. The files no earlier project type read
    are read together, with this type's run markers (an atom run a timeout
    stopped) as timeout caveats, so the caveats stay on the records of the
    files the timed-out run wrote. The result for this type combines every
    group of files it covers: completed when every group completed, else the
    first group's not-assessed reason.
    """
    from analysis_lib.evidence.adapters import AdapterResult, not_assessed
    from analysis_lib.evidence.adapters import atom as atom_adapter

    stems = tuple(
        file_name.split(".slices", 1)[0] for file_name in reachability_slice_files().values()
    )
    # cdxgen's evidence run for a language dep-scan covers with its own tool
    # (dosai, golem, rusi, kosi) writes that tool's reports to the slices
    # paths atom is normally given: the dosai methods report lands at the
    # usages-slices-file path. Those files are the tool's business, never
    # atom's slices, whatever a universal scan's type token is. The current
    # layout carries the project on the path (slices/<type>/<token>/), so a
    # file whose project selects one of the tools is the tool's whatever its
    # name; the prefixed names of the earlier layout are still excluded by
    # their prefixes.
    from depscan.lib.bom import _REACHABILITY_TOOLS, _slices_owner_type

    tool_prefixes = tuple(
        sorted(
            {
                prefix
                for tool in _REACHABILITY_TOOLS
                for prefix in (tool.default_prefix, *tool.project_types)
            }
        )
    )

    def selects_tool(owner: Optional[str]) -> bool:
        return bool(owner and any(owner in tool.project_types for tool in _REACHABILITY_TOOLS))

    roles: Dict[str, str] = {}
    for path in options.slices_files or []:
        name = os.path.basename(path)
        owner = _slices_owner_type(path, scan.bom_dir or ctx.reports_dir)
        if selects_tool(owner):
            continue
        if name.startswith(tool_prefixes + stems):
            continue
        if "semantics.slices" in name:
            continue
        role = atom_adapter.slice_role(name)
        if role:
            roles[os.path.realpath(path)] = role
    for path in options.openapi_spec_files or []:
        roles.setdefault(os.path.realpath(path), "openapi")
    read_before = {path for group in ctx.atom_results for path in group}
    fresh = tuple(sorted(path for path in roles if path not in read_before))
    if fresh:
        # The files a per-project scan holds are named after their project
        # root, so each root's files form one group, read with that root as
        # the directory atom's relative file names start from, and carry
        # that root's run markers (an atom run a timeout stopped) as
        # caveats: one slow project's timeout never marks another project's
        # records. Any other scan keeps the type-wide group and markers.
        from depscan.lib.bom import ATOM_TIMEOUT_REASON

        root_timeouts: Dict[str, List[str]] = {}
        for root_result in getattr(scan, "root_results", None) or []:
            if any(ATOM_TIMEOUT_REASON in reason for reason in root_result.not_assessed):
                root_timeouts[root_result.root] = [ATOM_TIMEOUT_REASON]
        type_timeouts = [
            reason for reason in scan.not_assessed if reason and not reason.startswith("project ")
        ]
        groups_by_root: Dict[str, List[str]] = {}
        base = scan.bom_dir or ctx.reports_dir
        recorded = None
        for path in fresh:
            root = _project_root_for(scan, path, base)
            if root is None:
                # Another type's project: a type whose own enrichment never
                # ran (its projects held no packages) leaves its slices to
                # the next type's read. The projects file the scan already
                # wrote names that project's directory, the way the store
                # rebuild reads it, so the paths are spelled from the tree.
                if recorded is None:
                    recorded = scan_directory.read_projects(str(ctx.reports_dir))
                root = _recorded_project_root(ctx, recorded, path, base)
            groups_by_root.setdefault(root or "", []).append(path)
        for project_root, group_paths in sorted(groups_by_root.items()):

            def of_role(role, paths=group_paths):
                return [path for path in paths if roles[path] == role]

            ctx.atom_results[tuple(group_paths)] = atom_adapter.extract(
                of_role("reachables"),
                producer_version=_atom_producer_version(ctx, scan, options),
                usages_files=of_role("usages"),
                callsites_files=of_role("callsites"),
                openapi_files=of_role("openapi"),
                timeout_reasons=(
                    root_timeouts.get(project_root, []) if project_root else type_timeouts
                ),
                scan_dir=options.bom_dir,
                source_root=project_root or ctx.source_root,
                scan_root=_tree_root(ctx) if project_root else None,
            )
    groups = [result for group, result in ctx.atom_results.items() if roles.keys() & set(group)]
    if not groups:
        # No atom output at all: the doctor's reason, when it explains why
        # (cdxgen missing on this machine), says more than the adapter's.
        reason = None
        if ctx.doctor_report is not None:
            reason = doctor_lib.capability_unavailable_reason(
                doctor_lib.ANALYZER_CAPABILITIES["atom"],
                ctx.doctor_report.tools_by_name(),
                ctx.doctor_report.data,
            )
        result = not_assessed(reason) if reason else atom_adapter.extract([])
        if not reason:
            result = _unread_source_result(ctx, scan, result)
    else:
        refused = next((result for result in groups if result.status != "completed"), None)
        if refused is not None:
            result = refused
        else:
            caveats = []
            for group in groups:
                caveats.extend(c for c in group.caveats if c not in caveats)
            result = AdapterResult(
                status=groups[0].status,
                records=[record for group in groups for record in group.records],
                caveats=caveats,
            )
            result = _unread_source_result(ctx, scan, result)
    if result.status != "completed":
        # The manifest records atom's status either way. The console warns
        # only when the scan asked for what atom provides: semantic
        # reachability, or the research BOM profile on a source target.
        log = LOG.warning if _atom_gap_applies(ctx.args) else LOG.debug
        log("atom reachability was not assessed: %s", result.reason)
    return result


def _unread_source_result(ctx, scan, result):
    """``result``, or a not-assessed result when the scan asked for atom's
    slices, atom left none or only empty ones for this type, and the tree
    holds source files atom should have read. The records other types wrote
    stay on the result."""
    from analysis_lib.evidence.adapters import AdapterResult
    from depscan.lib.atom_coverage import source_languages, unread_source_reason
    from depscan.lib.bom import _slices_owner_type

    args = ctx.args
    if _atom_gap_applies(args) and scan.classmap_gaps:
        result = AdapterResult(
            status=result.status,
            reason=result.reason,
            records=result.records,
            caveats=[*result.caveats, *_classmap_caveats(scan)],
        )
    if (
        not _atom_gap_applies(args)
        or getattr(args, "bom_dir", None)
        or getattr(args, "bom", None)
        or getattr(args, "search_purl", None)
        or not ctx.source_root
        or not os.path.isdir(ctx.source_root)
    ):
        return result
    if scan.project_type == "php" and getattr(scan, "root_results", None):
        result = _php_project_gaps(ctx, scan, result)
    if any(
        _slices_owner_type(str(record.source)) in (None, scan.project_type)
        for record in result.records
    ):
        return result
    languages = source_languages(
        scan.project_type,
        ctx.source_root,
        exclusions=ExclusionSet.from_options(ctx.depscan_options),
        skipped_paths=[str(ctx.reports_dir), *_composer_library_paths(ctx)],
    )
    if not languages:
        return result
    hints = [reason for reason in scan.not_assessed if "atom" in reason]
    if "PHP" in languages and ctx.doctor_report is not None:
        tools = ctx.doctor_report.tools_by_name()
        hints += [
            f"{name}: {tools[name].reason}"
            for name in ("php", "php-parse")
            if name in tools and tools[name].reason
        ]
    return AdapterResult(
        status="not-assessed",
        reason=unread_source_reason(languages, hints),
        records=result.records,
        caveats=result.caveats,
    )


def _php_project_gaps(ctx, scan, result):
    """``result`` with a caveat for every run of a per-project PHP scan that
    could not have seen its code, whose packages are marked as reach gaps.

    One project's records do not speak for another: a project that holds PHP
    source which may call a library and has no usage or call-site record was not read, and neither was
    one whose cdxgen run failed or whose atom run was stopped. That another
    project declares the same package does not fill the gap. The run over
    the files outside every project lists no packages, so its gap is every
    Composer package of the scan."""
    from analysis_lib.evidence import EvidenceCaveat
    from analysis_lib.evidence.adapters import AdapterResult
    from analysis_lib.evidence.adapters.atom import slice_role
    from depscan.lib.atom_coverage import may_call_a_library, php_files
    from depscan.lib.bom import ATOM_TIMEOUT_REASON

    base = scan.bom_dir or ctx.reports_dir
    read = {
        _project_root_for(scan, str(record.source), base)
        for record in result.records
        if slice_role(os.path.basename(str(record.source))) in ("usages", "callsites")
    }
    exclusions = ExclusionSet.from_options(ctx.depscan_options)
    skipped = [str(ctx.reports_dir), *_composer_library_paths(ctx)]
    project_dirs = [r.root for r in scan.root_results if not r.outside]
    gaps: List[Tuple[Any, str]] = []
    for root_result in scan.root_results:
        nested = [path for path in project_dirs if path != root_result.root]
        files = (
            root_result.outside_files
            if root_result.outside
            else php_files(ctx.source_root, root_result.root, exclusions, [*skipped, *nested])
        )
        if not any(may_call_a_library(os.path.join(root_result.root, path)) for path in files):
            continue
        if not root_result.success:
            why = root_result.failure_reason or "cdxgen wrote no BOM"
        elif any(ATOM_TIMEOUT_REASON in reason for reason in root_result.not_assessed):
            why = ATOM_TIMEOUT_REASON
        elif root_result.root not in read:
            why = "atom wrote no usage or call-site records"
        else:
            continue
        gaps.append((root_result, why))
    if not gaps:
        return result
    every = {
        purl
        for purl in _bom_purls(path for r in scan.root_results for path in r.bom_files)
        if purl.startswith("pkg:composer/")
    }
    caveats = list(result.caveats)
    for root_result, why in gaps:
        if root_result.outside:
            reason = _outside_files_reason(ctx, root_result, why)
            purls = every
        else:
            reason = f"project {root_result.label} has PHP source that was not analysed: {why}"
            purls = _bom_purls(root_result.bom_files)
        _mark_reach_gap(ctx, scan, purls, reason)
        caveats.append(EvidenceCaveat(kind="coverage-gap", detail=reason))
        LOG.warning("%s.", reason)
        if reason not in root_result.not_assessed:
            root_result.not_assessed.append(reason)
    _record_projects(ctx, scan)
    return AdapterResult(
        status=result.status,
        reason=result.reason,
        records=result.records,
        caveats=caveats,
    )


def _mark_named_elsewhere(ctx, scan, result) -> None:
    """Mark the packages whose class PHP code outside their project names
    although no call to them was found there.

    A class that is only extended, or named in a string or a type, leaves no
    call in atom's slices, and cdxgen records such uses only for the packages
    of the project it reads. Test and example files are left out, as they are
    for reach."""
    from analysis_lib.reachability import counts_as_reached, longest_covering_namespace
    from analysis_lib.purls import comparable_purl
    from analysis_lib.source_files import php_test_or_example_path
    from depscan.lib.atom_coverage import php_files, php_names

    if (
        scan.project_type != "php"
        or not _atom_gap_applies(ctx.args)
        or getattr(ctx.args, "bom_dir", None)
        or not getattr(scan, "root_results", None)
        or not (ctx.source_root and os.path.isdir(ctx.source_root))
    ):
        return
    projects, _project_of, _types = scan_directory.composer_namespace_projects(
        scan.bom_dir or ctx.reports_dir, scan.bom_files, {}
    )
    if not projects:
        return
    reached = {
        comparable_purl(purl)
        for record in result.records
        if counts_as_reached(record)
        for purl in record.subject.purls
    }
    # The namespaces of a repository's projects together, so that each name is
    # looked up once however many projects there are.
    spaces: Dict[str, Dict[str, Set[str]]] = {}
    for (unit, _type, _token), (_label, declared) in projects.items():
        united = spaces.setdefault(unit, {})
        for namespace, purls in declared.items():
            united.setdefault(namespace, set()).update(purls)
    exclusions = ExclusionSet.from_options(ctx.depscan_options)
    skipped = [str(ctx.reports_dir), *_composer_library_paths(ctx)]
    project_dirs = [r.root for r in scan.root_results if not r.outside]
    covering: Dict[Tuple[str, str], Tuple[int, Set[str]]] = {}
    defined: Set[Tuple[str, str]] = set()
    named: Dict[Tuple[str, str, str], str] = {}
    for root_result in scan.root_results:
        unit = root_result.unit or ""
        own = projects.get((unit, scan.project_type, root_result.safe_name), ("", {}))[1]
        nested = [path for path in project_dirs if path != root_result.root]
        files = (
            root_result.outside_files
            if root_result.outside
            else php_files(ctx.source_root, root_result.root, exclusions, [*skipped, *nested])
        )
        for relative in files:
            path = os.path.join(root_result.root, relative)
            shown = os.path.relpath(path, ctx.src_dir).replace(os.sep, "/")
            if php_test_or_example_path(shown) is not None:
                continue
            names, classes = php_names(path)
            defined.update((unit, name) for name in classes)
            for name in sorted(names):
                if (unit, name) not in covering:
                    covering[unit, name] = longest_covering_namespace(name, spaces.get(unit, {}))
                best, purls = covering[unit, name]
                if best and longest_covering_namespace(name, own)[0] < best:
                    for purl in purls:
                        named.setdefault((unit, name, purl), shown)
    for (unit, name, purl), shown in sorted(named.items()):
        if (unit, name) in defined or comparable_purl(purl) in reached:
            continue
        _mark_reach_gap(
            ctx,
            scan,
            [purl],
            f"{_printable(shown)} names {name.rstrip(chr(92))}, which another project declares, "
            "and no call to the package was found",
        )


def _outside_files_reason(ctx, root_result, why: str) -> str:
    """Why the files outside every project were not read, naming up to
    three."""
    files = root_result.outside_files
    top = os.path.relpath(root_result.root, ctx.src_dir).replace(os.sep, "/")
    named = [path if top == "." else f"{top}/{path}" for path in files[:3]]
    more = ", ..." if len(files) > 3 else ""
    counted = "1 PHP file" if len(files) == 1 else f"{len(files)} PHP files"
    verb = "was" if len(files) == 1 else "were"
    listed = _printable(", ".join(named))
    return f"{counted} outside the project folders {verb} not read ({listed}{more}): {why}"


def _atom_gap_applies(args) -> bool:
    """Whether a missing atom result is a gap this scan asked to fill.

    A default or ci scan, or a purl, BOM or BOM directory target, never
    promised atom's slices, so their absence is not worth a warning there."""
    if getattr(args, "reachability_analyzer", None) == "SemanticReachability":
        return True
    source_target = not (
        getattr(args, "bom_dir", None)
        or getattr(args, "bom", None)
        or getattr(args, "search_purl", None)
    )
    return source_target and getattr(args, "profile", None) == "research"


def _atom_producer_version(ctx, scan, options) -> str:
    """The version of the atom that wrote this scan's slices.

    cdxgen runs the atom it bundles, which need not be the atom on the
    PATH the doctor probes, and it records the version of each tool it ran
    in the BOM's ``metadata.tools``. That entry names the producer
    whenever the BOM carries it, for a scan that ran cdxgen and for slices
    an earlier run stored alike; atom's slices name no version of their
    own. Only when no BOM names atom does a scan that ran cdxgen fall back
    to the doctor's atom version. Stored slices with no BOM naming atom
    get no version, so the records name the version ``unknown``; the local
    atom never speaks for another machine's run.
    """
    for bom_file in options.bom_files or []:
        version = bom_tool_version(_bom_document(scan, bom_file), "atom")
        if version:
            return version
    if not _reads_stored_analysis(ctx.args):
        return _doctor_analyzer_version("atom", ctx)
    return ""


def _bom_document(scan, path: str) -> Any:
    """One BOM document of this type, parsed once per type.

    The value is the parsed JSON, or the file's text when it is not JSON
    or nests deeper than the parser reaches (so cdxgen's adapter reports
    the failure as not assessed), or None when the file cannot be read. The inventory stage's evidence producers all
    read through here, so a large BOM is parsed once however many of them
    need it."""
    key = str(path)
    if key not in scan.bom_documents:
        text = _read_report_text(key)
        value: Any = text
        if text is not None:
            try:
                value = json.loads(text)
            except (ValueError, RecursionError):
                value = text
        scan.bom_documents[key] = value
    return scan.bom_documents[key]


def _doctor_analyzer_version(analyzer: str, ctx) -> str:
    """The version the doctor report read for an analyzer, or the empty
    string when there is no report or no status."""
    if ctx.doctor_report is None:
        return ""
    status = (ctx.doctor_report.tools_by_name() or {}).get(analyzer)
    return str(status.version or "") if status is not None else ""


def _scan_target_info(ctx, scan) -> "analyzers_lib.TargetInfo":
    """What the registry's ``applies`` predicates see of this type's target.

    The target kind is the one the scan's inventory paths and this type
    state: a purl search, a BOM or BOM directory (facts of the whole
    scan's arguments), then the type itself, a container alias, a binary
    type, an app type, and the source tree everything else scans. Another
    type of the same scan never decides this type's kind: a ``-t java -t
    docker`` scan's java type is a source tree."""
    args = ctx.args
    project_type = str(scan.project_type or "")
    types = {project_type.lower()} if project_type else set()
    if getattr(args, "search_purl", None):
        kind = "purl"
    elif getattr(args, "bom", None):
        kind = "bom"
    elif getattr(args, "bom_dir", None):
        kind = "bom-dir"
    elif types & CONTAINER_PROJECT_TYPES:
        kind = "container"
    elif "binary" in types:
        kind = "binary"
    elif "android" in types:
        kind = "android"
    elif "ios" in types:
        kind = "ios"
    else:
        kind = "source"
    native_root = None
    for root in _memory_safety_root_runs(ctx, scan):
        native_root = root.root
        break
    return analyzers_lib.TargetInfo(
        kind=kind,
        project_types=(project_type,) if project_type else (),
        has_boms=bool(scan.bom_files),
        has_reports=bool(scan.adapter_results),
        has_native_sources=bool(native_root and memory_safety_lib.has_native_sources(native_root)),
    )


def _analyzer_caveats(result) -> List[Dict[str, str]]:
    """One manifest entry's caveat list from an adapter result."""
    return [{"kind": caveat.kind, "detail": caveat.detail} for caveat in (result.caveats or [])]


def _gap_caveats(lines) -> List[Dict[str, str]]:
    """The caveat list for the gaps a stage stated in its own words."""
    return [{"kind": "coverage-gap", "detail": line} for line in lines or [] if line]


def _relative_path(path, base) -> Optional[str]:
    """``path`` relative to ``base`` with / separators, or None when it lies
    outside ``base`` or on another drive."""
    if not (path and base):
        return None
    below = path_below(path, base)
    if below:
        return below
    return "." if os.path.abspath(path) == os.path.abspath(base) else None


def _file_targets(ctx, scan, paths) -> List[str]:
    """The files an analyzer covered as manifest targets: each one relative
    to the scan directory, or to the BOM directory a BOM directory scan
    read, sorted and once each. A file outside both is left out, so a
    target never carries an absolute path."""
    bases = [base for base in (ctx.reports_dir, getattr(scan, "bom_dir", None)) if base]
    found = []
    for path in paths or []:
        if not (path and os.path.isfile(path)):
            continue
        for base in bases:
            relative = _relative_path(path, base)
            if relative:
                found.append(relative)
                break
    return sorted(set(found))


def _record_targets(result) -> List[str]:
    """The reports an adapter read, as its records name them: the
    record sources, which are already relative, sorted and once each."""
    if result is None:
        return []
    return sorted(
        {
            str(record.source)
            for record in result.records or []
            if getattr(record, "source", None) and not os.path.isabs(str(record.source))
        }
    )


def _not_applicable_reason(spec, target: "analyzers_lib.TargetInfo") -> str:
    """Why an analyzer does not apply to one target, in plain words."""
    return (
        f"the scan's target is a {target.kind}, which gives the {spec.name} analyzer "
        "nothing to read"
    )


def _manifest_entry(
    ctx,
    scan,
    spec,
    *,
    status,
    reason=None,
    result=None,
    findings=None,
    targets=None,
    gaps=None,
    caveats=None,
    capability=None,
):
    """One analyzer entry for the manifest, as the schema defines it.

    ``capability`` replaces the analyzer's own capability for a run that
    serves another one (the audit run for the crypto check alone).

    ``findings`` is the count the analyzer's findings converter built, and
    is written whenever the converter ran, zero included; ``targets`` are
    the files it covered. ``gaps`` are the stage's own lines, carried as
    coverage-gap caveats; ``caveats`` are whole caveat dictionaries with
    their own kinds, for a stage that states more kinds than the gap."""
    entry: Dict[str, Any] = {"name": spec.name, "status": status}
    if capability or spec.capability:
        entry["capability"] = capability or spec.capability
    project_type = getattr(scan, "project_type", None)
    if project_type:
        entry["projectType"] = project_type
    if reason:
        entry["reason"] = reason
    entry_caveats = _analyzer_caveats(result) if result is not None else []
    entry_caveats = entry_caveats + (caveats or [])
    entry_caveats = entry_caveats + _gap_caveats(gaps)
    if entry_caveats:
        entry["caveats"] = entry_caveats
    if result is not None and result.status == "completed":
        entry["recordCount"] = len(result.records)
    if findings is not None:
        entry["findingCount"] = int(findings)
    if targets:
        entry["targets"] = list(targets)
    return entry


def put_analyzer_entry(ctx, scan, entry: Dict[str, Any]) -> Dict[str, Any]:
    """Record one analyzer entry for this type, once per analyzer.

    The entry is kept on the type scan and, when the scan writes a scan
    directory, the same dictionary is listed in the manifest's
    ``analyzers``. A second entry for the same analyzer and type replaces
    the first in place, so the manifest keeps one entry per run in the
    order the analyzers were first recorded."""
    entries = getattr(scan, "analyzer_entries", None)
    if entries is None:
        entries = {}
        scan.analyzer_entries = entries
    existing = entries.get(entry["name"])
    if existing is not None:
        existing.clear()
        existing.update(entry)
        return existing
    entries[entry["name"]] = entry
    scan_dir = getattr(ctx, "scan_dir", None)
    if scan_dir is not None:
        scan_dir.record_analyzer(entry)
    return entry


def _reachability_asked(ctx, scan) -> List[str]:
    """The reachability analyzers this type asked for, in registry order:
    none when reachability is off, else the ones its project type selects."""
    analyzer = ctx.depscan_options.get("reachability_analyzer")
    if not analyzer or analyzer == "off":
        return []
    from depscan.lib.bom import reachability_analyzers_for_types

    selected = set(reachability_analyzers_for_types([scan.project_type]))
    return [name for name in analyzers_lib.default().reachability_names() if name in selected]


def _license_requested(ctx) -> bool:
    """Whether the scan asked for license analysis, the condition
    :func:`stage_analysis_licenses` runs on, the offline refusal included."""
    profile = getattr(ctx.args, "profile", None) or ""
    return bool(
        os.getenv("FETCH_LICENSE", "") in ("1", "true")
        or "license" in profile
        or getattr(ctx, "license_not_fetched_offline", False)
    )


def _blint_requested(ctx, scan) -> bool:
    """Whether this type asked for blint's binary review."""
    return blint_reviews_requested({**ctx.depscan_options, "project_type": [scan.project_type]})


def _audit_requested(ctx) -> bool:
    """Whether the risk stage runs the audit at all: the supply-chain check
    asked for it, the crypto check needs the cbom-security pack's
    findings, or the ai check needs the AI and MCP packs on the AI
    inventory BOM, each of which one audit run carries."""
    return bool(
        ctx.perform_risk_audit
        or ctx.depscan_options.get("include_crypto")
        or ctx.depscan_options.get("ai")
    )


def stage_analyzers(ctx, scan, stage: str) -> List[str]:
    """The analyzers one stage of this type runs or accounts for and that
    the scan asked for, in the order their entries are recorded."""
    if stage == "licenses":
        return ["license"] if _license_requested(ctx) else []
    if stage == "risk":
        return ["cdx-audit"] if _audit_requested(ctx) else []
    if stage == "enrichment":
        return [
            *_reachability_asked(ctx, scan),
            *(["blint"] if _blint_requested(ctx, scan) else []),
            *(["saasbom"] if ctx.depscan_options.get("services") else []),
            *(["aibom"] if ctx.depscan_options.get("ai") else []),
        ]
    if stage == "crypto":
        return ["crypto"] if ctx.depscan_options.get("include_crypto") else []
    if stage == "memory-safety":
        return ["memory-safety"] if ctx.depscan_options.get("memory_safety") else []
    if stage == "matching":
        return ["vdb"]
    return []


#: The stages whose analyzers a type scan accounts for, in the order the
#: stages run.
ANALYZER_STAGES = ("licenses", "risk", "enrichment", "crypto", "memory-safety", "matching")


def record_unrun_analyzers(
    ctx, scan, status: str, reason: str, *, stage: Optional[str] = None
) -> None:
    """Give every analyzer the scan asked of this type, and that has no
    entry yet, an entry with ``status`` and ``reason``.

    A type whose inventory produced nothing, or a scan a stage stopped,
    never reaches the stages that record the entries; the analyzers it had
    asked for are still accounted for. ``stage`` limits the entries to the
    analyzers of that stage, for the stage that stopped the scan."""
    registry = analyzers_lib.default()
    stages = (stage,) if stage else ANALYZER_STAGES
    existing = getattr(scan, "analyzer_entries", None) or {}
    for name in [name for each in stages for name in stage_analyzers(ctx, scan, each)]:
        spec = registry.by_name(name)
        if spec is None or name in existing:
            continue
        put_analyzer_entry(
            ctx, scan, _manifest_entry(ctx, scan, spec, status=status, reason=reason)
        )


def _reachability_entry(ctx, scan, spec, target) -> Dict[str, Any]:
    """The entry of one reachability analyzer the type asked for."""
    registry = analyzers_lib.default()
    result = scan.adapter_results.get(spec.name)
    if result is not None and result.status == "completed":
        return _manifest_entry(
            ctx, scan, spec, status="completed", result=result, targets=_record_targets(result)
        )
    if not registry.applies_to(spec, target):
        return _manifest_entry(
            ctx, scan, spec, status="not-applicable", reason=_not_applicable_reason(spec, target)
        )
    reason = result.reason if result is not None and result.reason else None
    reason = (
        reason
        or _analyzer_not_assessed_reason(ctx, spec)
        or f"no {spec.name} report was produced or given for this scan"
    )
    return _manifest_entry(ctx, scan, spec, status="not-assessed", reason=reason)


def _blint_findings(spec, result) -> Optional[int]:
    """How many findings blint's converter builds from one result's
    records, or None when the result is not completed."""
    if result is None or result.status != "completed":
        return None
    convert = analyzers_lib.import_findings_converter(spec)
    return len(convert(result.records)) if convert is not None else None


def _own_blint_dir(scan, directory: Optional[str]) -> bool:
    """Whether ``directory`` is the review directory this type's own review
    writes, ``analysis/blint/<type>/root``."""
    if not directory:
        return False
    head, tail = os.path.split(os.path.normpath(directory))
    return tail == "root" and os.path.basename(head) == str(scan.project_type)


def _blint_entry(ctx, scan, spec, target) -> Optional[Dict[str, Any]]:
    """The entry of blint's binary review for this type, or None.

    One review is one entry. A type reads its own review's reports; a type
    that falls back to reports another type's entry already accounts for
    (the first type's directory, or an earlier layout's shared one) reads
    no review of its own. A review that failed in the inventory stage
    keeps its failed entry, with what the adapter still read."""
    result = scan.adapter_results.get(spec.name)
    directory = getattr(scan, "blint_report_dir", None)
    accounted = getattr(ctx, "blint_entry_dirs", None)
    if accounted is None:
        accounted = set()
        ctx.blint_entry_dirs = accounted
    if (
        result is not None
        and directory
        and not _own_blint_dir(scan, directory)
        and directory in accounted
    ):
        result = None
    requested = _blint_requested(ctx, scan)
    existing = (getattr(scan, "analyzer_entries", None) or {}).get(spec.name)
    if result is not None and directory:
        accounted.add(directory)
    if existing is not None and existing.get("status") == "failed":
        return _manifest_entry(
            ctx,
            scan,
            spec,
            status="failed",
            reason=existing.get("reason"),
            result=result,
            findings=_blint_findings(spec, result),
            targets=_record_targets(result),
        )
    if result is not None:
        if result.status == "completed":
            return _manifest_entry(
                ctx,
                scan,
                spec,
                status="completed",
                result=result,
                findings=_blint_findings(spec, result),
                targets=_record_targets(result),
            )
        return _manifest_entry(
            ctx,
            scan,
            spec,
            status="not-assessed",
            reason=result.reason or "the binary review's reports could not be read",
        )
    if not requested:
        return None
    if not analyzers_lib.default().applies_to(spec, target):
        return _manifest_entry(
            ctx, scan, spec, status="not-applicable", reason=_not_applicable_reason(spec, target)
        )
    return _manifest_entry(
        ctx,
        scan,
        spec,
        status="not-assessed",
        reason=_analyzer_not_assessed_reason(ctx, spec)
        or f"the binary review wrote no report for the {scan.project_type} type",
    )


def _service_ai_entry(ctx, scan, spec, target) -> Optional[Dict[str, Any]]:
    """The manifest entry of the saasbom or aibom analyzer for this type.

    Neither analyzer runs a tool of its own: both read the cdxgen
    adapter's records (services always; AI inventory from the AI BOM
    when the pass ran). The entry is recorded only when the scan's
    checks asked for the analyzer. ``completed`` means the records
    were read, zero services or zero AI components included; the run
    block counts what was read and, for aibom, the markers that ran
    the pass and the audit rules cdxgen could not evaluate, so a
    missing fact reads as not assessed with its reason, never as a
    clean pass.
    """
    options = ctx.depscan_options or {}
    if spec.name == "saasbom" and not options.get("services"):
        return None
    if spec.name == "aibom" and not options.get("ai"):
        return None
    registry = analyzers_lib.default()
    if not registry.applies_to(spec, target):
        return _manifest_entry(
            ctx, scan, spec, status="not-applicable", reason=_not_applicable_reason(spec, target)
        )
    results = scan.adapter_results or {}
    cdxgen_result = results.get("cdxgen")
    records: List[Any] = []
    for result in results.values():
        if result is not None and getattr(result, "records", None):
            records.extend(result.records)
    doctor_reason = _analyzer_not_assessed_reason(ctx, spec)
    if spec.name == "saasbom":
        if cdxgen_result is None or cdxgen_result.status != "completed":
            reason = (
                (getattr(cdxgen_result, "reason", None) if cdxgen_result else None)
                or doctor_reason
                or "no BOM evidence was read for this type, so its services were not assessed"
            )
            return _manifest_entry(ctx, scan, spec, status="not-assessed", reason=reason)
        services = [
            record
            for record in records
            if record.kind == "entry-point"
            and record.producer.name == "cdxgen"
            and isinstance(record.attributes, dict)
            and "detector" in record.attributes
        ]
        joined = [
            record
            for record in services
            if record.attributes.get("joinedPurls")
            or record.attributes.get("joinedAmbiguousPurls")
        ]
        entry = _manifest_entry(
            ctx,
            scan,
            spec,
            status="completed",
            findings=_converter_count(spec, records),
            targets=_record_targets(cdxgen_result),
        )
        entry["run"] = {
            "services": len(services),
            "joinedServices": len(joined),
            "bomProfile": str(ctx.depscan_options.get("profile") or "unknown"),
        }
        return entry
    # aibom
    if getattr(scan, "ai_bom_shared", False):
        # A later type of the scan shares the AI inventory the first type
        # read and audited; its entry is that type's, not another copy.
        return None
    not_assessed = getattr(scan, "ai_not_assessed", None)
    markers = list(getattr(scan, "ai_markers", []) or [])
    ai_file = getattr(scan, "ai_bom_file", None)
    counts = {"model": 0, "dataset": 0, "mcp-server": 0, "agent-config": 0}
    for record in records:
        for asset in record.subject.assets or []:
            if asset.type in counts:
                counts[asset.type] += 1
    if not_assessed:
        entry = _manifest_entry(ctx, scan, spec, status="not-assessed", reason=str(not_assessed))
        entry["run"] = {
            "markers": markers,
            "bom": None,
            "notAssessedRules": list(getattr(scan, "ai_rules_not_assessed", []) or []),
        }
        return entry
    if ai_file:
        status = "completed"
        reason = None
    elif _is_source_scan(ctx.args):
        status = "not-assessed"
        reason = doctor_reason or (
            "no AI markers in this tree, so the AI inventory pass did not run"
            if not markers
            else "the AI inventory pass wrote no BOM for this scan"
        )
    elif any(counts.values()):
        status = "completed"
        reason = None
    else:
        status = "not-assessed"
        reason = doctor_reason or "the supplied BOM carries no AI inventory"
    entry = _manifest_entry(
        ctx,
        scan,
        spec,
        status=status,
        reason=reason,
        findings=_converter_count(spec, records) if status == "completed" else None,
        targets=_record_targets(cdxgen_result) if cdxgen_result else None,
    )
    from analysis_lib.findings.service_ai_convert import (
        AI_FLOWS_NOT_ASSESSED,
        ai_rules_not_assessed,
    )

    not_assessed_rules = list(getattr(scan, "ai_rules_not_assessed", []) or [])
    for line in ai_rules_not_assessed(records) if status == "completed" else []:
        if line not in not_assessed_rules:
            not_assessed_rules.append(line)
    entry["run"] = {
        "markers": markers,
        "bom": AI_BOM_FILENAME if ai_file else None,
        "models": counts["model"],
        "datasets": counts["dataset"],
        "mcpServers": counts["mcp-server"],
        "agentConfigs": counts["agent-config"],
        "notAssessedRules": not_assessed_rules,
        "flowRecords": sum(1 for record in records if record.kind == "reached-flow"),
        "flowsNotAssessed": list(AI_FLOWS_NOT_ASSESSED) if status == "completed" else [],
    }
    return entry


def _converter_count(spec, records) -> Optional[int]:
    """How many findings a spec's converter builds from ``records``, or
    None when it has no converter or refuses them: the count is a
    manifest convenience, never a gate on the findings themselves."""
    try:
        convert = analyzers_lib.import_findings_converter(spec)
        return len(convert(records)) if convert is not None else None
    except Exception:  # noqa: BLE001 - the count never fails the scan
        return None


def _enrichment_analyzer_entries(ctx, scan) -> List[Dict[str, Any]]:
    """The analyzer entries of one type's enrichment: the reachability
    analyzers the type asked for, then the evidence analyzers.

    ``not-applicable`` comes only from the registry's target kinds and
    predicate, for an analyzer that was asked for. An analyzer asked for
    that applied and read nothing is ``not-assessed`` with the reason. An
    evidence analyzer no check asks for (cdxgen's BOM evidence, the runtime
    trace) gets an entry only for a result it produced: with nothing to
    read it was neither run nor asked for. The supply-chain audit's entry
    is the risk stage's."""
    registry = analyzers_lib.default()
    target = _scan_target_info(ctx, scan)
    entries: List[Dict[str, Any]] = []
    asked = set(_reachability_asked(ctx, scan))
    for spec in registry.reachability_analyzers():
        if spec.name in asked:
            entries.append(_reachability_entry(ctx, scan, spec, target))
    for spec in registry.evidence_analyzers():
        if spec.name == "cdx-audit":
            # The risk stage records the audit's entry.
            continue
        if spec.name == "blint":
            entry = _blint_entry(ctx, scan, spec, target)
            if entry is not None:
                entries.append(entry)
            continue
        if spec.name == "memory-safety":
            # The memory-safety stage runs after enrichment and records its
            # own entry, with the run's caveats and targets.
            continue
        result = scan.adapter_results.get(spec.name)
        if result is not None:
            status = "completed" if result.status == "completed" else "not-assessed"
            entries.append(
                _manifest_entry(
                    ctx,
                    scan,
                    spec,
                    status=status,
                    reason=result.reason if status != "completed" else None,
                    result=result,
                    targets=_record_targets(result),
                )
            )
    for name in ("saasbom", "aibom"):
        spec = registry.by_name(name)
        if spec is not None:
            entry = _service_ai_entry(ctx, scan, spec, target)
            if entry is not None:
                entries.append(entry)
    return entries


def _analyzer_not_assessed_reason(ctx, spec) -> Optional[str]:
    """The doctor's reason one analyzer's capability cannot run here, or
    None when the doctor has nothing to say."""
    if not spec.capability or ctx.doctor_report is None:
        return None
    return doctor_lib.capability_unavailable_reason(
        spec.capability, ctx.doctor_report.tools_by_name(), ctx.doctor_report.data
    )


def record_enrichment_analyzers(ctx, scan) -> None:
    """Record one type's enrichment analyzer entries."""
    for entry in _enrichment_analyzer_entries(ctx, scan):
        put_analyzer_entry(ctx, scan, entry)


def enrichment_stage_rows(scan) -> List[Dict[str, Any]]:
    """The enrichment stage's ``analyzers`` rows, taken from this type's
    reachability analyzer entries: the name, capability, status, reason
    and caveats each entry states, so the stage and the manifest's
    ``analyzers`` list say the same thing."""
    names = set(analyzers_lib.default().reachability_names())
    rows = []
    for name, entry in (getattr(scan, "analyzer_entries", None) or {}).items():
        if name not in names:
            continue
        rows.append(
            {
                key: entry[key]
                for key in ("name", "capability", "status", "reason", "caveats")
                if key in entry
            }
        )
    return rows


def record_blint_failure(ctx, scan, reasons: List[str]) -> None:
    """Record the failed entry of a blint review that failed during the
    inventory stage, with each reason; the enrichment stage adds what the
    adapter still read."""
    spec = analyzers_lib.default().by_name("blint")
    if spec is None:
        return
    put_analyzer_entry(
        ctx, scan, _manifest_entry(ctx, scan, spec, status="failed", reason="; ".join(reasons))
    )


def _matching_gaps(scan) -> List[str]:
    """What the matching stage could not assess for this type, in its own
    words.

    The usage records whose components the scan did not load grade
    nothing, and the database rows that name no component are left out of
    the VDR and the findings; the vdb entry carries the counts as caveats,
    so neither is dropped silently. The database's own coverage is
    scan-wide and lands once, on the database stage's entry (see
    :func:`record_database_coverage`)."""
    lines = []
    if scan.ungraded_usage_records:
        lines.append(
            f"{scan.ungraded_usage_records} cdxgen usage records grade nothing: "
            "their components are not in the loaded package list"
        )
    rows = getattr(scan.vdr_result, "rows_without_component", 0) or 0
    if rows:
        lines.append(
            f"{rows} vulnerability rows named no component and are not in the VDR or the findings"
        )
    return lines


def record_matching_analyzers(ctx, scan) -> None:
    """Record the vulnerability matcher's entry after the matching stage.

    A matcher that returned no result failed. One that found no
    vulnerabilities completed with no findings: the matcher reports that
    as an unsuccessful result too, and only a type with no BOM and no
    packages to match is not assessed."""
    spec = analyzers_lib.default().by_name("vdb")
    if spec is None:
        return
    result = scan.vdr_result
    targets = _file_targets(ctx, scan, scan.bom_files)
    gaps = _matching_gaps(scan)
    if result is None:
        entry = _manifest_entry(
            ctx,
            scan,
            spec,
            status="failed",
            reason="the vulnerability matcher returned no result",
            gaps=gaps,
        )
    elif not getattr(result, "success", False) and not (scan.pkg_list or scan.bom_files):
        entry = _manifest_entry(
            ctx,
            scan,
            spec,
            status="not-assessed",
            reason=f"the {scan.project_type} type holds no BOM and no packages to match",
            gaps=gaps,
        )
    else:
        findings = getattr(result, "findings", None) or []
        count = sum(
            1
            for finding in findings
            if (
                finding.get("category")
                if isinstance(finding, dict)
                else getattr(finding, "category", None)
            )
            in decision_lib.ADVISORY_CATEGORIES
        )
        entry = _manifest_entry(
            ctx, scan, spec, status="completed", findings=count, targets=targets, gaps=gaps
        )
    put_analyzer_entry(ctx, scan, entry)


def record_licenses_analyzers(
    ctx, scan, *, ran: bool, reason: Optional[str] = None, gap: Optional[str] = None
) -> None:
    """Record the license analyzer's entry from the licenses stage: not
    assessed with the reason when it could not run, else completed, with
    the packages it could not assess as a caveat."""
    spec = analyzers_lib.default().by_name("license")
    if spec is None:
        return
    if not ran:
        put_analyzer_entry(
            ctx, scan, _manifest_entry(ctx, scan, spec, status="not-assessed", reason=reason)
        )
        return
    put_analyzer_entry(
        ctx,
        scan,
        _manifest_entry(
            ctx,
            scan,
            spec,
            status="completed",
            gaps=[gap] if gap else [],
            targets=_file_targets(ctx, scan, getattr(scan, "bom_files", None)),
        ),
    )


def audit_capability(ctx) -> str:
    """The capability the audit run serves: supply-chain, except when the
    audit runs only for the crypto packs, which is the crypto capability's
    work."""
    if not ctx.perform_risk_audit and ctx.depscan_options.get("include_crypto"):
        return "crypto"
    return "supply-chain"


def record_risk_analyzers(ctx, scan, *, not_assessed: Optional[str] = None) -> None:
    """Record the cdx-audit analyzer's entry from the risk stage.

    ``not_assessed`` is why the audit assessed nothing. Otherwise a direct
    run that failed records the entry as failed, and an audit that ran
    records it as completed; both carry the coverage caveats, the finding
    count and the reports the audit wrote and the adapter read. An audit
    that runs only for the crypto check is recorded under the crypto
    capability, so it never counts as a supply-chain assessment."""
    spec = analyzers_lib.default().by_name("cdx-audit")
    if spec is None:
        return
    capability = audit_capability(ctx)
    if not_assessed:
        entry = _manifest_entry(
            ctx, scan, spec, status="not-assessed", reason=not_assessed, capability=capability
        )
    else:
        entry = _manifest_entry(
            ctx,
            scan,
            spec,
            status="failed" if scan.risk_error else "completed",
            reason=scan.risk_error,
            gaps=list(scan.audit_caveats or []),
            findings=scan.audit_findings_count,
            targets=_file_targets(ctx, scan, scan.audit_output_files),
            capability=capability,
        )
    put_analyzer_entry(ctx, scan, entry)


def _collect_evidence_records(ctx, scan) -> None:
    """Run every evidence producer's adapter for this project type and keep
    the results beside the reachability adapters'. The producers and their
    order come from the analyzer registry; the collectors themselves are
    the functions :data:`_EVIDENCE_COLLECTORS` names."""
    for spec in analyzers_lib.default().evidence_analyzers():
        collect = _EVIDENCE_COLLECTORS.get(spec.name)
        if collect is None:
            continue
        result = collect(ctx, scan)
        if result is not None:
            scan.adapter_results[spec.name] = result
            if spec.name == "cdxgen" and result.status == "completed":
                _add_unlinked_java_caveat(ctx, scan, result)
                _add_build_fix_caveat(ctx, scan, result)


def _record_source(path: str, base: str) -> str:
    """A report file's record source: its path relative to ``base``, the
    directory the other adapters' sources are relative to, and its base name
    when it sits outside it, so no source is ever absolute or climbs out.
    The reachability engine finds a BOM's occurrence records by the same
    spelling."""
    from analysis_lib.reachability import report_source

    return report_source(path, base)


def _read_report_text(path: str) -> Optional[str]:
    """A report file's text, or None when there is no readable file.

    A file that exists but cannot be read, or is not UTF-8 text (a binary or
    mislabelled file a discovery walk may open before any adapter guards
    it), is logged and read as absent: the adapter that would have read it
    then reports nothing rather than failing the scan, and the warning names
    what was lost."""
    try:
        with open(path, encoding="utf-8") as fp:
            return fp.read()
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        LOG.warning("The report %s could not be read and was not assessed: %s", path, e)
        return None


def _merge_adapter_results(reads: List[Tuple[str, Any]]):
    """One adapter result for a producer that read several documents, from
    the ``(source, result)`` pair of each read.

    A document the adapter refused costs its own records and no others: the
    healthy documents' records survive, each carrying a ``record-skipped``
    caveat naming the refused file and the reason, so one damaged BOM in a
    directory of healthy ones never silently zeroes the rest. Only when
    every read refused does the producer read as not assessed, with the
    first refusal's reason. The surviving records concatenate and the
    caveats keep first-seen order."""
    from analysis_lib.evidence import EvidenceCaveat
    from analysis_lib.evidence.adapters import AdapterResult, add_caveat

    if len(reads) == 1:
        return reads[0][1]
    refused = [(source, result) for source, result in reads if result.status != "completed"]
    if len(refused) == len(reads):
        return refused[0][1]
    records = []
    caveats = []
    reach_gaps: Dict[str, str] = {}
    for result in (result for _, result in reads if result.status == "completed"):
        for purl, reason in result.reach_gaps.items():
            reach_gaps.setdefault(purl, reason)
        caveats.extend(caveat for caveat in result.caveats if caveat not in caveats)
        records.extend(result.records)
    for source, result in refused:
        detail = (
            f"the report {source} was not assessed and its records were skipped: {result.reason}"
        )
        caveats.append(EvidenceCaveat(kind="record-skipped", detail=detail))
        for record in records:
            add_caveat(record, "record-skipped", detail)
    return AdapterResult(
        status="completed", records=records, caveats=caveats, reach_gaps=reach_gaps
    )


def _cdxgen_adapter_result(ctx, scan):
    """cdxgen's BOM evidence as records: one adapter call per BOM document
    the inventory stage listed for this type.

    The documents are the ones the inventory stage settled on, a BOM
    directory's BOM files or the type's own BOM, and each carries the
    build-introspection report that sits beside it
    (``<bom>.introspection.json``, cdxgen's own naming). The adapter runs
    whatever the reachability setting, because the presence axis reads the
    usage records of every document it assesses on every scan type (see
    :func:`_exploitability_inputs`); every document's records reach the
    store. Each document's result is kept in ``scan.cdxgen_reads`` and the
    keys and comparable purls of the components of it the loaders keep in
    ``scan.cdxgen_document_keys``, assessed or refused alike. A BOM the
    adapter refuses is logged with the reason and costs its own records
    alone, so the healthy documents' records survive. For a BOM cdxgen
    wrote with an introspection score below its gate, the fidelity tier
    and score are logged from the introspection record.
    """
    from analysis_lib.evidence.adapters import cdxgen as cdxgen_adapter

    base = scan.bom_dir or ctx.reports_dir
    gate_missed = {os.path.realpath(path) for path in scan.introspection_gate_missed}
    reads = []
    # The separate AI inventory BOM, when the pass ran: its records join
    # the store beside the scan BOMs' records, but the document itself
    # never enters scan.bom_files, so its components are never loaded
    # as the scan's packages.
    bom_files = list(scan.bom_files or [])
    ai_file = getattr(scan, "ai_bom_file", None)
    if (
        ai_file
        and not getattr(scan, "ai_bom_shared", False)
        and os.path.isfile(str(ai_file))
        and str(ai_file) not in bom_files
    ):
        bom_files.append(ai_file)
    for bom_file in bom_files:
        if os.path.basename(str(bom_file)).endswith(".introspection.json"):
            # The introspection report of the BOM beside it, not a BOM: it
            # reaches this list because its name contains "bom" and it is
            # handed to that BOM's call instead.
            continue
        document = _bom_document(scan, bom_file)
        if document is None:
            continue
        scan.cdxgen_document_keys[str(bom_file)] = _document_component_keys(document)
        source = _record_source(bom_file, base)
        introspection_file = f"{bom_file}.introspection.json"
        introspection = _read_report_text(introspection_file)
        introspection_source = (
            _record_source(introspection_file, base) if introspection is not None else ""
        )
        # A per-project BOM spells its paths from its project directory;
        # the records spell them from the scanned tree.
        project_root = _project_root_for(scan, bom_file, scan.bom_dir or ctx.reports_dir)
        read = cdxgen_adapter.extract(
            document,
            source=source,
            introspection=introspection,
            introspection_source=introspection_source,
            source_root=project_root or ctx.source_root,
            scan_root=_tree_root(ctx) if project_root else None,
        )
        scan.cdxgen_reads[str(bom_file)] = read
        reads.append((source, read))
        if os.path.realpath(bom_file) in gate_missed:
            _log_introspection_tier(read, bom_file, introspection_source, introspection_file)
    if not reads:
        return None
    _log_unassessed_sources("cdxgen evidence", reads)
    result = _merge_adapter_results(reads)
    if result.status == "completed":
        LOG.debug(
            "cdxgen evidence: the adapter built %d records from %d BOM document(s)",
            len(result.records),
            len(reads),
        )
    return result


def _add_unlinked_java_caveat(ctx, scan, result) -> None:
    """Say so when cdxgen tied no Maven package to a line of the project's
    Java source although the scan asked for atom's slices.

    cdxgen makes that link from the packages' jar files, which it reads only
    after an install, and its introspection still rates such a BOM complete."""
    from analysis_lib.evidence import EvidenceCaveat
    from depscan.lib.atom_coverage import source_languages

    if (
        not _atom_gap_applies(ctx.args)
        or not _is_source_scan(ctx.args)
        or not ctx.source_root
        or not os.path.isdir(ctx.source_root)
        or not any(
            str(component.get("purl") or "").startswith("pkg:maven/")
            for bom_file in scan.bom_files or []
            for component in _bom_components(_bom_document(scan, bom_file))
        )
        or any(
            record.kind == "occurrence"
            and any(purl.startswith("pkg:maven/") for purl in record.subject.purls)
            for record in result.records
        )
        or "Java"
        not in source_languages(
            scan.project_type,
            ctx.source_root,
            exclusions=ExclusionSet.from_options(ctx.depscan_options),
            skipped_paths=[str(ctx.reports_dir)],
        )
    ):
        return
    detail = "cdxgen linked no Maven package to the project's Java source, so reach is incomplete"
    if getattr(ctx.args, "install_deps", False):
        detail += (
            "; the build may have failed, for instance because the project needs another JDK. "
            "depscan doctor --project <directory> -t java --install-deps shows why"
        )
    else:
        detail += "; scan with --install-deps to let cdxgen fetch the packages it needs for that"
    result.caveats.append(EvidenceCaveat(kind="coverage-gap", detail=detail))
    LOG.warning("%s.", detail)


def _bom_components(document: Any) -> List[Dict[str, Any]]:
    components = document.get("components") if isinstance(document, dict) else None
    return [c for c in components if isinstance(c, dict)] if isinstance(components, list) else []


def _add_build_fix_caveat(ctx, scan, result) -> None:
    """Say so once when cdxgen's introspection proposes a fix for this type's
    build, with the first cause and the command that shows them all."""
    from analysis_lib.evidence import EvidenceCaveat

    if not _is_source_scan(ctx.args):
        return
    causes = []
    for record in result.records:
        if record.kind != "introspection":
            continue
        fixes = (record.attributes or {}).get("remediation") or []
        summary = next(
            (fix["summary"] for fix in fixes if isinstance(fix, dict) and fix.get("summary")), None
        )
        if summary and str(summary) not in causes:
            causes.append(str(summary))
    if not causes:
        return
    more = f" (and {len(causes) - 1} more)" if len(causes) > 1 else ""
    install = " --install-deps" if getattr(ctx.args, "install_deps", False) else ""
    detail = (
        f"cdxgen could not read the {scan.project_type} build completely: {causes[0]}{more}; "
        f"depscan doctor --project <directory> -t {scan.project_type}{install} shows the cause "
        "and what to try"
    )
    result.caveats.append(EvidenceCaveat(kind="coverage-gap", detail=detail))
    LOG.warning("%s.", detail)


def _log_unassessed_sources(what: str, reads: List[Tuple[str, Any]]) -> None:
    """One warning for every file of one producer that was not assessed.

    The files are grouped by reason, so a directory of unreadable trace BOMs
    gives one line naming them all instead of one line each."""
    by_reason: Dict[str, List[str]] = {}
    for source, read in reads:
        if read.status != "completed":
            by_reason.setdefault(str(read.reason), []).append(source)
    if not by_reason:
        return
    LOG.warning(
        "%s was not assessed for %s",
        what,
        "; ".join(f"{', '.join(sources)} ({reason})" for reason, sources in by_reason.items()),
    )


def _log_introspection_tier(
    read, bom_file: str, introspection_source: str, introspection_file: str
) -> None:
    """Log the fidelity tier and score of one BOM cdxgen wrote below its
    introspection gate, from the introspection record cdxgen's adapter built
    for it. This is the one console line for that BOM: the generator logs
    cdxgen's exit status 4 at debug level only."""
    overall = None
    if introspection_source:
        for record in read.records:
            if record.kind == "introspection" and record.source == introspection_source:
                candidate = (record.attributes or {}).get("overall")
                overall = candidate if isinstance(candidate, dict) else None
                break
    if overall:
        LOG.warning(
            "cdxgen fidelity for %s: tier %s, score %s/100, below the gate (see %s).",
            os.path.basename(str(bom_file)),
            overall.get("tier"),
            overall.get("score"),
            introspection_file,
        )
    else:
        LOG.warning(
            "cdxgen fidelity for %s is below the gate, but its introspection report %s "
            "was missing or unreadable.",
            os.path.basename(str(bom_file)),
            introspection_file,
        )


def _blint_memsafe_reads(ctx, scan, directory: str, base: str) -> List[Any]:
    """The review directory's per-binary memory-safety documents as
    evidence results, each with the source it was read from.

    The documents exist when the review ran with the memory-safety check
    on (one ``<name>-memory-safety.json`` per binary blint parsed; the
    review removes stale copies before it starts), and they are read by
    the adapter that owns their format, which states each document's own
    gaps on its result. A document that cannot be read costs its own
    records and no others: its result is the refusal, with the reason.
    """
    from analysis_lib.evidence.adapters import blint_memory_safety as memsafe_adapter

    reads: List[Any] = []
    if not os.path.isdir(directory):
        return reads
    for name in sorted(os.listdir(directory)):
        if not name.endswith(memsafe_adapter.MEMSAFE_SUFFIX):
            continue
        text = _read_report_text(os.path.join(directory, name))
        if text is None:
            continue
        try:
            document = json.loads(text)
        except ValueError:
            document = None
        source = _record_source(os.path.join(directory, name), base)
        memsafe_result = memsafe_adapter.extract(
            document if document is not None else text,
            source=source,
            producer_version=_blint_bom_version(scan) or _doctor_analyzer_version("blint", ctx),
            source_root=ctx.source_root,
            bom_components=scan.pkg_list,
            extra_components=_bom_metadata_components(scan),
            install_index=_install_path_index(ctx, scan),
        )
        reads.append((source, memsafe_result))
    return reads


def _blint_adapter_result(ctx, scan):
    """blint's review reports as evidence records, or None when this scan
    holds none of its documents.

    A scan that requested the review reads the reports the review wrote
    under ``analysis/blint/<type>/root/`` of the scan directory (or
    ``analysis/blint/`` of an earlier layout) (they are fresh: the review
    removes stale copies before it starts). A BOM directory scan also reads
    the reports an earlier run left there, the way it reads the language
    tools' raw reports; a source scan that did not ask for the review reads
    nothing, so an earlier run's reports never stand in for this scan's. The
    producer version is the one the blint-written BOM's ``metadata.tools``
    names; on a source scan, whose BOM cdxgen wrote, no document names
    blint, so the doctor report's installed blint version stands in.
    ``source_root`` is the source directory blint reviewed.
    """
    from analysis_lib.evidence.adapters import blint as blint_adapter

    base = scan.bom_dir or ctx.reports_dir
    # The review writes to analysis/blint/<type>/root/ of the scan directory,
    # named after the first project type the scan runs; a directory of an
    # earlier layout keeps the reports in analysis/blint/ itself.
    blint_dir = os.path.join(base, scan_directory.ANALYSIS_DIR, "blint")
    types = [scan.project_type]
    scan_types = ctx.depscan_options.get("project_type")
    if isinstance(scan_types, (list, tuple)) and scan_types:
        types.append(str(scan_types[0]))
    elif isinstance(scan_types, str) and scan_types:
        types.append(scan_types)
    candidates = [os.path.join(blint_dir, t, "root") for t in dict.fromkeys(types)]
    candidates.append(blint_dir)
    names = (
        ("findings", "findings.json"),
        ("reviews", "reviews.json"),
        ("coverage", "analysis-coverage.json"),
        ("facts", "binary-facts.json"),
    )
    directory = blint_dir
    documents = {}
    for candidate in candidates:
        for key, name in names:
            text = _read_report_text(os.path.join(candidate, name))
            if text is not None:
                documents[key] = text
        if documents:
            directory = candidate
            break
    if not documents:
        return None
    requested = blint_reviews_requested(
        {**ctx.depscan_options, "project_type": [scan.project_type]}
    )
    if not requested and not ctx.bom_dir_mode:
        return None

    def source_of(name: str) -> str:
        return _record_source(os.path.join(directory, name), base)

    scan.blint_report_dir = os.path.normpath(directory)

    result = blint_adapter.extract(
        documents.get("findings"),
        source=source_of("findings.json") if "findings" in documents else "",
        producer_version=_blint_bom_version(scan) or _doctor_analyzer_version("blint", ctx),
        reviews_document=documents.get("reviews"),
        reviews_source=source_of("reviews.json") if "reviews" in documents else None,
        coverage_document=documents.get("coverage"),
        coverage_source=source_of("analysis-coverage.json") if "coverage" in documents else None,
        facts_document=documents.get("facts"),
        facts_source=source_of("binary-facts.json") if "facts" in documents else None,
        bom_components=scan.pkg_list,
        extra_components=_bom_metadata_components(scan),
        source_root=ctx.source_root,
        install_index=_install_path_index(ctx, scan),
    )
    # The memory-safety documents beside the review's reports are the
    # memory-safety stage's, not this entry's; they are kept for it.
    scan.blint_memsafe_reads = _blint_memsafe_reads(ctx, scan, directory, base)
    if result.status != "completed":
        LOG.warning("blint evidence was not assessed: %s", result.reason)
    else:
        LOG.debug(
            "blint evidence: the adapter built %d records from %s", len(result.records), directory
        )
        # The rendering states the review's coverage from blint's own
        # report, whatever the inventory outcome of this type turns out to
        # be, so a type that loads no packages still gets its statement.
        ctx.blint_review_ran = True
        coverage_file = binary_review.coverage_path(base)
        if os.path.isfile(coverage_file) and coverage_file not in ctx.blint_coverage_files:
            ctx.blint_coverage_files.append(coverage_file)
    return result


def _install_path_index(ctx, scan) -> Dict[str, str]:
    """The installed package directories of the scan's BOM documents, as
    ``directory below the source root -> purl``, for attributing a binary to
    the package that installed it. A scan without a source tree, or with no
    readable BOM document, attributes by nothing but the name match."""
    tree = getattr(ctx, "source_root", None)
    if not tree:
        return {}
    documents = []
    for bom_file in getattr(scan, "bom_files", None) or []:
        document = _bom_document(scan, bom_file)
        if isinstance(document, dict):
            documents.append(document)
    if not documents:
        return {}
    return memory_safety_lib.install_path_index(documents, str(tree))


def _blint_bom_version(scan) -> str:
    """The blint version this scan's blint-written BOM names in its
    ``metadata.tools``, or the empty string when no BOM names one.

    The blint-written BOM is the one blint's sbom mode produced. On a scan
    that ran blint it is this scan's own BOM; on a BOM directory scan it is
    the ``sbom-postbuild-*`` document the directory holds. The locally
    installed blint package is never asked: the BOM's own statement is the
    version the records are versioned with."""
    for bom_file in scan.bom_files or []:
        version = bom_tool_version(_bom_document(scan, bom_file), "blint")
        if version:
            return version
    return ""


#: How deep :func:`_bom_metadata_components` follows nested components
#: below a root component; deeper nesting is not a shape blint writes.
_ROOT_COMPONENT_DEPTH = 8


def _bom_metadata_components(scan) -> List[Dict]:
    """The root ``metadata.component`` of this type's BOM documents and the
    components nested below it, as :func:`root_components` walks them."""
    documents = []
    for bom_file in scan.bom_files or []:
        if os.path.basename(str(bom_file)).endswith(".introspection.json"):
            continue
        data = _bom_document(scan, bom_file)
        if isinstance(data, dict):
            documents.append(data)
    return root_components(documents)


def root_components(documents: Iterable[dict]) -> List[Dict]:
    """The root ``metadata.component`` of BOM documents and the components
    nested below it.

    The package loader walks past them by design, but a binary scan's BOM
    names the scanned binaries there, which are exactly the components a
    blint finding's binary reconciles to: a single-file target is the root
    component itself, and a directory target lists each binary as a
    component nested in the root. The walk stops at
    :data:`_ROOT_COMPONENT_DEPTH` levels and visits each object once. The
    store rebuild walks the same documents the same way, so a rebuilt
    record keeps the id the scan wrote.
    """
    components = []
    seen = set()
    for data in documents:
        metadata = data.get("metadata") if isinstance(data, dict) else None
        stack = [(metadata.get("component"), 0)] if isinstance(metadata, dict) else []
        while stack:
            component, depth = stack.pop()
            if not isinstance(component, dict) or id(component) in seen:
                continue
            seen.add(id(component))
            components.append(component)
            nested = component.get("components")
            if depth < _ROOT_COMPONENT_DEPTH and isinstance(nested, list):
                stack.extend((child, depth + 1) for child in reversed(nested))
    return components


def _tracebom_candidates(ctx, scan) -> List[Tuple[str, str]]:
    """The trace BOM files this scan reads, as (path, source base) pairs.

    dep-scan never runs tracebom, so a trace BOM is input the user supplies
    with a BOM directory: ``analysis/tracebom/*.json`` there, following the
    raw-report convention, and any trace-shaped JSON at the top level of the
    directory, recognised by the adapter's own detector. Other scan modes
    read none: a trace BOM in their reports directory was left by an earlier
    run or another tool, never produced by this scan. A top-level file the
    inventory stage already parsed as a BOM is checked from that parse."""
    from analysis_lib.evidence.adapters.tracebom import is_tracebom_report

    if not ctx.bom_dir_mode or not scan.bom_dir:
        return []
    candidates: List[Tuple[str, str]] = []
    seen = set()
    directory = os.path.join(scan.bom_dir, scan_directory.ANALYSIS_DIR, "tracebom")
    for path in sorted(glob.glob(os.path.join(glob.escape(directory), "*.json"))):
        real = os.path.realpath(path)
        if real not in seen:
            seen.add(real)
            candidates.append((path, scan.bom_dir))
    own_files = {
        scan_directory.MANIFEST_FILE,
        scan_directory.FINDINGS_FILE,
        scan_directory.EVIDENCE_DB_FILE,
        scan_directory.EVIDENCE_FILE,
    }
    parsed_boms = {os.path.realpath(str(path)): str(path) for path in scan.bom_files or []}
    for name in sorted(os.listdir(scan.bom_dir)):
        if not name.endswith(".json") or name in own_files or name.endswith(".vdr.json"):
            continue
        path = os.path.join(scan.bom_dir, name)
        real = os.path.realpath(path)
        if not os.path.isfile(path) or real in seen:
            continue
        if real in parsed_boms:
            report = _bom_document(scan, parsed_boms[real])
        else:
            text = _read_report_text(path)
            if text is None:
                continue
            try:
                report = json.loads(text)
            except (ValueError, RecursionError):
                # Not JSON, or nested deeper than the parser reaches: not a
                # trace BOM either way.
                continue
        if is_tracebom_report(report):
            seen.add(real)
            candidates.append((path, scan.bom_dir))
    return candidates


def _tracebom_adapter_result(ctx, scan):
    """The trace BOMs this scan holds as runtime-trace records, or None when
    it holds none. A runtime observation is not reachability evidence: the
    records reach the store and nothing grades on them."""
    from analysis_lib.evidence.adapters import tracebom as tracebom_adapter

    candidates = _tracebom_candidates(ctx, scan)
    if not candidates:
        return None
    parsed_boms = {os.path.realpath(str(path)): str(path) for path in scan.bom_files or []}
    reads = []
    for path, base in candidates:
        parsed = parsed_boms.get(os.path.realpath(path))
        report = _bom_document(scan, parsed) if parsed else _read_report_text(path)
        if report is None:
            continue
        source = _record_source(path, base)
        reads.append(
            (
                source,
                tracebom_adapter.extract(report, source=source, source_root=ctx.source_root),
            )
        )
    if not reads:
        return None
    _log_unassessed_sources("tracebom evidence", reads)
    result = _merge_adapter_results(reads)
    if result.status == "completed":
        LOG.debug(
            "tracebom evidence: the adapter built %d records from %d trace BOM(s)",
            len(result.records),
            len(reads),
        )
    return result


#: The enrichment-stage collectors of the evidence producers' adapter
#: results, by analyzer name.
_EVIDENCE_COLLECTORS = {
    "cdxgen": _cdxgen_adapter_result,
    "blint": _blint_adapter_result,
    "tracebom": _tracebom_adapter_result,
}

#: The analyzers with an adapter that no collector above runs, and where
#: their adapter results come from instead. Every registry entry with an
#: adapter is in one of the two tables, which a test checks, so a new
#: analyzer's adapter cannot be left unrun without anyone deciding so.
_ADAPTER_RESULTS_ELSEWHERE = {
    "atom": "the enrichment stage reads atom's slices (stage_enrichment)",
    "rusi": "the inventory stage's BOM step runs the tool or reads its stored report",
    "golem": "the inventory stage's BOM step runs the tool or reads its stored report",
    "kosi": "the inventory stage's BOM step runs the tool or reads its stored report",
    "dosai": "the inventory stage's BOM step runs the tool or reads its stored report",
    "cdx-audit": "the risk stage reads the audit's own reports after it ran",
    "crypto": "the crypto stage reads the CBOM components and the producers' crypto reports (stage_crypto)",
    "memory-safety": "the memory-safety stage runs atom and the boundary adapters (stage_memory_safety)",
}


def _write_evidence_store(ctx, evidence_file: str, adapter_results: Dict) -> None:
    """Add every adapter result's records to this scan's store and write it.

    The records accumulate on the scan context, so a scan of several project
    types rewrites the file once per type holding every type's records, and
    the store applies its write rules: an exact copy collapses, copies that
    differ only in caveats become one record carrying every caveat, and
    records that share an id but differ otherwise each keep a suffixed id.
    The previous file is never read back: a scan of a reused directory
    replaces what an earlier scan left, so a report this scan did not read
    (because it was deleted, damaged, or moved) stops counting instead of
    surviving in the store. A result that was not assessed contributes no
    records: the reachability ones' reason is what the analyzer entries
    carry instead, and every producer's is logged where it is collected.
    """
    registry = analyzers_lib.default()
    incoming = []
    for name in (*registry.reachability_names(), *registry.evidence_names()):
        result = adapter_results.get(name)
        if result is not None:
            incoming.extend(result.records)
    for record in incoming:
        if id(record) in ctx.evidence_record_objects:
            continue
        ctx.evidence_record_objects.add(id(record))
        ctx.evidence_records.append(record)
    # A record with no location is id-ed from the project its report
    # belongs to, so two projects' records never share one id; the store
    # build and the rebuild apply the same rule from the same places.
    from analysis_lib.evidence import apply_scope

    apply_scope(
        ctx.evidence_records,
        lambda source: scan_directory.layout_place(source, str(ctx.reports_dir)),
    )
    written = evidence_store.build(evidence_file, ctx.evidence_records, places=False)
    LOG.debug(
        "The evidence store %s holds %d records (%d from this project type).",
        evidence_file,
        written,
        len(incoming),
    )


#: The manifest file roles the store's ``artifact`` table lists. These are
#: the raw files the records were read from and the documents beside them;
#: the store, the findings and the manifest itself are derived, not
#: artifacts.
_ARTIFACT_ROLES = ("bom", "introspection", "slices", "openapi", "raw-report")


def _artifact_rows(
    files: List[Dict[str, Any]], scan_dir: Optional[str] = None
) -> List[Dict[str, Any]]:
    """The ``artifact`` rows for the store, from the manifest's file list.

    An entry that names no unit takes the one its place in the layout
    names (see :func:`scan_directory.layout_place`), so a manifest written
    before the classifier recorded the unit still gives every artifact its
    repository."""
    rows = []
    for entry in files:
        if entry.get("role") not in _ARTIFACT_ROLES:
            continue
        unit = entry.get("projectUnit")
        if not unit and isinstance(entry.get("path"), str):
            place = scan_directory.layout_place(entry["path"], scan_dir)
            unit = place[1] if place is not None else None
        rows.append(
            {
                "path": entry.get("path"),
                "producer": entry.get("producer"),
                "repository": unit or "",
                "project_type": entry.get("projectType"),
                "token": entry.get("projectToken") or "root",
                "kind": entry.get("role"),
                "slice_kind": entry.get("sliceKind"),
                "size": entry.get("size"),
                "sha256": entry.get("sha256"),
                "record_count": entry.get("record_count"),
            }
        )
    return rows


def _project_rows(reports_dir: str) -> List[Dict[str, Any]]:
    """The ``project`` rows for the store, from ``depscan-projects.json``."""
    from depscan.lib.projects import OUTSIDE_PROJECTS, OUTSIDE_PROJECTS_NAME

    rows = []
    for project_type, entries in sorted(scan_directory.read_projects(reports_dir).items()):
        for entry in entries:
            boms = [name for name in entry.get("boms") or [] if isinstance(name, str)]
            reasons = [r for r in entry.get("notAssessed") or [] if isinstance(r, str)]
            unit = entry.get("unit")
            fixture = entry.get("scope") == "fixture"
            reason = reasons[0] if reasons else None
            if fixture and not boms and not reasons:
                reason = (
                    "a fixture project of the repository; not scanned "
                    "(pass --include-fixtures to scan it)"
                )
            rows.append(
                {
                    "repository": str(unit) if isinstance(unit, str) and unit else "",
                    "project_type": project_type,
                    "token": str(entry.get("name") or "root"),
                    "name": (
                        OUTSIDE_PROJECTS_NAME
                        if entry.get("kind") == OUTSIDE_PROJECTS
                        else entry.get("name")
                    ),
                    "root": entry.get("path"),
                    "bom": boms[0] if boms else None,
                    "success": bool(entry.get("assessed", True)) and bool(boms),
                    "reason": reason,
                }
            )
    return rows


def _component_rows(reports_dir: str, files: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The ``component`` rows for the store, from the BOM documents the scan
    directory holds.

    Every BOM the manifest lists is read once; its components keep the purl
    (or the identity :func:`~analysis_lib.purls.component_identity` gives one
    with none),
    bom-ref, name, version and scope the document states, and the project
    comes from the document's own place in the layout. A BOM that cannot be
    read or parsed costs its components and no others, the way a damaged
    report costs its records.
    """
    rows = []
    seen = set()
    for entry in files:
        if entry.get("role") != "bom":
            continue
        path = scan_directory.output_path(str(reports_dir), str(entry.get("path")))
        try:
            with open(path, encoding="utf-8") as fp:
                document = json.load(fp)
        except (OSError, ValueError, RecursionError):
            continue
        if not isinstance(document, dict):
            continue
        unit = entry.get("projectUnit")
        project_type = entry.get("projectType")
        token = entry.get("projectToken") or "root"
        components = document.get("components")
        if not isinstance(components, list):
            continue
        for component in components:
            if not isinstance(component, dict):
                continue
            # The same identity the findings name the component by.
            purl = component_identity(component)
            if not purl:
                continue
            key = (purl, unit, project_type, token)
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                {
                    "purl": purl,
                    "comparable": None,
                    "repository": str(unit) if isinstance(unit, str) and unit else "",
                    "bom_ref": component.get("bom-ref"),
                    "name": component.get("name"),
                    "version": component.get("version"),
                    "scope": component.get("scope"),
                    "project_type": project_type,
                    "token": token,
                }
            )
    return rows


def _build_final_store(ctx, evidence_db: str, findings: List) -> None:
    """Rebuild the store one last time, with every metadata table filled.

    The enrichment stage builds the records alone, once per project type;
    this build adds the scan row, the repositories, the projects, the
    artifacts (from the manifest's own walk of the finished directory), the
    BOM components and the findings with their evidence joins, so a later
    read of the scan directory answers from the store alone. The manifest
    that lists the store is written after this build returns.
    """
    from depscan.lib.scan_directory import LAYOUT_VERSION, walk_files

    files = walk_files(str(ctx.reports_dir))
    scan_dir = ctx.scan_dir
    # The tools as the manifest records them: home-relative, so the store's
    # scan row is the manifest's, and a rebuild reads the same row back.
    doctor_report = getattr(scan_dir, "doctor_report", None)
    tools = None
    if doctor_report is not None:
        tools = [
            scan_directory._sanitize_doctor_entry(tool)
            for tool in doctor_report.to_dict().get("tools") or []
        ]
    repositories = []
    workspace = getattr(ctx, "workspace", None)
    if workspace is not None:
        repositories = workspace.to_dict().get("repositories") or []
    evidence_store.build(
        evidence_db,
        ctx.evidence_records,
        scan={
            "depscan_version": get_version(),
            "layout_version": LAYOUT_VERSION,
            "tools": tools,
        },
        repositories=repositories,
        projects=_project_rows(str(ctx.reports_dir)),
        artifacts=_artifact_rows(files, str(ctx.reports_dir)),
        components=_component_rows(str(ctx.reports_dir), files),
        findings=findings,
    )


def _report_level(ctx) -> int:
    args = getattr(ctx, "args", None)
    if args is None or not hasattr(args, "report_level"):
        return 2
    value = getattr(args, "report_level", 1)
    return 1 if value is None else int(value)


def _level2_console(ctx):
    """Console that receives level-2 tables and sections.

    At level 2 or 3 this is the stdout console, whose recording the
    depscan.txt export reads. At levels 0 and 1 a hidden recording console
    collects the level-2 rendering so depscan.txt keeps the full tables
    while stdout prints only levels 0 and 1.
    """
    if _report_level(ctx) >= 2:
        return console
    if ctx.record_console is None:
        import io
        from rich.console import Console as RichConsole

        ctx.record_console = RichConsole(
            record=True,
            file=io.StringIO(),
            width=150,
            theme=logger_lib.custom_theme,
            force_terminal=False,
        )
    return ctx.record_console


def stage_matching(ctx, scan):
    """Search the vulnerability database for this type's packages."""
    args = ctx.args
    # The severity push-down filter is the one dep-scan feature the
    # database's metadata tables gate (see build_search_filters); without
    # the tables it degrades to the Python-side floor, which the scan
    # states here.
    if ctx.database_coverage is not None:
        metadata_available = _search_metadata_available()
        ctx.database_coverage.metadata_tables_present = metadata_available
        if ctx.depscan_options.get("severity") and not metadata_available:
            ctx.database_coverage.note_metadata_gap(
                "the --severity search filter push-down",
                "the severity floor still applies to the final VDR instead",
            )
    options = VdrAnalysisKV(
        scan.project_type,
        scan.results,
        pkg_aliases={},
        purl_aliases={},
        suggest_mode=args.suggest,
        scoped_pkgs=scan.scoped_pkgs,
        no_vuln_table=args.no_vuln_table,
        bom_file=scan.bom_file,
        bom_dir=scan.bom_dir,
        bom_files=list(scan.bom_files) if getattr(scan, "project_roots", None) else None,
        pkg_list=scan.pkg_list,
        direct_purls=scan.direct_purls,
        reached_purls=scan.reached_purls,
        reached_services=scan.reached_services,
        endpoint_reached_purls=scan.endpoint_reached_purls,
        console=_level2_console(ctx),
        logger=LOG,
        fuzzy_search=ctx.depscan_options.get("fuzzy_search", False),
        search_order=ctx.depscan_options.get("search_order"),
        severity=ctx.depscan_options.get("severity"),
        malware_only=ctx.depscan_options.get("malware_only", False),
        exclude_malware=ctx.depscan_options.get("exclude_malware", False),
        exploitability_inputs=(
            _exploitability_inputs(ctx, scan) if ctx.grading_rules is not None else None
        ),
        focus_rules=ctx.focus_rules,
        producer_version=get_version(),
        usage_not_assessed=dict(ctx.usage_not_assessed or {}),
        database_coverage=ctx.database_coverage,
        component_roles=getattr(scan, "component_roles", None),
    )
    scan.vdr_result = VDRAnalyzer(vdr_options=options).process()
    # The analyzer builds the findings; a result that arrives without them
    # (an analyzer written before the findings existed, a stub) is completed
    # here from the same entries, by the same builder.
    result = scan.vdr_result
    if (
        result is not None
        and result.success
        and result.pkg_vulnerabilities
        and not getattr(result, "findings", None)
    ):
        from analysis_lib.findings.build import build_vuln_findings

        result.findings = build_vuln_findings(
            result.pkg_vulnerabilities, result.exploitability or {}, options
        )
    record_matching_analyzers(ctx, scan)


def _exploitability_inputs(ctx, scan):
    """What this scan produced for the exploitability of the findings the
    matching stage is about to grade, for one project type's scan.

    The analyzers named are the reachability producers whose adapter
    completed for this type; the evidence producers are not reachability
    analyzers and never enter the scope. The reached sets and purl types
    come from the same adapter results' records, atom's included: its usage
    records name a package only through the records dep-scan attributed
    (:func:`_attribute_atom_result`), which are in the store. An analyzer
    that completed without a reached-counted record gets an empty reached
    set, so it observed nothing; the engine's reached and endpoint maps,
    which count the whole store and join OpenAPI usage targets to
    occurrences, never stand in for it. When reachability was off, failed or
    produced no purls, the scope says so and every finding of the type
    records ``reach`` as not assessed. The records carry the usage,
    exposure and witness evidence of every producer, so nothing but the
    records this scan produced is graded on: a report left by an earlier
    run is never read.

    Presence reads the cdxgen usage records (occurrences and callstacks) of
    every BOM the scan read and the cdxgen adapter assessed, on every scan
    type, but only for the components the scan loaded
    (:func:`_usage_records`): a record of a loaded component grades
    whatever document it came from, so an aggregated load grades records
    from any of the directory's BOMs. The records of components the loader
    left out still reach the evidence store, which is additive, and grade
    nothing; the matching stage's manifest entry counts them. A BOM the
    adapter did not assess leaves its reason in ``ctx.usage_not_assessed``
    for the findings of the loaded packages it names.
    """
    from analysis_lib.findings.exploitability import ExploitabilityInputs, USAGE_KINDS
    from analysis_lib.findings.reach_scope import ReachScope, reached_by_analyzer
    from analysis_lib.go_build import modules_in_build
    from analysis_lib.reachability import alias_records, load_documents, version_aliases

    results = scan.adapter_results or {}
    registry = analyzers_lib.default()
    analyzers = [
        name
        for name in registry.reachability_names()
        if results.get(name) is not None and results[name].status == "completed"
    ]
    records = []
    for name in (*registry.reachability_names(), *registry.evidence_names()):
        result = results.get(name)
        if result is not None:
            records.extend(
                record
                for record in result.records
                if not (record.producer.name == "cdxgen" and record.kind in USAGE_KINDS)
            )
    records.extend(_usage_records(ctx, scan))
    # A package the BOMs hold at an inferred and at a declared version is
    # graded under the declared purl, as the console counts it.
    aliases = version_aliases(load_documents(getattr(scan, "bom_files", None)))
    records = alias_records(records, aliases)
    by_analyzer = reached_by_analyzer(records)
    reached_by = {name: set(by_analyzer.get(name, {}).get("purls", set())) for name in analyzers}
    scope = ReachScope(
        analyzers=analyzers,
        reached=set((scan.reached_purls or {}).keys()),
        succeeded=scan.reachability_succeeded,
        analyzer_types={"atom": by_analyzer.get("atom", {}).get("types", set())},
        reached_by=reached_by,
        gaps=dict(scan.reach_gaps),
        not_in_build=_go_modules_not_in_build(ctx, scan),
        built=modules_in_build(results["golem"].go_builds if "golem" in analyzers else ()),
    )
    return ExploitabilityInputs(
        rules=ctx.grading_rules,
        scope=scope,
        bom_components=[*scan.pkg_list, *_unlisted_projects(scan)],
        dosai_ran="dosai" in analyzers,
        records=records,
        call_graphs=[graph for name in analyzers for graph in results[name].call_graphs],
    )


def _usage_records(ctx, scan) -> List[Any]:
    """cdxgen's usage records of the components the scan loaded, from every
    BOM document the scan read and the cdxgen adapter assessed.

    A record grades when its component is one the scan loaded: a record
    whose subject names a ``bom-ref`` grades when that ref is a loaded
    component's key (the ``bom-ref``, else the purl), and a record whose
    component has no bom-ref grades when one of its purls matches a loaded
    component's comparable purl. The purl match is the join that carries a
    record from any BOM of an aggregated directory to the aggregated
    component. A record whose bom-ref is set but not loaded does not fall
    back to the purl match: a component the loader left out (a ``data``
    component, a nested ``application``) must not prove a ref. Records that
    match no loaded component are counted on the scan and still reach the
    evidence store, but grade nothing. A document the adapter did not
    assess owes every loaded package it names a reason in
    ``ctx.usage_not_assessed``, whether or not another assessed document
    gives the same package usage records."""
    from analysis_lib.findings.exploitability import USAGE_KINDS
    from analysis_lib.purls import comparable_purl

    loaded_keys = {key for key in map(_component_key, scan.pkg_list or []) if key}
    loaded_purls = {
        comparable_purl(pkg["purl"])
        for pkg in scan.pkg_list or []
        if isinstance(pkg.get("purl"), str) and pkg["purl"]
    }
    records = []
    ungraded = 0
    for document, read in (scan.cdxgen_reads or {}).items():
        if read.status != "completed":
            _mark_usage_not_assessed(ctx, scan, document, read.reason)
            continue
        for record in read.records:
            if record.producer.name != "cdxgen" or record.kind not in USAGE_KINDS:
                continue
            component_ref = record.subject.component_ref
            if component_ref:
                grades = component_ref in loaded_keys
            else:
                grades = any(
                    comparable_purl(purl) in loaded_purls for purl in record.subject.purls
                )
            if grades:
                records.append(record)
            else:
                ungraded += 1
    scan.ungraded_usage_records = ungraded
    if ungraded:
        # The matching stage records this count in its notAssessed list.
        LOG.debug(
            "%d cdxgen usage records grade nothing: their components are not "
            "in the loaded package list",
            ungraded,
        )
    return records


def _mark_usage_not_assessed(ctx, scan, document: str, reason: Optional[str]) -> None:
    """Keep why a BOM document's usage evidence was not assessed for every
    loaded package the document's components name.

    The reason is keyed by comparable purl and written once per package, so
    the first refused document naming it wins. A package another assessed
    document gave usage records keeps the reason as well: the engine grades
    on those records either way, and the finding still names the BOM that
    was not read."""
    from analysis_lib.purls import comparable_purl

    keys, purls = (scan.cdxgen_document_keys or {}).get(str(document), (set(), set()))
    detail = (
        f"cdxgen's usage evidence in {os.path.basename(str(document))} was not assessed: {reason}"
    )
    for pkg in scan.pkg_list or []:
        purl = pkg.get("purl")
        if not (isinstance(purl, str) and purl):
            continue
        if _component_key(pkg) in keys or comparable_purl(purl) in purls:
            ctx.usage_not_assessed.setdefault(comparable_purl(purl), detail)


def _go_modules_not_in_build(ctx, scan) -> Dict[str, List[str]]:
    """The Go components of the scan that are in no build golem analyzed,
    from every BOM document the packages were loaded from.

    The report of a scan that ran cdxgen once is about the documents of that
    run. The reports of several projects already name theirs."""
    from analysis_lib.go_build import not_in_build

    golem = (scan.adapter_results or {}).get("golem")
    if golem is None or not any(build.complete for build in golem.go_builds):
        return {}
    generated = tuple(getattr(scan, "generated_bom_files", None) or [])
    builds = [
        build if build.bom_files is not None else replace(build, bom_files=generated)
        for build in golem.go_builds
    ]
    documents = [*(scan.bom_files or []), scan.bom_file, getattr(ctx.args, "bom", None)]
    if scan.bom_dir:
        documents.extend(get_all_bom_files(scan.bom_dir))
    paths = sorted({os.path.realpath(path) for path in documents if path})
    return not_in_build(builds, ((path, json_load(path)) for path in paths))


def _collect_exploitability(ctx, vdr_result):
    """Fold one project type's graded assessments into the scan's mapping.

    A pair several types graded keeps the assessment that assessed more
    axes (reach first, then the count of assessed axes), so a universal
    scan that could not run dosai never overwrites the .NET scan that did;
    on a tie the more severe grade stays, then the first type's assessment,
    the same order the findings fold in. A Go module that is not in the build
    golem analyzed comes after any other answer: the other type found it
    somewhere golem did not look, such as in an npm package. Among equal
    answers the one with a path to the vulnerable function stays, then the
    one that says why reach was not assessed.
    """

    def assessed(exploitability):
        axes = exploitability.axes.to_dict()
        return (
            exploitability.not_in_build is None,
            axes.get("reach") != "not_assessed",
            sum(value != "not_assessed" for value in axes.values()),
            -_rank(decision_lib.GRADE_ORDER, str(exploitability.grade or "")),
            function_match({"exploitability": exploitability.to_dict()}) is not None,
            exploitability.reach_not_assessed is not None,
        )

    for key, exploitability in (vdr_result.exploitability or {}).items():
        existing = ctx.exploitability.get(key)
        if existing is None or assessed(exploitability) > assessed(existing):
            ctx.exploitability[key] = exploitability


def _finding_assessed(finding):
    """How much of a finding's exploitability was assessed, the metric the
    cross-type merge compares: any answer before a Go module that is not in
    the build golem analyzed, then reach, then the count of assessed
    axes, then the more severe grade, so a tie never lets a low copy beat a
    high one, then a path to the vulnerable function."""
    exploitability = finding.get("exploitability") or {}
    axes = exploitability.get("axes") or {}
    grade = str(exploitability.get("grade") or "")
    return (
        exploitability.get("not_in_build") is None,
        axes.get("reach") != "not_assessed",
        sum(value != "not_assessed" for value in axes.values()),
        -_rank(decision_lib.GRADE_ORDER, grade),
        function_match(finding) is not None,
        exploitability.get("reach_not_assessed") is not None,
    )


def _rank(order, value):
    """The position of a value in a most-severe-first order; an unknown
    value ranks last."""
    return order.index(value) if value in order else len(order)


def _union(first, second):
    """The items of both lists, first's order, without repeats."""
    merged = list(first or [])
    for item in second or []:
        if item not in merged:
            merged.append(item)
    return merged


def _fold_finding(existing, finding):
    """One finding from two copies of one pair that two project types
    matched. The exploitability (and the properties that mirror it) comes
    from the better-assessed copy, a tie going to the more severe grade;
    the severity is the worse of the two; the evidence ids and the
    locations are the union of both; the components, the same in both, are
    spelled as the better-assessed copy spells them; and a decision on either copy stays,
    so a decision never disappears in a merge."""
    import copy

    best = finding if _finding_assessed(finding) > _finding_assessed(existing) else existing
    other = existing if best is finding else finding
    merged = copy.deepcopy(best)
    severities = [str(copy_.get("severity") or "") for copy_ in (best, other)]
    worst = min(severities, key=lambda value: _rank(decision_lib.SEVERITY_ORDER, value))
    if worst:
        merged["severity"] = worst
    for name in ("evidence", "locations"):
        union = _union(best.get(name), other.get(name))
        if union:
            merged[name] = union
    if not merged.get("triage") and other.get("triage"):
        merged["triage"] = copy.deepcopy(other["triage"])
    return merged


def _finding_key(finding):
    """The identity two copies of one finding fold on: the fingerprint id
    and the component set. Versions of one package share the id but not the
    components, so the pair keeps them apart. Two tools can spell one purl
    differently (``+incompatible`` and ``%2Bincompatible``), so the purls are
    compared decoded."""
    from analysis_lib.purls import decoded_purl

    return (
        str(finding.get("id") or finding.get("rule") or ""),
        tuple(sorted({decoded_purl(c) for c in finding.get("components") or []})),
    )


def _collect_findings(ctx, findings):
    """Fold one project type's findings into the scan's list.

    A pair several types matched is one finding for the whole scan, not one
    per call: two project types that matched the same package fold into
    one document (see :func:`_fold_finding`) that keeps the union of the
    evidence ids and locations, the worse severity and the better-assessed
    exploitability, a tie going to the more severe grade. A decision on
    either copy stays. Without the cross-type fold the findings file, the
    SARIF log and the gate would each count the pair once per type that
    matched it, beside a VDR that carries it once."""
    by_key: Dict[Any, Dict[str, Any]] = {}
    for finding in ctx.all_findings:
        by_key.setdefault(_finding_key(finding), finding)
    for finding in findings:
        key = _finding_key(finding)
        existing = by_key.get(key)
        by_key[key] = finding if existing is None else _fold_finding(existing, finding)
    ctx.all_findings = list(by_key.values())


def _vdr_file_path(ctx, scan):
    """The path of the VDR file one project type's scan writes.

    The file always goes into the reports directory, never into an input
    directory. The BOM of the universal profile and a BOM directory scan share
    one name, ``DEPSCAN_DEFAULT_VDR_FILE``, so the file is the same whichever
    profile produced the BOMs. Any other BOM gets its own name with the
    ``.cdx.json`` (or any other) suffix replaced by ``.vdr.json``.
    """
    if scan.bom_file:
        base = os.path.basename(scan.bom_file)
        if base == f"sbom-{UNIVERSAL_SCAN_TYPE}.cdx.json":
            return os.path.join(ctx.reports_dir, DEPSCAN_DEFAULT_VDR_FILE)
        # A BOM given with another suffix (bom.json) must not name its VDR
        # after itself, or the VDR would overwrite the input.
        stem = (
            base[: -len(".cdx.json")] if base.endswith(".cdx.json") else os.path.splitext(base)[0]
        )
        return os.path.join(ctx.reports_dir, f"{stem}.vdr.json")
    if getattr(scan, "project_roots", None):
        # The VDR a single-project scan of the type would write: one per
        # type, so two multi-project types never share a file.
        return os.path.join(ctx.reports_dir, f"sbom-{scan.project_type}.vdr.json")
    if (
        scan.bom_dir
        and getattr(scan, "lifecycle_mode", False)
        and not ctx.bom_dir_mode
        and scan.project_type != UNIVERSAL_SCAN_TYPE
    ):
        # Lifecycle mode repurposed the reports directory as this named
        # type's BOM directory; the type's VDR is its own, so two lifecycle
        # types of one scan never write the same file.
        return os.path.join(ctx.reports_dir, f"sbom-{scan.project_type}.vdr.json")
    if scan.bom_dir:
        return os.path.join(ctx.reports_dir, DEPSCAN_DEFAULT_VDR_FILE)
    return None


def stage_analysis_vdr(ctx, scan):
    """Write the VDR file and summarize this type's findings.

    Also aggregates the results the report rendering needs across types.
    """
    vdr_result = scan.vdr_result
    pkg_vulnerabilities = []
    summary = {}
    ds_version = get_version()
    vdr_file = _vdr_file_path(ctx, scan)
    scan.vdr_file = vdr_file
    rendered = None
    if vdr_result.success:
        pkg_vulnerabilities = vdr_result.pkg_vulnerabilities
        cdx_vdr_data = None
        # The VDR is CycloneDX 1.7, built on a CycloneDX 1.x source BOM;
        # nothing here downgrades a document, and a 2.0 source is refused
        # rather than relabelled. A consumer that needs another version
        # converts with cdx-convert.
        # Always create VDR files even when empty
        if pkg_vulnerabilities is not None:
            # Case 1: Single BOM file resulting in a single VDR file
            if scan.bom_file:
                cdx_vdr_data = json_load(scan.bom_file, log=LOG)
                source_version = str(cdx_vdr_data.get("specVersion") or "")
                if source_version and source_version.split(".")[0] != "1":
                    # The inputs are checked before the scan starts; a BOM
                    # a generator wrote at 2.0 is refused here, because
                    # relabelling it 1.7 would keep its 2.0 fields.
                    raise ScanStageError(
                        bom_spec_version_error(scan.bom_file)
                        or f"The BOM file `{scan.bom_file}` is not CycloneDX 1.x."
                    )
                cdx_vdr_data["specVersion"] = DEFAULT_SPEC_VERSION
            # Case 2: Multiple BOM files in a bom directory (e.g. lifecycle
            # analysis), or the per-project BOMs of a multi-root type.
            elif scan.bom_dir or getattr(scan, "project_roots", None):
                cdx_vdr_data = create_empty_vdr(scan.pkg_list, ds_version)
        if cdx_vdr_data:
            # The VDR is rendered from the findings the analysis built, so
            # the file and the findings document agree on ids, components
            # and counts by construction. The rendered entries are what
            # the rest of the scan reads too, so every consumer of the
            # list sees the file's analysis statements.
            dropped: List[str] = []
            rendered = render_entries(
                pkg_vulnerabilities,
                getattr(vdr_result, "findings", None) or [],
                skipped_entries=dropped,
            )
            if dropped:
                LOG.warning(
                    "Left %d VDR entry(ies) out of %s (%s): every affects ref "
                    "they named was skipped, so no finding covers them.",
                    len(dropped),
                    scan.project_type,
                    ", ".join(dropped[:5]),
                )
            coverage = getattr(ctx, "database_coverage", None)
            export_bom(
                cdx_vdr_data,
                ds_version,
                rendered,
                vdr_file,
                component_gaps=coverage.component_reasons() if coverage is not None else None,
            )
            vdr_result.pkg_vulnerabilities = rendered
            LOG.debug(f"The VDR file '{vdr_file}' was created successfully.")
        else:
            LOG.debug(f"VDR file '{vdr_file}' was not created for the type {scan.project_type}.")
        summary = summary_stats(pkg_vulnerabilities)
    elif scan.bom_dir or scan.bom_file or scan.pkg_list:
        # A result line, so it goes where the results go: the stdout console.
        # A scan whose database could not check some of its components has
        # not found nothing: the line says how many were left unchecked.
        # A failed inventory, or one with nothing to look up, is not a clean
        # result either.
        console.print(
            markup_safe(
                no_vulnerabilities_line(
                    scan.project_type,
                    searchable=searchable_count(ctx, scan),
                    unchecked=_unchecked_count(ctx, scan),
                    failure=getattr(scan, "inventory_failure", None),
                )
            )
        )
    scan.summary = summary
    if vdr_result.pkg_vulnerabilities:
        ctx.all_pkg_vulnerabilities += rendered or vdr_result.pkg_vulnerabilities
        _collect_exploitability(ctx, vdr_result)
        type_findings = getattr(vdr_result, "findings", None) or []
        if type_findings:
            _collect_findings(ctx, type_findings)
        grade_stats = exploitability_grade_stats(vdr_result.exploitability)
        if grade_stats:
            _level2_console(ctx).print(
                "Exploitability grades for project type '{}': {}".format(
                    scan.project_type,
                    ", ".join(f"{name}: {count}" for name, count in grade_stats.items()),
                )
            )
    if vdr_result.prioritized_pkg_vuln_trees:
        ctx.all_pkg_group_rows.update(vdr_result.prioritized_pkg_vuln_trees)
    # The per-project coverage line: a multi-root type ran one project at a
    # time, so its coverage is a list of projects, not one type-wide state.
    # Every root that was not assessed is named with its reason, here and in
    # the manifest, so a scan of a tree where one project cannot build never
    # reads as a clean scan of the whole type.
    root_results = getattr(scan, "root_results", None) or []
    if root_results:
        projects = [r for r in root_results if not r.outside]
        assessed = [r for r in projects if r.success]
        failed = [r for r in projects if not r.success]
        _level2_console(ctx).print(
            f"Project coverage for '{scan.project_type}': "
            f"{len(assessed)} of {len(projects)} projects produced a BOM"
            + (
                "; not assessed: "
                + "; ".join(
                    f"{_root_display(r.root, ctx.src_dir)} ({r.failure_reason or 'no BOM'})"
                    for r in failed
                )
                if failed
                else ""
            )
        )
        for r in failed:
            for reason in r.not_assessed:
                LOG.warning("Not assessed (%s): %s", _root_display(r.root, ctx.src_dir), reason)
    ctx.summary = summary
    ctx.vdr_file = vdr_file


def stage_render_explain(ctx, scan):
    """Explain the results and export CSAF VEX for this project type."""
    args = ctx.args
    # Explain the results
    if args.explain:
        reason = explainer.explain(
            scan.project_type,
            ctx.src_dir,
            scan.bom_dir or ctx.reports_dir,
            scan.vdr_file,
            scan.vdr_result,
            args.explanation_mode,
            ctx.depscan_options["llm_prompt_file"],
            # The enrichment stage writes the store at the top of the reports
            # directory, which is not the BOM directory a --bom-dir scan was
            # given; name it so the explanation reads the store this scan
            # wrote.
            evidence_file=os.path.join(ctx.reports_dir, scan_directory.EVIDENCE_DB_FILE),
        )
        if reason:
            # An explanation that says nothing must say why: the reason goes
            # to the console here and to the manifest's explain stage.
            LOG.warning("The explanation was not rendered: %s", reason)
            scan.explain_not_assessed = reason
    else:
        LOG.debug("Pass the `--explain` argument to get a detailed explanation of the analysis.")
    # CSAF VEX export
    if not args.csaf:
        return
    # Prefer the project BOM so the output is named after the project
    # (<base>.csaf.json) and the product tree is built from it. Fall
    # back to the VDR (also a CycloneDX document), which the analysis
    # may not have written either. The emit layer guarantees the VDR is
    # never overwritten.
    csaf_bom_file = scan.bom_file or (
        scan.vdr_file if scan.vdr_file and os.path.exists(scan.vdr_file) else None
    )
    if not csaf_bom_file:
        LOG.warning(
            "CSAF export skipped for project type '%s': no readable BOM or "
            "VDR file is available to name the output and build the product tree.",
            scan.project_type,
        )
        return
    csaf_file, _csaf_errors = export_csaf(
        scan.vdr_result,
        src_dir=ctx.src_dir,
        reports_dir=ctx.reports_dir,
        bom_file=csaf_bom_file,
        csaf_version=getattr(args, "csaf_version", "2.1"),
    )
    # A failed export must never look like a successful one.
    if not csaf_file:
        LOG.warning(
            "CSAF export failed for project type '%s' using `%s`.",
            scan.project_type,
            csaf_bom_file,
        )


def _scan_requested_blint_reviews(ctx) -> bool:
    """Whether any project type of this scan asked for blint's review.

    This is the gate :func:`finish_scan_directory` applies to the review's
    findings, so a table rendered under it counts the same findings the
    findings file holds.
    """
    return any(
        blint_reviews_requested({**ctx.depscan_options, "project_type": [project_type]})
        for project_type in (ctx.project_types or [None])
    )


def _render_components_without_purl(ctx, *, target=None) -> None:
    """Name the packages the database could not be asked about because the
    BOM gives them no package URL, so that ``depscan.txt`` carries them."""
    from analysis_lib.dbcoverage import without_purl_lines

    coverage = getattr(ctx, "database_coverage", None)
    out = target if target is not None else console
    for line in without_purl_lines(coverage.to_manifest() if coverage is not None else None):
        out.print(markup_safe(line))


def _render_binary_review(ctx, *, target=None) -> None:
    """Print the blint review's binary-hardening findings on the console.

    The rows are the findings :func:`finish_scan_directory` writes to
    ``depscan.findings.json``, built and graded from the same records under
    the same review gate, so the table's count and grades agree with the
    file. A review that
    completed is followed by one line stating its coverage from blint's own
    report, so a clean review never reads as a scan that found nothing to
    check; the line is printed even when the tables are off. The printing
    happens before the console is saved, so ``depscan.txt``
    carries it. A scan that did not ask for the review
    prints nothing here.
    """
    if not _scan_requested_blint_reviews(ctx):
        return
    out = target if target is not None else console
    rows = scan_directory.build_findings(
        [],
        converters=("blint",),
        evidence_records=ctx.evidence_records,
        grading_rules=getattr(ctx, "grading_rules", None),
    )
    if rows and not ctx.args.no_vuln_table:
        out.print(binary_review.binary_hardening_table(rows))
    if ctx.blint_review_ran:
        units = binary_review.sum_coverage_units(
            binary_review.read_coverage_units(path) for path in ctx.blint_coverage_files
        )
        out.print(
            binary_review.coverage_summary(len(rows), units, binary_review.COVERAGE_RELATIVE_PATH)
        )


def _render_supply_chain(ctx, *, target=None) -> None:
    """Print the supply-chain audit's findings on the console.

    The rows are the findings :func:`finish_scan_directory` writes to
    ``depscan.findings.json``, built and graded from the same cdx-audit
    records under the same gate, so the table's count and grades agree with
    the file. The table is left
    out with the other tables under ``--no-vuln-table``, and a scan that
    did not run the audit prints nothing here."""
    if not ctx.perform_risk_audit or ctx.args.no_vuln_table:
        return
    out = target if target is not None else console
    rows = supply_chain_review.supply_chain_rows(
        scan_directory.build_findings(
            [],
            converters=("cdx-audit",),
            evidence_records=ctx.evidence_records,
            grading_rules=getattr(ctx, "grading_rules", None),
            converter_kwargs=_finding_converter_kwargs(ctx),
        )
    )
    if rows:
        out.print(supply_chain_review.supply_chain_table(rows))


def _render_crypto(ctx, *, target=None) -> None:
    """Print the crypto findings on the console.

    The rows are the findings :func:`finish_scan_directory` writes to
    ``depscan.findings.json`` with the category ``crypto``, built from the
    same records by the crypto converter, so the table's count agrees with
    the file. The table is left out with the other tables under
    ``--no-vuln-table``, and a scan with no crypto findings prints nothing
    here."""
    if ctx.args.no_vuln_table:
        return
    out = target if target is not None else console
    if getattr(ctx, "findings_list", None):
        rows = crypto_review.crypto_rows(ctx.findings_list)
    elif _FINDINGS_WHEN["crypto"](ctx):
        rows = crypto_review.crypto_rows(
            scan_directory.build_findings(
                [],
                converters=("crypto",),
                evidence_records=ctx.evidence_records,
                grading_rules=getattr(ctx, "grading_rules", None),
                converter_kwargs=_finding_converter_kwargs(ctx),
            )
        )
    else:
        rows = []
    if rows:
        out.print(crypto_review.crypto_table(rows))
    # The migration short form, from the same live records and findings
    # and a stand-in manifest carrying what the scan directory has
    # recorded so far, the same entries ``depscan report`` reads back, so
    # ``depscan.txt`` and a later ``report --level 2`` state the same
    # short form. The BOM documents the scans wrote carry the readiness
    # facts of their components.
    scan_dir_obj = getattr(ctx, "scan_dir", None)
    entries = list(getattr(scan_dir_obj, "analyzers", None) or [])
    if not entries:
        for scan in getattr(ctx, "scans", None) or []:
            entries.extend((getattr(scan, "analyzer_entries", None) or {}).values())
    manifest: Dict[str, Any] = {
        "analyzers": entries,
        "stages": list(getattr(scan_dir_obj, "stages", None) or []),
        "options": {"crypto": (getattr(ctx, "depscan_options", None) or {}).get("crypto")},
    }
    documents = []
    seen_boms = set()
    for scan in getattr(ctx, "scans", None) or []:
        for bom_file in getattr(scan, "bom_files", None) or []:
            if bom_file in seen_boms or not os.path.isfile(str(bom_file)):
                continue
            seen_boms.add(bom_file)
            try:
                with open(str(bom_file), encoding="utf-8") as handle:
                    document = json.load(handle)
            except (OSError, ValueError):
                continue
            if isinstance(document, dict):
                documents.append(document)
    try:
        context = crypto_settings.context_for(getattr(ctx, "depscan_options", None) or {})
    except crypto_settings.CryptoSettingsError:
        context = None
    document = crypto_view.view(
        list(getattr(ctx, "evidence_records", None) or []),
        rows,
        manifest,
        documents=documents,
        project_context=context,
        context_source="depscan.toml" if context else None,
        source_root=getattr(ctx, "source_root", None),
    )
    crypto_view.print_short_form(document, out)


def _render_services_ai(ctx, *, target=None) -> None:
    """Print the services and AI inventory tables on the console.

    The rows come from this scan's evidence records, the same records
    the findings converters read, with the finding counts from the
    findings those converters build under the same gates. A scan whose
    BOMs carry no services and no AI inventory prints nothing here.
    """
    if ctx.args.no_vuln_table:
        return
    records = list(getattr(ctx, "evidence_records", None) or [])
    if not records:
        return
    out = target if target is not None else console
    converters = tuple(name for name in ("saasbom", "aibom") if _FINDINGS_WHEN[name](ctx))
    findings = (
        scan_directory.build_findings(
            [],
            converters=converters,
            evidence_records=records,
            grading_rules=getattr(ctx, "grading_rules", None),
            converter_kwargs=_finding_converter_kwargs(ctx),
        )
        if converters
        else []
    )
    rows = service_ai_review.service_rows(records, findings)
    if rows:
        out.print(service_ai_review.services_table(rows))
    inventory = service_ai_review.ai_inventory_rows(records)
    if not service_ai_review.ai_inventory_is_empty(inventory):
        out.print(service_ai_review.ai_inventory_table(inventory))


def _render_memory_safety_posture(ctx, *, target=None) -> None:
    """Print the memory-safety posture tables on the console.

    The facts come from this scan's evidence records and the findings its
    converters build under the same gates. The manifest is not written
    yet, so the stand-in carries what the scan directory has recorded so
    far (the analyzer entries and stages, the doctor's tools and the
    scanned tree), the same entries ``depscan report`` reads back, so the
    level-2 text of a scan and of a later report state the same facts. A
    scan that did not ask for memory safety and produced no memory-safety
    facts prints nothing here.
    """
    if ctx.args.no_vuln_table or not _FINDINGS_WHEN["memory-safety"](ctx):
        return
    records = list(getattr(ctx, "evidence_records", None) or [])
    out = target if target is not None else console
    findings = scan_directory.build_findings(
        [],
        converters=("memory-safety",),
        evidence_records=records,
        grading_rules=getattr(ctx, "grading_rules", None),
        converter_kwargs=_finding_converter_kwargs(ctx),
    )
    scan_dir = getattr(ctx, "scan_dir", None)
    entries = list(getattr(scan_dir, "analyzers", None) or [])
    if not entries:
        for scan in getattr(ctx, "scans", None) or []:
            entries.extend((getattr(scan, "analyzer_entries", None) or {}).values())
    manifest: Dict[str, Any] = {
        "analyzers": entries,
        "stages": list(getattr(scan_dir, "stages", None) or []),
    }
    if ctx.doctor_report is not None:
        manifest["tools"] = ctx.doctor_report.to_dict().get("tools") or []
    source_root = getattr(ctx, "source_root", None)
    if source_root:
        manifest["sourceRoot"] = source_root
    document = memory_safety_review.posture(
        records, findings, manifest, source_root=source_root if source_root else None
    )
    memory_safety_review.print_tables(document, out)


def prints_focus_summary() -> bool:
    """Whether the end of a scan prints the verdict and focus set: not under
    ``--quiet``, and not with JSON output, whose stdout is one document and
    which carries the verdict in it."""
    return not console.quiet and logger_lib.interactive().code != "json"


def stage_render_reports(ctx):
    """Write the text report and the template reports, and mark the HTML
    report and the focus summary for :func:`finish_scan_directory`."""
    args = ctx.args
    rec = _level2_console(ctx)
    rec.record = True
    _render_components_without_purl(ctx, target=rec)
    _render_binary_review(ctx, target=rec)
    _render_supply_chain(ctx, target=rec)
    _render_crypto(ctx, target=rec)
    _render_services_ai(ctx, target=rec)
    _render_memory_safety_posture(ctx, target=rec)
    # The decisions and gate block prints last into the recorded level-2 report.
    decisions_mod.print_block(ctx.expectations, len(ctx.findings_list), target=rec)
    # The level-2 text above joins the sections the console recorded since
    # the enrichment stage, so depscan.txt carries the full level-2
    # rendering whatever the terminal level is.
    console.record = True
    if rec is not console and rec._record_buffer:
        with console._lock:
            console._record_buffer.extend(rec._record_buffer)
        rec._record_buffer.clear()
    console.save_text(ctx.txt_report_file, clear=False)
    # depscan.html and the verdict summary wait for finish_scan_directory:
    # the page renders from the finished manifest, findings, focus document
    # and gate result, the documents `depscan report --format html` reads
    # back, so the scan's page and a later re-render show the same scan.
    ctx.render_pending = True
    # This logic needs refactoring
    # render report into template if wished
    if args.report_template and os.path.isfile(args.report_template):
        # Checked again here, because the scan's own tools have run since.
        if problem := custom_report_problem(args.report_name, str(ctx.reports_dir)):
            LOG.error("%s", problem)
            raise ScanStageError(problem)
        utils.render_template_report(
            vdr_file=ctx.vdr_file,
            bom_file=ctx.bom_file,
            pkg_vulnerabilities=ctx.all_pkg_vulnerabilities,
            pkg_group_rows=ctx.all_pkg_group_rows,
            summary=ctx.summary,
            template_file=args.report_template,
            result_file=os.path.join(ctx.reports_dir, args.report_name),
            depscan_options=ctx.depscan_options,
        )
    elif args.report_template:
        LOG.warning(
            "Template file %s doesn't exist, custom report not created.",
            args.report_template,
        )
    # Should we include the generated text report as an annotation in the VDR file?
    if args.explain or args.annotate:
        annotate_vdr(ctx.vdr_file, ctx.txt_report_file)
