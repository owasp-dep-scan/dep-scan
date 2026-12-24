"""The public Python API for running and inspecting dep-scan scans.

``scan`` runs the same stage pipeline the ``depscan`` command runs, in the
same order, and returns a :class:`ScanResult` instead of exiting the process.
``load_scan`` rebuilds a result from a reports directory a scan wrote,
``query`` filters the findings of a result, ``resolve`` turns text into
handles, ``why`` explains one subject, ``explain`` returns the text the
``--explain`` rendering produces and ``diff`` compares two scans by finding
fingerprint.

The command line (the verb dispatch in ``depscan.cli``) and the depscan
server call these functions; they do not drive the pipeline directly. This
module imports from
:mod:`depscan.lib.pipeline`; the pipeline never imports this module.

The API is new in 7.0 and may change before the 7.0.0 release.
"""

import contextlib
import glob
import os
import re
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional

from analysis_lib.findings import handles
from analysis_lib.evidence.adapters import path_below
from custom_json_diff.lib.utils import json_load
from vdb.lib.utils import parse_purl
from xbom_lib import events
from xbom_lib.cdxgen import SLICES_FILE_RE
from xbom_lib.events import clean_line

from depscan.cli_options import build_parser
from depscan.lib import explainer, pipeline, progress, scan_directory
from depscan.lib import doctor as doctor_lib
from depscan.lib.config import DEPSCAN_DEFAULT_VDR_FILE
from depscan.lib.doctor import DoctorReport
from depscan.lib.logger import LOG, console
from depscan.lib.scan_diff import DiffEntry, ScanDiff

__all__ = [
    "DiffEntry",
    "DoctorReport",
    "ScanDiff",
    "ScanError",
    "ScanResult",
    "TypeScanResult",
    "crypto",
    "crypto_plan",
    "diff",
    "doctor",
    "explain",
    "focus",
    "load_scan",
    "query",
    "resolve",
    "scan",
    "scan_options",
    "why",
    "triage_check",
    "triage_entries",
    "triage_remove",
    "triage_review",
    "triage_set",
]


class TriageApiError(ValueError):
    """A triage request the API refuses: a missing required name, a file
    that cannot be read or does not parse, an entry that does not exist, or
    a state the vocabulary does not carry. The CLI turns it into exit 2; the
    server turns it into a refused tool call."""


def _load_for_edit(file: str, *, create: bool = False):
    from depscan.lib import decisions_edit

    try:
        return decisions_edit.load(str(file), create=create)
    except decisions_edit.TriageEditError as exc:
        raise TriageApiError(str(exc)) from exc


def _scan_findings_for_triage(reports_dir: str):
    """The findings and the advisory aliases of a scan directory, for the
    triage listings.

    The VDR entries the manifest lists build the alias map the advisory
    selectors match through; a directory that cannot load as a scan still
    lists against its findings document, with exact rule ids only.
    """
    from analysis_lib.findings.decisions import alias_map_from_vulns
    from depscan.lib.scan_directory import read_findings

    findings = (read_findings(reports_dir) or {}).get("findings") or []
    aliases: Dict[str, set] = {}
    try:
        result = load_scan(reports_dir)
        aliases = alias_map_from_vulns(
            vuln for tscan in result.types for vuln in tscan.vulnerabilities
        )
    except ScanError:
        pass
    return findings, aliases


def triage_entries(*, file: str, scan_dir: Optional[str] = None) -> Dict[str, Any]:
    """The decisions file's triage entries, with what each matches.

    Every entry carries its handle and its computed status: a proposal,
    expired, stale or shadowed against the given scan directory, or live.
    A shadowed entry matches findings, but another decision wins every one
    of them (see :func:`analysis_lib.findings.decisions.apply_triage`), so
    it changes nothing. A live entry names the findings it matched. This is
    the listing the ``depscan triage list`` verb renders and the
    ``get_decisions`` server tool returns.

    :param file: The decisions file to read.
    :param scan_dir: A scan directory to match the entries against, its
        stale, shadowed and expired entries included in the result.
    :returns: The document with ``entries`` and the ``stale``, ``shadowed``,
        ``expired`` and ``proposals`` handle lists.
    :raises TriageApiError: When the file cannot be read or breaks its
        schema, or the scan directory cannot be read.
    """
    import copy

    from analysis_lib.findings.decisions import apply_triage, entry_matches_finding, is_expired
    from depscan.lib.decisions_edit import entry_document

    loaded = _load_for_edit(file)
    findings: List[Dict[str, Any]] = []
    aliases: Dict[str, set] = {}
    winners: set = set()
    if scan_dir:
        if not os.path.isdir(str(scan_dir)):
            raise TriageApiError(f"the scan directory '{scan_dir}' does not exist")
        findings, aliases = _scan_findings_for_triage(str(scan_dir))
        application = apply_triage(
            copy.deepcopy(findings), loaded.entries, alias_map=aliases or None
        )
        winners = {id(entry) for _finding, entry in application.winners}
    document: Dict[str, Any] = {
        "decisionsFile": str(file),
        "entries": [],
        "stale": [],
        "shadowed": [],
        "expired": [],
        "proposals": [],
        "scanDir": scan_dir,
    }
    for entry in loaded.entries:
        matches = [
            str(finding.get("id"))
            for finding in findings
            if entry_matches_finding(entry, finding, alias_map=aliases or None)
        ]
        listed = entry_document(entry)
        if entry.is_proposal:
            status = "proposal"
        elif is_expired(entry.expires):
            status = "expired"
        elif scan_dir and not matches:
            status = "stale"
        elif scan_dir and id(entry) not in winners:
            status = "shadowed"
        else:
            status = "live"
        listed["status"] = status
        listed["source"] = entry.source
        if scan_dir:
            listed["matches"] = matches
        document["entries"].append(listed)
    _count_statuses(document)
    return document


def _count_statuses(document: Dict[str, Any]) -> None:
    """Fill a listing's stale, shadowed, expired and proposals arrays with
    the handles of its entries that have that status."""
    keys = {"stale": "stale", "shadowed": "shadowed", "expired": "expired"}
    keys["proposal"] = "proposals"
    for key in keys.values():
        document[key] = []
    for listed in document["entries"]:
        if listed["status"] in keys:
            document[keys[listed["status"]]].append(listed["handle"])


def triage_set(
    *,
    file: str,
    state: str,
    author: Optional[str] = None,
    proposed_by: Optional[str] = None,
    finding: Optional[str] = None,
    advisory: Optional[str] = None,
    purl: Optional[str] = None,
    version_range: Optional[str] = None,
    justification: Optional[str] = None,
    responses: Optional[List[str]] = None,
    detail: Optional[str] = None,
    created: Optional[str] = None,
    expires: Optional[str] = None,
    owner: Optional[str] = None,
    mitigation: Optional[str] = None,
    due: Optional[str] = None,
    create: bool = True,
) -> Dict[str, Any]:
    """Record one triage decision, or one proposal, in the decisions file.

    The entry is selected by ``finding`` (a ``dsf1:`` id) or by ``advisory``
    with ``purl``. With ``proposed_by`` the entry is a proposal: it applies
    only once a person approves it with :func:`triage_review`, it may omit
    the author, and it replaces only a proposal with the same selector from
    the same proposer, never a person's decision. Without it the entry is a
    live decision that needs an author, never guessed, and it replaces the
    live entry with the same selector as a whole. ``create`` lets the call
    create a missing file. The saved file is validated against the published
    schema before it is written, so a call cannot leave a file a scan would
    refuse.

    :returns: The document with the file, the result (added or updated) and
        the entry as written.
    :raises TriageApiError: When a required value is missing, the selector
        is empty, the file cannot be read or changed meanwhile, or the entry
        would break the file.
    """
    from datetime import datetime, timezone

    from analysis_lib.findings.decisions import TRIAGE_STATES
    from depscan.lib import decisions_edit

    author = str(author).strip() if author else None
    proposed_by = str(proposed_by).strip() if proposed_by else None
    if not author and not proposed_by:
        raise TriageApiError(
            "the entry needs an author; pass --author, or --proposed-by to write a proposal"
        )
    if state not in TRIAGE_STATES:
        raise TriageApiError(
            f"the state {state!r} is not in the CycloneDX vocabulary; valid values: "
            f"{', '.join(TRIAGE_STATES)}"
        )
    if state == "not_affected" and not justification:
        raise TriageApiError("a not_affected state needs a justification from the CycloneDX list")
    if finding:
        selector = {"finding": str(finding)}
    elif advisory and purl:
        selector = {"advisory": str(advisory), "purl": str(purl)}
        if version_range:
            selector["version_range"] = str(version_range)
    else:
        raise TriageApiError("the entry needs a selector: a finding id, or an advisory and a purl")
    fields = {
        "state": state,
        "justification": justification,
        "responses": [str(value) for value in responses] if responses else None,
        "detail": detail,
        "author": author,
        "proposed_by": proposed_by,
        "created": created
        or datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "expires": expires,
        "owner": str(owner).strip() if owner and str(owner).strip() else None,
        "mitigation": str(mitigation).strip() if mitigation and str(mitigation).strip() else None,
        "due": due,
    }
    loaded = _load_for_edit(file, create=create)
    try:
        result, position, entries = decisions_edit.write_entry(
            loaded, selector=selector, fields=fields
        )
    except decisions_edit.TriageEditError as exc:
        raise TriageApiError(str(exc)) from exc
    entry = decisions_edit.entry_document(entries[position])
    entry["status"] = "proposal" if entries[position].is_proposal else "live"
    return {"decisionsFile": str(file), "result": result, "entry": entry}


def triage_review(
    *,
    file: str,
    approver: Optional[str] = None,
    approve: Optional[str] = None,
    reject: Optional[str] = None,
) -> Dict[str, Any]:
    """List the proposals, or approve or reject one by its handle.

    With neither ``approve`` nor ``reject`` the result is the listing of the
    proposals awaiting review, with the counts of that listing. Approval
    writes the approver's name into the entry, and the author's when it
    names none, and the entry applies from then on: a decision with the same
    selector is replaced by it, and the result names that decision under
    ``replaced``. Rejection removes the proposal and records nothing else; a
    person's decision cannot be rejected, only removed with
    :func:`triage_remove`. The approver is never guessed: an approval or
    rejection without one is refused.

    :raises TriageApiError: When the approver is missing, no single entry
        has the handle, or the entry is not a proposal.
    """
    from depscan.lib import decisions_edit

    if approve is None and reject is None:
        listing = triage_entries(file=file)
        listing["entries"] = [e for e in listing["entries"] if e["status"] == "proposal"]
        _count_statuses(listing)
        return listing
    if approve is not None and reject is not None:
        raise TriageApiError("review approves or rejects one entry, not both")
    if not approver or not str(approver).strip():
        raise TriageApiError("the review needs an approver; pass --approver")
    loaded = _load_for_edit(file)
    try:
        position = decisions_edit.find_handle(loaded, str(approve or reject))
        if approve is not None:
            entries, position, replaced = decisions_edit.approve_entry(
                loaded, position, str(approver).strip()
            )
            document = {
                "decisionsFile": str(file),
                "result": "approved",
                "entry": decisions_edit.entry_document(entries[position]),
            }
            if replaced is not None:
                document["replaced"] = decisions_edit.entry_document(replaced)
            return document
        entry = loaded.entries[position]
        if not entry.is_proposal:
            raise TriageApiError(
                f"triage entry {entry.handle} is a person's decision, not a proposal; "
                "reject takes proposals only, and depscan triage remove deletes a decision"
            )
        decisions_edit.remove_entry(loaded, position)
        return {
            "decisionsFile": str(file),
            "result": "rejected",
            "entry": decisions_edit.entry_document(entry),
        }
    except decisions_edit.TriageEditError as exc:
        raise TriageApiError(str(exc)) from exc


def triage_remove(*, file: str, handle: str) -> Dict[str, Any]:
    """Remove the triage entry with ``handle``, whatever kind it is.

    :returns: The document with the file, the result and the removed entry.
    :raises TriageApiError: When no single entry has the handle.
    """
    from depscan.lib import decisions_edit

    loaded = _load_for_edit(file)
    try:
        position = decisions_edit.find_handle(loaded, str(handle))
        entry = loaded.entries[position]
        decisions_edit.remove_entry(loaded, position)
    except decisions_edit.TriageEditError as exc:
        raise TriageApiError(str(exc)) from exc
    return {
        "decisionsFile": str(file),
        "result": "removed",
        "entry": decisions_edit.entry_document(entry),
    }


def triage_check(*, file: str, scan_dir: Optional[str] = None) -> Dict[str, Any]:
    """Validate the decisions file the way a gate would.

    The file is loaded and validated against the published schema; a file
    that cannot be read, or that the schema refuses, is reported with the
    loader's message naming the key and the line, and ``valid`` false: the
    exit code the command's caller gives such a file is 3. With a scan
    directory, the stale and expired entries are matched against its
    findings and reported beside the verdict.

    :returns: The listing document with ``valid`` and, on a broken file,
        ``errors``.
    """
    try:
        document = triage_entries(file=str(file), scan_dir=scan_dir)
    except TriageApiError as exc:
        return {
            "decisionsFile": str(file),
            "entries": [],
            "stale": [],
            "shadowed": [],
            "expired": [],
            "proposals": [],
            "scanDir": scan_dir,
            "valid": False,
            "errors": [str(exc)],
        }
    document["valid"] = True
    return document


class ScanError(RuntimeError):
    """A scan stopped early, or a result could not be read.

    ``scan`` raises this when a pipeline stage decides the scan must stop;
    the message is the one the stage logged. ``load_scan`` and ``explain``
    raise it when their input is missing what they need. The API never
    returns a result with zero vulnerabilities in place of a stopped scan.
    """


@dataclass
class TypeScanResult:
    """What one project type of a scan produced.

    ``bom_file`` is the CycloneDX BOM the type was scanned from and
    ``vdr_file`` the vulnerability report written for it; either is None when
    the scan produced no such file (a single-purl scan writes neither, and no
    BOM file is written for a ``--bom`` scan whose input lives elsewhere).
    ``vulnerabilities`` is the list written to that VDR, in write order.
    """

    project_type: str
    bom_file: Optional[str] = None
    vdr_file: Optional[str] = None
    vulnerabilities: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class ScanResult:
    """The outcome of one scan.

    ``reports_dir`` is the directory the scan wrote its files to.
    ``project_types`` lists every project type the scan ran for, including
    types that were skipped with a log message after producing nothing.
    ``types`` holds one :class:`TypeScanResult` per type that produced
    results, in scan order. ``manifest`` is the scan directory's manifest
    document and ``findings`` the array of ``depscan.findings.json``; both
    are set for a scan of this version and for a manifest-backed
    :func:`load_scan`, and carry the earlier values (None and []) when a
    directory without a manifest is loaded.
    ``expectations`` is the gate result the scan's decisions evaluated to,
    the ``depscan.expectations.json`` document, or None when the scan ran
    no gate.
    """

    reports_dir: str
    project_types: List[str] = field(default_factory=list)
    types: List[TypeScanResult] = field(default_factory=list)
    manifest: Optional[Dict[str, Any]] = None
    findings: List[Dict[str, Any]] = field(default_factory=list)
    expectations: Optional[Dict[str, Any]] = None
    focus: Optional[Dict[str, Any]] = None

    @property
    def vulnerabilities(self) -> List[Dict[str, Any]]:
        """Every vulnerability of every type, in type then write order."""
        return [vuln for tscan in self.types for vuln in tscan.vulnerabilities]

    @property
    def handle(self) -> Optional[str]:
        """The scan's handle: the one its manifest records, or, for a scan
        directory written before manifests carried it, the one computed from
        the manifest on read and never written back. None for a directory
        without a manifest."""
        return handles.recorded_or_computed_scan_handle(self.manifest)


def scan_options(**overrides) -> Any:
    """Return the command line defaults as an ``argparse.Namespace``.

    The defaults are exactly what ``depscan`` itself parses from an empty
    command line, so every option of the CLI can be overridden by its
    ``dest`` name, for example ``bom``, ``reports_dir``, ``search_purl`` or
    ``no_banner``.

    :param overrides: option names mapped to their values.
    :returns: The default options with the overrides applied.
    :raises TypeError: When an override name is not an option ``dest``; the
        exception names the offending key.
    """
    options = build_parser().parse_args([])
    known = vars(options)
    for name, value in overrides.items():
        if name not in known:
            raise TypeError(
                f"Unknown scan option {name!r}. scan_options accepts the "
                "depscan command line option names, for example 'bom', "
                "'reports_dir', 'search_purl' or 'no_banner'."
            )
        setattr(options, name, value)
    return options


def doctor() -> DoctorReport:
    """Collect the tools, data and capabilities report for this machine.

    The report locates every tool a scan may call and reads each version
    with the tool's own version option, inspects the vulnerability database
    read-only and evaluates the capability table against what it found. It
    never prompts and never downloads anything; a missing tool or database
    is a reported state, so the call always returns a report.

    :returns: The :class:`DoctorReport`; ``to_dict()`` produces the JSON
        document and ``to_text()`` the text rendering the command prints.
    """
    return doctor_lib.doctor()


def scan(
    options,
    *,
    render: bool = True,
    doctor_report: Optional[DoctorReport] = None,
    checks_not_assessed: Optional[List[Dict[str, Any]]] = None,
    decisions=None,
) -> ScanResult:
    """Run a scan with the given options and return its result.

    This runs the stages the ``depscan`` command runs, in the same order,
    including the console, quiet and debug handling of the CLI, and writes
    the same files to ``options.reports_dir``: the BOM documents, the VDR
    files, the license reports and the cdx-audit reports and ``depscan.toml.sample``, plus
    the scan directory's own ``depscan.findings.json`` and
    ``depscan.manifest.json``, and ``depscan.expectations.json`` when a
    gate runs.

    With ``render=False`` the rendering is skipped (the console tables, the
    HTML and text reports, the template report, the explanation, the CSAF
    export and the ``--annotate`` annotations of the VDR, which all live in
    the rendering stages); everything the other stages write, the VDR and
    BOM files included, is still written. Skipping
    the console tables forces ``no_vuln_table`` on the given options, because
    the tables are part of the rendering.

    ``doctor_report`` is a report a caller already collected; the scan reuses
    it instead of probing the machine a second time. ``checks_not_assessed``
    lists checks, as ``{"name": ..., "reason": ...}`` dictionaries, that a
    caller decided cannot run; each is recorded in the manifest as a
    ``check-<name>`` stage with status ``not-assessed``. ``decisions`` is
    the :class:`depscan.lib.decisions.RunDecisions` the scan applies, as
    the scan verb loads them from its options; without it the scan reads
    the decisions file the scanned directory resolves to (the environment,
    the configuration files named by ``options.config``, then its own
    ``.depscan/decisions.toml``), exactly as ``depscan scan`` does. These
    travel only through the keywords: every value of the options namespace
    is copied into the manifest and the sample config, so a report object
    must never land there.

    :param options: An ``argparse.Namespace`` from the CLI parser or from
        :func:`scan_options`.
    :param render: Render the console and report output (the default).
    :param doctor_report: Reuse this :class:`DoctorReport` instead of
        collecting one.
    :param checks_not_assessed: Check entries to record as not assessed.
    :param decisions: The decisions to apply; None resolves the scanned
        directory's.
    :returns: The :class:`ScanResult` of the scan, carrying the manifest,
        findings and expectations of the scan directory it wrote.
    :raises ScanError: When a stage stops the scan, with the message the
        stage logged, or the decisions file cannot be used. The function
        never calls ``sys.exit`` and never
        returns a result in place of a stopped scan. A scan that stopped
        partway still leaves its directory with a manifest naming the
        failed stage.
    """
    if decisions is None:
        decisions = _scanned_directory_decisions(options)
    return _run_stages(
        options,
        render=render,
        database=True,
        write_scan_dir=True,
        doctor_report=doctor_report,
        checks_not_assessed=checks_not_assessed,
        decisions=decisions,
    )


def _scanned_directory_decisions(options):
    """The decisions a scan of ``options`` reads when the caller passed
    none: those of the scanned source directory, or those the environment
    and the configuration files name for a target that is not a directory.

    :raises ScanError: When the file cannot be used.
    """
    from depscan.lib import decisions as decisions_lib

    target = getattr(options, "src_dir_image", None)
    reads_directory = not (
        getattr(options, "bom", None)
        or getattr(options, "bom_dir", None)
        or getattr(options, "search_purl", None)
    )
    target_dir = str(target) if reads_directory and target and os.path.isdir(str(target)) else None
    try:
        run = decisions_lib.load_for_target(
            decisions_lib.parse_options(verb="scan", config=getattr(options, "config", None)),
            target_dir=target_dir,
        )
    except decisions_lib.DecisionsUsageError as exc:
        raise ScanError(str(exc)) from exc
    return run if run.active else None


def _run_stages(
    options,
    *,
    render: bool,
    database: bool,
    write_scan_dir: bool = False,
    doctor_report: Optional[DoctorReport] = None,
    checks_not_assessed: Optional[List[Dict[str, Any]]] = None,
    decisions=None,
    database_from=None,
) -> ScanResult:
    """Run the scan stages; see :func:`scan`.

    ``database=False`` skips the database stage, and ``write_scan_dir=False``
    leaves the scan directory unwritten. Only the server uses these: it
    prepares the database once when it starts, so a request never downloads
    or replaces the database the server is reading, and a request's output is
    the response rather than a directory. ``database_from`` is the context
    whose database stage prepared the database such a scan reads: its
    flavor, its shards and its coverage record's database state carry over,
    so a request's coverage is judged against the database the server
    actually prepared. ``doctor_report``, ``checks_not_assessed`` and the
    decisions keywords see :func:`scan`.
    """
    if not render:
        options.no_vuln_table = True
    from xbom_lib import tool_settings

    try:
        tool_settings.validate(getattr(options, "tools", None))
    except tool_settings.ToolSettingsError as exc:
        raise ScanError(f"the tools configuration is unusable: {exc}") from exc
    from depscan.lib import crypto_settings

    try:
        crypto_settings.validate(getattr(options, "crypto", None))
    except crypto_settings.CryptoSettingsError as exc:
        raise ScanError(f"the crypto configuration is unusable: {exc}") from exc
    ctx = pipeline.build_context(options)
    ctx.write_scan_dir = write_scan_dir
    if database_from is not None:
        ctx.vdb_flavor = database_from.vdb_flavor
        ctx.shards_connected = list(database_from.shards_connected or [])
        if ctx.database_coverage is not None:
            ctx.database_coverage.adopt_database_state(
                getattr(database_from, "database_coverage", None)
            )
    if doctor_report is not None:
        ctx.doctor_report = doctor_report
    ctx.decisions = decisions if decisions is not None and decisions.active else None
    pipeline.configure_output(ctx)
    reporter = progress.RunReporter(ctx, report=write_scan_dir)
    reporter.start()
    # Every tool the stages start inherits this process's environment, so an
    # offline scan runs with the fetch switches removed and the offline
    # settings in place (xbom_lib.offline), and the caller's environment
    # comes back when the scan ends.
    from xbom_lib.offline import offline_process_env

    try:
        with offline_process_env(pipeline._depscan_offline(options)):
            return _run_stage_sequence(
                ctx,
                options,
                reporter,
                render=render,
                database=database,
                write_scan_dir=write_scan_dir,
                checks_not_assessed=checks_not_assessed,
            )
    finally:
        reporter.finish()
        pipeline.restore_auto_fetch(ctx)


def _refuse_linked_outputs(ctx) -> None:
    """Stop a scan whose reports would be written through links to files
    outside the reports directory."""
    reports_dir = str(ctx.reports_dir or "")
    bom_dir = getattr(ctx.args, "bom_dir", None)
    holds_input = bool(bom_dir) and os.path.realpath(bom_dir) == os.path.realpath(reports_dir)
    linked = scan_directory.linked_outputs(reports_dir, holds_input) if reports_dir else []
    if linked:
        message = (
            f"The reports directory {reports_dir} has links that lead out of it where the scan "
            f"writes its files: {', '.join(clean_line(name) for name in linked)}. Remove them, "
            "or choose another directory with --reports-dir."
        )
        LOG.error(message)
        raise ScanError(message)


def _run_stage_sequence(
    ctx,
    options,
    reporter,
    *,
    render: bool,
    database: bool,
    write_scan_dir: bool,
    checks_not_assessed,
) -> ScanResult:
    """The stages of one scan, in order; see :func:`_run_stages`."""
    written = None
    current_scan = None
    try:
        # We have everything needed to start the composition analysis. There are many approaches to implementing an SCA tool.
        # Our style of analysis is comparable to that of an intelligent Hubble telescope or a rover—examining the same subject through multiple optics, colors, and depths to gain a deeper understanding.
        # We begin by iterating over the project types provided or assumed.
        pipeline.stage_setup(ctx)
        _refuse_linked_outputs(ctx)
        reporter.open_log(ctx.reports_dir)
        _record_checks_not_assessed(ctx, checks_not_assessed)
        if database:
            _stage(ctx, "database", pipeline.stage_database, ctx, capabilities=["vulnerabilities"])
        pipeline.finalize_setup(ctx)
        reporter.plan(
            len(ctx.project_types),
            ctx.project_types,
            database=database,
            render=render,
            decisions=bool(write_scan_dir and ctx.decisions is not None),
        )
        for project_type in ctx.project_types:
            tscan = pipeline.TypeScan(project_type=project_type)
            current_scan = tscan
            if not _stage(
                ctx,
                "inventory",
                pipeline.stage_inventory,
                ctx,
                tscan,
                project_type=project_type,
                capabilities=_inventory_capabilities(options, project_type),
                skipped_reason="the type produced no BOM or packages to scan",
                failed_reason=lambda: tscan.inventory_error,
                record_extra=lambda: {
                    "notAssessed": list(tscan.not_assessed),
                    "outputs": _inventory_outputs(ctx, tscan),
                },
            ):
                if getattr(options, "memory_safety", False) and not tscan.inventory_error:
                    # A C or C++ tree with no package manifest has no
                    # packages to match, and its own sources (and, with
                    # --memory-safety-deps, its installed packages) are
                    # still the memory-safety check's to read.
                    _stage(
                        ctx,
                        "memory-safety",
                        pipeline.stage_memory_safety,
                        ctx,
                        tscan,
                        project_type=project_type,
                        capabilities=["memory-safety"],
                        analyzer=("memory-safety", tscan),
                    )
                # The analyzers this type asked for never ran: each is
                # accounted for, with the inventory's reason.
                pipeline.record_unrun_analyzers(
                    ctx,
                    tscan,
                    "not-assessed",
                    "the inventory produced nothing to analyze: "
                    + (tscan.inventory_error or "the type produced no BOM or packages to scan"),
                )
                reporter.drop_type_stages()
                continue
            ctx.scans.append(tscan)
            _stage(
                ctx,
                "licenses",
                pipeline.stage_analysis_licenses,
                ctx,
                tscan,
                project_type=project_type,
                capabilities=["license"],
                skipped_reason="license analysis was not requested; add license to --checks, "
                "or use --profile research",
                analyzer=("license", tscan),
                # The licenses stage has always listed why it was not
                # assessed among its notAssessed lines, as well as its reason.
                record_extra=lambda: _license_not_assessed_lines(tscan),
            )
            _stage(
                ctx,
                "risk",
                pipeline.stage_analysis_risk,
                ctx,
                tscan,
                project_type=project_type,
                capabilities=[pipeline.audit_capability(ctx)],
                skipped_reason="the supply-chain audit was not requested; add supply-chain to "
                "--checks",
                analyzer=("cdx-audit", tscan),
                record_extra=lambda: {
                    "outputs": [
                        output
                        for outputs in (
                            _relative_output(ctx, path)
                            for path in [*tscan.audit_built_files, *tscan.audit_output_files]
                        )
                        for output in outputs
                    ],
                },
            )
            pipeline.announce_scan_targets(ctx, tscan)
            _stage(
                ctx,
                "enrichment",
                pipeline.stage_enrichment,
                ctx,
                tscan,
                project_type=project_type,
                capabilities=["reachability"],
                outputs=_evidence_output(),
                skipped=bool(options.reachability_analyzer == "off"),
                skipped_reason="reachability analysis is off",
                record_extra=lambda: {"analyzers": pipeline.enrichment_stage_rows(tscan)},
                on_raise=lambda reason: pipeline.record_unrun_analyzers(
                    ctx, tscan, "failed", reason, stage="enrichment"
                ),
            )
            _stage(
                ctx,
                "crypto",
                pipeline.stage_crypto,
                ctx,
                tscan,
                project_type=project_type,
                capabilities=["crypto"],
                skipped=bool(not getattr(options, "include_crypto", False)),
                skipped_reason="the crypto check was not requested; add crypto to --checks, "
                "or use --profile research",
                analyzer=("crypto", tscan),
            )
            _stage(
                ctx,
                "memory-safety",
                pipeline.stage_memory_safety,
                ctx,
                tscan,
                project_type=project_type,
                capabilities=["memory-safety"],
                skipped=bool(not getattr(options, "memory_safety", False)),
                skipped_reason="the memory-safety check was not requested; add memory-safety "
                "to --checks",
                analyzer=("memory-safety", tscan),
            )
            _stage(
                ctx,
                "matching",
                pipeline.stage_matching,
                ctx,
                tscan,
                project_type=project_type,
                capabilities=["vulnerabilities"],
                analyzer=("vdb", tscan),
            )
            # The triage decisions annotate the VDR entries before the VDR
            # stage writes them, so the analysis objects reach the file, the
            # CSAF export and the annotations.
            pipeline.annotate_type_decisions(ctx, tscan)
            _stage(
                ctx,
                "vdr",
                pipeline.stage_analysis_vdr,
                ctx,
                tscan,
                project_type=project_type,
                record_extra=lambda: {"outputs": _vdr_outputs(ctx, tscan)},
            )
            if render:
                _stage(
                    ctx,
                    "explain",
                    pipeline.stage_render_explain,
                    ctx,
                    tscan,
                    project_type=project_type,
                    skipped=bool(not options.explain),
                    skipped_reason="the explanation was not requested; pass --explain",
                    record_extra=lambda: {
                        "notAssessed": [tscan.explain_not_assessed]
                        if tscan.explain_not_assessed
                        else []
                    },
                )
        # The database coverage is complete once every type's matching has
        # run; the gate below reads it from the database stage's entry.
        pipeline.record_database_coverage(ctx)
        # The decisions stage builds the findings, applies the triage
        # decisions and the baseline, and evaluates the gate, before the
        # reports render, so the saved reports carry its result.
        if write_scan_dir and ctx.decisions is not None:
            _stage(
                ctx,
                "decisions",
                pipeline.stage_decisions,
                ctx,
                capabilities=[],
            )
        if render:
            _stage(ctx, "render", pipeline.stage_render_reports, ctx)
    except BaseException as exc:
        # The analyzers the stopped type asked for and never reached are
        # still accounted for, with what stopped the scan.
        if current_scan is not None:
            try:
                pipeline.record_unrun_analyzers(
                    ctx,
                    current_scan,
                    "not-assessed",
                    "the scan stopped before this analyzer ran: "
                    + (str(exc) or type(exc).__name__),
                )
            except Exception as record_exc:  # noqa: BLE001 - the original error wins
                LOG.error("The analyzer entries could not be recorded: %s", record_exc)
        # The manifest of a scan that stopped partway names the failed stage
        # and carries the files written before it. Writing it must not hide
        # the error that stopped the scan.
        try:
            pipeline.finish_scan_directory(ctx)
        except Exception as write_exc:  # noqa: BLE001 - the original error wins
            LOG.error("The scan directory manifest could not be written: %s", write_exc)
        if isinstance(exc, pipeline.ScanStageError):
            raise ScanError(str(exc) or "The scan stopped early.") from exc
        raise
    # Without a scan directory the finisher writes nothing, but it still
    # removes what the run's tools wrote into the scanned tree. The HTML
    # report is written there too, and a page that cannot be written stops
    # the scan like a failed stage.
    try:
        written = pipeline.finish_scan_directory(ctx)
    except pipeline.ScanStageError as exc:
        raise ScanError(str(exc) or "The scan stopped early.") from exc
    result = _result_from_context(ctx)
    if written is not None:
        result.manifest = written.get("manifest")
        result.findings = written.get("findings") or []
        result.expectations = written.get("expectations")
        result.focus = written.get("focus")
    return result


#: How an analyzer entry's status reads as the status of the stage that
#: restates it. An analyzer that does not apply to the target leaves its
#: stage with nothing to do.
_ENTRY_STAGE_STATUS = {
    "completed": "completed",
    "failed": "failed",
    "not-assessed": "not-assessed",
    "not-applicable": "skipped",
}


def _stage(
    ctx,
    name,
    func,
    *args,
    project_type=None,
    capabilities=(),
    analyzers=None,
    outputs=None,
    skipped=False,
    skipped_reason=None,
    record_extra=None,
    failed_reason=None,
    not_assessed_reason=None,
    analyzer=None,
    on_raise=None,
):
    """Run one stage and record what it did in the scan directory's manifest.

    ``skipped`` marks a stage whose conditions were not met, and a stage
    that returns False after producing nothing is recorded the same way with
    the same reason. A stage that stops the scan is recorded as failed with
    the reason it logged, and the error moves on to the caller, which writes
    the manifest before re-raising.

    ``record_extra`` is called at record time so a stage can add fields that
    are only known once it has run, for example the inventory stage's
    not-assessed reasons. ``failed_reason`` is called after a stage that
    degrades instead of stopping the scan; a reason it returns records the
    stage as failed while the scan goes on. ``not_assessed_reason`` is called
    after a stage that returns False; a reason it returns records the stage
    as not assessed: the work was requested but nothing in the scan could be
    analysed by it.

    ``analyzer`` is ``(name, type scan)`` for a stage that runs one
    analyzer. Its manifest entry is the account of the run: the stage's
    status, reason and notAssessed lines are read from it, and the stage
    names the analyzer, so a reader of the entries skips the restatement.
    A stage without an entry (the analyzer was not asked for) is recorded
    as skipped. ``on_raise`` is called with the reason when the stage
    raises; a stage with an ``analyzer`` records that analyzer as failed.
    """
    scan_dir = ctx.scan_dir
    events.emit(events.StageEvent("start", name, project_type))
    analyzer_name, analyzer_scan = analyzer if analyzer else (None, None)

    def record(status, reason=None, extra=None):
        # record_extra may override any field, for a value that is only
        # known once the stage has run.
        if scan_dir is not None:
            kwargs = {
                "project_type": project_type,
                "reason": reason,
                "capabilities": list(capabilities),
                "analyzers": analyzers,
                "outputs": outputs,
            }
            if analyzer_name:
                kwargs["analyzer"] = analyzer_name
            kwargs.update(extra or {})
            kwargs.update(record_extra() if record_extra else {})
            scan_dir.record_stage(name, status, **kwargs)
        events.emit(events.StageEvent("end", name, project_type, status=status, reason=reason))

    try:
        result = func(*args)
    except BaseException as exc:
        reason = str(exc) or f"the stage stopped the scan ({type(exc).__name__})"
        if analyzer_name:
            pipeline.record_unrun_analyzers(ctx, analyzer_scan, "failed", reason, stage=name)
        if on_raise is not None:
            on_raise(reason)
        record("failed", reason)
        raise
    if analyzer_name:
        entry = (getattr(analyzer_scan, "analyzer_entries", None) or {}).get(analyzer_name)
        if entry is not None:
            status = _ENTRY_STAGE_STATUS.get(str(entry.get("status")), "completed")
            lines = [
                str(caveat.get("detail"))
                for caveat in entry.get("caveats") or []
                if isinstance(caveat, dict) and caveat.get("detail")
            ]
            record(
                status,
                None if status == "completed" else entry.get("reason"),
                {"notAssessed": lines},
            )
            return result
        record("skipped", skipped_reason or "the stage had nothing to do")
        return result
    degraded = failed_reason() if failed_reason else None
    unassessed = not_assessed_reason() if not_assessed_reason and result is False else None
    if degraded:
        record("failed", degraded)
    elif unassessed:
        record("not-assessed", unassessed)
    elif result is False or skipped:
        record("skipped", skipped_reason or "the stage had nothing to do")
    else:
        record("completed")
    return result


def _license_not_assessed_lines(tscan) -> Dict[str, Any]:
    """The licenses stage's notAssessed lines when the license entry was
    not assessed: its reason, followed by the entry's caveats."""
    entry = (getattr(tscan, "analyzer_entries", None) or {}).get("license") or {}
    if entry.get("status") != "not-assessed" or not entry.get("reason"):
        return {}
    caveats = [
        str(caveat.get("detail"))
        for caveat in entry.get("caveats") or []
        if isinstance(caveat, dict) and caveat.get("detail")
    ]
    return {"notAssessed": [str(entry["reason"]), *caveats]}


def _record_checks_not_assessed(ctx, checks_not_assessed):
    """Record the checks a caller turned off as manifest stage entries.

    Each entry becomes a ``check-<name>`` stage with status ``not-assessed``,
    the caller's reason and the capability named, so the manifest shows the
    check was considered and refused rather than silently absent. A scan that
    writes no scan directory (the server path) records nothing; it passes no
    entries anyway.
    """
    if not checks_not_assessed or ctx.scan_dir is None:
        return
    for entry in checks_not_assessed:
        name = str(entry.get("name") or "")
        if not name:
            continue
        ctx.scan_dir.record_stage(
            f"check-{name}",
            "not-assessed",
            reason=entry.get("reason"),
            capabilities=[name],
        )


def _inventory_capabilities(options, project_type: str) -> List[str]:
    """The capabilities the inventory stage's analyzer runs consult.

    The BOM generation step looks these up through the doctor table before
    running a reachability analyzer, and the entry names the same
    capabilities. A scan given a BOM or a BOM directory generates no BOM and
    runs no analyzer, so it consults nothing.
    """
    if options.bom or options.bom_dir or options.search_purl:
        return []
    from depscan.lib.bom import reachability_analyzers_for_types

    analyzers = reachability_analyzers_for_types([project_type])
    return [
        doctor_lib.ANALYZER_CAPABILITIES[name]
        for name in analyzers
        if name != "atom" and name in doctor_lib.ANALYZER_CAPABILITIES
    ]


def _evidence_output():
    """The enrichment stage's evidence output entry.

    The stage always writes the store, even empty, so the layout is uniform.
    """
    return [{"file": scan_directory.EVIDENCE_DB_FILE, "status": "completed"}]


def _relative_output(ctx, path):
    """A file inside the scan directory as a completed stage output, or no
    output for a file elsewhere (another drive on Windows included); those
    keep their place and the manifest's inputs record them."""
    if not (path and ctx.reports_dir and os.path.isfile(path)):
        return []
    relative = path_below(path, ctx.reports_dir)
    if not relative:
        return []
    return [{"file": relative, "status": "completed"}]


def _inventory_outputs(ctx, tscan):
    """The BOM documents a type's inventory stage produced, as stage outputs.

    A scan that generated its documents lists every one the generator wrote
    inside the scan directory, a lifecycle run's per-stage documents
    included, so the outputs name what actually landed on disk. A scan
    handed its BOMs as input (a BOM file or BOM directory target) names only
    the single document it settled on, and only when that lives in the scan
    directory: its other documents are inputs, not outputs.
    """
    args = ctx.args
    generated = not (
        getattr(args, "search_purl", None) or getattr(args, "bom", None) or ctx.bom_dir_mode
    )
    if generated:
        outputs = []
        for path in tscan.bom_files or []:
            outputs.extend(_relative_output(ctx, path))
        return outputs
    return _relative_output(ctx, tscan.bom_file)


def _vdr_outputs(ctx, tscan):
    """The VDR file a type's analysis stage wrote, as a stage output.

    Recorded when the stage has run, so the manifest maps the file to the
    project type that produced it, which the file name alone does not always
    carry. The VDR is always written into the reports directory.
    """
    return _relative_output(ctx, tscan.vdr_file)


def _result_from_context(ctx) -> ScanResult:
    """Build the public result from a finished scan context."""
    types = []
    for tscan in ctx.scans:
        vulnerabilities: List[Dict[str, Any]] = []
        vdr_result = tscan.vdr_result
        if (
            vdr_result is not None
            and vdr_result.success
            and vdr_result.pkg_vulnerabilities is not None
        ):
            # The VDR writer serialises this very list, so the in-memory
            # objects are what the VDR file carries.
            vulnerabilities = list(vdr_result.pkg_vulnerabilities)
        types.append(
            TypeScanResult(
                project_type=tscan.project_type,
                bom_file=tscan.bom_file,
                vdr_file=tscan.vdr_file
                if tscan.vdr_file and os.path.isfile(tscan.vdr_file)
                else None,
                vulnerabilities=vulnerabilities,
            )
        )
    return ScanResult(
        reports_dir=ctx.reports_dir,
        project_types=list(ctx.project_types),
        types=types,
    )


def _advisory_entries(entries: Any) -> List[Any]:
    """The advisories of a VDR's ``vulnerabilities``: the entries of the
    scan's crypto findings (a rule id is no CVE) stay in the file and the
    findings document, and are not loaded as vulnerabilities."""
    from analysis_lib.findings.vdr_write import advisory_entries

    return advisory_entries(entries)


def load_scan(reports_dir: str) -> ScanResult:
    """Rebuild a :class:`ScanResult` from a reports directory of a scan.

    Two layouts are read, and the manifest decides which path runs. When the
    directory carries ``depscan.manifest.json``, the manifest-backed path
    runs: the project types, the files and the stage results come from the
    manifest, the vulnerabilities from the VDR files it lists, and the
    findings from ``depscan.findings.json``. A scan of this version always
    takes this path. A manifest whose layout major this dep-scan does not
    know is refused with an error naming both versions, and a manifest that
    shows the matching stage did not complete is refused too, so a skipped
    or failed scan never loads as one with no vulnerabilities. A
    manifest-backed scan that found no vulnerabilities loads as a result
    with none, because the manifest shows matching completed.

    Without a manifest, the older layout path runs, and the directory is
    read exactly as versions before the scan directory read it: every JSON
    file directly in the directory that is a CycloneDX document carrying a
    ``vulnerabilities`` array is treated as a VDR written by :func:`scan`
    (the VDR names are the BOM name with ``.cdx.json`` replaced by
    ``.vdr.json``, the BOM name itself when it does not end in
    ``.cdx.json``, and ``depscan-universal.vdr.json`` for a BOM directory
    scan). The BOM file of a type is the sibling ``<stem>.cdx.json`` when it
    exists; a ``--bom`` scan keeps its input BOM wherever the caller passed
    it, so no BOM file is recorded for it. The project type is
    ``sbom-<type>``'s type for generated BOMs, ``bom`` for the BOM directory
    VDR, and otherwise the file stem, which is the best those file names
    carry. Such a directory cannot hold the scan of a clean project, because
    those scans wrote no VDR.

    :param reports_dir: A scan directory written by :func:`scan`.
    :returns: The rebuilt result, carrying the manifest and findings when
        the manifest path ran.
    :raises ScanError: When the directory cannot be read as a scan: no VDR
        file was found, the layout version is not supported, or the manifest
        shows matching did not complete. An empty result is never returned
        in place of a missing one.
    """
    reports_dir = str(reports_dir)
    if not os.path.isdir(reports_dir):
        raise ScanError(f"Cannot load a scan from '{reports_dir}': the directory does not exist.")
    manifest = scan_directory.read_manifest(reports_dir)
    if manifest is not None:
        return _load_manifest_scan(reports_dir, manifest)
    return _load_vdr_scan(reports_dir)


def _manifest_output(reports_dir: str, relative: str) -> str:
    """A manifest output's path, refused when it leads out of the scan."""
    try:
        return scan_directory.output_path(reports_dir, relative)
    except ValueError as exc:
        raise ScanError(f"Cannot load a scan from '{reports_dir}': {exc}") from exc


def _load_manifest_scan(reports_dir: str, manifest: Dict[str, Any]) -> ScanResult:
    """Read a scan directory that carries a manifest.

    The manifest lists the files; the VDR and BOM entries of it name what
    each project type produced. This is the path every scan of this version
    loads through.
    """
    assessed = scan_directory.matching_completed_types(manifest)
    if not assessed and not scan_directory.analysis_without_packages(manifest):
        raise ScanError(
            f"Cannot load a scan from '{reports_dir}': the manifest shows "
            "the matching stage did not complete, so the directory holds no "
            "assessed vulnerability result."
        )
    by_type: Dict[str, TypeScanResult] = {}
    order: List[str] = []
    for project_type, relative in scan_directory.stage_outputs(manifest, "inventory"):
        if project_type not in assessed:
            continue
        path = _manifest_output(reports_dir, relative)
        if os.path.isfile(path):
            by_type[project_type] = TypeScanResult(project_type=project_type, bom_file=path)
            if project_type not in order:
                order.append(project_type)
    outside = scan_directory.stage_outputs(manifest, "vdr", status="not-assessed")
    if outside:
        raise ScanError(
            f"Cannot load a scan from '{reports_dir}': the VDR file "
            f"'{outside[0][1]}' was written outside the scan directory."
        )
    for project_type, relative in scan_directory.stage_outputs(manifest, "vdr"):
        path = _manifest_output(reports_dir, relative)
        if not os.path.isfile(path):
            raise ScanError(
                f"Cannot load a scan from '{reports_dir}': the manifest "
                f"lists the VDR file '{relative}', which does not exist."
            )
        data = json_load(path)
        if not (
            isinstance(data, dict)
            and data.get("bomFormat") == "CycloneDX"
            and "vulnerabilities" in data
        ):
            raise ScanError(
                f"Cannot load a scan from '{reports_dir}': the manifest "
                f"lists '{relative}' as a VDR, but it is not a CycloneDX "
                "document with vulnerabilities."
            )
        filename = relative.rsplit("/", 1)[-1]
        stem = (
            filename[: -len(".vdr.json")]
            if filename.endswith(".vdr.json")
            else filename[: -len(".json")]
        )
        project_type = project_type or _type_from_vdr_name(filename, stem)
        if project_type in by_type and by_type[project_type].vdr_file:
            raise ScanError(
                f"Cannot load a scan from '{reports_dir}': the manifest "
                f"lists two VDR files for project type '{project_type}'."
            )
        existing = by_type.get(project_type)
        by_type[project_type] = TypeScanResult(
            project_type=project_type,
            bom_file=existing.bom_file if existing else None,
            vdr_file=path,
            vulnerabilities=_advisory_entries(data.get("vulnerabilities")),
        )
        if project_type not in order:
            order.append(project_type)
    # Types whose scan found no vulnerabilities wrote no VDR; the manifest
    # showing their matching completed is what makes them loadable as
    # empty. A type whose matching did not complete is listed in
    # project_types, as a scan lists a type it skipped, but gets no result.
    for project_type in assessed:
        if project_type not in by_type:
            by_type[project_type] = TypeScanResult(project_type=project_type)
            order.append(project_type)
    types = [by_type[project_type] for project_type in order if project_type in by_type]
    all_types = scan_directory.project_types(manifest)
    try:
        findings_document = scan_directory.read_findings(reports_dir)
    except ValueError as exc:
        raise ScanError(f"Cannot load a scan from '{reports_dir}': {exc}") from exc
    return ScanResult(
        reports_dir=reports_dir,
        project_types=all_types + [t for t in order if t not in all_types],
        types=types,
        manifest=manifest,
        findings=(findings_document or {}).get("findings") or [],
    )


def _load_vdr_scan(reports_dir: str) -> ScanResult:
    """Read a directory without a manifest, the way older scans wrote them.

    This is the layout path: the VDR files are recognised by name and
    content, and nothing else is known about the scan that wrote them.
    """
    types = []
    for entry in sorted(os.listdir(reports_dir)):
        # Slices files can be large and are never VDRs, and the vex
        # documents are outputs the vex verb wrote, never a VDR to load.
        if (
            not entry.endswith(".json")
            or SLICES_FILE_RE.search(entry)
            or entry in ("depscan.vex.json", "depscan.vex.openvex.json")
        ):
            continue
        path = os.path.join(reports_dir, entry)
        if not os.path.isfile(path):
            continue
        data = json_load(path)
        if not (
            isinstance(data, dict)
            and data.get("bomFormat") == "CycloneDX"
            and "vulnerabilities" in data
        ):
            continue
        stem = (
            entry[: -len(".vdr.json")] if entry.endswith(".vdr.json") else entry[: -len(".json")]
        )
        bom_file = os.path.join(reports_dir, f"{stem}.cdx.json")
        types.append(
            TypeScanResult(
                project_type=_type_from_vdr_name(entry, stem),
                bom_file=bom_file if os.path.isfile(bom_file) else None,
                vdr_file=path,
                vulnerabilities=_advisory_entries(data.get("vulnerabilities")),
            )
        )
    if not types:
        raise ScanError(
            f"Cannot load a scan from '{reports_dir}': no VDR file was found. "
            "A scan writes VDR files such as 'depscan-universal.vdr.json' or "
            "'<bom>.vdr.json' into its reports directory; single-purl scans "
            "write none."
        )
    return ScanResult(
        reports_dir=reports_dir,
        project_types=[tscan.project_type for tscan in types],
        types=types,
    )


def _type_from_vdr_name(filename: str, stem: str) -> str:
    """Recover the project type from a VDR file name, as far as it carries one."""
    if filename == DEPSCAN_DEFAULT_VDR_FILE:
        return "bom"
    if stem.startswith("sbom-"):
        return stem[len("sbom-") :]
    return stem


def query(result: ScanResult, **filters: Any) -> Dict[str, Any]:
    """Filter the findings of a result and return the ``depscan-query``
    document: the filters in force, how many findings matched, the page asked
    for and what the filters could not decide.

    This is the function behind ``depscan query``, and it reads, it does not
    explain. The filters are the selectors of the decisions file's
    ``[[expect]]`` entries and of ``--fail-on``: ``category``, ``severity`` and
    ``grade`` (floors), ``reach``, ``malware``, ``rule`` (an advisory id or an
    alias of one, or an analyzer rule id; a sequence), ``purl`` with
    ``version_range``, ``confidence`` (a floor), ``unit``, ``project`` and
    ``new``. ``where`` takes the same selectors as one ``--fail-on``
    expression, for example ``"grade=high,reach=reached"``. They are matched
    by the same code as the gate's, so a query and a gate that say the same
    thing select the same findings, except that the gate leaves out the
    findings a decision suppresses (``not_affected``, ``false_positive`` and
    ``resolved``), which a query lists with their triage state. Beside the
    selectors, a few filters exist only here: ``grades`` (a set of
    exploitability grades), ``cwe`` (a number or a sequence of them),
    ``triage`` (a state or ``none``), ``component`` (a ``cmp-`` handle) and
    ``scan`` (an ``sc-`` handle). Every filter combines with the others by
    AND. ``limit`` and ``offset`` page the answer; the findings come highest
    grade first.
    A filter the scan could not decide for some findings, such as a reach on
    findings no analyzer covered, is named in the answer's ``notAssessed``
    with the number of findings it could not decide, so an empty answer is
    never mistaken for a clean one.

    :param result: A result from :func:`scan` or :func:`load_scan`.
    :raises ValueError: When a filter is not one the grammar knows or its value
        is not valid; the message names the key and the valid values.
    """
    from depscan.lib import scan_query

    removed = {
        "vuln_id": "rule=[<advisory id>], which also matches an alias of the advisory",
        "severities": "severity=<floor> for the severity, or grades=[...] for exploitability grades",
    }
    for name, instead in removed.items():
        if name in filters:
            raise TypeError(
                f"query() no longer takes {name}: it filters findings, not VDR vulnerabilities, "
                f"and returns a document. Use {instead}."
            )
    try:
        return scan_query.query(result, **filters)
    except scan_query.QueryError as exc:
        raise ValueError(str(exc)) from exc


def _affects_purl(vuln, wanted_purl: str, wanted_purl_obj) -> bool:
    """Tell whether one of the vulnerability's ``affects`` refs is the purl."""
    for affect in vuln.get("affects") or []:
        if not isinstance(affect, dict):
            continue
        ref = affect.get("ref")
        if not isinstance(ref, str) or not ref:
            continue
        if ref == wanted_purl:
            return True
        ref_obj = parse_purl(ref)
        if not ref_obj or not wanted_purl_obj:
            continue
        identity = (
            str(ref_obj.get("type") or "").lower(),
            ref_obj.get("namespace"),
            ref_obj.get("name"),
        )
        wanted_identity = (
            str(wanted_purl_obj.get("type") or "").lower(),
            wanted_purl_obj.get("namespace"),
            wanted_purl_obj.get("name"),
        )
        if identity != wanted_identity:
            continue
        # A purl without a version matches every version of the package.
        if wanted_purl_obj.get("version") is not None and ref_obj.get(
            "version"
        ) != wanted_purl_obj.get("version"):
            continue
        wanted_qualifiers = wanted_purl_obj.get("qualifiers") or {}
        ref_qualifiers = ref_obj.get("qualifiers") or {}
        if any(ref_qualifiers.get(k) != v for k, v in wanted_qualifiers.items()):
            continue
        if wanted_purl_obj.get("subpath") and ref_obj.get("subpath") != wanted_purl_obj.get(
            "subpath"
        ):
            continue
        return True
    return False


def resolve(
    result: ScanResult,
    text: str,
    *,
    limit: Optional[int] = None,
    kinds: Optional[Any] = None,
) -> Dict[str, Any]:
    """Turn text into handles: every candidate ``text`` can mean in a scan.

    ``text`` is a handle of any kind (``sc-``, ``cmp-``, ``unit:``,
    ``project:``, ``file:``), a ``dsf1:`` finding id, an ``ev-`` record id,
    an advisory id or an alias of one, a purl with or without a version or
    qualifiers, a bare package name (``lodash``, ``@babel/core``,
    ``%40babel/core``, ``group:artifact``), a unit or project name, or a file
    path relative to the scanned tree or to a unit.

    The answer lists every candidate with the facts that tell them apart
    (kind, handle, purl, version, ecosystem, unit, project, declaring
    manifest, finding count and the scan handle), in the order the answer's
    ``order`` field states, and never picks one: when two fit, both are
    returned and the caller chooses by handle. Text that matches nothing
    returns an empty list with ``reason``; what the scan could not be
    searched for (no store, an older store) is named in ``notSearched``.
    Components, units, projects, files and evidence records are looked up in
    the store with SQL, never by loading its records.

    :param result: A result from :func:`load_scan`.
    :param limit: At most this many candidates are returned (default 25,
        at most 100); ``total`` counts all of them.
    :param kinds: Only candidates of these kinds are returned: any of
        ``component``, ``finding``, ``unit``, ``project``, ``file``,
        ``evidence`` and ``scan``.
    """
    from depscan.lib import resolve as resolve_lib

    return resolve_lib.resolve(result, text, limit=limit, kinds=kinds)


def why(
    result: ScanResult,
    subject: str,
    *,
    limit: Optional[int] = None,
    component: Optional[str] = None,
    confine: Optional[Callable[[str], Any]] = None,
) -> Dict[str, Any]:
    """Explain one subject of a saved scan, as one JSON document.

    ``subject`` is anything :func:`resolve` accepts: a finding id, a
    component handle or purl or name, a file, a project or a unit (the whole
    scan is ``sc-`` its handle). The document's ``kind`` says what it
    explains: ``finding``, ``component``, ``file``, ``project``, ``unit``,
    ``scan`` or ``evidence``. A subject that fits several things explains
    none of them: ``kind`` is ``candidates`` and the candidates are listed,
    so a caller never acts on a guess; one that fits nothing is a
    ``no-match`` document with the reason.

    Every claim cites a record id, a rule row or a store query, every list is
    capped with its full count beside it, and every fact the scan could not
    establish is in ``notAssessed`` with the reason. The text and Markdown
    renderings of the ``why`` command and the MCP ``why`` tool are views of
    this document, so the three agree. Only the scan directory is read: the
    document is the same on a copy of it on another machine, and says which
    facts need the source tree it was scanned from.

    :param result: A result from :func:`load_scan`.
    :param limit: How many items each list carries (default 10, at most 50).
    :param component: The ``cmp-`` handle of one component, to choose among
        findings that share an id: one advisory on two versions of a package
        is two findings with one fingerprint, and the subject alone cannot
        tell them apart. Only the candidates that are that component, or a
        finding on it, are kept.
    :param confine: Called with each path outside the scan directory the
        answer would read (the decisions file, a custom rule table, the
        source tree); it raises :class:`ValueError` for a path that may not
        be read, and that fact is then noted as not assessed. A server that
        answers other clients passes its root check here.
    :raises ValueError: When ``component`` is not a component handle.
    """
    from depscan.lib import why as why_lib

    return why_lib.why(result, subject, limit=limit, component=component, confine=confine)


def crypto(
    result: ScanResult,
    *,
    policy: str = "nist-ir-8547",
) -> Dict[str, Any]:
    """Build the post-quantum migration view document for ``result``: the
    scan's crypto asset uses and dependency readiness rows laid out under
    the migration actions, with the project context, coverage and not-assessed
    list. The document validates against the published ``depscan-crypto``
    schema. The comparison against a baseline lives in the
    ``depscan crypto --since`` verb, which matches uses on the asset
    identity and the place; this function builds one scan's document."""
    from depscan.lib import crypto_view

    crypto_view.apply_current_decisions(result)
    return crypto_view.view_for_result(result, policy=policy)


def crypto_plan(
    result: ScanResult,
    *,
    policy: str = "nist-ir-8547",
) -> Dict[str, Any]:
    """Build the post-quantum migration plan of ``result``: ordered steps in
    seven kinds, each naming the cdxgen fact it rests on and the findings it
    closes, with the conflicts between steps and what no step covers. The
    plan is built from the same view :func:`crypto` returns, so the two
    never disagree about a fact, and it validates against the published
    ``depscan-crypto-plan`` schema. dep-scan never applies a step."""
    from analysis_lib.findings import schemas

    from depscan.lib import crypto_plan as crypto_plan_lib

    plan = crypto_plan_lib.build_plan(crypto(result, policy=policy))
    reports_dir = getattr(result, "reports_dir", None)
    if reports_dir:
        plan["scanDir"] = os.path.abspath(str(reports_dir)).replace(os.sep, "/")
    schemas.validate("depscan-crypto-plan", plan)
    return plan


def focus(
    result: ScanResult,
    *,
    focus_rules: Optional[str] = None,
    limit: Optional[int] = None,
    expectations: Optional[Dict[str, Any]] = None,
    decisions_digest: Optional[str] = None,
    baseline_digest: Optional[str] = None,
    unit: Optional[str] = None,
    project: Optional[str] = None,
    use_cache: bool = True,
    confine: Optional[Callable[[str], Any]] = None,
    reapply_decisions: bool = True,
) -> Dict[str, Any]:
    """Build or load the ``depscan-focus`` document for ``result``.

    Returns the cached ``depscan.focus.json`` when its recorded digests still
    match the current findings, decisions, focus rules, baseline and cap, and
    otherwise recomputes on read without writing back to disk.

    :param result: A result from :func:`scan` or :func:`load_scan`.
    :param focus_rules: Optional path to a replacement focus rule table (YAML).
    :param limit: Optional cap on focus items (5 to 12).
    :param expectations: Optional re-evaluated gate document.
    :param unit: Optional workspace unit name or ``unit:`` handle filter.
    :param project: Optional project token or ``project:`` handle filter.
    :param use_cache: Set False to force recomputation.
    :param confine: Optional path confinement callable for server callers.
    :param reapply_decisions: Apply the decisions file as it is on disk now to
        ``result.findings`` before building (the default). A caller that
        already re-evaluated the decisions passes its gate document as
        ``expectations`` and False here.
    :raises ValueError: When ``focus_rules`` or ``limit`` is invalid, or when
        the focus rule table the scan recorded cannot be used
        (:class:`depscan.lib.focus.FocusRulesUnavailable`).
    """
    from depscan.lib import focus as focus_lib

    return focus_lib.load_or_compute_focus(
        result,
        focus_rules_path=focus_rules,
        limit=limit,
        expectations=expectations,
        decisions_digest=decisions_digest,
        baseline_digest=baseline_digest,
        unit=unit,
        project=project,
        use_cache=use_cache,
        confine=confine,
        reapply_decisions=reapply_decisions,
    )


def explain(result: ScanResult, *, mode: str = "EndpointsAndReachables", prompts_file=None) -> str:
    """Run the explanation of the ``--explain`` rendering and return its text.

    The explanation runs for every project type of the result, reading the
    evidence store and the OpenAPI specifications from
    ``result.reports_dir`` (the in-scan ``--explain`` rendering reads the
    same store; a scan result records only the reports directory). The endpoint reachability maps the
    in-scan explanation uses are not persisted, so flows render without the
    endpoint markers. ``prompts_file`` receives the LLM prompts in the
    ``LLMPrompts`` mode, exactly as the ``--explain`` rendering writes them.

    The text is captured from the console the explainer renders on, with
    colour codes stripped, so it is the same content the CLI prints. It
    explains the whole scan; to explain one finding, component, file,
    project or unit, use :func:`why`.

    :param result: A result from :func:`scan` or :func:`load_scan`.
    :param mode: One of the ``--explanation-mode`` values.
    :param prompts_file: File the ``LLMPrompts`` mode writes its prompts to.
    :returns: The rendered explanation.
    :raises ScanError: When the explanation would be empty; the message names
        what is missing. An empty explanation is never returned as if there
        were nothing to explain.
    """
    texts = []
    for tscan in result.types:
        # The explainer reads these three attributes of the analyzer result;
        # the reachability maps are not written to disk today.
        vdr_result = SimpleNamespace(
            pkg_vulnerabilities=tscan.vulnerabilities,
            endpoint_reached_purls={},
            reached_services={},
        )
        was_quiet = console.quiet
        console.quiet = False
        console.begin_capture()
        try:
            explainer.explain(
                tscan.project_type,
                result.reports_dir,
                result.reports_dir,
                tscan.vdr_file,
                vdr_result,
                mode,
                prompts_file,
            )
        finally:
            text = console.end_capture()
            console.quiet = was_quiet
        texts.append(text)
    combined = "\n".join(texts)
    if not combined.strip():
        raise ScanError(_explain_missing_message(result, mode))
    return _ANSI_RE.sub("", combined)


# Style escapes the captured console render carries when colours are on.
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _evidence_store_of(result: ScanResult) -> str:
    """The evidence store path of a scan result, refused when there is none.

    The store is derived data: a scan of this version always writes it, and
    ``depscan store rebuild`` builds it again from the raw files a scan
    directory holds, so a missing file is an error naming the fix, never an
    empty answer."""
    store = os.path.join(str(result.reports_dir), scan_directory.EVIDENCE_DB_FILE)
    if not os.path.isfile(store):
        raise ScanError(
            f"The scan at '{result.reports_dir}' carries no evidence store "
            f"({scan_directory.EVIDENCE_DB_FILE}). Run `depscan store rebuild "
            f"{result.reports_dir}` to build it from the raw reports the scan "
            "directory holds."
        )
    return store


@contextlib.contextmanager
def _store_errors(result: ScanResult):
    """Turn a store this version cannot read into a :class:`ScanError`.

    A store an earlier dep-scan wrote lacks the repository, project and
    slices columns the evidence and project questions read, and a damaged
    file fails inside SQLite; either way the message names the rebuild that
    fixes it, never a raw SQLite error.
    """
    import sqlite3

    from analysis_lib.evidence.query import NewerStoreError, OutdatedStoreError

    rebuild = (
        f"Run `depscan store rebuild {result.reports_dir}` to build it again from the raw "
        "reports the scan directory holds."
    )
    try:
        yield
    except NewerStoreError as exc:
        raise ScanError(
            f"The evidence store of the scan at '{result.reports_dir}' has layout version "
            f"{exc.version}, written by a later dep-scan. Read it with that version, or {rebuild[0].lower()}{rebuild[1:]}"
        ) from exc
    except OutdatedStoreError as exc:
        raise ScanError(
            f"The evidence store of the scan at '{result.reports_dir}' was written by an "
            f"earlier dep-scan and lacks {', '.join(exc.missing)}. {rebuild}"
        ) from exc
    except sqlite3.DatabaseError as exc:
        raise ScanError(
            f"The evidence store of the scan at '{result.reports_dir}' cannot be read "
            f"({exc}). {rebuild}"
        ) from exc


def _check_project_selectors(
    result: ScanResult,
    store: str,
    *,
    unit: Optional[str],
    project_type: Optional[str],
    slice_kind: Optional[str],
) -> None:
    """Refuse a unit, project type or slices kind the scan does not carry,
    naming the ones it does, so a misspelled selector is never read as an
    empty answer."""
    from analysis_lib.evidence import query as evidence_query

    if slice_kind is not None:
        known = sorted(set(evidence_query.slice_kinds(store)) | set(scan_directory._SLICE_KINDS))
        if slice_kind not in known:
            raise ScanError(
                f"Unknown slices kind '{slice_kind}'; the slices kinds are: {', '.join(known)}."
            )
    if project_type is not None:
        known = sorted(
            set(evidence_query.project_types(store))
            | {
                str(name)
                for name, _ in scan_directory.stage_outputs(result.manifest or {}, "inventory")
                if name
            }
        )
        if project_type not in known:
            raise ScanError(
                f"The scan carries no project of type '{project_type}'; its project types "
                f"are: {', '.join(known) or 'none'}."
            )
    if unit:
        known = evidence_query.units(store)
        if unit not in known:
            if not known:
                raise ScanError(
                    f"The scan carries no repository unit '{unit}': it is not a workspace "
                    "scan, so leave the unit out."
                )
            raise ScanError(
                f"The scan carries no repository unit '{unit}'; its units are: {', '.join(known)}."
            )


def evidence(
    result: ScanResult,
    *,
    purl: Optional[str] = None,
    file: Optional[str] = None,
    line: Optional[int] = None,
    symbol: Optional[str] = None,
    kind: Optional[str] = None,
    producer: Optional[str] = None,
    project: Optional[Dict[str, Any]] = None,
    slice_kind: Optional[str] = None,
    limit: Optional[int] = None,
    after: Optional[str] = None,
) -> Dict[str, Any]:
    """Answer an evidence question about a scan: where is a package used,
    what does a file use, which records name a symbol.

    The answers come from the scan's evidence store over the query layer in
    ``analysis_lib.evidence.query``. Every selector the call gives narrows
    the answer; give none and the call is refused, because a scan-wide
    record walk is :func:`analysis_lib.evidence.store.read`'s business.
    ``project`` names the record's project as a dict of ``unit``,
    ``projectType`` and ``token``, all optional; it only narrows, so a
    ``project`` without ``slice_kind`` and without another selector is
    refused too. ``slice_kind`` narrows an answer to the records of one
    slices kind (``usages``, ``callsites`` and the rest). ``line`` narrows
    ``file`` and is refused without it. A unit, project type or slices
    kind the scan does not carry is refused with the ones it does carry.
    Each answer record carries its ``ev-`` id, its locations as file and
    line, its callstack frames, and the raw report path it was read from
    (``source``, relative to the scan directory; a stored path that is
    absolute or climbs out with ``..`` is returned as None with a
    ``source-outside-scan`` caveat), so a caller can open what the record
    summarizes.

    ``limit`` and ``after`` page the answer: the records whose ``ev-`` id
    sorts after ``after``, at most ``limit`` of them. The page is read in
    SQL, so a page decodes only its own records.

    :param result: A result from :func:`scan` or :func:`load_scan`.
    :returns: ``{"records": [...], "returned": n, "total": m}`` where each
        record carries ``id``, ``producer``, ``kind``, ``polarity``,
        ``purls``, ``locations``, ``frames``, ``source`` and the project
        its report belongs to, and ``total`` counts the whole answer. When
        ``limit`` cut the answer short, ``nextAfter`` is the id to pass as
        ``after`` for the page that follows.
    :raises ScanError: When the scan carries no store or a store an earlier
        dep-scan wrote, no selector was given, ``line`` came without
        ``file``, or a selector names what the scan does not carry.
    """
    from analysis_lib.evidence import query as evidence_query

    store = _evidence_store_of(result)
    unit = project_type = token = None
    if isinstance(project, dict):
        unit = project.get("unit")
        project_type = project.get("projectType") or project.get("project_type")
        token = project.get("token")
    elif isinstance(project, str) and project:
        token = project
    if line is not None and file is None:
        raise ScanError("evidence was given a line without a file: a line narrows a file.")
    if not (
        purl
        or file is not None
        or symbol
        or kind
        or producer
        or (slice_kind and (project_type or token or unit))
    ):
        raise ScanError(
            "evidence needs a selector: a purl, a file, a symbol, a kind or a producer, "
            "or a slices kind with the project whose slices it is"
        )
    selectors = {
        "purl": purl,
        "file": file,
        "line": line,
        "symbol": symbol,
        "kind": kind,
        "producer": producer,
        "unit": unit,
        "project_type": project_type,
        "token": token,
        "slice_kind": slice_kind,
    }
    page_size = None if limit is None else max(0, int(limit))
    with _store_errors(result):
        _check_project_selectors(
            result, store, unit=unit, project_type=project_type, slice_kind=slice_kind
        )
        pairs = evidence_query.search(
            store,
            after=after,
            limit=None if page_size is None else page_size + 1,
            **selectors,
        )
        more = page_size is not None and len(pairs) > page_size
        if more:
            pairs = pairs[:page_size]
        if page_size is None and after is None:
            total = len(pairs)
        else:
            total = evidence_query.count(store, **selectors)
    records = [_evidence_entry(record, artifact) for record, artifact in pairs]
    answer: Dict[str, Any] = {"records": records, "returned": len(records), "total": total}
    if more and records:
        answer["nextAfter"] = records[-1]["id"]
    return answer


def _evidence_artifacts(result: ScanResult, **filters) -> List[Dict[str, Any]]:
    """The artifact rows of the scan's store that match ``filters`` (unit,
    project type, token, kind, slices kind or producer), with a store this
    version cannot read refused as in :func:`evidence`."""
    from analysis_lib.evidence import query as evidence_query

    store = _evidence_store_of(result)
    with _store_errors(result):
        return evidence_query.artifacts(store, **filters)


def projects(result: ScanResult) -> Dict[str, Any]:
    """The projects of a scan: one entry per project a per-project run
    executed, with its unit (the repository of a workspace scan), the
    directory below the scanned tree, the BOM it wrote and why it was not
    assessed when it was not, the repository units beside them, and, for a
    workspace scan, the duplicates it skipped and the directories it did
    not walk, as the manifest records them.

    A BOM the manifest's inventory stage settled on whose project has no
    row of its own (the one project of a single-BOM run, or a type that ran
    without a per-project run beside types that ran with one) is listed as
    an entry too, with the unit, type and token its place in the layout
    names, so every BOM the inventory stage recorded has an entry.

    :raises ScanError: When the scan carries no store, or a store an
        earlier dep-scan wrote.
    """
    from analysis_lib.evidence import query as evidence_query

    store = _evidence_store_of(result)
    with _store_errors(result):
        rows = evidence_query.projects(store)
        repositories = evidence_query.repositories(store)
    duplicates: List[Dict[str, Any]] = []
    excluded: List[Dict[str, Any]] = []
    record = (result.manifest or {}).get("repositories")
    if isinstance(record, dict):
        for duplicate in record.get("duplicates") or []:
            if isinstance(duplicate, dict) and duplicate.get("name"):
                duplicates.append(
                    {
                        "name": duplicate["name"],
                        "path": duplicate.get("path"),
                        "remote": duplicate.get("remote"),
                        "commit": duplicate.get("commit"),
                        "duplicateOf": duplicate.get("duplicateOf"),
                        "reason": duplicate.get("reason"),
                    }
                )
        for entry in record.get("excludedDirectories") or []:
            if isinstance(entry, dict) and entry.get("path"):
                excluded.append({"path": entry["path"], "reason": entry.get("reason")})
    rows.extend(_inventory_projects(result, rows))
    return {
        "projects": rows,
        "repositories": repositories,
        "duplicates": duplicates,
        "excludedDirectories": excluded,
    }


def _inventory_projects(result: ScanResult, rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The entries of the inventory stage's BOMs that no project row names.

    Each BOM's place in the layout (``boms/[<unit>/]<type>/<token>/``) gives
    the entry its unit and token, and a BOM whose unit, type and token a
    project row already carries adds nothing. A BOM outside the layout (the
    flat ``sbom-<type>.cdx.json`` of a single-BOM run) cannot be matched to
    a project, so it is listed only for a type no project row names: the
    first one of its type takes the token ``root`` and any after it the
    BOM's file stem, so no two entries share a key.
    """
    seen = {(row.get("unit"), row.get("project_type"), row.get("token")) for row in rows}
    types_with_rows = {row.get("project_type") for row in rows}
    extra: List[Dict[str, Any]] = []
    for project_type, relative in scan_directory.stage_outputs(result.manifest or {}, "inventory"):
        place = scan_directory.layout_place(relative, str(result.reports_dir))
        if place is not None and place[0] == scan_directory.BOMS_DIR:
            unit, token = place[1], place[3]
        elif project_type in types_with_rows:
            continue
        else:
            unit = None
            token = "root"
            if (unit, project_type, token) in seen:
                token = os.path.basename(str(relative)).split(".", 1)[0] or str(relative)
        key = (unit, project_type, token)
        if key in seen:
            continue
        seen.add(key)
        extra.append(
            {
                "unit": unit,
                "project_type": project_type,
                "token": token,
                "name": token,
                "root": None,
                "bom": relative,
                "success": True,
                "reason": None,
            }
        )
    return extra


def _evidence_entry(record, artifact: Dict[str, Any]) -> Dict[str, Any]:
    """One evidence record as the evidence API and the MCP tools publish
    it: the identity, the locations and the frames, and the raw report the
    record was read from."""
    return {
        "id": record.id,
        "producer": record.producer.name,
        "producerVersion": record.producer.version,
        "kind": record.kind,
        "polarity": record.polarity,
        "confidence": record.confidence,
        "purls": list(record.subject.purls),
        "locations": [
            {"file": location.file, "line": location.line, "method": location.method}
            for location in record.locations
        ],
        "frames": [
            {
                "file": node.file,
                "line": node.line,
                "method": node.method,
                "symbol": node.symbol,
            }
            for node in record.path or []
        ],
        "symbols": sorted({node.symbol for node in record.path or [] if node.symbol}),
        "source": record.source,
        "artifactUnit": artifact.get("repository") or None,
        "artifactProjectType": artifact.get("project_type"),
        "artifactToken": artifact.get("token"),
        "artifactSliceKind": artifact.get("slice_kind"),
        "caveats": [{"kind": caveat.kind, "detail": caveat.detail} for caveat in record.caveats],
    }


def _explain_missing_message(result: ScanResult, mode: str) -> str:
    """Name what an empty explanation is missing, based on its mode."""
    reports_dir = result.reports_dir
    store = os.path.join(str(reports_dir), scan_directory.EVIDENCE_DB_FILE)
    specs = glob.glob(os.path.join(str(reports_dir), "**", "*openapi*.json"), recursive=True)
    if mode == "Endpoints":
        if not specs:
            return (
                f"The explanation for mode '{mode}' produced no output: no "
                f"OpenAPI specification (*openapi*.json) was found under "
                f"'{reports_dir}'. Generate one with cdxgen --spec and re-run."
            )
    elif not os.path.isfile(store):
        return (
            f"The explanation for mode '{mode}' produced no output: no "
            f"evidence store ({scan_directory.EVIDENCE_DB_FILE}) was found "
            f"under '{reports_dir}'. Run a reachability analysis with this "
            "version, which writes the store, rebuild one with `depscan "
            "store rebuild`, and re-run."
        )
    return (
        f"The explanation for mode '{mode}' produced no output: the inputs "
        f"under '{reports_dir}' were read but no evidence record met the "
        "rendering gates, so there is nothing to explain at this fidelity."
    )


def _diff_side(value: Any, label: str) -> Any:
    """The side of a diff a caller's input is: a result, a scan directory or
    a findings file."""
    from depscan.lib import scan_diff

    if isinstance(value, ScanResult):
        return scan_diff.side_from_result(value, label)
    path = os.fspath(value)
    if os.path.isdir(path):
        try:
            return scan_diff.side_from_result(load_scan(path), label)
        except ScanError as exc:
            raise ScanError(
                f"the {label} input cannot be read as a scan directory: {exc}"
            ) from exc
    if os.path.isfile(path):
        return scan_diff.side_from_file(path, label)
    raise ScanError(
        f"the {label} input '{path}' is neither a scan directory nor a findings file: "
        "there is no such path"
    )


def diff(old: Any, new: Any) -> ScanDiff:
    """Compare two scans by finding fingerprint.

    Each input is a :class:`ScanResult` (from :func:`scan` or
    :func:`load_scan`), the path of a scan directory, or the path of a
    ``depscan.findings.json`` file. A findings file brings its findings and
    nothing else, so the comparisons that need a manifest or the evidence store
    (the database, the analyzers, the units, which components were removed)
    are left out of the answer and named in ``not_assessed``.

    The identity of a finding is its ``dsf1`` id, the identity baselines and
    decisions use. A finding only in ``new`` goes to :attr:`ScanDiff.new` and
    one only in ``old`` to :attr:`ScanDiff.fixed`, each with a reason when the
    scans show one. A finding in both whose grade, severity, reach, exposure,
    triage state, gate result or components differ goes to
    :attr:`ScanDiff.changed`, with each changed field and both values; one
    that was triaged away is marked ``triaged`` and is not counted as fixed. A
    finding of a unit the new scan did not cover is neither fixed nor still
    present, and goes to :attr:`ScanDiff.not_scanned`. What the two scans
    looked at differently (the database flavor or build, the analyzers, the
    units) is in :attr:`ScanDiff.warnings`.

    :param old: The earlier scan.
    :param new: The later scan.
    :returns: The :class:`ScanDiff`; :meth:`ScanDiff.document` is the
        ``depscan-diff`` document the command line and the MCP server return.
    :raises ScanError: When an input is not a scan directory or a findings
        file, or carries no findings to compare.
    """
    from depscan.lib import scan_diff

    try:
        return scan_diff.compare(_diff_side(old, "old"), _diff_side(new, "new"))
    except scan_diff.DiffInputError as exc:
        raise ScanError(str(exc)) from exc
