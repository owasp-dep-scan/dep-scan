import contextlib
import datetime
import hashlib
import inspect
import json
import os
import shutil
import tempfile
import uuid
from dataclasses import dataclass, field
from importlib.metadata import version as package_version
from typing import Any, Dict, List, Optional, Sequence, Tuple

from xbom_lib import BOMResult, XBOMGenerator
from xbom_lib.offline import offline_requested

BLINT_AVAILABLE = False
try:
    # blint's public API only. The engine modules behind it (runners,
    # options, file discovery) are blint's to change between releases.
    from blint.api import BlintApiError, BlintdbUnavailableError, analyze_many, sbom

    BLINT_AVAILABLE = True
except ImportError:
    pass

#: The files blint's review run writes into the reports directory, by the
#: name blint gives them. ``findings.json`` and ``reviews.json`` are written
#: only when there is something to report; the coverage file is always written
#: so an empty review can be told from one that never ran.
BLINT_FINDINGS_FILE = "findings.json"
BLINT_REVIEWS_FILE = "reviews.json"
BLINT_COVERAGE_FILE = "analysis-coverage.json"
#: dep-scan's own digest of the per-binary facts blint's metadata carries:
#: the hardening facts and the symbol names the finding converters join on.
#: It is written from the run's own results, never from the metadata files.
BLINT_FACTS_FILE = "binary-facts.json"

#: How many symbol names one binary's facts keep before the rest are counted
#: in ``symbolsComplete: false``. A name list that hits the cap cannot answer
#: whether a function's symbol is in the binary.
SYMBOL_CAP = 4000

#: Function names the disassembler made up from an address; they identify
#: nothing and never enter the symbol facts.
_SYNTHETIC_NAME_PREFIX = "sub_"


def _write_report(reports_dir: str, name: str, document: Dict[str, Any]) -> None:
    """Write one review report the way blint's CLI names and encodes it."""
    with open(os.path.join(reports_dir, name), "w", encoding="utf-8") as handle:
        json.dump(document, handle, default=str)


def _memory_safety_document(report: Any) -> Dict[str, Any]:
    """The JSON-ready document for one binary's memory-safety report.

    blint's public API returns the report as objects; only its CLI writes
    the file, through an engine module dep-scan does not import. The
    document is composed from the report's public fields and keeps the
    shape blint's own CLI writes: format_version, blint_version, binary,
    min_confidence, rules, findings, findings_below_min_confidence,
    suppressed (the findings the safe-language gate held back, on a blint
    whose report carries them) and coverage.
    """
    coverage = list(getattr(report, "coverage", None) or ())
    binary = {**coverage[0].binary.to_dict(), "slice": None} if coverage else None
    min_confidence = getattr(report, "min_confidence", None)
    document: Dict[str, Any] = {
        "format_version": "1",
        "blint_version": package_version("blint"),
        "binary": binary,
        "min_confidence": getattr(min_confidence, "value", min_confidence),
        "rules": [rule.to_dict() for rule in getattr(report, "rules", ())],
        "findings": [finding.to_dict() for finding in getattr(report, "findings", ())],
        "findings_below_min_confidence": getattr(report, "findings_below_min_confidence", 0),
    }
    if hasattr(report, "suppressed"):
        document["suppressed"] = [
            finding.to_dict() for finding in getattr(report, "suppressed", None) or ()
        ]
    document["coverage"] = [record.to_dict() for record in coverage]
    return document


def blintdb_requested(options: Dict[str, Any]) -> bool:
    """Whether the binary SBOM should match functions against blintdb.

    blintdb is a download of tens of gigabytes, so it is used only when asked
    for: an explicit ``use_blintdb`` option wins (the post-build lifecycle BOM
    sets it to False), and otherwise ``USE_BLINTDB=true`` (or ``1``) in the
    environment turns it on. blint downloads the database on first use.
    """
    if options.get("use_blintdb") is not None:
        return bool(options["use_blintdb"])
    return os.getenv("USE_BLINTDB", "").strip().lower() in ("true", "1")


def _offline_requested(options: Dict[str, Any]) -> bool:
    """Whether the scan this generator runs in asked for the offline
    guarantee; the offline flag and the internal options of the offline
    profile ride in the same options mapping."""
    return offline_requested(options)


def _sqlite_truncation(db_file: str) -> Optional[Tuple[int, int]]:
    """``(actual, expected)`` bytes when a SQLite file is shorter than its
    header says, else None.

    The 100-byte header records the page size (offset 16) and the size in
    pages (offset 28), valid when the change counter (offset 24) equals the
    version-valid-for number (offset 92). A download cut short leaves a file
    shorter than that, and blint downloads such a file again on use. A file
    shorter than the header itself is cut short too.
    """
    try:
        actual = os.path.getsize(db_file)
        with open(db_file, "rb") as handle:
            header = handle.read(100)
    except OSError:
        return None
    if len(header) < 100:
        return (actual, 100)
    if not header.startswith(b"SQLite format 3\x00"):
        return None
    page_size = int.from_bytes(header[16:18], "big")
    if page_size == 1:
        page_size = 65536
    page_count = int.from_bytes(header[28:32], "big")
    if not page_count or header[24:28] != header[92:96]:
        return None
    expected = page_size * page_count
    return (actual, expected) if actual < expected else None


def _blintdb_refresh_requested() -> bool:
    """Whether blint was asked to download blintdb again even when a copy is
    present: ``BLINTDB_REFRESH``, which blint reads once, when its config
    module is imported, so both the environment and that value count."""
    if os.getenv("BLINTDB_REFRESH", "") in ("true", "True", "1"):
        return True
    if not BLINT_AVAILABLE:
        return False
    from blint import config as blint_config

    return bool(getattr(blint_config, "BLINTDB_REFRESH", False))


def _blintdb_present() -> bool:
    """Whether blint's local blintdb copy exists, so using it needs no
    download."""
    if not BLINT_AVAILABLE:
        return False
    from blint.config import BLINTDB_LOC

    return os.path.exists(BLINTDB_LOC)


def blintdb_offline_reason(options: Dict[str, Any]) -> Optional[str]:
    """Why an offline scan cannot use the blintdb it asked for, or None.

    blint downloads the database when there is no copy, when the copy is
    truncated (an interrupted download), when ``BLINTDB_REFRESH`` is set and
    when a database image other than its default is named, and a download
    is what the offline guarantee forbids. The image is never named in an
    offline run (see :class:`BlintGenerator`), so the other three decide.
    None when blintdb was not requested, the scan is online, or the local
    copy can be used as it is.
    """
    if not (blintdb_requested(options) and _offline_requested(options)):
        return None
    if not BLINT_AVAILABLE:
        return None
    from blint.config import BLINTDB_LOC

    if not os.path.exists(BLINTDB_LOC):
        why = "blintdb is not present locally"
    elif truncated := _sqlite_truncation(BLINTDB_LOC):
        why = "the local blintdb is truncated (%d of %d bytes)" % truncated
    elif _blintdb_refresh_requested():
        why = "BLINTDB_REFRESH asks blint to download blintdb again"
    else:
        return None
    return (
        f"{why}, so the binary SBOM was generated without it: needs network "
        "access; --offline was set"
    )


def effective_use_blintdb(options: Dict[str, Any], logger=None) -> bool:
    """Whether the binary SBOM may match functions against blintdb here.

    An offline run uses blintdb only when the local copy needs no download
    (see :func:`blintdb_offline_reason`). The reason is logged at error
    level, so the missing layer is a stated condition and never reads as
    "no match".
    """
    use_blintdb = blintdb_requested(options)
    reason = blintdb_offline_reason(options)
    if use_blintdb and reason:
        if logger:
            logger.error("%s", reason)
        return False
    return use_blintdb


@dataclass
class BlintReviewResult:
    """Outcome of one blint security review run.

    ``files`` lists the report files written under the reports directory.
    ``findings`` are the hardening and security check findings, ``reviews``
    the capability reviews, ``facts`` the per-binary hardening and symbol
    entries of ``binary-facts.json``. No file of the memory-safety
    pipeline is among ``files`` when the installed blint does not carry
    the pipeline; :func:`blint_memory_safety_supported` is how a caller
    tells that case from a pipeline that found nothing.
    """

    success: bool = False
    findings: List[Dict[str, Any]] = field(default_factory=list)
    reviews: List[Dict[str, Any]] = field(default_factory=list)
    facts: List[Dict[str, Any]] = field(default_factory=list)
    files: List[str] = field(default_factory=list)
    command_output: Optional[str] = None


def blint_memory_safety_supported() -> bool:
    """Whether the installed blint can run its memory-safety pipeline.

    The pipeline (the ``memory_safety`` argument of ``analyze_many``) ships
    in blint releases after 4.1.1; the check reads the installed function's
    own signature, so a newer release is used the day it is installed and
    no version is stored anywhere.
    """
    if not BLINT_AVAILABLE:
        return False
    try:
        parameters = inspect.signature(analyze_many).parameters
    except (TypeError, ValueError):  # pragma: no cover - a signature blint always gives
        return False
    return "memory_safety" in parameters


def _sbom_accepts(name: str) -> bool:
    """Whether the installed ``blint.api.sbom`` takes the keyword ``name``,
    read from its signature, as :func:`blint_memory_safety_supported` reads
    ``analyze_many``."""
    try:
        parameters = inspect.signature(sbom).parameters.values()
    except (TypeError, ValueError):  # pragma: no cover - a signature blint always gives
        return False
    return any(
        parameter.name == name or parameter.kind is inspect.Parameter.VAR_KEYWORD
        for parameter in parameters
    )


#: The parts of blint's ``build_records`` dep-scan reads and stores.
BUILD_RECORD_KEYS_KEPT = ("sources", "go_build_settings", "summary")


def _symbol_names(metadata: Dict[str, Any]) -> Tuple[List[str], bool]:
    """The function symbol names of one binary's metadata, sorted and
    deduplicated, and whether the list is the whole table.

    The names come from the function list the parsers build and from the
    symbol tables (the static one when the binary carries it, the dynamic
    one always). A name the disassembler made up from an address is left
    out: it identifies nothing across builds.
    """
    names: set = set()
    for key in ("functions", "symtab_symbols", "dynamic_symbols"):
        for entry in metadata.get(key) or []:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name") or entry.get("short_name")
            if (
                isinstance(name, str)
                and name.strip()
                and not name.startswith(_SYNTHETIC_NAME_PREFIX)
            ):
                names.add(name.strip())
    ordered = sorted(names)
    return ordered[:SYMBOL_CAP], len(ordered) <= SYMBOL_CAP


def _binary_facts(metadata: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """One binary's entry of the facts document, from its metadata.

    The hardening facts are the blocks blint computes
    (``security_properties``, its declared gaps, and the ``memory_safety``
    block of blint 4.1.0 and later), kept as the producer wrote them; the
    symbols are the function symbol names :func:`_symbol_names` read. A
    unit without metadata (an archive that yielded several members)
    contributes nothing.
    """
    if not isinstance(metadata, dict) or not str(metadata.get("file_path") or "").strip():
        return None
    security = metadata.get("security_properties")
    security = security if isinstance(security, dict) else {}
    gaps = metadata.get("security_properties_gaps")
    build_records = metadata.get("build_records")
    facts = {
        "binary": metadata.get("file_path"),
        "sha256": (metadata.get("hashes") or {}).get("sha256")
        if isinstance(metadata.get("hashes"), dict)
        else None,
        "exeType": metadata.get("exe_type"),
        "architecture": metadata.get("arch") or metadata.get("machine_type"),
        "stripped": bool(security.get("stripped")),
        "securityProperties": security,
        "securityPropertiesGaps": gaps if isinstance(gaps, list) else [],
        "memorySafety": metadata.get("memory_safety")
        if isinstance(metadata.get("memory_safety"), dict)
        else {},
    }
    if isinstance(build_records, dict):
        # blint's build records (ELF only), cut to what dep-scan reads: the
        # sources, the Go build settings and the summary facts as the
        # producer wrote them. The annobin notes, string notes and compile
        # units hold one entry per function or unit and are not kept.
        facts["buildRecords"] = {
            key: build_records[key] for key in BUILD_RECORD_KEYS_KEPT if key in build_records
        }
    symbols, complete = _symbol_names(metadata)
    facts["symbols"] = symbols
    facts["symbolsComplete"] = complete
    return facts


def run_blint_reviews(
    src_dirs: List[str],
    reports_dir: str,
    exclude: Sequence[str] = (),
    *,
    memory_safety: bool = False,
    min_confidence: str = "medium",
) -> BlintReviewResult:
    """Run blint's security checks and capability reviews and keep the reports.

    The SBOM mode of blint produces no findings; the review mode, which is
    what the ``blint`` command runs by default, does. This runs that mode
    through ``blint.api.analyze_many`` over the same paths, without printing
    anything, and writes ``findings.json``, ``reviews.json`` and
    ``analysis-coverage.json`` into ``reports_dir``. The per-binary metadata
    blint can export is not written; the SBOM already carries it. Findings
    and reviews that blint could not attribute to an analyzed file are kept
    in the coverage report under ``unmatched`` rather than dropped.

    With ``memory_safety`` the run also asks blint for its memory-safety
    pipeline (which disassembles first) and writes every binary's
    ``<name>-memory-safety.json`` beside the other reports, and
    ``binary-facts.json``, the per-binary hardening facts and symbol names
    of the run's own metadata. ``min_confidence`` is blint's own floor for
    the memory-safety findings.

    A failure never raises: it is returned as ``success=False`` with the
    reason, so a review problem cannot take the SBOM down with it.

    The paths are made absolute first. blint names each binary by the path
    it walked, so a relative path would leave the reports naming files
    relative to the working directory, which no reader of the reports can
    place under the scan root.

    ``exclude`` lists cdxgen-style globs anchored at each directory in
    ``src_dirs``, applied by blint's own file discovery.
    """
    src_dirs = [os.path.abspath(src) for src in src_dirs]
    # A reports directory reused by an earlier scan can hold reports from it.
    # They go before the review starts, so a review that fails or does not run
    # leaves nothing that reads as this scan's result.
    for stale in (BLINT_FINDINGS_FILE, BLINT_REVIEWS_FILE, BLINT_COVERAGE_FILE, BLINT_FACTS_FILE):
        with contextlib.suppress(OSError):
            os.remove(os.path.join(reports_dir, stale))
    with contextlib.suppress(OSError):
        for stale in os.listdir(reports_dir or "."):
            if stale.endswith("-memory-safety.json"):
                os.remove(os.path.join(reports_dir, stale))
    if not BLINT_AVAILABLE:
        return BlintReviewResult(
            success=False, command_output="blint is not installed; no review was run."
        )
    if memory_safety and not blint_memory_safety_supported():
        # The pipeline ships with blint's main branch; a release without it
        # is reviewed as it always was, without the memory-safety documents.
        memory_safety = False
    try:
        kwargs: Dict[str, Any] = {"exclude": list(exclude), "quiet": True}
        if memory_safety:
            # The rules read the functions the disassembler produces; blint's
            # CLI turns --disassemble on with --memory-safety and the API
            # caller does the same.
            kwargs["memory_safety"] = True
            kwargs["min_confidence"] = min_confidence
            kwargs["disassemble"] = True
        batch = analyze_many(src_dirs, **kwargs)
        findings = [f for unit in batch.results for f in unit.findings]
        reviews = [r for unit in batch.results for r in unit.reviews]
        header = {
            "scan_id": os.environ.get("SCAN_ID", str(uuid.uuid4())),
            "created": f"{datetime.datetime.now(datetime.timezone.utc):%Y-%m-%d %H:%M:%S%z}",
        }
        coverage = {**header, **batch.coverage}
        if batch.unmatched:
            coverage["unmatched"] = batch.unmatched
        files = []
        os.makedirs(reports_dir, exist_ok=True)
        _write_report(reports_dir, BLINT_COVERAGE_FILE, coverage)
        files.append(BLINT_COVERAGE_FILE)
        if findings:
            _write_report(reports_dir, BLINT_FINDINGS_FILE, {**header, "findings": findings})
            files.append(BLINT_FINDINGS_FILE)
        if reviews:
            _write_report(reports_dir, BLINT_REVIEWS_FILE, {**header, "reviews": reviews})
            files.append(BLINT_REVIEWS_FILE)
        # The facts document stands even when nothing else had something to
        # report: the hardening facts and the symbols are the run's own
        # answer about every binary it parsed.
        facts = [
            entry for entry in (_binary_facts(unit.metadata) for unit in batch.results) if entry
        ]
        if facts:
            _write_report(reports_dir, BLINT_FACTS_FILE, {**header, "binaries": facts})
            files.append(BLINT_FACTS_FILE)
        if memory_safety:
            for unit in batch.results:
                # The attribute ships with the pipeline, whose presence
                # blint_memory_safety_supported() checked before the run;
                # blints without it never reach this branch.
                report = getattr(unit, "memory_safety", None)
                if report is None:
                    continue
                exe_name = (
                    (unit.metadata or {}).get("file_path")
                    if isinstance(unit.metadata, dict)
                    else None
                )
                if not exe_name:
                    continue
                name = f"{os.path.basename(exe_name)}-memory-safety".lower() + ".json"
                if name in files:
                    # Two binaries of one name (the same library in two
                    # package directories) must not overwrite each other's
                    # document: the later one's name carries a digest of its
                    # own path, and the document names the binary inside.
                    digest = hashlib.sha256(str(exe_name).encode("utf-8")).hexdigest()[:8]
                    name = f"{os.path.basename(exe_name)}-{digest}-memory-safety".lower() + ".json"
                _write_report(reports_dir, name, _memory_safety_document(report))
                files.append(name)
    except Exception as e:  # blint is best effort; see the docstring
        return BlintReviewResult(success=False, command_output=f"blint review failed: {e}")
    return BlintReviewResult(
        success=True,
        findings=findings,
        reviews=reviews,
        facts=facts,
        files=files,
    )


class BlintGenerator(XBOMGenerator):
    """
    Generate xBOM using blint
    """

    def generate(self) -> BOMResult:
        """
        Generate the BOM using blint.
        """
        if not BLINT_AVAILABLE:
            return BOMResult(
                success=False,
                command_output="The required packages for binary SBOM generation are not available. Reinstall depscan using `pip install owasp-depscan[all]`.",
            )
        src_dir = self.source_dir
        bom_file = self.bom_file
        exclude = [str(p) for p in self.options.get("exclude_patterns") or []]
        # dep-scan hands the targets as a list so a path with a comma in it
        # survives; the comma-separated source directory is the older form.
        targets = [str(t) for t in self.options.get("blint_targets") or []] or src_dir.split(",")
        use_blintdb = effective_use_blintdb(self.options, self.logger)
        # blint extracts archives under BLINT_TEMP_DIR; the directory is this
        # run's own and goes when the run ends.
        temp_dir = tempfile.mkdtemp(
            prefix="blint-reports-",
            dir=os.getenv("DEPSCAN_TEMP_DIR")
            or os.getenv("RUNNER_TEMP")
            or os.getenv("AGENT_TEMPDIRECTORY"),
        )
        previous_temp_dir = os.environ.get("BLINT_TEMP_DIR")
        os.environ["BLINT_TEMP_DIR"] = temp_dir
        sbom_args: Dict[str, Any] = {
            "deep": self.options.get("deep", True),
            # blint downloads whenever the image named here is not its
            # default one, so an offline run never names one.
            "blintdb_image_url": None
            if _offline_requested(self.options)
            else self.options.get("blintdb_image_url") or None,
            "exclude": exclude,
            "output_file": bom_file,
            "quiet": True,
        }
        source_boms = [
            str(path)
            for path in self.options.get("src_dir_boms") or []
            if path and os.path.isfile(str(path))
        ]
        if _sbom_accepts("src_dir_boms"):
            # The scan's own earlier BOMs (the lifecycle pre-build and build
            # documents), whose purls enrich the component matching: an
            # overlay hit turns an assembly's version into the package
            # version the advisories name. BOMs that do not exist are not
            # passed: blint raises on a missing path. A blint whose sbom
            # does not take the argument runs without the overlay.
            sbom_args["src_dir_boms"] = source_boms
        try:
            try:
                result = sbom(targets, use_blintdb=use_blintdb, **sbom_args)
            except BlintdbUnavailableError as e:
                # The database is an optional layer: without it the SBOM is
                # still made from the binaries' own symbols and banners, and
                # the log says the layer was missing rather than reading as
                # "no match".
                if self.logger:
                    self.logger.warning(
                        "blintdb could not be downloaded or verified, so the binary "
                        "SBOM was generated without it: %s",
                        e,
                    )
                result = sbom(targets, use_blintdb=False, **sbom_args)
        except (BlintApiError, OSError) as e:
            return BOMResult(success=False, command_output=f"blint SBOM failed: {e}")
        finally:
            if previous_temp_dir is None:
                os.environ.pop("BLINT_TEMP_DIR", None)
            else:
                os.environ["BLINT_TEMP_DIR"] = previous_temp_dir
            shutil.rmtree(temp_dir, ignore_errors=True)
        if result.bom is None:
            notes = "; ".join(result.coverage.get("notes") or []) or "blint produced no SBOM"
            return BOMResult(success=False, command_output=notes)
        return BOMResult(success=True, bom_obj=result.bom)
