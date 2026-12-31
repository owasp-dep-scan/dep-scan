"""The crypto inventory of one project type of a scan.

The crypto stage reads what the CBOM producers reported for the type's
projects: the cryptographic-asset components of the type's BOM documents,
the crypto sections of the golem, rusi and kosi reports the same scan wrote
(and, for a tree no report exists for, the reports the stage asks those
engines for), and the ``dosai crypto`` report. Everything goes through the
crypto evidence adapter (:mod:`analysis_lib.evidence.adapters.crypto`),
whose records the findings converter reads. The stage also writes
``depscan.cbom.json``, the crypto components and their providing components
as CycloneDX 1.7, and builds the manifest entry's per-producer and
per-language coverage.

A language reads as assessed only when a producer that reads it produced
crypto output for it in this scan: an engine that read its language, or
cdxgen for the language of its evidence pass and the languages its located
crypto components name. An assessed language with no record from any
producer is ``assessed, none found``; every other language is not assessed
with a reason, never a silent zero. Counts are kept per producer and are
never summed across producers.
"""

from __future__ import annotations

import json
import os
import posixpath
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from analysis_lib import crypto_reach
from analysis_lib.evidence import Evidence, EvidenceCaveat
from analysis_lib.evidence.adapters import (
    STATUS_COMPLETED,
    AdapterResult,
    SkipTally,
    SourcePaths,
)
from analysis_lib.evidence.adapters import path_below
from analysis_lib.evidence.adapters import crypto as crypto_adapter

from depscan.lib.config import UNIVERSAL_SCAN_TYPE
from depscan.lib.logger import LOG
from depscan.lib.scan_directory import CBOM_FILE
from xbom_lib import tool_settings

#: The CycloneDX version the CBOM is written at, the version the crypto
#: components were generated for.
CBOM_SPEC_VERSION = "1.7"

#: The languages each producer reads, under the one key each language has
#: in the coverage block. cdxgen's list is the languages its evidence pass
#: can read; which of them one scan credits to it depends on the scan.
PRODUCER_LANGUAGES = {
    "golem": ("go",),
    "rusi": ("rust",),
    "kosi": ("kotlin", "java"),
    "dosai": ("dotnet",),
    "cdxgen": ("js", "java", "python", "go", "rust", "kotlin", "dotnet", "scala"),
}

#: The engines whose reports the stage reads, in the order it reads them.
ENGINE_PRODUCERS = ("golem", "rusi", "kosi")

#: Every spelling of a language or project type that the coverage block
#: folds into one language key.
_LANGUAGE_ALIASES = {
    "golang": "go",
    "cargo": "rust",
    "crates": "rust",
    "rs": "rust",
    "kt": "kotlin",
    "android": "kotlin",
    "maven": "java",
    "mvn": "java",
    "gradle": "java",
    "jvm": "java",
    "csharp": "dotnet",
    "cs": "dotnet",
    "nuget": "dotnet",
    "vb": "dotnet",
    "fsharp": "dotnet",
    "javascript": "js",
    "node": "js",
    "nodejs": "js",
    "npm": "js",
    "typescript": "js",
    "ts": "js",
    "deno": "js",
    "bun": "js",
    "py": "python",
    "pypi": "python",
    "sbt": "scala",
}

#: The scan's project-type tokens that name no language: the scan reads
#: whatever its tree or BOM holds.
_BLANKET_TYPES = (UNIVERSAL_SCAN_TYPE, "bom", "bom-dir", "universal", "")

#: The language of a source file, by extension.
_EXTENSION_LANGUAGES = {
    ".go": "go",
    ".rs": "rust",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".java": "java",
    ".cs": "dotnet",
    ".vb": "dotnet",
    ".fs": "dotnet",
    ".py": "python",
    ".js": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".jsx": "js",
    ".ts": "js",
    ".tsx": "js",
    ".mts": "js",
    ".cts": "js",
    ".scala": "scala",
    ".sc": "scala",
}

#: The language a package URL type belongs to.
_PURL_LANGUAGES = {
    "golang": "go",
    "cargo": "rust",
    "maven": "java",
    "pypi": "python",
    "npm": "js",
    "nuget": "dotnet",
}

#: The project-type keys of :data:`depscan.lib.projects.PROJECT_TYPE_MARKERS`
#: and the languages a marker of each one shows in a tree.
_MARKER_LANGUAGES = {
    "js": ("js",),
    "python": ("python",),
    "java": ("java",),
    "gradle": ("java", "kotlin"),
    "go": ("go",),
    "rust": ("rust",),
    "dotnet": ("dotnet",),
    "php": ("php",),
    "ruby": ("ruby",),
    "swift": ("swift",),
}

#: The property prefix cdxgen gives a crypto component dosai reported.
_DOSAI_PROPERTY_PREFIX = "cdx:dosai:crypto:"

#: The readiness facts a dependency component carries; a component holding
#: one is kept in the CBOM beside the crypto assets so the post-quantum
#: migration view of the CBOM lists the same Software and TLS items.
_READINESS_PROPERTY_PREFIXES = (
    "cdx:crypto:pqc:library",
    "cdx:crypto:tls:default",
    "cdx:crypto:tls:hybridPq",
    "cdx:crypto:ssh:default",
)


def canonical_language(token: Any) -> str:
    """The one language key a project-type token or language name folds to:
    ``golang`` is ``go``, ``cargo`` is ``rust``, ``node``, ``npm``,
    ``javascript`` and ``typescript`` are ``js``, and a token that is no
    alias keeps its own lowercase spelling."""
    text = str(token or "").strip().lower()
    return _LANGUAGE_ALIASES.get(text, text)


def language_of_path(path: Any) -> Optional[str]:
    """The language of a source file by its extension, or None for a file
    that names none (a certificate, a configuration file)."""
    if not isinstance(path, str) or not path:
        return None
    return _EXTENSION_LANGUAGES.get(posixpath.splitext(path.replace("\\", "/"))[1].lower())


def language_of_purl(purl: Any) -> Optional[str]:
    """The language of a package URL by its type, or None."""
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    return _PURL_LANGUAGES.get(purl[4:].split("/", 1)[0].split("@", 1)[0].lower())


def record_language(record: Any) -> Optional[str]:
    """The language a crypto record is about: the extension of the first
    located file that names one, else the language of the first package URL
    that does."""
    for location in getattr(record, "locations", None) or ():
        language = language_of_path(getattr(location, "file", None))
        if language:
            return language
    subject = getattr(record, "subject", None)
    for purl in getattr(subject, "purls", None) or ():
        language = language_of_purl(purl)
        if language:
            return language
    return None


# ---------------------------------------------------------------------------
# What the stage reads
# ---------------------------------------------------------------------------


def _project_places(scan) -> List[Tuple[str, Optional[str], Optional[str]]]:
    """The ``(token, unit, root)`` of every project root the scan ran for
    this type, or the single ``root`` place of a scan that ran the type
    once."""
    places: List[Tuple[str, Optional[str], Optional[str]]] = []
    for result in getattr(scan, "root_results", None) or []:
        if not getattr(result, "success", False):
            continue
        place = (
            str(getattr(result, "safe_name", "") or "root"),
            getattr(result, "unit", None),
            getattr(result, "root", None),
        )
        if place not in places:
            places.append(place)
    return places or [("root", None, None)]


def _report_bases(ctx, scan) -> List[str]:
    bases: List[str] = []
    for base in (getattr(ctx, "reports_dir", None), getattr(scan, "bom_dir", None)):
        if base and os.path.isdir(str(base)) and str(base) not in bases:
            bases.append(str(base))
    return bases


def engine_reports(ctx, scan) -> List[Tuple[str, Any, str, Optional[str], str]]:
    """The parsed golem, rusi and kosi reports of this scan type, as
    ``(producer, report, scan-relative source, project root, absolute
    path)`` tuples, read from the scan's own places only: the report cdxgen
    persisted beside the slices, then the raw report dep-scan's own run
    wrote under ``analysis/<tool>/``. The absolute path is what the
    crypto-reach join parses again when it names the report in its
    document."""
    from depscan.lib.bom import GOLEM_TOOL, KOSI_TOOL, RUSI_TOOL, _find_named_report

    bases = _report_bases(ctx, scan)
    project_type = str(getattr(scan, "project_type", "") or "")
    found: List[Tuple[str, Any, str, Optional[str], str]] = []
    for tool in (GOLEM_TOOL, RUSI_TOOL, KOSI_TOOL):
        if project_type in tool.project_types:
            types = [project_type]
        elif project_type in _BLANKET_TYPES:
            types = [UNIVERSAL_SCAN_TYPE]
        else:
            continue
        read = set()
        for token, unit, root in _project_places(scan):
            for base in bases:
                report, relative = _find_named_report(
                    base, tool, types, False, token=token, legacy=False, unit=unit
                )
                key = (
                    os.path.realpath(os.path.join(base, *relative.split("/"))) if relative else ""
                )
                if report is None or key in read:
                    continue
                read.add(key)
                found.append((tool.name, report, relative, root, key))
                break
    return found


def persisted_dosai_crypto(ctx, scan) -> List[Tuple[Any, str]]:
    """The dosai crypto reports of this scan directory, as ``(report,
    scan-relative source)`` pairs: the ``dosai-crypto.json`` cdxgen's
    evinse pass persisted beside the slices, and the ``dotnet-crypto.json``
    the crypto pass itself wrote under ``analysis/dosai``."""
    import glob

    primary = []
    own = []
    read = set()
    for base in _report_bases(ctx, scan):
        for name, sink in (("dosai-crypto.json", primary), ("dotnet-crypto.json", own)):
            pattern = os.path.join(glob.escape(base), "**", name)
            for path in sorted(glob.glob(pattern, recursive=True)):
                key = os.path.realpath(path)
                if key in read:
                    continue
                report = _read_json(path)
                if report is None:
                    continue
                read.add(key)
                sink.append((report, os.path.relpath(path, base).replace(os.sep, "/")))
    # One tree, one answer: cdxgen's persisted report is the input the
    # stage prefers; the crypto pass's own file under analysis/dosai is
    # read only when nothing was persisted beside the slices.
    return primary or own


def _dosai_component_refs(bom_documents) -> set:
    """The refs of the BOM components that carry the properties cdxgen
    writes for a crypto use dosai reported: the BOM already holds dosai's
    answer for them."""
    refs = set()
    for document, _relative in bom_documents:
        for component in document.get("components") or []:
            if not isinstance(component, dict):
                continue
            for prop in component.get("properties") or []:
                name = prop.get("name") if isinstance(prop, dict) else None
                if isinstance(name, str) and name.startswith(_DOSAI_PROPERTY_PREFIX):
                    refs.add(component.get("bom-ref"))
                    break
    refs.discard(None)
    return refs


def _purl_types(scan, bom_documents) -> set:
    """The package URL types the scan's packages and BOM components carry."""
    types = set()
    purls = [
        pkg.get("purl") for pkg in getattr(scan, "pkg_list", None) or [] if isinstance(pkg, dict)
    ]
    for document, _relative in bom_documents:
        for component in document.get("components") or []:
            if isinstance(component, dict):
                purls.append(component.get("purl"))
    for purl in purls:
        if isinstance(purl, str) and purl.startswith("pkg:"):
            types.add(purl[4:].split("/", 1)[0].split("@", 1)[0].lower())
    return types


def _marker_roots(tree: str, options, markers: Sequence[str]) -> List[str]:
    from depscan.lib.exclusions import ExclusionSet, project_roots
    from depscan.lib.projects import SKIPPED_DIRS

    return project_roots(tree, ExclusionSet.from_options(options), markers, SKIPPED_DIRS)


def _dotnet_applies(scan, tree: Optional[str], options, purl_types: set) -> bool:
    """Whether this scan's tree is one the dosai crypto pass reads: a .NET
    project type, a NuGet package in its BOM, or a .NET project file in
    its tree. A tree with none of them gets no pass."""
    from depscan.lib.projects import PROJECT_TYPE_MARKERS

    if canonical_language(getattr(scan, "project_type", "")) == "dotnet":
        return True
    if "nuget" in purl_types:
        return True
    if tree and os.path.isdir(tree):
        return bool(_marker_roots(tree, options, PROJECT_TYPE_MARKERS["dotnet"]))
    return False


def detected_languages(ctx, scan, records: Iterable[Any], bom_documents=()) -> set:
    """The languages a universal or BOM scan holds: those of its tree's
    project files, of its packages' purl types, and of the crypto records
    the producers reported."""
    from depscan.lib.projects import PROJECT_TYPE_MARKERS

    languages = set()
    for purl_type in _purl_types(scan, bom_documents):
        language = _PURL_LANGUAGES.get(purl_type)
        if language:
            languages.add(language)
    tree = _crypto_tree(ctx)[0]
    if tree and os.path.isdir(tree):
        options = getattr(ctx, "depscan_options", None) or {}
        for ptype, markers in PROJECT_TYPE_MARKERS.items():
            if _marker_roots(tree, options, markers):
                languages.update(_MARKER_LANGUAGES.get(ptype, (ptype,)))
    for record in records:
        language = record_language(record)
        if language:
            languages.add(language)
    return languages


def _run_engine(ctx, scan, tool, tree: str) -> Tuple[Optional[Any], str, str]:
    """Ask one engine for its report of ``tree``: the direct run
    reachability uses, which writes the raw report under
    ``analysis/<tool>/``. Returns the parsed report (None when none was
    produced), the report's scan-relative source and, when there is no
    report, the reason."""
    from custom_json_diff.lib.utils import json_load

    from depscan.lib import bom as bom_lib

    options = {
        **(getattr(ctx, "depscan_options", None) or {}),
        "reports_dir": str(ctx.reports_dir),
        "project_type": [str(getattr(scan, "project_type", "") or UNIVERSAL_SCAN_TYPE)],
        # A crypto read never stops the scan the way a reachability failure
        # under --fail-on-error does: the language reads as not assessed.
        "fail_on_error": False,
    }
    target, skipped = bom_lib._fallback_target(tool, tree, options)
    if skipped:
        return None, "", skipped
    bom_dir = getattr(scan, "bom_dir", None) or str(ctx.reports_dir)
    try:
        report = tool.run_fallback(
            target, str(bom_dir), options, bom_lib._is_report_ok(tool), json_load
        )
    except Exception as exc:  # noqa: BLE001 - a failed run is a reason, not a crash
        return None, "", f"the {tool.name} run failed: {exc}"[:400]
    source = bom_lib._fallback_source_for(tool, options)
    if report is None:
        reason = bom_lib._capability_unavailable_reason(tool.name, options)
        return None, source, reason or f"the {tool.name} run produced no report for the tree"
    return report, source, ""


def _engine_applies(tool, scan, tree: Optional[str], options, purl_types: set) -> bool:
    """Whether an engine reads this scan: its own project type, or, for a
    universal or BOM scan, a project file of its language in the tree or a
    package of its purl type."""
    project_type = str(getattr(scan, "project_type", "") or "")
    if project_type in tool.project_types:
        return True
    if project_type not in _BLANKET_TYPES:
        return False
    if tool.purl_type and tool.purl_type in purl_types:
        return True
    if tree and os.path.isdir(tree) and tool.project_markers:
        return bool(_marker_roots(tree, options, tool.project_markers))
    return False


def dosai_crypto_pass(
    ctx, scan, tree: str
) -> Tuple[Optional[AdapterResult], Dict[str, Any], List[Dict[str, str]]]:
    """Run ``dosai crypto`` once for the scan's tree, deduped across the
    scan's project types.

    Returns the adapter result (None when the run was skipped or failed,
    with the reason in the run block), the run block the manifest entry
    carries, and the caveats to add. The report lands in the scan's own
    ``analysis/dosai`` directory for the type, so the store rebuild reads
    it the way it reads the other raw reports. A tree a previous project
    type's entry already ran reports ``covered-by`` instead of running
    again. The scan's ``--exclude`` patterns go to dosai.
    """
    seen = getattr(ctx, "crypto_dosai_trees", None)
    if seen is not None:
        key = os.path.realpath(tree)
        earlier = seen.get(key)
        if earlier is not None:
            return (
                None,
                {
                    "status": "not-applicable",
                    "reason": (
                        f"the dosai crypto pass of this tree ran once for the scan, and the "
                        f"{earlier} project type's entry accounts for it"
                    ),
                },
                [],
            )
        seen[key] = str(getattr(scan, "project_type", "") or "")
    from depscan.lib.bom import (
        _accepted_exclude_argument,
        _tool_table_arguments,
        analysis_producer_dir,
    )
    from depscan.lib.dotnet_restore import restore_gaps, restore_outputs
    from depscan.lib.pipeline import _project_root_for
    from xbom_lib.dosai import run_dosai_crypto

    project_type = str(getattr(scan, "project_type", "") or "")
    out_dir = analysis_producer_dir(str(ctx.reports_dir), "dosai", project_type)
    options = getattr(ctx, "depscan_options", None) or {}
    bom_dir = getattr(scan, "bom_dir", None) or ctx.reports_dir
    restore = restore_outputs(
        [
            (_read_json(path), _project_root_for(scan, path, bom_dir) or tree)
            for path in getattr(scan, "bom_files", None) or []
        ],
        tree,
        options.get("allowed_paths"),
    )

    result = run_dosai_crypto(
        tree,
        out_dir,
        restore_outputs=restore.files,
        **_tool_table_arguments(options, "dosai"),
        **_accepted_exclude_argument(run_dosai_crypto, options),
    )
    run_block: Dict[str, Any] = {"status": "completed" if result.success else "failed"}
    caveats: List[Dict[str, str]] = []
    if result.skipped:
        run_block["status"] = "skipped"
        run_block["reason"] = result.command_output or "dosai was not available"
        return None, run_block, caveats
    if not result.success:
        run_block["reason"] = (result.command_output or "dosai crypto produced no report")[:400]
        caveats.append(
            {
                "kind": "coverage-gap",
                "detail": "the dosai crypto pass produced no report for the .NET tree",
            }
        )
        return None, run_block, caveats
    report: Optional[dict] = None
    crypto_path = result.crypto_path
    if crypto_path:
        report = _read_json(crypto_path)
    if not isinstance(report, dict) or not crypto_path:
        run_block["status"] = "failed"
        run_block["reason"] = "the dosai crypto report could not be read"
        return None, run_block, caveats
    relative = os.path.relpath(crypto_path, str(ctx.reports_dir)).replace(os.sep, "/")
    adapter_result = crypto_adapter.extract_dosai(
        report,
        source=relative,
        producer_version=result.version or "",
        source_root=tree,
        scan_root=tree,
    )
    run_block["version"] = result.version or "unknown"
    restore.unsupported = result.restore_output_unsupported
    reach = (getattr(scan, "adapter_results", None) or {}).get("dosai")
    stated = {caveat.detail for caveat in reach.caveats} if reach else set()
    for detail in restore_gaps(
        restore, tree, extra_args=tool_settings.extra_args(options, "dosai")
    ):
        # The reachability run of this scan may have said so already.
        if detail not in stated:
            caveats.append({"kind": "coverage-gap", "detail": detail})
            LOG.warning("dosai: %s.", detail)
    return adapter_result, run_block, caveats


def _block_from(result: AdapterResult, languages: Iterable[str]) -> Dict[str, Any]:
    """The run block of one producer read: completed with the languages it
    read, or not assessed with the adapter's reason."""
    if result.status == STATUS_COMPLETED:
        return {"status": "completed", "languages": sorted(set(languages))}
    return {"status": "not-assessed", "reason": (result.reason or "no readable report")[:400]}


def crypto_result(
    ctx, scan, bom_files: List[str]
) -> Tuple[Optional[AdapterResult], Dict[str, Any], List[Dict[str, str]], set]:
    """The crypto records of one project type: the BOM components, the
    engine reports' crypto sections, and the dosai crypto pass.

    Returns the combined adapter result (None when nothing ran at all), the
    run block per producer for the manifest entry, the caveats, and the
    languages the scan holds that no producer read (the detected languages
    the coverage block lists). Each read names its producer and its source,
    so the coverage block and the store rebuild agree with what was read.
    """
    from depscan.lib.pipeline import _project_root_for

    records: List[Any] = []
    caveats: List[Dict[str, str]] = []
    run: Dict[str, Any] = {}
    producer_records: Dict[str, List[Any]] = {}
    project_type = str(getattr(scan, "project_type", "") or "")
    options = getattr(ctx, "depscan_options", None) or {}
    tree = _crypto_tree(ctx)[0]
    blanket = project_type in _BLANKET_TYPES
    bom_documents = []
    for bom_file in bom_files or []:
        document = _read_json(bom_file)
        if isinstance(document, dict) and isinstance(document.get("components"), list):
            bom_documents.append((document, _scan_relative(ctx, bom_file), bom_file))
    documents = [(document, relative) for document, relative, _path in bom_documents]
    purl_types = _purl_types(scan, documents)

    # cdxgen: credited for the language of its evidence pass (the scan's own
    # language when the scan generated the BOM) and for the languages its
    # located crypto components name. A supplied BOM without crypto
    # components says nothing about crypto.
    bom_records: List[Any] = []
    bom_results = []
    for document, relative, path in bom_documents:
        project_root = _project_root_for(
            scan, path, getattr(scan, "bom_dir", None) or ctx.reports_dir
        )
        result = crypto_adapter.extract_bom(
            document,
            source=relative or "bom",
            language=project_type,
            dependencies=document.get("dependencies") or [],
            source_root=project_root or tree,
            scan_root=tree if project_root else None,
        )
        bom_results.append(result)
        bom_records.extend(result.records)
    if bom_documents:
        generated = bool(getattr(scan, "generated_bom_files", None))
        if not any(result.status == STATUS_COMPLETED for result in bom_results):
            reasons = [result.reason for result in bom_results if result.reason]
            run["cdxgen"] = {
                "status": "not-assessed",
                "reason": "; ".join(reasons) or "no BOM of this type could be read for crypto",
            }
        else:
            named = {language for language in map(record_language, bom_records) if language}
            if generated:
                own = canonical_language(project_type)
                evidence_language = {own} if own in PRODUCER_LANGUAGES["cdxgen"] else set()
                run["cdxgen"] = {
                    "status": "completed",
                    "languages": sorted(evidence_language | named),
                }
            elif bom_records:
                run["cdxgen"] = {"status": "completed", "languages": sorted(named)}
            else:
                run["cdxgen"] = {
                    "status": "not-assessed",
                    "reason": (
                        "the supplied BOM carries no cryptographic-asset components, so it "
                        "says nothing about the crypto use of its project"
                    ),
                }
        records.extend(bom_records)
        producer_records["cdxgen"] = bom_records

    # The engines: the reports the scan wrote, then a run for each engine
    # that reads this scan's tree and left no report.
    engine_tools = _engine_tools()
    read_engines = set()
    join_reports: List[crypto_reach.EngineReport] = []
    dosai_reports: List[Any] = []
    for producer, report, relative, project_root, report_path in engine_reports(ctx, scan):
        result = crypto_adapter.extract(
            report,
            producer=producer,
            source=relative,
            bom_components=_bom_components(documents),
            dependencies=_dependencies(documents),
            source_root=project_root or tree,
            scan_root=tree,
        )
        read_engines.add(producer)
        join_reports.append(
            crypto_reach.EngineReport(producer, report_path, report, project_root, relative)
        )
        _add_engine(run, producer_records, records, producer, result)
    can_run_engines = bool(tree) and os.path.isdir(tree or "") and _scan_reads_tree(scan, ctx)
    for tool in engine_tools:
        if tool.name in read_engines or not _engine_applies(tool, scan, tree, options, purl_types):
            continue
        if not can_run_engines:
            run[tool.name] = {
                "status": "not-assessed",
                "reason": (
                    f"no {tool.name} report exists for this scan and it names no source "
                    f"tree to run {tool.name} on"
                ),
            }
            continue
        report, source, reason = _run_engine(ctx, scan, tool, str(tree))
        if report is None:
            run[tool.name] = {"status": "not-assessed", "reason": reason}
            continue
        result = crypto_adapter.extract(
            report,
            producer=tool.name,
            source=source,
            bom_components=_bom_components(documents),
            dependencies=_dependencies(documents),
            source_root=tree,
            scan_root=tree,
        )
        _add_engine(run, producer_records, records, tool.name, result)
        # The report this stage wrote is a report the join reads: leaving it
        # out would mark the engine's own records as if no report existed.
        base = getattr(scan, "bom_dir", None) or str(ctx.reports_dir)
        report_path = os.path.join(str(base), *source.split("/"))
        join_reports.append(
            crypto_reach.EngineReport(tool.name, report_path, report, source=source)
        )

    # dosai: the report cdxgen's evinse pass persisted, else the properties
    # of the BOM that already carries dosai's answer (never a second run),
    # else this scan's own run, once per tree.
    dosai_applies = _dotnet_applies(scan, tree, options, purl_types)
    persisted = persisted_dosai_crypto(ctx, scan) if dosai_applies else []
    if persisted:
        dosai_records: List[Any] = []
        statuses = []
        for report, relative in persisted:
            result = crypto_adapter.extract_dosai(
                report,
                source=relative,
                bom_components=_bom_components(documents),
                dependencies=_dependencies(documents),
                source_root=tree,
                scan_root=tree,
            )
            statuses.append(result)
            dosai_records.extend(result.records)
            dosai_reports.append(report)
        records.extend(dosai_records)
        producer_records["dosai"] = dosai_records
        ok = [result for result in statuses if result.status == STATUS_COMPLETED]
        run["dosai"] = (
            _block_from(ok[0], PRODUCER_LANGUAGES["dosai"]) if ok else _block_from(statuses[0], ())
        )
    elif dosai_applies and _dosai_component_refs(documents):
        run["dosai"] = {
            "status": "completed",
            "languages": list(PRODUCER_LANGUAGES["dosai"]),
            "reason": "dosai's answer is in the BOM's cdx:dosai:crypto properties; "
            "no second run was made",
        }
        dosai_refs = _dosai_component_refs(documents)
        producer_records["dosai"] = [
            record
            for record in bom_records
            if any(asset.ref in dosai_refs for asset in (record.subject.assets or ()))
        ]
    elif dosai_applies:
        if not tree or not os.path.isdir(tree or "") or not _scan_reads_tree(scan, ctx):
            run["dosai"] = {
                "status": "not-assessed",
                "reason": "the scan names no source directory, so the dosai crypto pass has "
                "no tree to read",
            }
        else:
            result, dosai_run, dosai_caveats = dosai_crypto_pass(ctx, scan, str(tree))
            caveats.extend(dosai_caveats)
            if result is not None:
                records.extend(result.records)
                producer_records["dosai"] = list(result.records)
                dosai_run = {
                    **dosai_run,
                    **_block_from(result, PRODUCER_LANGUAGES["dosai"]),
                }
                # The pass wrote its report under analysis/dosai; read it
                # back so the reach join resolves the entry points it names.
                dosai_reports.extend(
                    report for report, _relative in persisted_dosai_crypto(ctx, scan)
                )
            run["dosai"] = dosai_run
    _add_counts(run, producer_records)
    detected = detected_languages(ctx, scan, records, documents) if blanket else set()
    # The reach answers: dosai's own verdict on its records, the atom-tools
    # crypto-reach join over the engine reports, and the atom flow join for
    # the BOM records of the languages the engines do not read. They run on
    # the records this stage built, before the store is written, so a
    # reader of the store sees the answers beside the uses they are about.
    atom_stored = (getattr(scan, "adapter_results", None) or {}).get("atom")
    atom_records = [
        record
        for record in (getattr(atom_stored, "records", None) or [])
        if isinstance(record, Evidence)
    ]
    dosai_ran = isinstance(run.get("dosai"), dict) and run["dosai"].get("status") == "completed"
    reach_caveats = crypto_reach.attach_crypto_reach(
        records,
        engine_reports=join_reports,
        dosai_reports=dosai_reports,
        atom_records=atom_records,
        scan_root=tree,
        dosai_ran=dosai_ran,
        atom_ran=any(record.kind in ("reached-flow", "callsite") for record in atom_records),
    )
    caveats.extend({"kind": caveat.kind, "detail": caveat.detail} for caveat in reach_caveats)
    combined = None
    if records or run:
        combined = AdapterResult(
            status=STATUS_COMPLETED,
            records=records,
            caveats=[
                EvidenceCaveat(kind=caveat["kind"], detail=caveat["detail"]) for caveat in caveats
            ],
        )
    return combined, run, caveats, detected


def _engine_tools():
    from depscan.lib.bom import GOLEM_TOOL, KOSI_TOOL, RUSI_TOOL

    return (GOLEM_TOOL, RUSI_TOOL, KOSI_TOOL)


def _scan_reads_tree(scan, ctx) -> bool:
    """Whether the scan reads a source tree: a BOM, a BOM directory and a
    purl are read as given, and no engine runs on a tree they do not name."""
    args = getattr(ctx, "args", None)
    return not (
        getattr(args, "bom", None)
        or getattr(args, "bom_dir", None)
        or getattr(args, "search_purl", None)
    )


def _add_engine(run, producer_records, records, producer, result) -> None:
    languages = PRODUCER_LANGUAGES.get(producer, ())
    block = _block_from(result, languages)
    earlier = run.get(producer)
    if earlier and earlier.get("status") == "completed" and block["status"] != "completed":
        return
    run[producer] = block
    if result.status == STATUS_COMPLETED:
        records.extend(result.records)
        producer_records.setdefault(producer, []).extend(result.records)


def _add_counts(run: Dict[str, Any], producer_records: Dict[str, List[Any]]) -> None:
    """The per-producer record and finding counts, and the records per
    language, in each producer's own run block. The counts are never
    summed across producers."""
    for producer, block in run.items():
        if not isinstance(block, dict) or block.get("status") != "completed":
            continue
        mine = producer_records.get(producer, [])
        block["recordCount"] = len(mine)
        block["findingCount"] = sum(1 for record in mine if record.kind == "weakness")
        own = PRODUCER_LANGUAGES.get(producer, ())
        counts: Dict[str, int] = {}
        for record in mine:
            language = record_language(record) or (own[0] if len(own) == 1 else None)
            if language:
                counts[language] = counts.get(language, 0) + 1
        block["languageCounts"] = counts
        # A producer credited a language its records name has read it.
        block["languages"] = sorted(set(block.get("languages") or ()) | set(counts))


def _read_json(path: str):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _bom_components(bom_documents) -> List[dict]:
    components: List[dict] = []
    for document, _relative in bom_documents:
        metadata = document.get("metadata")
        if isinstance(metadata, dict) and isinstance(metadata.get("component"), dict):
            components.append(metadata["component"])
        for component in document.get("components") or []:
            if isinstance(component, dict):
                components.append(component)
    return components


def _dependencies(bom_documents) -> List[dict]:
    deps: List[dict] = []
    for document, _relative in bom_documents:
        for dep in document.get("dependencies") or []:
            if isinstance(dep, dict):
                deps.append(dep)
    return deps


def _scan_relative(ctx, path: str) -> str:
    """``path`` relative to the reports directory, forward slashes, or its
    base name when it lies outside it (or on another drive), so no source
    is ever absolute."""
    return path_below(path, str(ctx.reports_dir)) or os.path.basename(path)


def _crypto_tree(ctx) -> Tuple[Optional[str], Optional[str]]:
    """The scanned tree the engine and dosai passes read, or the reason
    there is none: a source directory the scan named, never an inferred
    one."""
    tree = getattr(ctx, "source_root", None)
    src_dir = getattr(ctx, "src_dir", None)
    if tree:
        return str(tree), None
    if src_dir and os.path.isdir(str(src_dir)):
        return str(src_dir), None
    return None, (
        "the scan names no source directory, so the dosai crypto pass has no tree to read"
    )


# ---------------------------------------------------------------------------
# The CBOM document
# ---------------------------------------------------------------------------


#: The project context facts the CBOM metadata component carries, as
#: ``depscan:crypto:*`` properties, when the project recorded them in its
#: ``[crypto]`` table: the same pattern the VDR uses for its
#: ``depscan:triage:*`` properties.
CBOM_CONTEXT_PROPERTIES = (
    ("data_lifetime_years", "depscan:crypto:dataLifetimeYears"),
    ("impact", "depscan:crypto:impact"),
    ("owner", "depscan:crypto:owner"),
    ("internet_facing", "depscan:crypto:internetFacing"),
)


def _context_properties(project_context: Optional[Dict[str, Any]]) -> List[Dict[str, str]]:
    """The ``depscan:crypto:*`` properties that carry the project context
    on the CBOM metadata."""
    if not project_context:
        return []
    properties: List[Dict[str, str]] = []
    for key, name in CBOM_CONTEXT_PROPERTIES:
        value = project_context.get(key)
        if value is not None:
            properties.append(
                {
                    "name": name,
                    "value": str(value).lower() if isinstance(value, bool) else str(value),
                }
            )
    non_upgradable = project_context.get("non_upgradable")
    if non_upgradable:
        properties.append(
            {
                "name": "depscan:crypto:nonUpgradable",
                "value": json.dumps(
                    [
                        {
                            "kind": entry.get("kind"),
                            "subject": entry.get("subject"),
                            "reason": entry.get("reason"),
                        }
                        for entry in non_upgradable
                        if isinstance(entry, dict)
                    ],
                    sort_keys=True,
                ),
            }
        )
    return properties


def _carries_readiness(component: dict) -> bool:
    """Whether a component states a post-quantum readiness fact (a
    library's first post-quantum version, a TLS stack default or an SSH
    implementation default)."""
    for prop in component.get("properties") or []:
        name = prop.get("name") if isinstance(prop, dict) else None
        if isinstance(name, str) and name.startswith(_READINESS_PROPERTY_PREFIXES):
            return True
    return False


def component_asset_identity(component: dict) -> Optional[str]:
    """The stable identity of a cryptographic-asset component, read from
    its bom-ref or its cryptoProperties, the form a finding asset names."""
    ref = component.get("bom-ref")
    if isinstance(ref, str) and ref:
        try:
            from analysis_lib.findings.assets import asset_from_bom_ref

            asset = asset_from_bom_ref(ref)
            if asset is not None:
                return str(asset.identity)
        except Exception:  # noqa: BLE001 - a ref that names no asset falls through
            pass
    crypto = component.get("cryptoProperties")
    if not isinstance(crypto, dict):
        return None
    oid = crypto.get("oid")
    if not isinstance(oid, str) or not oid:
        return None
    identity = f"oid={oid}"
    algorithm = crypto.get("algorithmProperties")
    if isinstance(algorithm, dict) and algorithm.get("parameterSetIdentifier"):
        identity += f";params={algorithm['parameterSetIdentifier']}"
    return identity


def _triage_properties_by_identity(
    findings: Optional[List[Dict[str, Any]]],
) -> Dict[str, List[Tuple[Optional[str], Optional[int], Dict[str, str]]]]:
    """The ``depscan:triage:*`` properties of each crypto finding, by its
    asset identity and the place it is located at: owner, mitigation and
    due as the decision recorded them. A finding with no location is
    about every use of the asset."""
    out: Dict[str, List[Tuple[Optional[str], Optional[int], Dict[str, str]]]] = {}
    for finding in findings or []:
        if not isinstance(finding, dict) or finding.get("category") != "crypto":
            continue
        triage = finding.get("triage")
        if not isinstance(triage, dict):
            continue
        properties = {
            key: str(triage[key]) for key in ("owner", "mitigation", "due") if triage.get(key)
        }
        if not properties:
            continue
        places: List[Tuple[Optional[str], Optional[int]]] = []
        for loc in finding.get("locations") or []:
            if isinstance(loc, dict) and isinstance(loc.get("file"), str) and loc["file"]:
                line = loc.get("line")
                places.append((_slash_path(loc["file"]), line if isinstance(line, int) else None))
        for asset in finding.get("assets") or []:
            if not isinstance(asset, dict):
                continue
            identity = asset.get("identity")
            if not isinstance(identity, str) or not identity:
                continue
            for file, line in places or [(None, None)]:
                out.setdefault(identity, []).append((file, line, properties))
    return out


def _slash_path(path: str) -> str:
    text = path.replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text


def component_places(component: dict) -> List[Tuple[str, Optional[int]]]:
    """The (file, line) places a CBOM component records its uses at."""
    places: List[Tuple[str, Optional[int]]] = []
    evidence = component.get("evidence")
    occurrences = evidence.get("occurrences") if isinstance(evidence, dict) else None
    for occurrence in occurrences if isinstance(occurrences, list) else []:
        if isinstance(occurrence, dict) and isinstance(occurrence.get("location"), str):
            line = occurrence.get("line")
            place = (_slash_path(occurrence["location"]), line if isinstance(line, int) else None)
            if place not in places:
                places.append(place)
    return places


def _triage_for_component(
    component: dict,
    decided: List[Tuple[Optional[str], Optional[int], Dict[str, str]]],
) -> List[Dict[str, str]]:
    """The properties one component takes from the decisions about its
    asset. A decision located at some of the component's uses is written
    as one ``depscan:triage:location:<file>[:<line>]`` property holding
    the decision as JSON, so a decision about one use never reads as one
    about the others; a decision about every use, or about the only one,
    is written as plain ``depscan:triage:<key>`` properties."""
    places = component_places(component)
    whole: Dict[str, str] = {}
    covered: Dict[str, set] = {}
    texts: Dict[str, Dict[str, str]] = {}
    for file, line, properties in decided:
        if file is None:
            whole.update(properties)
            continue
        key = json.dumps(properties, sort_keys=True)
        texts[key] = properties
        for place in places:
            if place[0] == file and (line is None or place[1] is None or place[1] == line):
                covered.setdefault(key, set()).add(place)
    scoped: Dict[str, Dict[str, str]] = {}
    for key, matched in covered.items():
        if len(matched) == len(places):
            whole.update(texts[key])
            continue
        for file, line in sorted(matched, key=lambda place: (place[0], place[1] or 0)):
            label = file + (f":{line}" if line is not None else "")
            scoped.setdefault(label, {}).update(texts[key])
    out = [
        {"name": f"depscan:triage:{key}", "value": value} for key, value in sorted(whole.items())
    ]
    for label, properties in sorted(scoped.items()):
        out.append(
            {
                "name": f"depscan:triage:location:{label}",
                "value": json.dumps(properties, sort_keys=True),
            }
        )
    return out


def build_cbom(
    bom_documents: List[dict],
    source_root: Optional[str] = None,
    project_context: Optional[Dict[str, Any]] = None,
    findings: Optional[List[Dict[str, Any]]] = None,
    identities: Optional[Dict[str, str]] = None,
) -> Optional[dict]:
    """The scan's CBOM from its BOM documents, as CycloneDX 1.7: the
    cryptographic-asset components, the components that provide them, and
    the ``provides`` and ``dependsOn`` links that name a crypto ref, with
    the evidence cdxgen attached.

    The root component of the first document is the CBOM's
    ``metadata.component``, and a link to it needs no copy among the
    components. Every ref a dependency names exists in the document, and
    every copied component passes the crypto adapter's CBOM redaction, so
    no key material and no host path is written. The project context of
    the ``[crypto]`` table, when the caller has it, rides on the metadata
    component as ``depscan:crypto:*`` properties.

    ``identities``, when the caller passes a dict, is filled with the asset
    identity of every cryptographic-asset component by the bom-ref the
    CBOM writes for it. The redaction replaces a certificate's or key's
    ref (it carries a digest), so the written ref names no asset; the
    identity read from the raw ref is what lets a caller match a finding
    or a use row to the component afterwards.
    """
    paths = SourcePaths([source_root] if source_root else [])
    tally = SkipTally()
    root: Optional[dict] = None
    for document in bom_documents:
        metadata = document.get("metadata") if isinstance(document, dict) else None
        candidate = metadata.get("component") if isinstance(metadata, dict) else None
        if isinstance(candidate, dict) and isinstance(candidate.get("bom-ref"), str):
            root = candidate
            break
    root_ref = root.get("bom-ref") if root else None
    components: Dict[str, dict] = {}
    raw_components: Dict[str, dict] = {}
    # The links by the ref they start from, since a ref may have one entry
    # only. The dictionaries keep the order of the links.
    entries: Dict[str, Tuple[Dict[str, None], Dict[str, None]]] = {}
    provider_wanted: List[Tuple[dict, str]] = []
    for document in bom_documents:
        if not isinstance(document, dict):
            continue
        for component in document.get("components") or []:
            if not isinstance(component, dict):
                continue
            ref = component.get("bom-ref")
            if not isinstance(ref, str) or not ref:
                continue
            if component.get("type") == "cryptographic-asset" or _carries_readiness(component):
                if ref not in components:
                    components[ref] = _cbom_component(component, paths, source_root, tally)
                    raw_components[ref] = component
    for document in bom_documents:
        if not isinstance(document, dict):
            continue
        for dep in document.get("dependencies") or []:
            if not isinstance(dep, dict):
                continue
            dep_ref = dep.get("ref")
            provides = [ref for ref in dep.get("provides") or [] if ref in components]
            depends_on = [ref for ref in dep.get("dependsOn") or [] if ref in components]
            if not isinstance(dep_ref, str) or not dep_ref or (not provides and not depends_on):
                continue
            all_provided, all_depended_on = entries.setdefault(dep_ref, ({}, {}))
            all_provided.update(dict.fromkeys(provides))
            all_depended_on.update(dict.fromkeys(depends_on))
            if dep_ref != root_ref and dep_ref not in components:
                provider_wanted.append((document, dep_ref))
    for document, dep_ref in provider_wanted:
        provider = _provider_component(document, dep_ref, paths, source_root, tally)
        if provider is not None:
            components.setdefault(dep_ref, provider)
    # A bom-ref the redaction replaced (a certificate ref carries its
    # fingerprint) comes out as the marker; CycloneDX requires bom-refs to
    # be unique within a document, so each redacted component is given the
    # marker with a number after the first, and every reference that named
    # the raw ref (dependency links and related cryptographic assets) is
    # written with the new one. The numbers follow the raw refs in sorted
    # order, so one input numbers the same way whatever order the BOM
    # documents list their components in.
    renamed: Dict[str, str] = {}
    redacted_count = 0
    for raw_ref in sorted(components):
        component = components[raw_ref]
        shown = component.get("bom-ref")
        if isinstance(shown, str) and shown == raw_ref:
            continue
        if shown != crypto_adapter.REDACTED_MARKER:
            continue
        redacted_count += 1
        new_ref = crypto_adapter.REDACTED_MARKER + (
            f"-{redacted_count}" if redacted_count > 1 else ""
        )
        component["bom-ref"] = new_ref
        renamed[raw_ref] = new_ref
    for raw_ref, component in components.items():
        _remap_related_assets(raw_components.get(raw_ref), component, renamed)
    dependencies: List[Dict[str, Any]] = []
    for dep_ref, (provides, depends_on) in entries.items():
        if dep_ref != root_ref and dep_ref not in components:
            # The provider names no component the BOM carries: the link
            # would dangle, so it is not written.
            continue
        entry: Dict[str, Any] = {"ref": renamed.get(dep_ref, dep_ref)}
        if depends_on:
            entry["dependsOn"] = [renamed.get(ref, ref) for ref in depends_on]
        if provides:
            entry["provides"] = [renamed.get(ref, ref) for ref in provides]
        dependencies.append(entry)
    if not any(
        isinstance(component, dict) and component.get("type") == "cryptographic-asset"
        for component in components.values()
    ):
        return None
    cbom: Dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": CBOM_SPEC_VERSION,
        "version": 1,
    }
    context_properties = _context_properties(project_context)
    if root is not None:
        metadata_component = _cbom_component(root, paths, source_root, tally)
        if context_properties:
            metadata_component["properties"] = (
                list(metadata_component.get("properties") or []) + context_properties
            )
        cbom["metadata"] = {"component": metadata_component}
    elif context_properties:
        cbom["metadata"] = {"properties": context_properties}
    component_identities: Dict[str, str] = {}
    for raw_ref, component in components.items():
        if not isinstance(component, dict) or component.get("type") != "cryptographic-asset":
            continue
        identity = component_asset_identity(raw_components.get(raw_ref) or component)
        if identity and isinstance(component.get("bom-ref"), str):
            component_identities[component["bom-ref"]] = identity
    if identities is not None:
        identities.update(component_identities)
    triage_map = _triage_properties_by_identity(findings)
    if triage_map:
        for component in components.values():
            if not isinstance(component, dict):
                continue
            if component.get("type") != "cryptographic-asset":
                continue
            identity = component_identities.get(component.get("bom-ref") or "")
            decided = triage_map.get(identity or "")
            if not decided:
                continue
            added = _triage_for_component(component, decided)
            if added:
                component["properties"] = list(component.get("properties") or []) + added
    cbom["components"] = list(components.values())
    cbom["dependencies"] = dependencies
    return cbom


def _remap_related_assets(raw: Optional[Any], cleaned: Any, renamed: Dict[str, str]) -> None:
    """Write the new bom-ref into every ``relatedCryptographicAssets``
    entry of a redacted component. The redaction turned the raw ref in
    the entry into the marker, which would read as the component's own
    ref; the raw component, which has the same shape, says which
    component the entry named. An entry whose target is not in the CBOM
    loses its ref rather than naming the marker."""
    if isinstance(raw, dict) and isinstance(cleaned, dict):
        for key, cleaned_value in cleaned.items():
            raw_value = raw.get(key)
            if key == "relatedCryptographicAssets" and isinstance(cleaned_value, list):
                for raw_item, item in zip(
                    raw_value if isinstance(raw_value, list) else [], cleaned_value
                ):
                    if not (isinstance(raw_item, dict) and isinstance(item, dict)):
                        continue
                    target = raw_item.get("ref")
                    if not isinstance(target, str) or "ref" not in item:
                        continue
                    if target in renamed:
                        item["ref"] = renamed[target]
                    elif item["ref"] == crypto_adapter.REDACTED_MARKER:
                        item.pop("ref")
            else:
                _remap_related_assets(raw_value, cleaned_value, renamed)
    elif isinstance(raw, list) and isinstance(cleaned, list):
        for raw_item, item in zip(raw, cleaned):
            _remap_related_assets(raw_item, item, renamed)


def _cbom_component(
    component: dict, paths: SourcePaths, source_root: Optional[str], tally: SkipTally
) -> dict:
    """One component as the CBOM carries it, through the crypto adapter's
    CBOM redaction."""
    return crypto_adapter.redact_cbom_component(component, paths, tally, source_root=source_root)


def _provider_component(
    document: dict, ref: str, paths: SourcePaths, source_root: Optional[str], tally: SkipTally
) -> Optional[dict]:
    candidates = list(document.get("components") or [])
    metadata = document.get("metadata")
    if isinstance(metadata, dict):
        candidates.append(metadata.get("component"))
    for component in candidates:
        if isinstance(component, dict) and component.get("bom-ref") == ref:
            return _cbom_component(component, paths, source_root, tally)
    return None


def write_cbom(
    ctx,
    scan,
    bom_files: List[str],
    project_context: Optional[Dict[str, Any]] = None,
    findings: Optional[List[Dict[str, Any]]] = None,
) -> Optional[str]:
    """Write ``depscan.cbom.json`` for the scan, from the BOM documents of
    every project type this scan ran, and return its scan-relative path.

    The file is written through a temporary file and a rename, so a reader
    never sees half of it. A scan with no crypto component removes the
    file an earlier scan of the same directory left."""
    documents = []
    seen = set()
    for bom_file in bom_files or list(getattr(scan, "bom_files", None) or []):
        if os.path.basename(bom_file) == CBOM_FILE:
            continue
        real = os.path.realpath(bom_file) if os.path.exists(bom_file) else bom_file
        if real in seen:
            continue
        seen.add(real)
        document = _read_json(bom_file)
        if isinstance(document, dict):
            documents.append(document)
    path = os.path.join(str(ctx.reports_dir), CBOM_FILE)
    if project_context is None:
        from depscan.lib import crypto_settings

        try:
            project_context = crypto_settings.context_for(
                getattr(ctx, "depscan_options", None) or {}
            )
        except crypto_settings.CryptoSettingsError:
            project_context = None
    cbom = build_cbom(
        documents,
        source_root=getattr(ctx, "source_root", None),
        project_context=project_context,
        findings=findings,
    )
    if cbom is None:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
        except OSError:
            pass
        return None
    from depscan.lib.scan_directory import atomic_write_json

    atomic_write_json(path, cbom)
    return CBOM_FILE


# ---------------------------------------------------------------------------
# The coverage block
# ---------------------------------------------------------------------------


def counted_languages(languages: Dict[str, Any]) -> List[str]:
    """The assessed languages whose coverage says producers recorded crypto
    assets for them: a ``noneFound`` of false, or a count above zero. When
    a scan's BOM documents hold none of those assets, the records and the
    documents disagree, and the inventory is missing rather than empty."""
    found: List[str] = []
    for language, block in (languages or {}).items():
        if not isinstance(block, dict) or block.get("status") != "assessed":
            continue
        counts = block.get("counts") if isinstance(block.get("counts"), dict) else {}
        recorded = any(isinstance(count, (int, float)) and count > 0 for count in counts.values())
        if recorded or block.get("noneFound") is False:
            found.append(str(language))
    return sorted(found)


def coverage_block(
    run: Dict[str, Any], project_types: List[str], detected: Iterable[str] = ()
) -> Dict[str, Any]:
    """The per-language, per-producer coverage the manifest entry carries.

    A language is ``assessed`` when a producer that reads it produced crypto
    output for it in this scan: its block is completed and lists the
    language. ``noneFound`` is true when no producer recorded anything for
    the language. A language no completed producer credits is
    ``not-assessed`` with the reasons of the producers that read it and
    failed, or a statement that no producer read it. ``run`` maps each
    producer to its block; a producer missing from it never ran for this
    scan. ``detected`` are the languages a universal or BOM scan holds.
    """
    languages: Dict[str, Any] = {}
    for language in sorted(_languages_for(project_types, run, detected)):
        assessed_by: List[str] = []
        reasons: List[str] = []
        counts: Dict[str, int] = {}
        for producer, block in run.items():
            if not isinstance(block, dict):
                continue
            status = block.get("status", "completed")
            if status == "completed":
                if language in (block.get("languages") or ()):
                    assessed_by.append(producer)
                    counts[producer] = int((block.get("languageCounts") or {}).get(language, 0))
                continue
            reads = PRODUCER_LANGUAGES.get(producer, ())
            if language in reads and block.get("reason"):
                reasons.append(f"{producer}: {block['reason']}")
        if assessed_by:
            languages[language] = {
                "status": "assessed",
                "producers": assessed_by,
                "noneFound": not any(counts.values()),
                "counts": counts,
            }
        elif reasons:
            languages[language] = {"status": "not-assessed", "reason": "; ".join(reasons)}
        else:
            languages[language] = {
                "status": "not-assessed",
                "reason": f"no crypto producer read {language} in this scan",
            }
    return {"languages": languages}


def _languages_for(project_types: List[str], run: Dict[str, Any], detected: Iterable[str]) -> set:
    languages = set()
    blanket = False
    for project_type in project_types:
        token = str(project_type or "").strip().lower()
        if token in _BLANKET_TYPES:
            blanket = True
            continue
        languages.add(canonical_language(token))
    if blanket:
        languages.update(canonical_language(language) for language in detected)
        for block in run.values():
            if isinstance(block, dict):
                languages.update(block.get("languages") or ())
    return {language for language in languages if language}
