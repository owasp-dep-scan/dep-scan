"""The crypto inventory of one project type of a scan.

The crypto stage reads what the CBOM producers reported for the type's
projects: the cryptographic-asset components of the type's BOM documents,
the crypto sections of the golem, rusi and kosi reports the same scan wrote,
and the ``dosai crypto`` report, run here when the check is on and no
persisted one exists. Everything goes through the crypto evidence adapter
(:mod:`analysis_lib.evidence.adapters.crypto`), whose records the findings
converter reads. The stage also writes ``depscan.cbom.json``, the crypto
components and their providing components as CycloneDX 1.7, and builds the
manifest entry's per-producer and per-language coverage: which producer
assessed which language, at which version, and why a language was not
assessed. A language a producer read with nothing found is
``assessed, none found``; every other language is not assessed with a
reason, never a silent zero.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple

from analysis_lib.evidence import EvidenceCaveat
from analysis_lib.evidence.adapters import STATUS_COMPLETED, AdapterResult
from analysis_lib.evidence.adapters import crypto as crypto_adapter

from depscan.lib.config import UNIVERSAL_SCAN_TYPE

#: The scan-directory name of the CBOM the crypto stage writes, the name
#: the manifest's file walk classifies as the ``cbom`` role.
CBOM_FILE = "depscan.cbom.json"

#: The CycloneDX version the CBOM is written at, the version the crypto
#: components were generated for.
CBOM_SPEC_VERSION = "1.7"

#: The languages each engine reads, as the coverage block names them. A
#: language outside this table has no crypto producer.
PRODUCER_LANGUAGES = {
    "golem": ("go", "java", "kotlin", "python", "rust", "js", "typescript"),
    "rusi": ("rust",),
    "kosi": ("kotlin",),
    "dosai": ("dotnet",),
    "cdxgen": (
        "npm",
        "js",
        "node",
        "typescript",
        "java",
        "python",
        "go",
        "rust",
        "kotlin",
        "dotnet",
        "scala",
        "universal",
    ),
}

#: The scan's project-type tokens that name a language the CBOM covers,
#: beside the per-engine tables.
_BLANKET_TYPES = (UNIVERSAL_SCAN_TYPE, "bom", "universal", "")


def _project_places(scan) -> List[Tuple[str, Optional[str]]]:
    """The ``(token, unit)`` of every project root the scan ran for this
    type, or the single ``root`` place of a scan that ran the type once."""
    places: List[Tuple[str, Optional[str]]] = []
    for result in getattr(scan, "root_results", None) or []:
        if not getattr(result, "success", False):
            continue
        place = (str(getattr(result, "safe_name", "") or "root"), getattr(result, "unit", None))
        if place not in places:
            places.append(place)
    return places or [("root", None)]


def engine_reports(ctx, scan) -> List[Tuple[str, Any, str]]:
    """The parsed golem, rusi and kosi reports of this scan type, as
    ``(producer, report, scan-relative source)`` triples, read from the
    scan's own places only: the report cdxgen persisted beside the slices,
    then the raw report dep-scan's own run wrote under
    ``analysis/<tool>/``."""
    from depscan.lib.bom import GOLEM_TOOL, KOSI_TOOL, RUSI_TOOL, _find_named_report

    bases = []
    for base in (getattr(ctx, "reports_dir", None), getattr(scan, "bom_dir", None)):
        if base and os.path.isdir(str(base)) and str(base) not in bases:
            bases.append(str(base))
    project_type = str(getattr(scan, "project_type", "") or "")
    found: List[Tuple[str, Any, str]] = []
    for tool in (GOLEM_TOOL, RUSI_TOOL, KOSI_TOOL):
        if project_type in tool.project_types:
            types = [project_type]
        elif project_type in _BLANKET_TYPES:
            types = [UNIVERSAL_SCAN_TYPE]
        else:
            continue
        read = set()
        for token, unit in _project_places(scan):
            for base in bases:
                report, relative = _find_named_report(
                    base, tool, types, False, token=token, legacy=False, unit=unit
                )
                key = (
                    os.path.realpath(os.path.join(base, *relative.split("/")))
                    if relative
                    else ""
                )
                if report is None or key in read:
                    continue
                read.add(key)
                found.append((tool.name, report, relative))
                break
    return found


def persisted_dosai_crypto(ctx, scan) -> List[Tuple[Any, str]]:
    """The ``dosai-crypto.json`` reports cdxgen's evinse pass persisted
    beside the slices, as ``(report, scan-relative source)`` pairs."""
    import glob

    bases = []
    for base in (getattr(ctx, "reports_dir", None), getattr(scan, "bom_dir", None)):
        if base and os.path.isdir(str(base)) and str(base) not in bases:
            bases.append(str(base))
    found = []
    for base in bases:
        for path in sorted(glob.glob(os.path.join(base, "**", "dosai-crypto.json"), recursive=True)):
            try:
                with open(path, encoding="utf-8") as handle:
                    report = json.load(handle)
            except (OSError, ValueError):
                continue
            found.append((report, os.path.relpath(path, base).replace(os.sep, "/")))
    return found


#: The project types whose tree the dosai crypto pass reads.
_DOTNET_TYPES = frozenset(("dotnet", "csharp", "cs", "universal"))


def _dotnet_scan(scan) -> bool:
    """Whether this type's tree is one dosai reads: a .NET project type, or
    a universal or BOM scan whose BOM or tree may still carry one."""
    project_type = str(getattr(scan, "project_type", "") or "").lower()
    if project_type in _DOTNET_TYPES:
        return True
    packages = getattr(scan, "pkg_list", None) or []
    for pkg in packages:
        purl = pkg.get("purl") if isinstance(pkg, dict) else None
        if isinstance(purl, str) and purl.startswith("pkg:nuget/"):
            return True
    return False


def dosai_crypto_pass(ctx, scan, tree: str) -> Tuple[Optional[AdapterResult], Dict[str, Any], List[Dict[str, str]]]:
    """Run ``dosai crypto`` once for the scan's tree, deduped across the
    scan's project types.

    Returns the adapter result (None when the run was skipped or failed,
    with the reason in the run block), the run block the manifest entry
    carries, and the caveats to add. The report lands in the scan's own
    ``analysis/dosai`` directory for the type, so the store rebuild reads
    it the way it reads the other raw reports. A tree a previous project
    type's entry already ran reports ``covered-by`` instead of running
    again.
    """
    seen = getattr(ctx, "crypto_dosai_trees", None)
    if seen is not None:
        key = os.path.realpath(tree)
        earlier = seen.get(key)
        if earlier is not None:
            return None, {
                "status": "not-applicable",
                "reason": (
                    f"the dosai crypto pass of this tree ran once for the scan, and the "
                    f"{earlier} project type's entry accounts for it"
                ),
            }, []
        seen[key] = str(getattr(scan, "project_type", "") or "")
    from depscan.lib.bom import _tool_table_arguments, analysis_producer_dir
    from xbom_lib.dosai import run_dosai_crypto

    project_type = str(getattr(scan, "project_type", "") or "")
    out_dir = analysis_producer_dir(str(ctx.reports_dir), "dosai", project_type)
    options = getattr(ctx, "depscan_options", None) or {}

    result = run_dosai_crypto(
        tree,
        out_dir,
        **_tool_table_arguments(options, "dosai"),
    )
    run_block: Dict[str, Any] = {"status": "completed" if result.success else "failed"}
    caveats: List[Dict[str, str]] = []
    if result.skipped:
        run_block["status"] = "skipped"
        run_block["reason"] = result.command_output or "dosai was not available"
        return None, run_block, caveats
    if not result.success:
        run_block["reason"] = (
            result.command_output or "dosai crypto produced no report"
        )[:400]
        caveats.append(
            {
                "kind": "coverage-gap",
                "detail": "the dosai crypto pass produced no report for the .NET tree",
            }
        )
        return None, run_block, caveats
    if result.timed_out:
        run_block["status"] = "timed-out"
        caveats.append(
            {"kind": "budget", "detail": "the dosai crypto pass hit its time budget"}
        )
    report: Optional[dict] = None
    crypto_path = result.crypto_path
    if crypto_path:
        try:
            with open(crypto_path, encoding="utf-8") as handle:
                report = json.load(handle)
        except (OSError, ValueError):
            report = None
    if not isinstance(report, dict) or not crypto_path:
        run_block["reason"] = "the dosai crypto report could not be read"
        return None, run_block, caveats
    relative = os.path.relpath(crypto_path, str(ctx.reports_dir)).replace(os.sep, "/")
    adapter_result = crypto_adapter.extract_dosai(
        report,
        source=relative,
        producer_version=result.version or "",
        source_root=tree,
        scan_root=getattr(ctx, "source_root", None),
    )
    run_block["version"] = result.version or "unknown"
    return adapter_result, run_block, caveats


def crypto_result(ctx, scan, bom_files: List[str]) -> Tuple[Optional[AdapterResult], Dict[str, Any], List[Dict[str, str]]]:
    """The crypto records of one project type: the BOM components, the
    engine reports' crypto sections, and the dosai crypto pass.

    Returns the combined adapter result (None when nothing ran at all), the
    run block for the manifest entry, and the caveats. Each read names its
    producer and its source, so the coverage block and the store rebuild
    agree with what was read.
    """
    records = []
    caveats: List[Dict[str, str]] = []
    run: Dict[str, Any] = {}
    project_type = str(getattr(scan, "project_type", "") or "")
    source_root = getattr(ctx, "source_root", None) or None
    bom_documents = []
    for bom_file in bom_files or []:
        document = _read_json(bom_file)
        if isinstance(document, dict) and isinstance(document.get("components"), list):
            bom_documents.append((document, _scan_relative(ctx, bom_file)))
    if bom_documents:
        bom_results = []
        for document, relative in bom_documents:
            result = crypto_adapter.extract_bom(
                document,
                source=relative or "bom",
                language=project_type,
                dependencies=document.get("dependencies") or [],
                source_root=source_root,
                scan_root=getattr(ctx, "scan_root", None),
            )
            bom_results.append(result)
        records.extend(record for result in bom_results for record in result.records)
        bom_ok = [result for result in bom_results if result.status == STATUS_COMPLETED]
        if bom_ok:
            run["cdxgen"] = {"status": "completed"}
        else:
            reasons = [result.reason for result in bom_results if result.reason]
            run["cdxgen"] = {
                "status": "not-assessed",
                "reason": "; ".join(reasons)
                or "no BOM of this type could be read for crypto",
            }
    engine_results = []
    for producer, report, relative in engine_reports(ctx, scan):
        result = crypto_adapter.extract(
            report,
            producer=producer,
            source=relative,
            bom_components=_bom_components(bom_documents),
            dependencies=_dependencies(bom_documents),
            source_root=source_root,
            scan_root=getattr(ctx, "scan_root", None),
        )
        engine_results.append((producer, result))
    for producer, result in engine_results:
        records.extend(result.records)
        block = run.setdefault(producer, {})
        if result.status == STATUS_COMPLETED:
            block["status"] = "completed"
        else:
            block["status"] = "not-assessed"
            block["reason"] = (result.reason or "")[:400]
    # dosai: the persisted report cdxgen's evinse pass wrote, else this
    # scan's own run, once per tree whatever the number of project types.
    # dosai reads .NET trees only: a tree with no .NET project gets no pass
    # and its coverage says so through the producer table, never as a
    # completed read of an empty report.
    persisted = []
    dosai_run: Dict[str, Any] = {}
    if _dotnet_scan(scan):
        persisted = persisted_dosai_crypto(ctx, scan)
    if persisted:
        for report, relative in persisted:
            result = crypto_adapter.extract_dosai(
                report,
                source=relative,
                bom_components=_bom_components(bom_documents),
                dependencies=_dependencies(bom_documents),
                source_root=source_root,
                scan_root=getattr(ctx, "scan_root", None),
            )
            records.extend(result.records)
            if result.status == STATUS_COMPLETED:
                dosai_run["status"] = "completed"
            else:
                dosai_run["status"] = "not-assessed"
                dosai_run["reason"] = (result.reason or "")[:400]
    elif _dotnet_scan(scan):
        tree, no_tree = _crypto_tree(ctx)
        if tree is None:
            dosai_run = {"status": "not-assessed", "reason": no_tree}
        else:
            result, dosai_run, dosai_caveats = dosai_crypto_pass(ctx, scan, tree)
            caveats.extend(dosai_caveats)
            if result is not None:
                records.extend(result.records)
    if _dotnet_scan(scan) or dosai_run:
        run["dosai"] = dosai_run or {"status": "not-assessed", "reason": "no dosai report was read"}
    result_records = records
    combined = None
    if result_records or run:
        combined = AdapterResult(
            status=STATUS_COMPLETED,
            records=result_records,
            caveats=[
                EvidenceCaveat(kind=caveat["kind"], detail=caveat["detail"])
                for caveat in caveats
            ],
        )
    return combined, run, caveats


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
    """``path`` relative to the reports directory, forward slashes, or the
    path as given when it lies outside."""
    base = str(ctx.reports_dir)
    try:
        rel = os.path.relpath(os.path.abspath(path), os.path.abspath(base))
        if rel.startswith(".."):
            return path.replace(os.sep, "/")
        return rel.replace(os.sep, "/")
    except ValueError:
        return path.replace(os.sep, "/")


def _crypto_tree(ctx) -> Tuple[Optional[str], Optional[str]]:
    """The scanned tree the dosai pass reads, or the reason there is none:
    a source directory the scan named, never an inferred one."""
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


def build_cbom(bom_documents: List[dict]) -> Optional[dict]:
    """The scan's CBOM from its BOM documents, as CycloneDX 1.7: the
    cryptographic-asset components, the components that provide them, and
    the ``provides`` and ``dependsOn`` links that name a crypto ref, with
    the evidence cdxgen attached. Nothing is added and no key material is
    written: the components are cdxgen's own, and a component that carries
    a related-crypto-material value (none does) is written without it.
    """
    components: Dict[str, dict] = {}
    providers: Dict[str, dict] = {}
    dependencies: List[dict] = []
    seen_deps = set()
    for document in bom_documents:
        if not isinstance(document, dict):
            continue
        for component in document.get("components") or []:
            if not isinstance(component, dict):
                continue
            ref = component.get("bom-ref")
            if not isinstance(ref, str) or not ref:
                continue
            if component.get("type") == "cryptographic-asset":
                components.setdefault(ref, _cbom_component(component))
        for dep in document.get("dependencies") or []:
            if not isinstance(dep, dict):
                continue
            dep_ref = dep.get("ref")
            provides = [ref for ref in dep.get("provides") or [] if ref in components]
            depends_on = [ref for ref in dep.get("dependsOn") or [] if ref in components]
            if not provides and not depends_on:
                continue
            if isinstance(dep_ref, str) and dep_ref not in providers:
                provider = _provider_component(document, dep_ref)
                if provider is not None:
                    providers[dep_ref] = provider
                    components.setdefault(dep_ref, provider)
            key = json.dumps([dep_ref, provides, depends_on], sort_keys=True)
            if key in seen_deps:
                continue
            seen_deps.add(key)
            entry: Dict[str, Any] = {"ref": dep_ref}
            if depends_on:
                entry["dependsOn"] = depends_on
            if provides:
                entry["provides"] = provides
            dependencies.append(entry)
    if not components:
        return None
    return {
        "bomFormat": "CycloneDX",
        "specVersion": CBOM_SPEC_VERSION,
        "version": 1,
        "components": list(components.values()),
        "dependencies": dependencies,
    }


def _cbom_component(component: dict) -> dict:
    """One crypto component as the CBOM carries it, with any key-material
    value stripped from a related-crypto-material property."""
    cleaned = json.loads(json.dumps(component))
    crypto = cleaned.get("cryptoProperties")
    if isinstance(crypto, dict):
        material = crypto.get("relatedCryptoMaterialProperties")
        if isinstance(material, dict):
            for field in ("value", "secret", "privateKey", "keyMaterial"):
                material.pop(field, None)
    return cleaned


def _provider_component(document: dict, ref: str) -> Optional[dict]:
    for component in document.get("components") or []:
        if isinstance(component, dict) and component.get("bom-ref") == ref:
            return _cbom_component(component)
    return None


def write_cbom(ctx, scan, bom_files: List[str]) -> Optional[str]:
    """Write ``depscan.cbom.json`` for the scan, from the BOM documents of
    every project type this scan ran, and return its scan-relative path."""
    documents = []
    seen = set()
    for bom_file in bom_files or list(getattr(scan, "bom_files", None) or []):
        real = os.path.realpath(bom_file) if os.path.exists(bom_file) else bom_file
        if real in seen:
            continue
        seen.add(real)
        document = _read_json(bom_file)
        if isinstance(document, dict):
            documents.append(document)
    cbom = build_cbom(documents)
    if cbom is None:
        return None
    path = os.path.join(str(ctx.reports_dir), CBOM_FILE)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(cbom, handle, indent=1, sort_keys=False)
        handle.write("\n")
    return CBOM_FILE


# ---------------------------------------------------------------------------
# The coverage block
# ---------------------------------------------------------------------------


def coverage_block(run: Dict[str, Any], project_types: List[str]) -> Dict[str, Any]:
    """The per-language, per-producer coverage the manifest entry carries.

    A language is ``assessed`` when at least one producer that reads it ran
    for the scan, ``assessed, none found`` spelled as ``assessed`` with
    ``findings: 0``, and ``not-assessed`` with a reason otherwise: no
    producer reads the language, or every producer that reads it failed or
    was skipped. ``run`` maps each producer to its status block; a producer
    missing from it never ran for this scan.
    """
    languages: Dict[str, Any] = {}
    for language in sorted(_languages_for(project_types)):
        producers = {}
        assessed_by = []
        reasons = []
        for producer, reads in PRODUCER_LANGUAGES.items():
            if language not in reads:
                continue
            block = run.get(producer)
            if block is None:
                continue
            producers[producer] = {
                "status": block.get("status", "completed"),
                "version": block.get("version"),
                "reason": block.get("reason"),
            }
            if block.get("status") in ("completed",):
                assessed_by.append(producer)
            elif block.get("reason"):
                reasons.append(f"{producer}: {block['reason']}")
        if assessed_by:
            languages[language] = {
                "status": "assessed",
                "producers": assessed_by,
                "noneFound": False,
            }
        elif reasons:
            languages[language] = {"status": "not-assessed", "reason": "; ".join(reasons)}
        else:
            languages[language] = {
                "status": "not-assessed",
                "reason": "no crypto producer ran for this language in this scan",
            }
    return {"languages": languages}


def _languages_for(project_types: List[str]) -> set:
    languages = set()
    for project_type in project_types:
        token = str(project_type or "").strip().lower()
        if token in _BLANKET_TYPES:
            languages.update(
                language
                for reads in PRODUCER_LANGUAGES.values()
                for language in reads
                if language != "universal"
            )
            continue
        if token in ("nodejs", "node"):
            token = "node"
        languages.add(token)
    return languages
