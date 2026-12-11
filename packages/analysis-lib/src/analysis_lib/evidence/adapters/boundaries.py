"""cdxgen's unsafe-boundary properties -> evidence records.

The inventory of where a component's code leaves memory-safe territory:
golem's Go ``unsafe`` and ``native-interop`` signals and cgo evidence, rusi's
Rust ``unsafe-code`` and ``native-interop`` signals, and kosi's JNI, JNA and
foreign-function boundary codes. cdxgen writes them as component properties
named ``cdx:golem:*``, ``cdx:rusi:*`` and ``cdx:kosi:*``; this module reads
those properties from the scan's BOM documents and builds one ``annotation``
record per component and producer, marked ``inventory: unsafe-boundary`` so
the findings converter can tell them from every other annotation.

The record keeps what the properties state: the boundary kinds (the signal
categories and codes, and golem's cgo risk categories), the counts (the
signal count, golem's cgo file count), and the component's purl. Locations
come from golem's own report when the scan holds one: the report's
``cgo.callSites[]`` records name the call site, the C symbol and the
per-argument pointer-check shapes with golem's confidence (``textual`` in
the default mode, ``high`` when the compiled checks confirmed the record),
and the inventory carries them joined to components through the report's
``modules[]`` and the BOM's Go purls. A component whose properties say cgo
but whose report the scan does not hold gets the inventory without
locations; the record's ``coverage-gap`` caveat says the call-site records
were not read.

``cgo-unpinned-reachable`` is never reported as a present boundary. The
category needs the compiled view (the checks cgo emitted), and dep-scan
never runs golem with ``CGO_ENABLED=1`` on an untrusted project, so the
category is named in the record's ``notAssessed`` attribute with that
reason instead of a count.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

from analysis_lib.evidence import (
    EvidenceCaveat,
    EvidenceLocation,
    EvidenceProducer,
)
from analysis_lib.evidence.adapters import (
    STATUS_COMPLETED,
    AdapterResult,
    as_dict,
    as_line,
    as_list,
    as_str,
    bom_tool_version,
    build_record,
)
from analysis_lib.evidence.adapters import golem as golem_adapter


def _as_int(value) -> Optional[int]:
    """The count a report or property names, or None for anything else."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


PRODUCER_NAME = "cdxgen"

#: The attribute that marks the inventory records for the findings converter.
BOUNDARY_MARKER = "unsafe-boundary"

#: The cgo category that needs the compiled view dep-scan never asks golem
#: for, with the reason the plan gives.
COMPILED_ONLY_CATEGORY = "cgo-unpinned-reachable"
COMPILED_ONLY_REASON = (
    "the cgo-unpinned-reachable category needs the compiled view of cgo's pointer "
    "checks, and dep-scan never runs golem with CGO_ENABLED=1 on an untrusted project, "
    "so it is not assessed"
)

#: The property names per producer, with the attribute key each maps to.
_GOLEM_SIGNAL_CATEGORY = "cdx:golem:securitySignalCategory"
_GOLEM_SIGNAL_COUNT = "cdx:golem:securitySignalCount"
_GOLEM_CGO_CATEGORIES = "cdx:golem:cgo:riskCategories"
_GOLEM_CGO_FILES = "cdx:golem:cgo:fileCount"
_RUSI_SIGNAL_CATEGORY = "cdx:rusi:securitySignalCategory"
_KOSI_SIGNAL_CODE = "cdx:kosi:securitySignalCode"

_REPORT_CONFIDENCE = ("textual", "high")


def _component_properties(component: dict) -> List[dict]:
    return [prop for prop in as_list(component.get("properties")) if isinstance(prop, dict)]


def _property_values(properties: List[dict], name: str) -> List[str]:
    """The values of every property of ``name``, in document order, once
    each: cdxgen writes one property per signal, so the repeats are the
    list."""
    values = []
    for prop in properties:
        if as_str(prop.get("name")) != name:
            continue
        value = as_str(prop.get("value"))
        if value and value not in values:
            values.append(value)
    return values


def _property_number(properties: List[dict], name: str) -> Optional[int]:
    for prop in properties:
        if as_str(prop.get("name")) == name:
            try:
                return int(as_str(prop.get("value")))
            except (TypeError, ValueError):
                return None
    return None


def _call_site_locations(
    golem_report: Optional[dict],
    source_root: Optional[str],
) -> Tuple[Dict[str, List[EvidenceLocation]], Dict[str, str], int]:
    """The call-site locations and confidences per Go package path, and the
    count of records whose file no root could spell.

    The report's ``cgo.callSites[]`` records are grouped by their owning
    package path. A file name is spelled relative to the analysed directory
    the report names, the way the golem adapter spells its own records'
    paths; a file outside every root the report names is left out, and the
    count is what the caller's caveat states.
    """
    locations: Dict[str, List[EvidenceLocation]] = {}
    confidences: Dict[str, str] = {}
    left_out = 0
    if not isinstance(golem_report, dict):
        return locations, confidences, left_out
    cgo = as_dict(golem_report.get("cgo"))
    paths = golem_adapter._source_paths(golem_report, source_root)
    for call_site in as_list(cgo.get("callSites")):
        if not isinstance(call_site, dict):
            continue
        package_path = as_str(call_site.get("packagePath"))
        if not package_path:
            continue
        position = as_dict(call_site.get("position"))
        file = paths.relative(as_str(position.get("filename")))
        if not file:
            left_out += 1
            continue
        locations.setdefault(package_path, []).append(
            EvidenceLocation(
                file=file,
                line=as_line(position.get("line")),
                method=as_str(call_site.get("symbol")) or None,
            )
        )
        confidence = as_str(call_site.get("confidence"))
        if confidence in _REPORT_CONFIDENCE:
            # The stronger claim wins: a component whose call sites the
            # compiled checks confirmed reports ``high``.
            if confidence == "high" or package_path not in confidences:
                confidences[package_path] = confidence
    return locations, confidences, left_out


def _purl_for_package(
    package_path: str,
    module_index: Dict[str, str],
) -> Optional[str]:
    return golem_adapter._resolve_package_path(package_path, module_index)


def _go_path_of_purl(purl: str) -> Optional[str]:
    """The Go package path a ``pkg:golang/`` purl names, with the version,
    qualifiers and subpath stripped."""
    if not purl.startswith("pkg:golang/"):
        return None
    return purl[len("pkg:golang/") :].split("?")[0].split("#")[0].split("@")[0] or None


def _build_module_index(
    golem_report: Optional[dict],
    documents: List[dict],
) -> Tuple[Dict[str, str], Optional[str]]:
    """The indexes the golem report's per-package records join components
    through, over every BOM document the scan holds: the module-path index
    the report's own ``modules[]`` feeds, and the package-path index the
    BOM's ``pkg:golang/`` purls give (the report dep-scan's direct run
    wrote names no modules, so the purls are what its package paths join
    through). The second value is the analysed root module's purl, the
    metadata component of the first document that names one.
    """
    components = []
    main_purl = None
    for document in documents:
        metadata = as_dict(document.get("metadata"))
        if isinstance(metadata.get("component"), dict):
            components.append(metadata["component"])
            if not main_purl:
                candidate = as_str(metadata["component"].get("purl"))
                if candidate and candidate.startswith("pkg:golang/"):
                    main_purl = candidate
        components.extend(as_list(document.get("components")))
    bom_index = golem_adapter.build_bom_purl_index(components)
    module_index = golem_adapter._build_module_path_index(
        as_list(as_dict(golem_report).get("modules")), bom_index
    )
    for purl in bom_index.values():
        path = _go_path_of_purl(purl)
        if path:
            module_index.setdefault(path, purl)
    return module_index, main_purl


def extract(
    bom_documents: Iterable[Any],
    *,
    source: str,
    producer_version: str = "",
    golem_report=None,
    source_root: Optional[str] = None,
) -> AdapterResult:
    """The unsafe-boundary inventory of the scan's BOM documents.

    ``bom_documents`` are the parsed CycloneDX documents the scan read;
    every component that carries a ``cdx:golem:*``, ``cdx:rusi:*`` or
    ``cdx:kosi:*`` boundary property gets one record per producer. When a
    component carries no boundary property it gets no record: a component
    with no boundary is not an inventory entry. ``golem_report`` is the
    parsed golem report of the same scan when the scan holds one, whose
    ``cgo.callSites[]`` records give the Go inventory its locations and
    per-call-site confidence. ``source`` is the scan-directory-relative
    path the records name as their source, the BOM the properties were
    read from. ``producer_version`` spells the version the BOM's
    ``metadata.tools`` gives for a tool whose properties the scan carries;
    each record names its own tool, so one version serves all three.

    A component whose kinds name the compiled-only cgo category gets the
    reason in its ``notAssessed`` attribute, never a count of the category.
    """
    records = []
    caveats: List[EvidenceCaveat] = []
    documents = [document for document in bom_documents if isinstance(document, dict)]
    call_sites, call_site_confidence, sites_left_out = _call_site_locations(
        golem_report, source_root
    )
    if sites_left_out:
        caveats.append(
            EvidenceCaveat(
                kind="location-outside-root",
                detail=(
                    f"{sites_left_out} cgo call-site record(s) name a file outside every "
                    "directory the golem report names, and carry no location"
                ),
            )
        )
    report_held = isinstance(golem_report, dict)
    tool_versions = {}
    for document in documents:
        for name in ("golem", "rusi", "kosi"):
            if name not in tool_versions:
                version = bom_tool_version(document, name)
                if version:
                    tool_versions[name] = version
    # The kinds a held golem report carries, per resolved purl: the scan
    # whose language analysis dep-scan ran itself (cdxgen's evinse pass did
    # not write the properties into the BOM) still shows its boundaries. A
    # signal that names no package belongs to the analysed root's module,
    # whose file the analysed directory holds.
    report_kinds: Dict[str, List[str]] = {}
    report_counts: Dict[str, Dict[str, int]] = {}
    if report_held:
        module_index, main_purl = _build_module_index(golem_report, documents)
        options = as_dict(golem_report.get("options"))
        analysed_root = as_str(options.get("directory"))
        for signal in as_list(golem_report.get("securitySignals")):
            if not isinstance(signal, dict):
                continue
            category = as_str(signal.get("category"))
            if not category:
                continue
            purl = None
            package_path = as_str(signal.get("packagePath"))
            if package_path:
                purl = _purl_for_package(package_path, module_index)
            else:
                filename = as_str(as_dict(signal.get("range")).get("start", {}).get("filename"))
                if main_purl and analysed_root and filename and filename.startswith(analysed_root):
                    purl = main_purl
            if purl:
                kinds = report_kinds.setdefault(purl, [])
                if category not in kinds:
                    kinds.append(category)
        for summary in as_list(as_dict(golem_report.get("cgo")).get("packages")):
            if not isinstance(summary, dict):
                continue
            purl = _purl_for_package(
                as_str(summary.get("modulePath")) or as_str(summary.get("packagePath")),
                module_index,
            )
            if not purl:
                continue
            kinds = report_kinds.setdefault(purl, [])
            for category in as_list(summary.get("riskCategories")):
                category = as_str(category)
                if category and category not in kinds:
                    kinds.append(category)
            files = _as_int(summary.get("fileCount"))
            if files:
                counts = report_counts.setdefault(purl, {})
                counts["cgoFiles"] = max(counts.get("cgoFiles", 0), files)
    seen: set = set()
    for document in documents:
        components = as_list(document.get("components"))
        metadata = as_dict(document.get("metadata"))
        components = components + [metadata.get("component")]
        bom_index = golem_adapter.build_bom_purl_index(
            [component for component in components if isinstance(component, dict)]
        )
        module_index = golem_adapter._build_module_path_index(
            as_list(as_dict(golem_report).get("modules")) if report_held else [],
            bom_index,
        )
        for purl_key in bom_index.values():
            path = _go_path_of_purl(purl_key)
            if path:
                module_index.setdefault(path, purl_key)
        for component in components:
            if not isinstance(component, dict):
                continue
            purl = as_str(component.get("purl"))
            if not purl:
                continue
            properties = _component_properties(component)
            golem_kinds = _property_values(properties, _GOLEM_SIGNAL_CATEGORY)
            golem_kinds += [
                category
                for category in _property_values(properties, _GOLEM_CGO_CATEGORIES)
                if category not in golem_kinds
            ]
            golem_kinds += [
                kind for kind in report_kinds.get(purl, []) if kind not in golem_kinds
            ]
            rusi_kinds = _property_values(properties, _RUSI_SIGNAL_CATEGORY)
            kosi_kinds = _property_values(properties, _KOSI_SIGNAL_CODE)
            for producer_kind, kinds in (
                ("golem", golem_kinds),
                ("rusi", rusi_kinds),
                ("kosi", kosi_kinds),
            ):
                if not kinds:
                    continue
                key = (purl, producer_kind)
                if key in seen:
                    continue
                seen.add(key)
                compiled_only = COMPILED_ONLY_CATEGORY in kinds
                present = [kind for kind in kinds if kind != COMPILED_ONLY_CATEGORY]
                if not present and not compiled_only:
                    continue
                attributes: Dict[str, Any] = {
                    "inventory": BOUNDARY_MARKER,
                    "title": (
                        f"{producer_kind} unsafe boundaries in {purl}"
                    ),
                    "kinds": present,
                }
                counts: Dict[str, int] = dict(report_counts.get(purl, {}))
                signal_count = _property_number(properties, _GOLEM_SIGNAL_COUNT)
                if producer_kind == "golem" and signal_count:
                    counts["signals"] = signal_count
                cgo_files = _property_number(properties, _GOLEM_CGO_FILES)
                if producer_kind == "golem" and cgo_files:
                    counts["cgoFiles"] = max(counts.get("cgoFiles", 0), cgo_files)
                if counts:
                    attributes["counts"] = counts
                record_caveats = []
                if compiled_only:
                    attributes["notAssessed"] = COMPILED_ONLY_REASON
                if producer_kind == "golem":
                    package_sites = [
                        (package_path, site_locations)
                        for package_path, site_locations in call_sites.items()
                        if _purl_for_package(package_path, module_index) == purl
                    ]
                    locations = [
                        site for _package, sites in package_sites for site in sites
                    ]
                    if report_held:
                        if counts.get("cgoFiles") and not package_sites:
                            record_caveats.append(
                                EvidenceCaveat(
                                    kind="coverage-gap",
                                    detail=(
                                        "the scan holds golem's report, but no cgo call-site "
                                        "record of it resolves to this component, so the "
                                        "inventory carries no location"
                                    ),
                                )
                            )
                        confidences = [
                            call_site_confidence[package_path]
                            for package_path, _sites in package_sites
                            if package_path in call_site_confidence
                        ]
                        if confidences:
                            attributes["confidence"] = (
                                "high" if "high" in confidences else confidences[0]
                            )
                    elif counts.get("cgoFiles"):
                        record_caveats.append(
                            EvidenceCaveat(
                                kind="coverage-gap",
                                detail=(
                                    "the scan holds no golem report, so the cgo call-site "
                                    "records were not read and the inventory carries no "
                                    "location"
                                ),
                            )
                        )
                else:
                    locations = []
                records.append(
                    build_record(
                        source=source,
                        producer=EvidenceProducer(
                            # The properties carry the tool's own analysis; the
                            # record is the tool's, spelled as it names itself.
                            name=producer_kind,
                            version=tool_versions.get(producer_kind) or "unknown",
                            report_schema_version="1",
                        ),
                        kind="annotation",
                        discriminator=f"{BOUNDARY_MARKER}:{producer_kind}:{purl}",
                        purls=(purl,),
                        locations=tuple(location for location in locations if location.file),
                        confidence=attributes.get("confidence"),
                        attributes=attributes,
                        caveats=tuple(record_caveats),
                    )
                )
    return AdapterResult(status=STATUS_COMPLETED, records=records, caveats=caveats)


__all__ = ["BOUNDARY_MARKER", "COMPILED_ONLY_CATEGORY", "COMPILED_ONLY_REASON", "extract"]
