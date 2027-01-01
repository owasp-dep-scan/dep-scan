"""The unsafe-boundary inventory: where a component's code leaves
memory-safe territory, per component and producer.

Three producers report the boundaries: golem for Go, rusi for Rust and kosi
for Kotlin and the JVM. Each writes a raw report with its security signals,
and cdxgen's evinse pass projects those signals onto the BOM as per-component
properties. This module reads both: the BOM documents the scan holds, and the
raw reports of the same scan when it holds them. The result is one
``annotation`` record per component and producer, marked ``inventory:
unsafe-boundary`` so the findings converter can tell it from every other
annotation.

Only the signal kinds that name a boundary count. Every producer also
reports signals that have nothing to do with memory safety (golem's
``http-client`` and ``weak-crypto``, kosi's ``trusted-proxy-config``), and
those stay out:

- golem: ``unsafe`` (the ``unsafe`` package), ``native-interop`` (a package
  that imports ``C``), ``native-symbol`` (a reference to a C symbol through
  cgo), and the cgo pointer-check categories ``cgo-pointer-check-untyped``,
  ``cgo-unpinned-reachable``, ``cgocheck-disabled`` and
  ``cgocheck2-enabled``. ``syscall`` and ``dynamic-loading`` are left out:
  the ``syscall`` package and Go plugins keep Go's memory model, and a raw
  pointer handed to a system call goes through ``unsafe``, which is reported
  on its own.
- rusi: ``unsafe-code`` and ``native-interop``.
- kosi: ``native-interop`` and ``unsafe-interop``.

golem's cgo risk categories mix two kinds of fact. The pointer-check
categories above are boundaries. The build-input categories
(``refused-by-go1.27.4``, ``path-escape``, ``module-path``,
``cgo-directive-in-source``, ``invalid-object``) say what a package's cgo
directives could make the host C compiler do; the record keeps them apart,
in ``cgoBuildInputs``, and they never count as boundary kinds.

``cgo-unpinned-reachable`` needs the compiled view of cgo's checks, which
golem has only when it loaded the packages with cgo enabled. The report's
``cgo.mode`` (or cdxgen's ``cdx:golem:cgoMode`` property when the scan holds
no report) decides: with ``enabled`` the category is a kind like the others;
otherwise every component with cgo evidence names the category in its
``notAssessed`` attribute with the reason, and never a count.

Locations come from the raw reports: the signal positions, and golem's
``cgo.callSites[]`` records with the C symbol, golem's confidence
(``textual``, or ``high`` when the compiled checks confirmed the record) and
the shape, owner and pinned state of each argument. A component whose
boundaries the BOM properties state but whose report the scan does not hold
gets the inventory without locations, and its record's ``coverage-gap``
caveat says so. cdxgen's ``evidence.occurrences`` are not read as boundary
sites, because they mix the signal positions with import and usage sites.

A producer whose ecosystem the BOM carries (``pkg:golang``, ``pkg:cargo`` or
``pkg:maven`` purls) but whose report and properties are both absent did not
assess the boundaries of those components; the result carries one
``coverage-gap`` caveat per such producer, so the gap is never read as an
empty inventory.

Counts are per producer and never summed across producers.
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from analysis_lib.evidence import (
    EvidenceCaveat,
    EvidenceLocation,
    EvidenceProducer,
)
from analysis_lib.evidence.adapters import (
    STATUS_COMPLETED,
    AdapterResult,
    SourcePaths,
    as_dict,
    as_line,
    as_list,
    as_str,
    build_record,
    guard_extract,
)
from analysis_lib.evidence.adapters import golem as golem_adapter
from analysis_lib.evidence.adapters import kosi as kosi_adapter
from analysis_lib.evidence.adapters import rusi as rusi_adapter

#: The attribute that marks the inventory records for the findings converter.
BOUNDARY_MARKER = "unsafe-boundary"

#: The producers, in the order their records are built.
PRODUCERS = ("golem", "rusi", "kosi")

#: The signal kinds each producer reports that name an unsafe boundary.
BOUNDARY_KINDS: Dict[str, Tuple[str, ...]] = {
    "golem": (
        "unsafe",
        "native-interop",
        "native-symbol",
        "cgo-pointer-check-untyped",
        "cgo-unpinned-reachable",
        "cgocheck-disabled",
        "cgocheck2-enabled",
    ),
    "rusi": ("unsafe-code", "native-interop"),
    "kosi": ("native-interop", "unsafe-interop"),
}

#: golem's cgo risk categories that describe the build inputs, not a
#: boundary: kept apart in the record's ``cgoBuildInputs``.
CGO_BUILD_INPUT_CATEGORIES = (
    "refused-by-go1.27.4",
    "path-escape",
    "module-path",
    "cgo-directive-in-source",
    "invalid-object",
)

#: The cgo category only the compiled view of cgo's checks can report.
COMPILED_ONLY_CATEGORY = "cgo-unpinned-reachable"

#: The purl type of each producer's ecosystem, for the coverage gaps.
_ECOSYSTEMS = {"golem": "pkg:golang/", "rusi": "pkg:cargo/", "kosi": "pkg:maven/"}
_ECOSYSTEM_NAMES = {"golem": "Go", "rusi": "Rust", "kosi": "Maven (Kotlin and JVM)"}

#: The per-component properties cdxgen writes for the signals, one property
#: per distinct value.
_SIGNAL_PROPERTIES = {
    "golem": "cdx:golem:securitySignalCategory",
    "rusi": "cdx:rusi:securitySignalCategory",
    "kosi": "cdx:kosi:securitySignalCode",
}
#: golem's per-component cgo properties: the risk categories (a sorted
#: comma-separated list) and the module path cdxgen writes for every
#: package summary, which is the component's cgo evidence.
_GOLEM_CGO_CATEGORIES = "cdx:golem:cgo:riskCategories"
_GOLEM_CGO_MODULE = "cdx:golem:cgo:modulePath"
#: The run's cgo mode, which cdxgen writes beside the run's other golem
#: facts on the metadata component.
_GOLEM_CGO_MODE = "cdx:golem:cgoMode"
#: The tool version cdxgen writes for each producer.
_TOOL_VERSION = "cdx:{}:toolVersion"

#: The largest number of sites a record keeps; the counts still name every
#: site the producer reported.
MAX_SITES = 100

_GUARDED = (AttributeError, KeyError, IndexError, TypeError, ValueError, RecursionError)


@dataclass
class _Entry:
    """What one producer reported for one component."""

    kinds: List[str] = field(default_factory=list)
    signals: int = 0
    sites: List[EvidenceLocation] = field(default_factory=list)
    call_sites: List[dict] = field(default_factory=list)
    build_inputs: List[str] = field(default_factory=list)
    cgo: bool = False
    cgo_files: int = 0
    from_report: bool = False
    from_properties: bool = False

    def add_kind(self, kind: str) -> None:
        if kind and kind not in self.kinds:
            self.kinds.append(kind)

    def add_site(self, site: EvidenceLocation) -> None:
        if site not in self.sites:
            self.sites.append(site)


class _Inventory:
    """The entries per (producer, purl), in the order they were first seen."""

    def __init__(self) -> None:
        self.entries: Dict[Tuple[str, str], _Entry] = {}

    def entry(self, producer: str, purl: str) -> _Entry:
        key = (producer, purl)
        if key not in self.entries:
            self.entries[key] = _Entry()
        return self.entries[key]


def _properties(component: Any) -> List[dict]:
    return [
        prop for prop in as_list(as_dict(component).get("properties")) if isinstance(prop, dict)
    ]


def _values(properties: List[dict], name: str) -> List[str]:
    """Every value of the properties named ``name``, split on commas (cdxgen
    writes some of them as sorted comma-separated lists), once each."""
    values: List[str] = []
    for prop in properties:
        if as_str(prop.get("name")) != name:
            continue
        for value in as_str(prop.get("value")).split(","):
            value = value.strip()
            if value and value not in values:
                values.append(value)
    return values


def _components(documents: List[dict]) -> List[dict]:
    """Every component of the documents, each document's metadata component
    first."""
    components: List[dict] = []
    for document in documents:
        metadata = as_dict(document.get("metadata"))
        if isinstance(metadata.get("component"), dict):
            components.append(metadata["component"])
        components.extend(c for c in as_list(document.get("components")) if isinstance(c, dict))
    return components


def _root_purls(documents: List[dict]) -> List[str]:
    """The purls of the documents' metadata components: the analysed
    project's own component, which a signal of the project's own files
    belongs to."""
    purls = []
    for document in documents:
        purl = as_str(as_dict(as_dict(document.get("metadata")).get("component")).get("purl"))
        if purl and purl not in purls:
            purls.append(purl)
    return purls


def _run_property(documents: List[dict], name: str) -> str:
    """The first value of a run-level property, from a document's metadata
    properties or its metadata component, where cdxgen writes the run's
    facts."""
    for document in documents:
        metadata = as_dict(document.get("metadata"))
        for properties in (
            [p for p in as_list(metadata.get("properties")) if isinstance(p, dict)],
            _properties(metadata.get("component")),
        ):
            values = _values(properties, name)
            if values:
                return values[0]
    return ""


def _under(path: str, directory: str) -> bool:
    """Whether ``path`` is ``directory`` or below it, comparing whole path
    segments so a sibling sharing a prefix does not match."""
    if not (path and directory):
        return False
    path = posixpath.normpath(path.replace("\\", "/"))
    directory = posixpath.normpath(directory.replace("\\", "/"))
    return path == directory or path.startswith(directory.rstrip("/") + "/")


def _site(
    paths: SourcePaths, file: Any, line: Any, method: Any = None
) -> Optional[EvidenceLocation]:
    relative = paths.relative(file)
    if not relative:
        return None
    return EvidenceLocation(file=relative, line=as_line(line), method=as_str(method) or None)


# ---------------------------------------------------------------------------
# golem


def _golem_main_purl(
    report: dict, bom_index: Dict[str, str], root_purls: List[str]
) -> Optional[str]:
    """The BOM purl of the module golem analysed: the report's main module,
    else the documents' metadata component when it is a Go purl."""
    for module in as_list(report.get("modules")) + as_list(report.get("rootModules")):
        module = as_dict(module)
        if module.get("main"):
            purl = golem_adapter.reconcile_purl(module.get("purl"), bom_index)
            if purl:
                return purl
    for purl in root_purls:
        if purl.startswith("pkg:golang/"):
            return purl
    return None


def _golem_module_dirs(report: dict, module_index: Dict[str, str]) -> List[Tuple[str, str]]:
    """``(directory, purl)`` of every module the report names a directory
    for, longest first, so a file joins the innermost module."""
    dirs = []
    for module in as_list(report.get("modules")) + as_list(report.get("rootModules")):
        module = as_dict(module)
        directory = as_str(module.get("dir"))
        purl = golem_adapter._resolve_package_path(as_str(module.get("path")), module_index)
        if directory and purl:
            dirs.append((directory, purl))
    dirs.sort(key=lambda pair: len(pair[0]), reverse=True)
    return dirs


def _read_golem(
    report: dict,
    components: List[dict],
    root_purls: List[str],
    inventory: _Inventory,
    source_root: Optional[str],
) -> Tuple[str, int]:
    """The boundaries one golem report names, into ``inventory``. Returns
    the report's cgo mode and the count of sites no root could spell."""
    bom_index = golem_adapter.build_bom_purl_index(components)
    module_index = golem_adapter._build_module_path_index(
        as_list(report.get("modules")) + as_list(report.get("rootModules")), bom_index
    )
    for purl in bom_index.values():
        path = golem_adapter._purl_without_version(purl)[len("pkg:golang/") :]
        if path:
            module_index.setdefault(path, purl)
    main_purl = _golem_main_purl(report, bom_index, root_purls)
    module_dirs = _golem_module_dirs(report, module_index)
    analysed = as_str(as_dict(report.get("options")).get("directory")) or as_str(
        as_dict(report.get("runtime")).get("workingDir")
    )
    paths = golem_adapter._source_paths(report, source_root)

    def owner(package_path: str, file: str) -> Optional[str]:
        if package_path:
            return golem_adapter._resolve_package_path(package_path, module_index)
        # A textual signal golem could not tie to a loaded package names no
        # package path; the module whose directory holds the file owns it.
        for directory, purl in module_dirs:
            if _under(file, directory):
                return purl
        return main_purl if _under(file, analysed) else None

    left_out = 0
    allowed = BOUNDARY_KINDS["golem"]
    for signal in as_list(report.get("securitySignals")):
        signal = as_dict(signal)
        category = as_str(signal.get("category"))
        if category not in allowed:
            continue
        start = as_dict(as_dict(signal.get("range")).get("start"))
        filename = as_str(start.get("filename"))
        purl = owner(as_str(signal.get("packagePath")), filename)
        if not purl:
            continue
        entry = inventory.entry("golem", purl)
        entry.from_report = True
        entry.add_kind(category)
        entry.signals += 1
        site = _site(paths, filename, start.get("line"), signal.get("symbol"))
        if site is None:
            left_out += 1 if filename else 0
        else:
            entry.add_site(site)
    cgo = as_dict(report.get("cgo"))
    for summary in as_list(cgo.get("packages")):
        summary = as_dict(summary)
        purl = golem_adapter._resolve_package_path(
            as_str(summary.get("modulePath")) or as_str(summary.get("packagePath")), module_index
        )
        if not purl:
            continue
        entry = inventory.entry("golem", purl)
        entry.from_report = True
        entry.cgo = True
        files = summary.get("fileCount")
        if isinstance(files, int) and not isinstance(files, bool) and files > 0:
            entry.cgo_files += files
        for category in as_list(summary.get("riskCategories")):
            category = as_str(category)
            if category in allowed:
                entry.add_kind(category)
            elif category in CGO_BUILD_INPUT_CATEGORIES and category not in entry.build_inputs:
                entry.build_inputs.append(category)
    for call_site in as_list(cgo.get("callSites")):
        call_site = as_dict(call_site)
        position = as_dict(call_site.get("position"))
        filename = as_str(position.get("filename"))
        purl = owner(as_str(call_site.get("packagePath")), filename)
        if not purl:
            continue
        entry = inventory.entry("golem", purl)
        entry.from_report = True
        entry.cgo = True
        site = _site(paths, filename, position.get("line"), call_site.get("symbol"))
        if site is None:
            left_out += 1 if filename else 0
            continue
        arguments = []
        for argument in as_list(call_site.get("arguments")):
            argument = as_dict(argument)
            shape: Dict[str, Any] = {
                key: as_str(argument.get(key))
                for key in ("shape", "owner")
                if as_str(argument.get(key))
            }
            index = argument.get("index")
            if isinstance(index, int) and not isinstance(index, bool):
                shape["index"] = index
            if isinstance(argument.get("pinned"), bool):
                shape["pinned"] = argument["pinned"]
            arguments.append(shape)
        record: Dict[str, Any] = {
            "file": site.file,
            "line": site.line,
            "symbol": site.method,
        }
        confidence = as_str(call_site.get("confidence"))
        if confidence:
            record["confidence"] = confidence
        if arguments:
            record["arguments"] = arguments
        if record not in entry.call_sites:
            entry.call_sites.append(record)
    return as_str(cgo.get("mode")), left_out


# ---------------------------------------------------------------------------
# rusi and kosi


def _read_rusi(
    report: dict,
    components: List[dict],
    inventory: _Inventory,
    source_root: Optional[str],
) -> int:
    """The boundaries one rusi report names, into ``inventory``. Returns the
    count of sites no root could spell."""
    crates = rusi_adapter.build_bom_purl_index(components)
    paths = rusi_adapter._source_paths(report, source_root)
    left_out = 0
    for signal in as_list(report.get("security_signals")):
        signal = as_dict(signal)
        category = as_str(signal.get("category"))
        if category not in BOUNDARY_KINDS["rusi"]:
            continue
        # A crate rusi names without a version is every version the BOM lists.
        entries = [
            inventory.entry("rusi", purl) for purl in crates.resolve(as_str(signal.get("purl")))
        ]
        if not entries:
            continue
        for entry in entries:
            entry.from_report = True
            entry.add_kind(category)
            entry.signals += 1
        position = as_dict(signal.get("position"))
        filename = as_str(signal.get("file_path")) or as_str(position.get("filename"))
        site = _site(paths, filename, position.get("line"))
        if site is None:
            left_out += 1 if filename else 0
        else:
            for entry in entries:
                entry.add_site(site)
    return left_out


def _read_kosi(
    report: dict,
    components: List[dict],
    root_purls: List[str],
    inventory: _Inventory,
    source_root: Optional[str],
) -> int:
    """The boundaries one kosi report names, into ``inventory``. Returns the
    count of sites no root could spell.

    A signal kosi gives no purl (a cinterop ``.def`` file, which is not
    module source) is a file of the analysed project, so it belongs to the
    project's own component. A BOM that names no project of its own (cdxgen
    writes one when Gradle could not resolve the build) leaves that to the
    modules kosi lists, or every boundary of the project would be dropped."""
    roots = [c for c in components if as_str(c.get("purl")) in root_purls]
    if not root_purls:
        modules = [as_dict(module) for module in as_list(report.get("modules"))]
        roots = [m for m in modules if as_str(m.get("purl")).startswith("pkg:")]
        roots.sort(key=lambda module: as_str(module.get("modulePath")) != ".")
        root_purls = [as_str(module.get("purl")) for module in roots]
    bom_index = kosi_adapter.build_bom_purl_index(components, roots)
    runtime = as_dict(report.get("runtime"))
    paths = SourcePaths(
        [runtime.get("workingDirectory"), as_dict(report.get("options")).get("dir"), source_root],
        anchor=source_root,
    )
    root_purl = next((purl for purl in root_purls if purl in bom_index.values()), None)
    left_out = 0
    for signal in as_list(report.get("securitySignals")):
        signal = as_dict(signal)
        code = as_str(signal.get("code"))
        if code not in BOUNDARY_KINDS["kosi"]:
            continue
        named = as_str(signal.get("purl"))
        purl = kosi_adapter.reconcile_purl(named, bom_index) if named else root_purl
        if not purl:
            continue
        entry = inventory.entry("kosi", purl)
        entry.from_report = True
        entry.add_kind(code)
        entry.signals += 1
        position = as_dict(signal.get("position"))
        filename = as_str(signal.get("filePath")) or as_str(position.get("filename"))
        site = _site(paths, filename, position.get("line"), signal.get("symbol"))
        if site is None:
            left_out += 1 if filename else 0
        else:
            entry.add_site(site)
    return left_out


# ---------------------------------------------------------------------------
# BOM properties


def _read_properties(components: List[dict], inventory: _Inventory) -> Dict[str, bool]:
    """The boundaries cdxgen's per-component properties name, into
    ``inventory``. Returns, per producer, whether the BOM carries any of its
    properties at all: a BOM with the producer's properties and no
    boundary among them was assessed and found none."""
    seen = {producer: False for producer in PRODUCERS}
    for component in components:
        purl = as_str(component.get("purl"))
        properties = _properties(component)
        for producer in PRODUCERS:
            prefix = f"cdx:{producer}:"
            if any(as_str(p.get("name")).startswith(prefix) for p in properties):
                seen[producer] = True
        if not purl:
            continue
        for producer in PRODUCERS:
            kinds = [
                kind
                for kind in _values(properties, _SIGNAL_PROPERTIES[producer])
                if kind in BOUNDARY_KINDS[producer]
            ]
            categories: List[str] = []
            cgo = False
            if producer == "golem":
                categories = _values(properties, _GOLEM_CGO_CATEGORIES)
                cgo = bool(_values(properties, _GOLEM_CGO_MODULE) or categories)
            if not (kinds or cgo):
                continue
            entry = inventory.entry(producer, purl)
            entry.from_properties = True
            for kind in kinds:
                entry.add_kind(kind)
            if cgo:
                entry.cgo = True
            for category in categories:
                if category in BOUNDARY_KINDS["golem"]:
                    entry.add_kind(category)
                elif category in CGO_BUILD_INPUT_CATEGORIES and category not in entry.build_inputs:
                    entry.build_inputs.append(category)
    return seen


# ---------------------------------------------------------------------------
# records


def _compiled_only_reason(mode: str, report_held: bool) -> str:
    if mode and mode != "enabled":
        return (
            f"golem loaded the packages with cgo {mode}, and the cgo-unpinned-reachable "
            "category needs the compiled view of cgo's checks that only a run with cgo "
            "enabled has, so it was not assessed"
        )
    if report_held:
        return (
            "the golem report names no cgo mode, and the cgo-unpinned-reachable category "
            "needs the compiled view of cgo's checks, so it was not assessed"
        )
    return (
        "the scan holds no golem report and the BOM names no cgo mode, and the "
        "cgo-unpinned-reachable category needs the compiled view of cgo's checks, so it "
        "was not assessed"
    )


def _record(
    producer: str,
    purl: str,
    entry: _Entry,
    *,
    source: str,
    version: str,
    report_held: bool,
    cgo_mode: str,
):
    kinds = list(entry.kinds)
    attributes: Dict[str, Any] = {
        "inventory": BOUNDARY_MARKER,
        "title": f"{producer} unsafe boundaries in {purl}",
        "kinds": kinds,
    }
    counts: Dict[str, int] = {}
    if entry.from_report:
        counts["signals"] = entry.signals
        if producer == "golem" and entry.cgo:
            counts["cgoCallSites"] = len(entry.call_sites)
            if entry.cgo_files:
                counts["cgoFiles"] = entry.cgo_files
    if counts:
        attributes["counts"] = counts
    if entry.build_inputs:
        attributes["cgoBuildInputs"] = list(entry.build_inputs)
    if producer == "golem" and entry.cgo and cgo_mode != "enabled":
        attributes["notAssessed"] = _compiled_only_reason(cgo_mode, report_held)
    sites = list(entry.sites)
    call_sites = list(entry.call_sites)
    omitted = max(0, len(sites) - MAX_SITES) + max(0, len(call_sites) - MAX_SITES)
    sites, call_sites = sites[:MAX_SITES], call_sites[:MAX_SITES]
    if call_sites:
        attributes["callSites"] = call_sites
        confidences = sorted({site["confidence"] for site in call_sites if site.get("confidence")})
        if confidences:
            attributes["confidence"] = ", ".join(confidences)
    if omitted:
        attributes["sitesOmitted"] = omitted
    locations = list(sites)
    for site in call_sites:
        location = EvidenceLocation(
            file=site["file"], line=site.get("line"), method=site.get("symbol")
        )
        if location not in locations:
            locations.append(location)
    caveats = []
    if not entry.from_report:
        caveats.append(
            EvidenceCaveat(
                kind="coverage-gap",
                detail=(
                    f"the BOM's {producer} properties name these boundaries, but the scan "
                    f"holds no {producer} report, so their sites were not read and the "
                    "finding carries no location"
                ),
            )
        )
    return build_record(
        source=source,
        producer=EvidenceProducer(
            name=producer, version=version or "unknown", report_schema_version="unknown"
        ),
        kind="annotation",
        discriminator=f"{BOUNDARY_MARKER}:{producer}:{purl}",
        purls=(purl,),
        locations=tuple(locations),
        attributes=attributes,
        caveats=tuple(caveats),
    )


def _report_version(report: dict) -> str:
    tool = as_dict(report.get("tool"))
    return as_str(tool.get("version"))


@guard_extract("unsafe-boundary inventory")
def extract(
    bom_documents: Iterable[Any],
    *,
    source: str,
    golem_reports: Iterable[Any] = (),
    rusi_reports: Iterable[Any] = (),
    kosi_reports: Iterable[Any] = (),
    source_root: Optional[str] = None,
) -> AdapterResult:
    """The unsafe-boundary inventory of the scan's BOM documents and raw
    reports.

    ``bom_documents`` are the parsed CycloneDX documents the scan read, and
    the ``*_reports`` the parsed raw reports of each producer this scan
    holds (one per project it analysed). Every component a boundary kind or
    golem's cgo evidence names gets one record per producer; a component
    with no boundary gets none. ``source`` is the scan-directory-relative
    path of the BOM the records name as their source, and ``source_root``
    the scanned tree, against which the report paths are spelled.

    A report this module cannot read is left out with a ``coverage-gap``
    caveat naming its producer, so one malformed report does not lose the
    others.
    """
    documents = [document for document in bom_documents if isinstance(document, dict)]
    components = _components(documents)
    root_purls = _root_purls(documents)
    inventory = _Inventory()
    caveats: List[EvidenceCaveat] = []
    held = {producer: False for producer in PRODUCERS}
    versions: Dict[str, str] = {}
    modes: List[str] = []
    left_out = 0
    for producer, reports in (
        ("golem", golem_reports),
        ("rusi", rusi_reports),
        ("kosi", kosi_reports),
    ):
        for report in reports or ():
            if not isinstance(report, dict):
                continue
            mode = ""
            try:
                if producer == "golem":
                    mode, skipped = _read_golem(
                        report, components, root_purls, inventory, source_root
                    )
                elif producer == "rusi":
                    skipped = _read_rusi(report, components, inventory, source_root)
                else:
                    skipped = _read_kosi(report, components, root_purls, inventory, source_root)
            except _GUARDED as exc:
                caveats.append(
                    EvidenceCaveat(
                        kind="coverage-gap",
                        detail=(
                            f"a {producer} report has a shape the inventory cannot read "
                            f"({type(exc).__name__}), so the boundaries it names were not "
                            "assessed"
                        ),
                    )
                )
                continue
            held[producer] = True
            versions.setdefault(producer, _report_version(report))
            if mode:
                modes.append(mode)
            left_out += skipped
    if left_out:
        caveats.append(
            EvidenceCaveat(
                kind="location-outside-root",
                detail=(
                    f"{left_out} boundary site(s) name a file outside every directory the "
                    "reports name, and carry no location"
                ),
            )
        )
    seen = _read_properties(components, inventory)
    for producer in PRODUCERS:
        if not versions.get(producer):
            versions[producer] = _run_property(documents, _TOOL_VERSION.format(producer))
    # The compiled view is there only when every golem run had cgo enabled.
    if modes:
        cgo_mode = (
            "enabled"
            if all(mode == "enabled" for mode in modes)
            else next(mode for mode in modes if mode != "enabled")
        )
    else:
        cgo_mode = _run_property(documents, _GOLEM_CGO_MODE)
    for producer in PRODUCERS:
        if held[producer] or seen[producer]:
            continue
        prefix = _ECOSYSTEMS[producer]
        if any(as_str(c.get("purl")).startswith(prefix) for c in components):
            caveats.append(
                EvidenceCaveat(
                    kind="coverage-gap",
                    detail=(
                        f"the BOM carries {_ECOSYSTEM_NAMES[producer]} components, but the "
                        f"scan holds no {producer} report and the BOM no cdx:{producer} "
                        "properties, so their unsafe boundaries were not assessed"
                    ),
                )
            )
    records = []
    for (producer, purl), entry in inventory.entries.items():
        if producer == "golem" and cgo_mode != "enabled" and COMPILED_ONLY_CATEGORY in entry.kinds:
            # A category the compiled view alone reports cannot come from a
            # run without it; the notAssessed reason stands in its place.
            entry.kinds.remove(COMPILED_ONLY_CATEGORY)
        if not entry.kinds and not entry.cgo:
            continue
        records.append(
            _record(
                producer,
                purl,
                entry,
                source=source,
                version=versions.get(producer, ""),
                report_held=held[producer],
                cgo_mode=cgo_mode,
            )
        )
    return AdapterResult(status=STATUS_COMPLETED, records=records, caveats=caveats)


__all__ = [
    "BOUNDARY_KINDS",
    "BOUNDARY_MARKER",
    "CGO_BUILD_INPUT_CATEGORIES",
    "COMPILED_ONLY_CATEGORY",
    "MAX_SITES",
    "PRODUCERS",
    "extract",
]
