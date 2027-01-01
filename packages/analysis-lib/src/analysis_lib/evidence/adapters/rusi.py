"""rusi (Rust Source Inspector) report -> evidence records.

This module is the only code that knows the rusi report format: a
snake_case JSON object carrying ``tool``/``runtime``, a ``call_graph`` and a
``data_flow``. The report is recognised by those keys and read whatever
``schema_version`` it names; the version, when stated, is recorded on the
producer.

Four kinds of evidence become records:

1. Dataflow slices (``data_flow.slices[]``) become ``reached-flow`` records
   whose ``path`` is the slice's witness nodes in rusi's order.
2. Call-graph edges whose target names an external crate with a purl become
   ``reached-flow`` records with the caller-to-callee two-node path. The
   target purl is what the record is about: rusi stamps the external
   function with the crate it belongs to, so an unresolved workspace-local
   call (no purl) is not dependency evidence. The place of a call that a
   workspace crate makes into another crate is the ``directUses`` attribute:
   the record's location is the target node's, which all calls of the
   function share.
3. ``api_endpoints[]`` become ``entry-point`` records whose subject is the
   framework crate that serves the route. The crate holding the handler is
   named in the ``handlerPurl`` attribute and gets a ``reached-flow`` record
   of its own, so it counts as reached but not as a service.
4. ``usages[]`` become ``callsite`` records, a kind the reached sets never
   count. The crate the usage sits in is the ``callerPurl`` attribute; the
   subject is the crate a macro comes from (``targetPurl``), or the called
   crate when the call graph names that exact qualified symbol. A derive or
   an attribute macro runs in the compiler and has no call edge, so its place
   is a ``directUses`` attribute of this record.

A rusi purl is matched to the BOM's versioned purls by crate name, exactly
apart from ``-`` and ``_``, and by version when rusi states one. rusi may
leave the version of an external crate out (``pkg:cargo/<name>``). When the
BOM lists several versions of such a crate, the record is about the ones
the calling package depends on in the BOM's dependency graph, and about
every version when the graph does not say. Rust standard-library pseudo-crates (``fs``, ``std``, ``core`` ...)
never correspond to real dependencies, and a call into one is not dependency
evidence. Every other report object that makes no record (a slice or edge
that names only crates the BOM does not carry, an entry that is not a JSON
object) is counted in one ``record-skipped`` caveat per reason.

A slice, edge or usage with ``"cfgDisabled": true`` sits in a file the build
configuration leaves out: a test module, a feature that is off or another
operating system. It becomes a ``callsite`` record with the attribute
``cfgDisabled``, which counts neither as reached nor as presence. An absent
field means that the code is in the build.

File paths are relative to the analysed directory rusi names
(``options.directory``) or the caller's source root; a file in the manifest
directory of a crate outside the workspace is spelled
``<crate>-<version>/<file>``, a file in the Cargo registry by its registry
path, and any other absolute path is left out with a
``location-outside-root`` caveat. Record ids leave out rusi's own object ids
and spell the roots the same way wherever the report was produced.

rusi's ``diagnostics`` (top level, and per section) travel with the
records: a diagnostic in which rusi says that the analysis ran out of time
or cut call candidates (not one that only names a function such as
``connect_timeout``) is a ``timeout``/``budget`` caveat on the producer result
and on every record, since either can hide evidence anywhere; a resolution
diagnostic (an unresolved or external call target) is an
``unresolved-call-sites`` caveat on the producer result and on the records
whose slice names, callee or usage name are exactly that target.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import unquote

from analysis_lib.evidence import (
    EvidenceCaveat,
    EvidenceLocation,
    EvidencePathNode,
    EvidenceProducer,
)
from analysis_lib.evidence.adapters import (
    AdapterResult,
    STATUS_COMPLETED,
    SkipTally,
    SourcePaths,
    as_dict,
    as_hashable_str,
    as_line,
    as_list,
    as_str,
    build_record,
    guard_extract,
    neutral_discriminator,
    not_assessed,
)

#: rusi reports are detected by SHAPE, not the opaque ``schema_version`` URL
#: prefix: a JSON object carrying its producer identity (``tool``/``runtime``)
#: alongside at least one analysis section this module consumes
#: (``call_graph``/``data_flow``). Detection by shape cleanly separates a
#: genuine rusi report from an atom semantics slice that happens to share
#: the ``<type>-semantics.slices.json`` path.
PRODUCER_NAME = "rusi"
RUSI_PRODUCER_KEYS = ("tool", "runtime")
RUSI_SECTION_KEYS = ("call_graph", "data_flow")

# Rust stdlib + rustc-internal pseudo-crates that rusi emits as unversioned
# ``pkg:cargo/<name>`` (e.g. ``pkg:cargo/fs`` for ``fs::read_to_string``).
# These never correspond to real Cargo dependencies, so they are dropped
# unconditionally. Kept conservative: only names that are DEFINITELY
# stdlib/rustc-internal, never a real crate a security analyst would care
# about. ``libc``/``hashbrown``/``cfg_if`` are deliberately excluded; they
# are real crates people depend on.
RUST_STDLIB_PSEUDO_CRATES = frozenset(
    {
        "std",
        "core",
        "alloc",
        "fs",
        "proc_macro",
        "test",
        "panic_unwind",
        "panic_abort",
        "unwind",
        "profiler_builtins",
        "rustc_std_workspace_core",
        "rustc_std_workspace_alloc",
        "rustc_std_workspace_std",
        "rustc_demangle",
        "addr2line",
        "gimli",
        "object",
        "miniz_oxide",
    }
)

# rusi dataflow source/sink categories -> dep-scan SERVICE_TAGS vocabulary
# (config.py). Conservative mapping: only categories whose intent clearly
# maps to an existing service tag.
RUSI_CATEGORY_TO_SERVICE_TAG = {
    # sinks
    "sql-query": "sql",
    "network-request": "http",
    "network-connect": "http",
    "html-response": "web",
    # sources
    "http-request": "http",
}

# Service tag for HTTP api_endpoint records; ``api`` is a SERVICE_TAG so
# SemanticReachability attributes the framework crate to reached_services.
RUSI_ENDPOINT_SERVICE_TAG = "api"


def is_rusi_report(report) -> bool:
    """True when ``report`` has the structural shape of a rusi report."""
    if not isinstance(report, dict):
        return False
    has_producer = any(isinstance(report.get(k), dict) for k in RUSI_PRODUCER_KEYS)
    has_section = any(isinstance(report.get(k), dict) for k in RUSI_SECTION_KEYS)
    return has_producer and has_section


# ---------------------------------------------------------------------------
# Purl parsing + reconciliation
# ---------------------------------------------------------------------------


def _parse_versioned_purl(purl: Optional[str]) -> Tuple[str, str, str]:
    """Split ``pkg:<type>/<name>[@<version>][?qualifiers]`` into (name,
    version, type).

    Returns empty strings for what a malformed or non-purl input does not
    state. The name and version are URL-decoded and the qualifiers and
    subpath are left out; only the final path segment is kept, which mirrors
    the BOM component name for type=cargo.
    """
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return "", "", ""
    body = purl[len("pkg:") :]
    ptype, _, rest = body.partition("/")
    rest = rest.split("#", 1)[0].split("?", 1)[0]
    name, _, version = rest.rsplit("/", 1)[-1].partition("@")
    return unquote(name), unquote(version), ptype


def _parse_purl(purl: Optional[str]) -> Tuple[str, str]:
    """The (name, type) of a purl, see :func:`_parse_versioned_purl`."""
    name, _, ptype = _parse_versioned_purl(purl)
    return name, ptype


def _crate_key(name: str) -> str:
    """The form crate names are matched in. A Cargo manifest may write ``-``
    where a Rust path has ``_`` (``vulnerable-web-app`` and
    ``vulnerable_web_app``). The case is kept, because a Rust path is
    case-sensitive: ``Time`` is a type and never the crate ``time``."""
    return (name or "").replace("_", "-")


class BomCrates:
    """The crates of a BOM with every version it lists, and which of them
    each crate depends on."""

    def __init__(self) -> None:
        #: Crate key to the purls the BOM lists for it, in BOM order.
        self.purls: Dict[str, List[str]] = {}
        self._folded: Dict[str, List[str]] = {}
        #: Purl to the purls it depends on.
        self._depends: Dict[str, Set[str]] = {}

    def add(self, name: str, purl: str) -> None:
        """List ``purl`` as a version of the crate ``name``."""
        key = _crate_key(name)
        known = self.purls.setdefault(key, [])
        if not known:
            self._folded.setdefault(key.lower(), []).append(key)
        if purl not in known:
            known.append(purl)

    def add_dependencies(self, dependencies: Any, purl_of_ref: Dict[str, str]) -> None:
        """Read the BOM's ``dependencies``, whose refs ``purl_of_ref`` maps
        to purls."""
        for entry in as_list(dependencies):
            entry = as_dict(entry)
            purl = purl_of_ref.get(as_str(entry.get("ref")))
            if not purl:
                continue
            targets = (purl_of_ref.get(as_str(ref)) for ref in as_list(entry.get("dependsOn")))
            self._depends.setdefault(purl, set()).update(t for t in targets if t)

    def named(self, name: str) -> List[str]:
        """The purls of the crate a Rust path or manifest calls ``name``.

        A crate published with capital letters (``Inflector``) is usually
        imported in lower case, so a lower case name without an exact match
        finds it. A name with a capital is matched exactly only."""
        key = _crate_key(name)
        if key in self.purls:
            return self.purls[key]
        if key != key.lower():
            return []
        return [purl for match in self._folded.get(key, []) for purl in self.purls[match]]

    def resolve(self, rusi_purl: Any, callers: Iterable[str] = ()) -> Tuple[str, ...]:
        """The BOM purls a rusi purl stands for, none when the BOM does not
        carry the crate or the name is a standard-library pseudo-crate.

        The version rusi states decides when the BOM lists it. Otherwise it
        is the versions the crates in ``callers`` (BOM purls) depend on, and
        when the graph names none, every version the BOM lists, so that a
        reached version is never lost."""
        name, version, ptype = _parse_versioned_purl(rusi_purl)
        if ptype != "cargo" or not name or _is_stdlib_name(name):
            return ()
        purls = self.named(name)
        if version:
            stated = [p for p in purls if _parse_versioned_purl(p)[1] == version]
            if stated:
                return tuple(stated)
        if len(purls) > 1:
            depended: Set[str] = set()
            for caller in callers:
                depended |= self._depends.get(caller, set())
            used = [purl for purl in purls if purl in depended]
            if used:
                return tuple(used)
        return tuple(purls)


def _is_stdlib_name(name: str) -> bool:
    return _crate_key(name) in RUST_STDLIB_PSEUDO_CRATES


def build_bom_purl_index(
    bom_components: Optional[Iterable[dict]],
    extra_components: Optional[Iterable[dict]] = None,
    dependencies: Any = None,
) -> BomCrates:
    """The crates of a BOM, for :meth:`BomCrates.resolve`.

    Lists every component whose purl parses as type ``cargo``. When a
    component's purl is missing or odd, its declared ``name`` is listed
    when the component still looks like a cargo component (through the
    purl-prefixed ``bom-ref``). ``extra_components`` accepts the
    metadata.component root, so the workspace purl is always included.
    ``dependencies`` is the BOM's own dependency graph.
    """
    crates = BomCrates()
    purl_of_ref: Dict[str, str] = {}
    for c in list(bom_components or []) + list(extra_components or []):
        if not isinstance(c, dict):
            continue
        purl = as_str(c.get("purl"))
        name, ptype = _parse_purl(purl)
        if ptype != "cargo" or not name:
            name = as_str(c.get("name")) if _looks_like_cargo_component(c) else ""
        if not name or not purl:
            continue
        crates.add(name, purl)
        for ref in (purl, as_str(c.get("bom-ref"))):
            if ref:
                purl_of_ref.setdefault(ref, purl)
    crates.add_dependencies(dependencies, purl_of_ref)
    return crates


def _looks_like_cargo_component(c: dict) -> bool:
    """True when a component looks like cargo even with a missing or odd
    purl: a ``pkg:cargo/`` purl, or a ``bom-ref`` echoing the scheme."""
    purl = c.get("purl", "")
    if isinstance(purl, str) and purl.startswith("pkg:cargo/"):
        return True
    bom_ref = c.get("bom-ref", "") or ""
    return "pkg:cargo/" in str(bom_ref)


# ---------------------------------------------------------------------------
# Record construction
# ---------------------------------------------------------------------------


def _pos_line(pos: Any) -> Optional[int]:
    return as_line(as_dict(pos).get("line"))


class _Locations:
    """Builds a record's locations and witness nodes through the report's
    :class:`SourcePaths`, counting the files left out so the record can say
    so."""

    def __init__(self, paths: SourcePaths) -> None:
        self.paths = paths
        self.left_out: set = set()

    def file(self, value: Any) -> Optional[str]:
        if not isinstance(value, str) or not value:
            return None
        relative = self.paths.relative(value)
        if relative is None:
            self.left_out.add(value)
        return relative

    def location(self, pos: Any, method: Optional[str]) -> Optional[EvidenceLocation]:
        file = self.file(as_dict(pos).get("filename"))
        if not file:
            return None
        return EvidenceLocation(file=file, line=_pos_line(pos), method=method or None)

    def caveats(self, base: List[EvidenceCaveat]) -> List[EvidenceCaveat]:
        if not self.left_out:
            return list(base)
        return list(base) + [self.paths.outside_root_caveat(len(self.left_out))]


def _service_purls(pairs: List[Tuple[Optional[str], str]], flow_purls: Set[str]) -> List[str]:
    """Purls a record's category pairs mark as services.

    Each pair is a (purl, category) the producer stated on one object, the
    form the engine's positional tag walk attributes: the purl the category
    sits on carries the service when the category maps to one, and a
    category-mapped object that names no purl at all hands the service to
    the record's whole purl set, never to a neighbouring package.
    """
    out: Set[str] = set()
    for purl, category in pairs:
        if not RUSI_CATEGORY_TO_SERVICE_TAG.get(category):
            continue
        if purl:
            out.add(purl)
        else:
            return sorted(flow_purls)
    return sorted(out)


def _parse_report(report) -> Tuple[Optional[Any], Optional[str]]:
    """The report as a parsed value, accepting JSON text as well as a
    parsed object."""
    if isinstance(report, (str, bytes)):
        try:
            return json.loads(report), None
        except ValueError as e:
            return None, f"the report is not valid JSON: {e}"
    return report, None


#: The names of program elements, files and patterns in a diagnostic's
#: message: quoted text, paths and macro names. They say what the diagnostic
#: is about and not what limited the analysis.
_PROGRAM_NAMES = re.compile(r"`[^`]*`|(?<!\w)'[^']*'(?!\w)|\"[^\"]*\"|\S*(?:::|[/\\])\S*|\w+!")

#: What the message of a diagnostic about one unresolved call ends with: this
#: and the call target.
_CALL_TARGET = "call target "


def _limit_kind(kind: str, message: str) -> Optional[str]:
    """``timeout`` or ``budget`` when a diagnostic says that a limit of rusi
    itself cut the analysis short, else ``None``."""
    text = f"{kind} {_PROGRAM_NAMES.sub(' ', message)}".lower()
    if "timeout" in text:
        return "timeout"
    if any(word in text for word in ("truncat", "budget", "capped", "exceeded")):
        return "budget"
    return None


def cfg_disabled(entry: dict) -> bool:
    """Whether rusi says that the build configuration leaves the file of this
    report object out."""
    return entry.get("cfgDisabled") is True


def matched_by_name(edge: dict) -> bool:
    """Whether nothing but the name of the function connects the call with the
    target of this edge. The call may as well go to another function of that
    name, so the edge shows no reach."""
    return edge.get("matchedByName") is True


def without_disabled(report: dict) -> dict:
    """The report without the call edges and data flows of code that is not in
    the build, for a reader that follows them. The same object when there are
    none."""
    out = dict(report)
    for section, key in (("call_graph", "edges"), ("data_flow", "slices")):
        entries = as_list(as_dict(report.get(section)).get(key))
        kept = [e for e in entries if not (isinstance(e, dict) and cfg_disabled(e))]
        if len(kept) != len(entries):
            out[section] = {**report[section], key: kept}
    return report if out == report else out


def _marker_caveats(report: dict) -> Tuple[List[EvidenceCaveat], Set[str]]:
    """The caveats rusi's diagnostics carry, in the order the report lists
    them, plus the call targets the resolution diagnostics name.

    A resolution diagnostic that names one unresolved call target is
    collected with that target, whatever the target is called, so the caveat
    can land on the records about exactly that target. Of the others, one
    that states a timeout or a cut/budget limit of rusi hides evidence
    anywhere in the report, so it becomes a producer-level
    ``timeout``/``budget`` caveat. Dependencies whose sources rusi did not
    find become a ``coverage-gap`` caveat, because calls into them may name no
    crate. rusi reports its cut of the call
    candidates under the resolution kind too, without a target.
    """
    caveats: List[EvidenceCaveat] = []
    targets: Set[str] = set()
    sections = [report.get("diagnostics")]
    for key in ("call_graph", "data_flow"):
        sections.append(as_dict(report.get(key)).get("diagnostics"))
    for group in sections:
        for diag in as_list(group):
            if not isinstance(diag, dict):
                continue
            kind = as_str(diag.get("kind"))
            message = as_str(diag.get("message"))
            if kind in ("resolution", "") and _CALL_TARGET in message:
                if target := message.rsplit(_CALL_TARGET, 1)[-1].strip():
                    targets.add(target)
                continue
            if kind == "missing-source":
                caveats.append(
                    EvidenceCaveat(
                        kind="coverage-gap",
                        detail=f"rusi diagnostic: {message}"
                        if message
                        else "rusi did not find the sources of some dependencies",
                    )
                )
                continue
            limit = _limit_kind(kind, message)
            if limit:
                stated = "a timeout" if limit == "timeout" else "a budget limit"
                caveats.append(
                    EvidenceCaveat(
                        kind=limit,
                        detail=f"rusi diagnostic: {message}"
                        if message
                        else f"rusi reported {stated}",
                    )
                )
    if targets:
        caveats.append(
            EvidenceCaveat(
                kind="unresolved-call-sites",
                detail="rusi could not resolve calls to " + ", ".join(sorted(targets)),
            )
        )
    return caveats, targets


def _unresolved_caveat(targets: Set[str], names: Iterable[Any]) -> Optional[EvidenceCaveat]:
    """The unresolved-call-sites caveat for a record about ``names``, when
    one of them is exactly a call target rusi could not resolve."""
    hits = sorted({name for name in names if isinstance(name, str) and name in targets})
    if not hits:
        return None
    return EvidenceCaveat(
        kind="unresolved-call-sites",
        detail="rusi could not resolve calls to " + ", ".join(hits),
    )


def _dedupe_caveats(caveats: List[EvidenceCaveat]) -> List[EvidenceCaveat]:
    out: List[EvidenceCaveat] = []
    seen: Set[Tuple[str, str]] = set()
    for caveat in caveats:
        key = (caveat.kind, caveat.detail)
        if key in seen:
            continue
        seen.add(key)
        out.append(caveat)
    return out


def _source_paths(
    report: dict, source_root: Optional[str], scan_root: Optional[str] = None
) -> SourcePaths:
    """The path mapping of one rusi report: the analysed directory rusi
    names (``options.directory``, else ``runtime.working_directory``) and the
    caller's source root as roots, and the manifest directory of every
    package outside the workspace as a ``<crate>-<version>`` prefix."""
    options = as_dict(report.get("options"))
    runtime = as_dict(report.get("runtime"))
    roots = [options.get("directory"), runtime.get("working_directory"), source_root]
    prefixes = []
    for package in as_list(report.get("packages")):
        package = as_dict(package)
        module = as_dict(package.get("module"))
        manifest = as_str(package.get("manifest_path")) or as_str(module.get("manifest_path"))
        if not manifest:
            continue
        directory = manifest.replace("\\", "/").rsplit("/", 1)[0]
        if module.get("workspace_member"):
            roots.append(directory)
            continue
        name = as_str(package.get("name")) or as_str(module.get("name"))
        version = as_str(module.get("version"))
        if name:
            prefixes.append((directory, f"{name}-{version}" if version else name))
    return SourcePaths(roots, prefixes, scan_root=scan_root, anchor=source_root)


#: The report sections the adapter reads, with the JSON type each must have
#: when present. A section of another type is a malformed report.
_SECTION_TYPES = (
    (("options",), dict),
    (("runtime",), dict),
    (("tool",), dict),
    (("packages",), list),
    (("usages",), list),
    (("api_endpoints",), list),
    (("diagnostics",), list),
    (("call_graph",), dict),
    (("call_graph", "nodes"), list),
    (("call_graph", "edges"), list),
    (("call_graph", "diagnostics"), list),
    (("data_flow",), dict),
    (("data_flow", "nodes"), list),
    (("data_flow", "slices"), list),
    (("data_flow", "diagnostics"), list),
)


def _section_problem(report: dict) -> Optional[str]:
    """The first consumed section of the wrong JSON type, named, or ``None``.

    A ``null`` section reads as absent. Any other value of the wrong type
    means the report is not the shape rusi writes.
    """
    for keys, expected in _SECTION_TYPES:
        value: Any = report
        for key in keys:
            if not isinstance(value, dict):
                value = None
                break
            value = value.get(key)
        if value is not None and not isinstance(value, expected):
            label = ".".join(keys)
            want = "an object" if expected is dict else "an array"
            return f"{label} is a {type(value).__name__}, expected {want}"
    return None


def _is_stdlib_purl(purl: Any) -> bool:
    name, ptype = _parse_purl(purl)
    return ptype == "cargo" and _is_stdlib_name(name)


@guard_extract(PRODUCER_NAME)
def extract(
    report,
    *,
    source: str,
    producer_version: str = "",
    bom_components: Optional[Iterable[dict]] = None,
    extra_components: Optional[Iterable[dict]] = None,
    source_root: Optional[str] = None,
    scan_root: Optional[str] = None,
    evinse_index=None,
    bom_dependencies: Any = None,
) -> AdapterResult:
    """One rusi report as evidence records.

    ``report`` is the parsed rusi report or its JSON text. ``source`` is the
    scan-directory-relative file the report was read from.
    ``producer_version`` is the rusi tool version when the caller knows it;
    the report's own ``tool.version`` is used otherwise. ``bom_components``
    and ``extra_components`` (the metadata.component root) feed the purl
    reconciliation index, and ``bom_dependencies``, the BOM's dependency
    graph, tells which version of a crate the calling package uses.
    ``source_root`` is the scanned source directory
    as the caller knows it; record paths are relative to it or to the
    directory rusi names in the report, whichever holds the file. The
    result is the records, or not-assessed with the reason: a report that
    is not valid JSON, does not have the rusi shape, or has a section of an
    unexpected type is never read as a smaller report. The schema version
    the report names is recorded on the producer and never checked.
    """
    report, parse_error = _parse_report(report)
    if parse_error or not isinstance(report, dict):
        reason = parse_error or (
            f"the report is a {type(report).__name__}, not the rusi report object"
        )
        return not_assessed(reason)
    if not is_rusi_report(report):
        return not_assessed(
            "the report does not have the rusi shape (tool/runtime identity "
            "plus a call_graph or data_flow section); it was not assessed"
        )
    problem = _section_problem(report)
    if problem:
        return not_assessed(f"the rusi report is malformed and was not assessed: {problem}")

    seen_version = as_str(report.get("schema_version")).strip()
    report_caveats: List[EvidenceCaveat] = []

    tool = as_dict(report.get("tool"))
    version = producer_version or as_str(tool.get("version")) or "unknown"
    report_schema_version = seen_version or "unknown"
    producer = EvidenceProducer(
        name=PRODUCER_NAME, version=version, report_schema_version=report_schema_version
    )

    marker_caveats, unresolved_targets = _marker_caveats(report)
    # A marker about time or budget can hide evidence anywhere in the
    # report, so it lands on every record; the unresolved-call-site names
    # stay producer-level and land on the records about those exact targets.
    base_caveats = report_caveats + [c for c in marker_caveats if c.kind in ("timeout", "budget")]

    options = as_dict(report.get("options"))
    backend = as_str(options.get("backend")) or None
    paths = _source_paths(report, source_root, scan_root)

    crates = build_bom_purl_index(
        bom_components, extra_components=extra_components, dependencies=bom_dependencies
    )
    # The analysed packages: the crates whose code calls the others.
    workspace = {
        purl
        for package in as_list(report.get("packages"))
        if as_dict(as_dict(package).get("module")).get("workspace_member")
        for purl in crates.resolve(as_dict(package).get("purl"))
    }

    cg = as_dict(report.get("call_graph"))
    cg_nodes = {
        n["id"]: n
        for n in as_list(cg.get("nodes"))
        if isinstance(n, dict) and as_hashable_str(n.get("id"))
    }
    df = as_dict(report.get("data_flow"))
    df_nodes = {
        n["id"]: n
        for n in as_list(df.get("nodes"))
        if isinstance(n, dict) and as_hashable_str(n.get("id"))
    }

    def node(nodes: Dict[str, dict], node_id: Any) -> dict:
        key = as_hashable_str(node_id)
        return nodes.get(key, {}) if key else {}

    # symbol -> calling crates -> reconciled purls, from call-graph edges to
    # external crates. The callers are kept because two of them may use two
    # versions of one crate.
    # Matching is by QUALIFIED NAME only (``sqlx::query``), never the bare
    # short name (``query``): two crates can expose a same-named fn, so a
    # short-name key would mis-attribute one crate's call to the other.
    symbols: Dict[str, Dict[Tuple[str, ...], Tuple[str, ...]]] = {}

    def called(edge: dict) -> Tuple[str, ...]:
        """The BOM purls of the crate a call-graph edge calls. The target
        node is shared by all calls of a function, so a version the edge
        itself states is the closer one."""
        callers = crates.resolve(node(cg_nodes, edge.get("source_id")).get("purl"))
        named = as_str(node(cg_nodes, edge.get("target_id")).get("purl"))
        own = as_str(edge.get("targetPurl"))
        if named and _parse_versioned_purl(own)[1]:
            named = own
        return crates.resolve(named, callers)

    def purls_of_symbol(symbol: str, callers: Iterable[str]) -> Set[str]:
        """The crates that ``symbol`` belongs to in the code of ``callers``,
        or in any code when the call graph has no call of it from them."""
        by_caller = symbols.get(symbol, {})
        wanted = set(callers)
        own = [purls for caller, purls in by_caller.items() if wanted & set(caller)]
        return {purl for purls in own or by_caller.values() for purl in purls}

    for e in as_list(cg.get("edges")):
        if not isinstance(e, dict):
            continue
        tgt = node(cg_nodes, e.get("target_id"))
        qualified = as_str(tgt.get("qualified_name"))
        purls = called(e)
        if purls and qualified:
            caller = crates.resolve(node(cg_nodes, e.get("source_id")).get("purl"))
            by_caller = symbols.setdefault(qualified, {})
            by_caller[caller] = tuple(dict.fromkeys((*by_caller.get(caller, ()), *purls)))

    skipped = SkipTally()
    records = []

    # --- dataflow slice records -------------------------------------------
    for sl in as_list(df.get("slices")):
        if not isinstance(sl, dict):
            skipped.add("data_flow.slices entries are not JSON objects and became no record")
            continue
        flow_purls: Set[str] = set()
        service_pairs: List[Tuple[Optional[str], str]] = []
        path_nodes: List[EvidencePathNode] = []
        locations: List[EvidenceLocation] = []
        where = _Locations(paths)
        rule_name = as_str(sl.get("rule_name"))
        sink_category = as_str(sl.get("sink_category"))
        names: List[Any] = [sl.get("source_name"), sl.get("sink_name")]

        slice_nodes = [node(df_nodes, nid) for nid in as_list(sl.get("node_ids"))]
        stated = [*as_list(sl.get("purls")), sl.get("sourcePurl"), sl.get("targetPurl")]
        # The analysed crates the flow passes through, whose dependencies say
        # which version of another crate it enters.
        callers = {
            purl
            for named in (*stated, *(n.get("purl") for n in slice_nodes))
            for purl in crates.resolve(named)
            if purl in workspace
        }
        for named in stated:
            flow_purls.update(crates.resolve(named, callers))
        for key in ("source_name", "sink_name"):
            flow_purls |= purls_of_symbol(as_str(sl.get(key)), callers)

        for n in slice_nodes:
            node_purls = crates.resolve(n.get("purl"), callers)
            nm = as_str(n.get("name"))
            names.append(nm)
            symbol_purls = purls_of_symbol(nm, set(node_purls) & workspace or callers)
            flow_purls |= symbol_purls
            flow_purls.update(node_purls)
            node_category = as_str(n.get("category")) or (sink_category if symbol_purls else "")
            for tag_purl in sorted(symbol_purls) or node_purls:
                service_pairs.append((tag_purl, node_category))
            pos = as_dict(n.get("position"))
            function = as_str(n.get("function"))
            path_nodes.append(
                EvidencePathNode(
                    file=where.file(pos.get("filename")),
                    line=_pos_line(pos),
                    method=function or as_str(sl.get("sink_function")) or None,
                    symbol=nm or None,
                )
            )
            location = where.location(pos, function)
            if location:
                locations.append(location)
        if not flow_purls:
            skipped.add(
                "data_flow.slices entries name no crate this BOM carries and became no record"
            )
            continue
        represented = {purl for purl, _ in service_pairs}
        for m in sorted(flow_purls - represented):
            service_pairs.append((m, sink_category))
        disabled = cfg_disabled(sl)
        attributes = {
            "ruleId": rule_name,
            "servicePurls": [] if disabled else _service_purls(service_pairs, flow_purls),
        }
        if disabled:
            attributes["cfgDisabled"] = True
        if backend:
            attributes["backend"] = backend
        caveats = where.caveats(base_caveats)
        unresolved = _unresolved_caveat(unresolved_targets, names)
        if unresolved:
            caveats.append(unresolved)
        records.append(
            build_record(
                source=source,
                producer=producer,
                kind="callsite" if disabled else "reached-flow",
                discriminator=neutral_discriminator(sl, paths, [p.to_dict() for p in path_nodes]),
                purls=tuple(sorted(flow_purls)),
                locations=tuple(locations),
                path=() if disabled else tuple(path_nodes),
                attributes=attributes,
                caveats=tuple(caveats),
            )
        )

    # --- call-graph external-crate records ---------------------------------
    for e in as_list(cg.get("edges")):
        if not isinstance(e, dict):
            skipped.add("call_graph.edges entries are not JSON objects and became no record")
            continue
        tgt = node(cg_nodes, e.get("target_id"))
        rpurl = as_str(tgt.get("purl"))
        # A call whose target names no crate (a workspace-local or an
        # unresolved call) or names a standard-library pseudo-crate is not
        # dependency evidence and is not a record the report fails to give.
        if not rpurl or _is_stdlib_purl(rpurl):
            continue
        edge_purls = called(e)
        if not edge_purls:
            skipped.add(
                "call_graph.edges entries call a crate this BOM does not carry and became no record"
            )
            continue
        qualified = as_str(tgt.get("qualified_name"))
        callee = qualified or as_str(tgt.get("name"))
        source_node = node(cg_nodes, e.get("source_id"))
        caller = as_str(source_node.get("qualified_name")) or as_str(source_node.get("name"))
        pos = as_dict(tgt.get("position"))
        where = _Locations(paths)
        file = where.file(as_str(pos.get("filename")) or as_str(source_node.get("file_path")))
        line = _pos_line(pos)
        if line is None:
            line = as_line(e.get("line"))
        caveats = where.caveats(base_caveats)
        unresolved = _unresolved_caveat(unresolved_targets, [callee, tgt.get("name")])
        if unresolved:
            caveats.append(unresolved)
        location = EvidenceLocation(file=file, line=line, method=callee or None) if file else None
        path = (
            EvidencePathNode(method=caller or None, symbol=caller or None),
            EvidencePathNode(file=file, line=line, method=callee or None, symbol=callee or None),
        )
        disabled = cfg_disabled(e)
        by_name = matched_by_name(e)
        reached = not disabled and not by_name
        attributes = {"servicePurls": []}
        if disabled:
            attributes["cfgDisabled"] = True
        if by_name:
            attributes["matchedByName"] = True
        callers = set(crates.resolve(source_node.get("purl")))
        used_in = paths.relative(source_node.get("file_path"))
        if reached and used_in and callers & workspace and not callers & set(edge_purls):
            attributes["directUses"] = [{"file": used_in, "line": as_line(e.get("line"))}]
        records.append(
            build_record(
                source=source,
                producer=producer,
                kind="reached-flow" if reached else "callsite",
                discriminator=neutral_discriminator(e, paths, [p.to_dict() for p in path]),
                purls=tuple(sorted(edge_purls)),
                locations=tuple(loc for loc in (location,) if loc),
                path=path if reached else (),
                attributes=attributes,
                caveats=tuple(caveats),
            )
        )

    # --- api endpoint records ----------------------------------------------
    for ep in as_list(report.get("api_endpoints")):
        if not isinstance(ep, dict):
            skipped.add("api_endpoints entries are not JSON objects and became no record")
            continue
        handlers = tuple(crates.named(as_str(ep.get("package_path"))))
        frameworks = tuple(sorted(crates.resolve(ep.get("purl"), handlers)))
        handlers = tuple(sorted(purl for purl in handlers if purl not in frameworks))
        if not frameworks and not handlers:
            skipped.add("api_endpoints entries resolve to no BOM crate purl and became no record")
            continue
        path_ = as_str(ep.get("path"))
        handler = as_str(ep.get("handler"))
        where = _Locations(paths)
        location = where.location(ep.get("position"), handler or path_)
        caveats = tuple(where.caveats(base_caveats))
        ep_locations = tuple(loc for loc in (location,) if loc)
        # The entry point is the framework crate's: it is the service the
        # endpoint exposes. The crate that holds the handler is reached
        # through the endpoint but is not a service, so it is named in the
        # entry point's attributes and gets a reached-flow record of its own.
        attributes: Dict[str, Any] = {"servicePurls": list(frameworks)}
        for key, field in (("method", "method"), ("route", "path"), ("handler", "handler")):
            value = as_str(ep.get(field))
            if value:
                attributes[key] = value
        if handlers:
            attributes["handlerPurl"] = handlers[0]
        # rusi states the authentication it recognised per endpoint, as
        # golem does; keeping the word lets the exposure grading tell an
        # authenticated route from one rusi could not classify.
        authentication = as_str(ep.get("authentication")) or as_str(ep.get("Authentication"))
        if authentication:
            attributes["authentication"] = authentication
        records.append(
            build_record(
                source=source,
                producer=producer,
                kind="entry-point",
                discriminator=neutral_discriminator(ep, paths),
                purls=frameworks,
                locations=ep_locations,
                attributes=attributes,
                caveats=caveats,
            )
        )
        if handlers:
            records.append(
                build_record(
                    source=source,
                    producer=producer,
                    kind="reached-flow",
                    discriminator=neutral_discriminator(ep, paths, "handler"),
                    purls=handlers,
                    locations=ep_locations,
                    attributes={"servicePurls": [], "handlerOf": path_ or handler},
                    caveats=caveats,
                )
            )

    # --- usage records -------------------------------------------------------
    # A usage is a call or reference rusi saw in the workspace. It is kept as
    # a callsite record, a kind the reached sets never count: the crate the
    # usage sits in is the caller, named in the attributes, and the subject
    # is the crate of the macro, or the called crate when the call graph
    # names that exact qualified symbol.
    for usage in as_list(report.get("usages")):
        if not isinstance(usage, dict):
            skipped.add("usages entries are not JSON objects and became no record")
            continue
        name = as_str(usage.get("name"))
        where = _Locations(paths)
        location = where.location(usage.get("position"), name)
        caller_purls = crates.resolve(usage.get("purl"))
        macro_purls = set(crates.resolve(usage.get("targetPurl"), caller_purls))
        callee_purls = macro_purls or purls_of_symbol(name, caller_purls)
        attributes: Dict[str, Any] = {}
        for key, field in (
            ("usageKind", "kind"),
            ("name", "name"),
            ("packagePath", "package_path"),
        ):
            value = as_str(usage.get(field))
            if value:
                attributes[key] = value
        if caller_purls:
            attributes["callerPurl"] = caller_purls[0]
        callers = set(caller_purls)
        if cfg_disabled(usage):
            attributes["cfgDisabled"] = True
        elif macro_purls and location and callers & workspace and not callers & macro_purls:
            attributes["directUses"] = [{"file": location.file, "line": location.line}]
        caveats = where.caveats(base_caveats)
        unresolved = _unresolved_caveat(unresolved_targets, [name])
        if unresolved:
            caveats.append(unresolved)
        records.append(
            build_record(
                source=source,
                producer=producer,
                kind="callsite",
                discriminator=neutral_discriminator(usage, paths),
                purls=tuple(sorted(callee_purls)),
                locations=tuple(loc for loc in (location,) if loc),
                attributes=attributes or None,
                caveats=tuple(caveats),
            )
        )

    # A record the report names no purl for takes the purls the BOM's evinse
    # evidence names at its location; a purl the report states is the
    # producer's own and stays. A record neither names is counted in a
    # caveat, never joined by name matching.
    if evinse_index is not None:
        from analysis_lib.evidence.adapters.evinse import join_purls_for

        records, unmatched = join_purls_for(
            records, evinse_index, kinds={"reached-flow", "entry-point", "callsite"}
        )
        if unmatched:
            skipped.add(
                "records name no purl of their own and the BOM's evinse evidence names "
                f"none at their location either ({unmatched} stayed unattributed)",
                unmatched,
            )

    outside = paths.producer_caveat()
    caveats = _dedupe_caveats(
        marker_caveats + report_caveats + skipped.caveats() + ([outside] if outside else [])
    )
    return AdapterResult(status=STATUS_COMPLETED, records=records, caveats=caveats)


__all__ = [
    "PRODUCER_NAME",
    "BomCrates",
    "build_bom_purl_index",
    "cfg_disabled",
    "extract",
    "is_rusi_report",
    "without_disabled",
]
