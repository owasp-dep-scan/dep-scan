"""kosi (Kotlin Source Inspector) report -> evidence records.

This module is the only code that knows the kosi report format: a JSON
object carrying a ``tool`` block that names kosi and lowerCamelCase
sections. The report is recognised by those keys (see
:func:`is_kosi_report`) and read whatever ``schemaVersion`` it names; the
version, when stated, is recorded on the producer.

Four kinds of evidence become records:

1. Dataflow slices (``dataFlow.slices[]``, published by the resolved tier)
   become ``reached-flow`` records whose ``path`` is the slice's
   ``frames[]``, source first, sink last.
2. Library usages (``usages[]``) become ``usage`` records. A call such as
   ``Request.Builder.url`` is joined to the file's imports to get a fully
   qualified name, then attributed to a BOM dependency. A use in a function
   nothing calls (``enclosingFunctionId``, :class:`_CallGraph`) becomes a
   ``callstack`` record, which shows the package is used and gives no reach.
   So does an annotation, a type or a property (``usageKind``), because it
   does not show that code of the library runs.
3. Call-graph edges that end in an external, non-standard-library function
   become ``reached-flow`` records with the caller-to-callee two-node path.
   The resolved tier at the ``static`` call-graph mode keeps only workspace
   functions as nodes, so this is empty there and appears when a mode or
   dependency view brings dependency functions into the graph.
   An edge whose caller kosi marks unreached from every root is a use like
   any other when the caller is the project's own function, and no record,
   counted as skipped, when it is a library function. The place of a call
   from the project's own function is the ``directUses`` attribute.
4. API endpoints (``apiEndpoints[]``) become ``entry-point`` records. The
   library whose annotation makes the handler serve the route is the
   subject and the service of the record (:class:`_Routing`). Without one the
   record names no package. The endpoint's own purl is the workspace module
   that declares it, kept as the ``modulePurl`` attribute, so a route kosi
   found does not count as a reached package.

Attribution of a use to a BOM dependency, in order: the ``libraryPurl`` of the
use, the ``purl`` of the import it names, and the name. A purl that kosi
resolved stands for every version of that library in the BOM
because the BOM is the truth about versions. The name is matched, fully
qualified, against the Maven group and artifact of each BOM component (see
:func:`attribute_name`).
Star imports attribute nothing, and an import that ties several artifacts
attributes none. The match by name is a heuristic and is limited to what the
coordinates reveal: a library whose Java package shares nothing with its
Maven group and artifact is not attributed, which leaves it "not observed",
never reached.

``AdapterResult.reach_gaps`` names the packages the report cannot answer for:
the libraries kosi did not find, every library when a budget left functions
out, the libraries an import could belong to equally well, the ones imported
without a recorded use, and the ones used only as an annotation, a type or a
property.

Every usage that attributes to a BOM package is its own record, so each
call site keeps its location. A call into the workspace or the standard
library is not dependency evidence and makes no record. Every other report
object that makes no record (a slice, usage or edge that names only
packages the BOM does not carry, an edge from an unreached library function,
a slice without frames, an entry that is not a JSON object) is counted in one
``record-skipped`` caveat per reason.

File paths are relative to the working directory kosi names
(``runtime.workingDirectory``) or the caller's source root; a file in a
Maven or Gradle cache is spelled by its cache path, and any other absolute
path is left out with a ``location-outside-root`` caveat. Record ids leave
out kosi's own object ids and spell the roots the same way wherever the
report was produced.

Kosi's own markers travel with the records. A non-empty
``stats.truncations`` object and the stats cap counters (``fixpointCapHits``,
``sccIterationCapHits``) mean the producer cut work short, so they become
``budget`` caveats on the producer result and on every record; a diagnostic
whose code or message names a timeout does the same as a ``timeout``
caveat. The remaining diagnostics say where the producer could not look (an
unnameable invoke stops taint, a tier that never ran its call graph), so
they become ``coverage-gap`` caveats on the producer result and on every
record: an absent flow through them means unexamined, not clean. A
call-graph edge that collapsed intermediate hops carries the collapse
information the producer stated as its ``collapsed`` attribute and a
``collapsed-edges`` caveat.
"""

from __future__ import annotations

import itertools
import json
import re
from typing import Any, Collection, Dict, FrozenSet, Iterable, List, Optional, Set, Tuple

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
from analysis_lib.purls import comparable_purl, multiplatform_sibling
from analysis_lib.reachability import counts_as_reached

PRODUCER_NAME = "kosi"

#: The report sections this adapter reads, with the JSON type each must
#: have. A kosi report carries at least one of them; ``callGraph`` and
#: ``dataFlow`` are ``null`` on the syntax tier, where ``usages``,
#: ``imports`` and ``apiEndpoints`` still carry evidence.
KOSI_SECTION_TYPES = (
    ("usages", list),
    ("imports", list),
    ("apiEndpoints", list),
    ("callGraph", dict),
    ("dataFlow", dict),
)

# kosi dataflow categories -> dep-scan SERVICE_TAGS vocabulary (config.py).
# Only categories whose intent clearly maps to an existing service tag.
KOSI_CATEGORY_TO_SERVICE_TAG = {
    "sql-query": "sql",
    "sql-injection": "sql",
    "ssrf": "http",
    "network-request": "http",
    "network-connect": "http",
    "xss": "web",
    "process-exec": "rpc",
    "command-execution": "rpc",
    "process-execution": "rpc",
}

# Package segments that name a language runtime rather than a dependency; a
# Maven group never owns them, so a name under them is not attributed.
_RUNTIME_ROOTS = frozenset({"java", "javax", "kotlin", "jdk", "sun", "android", "androidx"})

# Minimum length of a Maven group's last segment before it may stand alone
# as a package root (``okhttp3`` for ``com.squareup.okhttp3``). Shorter
# segments such as ``core`` or ``api`` are shared by unrelated libraries.
_MIN_GROUP_TAIL_LEN = 5

_MAVEN_RE = re.compile(r"^pkg:maven/([^/@?#]+)/([^/@?#]+)")


def is_kosi_report(report) -> bool:
    """True when ``report`` has the structural shape of a kosi report.

    A kosi report is a JSON object with a ``tool`` object, whose ``name``,
    when it states one, is ``kosi``, and at least one of the sections this
    adapter reads (:data:`KOSI_SECTION_TYPES`) with the right JSON type. The
    tool name keeps a golem report, which shares the lowerCamelCase
    sections, from reading as a kosi one, and the ``tool`` object tells it
    apart from an atom-produced ``*-semantics.slices.json`` at the same
    path. No version is consulted: the report is recognised whatever
    ``schemaVersion`` it names, or none.
    """
    if not isinstance(report, dict):
        return False
    tool = report.get("tool")
    if not isinstance(tool, dict):
        return False
    name = tool.get("name")
    if name not in (None, "") and as_str(name).strip().lower() != PRODUCER_NAME:
        return False
    return any(isinstance(report.get(key), kind) for key, kind in KOSI_SECTION_TYPES)


# ---------------------------------------------------------------------------
# Purl parsing + reconciliation
# ---------------------------------------------------------------------------


def _purl_without_version(purl: Optional[str]) -> str:
    if not purl:
        return ""
    return purl.split("?")[0].split("#")[0].split("@")[0]


def _library(purl: str) -> str:
    """The comparable purl without its version."""
    return _purl_without_version(comparable_purl(purl))


def build_bom_purl_index(
    bom_components: Optional[Iterable[dict]],
    extra_components: Optional[Iterable[dict]] = None,
) -> Dict[str, str]:
    """Map exact and version-stripped Maven purls of the BOM to the versioned
    purl. ``extra_components`` (the workspace root) is indexed whatever its
    purl type, so a flow attributed to the project itself still resolves."""
    index: Dict[str, str] = {}
    for c in list(bom_components or []):
        purl = c.get("purl", "") if isinstance(c, dict) else ""
        if isinstance(purl, str) and purl.startswith("pkg:maven/"):
            index.setdefault(purl, purl)
            index.setdefault(_purl_without_version(purl), purl)
    for c in list(extra_components or []):
        purl = c.get("purl", "") if isinstance(c, dict) else ""
        if isinstance(purl, str) and purl.startswith("pkg:"):
            index.setdefault(purl, purl)
            index.setdefault(_purl_without_version(purl), purl)
    return index


def reconcile_purl(purl: Optional[str], bom_index: Dict[str, str]) -> Optional[str]:
    """Map a purl onto the BOM's versioned purl, ignoring version and
    qualifiers; ``None`` when the BOM has no such component."""
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    if purl in bom_index:
        return bom_index[purl]
    return bom_index.get(_purl_without_version(purl))


def _name_parts(purl: str) -> Tuple[str, List[str]]:
    """The Maven group of a purl and the words of its artifact, in lower
    case. The ``jvm`` of a Kotlin Multiplatform variant is no part of the
    library's name."""
    match = _MAVEN_RE.match(purl)
    if not match:
        return "", []
    words = re.split(r"[-_.]", match.group(2).lower())
    return match.group(1).lower(), [word for word in words if word and word != "jvm"]


def _fit(package: str, group: str, words: List[str]) -> Optional[Tuple[bool, int]]:
    """How well a package name fits a Maven coordinate, or ``None``.

    The first value says whether the package accounts for the whole artifact
    name, which it must to name a library: many libraries share a group. The
    second counts the artifact words found in the package."""
    segments = package.split(".")
    tail = group.rsplit(".", 1)[-1]
    roots = [group, tail] if "." in group and len(tail) >= _MIN_GROUP_TAIL_LEN else [group]
    if any(package == root or package.startswith(root + ".") for root in roots):
        # A dotted name starts with a domain, such as the ``io`` of ``io.ktor``,
        # which says nothing about an artifact such as ``ktor-io``.
        inner = segments[1:] or segments
        own = group.split(".", 1)[-1]
        found = sum(word in inner for word in words)
        return all(word in inner or word in own for word in words), found
    related = segments[:2] == group.split(".")[:2]
    if words and f".{'.'.join(words)}." in f".{package}." and (related or len(words) > 1):
        return True, len(words)
    return (False, -1) if related else None


def _owners(name: str, bom_index: Dict[str, str]) -> Tuple[Set[str], Set[str]]:
    """The BOM purls that own the fully qualified ``name``, and the further
    ones that may own it.

    The coordinate that fits best is the owner, and only when no other
    library fits as well. The rest are the libraries of the same group that a
    name cannot tell apart, so a caller must not call them unused."""
    package = ".".join(
        itertools.takewhile(lambda part: not part[:1].isupper(), name.split("."))
    ).lower()
    if not package or package.split(".", 1)[0] in _RUNTIME_ROOTS:
        return set(), set()
    fits = {}
    for purl in set(bom_index.values()):
        group, words = _name_parts(purl)
        fit = _fit(package, group, words) if group else None
        if fit:
            fits[purl] = fit
    complete = max((found for whole, found in fits.values() if whole), default=None)
    if complete is not None:
        best = {purl for purl, fit in fits.items() if fit == (True, complete)}
        maybe = {purl for purl, (_, found) in fits.items() if found > complete}
        if len({tuple(_name_parts(purl)[1]) for purl in best}) == 1:
            return best, maybe
        return set(), best | maybe
    in_group = {purl for purl, (_, found) in fits.items() if found >= 0}
    return set(), in_group or set(fits)


def attribute_name(name: str, bom_index: Dict[str, str]) -> Set[str]:
    """BOM purls whose coordinates match the fully qualified ``name``.

    The group and the artifact both have to fit (:func:`_fit`). A name that
    fits several libraries equally well is attributed to none, because a
    package must never be marked reached on a guess. Names under a language
    runtime root (``java``, ``kotlin``, ``android``) are never attributed.
    """
    return _owners(name, bom_index)[0]


def _qualify_usage(usage: dict, file_imports: List[dict]) -> List[Tuple[dict, str]]:
    """The imports of the file that a usage names, each with the fully
    qualified name it gives the usage.

    ``Request.Builder.url`` with ``import okhttp3.Request`` becomes
    ``okhttp3.Request.Builder.url``. An extension function is called on a
    receiver and imported by its own name: ``s.toHttpUrlOrNull`` matches the
    import that ends in ``toHttpUrlOrNull``. A type is never bound that way. A
    wildcard import contributes nothing: the name alone does not say which
    wildcard (or the file's own package) owns it, so a local function would be
    attributed to the wildcard's library.
    """
    name = as_str(usage.get("name"))
    if not name:
        return []
    head, _, rest = name.partition(".")
    called = as_str(usage.get("simpleName")) if rest else ""
    out: List[Tuple[dict, str]] = []
    for imp in file_imports:
        fqn = as_str(imp.get("name"))
        if not fqn or imp.get("star"):
            continue
        bound = as_str(imp.get("alias")) or fqn.rsplit(".", 1)[-1]
        if bound == head:
            out.append((imp, fqn + ("." + rest if rest else "")))
        elif bound == called and not bound[:1].isupper():
            out.append((imp, fqn))
    return out


class _Components:
    """The BOM components a report's purls and names are matched to."""

    def __init__(self, components: List[dict], extra: List[dict]) -> None:
        self.index = build_bom_purl_index(components, extra_components=extra)
        #: The Maven components, by comparable purl without version.
        self.maven: Dict[str, Set[str]] = {}
        for purl in build_bom_purl_index(components).values():
            self.maven.setdefault(_library(purl), set()).add(purl)
        self._by_name: Dict[str, Tuple[Set[str], Set[str]]] = {}

    def named(self, purl: Any) -> Set[str]:
        """Every version the BOM holds of the library a purl of the report
        names, in either spelling of a Kotlin Multiplatform library. The
        version in the purl is not read: kosi takes it from the build files,
        and Gradle or Maven can choose another one."""
        library = _library(as_str(purl))
        found = self.maven.get(library, set()) | self.maven.get(
            multiplatform_sibling(library), set()
        )
        root = None if found else reconcile_purl(purl, self.index)
        return {root} if root else found

    def owners(self, name: str) -> Tuple[Set[str], Set[str]]:
        """:func:`_owners`, remembered for each name."""
        if name not in self._by_name:
            self._by_name[name] = _owners(name, self.index)
        return self._by_name[name]


# ---------------------------------------------------------------------------
# Record construction
# ---------------------------------------------------------------------------


#: The diagnostics that take nothing away from the call graph of the
#: project's own code. After any other one, a function without a caller may
#: only have lost it.
_GRAPH_NEUTRAL_CODES = frozenset(
    {
        "bytecode-unlowered",
        "callgraph-root-not-found",
        "dataflow-convergence",
        "dataflow-skipped-policy",
        "dataflow-truncated",
        "deps-bodyless",
        "deps-class-limit",
        "deps-class-not-found",
        "dispatch-join-width",
        "endpoint-path-unresolved",
        "fixpoint-cap",
        "summary-iteration-cap",
        "taint-unnameable-invoke",
    }
)

#: The declarations that run only when something calls them by name.
_CALLED_KINDS = frozenset({"function", "method", "extension-function"})

#: The annotations that do not make a framework call the function.
_PLAIN_ANNOTATIONS = frozenset(
    {
        "Deprecated",
        "JvmName",
        "JvmOverloads",
        "JvmStatic",
        "OptIn",
        "Suppress",
        "Throws",
    }
)


def _keeps_graph_whole(diagnostic: Any) -> bool:
    """Whether the call graph is still complete after a diagnostic."""
    code = as_str(as_dict(diagnostic).get("code"))
    if code == "resolution-errors":
        # A library type without its supertype loses no call. An unresolved
        # reference does.
        kinds = re.findall(r"([A-Z_]+)=\d+", as_str(diagnostic.get("message")))
        return bool(kinds) and set(kinds) == {"MISSING_DEPENDENCY_SUPERCLASS"}
    return code in _GRAPH_NEUTRAL_CODES


class _CallGraph:
    """What kosi's call graph says about the functions uses are in."""

    def __init__(self, report: dict) -> None:
        graph = as_dict(report.get("callGraph"))
        self.nodes = {
            n["id"]: n
            for n in as_list(graph.get("nodes"))
            if isinstance(n, dict) and as_hashable_str(n.get("id"))
        }
        self.reach = {
            e["nodeId"]: e
            for e in as_list(graph.get("reachability"))
            if isinstance(e, dict) and as_hashable_str(e.get("nodeId"))
        }
        diagnostics = as_list(report.get("diagnostics")) + as_list(graph.get("diagnostics"))
        complete = (
            any(entry.get("reached") is True for entry in self.reach.values())
            and not as_dict(report.get("stats")).get("degraded")
            and all(map(_keeps_graph_whole, diagnostics))
        )
        self._unused = self._never_called(report, graph) if complete else frozenset()

    def _never_called(self, report: dict, graph: dict) -> Collection[str]:
        """The functions that no entry point reaches and nothing else can run.

        kosi starts from the entry points it knows. A framework or a library
        also calls the functions that override or annotate its own, and a
        property is set when its class loads. An endpoint handler runs on a
        request, and with it the function that registers it. What those
        functions call by name may run too."""
        declared: Dict[str, List[dict]] = {}
        for entry in as_list(report.get("declarations")):
            name = as_hashable_str(as_dict(entry).get("canonicalName"))
            if name:
                declared.setdefault(name, []).append(entry)

        def needs_caller(entry: dict) -> bool:
            modifiers = set(filter(None, map(as_hashable_str, as_list(entry.get("modifiers")))))
            overridden = [as_str(name) for name in as_list(entry.get("overrides"))]
            return (
                entry.get("kind") in _CALLED_KINDS
                and not modifiers & {"operator", "infix"}
                and all(
                    as_dict(annotation).get("name") in _PLAIN_ANNOTATIONS
                    for annotation in as_list(entry.get("annotations"))
                )
                and ("override" not in modifiers or bool(overridden))
                and all(name in declared for name in overridden)
            )

        calls: Dict[Optional[str], Set[str]] = {}
        for usage in map(as_dict, as_list(report.get("usages"))):
            if usage.get("usageKind") in _NAMING_KINDS:
                continue
            caller = as_hashable_str(usage.get("enclosingFunctionId"))
            calls.setdefault(caller, set()).add(as_str(usage.get("simpleName")))
        targets: Dict[Optional[str], Set[str]] = {}
        for edge in map(as_dict, as_list(graph.get("edges"))):
            target = as_hashable_str(edge.get("targetId"))
            if target:
                targets.setdefault(as_hashable_str(edge.get("sourceId")), set()).add(target)
        # A lambda belongs to the function that holds it: the two run together.
        holder = {
            node_id: as_str(node.get("canonicalName")).split("$lambda", 1)[0]
            for node_id, node in self.nodes.items()
        }
        held: Dict[str, Set[str]] = {}
        by_name: Dict[str, Set[str]] = {}
        for node_id, node in self.nodes.items():
            held.setdefault(holder[node_id], set()).add(node_id)
            by_name.setdefault(as_str(node.get("name")), set()).add(node_id)
        waiting: List[Optional[str]] = [None]
        for endpoint in map(as_dict, as_list(report.get("apiEndpoints"))):
            handler = as_str(endpoint.get("handlerCanonicalName"))
            waiting.extend(held.get(handler.split("$lambda", 1)[0], ()))
        for node_id in self.nodes:
            entries = declared.get(holder[node_id])
            if self.reach.get(node_id, {}).get("reached") is not False or not (
                entries and all(map(needs_caller, entries))
            ):
                waiting.append(node_id)
        may_run: Set[Optional[str]] = set()
        while waiting:
            caller = waiting.pop()
            if caller in may_run:
                continue
            may_run.add(caller)
            waiting.extend(targets.get(caller, ()))
            waiting.extend(held.get(holder.get(caller, ""), ()) if caller else ())
            for name in calls.get(caller, ()):
                waiting.extend(by_name.get(name, ()))
        return self.nodes.keys() - may_run

    def node(self, node_id: Any) -> dict:
        key = as_hashable_str(node_id)
        return self.nodes.get(key, {}) if key else {}

    def use_kind(self, function_id: Any) -> str:
        """The record kind of a use inside a function: a ``callstack`` shows
        that the package is there and does not count as reached."""
        return "callstack" if as_hashable_str(function_id) in self._unused else "usage"


#: The kinds of a use that calls nothing. A getter that a property use runs has
#: its edge in the call graph.
_NAMING_KINDS = frozenset({"annotation", "type", "property"})

#: Why the reach of a library with only such uses is not known.
_NAMED_ONLY = (
    "kosi found no call to it that can run, only uses as an annotation, a type or a property, "
    "which do not show whether its code runs"
)

_JAX_RS = ("DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "Path")

#: The annotations that make a framework send requests to a function, by the
#: ``framework`` of the endpoint, as kosi's endpoint models list them. A
#: marker such as Spring's ``Controller`` only makes the class a component.
_ROUTING_ANNOTATIONS: Dict[str, FrozenSet[str]] = {
    framework: frozenset(
        f"{package}.{name}" for package, names in packages.items() for name in names
    )
    for framework, packages in {
        "azure-functions": {
            "com.microsoft.azure.functions.annotation": ("FunctionName", "HttpTrigger")
        },
        "graphql": {
            "com.netflix.graphql.dgs": ("DgsData", "DgsMutation", "DgsQuery", "DgsSubscription"),
            "org.springframework.graphql.data.method.annotation": (
                "BatchMapping",
                "MutationMapping",
                "QueryMapping",
                "SchemaMapping",
                "SubscriptionMapping",
            ),
        },
        "micronaut": {
            "io.micronaut.http.annotation": (
                "Controller",
                "CustomHttpMethod",
                "Delete",
                "Get",
                "Head",
                "Options",
                "Patch",
                "Post",
                "Put",
                "Trace",
            )
        },
        "quarkus": {"jakarta.ws.rs": _JAX_RS, "javax.ws.rs": _JAX_RS},
        "quarkus-reactive-routes": {"io.quarkus.vertx.web": ("Route", "RouteBase")},
        "servlet": {
            "jakarta.servlet.annotation": ("WebFilter", "WebServlet"),
            "javax.servlet.annotation": ("WebFilter", "WebServlet"),
        },
        "spring-messaging": {
            "io.awspring.cloud.sqs.annotation": ("SqsListener",),
            "org.springframework.amqp.rabbit.annotation": ("RabbitListener",),
            "org.springframework.jms.annotation": ("JmsListener",),
            "org.springframework.kafka.annotation": ("KafkaListener",),
            "org.springframework.messaging.handler.annotation": ("MessageMapping",),
            "org.springframework.messaging.simp.annotation": ("SubscribeMapping",),
            "org.springframework.scheduling.annotation": ("Scheduled",),
        },
        "spring-mvc": {
            "org.springframework.web.bind.annotation": (
                "DeleteMapping",
                "GetMapping",
                "PatchMapping",
                "PostMapping",
                "PutMapping",
                "RequestMapping",
            ),
            "org.springframework.web.service.annotation": (
                "DeleteExchange",
                "GetExchange",
                "HttpExchange",
                "PatchExchange",
                "PostExchange",
                "PutExchange",
            ),
        },
    }.items()
}


def _place(position: Any) -> Tuple[Any, ...]:
    """A position of the report as a key."""
    position = as_dict(position)
    return as_str(position.get("filename")), position.get("line"), position.get("column")


class _Routing:
    """The libraries whose annotations make functions request handlers.

    The report says which annotations stand on a declaration, and a use of
    the kind ``annotation`` at the same place says which library one is from.
    It does not say which of them routes, so that comes from
    :data:`_ROUTING_ANNOTATIONS`, compared by full name."""

    def __init__(self, report: dict, imports: Dict[str, List[dict]], bom: _Components) -> None:
        self._declared: Dict[str, List[dict]] = {}
        for entry in map(as_dict, as_list(report.get("declarations"))):
            self._declared.setdefault(as_str(entry.get("canonicalName")), []).append(entry)
        #: The libraries and the full names of the annotation at a place.
        self._annotations: Dict[Tuple[Any, ...], Tuple[Set[str], Set[str]]] = {}
        for usage in map(as_dict, as_list(report.get("usages"))):
            if usage.get("usageKind") != "annotation":
                continue
            library = bom.named(usage.get("libraryPurl"))
            if library:
                in_file = imports.get(as_str(usage.get("filePath")), [])
                name = as_str(usage.get("name"))
                names = {name} | {full for _imp, full in _qualify_usage(usage, in_file)}
                names |= {f"{as_str(i.get('name'))}.{name}" for i in in_file if i.get("star")}
                self._annotations[_place(usage.get("position"))] = library, names

    def _on(self, name: str, position: dict, routing: Collection[str]) -> Set[str]:
        """The libraries that route to the function ``name`` by an annotation
        on it or on its class."""
        found: Set[str] = set()
        for declared, line in ((name, position.get("line")), (name.rpartition(".")[0], None)):
            entries = self._declared.get(declared, [])
            # One name can stand for overloads and for classes of two modules.
            here = [e for e in entries if e.get("filePath") == position.get("filename")] or entries
            exact = [e for e in here if as_dict(e.get("position")).get("line") == line]
            for entry in exact or here:
                for annotation in map(as_dict, as_list(entry.get("annotations"))):
                    library, names = self._annotations.get(
                        _place(annotation.get("position")), (set(), set())
                    )
                    if names & set(routing):
                        found |= library
        return found

    def libraries(self, endpoint: dict) -> Set[str]:
        """The libraries that serve the route of ``endpoint``."""
        routing = _ROUTING_ANNOTATIONS.get(as_str(endpoint.get("framework")))
        handler = as_str(endpoint.get("handlerCanonicalName"))
        if not routing or not handler or endpoint.get("foundBy") != "annotation":
            return set()
        found = self._on(handler, as_dict(endpoint.get("position")), routing)
        if not found:
            # A handler without a mapping has the one of the member it overrides.
            for entry in self._declared.get(handler, []):
                for overridden in filter(None, map(as_str, as_list(entry.get("overrides")))):
                    found |= self._on(overridden, {}, routing)
        return found


#: What kosi says when a budget stopped it before it had read every function.
_BUDGET_CODES = frozenset({"analysis-time-budget", "rss-budget"})
_ANALYSED_RE = re.compile(r"(\d+) of (\d+) workspace function\(s\) analysed")
_MISSING_RE = re.compile(r"could not locate \d+ coordinate\(s\): ([^;]*)")


def _unread_libraries(report: dict, bom: _Components) -> Dict[str, str]:
    """The components kosi says it could not follow, with the reason."""
    everything = set().union(*bom.maven.values())
    located = as_dict(as_dict(report.get("stats")).get("classpath")).get("entries")
    gaps: Dict[str, str] = {}
    for diagnostic in map(as_dict, as_list(report.get("diagnostics"))):
        code, message = as_str(diagnostic.get("code")), as_str(diagnostic.get("message"))
        missing = _MISSING_RE.search(message) if code == "classpath-partial" else None
        if missing:
            for coordinate in missing[1].split(", "):
                group, _, rest = coordinate.strip().partition(":")
                artifact = rest.partition(":")[0]
                for purl in bom.named(f"pkg:maven/{group}/{artifact}"):
                    gaps.setdefault(
                        purl,
                        f"kosi did not find the jar of {group}:{artifact}, so it could not follow "
                        "the calls into it; build the project and scan again",
                    )
            if located == 0:
                for purl in everything:
                    gaps.setdefault(
                        purl,
                        "kosi found no library of the project, so it could not follow the calls "
                        "into them; build the project and scan again",
                    )
        analysed = _ANALYSED_RE.search(message) if code in _BUDGET_CODES else None
        if analysed and int(analysed[1]) < int(analysed[2]):
            for purl in everything:
                gaps.setdefault(
                    purl,
                    f"kosi reached its budget after {analysed[1]} of {analysed[2]} functions, "
                    "so a use may be missed",
                )
    return gaps


def _import_gaps(
    imports: Iterable[Tuple[dict, bool]], bom: _Components, exact: bool
) -> Dict[str, str]:
    """The components an import names although no use of them can be told.

    ``imports`` gives each import with whether kosi recorded a use of it.
    ``exact`` says that the report has the function of each use. The kosi
    versions before that took the purl of an import from the longest matching
    package, which can be a sibling of the library that owns it."""
    gaps: Dict[str, str] = {}
    for imp, used in imports:
        name = as_str(imp.get("name"))
        named = bom.named(imp.get("purl"))
        owners, maybe = bom.owners(name)
        doubted: Set[str] = set()
        if not named or imp.get("star") or (not exact and not named & owners):
            doubted = maybe | (owners - named if named else set())
        for purl in doubted - named:
            gaps.setdefault(
                purl, f"the source imports {name}, and kosi does not say which library that is"
            )
        for purl in set() if used else named or owners:
            gaps.setdefault(purl, f"the source imports {name}, but kosi recorded no call to it")
    return gaps


def _reach_fields(entry: Optional[dict]) -> dict:
    """The root-reachability attributes a record carries, as kosi reported
    them (``reached`` becomes ``reachableFromRoots``, kosi's roots are scope
    names such as ``main``, not node ids)."""
    if not isinstance(entry, dict):
        return {}
    out: dict = {"reachableFromRoots": bool(entry.get("reached"))}
    distance = entry.get("distance")
    if isinstance(distance, int) and distance >= 0:
        out["minDepth"] = distance
    out["rootScopes"] = [r for r in entry.get("roots", []) or [] if isinstance(r, str)]
    return out


def _function_reach(cg: dict) -> Dict[str, dict]:
    """``canonicalName -> reachability attributes`` for every call-graph
    node."""
    by_id = {
        e["nodeId"]: e
        for e in as_list(cg.get("reachability"))
        if isinstance(e, dict) and as_hashable_str(e.get("nodeId"))
    }
    out: Dict[str, dict] = {}
    for node in as_list(cg.get("nodes")):
        if not isinstance(node, dict):
            continue
        node_id = as_hashable_str(node.get("id"))
        entry = by_id.get(node_id) if node_id else None
        name = as_hashable_str(node.get("canonicalName"))
        if entry is not None and name:
            out[name] = _reach_fields(entry)
    return out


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
        if not KOSI_CATEGORY_TO_SERVICE_TAG.get(category):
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


def _marker_caveats(report: dict) -> List[EvidenceCaveat]:
    """The caveats kosi's stats and diagnostics carry.

    Budget markers (the stats ``truncations`` object, the cap counters) and
    a diagnostic naming a timeout hide evidence anywhere in the report, so
    they become producer-level ``budget``/``timeout`` caveats. The other
    diagnostics say where the producer could not look, so they become
    ``coverage-gap`` caveats rather than clean silence.
    """
    caveats: List[EvidenceCaveat] = []
    stats = as_dict(report.get("stats"))
    truncations = stats.get("truncations")
    if isinstance(truncations, dict) and truncations:
        caveats.append(
            EvidenceCaveat(
                kind="budget",
                detail="kosi truncated work: " + json.dumps(truncations, sort_keys=True),
            )
        )
    for counter in ("fixpointCapHits", "sccIterationCapHits"):
        value = stats.get(counter)
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            caveats.append(
                EvidenceCaveat(kind="budget", detail=f"kosi hit its {counter} cap {value} time(s)")
            )
    for diag in as_list(report.get("diagnostics")):
        if not isinstance(diag, dict):
            continue
        code = as_str(diag.get("code"))
        message = as_str(diag.get("message"))
        haystack = f"{code} {message}".lower()
        detail = f"kosi diagnostic {code}: {message}" if code else message
        if "timeout" in haystack:
            caveats.append(EvidenceCaveat(kind="timeout", detail=detail))
        elif any(word in haystack for word in ("truncat", "budget", "cap ")):
            caveats.append(EvidenceCaveat(kind="budget", detail=detail))
        elif code or message:
            caveats.append(EvidenceCaveat(kind="coverage-gap", detail=detail))
    return caveats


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


#: The report sections the adapter reads, with the JSON type each must have
#: when present. A section of another type is a malformed report.
_SECTION_TYPES = (
    (("runtime",), dict),
    (("tool",), dict),
    (("stats",), dict),
    (("diagnostics",), list),
    (("imports",), list),
    (("usages",), list),
    (("apiEndpoints",), list),
    (("dataFlow",), dict),
    (("dataFlow", "slices"), list),
    (("callGraph",), dict),
    (("callGraph", "nodes"), list),
    (("callGraph", "edges"), list),
    (("callGraph", "reachability"), list),
)


def _section_problem(report: dict) -> Optional[str]:
    """The first consumed section of the wrong JSON type, named, or ``None``.

    A ``null`` section reads as absent. Any other value of the wrong type
    means the report is not the shape kosi writes.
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
) -> AdapterResult:
    """One kosi report as evidence records.

    ``report`` is the parsed kosi report or its JSON text. ``source`` is the
    scan-directory-relative file the report was read from.
    ``producer_version`` is the kosi tool version when the caller knows it;
    the report's own ``tool.version`` is used otherwise. ``bom_components``
    and ``extra_components`` (the metadata.component root) feed the purl
    reconciliation index. ``source_root`` is the scanned source directory
    as the caller knows it; record paths are relative to it or to the
    working directory kosi names in the report, whichever holds the file.
    The result is the records, or not-assessed with the reason: a report
    that is not valid JSON, does not have the kosi shape, or has a section
    of an unexpected type is never read as a smaller report. The report is
    read whatever ``schemaVersion`` it names, which is recorded on the
    producer when stated.
    """
    report, parse_error = _parse_report(report)
    if parse_error or not isinstance(report, dict):
        reason = parse_error or (
            f"the report is a {type(report).__name__}, not the kosi report object"
        )
        return not_assessed(reason)
    if not is_kosi_report(report):
        return not_assessed(
            "the report does not have the kosi shape (a tool block naming kosi plus "
            "a usages, imports, apiEndpoints, callGraph or dataFlow section); "
            "it was not assessed"
        )
    problem = _section_problem(report)
    if problem:
        return not_assessed(f"the kosi report is malformed and was not assessed: {problem}")

    seen_version = as_str(report.get("schemaVersion")).strip()
    report_caveats: List[EvidenceCaveat] = []

    tool = as_dict(report.get("tool"))
    version = producer_version or as_str(tool.get("version")) or "unknown"
    report_schema_version = seen_version or "unknown"
    producer = EvidenceProducer(
        name=PRODUCER_NAME, version=version, report_schema_version=report_schema_version
    )

    marker_caveats = _marker_caveats(report)
    # Every marker kosi states (a budget it hit, a place it could not look)
    # discounts the report as a whole, so each lands on every record.
    base_caveats = report_caveats + marker_caveats

    bom = _Components(list(bom_components or []), list(extra_components or []))
    bom_index = bom.index
    runtime = as_dict(report.get("runtime"))
    paths = SourcePaths(
        [runtime.get("workingDirectory"), source_root], scan_root=scan_root, anchor=source_root
    )

    df = as_dict(report.get("dataFlow"))
    cg = as_dict(report.get("callGraph"))
    func_reach = _function_reach(cg)
    graph = _CallGraph(report)

    skipped = SkipTally()
    records = []

    # --- dataflow slice records -------------------------------------------
    for sl in as_list(df.get("slices")):
        if not isinstance(sl, dict):
            skipped.add("dataFlow.slices entries are not JSON objects and became no record")
            continue
        purls: Set[str] = set()
        for p in (sl.get("sourcePurl"), sl.get("targetPurl"), *as_list(sl.get("purls"))):
            purls |= bom.named(p)
        source_purls = bom.owners(as_str(sl.get("sourceName")))[0]
        sink_purls = bom.owners(as_str(sl.get("sinkName")))[0]
        purls |= source_purls | sink_purls
        if not purls:
            skipped.add(
                "dataFlow.slices entries name no package this BOM carries and became no record"
            )
            continue
        frames = [f for f in as_list(sl.get("frames")) if isinstance(f, dict)]
        if not frames:
            skipped.add("dataFlow.slices entries carry no usable frames and became no record")
            continue
        sink_category = as_str(sl.get("sinkCategory"))
        purl_by_function: Dict[str, str] = {}
        if source_purls:
            purl_by_function[as_str(sl.get("sourceFunction"))] = sorted(source_purls)[0]

        service_pairs: List[Tuple[Optional[str], str]] = []
        path_nodes: List[EvidencePathNode] = []
        locations: List[EvidenceLocation] = []
        where = _Locations(paths)
        last = len(frames) - 1
        for idx, fr in enumerate(frames):
            function = as_str(fr.get("function"))
            line = as_line(fr.get("line"))
            file = where.file(fr.get("file"))
            is_sink = idx == last
            purl = None
            if is_sink and sink_purls:
                purl = sorted(sink_purls)[0]
            elif function in purl_by_function:
                purl = purl_by_function[function]
            if purl:
                service_pairs.append((purl, sink_category if is_sink else ""))
            path_nodes.append(
                EvidencePathNode(
                    file=file, line=line, method=function or None, symbol=function or None
                )
            )
            if file:
                locations.append(EvidenceLocation(file=file, line=line, method=function or None))
        represented = {purl for purl, _ in service_pairs}
        for m in sorted(purls - represented):
            service_pairs.append((m, sink_category))
        attributes: dict = {}
        reach = func_reach.get(as_str(frames[0].get("function")))
        if reach:
            attributes.update(reach)
        tier = sl.get("tier")
        if tier is not None:
            attributes["tier"] = tier
        if sl.get("collapsed") is not None:
            attributes["collapsed"] = sl.get("collapsed")
        attributes["servicePurls"] = _service_purls(service_pairs, purls)
        confidence = sl.get("confidence")
        records.append(
            build_record(
                source=source,
                producer=producer,
                kind="reached-flow",
                discriminator=neutral_discriminator(sl, paths, [p.to_dict() for p in path_nodes]),
                purls=tuple(sorted(purls)),
                locations=tuple(locations),
                path=tuple(path_nodes),
                confidence=confidence if isinstance(confidence, str) and confidence else None,
                attributes=attributes,
                caveats=tuple(where.caveats(base_caveats)),
            )
        )

    # --- usage records -------------------------------------------------------
    # Every usage kosi lists that attributes to a BOM package is its own
    # record, so each call site keeps its location.
    workspace = {
        as_str(as_dict(entry).get("canonicalName"))
        for entry in as_list(report.get("declarations"))
    }
    imports_by_file: Dict[str, List[dict]] = {}
    for imp in as_list(report.get("imports")):
        if isinstance(imp, dict) and as_str(imp.get("name")) not in workspace:
            imports_by_file.setdefault(as_str(imp.get("filePath")), []).append(imp)
    used_imports: Set[int] = set()
    named_only: Set[str] = set()
    exact = False
    for usage in as_list(report.get("usages")):
        if not isinstance(usage, dict):
            skipped.add("usages entries are not JSON objects and became no record")
            continue
        exact = exact or "enclosingFunctionId" in usage
        file_path = as_str(usage.get("filePath"))
        file_imports = imports_by_file.get(file_path, [])
        matches = _qualify_usage(usage, file_imports)
        # The library kosi resolved comes before the one the name suggests.
        library = bom.named(usage.get("libraryPurl"))
        purls = set(library)
        qualified = ""
        if library:
            # A wildcard names no use, but the library of one tells.
            used_imports.update(
                id(imp)
                for imp in file_imports
                if imp.get("star") and bom.named(imp.get("purl")) & library
            )
        for imp, cand in matches:
            attributed = bom.named(imp.get("purl")) or bom.owners(as_str(imp.get("name")))[0]
            if library and attributed:
                attributed = attributed & library
                if not attributed:
                    # The name fits, but the import is of another library.
                    continue
            used_imports.add(id(imp))
            if attributed:
                purls |= attributed
                qualified = qualified or cand
        name = as_str(usage.get("name"))
        if library:
            qualified = qualified or name
        elif not matches and name.count(".") > 1:
            # A use can spell the whole name and need no import.
            purls = bom.owners(name)[0]
            qualified = name
        if not purls:
            skipped.add(
                "usages entries name no import that attributes to a BOM package "
                "and became no record"
            )
            continue
        where = _Locations(paths)
        file = where.file(file_path)
        line = as_line(as_dict(usage.get("position")).get("line"))
        location = (
            EvidenceLocation(file=file, line=line, method=qualified or None) if file else None
        )
        kind = graph.use_kind(usage.get("enclosingFunctionId"))
        if kind == "usage" and usage.get("usageKind") in _NAMING_KINDS:
            kind = "callstack"
            named_only |= purls
        for purl in sorted(purls):
            records.append(
                build_record(
                    source=source,
                    producer=producer,
                    kind=kind,
                    discriminator=neutral_discriminator(usage, paths),
                    purls=(purl,),
                    locations=tuple(loc for loc in (location,) if loc),
                    attributes={"servicePurls": []},
                    caveats=tuple(where.caveats(base_caveats)),
                )
            )

    # --- call-graph edge records ---------------------------------------------
    for edge in as_list(cg.get("edges")):
        if not isinstance(edge, dict):
            skipped.add("callGraph.edges entries are not JSON objects and became no record")
            continue
        target = graph.node(edge.get("targetId"))
        source_node = graph.node(edge.get("sourceId"))
        # A call into the workspace or the standard library is not dependency
        # evidence and is not a record the report fails to give.
        if not target.get("external") or target.get("stdlib"):
            continue
        purls = bom.named(target.get("purl")) or bom.owners(as_str(target.get("canonicalName")))[0]
        # The caller of an extension function also uses the library whose type
        # the function extends.
        purls = purls | bom.named(target.get("receiverPurl"))
        if not purls:
            skipped.add(
                "callGraph.edges entries call a package this BOM does not carry "
                "and became no record"
            )
            continue
        # kosi marks a caller that no root reaches. In the project's own code
        # the call is still a use. In a library it shows nothing the
        # application does. A caller without a mark keeps its edge.
        source_id = as_hashable_str(source_node.get("id"))
        caller_reach = graph.reach.get(source_id) if source_id else None
        unreached = caller_reach is not None and caller_reach.get("reached") is False
        if unreached and source_node.get("external"):
            skipped.add(
                "callGraph.edges entries start in a library function kosi marked unreached from "
                "every root and became no record"
            )
            continue
        callee = as_str(target.get("canonicalName"))
        caller = as_str(source_node.get("canonicalName"))
        where = _Locations(paths)
        file = where.file(source_node.get("filePath"))
        line = as_line(edge.get("line"))
        attributes = _reach_fields(caller_reach)
        collapsed = {
            key: edge[key]
            for key in ("collapsedHops", "collapsedPackages")
            if edge.get(key) is not None
        }
        caveats = where.caveats(base_caveats)
        if collapsed:
            attributes["collapsed"] = collapsed
            caveats.append(
                EvidenceCaveat(
                    kind="collapsed-edges",
                    detail=(
                        "kosi collapsed "
                        f"{collapsed.get('collapsedHops', 'unknown')} hop(s) on the call into {callee}"
                    ),
                )
            )
        attributes["servicePurls"] = []
        if file and source_node and not source_node.get("external"):
            attributes["directUses"] = [{"file": file, "line": line}]
        location = EvidenceLocation(file=file, line=line, method=callee or None) if file else None
        path = (
            EvidencePathNode(file=file, method=caller or None, symbol=caller or None),
            EvidencePathNode(file=file, line=line, method=callee or None, symbol=callee or None),
        )
        records.append(
            build_record(
                source=source,
                producer=producer,
                kind=graph.use_kind(source_id) if unreached else "reached-flow",
                discriminator=neutral_discriminator(edge, paths, [p.to_dict() for p in path]),
                purls=tuple(sorted(purls)),
                locations=tuple(loc for loc in (location,) if loc),
                path=path,
                attributes=attributes,
                caveats=tuple(caveats),
            )
        )

    # --- api endpoint records ------------------------------------------------
    # An endpoint is attack surface kosi found in the workspace. The library
    # whose annotation routes to the handler serves it. The endpoint's own purl
    # is the workspace module that declares it, kept as the modulePurl
    # attribute, so a route alone puts no package in the reached sets.
    routing = _Routing(report, imports_by_file, bom)
    for ep in as_list(report.get("apiEndpoints")):
        if not isinstance(ep, dict):
            skipped.add("apiEndpoints entries are not JSON objects and became no record")
            continue
        attributes = {}
        for key in (
            "framework",
            "httpMethods",
            "pathTemplate",
            "handlerSymbol",
            "handlerCanonicalName",
            "authentication",
            "exported",
            "foundBy",
        ):
            value = ep.get(key)
            if value is not None and value != "" and value != []:
                attributes[key] = value
        module_purl = reconcile_purl(ep.get("purl"), bom_index)
        if module_purl:
            attributes["modulePurl"] = module_purl
        serving = tuple(sorted(routing.libraries(ep)))
        if serving:
            attributes["servicePurls"] = list(serving)
        position = as_dict(ep.get("position"))
        where = _Locations(paths)
        file = where.file(position.get("filename"))
        method = as_str(ep.get("handlerCanonicalName")) or as_str(ep.get("pathTemplate"))
        location = (
            EvidenceLocation(file=file, line=as_line(position.get("line")), method=method or None)
            if file
            else None
        )
        records.append(
            build_record(
                source=source,
                producer=producer,
                kind="entry-point",
                discriminator=neutral_discriminator(ep, paths),
                purls=serving,
                locations=tuple(loc for loc in (location,) if loc),
                attributes=attributes or None,
                caveats=tuple(where.caveats(base_caveats)),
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

    gaps = _unread_libraries(report, bom)
    ran = {p for record in records if counts_as_reached(record) for p in record.subject.purls}
    for purl in named_only - ran:
        gaps.setdefault(purl, _NAMED_ONLY)
    imports = [
        (imp, id(imp) in used_imports) for entries in imports_by_file.values() for imp in entries
    ]
    for purl, reason in _import_gaps(imports, bom, exact).items():
        gaps.setdefault(purl, reason)
    outside = paths.producer_caveat()
    caveats = _dedupe_caveats(base_caveats + skipped.caveats() + ([outside] if outside else []))
    return AdapterResult(
        status=STATUS_COMPLETED,
        records=records,
        caveats=caveats,
        reach_gaps={comparable_purl(purl): reason for purl, reason in sorted(gaps.items())},
    )


__all__ = [
    "PRODUCER_NAME",
    "attribute_name",
    "build_bom_purl_index",
    "extract",
    "is_kosi_report",
    "reconcile_purl",
]
