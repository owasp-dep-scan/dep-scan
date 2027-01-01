"""Go modules a project declares that are not in the build golem analyzed.

A ``go.mod`` lists every module any package of the project could need, so the
SBOM of a program often holds modules that are not in it. golem lists the
modules of the packages it loaded, dependencies included, and says in
``runtime.modulesComplete`` whether that load answered fully. When it did, a
module that is absent from the list is not in that build.

The answer is about one build, for one operating system and architecture. It
is given only when nothing is missing or contradicts it: every document that
lists the module belongs to a project golem loaded fully, and no document
shows the module inside something that was built or installed. golem usually
loads without cgo, and lists the packages that the same build contains only with
cgo. A module that provides one of them is never called absent.

The other way round, :func:`modules_in_build` gives the modules that are in a
build, whatever the scope of their component in the SBOM is.

:func:`missing_code` says whether a report lacks code of the project. cdxgen
joins the reports of several modules, and a module that is not among them may
use anything.

Reports and BOMs are untrusted. What is read here has a size limit, and what
a finding repeats of it is limited to build names of a fixed form.
"""

import os
import re
from bisect import bisect_left
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Set, Tuple

from analysis_lib.component_roles import is_post_build, shipping_packages
from analysis_lib.packages import bom_components
from analysis_lib.purls import comparable_purl

#: The most modules and cgo imports read from one report, and the longest
#: module or import path.
MAX_MODULES = 100_000
MAX_CGO_IMPORTS = 100_000
MAX_PATH_LENGTH = 2048
#: The most builds a finding names.
MAX_TARGETS = 20

#: The diagnostics that name a module or a package that is not in the report.
#: golem writes them, and so does cdxgen when it joins the reports of several
#: modules.
_NOT_LOADED = frozenset({"recurse", "workspace", "load", "missing-module"})
#: The diagnostics for code golem loaded and could not analyze: a package with
#: errors has no function bodies.
_NOT_ANALYZED = frozenset({"package", "go-version"})

#: Why a package that only a build with cgo has is not in the report.
RAN_WITHOUT_CGO = "with cgo the build has more packages, and golem ran without it"

LABEL = "not in this build"
WITHOUT_CGO = "without cgo"

_PURL_PREFIX = "pkg:golang/"
_PLATFORM = re.compile(r"[a-z0-9_]{1,32}\Z")
_TARGET = re.compile(r"(?:[a-z0-9_]{1,32}/[a-z0-9_]{1,32}(?:, without cgo)?|without cgo)\Z")
_MAJOR = re.compile(r"v?([1-9][0-9]{0,5})(?:\.|\Z)")
#: The files that name modules, never single packages of one.
_MODULE_FILES = frozenset({"go.mod", "go.sum", "go.work", "go.work.sum", "modules.txt"})


@dataclass(frozen=True)
class GoBuild:
    """The modules of one golem report."""

    #: The versions of each module, by lower-case module path.
    modules: Mapping[str, Set[str]] = field(default_factory=dict)
    #: The report says that the list lacks nothing.
    complete: bool = False
    #: The platform golem loaded the packages for, such as ``linux/amd64``,
    #: followed by ``without cgo`` when the report says so.
    target: str = ""
    #: The BOM documents of the project the report is about, None while
    #: nobody has said which.
    bom_files: Optional[Tuple[str, ...]] = None
    #: The lower-case paths of the packages that the build contains only
    #: with cgo, sorted.
    cgo_imports: Tuple[str, ...] = ()
    #: The :func:`component_key` of every module version whose code the build
    #: holds. Empty unless the report says that golem left the tests out,
    #: because a module that only a test imports does not ship.
    built: FrozenSet[str] = frozenset()

    def covers(self, document: str) -> bool:
        own = {os.path.realpath(path) for path in self.bom_files or ()}
        return os.path.realpath(document) in own

    def _needed_by_cgo(self, module: str) -> bool:
        """Whether the module provides a package that the build contains only
        with cgo: its path is the import path or a parent of it."""
        for start, exact in ((module, True), (f"{module}/", False)):
            at = bisect_left(self.cgo_imports, start)
            if at < len(self.cgo_imports):
                found = self.cgo_imports[at]
                if found == start if exact else found.startswith(start):
                    return True
        return False

    def holds(self, path: str, version: str, declared: bool) -> bool:
        """Whether the build may hold what a component names.

        Any version of the module counts, as in the join of golem's records:
        a replaced or upgraded module is still that module. Some tools leave
        the major version suffix out of the path. A component that no module
        file declares can also be a package of the module it lies below."""
        names = [path]
        major = _MAJOR.match(version)
        if major and int(major.group(1)) > 1:
            names += [f"{path}{sep}v{major.group(1)}" for sep in ("/", ".")]
        if any(name in self.modules or self._needed_by_cgo(name) for name in names):
            return True
        if declared:
            return False
        parent = path
        while "/" in parent:
            parent = parent.rsplit("/", 1)[0]
            if version in self.modules.get(parent, ()):
                return True
        return False


def _read_cgo_imports(runtime: Mapping[str, Any]) -> Optional[Tuple[str, ...]]:
    """The import paths in ``runtime.cgoOnlyImports``, or None when the list
    cannot be read in full. golem leaves an empty list out."""
    listed = runtime.get("cgoOnlyImports")
    if listed is None:
        return ()
    if not isinstance(listed, list) or len(listed) > MAX_CGO_IMPORTS:
        return None
    if not all(isinstance(path, str) and 0 < len(path) <= MAX_PATH_LENGTH for path in listed):
        return None
    return tuple(sorted({path.lower() for path in listed}))


def _diagnostic_kinds(section: Any) -> Set[str]:
    listed = section.get("diagnostics") if isinstance(section, dict) else None
    return {
        str(entry.get("kind"))
        for entry in (listed if isinstance(listed, list) else [])
        if isinstance(entry, dict)
    }


def missing_code(report: Mapping[str, Any]) -> str:
    """Why the project may have code that golem's report says nothing about,
    or an empty string. Without that code, nothing can be called unused."""
    kinds = _diagnostic_kinds(report)
    runtime = report.get("runtime")
    if kinds & _NOT_LOADED:
        return "golem did not analyze every module of the project"
    if isinstance(runtime, dict) and runtime.get("modulesComplete") is False:
        return "golem did not load every package of the build"
    if kinds & _NOT_ANALYZED:
        return "golem found errors in the code and could not analyze all of it"
    graph = report.get("callGraph")
    if isinstance(graph, dict) and not graph.get("nodes"):
        if "callgraph" in _diagnostic_kinds(graph):
            return "golem could not build a call graph"
    return ""


def missing_packages(report: Mapping[str, Any]) -> str:
    """Why a package that the report does not hold may still be in the
    build, or an empty string."""
    reason = missing_code(report)
    if reason:
        return reason
    runtime = report.get("runtime")
    runtime = runtime if isinstance(runtime, dict) else {}
    if runtime.get("modulesComplete") is not True:
        return "golem's report does not say whether it holds every package of the build"
    if _read_cgo_imports(runtime) != ():
        return RAN_WITHOUT_CGO
    return ""


def _split(purl: Any) -> Tuple[str, str]:
    """The lower-case module path and the version of a golang purl, or two
    empty strings."""
    if not isinstance(purl, str) or not purl.lower().startswith(_PURL_PREFIX):
        return "", ""
    path = comparable_purl(purl)[len(_PURL_PREFIX) :].lower()
    at = path.find("@", path.rfind("/") + 1)
    return (path[:at], path[at + 1 :]) if at != -1 else (path, "")


def read_build(report: Mapping[str, Any]) -> GoBuild:
    """The modules a golem report lists.

    The list is complete only when ``runtime.modulesComplete`` is ``true``,
    no diagnostic names a module that was left out, and every entry could be
    read, those of ``runtime.cgoOnlyImports`` included. An older report has no
    such field. In a joined report the field can be that of one module, so an
    error in a package then counts as well."""
    runtime = report.get("runtime")
    runtime = runtime if isinstance(runtime, dict) else {}
    listed = report.get("modules")
    listed = listed if isinstance(listed, list) else []
    complete = runtime.get("modulesComplete") is True and 0 < len(listed) <= MAX_MODULES
    cgo_imports = _read_cgo_imports(runtime)
    complete = complete and cgo_imports is not None
    kinds = _diagnostic_kinds(report)
    roots = report.get("rootModules")
    joined = isinstance(roots, list) and len(roots) > 1
    if kinds & _NOT_LOADED or (joined and kinds & _NOT_ANALYZED):
        complete = False
    modules: Dict[str, Set[str]] = {}
    built: Set[str] = set()
    for entry in listed[:MAX_MODULES] if complete else []:
        path = entry.get("path") if isinstance(entry, dict) else None
        if not isinstance(path, str) or not path or len(path) > MAX_PATH_LENGTH:
            complete = False
            break
        # A replaced module is in the BOM under its own name or under that
        # of the module that stands in for it.
        for module in (entry, entry.get("replace")):
            if not isinstance(module, dict):
                continue
            version = str(module.get("version") or "").lower()
            for name in (module.get("path"), _split(module.get("purl"))[0]):
                if isinstance(name, str) and 0 < len(name) <= MAX_PATH_LENGTH:
                    modules.setdefault(name.lower(), set()).add(version)
        # The build holds the code of the replacement, not of the original.
        code = entry.get("replace") or entry
        if isinstance(code, dict) and isinstance(code.get("path"), str) and code.get("version"):
            built.add(component_key(f"{_PURL_PREFIX}{code['path']}@{code['version']}"))
    platform = [
        part
        for part in (runtime.get("targetGoos"), runtime.get("targetGoarch"))
        if isinstance(part, str) and _PLATFORM.match(part)
    ]
    target = ["/".join(platform)] if len(platform) == 2 else []
    if runtime.get("cgoEnabled") is False:
        target.append(WITHOUT_CGO)
    return GoBuild(
        modules=modules if complete else {},
        complete=complete,
        target=", ".join(target),
        cgo_imports=(cgo_imports or ()) if complete else (),
        built=frozenset(built) if complete and runtime.get("tests") is False else frozenset(),
    )


def _declared_in_module_file(component: Mapping[str, Any]) -> bool:
    """Whether the component comes from a file that lists modules."""
    properties = component.get("properties")
    for prop in properties if isinstance(properties, list) else []:
        if not isinstance(prop, dict):
            continue
        name, value = prop.get("name"), prop.get("value")
        if name in ("SrcFile", "internal:SrcFile") and isinstance(value, str):
            if value.replace("\\", "/").rsplit("/", 1)[-1] in _MODULE_FILES:
                return True
    return False


def _found_in_binary(component: Mapping[str, Any]) -> bool:
    evidence = component.get("evidence")
    identity = evidence.get("identity") if isinstance(evidence, dict) else None
    for entry in identity if isinstance(identity, list) else [identity]:
        methods = entry.get("methods") if isinstance(entry, dict) else None
        for method in methods if isinstance(methods, list) else []:
            if isinstance(method, dict) and method.get("technique") == "binary-analysis":
                return True
    return False


def component_key(purl: str) -> str:
    """The form a component is looked up in. Two tools can write one module
    in different case or encoding."""
    return comparable_purl(purl).lower()


def modules_in_build(builds: Iterable[GoBuild]) -> Set[str]:
    """The Go modules that golem lists in one of its builds, by
    :func:`component_key`. A report that may lack modules, or that includes
    those of the tests, names none."""
    return {key for build in builds for key in build.built}


def not_in_build(
    builds: Iterable[GoBuild], documents: Iterable[Tuple[str, Any]]
) -> Dict[str, List[str]]:
    """The Go components that are in no build golem analyzed, by
    :func:`component_key`, with the platforms of those builds.

    ``documents`` are the BOM files of the scan with their parsed content. A
    component is left out when

    - any of the builds holds its module, whichever project the build is of,
      or would hold it with cgo;
    - a document that lists it belongs to no build, or to one whose module
      list may lack something;
    - a post-build BOM lists it, an npm package ships it, or it was read
      from a binary;
    - it is the scanned project, or part of the Go distribution. Go reserves
      paths without a dot in the first element for the latter.
    """
    builds = list(builds)
    if not any(build.complete for build in builds):
        return {}
    absent: Dict[str, List[str]] = {}
    kept: Set[str] = set()
    for name, document in documents:
        covering = [build for build in builds if build.covers(name)]
        answered = bool(covering) and all(build.complete for build in covering)
        answered = answered and not is_post_build(document)
        targets = [build.target for build in covering if build.target]
        metadata = document.get("metadata") if isinstance(document, dict) else None
        root = metadata.get("component") if isinstance(metadata, dict) else None
        if isinstance(root, dict) and _split(root.get("purl"))[0]:
            kept.add(component_key(root["purl"]))
        for component in bom_components(document):
            path, version = _split(component.get("purl"))
            if not path:
                continue
            key = component_key(component["purl"])
            if key in kept:
                continue
            declared = _declared_in_module_file(component)
            if (
                not answered
                or "." not in path.split("/", 1)[0]
                or shipping_packages(component)
                or _found_in_binary(component)
                or any(build.holds(path, version, declared) for build in builds)
            ):
                kept.add(key)
                continue
            named = absent.setdefault(key, [])
            named.extend(t for t in targets if t not in named)
    return {
        key: sorted(targets)[:MAX_TARGETS] for key, targets in absent.items() if key not in kept
    }


def build_targets(finding: Any) -> Optional[List[str]]:
    """The platforms a finding document names for the builds that do not hold
    its module, or None when it does not say that the module is absent. The
    document can come from anywhere, so any other text is dropped."""
    exploitability = finding.get("exploitability") if isinstance(finding, Mapping) else None
    named = exploitability.get("not_in_build") if isinstance(exploitability, Mapping) else None
    if not isinstance(named, list):
        return None
    return [t for t in named[:MAX_TARGETS] if isinstance(t, str) and _TARGET.match(t)]


def build_label(finding: Any) -> str:
    """``not in this build (linux/amd64)``, or an empty string when the
    finding does not say so."""
    targets = build_targets(finding)
    if targets is None:
        return ""
    return f"{LABEL} ({'; '.join(targets)})" if targets else LABEL


def build_sentence(finding: Any) -> str:
    """What the label means, for the pages that explain a finding."""
    targets = build_targets(finding)
    if targets is None:
        return ""
    where = f" ({'; '.join(targets)})" if targets else ""
    return (
        f"The module is declared by the project, but it is not among the modules of the "
        f"build golem loaded{where}. This says nothing about a build for another platform or with other "
        "build settings."
    )
