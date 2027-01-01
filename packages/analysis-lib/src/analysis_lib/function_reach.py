"""Paths from the project's code to the functions an advisory names.

Some publishers name the functions a vulnerability is in, and
``vdb.lib.affected_packages`` returns them for one component. golem's call
graph shows which functions the project's code can call, through any number
of dependencies. This module joins the two.

A path counts only when it ends at a listed function. One that ends at a
helper such a function calls does not: the path then comes from another caller
of the helper, which says nothing about the listed function.

Only a path says anything. The lists miss functions, and call graphs miss
calls through reflection, plugins and some interfaces, so the absence of a
path is never an answer and no caller may read it as one.

The standard library is one component for some 200 packages, so its use says
nothing about one advisory. :func:`standard_reach` compares the packages an
advisory names with those the project and its dependencies reach, and with
those that are compiled into the build at all.

Reports and findings are untrusted. What a finding repeats of a path has a
limit, and what is read back from a finding document is checked.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import (
    AbstractSet,
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from analysis_lib.go_build import RAN_WITHOUT_CGO
from analysis_lib.purls import comparable_purl

LABEL = "vulnerable function reached"

#: The most steps of a path a finding holds. A longer path keeps both ends.
MAX_STEPS = 32
MAX_NAME_LENGTH = 512
#: The most packages of the standard library a finding names.
MAX_PACKAGES = 20

STDLIB = "stdlib"
_PURL_PREFIX = "pkg:golang/"
#: The package of the standard library that only a build with cgo has.
_CGO_RUNTIME = "runtime/cgo"


def go_component(purl: Any) -> Tuple[str, str]:
    """The lower-case module path and the version of a golang purl, or two
    empty strings."""
    if not isinstance(purl, str) or not purl.lower().startswith(_PURL_PREFIX):
        return "", ""
    path = comparable_purl(purl)[len(_PURL_PREFIX) :].lower()
    at = path.find("@", path.rfind("/") + 1)
    return (path[:at], path[at + 1 :]) if at != -1 else (path, "")


def _plain_version(version: str) -> str:
    return version.lower().removeprefix("v")


def go_function_name(name: str, receiver: str) -> str:
    """The name the Go vulnerability database gives a function: ``Func`` or
    ``Type.Method``, without the pointer and the type arguments."""
    name = name.split("[", 1)[0]
    receiver = receiver.lstrip("*").split("[", 1)[0].rsplit(".", 1)[-1]
    return f"{receiver}.{name}" if receiver else name


def _is_init(name: str) -> bool:
    """Whether Go runs the function because the package is imported."""
    return name == "init" or name.startswith("init#")


@dataclass
class GoFunction:
    """One node of a call graph."""

    symbol: str
    name: str
    receiver: str = ""
    package: str = ""
    #: The lower-case path of the module, empty for the standard library.
    module: str = ""
    #: The versions the module is known by: its own and its replacement's.
    versions: Tuple[str, ...] = ()
    standard: bool = False
    #: Part of the scanned project.
    own: bool = False
    file: Any = None
    line: Optional[int] = None


@dataclass
class FunctionMatch:
    """A path from the project's code to a function of an advisory."""

    #: The function the advisory lists.
    function: str
    #: The steps from the project's code to the end of the path.
    path: List[Dict[str, Any]] = field(default_factory=list)
    #: The steps left out of the middle of a long path.
    omitted: int = 0

    def to_dict(self) -> Dict[str, Any]:
        document: Dict[str, Any] = {"function": self.function, "path": self.path}
        if self.omitted:
            document["omitted"] = self.omitted
        return document


class CallGraph:
    """The functions of one report and the calls between them.

    ``edges`` maps the index of a function to the functions it calls.
    ``relative`` turns a file name of the report into the one a finding may
    show, or into None. The search from the project's code runs once, when
    the first advisory asks.

    ``standard_uses`` are the packages of the standard library the project's
    source uses, or None when golem ran without the standard library.
    ``live`` are the packages golem's dispatch-aware graph reaches, or None
    when it has no such verdict. ``live_standard`` are the packages of the
    standard library in the same graph, or None when golem does not list
    them. ``missing`` says why a package that the report does not hold may be
    in the build, and is empty when the report holds them all. ``cgo`` is
    False when golem ran without cgo."""

    def __init__(
        self,
        functions: Sequence[GoFunction],
        edges: Mapping[int, List[int]],
        goos: str = "",
        goarch: str = "",
        relative: Optional[Callable[[Any], Optional[str]]] = None,
        standard_uses: Optional[Iterable[str]] = None,
        live: Optional[AbstractSet[str]] = None,
        live_standard: Optional[AbstractSet[str]] = None,
        missing: str = "",
        cgo: bool = True,
    ) -> None:
        self.functions = functions
        self.edges = edges
        self.platform = {"goos": goos, "goarch": goarch}
        self._relative = relative or (lambda value: None)
        self._standard_uses = standard_uses
        self._live = live
        self._live_standard = live_standard
        self._missing = missing
        self._cgo = cgo
        self._standard: Optional[Set[str]] = None
        self._came_from: Optional[Dict[int, Optional[int]]] = None
        self._depth: Dict[int, int] = {}
        self._packages: Optional[Dict[str, List[int]]] = None

    def _reached(self) -> Dict[int, Optional[int]]:
        """Each function the project's code reaches, with its caller on a
        shortest path. The project's own functions have none."""
        if self._came_from is None:
            came: Dict[int, Optional[int]] = {
                index: None for index, function in enumerate(self.functions) if function.own
            }
            self._depth = dict.fromkeys(came, 0)
            queue = deque(came)
            while queue:
                index = queue.popleft()
                for called in self.edges.get(index, ()):
                    if called not in came:
                        came[called] = index
                        self._depth[called] = self._depth[index] + 1
                        queue.append(called)
            self._came_from = came
        return self._came_from

    def _of_package(self, path: str) -> List[int]:
        if self._packages is None:
            self._packages = {}
            for index, function in enumerate(self.functions):
                self._packages.setdefault(function.package.lower(), []).append(index)
        return self._packages.get(path.lower(), [])

    def _applies(self, package: Mapping[str, Any]) -> bool:
        """Whether the package is affected on the platform of the report."""
        return all(
            not package.get(key) or not value or value in package[key]
            for key, value in self.platform.items()
        )

    def _listed(self, module: str, version: str, packages: Iterable[Any]) -> List[int]:
        """The functions the advisory names. A package without a list is
        affected as a whole, so each of its functions counts except the
        initialization, which every import runs."""
        found: List[int] = []
        for package in packages:
            if not isinstance(package, Mapping) or not isinstance(package.get("path"), str):
                continue
            if not self._applies(package):
                continue
            names = package.get("functions")
            for index in self._of_package(package["path"]):
                function = self.functions[index]
                if not _belongs(function, module, version):
                    continue
                name = go_function_name(function.name, function.receiver)
                if name in names if names else not _is_init(name):
                    found.append(index)
        return found

    def standard_packages(self) -> Set[str]:
        """The packages of the standard library that the project or a
        dependency it reaches uses, in lower case. Empty when golem ran
        without the standard library.

        golem's dispatch-aware graph follows calls through interfaces and
        lists what it reaches, except in older versions. The calls of the
        report are followed as well. A dependency then counts as it does for
        its own reach: by its package, when the dispatch-aware graph reaches
        that. The initialization of a package is not followed, since every
        import runs it."""
        if self._standard is None:
            self._standard = set()
            if self._standard_uses is not None:
                seen = {i for i, function in enumerate(self.functions) if self._starts(function)}
                queue = list(seen)
                while queue:
                    for called in self.edges.get(queue.pop(), ()):
                        if called not in seen and not _is_init(self.functions[called].name):
                            seen.add(called)
                            queue.append(called)
                self._standard.update(path.lower() for path in self._standard_uses)
                self._standard.update(path.lower() for path in self._live_standard or ())
                self._standard.update(
                    self.functions[index].package.lower()
                    for index in seen
                    if self.functions[index].standard
                )
        return self._standard

    def _starts(self, function: GoFunction) -> bool:
        if function.own or function.standard:
            return function.own
        live = self._live is None or function.package in self._live
        return live and not _is_init(function.name)

    def reached_standard(self, packages: Iterable[Any]) -> Set[str]:
        """The paths among ``packages`` that are reached and affected on the
        platform of the report."""
        used = self.standard_packages()
        return {
            package["path"]
            for package in packages
            if _has_path(package) and package["path"].lower() in used and self._applies(package)
        }

    def standard_gap(self, packages: Iterable[Any]) -> str:
        """Why the report cannot say that the build uses none of
        ``packages``, or an empty string when it holds none of them and lacks
        nothing."""
        if self._standard_uses is None or not any(f.standard for f in self.functions):
            return "golem ran without the standard library"
        for package in filter(_has_path, packages):
            path = package["path"][:80]
            if self._of_package(package["path"]):
                if not self._applies(package):
                    return f"{path} is affected on another platform than the one golem analyzed"
                if self._live_standard is None:
                    return (
                        f"{path} is compiled into the build, and golem's call graph does not "
                        "follow calls through interfaces"
                    )
                return (
                    f"{path} is compiled into the build, and golem found no call to it but can "
                    "miss some, such as those through reflection"
                )
            if self._missing:
                return self._missing
            if not self._cgo and package["path"].lower() == _CGO_RUNTIME:
                return RAN_WITHOUT_CGO
            if self._lacks_internal(package["path"]):
                return f"the Go version golem ran with may not have the internal package {path}"
        return ""

    def _lacks_internal(self, path: str) -> bool:
        """Whether the package is an internal one that the report does not
        hold, although it holds the packages that can import it."""
        parent, found, _ = f"/{path.lower()}/".partition("/internal/")
        if not found or self._of_package(path):
            return False
        return any(f"/{name}/".startswith(f"{parent}/") for name in self._packages or ())

    def _nearest(self, candidates: Iterable[int]) -> Optional[int]:
        reached = self._reached()
        return min(
            (index for index in candidates if index in reached),
            key=lambda index: (self._depth[index], self.functions[index].symbol),
            default=None,
        )

    def match(self, purl: str, packages: Optional[Iterable[Any]]) -> Optional[FunctionMatch]:
        """The shortest path for one component and the packages an advisory names
        for it, or None. None also stands for "nothing to compare"."""
        module, version = go_component(purl)
        if not module or not packages:
            return None
        end = self._nearest(self._listed(module, version, packages))
        return None if end is None else self._found(end)

    def _found(self, end: int) -> FunctionMatch:
        reached = self._reached()
        indexes: List[int] = []
        step: Optional[int] = end
        while step is not None:
            indexes.append(step)
            step = reached[step]
        indexes.reverse()
        omitted = max(0, len(indexes) - MAX_STEPS)
        if omitted:
            half = MAX_STEPS // 2
            indexes = indexes[:half] + indexes[-half:]
        return FunctionMatch(
            function=self.functions[end].symbol[:MAX_NAME_LENGTH],
            path=[self._step(self.functions[index]) for index in indexes],
            omitted=omitted,
        )

    def _step(self, function: GoFunction) -> Dict[str, Any]:
        step: Dict[str, Any] = {"symbol": function.symbol[:MAX_NAME_LENGTH]}
        file = self._relative(function.file) if function.file else None
        if file and len(file) <= MAX_NAME_LENGTH:
            step["file"] = file
            if function.line:
                step["line"] = function.line
        return step


def _has_path(package: Any) -> bool:
    return isinstance(package, Mapping) and isinstance(package.get("path"), str)


def _belongs(function: GoFunction, module: str, version: str) -> bool:
    """Whether the function is code of the component.

    The project's own functions are left out: a scan of the affected module
    itself says nothing about who calls them. A build holds one version of a
    module, and the component can be another one. The standard library in the
    report is that of the Go version golem ran with."""
    if function.own:
        return False
    if module == STDLIB or function.standard:
        return module == STDLIB and function.standard
    if function.module != module:
        return False
    known = {_plain_version(known) for known in function.versions if known}
    return not known or not version or _plain_version(version) in known


def best_match(
    graphs: Iterable[CallGraph], purl: str, packages: Optional[Sequence[Any]]
) -> Optional[FunctionMatch]:
    """The match with the shortest path in any of the graphs."""
    found = [match for graph in graphs if (match := graph.match(purl, packages))]
    return min(
        found,
        key=lambda m: (len(m.path) + m.omitted, m.function),
        default=None,
    )


@dataclass
class StandardReach:
    """What golem's reports say about the standard library packages of one
    advisory. Neither field is set when the build holds none of them."""

    #: The packages the advisory names that are reached.
    packages: List[str] = field(default_factory=list)
    #: Why the reports cannot answer.
    not_assessed: str = ""


def is_standard_library(purl: Any) -> bool:
    return go_component(purl)[0] == STDLIB


def standard_reach(
    graphs: Iterable[CallGraph], packages: Optional[Sequence[Any]]
) -> StandardReach:
    """Which of the standard library packages an advisory names are reached
    in any of the graphs.

    A package that is compiled into the build and not reached is not
    assessed, because a call graph misses calls. Only a package that no build
    holds has nothing to run. golem reads the standard library of the Go
    version it ran with. A public package stays in every later version, but
    an internal one can have moved, and golem then looked for a package that
    is not there."""
    graphs = list(graphs)
    if not packages:
        return StandardReach(
            not_assessed="the advisory data names no package of the standard library"
        )
    reached = {
        path[:MAX_NAME_LENGTH] for graph in graphs for path in graph.reached_standard(packages)
    }
    if reached:
        return StandardReach(packages=sorted(reached)[:MAX_PACKAGES])
    if not graphs:
        return StandardReach(not_assessed="golem ran without the standard library")
    gaps = (graph.standard_gap(packages) for graph in graphs)
    return StandardReach(not_assessed=next(filter(None, gaps), ""))


# --- what a finding document says --------------------------------------------


def function_match(finding: Any) -> Optional[Dict[str, Any]]:
    """The match a finding document holds, or None. The document can come from
    anywhere, so whatever does not have the written form is dropped."""
    exploitability = finding.get("exploitability") if isinstance(finding, Mapping) else None
    found = (
        exploitability.get("vulnerable_function") if isinstance(exploitability, Mapping) else None
    )
    if not isinstance(found, Mapping):
        return None
    function, path = found.get("function"), found.get("path")
    if not isinstance(function, str) or not isinstance(path, list):
        return None
    steps = []
    for step in path[:MAX_STEPS]:
        if not isinstance(step, Mapping) or not isinstance(step.get("symbol"), str):
            return None
        file, line = step.get("file"), step.get("line")
        steps.append(
            {
                "symbol": step["symbol"][:MAX_NAME_LENGTH],
                "file": file[:MAX_NAME_LENGTH] if isinstance(file, str) else None,
                "line": line if isinstance(line, int) and not isinstance(line, bool) else None,
            }
        )
    omitted = found.get("omitted")
    return {
        "function": function[:MAX_NAME_LENGTH],
        "path": steps,
        "omitted": omitted if isinstance(omitted, int) and omitted > 0 else 0,
    }


def match_label(finding: Any) -> str:
    return LABEL if function_match(finding) else ""


def match_sentence(finding: Any) -> str:
    """What the match means, for the pages that explain a finding."""
    found = function_match(finding)
    if not found:
        return ""
    steps = len(found["path"]) + found["omitted"]
    return (
        f"golem's call graph has a path of {steps} functions from the project's code to "
        f"{found['function']}, which the advisory names."
    )


def reached_packages(finding: Any) -> List[str]:
    """The standard library packages of the advisory a finding document says
    are reached, checked like :func:`function_match`."""
    exploitability = finding.get("exploitability") if isinstance(finding, Mapping) else None
    found = (
        exploitability.get("vulnerable_packages") if isinstance(exploitability, Mapping) else None
    )
    if not isinstance(found, list) or not all(isinstance(name, str) for name in found):
        return []
    return [name[:MAX_NAME_LENGTH] for name in found[:MAX_PACKAGES]]


def package_sentence(finding: Any) -> str:
    """What the reached packages mean, for the pages that explain a finding."""
    names = reached_packages(finding)
    if not names:
        return ""
    return (
        f"golem reaches code of {', '.join(names)}, which the advisory names, from the project "
        "or a dependency it uses. It has no path to a function the advisory names."
    )


def path_lines(finding: Any) -> List[str]:
    """The path as text, one line for each step."""
    found = function_match(finding)
    if not found:
        return []
    lines = []
    for step in found["path"]:
        place = f"{step['file']}:{step['line']}" if step["line"] else step["file"]
        lines.append(step["symbol"] + (f" ({place})" if place else ""))
    if found["omitted"]:
        lines.insert(MAX_STEPS // 2, f"... {found['omitted']} more ...")
    return lines


__all__: List[str] = [
    "LABEL",
    "MAX_STEPS",
    "CallGraph",
    "FunctionMatch",
    "GoFunction",
    "StandardReach",
    "best_match",
    "function_match",
    "go_function_name",
    "is_standard_library",
    "match_label",
    "match_sentence",
    "package_sentence",
    "path_lines",
    "reached_packages",
    "standard_reach",
]
