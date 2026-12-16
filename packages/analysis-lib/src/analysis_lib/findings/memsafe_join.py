"""The joins between memory-safety findings, advisories and reach records.

Two joins live here, both pure functions of the evidence records and the
advisory entry, with no grading in them:

* the CWE relation an advisory is corroborated by (:func:`cwes_related`),
  with the explicit parent table it reads, and the affected functions an
  advisory names (:func:`advisory_functions`);
* the path from an entry point to a finding's function
  (:class:`ReachIndex`), read from the usage, callsite and reached-flow
  records the source analyzers wrote.

What the usage and callsite records say is narrower than a call graph, and
the join is written for that. atom's usages slice lists the calls whose
arguments carry data from a parameter or a local (``invokedCalls``), and its
callsites slice lists resolved library calls; a call with no argument, or
with a literal, appears in neither. A path built from those records is
therefore a path atom stated, never a statement that no other path exists:
the join answers "a path from an entry point" when it finds one and says
nothing otherwise. A declaration of a function (the usage entry atom writes
for an ``extern`` prototype in each file that includes it) states no call and
joins nothing.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from analysis_lib.evidence import Evidence
from analysis_lib.findings.symbol_names import name_keys, symbol_matches
from analysis_lib.purls import comparable_purl

#: The CWEs that name a memory-safety defect class: the ones blint's
#: registered rules claim at the pinned commit, the parents of the bounds
#: classes (CWE-119 above all, the class most advisories use), and the
#: integer, null and bounds classes atom's memory-safety families name. An
#: advisory whose CWEs meet none of these is never corroborated, whatever
#: findings the component carries. The resource-exhaustion classes (CWE-401
#: and CWE-770 with its child CWE-789) are not here: most advisories with
#: them describe a denial of service, not a memory defect, and a finding of
#: that class says nothing the advisory lacks.
MEMORY_SAFETY_CWES = frozenset(
    {
        119,
        120,
        121,
        122,
        123,
        124,
        125,
        126,
        127,
        129,
        134,
        190,
        191,
        193,
        195,
        197,
        242,
        415,
        416,
        476,
        590,
        676,
        680,
        690,
        761,
        762,
        763,
        786,
        787,
        788,
        805,
        806,
        825,
    }
)

#: The direct parents of each class above in MITRE's Research Concepts
#: view (CWE view 1000), the hierarchy the CWE project publishes: CWE-119
#: is the parent of the out-of-bounds read and write classes CWE-125 and
#: CWE-787 and of CWE-786, CWE-788 and CWE-805; CWE-787 is the parent of
#: the classic, stack and heap overflows CWE-120, CWE-121 and CWE-122 and of
#: CWE-123; CWE-125 is the parent of the over-read and under-read classes
#: CWE-126 and CWE-127; CWE-763 is the parent of the invalid frees CWE-761
#: and CWE-762, and CWE-762 of CWE-590; CWE-825 is the parent of
#: CWE-416. Only edges the view states are listed, and only for classes
#: this module joins; a class with no entry has no parent here.
CWE_PARENTS: Dict[int, Tuple[int, ...]] = {
    120: (787,),
    121: (787,),
    122: (787,),
    123: (787,),
    124: (786, 787),
    125: (119,),
    126: (125,),
    127: (125, 786),
    416: (825,),
    590: (762,),
    761: (763,),
    762: (763,),
    786: (119,),
    787: (119,),
    788: (119,),
    805: (119,),
    806: (805,),
}


def cwe_ancestors(cwe: int) -> FrozenSet[int]:
    """Every class above ``cwe`` in :data:`CWE_PARENTS`, parents and
    their parents, without ``cwe`` itself."""
    found: Set[int] = set()
    pending = list(CWE_PARENTS.get(cwe, ()))
    while pending:
        parent = pending.pop()
        if parent in found:
            continue
        found.add(parent)
        pending.extend(CWE_PARENTS.get(parent, ()))
    return frozenset(found)


def cwes_related(finding_cwe: int, advisory_cwe: int) -> bool:
    """Whether a finding of ``finding_cwe`` corroborates an advisory of
    ``advisory_cwe``: the same class, or one of them an ancestor of the
    other in :data:`CWE_PARENTS` (a CWE-121 finding for a CWE-787 or
    CWE-119 advisory, and a CWE-787 finding, which is all blint's
    one-integer finding can say of a COPY-001 defect, for a CWE-121
    advisory). Siblings are not related: a stack overflow is not a heap
    overflow."""
    if finding_cwe == advisory_cwe:
        return True
    return advisory_cwe in cwe_ancestors(finding_cwe) or finding_cwe in cwe_ancestors(advisory_cwe)


def advisory_functions(value: Any) -> List[str]:
    """The function names an advisory entry's ``affected_symbols`` names.

    The database writes affected functions and affected modules into one
    list (one name per line in its text column, a list on a search hit), so
    an entry that is not spelled like a function is dropped: a name with a
    hyphen, a path separator or a space (``print-radius``, ``lib/foo.c``)
    is a module or a file. An entry that reads as a function and is a
    module (``zlib``) cannot be told apart and narrows the join like a
    function. An advisory that names only modules names no function, and
    the join then does not narrow by function at all."""
    if isinstance(value, str):
        parts: Iterable[Any] = value.splitlines()
        if "\n" not in value and "\r" not in value:
            parts = value.split(",") if "(" not in value else [value]
    elif isinstance(value, (list, tuple, set, frozenset)):
        parts = value
    else:
        return []
    names: List[str] = []
    for part in parts:
        text = str(part or "").strip()
        head = text.split("(", 1)[0].strip()
        if not head or any(char in head for char in "-/\\ \t"):
            continue
        if text not in names:
            names.append(text)
    return names


def _normal_file(value: Any) -> Optional[str]:
    """A file path in the form the joins compare: forward slashes, no
    leading ``./``."""
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip().replace("\\", "/").removeprefix("./")


def same_file(first: Any, second: Any) -> bool:
    """Whether two spellings name one source file: equal, or one is the
    other with directories in front (``/ci/build/vuln.c`` and ``vuln.c``,
    ``vendor/libx/libx.c`` and ``libx.c``), compared by whole path
    segments. A debug-info path from the build machine and the scan's
    relative path are two spellings of one file, never two files."""
    one = _normal_file(first)
    two = _normal_file(second)
    if one is None or two is None:
        return False
    if one == two:
        return True
    return one.endswith("/" + two) or two.endswith("/" + one)


#: The suffixes of the native source files the memory-safety producers
#: analyse. A reach record naming a file of another language (a Java route,
#: a JavaScript handler) is not about a native function, whatever the name
#: of one of its methods.
NATIVE_SOURCE_SUFFIXES = (
    ".c",
    ".h",
    ".cc",
    ".cpp",
    ".cxx",
    ".c++",
    ".hh",
    ".hpp",
    ".hxx",
    ".inl",
    ".ipp",
    ".tcc",
    ".m",
    ".mm",
    ".rs",
    ".go",
    ".s",
    ".asm",
)

#: The producers whose reach records can be about native code. dosai reads
#: .NET, and no other producer writes these record kinds for a native
#: function.
NATIVE_REACH_PRODUCERS = ("atom", "rusi", "golem")


def is_native_file(value: Any) -> bool:
    """Whether a file path has a native-source suffix."""
    path = _normal_file(value)
    return bool(path) and path.lower().endswith(NATIVE_SOURCE_SUFFIXES)


def record_files(record: Evidence) -> Set[str]:
    """Every file a reach record names, in its locations and its path."""
    files = set()
    for location in record.locations or []:
        text = _normal_file(location.file)
        if text:
            files.add(text)
    for node in record.path or []:
        text = _normal_file(node.file)
        if text:
            files.add(text)
    return files


@dataclass(eq=False)
class _Edge:
    """One stated call: the function it is in, the callee name as
    written, the place of the call and the record that states it."""

    caller: str
    caller_file: Optional[str]
    callee: str
    line: Optional[int]
    record: Evidence


@dataclass
class JoinedReach:
    """What joined one finding: the records that back the answer (the flow
    records naming its function, the usage and callsite records of the
    chain from a root), the places on that path (file and line, for the
    entry points that sit on it) and whether any flow joined by file as
    well as by name."""

    records: List[Evidence] = field(default_factory=list)
    points: Set[Tuple[str, Optional[int]]] = field(default_factory=set)
    file_agreed: bool = False
    chain_root: Optional[str] = None

    def __bool__(self) -> bool:
        return bool(self.records)


def _native_record(record: Evidence) -> bool:
    """Whether a reach record can be about a native function: a producer
    that reads native code, and (when it names a file) a native file."""
    if record.producer.name not in NATIVE_REACH_PRODUCERS:
        return False
    files = record_files(record)
    return all(is_native_file(file) for file in files)


class ReachIndex:
    """The stated calls, the flows and the entry points of one scan's
    records, built once and read for every finding."""

    def __init__(self, records: Iterable[Any]) -> None:
        self.callers: Dict[str, List[_Edge]] = {}
        self.definitions: Dict[str, List[Evidence]] = {}
        self.flows: List[Evidence] = []
        self.entry_points: List[Evidence] = []
        self.covered: List[Tuple[Set[str], str]] = []
        for record in records:
            if not isinstance(record, Evidence):
                continue
            if record.kind == "entry-point" and record.producer.name != "dosai":
                self.entry_points.append(record)
                continue
            if record.kind not in ("usage", "callsite", "reached-flow"):
                continue
            if record.polarity != "positive" or not _native_record(record):
                continue
            self.covered.append((record_files(record), record.producer.name))
            if record.kind == "reached-flow":
                self.flows.append(record)
            elif record.kind == "usage":
                self._add_usage(record)
            else:
                self._add_callsite(record)

    def _add_edge(self, edge: _Edge) -> None:
        for key in name_keys(edge.callee):
            self.callers.setdefault(key, []).append(edge)

    def _add_usage(self, record: Evidence) -> None:
        location = record.locations[0] if record.locations else None
        if location is None or not location.method:
            return
        for key in name_keys(location.method):
            self.definitions.setdefault(key, []).append(record)
        attributes = record.attributes if isinstance(record.attributes, Mapping) else {}
        for call in attributes.get("invokedCalls") or []:
            if not isinstance(call, Mapping) or not call.get("name"):
                continue
            line = call.get("line")
            self._add_edge(
                _Edge(
                    caller=location.method,
                    caller_file=_normal_file(location.file),
                    callee=str(call["name"]),
                    line=line if isinstance(line, int) else None,
                    record=record,
                )
            )

    def _add_callsite(self, record: Evidence) -> None:
        attributes = record.attributes if isinstance(record.attributes, Mapping) else {}
        location = record.locations[0] if record.locations else None
        if attributes.get("kind") != "call" or location is None or not location.method:
            return
        callee = attributes.get("path") or attributes.get("resolvedMethod")
        if not callee:
            return
        self._add_edge(
            _Edge(
                caller=location.method,
                caller_file=_normal_file(location.file),
                callee=str(callee),
                line=location.line,
                record=record,
            )
        )

    def _callers_of(self, name: str) -> List[_Edge]:
        keys = set(name_keys(name))
        keys.update(key[1:] for key in list(keys) if key.startswith("_") and len(key) > 1)
        found: List[_Edge] = []
        seen: Set[int] = set()
        for key in sorted(keys):
            for edge in self.callers.get(key, ()):
                if id(edge) not in seen and symbol_matches(name, edge.callee):
                    seen.add(id(edge))
                    found.append(edge)
        return found

    def _definitions_of(self, name: str, file: Optional[str]) -> List[Evidence]:
        keys = set(name_keys(name))
        keys.update(key[1:] for key in list(keys) if key.startswith("_") and len(key) > 1)
        found: List[Evidence] = []
        seen: Set[int] = set()
        for key in sorted(keys):
            for record in self.definitions.get(key, ()):
                location = record.locations[0]
                if id(record) in seen or not symbol_matches(name, location.method):
                    continue
                seen.add(id(record))
                if file is not None and not same_file(location.file, file):
                    continue
                found.append(record)
        return found

    def covers(self, file: Optional[str]) -> List[str]:
        """The producers whose reach records name ``file``."""
        names: List[str] = []
        if file is None:
            return names
        for files, producer in self.covered:
            if producer not in names and any(same_file(file, other) for other in files):
                names.append(producer)
        return names

    def entry_points_on(self, points: Iterable[Tuple[str, Optional[int]]]) -> List[Evidence]:
        """The entry-point records with a place among ``points``: the node
        identity of the path, the file and the line, not a shared file or
        component."""
        wanted = list(points)
        found: List[Evidence] = []
        for record in self.entry_points:
            for location in record.locations or []:
                if any(
                    line is not None and location.line == line and same_file(location.file, file)
                    for file, line in wanted
                ):
                    found.append(record)
                    break
        return found

    def join(
        self, function: Optional[str], finding_file: Optional[str], components: Set[str]
    ) -> JoinedReach:
        """The reach records that join one finding's function.

        A reached-flow record joins when one of its nodes is the function,
        in the finding's file when both name one (or through the component
        the finding belongs to); the usage and callsite records join when a
        chain of stated calls leads from a root to the function, a root
        being ``main`` or a function an entry point is placed at. A
        function that is itself ``main`` is a root. A bare caller with no
        root above it joins nothing, and neither does a declaration."""
        joined = JoinedReach()
        if not function:
            return joined
        self._join_flows(function, finding_file, components, joined)
        self._join_chain(function, finding_file, joined)
        return joined

    def _join_flows(
        self,
        function: str,
        finding_file: Optional[str],
        components: Set[str],
        joined: JoinedReach,
    ) -> None:
        for record in self.flows:
            purl_hit = bool(components) and bool(
                {comparable_purl(purl) for purl in record.subject.purls} & components
            )
            for node in record.path or []:
                names = [name for name in (node.method, node.symbol) if name]
                if not any(symbol_matches(function, name) for name in names):
                    continue
                node_file = _normal_file(node.file)
                if finding_file is not None and node_file is not None:
                    agreed = same_file(finding_file, node_file)
                    if not agreed and not purl_hit:
                        continue
                elif finding_file is not None or node_file is not None:
                    # One side names a file and the other does not: only the
                    # component the finding belongs to can tie them.
                    agreed = False
                    if not purl_hit:
                        continue
                else:
                    agreed = False
                joined.records.append(record)
                joined.file_agreed = joined.file_agreed or agreed
                for step in record.path or []:
                    file = _normal_file(step.file)
                    if file:
                        joined.points.add((file, step.line))
                break

    def _join_chain(self, function: str, finding_file: Optional[str], joined: JoinedReach) -> None:
        """Walk the stated calls back from ``function`` until a root, the
        shortest chain first."""
        start_defs = self._definitions_of(function, finding_file)
        start_points: Set[Tuple[str, Optional[int]]] = set()
        for record in start_defs:
            location = record.locations[0]
            file = _normal_file(location.file)
            if file:
                start_points.add((file, location.line))
        # A function that is the program's entry (``main``) or sits where an
        # entry point is placed is a root itself: nothing needs to call it.
        if start_defs and (_is_main(function) or self.entry_points_on(start_points)):
            joined.records.extend(start_defs)
            joined.points.update(start_points)
            joined.chain_root = function
            return
        queue: deque = deque([(function, [])])
        seen: Set[str] = {_canonical(function)}
        while queue:
            name, chain = queue.popleft()
            for edge in self._callers_of(name):
                caller_key = _canonical(edge.caller)
                steps = [*chain, edge]
                points = _points(steps)
                root = _is_main(edge.caller) or bool(self.entry_points_on(points))
                if root:
                    for step in steps:
                        if step.record not in joined.records:
                            joined.records.append(step.record)
                    joined.points.update(points)
                    joined.chain_root = edge.caller
                    return
                if caller_key in seen:
                    continue
                seen.add(caller_key)
                queue.append((edge.caller, steps))


def _canonical(name: str) -> str:
    """One name for a function however its symbol is spelled, for the
    walk's visited set: the longest of its spellings without the Mach-O
    underscore."""
    keys = sorted(name_keys(name), key=len, reverse=True)
    key = keys[0] if keys else name
    return key[1:] if key.startswith("_") and len(key) > 1 else key


def _is_main(name: str) -> bool:
    return symbol_matches(name, "main")


def _points(steps: Sequence[_Edge]) -> Set[Tuple[str, Optional[int]]]:
    """The places of a chain of calls: where each call is made and where
    each calling function is defined."""
    points: Set[Tuple[str, Optional[int]]] = set()
    for edge in steps:
        if edge.caller_file:
            points.add((edge.caller_file, edge.line))
            location = edge.record.locations[0] if edge.record.locations else None
            if location is not None and edge.record.kind == "usage":
                points.add((edge.caller_file, location.line))
    return points
