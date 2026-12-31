"""What the reachability analysis said about one project type's packages.

The reach axis of the exploitability assessment reads a :class:`ReachScope`:
which analyzers completed, which purls they put on an executed path, and
which purl types each analyzer covers. A value is ``likely`` for a purl a
covering analyzer reached, ``unknown`` for a purl absent from a non-empty
reached set - not observed, never refuted - and ``not_assessed`` when no
analyzer ran, failed, covered the purl type, or observed anything at all.
"""

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

from analysis_lib.evidence import Evidence
from analysis_lib.go_build import component_key
from analysis_lib.purls import comparable_purl, purl_type

#: Reach values for the three reachability outcomes. A reached package is
#: ``likely`` and not ``proven``: the analyzers show that code of the package
#: is on an executed path, not that the vulnerable function is.
#: ``REACH_FUNCTION`` is the value for a path to a function the advisory
#: names (:mod:`analysis_lib.function_reach`). A package
#: absent from a reached set is ``unknown``; ``unlikely`` and ``refuted`` would
#: claim the code is not reached, which an analyzer that records only what it
#: observed cannot show.
REACH_REACHED = "likely"
REACH_FUNCTION = "proven"
REACH_NOT_OBSERVED = "unknown"
REACH_NOT_ASSESSED = "not_assessed"
#: A Go module that is not in the build golem analyzed. golem read the whole
#: build, so this is more than not observed. It is not ``refuted``, because
#: another build of the same project can hold the module.
REACH_NOT_IN_BUILD = "unlikely"

#: The purl type each language tool's reachables slice covers. atom's depend
#: on the slice files it produced and are carried by the scope.
TOOL_PURL_TYPES = {
    "golem": frozenset({"golang"}),
    "rusi": frozenset({"cargo"}),
    "dosai": frozenset({"nuget"}),
    "kosi": frozenset({"maven"}),
}

_purl_type = purl_type


def reached_by_analyzer(records: Iterable[Evidence]) -> Dict[str, Dict[str, Set[str]]]:
    """What each producer's reached-counted records put on an executed path.

    The grouping is built from every record the caller holds, in one pass,
    and the records are never deduplicated against each other across
    producers: a purl two producers both reached stays in both of their
    sets, so a set that stands for a full read of the evidence store is
    built from all of it. Records that do not count as reached evidence per
    :func:`analysis_lib.reachability.counts_as_reached` (negative ones, the
    kinds outside :data:`analysis_lib.reachability.REACHED_COUNTED_KINDS`,
    and those stating Low confidence) never enter the sets.

    Each entry carries the purls under ``purls`` and the purl types the
    scope should treat the producer as covering under ``types``. The
    language tools cover one ecosystem each (:data:`TOOL_PURL_TYPES`) and
    carry no types here; atom's come from the reachables file prefix of its
    records' source (:data:`analysis_lib.reachability.ATOM_SLICE_PURL_TYPES`),
    and a prefix that is not known contributes the purl types the records
    with it carry.
    """
    from analysis_lib.reachability import ATOM_SLICE_PURL_TYPES, counts_as_reached

    result: Dict[str, Dict[str, Set[str]]] = {}
    for record in records:
        if not counts_as_reached(record):
            continue
        name = record.producer.name
        entry = result.setdefault(name, {"purls": set(), "types": set()})
        entry["purls"].update(record.subject.purls)
        if name == "atom":
            mapped = ATOM_SLICE_PURL_TYPES.get(record.source.split("-reachables", 1)[0].lower())
            if mapped:
                entry["types"].add(mapped)
            else:
                entry["types"] |= {t for t in map(_purl_type, record.subject.purls) if t}
    return result


@dataclass
class ReachScope:
    """What the reachability analysis said about the components of one
    project type's scan.

    ``analyzers`` are the names of the analyzers whose slices the scan read
    (status completed) and ``reached`` the purls those slices put on an
    executed path. ``succeeded`` is False when the reachability engine failed
    or never ran, whatever slices are on disk.

    A finding is graded only against analyzers that cover its purl type. The
    language tools each cover one ecosystem (:data:`TOOL_PURL_TYPES`);
    ``analyzer_types`` names the purl types of the other analyzers (atom's
    slice files decide them). ``reached_by`` holds the purls each analyzer
    reached: an analyzer it does not name, or names with an empty set,
    observed nothing. Only when ``reached_by`` is not given at all does the
    single ``reached`` set stand for every analyzer.

    ``gaps`` maps the comparable purl of a package to why the analyzers could
    not have seen every use of it, for instance because they read only part of
    the source. Such a package that nothing reached is ``not_assessed``, since
    ``unknown`` would claim that its uses were looked for.

    ``not_in_build`` holds the Go components that are in no build golem
    analyzed, from :func:`analysis_lib.go_build.not_in_build`, and
    ``built`` the Go modules that are in one, from
    :func:`analysis_lib.go_build.modules_in_build`.
    """

    analyzers: List[str] = field(default_factory=list)
    reached: Set[str] = field(default_factory=set)
    succeeded: bool = False
    analyzer_types: Dict[str, Set[str]] = field(default_factory=dict)
    reached_by: Optional[Dict[str, Set[str]]] = None
    gaps: Dict[str, str] = field(default_factory=dict)
    not_in_build: Dict[str, List[str]] = field(default_factory=dict)
    built: Set[str] = field(default_factory=set)
    _reached_cmp: Optional[Dict[str, Set[str]]] = field(
        default=None, init=False, repr=False, compare=False
    )

    def covering_analyzers(self, ref: str) -> List[str]:
        """The completed analyzers that cover the purl type of ``ref``."""
        purl_type = _purl_type(ref)
        covering = []
        for name in self.analyzers:
            types = self.analyzer_types.get(name)
            if types is None:
                types = TOOL_PURL_TYPES.get(name, frozenset())
            if purl_type in types:
                covering.append(name)
        return sorted(covering)

    def _reached_of(self, name: str) -> Set[str]:
        if self._reached_cmp is None:
            self._reached_cmp = {}
        if name not in self._reached_cmp:
            if self.reached_by is None:
                source = self.reached
            else:
                source = self.reached_by.get(name) or set()
            self._reached_cmp[name] = {comparable_purl(p) for p in source}
        return self._reached_cmp[name]

    def reaches(self, ref: str, analyzers: Optional[List[str]] = None) -> bool:
        target = comparable_purl(ref)
        names = self.analyzers if analyzers is None else analyzers
        return any(target in self._reached_of(name) for name in names)

    def absent_from_build(self, ref: str) -> Optional[List[str]]:
        """The platforms of the builds that do not hold ``ref``, or None when
        it may be in one of them. Any analyzer that reached it, covering or
        not, shows that it is there."""
        targets = self.not_in_build.get(component_key(ref)) if self.not_in_build else None
        if targets is None or self.reaches(ref):
            return None
        target = comparable_purl(ref)
        if any(comparable_purl(purl) == target for purl in self.reached):
            return None
        return targets

    def in_build(self, ref: str) -> bool:
        """Whether golem lists this version of the Go module in a build."""
        return bool(self.built) and component_key(ref) in self.built

    def gap(self, ref: str) -> str:
        """Why the analyzers may have missed a use of ``ref``, or ""."""
        return self.gaps.get(comparable_purl(ref), "")

    def observed(self, analyzers: List[str]) -> bool:
        """Whether any of ``analyzers`` reached something at all."""
        return any(self._reached_of(name) for name in analyzers)


def assess_reach(scope: Optional[ReachScope], ref: str) -> Tuple[str, List[str]]:
    """The ``reach`` value for ``ref`` under ``scope``, with the covering
    analyzers whose reached set was consulted.

    ``not_assessed`` when no analyzer ran or the run failed, when no
    completed analyzer covers the purl type of ``ref``, when the scope names a
    gap for a ref nothing reached, or when the covering
    analyzers observed nothing at all (a run that found nothing cannot be
    told from one that saw nothing). ``likely`` when the ref is in a covering
    analyzer's reached set. ``unknown`` for a ref absent from a non-empty
    reached set: not observed, never refuted.
    """
    if scope is None or not scope.succeeded or not scope.analyzers:
        return REACH_NOT_ASSESSED, []
    covering = scope.covering_analyzers(ref)
    if not covering or not scope.observed(covering):
        return REACH_NOT_ASSESSED, []
    if scope.reaches(ref, covering):
        return REACH_REACHED, covering
    if scope.gap(ref):
        return REACH_NOT_ASSESSED, []
    return REACH_NOT_OBSERVED, covering


def reach_axis(scope: Optional[ReachScope], ref: str) -> str:
    """The ``reach`` value for the component ``ref`` under ``scope``."""
    return assess_reach(scope, ref)[0]
