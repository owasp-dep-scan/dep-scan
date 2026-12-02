"""Where a finding lives in a workspace: the units and projects behind it.

A finding carries no unit or project of its own. Its component is declared
by the BOM of one or more projects, each of which belongs to a unit (the
repository a workspace scan ran as a scan unit), and that is where it lives.
The same vulnerable package declared by two units is one finding with one
``dsf1`` id, because the fingerprint of an advisory finding hashes the rule
and the component and no file; the placement is what tells the two
declarations apart, so no reader merges them silently.

A finding with no component (a binary hardening finding, for one) is placed
by the unit whose directory its first location starts with. A finding that
neither rule places has no unit and no project, and a selector on a unit or
a project never matches it.

The placement is built from the component declarations of a scan, which the
store's ``component`` table holds and which the pipeline can read from the
BOMs before the store exists, so the gate of a running scan and ``depscan
query`` over a saved one place a finding the same way.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Tuple

from analysis_lib.findings.vdr_convert import comparable_purl

#: ``(unit, project type, project token)``; the unit is empty for a scan
#: that ran no units.
ProjectKey = Tuple[str, str, str]


@dataclass(frozen=True)
class Declaration:
    """One project's BOM declaring one component."""

    comparable: str
    unit: str
    project_type: str
    token: str

    @property
    def project(self) -> ProjectKey:
        return (self.unit, self.project_type, self.token)


@dataclass(frozen=True)
class FindingPlacement:
    """The units and projects one finding lives in."""

    projects: FrozenSet[ProjectKey] = frozenset()
    units: FrozenSet[str] = frozenset()

    @property
    def is_placed(self) -> bool:
        return bool(self.projects or self.units)


def project_matches(value: str, project: ProjectKey) -> bool:
    """Whether a ``project`` selector value names a project.

    A project is named by its token (``cdxgen-plugins-bin_thirdparty_cdxrs``),
    by its type and token (``rust/cdxgen-plugins-bin_thirdparty_cdxrs``), or by
    its unit, type and token joined the same way. The comparison is exact and
    case sensitive: tokens are the layout's own directory names.
    """
    unit, project_type, token = project
    text = value.strip().strip("/")
    if text.startswith("project:"):
        text = text[len("project:") :]
    parts = text.split("/")
    if len(parts) == 1:
        return parts[0] == token
    if len(parts) == 2:
        return parts == [project_type, token]
    if len(parts) == 3:
        return parts == [unit, project_type, token]
    return False


@dataclass
class Placement:
    """The placement of the findings of one scan.

    ``declarations`` are the BOM components of the scan with the project
    that declares each; ``repositories`` are ``(name, path)`` pairs, the
    unit's name and its directory below the scanned tree.
    """

    declarations: Iterable[Declaration] = ()
    repositories: Iterable[Tuple[str, str]] = ()
    _by_component: Dict[str, List[Declaration]] = field(default_factory=dict, init=False)
    _repositories: List[Tuple[str, str]] = field(default_factory=list, init=False)

    def __post_init__(self) -> None:
        for declaration in self.declarations:
            self._by_component.setdefault(declaration.comparable, []).append(declaration)
        # The longest directory first, so a unit nested in another claims
        # its own files.
        self._repositories = sorted(
            ((name, path.strip("/")) for name, path in self.repositories if name),
            key=lambda item: -len(item[1]),
        )
        self.declarations = ()

    @property
    def unit_names(self) -> List[str]:
        """The unit names the scan carries, sorted."""
        names = {name for name, _path in self._repositories}
        names.update(
            declaration.unit
            for declarations in self._by_component.values()
            for declaration in declarations
            if declaration.unit
        )
        return sorted(names)

    @property
    def project_keys(self) -> List[ProjectKey]:
        """Every project that declares a component, sorted."""
        return sorted(
            {
                declaration.project
                for declarations in self._by_component.values()
                for declaration in declarations
            }
        )

    def all_declarations(self) -> List[Declaration]:
        """Every declaration the placement holds."""
        return [d for declarations in self._by_component.values() for d in declarations]

    def unit_of_path(self, path: str) -> Optional[str]:
        """The unit whose directory a path relative to the scanned tree is
        in, the innermost when units nest."""
        text = path.replace("\\", "/")
        for name, prefix in self._repositories:
            if prefix and (text == prefix or text.startswith(prefix + "/")):
                return name
        return None

    def declarations_of(self, purl: str) -> List[Declaration]:
        """Every project declaration of the component ``purl`` names."""
        return list(self._by_component.get(comparable_purl(purl), ()))

    def of(self, finding: Mapping[str, Any]) -> FindingPlacement:
        """The placement of one finding document.

        A finding that names a file inside a unit (the lockfile of a
        supply-chain finding, whose fingerprint carries the file) lives in
        that unit, and in the unit's projects that declare its components,
        even when another unit declares the same package: that unit's copy
        is a finding of its own. A finding without such a file lives where
        its components are declared."""
        components = finding.get("components")
        projects = set()
        for component in components if isinstance(components, list) else []:
            if isinstance(component, str) and component:
                for declaration in self._by_component.get(comparable_purl(component), ()):
                    projects.add(declaration.project)
        located = self._unit_of_location(finding)
        if located:
            projects = {key for key in projects if key[0] == located}
            units = {located}
        else:
            units = {unit for unit, _type, _token in projects if unit}
        return FindingPlacement(projects=frozenset(projects), units=frozenset(units))

    def _unit_of_location(self, finding: Mapping[str, Any]) -> Optional[str]:
        locations = finding.get("locations")
        for location in locations if isinstance(locations, list) else []:
            file = location.get("file") if isinstance(location, dict) else None
            if isinstance(file, str) and file:
                unit = self.unit_of_path(file)
                if unit:
                    return unit
        return None


def selectors_need_placement(selectors: Mapping[str, Any]) -> bool:
    """Whether a selector set asks where a finding lives."""
    return any(selectors.get(key) is not None for key in ("unit", "project"))


def placement_matches(placement: Optional[FindingPlacement], selectors: Mapping[str, Any]) -> bool:
    """Whether a finding's placement satisfies the ``unit`` and ``project``
    selectors in ``selectors``; true when it carries neither."""
    unit = selectors.get("unit")
    project = selectors.get("project")
    if unit is None and project is None:
        return True
    if placement is None:
        return False
    if unit is not None and project is not None:
        # Both name one project: its unit and its name must belong to the
        # same project, not to two different ones the finding lives in.
        return any(
            key[0] == str(unit) and project_matches(str(project), key)
            for key in placement.projects
        )
    if unit is not None:
        return str(unit) in placement.units
    return any(project_matches(str(project), key) for key in placement.projects)
