"""Components nobody installs as a dependency: the scanned project itself, and
what an npm package ships inside its own files.

An ordinary finding is fixed by moving a dependency to another version. That
advice is wrong for two kinds of component. The BOM's root component is the
project the scan is about, so its fix is a newer release of it. A Go module, a
.NET runtime, a jar or a Rust crate that an npm package carries inside a
binary changes only when that npm package is rebuilt. cdxgen names the npm
package in the ``cdx:npm:bundledIn`` property.

:func:`read_component_roles` reads both facts from the BOM files of a scan,
and the findings carry them as :data:`SCANNED_PROJECT` and
:data:`BUNDLED_IN`. BOMs are untrusted input: a value of a wrong shape counts
as absent.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from analysis_lib.packages import bom_components
from analysis_lib.purls import comparable_purl
from custom_json_diff.lib.utils import json_load
from packageurl import PackageURL

#: The finding field that marks the scanned project.
SCANNED_PROJECT = "scanned_project"
#: The finding field with the npm packages that ship the component, as purls
#: with a version.
BUNDLED_IN = "bundled_in"
BUNDLED_IN_PROPERTY = "cdx:npm:bundledIn"
#: How many shipping packages one component keeps.
MAX_SHIPPING_PACKAGES = 20
MAX_PURL_LENGTH = 512

#: Component types a root that is published as a package can have. An image,
#: a device or an operating system is not one.
_PACKAGE_ROOT_TYPES = frozenset({"", "application", "library", "framework"})
#: Purl types whose names a public registry hands out. ``generic`` and
#: ``github`` roots are named after a folder or a repository.
_REGISTRY_TYPES = frozenset(
    {
        "npm",
        "pypi",
        "maven",
        "golang",
        "cargo",
        "nuget",
        "gem",
        "composer",
        "pub",
        "hex",
        "hackage",
        "cocoapods",
        "swift",
        "cran",
        "conan",
    }
)
#: A version that was released: it holds a number, and is not the ``0.0.0``
#: that build tools write in place of one.
_RELEASED_RE = re.compile(r"[vV]?\d")
_PLACEHOLDER_RE = re.compile(r"[vV]?0+(?:\.0+)*(?:[-+].*)?\Z")


def project_component(bom_data: Any) -> Tuple[Optional[Dict[str, Any]], str]:
    """The root component of a parsed BOM when it can be looked up as a
    published package. Otherwise None, and why, unless there is no root.

    It needs a registry purl with a name and a released version. The
    components nested below the root are not read here: the loader keeps the
    libraries among them, and the ``application`` ones are the members of a
    workspace, which are often examples and fixtures under names other
    packages own."""
    metadata = bom_data.get("metadata") if isinstance(bom_data, dict) else None
    root = metadata.get("component") if isinstance(metadata, dict) else None
    if not isinstance(root, dict):
        return None, ""
    if (kind := root.get("type", "")) not in _PACKAGE_ROOT_TYPES:
        return None, f"it is of type {str(kind)[:40]} and not a package"
    if not root.get("purl"):
        return None, "it has no package URL"
    parsed = _parse(root["purl"])
    if parsed is None:
        return None, "its package URL cannot be read"
    if parsed.type not in _REGISTRY_TYPES:
        return None, f"the type of its package URL, {parsed.type}, is no package registry"
    if not parsed.version:
        return None, "it has no version"
    if not _RELEASED_RE.match(parsed.version) or _PLACEHOLDER_RE.match(parsed.version):
        return None, f"its version {parsed.version} is a placeholder and not a release"
    return root, ""


#: A version that can stand in a sentence as it is.
_PLAIN_VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]*\Z")


def _is_shipping_package(purl: str) -> bool:
    parsed = _parse(purl)
    return (
        parsed is not None
        and parsed.type == "npm"
        and bool(_PLAIN_VERSION_RE.match(parsed.version or ""))
    )


def _package_version(purl: str) -> str:
    """A purl's package and version, without qualifiers and subpath."""
    return comparable_purl(purl).split("?", 1)[0].split("#", 1)[0]


def _parse(purl: Any) -> Optional[PackageURL]:
    if not isinstance(purl, str) or len(purl) > MAX_PURL_LENGTH:
        return None
    try:
        return PackageURL.from_string(purl)
    except ValueError:
        return None


def shipping_packages(component: Mapping[str, Any]) -> List[str]:
    """The npm packages the component's own properties name, in order. Two
    purls of one version, such as one with a qualifier, are one package."""
    found: Dict[str, str] = {}
    properties = component.get("properties")
    for prop in properties if isinstance(properties, list) else []:
        if not isinstance(prop, dict) or prop.get("name") != BUNDLED_IN_PROPERTY:
            continue
        purl = prop.get("value")
        if isinstance(purl, str) and _is_shipping_package(purl):
            found.setdefault(_package_version(purl), purl)
    return list(found.values())[:MAX_SHIPPING_PACKAGES]


def bundled_components(bom_data: Any, components: Iterable[Any]) -> Dict[int, List[str]]:
    """The npm packages that ship each of ``components``, by position.

    A component that something else depends on too is left out: the project
    installs that copy itself, so the usual advice applies to it. What such a
    component depends on is installed with it. Bundled components and the
    shipping packages do not count as something else. A BOM that records no
    dependency of anything else cannot tell, so nothing in it is bundled."""
    shipped: Dict[int, List[str]] = {}
    refs: Dict[str, int] = {}
    shipping: Set[str] = set()
    for position, component in enumerate(components):
        if not isinstance(component, dict):
            continue
        packages = shipping_packages(component)
        if not packages:
            continue
        shipped[position] = packages
        shipping.update(map(_package_version, packages))
        for key in ("bom-ref", "purl"):
            if isinstance(component.get(key), str) and component[key]:
                refs[comparable_purl(component[key])] = position
    if not shipped:
        return shipped
    edges: Dict[str, Set[str]] = {}
    dependencies = bom_data.get("dependencies") if isinstance(bom_data, dict) else None
    for entry in dependencies if isinstance(dependencies, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("ref"), str):
            continue
        children = entry.get("dependsOn")
        named = (
            {comparable_purl(c) for c in children if isinstance(c, str)}
            if isinstance(children, list)
            else set()
        )
        edges.setdefault(comparable_purl(entry["ref"]), set()).update(named)
    # The parents whose dependencies the project installs.
    parents = [
        ref
        for ref, children in edges.items()
        if children and ref not in refs and _package_version(ref) not in shipping
    ]
    if not parents:
        return {}
    while parents:
        for child in edges.get(parents.pop(), ()):
            at = refs.get(child)
            if at is not None and shipped.pop(at, None) is not None:
                # A component can be named by its bom-ref and by its purl.
                parents.extend(
                    ref
                    for ref, position in refs.items()
                    if position == at and _package_version(ref) not in shipping
                )
    return shipped


def is_post_build(bom_data: Any) -> bool:
    """Whether a BOM describes built programs rather than a project."""
    metadata = bom_data.get("metadata") if isinstance(bom_data, dict) else None
    lifecycles = metadata.get("lifecycles") if isinstance(metadata, dict) else None
    return isinstance(lifecycles, list) and any(
        isinstance(entry, dict) and entry.get("phase") == "post-build" for entry in lifecycles
    )


def _containers(bom_data: Any) -> Dict[str, Set[str]]:
    """What depends on each component of a BOM, by comparable purl."""
    found: Dict[str, Set[str]] = {}
    dependencies = bom_data.get("dependencies") if isinstance(bom_data, dict) else None
    for entry in dependencies if isinstance(dependencies, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("ref"), str):
            continue
        children = entry.get("dependsOn")
        for child in children if isinstance(children, list) else []:
            if isinstance(child, str):
                found.setdefault(comparable_purl(child), set()).add(comparable_purl(entry["ref"]))
    return found


def _program_name(purl: str) -> str:
    parsed = _parse(purl)
    return parsed.name.lower() if parsed is not None else ""


def _file_names(component: Mapping[str, Any]) -> Set[str]:
    """The names of the files a component was found in."""
    evidence = component.get("evidence")
    occurrences = evidence.get("occurrences") if isinstance(evidence, dict) else None
    return {
        entry["location"].replace("\\", "/").rsplit("/", 1)[-1].lower()
        for entry in (occurrences if isinstance(occurrences, list) else [])
        if isinstance(entry, dict) and isinstance(entry.get("location"), str)
    }


@dataclass
class ComponentRoles:
    """The scanned projects and the bundled components of a scan, by
    comparable purl."""

    #: Each scanned project with its root component.
    projects: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    bundled: Dict[str, List[str]] = field(default_factory=dict)
    #: Each root component that is not looked up, with the reason.
    left_out: Dict[str, str] = field(default_factory=dict)

    def is_project(self, purl: Any) -> bool:
        return isinstance(purl, str) and comparable_purl(purl) in self.projects

    def bundled_in(self, purl: Any) -> List[str]:
        return self.bundled.get(comparable_purl(purl), []) if isinstance(purl, str) else []


def read_component_roles(bom_files: Iterable[str]) -> ComponentRoles:
    """The roles the given BOM files state. A component that one of them
    lists without a shipping package is installed there, so it is not
    bundled. A post-build BOM lists what is inside every program below the
    scanned folder, those of the installed npm packages included, and names
    no npm package. Its copy counts as installed only when a program that no
    npm package ships contains it."""
    roles = ComponentRoles()
    installed: Set[str] = set()
    # What post-build BOMs list: each component with what contains it.
    built: Dict[str, Set[str]] = {}
    shipped_files: Dict[str, Set[str]] = {}
    for path in bom_files:
        bom_data = json_load(path)
        root, reason = project_component(bom_data)
        if root is not None:
            roles.projects.setdefault(comparable_purl(root["purl"]), root)
        elif reason:
            named = bom_data["metadata"]["component"]
            name = str(named.get("purl") or named.get("name") or "without a name")
            roles.left_out.setdefault(name[:MAX_PURL_LENGTH], reason)
        components = list(bom_components(bom_data))
        shipped = bundled_components(bom_data, components)
        post_build = is_post_build(bom_data)
        containers = _containers(bom_data) if post_build else {}
        for position, component in enumerate(components):
            if not isinstance(component.get("purl"), str):
                continue
            key = comparable_purl(component["purl"])
            if position not in shipped:
                if post_build:
                    built.setdefault(key, set()).update(containers.get(key, ()))
                else:
                    installed.add(key)
                continue
            shipped_files.setdefault(key, set()).update(_file_names(component))
            packages = {_package_version(p): p for p in roles.bundled.get(key, [])}
            for purl in shipped[position]:
                packages.setdefault(_package_version(purl), purl)
            roles.bundled[key] = list(packages.values())[:MAX_SHIPPING_PACKAGES]
    for key, inside in built.items():
        files = shipped_files.get(key, set())
        if any(c not in shipped_files and _program_name(c) not in files for c in inside):
            installed.add(key)
    for key in installed:
        roles.bundled.pop(key, None)
    return roles


def is_scanned_project(finding: Mapping[str, Any]) -> bool:
    return finding.get(SCANNED_PROJECT) is True


def bundled_in(finding: Mapping[str, Any]) -> List[str]:
    """The npm packages that ship the finding's component. The findings
    document can come from anywhere, so anything but npm purls with a version
    is dropped."""
    named = finding.get(BUNDLED_IN)
    kept = [p for p in (named if isinstance(named, list) else []) if _is_shipping_package(p)]
    return kept[:MAX_SHIPPING_PACKAGES]


def finding_roles(findings: Iterable[Any]) -> ComponentRoles:
    """The roles the scan recorded on its findings."""
    roles = ComponentRoles()
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        components = finding.get("components")
        for component in components if isinstance(components, list) else []:
            if not isinstance(component, str):
                continue
            if is_scanned_project(finding):
                roles.projects.setdefault(comparable_purl(component), {})
            if shipping := bundled_in(finding):
                roles.bundled[comparable_purl(component)] = shipping
    return roles
