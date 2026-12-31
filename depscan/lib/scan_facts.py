"""Facts a project's BOM states about its components.

The evidence store records which project declares a component, but not why
the component is there: the manifest that declares it, whether the project
depends on it directly, and through which dependency. The BOM the project
wrote says all three, and the scan directory holds the BOM, so a saved scan
copied to another machine answers them without its source tree.

A fact is only what the BOM records. A component the producer gave no
declaration for has no declaring manifest here, and the answer says that; a
dependency graph that has no path from the project to a component leaves
"direct or transitive" unknown with the reason, and nothing is inferred from
file names. Paths in a BOM are relative to the project's directory; they are
returned relative to the scanned tree, with forward slashes, by joining the
project's recorded directory.
"""

import json
import os
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Tuple

#: The properties cdxgen records for a component's declaration: the
#: manifests that declare it, and the file it was found in.
DECLARATION_PROPERTY = "cdx:evidence:occurrences:declaration"
SOURCE_FILE_PROPERTY = "internal:SrcFile"

#: The property blint records on a Go module that a build used in place of
#: another one, with that module and version.
REPLACED_MODULE_PROPERTY = "internal:go_replaced_module"

#: The longest dependency path ``why`` reports, and how many BOMs the index
#: cache holds. A longer path is cut and says so.
MAX_PATH_HOPS = 12
_CACHE_SIZE = 24


@dataclass
class BomComponent:
    """What one BOM component states."""

    ref: str
    purl: Optional[str]
    scope: Optional[str]
    declared_in: List[str] = field(default_factory=list)
    found_in: List[str] = field(default_factory=list)
    replaces: List[str] = field(default_factory=list)


@dataclass
class BomIndex:
    """One BOM, read once: its root, its phases, its components and its
    dependency edges."""

    path: str
    phases: List[str]
    root_ref: Optional[str]
    components: Dict[str, BomComponent]
    depends_on: Dict[str, List[str]]
    by_purl: Dict[str, List[str]]


_CACHE: "OrderedDict[Tuple[str, int, int], Optional[BomIndex]]" = OrderedDict()


def _split_files(value: str) -> List[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def _property_values(component: Dict[str, Any], name: str) -> List[str]:
    values: List[str] = []
    for prop in component.get("properties") or []:
        if (
            isinstance(prop, dict)
            and prop.get("name") == name
            and isinstance(prop.get("value"), str)
        ):
            values.extend(_split_files(prop["value"]))
    return values


def _read(path: str) -> Optional[BomIndex]:
    try:
        with open(path, encoding="utf-8") as fp:
            document = json.load(fp)
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(document, dict):
        return None
    metadata = document.get("metadata") if isinstance(document.get("metadata"), dict) else {}
    lifecycles = metadata.get("lifecycles") if isinstance(metadata.get("lifecycles"), list) else []
    phases = [
        str(item["phase"])
        for item in lifecycles
        if isinstance(item, dict) and isinstance(item.get("phase"), str)
    ]
    root = metadata.get("component") if isinstance(metadata.get("component"), dict) else {}
    root_ref = root.get("bom-ref") if isinstance(root.get("bom-ref"), str) else None
    components: Dict[str, BomComponent] = {}
    by_purl: Dict[str, List[str]] = {}
    for component in document.get("components") or []:
        if not isinstance(component, dict):
            continue
        purl = component.get("purl") if isinstance(component.get("purl"), str) else None
        ref = component.get("bom-ref") if isinstance(component.get("bom-ref"), str) else purl
        if not ref:
            continue
        declared = list(dict.fromkeys(_property_values(component, DECLARATION_PROPERTY)))
        found = list(dict.fromkeys(_property_values(component, SOURCE_FILE_PROPERTY)))
        scope = component.get("scope") if isinstance(component.get("scope"), str) else None
        components[ref] = BomComponent(
            ref=ref,
            purl=purl,
            scope=scope,
            declared_in=declared,
            found_in=found,
            replaces=list(dict.fromkeys(_property_values(component, REPLACED_MODULE_PROPERTY))),
        )
        if purl:
            by_purl.setdefault(purl, []).append(ref)
    depends_on: Dict[str, List[str]] = {}
    for entry in document.get("dependencies") or []:
        if isinstance(entry, dict) and isinstance(entry.get("ref"), str):
            targets = entry.get("dependsOn")
            depends_on[entry["ref"]] = [t for t in targets or [] if isinstance(t, str)]
    return BomIndex(
        path=path,
        phases=phases,
        root_ref=root_ref,
        components=components,
        depends_on=depends_on,
        by_purl=by_purl,
    )


def bom_index(path: str) -> Optional[BomIndex]:
    """The index of the BOM at ``path``, or None when it cannot be read.

    The parsed index is cached by the file's identity (path, modification
    time and size), so a process that answers many questions about one scan
    reads each BOM once."""
    try:
        stat = os.stat(path)
    except OSError:
        return None
    key = (os.path.realpath(path), stat.st_mtime_ns, stat.st_size)
    if key in _CACHE:
        _CACHE.move_to_end(key)
        return _CACHE[key]
    index = _read(path)
    _CACHE[key] = index
    while len(_CACHE) > _CACHE_SIZE:
        _CACHE.popitem(last=False)
    return index


def clear_cache() -> None:
    """Forget every cached BOM index."""
    _CACHE.clear()


def _join(project_root: Optional[str], relative: str) -> str:
    """A path the BOM spells relative to its project, as relative to the
    scanned tree. A path that is already absolute, or climbs out of the
    project, is kept as the BOM spelled it."""
    text = relative.replace("\\", "/")
    if text.startswith("/") or (len(text) > 1 and text[1] == ":") or text.startswith("../"):
        return text
    root = (project_root or "").replace("\\", "/").strip("/")
    if not root or root == ".":
        return text
    return f"{root}/{text}"


@dataclass
class Declaration:
    """What one project's BOM says about one component."""

    bom: str
    bom_found: bool
    phases: List[str]
    scope: Optional[str]
    manifests: List[str]
    manifest_basis: str
    found_in: List[str]
    direct: Optional[bool]
    path: List[str]
    path_truncated: bool
    unknown_reason: Optional[str]
    replaces: List[str] = field(default_factory=list)


def _find_path(index: BomIndex, target_refs: List[str]) -> Optional[List[str]]:
    """The shortest dependency path from the project's root to one of the
    target refs, as the refs after the root: first the direct dependency the
    path goes through, last the target. None when no path is recorded."""
    root = index.root_ref
    if not root:
        return None
    targets = set(target_refs)
    queue: Deque[Tuple[str, List[str]]] = deque([(root, [])])
    seen = {root}
    while queue:
        ref, trail = queue.popleft()
        for child in index.depends_on.get(ref, ()):
            if child in seen:
                continue
            seen.add(child)
            step = [*trail, child]
            if child in targets:
                return step
            queue.append((child, step))
    return None


def direct_parents(
    index: Optional[BomIndex], purl: str, *, limit: int = 10
) -> Tuple[List[Dict[str, Any]], int]:
    """Every direct dependency of the project's root through which the
    component ``purl`` is reached, as ``{"purl", "path"}`` documents (the
    first ``limit``, ordered by reference) and the full count.

    A component that is itself a direct dependency is not its own parent.
    Each path is the shortest from that parent to the component, cut to
    :data:`MAX_PATH_HOPS` like the path ``why`` prints."""
    if index is None or not index.root_ref:
        return [], 0
    targets = set(index.by_purl.get(purl, []))
    if not targets:
        return [], 0
    reverse: Optional[Dict[str, List[str]]] = index.__dict__.get("_reverse_edges")
    if reverse is None:
        reverse = {}
        for ref, children in index.depends_on.items():
            for child in children:
                reverse.setdefault(child, []).append(ref)
        index.__dict__["_reverse_edges"] = reverse
    ancestors: set = set()
    queue: Deque[str] = deque(targets)
    while queue:
        ref = queue.popleft()
        for parent in reverse.get(ref, ()):
            if parent not in ancestors:
                ancestors.add(parent)
                queue.append(parent)
    parents = sorted(
        ref
        for ref in dict.fromkeys(index.depends_on.get(index.root_ref, ()))
        if ref in ancestors and ref not in targets
    )
    out: List[Dict[str, Any]] = []
    for parent in parents[:limit]:
        trail = _path_between(index, parent, targets) or [parent]
        if len(trail) > MAX_PATH_HOPS:
            trail = [*trail[: MAX_PATH_HOPS - 1], trail[-1]]
        component = index.components.get(parent)
        out.append(
            {
                "purl": (component.purl if component and component.purl else parent),
                "path": trail,
            }
        )
    return out, len(parents)


def _path_between(index: BomIndex, start: str, targets: set) -> Optional[List[str]]:
    """Shortest path of refs from ``start`` to one of ``targets``, both ends included."""
    queue: Deque[Tuple[str, List[str]]] = deque([(start, [start])])
    seen = {start}
    while queue:
        ref, trail = queue.popleft()
        for child in index.depends_on.get(ref, ()):
            if child in seen:
                continue
            seen.add(child)
            step = [*trail, child]
            if child in targets:
                return step
            queue.append((child, step))
    return None


def declaration_of(
    index: Optional[BomIndex],
    *,
    bom: str,
    project_root: Optional[str],
    bom_ref: Optional[str],
    purl: str,
) -> Declaration:
    """The declaration facts of one component in one project's BOM.

    ``bom_ref`` is the reference the store recorded for the component in this
    project, ``purl`` its purl as that BOM spells it. A BOM that cannot be
    read gives a declaration that says so and nothing else."""
    if index is None:
        return Declaration(
            bom=bom,
            bom_found=False,
            phases=[],
            scope=None,
            manifests=[],
            manifest_basis="unknown",
            found_in=[],
            direct=None,
            path=[],
            path_truncated=False,
            unknown_reason=f"the project's BOM {bom} is not in the scan directory or cannot be read",
        )
    refs = [bom_ref] if bom_ref and bom_ref in index.components else index.by_purl.get(purl, [])
    component = index.components[refs[0]] if refs else None
    manifests: List[str] = []
    basis = "none"
    found: List[str] = []
    scope = None
    if component is not None:
        scope = component.scope
        found = [_join(project_root, name) for name in component.found_in]
        if component.declared_in:
            manifests = [_join(project_root, name) for name in component.declared_in]
            basis = "declaration"
    direct: Optional[bool] = None
    path: List[str] = []
    truncated = False
    reason: Optional[str] = None
    if not index.root_ref:
        reason = "the BOM names no root component, so it records no direct dependencies"
    elif not refs:
        reason = "the BOM does not list the component"
    else:
        trail = _find_path(index, refs)
        if trail is None:
            reason = "the BOM's dependency graph records no path from the project to the component"
        else:
            direct = len(trail) == 1
            if len(trail) > MAX_PATH_HOPS:
                # The first hops and the component itself: a cut path still
                # ends at the package it explains.
                path, truncated = [*trail[: MAX_PATH_HOPS - 1], trail[-1]], True
            else:
                path = trail
    return Declaration(
        bom=bom,
        bom_found=True,
        phases=index.phases,
        scope=scope,
        manifests=manifests,
        manifest_basis=basis,
        found_in=found,
        direct=direct,
        path=path,
        path_truncated=truncated,
        unknown_reason=reason,
        replaces=component.replaces if component is not None else [],
    )
