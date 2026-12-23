"""Keeping internal package names away from cdx-audit's network lookups.

cdx-audit asks public registries about the components of the BOM it is given,
and released versions of it know nothing about internal packages. So dep-scan
does not rely on the tool to leave them out: an audit that uses the network
gets a copy of the BOM without them, and a second, offline audit reads the
internal components alone, so the rules that need no registry still assess
them. The user's BOM file is never changed.

The opt-in ``--probe-public-registries-for-internal`` asks the public
registries about the packages the user listed. It is a third audit run, over a
BOM holding those packages only.
"""

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from xbom_lib.internal_packages import (
    PREFIX_ENV,
    PREFIX_FILE_ENV,
    InternalPackageSettings,
    parse_purl,
)

#: The option that restores the public registry lookup, and its dest.
PROBE_OPTION = "--probe-public-registries-for-internal"
PROBE_DEST = "probe_public_registries_for_internal"

#: The cdx-audit rules that report a private name a public registry holds.
PROBE_RULES = frozenset(("INT-017", "INT-018", "INT-019"))

#: The category those rules belong to.
PROBE_CATEGORIES = ("package-integrity",)

#: The purl types whose public registry cdx-audit can be asked about.
_PROBE_TYPES = ("npm", "pypi", "cargo")

#: The properties cdx-audit writes about a private name. The mark holds the
#: namespace that matched, so it does not stay in a report dep-scan keeps.
_PRIVATE_PROPERTIES = frozenset(
    f"cdx:{kind}:{name}"
    for kind in _PROBE_TYPES
    for name in ("privateNamespace", "publicRegistry")
)

_SEPARATORS = "-_./"


def component_key(component: Dict[str, Any]) -> str:
    """What identifies one component for counting."""
    return str(component.get("purl") or "") or "{}/{}@{}".format(
        component.get("group") or "", component.get("name") or "", component.get("version") or ""
    )


@dataclass
class SplitBom:
    """One BOM split into what may be looked up and what may not."""

    external: Dict[str, Any]
    internal: Optional[Dict[str, Any]] = None
    #: The keys (:func:`component_key`) of the internal components.
    names: Set[str] = field(default_factory=set)


def needs_offline_only(document: Dict[str, Any]) -> bool:
    """Whether a document cannot be split safely: CycloneDX 2.0 keeps its
    components elsewhere, so it is only audited without network access."""
    return "specFormat" in document or str(document.get("specVersion", "")).startswith("2")


def split_bom(document: Dict[str, Any], settings: InternalPackageSettings) -> SplitBom:
    """Split ``document`` by :meth:`InternalPackageSettings.is_internal_component`.

    The external copy has no internal component, at any depth and in the
    formulation too, and none of
    their bom-refs, dependency edges or composition entries. The internal copy
    holds the internal components alone. ``document`` is not changed. Without
    an internal component the external copy is ``document`` itself.
    """
    internal: List[Dict[str, Any]] = []
    removed_refs: Set[str] = set()

    def keep(components: Any) -> List[Any]:
        kept: List[Any] = []
        for component in components if isinstance(components, list) else []:
            if not isinstance(component, dict):
                kept.append(component)
                continue
            children = keep(component.get("components"))
            if settings.is_internal_component(component):
                entry = {k: v for k, v in component.items() if k != "components"}
                internal.append(entry)
                if isinstance(component.get("bom-ref"), str):
                    removed_refs.add(component["bom-ref"])
                if isinstance(component.get("purl"), str):
                    removed_refs.add(component["purl"])
                # An external component inside an internal one stays looked up.
                kept.extend(children)
                continue
            if "components" in component:
                component = {**component, "components": children}
            kept.append(component)
        return kept

    components = keep(document.get("components"))
    # cdx-audit also looks up the images a formulation lists.
    formulation = document.get("formulation")
    if isinstance(formulation, list):
        formulation = [
            {**entry, "components": keep(entry["components"])}
            if isinstance(entry, dict) and "components" in entry
            else entry
            for entry in formulation
        ]
    metadata = document.get("metadata")
    root = metadata.get("component") if isinstance(metadata, dict) else None
    root_copy = None
    if isinstance(metadata, dict) and isinstance(root, dict):
        root_children = keep(root.get("components"))
        if settings.is_internal_component({k: v for k, v in root.items() if k != "components"}):
            # The project itself: its name stays out, its type stays.
            root_copy = {"type": root.get("type") or "application", "name": "internal-project"}
            if isinstance(root.get("bom-ref"), str):
                removed_refs.add(root["bom-ref"])
            if root_children:
                root_copy["components"] = root_children
        elif "components" in root:
            root_copy = {**root, "components": root_children}
    if not internal and (root_copy is None or root_copy.get("name") != "internal-project"):
        return SplitBom(external=document)

    external = {**document, "components": components}
    if formulation is not None:
        external["formulation"] = formulation
    if root_copy is not None:
        external["metadata"] = {**(metadata or {}), "component": root_copy}
    for section in (
        "dependencies",
        "compositions",
        "annotations",
        "vulnerabilities",
        "formulation",
    ):
        if section in external:
            external[section] = _without_refs(external[section], removed_refs)
    refs = {c.get("bom-ref") for c in internal}
    only = {
        key: document[key]
        for key in ("bomFormat", "specVersion", "serialNumber", "version")
        if key in document
    }
    only["metadata"] = {"component": {"type": "application", "name": "internal-components"}}
    only["components"] = internal
    only["dependencies"] = [
        {"ref": d["ref"], "dependsOn": [r for r in d.get("dependsOn") or [] if r in refs]}
        for d in document.get("dependencies") or []
        if isinstance(d, dict) and d.get("ref") in refs
    ]
    return SplitBom(
        external=external,
        internal=only if internal else None,
        names={component_key(c) for c in internal},
    )


def _without_refs(value: Any, refs: Set[str]) -> Any:
    """``value`` without the list entries that are, or are keyed by, one of
    ``refs``."""
    if isinstance(value, list):
        return [
            _without_refs(item, refs)
            for item in value
            if not (isinstance(item, str) and item in refs)
            and not (isinstance(item, dict) and item.get("ref") in refs)
        ]
    if isinstance(value, dict):
        return {key: _without_refs(item, refs) for key, item in value.items()}
    return value


def child_env(settings: InternalPackageSettings, tool_table: Dict[str, str]) -> Dict[str, str]:
    """The variables a cdx-audit run gets on top of the process environment:
    the ``[tools.cdx-audit]`` env table, then the internal package settings,
    which add to it and cannot be removed by it."""
    base = {**os.environ, **tool_table}
    env = settings.child_env(base)
    return {name: value for name, value in env.items() if os.environ.get(name) != value}


def probe_env(tool_table: Dict[str, str]) -> Dict[str, str]:
    """The environment of the probe run: no internal package settings, so
    that cdx-audit asks about the listed packages."""
    return {
        **tool_table,
        PREFIX_ENV: "",
        PREFIX_FILE_ENV: "",
        "CDXGEN_INTERNAL_PACKAGE_DETECT": "false",
    }


# --- the probe -----------------------------------------------------------------


@dataclass(frozen=True)
class Namespace:
    """One name the user listed, as cdx-audit's ``--private-namespace`` reads
    it, limited to a purl type when the pattern named one."""

    value: str
    purl_type: Optional[str] = None


def _listed(value: Any) -> List[str]:
    values = value if isinstance(value, (list, tuple)) else [value]
    return [
        entry.strip()
        for item in values
        if isinstance(item, str)
        for entry in re.split(r"[,\n]", item)
        if entry.strip()
    ]


def _namespace(entry: str) -> Optional[Namespace]:
    """The private namespace a listed name or pattern stands for, or None
    when cdx-audit has no way to express it."""
    purl_type = None
    if entry[:4].lower() == "pkg:":
        purl_type, _, entry = entry[4:].lstrip("/").partition("/")
        purl_type = purl_type.lower()
        entry = entry.lstrip("/").replace("%40", "@")
        if purl_type not in _PROBE_TYPES:
            return None
    if entry.startswith("@") and entry.endswith("/") and entry.count("/") == 1:
        entry = entry[:-1]
    if not entry.strip("@/") or "*" in entry:
        return None
    return Namespace(entry, purl_type)


def probe_namespaces(options: Any) -> List[Namespace]:
    """The names to ask the public registries about: the ``--private-ns``
    values and the inline internal patterns of the command line, the
    environment and the config files. Pattern files are not probed."""
    config = getattr(options, "internal_packages_config", None)
    entries = [
        *_listed(getattr(options, "private_ns", None)),
        *_listed(getattr(options, "internal_package_prefix", None)),
        *_listed(os.environ.get(PREFIX_ENV)),
    ]
    if config is not None:
        entries += _listed(config.get("private_ns"))
        entries += _listed(config.get("internal_package_prefix"))
    return list(dict.fromkeys(n for e in entries if (n := _namespace(e)) is not None))


def _at_boundary(name: str, prefix: str) -> bool:
    return name.startswith(prefix) and (
        len(name) == len(prefix) or prefix[-1] in _SEPARATORS or name[len(prefix)] in _SEPARATORS
    )


def _pypi_name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value.lower())


def matches_namespace(namespace: Namespace, purl: Any) -> bool:
    """cdx-audit's ``matchesPrivateNamespace`` over one component's purl."""
    parts = parse_purl(purl)
    if parts is None or parts["type"] not in _PROBE_TYPES:
        return False
    if namespace.purl_type not in (None, parts["type"]):
        return False
    wanted = namespace.value.lower()
    name = parts["name"].lower()
    if parts["type"] == "npm":
        scope = parts["namespace"].lower()
        if scope and not scope.startswith("@"):
            scope = f"@{scope}"
        if wanted.startswith("@"):
            if "/" in wanted:
                return bool(scope) and _at_boundary(f"{scope}/{name}", wanted)
            return scope == wanted
        if scope:
            return scope == f"@{wanted}"
        return _at_boundary(name, wanted)
    if parts["type"] == "pypi":
        return _at_boundary(_pypi_name(name), _pypi_name(wanted))
    return _at_boundary(name.replace("_", "-"), wanted.replace("_", "-"))


def _walk(components: Any) -> Iterable[Dict[str, Any]]:
    for component in components if isinstance(components, list) else []:
        if isinstance(component, dict):
            yield component
            yield from _walk(component.get("components"))


def probe_bom(
    documents: Iterable[Dict[str, Any]], namespaces: List[Namespace]
) -> Tuple[Optional[Dict[str, Any]], Set[str]]:
    """A BOM holding exactly the listed packages of ``documents``, without
    the properties that would make cdx-audit hold them back, and their purls.
    ``(None, set())`` when there is none."""
    found: Dict[str, Dict[str, Any]] = {}
    for document in documents:
        for component in _walk(document.get("components")):
            purl = component.get("purl")
            if not isinstance(purl, str) or purl in found:
                continue
            if not any(matches_namespace(n, purl) for n in namespaces):
                continue
            entry = {
                key: component[key]
                for key in ("type", "group", "name", "version", "purl", "bom-ref")
                if key in component
            }
            entry["properties"] = [
                p
                for p in component.get("properties") or []
                if isinstance(p, dict) and str(p.get("name", "")).endswith("SrcFile")
            ]
            found[purl] = entry
    if not found:
        return None, set()
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "listed-packages"}},
        "components": list(found.values()),
    }
    return bom, set(found)


# --- reports -------------------------------------------------------------------


def restore_paths(report: Any, paths: Dict[str, str]) -> Any:
    """``report`` with the temporary input paths replaced by the originals."""
    if isinstance(report, str):
        for temporary, original in paths.items():
            report = report.replace(temporary, original)
        return report
    if isinstance(report, list):
        return [restore_paths(item, paths) for item in report]
    if isinstance(report, dict):
        return {key: restore_paths(value, paths) for key, value in report.items()}
    return report


def as_internal_report(report: Dict[str, Any]) -> Dict[str, Any]:
    """The offline run over the internal components, without the notes about
    the registry lookups it was never meant to make: dep-scan states the
    packages it left out itself."""
    if isinstance(report.get("summary"), dict):
        report["summary"].pop("offline", None)
    for result in report.get("results") or []:
        if isinstance(result, dict):
            result.pop("coverage", None)
    return report


def as_probe_report(report: Dict[str, Any]) -> Dict[str, Any]:
    """The probe's report with its three rules alone, and without the
    namespace that matched."""
    for result in report.get("results") or []:
        if not isinstance(result, dict):
            continue
        findings = []
        for finding in result.get("findings") or []:
            if not isinstance(finding, dict) or finding.get("ruleId") not in PROBE_RULES:
                continue
            message = finding.get("message")
            if isinstance(message, str):
                finding["message"] = re.sub(
                    r"matches the private namespace '.*?', and",
                    "is listed as private, and",
                    message,
                )
            if isinstance(finding.get("evidence"), dict):
                finding["evidence"].pop("matchedPrefix", None)
            match = finding.get("_match")
            if isinstance(match, dict) and isinstance(match.get("properties"), list):
                match["properties"] = [
                    p
                    for p in match["properties"]
                    if not (isinstance(p, dict) and p.get("name") in _PRIVATE_PROPERTIES)
                ]
            findings.append(finding)
        result["findings"] = findings
        coverage = result.get("coverage")
        if isinstance(coverage, dict):
            result["coverage"] = {
                key: value for key, value in coverage.items() if key == "privateNamespace"
            }
    if isinstance(report.get("summary"), dict):
        report["summary"].pop("totalFindings", None)
    return report


def rewrite_report(
    report_file: str, report: Dict[str, Any], rewrite: Callable[[Dict[str, Any]], Dict[str, Any]]
) -> Dict[str, Any]:
    """Apply ``rewrite`` to a report and write it back to its file."""
    report = rewrite(report)
    with open(report_file, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    return report
