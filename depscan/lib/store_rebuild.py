"""Rebuilding the evidence store from a scan directory's raw files.

The store is derived data: every row comes from a raw report or a document
the manifest lists. :func:`rebuild_store` reads the manifest's file list,
hands every file to the adapter its role and producer name, and builds
``evidence.db`` the way the scan itself did, so a directory that predates
the store (an earlier alpha's, whose records were only ever written to
``evidence.jsonl``) gets one without re-running any tool. The build applies
the store's own rules, so a rebuild gives the same record ids and the same
dump as the scan wrote.
"""

import os
from contextvars import ContextVar
from typing import Any, Dict, List, Optional, Tuple

from custom_json_diff.lib.utils import json_load

from analysis_lib import analyzers as analyzers_lib
from depscan.lib import logger as logger_lib
from depscan.lib import scan_directory

LOG = logger_lib.LOG


class StoreError(Exception):
    """A store command cannot run against this directory."""


def _read_json(path: str):
    """A file parsed as JSON, or None when it cannot be read or parsed.

    A raw report that is not UTF-8 text, or JSON the parser cannot read,
    costs its records and no others, the way the scan itself treats a
    damaged report: the artifact stays listed, its records are counted in
    nothing, and the rebuild goes on.
    """
    if not os.path.isfile(path):
        return None
    try:
        return json_load(path)
    except (OSError, ValueError, UnicodeDecodeError, RecursionError):
        return None


def _manifest_source_root(
    scan_dir: str, manifest: Dict[str, Any], given: Optional[str] = None
) -> Optional[str]:
    """The scanned source directory, resolved on this machine; None when the
    scan read a BOM, a BOM directory or a purl.

    ``given`` is the directory the caller names for it (``--source-root``)
    and wins over the manifest's ``sourceRoot``, which a relative spelling
    reads from the scan directory. Every record path is spelled from this
    directory, so a source root that does not resolve to a directory is an
    error, never a store whose paths differ from the scan's."""
    if given:
        resolved = os.path.abspath(os.path.expanduser(str(given)))
        if not os.path.isdir(resolved):
            raise StoreError(f"The source root '{given}' is not a directory.")
        return resolved
    recorded = manifest.get("sourceRoot")
    if not isinstance(recorded, str) or not recorded:
        return None
    if os.path.isabs(recorded) or recorded.startswith("~"):
        resolved = os.path.abspath(os.path.expanduser(recorded))
    else:
        resolved = os.path.normpath(os.path.join(os.path.abspath(scan_dir), *recorded.split("/")))
    if not os.path.isdir(resolved):
        raise StoreError(
            f"The manifest records the scanned source root as '{recorded}', which "
            f"resolves to '{resolved}', not a directory on this machine. The rebuild "
            "spells every record path from that tree, so without it the store's "
            "paths would differ from the scan's. Pass the tree the scan read with "
            "--source-root <dir> (source_root= from Python)."
        )
    return resolved


def _tool_versions(manifest: Dict[str, Any]) -> Dict[str, str]:
    """The tool versions the manifest's ``tools`` list carries, by tool
    name: the producer version an adapter records when the report itself
    names none."""
    versions: Dict[str, str] = {}
    tools = manifest.get("tools")
    if not isinstance(tools, list):
        return versions
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = tool.get("name")
        if isinstance(name, str) and name and not versions.get(name):
            version = tool.get("version")
            if isinstance(version, str):
                versions[name] = version
    return versions


def _project_rows(scan_dir: str) -> List[Dict[str, Any]]:
    from depscan.lib.pipeline import _project_rows

    return _project_rows(scan_dir)


def _artifact_rows(files: List[Dict[str, Any]], scan_dir: str) -> List[Dict[str, Any]]:
    """The ``artifact`` rows of the manifest's files, built the way the scan
    builds them, so a scan and its rebuild agree on every file's repository."""
    from depscan.lib.pipeline import _artifact_rows

    return _artifact_rows(files, scan_dir)


def _component_rows(scan_dir: str, files: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    from depscan.lib.pipeline import _component_rows

    return _component_rows(scan_dir, files)


#: Whether the scan directory being rebuilt is a workspace scan, set once
#: per rebuild from the directory's own records, so every layout reading
#: below decides the unit level from the scan, not from a path's depth.
_WORKSPACE: ContextVar[Optional[bool]] = ContextVar("depscan_rebuild_workspace", default=None)


def _token_of(path: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """The ``(unit, type, token)`` a file's place in the layout names, for
    grouping the files of one project together. The unit is None for the
    layout without a unit level."""
    place = scan_directory.layout_place(str(path), workspace=_WORKSPACE.get())
    if place is None:
        return None, None, None
    return place[1], place[2], place[3]


def _group_of(entry: Dict[str, Any]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """The ``(unit, type, token)`` group a manifest file entry belongs to:
    the project the entry names when the manifest recorded one (a BOM of a
    per-project scan, a slices file of the earlier layout named after its
    type), else the file's place in the layout, else the type the file's
    own name carries (``python-reachables.slices_1.json`` and the other
    split parts of the earlier layout name no project in the manifest).

    An entry that names its type and token but no unit takes the unit its
    place in the layout names for the same type and token: the reports a
    workspace scan writes under ``analysis/<producer>/<unit>/<type>/<token>/``
    carry the unit in the path alone."""
    project_type = entry.get("projectType")
    from_path = _token_of(str(entry.get("path") or ""))
    if isinstance(project_type, str) and project_type:
        unit = entry.get("projectUnit")
        token = str(entry.get("projectToken") or "root")
        if not (isinstance(unit, str) and unit) and from_path[1:] == (project_type, token):
            unit = from_path[0]
        return (
            str(unit) if isinstance(unit, str) and unit else None,
            project_type,
            token,
        )
    if from_path[1] is not None:
        return from_path
    name = os.path.basename(str(entry.get("path") or ""))
    if ".slices" in name and name.endswith(".json"):
        import re

        from depscan.lib.scan_directory import _parse_slice_project_type

        stem = name[: -len(".json")]
        # The split parts of an earlier layout's slices file
        # (``<type>-reachables.slices_1.json``) name the same project.
        stem = re.sub(r"\.slices[_-]\d+$", ".slices", stem)
        parsed = _parse_slice_project_type(stem)
        if parsed:
            return None, parsed, "root"
    return from_path


def _select_tool_for(project_type: str) -> Optional[str]:
    """The language tool a project type selects, or None for a type whose
    slices files are atom's own.

    cdxgen hands the language tools explicit slices paths and persists the
    full raw report to the semantics path, so every slices file of a
    tool-selected project belongs to that tool and atom never reads it: the
    rule the scan applies when it groups the slices files by their place.
    """
    from depscan.lib.bom import _REACHABILITY_TOOLS

    for tool in _REACHABILITY_TOOLS:
        if project_type in tool.project_types:
            return tool.name
    return None


def _stored_atom_version(
    bom_paths: List[str], versions: Dict[str, str], source_root: Optional[str]
) -> str:
    """The atom version the scan recorded for its slices.

    A scan that ran cdxgen recorded the atom the doctor found (the manifest
    carries it); a scan that read stored slices recorded the version the
    BOM's ``metadata.tools`` names, or unknown, and never asked the local
    atom. The manifest's ``sourceRoot`` tells the two apart: only a scan of
    a source tree has one."""
    if source_root is not None:
        return versions.get("atom", "")
    from analysis_lib.evidence.adapters import bom_tool_version

    for path in bom_paths or []:
        document = _read_json(path)
        if isinstance(document, dict):
            version = bom_tool_version(document, "atom")
            if version:
                return version
    return ""


def _bom_entries_of(
    files: List[Dict[str, Any]], group: Tuple[Optional[str], Optional[str], Optional[str]]
) -> List[Dict[str, Any]]:
    """The BOM entries of one ``(unit, type, token)`` group: those in the
    project's folder, or for a scan that ran the type once, the type's BOMs at
    the top of the scan directory."""
    boms = [entry for entry in files if entry.get("role") == "bom"]
    return [entry for entry in boms if _token_of(str(entry.get("path"))) == group] or [
        entry for entry in boms if _group_of(entry) == group
    ]


def _bom_group_of(
    entry: Dict[str, Any],
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """The project group of a BOM entry (see :func:`_group_of`), or no group
    for a BOM that no project owns: one outside the projects' folders whose
    entry names a type and no project, as a scan writes at the top of the
    scan directory when it ran no type per project."""
    if not entry.get("projectToken") and _token_of(str(entry.get("path") or ""))[1] is None:
        return None, None, None
    return _group_of(entry)


def _evinse_index_for(
    scan_dir: str,
    files: List[Dict[str, Any]],
    group: Tuple[Optional[str], Optional[str], Optional[str]],
    source_root: Optional[str],
    scan_root: Optional[str],
):
    """The evinse index of one project's BOM document, for the adapters'
    attribution; None when the group has no readable BOM."""
    from analysis_lib.evidence.adapters.evinse import build_evinse_index

    for entry in _bom_entries_of(files, group):
        path = os.path.join(str(scan_dir), *str(entry.get("path")).split("/"))
        document = _read_json(path)
        if not isinstance(document, dict):
            continue
        return build_evinse_index(
            document,
            source_root=source_root or str(scan_dir),
            scan_root=scan_root,
        )
    return None


def _evinse_indexes(
    scan_dir: str,
    files: List[Dict[str, Any]],
    source_root: Optional[str],
    scan_root: Optional[str],
) -> Dict[str, Any]:
    """The evinse index of every project's BOM, keyed by ``unit/type/token``
    and, for the scans that ran no type per project, by the empty key, whose
    index holds the evidence of every such BOM, the way the scan unites
    them."""
    from analysis_lib.evidence.adapters.evinse import build_evinse_index

    indexes: Dict[str, Any] = {}
    for entry in files:
        if entry.get("role") != "bom":
            continue
        group = _bom_group_of(entry)
        if group[1] is None:
            path = os.path.join(str(scan_dir), *str(entry.get("path")).split("/"))
            document = _read_json(path)
            if not isinstance(document, dict):
                continue
            index = build_evinse_index(
                document, source_root=source_root or str(scan_dir), scan_root=scan_root
            )
            if index is None:
                continue
            if "" in indexes:
                indexes[""].merge(index)
            else:
                indexes[""] = index
            continue
        key = f"{group[0] or ''}/{group[1]}/{group[2]}"
        if key in indexes:
            continue
        # A project's BOM spells its occurrences from the project's own
        # directory, so its index is built from there, with the scanned
        # tree as the scan root, the way the scan built it.
        project_root = source_root
        group_scan_root = scan_root
        if source_root:
            project_root = _project_root_of(scan_dir, group, source_root)
            group_scan_root = source_root
        index = _evinse_index_for(scan_dir, files, group, project_root, group_scan_root)
        if index is not None:
            indexes[key] = index
    return indexes


def _name_indexes(
    scan_dir: str, files: List[Dict[str, Any]], aliases: Dict[str, str]
) -> Dict[str, Any]:
    """The import and module name index of every project's BOM, keyed like
    :func:`_evinse_indexes`: the names the join against a record's own
    project answers for. The BOMs of a type that ran once are united under
    ``//type`` name by name, the way the scan unites them, so a name two of
    them carry for two packages is ambiguous and one that two types share is
    not. A BOM that names no type is under the empty key."""
    from analysis_lib.reachability import declared_component_names

    indexes: Dict[str, Any] = {}
    for entry in files:
        if entry.get("role") != "bom":
            continue
        group = _bom_group_of(entry)
        if group[1] is None:
            project_type = entry.get("projectType")
            key = f"//{project_type}" if isinstance(project_type, str) and project_type else ""
        else:
            key = f"{group[0] or ''}/{group[1]}/{group[2]}"
        project = group[1] is not None
        if project and key in indexes:
            continue
        path = os.path.join(str(scan_dir), *str(entry.get("path")).split("/"))
        document = _read_json(path)
        if not isinstance(document, dict):
            continue
        names = declared_component_names([document], aliases)
        if project:
            indexes[key] = names
            continue
        united = indexes.setdefault(key, {})
        for name, purls in names.items():
            united[name] = set(united.get(name, ())) | set(purls)
    return indexes


def _project_root_of(
    scan_dir: str,
    group: Tuple[Optional[str], Optional[str], Optional[str]],
    source_root: Optional[str],
) -> str:
    """The project directory a ``(unit, type, token)`` group ran in, below
    the scanned tree; the scanned tree itself when the scan ran no project
    for the group or the group is the scan root's."""
    if source_root is None or group[1] is None:
        return source_root or str(scan_dir)
    for project in scan_directory.read_projects(scan_dir).get(group[1] or "") or []:
        if str(project.get("name")) != group[2]:
            continue
        unit = project.get("unit")
        if (str(unit) if isinstance(unit, str) and unit else None) != group[0]:
            continue
        path = str(project.get("path") or "")
        if path and path != ".":
            return os.path.join(source_root, *path.split("/"))
        break
    return source_root


def _read_bom_documents(scan_dir: str, files: List[Dict[str, Any]]) -> List[str]:
    """The BOM files of the scan directory, as absolute paths."""
    paths = []
    for entry in files:
        if entry.get("role") != "bom":
            continue
        path = os.path.join(str(scan_dir), *str(entry.get("path")).split("/"))
        if os.path.isfile(path):
            paths.append(path)
    return paths


def _resolve_unit(
    files: List[Dict[str, Any]], group: Tuple[Optional[str], Optional[str], Optional[str]]
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """``group`` with its unit filled in when the layout names none and the
    BOM entries answer for it.

    The layout of the earlier alphas carried the reports of a unit's
    project without the unit segment (``analysis/<producer>/<type>/<token>/``),
    and the manifest entries of such a file name no unit. Exactly one BOM
    sits at that type and token, and its unit is the file's; several units
    sharing a token would be ambiguous, and an ambiguous group stays
    without a unit."""
    if group[0] is not None:
        return group
    units = {
        entry.get("projectUnit")
        for entry in files
        if entry.get("role") == "bom"
        and entry.get("projectType") == group[1]
        and (entry.get("projectToken") or "root") == (group[2] or "root")
        and isinstance(entry.get("projectUnit"), str)
        and entry.get("projectUnit")
    }
    if len(units) == 1:
        return (next(iter(units)), group[1], group[2])
    return group


def _read_tool_report_records(
    scan_dir: str,
    files: List[Dict[str, Any]],
    tool,
    relative: str,
    path: str,
    group: Tuple[Optional[str], Optional[str], Optional[str]],
    source_root: Optional[str],
    versions: Dict[str, str],
    reads: List[Tuple[str, Any]],
) -> bool:
    """Read one reachability tool's raw report the way the scan read it,
    and append the ``(source, result)`` pair to ``reads``.

    The report may sit at the semantics path cdxgen persists for the tool
    (``slices/<type>/<token>/semantics.slices.json``) or, when dep-scan ran
    the tool itself, at the tool's own place under
    ``analysis/<producer>/<unit>/<type>/<token>/`` (without the unit level in
    a scan directory of an earlier alpha, or of a scan of one repository).
    Both are the tool's report of
    the project the ``group`` names: the read spells the report's paths
    from that project's directory, joins the records through that
    project's BOM evidence, and returns whether the report was read."""
    from depscan.lib.bom import _is_report_ok, _load_tool_report

    group = _resolve_unit(files, group)
    if not os.path.isfile(path):
        return False
    report = _load_tool_report(
        tool.name,
        path,
        _is_report_ok(tool),
        json_load,
        require_report=True,
        fail_on_error=False,
    )
    if report is None:
        return False
    group_scan_root = source_root
    group_source_root = source_root
    if group[1] is not None and source_root:
        group_scan_root = source_root
        group_source_root = _project_root_of(scan_dir, group, source_root)
    evinse_index = _evinse_index_for(scan_dir, files, group, group_source_root, group_scan_root)
    bom_data = {}
    for entry in _bom_entries_of(files, group):
        bom_path = os.path.join(str(scan_dir), *str(entry.get("path")).split("/"))
        document = _read_json(bom_path)
        if isinstance(document, dict):
            bom_data = document
            break
    components = bom_data.get("components", []) or []
    extra = []
    meta_comp = (bom_data.get("metadata") or {}).get("component")
    if isinstance(meta_comp, dict):
        extra.append(meta_comp)
    adapter = tool.import_adapter()
    kwargs: Dict[str, Any] = dict(
        source=relative,
        producer_version=versions.get(tool.name, ""),
        source_root=group_source_root,
        scan_root=group_scan_root,
        evinse_index=evinse_index,
    )
    if tool.name == "dosai":
        kwargs["bom_index"] = adapter.build_bom_purl_index(components, extra_components=extra)
    else:
        kwargs["bom_components"] = components
        kwargs["extra_components"] = extra
        if tool.name == "rusi":
            kwargs["bom_dependencies"] = bom_data.get("dependencies")
    reads.append((relative, adapter.extract(report, **kwargs)))
    return True


#: The name the review gives its per-binary facts document, which the blint
#: adapter reads through its own parameters beside its findings.
BLINT_FACTS_NAME = "binary-facts.json"


def _project_bom_documents(scan_dir, files, group) -> List[Dict[str, Any]]:
    """The BOM documents of the project one manifest entry's ``(unit, type,
    token)`` group names: the BOM entries whose group has the type and the
    token, a unit missing on either side matching any. A scan resolves a
    binary's component against the package list of its own project type,
    so the rebuild reads the same project's documents and no other's."""
    documents: List[Dict[str, Any]] = []
    for entry in files:
        if entry.get("role") != "bom":
            continue
        bom_group = _group_of(entry)
        same_unit = not bom_group[0] or not group[0] or bom_group[0] == group[0]
        if bom_group[1:] != group[1:] or not same_unit:
            continue
        document = _read_json(os.path.join(str(scan_dir), *str(entry.get("path")).split("/")))
        if isinstance(document, dict):
            documents.append(document)
    return documents


def _components_of(documents: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The components of BOM documents."""
    components: List[Dict[str, Any]] = []
    for document in documents:
        components.extend(
            component
            for component in document.get("components") or []
            if isinstance(component, dict)
        )
    return components


def _read_blint_report(
    scan_dir,
    files,
    entry,
    relative,
    path,
    document,
    source_root,
    versions,
    reads,
):
    """One document of a blint review as evidence records.

    A review directory holds the review's reports (the findings and the
    reviews), the per-binary facts document and the per-binary memory-safety
    documents; the file's name tells them apart, and each is read by the
    adapter that owns its format. Every one of them is resolved against the
    project's BOM components and, where the tree is reachable, the
    installed-package index, the inputs the scan itself read them with, so
    a rebuild spells the same record ids the scan wrote.
    """
    from analysis_lib.evidence.adapters import blint as blint_adapter
    from analysis_lib.evidence.adapters import blint_memory_safety as memsafe_adapter

    from depscan.lib.pipeline import root_components

    bom_documents = _project_bom_documents(scan_dir, files, _group_of(entry))
    install_index: Dict[str, str] = {}
    if source_root and bom_documents:
        from depscan.lib import memory_safety as memory_safety_lib

        install_index = memory_safety_lib.install_path_index(bom_documents, str(source_root))
    common: Dict[str, Any] = dict(
        producer_version=versions.get("blint", ""),
        source_root=source_root,
        bom_components=_components_of(bom_documents),
        extra_components=root_components(bom_documents),
        install_index=install_index,
    )
    name = os.path.basename(str(relative))
    if name.endswith(memsafe_adapter.MEMSAFE_SUFFIX):
        reads.append((relative, memsafe_adapter.extract(document, source=relative, **common)))
    elif name == BLINT_FACTS_NAME:
        reads.append(
            (
                relative,
                blint_adapter.extract(
                    None, source=relative, facts_document=document, facts_source=relative, **common
                ),
            )
        )
    else:
        reads.append((relative, blint_adapter.extract(document, source=relative, **common)))
    return True


def _read_cdx_audit_report(
    scan_dir,
    files,
    entry,
    relative,
    path,
    document,
    source_root,
    versions,
    reads,
):
    """One cdx-audit report as evidence records.

    A per-project report sits under its project's token and spells its
    paths from that project's directory, the way the scan ran it; the scan
    root spells the records' paths. The manifest entries of the earlier
    layout name no unit, and the BOM entries answer for it when one unit
    sits at the type and token. The entry's own type and token are read
    first: a workspace scan of an earlier alpha filed the report without
    the unit level, a path the workspace layout cannot place."""
    from analysis_lib.evidence.adapters import cdx_audit as cdx_audit_adapter

    group = _resolve_unit(files, _group_of(entry))
    audit_root = None
    if group[1] is not None and source_root:
        audit_root = _project_root_of(scan_dir, group, source_root)
    reads.append(
        (
            relative,
            cdx_audit_adapter.extract(
                document,
                source=relative,
                producer_version=versions.get("cdx-audit", ""),
                source_root=audit_root or source_root,
                scan_root=source_root if audit_root else None,
            ),
        )
    )
    return True


def _read_tracebom_report(
    scan_dir,
    files,
    entry,
    relative,
    path,
    document,
    source_root,
    versions,
    reads,
):
    """One trace BOM as runtime-trace records."""
    from analysis_lib.evidence.adapters import tracebom as tracebom_adapter

    reads.append(
        (
            relative,
            tracebom_adapter.extract(document, source=relative, source_root=source_root),
        )
    )
    return True


def _read_reachability_tool_report(
    scan_dir,
    files,
    entry,
    relative,
    path,
    document,
    source_root,
    versions,
    reads,
):
    """One raw report of a reachability language tool (rusi, golem, kosi or
    dosai): the same tool report the scan read, of the project its place in
    the layout names."""
    from depscan.lib.bom import _REACHABILITY_TOOLS

    tool = next(
        (t for t in _REACHABILITY_TOOLS if t.name == str(entry.get("producer") or "")),
        None,
    )
    if tool is None:
        return False
    return _read_tool_report_records(
        scan_dir,
        files,
        tool,
        relative,
        path,
        _group_of(entry),
        source_root,
        versions,
        reads,
    )


#: The plugins whose reports carry memory-safety findings in the shared
#: contract, the same names the contract adapter reads.
_PLUGIN_MEMSAFE_PRODUCERS = ("rusi", "golem", "kosi")


def _memory_safety_ran(manifest: Dict[str, Any]) -> bool:
    """Whether the scan ran the memory-safety check: the manifest lists a
    memory-safety analyzer entry only for a scan that did, so a rebuild of
    any other scan keeps the plugins' memory-safety findings, which a
    cdxgen-written report can carry whether or not the check asked, out of
    its store."""
    return any(
        isinstance(analyzer, dict) and analyzer.get("name") == "memory-safety"
        for analyzer in manifest.get("analyzers") or []
    )


def _read_plugin_memory_safety_report(
    scan_dir, files, entry, relative, path, document, source_root, versions, reads
):
    """The memory-safety findings a rusi, golem or kosi report carries, as
    the shared-contract adapter reads them in the scan. A report that holds
    no findings key (the persisted copy of a run that never asked for the
    pass) says nothing and is left out."""
    from analysis_lib.evidence.adapters import memsafe_contract as contract_adapter

    if not (
        isinstance(document, list)
        or (
            isinstance(document, dict)
            and ("memory_safety_findings" in document or "memorySafetyFindings" in document)
        )
    ):
        return False
    producer = contract_adapter.producer_of(document) or str(entry.get("producer") or "")
    if producer not in contract_adapter.PRODUCER_NAMES:
        return False
    from depscan.lib.pipeline import root_components

    bom_documents = _project_bom_documents(scan_dir, files, _group_of(entry))
    reads.append(
        (
            relative,
            contract_adapter.extract(
                document,
                source=relative,
                producer=producer,
                producer_version=versions.get(str(entry.get("producer") or producer), ""),
                source_root=source_root,
                bom_components=[
                    *root_components(bom_documents),
                    *(
                        component
                        for bom in bom_documents
                        for component in bom.get("components") or []
                        if isinstance(component, dict)
                    ),
                ],
            ),
        )
    )
    return True


def _memory_safety_runs(scan_dir) -> Dict[str, Dict[str, Any]]:
    """The atom runs the manifest's memory-safety entries record, by the
    findings document each one wrote."""
    manifest = scan_directory.read_manifest(scan_dir) or {}
    runs: Dict[str, Dict[str, Any]] = {}
    for analyzer in manifest.get("analyzers") or []:
        if not isinstance(analyzer, dict) or analyzer.get("name") != "memory-safety":
            continue
        run = analyzer.get("run")
        for atom_run in (run.get("atomRuns") if isinstance(run, dict) else None) or []:
            if isinstance(atom_run, dict) and atom_run.get("findings"):
                runs[str(atom_run["findings"])] = atom_run
    return runs


def _read_memory_safety_report(
    scan_dir,
    files,
    entry,
    relative,
    path,
    document,
    source_root,
    versions,
    reads,
):
    """One atom memory-safety findings document as evidence records.

    Only the findings documents (``*-memory-safety.json``) are read; the
    parse reports, the SARIF, the atom files and the empty BOM beside them
    are the run's other outputs. The document is read by shape exactly as
    the scan read it. The manifest's ``run`` object names, per findings
    document, the analysed directory's name (which atom wrote in front of
    each path) and, for a dependency run, the package purl the scan
    attributed the findings to, so the rebuilt records carry the same
    attribution. A run the manifest does not describe (an earlier
    version's) is read with the project root its place in the layout
    names. The BOM documents the manifest lists feed the vendored-path
    index of an application run, and the parse report beside the findings
    file feeds the coverage caveats.
    """
    from analysis_lib.evidence.adapters import memory_safety as memory_safety_adapter
    from analysis_lib.evidence.adapters import not_assessed

    if not str(relative).endswith(MEMORY_SAFETY_FINDINGS_SUFFIX):
        return False
    document, problem = _validated_memory_safety(document)
    if problem:
        reads.append((relative, not_assessed(problem)))
        return True
    atom_run = _memory_safety_runs(scan_dir).get(str(relative)) or {}
    purl = str(atom_run.get("purl") or "") or None
    components = []
    if purl is None:
        for candidate in files:
            if candidate.get("role") != "bom":
                continue
            bom_path = os.path.join(scan_dir, *str(candidate.get("path")).split("/"))
            bom_document = _read_json(bom_path)
            if not isinstance(bom_document, dict):
                continue
            metadata = bom_document.get("metadata")
            if isinstance(metadata, dict) and isinstance(metadata.get("component"), dict):
                components.append(metadata["component"])
            components.extend(
                c for c in bom_document.get("components") or [] if isinstance(c, dict)
            )
    if atom_run.get("inputName"):
        project_root = str(atom_run["inputName"])
    else:
        group = _group_of(entry)
        project_root = _project_root_of(scan_dir, group, source_root) if group[1] else source_root
    parse_report = None
    parse_path = (
        os.path.join(scan_dir, *str(relative)[: -len(MEMORY_SAFETY_FINDINGS_SUFFIX)].split("/"))
        + "-parse-report.json"
    )
    parse_document = _read_json(parse_path)
    if isinstance(parse_document, dict):
        parse_report = parse_document
    reads.append(
        (
            relative,
            memory_safety_adapter.extract(
                document,
                source=relative,
                producer_version=versions.get("atom", ""),
                source_root=project_root,
                bom_components=components,
                parse_report=parse_report,
                attribution_purl=purl,
            ),
        )
    )
    return True


def _validated_memory_safety(document):
    """The findings document as the adapter takes it, with the reason it is
    unusable when the JSON holds something other than atom's array."""
    if isinstance(document, list):
        return document, None
    return None, (
        "the atom memory-safety findings were not assessed: the file holds a "
        f"{type(document).__name__}, not the JSON array atom writes"
    )


#: The name every atom memory-safety findings document ends with; the
#: other files of a run are not findings.
MEMORY_SAFETY_FINDINGS_SUFFIX = "-memory-safety.json"

#: The raw reports the rebuild reads, per analyzer, by the end of their
#: name, when an analyzer's producer directory holds other files too. A
#: file that does not match is not opened.
_RAW_REPORT_NAMES = {"memory-safety": MEMORY_SAFETY_FINDINGS_SUFFIX}


def _crypto_ran(manifest: Dict[str, Any]) -> bool:
    """Whether the scan ran the crypto check: the manifest lists a crypto
    analyzer entry only for a scan that did, so a rebuild of any other scan
    keeps the crypto inventory out of its store."""
    return any(
        isinstance(analyzer, dict) and analyzer.get("name") == "crypto"
        for analyzer in manifest.get("analyzers") or []
    )


def _read_crypto_report(
    scan_dir,
    files,
    entry,
    relative,
    path,
    document,
    source_root,
    versions,
    reads,
):
    """One raw report's crypto section as evidence records, read beside the
    producer's own reader: golem, rusi and kosi carry the crypto section in
    the same report their reachability records come from, and dosai's is
    the ``dotnet-crypto.json`` (or cdxgen's ``dosai-crypto.json``) report
    the crypto stage ran or read.

    The crypto assets join against the BOM documents the manifest lists,
    which this reader reads again: the join needs the components'
    identities and their ``provides`` links, and the report alone does not
    carry them. A dosai report that is not the crypto one is skipped.
    """
    from analysis_lib.evidence.adapters import crypto as crypto_adapter

    producer = str(entry.get("producer") or "")
    name = os.path.basename(relative)
    if producer == "dosai" and name not in _CRYPTO_DOSAI_NAMES:
        return False
    if producer not in _CRYPTO_REPORT_PRODUCERS:
        return False
    bom_components: List[dict] = []
    dependencies: List[dict] = []
    for bom_entry in files:
        if bom_entry.get("role") != "bom":
            continue
        bom_relative = str(bom_entry.get("path"))
        bom_document = _read_json(os.path.join(scan_dir, *bom_relative.split("/")))
        if not isinstance(bom_document, dict):
            continue
        for component in bom_document.get("components") or []:
            if isinstance(component, dict):
                bom_components.append(component)
        for dep in bom_document.get("dependencies") or []:
            if isinstance(dep, dict):
                dependencies.append(dep)
    # The scan spelled a per-project report's paths from the project's
    # directory under the scanned tree; the rebuild does the same.
    group = _group_of(entry)
    report_root = source_root
    report_scan_root = None
    if group[1] is not None and source_root:
        report_root = _project_root_of(scan_dir, group, source_root)
        report_scan_root = source_root
    if producer == "dosai":
        result = crypto_adapter.extract_dosai(
            document,
            source=relative,
            producer_version=versions.get("dosai", ""),
            bom_components=bom_components,
            dependencies=dependencies,
            source_root=report_root,
            scan_root=report_scan_root,
        )
    else:
        result = crypto_adapter.extract(
            document,
            producer=producer,
            source=relative,
            producer_version=versions.get(producer, ""),
            bom_components=bom_components,
            dependencies=dependencies,
            source_root=report_root,
            scan_root=report_scan_root,
        )
    reads.append((relative, result))
    return True


#: The producers whose raw reports carry a crypto section the crypto reader
#: reads beside the producer's own reader.
_CRYPTO_REPORT_PRODUCERS = ("golem", "rusi", "kosi", "dosai")

#: The dosai reports that carry crypto; the tool's dataflows and methods
#: reports carry none and are left to the dosai reader.
_CRYPTO_DOSAI_NAMES = ("dotnet-crypto.json", "dosai-crypto.json")


#: The rebuild's raw-report readers, by analyzer name. The registry
#: decides which analyzers' raw reports the rebuild reads
#: (``reports.rebuild``); this table is the reader each one uses.
_RAW_REPORT_READERS = {
    "blint": _read_blint_report,
    "cdx-audit": _read_cdx_audit_report,
    "tracebom": _read_tracebom_report,
    "memory-safety": _read_memory_safety_report,
    "rusi": _read_reachability_tool_report,
    "golem": _read_reachability_tool_report,
    "kosi": _read_reachability_tool_report,
    "dosai": _read_reachability_tool_report,
    "crypto": _read_crypto_report,
}


def rebuild_store(
    scan_dir: str, *, export_to: Optional[str] = None, source_root: Optional[str] = None
) -> Dict[str, Any]:
    """Build ``evidence.db`` for ``scan_dir`` from the files the manifest
    lists, and return a summary of what the store carries.

    Every adapter the scan itself runs reads its files again here, by the
    role and producer the manifest names: the BOM documents to the cdxgen
    adapter, the slices files to atom and to the language tool each file's
    project selects, the raw reports to the adapters of the producers that
    wrote them. The atom usage records are attributed from the BOMs' evinse
    evidence the same way the scan attributed them. The store's own rules
    (exact duplicates collapse, copies that differ only in caveats fold,
    colliding ids take the suffixes in canonical order) are applied by the
    build, so a rebuild gives the same record ids the scan wrote.

    ``source_root`` names the tree the scan read when the manifest's
    ``sourceRoot`` does not resolve here (a scan directory copied or moved
    away from its tree); without it such a rebuild raises
    :class:`StoreError`.
    """

    scan_dir = str(scan_dir)
    if not os.path.isdir(scan_dir):
        raise StoreError(f"'{scan_dir}' is not a directory.")
    manifest = scan_directory.read_manifest(scan_dir)
    if manifest is None:
        raise StoreError(
            f"'{scan_dir}' carries no manifest ({scan_directory.MANIFEST_FILE}); "
            "a rebuild reads the files the manifest lists, so it needs one."
        )
    token = _WORKSPACE.set(scan_directory.is_workspace_scan(scan_dir))
    try:
        return _rebuild_from_manifest(scan_dir, manifest, export_to, source_root)
    finally:
        _WORKSPACE.reset(token)


def _rebuild_from_manifest(
    scan_dir: str,
    manifest: Dict[str, Any],
    export_to: Optional[str],
    source_root: Optional[str],
):
    from analysis_lib.evidence import store as evidence_store
    from analysis_lib.evidence.adapters import atom as atom_adapter
    from analysis_lib.evidence.adapters import cdxgen as cdxgen_adapter
    from analysis_lib.reachability import (
        attribute_atom_usages_evinse,
        attribute_atom_usages_namespace,
        attribute_php_registrations,
        composer_dev_only_purls,
        leave_out_test_use_of_dev_packages,
        load_documents,
        version_aliases,
    )

    files = manifest.get("files")
    if not isinstance(files, list):
        files = scan_directory.walk_files(scan_dir)
    source_root = _manifest_source_root(scan_dir, manifest, source_root)
    versions = _tool_versions(manifest)

    records: List[Any] = []
    reads: List[Tuple[str, Any]] = []

    # --- the raw reports of the producers that read documents, not slices --
    registry = analyzers_lib.default()
    crypto_ran = _crypto_ran(manifest)
    memory_safety_ran = _memory_safety_ran(manifest)
    for entry in files:
        if entry.get("role") != "raw-report":
            continue
        relative = str(entry.get("path"))
        producer = str(entry.get("producer") or "")
        spec = registry.by_name(producer)
        if spec is None or not spec.reports.rebuild:
            continue
        suffix = _RAW_REPORT_NAMES.get(spec.name)
        if suffix and not relative.endswith(suffix):
            continue
        path = os.path.join(scan_dir, *relative.split("/"))
        document = _read_json(path)
        if document is None:
            continue
        reader = _RAW_REPORT_READERS.get(spec.name)
        if reader is not None:
            reader(scan_dir, files, entry, relative, path, document, source_root, versions, reads)
        if memory_safety_ran and producer in _PLUGIN_MEMSAFE_PRODUCERS:
            _read_plugin_memory_safety_report(
                scan_dir, files, entry, relative, path, document, source_root, versions, reads
            )
        if crypto_ran and producer in _CRYPTO_REPORT_PRODUCERS:
            crypto_reader = _RAW_REPORT_READERS.get("crypto")
            if crypto_reader is not None:
                crypto_reader(
                    scan_dir, files, entry, relative, path, document, source_root, versions, reads
                )

    # The dosai crypto report cdxgen's evidence pass persisted beside the
    # slices is no raw report of the manifest's: the crypto reader takes it
    # by name.
    if crypto_ran:
        for entry in files:
            if entry.get("role") == "raw-report":
                continue
            relative = str(entry.get("path"))
            if os.path.basename(relative) != "dosai-crypto.json":
                continue
            document = _read_json(os.path.join(scan_dir, *relative.split("/")))
            if document is not None:
                _read_crypto_report(
                    scan_dir,
                    files,
                    {**entry, "producer": "dosai"},
                    relative,
                    os.path.join(scan_dir, *relative.split("/")),
                    document,
                    source_root,
                    versions,
                    reads,
                )

    # --- the BOM documents, through the cdxgen adapter ----------------------
    crypto_spec = registry.by_name("crypto")
    for entry in files:
        if entry.get("role") != "bom":
            continue
        relative = str(entry.get("path"))
        path = os.path.join(scan_dir, *relative.split("/"))
        document = _read_json(path)
        if document is None or not isinstance(document, dict):
            continue
        group = _group_of(entry)
        introspection_path = f"{path}.introspection.json"
        introspection = _read_json(introspection_path)
        project_root = None
        scan_root = None
        if group[1] is not None and source_root:
            scan_root = source_root
            project_root = _project_root_of(scan_dir, group, source_root)
        reads.append(
            (
                relative,
                cdxgen_adapter.extract(
                    document,
                    source=relative,
                    introspection=introspection,
                    introspection_source=f"{relative}.introspection.json"
                    if introspection is not None
                    else "",
                    source_root=project_root or source_root,
                    scan_root=scan_root,
                ),
            )
        )
        # The BOM's cryptographic-asset components are the inventory the
        # crypto analyzer keeps, beside the cdxgen usage records.
        if crypto_ran and crypto_spec is not None and crypto_spec.reports.rebuild:
            from analysis_lib.evidence.adapters import crypto as crypto_adapter

            reads.append(
                (
                    relative,
                    crypto_adapter.extract_bom(
                        document,
                        source=relative,
                        producer_version=versions.get("cdxgen", ""),
                        dependencies=document.get("dependencies") or [],
                        source_root=project_root or source_root,
                        scan_root=scan_root,
                    ),
                )
            )

    # --- the slices files and OpenAPI documents, per project group ----------
    slices_by_group: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    for entry in files:
        if entry.get("role") not in ("slices", "openapi"):
            continue
        group = _group_of(entry)
        slices_by_group.setdefault(
            (group[0] or "", group[1] or "", group[2] or "root"), []
        ).append(entry)

    atom_records: List[Any] = []
    for group, entries in sorted(slices_by_group.items()):
        unit, project_type, token = group
        if not project_type:
            continue
        # A project outside a workspace has no unit, and its files are
        # looked up by None.
        unit = unit or None
        group = (unit, project_type, token)
        # The scan ran every project of a per-project type with the tree
        # root as the scan root, the project at the scan root included.
        group_scan_root = source_root
        group_source_root = _project_root_of(scan_dir, group, source_root)
        tool_name = _select_tool_for(project_type)
        evinse_index = _evinse_index_for(
            scan_dir, files, group, group_source_root, group_scan_root
        )
        bom_paths = _bom_entries_of(files, group)
        own_boms = [
            os.path.join(scan_dir, *str(e.get("path")).split("/"))
            for e in bom_paths
            if os.path.isfile(os.path.join(scan_dir, *str(e.get("path")).split("/")))
        ]
        reachables, usages, callsites, openapi_files = [], [], [], []
        # The scan reads one report per tool-selected project: the one
        # cdxgen persisted at the semantics path. The other slices files of
        # such a project are the same tool's intermediate reports, never a
        # second read.
        tool_report_read = False
        for entry in entries:
            relative = str(entry.get("path"))
            path = os.path.join(scan_dir, *relative.split("/"))
            if entry.get("role") == "openapi":
                openapi_files.append(path)
                continue
            name = os.path.basename(relative)
            if tool_name is not None:
                if tool_report_read or name != "semantics.slices.json":
                    continue
                from depscan.lib.bom import _REACHABILITY_TOOLS

                tool = next((t for t in _REACHABILITY_TOOLS if t.name == tool_name), None)
                if tool is not None:
                    group_tuple = (unit, project_type, token)
                    tool_report_read = _read_tool_report_records(
                        scan_dir,
                        files,
                        tool,
                        relative,
                        path,
                        group_tuple,
                        source_root,
                        versions,
                        reads,
                    )
                    # The same persisted report carries the engine's
                    # memory-safety findings when its run asked for them.
                    if (
                        tool_report_read
                        and memory_safety_ran
                        and tool.name in _PLUGIN_MEMSAFE_PRODUCERS
                    ):
                        memsafe_report = _read_json(path)
                        if memsafe_report is not None:
                            _read_plugin_memory_safety_report(
                                scan_dir,
                                files,
                                {
                                    "producer": tool.name,
                                    "projectType": project_type,
                                    "projectToken": token,
                                    "projectUnit": unit,
                                    "path": relative,
                                },
                                relative,
                                path,
                                memsafe_report,
                                source_root,
                                versions,
                                reads,
                            )
                    # The same persisted report carries the engine's crypto
                    # section, which the crypto analyzer keeps.
                    if tool_report_read and crypto_ran and tool.name in _CRYPTO_REPORT_PRODUCERS:
                        slices_report = _read_json(path)
                        if slices_report is not None:
                            _read_crypto_report(
                                scan_dir,
                                files,
                                {
                                    "producer": tool.name,
                                    "projectType": project_type,
                                    "projectToken": token,
                                    "projectUnit": unit,
                                    "path": relative,
                                },
                                relative,
                                path,
                                slices_report,
                                source_root,
                                versions,
                                reads,
                            )
                continue
            role = atom_adapter.slice_role(name)
            if role == "reachables":
                reachables.append(path)
            elif role == "usages":
                usages.append(path)
            elif role == "callsites":
                callsites.append(path)
        group_atom = atom_adapter.extract(
            reachables,
            producer_version=_stored_atom_version(own_boms, versions, source_root),
            usages_files=usages,
            callsites_files=callsites,
            openapi_files=openapi_files,
            scan_dir=scan_dir,
            source_root=group_source_root,
            scan_root=group_scan_root,
        )
        if group_atom is not None and group_atom.status == "completed":
            atom_records.extend(group_atom.records)

    # --- the atom usage attribution, from the BOMs' evinse evidence --------
    all_bom_paths = _read_bom_documents(scan_dir, files)
    if atom_records:
        indexes = _evinse_indexes(scan_dir, files, source_root, source_root)
        documents = load_documents(all_bom_paths) if all_bom_paths else []
        aliases = version_aliases(documents)
        name_indexes = _name_indexes(scan_dir, files, aliases) if all_bom_paths else {}

        def index_for(record):
            group = _token_of(record.source or "")
            if group[1] is None:
                return indexes.get("")
            return indexes.get(f"{group[0] or ''}/{group[1]}/{group[2]}") or indexes.get("")

        # The packages another project of a per-project PHP scan declares.
        projects, project_of, declared_types = scan_directory.composer_namespace_projects(
            scan_dir, all_bom_paths, aliases
        )
        across, _ambiguous = attribute_atom_usages_namespace(
            atom_records, projects, project_of, declared_types
        )
        credited = {str(record.discriminator).split(":", 1)[1] for record in across}
        missed: List[Any] = []
        occurrences = [
            record
            for _source, result in reads
            if result is not None and result.status == "completed"
            for record in result.records
            if record.kind == "occurrence"
        ]
        attributed, _unmatched = attribute_atom_usages_evinse(
            [*occurrences, *atom_records], index_for, aliases, missed
        )
        unmatched = sum(record.id not in credited for record in missed)
        if unmatched:
            LOG.warning(
                "%d atom usage record(s) name no package in the BOMs' evinse "
                "evidence at their lines and were left unattributed.",
                unmatched,
            )
        # The records both joins left without purls get the import and
        # module name join, against the components of the record's own
        # project only, and only when exactly one component answers for the
        # name. The scan applies the same rule from the same places, so the
        # records and their ids agree.
        from analysis_lib.reachability import attribute_atom_usages_unique_module

        already = {
            str(record.discriminator)[len("attributed:") :]
            for record in attributed
            if record.discriminator and str(record.discriminator).startswith("attributed:")
        }

        def names_for(record):
            group = _token_of(record.source or "")
            if group[1] is None:
                return name_indexes.get("")
            key = f"{group[0] or ''}/{group[1]}/{group[2]}"
            return name_indexes.get(key, name_indexes.get(f"//{group[1]}"))

        def file_purls(record):
            index = index_for(record)
            if index is None or not record.locations:
                return ()
            return index.purls_in_file(record.locations[0].file)

        module_joined, _module_unmatched = attribute_atom_usages_unique_module(
            [record for record in atom_records if record.id not in already],
            names_for,
            aliases,
            file_purls,
        )
        joined = leave_out_test_use_of_dev_packages(
            [*atom_records, *attributed, *module_joined, *across],
            composer_dev_only_purls(documents, aliases),
        )
        documents_of = scan_directory.composer_documents_of(scan_dir, all_bom_paths)
        records.extend(joined)
        records.extend(attribute_php_registrations(joined, occurrences, documents_of, aliases))

    for _source, result in reads:
        if result is not None and result.status == "completed":
            records.extend(result.records)

    # The scan ids every location-less record from the project its report
    # belongs to; the rebuild applies the same rule so the ids agree.
    from analysis_lib.evidence import apply_scope

    apply_scope(records, lambda source: scan_directory.layout_place(source, scan_dir))

    # --- the store ----------------------------------------------------------
    db_path = os.path.join(scan_dir, scan_directory.EVIDENCE_DB_FILE)
    findings_document = scan_directory.read_findings(scan_dir) or {}
    findings = findings_document.get("findings") or []
    artifacts = _artifact_rows(files, scan_dir)
    scan_row = {
        "depscan_version": manifest.get("depscanVersion"),
        "layout_version": manifest.get("layoutVersion"),
        "tools": manifest.get("tools"),
    }
    repositories = manifest.get("repositories")
    repositories_rows = (
        list(repositories.get("repositories") or []) if isinstance(repositories, dict) else []
    )
    written = evidence_store.build(
        db_path,
        records,
        scan=scan_row,
        repositories=repositories_rows,
        projects=_project_rows(scan_dir),
        artifacts=artifacts,
        components=_component_rows(scan_dir, files),
        findings=findings,
    )
    exported = None
    if export_to:
        exported = evidence_store.export(db_path, export_to)
    LOG.info(
        "Rebuilt the evidence store at %s: %d record(s), %d artifact(s), %d finding(s).",
        db_path,
        written,
        len(artifacts),
        len(findings),
    )
    return {
        "db": db_path,
        "records": written,
        "artifacts": len(artifacts),
        "findings": len(findings),
        "export": exported,
    }


def export_store(scan_dir: str, out_path: Optional[str] = None) -> str:
    """Write ``evidence.jsonl`` for a scan directory and return its path."""
    from analysis_lib.evidence import store as evidence_store

    scan_dir = str(scan_dir)
    db_path = os.path.join(scan_dir, scan_directory.EVIDENCE_DB_FILE)
    if not os.path.isfile(db_path):
        raise StoreError(
            f"'{scan_dir}' carries no evidence store ({scan_directory.EVIDENCE_DB_FILE}); "
            "run `depscan store rebuild` first."
        )
    target = out_path or os.path.join(scan_dir, scan_directory.EVIDENCE_FILE)
    evidence_store.export(db_path, target)
    return target


def dump_store(scan_dir: str) -> str:
    """The deterministic dump of a scan directory's store."""
    from analysis_lib.evidence import store as evidence_store

    scan_dir = str(scan_dir)
    db_path = os.path.join(scan_dir, scan_directory.EVIDENCE_DB_FILE)
    if not os.path.isfile(db_path):
        raise StoreError(
            f"'{scan_dir}' carries no evidence store ({scan_directory.EVIDENCE_DB_FILE}); "
            "run `depscan store rebuild` first."
        )
    return evidence_store.dump(db_path)


__all__ = ["StoreError", "dump_store", "export_store", "rebuild_store"]
