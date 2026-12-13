"""The unsafe-boundary inventory of one project type of a scan.

The memory-safety stage reads the inventory through :func:`boundary_result`:
the BOM documents of the type, and the raw golem, rusi and kosi reports the
same scan wrote for the type's projects. A report is read from the scan's
own places for it, ``slices/<type>/<token>/semantics.slices.json`` (the
report cdxgen persisted) and ``analysis/<tool>/<type>/<token>/`` (the report
dep-scan's own direct run wrote), one place per project root of the type,
so a multi-project scan reads each project's report and never a report of
another type or another scan. The adapter in
:mod:`analysis_lib.evidence.adapters.boundaries` builds the records.
"""

from __future__ import annotations

import os
from typing import Any, List, Optional, Tuple

from analysis_lib.evidence import EvidenceCaveat
from analysis_lib.evidence.adapters import STATUS_COMPLETED, AdapterResult
from analysis_lib.evidence.adapters import boundaries as boundaries_adapter

from depscan.lib.config import UNIVERSAL_SCAN_TYPE


def _project_places(scan) -> List[Tuple[str, Optional[str]]]:
    """The ``(token, unit)`` of every project root the scan ran for this
    type, or the single ``root`` place of a scan that ran the type once."""
    places: List[Tuple[str, Optional[str]]] = []
    for result in getattr(scan, "root_results", None) or []:
        if not getattr(result, "success", False):
            continue
        place = (str(getattr(result, "safe_name", "") or "root"), getattr(result, "unit", None))
        if place not in places:
            places.append(place)
    return places or [("root", None)]


def _tool_types(tool, project_type: str) -> List[str]:
    """The project types under which this scan type keeps ``tool``'s
    reports: the type itself when the tool analyses it, every type of the
    tool for a universal or BOM scan, and none otherwise."""
    if project_type in tool.project_types:
        return [project_type]
    if project_type in (UNIVERSAL_SCAN_TYPE, "bom", ""):
        return [UNIVERSAL_SCAN_TYPE]
    return []


def scan_report_places(ctx, scan, *, prefer_memory_safety: bool = False) -> dict:
    """The parsed raw reports of each producer this scan type holds, with
    the place each was read from, as ``{tool name: [(report, path), ...]}``,
    read from the scan's own places only. ``path`` is the report's
    directory-relative forward-slash spelling.

    ``prefer_memory_safety`` reads the report that carries the
    memory-safety findings when more than one place holds a readable one:
    the layout ranks the report cdxgen persisted first, and that copy can
    predate the pass a scan with the memory-safety check asked for, whose
    findings the direct run wrote under ``analysis/`` instead."""
    from depscan.lib.bom import GOLEM_TOOL, KOSI_TOOL, RUSI_TOOL, _find_named_report

    bases = []
    for base in (getattr(ctx, "reports_dir", None), getattr(scan, "bom_dir", None)):
        if base and os.path.isdir(str(base)) and str(base) not in bases:
            bases.append(str(base))
    project_type = str(getattr(scan, "project_type", "") or "")
    reports: dict = {}
    for tool in (GOLEM_TOOL, RUSI_TOOL, KOSI_TOOL):
        types = _tool_types(tool, project_type)
        found = reports.setdefault(tool.name, [])
        if not types:
            continue
        read = set()
        for token, unit in _project_places(scan):
            for base in bases:
                report, relative = _find_named_report(
                    base,
                    tool,
                    types,
                    False,
                    token=token,
                    legacy=False,
                    unit=unit,
                    prefer_memory_safety=prefer_memory_safety,
                )
                key = (
                    os.path.realpath(os.path.join(base, *relative.split("/"))) if relative else ""
                )
                if report is None or key in read:
                    continue
                read.add(key)
                found.append((report, relative))
                break
    return reports


def scan_reports(ctx, scan) -> dict:
    """The parsed raw reports of each producer this scan type holds, as
    ``{tool name: [report, ...]}``, read from the scan's own places only."""
    return {
        tool: [report for report, _relative in places]
        for tool, places in scan_report_places(ctx, scan).items()
    }


def boundary_result(ctx, scan, bom_files: List[str]) -> Optional[AdapterResult]:
    """The unsafe-boundary inventory of the scan type's BOM documents and
    raw reports, or None when the type has no readable BOM document.

    A result the adapter could not build at all carries its reason as a
    ``coverage-gap`` caveat too, so the analyzer entry states it.
    """
    from depscan.lib.pipeline import _bom_document, _relative_path

    documents: List[Any] = []
    seen = set()
    for bom_file in bom_files or []:
        document = _bom_document(scan, bom_file)
        if isinstance(document, dict) and id(document) not in seen:
            seen.add(id(document))
            documents.append(document)
    if not documents:
        return None
    reports = scan_reports(ctx, scan)
    source = (_relative_path(bom_files[0], ctx.reports_dir) or "bom") if bom_files else "bom"
    result = boundaries_adapter.extract(
        documents,
        source=source,
        golem_reports=reports.get("golem", []),
        rusi_reports=reports.get("rusi", []),
        kosi_reports=reports.get("kosi", []),
        source_root=getattr(ctx, "source_root", None),
    )
    if result.status != STATUS_COMPLETED and result.reason:
        result.caveats.append(EvidenceCaveat(kind="coverage-gap", detail=result.reason))
    return result


def gap_details(result: Optional[AdapterResult]) -> List[str]:
    """The inventory's coverage gaps as text, for the analyzer entry's
    not-assessed reason."""
    return [
        caveat.detail
        for caveat in (result.caveats if result is not None else [])
        if caveat.kind == "coverage-gap"
    ]


__all__ = ["boundary_result", "gap_details", "scan_report_places", "scan_reports"]
