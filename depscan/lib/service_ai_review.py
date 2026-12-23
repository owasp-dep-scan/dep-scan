"""Rendering of the services and AI inventory tables.

The rows come from the evidence records the cdxgen adapter built: one
row per CycloneDX service (name, endpoints, stated authentication,
trust zone, producing detector and finding count) and one row per
model, dataset, MCP server and agent configuration of the AI inventory
(name and the risk properties the record states). The same row builders
feed the console tables, the HTML report sections and the ``depscan
mcp`` listing tools, so every surface counts the same records the same
way. Nothing here runs a tool.
"""

from typing import Any, Dict, Iterable, List, Optional, Tuple

from analysis_lib.evidence.service_facts import redact_credentials, service_direction
from rich import box
from rich.markup import escape
from rich.table import Table

#: The console table titles, which the HTML report generator recognises.
SERVICES_TABLE_TITLE = "Services (SaaSBOM)"
AI_TABLE_TITLE = "AI Inventory (AIBOM)"


def records_for_scan(reports_dir: Any) -> List[Any]:
    """The evidence records of a saved scan directory, or an empty list
    when it holds no readable store: the inventory tables then render
    nothing, the way a scan without evidence records no services."""
    import os

    if not reports_dir or not os.path.isdir(str(reports_dir)):
        return []
    path = os.path.join(str(reports_dir), "evidence.db")
    if not os.path.isfile(path):
        return []
    try:
        from analysis_lib.evidence.store import read as read_store

        return list(read_store(path))
    except Exception:  # noqa: BLE001 - an unreadable store is no inventory, stated by the empty tables
        return []


def _attributes(record: Any) -> Dict[str, Any]:
    attributes = getattr(record, "attributes", None)
    return attributes if isinstance(attributes, dict) else {}


def _grouped(record: Any, *names: str) -> List[str]:
    """A record's stated property values from its grouped attributes."""
    attributes = _attributes(record)
    values: List[str] = []
    for group_name in ("aiProperties", "properties"):
        grouped = attributes.get(group_name)
        if not isinstance(grouped, dict):
            continue
        for name in names:
            raw = grouped.get(name)
            if isinstance(raw, list):
                values.extend(str(value) for value in raw if str(value).strip())
            elif raw is not None and str(raw).strip():
                values.append(str(raw))
    return values


def _is_service_record(record: Any) -> bool:
    return (
        getattr(record, "kind", None) == "entry-point"
        and getattr(getattr(record, "producer", None), "name", None) == "cdxgen"
        and "detector" in _attributes(record)
    )


def service_rows(
    records: Optional[Iterable[Any]], findings: Optional[Iterable[Any]]
) -> List[Dict[str, Any]]:
    """One row per distinct CycloneDX service in ``records``.

    Repeated records of one service (the same service in two BOM
    documents) collapse onto one row keyed by its name, detector,
    endpoints and bom-ref, and the rows come out in that order, so a
    page of them is in name order. The finding count names every finding
    on any of the collapsed records. Endpoints are shown without
    credentials even when an older store kept them.
    """
    return [row for row, _named in _services_with_findings(records, findings)]


def service_rows_with_findings(
    records: Optional[Iterable[Any]], findings: Optional[Iterable[Any]]
) -> List[Dict[str, Any]]:
    """The rows of :func:`service_rows`, each also naming in
    ``findingIndexes`` the positions its counted findings have in
    ``findings``. The HTML report links to them; the console and the MCP
    tool keep the plain rows."""
    return [
        {**row, "findingIndexes": named}
        for row, named in _services_with_findings(records, findings)
    ]


def _services_with_findings(
    records: Optional[Iterable[Any]], findings: Optional[Iterable[Any]]
) -> List[Tuple[Dict[str, Any], List[int]]]:
    """Each service row with the positions of its findings."""
    held = [record for record in records or [] if _is_service_record(record)]
    finding_dicts = [
        (position, finding)
        for position, finding in enumerate(findings or [])
        if isinstance(finding, dict)
    ]
    grouped: Dict[tuple, List[Any]] = {}
    for record in held:
        attributes = _attributes(record)
        key = (
            str(attributes.get("name") or ""),
            str(attributes.get("detector") or ""),
            tuple(attributes.get("endpoints") or []),
            str(attributes.get("bomRef") or ""),
        )
        grouped.setdefault(key, []).append(record)
    rows: List[Tuple[Dict[str, Any], List[int]]] = []
    for key in sorted(grouped):
        group = grouped[key]
        first = group[0]
        attributes = _attributes(first)
        record_ids = {record.id for record in group}
        named: List[int] = []
        identities = {
            (asset.type, asset.identity)
            for record in group
            for asset in getattr(getattr(record, "subject", None), "assets", None) or []
        }
        for position, finding in finding_dicts:
            hit = bool(record_ids & set(finding.get("evidence") or []))
            if not hit:
                hit = any(
                    isinstance(asset, dict)
                    and (asset.get("type"), asset.get("identity")) in identities
                    for asset in finding.get("assets") or []
                )
            if hit:
                named.append(position)
        state = attributes.get("authenticatedState")
        if attributes.get("authenticated") is True or state == "stated-true":
            authentication = "stated-authenticated"
        elif attributes.get("authenticated") is False or state == "stated-false":
            authentication = "stated-unauthenticated"
        else:
            authentication = "not stated"
        rows.append(
            (
                {
                    "name": str(attributes.get("name") or ""),
                    "endpoints": [
                        redact_credentials(str(endpoint))
                        for endpoint in attributes.get("endpoints") or []
                    ],
                    "direction": service_direction(attributes),
                    "authentication": authentication,
                    "trustZone": str(attributes.get("trustZone") or "-"),
                    "source": str(attributes.get("detector") or "-"),
                    "findings": len(named),
                },
                named,
            )
        )
    return rows


def services_table(rows: List[Dict[str, Any]]) -> Table:
    """The console table of services, counted by the caption."""
    table = Table(
        title=SERVICES_TABLE_TITLE,
        box=box.DOUBLE_EDGE,
        header_style="bold magenta",
        show_lines=True,
        min_width=150,
        caption=f"Services count: {len(rows)}",
    )
    for header in ("Service", "Endpoints", "Authentication", "Trust zone", "Source", "Findings"):
        table.add_column(
            header=header,
            vertical="top",
            overflow="fold" if header in ("Service", "Endpoints") else "ellipsis",
        )
    for row in rows:
        table.add_row(
            escape(row["name"]),
            escape("\n".join(row["endpoints"]) or "-"),
            escape(row["authentication"]),
            escape(row["trustZone"]),
            escape(row["source"]),
            str(row["findings"]),
        )
    return table


def _asset_name(record: Any) -> str:
    for asset in getattr(getattr(record, "subject", None), "assets", None) or []:
        for part in str(asset.identity or "").split(";"):
            key, _, value = part.partition("=")
            if key == "name" and value:
                return value
    attributes = _attributes(record)
    return str(attributes.get("name") or "")


def _pinned(record: Any) -> str:
    revisions = _grouped(record, "cdx:ai:revision")
    if revisions:
        return "pinned"
    pinned = _grouped(record, "cdx:ai:pinned")
    if pinned and pinned[0].strip().lower() == "true":
        return "pinned"
    for purl in getattr(getattr(record, "subject", None), "purls", None) or []:
        tail = str(purl).rsplit("/", 1)[-1]
        if "@" in tail and tail.rsplit("@", 1)[1]:
            return "pinned"
    return "unpinned" if getattr(getattr(record, "subject", None), "purls", None) else "unknown"


def _model_detail(record: Any) -> str:
    parts = []
    providers = _grouped(record, "cdx:ai:provider")
    if providers:
        parts.append(f"provider {providers[0]}")
    runtimes = _grouped(record, "cdx:ai:runtime")
    if runtimes:
        parts.append(f"runtime {runtimes[0]}")
    parts.append(_pinned(record))
    if any(
        value.strip().lower() == "true"
        for value in _grouped(record, "cdx:ai:unsafeDeserialization")
    ):
        parts.append("unsafe deserialization")
    if any(
        value.strip().lower() == "true" for value in _grouped(record, "cdx:ai:trustRemoteCode")
    ):
        parts.append("trust_remote_code")
    return "; ".join(parts)


def _mcp_detail(record: Any) -> str:
    attributes = _attributes(record)
    parts = []
    transport = (
        str(attributes.get("transport") or "")
        or (_grouped(record, "cdx:mcp:transport") or [""])[0]
    )
    if transport:
        parts.append(f"transport {transport}")
    if attributes.get("authenticated") is True:
        parts.append("authenticated")
    elif attributes.get("authenticated") is False:
        parts.append("no authentication stated")
    tools = (
        str(attributes.get("toolCount") or "")
        or (_grouped(record, "cdx:mcp:toolCount") or [""])[0]
    )
    if tools:
        parts.append(f"{tools} tool(s)")
    return "; ".join(parts)


def _agent_detail(record: Any) -> str:
    parts = []
    kinds = _grouped(record, "cdx:file:kind")
    if kinds:
        parts.append(kinds[0])
    if any(
        value.strip().lower() == "true"
        for value in _grouped(record, "cdx:agent:permissionAllowsAll")
    ):
        parts.append("allows every permission")
    hooks = _grouped(record, "cdx:agent:hookCount")
    if hooks:
        parts.append(f"{hooks[0]} hook(s)")
    return "; ".join(parts)


def ai_inventory_rows(records: Optional[Iterable[Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """The AI inventory of ``records`` by kind: models, datasets, MCP
    servers and agent configurations, one row per distinct asset."""
    inventory: Dict[str, List[Dict[str, Any]]] = {
        "models": [],
        "datasets": [],
        "mcpServers": [],
        "agentConfigs": [],
    }
    keys = {
        "model": ("models", _model_detail),
        "dataset": (
            "datasets",
            lambda record: "; ".join(_grouped(record, "cdx:ai:provider", "cdx:ai:kind")),
        ),
        "mcp-server": ("mcpServers", _mcp_detail),
        "agent-config": ("agentConfigs", _agent_detail),
    }
    seen: Dict[str, set] = {name: set() for name in inventory}
    for record in records or []:
        for asset in getattr(getattr(record, "subject", None), "assets", None) or []:
            target = keys.get(asset.type)
            if target is None:
                continue
            group, detail_of = target
            identity = (asset.type, asset.identity)
            if identity in seen[group]:
                continue
            seen[group].add(identity)
            purls = [
                str(purl)
                for purl in getattr(getattr(record, "subject", None), "purls", None) or []
            ]
            inventory[group].append(
                {
                    "name": _asset_name(record),
                    "purl": purls[0] if purls else "",
                    "detail": detail_of(record),
                }
            )
    for group in inventory.values():
        group.sort(key=lambda row: (row["name"], row["purl"]))
    return inventory


def ai_inventory_is_empty(inventory: Dict[str, List[Dict[str, Any]]]) -> bool:
    return not any(inventory.values())


def ai_inventory_table(inventory: Dict[str, List[Dict[str, Any]]]) -> Table:
    """The console table of the AI inventory, one section per kind."""
    total = sum(len(rows) for rows in inventory.values())
    table = Table(
        title=AI_TABLE_TITLE,
        box=box.DOUBLE_EDGE,
        header_style="bold magenta",
        show_lines=True,
        min_width=150,
        caption=f"AI inventory count: {total}",
    )
    for header in ("Kind", "Name", "Details"):
        table.add_column(
            header=header,
            vertical="top",
            overflow="fold" if header in ("Name", "Details") else "ellipsis",
        )
    labels = (
        ("models", "model"),
        ("datasets", "dataset"),
        ("mcpServers", "mcp-server"),
        ("agentConfigs", "agent-config"),
    )
    for group, label in labels:
        for row in inventory.get(group, []):
            table.add_row(
                escape(label),
                escape(row["purl"] or row["name"]),
                escape(row["detail"] or "-"),
            )
    return table
