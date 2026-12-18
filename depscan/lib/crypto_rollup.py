"""The roll-up of several crypto scans: one table for the portfolio.

``depscan crypto dir1 dir2 ...`` (or one directory that holds scan
directories) lays every scan's migration view beside the others: per
project the counts per action, the oldest open item (the earliest due
date a decision carries, overdue first), the next deadline the IR 8547
or CNSA dates carry, and per owner the items they hold. Counts are per
project and per asset identity and are never summed across projects or
slices: the owners table is per project and owner, and the document says
so, because a use that two projects share is two decisions, not one.
"""

from typing import Any, Dict, List, Optional

from analysis_lib.findings.crypto_actions import ACTION_IDS

#: The deadline that sorts after every real one, so a row without one
#: never wins the next-deadline cell.
_NO_DEADLINE = "9999-12-31"


def rollup(scan_views: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The roll-up document of several scans' views, in the order they
    were given. Each entry of ``scan_views`` is a dict with the view
    document under ``view`` and the scan directory under ``scanDir``."""
    projects: List[Dict[str, Any]] = []
    owners: List[Dict[str, Any]] = []
    for entry in scan_views:
        view = entry.get("view") or {}
        project = view.get("project") or None
        actions = {action_id: 0 for action_id in ACTION_IDS}
        rows = list(view.get("assets") or []) + list(view.get("dependencies") or [])
        for row in rows:
            for action in row.get("actions") or []:
                if action in actions:
                    actions[action] += 1
        open_rows = [row for row in rows if row.get("due")]
        oldest: Optional[Dict[str, Any]] = None
        if open_rows:
            oldest_row = min(
                open_rows,
                key=lambda row: (
                    not bool(row.get("overdue")),
                    str(row.get("due") or ""),
                ),
            )
            oldest = {
                "name": oldest_row.get("name"),
                "identity": oldest_row.get("identity") or oldest_row.get("component"),
                "due": oldest_row.get("due"),
                "overdue": bool(oldest_row.get("overdue")),
                "owner": oldest_row.get("owner"),
                "mitigation": oldest_row.get("mitigation"),
            }
        deadline = None
        for row in rows:
            value = row.get("deadline")
            if value and str(value) < str(deadline or _NO_DEADLINE):
                deadline = value
        owner_counts: Dict[str, int] = {}
        for row in rows:
            owner = str(row.get("owner") or "").strip()
            if owner:
                owner_counts[owner] = owner_counts.get(owner, 0) + 1
        projects.append(
            {
                "scanDir": entry.get("scanDir"),
                "project": project,
                "actions": actions,
                "oldestOpen": oldest,
                "nextDeadline": deadline,
                "owners": owner_counts,
                "notAssessed": view.get("notAssessed") or [],
                "emptyState": view.get("emptyState"),
            }
        )
        for owner, count in owner_counts.items():
            owners.append({"owner": owner, "project": project, "items": count})
    return {
        "projects": projects,
        "owners": owners,
        "note": (
            "counts are per project and per asset identity; they are never summed "
            "across projects or slices, so a use two projects share is two rows"
        ),
    }


def print_rollup(document: Dict[str, Any], console: Any, limit: Optional[int] = None) -> None:
    """The console tables of a roll-up: one row per project with its
    counts per action, the oldest open item and the next deadline, then
    the owners table. ``limit`` cuts each table to that many rows and the
    console says how many it left out; the JSON document is never cut."""
    from rich.table import Table

    from rich.markup import escape

    table = Table(box=None, show_header=True, header_style="bold")
    table.add_column("Project")
    for action_id in ACTION_IDS:
        table.add_column(action_id)
    table.add_column("Oldest open")
    table.add_column("Next deadline")
    all_projects = document.get("projects") or []
    projects = all_projects if limit is None else all_projects[:limit]
    for project in projects:
        actions = project.get("actions") or {}
        oldest = project.get("oldestOpen") or {}
        oldest_text = ""
        if oldest:
            oldest_text = str(oldest.get("name") or "")
            if oldest.get("due"):
                oldest_text += f" due {oldest['due']}"
            if oldest.get("overdue"):
                oldest_text += " (overdue)"
        table.add_row(
            escape(str(project.get("project") or project.get("scanDir") or "")),
            *(str(actions.get(action_id) or 0) for action_id in ACTION_IDS),
            escape(oldest_text),
            escape(str(project.get("nextDeadline") or "")),
        )
    console.print(table)
    if len(all_projects) > len(projects):
        console.print(
            f"[dim]{len(all_projects) - len(projects)} more project(s) not shown "
            f"(--limit {limit}); the JSON document lists every project.[/dim]"
        )
    all_owners = document.get("owners") or []
    owner_rows = all_owners if limit is None else all_owners[:limit]
    if owner_rows:
        owners_table = Table(box=None, show_header=True, header_style="bold")
        owners_table.add_column("Owner")
        owners_table.add_column("Project")
        owners_table.add_column("Items")
        for row in owner_rows:
            owners_table.add_row(
                escape(str(row.get("owner") or "")),
                escape(str(row.get("project") or "")),
                str(row.get("items") or 0),
            )
        console.print(owners_table)
        if len(all_owners) > len(owner_rows):
            console.print(
                f"[dim]{len(all_owners) - len(owner_rows)} more owner row(s) not shown "
                f"(--limit {limit}); the JSON document lists every row.[/dim]"
            )
    for project in all_projects:
        for entry in project.get("notAssessed") or []:
            console.print(
                "[dim]Not assessed:[/dim] "
                + escape(str(project.get("project") or project.get("scanDir") or ""))
                + ": "
                + escape(str(entry.get("fact") or ""))
                + ": "
                + escape(str(entry.get("reason") or ""))
            )
    console.print(f"[dim]{document.get('note') or ''}[/dim]")
