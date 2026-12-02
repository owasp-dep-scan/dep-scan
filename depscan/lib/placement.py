"""Build the placement of a scan's findings from what the scan recorded.

:class:`analysis_lib.findings.placement.Placement` says which units and
projects a finding lives in, from the BOM components each project declares.
This module builds it from the two places those declarations are recorded:
the evidence store of a saved scan (one read of its ``component`` and
``repository`` tables) and, while a scan is still running and the store does
not hold them yet, the component rows the pipeline reads from the BOMs on
disk.
"""

import os
from typing import Any, Dict, Iterable, Optional

import sqlite3

from analysis_lib.evidence.query import OutdatedStoreError, open_current
from analysis_lib.findings.placement import Declaration, Placement

from depscan.lib import scan_directory


def from_rows(
    component_rows: Iterable[Dict[str, Any]], repositories: Iterable[Dict[str, Any]] = ()
) -> Optional[Placement]:
    """The placement of component rows (``purl``, ``repository``,
    ``project_type``, ``token``, as the store's ``component`` table has
    them) and repository entries (``name``, ``path``).

    None when there are no component rows: a scan whose BOMs the scan
    directory does not hold (a BOM given from elsewhere) cannot say where
    anything lives, and an empty placement would let every selector on a
    unit or a project pass without having looked at anything."""
    from analysis_lib.findings.vdr_convert import comparable_purl

    declarations = [
        Declaration(
            comparable=str(row.get("comparable") or comparable_purl(str(row["purl"]))),
            unit=str(row.get("repository") or ""),
            project_type=str(row.get("project_type") or ""),
            token=str(row.get("token") or "root"),
        )
        for row in component_rows
        if row.get("purl")
    ]
    if not declarations:
        return None
    pairs = [
        (str(repository.get("name") or ""), str(repository.get("path") or ""))
        for repository in repositories
    ]
    return Placement(declarations=declarations, repositories=pairs)


def from_store(reports_dir: str) -> Optional[Placement]:
    """The placement a saved scan's store gives, or None when the scan has
    no store this version can read (the caller says so rather than
    answering as if no finding lived anywhere)."""
    path = os.path.join(str(reports_dir), scan_directory.EVIDENCE_DB_FILE)
    if not os.path.isfile(path):
        return None
    try:
        conn = open_current(path)
    except (OutdatedStoreError, sqlite3.DatabaseError):
        return None
    try:
        rows = [
            {
                "purl": row["purl"],
                "comparable": row["comparable"],
                "repository": row["repository"],
                "project_type": row["project_type"],
                "token": row["token"],
            }
            for row in conn.execute(
                "SELECT purl, comparable, repository, project_type, token FROM component"
            )
        ]
        repositories = [
            {"name": row["name"], "path": row["path"]}
            for row in conn.execute("SELECT name, path FROM repository")
        ]
    except sqlite3.DatabaseError:
        return None
    finally:
        conn.close()
    return from_rows(rows, repositories)
