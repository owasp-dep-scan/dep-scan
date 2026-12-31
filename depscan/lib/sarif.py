"""The SARIF files of a scan directory, written from its findings.

The writer itself is :mod:`analysis_lib.findings.sarif_write`; this module
gathers what only the scan directory knows: the matched advisory records a
rule's help text and link come from, the witness paths of the evidence
store, the manifests that declare each affected package, the scanned root
the locations are made relative to, the git work tree that holds it, and
the workspace units that name the runs.
"""

import os
import re
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from analysis_lib.evidence import store as evidence_store
from analysis_lib.evidence.lookup import frames_of
from analysis_lib.findings.sarif_write import (
    SourceTree,
    log_from_findings,
    root_manifests_at,
    serialise,
)
from analysis_lib.purls import comparable_purl

from depscan.lib.logger import LOG
from depscan.lib.verdict_words import inventory_failures

#: The name of the first SARIF file in the scan directory; the next ones
#: continue ``depscan-2.sarif`` and so on.
SARIF_FILE = "depscan.sarif"

#: The files a scan writes and an earlier scan in the same directory may
#: have left behind: they are this scan's to replace.
_SARIF_FILES = re.compile(r"^depscan(?:-\d+)?\.sarif$")


def advisory_entries_map(vulns: Iterable[Mapping[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """The matched advisory records a SARIF rule reads its text and link
    from, by advisory id. The first record of each id wins."""
    out: Dict[str, Dict[str, Any]] = {}
    for vuln in vulns or []:
        if not isinstance(vuln, Mapping):
            continue
        rule = str(vuln.get("id") or "")
        if rule and rule not in out:
            out[rule] = dict(vuln)
    return out


def witness_paths_for(
    findings: Iterable[Mapping[str, Any]], reports_dir: str
) -> Dict[str, List[Dict[str, Any]]]:
    """The witness path frames of every finding that names one, read from
    the scan's evidence store, capped per result at the writer's limit.

    A directory without a store, or a store without the record, contributes
    nothing: a code flow is rendered only when the path exists."""
    from analysis_lib.findings.sarif_write import MAX_THREAD_FLOW_LOCATIONS

    store_path = os.path.join(str(reports_dir), evidence_store.EVIDENCE_DB_FILE)
    if not os.path.isfile(store_path):
        return {}
    ids: List[str] = []
    for finding in findings:
        exploitability = finding.get("exploitability")
        witness = exploitability.get("witness") if isinstance(exploitability, Mapping) else None
        if witness and str(witness) not in ids:
            ids.append(str(witness))
    if not ids:
        return {}
    paths: Dict[str, List[Dict[str, Any]]] = {}
    conn = evidence_store.open_ro(store_path)
    try:
        for record_id in ids:
            _total, frames = frames_of(conn, record_id, limit=MAX_THREAD_FLOW_LOCATIONS)
            if frames:
                paths[record_id] = [
                    {"file": f.get("file"), "line": f.get("line"), "name": f.get("symbol")}
                    for f in frames
                ]
    finally:
        conn.close()
    return paths


def declaring_map_for(
    findings: Iterable[Mapping[str, Any]],
    reports_dir: str,
) -> Dict[str, List[str]]:
    """The manifests that declare each affected package, tree-relative.

    The declaring files come from the BOMs the scan read: each component's
    declaration facts name the manifest it was declared in, or the files
    the producer found it in when the ecosystem records no declaration.
    The project directory a BOM belongs to comes from the projects file,
    which names the path each project was scanned from. BOMs the scan
    directory does not hold contribute nothing, and a package no BOM names
    is left out, which the SARIF writer answers with the scan root's
    manifest and a reason."""
    from depscan.lib import scan_directory
    from depscan.lib.scan_facts import bom_index

    wanted = set()
    for finding in findings:
        for component in finding.get("components") or []:
            wanted.add(comparable_purl(str(component)))
    if not wanted:
        return {}
    # The projects file gives every per-project BOM the project directory
    # it was generated from. The type-named BOM of a single-project type
    # sits at the top of the scan directory and describes the scanned tree
    # itself, so its declaring paths are tree-relative as they stand.
    bom_roots: Dict[str, str] = {}
    for entries in scan_directory.read_projects(str(reports_dir)).values():
        for entry in entries:
            root = str(entry.get("path") or "").strip("/")
            for bom in entry.get("boms") or []:
                bom_roots[str(bom)] = root
    for entry in scan_directory.walk_files(str(reports_dir)):
        path = str(entry.get("path") or "")
        if path.endswith(".cdx.json") and "/" not in path and path not in bom_roots:
            bom_roots[path] = ""
    out: Dict[str, List[str]] = {}
    for bom_path, root in sorted(bom_roots.items()):
        full = os.path.join(str(reports_dir), *bom_path.split("/"))
        index = bom_index(full)
        if index is None:
            continue
        for component in index.components.values():
            key = comparable_purl(component.purl or "")
            if key not in wanted:
                continue
            names = component.declared_in or component.found_in
            for name in names or []:
                path = "/".join(part for part in (root, str(name)) if part)
                paths = out.setdefault(key, [])
                if path not in paths:
                    paths.append(path)
    return out


def clear_stale_files(reports_dir: str) -> None:
    """Remove the SARIF files an earlier scan of the same directory wrote,
    so a rescan never leaves a stale ``depscan-N.sarif`` behind for the
    manifest to list and an upload to carry. A scan that writes no SARIF
    at all calls this too, so the files of an earlier scan that did never
    pass for this one's."""
    try:
        names = os.listdir(reports_dir)
    except OSError:
        return
    for name in names:
        if _SARIF_FILES.match(name):
            try:
                os.unlink(os.path.join(reports_dir, name))
            except OSError:
                pass


def repository_root(source_root: str) -> str:
    """The top of the git work tree that holds the scanned root, or an
    empty string when there is none.

    Code scanning resolves a location against the root of the analysed
    repository, so the SARIF locations are relative to this directory. It
    is found by walking up from the scanned root for a ``.git`` entry (a
    directory, or the file a linked worktree or a submodule has), which
    reads only the file system and runs no git command on a tree nobody
    vouched for."""
    if not source_root or not os.path.isdir(source_root):
        return ""
    current = os.path.abspath(source_root)
    while True:
        if os.path.exists(os.path.join(current, ".git")):
            return current
        parent = os.path.dirname(current)
        if parent == current:
            return ""
        current = parent


def _scopes(
    reports_dir: str,
    tree: SourceTree,
) -> Tuple[Optional[Callable[[Mapping[str, Any]], str]], List[str]]:
    """The scope a finding lives in, when the scan ran workspace units, and
    the scopes of every unit.

    A unit's scope is its path from the repository root, so it stays the
    same however many units the scan ran. The placement reads the store's
    component declarations, the facts the gate and the query verb place
    findings by, so the runs name the units the same way every other
    reader does. A scan without units places no finding, and everything
    states under the scanned directory's own scope. A finding that lives
    in several units is stated in the run of the first unit, by name, that
    declares it, so no result duplicates; a finding no unit claims states
    under the scanned directory's own scope."""
    from depscan.lib import placement as placement_lib

    placement = placement_lib.from_store(reports_dir)
    if placement is None or not placement.unit_names:
        return None, []
    paths = {str(name): str(path or "") for name, path in placement.repositories if name}
    # A unit the repository table does not list is named by its name, the
    # only thing the declarations say about where it lives.
    unit_scopes = {
        name: tree.scope(paths[name] if name in paths else name) for name in placement.unit_names
    }

    def scope_of(finding: Mapping[str, Any]) -> str:
        placed = placement.of(finding)
        if placed.units:
            return unit_scopes.get(sorted(placed.units)[0], "")
        return ""

    return scope_of, sorted(set(unit_scopes.values()))


def _documents(
    reports_dir: str,
    findings: Sequence[Mapping[str, Any]],
    vulns: Iterable[Mapping[str, Any]],
    driver_version: str,
    source_root: str,
    warnings: Sequence[str] = (),
) -> List[Dict[str, Any]]:
    """The SARIF documents of a scan directory, logging the findings left
    out for want of an id."""
    top = repository_root(source_root)
    scope_of, known_scopes = _scopes(reports_dir, SourceTree(root=source_root, top=top))
    skipped: List[str] = []
    documents = log_from_findings(
        findings,
        advisory_entries=advisory_entries_map(vulns),
        witness_paths=witness_paths_for(findings, reports_dir),
        declaring=declaring_map_for(findings, reports_dir),
        driver_version=driver_version,
        root=source_root,
        repository_root=top,
        root_manifests=root_manifests_at(source_root),
        scope_of=scope_of,
        known_scopes=known_scopes,
        skipped=skipped,
        warnings=warnings,
    )
    if skipped:
        LOG.warning(
            "The SARIF log leaves out %d finding(s) without a rule or an id, "
            "because code scanning could not track them: %s",
            len(skipped),
            ", ".join(skipped[:5]) + (", ..." if len(skipped) > 5 else ""),
        )
    return documents


def inventory_warnings(manifest: Optional[Mapping[str, Any]]) -> List[str]:
    """One sentence for each project type whose inventory failed."""
    return [
        f"The inventory of project type {name} failed, so components may be missing "
        f"from the scan: {reason}"
        for name, reason in inventory_failures(manifest).items()
    ]


def write_scan_sarif(
    reports_dir: str,
    findings: Sequence[Mapping[str, Any]],
    vulns: Iterable[Mapping[str, Any]],
    *,
    driver_version: str = "",
    source_root: str = "",
    warnings: Sequence[str] = (),
) -> List[str]:
    """Write the SARIF files of a scan into its scan directory and return
    their names, relative, in order.

    A scan whose findings fit the documented upload caps writes exactly one
    file, ``depscan.sarif``; a bigger one continues with ``depscan-2.sarif``
    and so on, one file per group of runs. The files an earlier scan of the
    same directory wrote are removed first, so the manifest lists only what
    this scan wrote."""
    clear_stale_files(reports_dir)
    documents = _documents(
        str(reports_dir), findings, vulns, driver_version, str(source_root or ""), warnings
    )
    written: List[str] = []
    for index, document in enumerate(documents):
        name = SARIF_FILE if index == 0 else SARIF_FILE.replace(".sarif", f"-{index + 1}.sarif")
        path = os.path.join(str(reports_dir), name)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(serialise(document))
        written.append(name)
    return written


def saved_scan_documents(
    result,
    findings: Sequence[Mapping[str, Any]],
    driver_version: str = "",
) -> Tuple[List[Dict[str, Any]], int]:
    """The SARIF log documents of a saved scan, for the report verb.

    ``findings`` are the saved findings with the current decisions applied.
    The advisory records come from the VDR files the scan wrote, the
    witness paths from its store, and the scanned root from the manifest's
    ``sourceRoot``, which is relative to the scan directory. Returns the
    documents and how many files they span."""
    from depscan.lib.decisions import manifest_source_root

    source_root = manifest_source_root(result.manifest, result.reports_dir) or ""
    documents = _documents(
        result.reports_dir,
        findings,
        [vuln for tscan in result.types for vuln in tscan.vulnerabilities],
        driver_version,
        source_root,
        inventory_warnings(result.manifest),
    )
    return documents, max(len(documents), 1)
