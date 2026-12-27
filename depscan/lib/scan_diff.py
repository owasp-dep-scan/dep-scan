"""``api.diff``: the difference between two saved scans, by finding id.

A finding's identity across two scans is its ``dsf1`` id, the identity
baselines, decisions and the gate already use, so dep-scan has one rule for
"the same finding" and a diff agrees with a baseline. The id of a
vulnerability finding leaves the component version out, so a package upgrade
that does not fix an advisory keeps the id and shows as a change of the
finding's components.

Two scans give five lists:

* ``new``: findings only in the new scan, each with the reason the scans show
  (a component or a unit that was added, a version that changed, or a finding
  the old scan did not report for a component it had);
* ``fixed``: findings only in the old scan, with the same kind of reason
  (the component was removed, its version changed, or the finding is no longer
  reported);
* ``changed``: findings in both whose grade, severity, reach, exposure, triage
  state, gate result or components differ, each changed field with both
  values. A finding whose triage state became one that suppresses it is
  marked ``triaged``: it is still in the scan, with a decision, and a decision
  is not a fix;
* ``unchanged``: the rest, counted, and listed only on request;
* ``notScanned``: findings the new scan could not have reported: their unit
  is not in it, their packages are of a project type it did not inventory
  and match, or every project that declares them is one it listed and did
  not assess. Such a finding is neither fixed nor still present, and the
  diff says that instead of calling it fixed. A new finding of a type or a
  project the old scan did not cover is new with that reason.

An id can stand for two versions of one package in one scan, because the
fingerprint leaves the version out. The findings of such an id are paired by
identical components first and then in the order of their sorted components,
and what is left unpaired is new or fixed.

Two scans can differ in what they looked at as well as in what they found: a
database of another flavor or build, an analyzer that ran in one and not in
the other, a unit one scan did not cover. A finding can appear or disappear
for those reasons alone, so the diff names every such difference first, in
``warnings``, and never states a coverage difference as a change in the code.
What the inputs cannot say, for example which components a scan without a
store held, is listed in ``notAssessed`` with the reason.
"""

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from analysis_lib.evidence import lookup
from analysis_lib.findings import handles
from analysis_lib.findings.decisions import SUPPRESSING_STATES
from analysis_lib.findings.placement import Placement
from analysis_lib.purls import comparable_purl

from depscan.lib import placement as placement_lib
from depscan.lib import scan_directory
from depscan.lib.projects import OUTSIDE_PROJECTS
from depscan.lib.scan_query import axes_of, grade_of, rank_key

SCHEMA_VERSION = "1"

#: The two kinds of input a diff reads.
SCAN_DIRECTORY = "scan-directory"
FINDINGS_FILE = "findings-file"

#: The fields whose change makes a finding "changed", in the order they are
#: listed. ``gate`` is compared only when both scans recorded a gate result.
#: A grade the old scan did not record is not compared: a finding written
#: before its category was graded gains a grade on upgrade without anything
#: about it changing.
CHANGE_FIELDS = ("grade", "severity", "reach", "exposure", "triage", "gate", "components")

#: What an axis a finding does not record reads as: no analyzer assessed it,
#: which is what a finding written before the axis existed says too.
_MISSING_AXIS = "not_assessed"

#: The codes of a reason: why a finding is new, fixed or not scanned.
REASON_CODES = (
    "unit-added",
    "component-added",
    "version-changed",
    "newly-reported",
    "component-removed",
    "no-longer-reported",
    "unit-removed",
    "coverage-removed",
    "coverage-added",
    "not-determined",
)

#: The kinds of warning: what the two scans looked at differently.
WARNING_KINDS = (
    "units",
    "database-flavor",
    "database-build",
    "analyzers",
    "stages",
    "project-types",
    "projects",
)

#: The tags a unit carries in a workspace comparison.
UNIT_STATUSES = ("added", "removed", "moved", "became-dirty", "became-clean")

#: How many names a warning lists before it counts the rest.
_NAMES_SHOWN = 8


class DiffInputError(RuntimeError):
    """An input of a diff that cannot be read as a scan or a findings file."""


@dataclass
class Side:
    """One of the two scans a diff compares, as much of it as was given.

    A scan directory brings its manifest, its gate result and, when the
    directory holds an evidence store, the components of its projects and the
    unit each finding lives in. A findings file brings the findings and
    nothing else, and the diff says which comparisons that leaves out.
    """

    label: str
    source: str
    kind: str
    findings: List[Dict[str, Any]]
    reports_dir: Optional[str] = None
    manifest: Optional[Dict[str, Any]] = None
    expectations: Optional[Dict[str, Any]] = None
    expectations_reason: Optional[str] = None
    placement: Optional[Placement] = None
    placement_reason: Optional[str] = None
    #: Entries of the findings list that are not findings (no id), left out.
    skipped: int = 0

    @property
    def handle(self) -> Optional[str]:
        return handles.recorded_or_computed_scan_handle(self.manifest) if self.manifest else None


def _slashes(path: str) -> str:
    return str(path).replace(os.sep, "/").replace("\\", "/")


#: The fields of a finding a diff prints as text; any other value of one of
#: them reads as absent (a severity as ``unknown``).
_TEXT_FIELDS = ("category", "rule", "title", "severity")


def _valid_findings(findings: Iterable[Any]) -> Tuple[List[Dict[str, Any]], int]:
    """The findings that carry an id, and how many entries carry none.

    A finding with a wrong type one level down (components that are not a
    list, a severity that is a number) is kept with that field read as
    absent, so a malformed document never crashes the diff, never names a
    component by its characters and never yields a document its schema
    refuses."""
    items = list(findings or [])
    valid = []
    for item in items:
        if not (isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"]):
            continue
        fixed = dict(item)
        if not isinstance(fixed.get("components"), list):
            fixed["components"] = []
        for name in _TEXT_FIELDS:
            if name in fixed and not isinstance(fixed[name], str):
                fixed[name] = "unknown" if name == "severity" else None
        valid.append(fixed)
    return valid, len(items) - len(valid)


def _placement(reports_dir: str) -> Tuple[Optional[Placement], Optional[str]]:
    """The placement a scan directory's store gives, and why there is none."""
    path = os.path.join(reports_dir, scan_directory.EVIDENCE_DB_FILE)
    if not os.path.isfile(path):
        return (
            None,
            f"the scan directory has no evidence store ({scan_directory.EVIDENCE_DB_FILE})",
        )
    placement = placement_lib.from_store(reports_dir)
    if placement is None:
        return None, "the evidence store holds no components or cannot be read by this version"
    return placement, None


def _read_expectations(
    given: Optional[Dict[str, Any]], reports_dir: str
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """The gate result of a scan, and why there is none."""
    if isinstance(given, dict):
        return given, None
    path = os.path.join(reports_dir, scan_directory.EXPECTATIONS_FILE)
    if not os.path.isfile(path):
        return None, "the scan ran no gate: it recorded no depscan.expectations.json"
    try:
        with scan_directory.open_confined(path) as handle:
            document = json.load(handle)
    except (OSError, ValueError) as exc:
        return None, f"depscan.expectations.json cannot be read ({exc})"
    if not isinstance(document, dict):
        return None, "depscan.expectations.json is not a JSON object"
    return document, None


def side_from_result(result: Any, label: str) -> Side:
    """The side a loaded or freshly run :class:`depscan.api.ScanResult` is.

    :raises DiffInputError: When the result carries no findings document, so
        that an old scan is never compared as one with no findings.
    """
    reports_dir = str(result.reports_dir)
    raw_findings = result.findings
    if not raw_findings:
        path = os.path.join(reports_dir, scan_directory.FINDINGS_FILE)
        if not os.path.isfile(path):
            raise DiffInputError(
                f"the {label} scan at '{_slashes(reports_dir)}' has no "
                f"{scan_directory.FINDINGS_FILE}: it was written before scans recorded "
                "findings, so there is nothing to compare"
            )
        # A scan directory without a manifest loads by the older reader,
        # which reads no findings document; the file itself is the answer.
        try:
            document = scan_directory.read_findings(reports_dir) or {}
        except ValueError as exc:
            raise DiffInputError(f"the {label} scan's findings cannot be read: {exc}") from exc
        if isinstance(document.get("findings"), list):
            raw_findings = document["findings"]
    findings, skipped = _valid_findings(raw_findings)
    expectations, reason = _read_expectations(result.expectations, reports_dir)
    placement, placement_reason = _placement(reports_dir)
    return Side(
        label=label,
        source=_slashes(reports_dir),
        kind=SCAN_DIRECTORY,
        findings=findings,
        reports_dir=reports_dir,
        manifest=result.manifest,
        expectations=expectations,
        expectations_reason=reason,
        placement=placement,
        placement_reason=placement_reason,
        skipped=skipped,
    )


def side_from_file(path: str, label: str) -> Side:
    """The side a findings file is: its findings and nothing about the scan
    that wrote them.

    :raises DiffInputError: When the file cannot be read or is not a findings
        document.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError) as exc:
        raise DiffInputError(
            f"the {label} findings file '{_slashes(path)}' cannot be read: {exc}"
        ) from exc
    if not isinstance(document, dict) or not isinstance(document.get("findings"), list):
        raise DiffInputError(
            f"the {label} input '{_slashes(path)}' is not a findings document: it has no findings array"
        )
    findings, skipped = _valid_findings(document["findings"])
    return Side(
        label=label,
        source=_slashes(path),
        kind=FINDINGS_FILE,
        findings=findings,
        expectations_reason="a findings file carries no gate result",
        placement_reason="a findings file carries no components",
        skipped=skipped,
    )


@dataclass
class DiffEntry:
    """One finding that differs between two scans, or the same finding twice.

    ``id`` is the ``dsf1`` fingerprint. ``old`` and ``new`` are the finding
    documents of each scan; ``old`` is None for a new finding and ``new`` is
    None for a fixed one. ``reason`` says why a new, fixed or not-scanned
    finding is so, when the two scans show it: a ``code`` and a short
    ``detail``. ``changes`` lists, for a changed finding, each field that
    differs with its ``old`` and ``new`` value. ``triage`` is ``triaged`` when
    the finding's triage state became one that suppresses it and ``reopened``
    when it stopped being one. ``units`` are the units the finding lives in,
    from the scan that holds it (the new one when both do).
    """

    id: str
    old: Optional[Dict[str, Any]] = None
    new: Optional[Dict[str, Any]] = None
    reason: Optional[Dict[str, str]] = None
    changes: List[Dict[str, Any]] = field(default_factory=list)
    triage: Optional[str] = None
    units: List[str] = field(default_factory=list)

    @property
    def finding(self) -> Dict[str, Any]:
        """The finding document the entry is listed by: the new scan's when
        it has one, else the old scan's."""
        return self.new if self.new is not None else (self.old or {})


@dataclass
class ScanDiff:
    """The difference between two scans; see the module docstring.

    ``new``, ``fixed``, ``changed``, ``unchanged`` and ``not_scanned`` are
    lists of :class:`DiffEntry`, highest grade first. ``old_scan`` and
    ``new_scan`` describe the two inputs, ``warnings`` is what the two scans
    looked at differently, ``units`` is the workspace comparison (None unless
    both are workspace scans) and ``not_assessed`` is what the inputs could
    not say. :meth:`document` is the ``depscan-diff`` document.
    """

    old_scan: Dict[str, Any] = field(default_factory=dict)
    new_scan: Dict[str, Any] = field(default_factory=dict)
    new: List[DiffEntry] = field(default_factory=list)
    fixed: List[DiffEntry] = field(default_factory=list)
    changed: List[DiffEntry] = field(default_factory=list)
    unchanged: List[DiffEntry] = field(default_factory=list)
    not_scanned: List[DiffEntry] = field(default_factory=list)
    warnings: List[Dict[str, Any]] = field(default_factory=list)
    units: Optional[Dict[str, Any]] = None
    not_assessed: List[Dict[str, str]] = field(default_factory=list)
    #: The crypto section: the uses that moved between the two scans,
    #: matched on asset identity and place. None when neither side is a
    #: scan directory, where even the statement of why is not computable.
    crypto: Optional[Dict[str, Any]] = None

    def summary(self) -> Dict[str, int]:
        return {
            "oldFindings": self.old_scan.get("findings", 0),
            "newFindings": self.new_scan.get("findings", 0),
            "new": len(self.new),
            "fixed": len(self.fixed),
            "changed": len(self.changed),
            "unchanged": len(self.unchanged),
            "notScanned": len(self.not_scanned),
            "triaged": sum(1 for e in self.changed if e.triage == "triaged"),
            "reopened": sum(1 for e in self.changed if e.triage == "reopened"),
        }

    def document(
        self,
        *,
        limit: Optional[int] = None,
        include_unchanged: bool = False,
        narrate: bool = False,
    ) -> Dict[str, Any]:
        """The ``depscan-diff`` document.

        ``limit`` caps how many findings each list carries, taken before any
        row is built; the full count is always beside the list. None lists
        every finding. ``include_unchanged`` lists the unchanged findings,
        which are otherwise only counted. ``narrate`` adds the plain-language
        summary, built from templates over this document, so the same two
        scans always give the same text.
        """
        if limit is not None and limit < 1:
            raise ValueError("limit is one or more; pass None to list every finding")
        document: Dict[str, Any] = {
            "schemaVersion": SCHEMA_VERSION,
            "scans": {"old": self.old_scan, "new": self.new_scan},
            "warnings": self.warnings,
            "units": self.units,
            "summary": self.summary(),
            "new": _listing(self.new, "new", limit),
            "fixed": _listing(self.fixed, "fixed", limit),
            "changed": _listing(self.changed, "changed", limit),
            "unchanged": _listing(self.unchanged, "unchanged", limit if include_unchanged else 0),
            "notScanned": _listing(self.not_scanned, "notScanned", limit),
            "notAssessed": self.not_assessed,
            "crypto": _crypto_limited(self.crypto, limit)
            or {
                "assessed": {"old": False, "new": False},
                "notAssessed": [
                    {
                        "side": "both",
                        "reason": (
                            "neither input is a scan directory, so there is no crypto "
                            "inventory to compare"
                        ),
                    }
                ],
                "matched": None,
                "added": {"count": 0, "returned": 0, "uses": []},
                "removed": {"count": 0, "returned": 0, "uses": []},
                "changed": {"count": 0, "returned": 0, "uses": []},
                "reIssued": {"count": 0, "returned": 0, "uses": []},
                "movements": {},
                "byFunction": {"added": {}, "removed": {}},
            },
        }
        if narrate:
            from depscan.lib import scan_diff_render

            document["narrative"] = scan_diff_render.narrative(document)
        return document


def _crypto_side_view(side: Side) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, str]]]:
    """The crypto view of one diff side, and the not-assessed row to state
    when there is none: a findings file carries no inventory, a scan whose
    crypto analysis never ran holds none, and a store that cannot be read
    is named rather than read as clean."""
    from depscan.lib import crypto_view

    if not side.reports_dir:
        return None, {
            "side": side.label,
            "reason": (
                f"the {side.label} input is a findings file, which carries no crypto "
                "inventory; pass two scan directories to diff the crypto uses"
            ),
        }
    try:
        document = crypto_view.crypto_facts(side.reports_dir, side.findings, side.manifest)
    except Exception as exc:  # noqa: BLE001 - one unreadable view becomes a stated gap
        return None, {
            "side": side.label,
            "reason": (
                f"the {side.label} scan's crypto view could not be read: "
                f"{type(exc).__name__}: {exc}"
            ),
        }
    from depscan.lib import crypto_diff

    return crypto_diff.side_view(document, side.label)


def _crypto_section(old: Side, new: Side) -> Dict[str, Any]:
    """The full crypto section of a diff, from the two sides' views. The
    section states a side with no inventory instead of comparing nothing."""
    from depscan.lib import crypto_diff

    return crypto_diff.compare_sides(_crypto_side_view(old), _crypto_side_view(new))


def _crypto_limited(
    section: Optional[Dict[str, Any]], limit: Optional[int]
) -> Optional[Dict[str, Any]]:
    """The crypto section as the document lists it, capped to the
    document's limit the finding lists are."""
    if section is None:
        return None

    def cap(listing: Dict[str, Any], limit: Optional[int]) -> Dict[str, Any]:
        uses = listing.get("uses") or []
        shown = uses if limit is None else uses[:limit]
        return {"count": len(uses), "returned": len(shown), "uses": shown}

    limited = dict(section)
    for name in ("added", "removed", "changed", "reIssued"):
        limited[name] = cap(section.get(name) or {}, limit)
    return limited


# --- the rows -----------------------------------------------------------------------


def _row(entry: DiffEntry, kind: str) -> Dict[str, Any]:
    finding = entry.finding
    axes = axes_of(finding)
    triage = finding.get("triage") if isinstance(finding.get("triage"), dict) else {}
    row: Dict[str, Any] = {
        "id": entry.id,
        "category": finding.get("category"),
        "rule": finding.get("rule"),
        "title": finding.get("title"),
        "severity": finding.get("severity"),
        "grade": grade_of(finding),
        "reach": axes.get("reach") or _MISSING_AXIS,
        "exposure": axes.get("exposure") or _MISSING_AXIS,
        "triage": triage.get("state"),
        "components": [c for c in finding.get("components") or [] if isinstance(c, str)],
        "componentHandles": handles.finding_component_handles(finding),
        "units": list(entry.units),
    }
    if entry.reason is not None:
        row["reason"] = entry.reason
    if kind == "changed":
        row["changes"] = entry.changes
        if entry.triage:
            row["triaged"] = entry.triage
    return row


def _listing(entries: Sequence[DiffEntry], kind: str, limit: Optional[int]) -> Dict[str, Any]:
    """A list of rows capped to ``limit`` before the rows are built, with the
    full count beside it. A limit of 0 lists nothing and still counts."""
    shown = entries if limit is None else entries[:limit]
    return {
        "count": len(entries),
        "returned": len(shown),
        "findings": [_row(entry, kind) for entry in shown],
    }


# --- what a scan recorded about itself -------------------------------------------------


def _database(manifest: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    database = manifest.get("database") if manifest else None
    if not isinstance(database, dict):
        return None
    recorded = database.get("vulnerabilityDatabase")
    recorded = recorded if isinstance(recorded, dict) else {}
    return {
        "flavor": database.get("flavorUsed") or recorded.get("flavor"),
        "shards": sorted(str(s) for s in database.get("shardsUsed") or []),
        "builtUtc": recorded.get("createdUtc"),
        "ageHours": recorded.get("ageHours"),
    }


def _analyzers(manifest: Optional[Dict[str, Any]]) -> Optional[List[Dict[str, Any]]]:
    """The reachability analyzers each project type's enrichment stage
    recorded, with the version of the tool of the same name; None when no
    stage recorded any."""
    if not manifest:
        return None
    tools = {
        str(tool.get("name")): tool.get("version")
        for tool in manifest.get("tools") or []
        if isinstance(tool, dict)
    }
    found: List[Dict[str, Any]] = []
    recorded = False
    for stage in manifest.get("stages") or []:
        if not isinstance(stage, dict) or stage.get("name") != "enrichment":
            continue
        analyzers = stage.get("analyzers")
        if not isinstance(analyzers, list):
            continue
        recorded = True
        for analyzer in analyzers:
            if isinstance(analyzer, dict) and analyzer.get("name"):
                name = str(analyzer["name"])
                found.append(
                    {
                        "projectType": stage.get("projectType"),
                        "name": name,
                        "status": analyzer.get("status"),
                        "version": tools.get(name),
                    }
                )
    if not recorded:
        return None
    return sorted(found, key=lambda a: (str(a["projectType"]), a["name"]))


def _stage_statuses(manifest: Optional[Dict[str, Any]]) -> Dict[Tuple[str, str], str]:
    statuses: Dict[Tuple[str, str], str] = {}
    for stage in (manifest or {}).get("stages") or []:
        if isinstance(stage, dict) and stage.get("name"):
            statuses[(str(stage["name"]), str(stage.get("projectType") or ""))] = str(
                stage.get("status")
            )
    return statuses


def _unit_records(side: Side) -> Optional[Dict[str, Dict[str, Any]]]:
    """The units of a workspace scan with the commit and the dirty flag the
    scan recorded for each; None for a scan that is not a workspace scan."""
    repositories: Any = None
    record = (side.manifest or {}).get("repositories")
    if isinstance(record, dict) and isinstance(record.get("repositories"), list):
        repositories = record["repositories"]
    if not repositories and side.reports_dir:
        repositories = scan_directory.read_workspace(side.reports_dir).get("repositories")
    if not isinstance(repositories, list) or not repositories:
        return None
    return {
        str(item["name"]): {
            "commit": item.get("commit") or None,
            "dirty": bool(item.get("dirty")),
        }
        for item in repositories
        if isinstance(item, dict) and item.get("name")
    }


def _gate_results(expectations: Optional[Dict[str, Any]]) -> Optional[Dict[str, str]]:
    """What the gate said about each finding it matched: ``fail`` or ``warn``
    with the entries that matched it. A finding no entry matched is absent."""
    if expectations is None:
        return None
    by_finding: Dict[str, Dict[str, List[str]]] = {}
    for result in expectations.get("results") or []:
        if not isinstance(result, dict) or result.get("kind") != "expect":
            continue
        status = result.get("status")
        if status not in ("fail", "warn"):
            continue
        for finding_id in result.get("findings") or []:
            by_finding.setdefault(str(finding_id), {}).setdefault(status, []).append(
                str(result.get("id"))
            )
    out: Dict[str, str] = {}
    for finding_id, statuses in by_finding.items():
        status = "fail" if "fail" in statuses else "warn"
        out[finding_id] = f"{status} ({', '.join(sorted(statuses[status]))})"
    return out


def _names(values: Sequence[str]) -> str:
    shown = ", ".join(values[:_NAMES_SHOWN])
    rest = len(values) - _NAMES_SHOWN
    return shown + (f" and {rest} more" if rest > 0 else "")


# --- the comparison ------------------------------------------------------------------------


def _triage_state(finding: Dict[str, Any]) -> Optional[str]:
    triage = finding.get("triage")
    return triage.get("state") if isinstance(triage, dict) else None


def _component_purls(finding: Dict[str, Any]) -> List[str]:
    return sorted(c for c in finding.get("components") or [] if isinstance(c, str))


def _values(finding: Dict[str, Any], gate: Optional[Dict[str, str]]) -> Dict[str, Any]:
    axes = axes_of(finding)
    values: Dict[str, Any] = {
        "grade": grade_of(finding),
        "severity": finding.get("severity"),
        "reach": axes.get("reach") or _MISSING_AXIS,
        "exposure": axes.get("exposure") or _MISSING_AXIS,
        "triage": _triage_state(finding),
        "components": _component_purls(finding),
    }
    if gate is not None:
        values["gate"] = gate.get(finding["id"])
    return values


def _pair(
    olds: List[Dict[str, Any]], news: List[Dict[str, Any]]
) -> Tuple[
    List[Tuple[Dict[str, Any], Dict[str, Any]]], List[Dict[str, Any]], List[Dict[str, Any]]
]:
    """Pair the findings two scans hold under one id: identical component
    sets first, then in the order of the sorted component sets. What is left
    on one side has no counterpart."""
    if len(olds) == 1 and len(news) == 1:
        return [(olds[0], news[0])], [], []
    pairs: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
    left_old = list(range(len(olds)))
    left_new = list(range(len(news)))
    for i in list(left_old):
        for j in left_new:
            if _component_purls(olds[i]) == _component_purls(news[j]):
                pairs.append((olds[i], news[j]))
                left_old.remove(i)
                left_new.remove(j)
                break
    left_old.sort(key=lambda i: _component_purls(olds[i]))
    left_new.sort(key=lambda j: _component_purls(news[j]))
    while left_old and left_new:
        pairs.append((olds[left_old.pop(0)], news[left_new.pop(0)]))
    return pairs, [olds[i] for i in left_old], [news[j] for j in left_new]


def _short(purl: str) -> str:
    return purl[len("pkg:") :] if purl.startswith("pkg:") else purl


def _component_versions(side: Side) -> Optional[Dict[str, Set[str]]]:
    """The versions of every package a scan's BOMs declare, keyed by the
    package without its version; None when the scan has no store."""
    if side.placement is None:
        return None
    versions: Dict[str, Set[str]] = {}
    for declaration in side.placement.all_declarations():
        base, version = lookup.split_purl_version(declaration.comparable)
        versions.setdefault(base, set()).add(version or "")
    return versions


_COVERAGE_LABELS = {
    "database-flavor": "the database flavor",
    "database-build": "the database build",
    "analyzers": "the analyzers",
    "stages": "the stages that completed",
    "project-types": "the project types scanned",
    "projects": "the projects assessed",
}


def _covered_types(manifest: Optional[Dict[str, Any]]) -> Optional[Dict[str, Set[str]]]:
    """The project types whose inventory and matching both completed in a
    scan, by the purl type their packages carry; None without a manifest.

    A purl type that is in one scan's map and not in the other's is a type
    one scan did not look at, so its findings can neither be fixed nor new
    between the two. A project type may carry several purl types (cpp
    arrives as pkg:conan, pkg:vcpkg, pkg:generic and pkg:github), and every
    one of them is covered when its inventory and matching completed. Two
    project types can claim one purl type (cpp and a GitHub Actions
    project both carry pkg:github), so each purl type maps to every project
    type that covered it, and a comparison asks about the project type, not
    only the purl type."""
    from analysis_lib.config import project_type_purl_types

    if not manifest:
        return None
    statuses = _stage_statuses(manifest)
    covered: Dict[str, Set[str]] = {}
    for (stage, project_type), status in statuses.items():
        if stage != "inventory" or status != "completed" or not project_type:
            continue
        if statuses.get(("matching", project_type)) != "completed":
            continue
        for purl_type in project_type_purl_types(project_type):
            covered.setdefault(purl_type, set()).add(project_type)
    return covered


def _covered_project_types(covered: Dict[str, Set[str]]) -> Set[str]:
    return {name for names in covered.values() for name in names}


def _projects_by_assessment(side: Side) -> Dict[bool, Set[Tuple[str, str, str]]]:
    """The ``(unit, type, token)`` of every project a scan listed, under
    whether it assessed the project (a fixture project, or one whose
    inventory failed, is listed and not assessed)."""
    out: Dict[bool, Set[Tuple[str, str, str]]] = {True: set(), False: set()}
    if not side.reports_dir:
        return out
    for project_type, entries in (scan_directory.read_projects(side.reports_dir) or {}).items():
        for entry in entries or []:
            # The run over the files outside every project is no project.
            if isinstance(entry, dict) and entry.get("kind") == OUTSIDE_PROJECTS:
                continue
            if isinstance(entry, dict) and isinstance(entry.get("assessed"), bool):
                unit = entry.get("unit")
                out[entry["assessed"]].add(
                    (
                        str(unit) if isinstance(unit, str) else "",
                        str(project_type),
                        str(entry.get("name") or "root"),
                    )
                )
    return out


def _trees_by_assessment(side: Side) -> Dict[bool, Set[Tuple[str, str, str]]]:
    """The placement of the packages of every whole tree a scan tried to
    list beside its projects, under whether it could."""
    out: Dict[bool, Set[Tuple[str, str, str]]] = {True: set(), False: set()}
    for entry in scan_directory.read_tree_inventories(side.reports_dir or ""):
        out[entry["assessed"]].add((str(entry.get("unit") or ""), entry["projectType"], "root"))
    return out


def _tree_label(key: Tuple[str, str, str]) -> str:
    unit, project_type, _token = key
    return f"the {project_type} packages of the whole {'repository ' + unit if unit else 'tree'}"


class _Comparison:
    """The facts a diff reads on the way: both sides, the components each
    scan declares, the units that were added or removed and what the two
    scans looked at differently."""

    def __init__(self, old: Side, new: Side) -> None:
        self.old = old
        self.new = new
        self.old_gate = _gate_results(old.expectations)
        self.new_gate = _gate_results(new.expectations)
        self.compare_gate = self.old_gate is not None and self.new_gate is not None
        self.old_components = _component_versions(old)
        self.new_components = _component_versions(new)
        self.old_units = _unit_records(old)
        self.new_units = _unit_records(new)
        self.added_units: Set[str] = set()
        self.removed_units: Set[str] = set()
        self.old_types = _covered_types(old.manifest)
        self.new_types = _covered_types(new.manifest)
        old_projects, new_projects = _projects_by_assessment(old), _projects_by_assessment(new)
        self.old_unassessed = old_projects[False]
        self.new_unassessed = new_projects[False]
        self.assessed_only_old = old_projects[True] & new_projects[False]
        self.assessed_only_new = new_projects[True] & old_projects[False]
        old_trees, new_trees = _trees_by_assessment(old), _trees_by_assessment(new)
        self.trees_only_old = old_trees[True] & new_trees[False]
        self.trees_only_new = new_trees[True] & old_trees[False]
        self.notes: List[Dict[str, str]] = []
        self.warnings: List[Dict[str, Any]] = []
        self._warn_about_units()
        self._warn_about_coverage()
        self._warn_about_types()
        self._warn_about_projects()
        self._note_what_is_missing()
        kinds = [w["kind"] for w in self.warnings if w["kind"] in _COVERAGE_LABELS]
        self.coverage_kinds = kinds

    # --- warnings ------------------------------------------------------------------

    def _warn(self, kind: str, message: str, old: Any, new: Any) -> None:
        self.warnings.append({"kind": kind, "message": message, "old": old, "new": new})

    def _warn_about_units(self) -> None:
        if self.old_units is None and self.new_units is None:
            return
        if self.old_units is None or self.new_units is None:
            workspace, other = ("old", "new") if self.old_units is not None else ("new", "old")
            units = self.old_units if self.old_units is not None else self.new_units
            self._warn(
                "units",
                f"The {workspace} scan is a workspace scan of {len(units or {})} units and the "
                f"{other} scan is not, so the findings are not grouped by unit, and a finding of "
                f"a unit the {other} scan did not cover cannot be told from a fixed or a new one.",
                sorted(self.old_units or []),
                sorted(self.new_units or []),
            )
            return
        self.added_units = set(self.new_units) - set(self.old_units)
        self.removed_units = set(self.old_units) - set(self.new_units)
        if self.added_units or self.removed_units:
            parts = []
            if self.removed_units:
                parts.append(f"only the old scan covers {_names(sorted(self.removed_units))}")
            if self.added_units:
                parts.append(f"only the new scan covers {_names(sorted(self.added_units))}")
            self._warn(
                "units",
                "The two scans cover different units: "
                + "; ".join(parts)
                + ". The findings of a unit that one scan did not cover are not counted as fixed "
                "and are not compared.",
                sorted(self.old_units),
                sorted(self.new_units),
            )

    def _warn_about_coverage(self) -> None:
        old_db, new_db = _database(self.old.manifest), _database(self.new.manifest)
        if old_db is not None and new_db is not None:
            old_flavor = "+".join([str(old_db["flavor"]), *old_db["shards"]])
            new_flavor = "+".join([str(new_db["flavor"]), *new_db["shards"]])
            if old_flavor != new_flavor:
                self._warn(
                    "database-flavor",
                    f"The scans used different database flavors: {old_flavor} in the old scan, "
                    f"{new_flavor} in the new scan. A flavor holds advisories the other does not, "
                    "so a finding can appear or disappear for that reason alone.",
                    old_flavor,
                    new_flavor,
                )
            if (
                old_db["builtUtc"]
                and new_db["builtUtc"]
                and old_db["builtUtc"] != new_db["builtUtc"]
            ):
                self._warn(
                    "database-build",
                    f"The scans used different builds of the database: the old scan's was built "
                    f"{old_db['builtUtc']} and the new scan's {new_db['builtUtc']}. Advisories are "
                    "added, withdrawn and corrected between builds, so a finding can appear or "
                    "disappear for that reason alone.",
                    old_db["builtUtc"],
                    new_db["builtUtc"],
                )
        old_an, new_an = _analyzers(self.old.manifest), _analyzers(self.new.manifest)
        if old_an is not None and new_an is not None:
            old_map = {(a["projectType"], a["name"]): a for a in old_an}
            new_map = {(a["projectType"], a["name"]): a for a in new_an}
            differences = []
            missing = {"status": "not run", "version": None}
            for key in sorted(set(old_map) | set(new_map), key=lambda k: (str(k[0]), k[1])):
                before, after = old_map.get(key, missing), new_map.get(key, missing)
                if (before["status"], before["version"]) != (after["status"], after["version"]):

                    def label(item: Dict[str, Any]) -> str:
                        version = f" {item['version']}" if item.get("version") else ""
                        return f"{item['status']}{version}"

                    differences.append(
                        f"{key[1]} for {key[0] or 'every type'}: {label(before)} in the old scan, "
                        f"{label(after)} in the new scan"
                    )
            if differences:
                self._warn(
                    "analyzers",
                    "The scans ran their analyzers differently: "
                    + "; ".join(differences[:_NAMES_SHOWN])
                    + (
                        f"; and {len(differences) - _NAMES_SHOWN} more"
                        if len(differences) > _NAMES_SHOWN
                        else ""
                    )
                    + ". Reach and grade depend on them, so a finding can change for that reason "
                    "alone.",
                    [a for a in old_an],
                    [a for a in new_an],
                )
        old_stages, new_stages = (
            _stage_statuses(self.old.manifest),
            _stage_statuses(self.new.manifest),
        )
        stage_differences = []
        old_differing: List[Dict[str, str]] = []
        new_differing: List[Dict[str, str]] = []
        for key in sorted(set(old_stages) & set(new_stages)):
            before, after = old_stages[key], new_stages[key]
            if before != after and "completed" in (before, after):
                where = f" for {key[1]}" if key[1] else ""
                stage_differences.append(
                    f"{key[0]}{where}: {before} in the old scan, {after} in the new scan"
                )
                old_differing.append({"stage": key[0], "projectType": key[1], "status": before})
                new_differing.append({"stage": key[0], "projectType": key[1], "status": after})
        if stage_differences:
            self._warn(
                "stages",
                "A stage did not end the same way in both scans: "
                + "; ".join(stage_differences[:_NAMES_SHOWN])
                + (
                    f"; and {len(stage_differences) - _NAMES_SHOWN} more"
                    if len(stage_differences) > _NAMES_SHOWN
                    else ""
                )
                + ". The findings that stage produces can be missing from the scan where it did "
                "not complete.",
                old_differing,
                new_differing,
            )

    def _warn_about_types(self) -> None:
        if self.old_types is None or self.new_types is None:
            return
        old_names = _covered_project_types(self.old_types)
        new_names = _covered_project_types(self.new_types)
        only_old = sorted(old_names - new_names)
        only_new = sorted(new_names - old_names)
        if not (only_old or only_new):
            return
        parts = []
        if only_old:
            parts.append(f"only the old scan inventoried and matched {_names(only_old)} projects")
        if only_new:
            parts.append(f"only the new scan inventoried and matched {_names(only_new)} projects")
        self._warn(
            "project-types",
            "The two scans covered different project types: "
            + "; ".join(parts)
            + ". The findings of a type one scan did not cover are not counted as fixed or "
            "new for that reason.",
            sorted(old_names),
            sorted(new_names),
        )

    def _warn_about_projects(self) -> None:
        trees_differ = self.trees_only_old or self.trees_only_new
        if not (self.assessed_only_old or self.assessed_only_new or trees_differ):
            return

        def listed(keys: Set[Tuple[str, str, str]]) -> List[str]:
            return sorted(handles.project_handle(u or None, t, k) for u, t, k in keys)

        parts = []
        for keys, which, other in (
            (self.assessed_only_old, "old", "new"),
            (self.assessed_only_new, "new", "old"),
        ):
            if keys:
                names = listed(keys)
                shown = _names(names[:_NAMES_SHOWN]) + (
                    f" and {len(names) - _NAMES_SHOWN} more" if len(names) > _NAMES_SHOWN else ""
                )
                parts.append(
                    f"only the {which} scan assessed {shown}, which the {other} scan listed"
                )
        for trees, which in ((self.trees_only_old, "old"), (self.trees_only_new, "new")):
            if trees:
                parts.append(
                    f"only the {which} scan listed {_names([_tree_label(t) for t in sorted(trees)])}"
                )
        self._warn(
            "projects",
            "The two scans assessed different projects: "
            + "; ".join(parts)
            + ". The findings of a project one scan did not assess are not counted as fixed or "
            "new for that reason.",
            listed(self.assessed_only_old) + [_tree_label(t) for t in sorted(self.trees_only_old)],
            listed(self.assessed_only_new) + [_tree_label(t) for t in sorted(self.trees_only_new)],
        )

    def coverage_gap(self, finding: Dict[str, Any], holder: Side, other: Side) -> Optional[str]:
        """Why ``other`` could not have reported a finding ``holder``
        reports, when one of the scans says so: the finding's packages are
        of a type ``other`` did not inventory and match, or every project
        that declares them in ``holder`` is one ``other`` listed and did not
        assess, or only the run over the whole tree declares them and that
        run failed in ``other``. None when ``other`` covered it."""
        holder_types = self.old_types if holder is self.old else self.new_types
        other_types = self.new_types if holder is self.old else self.old_types
        purls = _component_purls(finding)
        if holder_types is not None and other_types is not None and purls:
            kinds = {lookup.purl_type(comparable_purl(p)) for p in purls}
            if kinds <= set(holder_types):
                # The project types that could have produced the finding: the
                # ones its placement names, or else every project type that
                # covered its purl types in the holder's scan. The other scan
                # covered it only when it completed one of them; a different
                # project type that carries the same purl type (cpp and a
                # GitHub Actions project both carry pkg:github) is not the
                # same coverage.
                producers: Set[str] = set()
                if holder.placement is not None:
                    producers = {t for _u, t, _k in holder.placement.of(finding).projects if t}
                if not producers & _covered_project_types(holder_types):
                    producers = set().union(*(holder_types[k] for k in kinds))
                if not producers & _covered_project_types(other_types):
                    names = _names(sorted(producers))
                    return f"the {other.label} scan did not inventory and match {names} projects"
        unassessed = self.new_unassessed if holder is self.old else self.old_unassessed
        trees = self.trees_only_old if holder is self.old else self.trees_only_new
        if holder.placement is not None and (unassessed or trees):
            projects = holder.placement.of(finding).projects
            missed = trees & set(projects)
            if missed and set(projects) <= unassessed | trees:
                listed = _names([_tree_label(t) for t in sorted(missed)])
                return f"the {other.label} scan could not list {listed}"
            if projects and set(projects) <= unassessed:
                listed = _names(
                    sorted(handles.project_handle(u or None, t, k) for u, t, k in projects)
                )
                return f"the {other.label} scan listed {listed} and did not assess it"
        return None

    def _note_what_is_missing(self) -> None:
        for side in (self.old, self.new):
            if side.skipped:
                self.notes.append(
                    {
                        "fact": f"{side.label} findings with no id",
                        "reason": f"{side.skipped} entries of the {side.label} findings list have "
                        "no id and are not compared",
                    }
                )
        if self.old.manifest is None or self.new.manifest is None:
            missing = [s for s in (self.old, self.new) if s.manifest is None]

            def what(side: Side) -> str:
                return (
                    "a findings file"
                    if side.kind == FINDINGS_FILE
                    else "a scan directory without a manifest"
                )

            who = (
                f"the old input is {what(missing[0])} and the new input {what(missing[1])}, "
                "and neither carries"
                if len(missing) == 2
                else f"the {missing[0].label} input is {what(missing[0])}, which carries"
            )
            self.notes.append(
                {
                    "fact": "coverage: the database, the analyzers, the stages and the units",
                    "reason": f"{who} no manifest, so the two scans' coverage was not compared",
                }
            )
        for side in (self.old, self.new):
            if side.placement is None:
                self.notes.append(
                    {
                        "fact": f"components and units of the {side.label} scan",
                        "reason": f"{side.placement_reason}, so the diff cannot say whether a "
                        "component was removed or changed version, or which unit a finding lives in",
                    }
                )
        if (self.old_gate is None) != (self.new_gate is None):
            missing = self.old if self.old_gate is None else self.new
            self.notes.append(
                {
                    "fact": "gate result",
                    "reason": f"the {missing.label} scan has no gate result ({missing.expectations_reason}), "
                    "so the gate result of a finding was not compared",
                }
            )

    # --- reasons -------------------------------------------------------------------

    def units_of(self, side: Side, finding: Dict[str, Any]) -> List[str]:
        if side.placement is None:
            return []
        return sorted(side.placement.of(finding).units)

    def _explain_absence(self, finding: Dict[str, Any], gone: bool) -> str:
        """What the manifests say about a finding that one scan reports and
        the other does not, for a component both scans hold."""
        kinds = self.coverage_kinds
        if kinds:
            labels = [_COVERAGE_LABELS[k] for k in kinds]
            text = "the scans differ in " + " and ".join(labels) + " (see the warnings)"
            if (
                gone
                and "database-build" in kinds
                and finding.get("category") in ("vulnerability", "malware")
            ):
                text += "; the advisory may have been withdrawn or its affected range changed, and the scans do not record which"
            return text
        if self.old.manifest is not None and self.new.manifest is not None:
            if not self.same_database_build:
                return (
                    "the analyzers are the same in both scans; a scan does not record its "
                    "database build, so the databases were not compared"
                )
            return "the database and the analyzers are the same in both scans, and nothing else the scans record explains it"
        return "the two scans' databases and analyzers were not compared"

    @property
    def same_database_build(self) -> bool:
        """Whether both scans record their database build and it is one."""
        old_db, new_db = _database(self.old.manifest), _database(self.new.manifest)
        return bool(
            old_db and new_db and old_db["builtUtc"] and old_db["builtUtc"] == new_db["builtUtc"]
        )

    def _component_state(
        self, purl: str, other: Optional[Dict[str, Set[str]]]
    ) -> Tuple[str, str, str, List[str]]:
        """How a component of a finding stands in the other scan: ``missing``
        (no version of the package), ``other-version`` or ``same``, with the
        package and version of the component and the other scan's versions."""
        base, version = lookup.split_purl_version(comparable_purl(purl))
        version = version or ""
        versions = (other or {}).get(base)
        if not versions:
            return "missing", base, version, []
        if version in versions:
            return "same", base, version, sorted(versions)
        return "other-version", base, version, sorted(versions)

    def _not_determined(self, side: Side) -> Dict[str, str]:
        return {
            "code": "not-determined",
            "detail": f"the {side.label} scan's components are not known (see Not assessed)",
        }

    def reason_new(self, finding: Dict[str, Any], units: List[str]) -> Dict[str, str]:
        if units and self.added_units and set(units) <= self.added_units:
            return {
                "code": "unit-added",
                "detail": f"{_names(units)} is not in the old scan",
            }
        if self.old_components is None:
            return self._not_determined(self.old)
        purls = _component_purls(finding)
        states = [self._component_state(p, self.old_components) for p in purls]
        for wanted in ("missing", "other-version"):
            for state, base, version, other in states:
                if state != wanted:
                    continue
                if wanted == "missing":
                    return {
                        "code": "component-added",
                        "detail": f"{_short(base)} {version} was added; the old scan has no {_short(base)}",
                    }
                return {
                    "code": "version-changed",
                    "detail": f"{_short(base)} {', '.join(other)} in the old scan, {version} in the new scan",
                }
        why = self._explain_absence(finding, gone=False)
        if not purls:
            return {
                "code": "newly-reported",
                "detail": f"the finding names no component, so the components of the scans do not explain it; {why}",
            }
        return {
            "code": "newly-reported",
            "detail": f"the old scan has the same component version and did not report it; {why}",
        }

    def reason_fixed(self, finding: Dict[str, Any]) -> Dict[str, str]:
        if self.new_components is None:
            return self._not_determined(self.new)
        purls = _component_purls(finding)
        states = [self._component_state(p, self.new_components) for p in purls]
        for wanted in ("missing", "other-version"):
            for state, base, version, other in states:
                if state != wanted:
                    continue
                if wanted == "missing":
                    return {
                        "code": "component-removed",
                        "detail": f"{_short(base)} {version} was removed; the new scan has no {_short(base)}",
                    }
                return {
                    "code": "version-changed",
                    "detail": f"{_short(base)} {version} in the old scan, {', '.join(other)} in the new scan",
                }
        why = self._explain_absence(finding, gone=True)
        if not purls:
            return {
                "code": "no-longer-reported",
                "detail": f"the finding names no component, so the components of the scans do not explain it; {why}",
            }
        return {
            "code": "no-longer-reported",
            "detail": f"the new scan has the same component version and no longer reports it; {why}",
        }

    # --- the comparison ------------------------------------------------------------------

    def changes(self, old: Dict[str, Any], new: Dict[str, Any]) -> List[Dict[str, Any]]:
        before = _values(old, self.old_gate if self.compare_gate else None)
        after = _values(new, self.new_gate if self.compare_gate else None)
        return [
            {"field": name, "old": before[name], "new": after[name]}
            for name in CHANGE_FIELDS
            if name in before
            and before[name] != after[name]
            and not (name == "grade" and before[name] is None)
        ]

    def run(self) -> ScanDiff:
        diff = ScanDiff(
            old_scan=self.describe(self.old, self.old_units, self.old_gate),
            new_scan=self.describe(self.new, self.new_units, self.new_gate),
            warnings=self.warnings,
            not_assessed=self.notes,
        )
        diff.crypto = _crypto_section(self.old, self.new)
        old_index: Dict[str, List[Dict[str, Any]]] = {}
        new_index: Dict[str, List[Dict[str, Any]]] = {}
        for finding in self.old.findings:
            old_index.setdefault(finding["id"], []).append(finding)
        for finding in self.new.findings:
            new_index.setdefault(finding["id"], []).append(finding)
        for finding_id in sorted(set(old_index) | set(new_index)):
            pairs, only_old, only_new = _pair(
                old_index.get(finding_id, []), new_index.get(finding_id, [])
            )
            for old, new in pairs:
                units = self.units_of(self.new, new)
                changes = self.changes(old, new)
                entry = DiffEntry(id=finding_id, old=old, new=new, units=units, changes=changes)
                if changes:
                    entry.triage = self._triage_mark(old, new)
                    diff.changed.append(entry)
                else:
                    diff.unchanged.append(entry)
            for old in only_old:
                units = self.units_of(self.old, old)
                entry = DiffEntry(id=finding_id, old=old, units=units)
                gap = self.coverage_gap(old, self.old, self.new)
                if units and self.removed_units and set(units) <= self.removed_units:
                    entry.reason = {
                        "code": "unit-removed",
                        "detail": f"{_names(units)} is not in the new scan",
                    }
                    diff.not_scanned.append(entry)
                elif gap:
                    entry.reason = {"code": "coverage-removed", "detail": gap}
                    diff.not_scanned.append(entry)
                else:
                    entry.reason = self.reason_fixed(old)
                    diff.fixed.append(entry)
            for new in only_new:
                units = self.units_of(self.new, new)
                entry = DiffEntry(id=finding_id, new=new, units=units)
                gap = self.coverage_gap(new, self.new, self.old)
                if gap and not (units and self.added_units and set(units) <= self.added_units):
                    entry.reason = {"code": "coverage-added", "detail": gap}
                else:
                    entry.reason = self.reason_new(new, units)
                diff.new.append(entry)
        for entries in (diff.new, diff.fixed, diff.changed, diff.unchanged, diff.not_scanned):
            entries.sort(key=lambda e: (rank_key(e.finding), _component_purls(e.finding)))
        diff.units = self.unit_section(diff)
        return diff

    @staticmethod
    def _triage_mark(old: Dict[str, Any], new: Dict[str, Any]) -> Optional[str]:
        before, after = _triage_state(old), _triage_state(new)
        if before == after:
            return None
        if after in SUPPRESSING_STATES and before not in SUPPRESSING_STATES:
            return "triaged"
        if before in SUPPRESSING_STATES and after not in SUPPRESSING_STATES:
            return "reopened"
        return None

    # --- the descriptions -----------------------------------------------------------------

    def describe(
        self,
        side: Side,
        units: Optional[Dict[str, Dict[str, Any]]],
        gate: Optional[Dict[str, str]],
    ) -> Dict[str, Any]:
        manifest = side.manifest or {}
        gate_info: Dict[str, Any] = (
            {"evaluated": True}
            if side.expectations is not None
            else {"evaluated": False, "reason": side.expectations_reason}
        )
        components: Dict[str, Any] = (
            {"known": True}
            if side.placement is not None
            else {"known": False, "reason": side.placement_reason}
        )
        return {
            "source": side.source,
            "kind": side.kind,
            "handle": side.handle,
            "startUtc": manifest.get("startUtc"),
            "depscanVersion": manifest.get("depscanVersion"),
            "findings": len(side.findings),
            "database": _database(side.manifest),
            "analyzers": _analyzers(side.manifest),
            "gate": gate_info,
            "units": sorted(units) if units is not None else None,
            "components": components,
        }

    def unit_section(self, diff: ScanDiff) -> Optional[Dict[str, Any]]:
        """The workspace comparison: which units were added, removed, moved
        to another commit or changed their dirty flag, and the findings of
        each unit. None unless both scans are workspace scans."""
        if self.old_units is None or self.new_units is None:
            return None
        old_units, new_units = self.old_units, self.new_units
        moved, became_dirty, became_clean = [], [], []
        for name in sorted(set(old_units) & set(new_units)):
            before, after = old_units[name], new_units[name]
            if before["commit"] and after["commit"] and before["commit"] != after["commit"]:
                moved.append(name)
            if not before["dirty"] and after["dirty"]:
                became_dirty.append(name)
            if before["dirty"] and not after["dirty"]:
                became_clean.append(name)
        counts: Dict[str, Dict[str, int]] = {}
        for kind, entries in (
            ("new", diff.new),
            ("fixed", diff.fixed),
            ("changed", diff.changed),
            ("unchanged", diff.unchanged),
            ("notScanned", diff.not_scanned),
        ):
            for entry in entries:
                for unit in entry.units:
                    counts.setdefault(unit, {})[kind] = counts.get(unit, {}).get(kind, 0) + 1
        by_unit = []
        for name in sorted(set(old_units) | set(new_units)):
            status = []
            if name in self.added_units:
                status.append("added")
            if name in self.removed_units:
                status.append("removed")
            if name in moved:
                status.append("moved")
            if name in became_dirty:
                status.append("became-dirty")
            if name in became_clean:
                status.append("became-clean")
            unit_counts = {
                kind: counts.get(name, {}).get(kind, 0)
                for kind in ("new", "fixed", "changed", "unchanged", "notScanned")
            }
            if not status and not any(
                unit_counts[k] for k in ("new", "fixed", "changed", "notScanned")
            ):
                continue
            by_unit.append(
                {
                    "unit": name,
                    "handle": handles.unit_handle(name),
                    "status": status,
                    "old": old_units.get(name),
                    "new": new_units.get(name),
                    "counts": unit_counts,
                }
            )
        changed_names = set(self.added_units) | set(self.removed_units) | set(moved)
        changed_names |= set(became_dirty) | set(became_clean)
        return {
            "differ": bool(self.added_units or self.removed_units),
            "added": sorted(self.added_units),
            "removed": sorted(self.removed_units),
            "moved": moved,
            "becameDirty": became_dirty,
            "becameClean": became_clean,
            "unchanged": len((set(old_units) | set(new_units)) - changed_names),
            "byUnit": by_unit,
        }


def compare(old: Side, new: Side) -> ScanDiff:
    """The difference between two sides; see the module docstring."""
    return _Comparison(old, new).run()
