"""What the vulnerability database could and could not check.

A partial or stale database must never read as a clean answer. This module
holds the one record a scan fills with every coverage signal the database
setup and the search path observed:

- the purl types no local data covers and the components of each ("no
  database coverage for <type>"),
- the shards whose data is much older than their siblings, with the age and
  the types they serve ("database shard <name> is <n> days old"),
- the features the database's metadata tables gate, which could not run
  when the tables are absent.

The record travels on the scan context: the database stage fills the shard
and flavor parts, the search path adds the components it could not check,
and the matching stage reads it for the stage's not-assessed lines and the
finding coverage. Missing data and old data are two separate conditions and
stay two separate lists in the manifest.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from vdb.lib.shard_store import purl_type_of

#: The doctor capability the vulnerability matching runs under; the finding
#: coverage reasons name it.
MATCHING_CAPABILITY = "vulnerabilities"

#: Reason tokens for the finding coverage, in the vocabulary the finding
#: schema gives as examples for ``coverage.reason``.
DATA_MISSING = "data-missing"
DATA_STALE = "data-stale"

APP_FLAVOR_PREFIX = "app"


def missing_data_reason(ptype: str) -> str:
    return f"no database coverage for {ptype}"


def stale_shard_reason(name: str, age_days: Any) -> str:
    age = f"{float(age_days):.1f}" if isinstance(age_days, (int, float)) else str(age_days)
    return f"database shard {name} is {age} days old"


def metadata_reason(feature: str) -> str:
    return f"the database has no metadata tables; {feature} could not run"


@dataclass
class DatabaseCoverage:
    """Every coverage signal one scan observed about its database.

    ``uncovered`` maps a purl type to the components of that type the scan
    carried but no local data could answer for. ``stale_shards`` maps a
    shard name to its age in days, the purl types it serves and its build
    id, as vdb's shard store reported them. ``metadata_gated`` lists the
    features the metadata tables gate that this scan could not run.
    """

    flavor: Optional[str] = None
    uncovered: Dict[str, Set[str]] = field(default_factory=dict)
    stale_shards: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    metadata_gated: List[Dict[str, str]] = field(default_factory=list)
    #: Whether the metadata tables the search filters read are present, as
    #: the scan observed them; None when the scan never looked.
    metadata_tables_present: Optional[bool] = None

    def note_uncovered(self, ptype: str, purl: Optional[str] = None) -> None:
        """Record one purl type no local data covers, with a component of it."""
        ptype = (ptype or "").strip().lower()
        if not ptype:
            return
        components = self.uncovered.setdefault(ptype, set())
        if purl:
            components.add(purl)

    def note_flavor_scope(self, ptype: str, purl: Optional[str] = None) -> bool:
        """Record a type outside the chosen complete database's documented
        scope, when the flavor is one of the application-only flavors.

        vdb reports no coverage outside shard mode, so a complete database
        that carries no OS data answers an OS component with zero rows and
        no marker. The flavors whose documented scope is the application
        ecosystems are the ones whose names begin ``app``; the types they
        serve are vdb's own ``APP_TYPES`` table, which this module imports
        rather than re-declares. Returns True when the type was recorded.
        """
        if not (self.flavor or "").startswith(APP_FLAVOR_PREFIX):
            return False
        from vdb.lib.shard_store import APP_TYPES

        if ptype in APP_TYPES:
            return False
        self.note_uncovered(ptype, purl)
        return True

    def note_stale_shard(
        self, name: str, age_days: Any, types: Any, build_id: Optional[str] = None
    ) -> None:
        """Record one shard whose data lags its siblings, with what it serves."""
        self.stale_shards[name] = {
            "ageDays": age_days,
            "types": sorted(types or []),
            "buildId": build_id,
        }

    def note_metadata_gap(self, feature: str, detail: Optional[str] = None) -> None:
        """Record one feature the absent metadata tables gate."""
        entry = {"feature": feature}
        if detail:
            entry["detail"] = detail
        if entry not in self.metadata_gated:
            self.metadata_gated.append(entry)

    def missing_reason_for_type(self, ptype: str) -> Optional[str]:
        """The missing-data reason for a purl type, or None when covered."""
        if (ptype or "").lower() in self.uncovered:
            return missing_data_reason(ptype)
        return None

    def stale_reason_for_type(self, ptype: str) -> Optional[str]:
        """The staleness reason for a purl type a stale shard serves.

        A stale shard still answers; its findings are kept, and this reason
        is what keeps them from reading as fresh.
        """
        ptype = (ptype or "").lower()
        for name, shard in sorted(self.stale_shards.items()):
            if ptype in {str(t).lower() for t in shard.get("types") or []}:
                return stale_shard_reason(name, shard.get("ageDays"))
        return None

    def reason_for_type(self, ptype: str) -> Optional[str]:
        """The reason a component of this type is not assessed, if any.

        Missing data comes first: a type with no data at all is a stronger
        condition than the same type served by old data.
        """
        return self.missing_reason_for_type(ptype) or self.stale_reason_for_type(ptype)

    def coverage_for_type(self, ptype: str) -> Optional[tuple]:
        """The finding-coverage ``(reason token, reason text)`` for a purl
        type, or None when the database assessed it: fresh data, present."""
        missing = self.missing_reason_for_type(ptype)
        if missing:
            return DATA_MISSING, missing
        stale = self.stale_reason_for_type(ptype)
        if stale:
            return DATA_STALE, stale
        return None

    def to_manifest(self) -> Dict[str, Any]:
        """The ``database.coverage`` block of the scan manifest.

        ``uncoveredTypes`` is the missing-data list and ``staleShards`` the
        old-data list; they are separate conditions and never merge.
        """
        document: Dict[str, Any] = {
            "uncoveredTypes": [
                {"type": ptype, "components": sorted(components)}
                for ptype, components in sorted(self.uncovered.items())
            ],
            "staleShards": [
                {
                    "name": name,
                    "ageDays": shard.get("ageDays"),
                    "types": shard.get("types"),
                    "buildId": shard.get("buildId"),
                }
                for name, shard in sorted(self.stale_shards.items())
            ],
        }
        if self.flavor is not None:
            document["flavor"] = self.flavor
        if self.metadata_tables_present is not None:
            document["metadataTablesPresent"] = self.metadata_tables_present
        if self.metadata_gated:
            document["metadataGated"] = list(self.metadata_gated)
        return document

    def stage_lines(self) -> List[str]:
        """The not-assessed lines the matching stage records.

        One line per type with the component count, one per stale shard with
        the types it served this scan, and one per metadata-gated feature.
        Types with no recorded component produce no line here: the shard
        coverage report names them in the manifest, and a stage line without
        an affected component would read as if something were assessed.
        """
        lines: List[str] = []
        for ptype, components in sorted(self.uncovered.items()):
            if not components:
                continue
            lines.append(
                f"{missing_data_reason(ptype)}: {len(components)} component(s) "
                "were not assessed"
            )
        served = {
            str(t).lower()
            for shard in self.stale_shards.values()
            for t in shard.get("types") or []
        }
        if self.stale_shards:
            lines.append(
                f"{len(self.stale_shards)} database shard(s) are stale ("
                + ", ".join(
                    stale_shard_reason(name, shard.get("ageDays"))
                    for name, shard in sorted(self.stale_shards.items())
                )
                + "); matched findings are kept but not assessed for freshness"
            )
            if served:
                lines.append(
                    "stale shard data covers the purl types: " + ", ".join(sorted(served))
                )
        for entry in self.metadata_gated:
            lines.append(metadata_reason(entry["feature"]))
        return lines

    def summary_lines(self) -> List[str]:
        """The console summary lines naming each condition with its fix.

        Missing data and old data get separate lines, each with the command
        that fixes it.
        """
        lines: List[str] = []
        if self.uncovered:
            count = sum(len(c) for c in self.uncovered.values())
            types = ", ".join(sorted(self.uncovered))
            if self.flavor is None:
                fix = (
                    "depscan vdb download --shards " + " ".join(sorted(self.uncovered))
                    + ", or use a complete database"
                )
            else:
                fix = (
                    f"rescan with --vdb-flavor full (the {self.flavor} flavor carries "
                    "no data for these types)"
                )
            lines.append(
                f"Database coverage: {len(self.uncovered)} purl type(s) with no local data "
                f"({types}), {count} component(s) not assessed. Fix: {fix}."
            )
        if self.stale_shards:
            names = ", ".join(
                f"{name} ({shard.get('ageDays')} days old)"
                for name, shard in sorted(self.stale_shards.items())
            )
            shard_word = "shard" if len(self.stale_shards) == 1 else "shards"
            lines.append(
                f"Database freshness: {len(self.stale_shards)} stale {shard_word} ({names}); "
                "their findings are kept but not assessed for freshness. Fix: "
                "depscan vdb download --shards "
                + " ".join(sorted(self.stale_shards))
                + "."
            )
        for entry in self.metadata_gated:
            lines.append(f"Database metadata: {metadata_reason(entry['feature'])}.")
        return lines


def components_by_type(pkg_list: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    """Group a package list's purls by their purl type, in scan order."""
    grouped: Dict[str, List[str]] = {}
    for pkg in pkg_list or []:
        purl = pkg.get("purl") or ""
        if not purl.startswith("pkg:"):
            continue
        grouped.setdefault(purl_type_of(purl), []).append(purl)
    return grouped


def record_scan_components(coverage: DatabaseCoverage, pkg_list: List[Dict[str, Any]]) -> None:
    """Record the flavor-scope gap of every component a scan carries.

    For a complete database of an application-only flavor, every component
    whose purl type sits outside the flavor's documented scope is not
    assessed; vdb itself reports no coverage outside shard mode, so this is
    the record of the gap the flavor's scope document describes.
    """
    for ptype, purls in components_by_type(pkg_list).items():
        for purl in purls:
            coverage.note_flavor_scope(ptype, purl)


__all__ = [
    "APP_FLAVOR_PREFIX",
    "DATA_MISSING",
    "DATA_STALE",
    "DatabaseCoverage",
    "MATCHING_CAPABILITY",
    "components_by_type",
    "metadata_reason",
    "missing_data_reason",
    "record_scan_components",
    "stale_shard_reason",
]
