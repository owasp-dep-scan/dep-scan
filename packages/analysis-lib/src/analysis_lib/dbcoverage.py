"""What the vulnerability database could and could not check.

A partial or stale database must never read as a clean answer. This module
holds the one record a scan fills with every coverage signal the database
setup and the search path observed:

- the purl types no local data covers and the components of each ("no
  database coverage for <type>"),
- the shards whose build lags their siblings and that answered a component
  of this scan, with the lag, the types they answered and the components
  ("database shard <name> is <n> days behind its siblings"),
- the features the database's metadata tables gate, which could not run
  when the tables are absent.

The record travels on the scan context: the database stage fills the shard
store, flavor and build-date parts, and the matching stage records every
component it searches against them before the search runs. Missing data
and old data are two separate conditions and stay two separate lists in
the manifest. A component with no data is not assessed. A component
answered by a stale shard is assessed, and its findings stay in the
results and in focus; the shard is named as a separate freshness caveat,
so neither kind of component reads as clean.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from vdb.lib.shard_store import GROUP_SHARDS, purl_type_of

#: The doctor capability the vulnerability matching runs under; the finding
#: coverage reasons name it.
MATCHING_CAPABILITY = "vulnerabilities"

#: Reason tokens for the finding coverage, in the vocabulary the finding
#: schema gives as examples for ``coverage.reason``.
DATA_MISSING = "data-missing"
DATA_STALE = "data-stale"

APP_FLAVOR_PREFIX = "app"

#: The component types that are models and datasets, which no advisory
#: database describes whichever purl type names them.
NO_ADVISORY_SOURCE_COMPONENT_TYPES = ("machine-learning-model", "data")

#: The purl types vdb has no advisory source for: the Hub's own, and the
#: generic type a locally described model or dataset uses.
NO_ADVISORY_SOURCE_PURL_TYPES = ("huggingface", "generic")

#: The purl types an application-only database does not carry. vdb builds
#: those flavors with ``VDB_IGNORE_OS``, which drops the OS distro feeds
#: (the ``deb``, ``rpm`` and ``apk`` rows vdb's OS group shards hold) and
#: without the OS cache, whose vuln-list source is the only one that emits
#: Arch Linux ``alpm`` rows. Every other type, the CPE-derived ones
#: included, is still ingested.
OS_TYPES: Tuple[str, ...] = tuple(
    sorted({t for name, types in GROUP_SHARDS.items() if name != "app" for t in types} | {"alpm"})
)


def missing_data_reason(ptype: str) -> str:
    return f"no database coverage for {ptype}"


def _days(value: Any) -> str:
    """A day count for a sentence, rounded to whole days."""
    if isinstance(value, (int, float)):
        return str(int(round(float(value))))
    return "an unknown number of"


def stale_shard_reason(name: str, lag_days: Any) -> str:
    return f"database shard {name} is {_days(lag_days)} days behind its siblings"


def metadata_reason(feature: str) -> str:
    return f"the database has no metadata tables; {feature} could not run"


@dataclass
class DatabaseCoverage:
    """Every coverage signal one scan observed about its database.

    ``uncovered`` maps a purl type to the components of that type the scan
    carried but no local data could answer for. ``stale_shards`` maps the
    name of a shard whose build lags its siblings, and that answered a
    component of this scan, to its lag in days, build time, build id, the
    types it answered and the components. ``metadata_gated`` lists the
    features the metadata tables gate that this scan could not run.
    """

    flavor: Optional[str] = None
    #: Whether the scan reads a shard store rather than a complete
    #: database. The flavor's documented scope applies to a complete
    #: database only; a shard store says itself what it covers.
    shards_connected: bool = False
    #: The build time of the connected database, as its metadata records it.
    build_date: Optional[str] = None
    uncovered: Dict[str, Set[str]] = field(default_factory=dict)
    #: The purl types no advisory source covers, with the model and
    #: dataset purls of each the scan carried: a Hugging Face model is
    # carried as inventory, never matched, and reads "no advisory
    #: source" rather than clean. Keyed by type like ``uncovered`` but a
    #: separate condition, so a generic library package of the same
    #: type keeps its own coverage answer.
    no_advisory_source: Dict[str, Set[str]] = field(default_factory=dict)
    #: The components blint says carry an assembly or file version rather
    #: than a package version, by ``internal:version_source`` value. They
    #: are never matched against advisories, so each reads as not assessed.
    not_package_version: Dict[str, Set[str]] = field(default_factory=dict)
    stale_shards: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    metadata_gated: List[Dict[str, str]] = field(default_factory=list)
    #: Whether the metadata tables the search filters read are present, as
    #: the scan observed them; None when the scan never looked.
    metadata_tables_present: Optional[bool] = None
    #: The shard store's records in vdb's preference order, and the lagging
    #: ones with their lag, as the database stage read them. The matching
    #: stage resolves each searched type to the one shard that answers it.
    shard_records: List[Any] = field(default_factory=list)
    lagging_shards: Dict[str, float] = field(default_factory=dict)
    #: The canonical search purl of each recorded component, mapped to the
    #: purl the BOM carries, so a gap the search reports names the BOM's own
    #: purl.
    _bom_purls: Dict[str, str] = field(default_factory=dict, repr=False)

    def adopt_database_state(self, other: Optional["DatabaseCoverage"]) -> None:
        """Take the database stage's part of another record: the flavor, the
        shard store and the build date. A server prepares its database once
        and starts every request from that state."""
        if other is None:
            return
        self.flavor = other.flavor
        self.shards_connected = other.shards_connected
        self.build_date = other.build_date
        self.shard_records = list(other.shard_records)
        self.lagging_shards = dict(other.lagging_shards)
        self.metadata_tables_present = other.metadata_tables_present

    def note_shard_store(
        self, records: Iterable[Any], lagging: Iterable[Tuple[Any, float]]
    ) -> None:
        """Record the connected shard store: its records, in the order vdb
        prefers them, and the shards whose build lags their siblings."""
        self.shards_connected = True
        self.shard_records = sorted(records, key=lambda r: (len(r.types), r.name))
        self.lagging_shards = {record.name: lag for record, lag in lagging}

    def answering_shard(self, ptype: str) -> Optional[Any]:
        """The shard vdb answers a purl type from: the most specific one."""
        from vdb.lib.shard_store import resolve_shard_for_type

        return resolve_shard_for_type(ptype, self.shard_records)

    def note_uncovered(self, ptype: str, purl: Optional[str] = None) -> None:
        """Record one purl type no local data covers, with a component of it."""
        ptype = (ptype or "").strip().lower()
        if not ptype:
            return
        components = self.uncovered.setdefault(ptype, set())
        if purl:
            components.add(purl)

    def note_search_gap(self, search_purl: str) -> None:
        """Record a component the search reported no coverage for, under the
        purl its BOM carries."""
        if not search_purl or not search_purl.startswith("pkg:"):
            return
        purl = self._bom_purls.get(search_purl, search_purl)
        self.note_uncovered(purl_type_of(purl), purl)

    def note_stale_component(self, record: Any, ptype: str, purl: str) -> None:
        """Record a component a lagging shard answers."""
        entry = self.stale_shards.setdefault(
            record.name,
            {
                "lagDays": self.lagging_shards.get(record.name),
                "builtUtc": (getattr(record, "raw", None) or {}).get("created_utc"),
                "buildId": getattr(record, "build_id", None),
                "types": set(),
                "components": set(),
            },
        )
        entry["types"].add(ptype)
        entry["components"].add(purl)

    def note_metadata_gap(self, feature: str, detail: Optional[str] = None) -> None:
        """Record one feature the absent metadata tables gate."""
        entry = {"feature": feature}
        if detail:
            entry["detail"] = detail
        if entry not in self.metadata_gated:
            self.metadata_gated.append(entry)

    def note_flavor_scope(self, ptype: str, purl: Optional[str] = None) -> bool:
        """Record a type outside the complete database's documented scope.

        vdb reports no coverage outside shard mode, so a complete database
        that carries no OS data answers an OS component with zero rows and
        no marker. The application-only flavors, whose names begin ``app``,
        drop exactly :data:`OS_TYPES`. A shard store is never judged by a
        flavor. Returns True when the type was recorded.
        """
        if self.shards_connected or not (self.flavor or "").startswith(APP_FLAVOR_PREFIX):
            return False
        if ptype not in OS_TYPES:
            return False
        self.note_uncovered(ptype, purl)
        return True

    def note_no_advisory_source_components(self, components: Iterable[Any]) -> None:
        """Record the model and dataset components no advisory source covers.

        A component is a model or a dataset by its component type
        (``machine-learning-model``, ``data``), whatever purl type its
        producer spelled: cdxgen's multi-type pass writes some model purls
        as ``pkg:npm``, and that says nothing about npm. A purl type vdb has
        no source for (:data:`NO_ADVISORY_SOURCE_PURL_TYPES`) is named by
        that type; a model or dataset under any other purl type is named by
        its component type. A library package under a type that has a
        source keeps its own answer. Components are BOM component dicts of
        either kind the scan loads: its packages, or the AI inventory
        BOM's.
        """
        for component in components or []:
            if not isinstance(component, dict):
                continue
            purl = component.get("purl")
            if not isinstance(purl, str) or not purl.startswith("pkg:"):
                continue
            ptype = purl_type_of(purl)
            component_type = str(component.get("type") or "")
            is_model_or_data = component_type in NO_ADVISORY_SOURCE_COMPONENT_TYPES
            if ptype == "huggingface":
                key = ptype
            elif is_model_or_data:
                key = ptype if ptype in NO_ADVISORY_SOURCE_PURL_TYPES else component_type
            else:
                continue
            self.no_advisory_source.setdefault(key, set()).add(purl)

    def note_not_package_version_components(self, components: Iterable[Any]) -> None:
        """Record the components whose ``internal:version_source`` says their
        version is not a package version, under that value. They were left
        out of the advisory search."""
        from analysis_lib.search import non_package_version_source

        for component in components or []:
            if not isinstance(component, dict):
                continue
            source = non_package_version_source(component)
            if source is None:
                continue
            label = str(component.get("purl") or component.get("name") or "unnamed")
            self.not_package_version.setdefault(source, set()).add(label)

    def record_components(self, pkg_list: List[Dict[str, Any]]) -> None:
        """Record what the database can say about every component a search
        is about to look up, versionless ones included.

        Against a shard store, each purl type is resolved to the one shard
        vdb answers it from: no shard is missing data, a lagging shard is
        old data. Against a complete database, the flavor's documented
        scope decides.
        """
        from analysis_lib.search import canonicalize_search_purl

        self.note_no_advisory_source_components(pkg_list)
        for ptype, purls in components_by_type(pkg_list).items():
            for purl in purls:
                self._bom_purls.setdefault(canonicalize_search_purl(purl), purl)
            if not self.shards_connected:
                for purl in purls:
                    self.note_flavor_scope(ptype, purl)
                continue
            record = self.answering_shard(ptype)
            for purl in purls:
                if record is None:
                    self.note_uncovered(ptype, purl)
                elif record.name in self.lagging_shards:
                    self.note_stale_component(record, ptype, purl)

    def missing_reason_for_type(self, ptype: str) -> Optional[str]:
        """The missing-data reason for a purl type, or None when covered."""
        if (ptype or "").lower() in self.uncovered:
            return missing_data_reason(ptype)
        return None

    def stale_reason_for_type(self, ptype: str) -> Optional[str]:
        """The freshness caveat for a purl type whose answering shard lags.

        vdb answers a type from its most specific shard only, so a lagging
        group shard that also lists the type says nothing about it when a
        fresh per-type shard answers.
        """
        if not self.shards_connected:
            return None
        record = self.answering_shard(ptype)
        if record is None or record.name not in self.lagging_shards:
            return None
        return stale_shard_reason(record.name, self.lagging_shards[record.name])

    def coverage_for_type(self, ptype: str) -> Optional[Tuple[str, str]]:
        """The finding-coverage ``(reason token, reason text)`` for a purl
        type, or None when fresh data answered it. Missing data comes first:
        no data at all is a stronger condition than old data."""
        missing = self.missing_reason_for_type(ptype)
        if missing:
            return DATA_MISSING, missing
        stale = self.stale_reason_for_type(ptype)
        if stale:
            return DATA_STALE, stale
        return None

    def _uncovered_with_components(self) -> List[Tuple[str, Set[str]]]:
        return [(t, c) for t, c in sorted(self.uncovered.items()) if c]

    def to_manifest(self) -> Dict[str, Any]:
        """The ``database.coverage`` block of the scan manifest.

        ``uncoveredTypes`` is the missing-data list and ``staleShards`` the
        old-data list; they are separate conditions and never merge. A type
        no component of the scan carried is left out.
        """
        document: Dict[str, Any] = {
            "uncoveredTypes": [
                {"type": ptype, "components": sorted(components)}
                for ptype, components in self._uncovered_with_components()
            ],
            "staleShards": [
                {
                    "name": name,
                    "lagDays": _rounded(shard.get("lagDays")),
                    "builtUtc": shard.get("builtUtc"),
                    "buildId": shard.get("buildId"),
                    "types": sorted(shard.get("types") or []),
                    "components": sorted(shard.get("components") or []),
                }
                for name, shard in sorted(self.stale_shards.items())
            ],
            "shardsConnected": self.shards_connected,
        }
        if self.flavor is not None:
            document["flavor"] = self.flavor
        if self.build_date is not None:
            document["buildDate"] = self.build_date
        if self.metadata_tables_present is not None:
            document["metadataTablesPresent"] = self.metadata_tables_present
        if self.metadata_gated:
            document["metadataGated"] = list(self.metadata_gated)
        no_source = [
            (ptype, components)
            for ptype, components in sorted(self.no_advisory_source.items())
            if components
        ]
        if no_source:
            document["noAdvisorySourceTypes"] = [
                {"type": ptype, "components": sorted(components)}
                for ptype, components in no_source
            ]
        not_package = [
            (source, components)
            for source, components in sorted(self.not_package_version.items())
            if components
        ]
        if not_package:
            document["notPackageVersion"] = [
                {"versionSource": source, "components": sorted(components)}
                for source, components in not_package
            ]
        return document

    def missing_lines(self) -> List[str]:
        """One line per purl type with no local data, with its component
        count."""
        return [
            f"{missing_data_reason(ptype)}: {len(components)} component(s) were not assessed"
            for ptype, components in self._uncovered_with_components()
        ]

    def stale_lines(self) -> List[str]:
        """One line per lagging shard that answered a component of the scan."""
        return [
            f"{stale_shard_reason(name, shard.get('lagDays'))}: "
            f"{len(shard['components'])} {', '.join(sorted(shard['types']))} component(s) "
            "were matched against its old data and are not assessed for freshness; "
            "their findings are kept"
            for name, shard in sorted(self.stale_shards.items())
        ]

    def metadata_lines(self) -> List[str]:
        return [metadata_reason(entry["feature"]) for entry in self.metadata_gated]

    def summary_lines(self) -> List[str]:
        """The console summary lines naming each condition with its fix.

        Missing data and old data get separate lines, each with the command
        that fixes it.
        """
        lines: List[str] = []
        uncovered = self._uncovered_with_components()
        if uncovered:
            count = sum(len(c) for _t, c in uncovered)
            types = ", ".join(t for t, _c in uncovered)
            if self.shards_connected:
                from vdb.lib.shard_store import canonical_shard_for_type

                shards = sorted({canonical_shard_for_type(t) for t, _c in uncovered})
                fix = "depscan vdb download --shards " + " ".join(shards)
            elif self.flavor is not None:
                fix = (
                    f"rescan with --vdb-flavor full (the {self.flavor} flavor carries "
                    "no data for these types)"
                )
            else:
                fix = "rescan with a database that carries these types, for example --vdb-flavor full"
            lines.append(
                f"Database coverage: {len(uncovered)} purl type(s) with no local data "
                f"({types}), {count} component(s) not assessed. Fix: {fix}."
            )
        if self.stale_shards:
            names = ", ".join(
                f"{name} ({_days(shard.get('lagDays'))} days behind its siblings)"
                for name, shard in sorted(self.stale_shards.items())
            )
            count = sum(len(shard["components"]) for shard in self.stale_shards.values())
            shard_word = "shard" if len(self.stale_shards) == 1 else "shards"
            lines.append(
                f"Database freshness: {len(self.stale_shards)} stale {shard_word} ({names}) "
                f"answered {count} component(s); their findings are kept but not assessed "
                "for freshness. Fix: depscan vdb download --shards "
                + " ".join(sorted(self.stale_shards))
                + "."
            )
        for line in self.metadata_lines():
            lines.append(f"Database metadata: {line}.")
        no_source = [
            (ptype, components)
            for ptype, components in sorted(self.no_advisory_source.items())
            if components
        ]
        if no_source:
            count = sum(len(components) for _t, components in no_source)
            types = ", ".join(t for t, _c in no_source)
            lines.append(
                f"No advisory source: {count} model or dataset component(s) ({types}) "
                "have no advisory database that covers them; they were not matched and "
                "are not assessed as clean."
            )
        not_package = [
            (source, components)
            for source, components in sorted(self.not_package_version.items())
            if components
        ]
        if not_package:
            count = sum(len(components) for _s, components in not_package)
            sources = ", ".join(s for s, _c in not_package)
            lines.append(
                f"Not matched: {count} component(s) carry an assembly or file version, not a "
                f"package version ({sources}); they were not matched against advisories and "
                "are not assessed as clean."
            )
        return lines


def _rounded(value: Any) -> Optional[float]:
    return round(float(value), 1) if isinstance(value, (int, float)) else None


def components_by_type(pkg_list: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    """Group a package list's purls by their purl type, in scan order."""
    grouped: Dict[str, List[str]] = {}
    for pkg in pkg_list or []:
        purl = pkg.get("purl") or ""
        if not purl.startswith("pkg:"):
            continue
        grouped.setdefault(purl_type_of(purl), []).append(purl)
    return grouped


__all__ = [
    "APP_FLAVOR_PREFIX",
    "OS_TYPES",
    "DATA_MISSING",
    "DATA_STALE",
    "DatabaseCoverage",
    "MATCHING_CAPABILITY",
    "components_by_type",
    "metadata_reason",
    "missing_data_reason",
    "stale_shard_reason",
]
