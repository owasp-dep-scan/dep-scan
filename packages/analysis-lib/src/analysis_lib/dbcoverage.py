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
  when the tables are absent,
- the individual components a complete database says it cannot check: a
  type it holds no rows for, a C/C++ recipe its identity mapping does not
  know, or a snapshot version it cannot compare,
- the packages the search has nothing to look up for: those without a
  version, and those without a package URL, such as a Go module that was
  built from a local folder.

The record travels on the scan context: the database stage fills the shard
store, flavor and build-date parts, and the matching stage records every
component it searches against them before the search runs. Missing data
and old data are two separate conditions and stay two separate lists in
the manifest. A component with no data is not assessed. A component
answered by a stale shard is assessed, and its findings stay in the
results and in focus; the shard is named as a separate freshness caveat,
so neither kind of component reads as clean.
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from analysis_lib.matchbasis import php_locators, version_less
from analysis_lib.terminal import clean
from vdb.lib.php_identities import is_wordpress_feed_locator
from vdb.lib.shard_store import GROUP_SHARDS, purl_type_of

LOG = logging.getLogger("depscan.analysis_lib")

#: The doctor capability the vulnerability matching runs under; the finding
#: coverage reasons name it.
MATCHING_CAPABILITY = "vulnerabilities"

#: Reason tokens for the finding coverage, in the vocabulary the finding
#: schema gives as examples for ``coverage.reason``.
DATA_MISSING = "data-missing"
DATA_STALE = "data-stale"
#: A C/C++ recipe (conan, vcpkg) the database's identity mapping does not
#: know, so no upstream advisory location could be probed for it.
IDENTITY_UNKNOWN = "identity-unknown"
#: A version the database cannot compare, such as a ConanCenter snapshot
#: (``cci.20240531``) that pins an upstream commit instead of a release.
VERSION_NOT_COMPARABLE = "version-not-comparable"
#: A component no advisory source describes, whatever the database holds: an
#: Android app's own code and native libraries.
NO_ADVISORY_SOURCE = "no-advisory-source"
#: A package whose purl carries no version, which the search leaves out.
NO_VERSION = "no-version"
#: A Go module that was compiled from a local folder, through a ``replace``
#: directive or a ``go.work`` workspace. blint names it without a version and
#: without a purl.
LOCAL_SOURCE = "local-source"
#: A package with no purl, CPE or repository URL to ask the database by.
NO_PURL = "no-purl"

#: What each not-assessed reason means, in the words the manifest, the
#: console, ``depscan why`` and the HTML report share. The tokens are the
#: keys; vdb's ``lookup_coverage`` answers map onto them.
NOT_ASSESSED_REASONS = {
    DATA_MISSING: "the database holds no rows for this package-url type",
    IDENTITY_UNKNOWN: (
        "the recipe has no entry in the database's C/C++ identity mapping, "
        "so no upstream advisory location could be checked"
    ),
    VERSION_NOT_COMPARABLE: (
        "the version is a snapshot the database cannot compare against stored version ranges"
    ),
    NO_ADVISORY_SOURCE: (
        "no advisory source describes an app's own code or its bundled native "
        "libraries; the Android rows a database can hold are for the platform"
    ),
    NO_VERSION: "the component's purl has no version to match against advisory ranges",
    LOCAL_SOURCE: (
        "a module built from a local folder can differ from every published version, so no "
        "published version stands for it"
    ),
    NO_PURL: "the BOM gives no package URL, CPE or repository URL to look it up by",
}

#: The vdb ``lookup_coverage`` status a complete database answers with, and
#: the not-assessed token it means. ``covered`` and ``mapped`` are normal
#: answers and record nothing; ``invalid_purl`` is not a coverage answer.
_LOOKUP_STATUS_TOKENS = {
    "no_rows_for_type": DATA_MISSING,
    "unmapped_recipe": IDENTITY_UNKNOWN,
    "unsupported_version": VERSION_NOT_COMPARABLE,
}

#: Short labels for the console summary line, one per not-assessed reason.
_NOT_ASSESSED_LABELS = {
    DATA_MISSING: "with no rows for their purl type",
    IDENTITY_UNKNOWN: "with no identity mapping",
    VERSION_NOT_COMPARABLE: "with a snapshot version",
    NO_ADVISORY_SOURCE: "with no advisory source",
    LOCAL_SOURCE: "built from a local folder",
    NO_PURL: "with no package URL",
}

#: How many components without a purl a line names before it counts the rest.
_MAX_NAMED = 5


def not_assessed_reason_text(token: str) -> str:
    """The shared sentence for one not-assessed reason token."""
    return NOT_ASSESSED_REASONS.get(token, f"the database could not check it ({token})")


def package_key(component: Any) -> Optional[str]:
    """What the coverage record knows a BOM component by: its purl, failing
    that its bom-ref, failing that its name and version. None when it has
    none of them."""
    if not isinstance(component, dict):
        return None
    for field_name in ("purl", "bom-ref"):
        value = component.get(field_name)
        if isinstance(value, str) and value:
            return value
    name = component.get("name")
    if not isinstance(name, str) or not name:
        return None
    version = component.get("version")
    return f"{name}@{version}" if isinstance(version, str) and version else name


def without_purl_entries(coverage: Any) -> List[Dict[str, Any]]:
    """The readable ``componentsWithoutPurl`` entries of a manifest's
    ``database.coverage`` block."""
    entries = coverage.get("componentsWithoutPurl") if isinstance(coverage, dict) else None
    return [
        entry
        for entry in (entries if isinstance(entries, list) else [])
        if isinstance(entry, dict) and isinstance(entry.get("name"), str) and entry["name"]
    ]


def component_key_of(entry: Dict[str, Any]) -> str:
    """The :func:`package_key` of a ``componentsWithoutPurl`` entry."""
    return package_key({**entry, "bom-ref": entry.get("bomRef")}) or entry["name"]


def replaced_modules(entry: Dict[str, Any]) -> List[str]:
    """The module versions a ``componentsWithoutPurl`` entry stands for."""
    replaces = entry.get("replaces")
    return [r for r in (replaces if isinstance(replaces, list) else []) if isinstance(r, str)]


def without_purl_label(entry: Dict[str, Any]) -> str:
    """One ``componentsWithoutPurl`` entry as a line names it: the name with
    the version, and the module versions it was built in place of."""
    label = entry["name"]
    if entry.get("version"):
        label += f"@{entry['version']}"
    if replaces := replaced_modules(entry):
        label += f" (in place of {', '.join(replaces)})"
    return clean(label.replace("\n", " "))


def without_purl_lines(coverage: Any) -> List[str]:
    """One line per reason for the components a manifest lists without a
    purl, with their count, the reason and the first names."""
    grouped: Dict[str, List[str]] = {}
    for entry in without_purl_entries(coverage):
        grouped.setdefault(str(entry.get("reason")), []).append(without_purl_label(entry))
    return [
        f"{len(labels)} component(s) were not assessed: {_named(labels)}. "
        f"Reason: {not_assessed_reason_text(token)}."
        for token, labels in sorted(grouped.items())
    ]


def _named(labels: List[str]) -> str:
    """The first labels of a list, with the number of the rest."""
    more = len(labels) - _MAX_NAMED
    return ", ".join(labels[:_MAX_NAMED]) + (f" and {more} more" if more > 0 else "")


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
    #: Whether the database stage connected a complete database and found it
    #: usable. Only then is vdb asked, per component, whether it could check
    #: it; a record built without the stage asks nothing.
    complete_database: bool = False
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
    #: The packages the search left out because their purl has no version,
    #: by BOM purl. Held apart from ``not_assessed``: they are counted and
    #: listed as not checked, and they do not mark the database stage, so
    #: no requirement or exit code depends on them.
    versionless: Set[str] = field(default_factory=set)
    #: The packages the BOM gives no purl, by :func:`package_key`, as the
    #: manifest lists them. Like the versionless ones they do not mark the
    #: database stage.
    without_purl: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    #: The components a complete database says it cannot check, by BOM purl,
    #: with their reason token: a type it holds no rows for
    #: (:data:`DATA_MISSING`), a recipe its identity mapping does not know
    #: (:data:`IDENTITY_UNKNOWN`) or a version it cannot compare
    #: (:data:`VERSION_NOT_COMPARABLE`). An Android app's own components are
    #: here too (:data:`NO_ADVISORY_SOURCE`), whatever the database answers
    #: for their type. Separate from ``uncovered``, which
    #: is the shard-store condition, and from the flavor scope, which is the
    #: flavor's documented type list: this is the database's own per-component
    #: answer. Keyed by purl so a component cannot be recorded twice.
    not_assessed: Dict[str, str] = field(default_factory=dict)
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
    #: The canonical search form of each not-assessed purl, mapped to its
    #: reason token, so a finding's ref is looked up in one step.
    _not_assessed_canonical: Dict[str, str] = field(default_factory=dict, repr=False)

    def adopt_database_state(self, other: Optional["DatabaseCoverage"]) -> None:
        """Take the database stage's part of another record: the flavor, the
        shard store and the build date. A server prepares its database once
        and starts every request from that state."""
        if other is None:
            return
        self.flavor = other.flavor
        self.shards_connected = other.shards_connected
        self.complete_database = other.complete_database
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
        ptype = purl_type_of(purl)
        # A name answered from another type's rows leaves its own type
        # covered when only the other type's shard is missing.
        if self.shard_records and self.answering_shard(ptype) is not None:
            for locator_type in _locator_types(purl):
                if self.answering_shard(locator_type) is None:
                    ptype = locator_type
                    break
        self.note_uncovered(ptype, purl)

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

    def note_versionless_components(self, components: Iterable[Any]) -> None:
        """Record the packages whose purl has no version, which the search
        does not match. One the database could not check at any version keeps
        that reason alone."""
        gaps = self.component_gaps()
        for component in components or []:
            purl = component.get("purl") if isinstance(component, dict) else None
            if isinstance(purl, str) and purl.startswith("pkg:") and purl not in gaps:
                self.versionless.add(purl)

    def note_components_without_purl(self, components: Iterable[Any]) -> None:
        """Record the packages the BOM gives no purl. A component two BOMs
        list is one entry, with what either says it was built in place of."""
        from analysis_lib.search import component_properties, local_go_module

        for component in components or []:
            key = package_key(component)
            if key is None:
                continue
            entry = self.without_purl.setdefault(
                key,
                {
                    "name": str(component.get("name") or key),
                    "reason": LOCAL_SOURCE if local_go_module(component) else NO_PURL,
                },
            )
            for target, source in (("version", "version"), ("bomRef", "bom-ref")):
                if isinstance(component.get(source), str) and component[source]:
                    entry.setdefault(target, component[source])
            for folder in component_properties(component, "internal:go_replacement_path"):
                entry.setdefault("localPath", folder)
            replaces = {
                *entry.get("replaces", []),
                *component_properties(component, "internal:go_replaced_module"),
            }
            if replaces:
                entry["replaces"] = sorted(replaces)

    def note_not_assessed(self, purl: str, token: str) -> None:
        """Record one component the database said it cannot check, with the
        reason token it gave."""
        if not purl or not purl.startswith("pkg:"):
            return
        if purl in self.not_assessed:
            return
        from analysis_lib.search import canonicalize_search_purl

        self.not_assessed[purl] = token
        self._not_assessed_canonical.setdefault(canonicalize_search_purl(purl), token)

    def _lookup_probe(self) -> Optional[Any]:
        """vdb's ``lookup_coverage`` when this build of vdb has it.

        The feature is probed on the shape of what vdb offers, never on a
        version: an older vdb without the helper returns None and the
        scan falls back to the metadata's type list, if that exists."""
        try:
            from vdb.lib import search as vdb_search
        except ImportError:  # pragma: no cover - vdb is a hard dependency
            return None
        return getattr(vdb_search, "lookup_coverage", None)

    def _recipe_purl_types(self) -> Tuple[str, ...]:
        """The purl types vdb answers through its C/C++ recipe identity
        mapping. For these, versions matter: a snapshot version is not
        comparable while a release of the same recipe is, so each distinct
        purl is asked on its own."""
        try:
            from vdb.lib.cpp_identities import IDENTITY_PURL_TYPES

            return tuple(IDENTITY_PURL_TYPES)
        except ImportError:
            return ("conan", "vcpkg")

    def _note_lookup_gaps(self, ptype: str, purls: List[str]) -> Set[str]:
        """Ask a connected complete database, per component, whether it
        could check it, and record the components it cannot.

        The questions are batched: a recipe type (conan, vcpkg) is asked
        once per distinct purl, because its snapshot versions differ from
        its releases. Every other type is asked once for the names its own
        rows answer, once for each further type vdb answers some of its
        names from, and once for each kind of WordPress code (core, plugins
        and themes, whose ``pkg:generic/wordpress`` rows vdb reports on
        apart from the other generic rows). The answer (rows or none) is
        the same within such a group. An older vdb without the helper falls back
        to the type list in ``vdb.meta``, and one without that records nothing
        new, exactly as before. Returns the purls the probe answered (checked
        or not), so the caller can still apply the flavor's documented scope
        to the rest.
        """
        probe = self._lookup_probe()
        if probe is None:
            return self._note_lookup_gaps_from_metadata(ptype, purls)
        recipe = ptype in self._recipe_purl_types()
        if recipe:
            candidates: List[List[str]] = [[purl] for purl in dict.fromkeys(purls)]
        else:
            groups: Dict[Tuple[str, ...], List[str]] = {}
            for purl in dict.fromkeys(purls):
                groups.setdefault(_coverage_group(purl), []).append(purl)
            # One representative answers for each group.
            candidates = list(groups.values())
        answered: Set[str] = set()
        for group in candidates:
            try:
                answer = probe(group[0])
            except Exception as exc:  # noqa: BLE001 - a probe failure must not fail the scan
                LOG.debug(
                    "lookup_coverage failed for %s; the component stays with the "
                    "flavor's documented scope: %s: %s",
                    group[0],
                    type(exc).__name__,
                    exc,
                )
                continue
            if answer.get("status") == "invalid_purl":
                continue
            answered.update(group)
            token = _LOOKUP_STATUS_TOKENS.get(answer.get("status"))
            if token is None:
                continue
            for purl in group:
                self.note_not_assessed(purl, token)
        return answered

    def _note_lookup_gaps_from_metadata(self, ptype: str, purls: List[str]) -> Set[str]:
        """The fallback for a vdb without ``lookup_coverage``: the type list
        its ``vdb.meta`` records under ``purl_types.with_rows``. A type the
        list leaves out has no rows and no mapping, so every component of
        it is not assessed; a listed type is answered normally. Without the
        list in the metadata at all, nothing new is recorded."""
        from vdb.lib import db as vdb_db

        try:
            metadata = vdb_db.get_db_file_metadata() or {}
            with_rows = ((metadata.get("purl_types") or {}).get("with_rows")) or None
        except (OSError, ValueError):
            with_rows = None
        if not isinstance(with_rows, (list, tuple, set)):
            return set()
        if ptype in with_rows:
            return set(purls)
        for purl in purls:
            self.note_not_assessed(purl, DATA_MISSING)
        return set(purls)

    def record_components(self, pkg_list: List[Dict[str, Any]]) -> None:
        """Record what the database can say about every component a search
        is about to look up, versionless ones included.

        Against a shard store, each purl type is resolved to the one shard
        vdb answers it from: no shard is missing data, a lagging shard is
        old data. Against a complete database, vdb is asked per component
        whether it could check it once the database stage has connected one
        (``complete_database``). A type outside an application-only flavor's
        scope is recorded by that scope first, with its fix hint, and is not
        probed; whatever else the probe leaves out falls back to the
        flavor's scope as well.
        """
        from analysis_lib.search import canonicalize_search_purl

        self.note_no_advisory_source_components(pkg_list)
        for ptype, purls in components_by_type(pkg_list).items():
            if self.shards_connected or self.complete_database:
                for purl in filter(is_android_app_code, purls):
                    self.note_not_assessed(purl, NO_ADVISORY_SOURCE)
                purls = [purl for purl in purls if not is_android_app_code(purl)]
            for purl in purls:
                self._bom_purls.setdefault(canonicalize_search_purl(purl), purl)
            if not self.shards_connected:
                scoped = {purl for purl in purls if self.note_flavor_scope(ptype, purl)}
                rest = [purl for purl in purls if purl not in scoped]
                if rest and self.complete_database:
                    self._note_lookup_gaps(ptype, rest)
                continue
            record = self.answering_shard(ptype)
            for purl in purls:
                if record is None:
                    self.note_uncovered(ptype, purl)
                    continue
                if record.name in self.lagging_shards:
                    self.note_stale_component(record, ptype, purl)
                for locator_type in _locator_types(purl):
                    other = self.answering_shard(locator_type)
                    if other is None:
                        self.note_uncovered(locator_type, purl)
                    elif other.name in self.lagging_shards:
                        self.note_stale_component(other, locator_type, purl)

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

    def coverage_for_component(self, purl: str) -> Optional[Tuple[str, str]]:
        """The finding-coverage ``(reason token, reason text)`` for one
        component the database said it cannot check, or None.

        The component-level answer outranks the type-level one: a conan
        component whose recipe the identity mapping does not know is not
        checked even though other conan components (mapped recipes) were.
        The BOM purl is matched exactly first, then by its canonical search
        form, so a differently spelled ``affects`` ref still finds its
        record."""
        if not self.not_assessed:
            return None
        token = self.not_assessed.get(purl)
        if token is None and purl:
            from analysis_lib.search import canonicalize_search_purl

            token = self._not_assessed_canonical.get(canonicalize_search_purl(purl))
        if token is None:
            return None
        return token, not_assessed_reason_text(token)

    def component_gaps(self) -> Dict[str, str]:
        """Every component the database could not check, by BOM purl, with
        the reason token: the component-level answer when the database gave
        one, otherwise missing data for its purl type."""
        gaps = {
            purl: DATA_MISSING for components in self.uncovered.values() for purl in components
        }
        gaps.update(self.not_assessed)
        return gaps

    def component_reasons(self) -> Dict[str, str]:
        """Every component that was not assessed, by :func:`package_key`, with
        the reason token: the database's gaps, and the packages the search had
        no version or no package URL to look up by."""
        reasons = {purl: NO_VERSION for purl in self.versionless}
        reasons.update((key, entry["reason"]) for key, entry in self.without_purl.items())
        reasons.update(self.component_gaps())
        return reasons

    def unchecked_components(self, purls: Optional[Iterable[str]] = None) -> Set[str]:
        """The components the database could not check: those of a type it
        holds no data for and those a complete database said it cannot
        check, by BOM purl, and by :func:`package_key` for a package
        without one. ``purls`` limits the answer to the components of one
        package list."""
        unchecked = set(self.not_assessed) | self.versionless | set(self.without_purl)
        for components in self.uncovered.values():
            unchecked.update(components)
        if purls is not None:
            unchecked &= set(purls)
        return unchecked

    def _uncovered_with_components(self) -> List[Tuple[str, Set[str]]]:
        return [(t, c) for t, c in sorted(self.uncovered.items()) if c]

    def to_manifest(self) -> Dict[str, Any]:
        """The ``database.coverage`` block of the scan manifest.

        ``uncoveredTypes`` is the missing-data list and ``staleShards`` the
        old-data list; they are separate conditions and never merge.
        ``notAssessedComponents`` lists the components a complete database
        said it cannot check, one entry per component with its reason
        token. A type no component of the scan carried is left out.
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
        if self.not_assessed:
            document["notAssessedComponents"] = [
                {"purl": purl, "reason": token}
                for purl, token in sorted(self.not_assessed.items())
            ]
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
        if self.versionless:
            document["versionlessComponents"] = sorted(self.versionless)
        if self.without_purl:
            document["componentsWithoutPurl"] = [
                dict(entry) for _key, entry in sorted(self.without_purl.items())
            ]
        return document

    def missing_lines(self) -> List[str]:
        """One line per purl type with no local data, with its component
        count."""
        return [
            f"{missing_data_reason(ptype)}: {len(components)} component(s) were not assessed"
            for ptype, components in self._uncovered_with_components()
        ]

    def _not_assessed_by_reason(self) -> List[Tuple[str, List[str]]]:
        """The not-assessed components grouped by reason token, sorted."""
        grouped: Dict[str, List[str]] = {}
        for purl, token in self.not_assessed.items():
            grouped.setdefault(token, []).append(purl)
        return [(token, sorted(purls)) for token, purls in sorted(grouped.items())]

    def not_assessed_lines(self) -> List[str]:
        """One line per not-assessed reason with its component count, in
        the words every output shares."""
        return [
            f"{len(purls)} component(s) were not assessed: {not_assessed_reason_text(token)}"
            for token, purls in self._not_assessed_by_reason()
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
        if self.not_assessed or self.without_purl:
            count = len(self.not_assessed) + len(self.without_purl)
            groups = [
                f"{len(purls)} {_NOT_ASSESSED_LABELS.get(token, token)}"
                for token, purls in self._not_assessed_by_reason()
            ]
            named: Dict[str, List[str]] = {}
            for _key, entry in sorted(self.without_purl.items()):
                named.setdefault(entry["reason"], []).append(without_purl_label(entry))
            groups += [
                f"{len(labels)} {_NOT_ASSESSED_LABELS[token]}: {_named(labels)}"
                for token, labels in sorted(named.items())
            ]
            detail = "; ".join(groups) if named else ", ".join(groups)
            lines.append(
                f"Database lookup: {count} component(s) were not assessed because the "
                f"database could not check them ({detail}). Their components carry the "
                "reason in the manifest."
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
        if self.versionless:
            lines.append(
                f"Not matched: {len(self.versionless)} component(s) have no version to match; "
                "they are not assessed as clean."
            )
        return lines


def unchecked_component_count(coverage: Any) -> int:
    """The number of distinct components a manifest's ``database.coverage``
    block says the database could not check."""
    if not isinstance(coverage, dict):
        return 0
    purls: Set[str] = set()
    for entry in coverage.get("uncoveredTypes") or []:
        if isinstance(entry, dict):
            purls.update(c for c in entry.get("components") or [] if isinstance(c, str))
    for entry in coverage.get("notAssessedComponents") or []:
        if isinstance(entry, dict) and isinstance(entry.get("purl"), str):
            purls.add(entry["purl"])
    purls.update(c for c in coverage.get("versionlessComponents") or [] if isinstance(c, str))
    return len(purls) + len(without_purl_entries(coverage))


def _rounded(value: Any) -> Optional[float]:
    return round(float(value), 1) if isinstance(value, (int, float)) else None


def _locator_types(purl: str) -> Tuple[str, ...]:
    """The purl types, other than its own, vdb answers a component's name
    from, as vdb's own identity table says. Empty for almost every name."""
    types = {purl_type_of(locator) for locator in php_locators(purl)}
    return tuple(sorted(types - {purl_type_of(purl)}))


def _coverage_group(purl: str) -> Tuple[str, ...]:
    """What decides vdb's coverage answer for a purl besides its own type: the
    further types it is answered from, and the kinds of WordPress code among
    its locators, a purl that names such code itself included."""
    locators = {*php_locators(purl), version_less(purl).lower()}
    kinds = {loc.rpartition("/")[0] for loc in locators if is_wordpress_feed_locator(loc)}
    return (*_locator_types(purl), *sorted(kinds))


def is_android_app_code(purl: str) -> bool:
    """Whether a purl names a part of an Android app: ``pkg:android/<name>``
    with no namespace, as blint writes the app, its DEX code and its native
    libraries. The advisory feed names platform components instead, such as
    ``platform/frameworks/base`` and ``:linux_kernel:``."""
    if purl_type_of(purl) != "android":
        return False
    name = version_less(purl).split("/", 1)[-1]
    return "/" not in name and not name.startswith((":", "%3A", "%3a"))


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
    "component_key_of",
    "OS_TYPES",
    "DATA_MISSING",
    "DATA_STALE",
    "IDENTITY_UNKNOWN",
    "VERSION_NOT_COMPARABLE",
    "NO_ADVISORY_SOURCE",
    "NO_VERSION",
    "LOCAL_SOURCE",
    "NO_PURL",
    "NOT_ASSESSED_REASONS",
    "DatabaseCoverage",
    "MATCHING_CAPABILITY",
    "components_by_type",
    "metadata_reason",
    "missing_data_reason",
    "not_assessed_reason_text",
    "package_key",
    "replaced_modules",
    "stale_shard_reason",
    "unchecked_component_count",
    "without_purl_entries",
    "without_purl_label",
    "without_purl_lines",
]
