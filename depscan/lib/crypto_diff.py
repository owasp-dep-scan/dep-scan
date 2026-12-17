"""The crypto section of a diff: what moved between two scans, matched on
the asset identity and the place, never on a bom-ref.

A bom-ref changes between cdxgen runs; the identity (the OID and the
parameter set, a certificate's fingerprint, a protocol's kind) and the
file a use sits in do not. Two saved scans' migration views are compared
sighting by sighting, one use at a time: uses that appear and disappear,
and uses whose facts moved, each movement named (a hybrid group added or
removed, a classical key exchange removed or added, a key or certificate
re-issued, a class changed). The section counts what moved and states
what it could not compare, never a clean zero for a side it could not
read. The same section answers ``depscan crypto --since`` and the gate
recipe in the documentation.
"""

from typing import Any, Dict, List, Optional, Tuple

#: Group-name parts that mark a post-quantum or hybrid group, as cdxgen
#: spells them in ``cdx:crypto:tls:configuredGroups``.
_PQ_GROUP_PARTS = ("mlkem", "sntrup", "kyber", "bike", "frodo", "hqc")

_MOVEMENT_FACTS = (
    "configuredGroups",
    "configuredHybridPq",
    "effectiveKex",
    "pqcClass",
    "cnsaStatus",
    "deadline",
)


def _fact_of(row: Dict[str, Any], fact: str) -> Optional[str]:
    if fact == "configuredHybridPq":
        return row.get("configuredHybridPq")
    if fact == "configuredGroups":
        return row.get("configuredGroups")
    if fact == "effectiveKex":
        readiness = row.get("readiness") or {}
        kex = readiness.get("effectiveKex") or {}
        if isinstance(kex, dict):
            return kex.get("value")
        return None
    return row.get(fact)


def _sightings(view_document: Dict[str, Any]) -> Dict[Tuple[str, str, Any], Dict[str, Any]]:
    """One entry per use: the asset identity, the file and the line it
    sits at, with the facts a diff states. A row with several locations
    yields one sighting per place, so a use counts once per place."""
    out: Dict[Tuple[str, str, Any], Dict[str, Any]] = {}
    for row in view_document.get("assets") or []:
        if not isinstance(row, dict):
            continue
        identity = str(row.get("identity") or "")
        if not identity:
            continue
        locations = [loc for loc in row.get("locations") or [] if isinstance(loc, dict)]
        places = [(loc.get("file"), loc.get("line")) for loc in locations if loc.get("file")]
        if not places:
            places = [(None, None)]
        for file, line in places:
            key = (identity, str(file or ""), line)
            sighting = {
                "identity": identity,
                "name": row.get("name"),
                "kind": row.get("kind"),
                "function": row.get("function"),
                "project": row.get("project"),
                "actions": list(row.get("actions") or []),
                "deadline": row.get("deadline"),
            }
            for fact in _MOVEMENT_FACTS:
                sighting[fact] = _fact_of(row, fact)
            out.setdefault(key, sighting)
    return out


_DEPENDENCY_FACTS = ("tlsDefault", "sshDefault", "pqReadyFrom", "libraryHasPqApi")


def _dependency_key(component: str) -> str:
    """A component as the diff keys it: the purl or name without the
    version, so a library that moved versions pairs as one row whose
    facts changed rather than as an added and a removed row."""
    text = component
    at = text.rfind("@")
    if at > text.rfind("/") and at > 0:
        return text[:at]
    return text


def _dependency_sightings(view_document: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """The readiness rows of one view, keyed by the component they name
    without its version."""
    out: Dict[str, Dict[str, Any]] = {}
    for row in view_document.get("dependencies") or []:
        if not isinstance(row, dict):
            continue
        key = _dependency_key(str(row.get("component") or row.get("name") or ""))
        if not key:
            continue
        sighting = {
            "component": key,
            "name": row.get("name"),
            "actions": list(row.get("actions") or []),
        }
        for fact in _DEPENDENCY_FACTS:
            sighting[fact] = row.get(fact)
        out[key] = sighting
    return out


def _dependency_row(sighting: Dict[str, Any], added: bool) -> Dict[str, Any]:
    return {
        "identity": sighting["component"],
        "name": sighting.get("name"),
        "kind": "library",
        "function": None,
        "pqcClass": None,
        "cnsaStatus": None,
        "actions": sighting.get("actions") or [],
        "deadline": None,
        "file": None,
        "line": None,
        "dependency": True,
    }


def _dependency_movements(before: Dict[str, Any], after: Dict[str, Any]) -> List[str]:
    """The movements a readiness row's facts carry: a default that turned
    hybrid or classical, a library that reached or left its first
    post-quantum version."""
    movements: List[str] = []
    pairs = (
        ("tlsDefault", "hybrid-group-added", "hybrid-group-removed"),
        ("sshDefault", "hybrid-group-added", "hybrid-group-removed"),
    )
    for fact, on, off in pairs:
        old, new = str(before.get(fact) or ""), str(after.get(fact) or "")
        if old == "classical" and new and new != "classical":
            movements.append(on)
        elif old and old != "classical" and new == "classical":
            movements.append(off)
    old_ready = before.get("libraryHasPqApi")
    new_ready = after.get("libraryHasPqApi")
    if old_ready == "false" and new_ready == "true":
        movements.append("library-ready")
    elif old_ready == "true" and new_ready == "false":
        movements.append("library-regressed")
    return movements


def _is_pq_configured(value: Any) -> bool:
    text = str(value or "")
    return any(part in text.lower() for part in _PQ_GROUP_PARTS)


def _movements(before: Dict[str, Any], after: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The named movements between two sightings of one use."""
    changes: List[Dict[str, Any]] = []
    for fact in _MOVEMENT_FACTS:
        old = before.get(fact)
        new = after.get(fact)
        if old != new:
            changes.append({"fact": fact, "before": old, "after": new})
    movements: List[str] = []
    old_groups, new_groups = (
        str(before.get("configuredGroups") or ""),
        str(after.get("configuredGroups") or ""),
    )
    old_hybrid, new_hybrid = (
        str(before.get("configuredHybridPq") or ""),
        str(after.get("configuredHybridPq") or ""),
    )
    if (old_groups or old_hybrid) and (new_groups or new_hybrid):
        gained = _is_pq_configured(new_groups) and not _is_pq_configured(old_groups)
        lost = _is_pq_configured(old_groups) and not _is_pq_configured(new_groups)
        hybrid_on = old_hybrid == "false" and new_hybrid == "true"
        hybrid_off = old_hybrid == "true" and new_hybrid == "false"
        if gained or hybrid_on:
            movements.append("hybrid-group-added")
        if lost or hybrid_off:
            movements.append("hybrid-group-removed")
    kex_before = before.get("effectiveKex")
    kex_after = after.get("effectiveKex")
    if kex_before == "classical" and kex_after and kex_after != "classical":
        movements.append("classical-kex-removed")
    elif kex_before and kex_before != "classical" and kex_after == "classical":
        movements.append("classical-kex-added")
    for change in changes:
        if change["fact"] == "pqcClass" and change["before"] and change["after"]:
            movements.append("class-changed")
    return movements


def compare_views(
    old_view: Dict[str, Any],
    new_view: Dict[str, Any],
    *,
    limit: Optional[int] = None,
) -> Dict[str, Any]:
    """The crypto section of a diff document: uses added and removed by
    identity and place, uses whose facts moved, the movements named and
    counted, and per-function counts for the added and removed uses.
    ``limit`` caps how many uses each list carries; the count beside each
    list is always the full one."""
    before = _sightings(old_view)
    after = _sightings(new_view)
    added_keys = [key for key in after if key not in before]
    removed_keys = [key for key in before if key not in after]
    matched = [key for key in after if key in before]
    reissued: List[Dict[str, Any]] = []
    # A certificate or key re-issued at the same place: the identity
    # changed and the file did not, so the old and the new sighting pair
    # by place among the certificate and key uses alone.
    cert_before = [key for key in removed_keys if (before[key].get("kind") or "") == "certificate"]
    cert_after = [key for key in added_keys if (after[key].get("kind") or "") == "certificate"]
    paired_new: set = set()
    paired_old: set = set()
    for new_key in cert_after:
        for old_key in cert_before:
            if old_key in paired_old:
                continue
            if new_key[1] and new_key[1] == old_key[1]:
                reissued.append(
                    {
                        "file": new_key[1],
                        "line": new_key[2],
                        "before": _use_row(before[old_key]),
                        "after": _use_row(after[new_key]),
                        "movement": "re-issued",
                    }
                )
                paired_old.add(old_key)
                paired_new.add(new_key)
                break
    added_keys = [key for key in added_keys if key not in paired_new]
    removed_keys = [key for key in removed_keys if key not in paired_old]
    added = [_use_row(after[key], key) for key in added_keys]
    removed = [_use_row(before[key], key) for key in removed_keys]
    changed: List[Dict[str, Any]] = [_changed_row(before[key], after[key], key) for key in matched]
    # The readiness rows: a runtime or library whose TLS or SSH default
    # moved, or whose first post-quantum version state changed. They are
    # keyed by the component, and their movements carry the same names the
    # uses carry, so a Go module whose default turned hybrid is stated the
    # way a configured group is.
    before_deps = _dependency_sightings(old_view)
    after_deps = _dependency_sightings(new_view)
    added_deps = [
        _dependency_row(after_deps[key], added=True)
        for key in after_deps
        if key not in before_deps
    ]
    removed_deps = [
        _dependency_row(before_deps[key], added=False)
        for key in before_deps
        if key not in after_deps
    ]
    changed_deps = []
    for key in after_deps:
        if key not in before_deps:
            continue
        movements = _dependency_movements(before_deps[key], after_deps[key])
        if not movements:
            continue
        row = _dependency_row(after_deps[key], added=False)
        row["changes"] = [
            {
                "fact": fact,
                "before": before_deps[key].get(fact),
                "after": after_deps[key].get(fact),
            }
            for fact in _DEPENDENCY_FACTS
            if before_deps[key].get(fact) != after_deps[key].get(fact)
        ]
        row["movements"] = movements
        changed_deps.append(row)
    added = added + added_deps
    removed = removed + removed_deps
    changed = changed + changed_deps
    movement_counts: Dict[str, int] = {}
    for row in changed:
        for movement in row["movements"]:
            movement_counts[movement] = movement_counts.get(movement, 0) + 1
    for row in added:
        if row.get("dependency"):
            continue
        klass = str(row.get("pqcClass") or "")
        if klass.startswith("quantum-vulnerable"):
            movement_counts["quantum-vulnerable-added"] = (
                movement_counts.get("quantum-vulnerable-added", 0) + 1
            )
    for row in removed:
        if row.get("dependency"):
            continue
        klass = str(row.get("pqcClass") or "")
        if klass.startswith("quantum-vulnerable"):
            movement_counts["quantum-vulnerable-removed"] = (
                movement_counts.get("quantum-vulnerable-removed", 0) + 1
            )
    movement_counts["re-issued"] = len(reissued)
    by_function: Dict[str, Dict[str, int]] = {"added": {}, "removed": {}}
    for row in added:
        if row.get("dependency"):
            continue
        function = str(row.get("function") or "unknown")
        by_function["added"][function] = by_function["added"].get(function, 0) + 1
    for row in removed:
        if row.get("dependency"):
            continue
        function = str(row.get("function") or "unknown")
        by_function["removed"][function] = by_function["removed"].get(function, 0) + 1

    def listing(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
        shown = rows if limit is None else rows[:limit]
        return {"count": len(rows), "returned": len(shown), "uses": shown}

    return {
        "matched": len(matched),
        "added": listing(added),
        "removed": listing(removed),
        "changed": listing(changed),
        "reIssued": listing(reissued),
        "movements": movement_counts,
        "byFunction": by_function,
    }


def _use_row(
    sighting: Dict[str, Any], key: Optional[Tuple[str, str, Any]] = None
) -> Dict[str, Any]:
    row: Dict[str, Any] = {
        "identity": sighting["identity"],
        "name": sighting.get("name"),
        "kind": sighting.get("kind"),
        "function": sighting.get("function"),
        "pqcClass": sighting.get("pqcClass"),
        "cnsaStatus": sighting.get("cnsaStatus"),
        "actions": sighting.get("actions") or [],
        "deadline": sighting.get("deadline"),
    }
    file = key[1] if key else None
    line = key[2] if key else None
    row["file"] = file
    row["line"] = line
    return row


def _changed_row(
    before: Dict[str, Any], after: Dict[str, Any], key: Tuple[str, str, Any]
) -> Dict[str, Any]:
    row = _use_row(after, key)
    changes = [
        {"fact": fact, "before": before.get(fact), "after": after.get(fact)}
        for fact in _MOVEMENT_FACTS
        if before.get(fact) != after.get(fact)
    ]
    row["changes"] = changes
    row["movements"] = _movements(before, after)
    return row


def section_for(
    old_view: Optional[Dict[str, Any]],
    new_view: Optional[Dict[str, Any]],
    not_assessed: List[Dict[str, str]],
    *,
    limit: Optional[int] = None,
) -> Dict[str, Any]:
    """The ``crypto`` object a diff document carries. ``old_view`` and
    ``new_view`` are the two sides' migration views, None when the side
    has no crypto inventory to compare; ``not_assessed`` carries the
    caller's reasons for each such side, so a scan whose crypto analysis
    never ran is stated, never read as an empty inventory."""
    assessed = {"old": old_view is not None, "new": new_view is not None}
    if old_view is None or new_view is None:
        return {
            "assessed": assessed,
            "notAssessed": not_assessed,
            "matched": None,
            "added": {"count": 0, "returned": 0, "uses": []},
            "removed": {"count": 0, "returned": 0, "uses": []},
            "changed": {"count": 0, "returned": 0, "uses": []},
            "reIssued": {"count": 0, "returned": 0, "uses": []},
            "movements": {},
            "byFunction": {"added": {}, "removed": {}},
        }
    section = compare_views(old_view, new_view, limit=limit)
    section["assessed"] = assessed
    section["notAssessed"] = not_assessed
    return section


def has_content(section: Dict[str, Any]) -> bool:
    """Whether a crypto section states a movement at all."""
    movements = section.get("movements") or {}
    return any(movements.values()) or bool(section.get("notAssessed"))
