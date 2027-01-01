"""The crypto section of a diff: what moved between two scans, matched on
the asset identity and the place, never on a bom-ref.

A bom-ref changes between cdxgen runs; the identity (the OID and the
parameter set, a certificate's fingerprint, a protocol's kind), the
project and the place a use sits at do not. The place is the file and the
symbol the use calls, never the line: an edit above a use moves its line
and leaves it the same use. Two saved scans' migration views are compared
sighting by sighting, one use at a time: uses that appear and disappear,
and uses whose facts moved, each movement named (a hybrid group added or
removed, a classical key exchange removed or added, a key or certificate
re-issued, a class changed). The section counts what moved and states
what it could not compare, never a clean zero for a side it could not
read. The same section answers ``depscan crypto --since`` and the gate
recipe in the documentation.
"""

from typing import Any, Dict, List, Optional, Tuple

from depscan.lib import crypto_inventory

#: Group-name parts that mark a post-quantum or hybrid group, as cdxgen
#: spells them in ``cdx:crypto:tls:configuredGroups``.
_PQ_GROUP_PARTS = ("mlkem", "sntrup", "kyber", "bike", "frodo", "hqc")

#: The movement a quantum-vulnerable key or certificate takes when it
#: replaces a post-quantum one at the same place, or a use whose class
#: turned from post-quantum to quantum-vulnerable.
REGRESSION_MOVEMENT = "post-quantum-regressed"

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


def _line_order(sighting: Dict[str, Any]) -> int:
    line = sighting.get("line")
    return line if isinstance(line, int) else -1


def _sightings(view_document: Dict[str, Any]) -> List[Dict[str, Any]]:
    """One entry per use, in the order the view lists them: the asset
    identity, the project, the file, the symbol the use calls and the line
    it sits at, with the facts a diff states. A row with several locations
    yields one sighting per place, so a use counts once per place."""
    out: List[Dict[str, Any]] = []
    seen: set = set()
    for row in view_document.get("assets") or []:
        if not isinstance(row, dict):
            continue
        identity = str(row.get("identity") or "")
        if not identity:
            continue
        locations = [loc for loc in row.get("locations") or [] if isinstance(loc, dict)]
        places = [
            (loc.get("file"), loc.get("line"), loc.get("symbol"))
            for loc in locations
            if loc.get("file")
        ]
        if not places:
            places = [(None, None, None)]
        for file, line, symbol in places:
            project = str(row.get("project") or "")
            dedupe = (identity, project, str(file or ""), str(symbol or ""), line)
            if dedupe in seen:
                continue
            seen.add(dedupe)
            sighting = {
                "identity": identity,
                "name": row.get("name"),
                "kind": row.get("kind"),
                "function": row.get("function"),
                "project": project,
                "file": str(file or ""),
                "symbol": str(symbol or ""),
                "line": line,
                "index": len(out),
                "actions": list(row.get("actions") or []),
                "deadline": row.get("deadline"),
                "groupsIgnored": row.get("configuredGroupsIgnored") == "true",
            }
            for fact in _MOVEMENT_FACTS:
                sighting[fact] = _fact_of(row, fact)
            out.append(sighting)
    return out


def _pair_by(
    before: List[Dict[str, Any]],
    after: List[Dict[str, Any]],
    key: Any,
) -> Tuple[
    List[Tuple[Dict[str, Any], Dict[str, Any]]], List[Dict[str, Any]], List[Dict[str, Any]]
]:
    """Pair the sightings of the two sides that share ``key``, one for one
    and in line order within a key; what finds no partner stays over."""
    groups_before: Dict[Any, List[Dict[str, Any]]] = {}
    groups_after: Dict[Any, List[Dict[str, Any]]] = {}
    for sighting in before:
        groups_before.setdefault(key(sighting), []).append(sighting)
    for sighting in after:
        groups_after.setdefault(key(sighting), []).append(sighting)
    pairs: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
    paired_before: set = set()
    paired_after: set = set()
    for group_key, olds in groups_before.items():
        news = groups_after.get(group_key)
        if not news:
            continue
        olds = sorted(olds, key=_line_order)
        news = sorted(news, key=_line_order)
        for old, new in zip(olds, news):
            pairs.append((old, new))
            paired_before.add(old["index"])
            paired_after.add(new["index"])
    return (
        pairs,
        [item for item in before if item["index"] not in paired_before],
        [item for item in after if item["index"] not in paired_after],
    )


def _match(
    before: List[Dict[str, Any]], after: List[Dict[str, Any]]
) -> Tuple[
    List[Tuple[Dict[str, Any], Dict[str, Any]]], List[Dict[str, Any]], List[Dict[str, Any]]
]:
    """Match the uses of two scans: the same identity, project, file and
    symbol, and within them the same line first, then line order. A use
    whose symbol changed pairs next, by identity, project and file. What
    is left is a use added or a use removed."""
    pairs: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
    keys = (
        lambda s: (s["identity"], s["project"], s["file"], s["symbol"], s["line"]),
        lambda s: (s["identity"], s["project"], s["file"], s["symbol"]),
        lambda s: (s["identity"], s["project"], s["file"]),
    )
    for key in keys:
        found, before, after = _pair_by(before, after, key)
        pairs.extend(found)
    return pairs, before, after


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


def _dependency_version(component: str) -> str:
    at = component.rfind("@")
    if at > component.rfind("/") and at > 0:
        return component[at + 1 :]
    return ""


def _dependency_sightings(
    view_document: Dict[str, Any],
) -> Dict[Tuple[str, str], List[Dict[str, Any]]]:
    """The readiness rows of one view, keyed by the project and the
    component they name without its version, so two projects that use the
    same library are two keys. A project that holds two versions of one
    library keeps both rows, in version order, and the two sides pair
    them in that order."""
    out: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for row in view_document.get("dependencies") or []:
        if not isinstance(row, dict):
            continue
        component = str(row.get("component") or row.get("name") or "")
        key = _dependency_key(component)
        if not key:
            continue
        sighting = {
            "component": key,
            "version": _dependency_version(component),
            "name": row.get("name"),
            "project": str(row.get("project") or ""),
            "actions": list(row.get("actions") or []),
        }
        for fact in _DEPENDENCY_FACTS:
            sighting[fact] = row.get(fact)
        out.setdefault((sighting["project"], key), []).append(sighting)
    for rows in out.values():
        rows.sort(key=lambda item: item["version"])
    return out


def _dependency_row(sighting: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "identity": sighting["component"],
        "name": sighting.get("name"),
        "kind": "library",
        "function": None,
        "project": sighting.get("project") or "",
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


def _has_hybrid(sighting: Dict[str, Any]) -> bool:
    """Whether a use's configuration names a post-quantum or hybrid group:
    a group list that carries one, or cdxgen's own hybrid flag. A use
    with no group facts at all has none, and so has a list that OpenSSL
    ignores because its version does not know every group."""
    if sighting.get("groupsIgnored"):
        return False
    return _is_pq_configured(sighting.get("configuredGroups")) or (
        str(sighting.get("configuredHybridPq") or "") == "true"
    )


def _movements(before: Dict[str, Any], after: Dict[str, Any]) -> List[str]:
    """The named movements between two sightings of one use."""
    changes: List[Dict[str, Any]] = []
    for fact in _MOVEMENT_FACTS:
        old = before.get(fact)
        new = after.get(fact)
        if old != new:
            changes.append({"fact": fact, "before": old, "after": new})
    movements: List[str] = []
    old_hybrid = _has_hybrid(before)
    new_hybrid = _has_hybrid(after)
    if new_hybrid and not old_hybrid:
        movements.append("hybrid-group-added")
    if old_hybrid and not new_hybrid:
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
            if _regressed(change["before"], change["after"]):
                movements.append(REGRESSION_MOVEMENT)
    return movements


#: The kinds of key and certificate a re-issue pairs: a new key or
#: certificate that takes the place of one removed from the same file.
_REISSUE_KINDS = ("certificate", "public-key", "private-key", "secret-key", "key")


def _is_vulnerable(klass: Any) -> bool:
    return str(klass or "").startswith("quantum-vulnerable")


#: Name parts (upper case, without hyphens) of the post-quantum signature
#: and key-establishment schemes, for the uses whose class the producer
#: leaves empty: cdxgen states no class for a post-quantum algorithm, key
#: or certificate.
_PQ_NAME_PARTS = ("MLDSA", "MLKEM", "SLHDSA", "FNDSA", "FALCON", "XMSS")


def _is_post_quantum(sighting: Dict[str, Any]) -> bool:
    """Whether a use is a post-quantum one: its class is a stated one
    that needs no migration, or, when the class is empty, its name or
    identity names a post-quantum scheme."""
    from depscan.lib import crypto_view

    klass = str(sighting.get("pqcClass") or "")
    if klass:
        return klass not in crypto_view.IR_8547_MIGRATION_CLASSES
    text = f"{sighting.get('name') or ''} {sighting.get('identity') or ''}"
    text = text.upper().replace("-", "").replace("_", "")
    return any(part in text for part in _PQ_NAME_PARTS)


def _regressed(before: Any, after: Any) -> bool:
    """Whether a stated class went from one that needs no migration to a
    quantum-vulnerable one."""
    from depscan.lib import crypto_view

    old = str(before or "")
    return bool(old and old not in crypto_view.IR_8547_MIGRATION_CLASSES and _is_vulnerable(after))


def _reissued(
    removed: List[Dict[str, Any]], added: List[Dict[str, Any]]
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Pair the keys and certificates one scan lost with the ones the other
    gained in the same project, file and kind, in the order the file holds
    them, so a bundle with two replaced certificates pairs them in order.
    A pair whose old key was post-quantum and whose new one is
    quantum-vulnerable is a regression, not a re-issue: both stay in the
    removed and added lists and the added one names the movement.
    Returns the re-issued rows and the removed and added sightings that
    found no partner."""
    pairs, left_removed, left_added = _pair_by(
        [s for s in removed if s.get("kind") in _REISSUE_KINDS and s["file"]],
        [s for s in added if s.get("kind") in _REISSUE_KINDS and s["file"]],
        lambda s: (s["project"], s["file"], s["kind"]),
    )
    regressed_files = {
        (new["project"], new["file"])
        for old, new in pairs
        if _is_post_quantum(old) and _is_vulnerable(new.get("pqcClass"))
    }
    kept = []
    for old, new in pairs:
        # A certificate states no class of its own; it regressed with the key it carries.
        if (new["project"], new["file"]) in regressed_files:
            new["regressedFrom"] = old.get("pqcClass") or old.get("name") or "post-quantum"
        else:
            kept.append((old, new))
    pairs = kept
    paired_old = {old["index"] for old, _ in pairs}
    paired_new = {new["index"] for _, new in pairs}
    reissued = [
        {
            "file": new["file"],
            "line": new["line"],
            "project": new["project"],
            "before": _use_row(old),
            "after": _use_row(new),
            "movement": "re-issued",
        }
        for old, new in pairs
    ]
    return (
        reissued,
        [s for s in removed if s["index"] not in paired_old],
        [s for s in added if s["index"] not in paired_new],
    )


def compare_views(old_view: Dict[str, Any], new_view: Dict[str, Any]) -> Dict[str, Any]:
    """The crypto section of a diff document: uses added and removed by
    identity and place, uses whose facts moved, the movements named and
    counted, and per-function counts for the added and removed uses. The
    lists are complete; a caller that caps them states the full count
    beside each."""
    before = _sightings(old_view)
    after = _sightings(new_view)
    matched, removed_left, added_left = _match(before, after)
    reissued, removed_left, added_left = _reissued(removed_left, added_left)
    added = [_use_row(item) for item in added_left]
    removed = [_use_row(item) for item in removed_left]
    # A use that appears or disappears carries the hybrid group it
    # configured: a protocol row deleted with its group list is a hybrid
    # group removed, however the line moved or the row went.
    for item, row in zip(added_left, added):
        if _has_hybrid(item):
            row["movements"] = ["hybrid-group-added"]
        if item.get("regressedFrom"):
            row["movements"] = list(row.get("movements") or []) + [REGRESSION_MOVEMENT]
    for item, row in zip(removed_left, removed):
        if _has_hybrid(item):
            row["movements"] = ["hybrid-group-removed"]
    changed: List[Dict[str, Any]] = []
    for old, new in matched:
        row = _changed_row(old, new)
        if row["changes"]:
            changed.append(row)
    # The readiness rows: a runtime or library whose TLS or SSH default
    # moved, or whose first post-quantum version state changed. They are
    # keyed by the project and the component, and their movements carry
    # the same names the uses carry, so a Go module whose default turned
    # hybrid is stated the way a configured group is.
    before_deps = _dependency_sightings(old_view)
    after_deps = _dependency_sightings(new_view)
    added_deps: List[Dict[str, Any]] = []
    removed_deps: List[Dict[str, Any]] = []
    changed_deps: List[Dict[str, Any]] = []
    for key in list(after_deps) + [key for key in before_deps if key not in after_deps]:
        olds = before_deps.get(key) or []
        news = after_deps.get(key) or []
        for old_row, new_row in zip(olds, news):
            movements = _dependency_movements(old_row, new_row)
            if not movements:
                continue
            row = _dependency_row(new_row)
            row["changes"] = [
                {"fact": fact, "before": old_row.get(fact), "after": new_row.get(fact)}
                for fact in _DEPENDENCY_FACTS
                if old_row.get(fact) != new_row.get(fact)
            ]
            row["movements"] = movements
            changed_deps.append(row)
        added_deps.extend(_dependency_row(item) for item in news[len(olds) :])
        removed_deps.extend(_dependency_row(item) for item in olds[len(news) :])
    added = added + added_deps
    removed = removed + removed_deps
    changed = changed + changed_deps
    movement_counts: Dict[str, int] = {}

    def count(name: str) -> None:
        movement_counts[name] = movement_counts.get(name, 0) + 1

    for row in changed:
        for movement in row["movements"]:
            count(movement)
    for row in added:
        if row.get("dependency"):
            continue
        for movement in row.get("movements") or []:
            count(movement)
        if str(row.get("pqcClass") or "").startswith("quantum-vulnerable"):
            count("quantum-vulnerable-added")
    for row in removed:
        if row.get("dependency"):
            continue
        for movement in row.get("movements") or []:
            count(movement)
        if str(row.get("pqcClass") or "").startswith("quantum-vulnerable"):
            count("quantum-vulnerable-removed")
    movement_counts["re-issued"] = len(reissued)
    by_function: Dict[str, Dict[str, int]] = {"added": {}, "removed": {}}
    for side, rows in (("added", added), ("removed", removed)):
        for row in rows:
            if row.get("dependency"):
                continue
            function = str(row.get("function") or "unknown")
            by_function[side][function] = by_function[side].get(function, 0) + 1

    def listing(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
        return {"count": len(rows), "returned": len(rows), "uses": rows}

    return {
        "matched": len(matched),
        "added": listing(added),
        "removed": listing(removed),
        "changed": listing(changed),
        "reIssued": listing(reissued),
        "movements": movement_counts,
        "byFunction": by_function,
    }


def _use_row(sighting: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "identity": sighting["identity"],
        "name": sighting.get("name"),
        "kind": sighting.get("kind"),
        "function": sighting.get("function"),
        "project": sighting.get("project") or "",
        "pqcClass": sighting.get("pqcClass"),
        "cnsaStatus": sighting.get("cnsaStatus"),
        "actions": sighting.get("actions") or [],
        "deadline": sighting.get("deadline"),
        "file": sighting.get("file") or None,
        "line": sighting.get("line"),
    }


def _changed_row(before: Dict[str, Any], after: Dict[str, Any]) -> Dict[str, Any]:
    row = _use_row(after)
    row["changes"] = [
        {"fact": fact, "before": before.get(fact), "after": after.get(fact)}
        for fact in _MOVEMENT_FACTS
        if before.get(fact) != after.get(fact)
    ]
    row["movements"] = _movements(before, after)
    return row


def side_view(
    view_document: Optional[Dict[str, Any]], side: str
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, str]]]:
    """The view a comparison reads for one side, and the not-assessed row
    to state when there is none. A scan whose crypto analysis never ran
    holds no inventory and is stated. A scan whose analysis assessed a
    language and recorded no cryptographic assets holds an empty inventory,
    which compares as zero uses so everything the other side held shows as
    added or removed. A scan whose records say assets were found but whose
    BOM documents no longer hold them is stated too: reading it as empty
    would report every use of the other side as new."""
    if view_document is None:
        return None, {"side": side, "reason": f"the {side} scan has no crypto view"}
    if view_document.get("assets") or view_document.get("dependencies"):
        return view_document, None
    coverage = view_document.get("coverage") or {}
    assessed = any(
        isinstance(block, dict) and block.get("status") == "assessed"
        for block in coverage.values()
    )
    if assessed and not crypto_inventory.counted_languages(coverage):
        return view_document, None
    statement = view_document.get("emptyState") or (
        "the scan's records and BOM documents hold no cryptographic assets, and no "
        "language is recorded as assessed"
    )
    return None, {
        "side": side,
        "reason": f"the {side} scan holds no crypto inventory ({statement})",
    }


def _has_evidence_store(view_document: Dict[str, Any]) -> bool:
    """Whether a view was built with the scan's evidence store; the view
    states a missing store as a not-assessed row about the crypto evidence."""
    return not any(
        isinstance(row, dict) and row.get("fact") == "crypto evidence"
        for row in view_document.get("notAssessed") or []
    )


def _reader_gap(
    old_view: Dict[str, Any],
    new_view: Dict[str, Any],
    labels: Tuple[str, str] = ("old", "new"),
) -> Optional[str]:
    """The statement to make when one side's inventory was read with the
    evidence store and the other's from the BOM documents alone: the two
    readers build different rows for the same tree, so the comparison may
    show uses that did not move as added or removed."""
    old_store = _has_evidence_store(old_view)
    new_store = _has_evidence_store(new_view)
    if old_store == new_store:
        return None
    if not (old_view.get("assets") and new_view.get("assets")):
        # An inventory with no use in it has nothing the readers could read differently.
        return None
    holder, other = labels if old_store else (labels[1], labels[0])
    return (
        f"the {holder} scan holds an evidence store and the {other} scan does not, so the "
        "two inventories were read in different ways and uses that did not move may show "
        "as added or removed"
    )


def section_for(
    old_view: Optional[Dict[str, Any]],
    new_view: Optional[Dict[str, Any]],
    not_assessed: List[Dict[str, str]],
    labels: Tuple[str, str] = ("old", "new"),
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
    section = compare_views(old_view, new_view)
    section["assessed"] = assessed
    section["notAssessed"] = list(not_assessed)
    gap = _reader_gap(old_view, new_view, labels)
    if gap:
        section["notAssessed"].append({"side": "both", "reason": gap})
    return section


def compare_sides(
    old_side: Tuple[Optional[Dict[str, Any]], Optional[Dict[str, str]]],
    new_side: Tuple[Optional[Dict[str, Any]], Optional[Dict[str, str]]],
    labels: Tuple[str, str] = ("old", "new"),
) -> Dict[str, Any]:
    """The crypto section for two sides, each the ``(view, reason)`` pair
    ``side_view`` returns (or a caller's own not-assessed row for a side
    it could not read). ``depscan diff`` and ``depscan crypto --since``
    both decide through this function whether each side was assessed and
    whether the two inventories were read alike, so they agree on every
    pair."""
    old_view, old_reason = old_side
    new_view, new_reason = new_side
    reasons = [row for row in (old_reason, new_reason) if row]
    return section_for(old_view, new_view, reasons, labels)
