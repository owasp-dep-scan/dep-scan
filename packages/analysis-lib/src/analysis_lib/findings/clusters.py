"""Remedy clusters: group fixable vulnerability findings into per-component upgrades.

A remedy cluster represents one component change that resolves one or more
vulnerability findings. Components are grouped by their versionless comparable
package URL (percent-decoded, without qualifiers or subpath, NuGet folded to
lower case), using the same identity rule as fingerprints and grading.

Target versions are computed strictly with :func:`analysis_lib.helpers.max_version`,
:func:`analysis_lib.helpers.version_in_range` and ``vdb.lib.vers.vers_compare``,
reusing the existing ecosystem comparators without introducing a new one. When
a vulnerability database is open, targets are checked offline through
:func:`analysis_lib.search.find_vulns` so a suggested version that is still
affected by a resolved finding is never emitted.

dep-scan never edits files or runs package managers: upgrade commands are
rendered as plain text from ecosystem templates, and transitive components name
their direct parents from the BOM dependency graph while stating that resolving
the parent's next version requires registry data.
"""

import hashlib
import re
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import unquote

from analysis_lib.findings import handles
from analysis_lib.findings.decisions import (
    GRADE_ORDER,
    SUPPRESSING_STATES,
    _split_purl,
    alias_map_key,
)
from analysis_lib.findings.placement import Placement
from analysis_lib.findings.vdr_convert import comparable_purl, purl_type
from analysis_lib.helpers import max_version, vers_scheme_for_purl, version_in_range
from packageurl import PackageURL
from vdb.lib.config import PLACEHOLDER_FIX_VERSION
from vdb.lib.vers import vers_compare

#: Ecosystems whose version strings carry a meaningful major version component.
MAJOR_VERSION_ECOSYSTEMS = frozenset(
    {
        "npm",
        "pypi",
        "maven",
        "golang",
        "cargo",
        "nuget",
        "gem",
        "composer",
        "swift",
        "pub",
        "hex",
        "cran",
        "cocoapods",
        "conan",
        "deb",
        "rpm",
        "apk",
    }
)

_LEADING_MAJOR_RE = re.compile(r"^(\d+)(?:[.\-_+~]|$)")
_EPOCH_RE = re.compile(r"^(\d+):(.+)$")
_INVALID_FIX_VERSIONS = frozenset({"", "*", PLACEHOLDER_FIX_VERSION})


def cluster_id(base_purl: str) -> str:
    """Stable cluster handle: ``cl-`` and the first 12 hex digits of SHA-256."""
    digest = hashlib.sha256(base_purl.encode("utf-8")).hexdigest()[:12]
    return f"cl-{digest}"


def _base_and_version(purl: str) -> Tuple[str, Optional[str]]:
    return _split_purl(purl)


def _valid_fixed_versions(finding: Mapping[str, Any]) -> List[str]:
    fix = finding.get("fix")
    if not isinstance(fix, Mapping):
        return []
    raw = fix.get("fixed_versions")
    if not isinstance(raw, list):
        return []
    out: List[str] = []
    for item in raw:
        if isinstance(item, str):
            text = item.strip()
            if text and text not in _INVALID_FIX_VERSIONS and text not in out:
                out.append(text)
    return out


def _min_version(versions: Sequence[str], *, purl: str) -> str:
    """Smallest version in ``versions`` using :func:`version_in_range`."""
    best = versions[0]
    for candidate in versions[1:]:
        if candidate == best:
            continue
        # candidate <= best under the ecosystem scheme
        if version_in_range(candidate, "0", best, purl=purl) and not version_in_range(
            best, "0", candidate, purl=purl
        ):
            best = candidate
    return best


def _extract_major(version: Optional[str], ecosystem: str) -> Optional[Tuple[int, int]]:
    """Return ``(epoch, major)`` when the ecosystem and version carry majors."""
    if not version or ecosystem not in MAJOR_VERSION_ECOSYSTEMS:
        return None
    text = version.strip()
    epoch = 0
    if ecosystem in ("deb", "rpm"):
        epoch_match = _EPOCH_RE.match(text)
        if epoch_match:
            epoch = int(epoch_match.group(1))
            text = epoch_match.group(2)
    if ecosystem == "golang" and text.startswith(("v", "V")):
        text = text[1:]
    match = _LEADING_MAJOR_RE.match(text)
    if not match:
        return None
    digits = match.group(1)
    # 8+ digit leading numbers are date stamps or hashes, not semver majors.
    if len(digits) >= 8:
        return None
    return (epoch, int(digits))


def crosses_major(
    versions_in_use: Sequence[Optional[str]],
    target_version: str,
    ecosystem: str,
) -> str:
    """Whether upgrading from ``versions_in_use`` to ``target_version`` crosses
    a major version under ``ecosystem``'s scheme: ``yes``, ``no`` or ``unknown``."""
    target_major = _extract_major(target_version, ecosystem)
    if target_major is None:
        return "unknown"
    saw_known = False
    saw_unknown = False
    for current in versions_in_use:
        if not current:
            saw_unknown = True
            continue
        current_major = _extract_major(current, ecosystem)
        if current_major is None:
            saw_unknown = True
            continue
        saw_known = True
        if current_major != target_major:
            return "yes"
    if saw_known and not saw_unknown:
        return "no"
    return "unknown"


def _parsed_purl(base_purl: str) -> Tuple[str, str, str]:
    """Return ``(ecosystem, namespace, name)`` decoded from ``base_purl``."""
    try:
        parsed = PackageURL.from_string(base_purl)
        return (
            (parsed.type or "").lower(),
            unquote(parsed.namespace or ""),
            unquote(parsed.name or ""),
        )
    except ValueError:
        eco = purl_type(base_purl)
        rest = base_purl.split("/", 1)[1] if "/" in base_purl else base_purl
        if "/" in rest:
            ns, name = rest.rsplit("/", 1)
            return eco, unquote(ns), unquote(name)
        return eco, "", unquote(rest)


def upgrade_command(base_purl: str, target_version: str) -> str:
    """Text-only upgrade command for ``base_purl`` to ``target_version``."""
    eco, namespace, name = _parsed_purl(base_purl)
    if eco == "npm":
        pkg = f"{namespace}/{name}" if namespace else name
        return f"npm install {pkg}@{target_version}"
    if eco == "pypi":
        return f'pip install "{name}>={target_version}"'
    if eco == "maven":
        coord = f"{namespace}:{name}" if namespace else name
        return f"Update {coord} to {target_version} in pom.xml (or build.gradle)"
    if eco == "golang":
        module = f"{namespace}/{name}" if namespace else name
        ver = target_version
        if ver and ver[0].isdigit():
            ver = f"v{ver}"
        return f"go get {module}@{ver}"
    if eco == "cargo":
        return f"cargo update -p {name} --precise {target_version}"
    if eco == "nuget":
        return f"dotnet add package {name} --version {target_version}"
    if eco == "gem":
        return f"bundle update {name}  # target {target_version}"
    if eco == "composer":
        pkg = f"{namespace}/{name}" if namespace else name
        return f"composer require {pkg}:^{target_version}"
    if eco in ("deb", "rpm", "apk"):
        return f"Upgrade OS package {name} to {target_version} or rebuild from an updated base image"
    return f"Upgrade {base_purl} to {target_version}"


def _short_purl(purl: str) -> str:
    return purl[len("pkg:") :] if purl.startswith("pkg:") else purl


def _affected_ranges_from_vulns(
    vulns: Optional[Iterable[Dict[str, Any]]],
) -> Dict[Tuple[str, str], List[str]]:
    """Map ``(normalised_rule, comparable_purl)`` to affected vers ranges."""
    ranges: Dict[Tuple[str, str], List[str]] = {}
    for vuln in vulns or []:
        if not isinstance(vuln, dict):
            continue
        rule = alias_map_key(str(vuln.get("id") or ""))
        if not rule:
            continue
        for affect in vuln.get("affects") or []:
            if not isinstance(affect, dict) or not affect.get("ref"):
                continue
            key = (rule, comparable_purl(str(affect["ref"])))
            for ver in affect.get("versions") or []:
                if (
                    isinstance(ver, dict)
                    and ver.get("status") == "affected"
                    and isinstance(ver.get("range"), str)
                    and ver["range"].strip()
                ):
                    ranges.setdefault(key, []).append(ver["range"].strip())
    return ranges


def _target_affected_by_ranges(target: str, ranges: Sequence[str], *, purl: str) -> Optional[str]:
    """Return the first affected range that still contains ``target``, else None."""
    scheme = vers_scheme_for_purl(purl)
    for rng in ranges:
        expr = rng if rng.startswith("vers:") else f"vers:{scheme}/{rng}"
        try:
            if vers_compare(target, expr):
                return rng
        except Exception:  # noqa: BLE001 - malformed range never crashes clustering
            continue
    return None


def _pkg_entry_for_purl(purl: str) -> Dict[str, Any]:
    eco, namespace, name = _parsed_purl(purl.split("@", 1)[0])
    _, version = _base_and_version(purl)
    return {
        "vendor": namespace or eco,
        "name": name,
        "version": version or "",
        "purl": purl,
    }


def _default_db_lookup(ecosystem: str, purl: str) -> List[Dict[str, Any]]:
    """Query the local vdb offline for ``purl`` through ``find_vulns``."""
    from analysis_lib.search import find_vulns

    results, _, _ = find_vulns(ecosystem, [_pkg_entry_for_purl(purl)], False, "purl")
    return list(results or [])


def _result_ids(results: Sequence[Dict[str, Any]]) -> Set[str]:
    ids: Set[str] = set()
    for row in results:
        if not isinstance(row, dict):
            continue
        for key in ("cve_id", "id"):
            val = row.get(key)
            if isinstance(val, str) and val.strip():
                ids.add(alias_map_key(val))
    return ids


def _finding_rule_keys(
    finding: Mapping[str, Any], alias_map: Optional[Mapping[str, Set[str]]] = None
) -> Set[str]:
    rule_key = alias_map_key(str(finding.get("rule") or ""))
    keys = {rule_key} if rule_key else set()
    if alias_map and rule_key in alias_map:
        keys |= alias_map[rule_key]
    return keys


def _is_suppressed(finding: Mapping[str, Any]) -> bool:
    triage = finding.get("triage")
    return isinstance(triage, Mapping) and triage.get("state") in SUPPRESSING_STATES


def _grade_of(finding: Mapping[str, Any]) -> Optional[str]:
    exp = finding.get("exploitability")
    return exp.get("grade") if isinstance(exp, Mapping) else None


def _highest_grade(findings: Sequence[Mapping[str, Any]]) -> Optional[str]:
    grades = [g for f in findings if (g := _grade_of(f)) in GRADE_ORDER]
    if not grades:
        return None
    return min(grades, key=lambda g: GRADE_ORDER.index(g))


def _grade_sort_index(grade: Optional[str]) -> int:
    return GRADE_ORDER.index(grade) if grade in GRADE_ORDER else len(GRADE_ORDER)


def _select_finding_fix(
    finding: Mapping[str, Any],
    fixed_versions: Sequence[str],
    sample_purl: str,
    affected_ranges: Sequence[str],
    current_version: Optional[str] = None,
) -> str:
    """Pick the smallest fixed version for one finding, avoiding downgrades."""
    if len(fixed_versions) == 1:
        return fixed_versions[0]
    safe = [
        ver
        for ver in fixed_versions
        if not _target_affected_by_ranges(ver, affected_ranges, purl=sample_purl)
    ]
    pool = safe or list(fixed_versions)
    if current_version:
        upgrades = [
            ver
            for ver in pool
            if not version_in_range(ver, "0", current_version, purl=sample_purl)
        ]
        if upgrades:
            pool = upgrades
    return _min_version(pool, purl=sample_purl)


def _dependency_summary(
    declarations: Sequence[Mapping[str, Any]],
) -> Tuple[str, List[Dict[str, Any]], Optional[str]]:
    """Aggregate BOM declaration facts into dependencyType, directParents, transitiveNote."""
    saw_direct = False
    saw_transitive = False
    parents_by_purl: Dict[str, Dict[str, Any]] = {}
    for decl in declarations:
        direct = decl.get("direct")
        if direct is True:
            saw_direct = True
        elif direct is False:
            saw_transitive = True
            path = [p for p in (decl.get("dependencyPath") or []) if isinstance(p, str) and p]
            if len(path) >= 2:
                parent_purl = path[0]
                if parent_purl not in parents_by_purl:
                    parents_by_purl[parent_purl] = {
                        "purl": parent_purl,
                        "handle": handles.component_handle(parent_purl),
                        "path": " > ".join(_short_purl(p) for p in path),
                    }
    if saw_direct and saw_transitive:
        dep_type = "both"
    elif saw_direct:
        dep_type = "direct"
    elif saw_transitive:
        dep_type = "transitive"
    else:
        dep_type = "unknown"
    parents = [parents_by_purl[k] for k in sorted(parents_by_purl)]
    note: Optional[str] = None
    if dep_type in ("transitive", "both"):
        if parents:
            parent_names = ", ".join(_short_purl(p["purl"]) for p in parents[:3])
            if len(parents) > 3:
                parent_names += f" and {len(parents) - 3} more"
            note = (
                f"Transitive via direct parent {parent_names}; upgrade the parent or add a "
                "package-manager override. dep-scan does not resolve the parent's next "
                "version (that requires registry data)."
            )
        else:
            note = (
                "Transitive dependency; upgrade its direct parent or add a package-manager "
                "override. dep-scan does not resolve the parent's next version (that "
                "requires registry data)."
            )
    return dep_type, parents, note


def _recommendation_sentence(
    base_purl: str,
    target_version: str,
    resolved_count: int,
    dep_type: str,
    direct_parents: Sequence[Mapping[str, Any]],
) -> str:
    short_pkg = _short_purl(base_purl)
    noun = "finding" if resolved_count == 1 else "findings"
    if dep_type == "transitive" and direct_parents:
        parent = _short_purl(str(direct_parents[0]["purl"]))
        return (
            f"Upgrade direct parent {parent} or override {short_pkg} to {target_version} "
            f"to resolve {resolved_count} {noun}."
        )
    return f"Upgrade {short_pkg} to {target_version} to resolve {resolved_count} {noun}."


def build_remedy_clusters(
    findings: Sequence[Dict[str, Any]],
    *,
    focus_positions: Optional[Mapping[int, int]] = None,
    placement: Optional[Placement] = None,
    declarations_by_comparable: Optional[Mapping[str, Sequence[Mapping[str, Any]]]] = None,
    vulns: Optional[Iterable[Dict[str, Any]]] = None,
    alias_map: Optional[Mapping[str, Set[str]]] = None,
    db_lookup: Optional[Callable[[str, str], List[Dict[str, Any]]]] = None,
    verify_with_db: bool = False,
) -> List[Dict[str, Any]]:
    """Build ordered remedy clusters for all fixable vulnerability findings.

    ``focus_positions`` maps a finding's index in ``findings`` to its 1-based
    position in the focus set (only for findings in the focus set).
    ``declarations_by_comparable`` maps each comparable purl to its BOM
    declaration dicts (as returned by :func:`depscan.lib.resolve.declaration_facts`).
    When ``verify_with_db`` is True (or ``db_lookup`` is passed), every cluster
    target ``base_purl@target`` is re-checked offline through ``find_vulns``
    (or ``db_lookup``), advancing up to 3 times if a newer fix is suggested and
    moving still-affected advisories to ``unresolved``.
    """
    focus_pos = focus_positions or {}
    affected_ranges = _affected_ranges_from_vulns(vulns)
    lookup_fn = db_lookup if db_lookup is not None else (_default_db_lookup if verify_with_db else None)

    # Group active vulnerability findings by versionless comparable package identity.
    groups: Dict[str, List[Tuple[int, Dict[str, Any], str]]] = {}
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue
        if finding.get("category") != "vulnerability":
            continue
        if _is_suppressed(finding):
            continue
        components = finding.get("components")
        if not isinstance(components, list) or not components:
            continue
        for comp in components:
            if not isinstance(comp, str) or not comp.strip():
                continue
            base, _ = _base_and_version(comp)
            if not base:
                continue
            groups.setdefault(base, []).append((index, finding, comp))

    clusters: List[Dict[str, Any]] = []
    for base_purl, entries in groups.items():
        eco = purl_type(base_purl)
        # Collect fixable vs no-fix entries.
        fixable: List[Tuple[int, Dict[str, Any], str, List[str]]] = []
        unresolved: List[Dict[str, Any]] = []
        for idx, finding, comp in entries:
            fixed = _valid_fixed_versions(finding)
            if not fixed:
                unresolved.append(
                    {
                        "id": str(finding.get("id") or ""),
                        "rule": str(finding.get("rule") or ""),
                        "component": comp,
                        "reason": "no fixed version recorded",
                    }
                )
            else:
                fixable.append((idx, finding, comp, fixed))

        if not fixable:
            continue

        sample_purl = fixable[0][2]
        per_finding_targets: List[str] = []
        for _idx, finding, comp, fixed in fixable:
            rkey = (alias_map_key(str(finding.get("rule") or "")), comparable_purl(comp))
            _, cur_ver = _base_and_version(comp)
            per_finding_targets.append(
                _select_finding_fix(
                    finding,
                    fixed,
                    sample_purl,
                    affected_ranges.get(rkey, ()),
                    current_version=cur_ver,
                )
            )
        target = max_version(per_finding_targets, purl=sample_purl)
        if not target:
            continue

        # Advance target if any finding's affected range still contains target
        # and its own fixed_versions includes a higher unaffected version.
        for _ in range(3):
            higher: List[str] = []
            for _idx, finding, comp, fixed in fixable:
                rkey = (alias_map_key(str(finding.get("rule") or "")), comparable_purl(comp))
                ranges = affected_ranges.get(rkey, ())
                if _target_affected_by_ranges(target, ranges, purl=sample_purl) is not None:
                    for ver in fixed:
                        if (
                            not version_in_range(ver, "0", target, purl=sample_purl)
                            and _target_affected_by_ranges(ver, ranges, purl=sample_purl) is None
                        ):
                            higher.append(ver)
            if not higher:
                break
            next_target = max_version([target, *higher], purl=sample_purl)
            if not next_target or next_target == target:
                break
            target = next_target

        # Optional offline DB check (mirrors suggestions.py's re-check loop, bounded).
        target_checked = "not-checked"
        still_affected_ids: Set[str] = set()
        if lookup_fn is not None:
            for _attempt in range(3):
                target_purl = f"{base_purl}@{target}"
                try:
                    db_rows = lookup_fn(eco, target_purl)
                except Exception:  # noqa: BLE001
                    target_checked = "not-checked"
                    break
                target_checked = "verified"
                hit_ids = _result_ids(db_rows)
                matching_fixable = [
                    (idx, finding, comp)
                    for idx, finding, comp, _fixed in fixable
                    if _finding_rule_keys(finding, alias_map) & hit_ids
                ]
                if not matching_fixable:
                    still_affected_ids = set()
                    break
                # See if the DB rows suggest a higher fix version.
                next_fixes: List[str] = []
                for row in db_rows:
                    if not isinstance(row, dict):
                        continue
                    for key in ("fixed_location", "fix_version"):
                        val = row.get(key)
                        if isinstance(val, str) and val.strip() not in _INVALID_FIX_VERSIONS:
                            next_fixes.append(val.strip())
                if next_fixes:
                    candidate = max_version([target, *next_fixes], purl=sample_purl)
                    if candidate and candidate != target:
                        target = candidate
                        continue
                still_affected_ids = hit_ids
                break

        # Partition fixable findings into resolved vs still-affected unresolved.
        resolved_entries: List[Tuple[int, Dict[str, Any], str]] = []
        for idx, finding, comp, _fixed in fixable:
            rkey = (alias_map_key(str(finding.get("rule") or "")), comparable_purl(comp))
            rule_str = str(finding.get("rule") or "")
            bad_range = _target_affected_by_ranges(
                target, affected_ranges.get(rkey, ()), purl=sample_purl
            )
            if bad_range is not None:
                unresolved.append(
                    {
                        "id": str(finding.get("id") or ""),
                        "rule": rule_str,
                        "component": comp,
                        "reason": (
                            f"target version {target} is still within affected range {bad_range}"
                        ),
                    }
                )
            elif still_affected_ids and (_finding_rule_keys(finding, alias_map) & still_affected_ids):
                unresolved.append(
                    {
                        "id": str(finding.get("id") or ""),
                        "rule": rule_str,
                        "component": comp,
                        "reason": f"target version {target} is still affected by {rule_str}",
                    }
                )
            else:
                resolved_entries.append((idx, finding, comp))

        # Collect versions in use per unit and project.
        versions_map: Dict[str, Dict[str, Any]] = {}
        decl_list: List[Mapping[str, Any]] = []
        for idx, finding, comp in entries:
            cmp_key = comparable_purl(comp)
            _, ver = _base_and_version(comp)
            ver_entry = versions_map.setdefault(
                cmp_key,
                {
                    "version": ver or "unknown",
                    "purl": comp,
                    "componentHandle": handles.component_handle(comp),
                    "units": set(),
                    "projects": set(),
                },
            )
            if placement is not None:
                where = placement.of(finding)
                ver_entry["units"].update(where.units)
                ver_entry["projects"].update(
                    handles.project_handle(u or None, t, k) for u, t, k in where.projects
                )
            if declarations_by_comparable and cmp_key in declarations_by_comparable:
                for decl in declarations_by_comparable[cmp_key]:
                    decl_list.append(decl)
                    if decl.get("unit"):
                        ver_entry["units"].add(str(decl["unit"]))
                    if decl.get("handle"):
                        ver_entry["projects"].add(str(decl["handle"]))

        versions_in_use = [
            {
                "version": item["version"],
                "purl": item["purl"],
                "componentHandle": item["componentHandle"],
                "units": sorted(item["units"]),
                "projects": sorted(item["projects"]),
            }
            for _, item in sorted(versions_map.items())
        ]
        component_handles = [item["componentHandle"] for item in versions_in_use]
        dep_type, direct_parents, transitive_note = _dependency_summary(decl_list)

        resolved_findings = [f for _, f, _ in resolved_entries]
        focus_ranks = [focus_pos[idx] for idx, _, _ in resolved_entries if idx in focus_pos]
        best_focus = min(focus_ranks) if focus_ranks else None
        highest_grade = _highest_grade(resolved_findings)
        major = crosses_major(
            [item["version"] if item["version"] != "unknown" else None for item in versions_in_use],
            target,
            eco,
        )
        cmd = upgrade_command(base_purl, target)
        rec = _recommendation_sentence(
            base_purl, target, len(resolved_entries), dep_type, direct_parents
        )

        # Deduplicate resolved finding ids while keeping deterministic order.
        resolved_ids = sorted({str(f.get("id") or "") for f in resolved_findings if f.get("id")})
        resolved_rules = sorted(
            {str(f.get("rule") or "") for f in resolved_findings if f.get("rule")}
        )
        unresolved.sort(key=lambda u: (u["rule"], u["id"], u["component"]))

        cluster: Dict[str, Any] = {
            "id": cluster_id(base_purl),
            "package": base_purl,
            "ecosystem": eco or "unknown",
            "componentHandle": component_handles[0] if component_handles else handles.component_handle(base_purl),
            "componentHandles": component_handles,
            "versionsInUse": versions_in_use,
            "targetVersion": target,
            "crossesMajor": major,
            "dependencyType": dep_type,
            "directParents": direct_parents,
            "resolves": resolved_ids,
            "resolvedRules": resolved_rules,
            "resolvesCount": len(resolved_entries),
            "unresolved": unresolved,
            "highestGrade": highest_grade,
            "inFocus": best_focus is not None,
            "bestFocusPosition": best_focus,
            "upgradeCommand": cmd,
            "recommendation": rec,
            "targetCheck": target_checked,
        }
        if transitive_note:
            cluster["transitiveNote"] = transitive_note
        clusters.append(cluster)

    clusters.sort(
        key=lambda c: (
            c["bestFocusPosition"] if c["bestFocusPosition"] is not None else 10**9,
            -c["resolvesCount"],
            _grade_sort_index(c["highestGrade"]),
            c["package"],
        )
    )
    return clusters


def apply_cluster_recommendations(
    findings: List[Dict[str, Any]],
    clusters: Sequence[Mapping[str, Any]],
) -> None:
    """Populate ``fix.recommendation`` on findings from their remedy cluster.

    ``fix.upgrade_path`` is intentionally left unset for single-bump upgrades
    because the finding schema defines ``upgrade_path`` as ordered intermediate
    steps when a single bump is not possible.
    """
    by_finding: Dict[str, str] = {}
    for cluster in clusters:
        rec = cluster.get("recommendation")
        if not isinstance(rec, str) or not rec:
            continue
        for fid in cluster.get("resolves") or []:
            if isinstance(fid, str) and fid not in by_finding:
                by_finding[fid] = rec
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        fid = str(finding.get("id") or "")
        if fid not in by_finding:
            continue
        fix = finding.get("fix")
        if isinstance(fix, dict) and not fix.get("recommendation"):
            fix["recommendation"] = by_finding[fid]


def verify_clusters_offline(
    clusters: Sequence[Mapping[str, Any]],
    *,
    alias_map: Optional[Mapping[str, Set[str]]] = None,
    db_lookup: Optional[Callable[[str, str], List[Dict[str, Any]]]] = None,
) -> List[Dict[str, Any]]:
    """Offline check: look up ``package@targetVersion`` in vdb via ``find_vulns``
    and confirm none of the cluster's resolved advisories still matches it."""
    lookup_fn = db_lookup if db_lookup is not None else _default_db_lookup
    report: List[Dict[str, Any]] = []
    for cluster in clusters:
        base_purl = str(cluster.get("package") or "")
        target = str(cluster.get("targetVersion") or "")
        eco = str(cluster.get("ecosystem") or purl_type(base_purl))
        target_purl = f"{base_purl}@{target}"
        db_rows = lookup_fn(eco, target_purl)
        hit_ids = _result_ids(db_rows)
        still: List[str] = []
        for rule in cluster.get("resolvedRules") or []:
            rkey = alias_map_key(str(rule))
            keys = {rkey} | (alias_map.get(rkey, set()) if alias_map else set())
            if keys & hit_ids:
                still.append(str(rule))
        report.append(
            {
                "clusterId": cluster.get("id"),
                "package": base_purl,
                "targetVersion": target,
                "targetPurl": target_purl,
                "ok": len(still) == 0,
                "stillAffected": still,
            }
        )
    return report
