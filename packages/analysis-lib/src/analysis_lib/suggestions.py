"""Fix-version suggestions for vulnerable packages.

Turns the fixed locations already present in scan results into a suggested
version for each package version in use, checks it against the database the way
the remedy clusters check their targets and writes the outcome into the VDR
recommendations (make_version_suggestions). For a package that continues under
a new name it suggests that name when the old one leaves advisories open, by
the same choice the remedy clusters make.

It does not compute which versions are affected (the matching stage owns
that) and does not decide priority.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from analysis_lib.component_roles import ComponentRoles
from analysis_lib.findings.clusters import (
    Lookup,
    Replacement,
    TargetCheck,
    _db_unavailable_note,
    _display_purl,
    _rename_note,
    _renamed_sentence,
    _with_warnings,
    bundled_advice,
    check_target,
    choose_replacement,
    database_status,
    expand_aliases,
    find_alternative,
    fixes_under_new_name,
    remembering_lookup,
    replacement_sentence,
    same_version,
    target_warning,
)
from analysis_lib.findings.decisions import _split_purl, alias_map_from_vulns
from analysis_lib.helpers import max_version
from analysis_lib.matchbasis import IDENTITY_TABLE, via_of
from analysis_lib.notices import BUNDLED_ADVICE, REPLACE_ADVICE, is_unmaintained
from analysis_lib.purls import comparable_purl, purl_type
from analysis_lib.platform_builds import main_build_note, same_build, usable_fix
from analysis_lib.renames import Rename, exists_under_name, rename_of
from packageurl import PackageURL
from vdb.lib.config import PLACEHOLDER_FIX_VERSION


def _package_of(vuln: Dict) -> str:
    """The package a suggested version is for: the row's purl prefix, or the
    component's own when an identity alias answered, so the fixes of a
    component's own rows and its alias rows are compared together."""
    prefix = vuln.get("purl_prefix") or ""
    matched_by = vuln.get("matched_by") or ""
    if matched_by.startswith("pkg:composer/") and via_of(matched_by, prefix) == IDENTITY_TABLE:
        return matched_by.split("?", 1)[0].rsplit("@", 1)[0]
    return prefix


def get_suggested_version_map(pkg_vulnerabilities: List[Dict]) -> Dict[str, str]:
    suggested_version_map = {}
    for i, v in enumerate(pkg_vulnerabilities):
        fixed_location = v.get("fixed_location")
        if not fixed_location or fixed_location in (PLACEHOLDER_FIX_VERSION, "*"):
            continue
        purl_prefix = _package_of(v)
        if not exists_under_name(purl_prefix, fixed_location) or not same_build(
            v.get("matched_by") or "", fixed_location
        ):
            continue
        # Don't go near certain packages
        if "kernel" in purl_prefix or "openssl" in purl_prefix or "openssh" in purl_prefix:
            continue
        if purl_prefix in suggested_version_map:
            suggested_version_map[purl_prefix] = max_version(
                [suggested_version_map[purl_prefix], fixed_location], purl=purl_prefix
            )
        else:
            suggested_version_map[purl_prefix] = fixed_location
    return suggested_version_map


def _advisory_keys(vulns: List[Dict], alias_map) -> Set[str]:
    return expand_aliases([str(v.get("id") or "") for v in vulns], alias_map)


@dataclass
class Suggestion:
    """The version suggested for one package version in use, and the warning
    that goes with it."""

    #: The target is empty when there is only something to say about a rename.
    check: TargetCheck
    warning: Optional[str] = None
    #: Set when the version is one of the package's new name.
    replacement: Optional[Replacement] = None
    #: The ids of the advisories the replacement resolves.
    resolved: Set[str] = field(default_factory=set)
    #: What to say about the package's rename, once per entry.
    note: Optional[str] = None


def get_suggested_versions(
    vdrs: List[Dict], db_lookup: Optional[Lookup] = None
) -> Dict[str, Suggestion]:
    """The version to suggest for each package version in use, by the
    version's comparable purl (or the package name when a row has none).

    The start is the newest fix the rows of that version name. It is looked up
    in the local database with :func:`check_target`, which the remedy clusters
    use too, so the suggestion and the cluster's target agree. A renamed
    package whose old name leaves advisories open gets its new name instead."""
    lines: Dict[str, List[Dict]] = {}
    for v in vdrs:
        lines.setdefault(_line_of(v), []).append(v)
    lookup: Optional[Lookup] = None
    state = "ready" if db_lookup is not None else database_status()
    if state == "ready":
        lookup = remembering_lookup(db_lookup)
    alias_map = alias_map_from_vulns(vdrs)
    suggested: Dict[str, Suggestion] = {}
    for line, vulns in lines.items():
        fixes = list(get_suggested_version_map(vulns).values())
        is_purl = line.startswith("pkg:")
        rename = rename_of(line) if is_purl else None
        if not fixes and rename is None:
            continue
        target = max_version(fixes, purl=line if is_purl else None) if fixes else ""
        base, current = _split_purl(line) if is_purl else (line, None)
        eco = purl_type(base) if is_purl else ""
        own = _advisory_keys([v for v in vulns if _own_fix(v)], alias_map)
        known = _advisory_keys(vulns, alias_map)
        if lookup is None or not target or not current:
            check = TargetCheck(target, "not-checked")
        else:
            if eco == "golang" and target[:1].isdigit():
                target = f"v{target}"
            check = check_target(
                lookup,
                eco,
                base,
                current,
                target,
                own=own,
                known=known,
                alias_map=alias_map,
                sample_purl=line,
            )
        suggestion = Suggestion(check)
        sample = line
        if rename is not None:
            suggestion = _renamed_suggestion(
                rename, current, vulns, check, lookup, _db_unavailable_note(state), alias_map
            )
            check = suggestion.check
            if moved := suggestion.replacement:
                base, current = rename.new, None
                own, known = moved.own, moved.known
                sample = f"{base}@{check.target}"
        if check.target or suggestion.note:
            suggested[line] = suggestion
        if suggestion.replacement is None and check.target:
            suggestion.warning = main_build_note(line, check.target) or None
        if lookup is None or not check.new:
            continue
        new = check.new
        alternative = find_alternative(
            lookup,
            eco,
            base,
            check.target,
            new,
            [(current, own, known)],
            alias_map=alias_map,
            sample_purl=sample,
        )
        if rename is not None and suggestion.replacement is None:
            new = fixes_under_new_name(lookup, eco, rename, new, alias_map)
            if any(advisory.renamed for advisory in new):
                suggestion.note = suggestion.note or _renamed_sentence(rename)
        suggestion.warning = _with_warnings(
            target_warning(check.target, new, alternative, eco) or "", [suggestion.warning]
        )
    return suggested


def _renamed_suggestion(
    rename: Rename,
    current: Optional[str],
    vulns: List[Dict],
    check: TargetCheck,
    lookup: Optional[Lookup],
    unavailable: str,
    alias_map,
) -> Suggestion:
    """The new name of a renamed package, when it resolves more of the
    advisories than ``check``, the suggestion under the old name. Otherwise
    ``check``, with what to say about the rename."""
    by_id: Dict[str, List[Dict]] = {}
    for v in vulns:
        by_id.setdefault(str(v.get("id") or ""), []).append(v)
    advisories = [
        (_advisory_keys(rows, alias_map), any(_own_fix(v) for v in rows))
        for rows in by_id.values()
    ]
    plan, problem = choose_replacement(
        lookup,
        purl_type(rename.old),
        rename,
        current,
        advisories,
        sum(1 for keys, old_fix in advisories if old_fix and not keys & check.still_affected),
        known=_advisory_keys(vulns, alias_map),
        alias_map=alias_map,
        unavailable=unavailable,
    )
    if plan is None:
        return Suggestion(check, note=_rename_note(rename, [problem] if problem else []) or None)
    ids = list(by_id)
    return Suggestion(
        plan.check, replacement=plan, resolved={ids[position] for position in plan.resolved}
    )


def _line_of(vuln: Dict) -> str:
    matched_by = str(vuln.get("matched_by") or "")
    return comparable_purl(matched_by) if matched_by.startswith("pkg:") else _package_of(vuln)


def _own_fix(vuln: Dict) -> str:
    """The fix the advisory itself names, or an empty string. A version that
    only exists under the package's new name is none, and neither is one for
    another platform."""
    fixed = vuln.get("fixed_location")
    if not fixed or fixed in (PLACEHOLDER_FIX_VERSION, "*"):
        return ""
    return str(fixed) if usable_fix(_line_of(vuln), str(fixed)) else ""


def _recommendation(vuln: Dict, suggestion: Suggestion, alias_map) -> str:
    """The recommendation of one advisory, given the version suggested for
    the package."""
    old_rec = (vuln.get("recommendation") or "").strip()
    vid = vuln["id"]
    check = suggestion.check
    suggested = check.target
    fix = _own_fix(vuln)
    if suggestion.replacement is not None:
        old = _display_purl(_split_purl(_line_of(vuln))[0])
        change = f"{old} with {suggestion.replacement.label}"
        if vid in suggestion.resolved:
            text = replacement_sentence(f"replace {change}", vid, suggestion.replacement.rename)
        elif is_unmaintained(vuln):
            text = f"{old_rec} Replace {change}."
        else:
            start = old_rec or f"No recommendation found for {vid}."
            text = (
                f"{start} Replacing {change} is recommended nonetheless for the other "
                f"advisories of this package, because it was renamed in "
                f"{suggestion.replacement.rename.first_version}."
            )
            if _advisory_keys([vuln], alias_map) & check.still_affected:
                text += f" The database still lists the new version as affected by {vid}."
    elif not suggested:
        text = old_rec or f"No recommendation found for {vid}."
    elif not fix:
        start = old_rec or f"No recommendation found for {vid}."
        text = (
            f"{start} Updating to version {suggested} is recommended "
            f"nonetheless in order to address additional "
            f"vulnerabilities identified for this package."
        )
    elif _advisory_keys([vuln], alias_map) & check.still_affected:
        text = f"{old_rec} The database still lists {suggested} as affected by {vid}."
    elif same_version(fix, suggested):
        text = old_rec or f"Update to version {suggested}."
    elif reason := next(
        (why for version, why in check.passed.items() if same_version(version, fix)), None
    ):
        text = f"Update to version {suggested} to resolve {vid}. {reason}."
    else:
        text = (
            f"Update to version {fix} to resolve "
            f"{vid} or update to version "
            f"{suggested} to resolve additional "
            f"vulnerabilities for this package."
        )
    return f"{text} {suggestion.warning}" if suggestion.warning else text


def _project_note(line: str) -> str:
    base, version = _split_purl(line)
    return (
        f"{_display_purl(base)} {version or ''}".rstrip()
        + " is the scanned project itself and not a dependency, so the fix is a newer release of it."
    )


def make_version_suggestions(
    vdrs,
    project_type,
    db_lookup: Optional[Lookup] = None,
    roles: Optional[ComponentRoles] = None,
):
    """Write the suggested versions into the recommendations of ``vdrs``.

    ``roles`` names the components that are no dependencies: the scanned
    project, and what npm packages bundle, which has no upgrade of its own."""
    roles = roles or ComponentRoles()
    suggestions = get_suggested_versions(
        [v for v in vdrs if not roles.bundled_in(_line_of(v))], db_lookup
    )
    for line in dict.fromkeys(map(_line_of, vdrs)):
        if roles.is_project(line):
            suggestion = suggestions.setdefault(line, Suggestion(TargetCheck("", "not-checked")))
            suggestion.note = _with_warnings(_project_note(line), [suggestion.note])
    alias_map = alias_map_from_vulns(vdrs)
    # One advisory can hit several versions of a package, whose entries are
    # merged into one later: each then names the advice for every version.
    # The old and the new name of a renamed package count as one here.
    by_advisory: Dict[Tuple[str, str], Dict[Tuple[str, str], str]] = {}
    notes: Dict[Tuple[str, str], List[Optional[str]]] = {}
    for v in vdrs:
        line = _line_of(v)
        if shipping := roles.bundled_in(line):
            suggestion = Suggestion(TargetCheck("", "not-checked"))
            fix = _own_fix(v)
            no_fix = v.get("recommendation") if v.get("fixed_location") else None
            if is_unmaintained(v) and (not no_fix or no_fix == REPLACE_ADVICE):
                no_fix = BUNDLED_ADVICE
            v["recommendation"] = bundled_advice(
                str(v.get("id") or ""),
                line,
                shipping,
                fix or None,
                # The advisory's own text names the build it has a fix for.
                None if fix else no_fix,
            )
            suggestions[line] = suggestion
        else:
            suggestion = suggestions.get(line)
            if suggestion is None:
                continue
            v["recommendation"] = _recommendation(v, suggestion, alias_map)
        # With a replacement, fixed_location stays a version of this package.
        if suggestion.check.target and suggestion.replacement is None and _own_fix(v):
            v["fixed_location"] = suggestion.check.target
        if line.startswith("pkg:"):
            base, version = _split_purl(line)
            key = (str(v.get("id") or ""), _continued_name(base))
            by_advisory.setdefault(key, {})[(base, version or "unknown")] = v["recommendation"]
            notes.setdefault(key, []).append(suggestion.note)
    for v in vdrs:
        line = _line_of(v)
        if line not in suggestions or not line.startswith("pkg:"):
            continue
        key = (str(v.get("id") or ""), _continued_name(_split_purl(line)[0]))
        advice = by_advisory[key]
        if len(set(advice.values())) > 1:
            named = len({base for base, _version in advice}) > 1
            v["recommendation"] = " ".join(
                f"For {_display_purl(base) + ' ' if named else ''}{version}: {text}"
                for (base, version), text in advice.items()
            )
        v["recommendation"] = _with_warnings(v["recommendation"], notes[key])
    return vdrs


def _continued_name(base: str) -> str:
    """The name a package goes by now."""
    rename = rename_of(base)
    return rename.new if rename is not None else base


def get_version_range(package_issue, purl):
    """
    Generates a version range object for inclusion in the vdr file.

    :param package_issue: Vulnerability data dict
    :param purl: Package URL string

    :return: A list containing a dictionary with version range information.
    """
    new_prop = {}
    if (affected_location := package_issue.get("affected_location")) and (
        affected_version := affected_location.get("version")
    ):
        try:
            ppurl = PackageURL.from_string(purl)
            new_prop = {
                "name": "affectedVersionRange",
                "value": f"{ppurl.name}@{affected_version}",
            }
            if ppurl.namespace:
                new_prop["value"] = f"{ppurl.namespace}/{new_prop['value']}"
        except ValueError:
            ppurl = purl.split("@")
            if len(ppurl) == 2:
                new_prop = {
                    "name": "affectedVersionRange",
                    "value": f"{ppurl[0]}@{affected_version}",
                }

    return new_prop
