"""Fix-version suggestions for vulnerable packages.

Turns the fixed locations already present in scan results into a suggested
version for each package version in use, checks it against the database the way
the remedy clusters check their targets and writes the outcome into the VDR
recommendations (make_version_suggestions).

It does not compute which versions are affected (the matching stage owns
that) and does not decide priority.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

from analysis_lib.findings.clusters import (
    Lookup,
    TargetCheck,
    check_target,
    database_status,
    expand_aliases,
    find_alternative,
    remembering_lookup,
    same_version,
    target_warning,
)
from analysis_lib.findings.decisions import _split_purl, alias_map_from_vulns
from analysis_lib.helpers import max_version
from analysis_lib.matchbasis import IDENTITY_TABLE, via_of
from analysis_lib.purls import comparable_purl, purl_type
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

    check: TargetCheck
    warning: Optional[str] = None


def get_suggested_versions(
    vdrs: List[Dict], db_lookup: Optional[Lookup] = None
) -> Dict[str, Suggestion]:
    """The version to suggest for each package version in use, by the
    version's comparable purl (or the package name when a row has none).

    The start is the newest fix the rows of that version name. It is looked up
    in the local database with :func:`check_target`, which the remedy clusters
    use too, so the suggestion and the cluster's target agree."""
    lines: Dict[str, List[Dict]] = {}
    for v in vdrs:
        lines.setdefault(_line_of(v), []).append(v)
    lookup: Optional[Lookup] = None
    if db_lookup is not None or database_status() == "ready":
        lookup = remembering_lookup(db_lookup)
    alias_map = alias_map_from_vulns(vdrs)
    suggested: Dict[str, Suggestion] = {}
    for line, vulns in lines.items():
        fixes = list(get_suggested_version_map(vulns).values())
        if not fixes:
            continue
        is_purl = line.startswith("pkg:")
        target = max_version(fixes, purl=line if is_purl else None)
        base, current = _split_purl(line) if is_purl else (line, None)
        if lookup is None or not current:
            suggested[line] = Suggestion(TargetCheck(target, "not-checked"))
            continue
        eco = purl_type(base)
        if eco == "golang" and target[:1].isdigit():
            target = f"v{target}"
        own = _advisory_keys([v for v in vulns if _own_fix(v)], alias_map)
        known = _advisory_keys(vulns, alias_map)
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
        alternative = find_alternative(
            lookup,
            eco,
            base,
            check.target,
            check.new,
            [(current, own, known)],
            alias_map=alias_map,
            sample_purl=line,
        )
        suggested[line] = Suggestion(
            check, target_warning(check.target, check.new, alternative, eco)
        )
    return suggested


def _line_of(vuln: Dict) -> str:
    matched_by = str(vuln.get("matched_by") or "")
    return comparable_purl(matched_by) if matched_by.startswith("pkg:") else _package_of(vuln)


def _own_fix(vuln: Dict) -> str:
    """The fix the advisory itself names, or an empty string."""
    fixed = vuln.get("fixed_location")
    return str(fixed) if fixed and fixed not in (PLACEHOLDER_FIX_VERSION, "*") else ""


def _recommendation(vuln: Dict, suggestion: Suggestion, alias_map) -> str:
    """The recommendation of one advisory, given the version suggested for
    the package."""
    old_rec = (vuln.get("recommendation") or "").strip()
    vid = vuln["id"]
    check = suggestion.check
    suggested = check.target
    fix = _own_fix(vuln)
    if not fix:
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


def make_version_suggestions(vdrs, project_type, db_lookup: Optional[Lookup] = None):
    """Write the suggested versions into the recommendations of ``vdrs``."""
    suggestions = get_suggested_versions(vdrs, db_lookup)
    alias_map = alias_map_from_vulns(vdrs)
    # One advisory can hit several versions of a package, whose entries are
    # merged into one later: each then names the advice for every version.
    by_advisory: Dict[Tuple[str, str], Dict[str, str]] = {}
    for v in vdrs:
        line = _line_of(v)
        suggestion = suggestions.get(line)
        if suggestion is None:
            continue
        v["recommendation"] = _recommendation(v, suggestion, alias_map)
        if _own_fix(v):
            v["fixed_location"] = suggestion.check.target
        if line.startswith("pkg:"):
            base, version = _split_purl(line)
            by_advisory.setdefault((str(v.get("id") or ""), base), {})[version or "unknown"] = v[
                "recommendation"
            ]
    for v in vdrs:
        line = _line_of(v)
        if line not in suggestions or not line.startswith("pkg:"):
            continue
        advice = by_advisory[(str(v.get("id") or ""), _split_purl(line)[0])]
        if len(set(advice.values())) > 1:
            v["recommendation"] = " ".join(
                f"For {version}: {text}" for version, text in advice.items()
            )
    return vdrs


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
