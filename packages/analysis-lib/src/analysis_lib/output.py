import json
from collections import OrderedDict, defaultdict
from typing import Any, Dict, List, Optional

from analysis_lib import VdrAnalysisKV
from analysis_lib.component_roles import ComponentRoles
from analysis_lib.config import max_distro_vulnerabilities
from analysis_lib.findings.decisions import _split_purl
from analysis_lib.findings.exploitability import (
    BY_COMPONENT_PROPERTY,
    GRADE_PROPERTY,
    RULE_PROPERTY,
)
from analysis_lib.helpers import is_malware_vuln, max_version
from analysis_lib.notices import INSIGHTS, REPLACE_ADVICE, UNMAINTAINED
from analysis_lib.platform_builds import same_build
from analysis_lib.terminal import markup_safe
from custom_json_diff.lib.utils import file_write
from rich import box
from rich.markdown import Markdown
from rich.panel import Panel
from rich.style import Style
from rich.table import Table
from rich.tree import Tree
from vdb.lib.utils import parse_purl

NEWLINE = "\n"


def get_pkg_display(tree_pkg, current_pkg, extra_text=None):
    """
    Construct a string that can be used for display

    :param tree_pkg: Package to display
    :param current_pkg: The package currently being processed
    :param extra_text: Additional text to append to the display string
    :return: Constructed display string
    """
    full_pkg_display = current_pkg
    highlightable = tree_pkg and (tree_pkg == current_pkg or tree_pkg in current_pkg)
    if tree_pkg:
        if current_pkg.startswith("pkg:"):
            purl_obj = parse_purl(current_pkg)
            if purl_obj:
                version_used = purl_obj.get("version")
                if version_used:
                    full_pkg_display = f"""{purl_obj.get("name")}@{version_used}"""
    if extra_text and highlightable:
        full_pkg_display = f"{full_pkg_display} {extra_text}"
    return markup_safe(full_pkg_display)


def get_tree_style(purl, p):
    """
    Return a rich style to be used in a tree

    :param purl: Package purl to compare
    :param p: Package reference to check against purl
    :return: The rich style to be used in a tree visualization.
    """
    if purl and (purl == p or purl in p):
        return Style(color="#FF753D", bold=True, italic=False)
    return Style(color="#7C8082", bold=False, italic=True)


# Per-run memoization of the (purl -> located path) lookup. The dependency tree
# is constant for the duration of a scan, and analyze_cve_vuln calls pkg_sub_tree
# once per vulnerability — so a package with N CVEs re-scans the whole tree N
# times. Locating the path depends only on purl + the tree, so we cache it keyed
# on purl and invalidate whenever a different tree object is seen (id change),
# which bounds the cache to a single tree's worth of entries.
_LOCATE_CACHE: dict[str, list] = {}
_LOCATE_CACHE_TREE_ID: int | None = None


def _locate_pkg_tree(purl, bom_dependency_tree) -> list:
    """Locate the dependency path (list of refs) for ``purl`` in the tree.

    Two passes over ``bom_dependency_tree`` (skipping the root at index 0):
    collect the refs that contain ``purl`` / the first parent that depends on
    it, then walk up one more level to attach the parent's parent. Result is
    memoized per tree so repeated vulns on the same package are O(1).
    """
    global _LOCATE_CACHE_TREE_ID
    tree_id = id(bom_dependency_tree)
    if tree_id != _LOCATE_CACHE_TREE_ID:
        _LOCATE_CACHE.clear()
        _LOCATE_CACHE_TREE_ID = tree_id
    cached = _LOCATE_CACHE.get(purl)
    if cached is not None:
        return cached
    pkg_tree: list = []
    if len(bom_dependency_tree) > 1:
        for dep in bom_dependency_tree[1:]:
            ref = dep.get("ref")
            depends_on = dep.get("dependsOn", [])
            if purl in ref:
                if not pkg_tree or (pkg_tree and ref != pkg_tree[-1]):
                    pkg_tree.append(ref)
            elif purl in depends_on and purl not in pkg_tree:
                pkg_tree.append(ref)
                pkg_tree.append(purl)
                break
    # We need to iterate again to identify any parent for the parent
    if pkg_tree and len(bom_dependency_tree) > 1:
        for dep in bom_dependency_tree[1:]:
            if pkg_tree[0] in dep.get("dependsOn", []):
                if dep.get("ref") not in pkg_tree:
                    pkg_tree.insert(0, dep.get("ref"))
                break
    _LOCATE_CACHE[purl] = pkg_tree
    return pkg_tree


def pkg_sub_tree(
    purl,
    full_pkg,
    bom_dependency_tree,
    pkg_severity="unknown",
    as_tree=False,
    extra_text=None,
):
    """
    Method to locate and return a package tree from a dependency tree

    :param purl: The package purl to compare.
    :param full_pkg: The package reference to check against purl.
    :param bom_dependency_tree: The dependency tree.
    :param pkg_severity: The severity of the package vulnerability.
    :param as_tree: Flag indicating whether to return as a rich tree object.
    :param extra_text: Additional text to append to the display string.
    """
    if full_pkg and not purl:
        purl = full_pkg
    if not bom_dependency_tree:
        return [purl], Tree(
            label=get_pkg_display(purl, purl, extra_text=extra_text),
            style=Style(color="bright_red" if pkg_severity.upper() == "CRITICAL" else None),
        )
    pkg_tree = _locate_pkg_tree(purl, bom_dependency_tree)
    if pkg_tree and len(bom_dependency_tree) > 1 and as_tree:
        tree = Tree(
            label=get_pkg_display(purl, pkg_tree[0], extra_text=extra_text),
            style=get_tree_style(purl, pkg_tree[0]),
        )
        if len(pkg_tree) > 1:
            subtree = tree
            for p in pkg_tree[1:]:
                subtree = subtree.add(
                    label=get_pkg_display(purl, p, extra_text=extra_text),
                    style=get_tree_style(purl, p),
                )
        return pkg_tree, tree
    return pkg_tree, Tree(
        label=get_pkg_display(purl, purl, extra_text=extra_text),
        style=Style(color="bright_red" if pkg_severity.upper() == "CRITICAL" else None),
    )


def purl_prefix_from_ref(ref):
    """Derive the version-less purl prefix of an affects ref.

    Mirrors the purl_prefix vdb indexes: refs carrying a version lose their
    trailing @version, versionless refs are returned unchanged.
    """
    purl_obj = parse_purl(ref)
    if purl_obj and purl_obj.get("version"):
        return ref.rsplit("@", 1)[0]
    return ref


def affects_fix_version(affects_entry):
    """Per-component fix version: the unaffected version recorded on the
    affects entry by analyze_cve_vuln / process_vuln_occ."""
    for vers in affects_entry.get("versions") or []:
        if vers.get("status") == "unaffected" and vers.get("version"):
            return vers["version"]
    return ""


def _exploitability_cell(vdr, ref, exploitability=None):
    """The grade and rule id of one (advisory, component) row, as one cell.

    ``exploitability`` is the per-pair map the grading step returned; a row
    it does not carry falls back to the entry's ``depscan:exploitability:``
    properties: the row's own grade when the entry states one by component,
    else that of the entry's most severely graded component.
    An ungraded row renders an empty cell rather than an invented value.
    """
    graded = (exploitability or {}).get((vdr.get("id") or "", ref)) if ref else None
    if graded is not None:
        grade, rule = str(_grade_field(graded, "grade")), str(_grade_field(graded, "rule"))
    else:
        grade = rule = ""
        for prop in vdr.get("properties") or []:
            if not isinstance(prop, dict):
                continue
            if prop.get("name") == GRADE_PROPERTY:
                grade = str(prop.get("value") or "")
            elif prop.get("name") == RULE_PROPERTY:
                rule = str(prop.get("value") or "")
        if own := _component_grade(vdr, ref):
            grade, rule = own
    if not grade:
        return ""
    return f"{grade}\n{rule}" if rule else grade


def _component_grade(vdr, ref):
    """The grade and rule the entry's BY_COMPONENT_PROPERTY states for one
    component, None when it states none."""
    for prop in vdr.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") == BY_COMPONENT_PROPERTY:
            try:
                own = json.loads(prop.get("value") or "").get(ref)
            except (ValueError, AttributeError, TypeError):
                return None
            if isinstance(own, dict) and own.get("grade"):
                return str(own["grade"]), str(own.get("rule") or "")
    return None


def _grade_field(graded, name):
    """A field of a graded assessment, given as an Exploitability or a dict."""
    value = graded.get(name) if isinstance(graded, dict) else getattr(graded, name, None)
    return value or ""


def _expanded_vuln_rows(vdr, bom_dependency_tree):
    """One (purl_prefix, p_rich_tree, fix_version, ref) tuple per affected component.

    After dedupe_vdrs merges components sharing a CVE (#504/#527), a single
    entry can carry several affects refs while its transient purl_prefix,
    p_rich_tree and fixed_location fields describe only one of them. Expand
    every affected ref into its own console row — recomputing the dependency
    tree per ref — so the table (and depscan.txt) shows every affected
    component. Entries with a single (or no) affects ref keep using the
    entry-level fields unchanged.
    """
    affects = vdr.get("affects") or []
    if len(affects) <= 1:
        first = affects[0].get("ref") if affects and isinstance(affects[0], dict) else None
        return [(vdr.get("purl_prefix") or "", vdr.get("p_rich_tree"), None, first)]
    rating = (vdr.get("ratings") or [{}])[0]
    severity = rating.get("severity") or "unknown"
    vid = vdr.get("id") or ""
    rows = []
    for affects_entry in affects:
        ref = affects_entry.get("ref") or ""
        if not ref:
            continue
        _, p_rich_tree = pkg_sub_tree(
            ref,
            ref.replace(":", "/"),
            bom_dependency_tree,
            pkg_severity=severity,
            as_tree=True,
            extra_text=f":left_arrow: {vid}",
        )
        rows.append(
            (purl_prefix_from_ref(ref), p_rich_tree, affects_fix_version(affects_entry), ref)
        )
    if not rows:
        return [(vdr.get("purl_prefix") or "", vdr.get("p_rich_tree"), None, None)]
    return rows


def _replacement_for(purl, replacements) -> str:
    """The new name and version that replace the package ``purl`` names, or
    an empty string. ``replacements`` is keyed by comparable purl base."""
    return (replacements or {}).get(_split_purl(purl or "")[0], "")


def _fix_for(ref, version):
    """``version`` when it is for the platform of the component ``ref``
    names, or an empty string."""
    return version if not version or same_build(ref or "", str(version)) else ""


def _role_step(purl, roles, fix_version) -> str:
    """The next step for the scanned project itself or for a component that
    npm packages bundle, or an empty string for a dependency."""
    if roles is None or not purl:
        return ""
    if shipping := roles.bundled_in(purl):
        packages = ", ".join(
            f"{name.removeprefix('pkg:')} {version or ''}".strip()
            for name, version in map(_split_purl, shipping[:2])
        )
        if len(shipping) > 2:
            packages += f" and {len(shipping) - 2} more"
        wanted = f" that ships version {fix_version} or later" if fix_version else ""
        return f"Bundled in {packages}. Update that package to a release{wanted}, if there is one."
    if roles.is_project(purl):
        return "This is the scanned project itself. Move to a newer release of it."
    return ""


def generate_console_output(
    pkg_vulnerabilities,
    bom_dependency_tree,
    include_pkg_group_rows,
    options: VdrAnalysisKV,
    exploitability=None,
    replacements: Optional[Dict[str, str]] = None,
    roles: Optional[ComponentRoles] = None,
):
    """The console table of the entries and their package group rows.

    ``replacements`` names the new package and version of each renamed
    package, by its old name (see ``clusters.saved_replacements``).
    ``roles`` names the scanned project and the bundled components, whose
    next step is not the upgrade of a dependency.

    ``exploitability`` maps (advisory id, affects ref) to the graded
    assessment, so each component row of a merged entry shows its own grade.
    """
    # Each row mixes str ids, rich Tree renderables and severity strings.
    table_rows: List[List[Any]] = []
    purl_fixed_location = {}
    pkg_group_rows = defaultdict(list)
    for vdr in pkg_vulnerabilities:
        if vdr["bom-ref"] in include_pkg_group_rows:
            fix = _fix_for(vdr.get("matched_by"), vdr.get("fixed_location"))
            # Issue #519: matched_by is a transient field set during vuln
            # processing but can be absent after dedupe_vdrs collapses two
            # components into one VDR entry.
            pkg_group_rows[vdr["bom-ref"]].append(
                {
                    "id": vdr["id"],
                    "matched_by": vdr.get("matched_by", ""),
                    "fixed_location": fix,
                    "role_step": _role_step(vdr.get("matched_by"), roles, fix),
                    "replacement": _replacement_for(vdr.get("matched_by"), replacements),
                    "p_rich_tree": vdr.get("p_rich_tree"),
                    "cwes": vdr.get("cwes"),
                    "insights": vdr.get("insights"),
                    "description": vdr.get("description"),
                }
            )
        rating = (vdr.get("ratings") or [{}])[0]
        severity = f"""{"[bright_red]" if rating.get("severity", "").upper() == "CRITICAL" else ""}{markup_safe(rating.get("severity", "").upper())}"""
        score = f"""{"[bright_red]" if rating.get("severity", "").upper() == "CRITICAL" else ""}{markup_safe(rating.get("score", ""))}"""
        for purl_prefix, p_rich_tree, per_ref_fix, ref in _expanded_vuln_rows(
            vdr, bom_dependency_tree
        ):
            fixed_location = _fix_for(ref, per_ref_fix or vdr.get("fixed_location"))
            if not purl_fixed_location.get(purl_prefix) and fixed_location:
                purl_fixed_location[purl_prefix] = fixed_location
            table_rows.append(
                [
                    vdr["id"],
                    purl_prefix,
                    p_rich_tree,
                    vdr.get("insights"),
                    fixed_location or purl_fixed_location.get(purl_prefix),
                    severity,
                    score,
                    _exploitability_cell(vdr, ref, exploitability),
                ]
            )
    # Caption counts (id, affects ref) pairs so merged multi-component entries
    # (#527 follow-up) are not under-reported; the unique count is only shown
    # when the merge actually collapsed components.
    caption = f"Vulnerabilities count: {len(table_rows)}"
    if len(table_rows) != len(pkg_vulnerabilities):
        caption += f" ({len(pkg_vulnerabilities)} unique)"
    table = Table(
        title=f"Dependency Scan Results ({markup_safe(options.project_type.upper())})",
        box=box.DOUBLE_EDGE,
        header_style="bold magenta",
        show_lines=False,
        min_width=150,
        caption=caption,
    )
    for h in [
        "Dependency Tree" if len(bom_dependency_tree) > 0 else "CVE",
        "Insights",
        "Fix Version",
        "Severity",
        "Score",
        "Grade",
    ]:
        justify = "left"
        if h == "Score":
            justify = "right"
        table.add_column(header=h, justify=justify, vertical="top")
    # Attempt to group the packages before output
    grouped_purls = defaultdict(list)
    for row_idx, arow in enumerate(table_rows):
        grouped_purls[arow[1]].append(row_idx)
    # We can dim certain unimportant rows
    dimmable_severities = ("LOW",) if not pkg_group_rows else ("LOW", "MEDIUM")
    # sort the purls
    sorted_purls = sorted(grouped_purls.keys())
    for purl in sorted_purls:
        # sort based on cve in descending order; a CVE shared by several
        # components of the same package keeps its affects order
        row_indices = sorted(grouped_purls[purl], key=lambda i: table_rows[i][0], reverse=True)
        # One fix version per package group, shown on its top row only: the
        # best (highest) fix across every CVE and affected component in the
        # group, since remediating a package is a single upgrade to the top
        # fix. See discussion #527 follow-up.
        group_fixes = [table_rows[ridx][4] for ridx in row_indices if table_rows[ridx][4]]
        group_fix = max_version(group_fixes, purl=purl) if group_fixes else ""
        group_fix = _replacement_for(purl, replacements) or group_fix
        for i, ridx in enumerate(row_indices):
            arow = table_rows[ridx]
            # Reduce insights repetition
            insights = arow[3] if len(arow[3]) > 1 or i == 0 else []
            if i != 0:
                for ins_str in insights:
                    if "Used in" in ins_str or " dependency" in ins_str:
                        insights.remove(ins_str)
            table.add_row(
                arow[2],
                "\n".join(insights),
                f"[bold]{markup_safe(group_fix)}[/bold]" if i == 0 else "",
                arow[5],
                arow[6],
                markup_safe(arow[7]),
                end_section=(i == len(row_indices) - 1),
                style=Style(dim=True) if not arow[3] or arow[5] in dimmable_severities else None,
            )
    return pkg_group_rows, table


def exploitability_grade_stats(exploitability):
    """The grade distribution of the graded (advisory, component) pairs,
    most severe grade first, so it counts what the table's caption counts.

    ``exploitability`` is the per-pair map the grading step returned, or the
    findings of a scan directory (each with its own ``exploitability``). A
    scan that graded nothing reports {} and no line is printed for it.
    """
    values = exploitability.values() if isinstance(exploitability, dict) else exploitability
    counts = {}
    for item in values or []:
        if isinstance(item, dict) and "exploitability" in item:
            item = item.get("exploitability")
        grade = str(_grade_field(item, "grade")) if item else ""
        if grade:
            counts[grade] = counts.get(grade, 0) + 1
    return {
        grade: counts[grade]
        for grade in ("critical", "high", "moderate", "low", "shielded", "unassessed")
        if grade in counts
    }


def check_malware_cve(cve_list):
    if not cve_list:
        return False
    # Delegate to the single malware predicate in helpers so the MAL- prefix
    # fallback lives in one place. cve_list carries bare id strings, so each is
    # wrapped in a minimal dict to let is_malware_vuln apply its fallback path.
    for c in cve_list:
        if is_malware_vuln({"id": c}):
            return True
    return False


#: The value cdxgen gives the ``instrumentation`` identity of a package it
#: installed into a throwaway virtual environment to resolve a source
#: project's dependencies. That is a build step, not evidence that the package
#: ships inside a binary, so it does not mark the package as deployed.
CDXGEN_VENV_PREFIX = "cdxgen-venv-"


def find_next_steps(
    matched_by,
    cve_list,
    insights,
    fix_version,
    reached_purls,
    reached_services,
    endpoint_reached_purls,
    executable_purls,
    setuid_executable_purls,
    setgid_executable_purls,
    purl_identities,
    oci_props,
    matched_purls=None,
    replacement="",
    role_step="",
) -> Dict[str, Any]:
    """Pick the next step for one package and say which facts it rests on.

    ``matched_by`` is the package, usually without a version. ``matched_purls``
    holds the versioned purls the findings of that package are about; the
    reached, endpoint-reached and service sets are keyed by versioned purl, so
    they are looked up by these. Without it the lookup uses ``matched_by``.
    ``replacement`` is the package's new name and version when it was renamed
    and the old name has no version that resolves every finding.
    ``role_step`` is the step for a package that is no dependency: the scanned
    project, or a component that npm packages bundle.
    """
    # Understand about the source manifest, detection techniques, and confidences.
    identity_evidences = purl_identities.get(matched_by) or []
    src_files = []
    techniques = []
    confidences = []
    is_binary_detection = False
    for ident in identity_evidences:
        if not ident.get("methods"):
            continue
        for method in ident.get("methods"):
            technique = method.get("technique")
            if technique:
                techniques.append(technique)
                if method.get("value"):
                    if technique in (
                        "source-code-analysis",
                        "manifest-analysis",
                        "ast-fingerprint",
                        "filename",
                    ):
                        src_files.append(method.get("value"))
                    elif technique == "binary-analysis" or (
                        technique == "instrumentation"
                        and not str(method.get("value") or "").startswith(CDXGEN_VENV_PREFIX)
                    ):
                        is_binary_detection = True
            confidences.append(method.get("confidence", 0))
    average_confidence = int(sum(confidences) / len(confidences)) if confidences else 0
    next_step_str = ""
    is_exploitable = False
    has_exploits = False
    is_deployed = False
    is_flagged_cwe = False
    is_reachable = False
    is_endpoint_reachable = False
    possible_reachable_service = False
    container_escape_possible = (
        len(setuid_executable_purls) > 0 and len(setuid_executable_purls.keys()) > 0
    ) or (len(setgid_executable_purls) > 0 and len(setgid_executable_purls.keys()) > 0)
    # Check if there are any problematic environment variable that could lead to container escape
    if not container_escape_possible and oci_props:
        for k in oci_props.keys():
            if k in ("oci:image:env:LD_LIBRARY_PATH", "oci:image:env:LD_PRELOAD"):
                container_escape_possible = True
    insights_str = ""
    if insights:
        insights_str = "\n".join(insights) or ""
    unmaintained = INSIGHTS[UNMAINTAINED] in insights_str
    if "Exploitable" in insights_str:
        is_exploitable = True
    # "Exploits" is the capital of the Known Exploits labels; the fail-safe
    # label spells its exploits in lower case, so it is matched on its own.
    if "Exploits" in insights_str or "known exploits" in insights_str:
        has_exploits = True
    if "Deployed dependency" in insights_str or is_binary_detection:
        is_deployed = True
    if "Flagged weakness" in insights_str:
        is_flagged_cwe = True
    # The insights are the facts the table prints beside this advice, so a
    # finding they call reachable is never advised as if no flow was seen.
    if "Endpoint-Reachable" in insights_str:
        is_endpoint_reachable = is_reachable = True
    elif "Reachable" in insights_str:
        is_reachable = True
    lookup_purls = list(matched_purls or []) or [matched_by]
    if reached_purls and any(reached_purls.get(p) for p in lookup_purls):
        is_reachable = True
    if endpoint_reached_purls and any(endpoint_reached_purls.get(p) for p in lookup_purls):
        is_endpoint_reachable = True
    if reached_services and any(reached_services.get(p) for p in lookup_purls):
        possible_reachable_service = True
    # This is a very naive way of determining whether a CVE is for a malware or not
    # See https://github.com/AppThreat/vulnerability-db/issues/212 for an example of this being wrong.
    is_malware = check_malware_cve(cve_list)
    if is_malware:
        if is_reachable or is_endpoint_reachable:
            next_step_str = ":stop_sign: Malicious package that is also reachable! This is a [bold]top-priority security incident[/bold]."
        elif is_exploitable:
            next_step_str = ":stop_sign: Malicious package that is also exploitable! This is a [bold]top-priority security incident[/bold]."
        else:
            next_step_str = (
                ":stop_sign: Malicious package! This is a [bold]security incident[/bold]."
            )
    # Package has a number of CVEs.
    elif len(cve_list) > 5:
        if fix_version:
            next_step_str = f"With [magenta]{len(cve_list)}[/magenta] vulnerabilities, identify the challenges involved in updating this package to version '{markup_safe(fix_version)}'."
        else:
            next_step_str = f"With [magenta]{len(cve_list)}[/magenta] vulnerabilities, identify the challenges involved in updating this package. Carefully implement any necessary workarounds and validations to mitigate the issues."
        if has_exploits:
            next_step_str = f"{next_step_str} Prioritize rewriting the module to replace the library with a suitable alternative."
        elif is_exploitable:
            next_step_str = f"{next_step_str} With potentially exploitable CVEs present, care must be taken to manage the risks."
    elif is_exploitable:
        if container_escape_possible and (is_reachable or is_endpoint_reachable):
            if is_flagged_cwe:
                next_step_str = "[magenta]WARNING[/magenta]: depscan predicts a true [magenta]container escape[/magenta] by exploiting vulnerabilities in this package. Consider hardening the container image by removing executables with `setuid` and `setgid` bits."
            elif has_exploits:
                next_step_str = "[magenta]INFO[/magenta]: depscan predicts a potential [magenta]container escape[/magenta] by exploiting vulnerabilities in this package. Consider hardening the container image by removing executables with `setuid` and `setgid` bits."
            else:
                next_step_str = (
                    "Consider hardening the container image by removing unnecessary OS libraries."
                )
            if fix_version:
                next_step_str = f"{next_step_str} This is in addition to updating the package to version '{markup_safe(fix_version)}'."
        elif is_endpoint_reachable:
            next_step_str = "Try to make the CVEs unreachable by applying the necessary workarounds and validations. Check the framework documentation for any built-in support."
            if not fix_version:
                next_step_str = f"{next_step_str} Check alternative vulnerability databases for potential upgrade versions."
        elif is_reachable:
            next_step_str = "Try to make the CVEs non-reachable by adding the necessary workarounds and validations."
            if not fix_version:
                next_step_str = f"{next_step_str} Check alternative vulnerability databases for potential upgrade versions."
        elif fix_version:
            if has_exploits:
                next_step_str = f"Test with the available exploit payload, then repeat the tests after patching to version [bold]{markup_safe(fix_version)}[/bold]."
            else:
                next_step_str = f"Exploits are known for these CVEs, but depscan did not find a reachable flow to them. Update to version [bold]{markup_safe(fix_version)}[/bold]."
        else:
            next_step_str = (
                "Check the package’s issue tracker for available patches and workarounds."
            )
    elif is_deployed:
        if fix_version:
            next_step_str = "Check if the package can be maintained as a 'runtime' dependency instead of bundling."
        else:
            next_step_str = "Consider upgrading this package to the latest version or replacing it with a well-maintained alternative."
    elif is_flagged_cwe:
        if fix_version:
            if is_endpoint_reachable:
                next_step_str = f"Update to version '{markup_safe(fix_version)}'. Review the framework’s validation options used in the project to make the CVE unreachable."
            elif is_reachable:
                next_step_str = f"Update to version '{markup_safe(fix_version)}'."
            else:
                next_step_str = "Ignore this vulnerability if this CWE category is not relevant."
        elif possible_reachable_service:
            next_step_str = "Ignore this vulnerability if the package uses or interacts with an allow-listed service."
        else:
            next_step_str = "Consider replacing this package with a well-maintained alternative."
    elif fix_version:
        if possible_reachable_service:
            next_step_str = f"Coordinate with the library’s publisher or community to plan an update to version ‘{markup_safe(fix_version)}’ at your convenience."
        else:
            next_step_str = f"Update to version '{markup_safe(fix_version)}' and test for any functional defects."
    elif not unmaintained or len(cve_list) > 1:
        next_step_str = "depscan is unable to determine a fixed version. Refer to the project’s documentation and issue tracker for possible upgrade options."
    if unmaintained and not is_malware:
        next_step_str = f"{next_step_str} {REPLACE_ADVICE}".strip()
    if replacement and not is_malware:
        next_step_str = (
            f"Replace the package with [bold]{markup_safe(replacement)}[/bold], its new name, "
            "and test for any functional defects."
        )
    if role_step and not is_malware:
        next_step_str = markup_safe(role_step)
        if replacement:
            next_step_str += f" It continues as [bold]{markup_safe(replacement)}[/bold]."
    if not is_binary_detection and src_files:
        src_label = "Manifest locations" if len(src_files) > 1 else "Manifest file"
        next_step_str = f"""{next_step_str}\n\n[bold]{src_label}:[/bold]\n{NEWLINE.join(markup_safe(f) for f in src_files)}"""
    return {
        "next_step_str": next_step_str,
        "is_malware": is_malware,
        "is_exploitable": is_exploitable,
        "has_exploits": has_exploits,
        "is_deployed": is_deployed,
        "is_flagged_cwe": is_flagged_cwe,
        "is_reachable": is_reachable,
        "is_endpoint_reachable": is_endpoint_reachable,
        "possible_reachable_service": possible_reachable_service,
        "average_confidence": average_confidence,
        "is_binary_detection": is_binary_detection,
        "src_files": src_files,
    }


def summarize_priority_actions(
    matched_by_cves,
    matched_by_fixes,
    matched_by_insights,
    project_type,
    reached_purls,
    reached_services,
    endpoint_reached_purls,
    executable_purls,
    setuid_executable_purls,
    setgid_executable_purls,
    purl_identities,
    oci_props,
    matched_by_purls=None,
    matched_by_replacements=None,
    matched_by_role_steps=None,
):
    utable = Table(
        title=f"Top Priority ({markup_safe(project_type.upper())})",
        box=box.DOUBLE_EDGE,
        header_style="bold magenta",
        show_lines=True,
        min_width=150,
        caption=f"Prioritized count: {len(matched_by_cves.keys())}",
    )
    is_any_exploitable = False
    has_any_exploits = False
    is_any_reachable = False
    has_any_malware = False
    for h in ("Package", "Prioritized CVEs", "Fix Version", "Next Steps"):
        utable.add_column(header=h, vertical="top", max_width=100)
    for k, v in matched_by_cves.items():
        replacement = (matched_by_replacements or {}).get(k, "")
        next_step_analysis_obj = find_next_steps(
            k,
            v,
            matched_by_insights.get(k),
            matched_by_fixes.get(k),
            reached_purls,
            reached_services,
            endpoint_reached_purls,
            executable_purls,
            setuid_executable_purls,
            setgid_executable_purls,
            purl_identities,
            oci_props,
            (matched_by_purls or {}).get(k),
            replacement,
            (matched_by_role_steps or {}).get(k, ""),
        )
        if not has_any_malware and next_step_analysis_obj["is_malware"]:
            has_any_malware = True
        if not is_any_exploitable and next_step_analysis_obj["is_exploitable"]:
            is_any_exploitable = True
        if not has_any_exploits and next_step_analysis_obj["has_exploits"]:
            has_any_exploits = True
        if not is_any_reachable and (
            next_step_analysis_obj["is_reachable"]
            or next_step_analysis_obj["is_endpoint_reachable"]
        ):
            is_any_reachable = True
        # If we have a malware that is the sole priority
        if has_any_malware and not next_step_analysis_obj["is_malware"]:
            continue
        # Cut down the priorities further
        if (is_any_exploitable or has_any_exploits or is_any_reachable) and (
            not next_step_analysis_obj["is_exploitable"]
            and not next_step_analysis_obj["has_exploits"]
            and not next_step_analysis_obj["is_reachable"]
            and not next_step_analysis_obj["is_endpoint_reachable"]
        ):
            continue
        utable.add_row(
            markup_safe(k),
            markup_safe("\n".join(sorted(v, reverse=True))),
            f"[bold]{markup_safe(replacement or matched_by_fixes.get(k) or '')}[/bold]",
            next_step_analysis_obj["next_step_str"],
        )
    return utable


def output_priority_table(
    pkg_group_rows,
    options,
    reached_purls,
    reached_services,
    endpoint_reached_purls,
    executable_purls,
    setuid_executable_purls,
    setgid_executable_purls,
    purl_identities,
    oci_props,
):
    psection = Markdown(
        """
Prioritized Vulnerabilities
----------

The vulnerabilities below have been prioritized by depscan. Follow your team’s remediation workflow to address these findings.
    """,
        justify="left",
    )
    console = options.console
    console.print(psection)
    matched_by_cves = defaultdict(list)
    matched_by_fixes = defaultdict(str)
    matched_by_insights = defaultdict(set)
    matched_by_purls = defaultdict(set)
    matched_by_replacements = {}
    matched_by_role_steps: Dict[str, str] = {}
    for _, pkg_vuln_datas in pkg_group_rows.items():
        for c in pkg_vuln_datas:
            matched_by = c.get("matched_by", "").split("@")[0]
            # Keep tracking the identity evidences for non-versioned package names as well
            if c.get("matched_by") and purl_identities.get(c.get("matched_by")):
                purl_identities[matched_by] = purl_identities[c.get("matched_by")]
            matched_by_cves[matched_by].append(c.get("id"))
            if c.get("matched_by"):
                matched_by_purls[matched_by].add(c.get("matched_by"))
            matched_by_insights[matched_by].update(c.get("insights", []))
            if c.get("replacement"):
                matched_by_replacements[matched_by] = c["replacement"]
            # The step of a dependency wins where a package is both.
            step = c.get("role_step") or ""
            if matched_by_role_steps.setdefault(matched_by, step) and not step:
                matched_by_role_steps[matched_by] = ""
            fv = c.get("fixed_location")
            if fv and not matched_by_fixes.get(matched_by):
                matched_by_fixes[matched_by] = fv
    # Try and summarize the actions table
    utable = summarize_priority_actions(
        matched_by_cves,
        matched_by_fixes,
        matched_by_insights,
        options.project_type,
        reached_purls,
        reached_services,
        endpoint_reached_purls,
        executable_purls,
        setuid_executable_purls,
        setgid_executable_purls,
        purl_identities,
        oci_props,
        matched_by_purls,
        matched_by_replacements,
        matched_by_role_steps,
    )
    console.print()
    console.print(utable)
    console.print()


def output_priority_suggestions(
    counts,
    direct_purls,
    options: VdrAnalysisKV,
    pkg_group_rows,
    pkg_vulnerabilities,
    reached_purls,
    reached_services,
    endpoint_reached_purls,
    executable_purls,
    setuid_executable_purls,
    setgid_executable_purls,
    purl_identities,
    oci_props,
    table,
):
    should_return_early = False
    console = options.console
    if not console:
        return
    if counts.malicious_count:
        rmessage = "Malicious package found! Treat this as a security incident and follow your organization's playbook to remove this package from all affected applications."
        if counts.malicious_count > 1:
            rmessage = f"{counts.malicious_count} malicious packages found in this project! Treat this as a security incident and follow your organization's playbook to remove the packages from all affected applications."
        psection = Markdown(
            f"""
Malware Alert
----------

{rmessage}
    """,
            justify="left",
        )
        console.print(psection)
        console.print()

    # We have prioritized list. Summarize and return.
    if pkg_group_rows:
        output_priority_table(
            pkg_group_rows,
            options,
            reached_purls,
            reached_services,
            endpoint_reached_purls,
            executable_purls,
            setuid_executable_purls,
            setgid_executable_purls,
            purl_identities,
            oci_props,
        )
        if reached_purls or reached_services or endpoint_reached_purls:
            rsection, rtable = reached_purls_table(
                reached_purls, reached_services, endpoint_reached_purls
            )
            if rsection and rtable:
                console.print(rsection)
                console.print()
                console.print(rtable)
        should_return_early = True

    if pkg_vulnerabilities:
        console.print()
        if pkg_group_rows:
            if len(pkg_group_rows) > 1:
                vdr_intro = "The table below lists all vulnerabilities identified in this project. Use this information for your records, as not all vulnerabilities require immediate remediation."
            else:
                if counts.malicious_count:
                    return
                vdr_intro = "The table below lists all vulnerabilities identified in this project."
        else:
            vdr_intro = "The table below lists all vulnerabilities identified in this project. Review and triage the information to identify any critical vulnerabilities."
        psection = Markdown(
            f"""
Vulnerability Disclosure Report
----------

{vdr_intro}
    """,
            justify="left",
        )
        console.print(psection)
        console.print()
        console.print(table)
        console.print()

    if should_return_early:
        return

    if options.scoped_pkgs or counts.has_exploit_count:
        rmessage = ""
        if not counts.pkg_attention_count and counts.has_exploit_count:
            if counts.has_reachable_exploit_count:
                rmessage = (
                    f":point_right: [magenta]{counts.has_reachable_exploit_count}"
                    f"[/magenta] out of {len(pkg_vulnerabilities)} vulnerabilities "
                    f"have [dark magenta]reachable[/dark magenta] exploits and require your ["
                    f"magenta]immediate[/magenta] attention."
                )
            if not counts.has_os_packages:
                if not options.scoped_pkgs:
                    rmessage += (
                        "\nNOTE: Package usage analysis was not performed for this project."
                    )
            else:
                rmessage += "\n:scissors: Consider trimming this image by removing any unwanted packages, or use a slim base image instead."
                if counts.distro_packages_count and counts.distro_packages_count < len(
                    pkg_vulnerabilities
                ):
                    if len(pkg_vulnerabilities) > max_distro_vulnerabilities:
                        rmessage += "\nNOTE: Check if the base image or the kernel version used is End-of-Life (EOL)."
                    else:
                        rmessage += (
                            f"\nNOTE: [magenta]{counts.distro_packages_count}"
                            f"[/magenta] distro-specific vulnerabilities "
                            f"out of {len(pkg_vulnerabilities)} could be prioritized "
                            f"for updates."
                        )
                if counts.has_redhat_packages:
                    rmessage += """\nNOTE: Vulnerabilities in RedHat packages with the status "out of support" or "won't fix" are excluded from the results."""
                if counts.has_ubuntu_packages:
                    rmessage += """\nNOTE: Vulnerabilities in Ubuntu packages with the status "DNE" or "needs-triaging" are excluded from the results."""
            if rmessage:
                console.print(
                    Panel(
                        rmessage,
                        title="Recommendation",
                        expand=False,
                    )
                )
        elif counts.pkg_attention_count:
            if counts.has_reachable_exploit_count:
                rmessage = (
                    f":point_right: Prioritize the [magenta]{counts.has_reachable_exploit_count}"
                    f"[/magenta] [bold magenta]reachable[/bold magenta] vulnerabilities with known exploits."
                )
            elif counts.has_exploit_count:
                rmessage = (
                    f":point_right: Prioritize the [magenta]{counts.has_exploit_count}"
                    f"[/magenta] vulnerabilities with known exploits."
                )
            else:
                rmessage = (
                    f":point_right: [info]{counts.pkg_attention_count}"
                    f"[/info] out of {len(pkg_vulnerabilities)} vulnerabilities "
                    f"requires your attention."
                )
            if counts.fix_version_count:
                if counts.fix_version_count == counts.pkg_attention_count:
                    rmessage += (
                        "\n:white_heavy_check_mark: You can update ["
                        "bright_green]all[/bright_green] the "
                        "packages using the mentioned fix version to "
                        "remediate."
                    )
                else:
                    v_text = (
                        "vulnerability" if counts.fix_version_count == 1 else "vulnerabilities"
                    )
                    rmessage += (
                        f"\nYou can remediate [bright_green]"
                        f"{counts.fix_version_count}[/bright_green] "
                        f"{v_text} "
                        f"by updating the packages using the fix "
                        f"version :thumbsup:"
                    )
            console.print(
                Panel(
                    rmessage,
                    title="Recommendation",
                    expand=False,
                )
            )
        elif counts.critical_count:
            console.print(
                Panel(
                    f":white_medium_small_square: Review the [magenta]{counts.critical_count}"
                    f"[/magenta] critical vulnerabilities confirmed by the "
                    f"vendor.",
                    title="Recommendation",
                    expand=False,
                )
            )
        else:
            if counts.has_os_packages:
                rmessage = (
                    ":white_medium_small_square: Prioritize any vulnerabilities in libraries such "
                    "as glibc, openssl, openssh, or libcurl.\nAdditionally, "
                    "review the vulnerabilities with 'Flagged weakness' under insights."
                )
                rmessage += (
                    "\nVulnerabilities in Linux Kernel packages can "
                    "be usually ignored in containerized "
                    "environments as long as the vulnerability "
                    "doesn't lead to any 'container-escape' type "
                    "vulnerabilities."
                )
                if counts.has_redhat_packages:
                    rmessage += """\nNOTE: Vulnerabilities in RedHat packages
                    with status "out of support" or "won't fix" are excluded
                    from this result."""
                if counts.has_ubuntu_packages:
                    rmessage += """\nNOTE: Vulnerabilities in Ubuntu packages
                    with status "DNE" or "needs-triaging" are excluded from
                    this result."""
                console.print(Panel(rmessage, title="Recommendation"))
            else:
                rmessage = ":white_check_mark: No package requires immediate attention."
                if reached_purls:
                    rmessage = ":white_check_mark: No packages require immediate attention, as the major vulnerabilities are neither reachable nor exploitable."
                elif direct_purls:
                    rmessage = ":white_check_mark: No packages require immediate attention, as the major vulnerabilities are only present in dev packages and indirect dependencies."
                if rmessage:
                    console.print(
                        Panel(
                            rmessage,
                            title="Recommendation",
                            expand=False,
                        )
                    )
    elif counts.critical_count:
        if not pkg_group_rows:
            console.print(
                Panel(
                    f":white_medium_small_square: Review the [magenta]{counts.critical_count}"
                    f"[/magenta] critical vulnerabilities confirmed by the vendor.",
                    title="Recommendation",
                    expand=False,
                )
            )
    else:
        console.print(
            Panel(
                ":white_check_mark: No package requires immediate attention.",
                title="Recommendation",
                expand=False,
            )
        )
    if reached_purls or reached_services or endpoint_reached_purls:
        rsection, rtable = reached_purls_table(
            reached_purls, reached_services, endpoint_reached_purls
        )
        if rsection and rtable:
            console.print()
            console.print(rsection)
            console.print()
            console.print(rtable)
            console.print()


def summary_stats(results):
    """
    Generate summary stats

    :param results: List of scan results objects with severity attribute.
    :return: A dictionary containing the summary statistics for the severity
    levels of the vulnerabilities in the results list.
    """
    if not results:
        return {}
    summary = {
        "UNSPECIFIED": 0,
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0,
        "CRITICAL": 0,
    }

    for i in results:
        ratings = i.get("ratings")
        if ratings:
            sev = ratings[0].get("severity", "").upper()
            if not sev:
                sev = "UNSPECIFIED"
            summary[sev] += 1

    return summary


def licenses_risk_table(project_type, licenses_results, license_report_file=None):
    """
    Analyze package licenses

    The report file, when one is given, is written whenever the analysis
    ran, as a JSON array that holds no rows when every license was clean or
    no package carried license data at all; the empty array is how an
    assessed-clean license scan stays distinguishable from one that never
    ran, and the file stays valid JSON.

    :param project_type: Project type
    :param licenses_results: A dict with the license results for each package.
    :param license_report_file: Output filename for the license report.
    :return: The summary table, or None when there is nothing to show in it.
    """
    if not licenses_results:
        if license_report_file:
            file_write(license_report_file, "[]")
        return None
    table = Table(
        title=f"License Scan Summary ({markup_safe(project_type)})",
        box=box.DOUBLE_EDGE,
        header_style="bold magenta",
        min_width=150,
    )
    headers = ["Package", "Version", "License Id", "License conditions"]
    for h in headers:
        table.add_column(header=h)
    report_data = []
    for pkg, ll in licenses_results.items():
        pkg_ver = pkg.split("@")
        for lic in ll:
            if not lic:
                data = [*pkg_ver, "Unknown license"]
                table.add_row(*(markup_safe(cell) for cell in data))
                report_data.append(dict(zip(headers, data)))
            elif lic["condition_flag"]:
                conditions_str = ", ".join(lic["conditions"])
                if "http" not in conditions_str:
                    conditions_str = (
                        conditions_str.replace("--", " for ").replace("-", " ").title()
                    )
                license_id = lic["spdx-id"]
                # The table cell colours the licenses that carry
                # conditions; the report file holds the plain id.
                display_id = "{}{}".format(
                    (
                        "[cyan]"
                        if "GPL" in license_id
                        or "CC-BY-" in license_id
                        or "Facebook" in license_id
                        or "WTFPL" in license_id
                        else ""
                    ),
                    markup_safe(license_id),
                )
                table.add_row(
                    *(markup_safe(cell) for cell in pkg_ver),
                    display_id,
                    markup_safe(conditions_str),
                )
                report_data.append(dict(zip(headers, [*pkg_ver, license_id, conditions_str])))
    # Write the report whenever the analysis ran: empty when no package
    # matched, so an assessed-clean license scan is distinguishable from one
    # that matched nothing.
    if license_report_file:
        file_write(license_report_file, json.dumps(report_data, indent=2))
    return table


def reached_purls_table(reached_purls, reached_services, endpoint_reached_purls):
    rpurls = endpoint_reached_purls or reached_purls
    sorted_reached_purls = sorted(
        ((value, key) for (key, value) in rpurls.items()),
        reverse=True,
    )[:3]
    sorted_reached_dict = OrderedDict((k, v) for v, k in sorted_reached_purls)
    rsection = Markdown(
        """
Proactive Measures
------------------

Below are the top reachable packages identified by depscan. Set up alerts and notifications to actively monitor them for new vulnerabilities and exploits.

    """,
        justify="left",
    )
    rtable = Table(
        title=":collision: Top Endpoint-Reachable Packages"
        if endpoint_reached_purls
        else "Top Reachable Packages",
        box=box.DOUBLE_EDGE,
        header_style="bold magenta",
        show_lines=True,
    )
    for h in ("Package", "Reachable Flows"):
        rtable.add_column(header=h, vertical="top")
    for k, v in sorted_reached_dict.items():
        rtable.add_row(
            markup_safe(k),
            "[italic]Predicted[/italic]" if v < 5 else f"[magenta]{str(v)}[/magenta]",
        )
    return rsection, rtable
