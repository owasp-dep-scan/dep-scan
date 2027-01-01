from vdb.lib import VulnerabilityOccurrence

from analysis_lib import Counts, VdrAnalysisKV, VDRResult, XBOMAnalyzer
from analysis_lib.component_roles import ComponentRoles
from analysis_lib.endpoints import is_endpoint_filterable
from analysis_lib.findings.build import build_vuln_findings
from analysis_lib.findings.clusters import record_replacements, saved_replacements
from analysis_lib.findings.decisions import alias_map_from_vulns
from analysis_lib.findings.exploitability import annotate_exploitability
from analysis_lib.findings.focus_rules import annotate_vdr_prioritized
from analysis_lib.helpers import is_malware_vuln
from analysis_lib.matchbasis import MatchBasisMap
from analysis_lib.merge import dedupe_vdrs, remove_extra_metadata
from analysis_lib.output import generate_console_output, output_priority_suggestions
from analysis_lib import search
from analysis_lib.packages import (
    get_all_lifecycle_pkgs,
    get_lifecycle_pkgs,
    retrieve_bom_dependency_tree,
    retrieve_oci_properties,
)
from analysis_lib.prioritize import analyze_cve_vuln, process_vuln_occ, vuln_meets_severity
from analysis_lib.purls import comparable_purl
from analysis_lib.search import build_search_filters, find_vulns
from analysis_lib.suggestions import make_version_suggestions


def predict_optionals(prebuild_purls, build_purls, postbuild_purls, optional_pkgs):
    for prepurl in prebuild_purls.keys():
        if prepurl in optional_pkgs:
            continue
        if prepurl not in build_purls and prepurl not in postbuild_purls:
            optional_pkgs.append(prepurl)


def _without_malware_of_any_version(rows, projects, logger):
    """``rows`` without the malware records that condemn every version of a
    package named like the scanned project.

    Such a record is about an impostor that was removed from the registry.
    Attackers pick the names of private projects for them, so a match by name
    says nothing about the project itself. A record that names versions is
    kept, and so is any match of a listed component."""
    if not projects:
        return rows
    kept, left_out = [], set()
    for row in rows or []:
        if (
            isinstance(row, dict)
            and comparable_purl(str(row.get("matched_by") or "")) in projects
            and is_malware_vuln(row)
            and str(row.get("matching_vers") or "").split("/", 1)[-1] in ("*", ">=0", ">=0.0.0")
        ):
            left_out.add(f"{row.get('cve_id') or row.get('id')} ({row['matched_by']})")
        else:
            kept.append(row)
    if left_out and logger:
        logger.warning(
            "The scanned project has the name of a package that the database lists as "
            "malware in every version: %s. No finding is reported, because the project is not "
            "installed from the registry. Do not install a package of that name.",
            ", ".join(sorted(left_out)),
        )
    return kept


class VDRAnalyzer(XBOMAnalyzer):
    """
    CycloneDX VDR Analyzer
    """

    def process(self) -> VDRResult:
        options: VdrAnalysisKV = self.vdr_options
        # Are we dealing with empty everything
        if not options.bom_file and not options.pkg_list and not options.bom_dir:
            if options.logger:
                options.logger.debug("The BOM file and package list were empty.")
            return VDRResult(success=False, pkg_vulnerabilities=None)
        pkg_list = options.pkg_list or []
        (
            prebuild_purls,
            build_purls,
            postbuild_purls,
            executable_purls,
            setuid_executable_purls,
            setgid_executable_purls,
            purl_identities,
        ) = {}, {}, {}, {}, {}, {}, {}
        if options.bom_dir or (options.bom_files and not options.bom_file):
            (
                prebuild_purls,
                build_purls,
                postbuild_purls,
                executable_purls,
                setuid_executable_purls,
                setgid_executable_purls,
                purl_identities,
            ) = get_all_lifecycle_pkgs(options.bom_dir, bom_files=options.bom_files)
        elif options.bom_file:
            (
                prebuild_purls,
                build_purls,
                postbuild_purls,
                executable_purls,
                setuid_executable_purls,
                setgid_executable_purls,
                purl_identities,
            ) = get_lifecycle_pkgs(options.bom_file)
        options.prebuild_purls = prebuild_purls
        options.build_purls = build_purls
        options.postbuild_purls = postbuild_purls
        if not pkg_list:
            if options.logger:
                options.logger.debug("The package list was empty.")
            return VDRResult(success=False, pkg_vulnerabilities=None)
        not_package_versions = [pkg for pkg in pkg_list if search.version_source_not_package(pkg)]
        roles = options.component_roles or ComponentRoles()
        listed = {comparable_purl(p["purl"]) for p in pkg_list if isinstance(p.get("purl"), str)}
        project_only = {key: root for key, root in roles.projects.items() if key not in listed}
        if not_package_versions:
            # blint states, per component, when the version it carries is an
            # assembly or file version rather than the package version the
            # advisories name. None of those components is searched, and
            # none is counted as looked up: each is recorded on the database
            # coverage (manifest and console) as not matched, so the result
            # never reads as checked and clean for them.
            pkg_list = [pkg for pkg in pkg_list if not search.version_source_not_package(pkg)]
            if options.database_coverage is not None:
                options.database_coverage.note_not_package_version_components(not_package_versions)
            if options.database_coverage is None:
                search.LOG.warning(
                    "%d component(s) were not matched against advisories: their version "
                    "is an assembly or file version, not a package version",
                    len(not_package_versions),
                )
            if options.logger:
                options.logger.info(
                    "%d component(s) were not matched against advisories: their version_source "
                    "is not a package version (assembly or file version); %s",
                    len(not_package_versions),
                    ", ".join(
                        str(pkg.get("purl") or pkg.get("name") or "unnamed")
                        for pkg in not_package_versions[:5]
                    ),
                )
        # The scanned project is matched like a component, but never counts as
        # one: a scan without components still reports that it found none.
        pkg_list = [*pkg_list, *project_only.values()]
        if options.database_coverage is not None:
            # Every component the search is about to look up, versionless
            # ones included, is recorded against the database first: one of
            # a type no data covers is not assessed, and one a lagging shard
            # answers carries the freshness caveat whether it matches or not.
            options.database_coverage.record_components(pkg_list)
        vdb_results, pkg_aliases, purl_aliases = find_vulns(
            options.project_type,
            pkg_list,
            options.fuzzy_search,
            options.search_order,
            build_search_filters(options),
            coverage_sink=options.database_coverage,
        )
        vdb_results = _without_malware_of_any_version(vdb_results, project_only, options.logger)
        options.pkg_aliases = pkg_aliases
        options.purl_aliases = purl_aliases
        if not vdb_results:
            if options.logger:
                if options.search_order and options.search_order != "pcu":
                    if not options.fuzzy_search:
                        options.logger.info(
                            "No vulnerabilities found. Try using a different search order and enabling fuzzy search. Example: pass the arguments `--fuzzy-search --search-order pcu`"
                        )
                    else:
                        options.logger.info(
                            "No vulnerabilities found. Try using a different search order. Example: pass the arguments `--search-order cpu`"
                        )
            return VDRResult(success=False, pkg_vulnerabilities=None)
        pkg_vulnerabilities = []
        pkg_group_rows = {}
        direct_purls = options.direct_purls or {}
        reached_purls = options.reached_purls or {}
        reached_services = options.reached_services or {}
        endpoint_reached_purls = options.endpoint_reached_purls or {}
        required_pkgs = options.scoped_pkgs.get("required", [])
        optional_pkgs = options.scoped_pkgs.get("optional", [])
        # Can we identify more optional packages?
        if prebuild_purls and build_purls:
            predict_optionals(prebuild_purls, build_purls, postbuild_purls, optional_pkgs)
        # Retrieve any dependency tree from the SBOM
        # This logic could be improved to retrieve multiple matching dependency trees
        bom_dependency_tree = retrieve_bom_dependency_tree(
            options.bom_file, options.bom_dir, bom_files=options.bom_files
        )
        # OCI properties will give us information about the container layer
        # Can we do anything clever with this information?
        oci_props = retrieve_oci_properties(
            options.bom_file, options.bom_dir, bom_files=options.bom_files
        )
        oci_product_types = oci_props.get("oci:image:componentTypes", "")
        counts = Counts()
        include_pkg_group_rows = set()
        likely_false_positive = False
        if options.init_results:
            vdb_results = vdb_results + options.init_results
        added_results = {}
        # The match basis of every (advisory id, affects ref) pair, read
        # from each analysed row, which carries the prefixes of every
        # database row of its group (see normalize.dedup): the filter on
        # repeated (advisory, fix, component) keys below and dedupe_vdrs
        # drop or merge entries, so neither could still tell which locators
        # answered.
        match_basis = MatchBasisMap()
        for vuln_occ_dict in vdb_results:
            if not vuln_occ_dict:
                continue
            if isinstance(vuln_occ_dict, VulnerabilityOccurrence):
                # To reduce duplicates, this function is not enhanced to support the new analysis algorithms.
                # This results in quality loss when working with VDB 5-style remote audit results.
                counts, add_to_pkg_group_rows, vuln = process_vuln_occ(
                    bom_dependency_tree,
                    direct_purls,
                    oci_product_types,
                    optional_pkgs,
                    options,
                    reached_purls,
                    required_pkgs,
                    vuln_occ_dict.to_dict(),
                    counts,
                )
            else:
                # A database row that names no component cannot become an
                # affects ref: the CycloneDX schema rejects the empty string
                # such a row used to leave behind. Skip it and keep count.
                if not str(vuln_occ_dict.get("matched_by") or "").strip():
                    counts.no_matched_by_count += 1
                    continue
                # All our focus has gone into this particular method.
                counts, vuln, add_to_pkg_group_rows, likely_false_positive = analyze_cve_vuln(
                    vuln_occ_dict,
                    reached_purls,
                    direct_purls,
                    reached_services,
                    endpoint_reached_purls,
                    optional_pkgs,
                    required_pkgs,
                    prebuild_purls,
                    build_purls,
                    postbuild_purls,
                    purl_identities,
                    bom_dependency_tree,
                    counts,
                    usage_not_assessed=options.usage_not_assessed,
                )
                for affect in vuln.get("affects") or []:
                    for prefix in vuln.get("match_prefixes") or [vuln.get("purl_prefix")]:
                        match_basis.add(
                            str(vuln.get("id") or ""),
                            str(affect.get("ref") or "") if isinstance(affect, dict) else "",
                            vuln.get("matched_by"),
                            prefix,
                            vuln.get("match_via"),
                        )
                # When multiple BOMs are scanned, we might end up with duplicate vulns
                # This section attempts to filter the results further.
                # This is similar to normalize.py -> dedup method, which no longer works
                # Issue #527: key on the affected component (bom-ref embeds the
                # matched purl) as well, so distinct components hit by the same CVE
                # survive this filter and reach dedupe_vdrs, which merges them into a
                # single VDR entry carrying every affects ref. Only exact duplicates
                # of the same (CVE, fix version, component) are filtered here.
                vid = vuln.get("id")
                fixed_location = vuln.get("fixed_location") or ""
                bom_ref = vuln.get("bom-ref") or ""
                if vid:
                    key = f"{vid}|{fixed_location}|{bom_ref}"
                    if added_results.get(key):
                        likely_false_positive = True
                    else:
                        added_results[key] = True
            # Surface false positive results only in fuzzy search mode
            if vuln and (not likely_false_positive or options.fuzzy_search):
                pkg_vulnerabilities.append(vuln)
            if add_to_pkg_group_rows:
                include_pkg_group_rows.add(vuln.get("bom-ref"))
            # If the user doesn't want any table output return quickly
        if counts.no_matched_by_count and options.logger:
            # The matching stage's manifest entry records this count.
            options.logger.debug(
                "Skipped %d vulnerability match(es) whose matched_by named no "
                "component; the VDR carries no affects ref for them.",
                counts.no_matched_by_count,
            )
        if options.suggest_mode:
            pkg_vulnerabilities = make_version_suggestions(
                pkg_vulnerabilities, options.project_type, roles=options.component_roles
            )
        pkg_vulnerabilities = dedupe_vdrs(pkg_vulnerabilities)
        # Apply depscan's own --severity floor. The vdb push-down filter only
        # fires on the extended DB, so this gate keeps --severity meaningful on
        # the default DB and is authoritative for the final VDR either way.
        if options.severity:
            pkg_vulnerabilities = [
                v for v in pkg_vulnerabilities if vuln_meets_severity(v, options.severity)
            ]
        # Grade the exploitability of every entry before anything renders or
        # writes it, so the console table, the VDR file and the findings
        # document all show the same assessment.
        exploitability = annotate_exploitability(
            pkg_vulnerabilities, options.exploitability_inputs
        )
        # Build the findings the scan reports from the entries the analysis
        # accepted: one finding per advisory and affected component, with
        # the assessment and the evidence ids the axes rest on. Everything
        # downstream - the findings file, the VDR file, SARIF and VEX -
        # reads these; nothing converts the VDR back into findings.
        findings = build_vuln_findings(pkg_vulnerabilities, exploitability, options, match_basis)
        # The focus rules and the gate count the checked new name of a renamed
        # package as a fix, so it is on the findings before they read them.
        record_replacements(
            findings,
            vulns=pkg_vulnerabilities,
            alias_map=alias_map_from_vulns(pkg_vulnerabilities),
        )
        # Set depscan:prioritized from the focus rules in force so the VDR
        # property and the focus document agree; the rules are evaluated on
        # the findings the analysis just built, the documents the findings
        # file carries.
        candidate_refs = annotate_vdr_prioritized(
            pkg_vulnerabilities,
            options.focus_rules,
            findings=findings,
        )
        include_pkg_group_rows = {
            ref
            for ref in candidate_refs
            if not any(
                is_endpoint_filterable(str(a.get("ref") or ""))
                for v in pkg_vulnerabilities
                if v.get("bom-ref") == ref
                for a in (v.get("affects") or [])
                if isinstance(a, dict)
            )
        }
        # Should we print the vulnerability table
        if not options.no_vuln_table:
            pkg_group_rows, table = generate_console_output(
                pkg_vulnerabilities,
                bom_dependency_tree,
                include_pkg_group_rows,
                options,
                exploitability,
                # The table follows --no-suggest, as the VDR text does.
                saved_replacements(findings) if options.suggest_mode else None,
                options.component_roles,
            )
            output_priority_suggestions(
                counts,
                direct_purls,
                options,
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
            )
        return VDRResult(
            success=True,
            pkg_vulnerabilities=remove_extra_metadata(pkg_vulnerabilities),
            findings=findings,
            prioritized_pkg_vuln_trees=pkg_group_rows,
            reached_purls=reached_purls,
            reached_services=reached_services,
            endpoint_reached_purls=endpoint_reached_purls,
            purl_identities=purl_identities,
            exploitability=exploitability,
            rows_without_component=counts.no_matched_by_count,
        )
