"""The one builder of vulnerability and malware findings.

Every vulnerability or malware finding dep-scan reports is built here, once,
from a matched advisory and the affected component it hit: the scan's
findings document, the VDR writer, the focus rules and the triage
annotation all read the same objects. The category is decided here -
``malware`` for a malicious advisory, ``vulnerability`` for the rest - so no
downstream reader re-derives it from a property.

One finding per advisory and component. A VDR entry carries one advisory and
the ``affects`` refs of every component it hits; each (advisory, component)
pair becomes a finding of its own, so the fingerprint can key on the
component and suppressions stay per package. The fingerprint has no source
location because a vulnerable package is declared by a manifest, not by a
line of code; the declaring path is not recoverable from a matched advisory
today, so the id's file component stays empty, which the fingerprint
documents as the shared-id case for repeated copies of one package.
"""

import re
from typing import Any, Dict, List, Optional, Tuple

from analysis_lib.component_roles import ComponentRoles
from analysis_lib.findings.fingerprint import finding_fingerprint
from analysis_lib.findings.model import (
    Coverage,
    CoverageReason,
    Exploitability,
    Finding,
    FindingProperty,
    Fix,
    Producer,
    Reference,
)
from analysis_lib.helpers import is_malware_vuln
from analysis_lib.notices import INFORMATIONAL_PROPERTY

#: The capability a finding's coverage names when the usage evidence its
#: presence axis reads was not assessed.
PRESENCE_USAGE_CAPABILITY = "presence:usage"

#: The capability a finding's coverage names when the vulnerability database
#: could not answer for the component, or answers for it from stale data.
DATABASE_MATCHING_CAPABILITY = "vulnerabilities"

#: The property that carries an entry's plain insights, joined into one
#: value by the backslash-n the writers keep.
INSIGHTS_PROPERTY = "depscan:insights"

# The severity names the finding schema publishes. CycloneDX also has none,
# which means no impact; the schema's nearest value is info.
_SEVERITY_ALIASES = {"none": "info", "unspecified": "unknown", "": "unknown"}

# CycloneDX severity names, most severe first, with the score as the tie
# breaker of last resort.
_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "none", "unknown")


def highest_severity(vuln: Dict[str, Any]) -> str:
    """The most severe rating of a matched advisory, greatest score among
    equals.

    Ratings the finding schema does not publish, CycloneDX ``none`` among
    them, map to their nearest published name; an advisory without ratings
    is ``unknown``, never dropped.
    """
    best = None
    best_key = None
    for rating in vuln.get("ratings") or []:
        if not isinstance(rating, dict):
            continue
        name = str(rating.get("severity") or "").strip().lower()
        name = _SEVERITY_ALIASES.get(name, name)
        if name not in _SEVERITY_ORDER:
            name = "unknown"
        score = rating.get("score")
        numeric = (
            score if isinstance(score, (int, float)) and not isinstance(score, bool) else None
        )
        key = (
            -_SEVERITY_ORDER.index(name),
            numeric is not None,
            numeric if numeric is not None else -1.0,
        )
        if best_key is None or key > best_key:
            best, best_key = name, key
    return best or "unknown"


def _fixed_versions(vuln: Dict[str, Any], component_ref: str) -> List[str]:
    """The versions that resolve the matched advisory for ``component_ref``.

    ``fixed_location`` is the version the scan suggests; the ``unaffected``
    versions on the affects entries are the fixes the advisory names. An
    entry merged from several components keeps one ``fixed_location`` for all
    of them, so there only the component's own affects entry counts, when it
    has one: the fix of another package or release line is no fix for it.
    """
    versions: List[str] = []
    affects = [a for a in vuln.get("affects") or [] if isinstance(a, dict)]
    own = [a for a in affects if a.get("ref") == component_ref]
    if own and len(affects) > len(own):
        affects = own
    elif (fixed := vuln.get("fixed_location")) and fixed != "*":
        versions.append(str(fixed))
    for affect in affects:
        for version in affect.get("versions") or []:
            if (
                isinstance(version, dict)
                and version.get("status") == "unaffected"
                and version.get("version")
                and version["version"] not in versions
                and version["version"] != "*"
            ):
                versions.append(str(version["version"]))
    return versions


#: The properties the analysis measures for one component. An entry that
#: merges several components holds the values of all of them.
COMPONENT_PROPERTIES = frozenset(
    {
        "depscan:prioritized",
        INSIGHTS_PROPERTY,
        "depscan:usage_data",
        "depscan:direct",
        "depscan:endpoint_reached",
        "depscan:deployed",
        INFORMATIONAL_PROPERTY,
    }
)


def _properties(
    vuln: Dict[str, Any], component_ref: str, exploitability: Optional[Exploitability]
) -> Optional[List[FindingProperty]]:
    """The dep-scan extension properties of one finding: the insights and the
    usage facts of its own component, the intelligence facts of the advisory,
    and its own assessment. The selectors and the focus rules read them."""
    from analysis_lib.findings.exploitability import PROPERTY_PREFIX, exploitability_properties

    entry = [
        prop
        for prop in vuln.get("properties") or []
        if isinstance(prop, dict)
        and prop.get("name")
        and not str(prop["name"]).startswith(PROPERTY_PREFIX)
    ]
    own = (vuln.get("component_properties") or {}).get(component_ref)
    if own is not None:
        entry = [prop for prop in own if prop.get("name") in COMPONENT_PROPERTIES] + [
            prop for prop in entry if prop["name"] not in COMPONENT_PROPERTIES
        ]
    if exploitability is not None:
        entry += exploitability_properties(exploitability)
    return [
        FindingProperty(name=str(prop["name"]), value=str(prop.get("value") or ""))
        for prop in entry
    ] or None


def finding_category(vuln: Dict[str, Any]) -> str:
    """The finding category of a matched advisory: ``malware`` for a
    malware advisory, ``vulnerability`` otherwise.

    A malware advisory has a ``MAL-`` id, or carries the ``Malicious``
    insight the analysis writes when the vulnerability database flags the
    record as malware (the extended database does so for advisories with
    other ids too).
    """
    if is_malware_vuln(vuln):
        return "malware"
    for prop in vuln.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") == INSIGHTS_PROPERTY:
            if "Malicious" in re.split(r"\\n|\n", str(prop.get("value") or "")):
                return "malware"
    return "vulnerability"


def _references(vuln: Dict[str, Any]) -> Optional[List[Reference]]:
    """The advisory links of the entry, typed as advisories."""
    refs = []
    seen = set()
    for advisory in vuln.get("advisories") or []:
        if not isinstance(advisory, dict):
            continue
        url = str(advisory.get("url") or "").strip()
        if url and url not in seen:
            seen.add(url)
            refs.append(Reference(url=url, type="advisory"))
    return refs or None


def _cwes(vuln: Dict[str, Any]) -> Optional[List[int]]:
    cwes = []
    for cwe in vuln.get("cwes") or []:
        try:
            number = int(cwe)
        except (TypeError, ValueError):
            continue
        if number not in cwes:
            cwes.append(number)
    return cwes or None


def finding_from_entry(
    vuln: Dict[str, Any],
    component_ref: str,
    *,
    producer_name: str = "dep-scan",
    producer_version: str,
    exploitability: Optional[Exploitability] = None,
    evidence: Optional[List[str]] = None,
    usage_not_assessed: Optional[str] = None,
    database_coverage=None,
    match_basis: Optional[Dict[str, Any]] = None,
    roles: Optional[ComponentRoles] = None,
) -> Finding:
    """One finding for one advisory of a matched entry hitting one
    component.

    ``component_ref`` is the ``affects`` ref, a package URL with a version.
    The finding's category is :func:`finding_category` of the entry, the
    one decision of what a vulnerability finding is. It carries the
    advisory id as its rule, the entry's most severe rating, the versions
    named as fixes and the dep-scan extension properties; its id is the
    line-free fingerprint of the pair. ``evidence`` names the ids of the
    records that set the finding's axes. ``usage_not_assessed`` is why
    usage evidence of the package in a BOM of the scan was not assessed.
    Whenever the map has an entry for the finding's purl, the coverage
    carries it, proven presence included: a finding that graded on another
    BOM's records still names the BOM that was not read, and a ``likely``
    or ``unlikely`` presence never reads as usage measured and not found.
    The finding itself stays assessed: the database match ran.

    ``match_basis`` is the match this finding rests on, when a database
    match produced it: ``matched_by``, the purl the search was asked for
    as the BOM spells it, ``purl_prefixes``, the sorted prefixes of every
    stored row that answered, and ``match_via``, how those rows answered.
    A basis the map does not carry (a producer finding, or a pair the
    analysis recorded no basis for) leaves the fields out rather than
    inventing one.

    ``roles`` says whether the component is the scanned project itself or is
    bundled inside npm packages; the title and the finding's own fields then
    say so.

    ``database_coverage`` is the scan's
    analysis_lib.dbcoverage.DatabaseCoverage record. When the component's
    purl type has no local data, or the component itself is one the
    database said it cannot check (no rows for the type, an unmapped
    recipe, a snapshot version), the finding's coverage state is
    ``not_assessed`` with the matching reason. When a shard whose build
    lags its siblings answered the type, the match is real and the
    finding stays assessed, in the results and in focus; the ``data-stale``
    reason beside it names the shard, so the freshness caveat is shown
    without hiding the finding.

    :raises ValueError: when ``component_ref`` is not a valid package URL.
    """
    rule = str(vuln.get("id") or "").strip()
    if not rule:
        raise ValueError("the advisory entry has no id")
    category = finding_category(vuln)
    finding_id = finding_fingerprint(category, rule, [component_ref])
    coverage = Coverage(state="assessed")
    coverage_reasons: List[CoverageReason] = []
    if database_coverage is not None:
        from analysis_lib.dbcoverage import (
            DATA_MISSING,
            IDENTITY_UNKNOWN,
            NO_ADVISORY_SOURCE,
            VERSION_NOT_COMPARABLE,
        )
        from vdb.lib.shard_store import purl_type_of

        database_gap = database_coverage.coverage_for_component(component_ref)
        if database_gap is None:
            database_gap = database_coverage.coverage_for_type(purl_type_of(component_ref))
        if database_gap is not None:
            token, detail = database_gap
            if token in (
                DATA_MISSING,
                IDENTITY_UNKNOWN,
                VERSION_NOT_COMPARABLE,
                NO_ADVISORY_SOURCE,
            ):
                coverage = Coverage(state="not_assessed")
            coverage_reasons.append(
                CoverageReason(
                    capability=DATABASE_MATCHING_CAPABILITY,
                    reason=token,
                    detail=detail,
                )
            )
    if usage_not_assessed and exploitability is not None:
        coverage_reasons.append(
            CoverageReason(
                capability=PRESENCE_USAGE_CAPABILITY,
                reason="report-not-assessed",
                detail=usage_not_assessed,
            )
        )
    if coverage_reasons:
        coverage.reasons = coverage_reasons
    fixed_versions = _fixed_versions(vuln, component_ref)
    roles = roles or ComponentRoles()
    scanned_project = roles.is_project(component_ref)
    shipping = roles.bundled_in(component_ref)
    title = f"{rule} affects {component_ref}"
    if scanned_project:
        title = f"{rule} affects the scanned project itself, {component_ref}"
    elif shipping:
        title += f", bundled in {shipping[0]}"
        if len(shipping) > 1:
            title += f" and {len(shipping) - 1} more"
    return Finding(
        id=finding_id,
        category=category,
        rule=rule,
        title=title,
        severity=highest_severity(vuln),
        coverage=coverage,
        producer=Producer(name=producer_name, version=producer_version),
        cwes=_cwes(vuln),
        components=[component_ref],
        scanned_project=True if scanned_project else None,
        bundled_in=shipping or None,
        evidence=list(evidence) if evidence else None,
        matched_by=match_basis.get("matched_by") if match_basis else None,
        purl_prefixes=list(match_basis["purl_prefixes"])
        if match_basis and match_basis.get("purl_prefixes")
        else None,
        match_via=list(match_basis["match_via"])
        if match_basis and match_basis.get("match_via")
        else None,
        exploitability=exploitability,
        fix=Fix(fixed_versions=fixed_versions) if fixed_versions else None,
        references=_references(vuln),
        properties=_properties(vuln, component_ref, exploitability),
    )


def findings_from_entries(
    vulnerabilities: List[Dict[str, Any]],
    *,
    producer_name: str = "dep-scan",
    producer_version: str,
    exploitability: Optional[Dict[Tuple[str, str], Exploitability]] = None,
    evidence: Optional[Dict[Tuple[str, str], List[str]]] = None,
    usage_not_assessed: Optional[Dict[str, str]] = None,
    skipped: Optional[List[str]] = None,
    database_coverage=None,
    match_basis=None,
    roles: Optional[ComponentRoles] = None,
) -> List[Finding]:
    """One finding per advisory and component of the given matched entries.

    Entries without ``affects`` refs produce no finding; a scan cannot name
    a component it did not record. A repeated (advisory, component) pair
    collapses onto one finding. Two versions of one package hit by the same
    advisory stay two findings: they share the fingerprint, which leaves the
    version out so suppressions survive upgrades, but each version is a
    package the project ships.

    ``exploitability`` maps an (advisory id, affects ref) pair to the
    assessment this scan graded for it (see
    :func:`analysis_lib.findings.exploitability.annotate_exploitability`);
    a pair the map does not carry records no exploitability.
    ``evidence`` maps an (advisory id, affects ref) pair to the ids of the
    records that set its axes and corroborate it, and ``usage_not_assessed`` maps a comparable purl to the reason
    usage evidence of it in a BOM of the scan was not assessed (see
    :func:`finding_from_entry`).

    ``match_basis`` is a :class:`analysis_lib.matchbasis.MatchBasisMap`,
    the match the database made for every (advisory id, affects ref) pair,
    read from the database rows before the entries were deduplicated; a
    pair it does not carry leaves the finding's basis fields out. ``roles``
    is passed on to :func:`finding_from_entry`.

    A pair whose advisory has no id, or whose ref is not a valid package
    URL, is skipped rather than raised: the pair names no component the
    finding model can carry, and one bad ref must not cost the scan its
    VDR. ``skipped``, when given, collects a "advisory: ref" line per
    skipped pair for the caller to log and count.
    """
    from analysis_lib.purls import comparable_purl

    findings: List[Finding] = []
    seen = set()
    for vuln in vulnerabilities or []:
        if not isinstance(vuln, dict):
            continue
        advisory = str(vuln.get("id") or "")
        for affect in vuln.get("affects") or []:
            if not isinstance(affect, dict):
                continue
            component_ref = affect.get("ref")
            if not component_ref:
                continue
            try:
                finding = finding_from_entry(
                    vuln,
                    str(component_ref),
                    producer_name=producer_name,
                    producer_version=producer_version,
                    exploitability=(
                        exploitability.get((advisory, str(component_ref)))
                        if exploitability is not None
                        else None
                    ),
                    evidence=(evidence or {}).get((advisory, str(component_ref))),
                    usage_not_assessed=(
                        usage_not_assessed.get(comparable_purl(str(component_ref)))
                        if usage_not_assessed
                        else None
                    ),
                    database_coverage=database_coverage,
                    match_basis=match_basis.get(advisory, str(component_ref))
                    if match_basis
                    else None,
                    roles=roles,
                )
            except ValueError:
                if skipped is not None:
                    skipped.append(f"{advisory or '<no advisory id>'}: {component_ref}")
                continue
            key = (finding.id, str(component_ref))
            if key not in seen:
                seen.add(key)
                findings.append(finding)
    return findings


def build_vuln_findings(pkg_vulnerabilities, exploitability, options, match_basis=None):
    """One finding per advisory and affected component of the entries the
    analysis accepted, with its assessment and evidence ids.

    ``remove_extra_metadata`` has not run yet, so the entries still carry
    the transient fields the builder never reads. The evidence ids come
    from the same inputs the grading used, per affected component; a run
    with no grading inputs builds findings without either, which the
    coverage of the finding states. This is the one place the scan's
    entries become findings; every later reader reads what it returns."""
    from analysis_lib.findings.exploitability import (
        crypto_symbol_evidence,
        evidence_ids,
        memory_safety_evidence,
    )

    inputs = getattr(options, "exploitability_inputs", None)
    per_ref: dict = {}
    if inputs is not None:
        for vuln in pkg_vulnerabilities or []:
            for affect in vuln.get("affects") or []:
                if not isinstance(affect, dict) or not affect.get("ref"):
                    continue
                ref = str(affect["ref"])
                advisory = str(vuln.get("id") or "")
                if (advisory, ref) in per_ref:
                    continue
                graded = exploitability.get((advisory, ref))
                ids = evidence_ids(inputs.evidence_for(ref), graded) if graded is not None else []
                # An advisory about functions of a crypto library also cites
                # the crypto uses of those functions the scan located.
                for record_id in crypto_symbol_evidence(vuln, ref, inputs):
                    if record_id not in ids:
                        ids.append(record_id)
                # A memory-safety finding in the component with the
                # advisory's CWE corroborates it; the finding cites the
                # records that located the defect.
                for record_id in memory_safety_evidence(vuln, ref, inputs):
                    if record_id not in ids:
                        ids.append(record_id)
                if ids:
                    per_ref[(advisory, ref)] = ids
    skipped: List[str] = []
    findings = [
        finding.to_dict()
        for finding in findings_from_entries(
            pkg_vulnerabilities or [],
            producer_version=getattr(options, "producer_version", None) or "unknown",
            exploitability=exploitability,
            evidence=per_ref,
            usage_not_assessed=getattr(options, "usage_not_assessed", None),
            skipped=skipped,
            database_coverage=getattr(options, "database_coverage", None),
            match_basis=match_basis,
            roles=getattr(options, "component_roles", None),
        )
    ]
    if skipped and getattr(options, "logger", None):
        # One ref that is not a valid package URL costs its pair nothing but
        # a line here; the VDR is still written from the findings that
        # survived.
        options.logger.warning(
            "Skipped %d finding(s) whose affects ref is not a valid package "
            "URL (%s); the VDR carries no finding for them.",
            len(skipped),
            "; ".join(skipped[:5]),
        )
    return findings
