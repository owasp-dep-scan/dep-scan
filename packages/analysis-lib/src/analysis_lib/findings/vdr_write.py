"""The VDR entries rendered from the findings the analysis built.

The matched advisory records carry what the finding model does not hold -
the ratings with their scores, the advisory prose and links, the per-affect
version ranges - and the findings carry everything else: the affected
components, the exploitability assessment, the evidence ids and the triage
decision. :func:`render_entries` joins the two so the written VDR and the
findings agree by construction: the ``affects`` array is derived from the
findings, the exploitability properties come from the worst-graded finding
of the entry, and the ``analysis`` object is the statement of the decision
every component shares, or of the evidence table when the findings agree on
one without a decision.

The 6.x fields stay: affects, ratings, advisories, fix recommendations and
the ``depscan:*`` property names a 6.x reader looks for are all carried from
the advisory record. Three properties are new:
``depscan:exploitability:unassessed`` names the axes no analyzer assessed
for the worst-graded component, ``depscan:evidence`` lists the ids of
the records that set the axes, and ``depscan:matched-by`` states, per
affected component, the prefixes of the rows that answered and how they
answered. Evidence paths stay in the evidence file;
the property carries ids only, and no pressure property is written.
"""

import copy
import json
import os
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from analysis_lib.findings.exploitability import AXES, GRADES
from analysis_lib.purls import IDENTITY_PROPERTY, component_identity
from analysis_lib.vex.status import (
    DATE_UNKNOWN,
    DECIDED_BY,
    GENERATED_PROPERTY,
    decision_date,
    decision_of,
    vex_status,
)

#: The VDR properties this writer adds, beside the 6.x names it keeps.
UNASSESSED_PROPERTY = "depscan:exploitability:unassessed"
EVIDENCE_PROPERTY = "depscan:evidence"
#: How the database was asked, per affected component: a JSON object keyed
#: by affect ref (the purl the search was asked for), each naming the sorted
#: prefixes of every row that answered (``purlPrefixes``) and how they
#: answered (``via``). Affects entries have no place of their own to carry
#: this, so the object sits on the entry.
MATCHED_BY_PROPERTY = "depscan:matched-by"

#: The component property that says the database could not check the
#: component. Its value is the reason token (``data-missing``,
#: ``identity-unknown``, ``version-not-comparable``,
#: ``no-advisory-source``). A component carries it
#: because no vulnerability entry can: a component the database could not
#: check has no finding, and its absence from ``vulnerabilities`` must not
#: read as clean.
NOT_ASSESSED_PROPERTY = "depscan:database:not-assessed"

#: The property the triage annotation sets on the analysis it wrote from a
#: person's decision; the analysis anything else carries is the matching
#: stage's and is replaced here.
ANNOTATED_ANALYSIS_PROPERTY = "depscan:triage:analysis"


def _severity_key(exploitability: Optional[Dict[str, Any]]) -> int:
    grade = str((exploitability or {}).get("grade") or "")
    return GRADES.index(grade) if grade in GRADES else len(GRADES)


def _property_names(entry: Dict[str, Any]) -> set:
    return {
        str(prop.get("name"))
        for prop in entry.get("properties") or []
        if isinstance(prop, dict) and prop.get("name")
    }


def _set_property(entry: Dict[str, Any], name: str, value: str) -> None:
    """Set one property on the entry in place, replacing an existing one."""
    for prop in entry.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") == name:
            prop["value"] = value
            return
    props = entry.get("properties")
    if not isinstance(props, list):
        props = []
        entry["properties"] = props
    props.append({"name": name, "value": value})


def annotate_unchecked_components(document: Dict[str, Any], gaps: Dict[str, str]) -> int:
    """Mark the components of a CycloneDX document that were not assessed,
    matched by purl (exactly, then by the canonical search form), and one
    without a purl by its bom-ref or its name and version. ``gaps`` maps that
    key to the reason token. Returns the number of components marked."""
    if not gaps:
        return 0
    from analysis_lib.dbcoverage import package_key
    from analysis_lib.search import canonicalize_search_purl

    canonical = {
        canonicalize_search_purl(purl): token
        for purl, token in gaps.items()
        if purl.startswith("pkg:")
    }
    marked = 0
    pending = [c for c in document.get("components") or [] if isinstance(c, dict)]
    while pending:
        component = pending.pop()
        pending.extend(c for c in component.get("components") or [] if isinstance(c, dict))
        key = package_key(component)
        if key is None:
            continue
        token = gaps.get(key)
        if token is None and component.get("purl"):
            token = canonical.get(canonicalize_search_purl(key))
        if token:
            _set_property(component, NOT_ASSESSED_PROPERTY, token)
            marked += 1
    return marked


def annotate_component_identities(
    document: Dict[str, Any], vulnerabilities: Iterable[Dict[str, Any]]
) -> int:
    """Record on each component of a VDR the derived identity its
    ``affects`` refs use, when that identity is not its ``bom-ref``, so the
    ref still leads to the component. Returns the number of components
    marked."""
    refs = {
        str(affect.get("ref"))
        for vuln in vulnerabilities
        if isinstance(vuln, dict)
        for affect in vuln.get("affects") or []
        if isinstance(affect, dict) and affect.get("ref")
    }
    marked = 0
    pending = [c for c in document.get("components") or [] if isinstance(c, dict)]
    while pending:
        component = pending.pop()
        pending.extend(c for c in component.get("components") or [] if isinstance(c, dict))
        if component.get("purl"):
            continue
        identity = component_identity(component)
        if identity in refs and identity != component.get("bom-ref"):
            _set_property(component, IDENTITY_PROPERTY, identity)
            marked += 1
    return marked


def _worst_finding(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The finding of one entry whose grade is the most severe, the one
    whose exploitability properties the entry carries."""
    return min(findings, key=lambda f: _severity_key(f.get("exploitability")))


def render_entries(
    entries: Iterable[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    *,
    skipped_entries: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Render the VDR entries from the advisory records and the findings.

    ``entries`` are the matched advisory records, already annotated with
    the triage decisions the decisions stage applied. ``findings`` are the
    documents the analysis built from them; each finding names its rule
    (the advisory id) and one affected component. The rendered list keeps
    the records' order and every field they carry, with three things
    derived from the findings instead: the ``affects`` array, the two new
    properties, and the ``analysis`` of an entry whose findings agree on a
    table state without a decision.

    An entry whose findings all name no component (every affects ref was
    skipped on the way into the findings, a ref that is not a valid
    package URL) is left out rather than raised: it cannot name a
    component, and one bad ref must not cost the scan its VDR. When
    ``skipped_entries`` is given, the advisory id of each such entry is
    collected there for the caller to log and count.

    :raises ValueError: when a finding names a rule no entry carries; the
        scan's own records always agree, so that mismatch is a bug, not a
        gap.
    """
    records = [entry for entry in entries if isinstance(entry, dict)]
    if not findings:
        # Nothing converted: the records pass through unchanged, so a
        # caller without findings renders what the analysis accepted.
        return records
    by_rule: Dict[str, List[Dict[str, Any]]] = {}
    for finding in findings:
        by_rule.setdefault(str(finding.get("rule") or ""), []).append(finding)
    rendered: List[Dict[str, Any]] = []
    for entry in records:
        rule = str(entry.get("id") or "")
        group = by_rule.pop(rule, None)
        if group is None:
            group = []
        if not group and entry.get("affects"):
            if skipped_entries is not None:
                skipped_entries.append(rule)
            continue
        # A deep copy: the properties and the analysis are edited below, and
        # the caller's records must come out as they went in, so rendering
        # twice gives the same entries.
        entry = copy.deepcopy(entry)
        _render_affects(entry, group)
        _render_properties(entry, group)
        _render_analysis(entry, group)
        rendered.append(entry)
    if by_rule:
        rules = ", ".join(sorted(by_rule))
        raise ValueError(
            f"{sum(len(v) for v in by_rule.values())} finding(s) name advisory ids the "
            f"analysis did not record ({rules[:200]}); the VDR and the findings "
            "must agree on ids and components"
        )
    return rendered


def _render_affects(entry: Dict[str, Any], group: List[Dict[str, Any]]) -> None:
    """Rebuild ``affects`` from the entry's findings, keeping the version
    ranges the advisory record holds for each ref."""
    versions_by_ref: Dict[str, List[Dict[str, Any]]] = {}
    for affect in entry.get("affects") or []:
        if isinstance(affect, dict) and affect.get("ref"):
            versions_by_ref[str(affect["ref"])] = [
                version for version in affect.get("versions") or [] if isinstance(version, dict)
            ]
    seen: set = set()
    affects: List[Dict[str, Any]] = []
    for finding in group:
        for component in finding.get("components") or []:
            ref = str(component)
            if ref in seen:
                continue
            seen.add(ref)
            affect: Dict[str, Any] = {"ref": ref}
            versions = versions_by_ref.get(ref)
            if versions:
                affect["versions"] = versions
            affects.append(affect)
    if affects:
        entry["affects"] = affects
    elif entry.get("affects"):
        # An entry whose findings were all dropped (no affects, no
        # findings) cannot name components nobody recorded.
        raise ValueError(f"the advisory {entry.get('id')!r} carries affects no finding covers")


def _render_properties(entry: Dict[str, Any], group: List[Dict[str, Any]]) -> None:
    """Add the unassessed axes, the evidence ids and the match basis of the
    findings of the entry."""
    if not group:
        return
    worst = _worst_finding(group)
    exploitability = worst.get("exploitability")
    if isinstance(exploitability, dict):
        unassessed = [
            str(axis) for axis in (exploitability.get("unassessed") or []) if str(axis) in AXES
        ]
        if unassessed:
            _set_property(entry, UNASSESSED_PROPERTY, ",".join(unassessed))
    evidence: List[str] = []
    basis: Dict[str, Dict[str, List[str]]] = {}
    for finding in group:
        for record_id in finding.get("evidence") or []:
            record_id = str(record_id)
            if record_id not in evidence:
                evidence.append(record_id)
        finding_basis: Dict[str, List[str]] = {}
        if finding.get("purl_prefixes"):
            finding_basis["purlPrefixes"] = sorted({str(p) for p in finding["purl_prefixes"]})
        if finding.get("match_via"):
            finding_basis["via"] = [str(v) for v in finding["match_via"]]
        if not finding_basis:
            continue
        for component in finding.get("components") or []:
            basis.setdefault(str(component), finding_basis)
    if evidence:
        _set_property(entry, EVIDENCE_PROPERTY, json.dumps(sorted(evidence)))
    if basis:
        _set_property(entry, MATCHED_BY_PROPERTY, json.dumps(basis, sort_keys=True))


def _decided_sentence(finding: Dict[str, Any]) -> str:
    """One component's decision on a mixed entry: the component, the
    decided state, and who decided and when, then the decision's own
    detail."""
    component = ", ".join(str(ref) for ref in finding.get("components") or [])
    entry = decision_of(dict(finding))
    if entry is None:
        return f"{component or 'one component'}: an expired decision, which states nothing"
    who = entry.author or entry.approver or entry.proposed_by or entry.source
    when = decision_date(entry)
    sentence = f"{component or 'one component'}: {entry.state}"
    if entry.justification:
        sentence += f" ({entry.justification})"
    sentence += f", decided by {who}" + (f" on {when}" if when else f", {DATE_UNKNOWN}")
    if entry.detail and DECIDED_BY not in entry.detail:
        sentence += f" ({entry.detail})"
    return sentence


def _render_analysis(entry: Dict[str, Any], group: List[Dict[str, Any]]) -> None:
    """Write the analysis of an entry whose findings agree on a table
    state, so every entry a scan writes states something.

    A decision wins where it exists and is already rendered on the entry
    by the triage annotation; an entry whose components disagree keeps
    that per-component statement. Without a decision, the statement is the
    evidence table's: ``exploitable`` when every finding of the entry is
    graded critical or high with a witness path, ``not_affected`` when
    every finding's refutation fires, ``in_triage`` otherwise, which is
    also what an entry whose findings disagree with each other states,
    graded from the worst finding the way its properties are.

    Every statement this function writes is the evidence table's, so the
    entry carries the generated marker, once however often the entry is
    rendered, and a reader of the document takes no decision from it. A
    mixed entry, some of whose components carry a decision and some do
    not, names both sides in its detail, each decided component with its
    state and decider: a decision made for one component is not the
    entry's, and saying so is the difference between a mixed entry and a
    decided one. The ``--vex`` reader takes each component's decision back
    from its ``depscan:triage:component`` property.

    The matching stage's records carry an ``analysis`` of their own (a
    dependency tree, an advisory link), which predates the evidence table
    and carries no decision; the annotation marks the analysis it wrote
    from a person's decision, and keeps the matching stage's detail at its
    end, so anything unmarked and not generated is the matching stage's.
    It is replaced here, its detail appended to the new statement's on
    every path, because the dependency tree and the advisory link are
    evidence a reader still wants."""
    if not group:
        return
    props = entry.get("properties")
    if not isinstance(props, list):
        props = []
        entry["properties"] = props
    names = _property_names(entry)
    if entry.get("analysis") and ANNOTATED_ANALYSIS_PROPERTY in names:
        # The annotation wrote this entry's statement from a decision;
        # neither the table nor the generated marker may touch it.
        return
    previous = entry.pop("analysis", None)
    previous_detail = str(previous.get("detail") or "") if isinstance(previous, dict) else ""
    rerendered = GENERATED_PROPERTY in names
    if any(finding.get("triage") for finding in group):
        decided = [finding for finding in group if finding.get("triage")]
        undecided = [finding for finding in group if not finding.get("triage")]
        described = [_decided_sentence(finding) for finding in decided]
        parts = [
            f"{len(decided)} of {len(group)} affected components carry a "
            f"decision ({'; '.join(described)})"
        ]
        if undecided:
            parts.append(f"the other {len(undecided)} state the evidence table's result")
        analysis: Dict[str, Any] = {"state": "in_triage", "detail": "; ".join(parts)}
    else:
        statuses = [vex_status(finding) for finding in group]
        states = {status.cyclonedx.get("state") for status in statuses}
        worst = vex_status(_worst_finding(group))
        if len(states) != 1:
            analysis = {"state": "in_triage", "detail": worst.cyclonedx.get("detail")}
        else:
            justifications = {status.cyclonedx.get("justification") for status in statuses}
            analysis = {"state": next(iter(states))}
            # The justification is kept only when every finding states the
            # same one: findings that refuted through different rows agree
            # on the state but not on the row, and naming one row would be
            # true of only some of the entry's components. The detail
            # comes from the worst finding, the way the entry's properties
            # do.
            if len(justifications) == 1 and next(iter(justifications)):
                analysis["justification"] = next(iter(justifications))
            analysis["detail"] = worst.cyclonedx.get("detail")
    detail = str(analysis.get("detail") or "")
    legacy = previous_detail
    if rerendered:
        # A statement this writer generated before is not the matching
        # stage's evidence; only the matching stage's detail it carried at
        # its end is kept, so rendering again changes nothing.
        if not detail:
            legacy = previous_detail
        elif previous_detail.startswith(detail + "; "):
            legacy = previous_detail[len(detail) + 2 :]
        else:
            legacy = ""
    if legacy and legacy not in detail:
        detail = "; ".join(part for part in (detail, legacy) if part)
    analysis["detail"] = detail
    entry["analysis"] = analysis
    _set_property(entry, GENERATED_PROPERTY, "true")


# --- the crypto entries --------------------------------------------------------------


#: The finding properties the crypto entries carry, as ``depscan:crypto:*``
#: properties on the entry: the axes and grade the analysis graded, beside
#: the kind and the IR 8547 class and CNSA status the producer stated.
_CRYPTO_ENTRY_AXES = (
    ("reach", "depscan:crypto:reach"),
    ("exposure", "depscan:crypto:exposure"),
    ("grade", "depscan:crypto:grade"),
)


def _axis_value(finding: Dict[str, Any], axis: str) -> Optional[str]:
    block = finding.get("exploitability")
    if not isinstance(block, dict):
        return None
    axes = block.get("axes")
    value = axes.get(axis) if isinstance(axes, dict) else block.get(axis)
    if isinstance(value, dict):
        value = value.get("value") or value.get("state")
    text = str(value or "").strip()
    return text or None


def _finding_property(finding: Dict[str, Any], name: str) -> Optional[str]:
    for prop in finding.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") == name:
            value = str(prop.get("value") or "").strip()
            return value or None
    return None


def _crypto_identity_from_properties(component: Dict[str, Any]) -> Optional[str]:
    """The identity of a cryptographic-asset component whose bom-ref names
    no asset: its OID and parameter set from cryptoProperties, the form
    the finding assets carry."""
    crypto = component.get("cryptoProperties")
    if not isinstance(crypto, dict):
        return None
    oid = crypto.get("oid")
    if not isinstance(oid, str) or not oid:
        return None
    identity = f"oid={oid}"
    algorithm = crypto.get("algorithmProperties")
    if isinstance(algorithm, dict) and algorithm.get("parameterSetIdentifier"):
        identity += f";params={algorithm['parameterSetIdentifier']}"
    return identity


#: The ``bom-ref`` prefix of a crypto finding's VDR entry, and the property
#: name prefix every such entry carries, so a reader that treats
#: ``vulnerabilities`` as advisories can tell the two apart.
CRYPTO_ENTRY_REF_PREFIX = "depscan/crypto/"
CRYPTO_ENTRY_SOURCE = "OWASP dep-scan crypto"
CRYPTO_ENTRY_KIND_PROPERTY = "depscan:crypto:kind"


def is_crypto_entry(entry: Any) -> bool:
    """Whether a ``vulnerabilities`` item is a crypto finding of the scan
    rather than an advisory: it carries the ``depscan:crypto:kind``
    property or a ``depscan/crypto/`` bom-ref. A rule id such as PQC-001
    is not a vulnerability id, and no reader may count it as one."""
    if not isinstance(entry, dict):
        return False
    ref = entry.get("bom-ref")
    if isinstance(ref, str) and ref.startswith(CRYPTO_ENTRY_REF_PREFIX):
        return True
    return CRYPTO_ENTRY_KIND_PROPERTY in _property_names(entry)


def advisory_entries(entries: Any) -> List[Any]:
    """The ``vulnerabilities`` items of a VDR that are advisories: every
    item except the crypto findings' entries."""
    if not isinstance(entries, list):
        return []
    return [entry for entry in entries if not is_crypto_entry(entry)]


def crypto_component_index(
    components: Iterable[Any],
    identities: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """One entry per cryptographic-asset component of a document: its
    stable identity (the form a finding asset names), its bom-ref, its
    asset type and the (file, line) places its occurrences record.

    A component whose bom-ref the CBOM redaction replaced names no asset
    by its ref; ``identities`` (bom-ref to identity, as
    :func:`depscan.lib.crypto_inventory.build_cbom` fills it) gives that
    identity back, and a component outside it keeps the identity its
    cryptoProperties state when they state an OID."""
    index: List[Dict[str, Any]] = []
    for component in components or []:
        if not isinstance(component, dict) or component.get("type") != "cryptographic-asset":
            continue
        ref = component.get("bom-ref")
        if not isinstance(ref, str) or not ref:
            continue
        identity = (identities or {}).get(ref)
        if not identity:
            from analysis_lib.findings.assets import asset_from_bom_ref

            try:
                asset = asset_from_bom_ref(ref)
                identity = str(asset.identity) if asset is not None else None
            except Exception:  # noqa: BLE001 - a ref that names no asset falls through
                identity = None
        if not identity:
            identity = _crypto_identity_from_properties(component)
        crypto = component.get("cryptoProperties")
        asset_type = crypto.get("assetType") if isinstance(crypto, dict) else None
        places: List[Tuple[str, Optional[int]]] = []
        evidence = component.get("evidence")
        occurrences = evidence.get("occurrences") if isinstance(evidence, dict) else None
        for occurrence in occurrences if isinstance(occurrences, list) else []:
            if not isinstance(occurrence, dict) or not isinstance(occurrence.get("location"), str):
                continue
            line = occurrence.get("line")
            places.append(
                (
                    occurrence["location"].replace("\\", "/"),
                    line if isinstance(line, int) else None,
                )
            )
        index.append(
            {
                "identity": identity,
                "ref": ref,
                "places": places,
                "assetType": asset_type if isinstance(asset_type, str) else None,
            }
        )
    return index


def _finding_files(finding: Dict[str, Any]) -> set:
    files = set()
    for location in finding.get("locations") or []:
        if (
            isinstance(location, dict)
            and isinstance(location.get("file"), str)
            and location["file"]
        ):
            files.add(location["file"].replace("\\", "/"))
    return files


def subjects_for_identity(
    finding: Dict[str, Any], identity: str, index: List[Dict[str, Any]]
) -> List[str]:
    """The bom-refs of the components of one asset identity. When none
    carries that identity, a component whose ref and cryptoProperties name
    no identity at all, and which is not an algorithm, is matched through
    the file the finding's locations share with its occurrences: such a
    component is a certificate or key whose redacted ref names nothing. A
    component with an identity of its own is never matched by file, so an
    algorithm that merely sits in the same file is not named."""
    subjects = [entry["ref"] for entry in index if entry["identity"] == identity]
    if subjects:
        return subjects
    files = _finding_files(finding)
    if not files:
        return []
    return [
        entry["ref"]
        for entry in index
        if not entry["identity"]
        and entry.get("assetType") != "algorithm"
        and any(place[0] in files for place in entry["places"])
    ]


def subjects_for_finding(finding: Dict[str, Any], index: List[Dict[str, Any]]) -> List[str]:
    """The bom-refs of the components a crypto finding is about: those of
    each asset identity the finding names (:func:`subjects_for_identity`).
    A finding about no component of the document gets an empty list, and
    the caller counts it."""
    subjects: List[str] = []
    for asset in finding.get("assets") or []:
        if not isinstance(asset, dict) or not asset.get("identity"):
            continue
        for ref in subjects_for_identity(finding, str(asset["identity"]), index):
            if ref not in subjects:
                subjects.append(ref)
    return subjects


def package_subjects(finding: Dict[str, Any], packages: Optional[Dict[str, str]]) -> List[str]:
    """The bom-refs of the package components a finding with no asset
    names by purl (a TLS-default finding is about the package), looked up
    in ``packages`` (purl to bom-ref)."""
    refs: List[str] = []
    for purl in finding.get("components") or []:
        ref = (packages or {}).get(str(purl))
        if ref and ref not in refs:
            refs.append(ref)
    return refs


def _finding_key(finding: Dict[str, Any], identity: Optional[str]) -> str:
    """What one crypto entry is about: the rule and the asset identity, or
    the rule and the finding's own id when it names no asset."""
    if identity:
        return f"{finding.get('rule')}/{identity}"
    return f"{finding.get('rule')}/{finding.get('id') or ''}"


def crypto_entries(
    findings: List[Dict[str, Any]],
    component_index: List[Dict[str, Any]],
    root_ref: Optional[str] = None,
    packages: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """The VDR entries of the scan's crypto findings (see
    :func:`crypto_entries_and_left_out`), without the findings left out."""
    built, _left_out = crypto_entries_and_left_out(findings, component_index, root_ref, packages)
    return [entry for entry, _positions in built]


def crypto_entries_and_left_out(
    findings: List[Dict[str, Any]],
    component_index: List[Dict[str, Any]],
    root_ref: Optional[str] = None,
    packages: Optional[Dict[str, str]] = None,
    root_fallback: Optional[Set[int]] = None,
) -> Tuple[List[Tuple[Dict[str, Any], List[int]]], List[Dict[str, Any]]]:
    """The VDR entries of the scan's crypto findings, one per rule and
    asset, with the positions in ``findings`` each entry carries, and the
    findings no entry could carry.

    Each entry holds the ``depscan:crypto:*`` properties of the worst-graded
    finding about its asset (the reach, exposure and grade axes, the kind,
    the IR 8547 class and the CNSA status), the triage decision the findings
    about the asset all share as ``depscan:triage:*`` properties, and
    ``affects`` naming the components of that asset only, so a decision or
    a grade about one asset never lands on another. A finding that names no
    asset (a TLS-default finding is about a package) gets its own entry
    affecting the package component its purl names, else the document's
    root component (``root_fallback`` names the positions in ``findings``
    that may take the root; None lets every finding). A finding no
    component of the document can carry is left out, so one unmatched
    finding never costs the scan its VDR.

    The entries are CycloneDX ``vulnerabilities`` items with a
    ``depscan/crypto/`` bom-ref, ``depscan:crypto:*`` properties and
    ``source`` naming dep-scan's crypto analysis, which is how
    :func:`is_crypto_entry` tells them from advisories.
    """
    groups: Dict[str, List[Tuple[int, Dict[str, Any]]]] = {}
    group_subjects: Dict[str, List[str]] = {}
    group_identity: Dict[str, Optional[str]] = {}
    group_rule: Dict[str, str] = {}
    order: List[str] = []
    left_out: List[Dict[str, Any]] = []
    for position, finding in enumerate(findings):
        if not isinstance(finding, dict) or finding.get("category") != "crypto":
            continue
        rule = str(finding.get("rule") or "")
        if not rule:
            continue
        placed = False
        named = [
            str(asset["identity"])
            for asset in finding.get("assets") or []
            if isinstance(asset, dict) and asset.get("identity")
        ]
        if named:
            for identity in dict.fromkeys(named):
                subjects = subjects_for_identity(finding, identity, component_index)
                if not subjects:
                    continue
                key = _finding_key(finding, identity)
                if key not in groups:
                    order.append(key)
                    group_subjects[key] = subjects
                    group_identity[key] = identity
                    group_rule[key] = rule
                groups.setdefault(key, []).append((position, finding))
                placed = True
        else:
            subjects = package_subjects(finding, packages)
            if not subjects and root_ref and (root_fallback is None or position in root_fallback):
                subjects = [root_ref]
            if subjects:
                key = _finding_key(finding, None)
                if key not in groups:
                    order.append(key)
                    group_subjects[key] = subjects
                    group_identity[key] = None
                    group_rule[key] = rule
                groups.setdefault(key, []).append((position, finding))
                placed = True
        if not placed:
            left_out.append(finding)
    entries: List[Tuple[Dict[str, Any], List[int]]] = []
    for key in order:
        group = [finding for _position, finding in groups[key]]
        worst = _worst_finding(group)
        rule = group_rule[key]
        identity = group_identity[key]
        entry: Dict[str, Any] = {
            "bom-ref": CRYPTO_ENTRY_REF_PREFIX + key,
            "id": rule,
            "source": {"name": CRYPTO_ENTRY_SOURCE},
            "affects": [{"ref": ref} for ref in group_subjects[key]],
        }
        title = str(worst.get("title") or "").strip()
        if title:
            entry["description"] = title
        recommendation = _finding_property(worst, "crypto:recommendation")
        if recommendation:
            entry["recommendation"] = recommendation
        severity = str(worst.get("severity") or "").strip().lower()
        if severity in ("critical", "high", "medium", "low", "info", "none", "unknown"):
            entry["ratings"] = [{"severity": severity}]
        kind = _finding_property(worst, "crypto.kind") or "misuse"
        entry["properties"] = [{"name": CRYPTO_ENTRY_KIND_PROPERTY, "value": kind}]
        producer = worst.get("producer")
        if isinstance(producer, dict) and producer.get("name"):
            _set_property(entry, "depscan:crypto:producer", str(producer["name"]))
        for axis, name in _CRYPTO_ENTRY_AXES:
            value: Optional[str]
            if axis == "grade":
                block = worst.get("exploitability")
                value = (
                    str(block.get("grade") or "").strip() or None
                    if isinstance(block, dict)
                    else None
                )
            else:
                value = _axis_value(worst, axis)
            if value:
                _set_property(entry, name, value)
        for source, name in (
            ("crypto:pqc-class", "depscan:crypto:class"),
            ("crypto:cnsa-status", "depscan:crypto:cnsaStatus"),
            ("crypto:primitive", "depscan:crypto:function"),
            ("crypto:algorithm", "depscan:crypto:algorithm"),
        ):
            if name == "depscan:crypto:algorithm" and (identity or "").startswith("fingerprint="):
                # A certificate finding's algorithm property is the
                # certificate's common name, not an algorithm.
                continue
            value = _finding_property(worst, source)
            if value:
                _set_property(entry, name, value)
        # A decision is the entry's only when every finding about the asset
        # carries the same one; a partial decision stays on the findings.
        decisions = [
            finding.get("triage") if isinstance(finding.get("triage"), dict) else None
            for finding in group
        ]
        first = decisions[0]
        if first and first.get("state") and all(decision == first for decision in decisions):
            for field in ("state", "owner", "mitigation", "due"):
                value = first.get(field)
                if value:
                    _set_property(entry, f"depscan:triage:{field}", str(value))
        entries.append((entry, [position for position, _finding in groups[key]]))
    return entries, left_out


def _left_out_text(finding: Dict[str, Any]) -> str:
    """How a warning names a finding: its rule and what it is about."""
    parts = [str(finding.get("rule") or "?")]
    for asset in finding.get("assets") or []:
        if isinstance(asset, dict) and asset.get("ref"):
            parts.append(str(asset["ref"]))
    if len(parts) == 1:
        for purl in finding.get("components") or []:
            parts.append(str(purl))
    for location in finding.get("locations") or []:
        if isinstance(location, dict) and isinstance(location.get("file"), str):
            line = location.get("line")
            parts.append(location["file"] + (f":{line}" if isinstance(line, int) else ""))
    return " ".join(parts)


def left_out_text(findings: Iterable[Dict[str, Any]]) -> str:
    """The findings a document could not carry, named by rule and subject."""
    return "; ".join(sorted({_left_out_text(finding) for finding in findings}))


def _package_refs(components: Iterable[Any], root: Any = None) -> Dict[str, str]:
    """The purl to bom-ref table of a document's components, and of its
    root component when that carries a purl (a project that is itself the
    package a finding names)."""
    refs: Dict[str, str] = {}
    for component in [*(components or []), root]:
        if isinstance(component, dict) and component.get("purl") and component.get("bom-ref"):
            refs.setdefault(str(component["purl"]), str(component["bom-ref"]))
    return refs


def _root_component(document: Dict[str, Any]) -> Any:
    metadata = document.get("metadata")
    return metadata.get("component") if isinstance(metadata, dict) else None


def sync_vdr_crypto(
    findings: Iterable[Any],
    vdr_files: Iterable[Optional[str]],
) -> Tuple[int, List[Dict[str, Any]]]:
    """Append the crypto findings' entries to the VDR files a scan wrote,
    the way :func:`depscan.lib.focus.sync_vdr_prioritized` copies the
    prioritized marks: the VDR files are written per project type before
    the findings document exists, and the crypto findings of every type
    are only all known once it is. Each file gains the entries its own
    components can name, so the affects refs always resolve. Returns how
    many entries were appended and the crypto findings no file carries
    (an entry already in a file counts as carried), so the caller names
    what the VDR does not hold.
    """
    findings_list = [finding for finding in findings if isinstance(finding, dict)]
    crypto_findings = [finding for finding in findings_list if finding.get("category") == "crypto"]
    if not crypto_findings:
        return 0, []
    documents: List[Tuple[str, Dict[str, Any]]] = []
    for path in vdr_files:
        if not path or not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as handle:
                document = json.load(handle)
        except (OSError, ValueError):
            continue
        if isinstance(document, dict):
            documents.append((path, document))
    # A finding that names no asset is about a package. It lands on the
    # files that hold the package; only when no file holds it does the root
    # component of one file (the first) carry it, so a scan with several
    # project types never repeats a finding on a root it has nothing to do with.
    held_by_a_package: Set[int] = set()
    for _path, document in documents:
        packages = _package_refs(document.get("components") or [], _root_component(document))
        for position, finding in enumerate(crypto_findings):
            if package_subjects(finding, packages):
                held_by_a_package.add(position)
    unplaced = {
        position
        for position, finding in enumerate(crypto_findings)
        if position not in held_by_a_package
    }
    appended = 0
    carried: set = set()
    for path, document in documents:
        vulnerabilities = document.get("vulnerabilities")
        if not isinstance(vulnerabilities, list):
            vulnerabilities = []
        known = {
            str(entry.get("bom-ref"))
            for entry in vulnerabilities
            if isinstance(entry, dict) and entry.get("bom-ref")
        }
        components = document.get("components") or []
        component_index = crypto_component_index(components)
        metadata = document.get("metadata")
        root = metadata.get("component") if isinstance(metadata, dict) else None
        root_ref = root.get("bom-ref") if isinstance(root, dict) else None
        built, _left_out = crypto_entries_and_left_out(
            crypto_findings,
            component_index,
            root_ref if isinstance(root_ref, str) else None,
            _package_refs(components, root),
            root_fallback=set(unplaced),
        )
        if isinstance(root_ref, str) and root_ref:
            # The first file with a root takes the findings no file's packages hold.
            unplaced = set()
        entries = []
        for entry, positions in built:
            carried.update(positions)
            if entry["bom-ref"] not in known:
                entries.append(entry)
        if not entries:
            continue
        vulnerabilities.extend(entries)
        document["vulnerabilities"] = vulnerabilities
        appended += len(entries)
        tmp = f"{path}.crypto.tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(document, separators=(",", ":")))
        os.replace(tmp, path)
    left_out = [
        finding for position, finding in enumerate(crypto_findings) if position not in carried
    ]
    return appended, left_out
