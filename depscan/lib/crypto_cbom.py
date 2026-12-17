"""The CBOM a report renders: the scan's CBOM with dep-scan's additions.

``depscan report --format cbom`` writes the scan's cryptographic bill of
materials as CycloneDX 1.7, built by the same builder the scan used
(:func:`depscan.lib.crypto_inventory.build_cbom` over the BOM documents
the manifest lists), so the triage decisions as they stand now are
stamped the way the scan stamped them. On top of it this module adds the
facts the analysis graded: the reach, exposure and grade of each asset
use as ``depscan:crypto:*`` properties on its component, the crypto
findings as annotations, and the project context owner beside them.
cdxgen's components, bom-refs and properties are kept unchanged; dep-scan
only adds. Nothing here writes key material: the annotation text names
rules, places and recommendations, never values.
"""

import datetime
import json
from typing import Any, Dict, List, Optional, Tuple

from depscan.lib import compliance
from depscan.lib.crypto_inventory import (
    build_cbom,
    component_asset_identity,
    component_places,
)
from depscan.lib.crypto_view import (
    DEFAULT_POLICY,
    _props_map,
    context_from_manifest,
    documents_for_scan,
    load_records,
    view,
)

#: The view row fields and the component property each rides on.
USE_FACT_PROPERTIES = (
    ("reach", "depscan:crypto:reach"),
    ("exposure", "depscan:crypto:exposure"),
    ("grade", "depscan:crypto:grade"),
)

#: How many unmatched identities one warning names before the rest are
#: counted only.
UNMATCHED_WARNING_CAP = 5

_ANNOTATION_ORGANIZATION = "OWASP dep-scan"


class CryptoBomUnavailable(Exception):
    """The scan holds no CBOM to render; the message says which part is
    missing."""


def report_cbom(
    result: Any,
    *,
    policy: str = DEFAULT_POLICY,
) -> Tuple[Dict[str, Any], List[str]]:
    """The CBOM document ``depscan report --format cbom`` writes, with the
    warnings the rendering wants logged: the scan's CBOM built again from
    its BOM documents (so the decisions applied now are the stamped
    ones), the reach, exposure and grade of every asset use as
    ``depscan:crypto:*`` properties, and the crypto findings as
    annotations on the assets they are about.

    :raises CryptoBomUnavailable: when the scan holds no CBOM: no BOM
        documents, or none of them carries a cryptographic asset.
    """
    scan_dir = getattr(result, "reports_dir", None)
    manifest = getattr(result, "manifest", None) or {}
    findings = [
        finding
        for finding in getattr(result, "findings", []) or []
        if isinstance(finding, dict) and finding.get("category") == "crypto"
    ]
    documents = documents_for_scan(scan_dir, manifest, roles=("bom",))
    if not documents:
        raise CryptoBomUnavailable(
            "the scan holds no BOM documents with cryptographic assets, so there is "
            "no CBOM to render; a scan with --checks crypto (or the research profile) "
            "writes one"
        )
    from depscan.lib import decisions as decisions_lib

    source_root = decisions_lib.manifest_source_root(manifest, str(scan_dir)) if scan_dir else None
    context, _source, context_problem = context_from_manifest(manifest)
    cbom = build_cbom(
        documents, source_root=source_root, project_context=context, findings=findings
    )
    if cbom is None:
        raise CryptoBomUnavailable(
            "the scan's BOM documents carry no cryptographic assets, so there is no CBOM to render"
        )
    warnings: List[str] = []
    if context_problem:
        warnings.append(f"the project context is not applied: {context_problem}")
    records, evidence_problem = load_records(scan_dir)
    if evidence_problem:
        warnings.append(f"the evidence store could not be read: {evidence_problem}")
    view_document = view(
        records,
        findings,
        manifest,
        documents=documents,
        project_context=context,
        policy=policy,
        evidence_problem=evidence_problem,
        source_root=source_root,
    )
    unmatched = _attach_use_facts(cbom, view_document)
    if unmatched:
        warnings.append(
            f"{unmatched} crypto asset use(s) in the view name no component this CBOM "
            "carries; their reach and grade are stated in the view only"
        )
    skipped = _add_annotations(cbom, findings, manifest)
    if skipped:
        warnings.append(
            f"{skipped} crypto finding(s) name no cryptographic asset this CBOM "
            "carries; they are not in the annotations"
        )
    return cbom, warnings


def _attach_use_facts(cbom: Dict[str, Any], view_document: Dict[str, Any]) -> int:
    """Write the reach, exposure and grade of the view's asset uses onto
    the components of the same identity, and the context owner and
    non-upgradable reason beside them. A fact no use of the component
    stated is not written; uses of one component that disagree carry the
    strongest value as the component's and a per-location property with
    the values apart. Returns how many identities matched no component."""
    rows_by_identity: Dict[str, List[Dict[str, Any]]] = {}
    for row in view_document.get("assets") or []:
        if isinstance(row, dict) and isinstance(row.get("identity"), str):
            rows_by_identity.setdefault(row["identity"], []).append(row)
    matched: set = set()
    for component in cbom.get("components") or []:
        if not isinstance(component, dict) or component.get("type") != "cryptographic-asset":
            continue
        identity = component_asset_identity(component)
        rows = rows_by_identity.get(identity or "") or []
        if not rows:
            continue
        matched.add(identity)
        properties = _component_fact_properties(component, rows, component_places(component))
        if properties:
            component["properties"] = list(component.get("properties") or []) + properties
    unmatched = [identity for identity in rows_by_identity if identity not in matched]
    return len(unmatched)


def _strongest(values: List[Optional[str]]) -> Tuple[Optional[str], bool]:
    """The strongest of a fact's values across uses, and whether they
    disagree. Reach and exposure rank by the view's order (proven first,
    not assessed last); grade by severity."""
    order = {
        "proven": 0,
        "likely": 1,
        "unknown": 2,
        "unlikely": 3,
        "refuted": 3,
        "not_assessed": 4,
        "critical": 0,
        "high": 1,
        "moderate": 2,
        "low": 3,
        "shielded": 4,
        "unassessed": 5,
    }
    present = [value for value in values if value]
    if not present:
        return None, False
    best = min(present, key=lambda value: order.get(value, len(order)))
    return best, len(set(present)) > 1


def _component_fact_properties(
    component: Dict[str, Any],
    rows: List[Dict[str, Any]],
    places: List[Tuple[str, Optional[int]]],
) -> List[Dict[str, str]]:
    """The properties one component takes from the uses of its identity:
    the strongest reach, exposure and grade as plain properties, and a
    per-location property when the uses disagree on any of them; the
    context owner when no decision owns a use (a decision owner is
    already on the component as ``depscan:triage:owner``), and the
    non-upgradable reason."""
    existing = {
        prop.get("name")
        for prop in component.get("properties") or []
        if isinstance(prop, dict) and isinstance(prop.get("name"), str)
    }
    properties: List[Dict[str, str]] = []
    disagree = False
    for field, name in USE_FACT_PROPERTIES:
        strongest, differs = _strongest([row.get(field) for row in rows])
        disagree = disagree or differs
        if strongest and name not in existing:
            properties.append({"name": name, "value": strongest})
    if disagree and places:
        per_place: Dict[str, Dict[str, str]] = {}
        for row in rows:
            stated: Dict[str, str] = {
                field: str(row.get(field))
                for field, _name in USE_FACT_PROPERTIES
                if row.get(field)
            }
            if not stated:
                continue
            for location in row.get("locations") or []:
                file = location.get("file")
                if not isinstance(file, str) or not file:
                    continue
                line = location.get("line")
                label = file if not isinstance(line, int) else f"{file}:{line}"
                per_place[label] = stated
        for label, stated in sorted(per_place.items()):
            properties.append(
                {
                    "name": f"depscan:crypto:location:{label}",
                    "value": json.dumps(stated, sort_keys=True),
                }
            )
    decided_owner = any(row.get("decision") and row.get("owner") for row in rows)
    if not decided_owner:
        for row in rows:
            if row.get("owner") and "depscan:crypto:owner" not in existing:
                properties.append({"name": "depscan:crypto:owner", "value": row["owner"]})
                break
    for row in rows:
        if row.get("nonUpgradable") and "depscan:crypto:nonUpgradable" not in existing:
            properties.append(
                {"name": "depscan:crypto:nonUpgradable", "value": str(row["nonUpgradable"])}
            )
            break
    return properties


def _manifest_time(manifest: Dict[str, Any]) -> str:
    """The scan's own end time as the annotations' timestamp, its start
    time when it recorded no end, and now when the manifest states
    neither (a hand-built document under test)."""
    for key in ("endUtc", "startUtc"):
        value = manifest.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _add_annotations(
    cbom: Dict[str, Any],
    findings: List[Dict[str, Any]],
    manifest: Dict[str, Any],
) -> int:
    """One annotation per crypto finding about an asset this CBOM
    carries: the rule, the kind (misuse or migration), the title and the
    recommendation, with the places the finding named. A finding no
    component carries is left out; the caller counts it. The subjects
    come from :func:`subjects_for_finding`, so a certificate component
    whose redacted bom-ref names no identity is still reached through
    the file its occurrences name. The text is built from the finding's
    own fields only, so no key material can reach it."""
    from analysis_lib.findings.vdr_write import crypto_component_index, subjects_for_finding

    component_index = crypto_component_index(cbom.get("components") or [])
    timestamp = _manifest_time(manifest)
    annotations: List[Dict[str, Any]] = []
    skipped = 0
    for index, finding in enumerate(findings, start=1):
        if not isinstance(finding, dict):
            continue
        subjects = subjects_for_finding(finding, component_index)
        if not subjects:
            skipped += 1
            continue
        properties = _props_map(finding)
        kind = properties.get("crypto.kind") or "misuse"
        parts = [str(finding.get("rule") or ""), f"({kind})"]
        title = str(finding.get("title") or "").strip()
        if title:
            parts.append(title)
        recommendation = properties.get("crypto:recommendation")
        if recommendation:
            parts.append(recommendation)
        places = []
        for location in finding.get("locations") or []:
            if not isinstance(location, dict) or not isinstance(location.get("file"), str):
                continue
            line = location.get("line")
            places.append(location["file"] + (f":{line}" if isinstance(line, int) else ""))
        if places:
            parts.append("at " + ", ".join(places))
        annotations.append(
            {
                "bom-ref": f"depscan/annotation/crypto/{index}",
                "subjects": subjects,
                "annotator": {"organization": {"name": _ANNOTATION_ORGANIZATION}},
                "timestamp": timestamp,
                "text": "; ".join(parts),
            }
        )
    if annotations:
        cbom["annotations"] = annotations
    return skipped


def benchmark_rows(cbom_present: bool) -> List[Dict[str, Any]]:
    """The compliance benchmark rows for a CBOM, the listing the view
    document carries; the module that renders compliance reports reads
    the same function."""
    return compliance.cbom_benchmarks(cbom_present)
