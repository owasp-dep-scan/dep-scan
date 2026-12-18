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
import re
import uuid
from typing import Any, Dict, List, Optional, Tuple

from analysis_lib.findings.vdr_write import (
    crypto_component_index,
    left_out_text,
    package_subjects,
    subjects_for_finding,
)
from depscan.lib.crypto_inventory import build_cbom, component_places
from depscan.lib.crypto_view import (
    _GRADE_ORDER,
    _REACH_ORDER,
    DEFAULT_POLICY,
    _props_map,
    context_from_manifest,
    documents_for_scan,
    load_records,
    view,
)

#: The view row fields and the component property each rides on.
USE_FACT_PROPERTIES = (
    ("reach", "depscan:crypto:reach", _REACH_ORDER),
    ("exposure", "depscan:crypto:exposure", _REACH_ORDER),
    ("grade", "depscan:crypto:grade", _GRADE_ORDER),
)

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
    identities: Dict[str, str] = {}
    cbom = build_cbom(
        documents,
        source_root=source_root,
        project_context=context,
        findings=findings,
        identities=identities,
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
    unmatched = _attach_use_facts(cbom, view_document, identities)
    if unmatched:
        warnings.append(
            f"{len(unmatched)} crypto asset use(s) in the view name no component this CBOM "
            "carries; their reach and grade are stated in the view only: " + "; ".join(unmatched)
        )
    skipped = _add_annotations(cbom, findings, manifest, identities)
    if skipped:
        warnings.append(
            f"{len(skipped)} crypto finding(s) name no component this CBOM carries; "
            "they are not in the annotations and stay in the findings document: "
            + left_out_text(skipped)
        )
    _stamp_metadata(cbom, manifest)
    return cbom, warnings


def _stamp_metadata(cbom: Dict[str, Any], manifest: Dict[str, Any]) -> None:
    """The document's serial number, time and the tool that annotated it.
    The time is the scan's own; the serial number is derived from the
    scan's handle, so one scan renders to one serial number, and is random
    when the manifest has no handle."""
    handle = manifest.get("handle")
    if isinstance(handle, str) and handle:
        serial = uuid.uuid5(uuid.NAMESPACE_URL, f"https://owasp.org/dep-scan/cbom/{handle}")
    else:
        serial = uuid.uuid4()
    cbom["serialNumber"] = f"urn:uuid:{serial}"
    metadata = cbom.setdefault("metadata", {})
    metadata["timestamp"] = _manifest_time(manifest)
    from depscan import get_version

    metadata["tools"] = {
        "components": [
            {
                "type": "application",
                "name": "depscan",
                "version": get_version(),
                "publisher": _ANNOTATION_ORGANIZATION,
            }
        ]
    }


def _attach_use_facts(
    cbom: Dict[str, Any], view_document: Dict[str, Any], identities: Dict[str, str]
) -> List[str]:
    """Write the reach, exposure and grade of the view's asset uses onto
    the components of the same identity, and the context owner and
    non-upgradable reason beside them. A fact no use of the component
    stated is not written; uses of one component that disagree carry the
    strongest value as the component's and a per-location property with
    the values apart. A component is matched through ``identities`` (the
    identity of the bom-ref the CBOM writes, which survives the redaction
    of a certificate's or key's ref). Returns one text per identity that
    matched no component, naming the identity and the places of its uses."""
    rows_by_identity: Dict[str, List[Dict[str, Any]]] = {}
    for row in view_document.get("assets") or []:
        if isinstance(row, dict) and isinstance(row.get("identity"), str):
            rows_by_identity.setdefault(row["identity"], []).append(row)
    matched: set = set()
    for component in cbom.get("components") or []:
        if not isinstance(component, dict) or component.get("type") != "cryptographic-asset":
            continue
        candidates = _candidate_identities(component, identities)
        rows = [row for identity in candidates for row in rows_by_identity.get(identity, [])]
        if not rows:
            continue
        matched.update(candidates)
        properties = _component_fact_properties(component, rows, component_places(component))
        if properties:
            component["properties"] = list(component.get("properties") or []) + properties
    unmatched = []
    for identity, rows in rows_by_identity.items():
        if identity in matched:
            continue
        places = sorted(
            {
                str(location["file"]) + (f":{location['line']}" if location.get("line") else "")
                for row in rows
                for location in row.get("locations") or []
                if isinstance(location, dict) and location.get("file")
            }
        )
        unmatched.append(identity + (f" ({', '.join(places)})" if places else ""))
    return sorted(unmatched)


def _candidate_identities(component: Dict[str, Any], identities: Dict[str, str]) -> List[str]:
    """The asset identities the view's rows may name this component by:
    the identity of its bom-ref, and, for related crypto material whose
    ref names none (``crypto/material/shared-secret@shared-secret``), the
    ``kind=<type>;name=<name>`` identities the material's records carry,
    spelled with the type as the BOM states it and as the evidence
    adapter folds it (a shared secret is a ``secret``)."""
    identity = identities.get(component.get("bom-ref") or "")
    if identity:
        return [identity]
    crypto = component.get("cryptoProperties")
    material = crypto.get("relatedCryptoMaterialProperties") if isinstance(crypto, dict) else None
    kind = material.get("type") if isinstance(material, dict) else None
    name = component.get("name")
    if not (isinstance(kind, str) and kind and isinstance(name, str) and name):
        return []
    folded_name = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    kinds = [kind]
    if kind in _FOLDED_MATERIAL_KINDS:
        kinds.append(_FOLDED_MATERIAL_KINDS[kind])
    return [f"kind={each};name={folded_name}" for each in kinds]


#: The material types the evidence adapter folds into another kind.
_FOLDED_MATERIAL_KINDS = {"shared-secret": "secret", "secret-key": "secret", "nonce": "iv"}


def _strongest(values: List[Optional[str]], order: Dict[str, int]) -> Tuple[Optional[str], bool]:
    """The strongest of a fact's values across uses, and whether they
    disagree. ``order`` ranks the values, the strongest first (the view's
    reach order for reach and exposure, its grade order for grade)."""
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
    for field, name, order in USE_FACT_PROPERTIES:
        strongest, differs = _strongest([row.get(field) for row in rows], order)
        disagree = disagree or differs
        if strongest and name not in existing:
            properties.append({"name": name, "value": strongest})
    if disagree and places:
        per_place: Dict[str, Dict[str, str]] = {}
        for row in rows:
            stated: Dict[str, str] = {
                field: str(row.get(field))
                for field, _name, _order in USE_FACT_PROPERTIES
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
    identities: Dict[str, str],
) -> List[Dict[str, Any]]:
    """One annotation per crypto finding about a component this CBOM
    carries: the rule, the kind (misuse or migration), the title and the
    recommendation, with the places the finding named. The subjects are
    the components of the finding's asset identity (a certificate is
    matched through ``identities`` although its ref is redacted); a
    finding that names no asset is about the package component its purl
    names, else the CBOM's root component. Returns the findings no
    component carries, which the caller names. The text is built from the
    finding's own fields only, so no key material can reach it."""
    components = cbom.get("components") or []
    component_index = crypto_component_index(components, identities)
    root = (cbom.get("metadata") or {}).get("component")
    packages: Dict[str, str] = {}
    for component in [*components, root]:
        if isinstance(component, dict) and component.get("purl") and component.get("bom-ref"):
            packages.setdefault(str(component["purl"]), str(component["bom-ref"]))
    root_ref = root.get("bom-ref") if isinstance(root, dict) else None
    timestamp = _manifest_time(manifest)
    names_by_ref = {
        str(component["bom-ref"]): str(component["name"])
        for component in [*components, root]
        if isinstance(component, dict) and component.get("bom-ref") and component.get("name")
    }
    seen_texts: set = set()
    annotations: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []
    for index, finding in enumerate(findings, start=1):
        if not isinstance(finding, dict):
            continue
        if any(
            isinstance(asset, dict) and asset.get("identity")
            for asset in finding.get("assets") or []
        ):
            subjects = subjects_for_finding(finding, component_index)
        else:
            subjects = package_subjects(finding, packages) or (
                [root_ref] if isinstance(root_ref, str) else []
            )
        if not subjects:
            skipped.append(finding)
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
        names = []
        for ref in subjects:
            name = names_by_ref.get(ref)
            if name and name not in names:
                names.append(name)
        if names:
            parts.append("about " + ", ".join(names))
        text = "; ".join(parts)
        if text in seen_texts:
            # Two findings of one rule about the same asset with no
            # places read the same; the finding id tells them apart.
            text += f"; finding {finding.get('id')}"
        seen_texts.add(text)
        annotations.append(
            {
                "bom-ref": f"depscan/annotation/crypto/{index}",
                "subjects": subjects,
                "annotator": {"organization": {"name": _ANNOTATION_ORGANIZATION}},
                "timestamp": timestamp,
                "text": text,
            }
        )
    if annotations:
        cbom["annotations"] = annotations
    return skipped
