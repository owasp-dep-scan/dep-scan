"""The standalone CycloneDX VEX document of findings.

The VDR carries the statements inside it, as the ``analysis`` object of
every vulnerability entry; this module builds the standalone document the
``depscan vex`` verb writes and a ``--vex`` option reads back: one
vulnerability entry per finding, its ``analysis`` the statement
:func:`analysis_lib.vex.status.vex_status` returns, and each ``affects``
ref naming the package URL itself, so the reader resolves the component
without walking a component tree. The findings' properties travel along,
so the document names the grade, the axes and the evidence ids behind
every statement.

The document validates against the CycloneDX 1.6 and 1.7 schemas, which
the vex verb checks offline before it writes one; the committed fixtures
are checked with ``cdx-validate`` besides. The shapes are the VDR's, which
the scan validates the same way.
"""

from collections import Counter
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from analysis_lib.evidence.lookup import split_purl_version
from analysis_lib.purls import comparable_purl, decoded_purl, purl_type
from analysis_lib.vex.status import DecisionLookup, decision_of, vex_status

#: The CycloneDX specification the document is written at. The scan writes
#: its VDR at this version too, unless ``--spec-version 1.6`` asked for the
#: older one.
SPEC_VERSION = "1.7"

#: The purl types that name a container image or an OS package; every
#: other component of a VEX document is a library.
_COMPONENT_TYPES = {
    "docker": "container",
    "oci": "container",
    "deb": "operating-system",
    "rpm": "operating-system",
    "apk": "operating-system",
    "alpm": "operating-system",
}


def _component(purl: str) -> Dict[str, Any]:
    """The component entry one purl becomes, named so the document reads:
    the name is the decoded purl name with its ``pkg:<type>/`` head and
    its ``@version`` cut, and the version the purl's own. The qualifiers
    and subpath are cut before the decoding, so an encoded ``?`` or ``#``
    stays part of the name."""
    ptype = purl_type(purl)
    raw = str(purl).split("?", 1)[0].split("#", 1)[0]
    plain = decoded_purl(raw)
    prefix = f"pkg:{ptype}/" if ptype else "pkg:"
    name = plain[len(prefix) :] if plain.startswith(prefix) else plain
    _, version = split_purl_version(comparable_purl(purl))
    if version and name.endswith(f"@{version}"):
        name = name[: -(len(version) + 1)]
    entry: Dict[str, Any] = {
        "type": _COMPONENT_TYPES.get(ptype, "library"),
        "name": name,
        "purl": str(purl),
        "bom-ref": str(purl),
    }
    if version:
        entry["version"] = version
    return entry


def build_cyclonedx_vex(
    findings: Iterable[Mapping[str, Any]],
    *,
    decisions: Optional[DecisionLookup] = None,
    spec_version: str = SPEC_VERSION,
    serial_number: str,
    timestamp: str,
    tool_name: str = "dep-scan",
    tool_version: str = "",
) -> Tuple[Dict[str, Any], Dict[str, int]]:
    """The CycloneDX VEX document of the findings, and the statement counts.

    ``findings`` are finding documents, the shape the findings document and
    the saved scan publish. ``decisions`` maps an (advisory, comparable
    purl) pair to the triage decision that selects it, the winner the
    decisions application chose; one id names every version of one package
    an advisory hits, so the pair is what names the finding a decision
    decided. A finding the map does not name that carries a saved
    ``triage`` object is stated through that decision, and the rest follow
    the evidence table.
    A finding that names no package is left out and counted, because a VEX
    statement names the products it speaks about and there is nothing here
    to name. ``serial_number`` is the ``urn:uuid:`` name of the document,
    which the caller derives from the scan so two documents of one scan
    share it; ``timestamp`` is the generation time.

    The statement counts are keyed by the OpenVEX status names, which both
    formats share, plus ``without_purl``.
    """
    components: Dict[str, Dict[str, Any]] = {}
    vulnerabilities: List[Dict[str, Any]] = []
    counts: Counter = Counter()
    used_refs: set = set()
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        purls = list(dict.fromkeys(str(purl) for purl in finding.get("components") or []))
        if not purls:
            counts["without_purl"] += 1
            continue
        # The components are registered before the entry that affects them,
        # so every affects ref is the bom-ref of the component it resolves
        # to: two spellings of one comparable purl both point at the one
        # component the first of them named.
        refs: List[str] = []
        for purl in purls:
            key = comparable_purl(purl)
            if key not in components:
                components[key] = _component(purl)
            if components[key]["bom-ref"] not in refs:
                refs.append(components[key]["bom-ref"])
        finding_id = str(finding.get("id") or "")
        rule = str(finding.get("rule") or "")
        lookup = decisions or {}
        decision = None
        for purl in purls:
            key = (rule, comparable_purl(purl))
            if key in lookup:
                decision = lookup[key]
                break
        status = vex_status(dict(finding), decision or decision_of(dict(finding)))
        counts[status.openvex_status] += 1
        ref = finding_id
        taken = 1
        while ref in used_refs:
            taken += 1
            ref = f"{finding_id}-{taken}"
        used_refs.add(ref)
        entry: Dict[str, Any] = {
            "bom-ref": ref,
            "id": str(finding.get("rule") or finding_id),
            "ratings": [{"severity": str(finding.get("severity") or "unknown")}],
            "analysis": status.cyclonedx,
            "affects": [{"ref": affects_ref} for affects_ref in refs],
        }
        if finding.get("title"):
            entry["description"] = str(finding["title"])
        props = [
            {"name": str(prop.get("name")), "value": str(prop.get("value") or "")}
            for prop in finding.get("properties") or []
            if isinstance(prop, Mapping) and prop.get("name")
        ]
        if props:
            entry["properties"] = props
        vulnerabilities.append(entry)
    document: Dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": serial_number,
        "version": 1,
    }
    metadata: Dict[str, Any] = {}
    if timestamp:
        metadata["timestamp"] = timestamp
    tool: Dict[str, Any] = {"type": "application", "name": tool_name}
    if tool_version:
        tool["version"] = tool_version
        tool["purl"] = f"pkg:pypi/{tool_name}@{tool_version}"
        tool["bom-ref"] = tool["purl"]
    metadata["tools"] = {"components": [tool]}
    document["metadata"] = metadata
    if components:
        document["components"] = sorted(
            components.values(), key=lambda component: component["bom-ref"]
        )
    if vulnerabilities:
        document["vulnerabilities"] = vulnerabilities
    return document, dict(counts)
