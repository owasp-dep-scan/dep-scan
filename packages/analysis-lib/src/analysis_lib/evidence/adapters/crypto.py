"""The crypto sections of the producers' reports -> evidence records.

This module is the only code that knows the crypto shapes of golem, rusi,
kosi and dosai, and the cryptographic-asset components of a cdxgen BOM. It
is the reader behind the crypto analyzer: one ``extract`` per producer,
chosen by the ``producer`` argument, plus :func:`extract_bom` for the BOM
components the inventory keeps. Every record names the crypto asset it is
about (an algorithm by its OID and parameter set, a certificate or a public
key by its hash, a key material or a protocol by its kind), the component
purl when a ``provides`` link or the producer's own property names one, and
a location relative to the scanned tree. No record ever carries key
material or an environment value: attribute values pass the redaction of
the source paths and :func:`redact_material`, which drops a value that
reads as key material and counts it.

An engine that states nothing about whether a use is for security leaves no
mark; one that states a non-security use (kosi's form, a ``usedforsecurity``
spelling in a source analysis) keeps it in the ``crypto:non-security-use``
attribute, so the finding survives with the barrier it names.

The records are

1. ``occurrence`` records for asset uses: one per producer asset (or per
   BOM occurrence, for the BOM path), the inventory the crypto stage scores
   and the CBOM mirrors.
2. ``weakness`` records of negative polarity for the producers' findings:
   golem's ``GOLEM-CRYPTO-*``, rusi's ``weak-crypto``, kosi's finding codes
   and dosai's ``DOSAI-CRYPTO-*``. The cdx-audit pack's annotations are the
   cdx-audit adapter's records and are never built here, so no producer's
   finding is made twice.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from analysis_lib.evidence import (
    EvidenceAsset,
    EvidenceCaveat,
    EvidenceLocation,
    EvidenceProducer,
)
from analysis_lib.evidence.adapters import (
    AdapterResult,
    SkipTally,
    SourcePaths,
    as_dict,
    as_hashable_str,
    as_line,
    as_list,
    as_str,
    build_record,
    cdxgen_version_text,
    guard_extract,
    neutral_discriminator,
)
from analysis_lib.findings.assets import asset_from_bom_ref, make_asset

#: The producers whose crypto sections this module reads, in the order the
#: findings converter prefers them when two describe the same use.
PRODUCER_NAMES = ("golem", "dosai", "kosi", "rusi")

_ENGINE_BY_ALIAS = {
    "golem": "golem",
    "rusi": "rusi",
    "kosi": "kosi",
    "dosai": "dosai",
}

#: The properties cdxgen writes on a crypto component to name the engine
#: that found the use, and what they carry: the engine's own symbol and,
#: where it states one, the file:line spelling of the use.
_TOOL_SYMBOL_PROPERTIES = {
    "golem": "cdx:golem:crypto:symbol",
    "rusi": "cdx:rusi:crypto:symbol",
}

_TOOL_LOCATION_PROPERTIES = {
    "golem": "cdx:golem:crypto:sourceLocation",
    "rusi": "cdx:rusi:crypto:sourceLocation",
    "dosai": "cdx:dosai:crypto:id",
}

#: A PEM body or a bare block of key-material base64: never stored.
_KEY_MATERIAL = re.compile(
    r"-----BEGIN [A-Z0-9 ]+-----|"
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{64,}={0,2}(?![A-Za-z0-9+/=])"
)

#: Fields whose value is a secret by name; the value is dropped and the
#: name kept.
_SECRET_FIELDS = ("value", "secret", "password", "keyMaterial", "privateKey")


def redact_material(value: Any, paths: SourcePaths, tally: SkipTally) -> Any:
    """``value`` with any key material or secret taken out, at any depth.

    A string that carries a PEM body or a long base64 blob is replaced by a
    counted ``<redacted material>`` marker, a field whose name names a
    secret loses its value, and every string is passed through the source
    paths' redaction first, so a checkout path or a home directory never
    reaches a record either.
    """
    if isinstance(value, str):
        text = paths.redact(value)
        if _KEY_MATERIAL.search(text):
            tally.add("attribute values that read as key material")
            return "<redacted material>"
        return text
    if isinstance(value, list):
        return [redact_material(item, paths, tally) for item in value]
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if isinstance(key, str) and key in _SECRET_FIELDS and item not in (None, "", [], {}):
                tally.add("secret-named attribute values")
                out[key] = "<redacted>"
                continue
            out[key] = redact_material(item, paths, tally)
        return out
    return value


def _properties(component: dict) -> Dict[str, str]:
    """A component's ``properties`` as a name -> value map."""
    out: Dict[str, str] = {}
    for prop in as_list(as_dict(component.get("properties"))):
        prop = as_dict(prop)
        name = as_str(prop.get("name"))
        if name:
            out[name] = as_str(prop.get("value"))
    return out


def component_properties(component: dict) -> Dict[str, str]:
    """The ``cdx:crypto:*`` and ``cdx:<tool>:crypto*`` properties of one
    cryptographic-asset component, as the records carry them."""
    keep = {}
    for name, value in _properties(component).items():
        if name.startswith("cdx:crypto:") or ":crypto" in name:
            keep[name] = value
    return keep


def _bom_asset(component: dict) -> Optional[Any]:
    """The asset a cryptographic-asset component names, from its identity
    fields, or None for a component that names no stable identity."""
    crypto = as_dict(component.get("cryptoProperties"))
    asset_type = as_str(crypto.get("assetType"))
    oid = as_str(crypto.get("oid"))
    algorithm = as_dict(crypto.get("algorithmProperties"))
    params = as_str(algorithm.get("parameterSetIdentifier"))
    certificate = as_dict(crypto.get("certificateProperties"))
    material = as_dict(crypto.get("relatedCryptoMaterialProperties"))
    fingerprint = as_str(as_dict(certificate.get("fingerprint")).get("content"))
    if not fingerprint:
        fingerprint = as_str(as_dict(material.get("fingerprint")).get("content"))
    if fingerprint and re.fullmatch(r"[0-9a-fA-F]{64}", fingerprint):
        # A bare hex fingerprint is a SHA-256 digest; the canonical identity
        # spells the algorithm, the way a bom-ref's hash tail does.
        fingerprint = "sha256:" + fingerprint.lower()
    kind = {
        "algorithm": "algorithm",
        "certificate": "certificate",
        "related-crypto-material": as_str(material.get("type")) or "material",
        "protocol": "protocol",
    }.get(asset_type)
    if not kind:
        return None
    fields: Dict[str, str] = {"kind": kind}
    if oid:
        fields["oid"] = oid
    if params:
        fields["params"] = params
    if fingerprint:
        fields["fingerprint"] = fingerprint
    if len(fields) == 1:
        # No OID, no hash: the component's name is what stays distinguishable.
        name = as_str(certificate.get("subjectName")) or as_str(component.get("name"))
        if name:
            fields["name"] = name[-64:]
    try:
        return make_asset("crypto-asset", **fields)
    except ValueError:
        return None


class _BomCryptoIndex:
    """What the adapters join an engine's records against: the scan's crypto
    components by OID, by parameter set, by producer attribution and by
    normalised name, and the component purls that provide them."""

    def __init__(
        self,
        bom_components: Optional[Iterable[dict]],
        extra_components: Optional[Iterable[dict]] = None,
        dependencies: Optional[Iterable[dict]] = None,
    ) -> None:
        self.by_ref: Dict[str, dict] = {}
        self.by_oid: Dict[str, List[dict]] = {}
        self.by_name: Dict[str, List[dict]] = {}
        self.attribution: Dict[Tuple[str, str], dict] = {}
        self.provides: Dict[str, str] = {}
        for component in list(bom_components or []) + list(extra_components or []):
            component = as_dict(component)
            if as_str(component.get("type")) != "cryptographic-asset":
                continue
            ref = as_str(component.get("bom-ref"))
            if ref:
                self.by_ref[ref] = component
            crypto = as_dict(component.get("cryptoProperties"))
            oid = as_str(crypto.get("oid"))
            if oid:
                self.by_oid.setdefault(oid, []).append(component)
            name = _name_key(as_str(component.get("name")))
            if name:
                self.by_name.setdefault(name, []).append(component)
            for prop_name, value in _properties(component).items():
                if ":crypto" in prop_name and value:
                    self.attribution.setdefault((prop_name, value), component)
        for dep in as_list(dependencies):
            dep = as_dict(dep)
            provider = as_hashable_str(dep.get("ref"))
            for provided in as_list(dep.get("provides")):
                provided = as_str(provided)
                if provided and provider and provided in self.by_ref:
                    self.provides.setdefault(provided, provider)

    def purl_of(self, component: dict, components_by_ref: Dict[str, dict]) -> str:
        """The component purl that provides ``component``, or the empty
        string: the provider the ``provides`` links name, else the provider
        the bom-ref's subject evidence names."""
        crypto_ref = as_str(component.get("bom-ref"))
        provider_ref = self.provides.get(crypto_ref)
        if provider_ref:
            provider = components_by_ref.get(provider_ref)
            if provider is not None:
                return as_str(provider.get("purl"))
        return ""

    def component_for(
        self, producer: str, symbol: str = "", location: str = ""
    ) -> Optional[dict]:
        """The crypto component one engine use belongs to, from the engine's
        own symbol or location property."""
        for prop in (
            _TOOL_SYMBOL_PROPERTIES.get(producer),
            _TOOL_LOCATION_PROPERTIES.get(producer),
        ):
            if not prop:
                continue
            if symbol:
                found = self.attribution.get((prop, symbol))
                if found is not None:
                    return found
            if location:
                found = self.attribution.get((prop, location))
                if found is not None:
                    return found
        return None


def _name_key(name: str) -> str:
    """An algorithm name folded to one spelling, so ``sha-1``, ``SHA-1`` and
    ``sha1`` join and ``3DES`` and ``Triple-DES`` stay what the producers
    call them."""
    return re.sub(r"[^a-z0-9]", "", name.casefold())


def _asset_for(
    index: Optional[_BomCryptoIndex],
    name: str,
    oid: str = "",
    params: str = "",
    kind: str = "algorithm",
) -> Any:
    """The asset one engine record is about: the identity the OID and
    parameter set name when the engine states them or the BOM join finds
    one, else the engine's own name."""
    fields: Dict[str, str] = {}
    if oid:
        fields["oid"] = oid
    if params:
        fields["params"] = params
    if not fields and index is not None:
        key = _name_key(name)
        for candidate in index.by_name.get(key, []):
            found = _bom_asset(candidate)
            if found is not None and "oid=" in found.identity:
                fields = dict(_identity_fields(found))
                break
    if not fields:
        fields = {"kind": kind}
        if name:
            fields["name"] = _name_key(name)[:64]
    try:
        return make_asset("crypto-asset", **fields)
    except ValueError:
        return None


def _identity_fields(asset: Any) -> Dict[str, str]:
    """The identity fields of an asset, read back from its identity text."""
    out: Dict[str, str] = {}
    for part in asset.identity.split(";"):
        name, _, value = part.partition("=")
        out[name] = value
    return out


def _record_assets(
    asset: Any, ref: str, index: Optional[_BomCryptoIndex], components_by_ref: Dict[str, dict]
) -> Tuple[List[EvidenceAsset], str]:
    """The subject assets of one record: the asset, with the ref the BOM's
    component carries when the asset joined one, and that component's
    provider purl."""
    assets: List[EvidenceAsset] = []
    purl = ""
    component = None
    if index is not None and ref:
        component = index.by_ref.get(ref)
    if component is None and index is not None:
        identity = _identity_fields(asset)
        for candidate in index.by_oid.get(identity.get("oid", ""), []):
            component = candidate
            break
    evidence_ref = as_str((component or {}).get("bom-ref")) or ref
    if evidence_ref:
        try:
            from_ref = asset_from_bom_ref(evidence_ref)
            if from_ref is not None:
                asset = from_ref
        except ValueError:
            pass
    if asset is not None:
        assets.append(
            EvidenceAsset(
                type=asset.type,
                identity=asset.identity,
                ref=evidence_ref or None,
            )
        )
    if index is not None and component is not None:
        purl = index.purl_of(component, components_by_ref)
    return assets, purl


def _location(
    paths: SourcePaths,
    file: Any,
    line: Any = None,
    function: str = "",
) -> Tuple[Optional[EvidenceLocation], str]:
    """The record location of one producer position, and the location
    spelling the BOM attribution carries (``file:line:column``)."""
    rel = paths.relative(file)
    line_no = as_line(line)
    if rel is None:
        return None, ""
    spelling = f"{rel}:{line_no}" if line_no else rel
    return EvidenceLocation(file=rel, line=line_no, method=function or None), spelling


def _engine_report(report, producer: str) -> Tuple[Optional[dict], Optional[str]]:
    """The parsed report object when it carries the engine's identity, with
    the reason when it does not."""
    if isinstance(report, (str, bytes)):
        import json

        try:
            report = json.loads(report)
        except ValueError as exc:
            return None, f"the report is not valid JSON: {exc}"
    if not isinstance(report, dict):
        return None, f"the report is a {type(report).__name__}, not a JSON object"
    tool = as_dict(report.get("tool"))
    named = as_str(tool.get("name"))
    if not named:
        return None, "the report names no tool"
    if _name_key(named) != _name_key(producer):
        return None, f"the report is {named}'s, not {producer}'s"
    return report, None


# ---------------------------------------------------------------------------
# golem
# ---------------------------------------------------------------------------


def _golem_source_paths(report: dict, source_root: Optional[str], scan_root: Optional[str]):
    options = as_dict(report.get("options"))
    runtime = as_dict(report.get("runtime"))
    roots = [options.get("directory"), runtime.get("workingDir"), source_root]
    for module in as_list(report.get("modules")):
        module = as_dict(module)
        if module.get("main"):
            roots.append(module.get("dir"))
    return SourcePaths(roots, scan_root=scan_root, anchor=source_root)


@guard_extract("crypto:golem")
def extract_golem(
    report,
    *,
    source: str,
    producer_version: str = "",
    bom_components: Optional[Iterable[dict]] = None,
    extra_components: Optional[Iterable[dict]] = None,
    dependencies: Optional[Iterable[dict]] = None,
    source_root: Optional[str] = None,
    scan_root: Optional[str] = None,
) -> AdapterResult:
    """The crypto section of one golem report as records."""
    report, reason = _engine_report(report, "golem")
    if report is None:
        return _not_assessed(reason or "the report could not be read")
    crypto = as_dict(report.get("crypto"))
    if not crypto:
        return _not_assessed("the golem report carries no crypto section")
    tool = as_dict(report.get("tool"))
    version = producer_version or as_str(tool.get("version")) or "unknown"
    producer = EvidenceProducer(name="golem", version=version, report_schema_version="unknown")
    paths = _golem_source_paths(report, source_root, scan_root)
    index = _BomCryptoIndex(bom_components, extra_components, dependencies)
    components_by_ref = _components_by_ref(bom_components, extra_components)
    tally = SkipTally()
    records = []
    assets_by_id = {
        as_hashable_str(a.get("id")): a
        for a in as_list(crypto.get("assets"))
        if isinstance(a, dict) and as_hashable_str(a.get("id"))
    }
    operations_by_id = {
        as_hashable_str(o.get("id")): o
        for o in as_list(crypto.get("operations"))
        if isinstance(o, dict) and as_hashable_str(o.get("id"))
    }
    for asset in as_list(crypto.get("assets")):
        record = _golem_asset_record(
            asset, producer, source, paths, index, components_by_ref, tally
        )
        if record is not None:
            records.append(record)
    for material in as_list(crypto.get("materials")):
        record = _golem_material_record(
            material, producer, source, paths, index, components_by_ref, tally
        )
        if record is not None:
            records.append(record)
    for protocol in as_list(crypto.get("protocols")):
        record = _golem_protocol_record(
            protocol, producer, source, paths, index, components_by_ref, tally
        )
        if record is not None:
            records.append(record)
    for finding in as_list(crypto.get("findings")):
        record = _golem_finding_record(
            finding,
            producer,
            source,
            paths,
            index,
            components_by_ref,
            tally,
            assets_by_id,
            operations_by_id,
        )
        if record is not None:
            records.append(record)
    return _finished(records, paths, tally)


def _components_by_ref(
    bom_components: Optional[Iterable[dict]], extra_components: Optional[Iterable[dict]]
) -> Dict[str, dict]:
    out: Dict[str, dict] = {}
    for component in list(bom_components or []) + list(extra_components or []):
        component = as_dict(component)
        ref = as_str(component.get("bom-ref"))
        if ref:
            out[ref] = component
    return out


def _golem_asset_record(asset, producer, source, paths, index, components_by_ref, tally):
    if not isinstance(asset, dict):
        tally.add("golem crypto assets that are not objects")
        return None
    oid = as_str(asset.get("oid"))
    name = as_str(asset.get("name"))
    asset_obj = _asset_for(index, name, oid=oid, kind="algorithm")
    position = as_dict(asset.get("range")).get("start")
    file = as_str(as_dict(position).get("filename"))
    line = as_dict(position).get("line")
    location, spelling = _location(paths, file, line, as_str(asset.get("function")))
    joined_ref = ""
    component = None
    if index is not None:
        component = index.component_for("golem", symbol=as_str(asset.get("symbol")))
    if component is not None:
        joined_ref = as_str(component.get("bom-ref"))
    assets, purl = _record_assets(asset_obj, joined_ref, index, components_by_ref)
    if not assets:
        tally.add("golem crypto assets that name no identity")
        return None
    attributes = redact_material(
        {
            key: value
            for key, value in {
                "symbol": as_str(asset.get("symbol")),
                "function": as_str(asset.get("function")),
                "primitive": as_str(asset.get("primitive")),
                "strength": as_str(asset.get("strength")),
                "usageScope": as_str(asset.get("usageScope")),
                "assetType": as_str(asset.get("assetType")),
                "location": spelling,
            }.items()
            if value
        },
        paths,
        tally,
    )
    return build_record(
        source=source,
        producer=producer,
        kind="occurrence",
        discriminator=neutral_discriminator(asset, paths, spelling),
        assets=tuple(assets),
        purls=(purl,) if purl else (),
        locations=(location,) if location else (),
        confidence="high" if oid else "medium",
        attributes=attributes,
    )


def _golem_material_record(material, producer, source, paths, index, components_by_ref, tally):
    if not isinstance(material, dict):
        tally.add("golem crypto materials that are not objects")
        return None
    kind = as_str(material.get("materialType")) or "material"
    name = as_str(material.get("name"))
    try:
        asset_obj = make_asset("crypto-asset", kind=_MATERIAL_KIND_OF(kind))
    except ValueError:
        tally.add("golem crypto materials that name no kind")
        return None
    position = as_dict(material.get("range")).get("start")
    location, spelling = _location(paths, as_str(as_dict(position).get("filename")), as_dict(position).get("line"))
    assets, purl = _record_assets(asset_obj, "", index, components_by_ref)
    attributes = redact_material(
        {key: value for key, value in {"material": kind, "location": spelling}.items() if value},
        paths,
        tally,
    )
    return build_record(
        source=source,
        producer=producer,
        kind="occurrence",
        discriminator=neutral_discriminator(material, paths, spelling, kind),
        assets=tuple(assets),
        purls=(purl,) if purl else (),
        locations=(location,) if location else (),
        attributes=attributes,
    )


#: The golem material types that map onto the identity's kind field; an
#: unknown type maps to None and the material builds no asset.
_GOLEM_MATERIAL_KINDS = {
    "private-key": "private-key",
    "public-key": "public-key",
    "secret": "secret",
    "key": "key",
    "password": "password",
    "salt": "salt",
    "iv": "iv",
    "token": "token",
    "jwt": "jwt",
}


def _MATERIAL_KIND_OF(kind: str) -> str:
    return _GOLEM_MATERIAL_KINDS.get(_name_key(kind), "material")


def _golem_protocol_record(protocol, producer, source, paths, index, components_by_ref, tally):
    if not isinstance(protocol, dict):
        tally.add("golem crypto protocols that are not objects")
        return None
    name = as_str(protocol.get("name")) or as_str(protocol.get("type"))
    try:
        asset_obj = make_asset("crypto-asset", kind="protocol", name=_name_key(name)[:64])
    except ValueError:
        tally.add("golem crypto protocols that name no identity")
        return None
    position = as_dict(protocol.get("range")).get("start")
    location, spelling = _location(paths, as_str(as_dict(position).get("filename")), as_dict(position).get("line"))
    assets, purl = _record_assets(asset_obj, "", index, components_by_ref)
    attributes = redact_material(
        {
            key: value
            for key, value in {
                "protocol": name,
                "symbol": as_str(protocol.get("symbol")),
                "location": spelling,
            }.items()
            if value
        },
        paths,
        tally,
    )
    return build_record(
        source=source,
        producer=producer,
        kind="occurrence",
        discriminator=neutral_discriminator(protocol, paths, spelling),
        assets=tuple(assets),
        purls=(purl,) if purl else (),
        locations=(location,) if location else (),
        attributes=attributes,
    )


def _golem_finding_record(
    finding,
    producer,
    source,
    paths,
    index,
    components_by_ref,
    tally,
    assets_by_id,
    operations_by_id,
):
    if not isinstance(finding, dict):
        tally.add("golem crypto findings that are not objects")
        return None
    rule = as_str(finding.get("ruleId"))
    if not rule:
        tally.add("golem crypto findings that name no rule")
        return None
    asset_ref = as_hashable_str(finding.get("assetId"))
    asset_obj = None
    component = None
    joined_ref = ""
    if asset_ref:
        engine_asset = as_dict(assets_by_id.get(asset_ref))
        oid = as_str(engine_asset.get("oid"))
        asset_obj = _asset_for(index, as_str(engine_asset.get("name")), oid=oid, kind="algorithm")
        if index is not None:
            component = index.component_for("golem", symbol=as_str(engine_asset.get("symbol")))
            if component is not None:
                joined_ref = as_str(component.get("bom-ref"))
    if asset_obj is None:
        # A finding about an operation names no algorithm asset: the
        # operation's algorithm is what the finding is about.
        operation = as_dict(operations_by_id.get(as_hashable_str(finding.get("operationId"))))
        try:
            asset_obj = make_asset(
                "crypto-asset", kind="algorithm", name=_name_key(as_str(operation.get("algorithm")) or rule)[:64]
            )
        except ValueError:
            tally.add("golem crypto findings that name no asset")
            return None
    position = as_dict(finding.get("range")).get("start")
    location, spelling = _location(paths, as_str(as_dict(position).get("filename")), as_dict(position).get("line"))
    assets, purl = _record_assets(asset_obj, joined_ref, index, components_by_ref)
    if not assets:
        tally.add("golem crypto findings that name no identity")
        return None
    attributes = redact_material(
        {
            key: value
            for key, value in {
                "ruleId": rule,
                "severity": as_str(finding.get("severity")),
                "summary": as_str(finding.get("summary")),
                "recommendation": as_str(finding.get("recommendation")),
                "confidence": as_str(finding.get("confidence")),
                "usageScope": as_str(finding.get("usageScope")),
                "location": spelling,
            }.items()
            if value
        },
        paths,
        tally,
    )
    return build_record(
        source=source,
        producer=producer,
        kind="weakness",
        polarity="negative",
        discriminator=neutral_discriminator(finding, paths, spelling),
        assets=tuple(assets),
        purls=(purl,) if purl else (),
        locations=(location,) if location else (),
        confidence="high",
        attributes=attributes,
    )


# ---------------------------------------------------------------------------
# rusi
# ---------------------------------------------------------------------------


def _rusi_source_paths(report: dict, source_root: Optional[str], scan_root: Optional[str]):
    options = as_dict(report.get("options"))
    runtime = as_dict(report.get("runtime"))
    roots = [options.get("directory"), runtime.get("working_directory"), source_root]
    return SourcePaths(roots, scan_root=scan_root, anchor=source_root)


@guard_extract("crypto:rusi")
def extract_rusi(
    report,
    *,
    source: str,
    producer_version: str = "",
    bom_components: Optional[Iterable[dict]] = None,
    extra_components: Optional[Iterable[dict]] = None,
    dependencies: Optional[Iterable[dict]] = None,
    source_root: Optional[str] = None,
    scan_root: Optional[str] = None,
) -> AdapterResult:
    """The crypto section of one rusi report as records."""
    report, reason = _engine_report(report, "rusi")
    if report is None:
        return _not_assessed(reason or "the report could not be read")
    crypto = as_dict(report.get("crypto"))
    if not crypto:
        return _not_assessed("the rusi report carries no crypto section")
    tool = as_dict(report.get("tool"))
    version = producer_version or as_str(tool.get("version")) or "unknown"
    producer = EvidenceProducer(name="rusi", version=version, report_schema_version="unknown")
    paths = _rusi_source_paths(report, source_root, scan_root)
    index = _BomCryptoIndex(bom_components, extra_components, dependencies)
    components_by_ref = _components_by_ref(bom_components, extra_components)
    tally = SkipTally()
    records = []
    for library in as_list(crypto.get("libraries")):
        record = _rusi_library_record(
            library, producer, source, paths, index, components_by_ref, tally
        )
        if record is not None:
            records.append(record)
    for component in as_list(crypto.get("components")):
        record = _rusi_component_record(
            component, producer, source, paths, index, components_by_ref, tally
        )
        if record is not None:
            records.append(record)
    for material in as_list(crypto.get("materials")):
        record = _rusi_material_record(
            material, producer, source, paths, index, components_by_ref, tally
        )
        if record is not None:
            records.append(record)
    for finding in as_list(crypto.get("findings")):
        record = _rusi_finding_record(
            finding, producer, source, paths, index, components_by_ref, tally
        )
        if record is not None:
            records.append(record)
    return _finished(records, paths, tally)


def _rusi_library_record(library, producer, source, paths, index, components_by_ref, tally):
    """One occurrence record for a crate use rusi's libraries section
    inventories: the import of md-5, sha1, sha2 or aes-gcm at a place, the
    tree's own crypto inventory as the engine saw it."""
    if not isinstance(library, dict):
        tally.add("rusi crypto libraries that are not objects")
        return None
    name = as_str(library.get("path"))
    if not name:
        tally.add("rusi crypto libraries that name no crate")
        return None
    asset_obj = _asset_for(index, name)
    if asset_obj is None:
        try:
            asset_obj = make_asset(
                "crypto-asset", kind="algorithm", name=name[:64]
            )
        except ValueError:
            tally.add("rusi crypto libraries that name no identity")
            return None
    file = as_str(library.get("file_path"))
    position = as_dict(library.get("position"))
    location, spelling = _location(paths, file, position.get("line"))
    component_obj = None
    if index is not None:
        component_obj = index.component_for("rusi", symbol=as_str(library.get("id")))
    joined_ref = as_str((component_obj or {}).get("bom-ref"))
    assets, purl = _record_assets(asset_obj, joined_ref, index, components_by_ref)
    if not assets:
        tally.add("rusi crypto libraries that name no identity")
        return None
    attributes = redact_material(
        {
            key: value
            for key, value in {
                "crate": name,
                "family": as_str(library.get("family")),
                "packagePath": as_str(library.get("package_path")),
                "location": spelling,
            }.items()
            if value
        },
        paths,
        tally,
    )
    return build_record(
        source=source,
        producer=producer,
        kind="occurrence",
        polarity="positive",
        discriminator=neutral_discriminator(library, paths, spelling),
        assets=tuple(assets),
        purls=(purl,) if purl else (),
        locations=(location,) if location else (),
        attributes=attributes,
    )


def _rusi_component_record(component, producer, source, paths, index, components_by_ref, tally):
    if not isinstance(component, dict):
        tally.add("rusi crypto components that are not objects")
        return None
    name = as_str(component.get("algorithm"))
    if not name:
        tally.add("rusi crypto components that name no algorithm")
        return None
    asset_obj = _asset_for(index, name)
    file = as_str(component.get("file_path"))
    position = as_dict(component.get("position"))
    location, spelling = _location(paths, file, position.get("line"))
    component_obj = None
    if index is not None:
        component_obj = index.component_for("rusi", symbol=as_str(component.get("symbol")))
    joined_ref = as_str((component_obj or {}).get("bom-ref"))
    assets, purl = _record_assets(asset_obj, joined_ref, index, components_by_ref)
    if not assets:
        tally.add("rusi crypto components that name no identity")
        return None
    props = as_dict(component.get("properties"))
    attributes = redact_material(
        {
            key: value
            for key, value in {
                "symbol": as_str(component.get("symbol")),
                "provider": as_str(component.get("provider")),
                "operation": as_str(component.get("operation")),
                "cryptoKind": as_str(component.get("kind")),
                "confidence": as_str(props.get("confidence")),
                "location": spelling,
            }.items()
            if value
        },
        paths,
        tally,
    )
    return build_record(
        source=source,
        producer=producer,
        kind="occurrence",
        discriminator=neutral_discriminator(component, paths, spelling),
        assets=tuple(assets),
        purls=(purl,) if purl else (),
        locations=(location,) if location else (),
        confidence="medium",
        attributes=attributes,
    )


def _rusi_material_record(material, producer, source, paths, index, components_by_ref, tally):
    if not isinstance(material, dict):
        tally.add("rusi crypto materials that are not objects")
        return None
    kind = _MATERIAL_KIND_OF(as_str(material.get("kind")) or as_str(material.get("material_type")))
    try:
        asset_obj = make_asset("crypto-asset", kind=kind)
    except ValueError:
        tally.add("rusi crypto materials that name no kind")
        return None
    position = as_dict(material.get("position"))
    location, spelling = _location(paths, as_str(material.get("file_path")), position.get("line"))
    assets, purl = _record_assets(asset_obj, "", index, components_by_ref)
    attributes = redact_material(
        {
            key: value
            for key, value in {
                "material": as_str(material.get("kind")),
                "location": spelling,
            }.items()
            if value
        },
        paths,
        tally,
    )
    return build_record(
        source=source,
        producer=producer,
        kind="occurrence",
        discriminator=neutral_discriminator(material, paths, spelling, kind),
        assets=tuple(assets),
        purls=(purl,) if purl else (),
        locations=(location,) if location else (),
        attributes=attributes,
    )


def _rusi_finding_record(finding, producer, source, paths, index, components_by_ref, tally):
    if not isinstance(finding, dict):
        tally.add("rusi crypto findings that are not objects")
        return None
    category = as_str(finding.get("category")) or "weak-crypto"
    summary = as_str(finding.get("summary"))
    name = _RUSI_FINDING_ALGORITHM.get(_name_key(summary), "")
    asset_obj = _asset_for(index, name) if name else None
    if asset_obj is None:
        try:
            asset_obj = make_asset("crypto-asset", kind="algorithm", name=category[:64])
        except ValueError:
            tally.add("rusi crypto findings that name no asset")
            return None
    position = as_dict(finding.get("position"))
    file = as_str(finding.get("file_path"))
    location, spelling = _location(paths, file, position.get("line"))
    # The BOM attributes rusi uses per component; a finding names only the
    # file and line, so the join falls to the occurrence at the same place.
    joined_ref = ""
    if index is not None and spelling:
        for (prop, value), candidate in index.attribution.items():
            if prop == _TOOL_LOCATION_PROPERTIES["rusi"] and value.startswith(spelling):
                joined_ref = as_str(candidate.get("bom-ref"))
                break
    assets, purl = _record_assets(asset_obj, joined_ref, index, components_by_ref)
    if not assets:
        tally.add("rusi crypto findings that name no identity")
        return None
    attributes = redact_material(
        {
            key: value
            for key, value in {
                "ruleId": category,
                "severity": as_str(finding.get("severity")),
                "summary": summary,
                "confidence": as_str(finding.get("confidence")),
                "location": spelling,
            }.items()
            if value
        },
        paths,
        tally,
    )
    return build_record(
        source=source,
        producer=producer,
        kind="weakness",
        polarity="negative",
        discriminator=neutral_discriminator(finding, paths, spelling),
        assets=tuple(assets),
        purls=(purl,) if purl else (),
        locations=(location,) if location else (),
        confidence=as_str(finding.get("confidence")) or None,
        attributes=attributes,
    )


#: The rusi finding summaries that name their algorithm, so the finding
#: joins the same asset its occurrence does.
_RUSI_FINDING_ALGORITHM = {
    "sha1usagedetected": "SHA-1",
    "md5usagedetected": "MD5",
}


# ---------------------------------------------------------------------------
# kosi
# ---------------------------------------------------------------------------


def _kosi_source_paths(report: dict, source_root: Optional[str], scan_root: Optional[str]):
    options = as_dict(report.get("options"))
    runtime = as_dict(report.get("runtime"))
    roots = [options.get("dir"), runtime.get("workingDir"), source_root]
    return SourcePaths(roots, scan_root=scan_root, anchor=source_root)


@guard_extract("crypto:kosi")
def extract_kosi(
    report,
    *,
    source: str,
    producer_version: str = "",
    bom_components: Optional[Iterable[dict]] = None,
    extra_components: Optional[Iterable[dict]] = None,
    dependencies: Optional[Iterable[dict]] = None,
    source_root: Optional[str] = None,
    scan_root: Optional[str] = None,
) -> AdapterResult:
    """The crypto section of one kosi report as records."""
    report, reason = _engine_report(report, "kosi")
    if report is None:
        return _not_assessed(reason or "the report could not be read")
    crypto = as_dict(report.get("crypto"))
    if not crypto:
        return _not_assessed("the kosi report carries no crypto section")
    if not any(
        as_list(crypto.get(key)) for key in ("assets", "operations", "materials", "findings")
    ):
        # The syntax tier publishes an empty crypto section; that is the
        # tier's answer, not a report this adapter cannot read.
        return _not_assessed(
            "the kosi report's crypto section is empty (the syntax tier publishes no "
            "crypto evidence; the resolved tier does)"
        )
    tool = as_dict(report.get("tool"))
    version = producer_version or as_str(tool.get("version")) or "unknown"
    producer = EvidenceProducer(name="kosi", version=version, report_schema_version="unknown")
    paths = _kosi_source_paths(report, source_root, scan_root)
    index = _BomCryptoIndex(bom_components, extra_components, dependencies)
    components_by_ref = _components_by_ref(bom_components, extra_components)
    tally = SkipTally()
    records = []
    assets_by_name = {}
    for asset in as_list(crypto.get("assets")):
        if isinstance(asset, dict) and as_str(asset.get("algorithm")):
            assets_by_name[_name_key(as_str(asset.get("algorithm")))] = asset
    # kosi's assets carry no position; its operations carry where each use
    # sits, so the occurrence records are per operation and name the asset's
    # mode, padding and key size from the asset they name.
    operations_by_asset: Dict[str, List[dict]] = {}
    for operation in as_list(crypto.get("operations")):
        if isinstance(operation, dict) and as_str(operation.get("asset")):
            operations_by_asset.setdefault(
                _name_key(as_str(operation.get("asset"))), []
            ).append(operation)
    for asset_name, operations in operations_by_asset.items():
        asset = assets_by_name.get(asset_name, {})
        record = _kosi_asset_record(
            asset, operations, producer, source, paths, index, components_by_ref, tally
        )
        if record is not None:
            records.append(record)
    for operation in as_list(crypto.get("operations")):
        if isinstance(operation, dict) and not operations_by_asset.get(
            _name_key(as_str(operation.get("asset")))
        ):
            # An operation whose asset the section carries no record for:
            # still an asset use, named by the operation alone.
            record = _kosi_asset_record(
                {}, [operation], producer, source, paths, index, components_by_ref, tally
            )
            if record is not None:
                records.append(record)
    for material in as_list(crypto.get("materials")):
        record = _kosi_material_record(
            material, producer, source, paths, index, components_by_ref, tally
        )
        if record is not None:
            records.append(record)
    for finding in as_list(crypto.get("findings")):
        record = _kosi_finding_record(
            finding,
            producer,
            source,
            paths,
            index,
            components_by_ref,
            tally,
            assets_by_name,
        )
        if record is not None:
            records.append(record)
    return _finished(records, paths, tally)


def _kosi_asset_record(
    asset, operations, producer, source, paths, index, components_by_ref, tally
):
    if not isinstance(asset, dict):
        tally.add("kosi crypto assets that are not objects")
        return None
    operations = [op for op in operations if isinstance(op, dict)]
    name = as_str(asset.get("algorithm")) or (
        as_str(operations[0].get("asset")) if operations else ""
    )
    if not name:
        tally.add("kosi crypto assets that name no algorithm")
        return None
    asset_obj = _asset_for(
        index,
        name,
        kind="algorithm",
    )
    file = ""
    line = None
    function = ""
    if operations:
        first = operations[0]
        position = as_dict(first.get("position"))
        file = as_str(first.get("filePath"))
        line = position.get("line")
        function = as_str(first.get("function"))
    location, spelling = _location(paths, file, line, function)
    joined_ref = ""
    if index is not None:
        for candidate in index.by_name.get(_name_key(name), []):
            joined_ref = as_str(candidate.get("bom-ref"))
            break
    assets, purl = _record_assets(asset_obj, joined_ref, index, components_by_ref)
    if not assets:
        tally.add("kosi crypto assets that name no identity")
        return None
    attributes = redact_material(
        {
            key: value
            for key, value in {
                "algorithm": name,
                "mode": as_str(asset.get("mode")),
                "padding": as_str(asset.get("padding")),
                "keySizeBits": as_str(asset.get("keySizeBits")),
                "curve": as_str(asset.get("curve")),
                "resolution": as_str(asset.get("resolution")),
                "form": as_str(asset.get("form")),
                "operation": as_str(operations[0].get("kind")) if operations else as_str(asset.get("operation")),
                "function": function,
                "location": spelling,
            }.items()
            if value
        },
        paths,
        tally,
    )
    return build_record(
        source=source,
        producer=producer,
        kind="occurrence",
        discriminator=neutral_discriminator(asset, paths, spelling),
        assets=tuple(assets),
        purls=(purl,) if purl else (),
        locations=(location,) if location else (),
        confidence="high" if as_str(asset.get("resolution")) == "literal" else "medium",
        attributes=attributes,
    )


def _kosi_material_record(material, producer, source, paths, index, components_by_ref, tally):
    if not isinstance(material, dict):
        tally.add("kosi crypto materials that are not objects")
        return None
    kind = _MATERIAL_KIND_OF(as_str(material.get("kind")))
    try:
        asset_obj = make_asset("crypto-asset", kind=kind)
    except ValueError:
        tally.add("kosi crypto materials that name no kind")
        return None
    position = as_dict(material.get("position"))
    location, spelling = _location(
        paths, as_str(material.get("filePath")), position.get("line")
    )
    assets, purl = _record_assets(asset_obj, "", index, components_by_ref)
    attributes = redact_material(
        {
            key: value
            for key, value in {
                "material": as_str(material.get("kind")),
                "name": as_str(material.get("name")),
                "location": spelling,
            }.items()
            if value
        },
        paths,
        tally,
    )
    return build_record(
        source=source,
        producer=producer,
        kind="occurrence",
        discriminator=neutral_discriminator(material, paths, spelling, kind),
        assets=tuple(assets),
        purls=(purl,) if purl else (),
        locations=(location,) if location else (),
        attributes=attributes,
    )


def _kosi_finding_record(
    finding, producer, source, paths, index, components_by_ref, tally, assets_by_name
):
    if not isinstance(finding, dict):
        tally.add("kosi crypto findings that are not objects")
        return None
    code = as_str(finding.get("code"))
    if not code:
        tally.add("kosi crypto findings that name no code")
        return None
    asset_name = as_str(finding.get("asset"))
    engine_asset = assets_by_name.get(_name_key(asset_name))
    asset_obj = _asset_for(index, asset_name)
    position = as_dict(finding.get("position"))
    location, spelling = _location(
        paths, as_str(finding.get("filePath")), position.get("line")
    )
    joined_ref = ""
    if index is not None:
        for candidate in index.by_name.get(_name_key(asset_name), []):
            joined_ref = as_str(candidate.get("bom-ref"))
            break
    assets, purl = _record_assets(asset_obj, joined_ref, index, components_by_ref)
    if not assets:
        tally.add("kosi crypto findings that name no identity")
        return None
    attributes = redact_material(
        {
            key: value
            for key, value in {
                "ruleId": code,
                "severity": as_str(finding.get("severity")),
                "message": as_str(finding.get("message")),
                "algorithm": asset_name,
                "mode": as_str((engine_asset or {}).get("mode")),
                "padding": as_str((engine_asset or {}).get("padding")),
                "location": spelling,
            }.items()
            if value
        },
        paths,
        tally,
    )
    return build_record(
        source=source,
        producer=producer,
        kind="weakness",
        polarity="negative",
        discriminator=neutral_discriminator(finding, paths, spelling),
        assets=tuple(assets),
        purls=(purl,) if purl else (),
        locations=(location,) if location else (),
        confidence="high",
        attributes=attributes,
    )


# ---------------------------------------------------------------------------
# dosai
# ---------------------------------------------------------------------------


def _dosai_source_paths(report: dict, source_root: Optional[str], scan_root: Optional[str]):
    metadata = as_dict(report.get("Metadata"))
    roots = [metadata.get("InputFullPath"), metadata.get("InputPath"), source_root]
    return SourcePaths(roots, scan_root=scan_root, anchor=source_root)


@guard_extract("crypto:dosai")
def extract_dosai(
    report,
    *,
    source: str,
    producer_version: str = "",
    bom_components: Optional[Iterable[dict]] = None,
    extra_components: Optional[Iterable[dict]] = None,
    dependencies: Optional[Iterable[dict]] = None,
    source_root: Optional[str] = None,
    scan_root: Optional[str] = None,
) -> AdapterResult:
    """The sections of one ``dosai crypto`` report as records."""
    if isinstance(report, (str, bytes)):
        import json

        try:
            report = json.loads(report)
        except ValueError as exc:
            return _not_assessed(f"the report is not valid JSON: {exc}")
    if not isinstance(report, dict) or "Assets" not in report and "Findings" not in report:
        return _not_assessed(
            "the report does not have the dosai crypto shape (Assets/Findings sections)"
        )
    metadata = as_dict(report.get("Metadata"))
    tool_name = as_str(metadata.get("Tool"))
    if tool_name and _name_key(tool_name) != "dosai":
        return _not_assessed(f"the report is {tool_name}'s, not dosai's")
    version = producer_version or as_str(metadata.get("AnalyzerVersion")) or "unknown"
    producer = EvidenceProducer(name="dosai", version=version, report_schema_version="unknown")
    paths = _dosai_source_paths(report, source_root, scan_root)
    index = _BomCryptoIndex(bom_components, extra_components, dependencies)
    components_by_ref = _components_by_ref(bom_components, extra_components)
    tally = SkipTally()
    records = []
    assets_by_id = {
        as_hashable_str(a.get("Id")): a
        for a in as_list(report.get("Assets"))
        if isinstance(a, dict) and as_hashable_str(a.get("Id"))
    }
    operations_by_id = {
        as_hashable_str(o.get("Id")): o
        for o in as_list(report.get("Operations"))
        if isinstance(o, dict) and as_hashable_str(o.get("Id"))
    }
    dosai_component_by_id: Dict[str, dict] = {}
    if index is not None:
        for (prop, value), candidate in index.attribution.items():
            if prop == "cdx:dosai:crypto:id":
                dosai_component_by_id[value] = candidate
    for asset in as_list(report.get("Assets")):
        record = _dosai_asset_record(
            asset,
            producer,
            source,
            paths,
            index,
            components_by_ref,
            tally,
            dosai_component_by_id,
        )
        if record is not None:
            records.append(record)
    for material in as_list(report.get("Materials")):
        record = _dosai_material_record(
            material,
            producer,
            source,
            paths,
            index,
            components_by_ref,
            tally,
            dosai_component_by_id,
        )
        if record is not None:
            records.append(record)
    for finding in as_list(report.get("Findings")):
        record = _dosai_finding_record(
            finding,
            producer,
            source,
            paths,
            index,
            components_by_ref,
            tally,
            assets_by_id,
            operations_by_id,
            dosai_component_by_id,
        )
        if record is not None:
            records.append(record)
    return _finished(records, paths, tally)


def _dosai_join_ref(dosai_id: str, dosai_component_by_id: Dict[str, dict]) -> str:
    candidate = dosai_component_by_id.get(dosai_id)
    return as_str((candidate or {}).get("bom-ref"))


def _dosai_reach_attributes(record_obj: dict) -> Dict[str, str]:
    """The per-record reach answer dosai states, kept for the crypto
    reachability work to read."""
    return {
        key: str(record_obj.get(key))
        for key in ("ReachableFromEntryPoint",)
        if record_obj.get(key) is not None
    }


def _dosai_asset_record(
    asset, producer, source, paths, index, components_by_ref, tally, dosai_component_by_id
):
    if not isinstance(asset, dict):
        tally.add("dosai crypto assets that are not objects")
        return None
    name = as_str(asset.get("Name"))
    if not name:
        tally.add("dosai crypto assets that name no algorithm")
        return None
    asset_obj = _asset_for(index, name)
    location_obj = as_dict(asset.get("Location"))
    location, spelling = _location(
        paths, as_str(location_obj.get("Path")), location_obj.get("LineNumber")
    )
    dosai_id = as_str(asset.get("Id"))
    joined_ref = _dosai_join_ref(dosai_id, dosai_component_by_id) if dosai_id else ""
    assets, purl = _record_assets(asset_obj, joined_ref, index, components_by_ref)
    if not assets:
        tally.add("dosai crypto assets that name no identity")
        return None
    attributes = redact_material(
        {
            key: value
            for key, value in {
                "algorithm": name,
                "family": as_str(asset.get("Family")),
                "strength": as_str(asset.get("Strength")),
                "location": spelling,
                **_dosai_reach_attributes(asset),
                "entryPointIds": ",".join(as_list(asset.get("EntryPointIds"))),
                "dataFlowSliceIds": ",".join(as_list(asset.get("DataFlowSliceIds"))),
            }.items()
            if value
        },
        paths,
        tally,
    )
    return build_record(
        source=source,
        producer=producer,
        kind="occurrence",
        discriminator=neutral_discriminator(asset, paths, spelling),
        assets=tuple(assets),
        purls=(purl,) if purl else (),
        locations=(location,) if location else (),
        confidence="high",
        attributes=attributes,
    )


def _dosai_material_record(
    material, producer, source, paths, index, components_by_ref, tally, dosai_component_by_id
):
    if not isinstance(material, dict):
        tally.add("dosai crypto materials that are not objects")
        return None
    kind = _MATERIAL_KIND_OF(as_str(material.get("MaterialType")))
    try:
        asset_obj = make_asset("crypto-asset", kind=kind)
    except ValueError:
        tally.add("dosai crypto materials that name no kind")
        return None
    location_obj = as_dict(material.get("Location"))
    location, spelling = _location(
        paths, as_str(location_obj.get("Path")), location_obj.get("LineNumber")
    )
    dosai_id = as_str(material.get("Id"))
    joined_ref = _dosai_join_ref(dosai_id, dosai_component_by_id) if dosai_id else ""
    assets, purl = _record_assets(asset_obj, joined_ref, index, components_by_ref)
    attributes = redact_material(
        {
            key: value
            for key, value in {
                "material": as_str(material.get("MaterialType")),
                "storage": as_str(material.get("Storage")),
                "location": spelling,
                **_dosai_reach_attributes(material),
            }.items()
            if value
        },
        paths,
        tally,
    )
    return build_record(
        source=source,
        producer=producer,
        kind="occurrence",
        discriminator=neutral_discriminator(material, paths, spelling, kind),
        assets=tuple(assets),
        purls=(purl,) if purl else (),
        locations=(location,) if location else (),
        attributes=attributes,
    )


def _dosai_finding_record(
    finding,
    producer,
    source,
    paths,
    index,
    components_by_ref,
    tally,
    assets_by_id,
    operations_by_id,
    dosai_component_by_id,
):
    if not isinstance(finding, dict):
        tally.add("dosai crypto findings that are not objects")
        return None
    rule = as_str(finding.get("RuleId"))
    if not rule:
        tally.add("dosai crypto findings that name no rule")
        return None
    asset_obj = None
    joined_ref = ""
    for asset_id in as_list(finding.get("AssetIds")):
        engine_asset = as_dict(assets_by_id.get(as_hashable_str(asset_id)))
        if engine_asset:
            asset_obj = _asset_for(index, as_str(engine_asset.get("Name")))
            dosai_id = as_str(engine_asset.get("Id"))
            if dosai_id:
                joined_ref = _dosai_join_ref(dosai_id, dosai_component_by_id)
            break
    if asset_obj is None:
        try:
            asset_obj = make_asset("crypto-asset", kind="algorithm", name=_name_key(rule)[:64])
        except ValueError:
            tally.add("dosai crypto findings that name no asset")
            return None
    location_obj = as_dict(finding.get("Location"))
    location, spelling = _location(
        paths, as_str(location_obj.get("Path")), location_obj.get("LineNumber")
    )
    assets, purl = _record_assets(asset_obj, joined_ref, index, components_by_ref)
    if not assets:
        tally.add("dosai crypto findings that name no identity")
        return None
    method = as_str(finding.get("MethodId"))
    if location is not None and method:
        location.method = method
    attributes = redact_material(
        {
            key: value
            for key, value in {
                "ruleId": rule,
                "severity": as_str(finding.get("Severity")),
                "summary": as_str(finding.get("Summary")),
                "recommendation": as_str(finding.get("Recommendation")),
                "cwe": as_str(finding.get("Cwe")),
                "method": method,
                "location": spelling,
                **_dosai_reach_attributes(finding),
                "entryPointIds": ",".join(as_list(finding.get("EntryPointIds"))),
                "dataFlowSliceIds": ",".join(as_list(finding.get("DataFlowSliceIds"))),
            }.items()
            if value
        },
        paths,
        tally,
    )
    return build_record(
        source=source,
        producer=producer,
        kind="weakness",
        polarity="negative",
        discriminator=neutral_discriminator(finding, paths, spelling),
        assets=tuple(assets),
        purls=(purl,) if purl else (),
        locations=(location,) if location else (),
        confidence="high",
        attributes=attributes,
    )


# ---------------------------------------------------------------------------
# dispatch, the BOM path and the shared tail
# ---------------------------------------------------------------------------


@guard_extract("crypto:bom")
def extract_bom(
    bom,
    *,
    source: str,
    producer_version: str = "",
    language: str = "",
    dependencies: Optional[Iterable[dict]] = None,
    source_root: Optional[str] = None,
    scan_root: Optional[str] = None,
) -> AdapterResult:
    """The cryptographic-asset components of one cdxgen BOM as inventory
    records.

    ``bom`` is the parsed BOM or its JSON text. Every cryptographic-asset
    component yields one ``occurrence`` record per evidence occurrence the
    component carries, or one record when it carries none (a certificate
    collection the scan read whole, an atom flow component whose evidence
    cdxgen kept off the component). The record's producer is ``cdxgen`` at
    the version the BOM names. A component with no tool attribution and no
    occurrence evidence is one of the text-matched algorithm components the
    atom flows produce, so its records carry the low-confidence caveat the
    inventory reports Java and Python algorithms with.
    """
    if isinstance(bom, (str, bytes)):
        import json

        try:
            bom = json.loads(bom)
        except ValueError as exc:
            return _not_assessed(f"the BOM is not valid JSON: {exc}")
    if not isinstance(bom, dict) or not isinstance(bom.get("components"), list):
        return _not_assessed("the document is not a BOM object with components")
    version = producer_version or cdxgen_version_text(bom)
    producer = EvidenceProducer(
        name="cdxgen", version=version or "unknown", report_schema_version="unknown"
    )
    paths = SourcePaths([source_root], scan_root=scan_root, anchor=source_root)
    index = _BomCryptoIndex(bom.get("components"), dependencies=dependencies)
    components_by_ref = _components_by_ref(bom.get("components"), None)
    tally = SkipTally()
    records = []
    for component in bom.get("components"):
        component = as_dict(component)
        if as_str(component.get("type")) != "cryptographic-asset":
            continue
        asset_obj = _bom_asset(component)
        if asset_obj is None:
            tally.add("BOM crypto components that name no stable identity")
            continue
        purl = index.purl_of(component, components_by_ref)
        properties = _properties(component)
        attributed = any(":crypto" in name for name in properties) or bool(
            as_list(as_dict(component.get("evidence")).get("occurrences"))
        )
        occurrences = as_list(as_dict(component.get("evidence")).get("occurrences"))
        if not occurrences:
            occurrences = [None]
        for occurrence in occurrences:
            occurrence = as_dict(occurrence) if isinstance(occurrence, dict) else {}
            location_file = occurrence.get("location")
            if isinstance(location_file, str) and location_file.startswith("/"):
                # A BOM-scanned certificate names its path from the scanned
                # root with a leading slash; the source paths make it
                # relative the same way the engines' reports are spelled.
                location_file = location_file.lstrip("/")
            location, spelling = _location(
                paths,
                location_file,
                occurrence.get("line"),
                as_str(occurrence.get("symbol")),
            )
            attributes = redact_material(
                {
                    key: value
                    for key, value in {
                        **properties,
                        "algorithm": as_str(component.get("name")),
                        "primitive": as_str(
                            as_dict(component.get("cryptoProperties"))
                            .get("algorithmProperties", {})
                            .get("primitive")
                        ),
                        "location": spelling,
                    }.items()
                    if value
                },
                paths,
                tally,
            )
            caveats = []
            if not attributed:
                caveats.append(
                    EvidenceCaveat(
                        kind="low-confidence",
                        detail=(
                            "this algorithm use comes from text matching over the scan's "
                            "code flows, which names no symbol or line"
                            + (f" ({language})" if language else "")
                        ),
                    )
                )
            records.append(
                build_record(
                    source=source,
                    producer=producer,
                    kind="occurrence",
                    discriminator=neutral_discriminator(
                        component, paths, spelling, as_str(occurrence.get("symbol"))
                    ),
                    assets=(EvidenceAsset(type=asset_obj.type, identity=asset_obj.identity,
                                          ref=as_str(component.get("bom-ref")) or None),),
                    purls=(purl,) if purl else (),
                    locations=(location,) if location else (),
                    confidence="low" if not attributed else "medium",
                    attributes=attributes,
                    caveats=tuple(caveats),
                )
            )
    return _finished(records, paths, tally)


def extract(
    report,
    *,
    producer: str,
    source: str,
    **kwargs,
) -> AdapterResult:
    """One producer's crypto section as records.

    ``producer`` names the engine: ``golem``, ``rusi``, ``kosi`` or
    ``dosai``. Anything else is a caller error and raises.
    """
    engine = _ENGINE_BY_ALIAS.get(str(producer))
    if engine is None:
        raise ValueError(f"unknown crypto producer {producer!r}")
    if engine == "golem":
        return extract_golem(report, source=source, **kwargs)
    if engine == "rusi":
        return extract_rusi(report, source=source, **kwargs)
    if engine == "kosi":
        return extract_kosi(report, source=source, **kwargs)
    return extract_dosai(report, source=source, **kwargs)


def _not_assessed(reason: str) -> AdapterResult:
    return AdapterResult(status="not-assessed", reason=reason)


def _finished(records: List, paths: SourcePaths, tally: SkipTally) -> AdapterResult:
    caveats = tally.caveats()
    producer_caveat = paths.producer_caveat()
    if producer_caveat is not None:
        caveats.append(producer_caveat)
    for record in records:
        for caveat in caveats:
            if caveat not in record.caveats:
                record.caveats.append(caveat)
    return AdapterResult(status="completed", records=records, caveats=caveats)
