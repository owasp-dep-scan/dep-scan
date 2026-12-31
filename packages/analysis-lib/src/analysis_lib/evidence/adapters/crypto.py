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
reads as key material and counts it. :func:`redact_cbom_component` applies
the same treatment, and relative paths, to a component the CBOM file
carries.

No producer states whether a use is for security today, so no adapter
writes a ``crypto:non-security-use`` attribute; the findings converter reads
one when a record carries it. What the producers do state, golem's
``usageScope`` (``runtime`` or ``test``), is kept as the ``usageScope``
attribute.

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

import json
import os
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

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
    is_absolute_path,
    neutral_discriminator,
)
from analysis_lib.findings.assets import asset_from_bom_ref, make_asset
from analysis_lib.findings.crypto_actions import provider_fact_applies, tls_reachable_refs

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
}

#: The property that carries a dosai crypto record's own id.
_DOSAI_ID_PROPERTY = "cdx:dosai:crypto:id"

#: The readiness facts a providing component states that a crypto asset's
#: records carry beside their own: the first post-quantum library version,
#: the TLS stack defaults and the SSH implementation defaults. A finding
#: about the asset then selects on them (``pq_ready_from`` and the view's
#: readiness cells), without every producer having to repeat them.
_PROVIDER_FACT_PREFIXES = (
    "cdx:crypto:pqc:library",
    "cdx:crypto:tls:default",
    "cdx:crypto:tls:hybridPq",
    "cdx:crypto:ssh:default",
)

#: The properties that show a crypto component was read from a symbol or a
#: position and not from text matching: an engine's own attribution
#: (``cdx:<engine>:crypto:*``) or the source position cdxgen's source
#: analysis writes.
_ATTRIBUTION_PROPERTY = re.compile(
    r"^cdx:(?:golem|rusi|kosi|dosai):crypto:|^cdx:crypto:sourceLocation$"
)

#: A PEM header, a long base64 run or a long hex run: a block that reads as
#: key material and is never stored. A 32-digit hex run is a 128-bit key.
_PEM_HEADER = re.compile(r"-----BEGIN [A-Z0-9 ]+-----")
_BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{64,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_BLOB = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,}(?![0-9A-Fa-f])")

#: Substrings of a field name (lower case, punctuation removed) that mark
#: its value as a secret; the name stays and the value is dropped. The
#: exact name ``value`` is a secret too: it is the field a key material
#: record keeps its bytes in.
_SECRET_NAME_PARTS = (
    "secret",
    "password",
    "passwd",
    "passphrase",
    "privatekey",
    "keymaterial",
    "token",
    "credential",
    "apikey",
)

#: Substrings of a field name that mark its value as a public digest or
#: key identifier. Such a value is a hash a certificate or key is known by
#: and is kept whole, though it is as long as a key.
_DIGEST_NAME_PARTS = (
    "sha1",
    "sha256",
    "sha384",
    "sha512",
    "fingerprint",
    "digest",
    "thumbprint",
    "spki",
    "hash",
    "keyid",
)

#: What a kept digest value looks like: hex (with colons) or base64 up to
#: the length of a SHA-512 digest.
_DIGEST_VALUE = re.compile(r"[0-9A-Fa-f:]{16,200}|[A-Za-z0-9+/_-]{16,200}={0,2}")

#: The property names whose value is a file path, which the CBOM spells
#: relative to the scanned tree.
_PATH_PROPERTY_SUFFIXES = ("keypath", "filepath", "certpath", "path")


def _fold_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.casefold())


def _secret_name(name: str) -> bool:
    folded = _fold_name(name)
    return folded == "value" or any(part in folded for part in _SECRET_NAME_PARTS)


def _digest_name(name: str) -> bool:
    folded = _fold_name(name)
    return any(part in folded for part in _DIGEST_NAME_PARTS)


def redact_material(value: Any, paths: SourcePaths, tally: SkipTally, name: str = "") -> Any:
    """``value`` with any key material or secret taken out, at any depth.

    A string that carries a PEM header, a base64 run of 64 characters or a
    hex run of 32 digits is replaced by a counted ``<redacted material>``
    marker, a field whose name names a secret (any case, any punctuation)
    loses its value, and every string is passed through the source paths'
    redaction first, so a checkout path or a home directory never reaches a
    record either. A value under a digest-named field (``fingerprint``,
    ``spkiSha256``, ``hashes``) that reads as a digest is kept whole: it
    is the identity of a certificate or a key, not the key. A CycloneDX
    property (an object with ``name`` and ``value``) is judged by its name.
    ``name`` is the field the value sits under.
    """
    if isinstance(value, str):
        text = paths.redact(value)
        if name and _digest_name(name) and _DIGEST_VALUE.fullmatch(text):
            return text
        if _PEM_HEADER.search(text) or _BASE64_BLOB.search(text) or _HEX_BLOB.search(text):
            tally.add("attribute values that read as key material")
            return REDACTED_MARKER
        return text
    if isinstance(value, list):
        return [redact_material(item, paths, tally, name) for item in value]
    if isinstance(value, dict):
        out = {}
        property_name = value.get("name") if isinstance(value.get("name"), str) else ""
        is_property = bool(property_name) and "value" in value
        for key, item in value.items():
            if not isinstance(key, str):
                out[key] = redact_material(item, paths, tally, name)
                continue
            if is_property and key == "value":
                secret = _secret_name(property_name)
                child = property_name
            else:
                secret = _secret_name(key)
                child = name if key in ("content", "value") else key
            if secret and item not in (None, "", [], {}):
                tally.add("secret-named attribute values")
                out[key] = "<redacted>"
                continue
            out[key] = redact_material(item, paths, tally, child)
        return out
    return value


def _relative_file(
    paths: SourcePaths, file: Any, source_root: Optional[str] = None
) -> Optional[str]:
    """The record path of one file a BOM names, or None.

    A path under a source root is made relative to it. A path that no root
    holds is host-absolute and is never kept, with one exception: the
    leading-slash spelling a rootfs or image scan gives a file below its
    root (``/etc/ssl/ca.pem``), accepted only when the file exists below
    the source root. Anything else is counted as outside the root.

    The result is spelled from the scanned tree already. Passing it to
    ``paths`` again would add the project's directory a second time."""
    if not isinstance(file, str) or not file.strip():
        return None
    text = file.strip()
    if text.startswith("/") or is_absolute_path(text):
        held = paths.absolute_form(text)
        if held is not None and held != ".":
            return held
        if source_root and text.startswith("/"):
            rooted = posixpath.normpath(text.lstrip("/"))
            if (
                rooted not in ("", ".")
                and not rooted.startswith("..")
                and os.path.exists(os.path.join(source_root, *rooted.split("/")))
            ):
                return paths.relative(rooted)
    return paths.relative(text)


#: The marker a redacted value or bom-ref is replaced with. A bom-ref the
#: marker replaced is made unique per component by the CBOM builder, since
#: CycloneDX requires bom-refs to be unique within a document.
REDACTED_MARKER = "<redacted material>"


def redact_cbom_component(
    component: dict,
    paths: SourcePaths,
    tally: Optional[SkipTally] = None,
    source_root: Optional[str] = None,
) -> dict:
    """One CBOM component as the CBOM file may carry it.

    The component is copied, then every occurrence location and every
    path-valued property (``cdx:crypto:keyPath`` and the like) is spelled
    relative to the scanned tree, a location or path outside the tree is
    dropped, a related crypto material's ``value`` is removed, and the whole
    component passes :func:`redact_material`: key
    material and secret-named values go, digests that identify a
    certificate or a key stay. ``tally`` counts what was dropped. A
    bom-ref the redaction replaced (a certificate ref carries its
    fingerprint) comes out as :data:`REDACTED_MARKER`; the builder that
    collects the components gives each of them a distinct ref.
    """
    tally = tally if tally is not None else SkipTally()
    cleaned = json.loads(json.dumps(component))
    material = as_dict(
        as_dict(cleaned.get("cryptoProperties")).get("relatedCryptoMaterialProperties")
    )
    if "value" in material:
        # The CBOM names a material's type and place, never its value.
        material.pop("value")
        tally.add("CBOM material values")
    evidence = cleaned.get("evidence")
    if isinstance(evidence, dict):
        kept = []
        for occurrence in as_list(evidence.get("occurrences")):
            if not isinstance(occurrence, dict):
                continue
            location = occurrence.get("location")
            if isinstance(location, str):
                relative = _relative_file(paths, location, source_root)
                if relative is None:
                    tally.add("CBOM occurrence locations outside the scanned tree")
                    occurrence.pop("location", None)
                else:
                    occurrence["location"] = relative
            kept.append(occurrence)
        if "occurrences" in evidence:
            evidence["occurrences"] = kept
    properties = cleaned.get("properties")
    if isinstance(properties, list):
        kept_properties = []
        for prop in properties:
            if isinstance(prop, dict) and isinstance(prop.get("name"), str):
                folded = _fold_name(prop["name"])
                if isinstance(prop.get("value"), str) and folded.endswith(_PATH_PROPERTY_SUFFIXES):
                    relative = _relative_file(paths, prop["value"], source_root)
                    if relative is None:
                        tally.add("CBOM path properties outside the scanned tree")
                        continue
                    prop["value"] = relative
            kept_properties.append(prop)
        cleaned["properties"] = kept_properties
    return redact_material(cleaned, paths, tally)


def _properties(component: dict) -> Dict[str, List[str]]:
    """A component's ``properties`` as a name -> values map. A name that
    repeats (cdxgen writes one ``cdx:golem:crypto:symbol`` per symbol the
    engine saw) keeps every value, in order; an empty value is left out."""
    out: Dict[str, List[str]] = {}
    for prop in as_list(component.get("properties")):
        prop = as_dict(prop)
        name = as_str(prop.get("name"))
        value = as_str(prop.get("value"))
        if name and value:
            out.setdefault(name, []).append(value)
    return out


def _split_position(value: str) -> Optional[Tuple[str, int]]:
    """The file and line of a ``file:line`` or ``file:line:column``
    spelling, or None when it carries no line."""
    pieces = value.split(":")
    for tail in (2, 1):
        if len(pieces) > tail and all(piece.isdigit() for piece in pieces[-tail:]):
            line = int(pieces[-tail])
            file = ":".join(pieces[:-tail])
            if file and line >= 1:
                return file, line
    return None


def _bom_asset(component: dict) -> Optional[Any]:
    """The asset a cryptographic-asset component names, or None for a
    component that names no stable identity.

    The identity is the one the component's bom-ref spells, which is the
    one the audit findings carry, so an inventory record and a finding about
    the same asset share an identity. A component whose ref spells none
    falls back to its identity fields: an OID (with the parameter set) or a
    hash alone, and a kind with a name only when neither exists.
    """
    ref = as_str(component.get("bom-ref"))
    if ref:
        try:
            from_ref = asset_from_bom_ref(ref)
        except ValueError:
            from_ref = None
        if from_ref is not None:
            return from_ref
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
    fields: Dict[str, str] = {}
    if oid:
        fields["oid"] = oid
        if params:
            fields["params"] = params
    elif fingerprint:
        fields["fingerprint"] = fingerprint
        fields["kind"] = kind
    else:
        # No OID, no hash: the kind and the component's name are what stay
        # distinguishable.
        fields["kind"] = kind
        name = as_str(certificate.get("subjectName")) or as_str(component.get("name"))
        if name:
            fields["name"] = _fold_identity_name(name)
    try:
        return make_asset("crypto-asset", **fields)
    except ValueError:
        return None


def _fold_identity_name(name: str) -> str:
    """A producer's name for an asset as an identity ``name`` field: the
    characters the identity syntax reserves become underscores, and only the
    last 64 characters stay."""
    return re.sub(r"[;=,\x00-\x1f\x7f]", "_", name).strip()[-64:] or "unnamed"


def _split_position(value: str) -> Optional[Tuple[str, int]]:
    """The file and line of a ``file:line`` or ``file:line:column``
    spelling, or None when it carries no line."""
    pieces = value.split(":")
    for tail in (2, 1):
        if len(pieces) > tail and all(piece.isdigit() for piece in pieces[-tail:]):
            line = int(pieces[-tail])
            file = ":".join(pieces[:-tail])
            if file and line >= 1:
                return file, line
    return None


def _unique(candidates: List[dict], wanted: Optional[str] = None) -> Optional[dict]:
    """The one component among ``candidates`` that an engine record may
    adopt, or None. A single candidate is the one; among several, the one
    whose canonical identity equals ``wanted``, when exactly one does."""
    if len(candidates) == 1:
        return candidates[0]
    if wanted:
        matching = []
        for candidate in candidates:
            found = _bom_asset(candidate)
            if found is not None and found.identity == wanted:
                matching.append(candidate)
        if len(matching) == 1:
            return matching[0]
    return None


class _BomCryptoIndex:
    """What the adapters join an engine's records against: the scan's crypto
    components by OID, by normalised name, by producer attribution (the
    symbol and the position an engine's properties name) and the component
    purls that provide them."""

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
        self.by_position: Dict[Tuple[str, str, int], dict] = {}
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
            for prop_name, values in _properties(component).items():
                if ":crypto" not in prop_name:
                    continue
                for value in values:
                    self.attribution.setdefault((prop_name, value), component)
                    position = _split_position(value)
                    if position is not None:
                        self.by_position.setdefault((prop_name, *position), component)
        for dep in as_list(dependencies):
            dep = as_dict(dep)
            provider = as_hashable_str(dep.get("ref"))
            for provided in as_list(dep.get("provides")):
                provided = as_str(provided)
                if provided and provider and provided in self.by_ref:
                    self.provides.setdefault(provided, provider)

    def purl_of(self, component: dict, components_by_ref: Dict[str, dict]) -> str:
        """The component purl that provides ``component``, or the empty
        string: the provider the ``provides`` links name."""
        crypto_ref = as_str(component.get("bom-ref"))
        provider_ref = self.provides.get(crypto_ref)
        if provider_ref:
            provider = components_by_ref.get(provider_ref)
            if provider is not None:
                return as_str(provider.get("purl"))
        return ""

    def component_for(
        self,
        producer: str,
        symbol: str = "",
        file: str = "",
        line: Optional[int] = None,
        name: str = "",
    ) -> Optional[dict]:
        """The crypto component one engine use belongs to: the one that
        names the use's exact file and line in the engine's position
        property, else the one that names its symbol. ``name`` narrows
        both to a component of that algorithm name."""
        wanted = _name_key(name) if name else ""

        def accepted(component: Optional[dict]) -> Optional[dict]:
            if component is None:
                return None
            if wanted and _name_key(as_str(component.get("name"))) != wanted:
                return None
            return component

        position_prop = _TOOL_LOCATION_PROPERTIES.get(producer)
        if position_prop and file and line:
            found = accepted(self.by_position.get((position_prop, file, line)))
            if found is not None:
                return found
        symbol_prop = _TOOL_SYMBOL_PROPERTIES.get(producer)
        if symbol_prop and symbol:
            found = accepted(self.attribution.get((symbol_prop, symbol)))
            if found is not None:
                return found
        return None


def _name_key(name: str) -> str:
    """An algorithm name folded to one spelling, so ``sha-1``, ``SHA-1`` and
    ``sha1`` join and ``3DES`` and ``Triple-DES`` stay what the producers
    call them."""
    return re.sub(r"[^a-z0-9]", "", name.casefold())


def _asset_for(
    index: _BomCryptoIndex,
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
    if not fields:
        # The BOM names an OID for this algorithm when every component of
        # the folded name agrees on one identity; two that disagree (two
        # key sizes under one name) leave the engine's own name.
        identities: Dict[str, Any] = {}
        for candidate in index.by_name.get(_name_key(name), []):
            found = _bom_asset(candidate)
            if found is not None and "oid=" in found.identity:
                identities[found.identity] = found
        if len(identities) == 1:
            fields = dict(_identity_fields(next(iter(identities.values()))))
    if not fields:
        fields = {"kind": kind}
        if name:
            fields["name"] = _fold_identity_name(_name_key(name))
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
    asset: Any, ref: str, index: _BomCryptoIndex, components_by_ref: Dict[str, dict]
) -> Tuple[List[EvidenceAsset], str]:
    """The subject assets of one record: the asset, with the ref the BOM's
    component carries when the asset joined one, and that component's
    provider purl.

    A record joins a component by the ref the engine's attribution named, or
    by its OID when exactly one component carries it (two components of one
    OID, a P-256 and a P-384 key, are told apart by the identity or left
    alone)."""
    assets: List[EvidenceAsset] = []
    purl = ""
    component = index.by_ref.get(ref) if ref else None
    if component is None and asset is not None:
        oid = _identity_fields(asset).get("oid", "")
        if oid:
            component = _unique(index.by_oid.get(oid, []), asset.identity)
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
    if component is not None:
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
    return _record_location(paths.relative(file), line, function)


def _record_location(
    rel: Optional[str], line: Any = None, function: str = ""
) -> Tuple[Optional[EvidenceLocation], str]:
    """The location and its spelling for a path that is a record path."""
    line_no = as_line(line)
    if rel is None:
        return None, ""
    spelling = f"{rel}:{line_no}" if line_no else rel
    return EvidenceLocation(file=rel, line=line_no, method=function or None), spelling


def _engine_report(report, producer: str) -> Tuple[Optional[dict], Optional[str]]:
    """The parsed report object when it carries the engine's identity, with
    the reason when it does not."""
    if isinstance(report, (str, bytes)):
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
# shared record building
# ---------------------------------------------------------------------------


@dataclass
class _Context:
    """What one report's record builders share."""

    producer: EvidenceProducer
    source: str
    paths: SourcePaths
    index: _BomCryptoIndex
    components_by_ref: Dict[str, dict]
    tally: SkipTally
    #: The bom-refs a TLS protocol asset reaches in this document.
    tls_reachable: Set[str] = field(default_factory=set)


def _context(
    producer_name: str,
    version: str,
    source: str,
    paths: SourcePaths,
    bom_components: Optional[Iterable[dict]],
    extra_components: Optional[Iterable[dict]],
    dependencies: Optional[Iterable[dict]],
) -> _Context:
    return _Context(
        producer=EvidenceProducer(
            name=producer_name, version=version, report_schema_version="unknown"
        ),
        source=source,
        paths=paths,
        index=_BomCryptoIndex(bom_components, extra_components, dependencies),
        components_by_ref=_components_by_ref(bom_components, extra_components),
        tally=SkipTally(),
    )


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


def _guarded(ctx: _Context, label: str, builder, *args) -> Optional[Any]:
    """The record ``builder`` makes of one report object, or None.

    An object of a shape the builder cannot read (a number where a list
    belongs, a missing key one level down) becomes one counted skip, never
    an exception that costs the rest of the report."""
    try:
        return builder(ctx, *args)
    except (TypeError, ValueError, AttributeError, KeyError, IndexError):
        ctx.tally.add(f"{label} that could not be read")
        return None


def _pos(spelling: str) -> Tuple[str, Optional[int]]:
    """The file and line of a location spelling."""
    found = _split_position(spelling)
    return found if found is not None else (spelling, None)


def _joined(value: Any) -> str:
    """A list of ids as one comma-separated string. Producers write them as
    strings, and a number among them is read as its digits."""
    return ",".join(
        str(item)
        for item in as_list(value)
        if isinstance(item, (str, int)) and not isinstance(item, bool)
    )


_MATERIAL_KINDS = {
    "private-key": "private-key",
    "private-key-or-certificate": "private-key",
    "public-key": "public-key",
    "secret": "secret",
    "shared-secret": "secret",
    "secret-key": "secret",
    "key-or-secret": "secret",
    "keystore": "keystore",
    "salt": "salt",
    "iv": "iv",
    "nonce": "iv",
    "iv-or-nonce": "iv",
    "initialization-vector": "iv",
    "password": "password",
    "passwd": "password",
    "credential": "credential",
    "token": "token",
    "jwt": "jwt",
    "key": "key",
}


def _material_kind(kind: str) -> str:
    """The identity ``kind`` of a key material a producer names. The
    spellings the producers use are folded onto the CycloneDX-style kinds
    the BOM refs carry; a kind no table names keeps its own kebab-case
    spelling, and only a missing one reads ``material``."""
    key = kind.strip().casefold()
    known = _MATERIAL_KINDS.get(key)
    if known:
        return known
    return re.sub(r"[^a-z0-9]+", "-", key).strip("-") or "material"


def _material_asset(kind: str, name: str, line: Optional[int]) -> Any:
    """The asset a key material is: its kind and the name the code gives it.
    A material the producer leaves nameless takes its line, the one case
    where a position is in an identity, because two unnamed materials in
    one file would otherwise be one."""
    fields = {"kind": _material_kind(kind)}
    if name:
        fields["name"] = _fold_identity_name(name)
    elif line:
        fields["name"] = f"line-{line}"
    return make_asset("crypto-asset", **fields)


def _protocol_asset(name: str) -> Any:
    """The asset a protocol is: its kind and its folded name, the identity
    a protocol bom-ref spells."""
    return make_asset("crypto-asset", kind="protocol", name=_name_key(name)[:64] or "unnamed")


def _emit(
    ctx: _Context,
    *,
    kind: str,
    asset_obj: Any,
    joined_ref: str,
    discriminator: str,
    location: Optional[EvidenceLocation],
    attributes: Dict[str, Any],
    skipped: str,
    polarity: str = "positive",
    confidence: Optional[str] = None,
) -> Optional[Any]:
    """One record for one producer object: the asset it is about, joined to
    the BOM component when one matches, with its attributes redacted."""
    assets, purl = _record_assets(asset_obj, joined_ref, ctx.index, ctx.components_by_ref)
    if not assets:
        ctx.tally.add(skipped)
        return None
    return build_record(
        source=ctx.source,
        producer=ctx.producer,
        kind=kind,
        polarity=polarity,
        discriminator=discriminator,
        assets=tuple(assets),
        purls=(purl,) if purl else (),
        locations=(location,) if location else (),
        confidence=confidence,
        attributes=redact_material(
            {key: value for key, value in attributes.items() if value not in (None, "")},
            ctx.paths,
            ctx.tally,
        ),
    )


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


def _golem_start(obj: dict) -> Tuple[str, Any]:
    start = as_dict(as_dict(obj.get("range")).get("start"))
    return as_str(start.get("filename")), start.get("line")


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
    """The crypto section of one golem report as records: assets, key
    materials, protocols and findings. The report's ``libraries`` (an
    import of a crypto package, which names no algorithm) and ``operations``
    (read to resolve a finding that names an operation and no asset) are
    not records of their own."""
    report, reason = _engine_report(report, "golem")
    if report is None:
        return _not_assessed(reason or "the report could not be read")
    crypto = as_dict(report.get("crypto"))
    if not crypto:
        return _not_assessed("the golem report carries no crypto section")
    tool = as_dict(report.get("tool"))
    version = producer_version or as_str(tool.get("version")) or "unknown"
    paths = _golem_source_paths(report, source_root, scan_root)
    ctx = _context("golem", version, source, paths, bom_components, extra_components, dependencies)
    records: List = []
    by_id = {
        section: {
            as_hashable_str(item.get("id")): item
            for item in as_list(crypto.get(section))
            if isinstance(item, dict) and as_hashable_str(item.get("id"))
        }
        for section in ("assets", "operations", "materials")
    }
    by_id["protocols"] = {
        _name_key(as_str(item.get("name")) or as_str(item.get("type"))): item
        for item in as_list(crypto.get("protocols"))
        if isinstance(item, dict)
    }
    for section, label, builder in (
        ("assets", "golem crypto assets", _golem_asset_record),
        ("materials", "golem crypto materials", _golem_material_record),
        ("protocols", "golem crypto protocols", _golem_protocol_record),
    ):
        for item in as_list(crypto.get(section)):
            record = _guarded(ctx, label, builder, item)
            if record is not None:
                records.append(record)
    for item in as_list(crypto.get("findings")):
        record = _guarded(ctx, "golem crypto findings", _golem_finding_record, item, by_id)
        if record is not None:
            records.append(record)
    return _finished(records, paths, ctx.tally)


def _golem_asset_record(ctx: _Context, asset):
    if not isinstance(asset, dict):
        ctx.tally.add("golem crypto assets that are not objects")
        return None
    oid = as_str(asset.get("oid"))
    file, line = _golem_start(asset)
    location, spelling = _location(ctx.paths, file, line, as_str(asset.get("function")))
    rel, line_no = _pos(spelling)
    component = ctx.index.component_for(
        "golem", symbol=as_str(asset.get("symbol")), file=rel, line=line_no
    )
    return _emit(
        ctx,
        kind="occurrence",
        asset_obj=_asset_for(ctx.index, as_str(asset.get("name")), oid=oid),
        joined_ref=as_str((component or {}).get("bom-ref")),
        discriminator=neutral_discriminator(asset, ctx.paths, spelling),
        location=location,
        attributes={
            "symbol": as_str(asset.get("symbol")),
            "function": as_str(asset.get("function")),
            "primitive": as_str(asset.get("primitive")),
            "strength": as_str(asset.get("strength")),
            "usageScope": as_str(asset.get("usageScope")),
            "assetType": as_str(asset.get("assetType")),
            "location": spelling,
        },
        skipped="golem crypto assets that name no identity",
        confidence="high" if oid else "medium",
    )


def _golem_material_asset(
    material: dict, paths: SourcePaths
) -> Tuple[Any, str, Optional[EvidenceLocation]]:
    file, line = _golem_start(material)
    location, spelling = _location(paths, file, line)
    kind = as_str(material.get("type")) or as_str(material.get("materialType"))
    asset_obj = _material_asset(kind, as_str(material.get("name")), as_line(line))
    return asset_obj, spelling, location


def _golem_material_record(ctx: _Context, material):
    if not isinstance(material, dict):
        ctx.tally.add("golem crypto materials that are not objects")
        return None
    asset_obj, spelling, location = _golem_material_asset(material, ctx.paths)
    return _emit(
        ctx,
        kind="occurrence",
        asset_obj=asset_obj,
        joined_ref="",
        discriminator=neutral_discriminator(material, ctx.paths, spelling),
        location=location,
        attributes={
            "material": as_str(material.get("type")) or as_str(material.get("materialType")),
            "name": as_str(material.get("name")),
            "symbol": as_str(material.get("symbol")),
            "usageScope": as_str(material.get("usageScope")),
            "location": spelling,
        },
        skipped="golem crypto materials that name no identity",
    )


def _golem_protocol_record(ctx: _Context, protocol):
    if not isinstance(protocol, dict):
        ctx.tally.add("golem crypto protocols that are not objects")
        return None
    name = as_str(protocol.get("name")) or as_str(protocol.get("type"))
    file, line = _golem_start(protocol)
    location, spelling = _location(ctx.paths, file, line)
    rel, line_no = _pos(spelling)
    component = ctx.index.component_for(
        "golem", symbol=as_str(protocol.get("symbol")), file=rel, line=line_no
    )
    return _emit(
        ctx,
        kind="occurrence",
        asset_obj=_protocol_asset(name),
        joined_ref=as_str((component or {}).get("bom-ref")),
        discriminator=neutral_discriminator(protocol, ctx.paths, spelling),
        location=location,
        attributes={
            "protocol": name,
            "version": as_str(protocol.get("version")),
            "symbol": as_str(protocol.get("symbol")),
            "usageScope": as_str(protocol.get("usageScope")),
            "location": spelling,
        },
        skipped="golem crypto protocols that name no identity",
    )


def _golem_finding_record(ctx: _Context, finding, by_id):
    if not isinstance(finding, dict):
        ctx.tally.add("golem crypto findings that are not objects")
        return None
    rule = as_str(finding.get("ruleId"))
    if not rule:
        ctx.tally.add("golem crypto findings that name no rule")
        return None
    file, line = _golem_start(finding)
    location, spelling = _location(ctx.paths, file, line)
    joined_ref = ""
    material = as_dict(by_id["materials"].get(as_hashable_str(finding.get("materialId"))))
    engine_asset = as_dict(by_id["assets"].get(as_hashable_str(finding.get("assetId"))))
    if material:
        # A finding about a key material is about that material: its kind
        # and name, so two secrets in one file stay two findings.
        asset_obj, _, _ = _golem_material_asset(material, ctx.paths)
    elif engine_asset:
        asset_obj = _asset_for(
            ctx.index, as_str(engine_asset.get("name")), oid=as_str(engine_asset.get("oid"))
        )
        rel, line_no = _pos(spelling)
        component = ctx.index.component_for(
            "golem", symbol=as_str(engine_asset.get("symbol")), file=rel, line=line_no
        )
        joined_ref = as_str((component or {}).get("bom-ref"))
    else:
        # A finding about an operation names no algorithm asset: the
        # operation's algorithm is what the finding is about.
        operation = as_dict(by_id["operations"].get(as_hashable_str(finding.get("operationId"))))
        algorithm = as_str(operation.get("algorithm")) or rule
        if _name_key(algorithm) in by_id["protocols"]:
            # A TLS finding is about the protocol the report inventories.
            asset_obj = _protocol_asset(algorithm)
        else:
            asset_obj = _asset_for(ctx.index, algorithm)
    return _emit(
        ctx,
        kind="weakness",
        polarity="negative",
        asset_obj=asset_obj,
        joined_ref=joined_ref,
        discriminator=neutral_discriminator(finding, ctx.paths, spelling),
        location=location,
        attributes={
            "ruleId": rule,
            "severity": as_str(finding.get("severity")),
            "summary": as_str(finding.get("summary")),
            "recommendation": as_str(finding.get("recommendation")),
            "confidence": as_str(finding.get("confidence")),
            "usageScope": as_str(finding.get("usageScope")),
            "location": spelling,
        },
        skipped="golem crypto findings that name no identity",
        confidence="high",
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
    paths = _rusi_source_paths(report, source_root, scan_root)
    ctx = _context("rusi", version, source, paths, bom_components, extra_components, dependencies)
    records: List = []
    for section, label, builder in (
        ("libraries", "rusi crypto libraries", _rusi_library_record),
        ("components", "rusi crypto components", _rusi_component_record),
        ("materials", "rusi crypto materials", _rusi_material_record),
        ("findings", "rusi crypto findings", _rusi_finding_record),
    ):
        for item in as_list(crypto.get(section)):
            record = _guarded(ctx, label, builder, item)
            if record is not None:
                records.append(record)
    return _finished(records, paths, ctx.tally)


def _rusi_spot(
    ctx: _Context, obj: dict
) -> Tuple[Optional[EvidenceLocation], str, str, Optional[int]]:
    position = as_dict(obj.get("position"))
    location, spelling = _location(ctx.paths, as_str(obj.get("file_path")), position.get("line"))
    rel, line_no = _pos(spelling)
    return location, spelling, rel, line_no


def _rusi_library_record(ctx: _Context, library):
    """One occurrence record for a crate use rusi's libraries section
    inventories: the import of md-5, sha1, sha2 or aes-gcm at a place, the
    tree's own crypto inventory as the engine saw it."""
    if not isinstance(library, dict):
        ctx.tally.add("rusi crypto libraries that are not objects")
        return None
    name = as_str(library.get("path"))
    if not name:
        ctx.tally.add("rusi crypto libraries that name no crate")
        return None
    location, spelling, rel, line_no = _rusi_spot(ctx, library)
    component = ctx.index.component_for("rusi", file=rel, line=line_no)
    return _emit(
        ctx,
        kind="occurrence",
        asset_obj=_asset_for(ctx.index, name),
        joined_ref=as_str((component or {}).get("bom-ref")),
        discriminator=neutral_discriminator(library, ctx.paths, spelling),
        location=location,
        attributes={
            "crate": name,
            "family": as_str(library.get("family")),
            "packagePath": as_str(library.get("package_path")),
            "location": spelling,
        },
        skipped="rusi crypto libraries that name no identity",
    )


def _rusi_component_record(ctx: _Context, component):
    if not isinstance(component, dict):
        ctx.tally.add("rusi crypto components that are not objects")
        return None
    name = as_str(component.get("algorithm"))
    if not name:
        ctx.tally.add("rusi crypto components that name no algorithm")
        return None
    location, spelling, rel, line_no = _rusi_spot(ctx, component)
    joined = ctx.index.component_for(
        "rusi", symbol=as_str(component.get("symbol")), file=rel, line=line_no
    )
    props = as_dict(component.get("properties"))
    return _emit(
        ctx,
        kind="occurrence",
        asset_obj=_asset_for(ctx.index, name),
        joined_ref=as_str((joined or {}).get("bom-ref")),
        discriminator=neutral_discriminator(component, ctx.paths, spelling),
        location=location,
        attributes={
            "symbol": as_str(component.get("symbol")),
            "provider": as_str(component.get("provider")),
            "operation": as_str(component.get("operation")),
            "cryptoKind": as_str(component.get("kind")),
            "confidence": as_str(props.get("confidence")),
            "location": spelling,
        },
        skipped="rusi crypto components that name no identity",
        confidence="medium",
    )


def _rusi_material_record(ctx: _Context, material):
    if not isinstance(material, dict):
        ctx.tally.add("rusi crypto materials that are not objects")
        return None
    kind = as_str(material.get("kind")) or as_str(material.get("material_type"))
    location, spelling, _, line_no = _rusi_spot(ctx, material)
    return _emit(
        ctx,
        kind="occurrence",
        asset_obj=_material_asset(kind, as_str(material.get("name")), line_no),
        joined_ref="",
        discriminator=neutral_discriminator(material, ctx.paths, spelling),
        location=location,
        attributes={
            "material": kind,
            "name": as_str(material.get("name")),
            "function": as_str(material.get("function")),
            "location": spelling,
        },
        skipped="rusi crypto materials that name no identity",
    )


#: The rusi finding summaries that name their algorithm, so the finding
#: joins the same asset its occurrence does.
_RUSI_FINDING_ALGORITHM = {
    "sha1usagedetected": "SHA-1",
    "md5usagedetected": "MD5",
}


def _rusi_finding_record(ctx: _Context, finding):
    if not isinstance(finding, dict):
        ctx.tally.add("rusi crypto findings that are not objects")
        return None
    category = as_str(finding.get("category")) or "weak-crypto"
    summary = as_str(finding.get("summary"))
    name = _RUSI_FINDING_ALGORITHM.get(_name_key(summary), "")
    location, spelling, rel, line_no = _rusi_spot(ctx, finding)
    # A finding names only the file, the line and its summary; it joins the
    # occurrence at that exact line, and only when that occurrence is of the
    # algorithm the summary names.
    joined = ctx.index.component_for("rusi", file=rel, line=line_no, name=name) if name else None
    asset_obj = _asset_for(ctx.index, name) if name else _asset_for(ctx.index, category)
    return _emit(
        ctx,
        kind="weakness",
        polarity="negative",
        asset_obj=asset_obj,
        joined_ref=as_str((joined or {}).get("bom-ref")),
        discriminator=neutral_discriminator(finding, ctx.paths, spelling),
        location=location,
        attributes={
            "ruleId": category,
            "severity": as_str(finding.get("severity")),
            "summary": summary,
            "confidence": as_str(finding.get("confidence")),
            "location": spelling,
        },
        skipped="rusi crypto findings that name no identity",
        confidence=as_str(finding.get("confidence")) or None,
    )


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
    """The crypto section of one kosi report as records: one per operation
    (an algorithm at the place it is used, with the mode, padding and key
    size of the asset the operation names), one per asset no operation
    names, then materials and findings."""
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
    paths = _kosi_source_paths(report, source_root, scan_root)
    ctx = _context("kosi", version, source, paths, bom_components, extra_components, dependencies)
    records: List = []
    assets_by_name: Dict[str, dict] = {}
    for asset in as_list(crypto.get("assets")):
        if isinstance(asset, dict) and as_str(asset.get("algorithm")):
            assets_by_name.setdefault(_name_key(as_str(asset.get("algorithm"))), asset)
    used = set()
    for operation in as_list(crypto.get("operations")):
        if not isinstance(operation, dict):
            ctx.tally.add("kosi crypto operations that are not objects")
            continue
        key = _name_key(as_str(operation.get("asset")))
        used.add(key)
        record = _guarded(
            ctx,
            "kosi crypto operations",
            _kosi_operation_record,
            assets_by_name.get(key, {}),
            operation,
        )
        if record is not None:
            records.append(record)
    for key, asset in assets_by_name.items():
        if key in used:
            continue
        # An asset no operation names still sits where its own position
        # says, when the report states one.
        record = _guarded(ctx, "kosi crypto assets", _kosi_operation_record, asset, None)
        if record is not None:
            records.append(record)
    for item in as_list(crypto.get("materials")):
        record = _guarded(ctx, "kosi crypto materials", _kosi_material_record, item)
        if record is not None:
            records.append(record)
    for item in as_list(crypto.get("findings")):
        record = _guarded(ctx, "kosi crypto findings", _kosi_finding_record, item, assets_by_name)
        if record is not None:
            records.append(record)
    return _finished(records, paths, ctx.tally)


def _kosi_operation_record(ctx: _Context, asset: dict, operation: Optional[dict]):
    name = as_str(asset.get("algorithm")) or as_str((operation or {}).get("asset"))
    if not name:
        ctx.tally.add("kosi crypto assets that name no algorithm")
        return None
    if operation is not None:
        position = as_dict(operation.get("position"))
        file, line = as_str(operation.get("filePath")), position.get("line")
        function = as_str(operation.get("function"))
    else:
        position = as_dict(asset.get("position"))
        file, line = as_str(position.get("filename")), position.get("line")
        function = ""
    location, spelling = _location(ctx.paths, file, line, function)
    joined = _unique(ctx.index.by_name.get(_name_key(name), []))
    return _emit(
        ctx,
        kind="occurrence",
        asset_obj=_asset_for(ctx.index, name),
        joined_ref=as_str((joined or {}).get("bom-ref")),
        discriminator=neutral_discriminator(asset, ctx.paths, spelling, operation or {}),
        location=location,
        attributes={
            "algorithm": name,
            "mode": as_str(asset.get("mode")),
            "padding": as_str(asset.get("padding")),
            "keySizeBits": asset.get("keySizeBits")
            if isinstance(asset.get("keySizeBits"), (int, str))
            else None,
            "curve": as_str(asset.get("curve")),
            "resolution": as_str(asset.get("resolution")),
            "form": as_str(asset.get("form")),
            "operation": as_str((operation or {}).get("kind")) or as_str(asset.get("operation")),
            "function": function,
            "location": spelling,
        },
        skipped="kosi crypto assets that name no identity",
        confidence="high" if as_str(asset.get("resolution")) == "literal" else "medium",
    )


def _kosi_material_record(ctx: _Context, material):
    if not isinstance(material, dict):
        ctx.tally.add("kosi crypto materials that are not objects")
        return None
    position = as_dict(material.get("position"))
    location, spelling = _location(
        ctx.paths, as_str(material.get("filePath")), position.get("line")
    )
    kind = as_str(material.get("kind"))
    return _emit(
        ctx,
        kind="occurrence",
        asset_obj=_material_asset(
            kind, as_str(material.get("name")), as_line(position.get("line"))
        ),
        joined_ref="",
        discriminator=neutral_discriminator(material, ctx.paths, spelling),
        location=location,
        attributes={"material": kind, "name": as_str(material.get("name")), "location": spelling},
        skipped="kosi crypto materials that name no identity",
    )


def _kosi_finding_record(ctx: _Context, finding, assets_by_name):
    if not isinstance(finding, dict):
        ctx.tally.add("kosi crypto findings that are not objects")
        return None
    code = as_str(finding.get("code"))
    if not code:
        ctx.tally.add("kosi crypto findings that name no code")
        return None
    asset_name = as_str(finding.get("asset"))
    engine_asset = assets_by_name.get(_name_key(asset_name), {})
    position = as_dict(finding.get("position"))
    location, spelling = _location(
        ctx.paths, as_str(finding.get("filePath")), position.get("line")
    )
    joined = _unique(ctx.index.by_name.get(_name_key(asset_name), []))
    return _emit(
        ctx,
        kind="weakness",
        polarity="negative",
        asset_obj=_asset_for(ctx.index, asset_name or code),
        joined_ref=as_str((joined or {}).get("bom-ref")),
        discriminator=neutral_discriminator(finding, ctx.paths, spelling),
        location=location,
        attributes={
            "ruleId": code,
            "severity": as_str(finding.get("severity")),
            "message": as_str(finding.get("message")),
            "algorithm": asset_name,
            "mode": as_str(engine_asset.get("mode")),
            "padding": as_str(engine_asset.get("padding")),
            "location": spelling,
        },
        skipped="kosi crypto findings that name no identity",
        confidence="high",
    )


# ---------------------------------------------------------------------------
# dosai
# ---------------------------------------------------------------------------


def _dosai_source_paths(report: dict, source_root: Optional[str], scan_root: Optional[str]):
    metadata = as_dict(report.get("Metadata"))
    roots = [metadata.get("InputFullPath"), metadata.get("InputPath"), source_root]
    return SourcePaths(roots, scan_root=scan_root, anchor=source_root)


_REPORT_PATHS = {
    "golem": _golem_source_paths,
    "rusi": _rusi_source_paths,
    "kosi": _kosi_source_paths,
}


def report_paths(
    report: dict, producer: str, source_root: Optional[str], scan_root: Optional[str]
) -> SourcePaths:
    """How the records of a golem, rusi or kosi report spell its files."""
    return _REPORT_PATHS[producer](report, source_root, scan_root)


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
    """The sections of one ``dosai crypto`` report as records: assets,
    materials, protocols and findings. The operations section is read to
    resolve what a finding names, and the data-flow slices are the crypto
    reachability work's input, not records."""
    if isinstance(report, (str, bytes)):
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
    paths = _dosai_source_paths(report, source_root, scan_root)
    ctx = _context("dosai", version, source, paths, bom_components, extra_components, dependencies)
    records: List = []
    by_id = {
        section: {
            as_hashable_str(item.get("Id")): item
            for item in as_list(report.get(section))
            if isinstance(item, dict) and as_hashable_str(item.get("Id"))
        }
        for section in ("Assets", "Operations", "Materials")
    }
    for section, label, builder in (
        ("Assets", "dosai crypto assets", _dosai_asset_record),
        ("Materials", "dosai crypto materials", _dosai_material_record),
        ("Protocols", "dosai crypto protocols", _dosai_protocol_record),
    ):
        for item in as_list(report.get(section)):
            record = _guarded(ctx, label, builder, item)
            if record is not None:
                records.append(record)
    for item in as_list(report.get("Findings")):
        record = _guarded(ctx, "dosai crypto findings", _dosai_finding_record, item, by_id)
        if record is not None:
            records.append(record)
    return _finished(records, paths, ctx.tally)


def _dosai_join_ref(ctx: _Context, dosai_id: str) -> str:
    """The bom-ref of the BOM component that carries dosai's own record id."""
    candidate = ctx.index.attribution.get((_DOSAI_ID_PROPERTY, dosai_id)) if dosai_id else None
    return as_str((candidate or {}).get("bom-ref"))


def _dosai_reach_attributes(record_obj: dict) -> Dict[str, str]:
    """The per-record reach answer dosai states, kept for the crypto
    reachability work to read."""
    out = {}
    if record_obj.get("ReachableFromEntryPoint") is not None:
        out["ReachableFromEntryPoint"] = str(record_obj.get("ReachableFromEntryPoint"))
    out["entryPointIds"] = _joined(record_obj.get("EntryPointIds"))
    out["dataFlowSliceIds"] = _joined(record_obj.get("DataFlowSliceIds"))
    return out


def _dosai_spot(ctx: _Context, obj: dict) -> Tuple[Optional[EvidenceLocation], str, Any]:
    location_obj = as_dict(obj.get("Location"))
    location, spelling = _location(
        ctx.paths, as_str(location_obj.get("Path")), location_obj.get("LineNumber")
    )
    return location, spelling, location_obj.get("LineNumber")


def _dosai_asset_record(ctx: _Context, asset):
    if not isinstance(asset, dict):
        ctx.tally.add("dosai crypto assets that are not objects")
        return None
    name = as_str(asset.get("Name"))
    if not name:
        ctx.tally.add("dosai crypto assets that name no algorithm")
        return None
    location, spelling, _ = _dosai_spot(ctx, asset)
    return _emit(
        ctx,
        kind="occurrence",
        asset_obj=_asset_for(ctx.index, name),
        joined_ref=_dosai_join_ref(ctx, as_str(asset.get("Id"))),
        discriminator=neutral_discriminator(asset, ctx.paths, spelling),
        location=location,
        attributes={
            "algorithm": name,
            "family": as_str(asset.get("Family")),
            "strength": as_str(asset.get("Strength")),
            "location": spelling,
            **_dosai_reach_attributes(asset),
        },
        skipped="dosai crypto assets that name no identity",
        confidence="high",
    )


def _dosai_material_asset(material: dict, line: Any) -> Any:
    return _material_asset(
        as_str(material.get("MaterialType")), as_str(material.get("Name")), as_line(line)
    )


def _dosai_material_record(ctx: _Context, material):
    if not isinstance(material, dict):
        ctx.tally.add("dosai crypto materials that are not objects")
        return None
    location, spelling, line = _dosai_spot(ctx, material)
    return _emit(
        ctx,
        kind="occurrence",
        asset_obj=_dosai_material_asset(material, line),
        joined_ref=_dosai_join_ref(ctx, as_str(material.get("Id"))),
        discriminator=neutral_discriminator(material, ctx.paths, spelling),
        location=location,
        attributes={
            "material": as_str(material.get("MaterialType")),
            "name": as_str(material.get("Name")),
            "storage": as_str(material.get("Storage")),
            "location": spelling,
            **_dosai_reach_attributes(material),
        },
        skipped="dosai crypto materials that name no identity",
    )


def _dosai_protocol_record(ctx: _Context, protocol):
    if not isinstance(protocol, dict):
        ctx.tally.add("dosai crypto protocols that are not objects")
        return None
    name = as_str(protocol.get("Name"))
    if not name:
        ctx.tally.add("dosai crypto protocols that name no protocol")
        return None
    location, spelling, _ = _dosai_spot(ctx, protocol)
    return _emit(
        ctx,
        kind="occurrence",
        asset_obj=_protocol_asset(name),
        joined_ref=_dosai_join_ref(ctx, as_str(protocol.get("Id"))),
        discriminator=neutral_discriminator(protocol, ctx.paths, spelling),
        location=location,
        attributes={
            "protocol": name,
            "version": as_str(protocol.get("Version")),
            "strength": as_str(protocol.get("Strength")),
            "symbol": as_str(protocol.get("Symbol")),
            "location": spelling,
            **_dosai_reach_attributes(protocol),
        },
        skipped="dosai crypto protocols that name no identity",
    )


def _dosai_finding_record(ctx: _Context, finding, by_id):
    if not isinstance(finding, dict):
        ctx.tally.add("dosai crypto findings that are not objects")
        return None
    rule = as_str(finding.get("RuleId"))
    if not rule:
        ctx.tally.add("dosai crypto findings that name no rule")
        return None
    location, spelling, line = _dosai_spot(ctx, finding)
    asset_obj = None
    joined_ref = ""
    for material_id in as_list(finding.get("MaterialIds")):
        material = as_dict(by_id["Materials"].get(as_hashable_str(material_id)))
        if material:
            # A finding about a key material is about that material.
            asset_obj = _dosai_material_asset(
                material, as_dict(material.get("Location")).get("LineNumber") or line
            )
            break
    if asset_obj is None:
        for asset_id in as_list(finding.get("AssetIds")):
            engine_asset = as_dict(by_id["Assets"].get(as_hashable_str(asset_id)))
            if engine_asset:
                asset_obj = _asset_for(ctx.index, as_str(engine_asset.get("Name")))
                joined_ref = _dosai_join_ref(ctx, as_str(engine_asset.get("Id")))
                break
    if asset_obj is None:
        asset_obj = _asset_for(ctx.index, rule)
    method = as_str(finding.get("MethodId"))
    if location is not None and method:
        location.method = method
    return _emit(
        ctx,
        kind="weakness",
        polarity="negative",
        asset_obj=asset_obj,
        joined_ref=joined_ref,
        discriminator=neutral_discriminator(finding, ctx.paths, spelling),
        location=location,
        attributes={
            "ruleId": rule,
            "severity": as_str(finding.get("Severity")),
            "summary": as_str(finding.get("Summary")),
            "recommendation": as_str(finding.get("Recommendation")),
            "cwe": as_str(finding.get("Cwe")),
            "method": method,
            "location": spelling,
            **_dosai_reach_attributes(finding),
        },
        skipped="dosai crypto findings that name no identity",
        confidence="high",
    )


# ---------------------------------------------------------------------------
# dispatch, the BOM path and the shared tail
# ---------------------------------------------------------------------------


def _bom_attributes(properties: Dict[str, List[str]]) -> Dict[str, Any]:
    """A component's properties as record attributes: the value, or the
    list of values for a name that repeats."""
    return {
        name: values[0] if len(values) == 1 else list(values)
        for name, values in properties.items()
    }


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
    collection the scan read whole, a component an engine attributed
    through its own properties). The record's producer is ``cdxgen`` at the
    version the BOM names. An algorithm component with no engine
    attribution, no source position and no occurrence evidence is one of the
    text-matched algorithm components the atom flows produce, so its
    records carry the low-confidence caveat the inventory reports Java and
    Python algorithms with. A component that carries any other
    ``cdx:crypto:*`` property (a pqc or cnsa annotation) is not thereby
    attributed: atom's text matches carry those too.
    """
    if isinstance(bom, (str, bytes)):
        try:
            bom = json.loads(bom)
        except ValueError as exc:
            return _not_assessed(f"the BOM is not valid JSON: {exc}")
    if not isinstance(bom, dict) or not isinstance(bom.get("components"), list):
        return _not_assessed("the document is not a BOM object with components")
    version = producer_version or cdxgen_version_text(bom)
    paths = SourcePaths([source_root], scan_root=scan_root, anchor=source_root)
    ctx = _context(
        "cdxgen", version or "unknown", source, paths, bom.get("components"), None, dependencies
    )
    ctx.tls_reachable = tls_reachable_refs(
        bom.get("components"),
        list(dependencies if dependencies is not None else bom.get("dependencies") or []),
    )
    records = []
    for component in bom.get("components"):
        component = as_dict(component)
        if as_str(component.get("type")) != "cryptographic-asset":
            continue
        try:
            records.extend(_bom_component_records(ctx, component, language, source_root))
        except (TypeError, ValueError, AttributeError, KeyError, IndexError):
            ctx.tally.add("BOM crypto components that could not be read")
    return _finished(records, paths, ctx.tally)


def _key_algorithm_class(crypto: dict, components_by_ref: Dict[str, dict]) -> str:
    """The IR 8547 class of the algorithm a key material names (its
    ``algorithmRef`` or the algorithm entries of its related assets), as
    cdxgen wrote it on that algorithm component; a key carries no class of
    its own. Empty when the BOM holds no such algorithm."""
    material = as_dict(crypto.get("relatedCryptoMaterialProperties"))
    refs = [as_str(material.get("algorithmRef"))]
    for related in as_list(material.get("relatedCryptographicAssets")):
        related = as_dict(related)
        if as_str(related.get("type")) == "algorithm":
            refs.append(as_str(related.get("ref")))
    for ref in refs:
        algorithm = components_by_ref.get(ref) if ref else None
        if algorithm is not None:
            values = _properties(algorithm).get("cdx:crypto:pqc:class") or []
            if values and as_str(values[0]):
                return as_str(values[0])
    return ""


def _bom_component_records(
    ctx: _Context, component: dict, language: str, source_root: Optional[str]
) -> List:
    asset_obj = _bom_asset(component)
    if asset_obj is None:
        ctx.tally.add("BOM crypto components that name no stable identity")
        return []
    purl = ctx.index.purl_of(component, ctx.components_by_ref)
    properties = _properties(component)
    crypto = as_dict(component.get("cryptoProperties"))
    occurrences = [
        occurrence
        for occurrence in as_list(as_dict(component.get("evidence")).get("occurrences"))
        if isinstance(occurrence, dict)
    ]
    attributed = bool(occurrences) or any(_ATTRIBUTION_PROPERTY.match(name) for name in properties)
    low_confidence = not attributed and as_str(crypto.get("assetType")) == "algorithm"
    caveats = []
    if low_confidence:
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
    # A component the dependencies link as the provider of this asset
    # (``provides``) contributes its readiness facts, unless the asset
    # states the same fact itself.
    provider_ref = ctx.index.provides.get(as_str(component.get("bom-ref")))
    provider = ctx.components_by_ref.get(provider_ref) if provider_ref else None
    provider_facts: Dict[str, List[str]] = {}
    if isinstance(provider, dict):
        protocol_type = as_str(as_dict(crypto.get("protocolProperties")).get("type"))
        for name, values in _properties(provider).items():
            if (
                name.startswith(_PROVIDER_FACT_PREFIXES)
                and name not in properties
                and provider_fact_applies(name, as_str(crypto.get("assetType")), protocol_type)
            ):
                provider_facts[name] = values
    records = []
    for occurrence in occurrences or [{}]:
        rel = _relative_file(ctx.paths, occurrence.get("location"), source_root)
        location, spelling = _record_location(
            rel, occurrence.get("line"), as_str(occurrence.get("symbol"))
        )
        attributes = redact_material(
            {
                key: value
                for key, value in {
                    **_bom_attributes(provider_facts),
                    **_bom_attributes(properties),
                    "algorithm": as_str(component.get("name")),
                    "primitive": as_str(
                        as_dict(crypto.get("algorithmProperties")).get("primitive")
                    ),
                    "assetType": as_str(crypto.get("assetType")),
                    "protocolType": as_str(as_dict(crypto.get("protocolProperties")).get("type")),
                    "materialType": as_str(
                        as_dict(crypto.get("relatedCryptoMaterialProperties")).get("type")
                    ),
                    "keyAlgorithmClass": _key_algorithm_class(crypto, ctx.components_by_ref),
                    "tlsReachable": (
                        "true" if as_str(component.get("bom-ref")) in ctx.tls_reachable else ""
                    ),
                    "location": spelling,
                }.items()
                if value
            },
            ctx.paths,
            ctx.tally,
        )
        records.append(
            build_record(
                source=ctx.source,
                producer=ctx.producer,
                kind="occurrence",
                discriminator=neutral_discriminator(
                    component, ctx.paths, spelling, as_str(occurrence.get("symbol"))
                ),
                assets=(
                    EvidenceAsset(
                        type=asset_obj.type,
                        identity=asset_obj.identity,
                        ref=as_str(component.get("bom-ref")) or None,
                    ),
                ),
                purls=(purl,) if purl else (),
                locations=(location,) if location else (),
                confidence="low" if low_confidence else "medium",
                attributes=attributes,
                caveats=tuple(caveats),
            )
        )
    return records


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
