"""When a classical certificate outlives the NIST status of its keys.

The dates come from the NIST page on cryptographic algorithm transitions
(catalog of 30 December 2026). cdxgen's ``transitionValidityCutoff`` in
``lib/inventory/pqcMigration.js`` applies them, but does not write the date
of a certificate into its BOM, so dep-scan reads it from the same facts: the
certificate's own key and the key of its issuer, whichever changes first.
"""

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Optional, Set

#: A key NIST disallows today: RSA and finite fields under 2048 bits, curves
#: under 224 bits, DSA, X25519 and X448, and the groups of RFC 5114. The
#: moment is the date of the catalog, as no change is left to wait for.
DISALLOWED_CUTOFF = "2026-12-30T00:00:00Z"
#: A key on a curve of 224 to 383 bits, disallowed after 2027.
SHORT_CURVE_CUTOFF = "2028-01-01T00:00:00Z"
#: Every other classical key, deprecated after 2028.
DEFAULT_CUTOFF = "2029-01-01T00:00:00Z"
#: The last year in which NIST allows any classical public-key algorithm.
LAST_CLASSICAL_YEAR = 2032

_ED25519, _ED448 = "1.3.101.112", "1.3.101.113"
_FAMILY_BY_OID_PREFIX = (
    ("1.2.840.113549.1.1.", "rsa"),
    ("2.16.840.1.101.3.4.3.13", "rsa"),
    ("2.16.840.1.101.3.4.3.14", "rsa"),
    ("2.16.840.1.101.3.4.3.15", "rsa"),
    ("2.16.840.1.101.3.4.3.16", "rsa"),
    ("1.3.6.1.5.5.7.6.30", "rsa"),
    ("1.3.6.1.5.5.7.6.31", "rsa"),
    ("1.2.840.10045.", "ec"),
    ("1.2.156.10197.1.", "ec"),
    ("2.16.840.1.101.3.4.3.9", "ec"),
    ("2.16.840.1.101.3.4.3.10", "ec"),
    ("2.16.840.1.101.3.4.3.11", "ec"),
    ("2.16.840.1.101.3.4.3.12", "ec"),
    ("1.3.6.1.5.5.7.6.32", "ec"),
    ("1.3.6.1.5.5.7.6.33", "ec"),
    ("1.2.840.10040.4.", "dsa"),
    ("1.2.840.113549.1.3.1", "dh"),
    ("1.2.840.10046.2.1", "dh"),
)
_DSA_OIDS = frozenset(f"2.16.840.1.101.3.4.3.{arc}" for arc in range(1, 9))
#: ECDSA over a digest: a bare number in the name is the size of the digest.
_ECDSA_WITH_DIGEST = (
    "1.2.840.10045.4.",
    "2.16.840.1.101.3.4.3.9",
    "2.16.840.1.101.3.4.3.10",
    "2.16.840.1.101.3.4.3.11",
    "2.16.840.1.101.3.4.3.12",
)
#: Key sizes a name can state. Any other number in a name is a counter.
_RSA_SIZES = frozenset({512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 7680, 8192, 15360, 16384})
_CURVE_SIZES = range(112, 639)
_NAMED_CURVE = re.compile(
    r"(?:^|[^a-z0-9])(?:[pkb]-?|ec-?|secp|sect|prime|brainpoolp|ansip|ansit|fp|c2[pt]nb)"
    r"([1-6]\d\d)(?:[a-z]\d?)?(?![0-9])"
)
_NUMBER = re.compile(r"(?<![0-9])\d{3,5}(?![0-9])")
_WEAK_GROUP = re.compile(
    r"(?:modp|dh|group)[-_ ]?(?:22|23|24|1024s160|2048s224|2048s256)(?![0-9])"
)
_WORDS = re.compile(r"[a-z]+")
_DATE_ONLY = re.compile(r"\d{4}-\d\d-\d\d")
#: Longer names than this are no algorithm names.
_NAME_LIMIT = 200


class _Key(NamedTuple):
    """What is known of a key: its family (rsa, ec, dsa or dh), its size or
    the size of its curve in bits, and a cutoff that its size cannot change."""

    family: str
    bits: Optional[int] = None
    fixed: Optional[str] = None

    @property
    def cutoff(self) -> str:
        if self.fixed or self.family == "dsa":
            return self.fixed or DISALLOWED_CUTOFF
        if self.bits is None:
            return DEFAULT_CUTOFF
        if self.family == "ec":
            if self.bits < 224:
                return DISALLOWED_CUTOFF
            return SHORT_CURVE_CUTOFF if self.bits < 384 else DEFAULT_CUTOFF
        return DISALLOWED_CUTOFF if self.bits < 2048 else DEFAULT_CUTOFF


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _crypto(component: Any) -> Dict[str, Any]:
    return _dict(_dict(component).get("cryptoProperties"))


def _asset_type(component: Any) -> str:
    return _text(_crypto(component).get("assetType"))


def _key_of_oid(oid: str) -> Optional[_Key]:
    if oid == _ED25519:
        return _Key("ec", fixed=SHORT_CURVE_CUTOFF)
    if oid == _ED448:
        return _Key("ec", fixed=DEFAULT_CUTOFF)
    if oid in ("1.3.101.110", "1.3.101.111"):
        return _Key("ec", fixed=DISALLOWED_CUTOFF)
    if oid == "1.2.156.10197.1.501":
        return _Key("ec", 256)
    if oid in _DSA_OIDS:
        return _Key("dsa")
    family = next((name for prefix, name in _FAMILY_BY_OID_PREFIX if oid.startswith(prefix)), None)
    return _Key(family) if family else None


def _curve_bits(text: str) -> Optional[int]:
    """The size of the curve a text names, such as ``nist/P-256``."""
    found = _NAMED_CURVE.search(text.lower()[:_NAME_LIMIT])
    return int(found[1]) if found else None


def _key_of_name(name: str) -> Optional[_Key]:
    text = name.lower()[:_NAME_LIMIT]
    compact = re.sub(r"[^a-z0-9]", "", text)
    if "x25519" in compact or "curve25519" in compact:
        return _Key("ec", fixed=DISALLOWED_CUTOFF)
    if "ed448" in compact:
        return _Key("ec", fixed=DEFAULT_CUTOFF)
    if "x448" in compact or "curve448" in compact:
        return _Key("ec", fixed=DISALLOWED_CUTOFF)
    if "25519" in compact:
        return _Key("ec", fixed=SHORT_CURVE_CUTOFF)
    words = set(_WORDS.findall(text))
    if "sm" in words and "sm2" in compact:
        return _Key("ec", 256)
    if compact.startswith("rsa") or "rsa" in words:
        size = next((int(n) for n in _NUMBER.findall(text) if int(n) in _RSA_SIZES), None)
        return _Key("rsa", size)
    if _WEAK_GROUP.search(text):
        return _Key("dh", fixed=DISALLOWED_CUTOFF)
    bits = _curve_bits(text)
    if bits or words & {"ec", "ecdsa", "ecdh", "ecdhe"}:
        if not bits and not words & {"sha", "shake"}:
            # Next to the name of a digest, a number is the size of the digest.
            bits = next((int(n) for n in _NUMBER.findall(text) if int(n) in _CURVE_SIZES), None)
        return _Key("ec", bits)
    if words & {"dh", "ffdh", "ffdhe", "dhe", "modp"}:
        return _Key("dh")
    return _Key("dsa") if "dsa" in words else None


def _key_of_algorithm(component: Mapping[str, Any]) -> Optional[_Key]:
    """The key an algorithm component describes. The digest of a signature
    algorithm says nothing about the key."""
    crypto = _crypto(component)
    name, oid = _text(component.get("name")), _text(crypto.get("oid"))
    named, stated = _key_of_name(name), _key_of_oid(oid)
    if named and named.family == "ec" and oid.startswith(_ECDSA_WITH_DIGEST):
        named = named._replace(bits=_curve_bits(name))
    key = stated or named
    if key is None or key.fixed or key.family == "dsa":
        return key
    if named and named.family == key.family:
        key = key._replace(bits=key.bits or named.bits, fixed=named.fixed)
    properties = _dict(crypto.get("algorithmProperties"))
    if key.family == "ec":
        curve = _text(properties.get("ellipticCurve")) or _text(properties.get("curve"))
        of_curve = _key_of_name(curve) if curve else None
        if of_curve and of_curve.family == "ec":
            return of_curve
        parameters = _text(properties.get("parameterSetIdentifier"))
        return key._replace(bits=key.bits or _curve_bits(parameters))
    parameters = _text(properties.get("parameterSetIdentifier"))
    if key.bits is None and parameters.isdecimal() and int(parameters) in _RSA_SIZES:
        key = key._replace(bits=int(parameters))
    return key


def _sized(key: _Key, size: Any) -> _Key:
    """A key with the size its own component states, which wins."""
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        return key
    if key.family == "ec":
        return key if key.bits or size not in _CURVE_SIZES else key._replace(bits=size)
    return key._replace(bits=size)


def _related_refs(properties: Mapping[str, Any], wanted: str) -> List[str]:
    return [
        _text(related.get("ref"))
        for related in _list(properties.get("relatedCryptographicAssets"))
        if isinstance(related, dict)
        and re.sub(r"[-_]", "", _text(related.get("type"))).lower() == wanted
    ]


class CertificateCutoffs:
    """The cutoffs of the certificates of one BOM."""

    def __init__(self, by_ref: Mapping[str, Dict[str, Any]], dependencies: Any) -> None:
        self._by_ref = by_ref
        self._keys: Dict[int, Optional[_Key]] = {}
        self._certified: Dict[int, Optional[str]] = {}
        self._by_spki = {
            ref.split("@spki-sha256:")[1]: component
            for ref, component in by_ref.items()
            if "@spki-sha256:" in ref
        }
        self._depends_on: Dict[str, Set[str]] = {}
        for dependency in _list(dependencies):
            ref = _text(_dict(dependency).get("ref"))
            if ref:
                self._depends_on.setdefault(ref, set()).update(
                    _text(entry) or _text(_dict(entry).get("ref"))
                    for entry in _list(dependency.get("dependsOn"))
                )

    def _key(self, component: Optional[Dict[str, Any]]) -> Optional[_Key]:
        if component is None:
            return None
        if id(component) not in self._keys:
            self._keys[id(component)] = self._read_key(component)
        return self._keys[id(component)]

    def _read_key(self, component: Dict[str, Any]) -> Optional[_Key]:
        if _asset_type(component) == "algorithm":
            return _key_of_algorithm(component)
        if _asset_type(component) != "related-crypto-material":
            return None
        material = _dict(_crypto(component).get("relatedCryptoMaterialProperties"))
        refs = [_text(material.get("algorithmRef")), *_related_refs(material, "algorithm")]
        algorithms = (self._by_ref.get(ref) for ref in refs)
        algorithm = next((a for a in algorithms if _asset_type(a) == "algorithm"), None)
        named = _key_of_name(_text(component.get("name")))
        key = (_key_of_algorithm(algorithm) if algorithm else None) or named
        if key is None:
            return None
        if key.bits is None and named and named.family == key.family:
            key = key._replace(bits=named.bits)
        return _sized(key, material.get("size"))

    def _certified_cutoff(
        self, certificate: Dict[str, Any], facts: Mapping[str, Any]
    ) -> Optional[str]:
        """The cutoff of the key a certificate certifies."""
        if id(certificate) not in self._certified:
            properties = _dict(_crypto(certificate).get("certificateProperties"))
            stated = _key_of_oid(_text(facts.get("cdx:crypto:publicKeyAlgorithmOid")))
            cutoffs = [stated.cutoff if stated else None]
            refs = [
                *_related_refs(properties, "publickey"),
                _text(properties.get("subjectPublicKeyRef")),
            ]
            for component in filter(None, map(self._by_ref.get, refs)):
                key = self._key(component)
                if key is None and stated:
                    # The certificate may say what the key itself leaves out.
                    material = _dict(_crypto(component).get("relatedCryptoMaterialProperties"))
                    key = _sized(stated, material.get("size"))
                cutoffs.append(key.cutoff if key else None)
            self._certified[id(certificate)] = _earliest(cutoffs)
        return self._certified[id(certificate)]

    def cutoff(self, certificate: Dict[str, Any], facts: Mapping[str, Any]) -> str:
        """The first moment at which a certificate outlives the next change of
        the NIST status of its key or of its issuer's key. ``facts`` has the
        OID properties of the certificate."""
        properties = _dict(_crypto(certificate).get("certificateProperties"))
        signed = _key_of_oid(_text(facts.get("cdx:crypto:signatureAlgorithmOid")))
        cutoffs = [
            self._certified_cutoff(certificate, facts),
            signed.cutoff if signed else None,
        ]
        signers = [
            self._by_ref.get(ref)
            for ref in (
                *_related_refs(properties, "algorithm"),
                _text(properties.get("signatureAlgorithmRef")),
            )
        ]
        spki = facts.get("cdx:crypto:issuerSpkiSha256")
        signers.extend(
            self._by_spki.get(_text(v)) for v in (spki if isinstance(spki, list) else [spki])
        )
        issuer_name = _text(properties.get("issuerName"))
        for ref in self._depends_on.get(_text(certificate.get("bom-ref")), ()):
            component = self._by_ref.get(ref)
            if component is None or _asset_type(component) != "certificate":
                signers.append(component)
                continue
            subject = _text(
                _dict(_crypto(component).get("certificateProperties")).get("subjectName")
            )
            if not subject or not issuer_name or subject == issuer_name:
                cutoffs.append(self._certified_cutoff(component, _properties(component)))
        cutoffs.extend(key.cutoff for key in map(self._key, signers) if key)
        return _earliest(cutoffs) or DEFAULT_CUTOFF


def _properties(component: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        _text(entry.get("name")): entry.get("value")
        for entry in _list(component.get("properties"))
        if isinstance(entry, dict)
    }


def _earliest(cutoffs: Iterable[Optional[str]]) -> Optional[str]:
    return min(filter(None, cutoffs), default=None)


def cutoff_of_oids(*oids: str) -> str:
    """The earliest cutoff that key and signature algorithm OIDs alone give."""
    keys = (_key_of_oid(oid) for oid in oids)
    return _earliest(key.cutoff for key in keys if key) or DEFAULT_CUTOFF


def ends_before(not_after: str, cutoff: str) -> bool:
    """Whether a certificate ends before a cutoff. A date alone means the end
    of that day in UTC. A missing or unreadable end, or a time without a zone,
    says nothing about it, so the answer is False."""
    text = not_after.strip()
    try:
        end = datetime.fromisoformat(re.sub(r"[Zz]$", "+00:00", text))
        limit = datetime.fromisoformat(cutoff.replace("Z", "+00:00"))
        if _DATE_ONLY.fullmatch(text):
            end = end.replace(tzinfo=timezone.utc) + timedelta(days=1, milliseconds=-1)
    except (ValueError, OverflowError):
        return False
    return end.tzinfo is not None and end < limit
