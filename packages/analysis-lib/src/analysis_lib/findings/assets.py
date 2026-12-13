"""Assets: the subjects of a finding that are not packages.

Decision 0008 point 3: a finding and an evidence record may name assets
beside purls, and an asset is ``{ref, type, identity}`` where ``type`` is
one of the types this module publishes and ``identity`` is stable across
runs and identifies no person or machine. The identity is the one string a
reader sees, the fingerprint hashes, and the selectors match: a canonical
``key=value`` join in the type's field order, built here and nowhere else,
so two producers that name one asset write one identity.

The rules the identity follows:

- an algorithm is its OID and, when the producer states one, its parameter
  set, never its name, because the OID is the stable identifier and the
  name is spelling;
- a device is its vendor, model and class;
- a workload is its kind, namespace, name and container;
- a host is a salted hash of its machine identifier, 32 to 64 lower-case
  hex digits, never the hostname itself;
- never a serial number, a hostname or a user name: the builder refuses
  those fields outright, refuses a value that a serial-number marker
  starts, and refuses a host id that is not a hash, so a producer cannot
  spell an identity that ties the finding to one person or one machine;
- no value carries ``;``, ``=`` or ``,``: the first two would let two
  different field sets spell one identity, and the comma separates the
  values of a selector list such as ``--fail-on asset=...``.

Two assets are the same asset only when their type and their identity
agree: a workload and a service may spell the same identity, so every
reader keys an asset by the pair, and :func:`asset_handle` spells the pair
as ``<type>/<identity>`` for the surfaces that take one string.
"""

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Tuple
from urllib.parse import unquote

#: The asset types the finding schema publishes, in the schema's order.
ASSET_TYPES = (
    "crypto-asset",
    "device",
    "firmware",
    "operating-system",
    "kernel",
    "workload",
    "service",
    "model",
    "dataset",
    "mcp-server",
    "agent-config",
    "host",
)

#: The identity fields of each type, in canonical order: the builder takes
#: them in this order, and the canonical identity spells them in this order.
#: The ``None`` marker ends the required fields; fields after it are
#: optional and enter the identity only when the producer states them.
_IDENTITY_FIELDS = {
    # A crypto asset is identified by whichever stable identity its producer
    # states: an algorithm by its oid, with the parameter set beside it when
    # the producer splits on one; a certificate or a public key by the
    # whole-DER or SPKI SHA-256 in ``fingerprint``; the shapes that carry
    # neither (a protocol, a literal key material, an engine asset no BOM
    # component joins) by their ``kind`` and, where the producer names one,
    # the folded algorithm ``name``, which the finding's file keeps apart.
    # No field is required and the identity must carry at least one, so
    # every identity written before fingerprint, kind and name existed is
    # unchanged.
    "crypto-asset": (None, "oid", "params", "fingerprint", "kind", "name"),
    "device": ("vendor", "model", "class"),
    "firmware": ("vendor", "model", "version"),
    "operating-system": ("family", "name", "version"),
    "kernel": ("release", "arch"),
    "workload": ("kind", "namespace", "name", None, "container"),
    # A CycloneDX service states its group and its provider, but not every
    # producer states a namespace, so the namespace enters the identity
    # only when the producer states one; the kind and the name always do.
    "service": ("kind", None, "namespace", "name"),
    # A model, a dataset, an MCP server and an agent configuration are
    # identified by the name the producer states for them, the purl a
    # model or dataset carries without its version where it has one, or
    # the relative path of the configuration file. The revision, the
    # provider and the transport are facts about the asset, kept in the
    # record attributes, not in its identity, so pinning a model does
    # not make it a different asset.
    "model": ("name",),
    "dataset": ("name",),
    "mcp-server": ("name",),
    "agent-config": ("name",),
    "host": ("id",),
}

#: The fields an identity may never carry, whatever the type: a finding
#: about an asset must keep working when the asset moves to another
#: machine or another user runs the scan.
_REFUSED_FIELDS = frozenset(
    {
        "serial",
        "serialnumber",
        "serial_number",
        "hostname",
        "host_name",
        "user",
        "username",
        "user_name",
        "owner",
        "mac",
        "macaddress",
        "mac_address",
        "ip",
        "ipaddress",
        "ip_address",
        "email",
    }
)

#: The characters no identity value may carry: the field separator, the
#: key separator, the selector list separator and control characters.
_REFUSED_VALUE_CHARACTERS = re.compile(r"[;=,\x00-\x1f\x7f]")

#: A value that starts like a serial number (``SN-ACME-000123``,
#: ``S/N: 0042``, ``serial 7``): a producer that put the serial where the
#: model goes would otherwise pass the field-name check.
_SERIAL_MARKER = re.compile(
    r"^\s*(?:s/?n|serial(?:\s*(?:no|number))?)(?:\s+|\s*[:#./_-]\s*)[0-9a-z-]*\d", re.I
)

#: A host identity is a salted hash, never the hostname it was made from.
_HOST_ID = re.compile(r"^[0-9a-f]{32,64}$")

#: An OID: digits with dots, as `cryptoProperties.oid` and the tail of a
#: cdxgen crypto bom-ref spell it.
_OID = re.compile(r"^\d+(\.\d+)+$")

#: The longest leading OID of a bom-ref tail, for the tails that carry the
#: parameter set after it: cdxgen spells an algorithm with parameters as
#: ``crypto/algorithm/EC-P256@1.2.840.10045.2.1-P256``, the OID followed by
#: the parameter set separated by a hyphen.
_LEADING_OID = re.compile(r"^(\d+(?:\.\d+)+)(?:-(.+))?$")

#: A cdxgen crypto bom-ref: ``crypto/<assetType>/<name>@<oid>``, as the
#: cbom-security pack's findings carry. The oid is the stable identity.
_CRYPTO_REF = re.compile(r"^crypto/([a-z0-9-]+)/[^@]+@([^@\s]+)$")


@dataclass(frozen=True)
class Asset:
    """One asset a finding or an evidence record is about: the producer's
    own reference for it (a bom-ref, when there was one), its type and its
    canonical identity."""

    ref: Optional[str]
    type: str
    identity: str

    def to_dict(self):
        document = {"type": self.type, "identity": self.identity}
        if self.ref:
            document["ref"] = self.ref
        return document


def identity_fields(type: str) -> tuple:
    """The required identity fields of ``type``, in canonical order."""
    try:
        fields = _IDENTITY_FIELDS[type]
    except KeyError:
        raise ValueError(f"unknown asset type {type!r}") from None
    if None in fields:
        return fields[: fields.index(None)]
    return fields


def make_asset(type: str, *, ref: Optional[str] = None, **fields) -> Asset:
    """Build one asset from its identity fields.

    The fields must be exactly the type's required set plus any of its
    optional ones; every value must be a non-empty string. A field the type
    does not take, a value that is empty, or a field the privacy rule
    refuses (a serial number, a hostname, a user name and the rest of
    ``_REFUSED_FIELDS``) raises ``ValueError``, so a producer cannot write
    an identity that changes between runs or names a person or a machine.
    """
    spec = _IDENTITY_FIELDS.get(type)
    if spec is None:
        raise ValueError(f"unknown asset type {type!r}")
    allowed = tuple(name for name in spec if name is not None)
    refused = sorted(set(fields) & _REFUSED_FIELDS)
    if refused:
        raise ValueError(
            f"an asset identity may not carry {', '.join(refused)}: it would name "
            "a person or a machine, which no identity may do"
        )
    unknown = sorted(set(fields) - set(allowed))
    if unknown:
        raise ValueError(
            f"unknown identity fields for {type}: {', '.join(unknown)}; "
            f"known fields: {', '.join(allowed)}"
        )
    required = identity_fields(type)
    missing = [name for name in required if not fields.get(name)]
    if missing:
        raise ValueError(f"an identity of type {type} needs {', '.join(missing)}")
    pairs = []
    for name in spec:
        if name is None:
            continue
        value = fields.get(name)
        if value is None:
            continue
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"the identity field {name} must be a non-empty string")
        value = value.strip()
        if _REFUSED_VALUE_CHARACTERS.search(value):
            raise ValueError(
                f"the identity field {name} may not carry ';', '=', ',' or a control "
                "character: they separate the fields of an identity and the values "
                "of a selector list"
            )
        if _SERIAL_MARKER.match(value):
            raise ValueError(
                f"the identity field {name} reads as a serial number, which no identity may carry"
            )
        if type == "host" and name == "id" and not _HOST_ID.match(value):
            raise ValueError(
                "a host identity is a salted hash of 32 to 64 lower-case hex digits, "
                "never a hostname or another readable machine name"
            )
        pairs.append(f"{name}={value}")
    if not pairs:
        raise ValueError(
            f"an identity of type {type} needs at least one of its fields: "
            f"{', '.join(name for name in allowed)}"
        )
    return Asset(ref=ref or None, type=type, identity=";".join(pairs))


def parse_identity(type: str, identity: str) -> Asset:
    """The asset a stored ``{type, identity}`` pair names, checked by the
    same rules :func:`make_asset` applies.

    A finding or a test vector carries the identity as text; this reads the
    ``key=value`` fields back and builds them again, so an identity that
    another producer wrote by hand is held to the privacy and shape rules,
    and an identity whose fields are out of the canonical order raises
    instead of hashing a second id for the same asset.
    """
    if not isinstance(identity, str) or not identity:
        raise ValueError("an asset needs its identity")
    fields = {}
    for part in identity.split(";"):
        name, separator, value = part.partition("=")
        if not separator or not name or name in fields:
            raise ValueError(f"the identity {identity!r} is not a key=value list")
        fields[name] = value
    built = make_asset(type, **fields)
    if built.identity != identity:
        raise ValueError(
            f"the identity {identity!r} is not in canonical form; expected {built.identity!r}"
        )
    return built


def asset_key(asset: Any) -> Tuple[str, str]:
    """The ``(type, identity)`` pair that names one asset, from an
    :class:`Asset` or from the ``{type, identity}`` document a finding
    carries."""
    if isinstance(asset, Mapping):
        return str(asset.get("type") or ""), str(asset.get("identity") or "")
    return str(getattr(asset, "type", "") or ""), str(getattr(asset, "identity", "") or "")


def asset_handle(type: str, identity: str) -> str:
    """One string for one asset, ``<type>/<identity>``: what ``depscan why``
    prints as the asset's handle and what a selector or a lookup takes
    when a bare identity would match assets of two types."""
    return f"{type}/{identity}"


def asset_matches(asset: Any, wanted: str) -> bool:
    """Whether ``asset`` is the asset ``wanted`` names.

    ``wanted`` is the asset's handle (``workload/kind=Pod;...``), its
    fingerprint symbol (``asset/workload/kind=Pod;...``), its ref, or its
    bare identity. The handle and the symbol name the type, so a workload
    and a service that spell the same identity stay apart; a bare identity
    matches every type that spells it, and a caller that needs one type
    pairs it with ``asset_type``.
    """
    if not isinstance(wanted, str) or not wanted:
        return False
    type_, identity = asset_key(asset)
    if not type_ or not identity:
        return False
    if wanted in (asset_handle(type_, identity), f"asset/{type_}/{identity}", identity):
        return True
    ref = asset.get("ref") if isinstance(asset, Mapping) else getattr(asset, "ref", None)
    return bool(ref) and wanted == ref


def _strip_fragment(ref: str) -> str:
    """A bom-ref without its ``#...`` suffix. cdxgen's scalasem adds the C
    function a native binding resolves to after a ``#``
    (``crypto/algorithm/ML-KEM-768@2.16.840.1.101.3.4.4.2#OQS_KEM_encaps``),
    which keeps the component apart per binding but is no part of the
    algorithm's identity."""
    return ref.split("#", 1)[0]


def asset_from_bom_ref(ref: str) -> Optional[Asset]:
    """The asset a cdxgen crypto bom-ref names, or None.

    A bom-ref of the form ``crypto/algorithm/<name>@<oid>`` names a crypto
    asset whose identity is the OID; a tail that carries the parameter set
    after the OID, the way cdxgen spells an algorithm with one
    (``crypto/algorithm/EC-P256@1.2.840.10045.2.1-P256``), carries it as
    the identity's ``params``. A certificate ref
    (``crypto/certificate/<name>@sha256:<digest>``) is keyed by the
    whole-DER SHA-256 in its tail, and a public key by the SPKI SHA-256;
    both become the identity's ``fingerprint`` beside the asset's ``kind``.
    A key-material ref without a hash tail
    (``crypto/related-crypto-material/private-key/<path>``) carries its
    ``kind`` alone, which the finding's file keeps apart. A protocol ref
    carries its kind and its folded name (``tls``): its tail names no stable
    identity, but the name tells TLS from SSH. A ref whose tail and name
    build no identity (a certificate without a hash, an unknown material
    subtype) answers None, and the caller keeps today's treatment of the
    ref.

    A key-material ref without a hash tail also carries the digest of its
    path, spelled ``name=path-<12 hex digits>``, so two keys in one scan
    are two assets. The path is hashed with any home directory folded to
    ``~``, never spelled: the identity names the key's place without a
    user name in it.
    """
    if not isinstance(ref, str):
        return None
    stripped = _strip_fragment(ref.strip())
    match = _CRYPTO_REF.match(stripped)
    tail = ""
    name_head = ""
    if match is not None:
        asset_kind, tail = match.group(1), match.group(2).strip()
        # The ref's name part spells ``<subtype>/<name-or-path>`` for the
        # material and certificate shapes; the subtype is its first segment.
        name_part = stripped.split("@", 1)[0]
        segments = name_part.split("/")
        name_head = segments[2] if len(segments) > 3 else ""
        protocol_name = segments[2] if len(segments) == 3 else ""
        path_text = "/".join(segments[3:])
    else:
        no_tail = _CRYPTO_MATERIAL_REF.match(stripped)
        if no_tail is None:
            return None
        asset_kind, name_head = no_tail.group(1), no_tail.group(2)
        protocol_name = ""
        path_text = stripped.split("/", 3)[3] if stripped.count("/") >= 3 else ""
    if asset_kind == "algorithm":
        if _OID.match(tail):
            return make_asset("crypto-asset", ref=ref.strip(), oid=tail)
        leading = _LEADING_OID.match(tail)
        if leading is None:
            return None
        oid, params = leading.group(1), leading.group(2)
        try:
            if params:
                # cdxgen percent-encodes the parameter set in the ref.
                return make_asset("crypto-asset", ref=ref.strip(), oid=oid, params=unquote(params))
            return make_asset("crypto-asset", ref=ref.strip(), oid=oid)
        except ValueError:
            return None
    kind_by_ref = {
        "certificate": "certificate",
        "related-crypto-material": _MATERIAL_KINDS.get(name_head.lower()),
        # cdxgen's refs for a key component of a certificate or a key file
        # name the key type in the first segment.
        "public-key": "public-key",
        "private-key": "private-key",
        "secret-key": "secret",
        "protocol": "protocol",
    }
    kind = kind_by_ref.get(asset_kind)
    if kind is None:
        return None
    fields = {"kind": kind}
    if asset_kind == "protocol" and protocol_name:
        folded = re.sub(r"[^a-z0-9]", "", unquote(protocol_name).casefold())
        if folded:
            fields["name"] = folded
    # A certificate's and a public key's tail is the SHA-256 cdxgen keyed the
    # component on, and the hash is what makes the identity one key and not
    # every key of that kind; a certificate without one builds no asset. A
    # protocol's tail is its name, which is no identity.
    if asset_kind != "protocol":
        digest = _HEX_DIGEST.match(tail)
        if digest is None and asset_kind == "certificate":
            return None
        if digest is not None:
            fields["fingerprint"] = digest.group(0).lower()
        elif asset_kind == "related-crypto-material" and path_text:
            fields["name"] = _path_name(path_text)
    try:
        return make_asset("crypto-asset", ref=ref.strip(), **fields)
    except ValueError:
        return None


#: A home directory in a decoded path, folded before the path is hashed.
_HOME_DIRECTORY = re.compile(r"^(?:/home/|/Users/|[A-Za-z]:/Users/)[^/]+")


def _path_name(encoded: str) -> str:
    """The identity name of a key material known only by its path: a digest
    of the decoded path with its home directory folded to ``~``."""
    decoded = unquote(encoded).replace("\\", "/")
    decoded = _HOME_DIRECTORY.sub("~", decoded).lstrip("/")
    return "path-" + hashlib.sha256(decoded.encode("utf-8")).hexdigest()[:12]


#: The material subtype a ``crypto/related-crypto-material`` ref's name part
#: names, as the ``kind`` identity field spells it. cdxgen spells the segment
#: the way CycloneDX's ``relatedCryptoMaterialProperties.type`` enum does, in
#: kebab case (``private-key``, ``public-key``); an unrecognized segment maps
#: to None and the ref builds no asset.
_MATERIAL_KINDS = {
    "private-key": "private-key",
    "public-key": "public-key",
    "secret": "secret",
    "keystore": "keystore",
    "salt": "salt",
    "iv": "iv",
    "password": "password",
    "jwt": "jwt",
    "token": "token",
    "credential": "credential",
    "key": "key",
    "shared-secret": "secret",
    "secret-key": "secret",
    "nonce": "iv",
    "initialization-vector": "iv",
}

#: A hex digest a certificate or key tail carries, bare or prefixed the way
#: cdxgen spells the two key styles (``sha256:``, ``spki-sha256:``).
_HEX_DIGEST = re.compile(r"(?:(?:[a-z0-9]+-)?sha256:)?[0-9a-f]{32,64}$", re.IGNORECASE)

#: A key-material ref without a ``@<tail>``: the subtype, then the path or
#: name cdxgen percent-encoded into the ref.
_CRYPTO_MATERIAL_REF = re.compile(r"^crypto/([a-z0-9-]+)/([a-z0-9-]+)/[^@]+$")


def _property(component: Mapping, *names: str) -> str:
    """The first non-empty value of the named CycloneDX properties."""
    properties = component.get("properties")
    for name in names:
        for prop in properties if isinstance(properties, list) else []:
            if isinstance(prop, Mapping) and prop.get("name") == name:
                value = prop.get("value")
                if isinstance(value, str) and value.strip():
                    return value.strip()
    return ""


def _organisation(component: Mapping, key: str) -> str:
    value = component.get(key)
    if isinstance(value, Mapping):
        value = value.get("name")
    return value.strip() if isinstance(value, str) else ""


def asset_from_component(component: Any, ref: Optional[str] = None) -> Optional[Asset]:
    """The asset a CycloneDX component names, or None.

    Two component shapes carry the fields an identity needs. A
    ``cryptographic-asset`` component of asset type ``algorithm`` names its
    OID in ``cryptoProperties.oid`` and its parameter set in
    ``algorithmProperties.parameterSetIdentifier``. A ``device`` component
    of a hardware BOM names its vendor (``manufacturer``, else
    ``publisher`` or ``supplier``), its model (the ``cdx:hbom:model`` or
    ``cdx:hbom:modelNumber`` property, else its name) and its class (the
    ``cdx:hbom:hardwareClass`` property). The serial number, the MAC
    address, the hostname and the rest of the component's properties are
    never read. A component that lacks a field, or whose field breaks an
    identity rule, builds no asset.
    """
    if not isinstance(component, Mapping):
        return None
    kind = component.get("type")
    try:
        if kind == "cryptographic-asset":
            crypto = component.get("cryptoProperties")
            crypto = crypto if isinstance(crypto, Mapping) else {}
            oid = str(crypto.get("oid") or "").strip()
            if crypto.get("assetType") != "algorithm" or not _OID.match(oid):
                return None
            algorithm = crypto.get("algorithmProperties")
            algorithm = algorithm if isinstance(algorithm, Mapping) else {}
            params = str(algorithm.get("parameterSetIdentifier") or "").strip()
            if params:
                return make_asset("crypto-asset", ref=ref, oid=oid, params=params)
            return make_asset("crypto-asset", ref=ref, oid=oid)
        if kind == "device":
            vendor = (
                _organisation(component, "manufacturer")
                or _organisation(component, "publisher")
                or _organisation(component, "supplier")
            )
            model = (
                _property(component, "cdx:hbom:model", "cdx:hbom:modelNumber")
                or str(component.get("name") or "").strip()
            )
            hardware_class = _property(component, "cdx:hbom:hardwareClass")
            if not (vendor and model and hardware_class):
                return None
            return make_asset(
                "device", ref=ref, vendor=vendor, model=model, **{"class": hardware_class}
            )
    except ValueError:
        return None
    return None


def fingerprint_symbol(asset: Asset) -> str:
    """The symbol a finding's fingerprint carries for ``asset``.

    The identity, never the bom-ref: two runs whose bom-refs differ name
    one finding, and the type prefix keeps an algorithm's OID from colliding
    with a kernel release that spells the same digits.
    """
    return f"asset/{asset.type}/{asset.identity}"
