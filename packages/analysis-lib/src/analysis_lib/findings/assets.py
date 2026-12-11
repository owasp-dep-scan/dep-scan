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
- never a serial number, a hostname or a user name: the builder refuses
  those fields outright, so a producer cannot spell an identity that ties
  the finding to one person or one machine.
"""

import re
from dataclasses import dataclass
from typing import Optional

#: The asset types the finding schema publishes, in the schema's order.
ASSET_TYPES = (
    "crypto-asset",
    "device",
    "firmware",
    "operating-system",
    "kernel",
    "workload",
    "service",
    "host",
)

#: The identity fields of each type, in canonical order: the builder takes
#: them in this order, and the canonical identity spells them in this order.
#: The ``None`` marker ends the required fields; fields after it are
#: optional and enter the identity only when the producer states them.
_IDENTITY_FIELDS = {
    "crypto-asset": ("oid", None, "params"),
    "device": ("vendor", "model", "class"),
    "firmware": ("vendor", "model", "version"),
    "operating-system": ("family", "name", "version"),
    "kernel": ("release", "arch"),
    "workload": ("kind", "namespace", "name", None, "container"),
    "service": ("kind", "namespace", "name"),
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
        pairs.append(f"{name}={value.strip()}")
    return Asset(ref=ref or None, type=type, identity=";".join(pairs))


def asset_from_bom_ref(ref: str) -> Optional[Asset]:
    """The asset a cdxgen crypto bom-ref names, or None.

    A bom-ref of the form ``crypto/algorithm/<name>@<oid>`` names a crypto
    asset whose identity is the OID; a tail that carries the parameter set
    after the OID, the way cdxgen spells an algorithm with one
    (``crypto/algorithm/EC-P256@1.2.840.10045.2.1-P256``), carries it as
    the identity's ``params``. A tail with no OID in it (a hash, a serial)
    is no OID identity, so the answer is None and the caller keeps today's
    treatment of the ref.
    """
    if not isinstance(ref, str):
        return None
    match = _CRYPTO_REF.match(ref.strip())
    if match is None or match.group(1) != "algorithm":
        return None
    tail = match.group(2).strip()
    if _OID.match(tail):
        return make_asset("crypto-asset", ref=ref.strip(), oid=tail)
    leading = _LEADING_OID.match(tail)
    if leading is None:
        return None
    oid, params = leading.group(1), leading.group(2)
    if params:
        return make_asset("crypto-asset", ref=ref.strip(), oid=oid, params=params)
    return make_asset("crypto-asset", ref=ref.strip(), oid=oid)


def fingerprint_symbol(asset: Asset) -> str:
    """The symbol a finding's fingerprint carries for ``asset``.

    The identity, never the bom-ref: two runs whose bom-refs differ name
    one finding, and the type prefix keeps an algorithm's OID from colliding
    with a kernel release that spells the same digits.
    """
    return f"asset/{asset.type}/{asset.identity}"
