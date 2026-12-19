"""The post-quantum migration actions, and which action an item is in.

The ids and titles are cdxgen's: ``PQC_MIGRATION_ACTIONS`` and
``PQC_RULE_ACTIONS`` in cdxgen's ``lib/inventory/pqcView.js``, the view
``cdxi .pqc`` and the cdx-audit markdown reporter print. cdxgen writes
the action into neither its JSON findings nor its BOM properties, only
into its markdown at render time, so dep-scan keeps this one small
table from rule id and asset facts to action id; when cdxgen writes the
action into its findings, the table goes away. A test walks the
cbom-pqc rule ids of the installed cdxgen against
:data:`RULE_ACTIONS` so a new cdxgen rule fails here until it is mapped.

An asset can sit under more than one action (a classical certificate
under both ``ca`` and ``resign``, every asset under ``inventory``), the
way cdxgen groups them. :func:`actions_for_asset` names them in the
advisory's order; the ``pqc_action`` selector matches the first of them
that is not ``inventory``, the primary action a finding carries.
"""

from typing import Any, Dict, Iterable, List, Mapping, Optional, Set

from analysis_lib.findings.crypto_oids import (
    is_classical_key_oid,
    is_classical_signature_oid,
    is_post_quantum_oid,
)

#: The six actions of the advisory in its order, then the group of
#: certificates the algorithm tables cannot assess: (id, title, detail), as
#: cdxgen's ``PQC_MIGRATION_ACTIONS`` spells them.
ACTIONS = (
    ("inventory", "1. Inventory", "what cryptography is used, where, and what was not assessed"),
    (
        "tls",
        "2. TLS 1.3 with hybrid key establishment",
        "TLS stacks and configurations whose key exchange is classical",
    ),
    (
        "ca",
        "3. Post-quantum CAs",
        "certificates signed or keyed with quantum-vulnerable algorithms",
    ),
    (
        "resign",
        "4. Re-issue certificates and re-sign software",
        "long-lived signing keys and certificates to renew before 2030",
    ),
    (
        "update",
        "5. Update software, remove classical defaults",
        "libraries below their first post-quantum version",
    ),
    (
        "triage",
        "6. Triage what cannot be upgraded",
        "remaining quantum-vulnerable key establishment outside TLS",
    ),
    (
        "unassessed",
        "7. Certificates the algorithm tables cannot assess",
        "certificates whose signature algorithm no table classifies, or that state no signature at all",
    ),
)

ACTION_IDS = tuple(action[0] for action in ACTIONS)

#: cdxgen's ``PQC_RULE_ACTIONS``: the cbom-pqc rule id to its action.
RULE_ACTIONS = {
    "PQC-001": "tls",
    "PQC-002": "tls",
    "PQC-003": "tls",
    "PQC-004": "tls",
    "PQC-005": "tls",
    "PQC-006": "ca",
    "PQC-007": "resign",
    "PQC-008": "resign",
    "PQC-009": "update",
    "PQC-010": "triage",
    "PQC-011": "update",
    "PQC-012": "update",
}

#: The cbom-security and cbom-compliance migration rules and their
#: actions, the same assignment cdxgen's grouping gives their subjects:
#: a TLS configuration with no post-quantum group under ``tls``, a
#: classical CA valid past the transition under ``ca``, a post-quantum
#: key under a classical signature under ``resign``.
_OTHER_RULE_ACTIONS = {
    "CBS-007": "tls",
    "CBS-008": "tls",
    "CBC-005": "ca",
    "CBC-006": "resign",
}

#: The IR 8547 classes whose assets cdxgen groups under ``resign`` when
#: they are signatures, keys or material.
_SIGNATURE_CLASSES = ("quantum-vulnerable-signature",)

#: The classes of a classically asymmetric algorithm, as cdxgen's
#: ``CLASSICAL_ASYMMETRIC_CLASSES`` lists them.
_CLASSICAL_ASYMMETRIC_CLASSES = (
    "quantum-vulnerable-public-key",
    "quantum-vulnerable-signature",
    "quantum-vulnerable-key-establishment",
    "below-minimum-strength",
)

#: The key material types cdxgen's ``KEY_PAIR_TYPES`` places under
#: ``resign``: the two halves of a key pair.
KEY_PAIR_TYPES = ("public-key", "private-key")


def provider_fact_applies(name: str, asset_type: str, protocol_type: str) -> bool:
    """Whether a providing component's readiness property describes an
    asset it provides. A library's first post-quantum version describes
    its algorithms and keys, a TLS stack's defaults describe a TLS
    protocol asset and an SSH implementation's defaults an SSH one. A
    property of any other family, and a default offered to an asset of
    another protocol (an ``sshd_config`` is not a Go module's TLS
    configuration), is not carried over."""
    asset = (asset_type or "").lower()
    protocol = (protocol_type or "").lower()
    if name.startswith("cdx:crypto:pqc:library"):
        return asset not in ("protocol", "certificate")
    if name.startswith("cdx:crypto:tls:"):
        return asset == "protocol" and protocol == "tls"
    if name.startswith("cdx:crypto:ssh:"):
        return asset == "protocol" and protocol == "ssh"
    return False


def action_for_rule(rule: str) -> Optional[str]:
    """The action a migration rule's findings sit under, or None when the
    rule is no migration rule with a known action."""
    name = str(rule or "").strip().upper()
    if name in RULE_ACTIONS:
        return RULE_ACTIONS[name]
    return _OTHER_RULE_ACTIONS.get(name)


def _text(facts: Mapping[str, Any], key: str) -> str:
    value = facts.get(key)
    return str(value).strip() if value is not None else ""


def _normal_oid(value: str) -> str:
    """A dotted OID without padding zeros, the spelling the tables list."""
    if not value or not all(arc.isdigit() for arc in value.split(".")):
        return value
    return ".".join(arc.lstrip("0") or "0" for arc in value.split("."))


def _certificate_actions(facts: Mapping[str, Any]) -> List[str]:
    """The actions a certificate sits under, from its signature OID, as
    cdxgen's ``pqcMigrationGroups`` places it: ``ca`` and, when it is valid
    past 2030 or states no end, ``resign`` for a classical signature; ``ca``
    alone for a post-quantum signature over a classical public key, which is
    a certificate to re-key; and ``unassessed`` for a signature OID no table
    classifies or no signature at all."""
    signature = _normal_oid(_text(facts, "cdx:crypto:signatureAlgorithmOid"))
    if signature and is_classical_signature_oid(signature):
        validity = _text(facts, "notValidAfter")
        if not validity or validity >= "2031-01-01":
            return ["ca", "resign"]
        return ["ca"]
    if signature and is_post_quantum_oid(signature):
        key = _normal_oid(_text(facts, "cdx:crypto:publicKeyAlgorithmOid"))
        return ["ca"] if key and is_classical_key_oid(key) else []
    return ["unassessed"]


def actions_for_asset(facts: Mapping[str, Any]) -> List[str]:
    """The actions one crypto asset sits under, in advisory order, from
    the facts cdxgen wrote about it (its CBOM properties and asset kind).

    ``facts`` reads the property names cdxgen writes: ``kind`` (the asset
    kind from its identity: algorithm, certificate, protocol or a key
    material kind), ``assetType``, ``cdx:crypto:pqc:class``,
    ``cdx:crypto:pqc:hybridConstituent``, ``cdx:crypto:tls:effectiveKeyExchange``,
    ``cdx:crypto:tls:configuredHybridPq``, ``cdx:crypto:tls:defaultKeyExchange``,
    ``cdx:crypto:ssh:effectiveKeyExchange`` and, for a certificate,
    ``cdx:crypto:signatureAlgorithmOid`` and ``cdx:crypto:publicKeyAlgorithmOid``. Every crypto asset sits
    under ``inventory``; the rest follow cdxgen's grouping: a classical
    TLS endpoint under ``tls``, a certificate with a classical signature under
    ``ca`` and, when its validity reaches past 2030 or is unstated, under
    ``resign`` too (see :func:`_certificate_actions` for the post-quantum
    and unassessed cases), a quantum-vulnerable signature under ``resign``, and remaining
    quantum-vulnerable key establishment outside TLS under ``triage``.
    A hybrid constituent is not triage: its classical half is in use
    only inside a hybrid combiner.
    """
    facts = facts or {}
    actions = ["inventory"]
    kind = _text(facts, "kind").lower() or _text(facts, "assetType").lower()
    klass = _text(facts, "cdx:crypto:pqc:class")
    protocol = _text(facts, "protocol").lower()
    if kind == "certificate":
        actions.extend(_certificate_actions(facts))
    if klass in _SIGNATURE_CLASSES:
        actions.append("resign")
    material_type = _text(facts, "materialType").lower()
    # A key carries no class of its own: its algorithm's class decides.
    key_class = klass or _text(facts, "keyAlgorithmClass")
    if (material_type in KEY_PAIR_TYPES or (not material_type and kind in KEY_PAIR_TYPES)) and (
        key_class in _CLASSICAL_ASYMMETRIC_CLASSES
    ):
        # A classical key pair is re-issued with what it protects, the way
        # cdxgen groups key material under resign. A secret key, a password
        # or a token is not a key pair and is never re-signed.
        if "resign" not in actions:
            actions.append("resign")
    tls_effective = _text(facts, "cdx:crypto:tls:effectiveKeyExchange")
    tls_configured = _text(facts, "cdx:crypto:tls:configuredHybridPq")
    tls_default = _text(facts, "cdx:crypto:tls:defaultKeyExchange")
    if protocol == "tls" and (tls_effective == "classical" or tls_configured == "false"):
        actions.append("tls")
    elif tls_default == "classical" and kind in ("", "library"):
        # A component that is no crypto asset states a classical TLS
        # default (a runtime or library). A protocol asset never takes a
        # stack's default as its own: only a TLS protocol asset's own
        # configuration or effective exchange places it.
        actions.append("tls")
    if (
        klass == "quantum-vulnerable-key-establishment"
        and not _text(facts, "cdx:crypto:pqc:hybridConstituent")
        and not _text(facts, "tlsReachable")
        and "tls" not in actions
        and protocol != "tls"
    ):
        actions.append("triage")
    ordered = [action for action in ACTION_IDS if action in actions]
    return ordered or ["inventory"]


def primary_action(facts: Mapping[str, Any]) -> str:
    """The first action of :func:`actions_for_asset` that is not
    ``inventory``, or ``inventory`` when the asset sits under none other."""
    for action in actions_for_asset(facts):
        if action != "inventory":
            return action
    return "inventory"


def action_titles() -> Dict[str, str]:
    """The action id to its title, as cdxgen spells them."""
    return {action_id: title for action_id, title, _detail in ACTIONS}


def _crypto_refs(value: Any, key: Optional[str], into: List[str]) -> List[str]:
    """The bom-refs a component's cryptoProperties names, the way cdxgen's
    migration view reads them: every ``*Ref`` field, a related asset's
    ``ref``, and the entries of ``algorithms`` and ``cryptoRefArray``."""
    if isinstance(value, str):
        if key and (key.endswith("Ref") or key == "ref"):
            into.append(value)
        return into
    if isinstance(value, list):
        for entry in value:
            if isinstance(entry, str):
                if key in ("algorithms", "cryptoRefArray"):
                    into.append(entry)
            else:
                _crypto_refs(entry, key, into)
        return into
    if isinstance(value, dict):
        for child_key, child in value.items():
            _crypto_refs(child, child_key, into)
    return into


def tls_reachable_refs(components: Iterable[Any], dependencies: Iterable[Any]) -> Set[str]:
    """The bom-refs a TLS protocol asset reaches in one document: the
    protocol's cipher-suite algorithms and related assets, its
    ``dependsOn`` entries, and what those reach in turn. A ``provides``
    entry is not followed: a library that implements an algorithm does
    not show that the algorithm is in use. This is cdxgen's
    ``tlsReachableRefs`` in ``lib/inventory/pqcView.js``; the key
    establishment of a reached asset is not "outside a TLS stack"."""
    by_ref: Dict[str, Dict[str, Any]] = {}
    for component in components or []:
        if isinstance(component, dict) and isinstance(component.get("bom-ref"), str):
            by_ref[component["bom-ref"]] = component
    edges: Dict[str, List[str]] = {}
    for dependency in dependencies or []:
        if not isinstance(dependency, dict) or not isinstance(dependency.get("ref"), str):
            continue
        for entry in dependency.get("dependsOn") or []:
            target = entry.get("ref") if isinstance(entry, dict) else entry
            if isinstance(target, str) and target:
                edges.setdefault(dependency["ref"], []).append(target)
    pending = []
    for ref, component in by_ref.items():
        crypto = component.get("cryptoProperties")
        protocol = crypto.get("protocolProperties") if isinstance(crypto, dict) else None
        if isinstance(protocol, dict) and str(protocol.get("type") or "").lower() == "tls":
            pending.append(ref)
    reached: Set[str] = set()
    while pending:
        ref = pending.pop()
        if ref in reached:
            continue
        reached.add(ref)
        pending.extend(edges.get(ref, []))
        component = by_ref.get(ref)
        if component is not None:
            pending.extend(_crypto_refs(component.get("cryptoProperties"), None, []))
    return reached
