"""The algorithm OID sets cdxgen's post-quantum migration view classifies
a certificate by.

These are copies of the tables in cdxgen's ``lib/inventory/cryptoIdentity.js``
(``CLASSICAL_SIGNATURE_OIDS``, ``NO_SIGNATURE_OIDS``, ``CLASSICAL_KEY_OIDS``)
and of the OIDs of ``data/crypto-pq-algorithms.json``, the table behind
cdxgen's ``isPostQuantumAlgorithmOid``. cdxgen does not write the placement
of a certificate into its BOM, so dep-scan classifies with the same sets.
A test compares them with the installed cdxgen's predicates over every OID
the two sides list, so a table that moves in cdxgen fails here.
"""

#: Classical signature algorithm OIDs: RSA (PKCS #1 v1.5 over MD2, MD5,
#: SHA-1, SHA-2 and SHA-3), RSASSA-PSS, ECDSA (over SHA-1, SHA-2, SHA-3 and
#: SHAKE), DSA, SM2, EdDSA, GOST R 34.10, and the rsaEncryption,
#: id-ecPublicKey and id-dsa key OIDs a CBOM may name as the signature.
CLASSICAL_SIGNATURE_OIDS = frozenset(
    {
        "1.2.840.113549.1.1.4",
        "1.2.840.113549.1.1.5",
        "1.2.840.113549.1.1.11",
        "1.2.840.113549.1.1.12",
        "1.2.840.113549.1.1.13",
        "1.2.840.113549.1.1.14",
        "1.2.840.10045.4.1",
        "1.2.840.10045.4.3.1",
        "1.2.840.10045.4.3.2",
        "1.2.840.10045.4.3.3",
        "1.2.840.10045.4.3.4",
        "1.2.840.10040.4.3",
        "2.16.840.1.101.3.4.3.2",
        "1.2.156.10197.1.501",
        "1.2.156.10197.1.504",
        "1.2.840.113549.1.1.1",
        "1.2.840.113549.1.1.2",
        "1.2.840.113549.1.1.15",
        "1.2.840.113549.1.1.16",
        "1.2.840.113549.1.1.10",
        "2.16.840.1.101.3.4.3.13",
        "2.16.840.1.101.3.4.3.14",
        "2.16.840.1.101.3.4.3.15",
        "2.16.840.1.101.3.4.3.16",
        "1.2.840.10040.4.1",
        "2.16.840.1.101.3.4.3.1",
        "2.16.840.1.101.3.4.3.5",
        "2.16.840.1.101.3.4.3.6",
        "2.16.840.1.101.3.4.3.7",
        "2.16.840.1.101.3.4.3.8",
        "1.2.840.10045.2.1",
        "2.16.840.1.101.3.4.3.9",
        "2.16.840.1.101.3.4.3.10",
        "2.16.840.1.101.3.4.3.11",
        "2.16.840.1.101.3.4.3.12",
        "1.3.6.1.5.5.7.6.30",
        "1.3.6.1.5.5.7.6.31",
        "1.3.6.1.5.5.7.6.32",
        "1.3.6.1.5.5.7.6.33",
        "1.3.101.112",
        "1.3.101.113",
        "1.2.643.2.2.3",
        "1.2.643.7.1.1.3.2",
        "1.2.643.7.1.1.3.3",
    }
)

#: The OIDs a certificate states when it carries no signature to verify:
#: id-alg-unsigned (RFC 9925) and id-alg-noSignature (RFC 5272).
NO_SIGNATURE_OIDS = frozenset({"1.3.6.1.5.5.7.6.36", "1.3.6.1.5.5.7.6.2"})

#: The public-key OIDs of the classical key-pair families: RSA,
#: RSASSA-PSS, ECDSA, DSA, Ed25519 and Ed448.
CLASSICAL_KEY_OIDS = frozenset(
    {
        "1.2.840.113549.1.1.1",
        "1.2.840.113549.1.1.10",
        "1.2.840.10045.2.1",
        "1.2.840.10040.4.1",
        "1.3.101.112",
        "1.3.101.113",
    }
)

#: The OIDs of cdxgen's post-quantum algorithm table: FIPS 203/204/205 sets
#: and their pre-hash forms, the RFC 10073 composites, and the stateful
#: hash-based signatures (HSS/LMS, XMSS, XMSS^MT).
POST_QUANTUM_OIDS = frozenset(
    {
        "1.2.840.113549.1.9.16.3.17",
        *(f"1.3.6.1.5.5.7.6.{arc}" for arc in (34, 35, *range(37, 55))),
        *(f"2.16.840.1.101.3.4.3.{arc}" for arc in range(17, 47)),
        "2.16.840.1.101.3.4.4.1",
        "2.16.840.1.101.3.4.4.2",
        "2.16.840.1.101.3.4.4.3",
    }
)


def is_classical_signature_oid(oid: str) -> bool:
    """Whether an OID is a classical signature algorithm the tables know."""
    return oid in CLASSICAL_SIGNATURE_OIDS


def is_no_signature_oid(oid: str) -> bool:
    """Whether an OID states that a certificate carries no signature."""
    return oid in NO_SIGNATURE_OIDS


def is_classical_key_oid(oid: str) -> bool:
    """Whether an OID is a classical key-pair algorithm the tables know."""
    return oid in CLASSICAL_KEY_OIDS


def is_post_quantum_oid(oid: str) -> bool:
    """Whether an OID names a post-quantum algorithm in cdxgen's table."""
    return oid in POST_QUANTUM_OIDS
