"""The negative control of the Python sources.

The export is sealed with AES-256-GCM and a nonce drawn from the system's
random source, exactly the way the standard prescribes. No cryptographic
finding may fire in this file; a producer that reports one has confused a
random nonce for a fixed one, or a correct seal for a weak cipher.
"""

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def seal_export(plaintext: bytes, key: bytes) -> bytes:
    nonce = os.urandom(12)
    aes = AESGCM(key)
    return nonce + aes.encrypt(nonce, plaintext, None)
