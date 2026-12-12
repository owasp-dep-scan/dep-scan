"""The retired password check of the fixture.

Nothing in the tree imports this module and no entrypoint calls it, so
the SHA-1 use below is dead code; it is still a weak hash over a
password, and the label records it with the dead reach class.
"""

import hashlib


def legacy_password_hash(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest()
