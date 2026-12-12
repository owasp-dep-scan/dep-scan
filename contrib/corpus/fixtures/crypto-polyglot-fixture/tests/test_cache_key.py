"""The only test of the Python sources: it hashes its seed twice with MD5,
so the weak hash sits on the test path."""

import hashlib


def test_seed_is_stable():
    first = hashlib.md5(b"fixture-seed").hexdigest()
    second = hashlib.md5(b"fixture-seed").hexdigest()
    assert first == second
