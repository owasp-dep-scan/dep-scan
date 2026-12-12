"""The cache key of the fixture.

The key hashes the request's query string with MD5. The hash only spreads
keys across cache buckets and never protects data, so the use is a
non-security one, but it is still a weak-hash occurrence and the label
records it as one. Reach: the background job in app.jobs.digest_job calls
build_key on its nightly run.
"""

import hashlib


def build_key(query: str) -> str:
    return hashlib.md5(query.encode("utf-8")).hexdigest()
