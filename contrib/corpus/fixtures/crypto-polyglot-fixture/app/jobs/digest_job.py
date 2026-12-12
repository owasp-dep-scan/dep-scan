"""The background job of the fixture.

A nightly job rebuilds the cache's keys from the day's queries. It calls
app.cache_key.build_key, so the MD5 use there is reachable from a
background job, which is the reach class the label records.
"""

from app.cache_key import build_key


def rebuild_keys(queries) -> list:
    return [build_key(query) for query in queries]
