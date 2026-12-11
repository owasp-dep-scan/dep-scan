"""The finding category enum, read from the published schema.

The finding schema's ``$defs/category`` is the one copy of the category
list: every other schema refers to it, and the Python that needs the tuple
reads it from there through this module, so a category is added once and
every reader moves with the schema. The order is the schema's order, which
is the order the documentation publishes.
"""

import json
from functools import lru_cache
from importlib import resources
from typing import Tuple

_FINDING_SCHEMA = ("analysis_lib.findings", "schemas", "depscan-finding.schema.json")


@lru_cache(maxsize=1)
def category_enum() -> Tuple[str, ...]:
    """The finding categories, in the schema's published order.

    A schema file that lost its ``$defs/category`` enum, or an enum that is
    not a list of strings, raises here: an unreadable enum must stop the
    reader, never silently narrow what a finding may carry.
    """
    package, first, second = _FINDING_SCHEMA
    text = resources.files(package).joinpath(first).joinpath(second).read_text(encoding="utf-8")
    definition = json.loads(text).get("$defs", {}).get("category", {})
    values = definition.get("enum")
    if not isinstance(values, list) or not all(isinstance(name, str) for name in values):
        raise ValueError(
            "the finding schema's $defs/category does not carry a list of category names"
        )
    return tuple(values)
