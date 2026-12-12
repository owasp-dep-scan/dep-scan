"""Validation of the corpus schemas against the schemas they refer to.

The corpus and labels schemas name their finding categories by referring to
the finding schema's ``$defs/category`` instead of carrying their own copy,
so a category cannot be added to one file and missed in the rest. A plain
``jsonschema.validate`` call cannot follow that reference, so the validators
here build on the registry the published schemas are served with and add the
corpus schemas under their file names.
"""

import json
import os

from jsonschema import Draft202012Validator
from referencing import Resource

from analysis_lib.findings.schemas import referencing_registry

_CORPUS_DIR = os.path.dirname(os.path.abspath(__file__))


def corpus_validator(schema_filename: str) -> Draft202012Validator:
    """A validator for the named corpus schema file, with the finding schema
    it refers to resolvable."""
    registry = referencing_registry()
    schema_path = os.path.join(_CORPUS_DIR, schema_filename)
    with open(schema_path, encoding="utf-8") as fp:
        schema = json.load(fp)
    resource = Resource.from_contents(schema)
    registry = registry.with_resource(schema_filename, resource)
    schema_id = schema.get("$id")
    if schema_id:
        registry = registry.with_resource(schema_id, resource)
    return Draft202012Validator(schema, registry=registry)


def check_item_controls(manifest: dict, corpus_dir: str) -> None:
    """Every item whose scan runs a check keeps at least one negative
    control of that check's category, so removing the controls fails this
    check, not the next scan.

    The labels schema already refuses a file that expects crypto findings
    and forbids nothing; this covers the item whose labels carry controls
    alone (the clean fixture) or whose expected entries stopped naming the
    category. An item whose scan arguments never name the check is not
    bound by it.
    """
    check_categories = {"memory-safety": "memory-safety", "crypto": "crypto"}
    for item in manifest.get("items") or []:
        args = (item.get("scan") or {}).get("args") or []
        categories = {
            check_categories[arg] for arg in args if arg in check_categories
        }
        if not categories:
            continue
        labels_path = os.path.join(corpus_dir, item.get("labels") or "")
        try:
            with open(labels_path, encoding="utf-8") as fp:
                labels = json.load(fp)
        except (OSError, ValueError):
            continue
        section = labels.get("findings") or {}
        found = {
            str(entry.get("category"))
            for entry in (section.get("expected") or []) + (section.get("forbidden") or [])
        }
        for category in sorted(categories):
            if category not in found:
                raise ValueError(
                    f"{item['name']}: the scan runs the {category} check, but its labels "
                    f"name no {category} expected entry or negative control"
                )
            if not (section.get("forbidden") or []):
                raise ValueError(
                    f"{item['name']}: the scan runs the {category} check, but its labels "
                    "carry no negative control"
                )
