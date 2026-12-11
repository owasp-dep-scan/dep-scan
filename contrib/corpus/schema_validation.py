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
