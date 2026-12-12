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

from contrib.corpus import crypto_table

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


def scan_checks(args) -> set:
    """The checks a scan's arguments name, from ``--checks crypto``,
    ``--checks=crypto`` and comma lists such as
    ``--checks memory-safety,reachability``."""
    args = [str(arg) for arg in args or []]
    checks = set()
    for position, arg in enumerate(args):
        value = None
        if arg == "--checks" and position + 1 < len(args):
            value = args[position + 1]
        elif arg.startswith("--checks="):
            value = arg.split("=", 1)[1]
        if value is not None:
            checks |= {name.strip() for name in value.split(",") if name.strip()}
    return checks


def _forbidden_covers(entry: dict, language: str) -> bool:
    """Whether a forbidden findings entry of the crypto category controls
    the language: an entry with no file bounds every language, and one with
    a file bounds the language of the file's extension."""
    if entry.get("category") != "crypto":
        return False
    if not entry.get("file"):
        return True
    return crypto_table.language_of(entry["file"]) == language


def check_item_controls(manifest: dict, corpus_dir: str) -> None:
    """Every item whose scan runs a check keeps its negative controls, so
    removing a control fails this check, not the next scan.

    A scan that runs a check (``--checks``, in any of its spellings) needs
    its labels file, and the file must name an expected entry or a control
    of the check's category and carry at least one control. The crypto check
    needs more: a crypto misuse control for every language of the item's
    scan types (a control with no file bounds every language) and at least
    one inventory control. A labels file that is missing, unreadable or not
    JSON fails the check; nothing is skipped.
    """
    check_categories = {"memory-safety": "memory-safety", "crypto": "crypto"}
    for item in manifest.get("items") or []:
        scan = item.get("scan") or {}
        categories = {
            check_categories[name]
            for name in scan_checks(scan.get("args"))
            if name in check_categories
        }
        if not categories:
            continue
        name = item.get("name")
        if not item.get("labels"):
            raise ValueError(f"{name}: the scan runs a check, but the item names no labels file")
        labels_path = os.path.join(corpus_dir, item["labels"])
        try:
            with open(labels_path, encoding="utf-8") as fp:
                labels = json.load(fp)
        except (OSError, ValueError) as exc:
            raise ValueError(
                f"{name}: the scan runs a check, but its labels file {item['labels']} "
                f"cannot be read ({exc})"
            ) from exc
        section = labels.get("findings") or {}
        found = {
            str(entry.get("category"))
            for entry in (section.get("expected") or []) + (section.get("forbidden") or [])
        }
        forbidden = section.get("forbidden") or []
        for category in sorted(categories):
            if category not in found:
                raise ValueError(
                    f"{name}: the scan runs the {category} check, but its labels "
                    f"name no {category} expected entry or negative control"
                )
            if not forbidden:
                raise ValueError(
                    f"{name}: the scan runs the {category} check, but its labels "
                    "carry no negative control"
                )
        if "crypto" in categories:
            languages = {
                crypto_table.language_of_scan_type(scan_type)
                for scan_type in scan.get("types") or []
            } - {""}
            for language in sorted(languages):
                if not any(_forbidden_covers(entry, language) for entry in forbidden):
                    raise ValueError(
                        f"{name}: the scan reads {language} sources, but its labels carry no "
                        f"crypto misuse negative control for {language}"
                    )
            if not ((labels.get("inventory") or {}).get("forbidden") or []):
                raise ValueError(
                    f"{name}: the scan runs the crypto check, but its labels carry no "
                    "inventory negative control"
                )
