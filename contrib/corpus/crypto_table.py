"""The corpus's table of crypto producers, languages and rules.

``crypto-producers.json`` is the one place that says which producer reads
which language and which rule each producer fires on each class of use.
The labels are written from it, the scorer reads it, and neither imports
the product's own tables, so a change to the product cannot move a label
or a score.
"""

import functools
import json
import os

_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "crypto-producers.json")

#: The producers that fire rules on findings, in report order. cdxgen is
#: an inventory producer and fires none.
RULE_PRODUCERS = ("golem", "rusi", "kosi", "dosai", "cdx-audit")


@functools.lru_cache(maxsize=1)
def table() -> dict:
    with open(_PATH, encoding="utf-8") as fp:
        return json.load(fp)


def producer_languages(producer: str) -> tuple:
    """The languages a producer reads; ``*`` stands for every language."""
    return tuple((table()["producers"].get(producer) or {}).get("languages") or ())


def reads(producer: str, language: str) -> bool:
    """Whether the producer reads sources of the language. Material outside
    any language's sources, such as a certificate file, is the language
    ``universal``, which only the producers that list it read."""
    languages = producer_languages(producer)
    return "*" in languages or language in languages


def language_of(path: str) -> str:
    """The language of a labelled file, from its extension; empty when the
    table does not know the extension."""
    _, ext = os.path.splitext(str(path))
    return table()["extensions"].get(ext.lower(), "")


def rules_for(misuse_class: str, language: str) -> list:
    """The rules every producer that reads the language can fire on the
    class of use, in producer order."""
    by_producer = table()["classes"].get(misuse_class) or {}
    rules = []
    for producer in RULE_PRODUCERS:
        if producer in by_producer and reads(producer, language):
            rules.extend(by_producer[producer])
    return rules


def producer_of_rule(rule: str) -> str:
    """The producer a rule id belongs to, from the table, or empty when no
    class names the rule."""
    wanted = str(rule or "").lower()
    for by_producer in table()["classes"].values():
        for producer, names in by_producer.items():
            if wanted in {str(name).lower() for name in names}:
                return producer
    # A rule no class names (a TLS custom-validation or post-quantum rule the
    # labels do not expect) still belongs to the producer its id names, so
    # its false positives count against that producer.
    for prefix, producer in _RULE_PREFIXES:
        if wanted.startswith(prefix):
            return producer
    return ""


#: Rule id prefixes and the producer that owns them.
_RULE_PREFIXES = (
    ("golem-", "golem"),
    ("dosai-", "dosai"),
    ("cbs-", "cdx-audit"),
    ("cbc-", "cdx-audit"),
    ("pqc-", "cdx-audit"),
)


def language_of_scan_type(scan_type: str) -> str:
    """The language a scan type token reads, or empty when the table does
    not know the type."""
    return table()["scanTypes"].get(str(scan_type).lower(), "")
