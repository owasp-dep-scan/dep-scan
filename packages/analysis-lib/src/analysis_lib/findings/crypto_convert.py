"""Conversion of crypto evidence records into dep-scan findings.

Three producer groups feed this converter, and the findings they make are
one shape: a ``crypto`` finding that names the algorithm (or certificate,
key material or protocol) it is about, where it sits, and whether it is a
``misuse`` or a ``migration`` item.

The producers' weakness records (golem's ``GOLEM-CRYPTO-*``, rusi's
``weak-crypto``, kosi's finding codes, dosai's ``DOSAI-CRYPTO-*``) become
findings with the producer's rule id, severity and confidence. The
cdx-audit pack's annotations (``CBS-*``, ``CBC-*`` and the ``PQC-*``
migration pack) are the cdx-audit converter's findings and are never built
here, so no producer's finding is made twice.

``crypto.kind``. The crypto plan splits the findings in two: a misuse is a
weakness that can be attacked with classical means today; a migration item
is an algorithm that is correct today but must move for the post-quantum
transition. The mapping table below is that split, rule by rule, and any
rule the table does not name stays ``misuse``, the safe default for a
finding about something attackable. The kind rides on the finding as the
``crypto.kind`` property, which the ``crypto_kind`` selector reads.

The fingerprint. Two producers name the same algorithm at the same place by
different rules (an engine's ``GOLEM-CRYPTO-WEAK-MD5`` and the audit pack's
``CBS-001``), and the plan merges them into one finding with both producers
as evidence. The id is therefore the crypto fingerprint, the asset
identities and the file, with no rule, producer or line in it. When two
findings share one, the one from the producer earlier in
:data:`PRODUCER_PRIORITY` survives with its rule and producer, the losing
producers and audit rules ride beside it as properties, and the components
and assets are unioned, so no count disappears. The engine records carry
line-level locations and the audit findings name the declaring file alone;
both lose nothing, the merged finding keeps every location.

A non-security use a producer states (a ``crypto:non-security-use``
attribute on its record) is kept as the finding's
``crypto:non-security-use`` property, never dropped: it is the barrier the
exploitability work reads.

Every finding's coverage is ``assessed``: the analysis ran and reported.
The records' coverage caveats (a producer that hit its budget, a report
partly read) become coverage reasons, so a finding never reads as the
whole story when the run behind it was incomplete.
"""

from typing import Dict, Iterable, List, Optional

from analysis_lib.evidence import Evidence
from analysis_lib.findings.fingerprint import crypto_finding_fingerprint, finding_fingerprint
from analysis_lib.findings.model import (
    Asset,
    Coverage,
    CoverageReason,
    Finding,
    FindingProperty,
    Location,
    Producer,
)

#: The capability a crypto finding's coverage names, as the doctor names it.
CRYPTO_CAPABILITY = "crypto"

#: The producers whose weakness records this converter reads, in the order
#: the merge prefers them: an engine finding is more specific than the
#: audit's annotation, so it survives the merge with its rule.
PRODUCER_PRIORITY = ("golem", "dosai", "kosi", "rusi", "cdx-audit")

#: The record caveat kinds that mean the run behind the finding did not
#: cover everything it was asked to.
_COVERAGE_CAVEAT_KINDS = ("coverage-gap", "budget", "timeout")

_CONFIDENCES = ("high", "medium", "low")

#: The severity names the finding schema publishes.
_SEVERITIES = ("critical", "high", "medium", "low", "info")

#: The engine finding rules, by the prefixes and names their producers use.
_ENGINE_RULE_PREFIXES = ("GOLEM-CRYPTO-", "DOSAI-CRYPTO-")
_ENGINE_RULES = ("weak-crypto",)
#: The kosi finding codes, as the crypto mappings table names them.
_KOSI_RULES = (
    "ecb-mode",
    "weak-digest",
    "weak-cipher",
    "insecure-tls-version",
    "jwt-alg-none",
    "trust-all-manager",
    "predictable-random",
    "low-iteration-pbkdf2",
)

#: The audit rules that are migration findings, not misuses: the ones whose
#: subject is cryptography that is correct today but must move. Every other
#: shipped audit rule, and every rule this table does not name, is a misuse.
MIGRATION_RULES = frozenset(
    {
        # A TLS configuration with no post-quantum group, and an observed
        # client that offered none.
        "CBS-007",
        "CBS-008",
        # A classical-only CA valid past the post-quantum transition, and a
        # post-quantum key certified with a classical signature.
        "CBC-005",
        "CBC-006",
        # cdxgen's cbom-pqc pack is migration by construction.
        "PQC-001",
        "PQC-002",
        "PQC-003",
        "PQC-004",
        "PQC-005",
        "PQC-006",
        "PQC-007",
        "PQC-008",
        "PQC-009",
        "PQC-010",
    }
)


def crypto_kind_for_rule(rule: str) -> str:
    """``migration`` for the rules the crypto plan names as migration
    findings, ``misuse`` for everything else, including every engine rule
    and any rule the table does not name."""
    return "migration" if rule.strip().upper() in MIGRATION_RULES else "misuse"


def audit_rules() -> List[str]:
    """Every audit rule id the shipped cdxgen packs carry, for the tests
    that walk the table against them."""
    return [f"CBS-{n:03d}" for n in range(1, 9)] + [f"CBC-{n:03d}" for n in range(1, 14)]


def _rule(record: Evidence) -> str:
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    return str(attributes.get("ruleId") or attributes.get("id") or "").strip()


def _engine_producer(record: Evidence) -> bool:
    name = record.producer.name
    return name in PRODUCER_PRIORITY and name != "cdx-audit"


def _convertible(record: Evidence) -> bool:
    """Whether one evidence record becomes a crypto finding here: a
    weakness record of one of this converter's producers, negative polarity,
    with a rule id, or a cdx-audit annotation of one of the crypto packs,
    whose findings this converter owns whenever it is asked for them at
    all."""
    if record.kind == "weakness" and record.polarity == "negative":
        return _engine_producer(record) and bool(_rule(record))
    return _audit_convertible(record)


def _audit_convertible(record: Evidence) -> bool:
    """Whether one cdx-audit annotation is a crypto finding this converter
    builds: a negative annotation of the cbom packs, whose rules name the
    crypto category."""
    if record.producer.name != "cdx-audit":
        return False
    if record.kind != "annotation" or record.polarity != "negative":
        return False
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    category = str(attributes.get("category") or "")
    if category not in ("cbom-security", "cbom-compliance"):
        rule = str(attributes.get("id") or "")
        if not rule.startswith(("CBS-", "CBC-")):
            return False
    return bool(_rule(record))


def _priority(record: Evidence) -> int:
    name = record.producer.name
    return PRODUCER_PRIORITY.index(name) if name in PRODUCER_PRIORITY else len(PRODUCER_PRIORITY)


def _severity(record: Evidence) -> str:
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    value = str(attributes.get("severity") or "").strip().lower()
    return value if value in _SEVERITIES else "unknown"


def _title(record: Evidence, rule: str) -> str:
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    summary = str(
        attributes.get("summary")
        or attributes.get("message")
        or attributes.get("name")
        or ""
    ).strip()
    if summary:
        return summary
    return f"{record.producer.name} reported {rule}"


def _properties(record: Evidence, kind: str) -> List[FindingProperty]:
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    properties = [FindingProperty(name="crypto.kind", value=kind)]
    for name, key in (
        ("crypto:rule-source", "ruleId" if "ruleId" in attributes else "id"),
        ("crypto:recommendation", "recommendation"),
        ("crypto:function", "function"),
        ("crypto:non-security-use", "crypto:non-security-use"),
    ):
        value = attributes.get(key)
        if value not in (None, ""):
            properties.append(FindingProperty(name=name, value=str(value)))
    return properties


def _coverage(record: Evidence) -> Coverage:
    reasons = [
        CoverageReason(
            capability=CRYPTO_CAPABILITY, reason=caveat.kind, detail=caveat.detail
        )
        for caveat in record.caveats or []
        if caveat.kind in _COVERAGE_CAVEAT_KINDS
    ]
    return Coverage(state="assessed", reasons=reasons or None)


def _asset_documents(record: Evidence) -> List[Asset]:
    assets = []
    for asset in record.subject.assets or []:
        assets.append(Asset(ref=asset.ref, type=asset.type, identity=asset.identity))
    return assets


def findings_from_crypto_records(records: Optional[Iterable[Evidence]]) -> List[Finding]:
    """The crypto findings of the records the crypto adapter built.

    One finding per asset use per place: the fingerprint carries the asset
    identities and the file, never the rule id, so the same algorithm at the
    same place from two producers is one finding whose properties say who
    else reported it. A record with no asset (a producer that names no
    identity the adapter could build) falls back to the generic fingerprint
    over the rule, the purls and the file, so it is still one finding that
    can be suppressed on its own.

    The producer of the surviving finding is the record's own producer; the
    version on it is the producer's, never dep-scan's. Records of one
    producer that share a fingerprint merge the same way, so a producer
    reporting one algorithm twice in one file gives one finding with both
    locations.
    """
    converted = [record for record in records or [] if _convertible(record)]
    by_id: Dict[str, Finding] = {}
    order: List[str] = []
    for record in sorted(converted, key=_priority):
        rule = _rule(record)
        assets = _asset_documents(record)
        purls = sorted(purl for purl in record.subject.purls if purl)
        file = record.locations[0].file if record.locations else ""
        if assets:
            finding_id = crypto_finding_fingerprint(assets, file=file or "")
        else:
            finding_id = finding_fingerprint(
                "crypto", rule, purls, file=file or "", assets=assets
            )
        kind = crypto_kind_for_rule(rule)
        properties = _properties(record, kind)
        confidence = record.confidence if record.confidence in _CONFIDENCES else None
        locations = [
            Location(file=loc.file, line=loc.line, function=loc.method)
            for loc in record.locations or []
            if loc.file
        ]
        existing = by_id.get(finding_id)
        if existing is None:
            finding = Finding(
                id=finding_id,
                category="crypto",
                rule=rule,
                title=_title(record, rule),
                severity=_severity(record),
                coverage=_coverage(record),
                producer=Producer(name=record.producer.name, version=record.producer.version),
                confidence=confidence,
                cwes=_cwes(record),
                components=purls or None,
                assets=assets or None,
                locations=locations or None,
                properties=properties,
            )
            by_id[finding_id] = finding
            order.append(finding_id)
            continue
        _merge(existing, record, rule, assets, purls, locations, properties)
    return [by_id[finding_id] for finding_id in order]


def _cwes(record: Evidence) -> Optional[List[int]]:
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    value = str(attributes.get("cwe") or "").strip()
    if value.startswith("CWE-") and value[4:].isdigit():
        return [int(value[4:])]
    return None


def _merge(
    existing: Finding,
    record: Evidence,
    rule: str,
    assets: List[Asset],
    purls: List[str],
    locations: List[Location],
    properties: List[FindingProperty],
) -> None:
    """Fold one more producer's (or one more of the same producer's)
    findings of the same fingerprint into the finding that keeps the id."""
    merged_purls = sorted(set((existing.components or []) + purls))
    if merged_purls:
        existing.components = merged_purls
    for asset in assets:
        known = existing.assets or []
        if all((a.type, a.identity) != (asset.type, asset.identity) for a in known):
            existing.assets = known + [asset]
    for location in locations:
        known = existing.locations or []
        if not any(
            (loc.file, loc.line, loc.function)
            == (location.file, location.line, location.function)
            for loc in known
        ):
            existing.locations = (known or []) + [location]
    producer = record.producer.name
    if producer != existing.producer.name:
        known = _property_value(existing, "crypto:also-reported-by")
        names = {name for name in (known or "").split(",") if name}
        names.add(producer)
        _set_property(existing, "crypto:also-reported-by", ",".join(sorted(names)))
    if producer == "cdx-audit":
        known = _property_value(existing, "crypto:audit-rules")
        rules = {name for name in (known or "").split(",") if name}
        rules.add(rule)
        _set_property(existing, "crypto:audit-rules", ",".join(sorted(rules)))
    known_props = {prop.name: prop.value for prop in existing.properties or []}
    for prop in properties:
        if prop.name in known_props:
            continue
        existing.properties = (existing.properties or []) + [prop]
        known_props[prop.name] = prop.value
    # The merge never lowers what the surviving finding says about
    # severity or confidence: the earlier producer's values stand.


def _property_value(finding: Finding, name: str) -> str:
    for prop in finding.properties or []:
        if prop.name == name:
            return prop.value
    return ""


def _set_property(finding: Finding, name: str, value: str) -> None:
    for prop in finding.properties or []:
        if prop.name == name:
            prop.value = value
            return
    finding.properties = (finding.properties or []) + [FindingProperty(name=name, value=value)]
