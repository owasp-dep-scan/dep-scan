"""Conversion of crypto evidence records into dep-scan findings.

Three producer groups feed this converter, and the findings they make are
one shape: a ``crypto`` finding that names the algorithm (or certificate,
key material or protocol) it is about, where it sits, and whether it is a
``misuse`` or a ``migration`` item.

The producers' weakness records (golem's ``GOLEM-CRYPTO-*``, rusi's
``weak-crypto``, kosi's finding codes, dosai's ``DOSAI-CRYPTO-*``) become
findings with the producer's rule id, severity and confidence. The
annotations of cdxgen's three crypto packs of ``cdx-audit`` (``cbom-security``
and ``cbom-compliance`` with their ``CBS-*`` and ``CBC-*`` rules, and
``cbom-pqc`` with ``PQC-*``) are crypto findings whichever way the scan was
asked for them: this converter builds them, and the cdx-audit converter hands
them here, so a finding's id never depends on which checks were switched on.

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
as evidence. The id is therefore the crypto fingerprint: the asset
identities, the file and the ``crypto.kind``, with no rule, producer or line
in it. When two findings share one, the one from the producer earlier in
:data:`PRODUCER_PRIORITY` survives with its rule and producer, the losing
producers and audit rules ride beside it as properties, every rule that
merged is listed in ``crypto:merged-rules``, the severity is the highest of
the merged findings, and the components and assets are unioned, so no count
disappears. The engine records carry line-level locations and the audit
findings name the declaring file alone; both lose nothing, the merged
finding keeps every location. An audit annotation that names no file (the
BOM component it matched carries no occurrence) merges into every
engine finding on the same asset and kind, because the audit rule describes
the algorithm component that the BOM keeps once for all of the places an
engine found it; each place then carries the audit rule beside the engine's.
An annotation that matches no engine finding stays a finding of its own, and
a finding of another kind or on another asset never takes it.

A non-security use a producer states (a ``crypto:non-security-use``
attribute on its record) is kept as the finding's ``crypto:non-security-use``
property, never dropped: it is the barrier the exploitability work reads. No
producer states one today, so no finding carries it yet. The scope a
producer states for a use (golem's ``usageScope``, ``runtime`` or ``test``)
rides as ``crypto:usage-scope``.

What explains a rule. A finding carries the explanation facts of the rule
its record came from as unattributed properties (``crypto:mitigation``,
``crypto:standards``, ``crypto:recommendation``, ``cdx-audit:message`` and
``cdx-audit:description``), kept first-wins like every other property. When
several rules merge into one finding those values mix, so a merged finding
also carries each rule's own values under ``crypto:rule:<rule>:<field>``
(fields ``message``, ``description``, ``mitigation``, ``standards`` and
``recommendation``), and a reader that explains the finding takes them from
there, so no line is credited to a rule that did not state it.

Every finding's coverage is ``assessed``: the analysis ran and reported.
The records' coverage caveats (a producer that hit its budget, a report
partly read) become coverage reasons, so a finding never reads as the
whole story when the run behind it was incomplete.
"""

import json
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from analysis_lib.evidence import Evidence
from analysis_lib.findings.crypto_actions import action_for_rule, primary_action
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

#: The severity names the finding schema publishes, lowest rank last.
_SEVERITIES = ("critical", "high", "medium", "low", "info")

#: The cdx-audit categories whose annotations are crypto findings, and the
#: rule id prefixes of the same packs.
CRYPTO_AUDIT_CATEGORIES = ("cbom-security", "cbom-compliance", "cbom-pqc")
_CRYPTO_AUDIT_PREFIXES = ("CBS-", "CBC-", "PQC-")

#: A bom-ref that starts with a UUID: random per run, never part of an id.
_RANDOM_REF = re.compile(
    r"^(urn:uuid:)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f])",
    re.IGNORECASE,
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
        "PQC-011",
        "PQC-012",
        "PQC-013",
        "PQC-014",
        "PQC-015",
    }
)


def crypto_kind_for_rule(rule: str) -> str:
    """``migration`` for the rules the crypto plan names as migration
    findings (the ``cbom-pqc`` pack is migration whole), ``misuse`` for
    everything else, including every engine rule and any rule the table
    does not name."""
    name = rule.strip().upper()
    if name in MIGRATION_RULES or name.startswith("PQC-"):
        return "migration"
    return "misuse"


def audit_rules() -> List[str]:
    """Every rule id of the ``cbom-security`` and ``cbom-compliance`` packs, for
    the tests that walk the table against them."""
    return [f"CBS-{n:03d}" for n in range(1, 14)] + [f"CBC-{n:03d}" for n in range(1, 15)]


def pqc_rules() -> List[str]:
    """Every rule id of the shipped ``cbom-pqc`` pack."""
    return [f"PQC-{n:03d}" for n in range(1, 16)]


def _rule(record: Evidence) -> str:
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    return str(attributes.get("ruleId") or attributes.get("id") or "").strip()


def _engine_producer(record: Evidence) -> bool:
    name = record.producer.name
    return name in PRODUCER_PRIORITY and name != "cdx-audit"


def is_crypto_audit_annotation(record: Evidence) -> bool:
    """Whether one cdx-audit annotation is a crypto finding: a negative
    annotation of the ``cbom-security``, ``cbom-compliance`` or
    ``cbom-pqc`` pack, by its category or by its rule id's prefix. The
    cdx-audit converter hands these to :func:`findings_from_crypto_records`,
    and a caller that counts supply-chain findings leaves them out."""
    if record.producer.name != "cdx-audit":
        return False
    if record.kind != "annotation" or record.polarity != "negative":
        return False
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    category = str(attributes.get("category") or "")
    rule = str(attributes.get("id") or "").strip()
    if category not in CRYPTO_AUDIT_CATEGORIES and not rule.startswith(_CRYPTO_AUDIT_PREFIXES):
        return False
    return bool(rule)


def _convertible(record: Evidence) -> bool:
    """Whether one evidence record becomes a crypto finding here: a
    weakness record of one of this converter's producers, negative polarity,
    with a rule id, or a cdx-audit annotation of one of the crypto packs."""
    if record.kind == "weakness" and record.polarity == "negative":
        return _engine_producer(record) and bool(_rule(record))
    return is_crypto_audit_annotation(record)


def _priority(record: Evidence) -> int:
    name = record.producer.name
    return PRODUCER_PRIORITY.index(name) if name in PRODUCER_PRIORITY else len(PRODUCER_PRIORITY)


def _severity(record: Evidence) -> str:
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    value = str(attributes.get("severity") or "").strip().lower()
    return value if value in _SEVERITIES else "unknown"


def _severity_rank(severity: str) -> int:
    """Lower is more severe; an unknown severity ranks below every known one."""
    return _SEVERITIES.index(severity) if severity in _SEVERITIES else len(_SEVERITIES)


def _title(record: Evidence, rule: str) -> str:
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    keys = (
        ("name", "summary", "message")
        if record.producer.name == "cdx-audit"
        else (
            "summary",
            "message",
            "name",
        )
    )
    for key in keys:
        text = str(attributes.get(key) or "").strip()
        if text:
            return text
    return f"{record.producer.name} reported {rule}"


def stable_asset_identity(asset) -> bool:
    """Whether an asset's identity names the asset itself rather than a
    kind and a name: an OID or a fingerprint does, a key material known by
    its path digest does not."""
    identity = str(getattr(asset, "identity", "") or "")
    return "oid=" in identity or "fingerprint=" in identity


#: The audit attributes a crypto finding from a cdx-audit annotation keeps.
_AUDIT_PROPERTIES = (
    ("cdx-audit:category", "category"),
    ("cdx-audit:auditMode", "auditMode"),
    ("cdx-audit:auditSeverity", "auditSeverity"),
    ("cdx-audit:auditScore", "auditScore"),
    ("cdx-audit:message", "message"),
    ("cdx-audit:description", "description"),
    ("cdx-audit:bomRef", "bomRef"),
)


def _standards_map(standards: Dict[str, Any]) -> Dict[str, List[str]]:
    """The rule's citations as the pack wrote them: each standard's name
    and the entries it lists, in the pack's order. A standard with no entry
    keeps an empty list, an entry that is empty is left out, and a standard
    with no name is dropped."""
    cited: Dict[str, List[str]] = {}
    for name, entries in standards.items():
        if isinstance(entries, (list, tuple)):
            texts = [str(entry).strip() for entry in entries if str(entry).strip()]
        elif entries in (None, ""):
            texts = []
        else:
            texts = [str(entries).strip()]
        label = str(name).strip()
        if label:
            cited[label] = texts
    return cited


def _standards_text(standards: Dict[str, Any]) -> str:
    """The rule's citations as one string: each standard's name followed by
    its entries in parentheses, joined with "; ", so a colon inside an entry
    ("Table 4: x") never reads as the end of the standard's name and the
    string splits into standards at the "; " outside the parentheses. A
    standard with no entry is listed by name alone. The map itself is kept
    beside the string by :func:`_standards_json`."""
    parts = []
    for label, texts in _standards_map(standards).items():
        parts.append(f"{label} ({'; '.join(texts)})" if texts else label)
    return "; ".join(parts)


def _standards_json(standards: Dict[str, Any]) -> str:
    """The standards map as JSON, the structured form of the flattened
    ``crypto:standards`` text, for a reader that needs the standard and its
    entries apart."""
    return json.dumps(_standards_map(standards), ensure_ascii=False)


#: The facts that describe an asset identity itself, whichever place a
#: producer saw it at: the name, primitive and OID, and the cdxgen
#: ``pqc`` (IR 8547 class, replacement, library readiness) and ``cnsa``
#: properties. Everything else a record states (the enclosing function,
#: the usage scope, the recommendation, the reach answer, the protocol
#: configuration) is about one use.
_IDENTITY_KEYS = ("algorithm", "primitive", "oid")
_IDENTITY_PREFIXES = ("cdx:crypto:pqc:", "cdx:crypto:cnsa:")


def _is_identity_fact(key: str) -> bool:
    return key in _IDENTITY_KEYS or key.startswith(_IDENTITY_PREFIXES)


def _place(record: Evidence) -> Tuple[str, Optional[int]]:
    for loc in record.locations or []:
        if loc.file:
            return (loc.file, loc.line)
    return ("", None)


def _asset_facts(
    records: List[Evidence],
) -> Dict[Any, Dict[str, Any]]:
    """The facts the occurrence records state about each asset, in two
    layers: by ``(type, identity)`` the facts that describe the identity,
    and by ``(type, identity, file)`` and line everything the records of
    that use state. An engine's weakness record names the algorithm but rarely
    its IR 8547 class, CNSA status or effective key exchange, which the
    BOM occurrence record of the same asset carries; a fact about another
    place (the Go function of a use in another file) is never taken. The
    cdxgen record, when the scan read one, wins per key; every other
    producer's facts fill what it lacks."""
    facts: Dict[Any, Dict[str, Any]] = {}
    ordered = sorted(
        records,
        key=lambda record: (record.producer.name != "cdxgen", record.producer.name),
    )
    for record in ordered:
        if record.kind not in ("occurrence", "presence"):
            continue
        attributes = record.attributes if isinstance(record.attributes, dict) else {}
        if not attributes:
            continue
        file, line = _place(record)
        for asset in record.subject.assets or []:
            identity_facts = facts.setdefault((asset.type, asset.identity), {})
            uses = facts.setdefault((asset.type, asset.identity, file), {})
            use_facts = uses.setdefault(line, {})  # type: ignore[arg-type]
            for key, value in attributes.items():
                use_facts.setdefault(key, value)
                if _is_identity_fact(key):
                    identity_facts.setdefault(key, value)
    return facts


def _record_facts(
    record: Evidence, facts: Dict[Any, Dict[str, Any]], assets: List[Asset]
) -> Dict[str, Any]:
    """The attributes a finding is built from: its own record's, over the
    facts of the use it is about (the occurrence records of the same asset
    at the same place) and the identity facts of the assets it names, so a
    fact the weakness record states itself is never overwritten by the
    inventory's."""
    merged: Dict[str, Any] = {}
    file, line = _place(record)
    for asset in assets:
        uses = facts.get((asset.type, asset.identity, file)) or {}
        for use_line in sorted(uses, key=lambda value: (value is None, value or 0)):
            if line is None or use_line is None or use_line == line:
                for name, value in uses[use_line].items():
                    merged.setdefault(name, value)
        for name, value in (facts.get((asset.type, asset.identity)) or {}).items():
            merged.setdefault(name, value)
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    merged.update({key: value for key, value in attributes.items() if value not in (None, "")})
    return merged


def _properties(
    record: Evidence,
    kind: str,
    assets: List[Asset],
    attributes: Optional[Dict[str, Any]] = None,
) -> List[FindingProperty]:
    if attributes is None:
        attributes = record.attributes if isinstance(record.attributes, dict) else {}
    properties = [FindingProperty(name="crypto.kind", value=kind)]
    wanted = [
        ("crypto:rule-source", "ruleId" if "ruleId" in attributes else "id"),
        ("crypto:recommendation", "recommendation"),
        ("crypto:mitigation", "mitigation"),
        ("crypto:non-security-use", "crypto:non-security-use"),
        ("crypto:usage-scope", "usageScope"),
        ("crypto:primitive", "primitive"),
        ("crypto:algorithm", "algorithm"),
        ("crypto:pqc-class", "cdx:crypto:pqc:class"),
        ("crypto:cnsa-status", "cdx:crypto:cnsa:status"),
        ("crypto:pqc-replacement", "cdx:crypto:pqc:replacement"),
        ("crypto:pqc-transition", "cdx:crypto:pqc:transition"),
        ("crypto:pqc-source", "cdx:crypto:pqc:source"),
        ("crypto:agility", "cdx:crypto:agility:algorithmSource"),
        (
            "crypto:effective-kex",
            "cdx:crypto:tls:effectiveKeyExchange"
            if attributes.get("cdx:crypto:tls:effectiveKeyExchange")
            else "cdx:crypto:ssh:effectiveKeyExchange",
        ),
        ("crypto:pq-ready-from", "cdx:crypto:pqc:libraryReadyFrom"),
    ]
    if record.producer.name == "cdx-audit":
        wanted.extend(_AUDIT_PROPERTIES)
    standards = attributes.get("standards")
    for name, key in wanted:
        value = attributes.get(key)
        if value in (None, ""):
            continue
        if key == "bomRef" and assets and all(stable_asset_identity(a) for a in assets):
            # The bom-ref that named the asset is on the asset as its ref;
            # the property would say it twice. An asset known by its kind
            # and a path digest keeps the ref, because the path in it is
            # the only place the material's location survives.
            continue
        if isinstance(value, list):
            value = ",".join(str(item) for item in value)
        properties.append(FindingProperty(name=name, value=str(value)))
    standards_text = _standards_text(standards) if isinstance(standards, dict) else ""
    if standards_text and isinstance(standards, dict):
        properties.append(FindingProperty(name="crypto:standards", value=standards_text))
        properties.append(
            FindingProperty(name="crypto:standards-map", value=_standards_json(standards))
        )
    if kind == "migration":
        # The asset's own placement first, by the same rules the view
        # applies, so a gate on the action counts what the view shows; the
        # rule's action stands for a finding whose asset states no class.
        action = _asset_action(attributes, assets)
        if action is None:
            action = action_for_rule(str(attributes.get("ruleId") or attributes.get("id") or ""))
        if action:
            properties.append(FindingProperty(name="crypto:pqc-action", value=action))
    return properties


def _asset_action(attributes: Dict[str, Any], assets: List[Asset]) -> Optional[str]:
    """The primary migration action of the first asset the finding names,
    read from the facts the asset's records carry."""
    for asset in assets:
        facts = dict(attributes)
        if attributes.get("protocolType"):
            facts.setdefault("protocol", attributes["protocolType"])
        identity = str(asset.identity or "")
        for part in identity.split(";"):
            if part.startswith("kind="):
                facts.setdefault("kind", part[len("kind=") :])
        if facts.get("kind") == "certificate":
            evidence = attributes.get("evidence")
            evidence = evidence if isinstance(evidence, dict) else {}
            for fact, key in (
                ("cdx:crypto:signatureAlgorithmOid", "signatureAlgorithmOid"),
                ("cdx:crypto:publicKeyAlgorithmOid", "keyAlgorithmOid"),
                ("notValidAfter", "notValidAfter"),
            ):
                if evidence.get(key):
                    facts.setdefault(fact, evidence[key])
            if not facts.get("cdx:crypto:signatureAlgorithmOid"):
                # A certificate is placed by its signature OID. A record
                # that states none says nothing about the certificate, and
                # does not make it unassessed; the rule's action stands.
                continue
        action = primary_action(facts)
        if action != "inventory":
            return action
    return None


def _evidence(record: Evidence) -> Optional[List[str]]:
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    value = attributes.get("evidence")
    if record.producer.name != "cdx-audit" or value in (None, "", {}, []):
        return None
    if isinstance(value, str):
        return [value]
    return [json.dumps(value, sort_keys=True, default=str)]


def _coverage(record: Evidence) -> Coverage:
    reasons = [
        CoverageReason(capability=CRYPTO_CAPABILITY, reason=caveat.kind, detail=caveat.detail)
        for caveat in record.caveats or []
        if caveat.kind in _COVERAGE_CAVEAT_KINDS
    ]
    return Coverage(state="assessed", reasons=reasons or None)


def _asset_documents(record: Evidence) -> List[Asset]:
    assets = []
    for asset in record.subject.assets or []:
        assets.append(Asset(ref=asset.ref, type=asset.type, identity=asset.identity))
    return assets


def _fallback_id(record: Evidence, rule: str, purls: List[str], file: str, kind: str) -> str:
    """The id of a record that names no asset: the rule, the purls, the file
    and, for a component with no purl, its bom-ref, unless the ref is a
    random per-run UUID."""
    ref = record.subject.component_ref
    symbols = [f"crypto.kind={kind}"]
    if not purls and ref and not _RANDOM_REF.match(ref):
        symbols.append(ref)
    return finding_fingerprint("crypto", rule, purls, file=file, symbols=symbols)


#: The properties that explain a rule, and the field each is kept under in
#: ``crypto:rule:<rule>:<field>`` when rules merge.
_EXPLANATION_FIELDS = {
    "cdx-audit:message": "message",
    "cdx-audit:description": "description",
    "crypto:mitigation": "mitigation",
    "crypto:standards": "standards",
    "crypto:standards-map": "standards-map",
    "crypto:recommendation": "recommendation",
}


class _Merge:
    """What the converter remembers about one finding while records merge
    into it: the rules and the asset identities it covers."""

    def __init__(self, finding: Finding, kind: str, has_file: bool, rule: str) -> None:
        self.finding = finding
        self.kind = kind
        self.has_file = has_file
        self.rules: List[str] = [rule]
        #: The explanation properties of each rule's own records, by rule.
        self.explanations: Dict[str, Dict[str, str]] = {}

    def keep_explanation(self, rule: str, properties: List[FindingProperty]) -> None:
        """Remember what the record of ``rule`` states about the rule, from
        its own properties, before the merge mixes them."""
        kept = self.explanations.setdefault(rule, {})
        for prop in properties:
            field = _EXPLANATION_FIELDS.get(prop.name)
            if field and prop.value:
                kept.setdefault(field, prop.value)


def findings_from_crypto_records(records: Optional[Iterable[Evidence]]) -> List[Finding]:
    """The crypto findings of the records the crypto adapter built, and of
    the cdx-audit annotations of the crypto packs.

    One finding per asset use per place and kind: the fingerprint carries
    the asset identities, the file and ``crypto.kind``, never the rule id,
    so the same algorithm at the same place from two producers is one
    finding whose properties say who else reported it, and a misuse never
    merges into a migration item. A record with no asset (a producer that
    names no identity the adapter could build) falls back to the generic
    fingerprint over the rule, the purls and the file, so it is still one
    finding that can be suppressed on its own.

    The producer of the surviving finding is the record's own producer; the
    version on it is the producer's, never dep-scan's. Records of one
    producer that share a fingerprint merge the same way, so a producer
    reporting one algorithm twice in one file gives one finding with both
    locations, and a second rule of the same producer on the same use is
    listed in ``crypto:merged-rules`` beside the first.
    """
    held = list(records or [])
    converted = [record for record in held if _convertible(record)]
    # The inventory records of the same assets carry the class, status and
    # key-exchange facts a weakness record rarely repeats; a finding built
    # from a weakness alone (the tests, a scan whose inventory read no
    # BOM) keeps exactly the properties its own record states.
    facts = _asset_facts(held)
    merges: Dict[str, _Merge] = {}
    order: List[str] = []
    for record in sorted(converted, key=_priority):
        rule = _rule(record)
        assets = _asset_documents(record)
        purls = sorted(purl for purl in record.subject.purls if purl)
        file = record.locations[0].file if record.locations else ""
        kind = crypto_kind_for_rule(rule)
        locations = [
            Location(file=loc.file, line=loc.line, function=loc.method)
            for loc in record.locations or []
            if loc.file
        ]
        properties = _properties(record, kind, assets, _record_facts(record, facts, assets))
        targets: List[_Merge] = []
        if assets and not file and record.producer.name == "cdx-audit":
            targets = _engine_findings(merges, assets, kind)
        if targets:
            for target in targets:
                _merge(target, record, rule, assets, purls, locations, properties)
            continue
        if assets:
            finding_id = crypto_finding_fingerprint(assets, file=file or "", kind=kind)
        else:
            finding_id = _fallback_id(record, rule, purls, file or "", kind)
        existing = merges.get(finding_id)
        if existing is not None:
            _merge(existing, record, rule, assets, purls, locations, properties)
            continue
        confidence = record.confidence if record.confidence in _CONFIDENCES else None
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
            evidence=_evidence(record),
            properties=properties,
        )
        merges[finding_id] = _Merge(finding, kind, bool(file), rule)
        merges[finding_id].keep_explanation(rule, properties)
        order.append(finding_id)
    findings = []
    for finding_id in order:
        merged = merges[finding_id]
        if len(merged.rules) > 1:
            _set_property(merged.finding, "crypto:merged-rules", ",".join(merged.rules))
            for rule in merged.rules:
                for field, value in sorted((merged.explanations.get(rule) or {}).items()):
                    _set_property(merged.finding, f"crypto:rule:{rule}:{field}", value)
        findings.append(merged.finding)
    return findings


def _engine_findings(merges: Dict[str, _Merge], assets: List[Asset], kind: str) -> List[_Merge]:
    """The located engine findings an audit annotation with no file
    describes: those of the same kind on every asset the annotation names.
    The audit rules name the algorithm component, which the BOM keeps once
    for every place an engine found it, so the annotation belongs to each of
    those places. Findings of another kind or on another asset never match,
    and an annotation that matches none stays a finding of its own."""
    wanted = {(asset.type, asset.identity) for asset in assets}
    return [
        merged
        for merged in merges.values()
        if merged.has_file
        and merged.kind == kind
        and merged.finding.producer.name != "cdx-audit"
        and wanted <= {(a.type, a.identity) for a in merged.finding.assets or []}
    ]


def _cwes(record: Evidence) -> Optional[List[int]]:
    attributes = record.attributes if isinstance(record.attributes, dict) else {}
    value = str(attributes.get("cwe") or "").strip()
    if value.startswith("CWE-") and value[4:].isdigit():
        return [int(value[4:])]
    return None


def _merge(
    merged: _Merge,
    record: Evidence,
    rule: str,
    assets: List[Asset],
    purls: List[str],
    locations: List[Location],
    properties: List[FindingProperty],
) -> None:
    """Fold one more record's finding of the same fingerprint into the
    finding that keeps the id: the components, assets and locations union,
    every rule is listed, the severity is the highest, and the properties
    the survivor lacks are added."""
    existing = merged.finding
    if rule not in merged.rules:
        merged.rules.append(rule)
    merged.keep_explanation(rule, properties)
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
            (loc.file, loc.line, loc.function) == (location.file, location.line, location.function)
            for loc in known
        ):
            existing.locations = (known or []) + [location]
    merged.has_file = merged.has_file or bool(locations)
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
    severity = _severity(record)
    if _severity_rank(severity) < _severity_rank(existing.severity):
        existing.severity = severity
    known_props = {prop.name: prop.value for prop in existing.properties or []}
    for prop in properties:
        if prop.name in known_props:
            continue
        existing.properties = (existing.properties or []) + [prop]
        known_props[prop.name] = prop.value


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
