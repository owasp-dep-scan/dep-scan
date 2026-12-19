"""The crypto explanation of a ``why`` finding view.

Every claim here is read from the finding's own properties and fields, which
the converters copy from the producers' records: cdxgen's post-quantum facts
(``cdx:crypto:pqc:*``, carried as ``crypto:pqc-*``), the audit pack rule's
message, description, mitigation and citations (``cdx-audit:message``,
``cdx-audit:description``, ``crypto:mitigation``, ``crypto:standards``), the
producer's recommendation where it states one (``crypto:recommendation``)
and the CWE an engine states (the finding's ``cwes``). This module keeps no
table of rule text and composes no advice: what it adds is the label that
says which property a value came from.

A finding several rules merged into carries each rule's own values as
``crypto:rule:<rule>:<field>`` properties; the explanation of the finding's
own rule reads those, and every other merged rule gets its own entry in
``otherRules``, so a line is never credited to a rule that did not state it.

The block is built for a finding of the ``crypto`` category only. A finding
of another category gets ``None`` here, and ``why`` then leaves the ``crypto``
key out of the document altogether.
"""

import json
from typing import Any, Dict, List, Optional

#: The explanation fields a rule states, and the property each is read from
#: when the finding is the product of one rule alone.
_RULE_FIELDS = {
    "message": "cdx-audit:message",
    "description": "cdx-audit:description",
    "mitigation": "crypto:mitigation",
    "standards": "crypto:standards",
    "standards-map": "crypto:standards-map",
    "recommendation": "crypto:recommendation",
}

_KINDS = ("misuse", "migration")


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ",".join(str(item) for item in value if item is not None).strip()
    return str(value).strip()


def _properties(finding: Dict[str, Any]) -> Dict[str, str]:
    values: Dict[str, str] = {}
    properties = finding.get("properties")
    for prop in properties if isinstance(properties, list) else []:
        if not isinstance(prop, dict) or not prop.get("name"):
            continue
        value = _text(prop.get("value"))
        if value:
            values[str(prop["name"])] = value
    return values


def _merged_rules(props: Dict[str, str]) -> List[str]:
    return [
        rule.strip() for rule in props.get("crypto:merged-rules", "").split(",") if rule.strip()
    ]


def _own_fields(rule: str, props: Dict[str, str], merged: bool) -> Dict[str, str]:
    """What ``rule`` states about itself: its attributed properties when the
    finding merged several rules, the plain properties when it did not."""
    fields: Dict[str, str] = {}
    for field, name in _RULE_FIELDS.items():
        value = props.get(f"crypto:rule:{rule}:{field}") if merged else props.get(name)
        if value:
            fields[field] = value
    return fields


def _standards_map(text: Optional[str]) -> Dict[str, List[str]]:
    """The structured citations the converter wrote beside the flattened
    text: standard to its entries, or an empty map when the property is
    absent or is not that shape."""
    if not text:
        return {}
    try:
        value = json.loads(text)
    except ValueError:
        return {}
    if not isinstance(value, dict) or not all(
        isinstance(entries, list) and all(isinstance(entry, str) for entry in entries)
        for entries in value.values()
    ):
        return {}
    return value


def _cwes(finding: Dict[str, Any]) -> List[str]:
    cwes = finding.get("cwes")
    out: List[str] = []
    for cwe in cwes if isinstance(cwes, list) else []:
        text = _text(cwe)
        if text.upper().startswith("CWE-"):
            text = text[4:]
        if text.isdigit():
            text = f"CWE-{int(text)}"
            if text not in out:
                out.append(text)
    return out


def crypto_document(finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The crypto block of a finding view, or ``None`` for a finding of
    another category. Every value is the producer's own; ``citation`` says
    which standards, description and CWE the producer gives for the rule,
    and states plainly when it lists no standards or CWE."""
    if finding.get("category") != "crypto":
        return None
    props = _properties(finding)
    kind = props.get("crypto.kind")
    if kind not in _KINDS:
        kind = None
    rule = _text(finding.get("rule"))
    merged_rules = _merged_rules(props)
    merged = len(merged_rules) > 1
    own = _own_fields(rule, props, merged)
    use: Dict[str, Any] = {}
    if props.get("crypto:primitive"):
        use["primitive"] = props["crypto:primitive"]
    matters: Dict[str, Any] = {}
    if own.get("message"):
        matters["ruleMessage"] = own["message"]
    if props.get("crypto:pqc-class"):
        matters["pqcClass"] = props["crypto:pqc-class"]
    if props.get("crypto:cnsa-status"):
        matters["cnsaStatus"] = props["crypto:cnsa-status"]
    if props.get("crypto:pqc-transition"):
        matters["transition"] = props["crypto:pqc-transition"]
    title = _text(finding.get("title"))
    if kind == "misuse" and not matters and title:
        # A producer weakness that states neither a rule message nor a
        # post-quantum fact: its own title is the statement of the problem.
        matters["title"] = title
    replacement: Dict[str, Any] = {}
    if props.get("crypto:pqc-replacement"):
        replacement["migratesTo"] = props["crypto:pqc-replacement"]
    if own.get("recommendation"):
        replacement["recommendation"] = own["recommendation"]
    if own.get("mitigation"):
        replacement["mitigation"] = own["mitigation"]
    citation: Dict[str, Any] = {}
    if own.get("standards"):
        citation["ruleStandards"] = own["standards"]
        standards_map = _standards_map(own.get("standards-map"))
        if standards_map:
            citation["ruleStandardsMap"] = standards_map
    if own.get("description"):
        citation["ruleDescription"] = own["description"]
    cwes = _cwes(finding)
    if cwes:
        citation["cwe"] = cwes
    if props.get("crypto:pqc-source"):
        citation["classSource"] = props["crypto:pqc-source"]
    if not (citation.get("ruleStandards") or citation.get("cwe") or citation.get("classSource")):
        # Only the structured citations count: the description and the
        # message are the producer's prose and may name a document, so this
        # sentence claims nothing about them.
        citation["reason"] = "the producer lists no standards or CWE for this rule"
    other_rules: List[Dict[str, Any]] = []
    if merged:
        for other in merged_rules:
            if other == rule:
                continue
            fields = _own_fields(other, props, merged)
            standards_map = _standards_map(fields.pop("standards-map", None))
            entry: Dict[str, Any] = dict(fields)
            if standards_map:
                entry["standardsMap"] = standards_map
            if entry:
                other_rules.append({"rule": other, **entry})
    document: Dict[str, Any] = {
        "kind": kind,
        "algorithm": props.get("crypto:algorithm"),
        "use": use,
        "matters": matters,
        "replacement": replacement,
        "agility": props.get("crypto:agility"),
        "citation": citation,
        "otherRules": other_rules,
    }
    return {key: value for key, value in document.items() if value not in (None, {}, [])}
