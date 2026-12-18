"""The crypto explanation of a ``why`` finding view.

Every claim here is read from the finding's own properties, which the
converters copy from the producers' records: cdxgen's post-quantum facts
(``cdx:crypto:pqc:*``, carried as ``crypto:pqc-*``), the audit pack's rule
mitigation and citations (``crypto:mitigation``, ``crypto:standards``), and
the producer's recommendation where it states one
(``crypto:recommendation``). This module keeps no table of rule text and
composes no advice: what it adds is the label that says which property a
value came from, and the sentence that says when no source document is
stated for the rule.

A finding of another category gets ``None``, and the ``why`` document then
carries no ``crypto`` block at all.
"""

from typing import Any, Dict, Optional


def _properties(finding: Dict[str, Any]) -> Dict[str, str]:
    values: Dict[str, str] = {}
    for prop in finding.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") and prop.get("value") not in (None, ""):
            values[str(prop["name"])] = str(prop["value"])
    return values


def crypto_document(finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The crypto block of a finding view, or ``None`` for a finding of
    another category. Every value is the producer's own; ``citation`` says
    which document the class or the rule comes from, and states plainly
    when the producer names none."""
    if finding.get("category") != "crypto":
        return None
    props = _properties(finding)
    kind = props.get("crypto.kind")
    algorithm = props.get("crypto:algorithm") or props.get("crypto:rule-source")
    use: Dict[str, Any] = {}
    if props.get("crypto:primitive"):
        use["primitive"] = props["crypto:primitive"]
    matters: Dict[str, Any] = {}
    if props.get("cdx-audit:message"):
        matters["ruleMessage"] = props["cdx-audit:message"]
    if props.get("crypto:pqc-class"):
        matters["pqcClass"] = props["crypto:pqc-class"]
    if props.get("crypto:cnsa-status"):
        matters["cnsaStatus"] = props["crypto:cnsa-status"]
    if props.get("crypto:pqc-transition"):
        matters["transition"] = props["crypto:pqc-transition"]
    if kind == "misuse" and not matters and finding.get("title"):
        # A producer weakness that states neither a rule message nor a
        # post-quantum fact: its own title is the statement of the problem.
        matters["title"] = str(finding["title"])
    replacement: Dict[str, Any] = {}
    if props.get("crypto:pqc-replacement"):
        replacement["migratesTo"] = props["crypto:pqc-replacement"]
    if props.get("crypto:recommendation"):
        replacement["recommendation"] = props["crypto:recommendation"]
    if props.get("crypto:mitigation"):
        replacement["mitigation"] = props["crypto:mitigation"]
    agility = props.get("crypto:agility")
    citation: Dict[str, Any] = {}
    if props.get("crypto:standards"):
        citation["ruleStandards"] = props["crypto:standards"]
    if props.get("crypto:pqc-source"):
        citation["classSource"] = props["crypto:pqc-source"]
    if not citation:
        citation["reason"] = "the producer states no source document for this rule"
    document: Dict[str, Any] = {
        "kind": kind,
        "algorithm": algorithm,
        "use": use,
        "matters": matters,
        "replacement": replacement,
        "agility": agility,
        "citation": citation,
    }
    return {key: value for key, value in document.items() if value not in (None, {}, [])}
