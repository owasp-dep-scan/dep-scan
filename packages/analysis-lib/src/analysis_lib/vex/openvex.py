"""The OpenVEX 0.2.0 document of findings.

One statement per finding: the vulnerability named by its advisory id, the
products named by their package URLs, and the status, justification,
impact or action statement :func:`analysis_lib.vex.status.vex_status`
returns. The how of every statement, the evidence ids and producers of a
generated one or the person and date of a decided one, travels as the
statement's ``status_notes``, because the OpenVEX statement object carries
no free-text field of its own and the schema refuses one; the ``--vex``
reader reads the notes back as the decision's detail.

A finding that names no package is left out and counted, and so is none of
the others: ``resolved_with_pedigree`` stands here as the evidence table's
statement with the decision named in the notes, because an OpenVEX
``fixed`` statement would repeat an unverified pedigree as fact. The
document validates against the OpenVEX 0.2.0 schema bundled beside the
CSAF ones; :func:`validate` runs that check without the network.
"""

import json
from collections import Counter
from importlib import resources
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from jsonschema import Draft202012Validator, FormatChecker

from analysis_lib.findings.decisions import TriageEntry
from analysis_lib.purls import comparable_purl
from analysis_lib.vex.status import DecisionLookup, decision_of, vex_status

#: The OpenVEX context the 0.2.0 documents name.
CONTEXT = "https://openvex.dev/ns/v0.2.0"

_SCHEMA_FILE = "openvex_0.2.0_json_schema.json"


def load_schema() -> Dict[str, Any]:
    """The bundled OpenVEX 0.2.0 schema."""
    with resources.files("analysis_lib.vex.data").joinpath(_SCHEMA_FILE).open("r") as handle:
        return json.load(handle)


def validate(document: Dict[str, Any]) -> List[str]:
    """The schema errors of an OpenVEX document, empty when it validates."""
    validator = Draft202012Validator(load_schema(), format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(document), key=lambda error: list(error.path))
    return [
        f"{'/'.join(str(part) for part in error.path) or '<doc>'}: {error.message}"
        for error in errors
    ]


def build_openvex_vex(
    findings: Iterable[Mapping[str, Any]],
    *,
    decisions: Optional[DecisionLookup] = None,
    author: str = "OWASP dep-scan",
    timestamp: str,
    document_id: str,
) -> Tuple[Dict[str, Any], Dict[str, int]]:
    """The OpenVEX document of the findings, and the statement counts.

    ``findings`` are finding documents, the shape the findings document and
    the saved scan publish. ``decisions`` maps an (advisory, comparable
    purl) pair to the triage decision that selects it, the winner the
    decisions application chose; one id names every version of one package
    an advisory hits, so the pair is what names the finding a decision
    decided. A finding the map does not name that carries a saved
    ``triage`` object is stated through that decision, and the rest follow
    the evidence table.
    ``author`` names the document's author, ``timestamp`` is the generation
    time and ``document_id`` the IRI that names the document, which the
    caller derives from the scan so two documents of one scan share it.

    Findings that state the same thing - one advisory on one package that
    two units of a workspace both declare, whose ids and evidence agree -
    share one statement with their products merged, which the schema's
    unique statements want and the reader takes back as one decision per
    product.

    The statement counts are keyed by the OpenVEX status names, plus
    ``without_purl``.
    """
    statements: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
    counts: Counter = Counter()
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        purls = [str(purl) for purl in finding.get("components") or []]
        if not purls:
            counts["without_purl"] += 1
            continue
        finding_id = str(finding.get("id") or "")
        rule = str(finding.get("rule") or "")
        lookup = decisions or {}
        decision = None
        for purl in finding.get("components") or []:
            key = (rule, comparable_purl(str(purl)))
            if key in lookup:
                decision = lookup[key]
                break
        status = vex_status(dict(finding), decision or decision_of(dict(finding)))
        counts[status.openvex_status] += 1
        statement: Dict[str, Any] = {
            "vulnerability": {"name": str(finding.get("rule") or finding_id)},
            "status": status.openvex_status,
            "products": [{"@id": purl} for purl in purls],
        }
        if status.openvex_justification:
            statement["justification"] = status.openvex_justification
        if status.openvex_impact_statement:
            statement["impact_statement"] = status.openvex_impact_statement
        if status.openvex_action_statement:
            statement["action_statement"] = status.openvex_action_statement
        notes = status.cyclonedx.get("detail")
        if notes:
            statement["status_notes"] = str(notes)
        if status.from_decision and isinstance(decision, TriageEntry) and decision.created:
            statement["timestamp"] = decision.created
        elif timestamp:
            statement["timestamp"] = timestamp
        key = tuple(
            sorted(
                (key, json.dumps(value, sort_keys=True))
                for key, value in statement.items()
                if key != "products"
            )
        )
        merged = statements.get(key)
        if merged is None:
            statements[key] = statement
        else:
            seen = {product["@id"] for product in merged["products"]}
            merged["products"].extend(
                product for product in statement["products"] if product["@id"] not in seen
            )
    document: Dict[str, Any] = {
        "@context": CONTEXT,
        "@id": document_id,
        "author": author,
        "timestamp": timestamp,
        "version": 1,
        "statements": list(statements.values()),
    }
    return document, dict(counts)
