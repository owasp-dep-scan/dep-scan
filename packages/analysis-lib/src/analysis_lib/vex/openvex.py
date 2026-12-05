"""The OpenVEX 0.2.0 document of findings.

One statement per finding: the vulnerability named by its advisory id, the
products named by their package URLs, and the status, justification,
impact or action statement :func:`analysis_lib.vex.status.vex_status`
returns. The how of every statement, the evidence ids and producers of a
generated one or the person and date of a decided one, travels as the
statement's ``status_notes``, because the OpenVEX statement object carries
no free-text field of its own and the schema refuses one; the ``--vex``
reader reads the notes back as the decision's detail. Every generated
statement's notes start with the ``depscan:generated`` marker, even when
nothing follows it, so a reader takes no decision from it, and a statement whose CycloneDX justification
is one several values share carries the exact value on a notes line, so
the round trip does not narrow it.

Every timestamp the document carries is RFC 3339 UTC with the ``Z``
suffix, whatever shape the decision's recorded date came in; a value that
does not parse is refused rather than copied. A finding that names no
package is left out and counted, and so is none of the others:
``resolved_with_pedigree`` stands here as the evidence table's statement,
marked as generated, with the decision named in the notes, because an
OpenVEX ``fixed`` statement would repeat an unverified pedigree as fact. A
decided statement carries the date the decision was made as its
timestamp, and no timestamp when the decision recorded none, because the
generation time is not when anyone decided. The document
validates against the OpenVEX 0.2.0 schema bundled beside the CSAF ones;
:func:`validate` runs that check, the date-time formats included, without
the network.
"""

import json
import re
from collections import Counter
from datetime import datetime, timezone
from importlib import resources
from typing import Any, Dict, Iterable, List, Mapping, Tuple

from jsonschema import Draft202012Validator, FormatChecker

from analysis_lib.findings.decisions import TriageEntry, to_utc_timestamp
from analysis_lib.vex.status import (
    JUSTIFICATION_NOTE_PREFIX,
    OPENVEX_JUSTIFICATION,
    decision_of,
    generated_notes,
    vex_status,
)

#: The OpenVEX context the 0.2.0 documents name.
CONTEXT = "https://openvex.dev/ns/v0.2.0"

_SCHEMA_FILE = "openvex_0.2.0_json_schema.json"

#: The RFC 3339 date-time shape, the one form the schema's ``date-time``
#: format names.
_RFC3339 = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$"
)


def load_schema() -> Dict[str, Any]:
    """The bundled OpenVEX 0.2.0 schema."""
    with resources.files("analysis_lib.vex.data").joinpath(_SCHEMA_FILE).open("r") as handle:
        return json.load(handle)


def normalise_timestamp(value: Any) -> str:
    """The timestamp as the document carries it: RFC 3339, UTC, with the
    ``Z`` suffix. A date without a time, a zone-less time or any other
    value the shape refuses raises, because a timestamp that says less
    than the moment it names is a bug, not a style choice."""
    text = str(value or "").strip().replace(" ", "T")
    if text.endswith(("z", "Z")):
        text = text[:-1] + "Z"
    if not _RFC3339.match(text):
        raise ValueError(f"{value!r} is not an RFC 3339 date-time")
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        raise ValueError(f"{value!r} carries no UTC offset")
    utc = parsed.astimezone(timezone.utc)
    if utc.microsecond:
        fraction = f"{utc.microsecond:06d}".rstrip("0")
        return utc.strftime("%Y-%m-%dT%H:%M:%S") + "." + fraction + "Z"
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def _timestamp_errors(document: Dict[str, Any]) -> List[str]:
    """The date-time violations of the document's timestamps. The
    ``jsonschema`` format checker only checks ``date-time`` when an
    rfc3339 parser is installed, which it need not be, so the check runs
    here where the schema's formats are the document's own."""
    errors: List[str] = []
    for path, value in (
        ("timestamp", document.get("timestamp")),
        *[
            (f"statements/{index}/timestamp", statement.get("timestamp"))
            for index, statement in enumerate(document.get("statements") or [])
            if isinstance(statement, dict)
        ],
    ):
        if not isinstance(value, str) or not value:
            continue
        try:
            normalise_timestamp(value)
        except ValueError as exc:
            errors.append(f"{path}: {exc}")
    return errors


def validate(document: Dict[str, Any]) -> List[str]:
    """The schema errors of an OpenVEX document, empty when it validates.
    The ``date-time`` formats are checked whether or not the jsonschema
    format checker has an RFC 3339 parser behind it."""
    validator = Draft202012Validator(load_schema(), format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(document), key=lambda error: list(error.path))
    messages = [
        f"{'/'.join(str(part) for part in error.path) or '<doc>'}: {error.message}"
        for error in errors
    ]
    return sorted(messages + _timestamp_errors(document))


def build_openvex_vex(
    findings: Iterable[Mapping[str, Any]],
    *,
    author: str = "OWASP dep-scan",
    timestamp: str,
    document_id: str,
) -> Tuple[Dict[str, Any], Dict[str, int]]:
    """The OpenVEX document of the findings, and the statement counts.

    ``findings`` are finding documents, the shape the findings document and
    the saved scan publish. Each finding is stated through the decision its
    own ``triage`` object carries, the one the decisions application wrote
    on it, and through the evidence table when it carries none; a decision
    never reaches past the finding it decided, so two copies of one package
    keep their own statements.
    ``author`` names the document's author, ``timestamp`` is the generation
    time and ``document_id`` the IRI that names the document, which the
    caller derives from the scan so two documents of one scan share it.
    Every timestamp is normalised to RFC 3339 UTC.

    Findings that state the same thing - one advisory on one package that
    two units of a workspace both declare, whose ids and evidence agree -
    share one statement with their products merged, which the schema's
    unique statements want and the reader takes back as one decision per
    product.

    The statement counts are keyed by the OpenVEX status names, plus
    ``without_purl``.
    """
    timestamp = normalise_timestamp(timestamp)
    statements: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
    counts: Counter = Counter()
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        purls = list(dict.fromkeys(str(purl) for purl in finding.get("components") or []))
        if not purls:
            counts["without_purl"] += 1
            continue
        finding_id = str(finding.get("id") or "")
        decision = decision_of(dict(finding))
        status = vex_status(dict(finding), decision)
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
        decided = status.openvex_from_decision
        notes = str(
            status.openvex_notes
            if status.openvex_notes is not None
            else status.cyclonedx.get("detail") or ""
        )
        justification = status.cyclonedx.get("justification")
        if (
            not status.openvex_generated
            and justification
            and status.openvex_justification
            and OPENVEX_JUSTIFICATION.get(justification) == status.openvex_justification
        ):
            # Several CycloneDX justifications share this one OpenVEX
            # value; the exact value travels on the notes line, so a read
            # back states what was stated, not the shared mapping's guess.
            line = JUSTIFICATION_NOTE_PREFIX + str(justification)
            notes = f"{notes}; {line}" if notes else line
        if not decided:
            # Every generated statement carries the marker, notes or not,
            # so a reader never takes the table's status for a decision.
            statement["status_notes"] = generated_notes(notes)
        elif notes:
            statement["status_notes"] = notes
        created = (
            to_utc_timestamp(decision.created)
            if decided and isinstance(decision, TriageEntry) and decision.created
            else None
        )
        if created:
            statement["timestamp"] = created
        elif not decided:
            statement["timestamp"] = timestamp
        # A decision without a recorded date carries no statement
        # timestamp: the generation time is not when the person decided,
        # and a reader would take it back as the decision's date.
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
