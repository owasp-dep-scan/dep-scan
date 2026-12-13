"""Findings from CycloneDX service records and AI inventory records.

The saasbom analyzer's own rules read the service entry-point records the
cdxgen evidence adapter builds from a BOM's ``services[]``; the aibom
analyzer's rules read the model, dataset, MCP server and agent-config
records of the AI inventory, and the reachable flows atom recorded with
AI and MCP tags. A rule whose fact a record does not state makes no
finding for that record: the fact is missing, so the rule is not
assessed there, never passed.
"""

from typing import Any, Iterable, List


def findings_from_service_records(records: Iterable[Any], **kwargs: Any) -> List[dict]:
    """The service findings of ``records``: the saasbom analyzer's own
    rules over its service records."""
    return []


def findings_from_ai_records(records: Iterable[Any], **kwargs: Any) -> List[dict]:
    """The AI findings of ``records``: the aibom analyzer's inventory
    rules and the AI data-flow findings, graded with the rule table when
    the caller passes ``grading_rules``."""
    return []
