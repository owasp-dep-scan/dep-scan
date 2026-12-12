"""Rendering of the crypto findings on a console.

The crypto findings of ``depscan.findings.json`` (category ``crypto``) come
from several producers: cdx-audit's ``cbom-security``, ``cbom-compliance``
and ``cbom-pqc`` packs, and the golem, rusi, kosi and dosai crypto reports.
This module renders them as one table, rule, producer, kind, severity,
grade, the assets with their locations, and the message, from the findings
dep-scan writes, so the console, ``depscan.txt`` and the ``depscan report``
verb show the rows the findings file holds. Nothing here runs a producer.
"""

from typing import Any, Dict, Iterable, List, Optional

from rich import box
from rich.markup import escape
from rich.table import Table

from depscan.lib.binary_review import grade_cell
from depscan.lib.supply_chain_review import _SEVERITY_ORDER, _packages, _property

#: The findings category the table lists.
CATEGORY = "crypto"

#: The table's title.
TABLE_TITLE = "Crypto Findings"

#: The caption prefix; the count follows it.
COUNT_CAPTION = "Crypto findings count"


def crypto_rows(findings: Optional[Iterable[Any]]) -> List[Dict[str, Any]]:
    """The findings of category ``crypto`` among ``findings``, most severe
    first, whichever producer reported them. Entries that are not objects
    are left out."""
    rows = [
        finding
        for finding in findings or []
        if isinstance(finding, dict) and finding.get("category") == CATEGORY
    ]
    return sorted(
        rows,
        key=lambda finding: (
            _SEVERITY_ORDER.get(str(finding.get("severity") or ""), 5),
            str(finding.get("rule") or ""),
        ),
    )


def _producer(finding: Dict[str, Any]) -> str:
    producer = finding.get("producer")
    return str(producer.get("name") or "") if isinstance(producer, dict) else ""


def _assets_and_locations(finding: Dict[str, Any]) -> str:
    """The identities of the assets a finding is about, then the files it
    is located in. The providing components are not listed: the table is
    about the algorithm or protocol, not the package that carries it."""
    return _packages({**finding, "components": []})


def crypto_table(rows: List[Dict[str, Any]]) -> Table:
    """The console table of the crypto findings; the caption counts the
    rows, so it is the number of crypto findings in the findings file."""
    table = Table(
        title=TABLE_TITLE,
        box=box.DOUBLE_EDGE,
        header_style="bold magenta",
        show_lines=True,
        min_width=150,
        caption=f"{COUNT_CAPTION}: {len(rows)}",
    )
    for header in (
        "Rule",
        "Producer",
        "Kind",
        "Severity",
        "Grade",
        "Asset(s) and location",
        "Message",
    ):
        table.add_column(
            header=header,
            vertical="top",
            overflow="fold" if header in ("Asset(s) and location", "Message") else "ellipsis",
        )
    for finding in rows:
        # The cells are text from the producers' reports, never markup.
        message = _property(finding, "cdx-audit:message") or str(finding.get("title") or "")
        table.add_row(
            escape(str(finding.get("rule") or "")),
            escape(_producer(finding)),
            escape(_property(finding, "crypto.kind")),
            escape(str(finding.get("severity") or "").upper()),
            escape(grade_cell(finding)),
            escape(_assets_and_locations(finding)),
            escape(message),
        )
    return table
