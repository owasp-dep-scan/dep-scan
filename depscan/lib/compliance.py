"""The compliance benchmarks that apply to a scan's CBOM, and whether each
one was assessed.

The benchmarks themselves run in cdxgen's ``cdx-validate``, which dep-scan
does not call: this listing states, for each benchmark dep-scan knows of,
that it was not assessed by dep-scan and why, with the command that runs it
when one exists. The listing is the ``benchmarks`` array of the document
``depscan crypto --format json`` writes (:func:`depscan.lib.crypto_view.view`
builds it from :func:`cbom_benchmarks`); no other verb or report prints it.

Two benchmarks are listed. The CBOM minimum elements of Executive Order
14412 are not assessed because CISA has not published them and cdxgen has no
benchmark for them. cdxgen's interim ``cbom-completeness`` benchmark, which
scores a CBOM against the fields a CBOM needs while the minimum elements are
pending, exists in ``cdx-validate`` and is listed with the command that runs
it; dep-scan reports it as not assessed because it does not run it.
"""

from typing import Any, Dict, Iterable, List

CBOM_COMPLETENESS_COMMAND = "cdx-validate -i depscan.cbom.json --benchmark cbom-completeness"


def holds_crypto_assets(documents: Iterable[Any]) -> bool:
    """Whether any BOM document holds a cryptographic-asset component: the
    scan holds a CBOM only then. A BOM with no crypto component is not one,
    and a benchmark over it would have nothing to score."""
    for document in documents or []:
        if not isinstance(document, dict):
            continue
        for component in document.get("components") or []:
            if isinstance(component, dict) and component.get("type") == "cryptographic-asset":
                return True
    return False


def cbom_benchmarks(cbom_present: bool) -> List[Dict[str, Any]]:
    """The benchmark rows for a scan's CBOM. ``cbom_present`` says whether
    the scan holds a CBOM, that is whether its BOM documents carry a
    cryptographic asset (:func:`holds_crypto_assets`): a benchmark over a
    document the scan does not hold states that first."""
    if not cbom_present:
        reason = "the scan holds no CBOM, so the benchmark has no document to read"
        return [
            {
                "id": "cbom-minimum-elements",
                "title": "CBOM minimum elements (Executive Order 14412)",
                "document": "cbom",
                "status": "not-assessed",
                "reason": reason,
            },
            {
                "id": "cbom-completeness",
                "title": "CBOM completeness (interim, pending CISA CBOM minimum elements)",
                "document": "cbom",
                "status": "not-assessed",
                "reason": reason,
            },
        ]
    return [
        {
            "id": "cbom-minimum-elements",
            "title": "CBOM minimum elements (Executive Order 14412)",
            "document": "cbom",
            "status": "not-assessed",
            "reason": (
                "not assessed: the minimum elements CISA is to publish under Executive "
                "Order 14412 are not published yet, so cdxgen has no benchmark for them; "
                "this listing turns assessed the day one lands"
            ),
        },
        {
            "id": "cbom-completeness",
            "title": "CBOM completeness (interim, pending CISA CBOM minimum elements)",
            "document": "cbom",
            "status": "not-assessed",
            "reason": (
                "not assessed by dep-scan, which does not run cdx-validate: cdxgen's "
                "interim benchmark scores the CBOM and runs, from the scan directory that "
                f"holds depscan.cbom.json, with `{CBOM_COMPLETENESS_COMMAND}`"
            ),
        },
    ]
