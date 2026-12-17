"""The compliance benchmarks dep-scan can run over a scan's documents,
and what each one needs.

The benchmarks themselves run in cdxgen's ``cdx-validate``; the listing
here states, for each benchmark dep-scan knows of, whether this scan
could be assessed against it and why not when it could not. The CBOM
minimum-elements benchmark of Executive Order 14412 is listed as not
assessed until CISA publishes the minimum elements and cdxgen ships the
benchmark for them; the verb that renders compliance reports reads this
module, so the listing and its reason are stated once.
"""

from typing import Any, Dict, List


def cbom_benchmarks(cbom_present: bool) -> List[Dict[str, Any]]:
    """The benchmark rows for a scan's CBOM. ``cbom_present`` says whether
    the scan wrote a CBOM at all: a benchmark over a document the scan
    does not hold states that first."""
    if not cbom_present:
        return [
            {
                "id": "cbom-minimum-elements",
                "title": "CBOM minimum elements (Executive Order 14412)",
                "document": "cbom",
                "status": "not-assessed",
                "reason": "the scan holds no CBOM, so the benchmark has no document to read",
            }
        ]
    return [
        {
            "id": "cbom-minimum-elements",
            "title": "CBOM minimum elements (Executive Order 14412)",
            "document": "cbom",
            "status": "not-assessed",
            "reason": (
                "not assessed until cdxgen ships the benchmark: the minimum elements "
                "CISA is to publish under Executive Order 14412 are not published yet, "
                "so cdxgen has no benchmark to run (the issue is filed when CISA "
                "publishes), and this listing turns assessed the day one lands"
            ),
        }
    ]
