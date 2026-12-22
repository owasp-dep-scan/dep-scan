"""A component with a CPE and no purl keeps a reference of its own.

cdxgen writes such a component for the Go standard library. A match the
search names with an empty ``matched_by`` is left out of the VDR and the
findings, so the rows have to name the component by its bom-ref.
"""

import pytest

from analysis_lib import search

CPE = "cpe:2.3:a:golang:go:1.22.0:*:*:*:*:*:*:*"
BOM_REF = "pkg:golang/stdlib@v1.22.0"


def _component(**extra):
    return {"name": "stdlib", "version": "v1.22.0", "cpe": CPE, **extra}


@pytest.mark.parametrize("search_order", ["pcu", "cpe"])
def test_serial_search_names_the_bom_ref(monkeypatch, search_order):
    def answer(term, **_kwargs):
        return [{"cve_id": "CVE-2025-0913", "matched_by": term}]

    monkeypatch.setattr(search, "search_by_any", answer)
    monkeypatch.setattr(search, "search_by_cpe_like", answer)

    rows = search.search_expanded(_component(**{"bom-ref": BOM_REF}), False, search_order)

    assert [r["matched_by"] for r in rows] == [BOM_REF]


def test_serial_search_leaves_a_component_without_a_reference_unnamed(monkeypatch):
    monkeypatch.setattr(
        search, "search_by_any", lambda term, **_kwargs: [{"matched_by": term}]
    )

    rows = search.search_expanded(_component(), False, "pcu")

    assert [r["matched_by"] for r in rows] == [""]


def test_batched_locator_carries_the_bom_ref():
    locator, ref = search._pkg_to_locator(_component(**{"bom-ref": BOM_REF}))

    assert (locator, ref) == ({"cpe": CPE}, BOM_REF)
