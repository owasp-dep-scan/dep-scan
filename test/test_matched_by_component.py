"""A component with no purl is matched, named and reported like any other.

cdxgen writes the Go standard library with a CPE, a bom-ref and no purl, and
third-party BOMs use refs that are no package URL at all. A match the search
names with an empty ``matched_by``, or with a ref the finding model cannot
carry, is left out of the findings.
"""

import json

import pytest

from analysis_lib import search
from analysis_lib.findings.vdr_write import annotate_component_identities
from analysis_lib.matchbasis import MatchBasisMap, basis_sentence
from analysis_lib.purls import IDENTITY_PROPERTY, component_identity
from analysis_lib.vex.csaf import build_csaf
from analysis_lib.vex.emit import validate
from depscan.lib.bom import export_bom
from depscan.lib.pipeline import _component_rows

CPE = "cpe:2.3:a:golang:go:1.22.0:*:*:*:*:*:*:*"
BOM_REF = "pkg:golang/stdlib@v1.22.0"
DERIVED = "pkg:generic/stdlib@v1.22.0"
URL = "https://github.com/madler/zlib/releases/download/v1.2.11/zlib.tar.gz"


def _component(**extra):
    return {"name": "stdlib", "version": "v1.22.0", "cpe": CPE, **extra}


def _row(term, cve="CVE-2025-0913"):
    return {
        "cve_id": cve,
        "matched_by": term,
        "purl_prefix": "pkg:golang/go",
        "source_data": {"cveMetadata": {"cveId": cve}},
    }


@pytest.mark.parametrize(
    ("component", "identity"),
    [
        ({"purl": "pkg:npm/a@1", "bom-ref": "ref-A"}, "pkg:npm/a@1"),
        (_component(**{"bom-ref": BOM_REF}), BOM_REF),
        (_component(**{"bom-ref": "ref-B"}), DERIVED),
        (_component(**{"bom-ref": "urn:uuid:1"}), DERIVED),
        (_component(), DERIVED),
        (
            {"name": "Std Lib", "group": "g", "version": "1?#@2", "cpe": CPE},
            "pkg:generic/g/Std%20Lib@1%3F%23%402",
        ),
        ({"name": "lib.rs"}, ""),
        ({"cpe": CPE}, ""),
    ],
)
def test_component_identity(component, identity):
    assert component_identity(component) == identity


@pytest.mark.parametrize("search_order", ["pcu", "cpe", "cpu"])
@pytest.mark.parametrize(("bom_ref", "identity"), [(BOM_REF, BOM_REF), ("ref-B", DERIVED)])
def test_serial_search_names_the_component(monkeypatch, search_order, bom_ref, identity):
    def answer(term, **_kwargs):
        return [_row(term)]

    monkeypatch.setattr(search, "search_by_any", answer)
    monkeypatch.setattr(search, "search_by_cpe_like", answer)

    rows = search.search_expanded(_component(**{"bom-ref": bom_ref}), False, search_order)

    assert [(r["matched_by"], r["match_via"]) for r in rows] == [(identity, "cpe")]


@pytest.fixture
def database(monkeypatch):
    """A database that answers every term, and records what was asked."""
    from vdb.lib import search as vdb_search

    asked = {"hydrated": [], "custom": []}

    def index(locators, **_kwargs):
        yield [{"locator": loc, "result_count": 1, "results": [{}]} for loc in locators]

    def hydrate(_conn, _hits, term):
        asked["hydrated"].append(term)
        return [_row(term)]

    def full(kind):
        def answer(term, **_kwargs):
            asked["custom"].append((kind, term))
            return [_row(term)]

        return answer

    monkeypatch.setattr(search, "search_packages_batched", index)
    monkeypatch.setattr(search, "get_cve_data_batched", hydrate)
    monkeypatch.setattr(search._vdb_db, "get", lambda **_kwargs: (None, None))
    monkeypatch.setattr(vdb_search, "CUSTOM_DATA_CACHE", [])
    for kind in ("purl_like", "cpe_like", "url"):
        monkeypatch.setattr(search, f"search_by_{kind}", full(kind))
    return asked


def test_batched_search_names_each_component_that_shares_a_term(database):
    one = _component(**{"bom-ref": "pkg:golang/stdlib@v1.22.0?a=1"})
    two = _component(**{"bom-ref": "pkg:golang/stdlib@v1.22.0?a=2"})

    rows = search.find_vulns_batched([one, two, dict(one)])

    assert [r["matched_by"] for r in rows] == [one["bom-ref"], two["bom-ref"]]
    assert database["hydrated"] == [CPE]
    assert {r["match_via"] for r in rows} == {"cpe"}
    rows[0]["source_data"]["cveMetadata"]["cveId"] = "changed"
    assert rows[1]["source_data"]["cveMetadata"]["cveId"] == "CVE-2025-0913"


def test_batched_search_names_both_spellings_of_one_purl(database):
    spelled = ["pkg:pypi/Django@3.2.0", "pkg:pypi/django@3.2.0"]

    rows = search.find_vulns_batched([{"purl": p, "version": "3.2.0"} for p in spelled])

    assert [r["matched_by"] for r in rows] == spelled
    assert len(database["hydrated"]) == 1


def test_batched_search_matches_a_url_only_component(database):
    component = {"name": "zlib", "version": "1.2.11", "url": URL}

    rows = search.find_vulns_batched([component])

    assert [(r["matched_by"], r["match_via"]) for r in rows] == [
        ("pkg:generic/zlib@1.2.11", "url")
    ]


def test_serial_url_search_names_the_component_and_not_the_purl_it_derived(monkeypatch):
    monkeypatch.setattr(
        search, "search_by_any", lambda _term, **_kwargs: [_row("pkg:github/madler/zlib")]
    )

    rows = search.search_expanded({"name": "zlib", "version": "1.2.11", "url": URL}, False, "pcu")

    assert [(r["matched_by"], r["match_via"]) for r in rows] == [
        ("pkg:generic/zlib@1.2.11", "url")
    ]


def test_both_paths_leave_a_component_with_no_identity_unnamed(database, monkeypatch):
    nameless = {"cpe": CPE}
    monkeypatch.setattr(search, "search_by_any", lambda term, **_kwargs: [_row(term)])

    batched = search.find_vulns_batched([nameless])
    serial = search.search_expanded(nameless, False, "pcu")

    assert [r["matched_by"] for r in batched] == [""] == [r["matched_by"] for r in serial]


def test_custom_data_re_searches_each_term_by_its_kind(database, monkeypatch):
    from vdb.lib import search as vdb_search

    monkeypatch.setattr(vdb_search, "CUSTOM_DATA_CACHE", [{"cve_id": "X"}])

    search.find_vulns_batched(
        [
            {"purl": "pkg:npm/a@1", "version": "1"},
            _component(),
            {"name": "zlib", "version": "1.2.11", "url": URL},
        ]
    )

    assert database["custom"] == [("purl_like", "pkg:npm/a@1"), ("cpe_like", CPE), ("url", URL)]
    assert database["hydrated"] == []


@pytest.mark.parametrize(
    ("via", "text"), [("cpe", "the component's CPE"), ("url", "the component's URL")]
)
def test_the_basis_says_how_a_cpe_or_url_row_answered(via, text):
    basis = MatchBasisMap()
    basis.add("CVE-1", BOM_REF, BOM_REF, "pkg:golang/go", via)

    stated = basis.get("CVE-1", BOM_REF)
    assert stated

    assert stated["match_via"] == [via]
    assert text in basis_sentence(stated)


def _bom(*components):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": list(components)}


def _vuln(ref):
    return {
        "id": "CVE-2025-0913",
        "bom-ref": f"CVE-2025-0913/{ref}",
        "affects": [{"ref": ref}],
        "ratings": [{"severity": "high"}],
        "description": "A flaw.",
        "detail": "A flaw.",
        "recommendation": "Update.",
    }


@pytest.mark.parametrize("csaf_version", ["2.0", "2.1"])
@pytest.mark.parametrize(
    ("bom_ref", "affects", "purl"),
    [(BOM_REF, BOM_REF, BOM_REF), ("ref-B", DERIVED, None)],
)
def test_csaf_names_a_component_with_no_purl(csaf_version, bom_ref, affects, purl):
    component = _component(**{"bom-ref": bom_ref})
    unaffected = {"name": "other", "version": "1", "bom-ref": "ref-C", "cpe": CPE}

    doc = build_csaf(_bom(component, unaffected), [_vuln(affects)], csaf_version=csaf_version)

    (product,) = doc["product_tree"]["full_product_names"]
    helper = product["product_identification_helper"]
    assert product["product_id"] == bom_ref
    assert helper["cpe"] == CPE
    if csaf_version == "2.1":
        assert helper.get("purls") == ([purl] if purl else None)
    else:
        assert helper.get("purl") == purl
    assert doc["vulnerabilities"][0]["product_status"] == {"under_investigation": [bom_ref]}
    assert validate(doc, csaf_version) == []


def test_csaf_warns_about_a_vulnerability_it_cannot_name(caplog):
    with caplog.at_level("WARNING"):
        doc = build_csaf(_bom(), [_vuln("pkg:npm/absent@1")])

    assert not doc.get("vulnerabilities")
    assert "Left 1 vulnerability(ies) out of the CSAF document" in caplog.text


def test_the_vdr_component_records_an_identity_that_is_not_its_bom_ref():
    plain = _component(**{"bom-ref": "ref-B"})
    purl_ref = _component(**{"bom-ref": BOM_REF})
    document = _bom(plain, purl_ref)

    assert annotate_component_identities(document, [_vuln(DERIVED), _vuln(BOM_REF)]) == 1
    assert plain["properties"] == [{"name": IDENTITY_PROPERTY, "value": DERIVED}]
    assert "purl" not in plain and "properties" not in purl_ref


def test_the_store_lists_the_component_under_the_same_identity(tmp_path):
    bom = _bom(_component(**{"bom-ref": "ref-B"}), {"name": "lib.rs", "type": "file"})
    (tmp_path / "sbom.cdx.json").write_text(json.dumps(bom), encoding="utf-8")

    rows = _component_rows(str(tmp_path), [{"role": "bom", "path": "sbom.cdx.json"}])

    assert [(r["purl"], r["bom_ref"]) for r in rows] == [(DERIVED, "ref-B")]


def test_the_written_vdr_leads_from_the_ref_back_to_the_component(tmp_path):
    vdr_file = tmp_path / "bom.vdr.json"
    bom = _bom(_component(**{"bom-ref": "ref-B"}))

    export_bom(bom, "7.0.0", [_vuln(DERIVED)], str(vdr_file))

    (component,) = json.loads(vdr_file.read_text(encoding="utf-8"))["components"]
    assert component["bom-ref"] == "ref-B"
    assert {"name": IDENTITY_PROPERTY, "value": DERIVED} in component["properties"]
