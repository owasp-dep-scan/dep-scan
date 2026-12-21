"""The match basis a finding carries: the purl the vulnerability database
was asked for, the prefixes of every stored row that answered, and how.

The synthetic database is built with vdb's own source, the way
test_db_coverage builds it. The search runs over test/data/bom-match-basis.json,
a trimmed recording of cdxgen master over a project with a Conan file and a
PyPI requirement, plus the mixed-case npm component JSONStream, copied
verbatim from an older recorded cdxgen BOM because current cdxgen lowercases
npm and PyPI names itself and so never emits a spelling that needs the
database's own name fold. The Conan recipes show the identity table: openssl
maps to one generic locator, zlib to three, two of which hold the advisory.

Each finding names the purl the BOM spells as ``matched_by``, the sorted
prefixes of the rows that answered as ``purl_prefixes`` and how they
answered as ``match_via``; a VDR written from the scan carries the same
basis as its ``depscan:matched-by`` property; a finding with no basis behind
it carries none of the fields rather than an invented one. The saved-scan
tests write a scan directory from the real analysis result and read it back
through ``depscan why``, the HTML report, ``depscan diff`` and the MCP
server.
"""

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from analysis_lib.matchbasis import MatchBasisMap
from analysis_lib.packages import get_pkg_list
from test.scan_fixtures import Dep, Project, ScanFixture

BOM_FILE = Path(__file__).parent / "data" / "bom-match-basis.json"

NPM_PURL = "pkg:npm/JSONStream@1.3.5"
PYPI_PURL = "pkg:pypi/zope-interface@5.0.0"
OPENSSL_PURL = "pkg:conan/openssl@3.0.5"
ZLIB_PURL = "pkg:conan/zlib@1.2.11"
ALL_PURLS = {NPM_PURL, PYPI_PURL, OPENSSL_PURL, ZLIB_PURL}


def _advisory(advisory_id, cve, packages, versions, fixed):
    return {
        "id": advisory_id,
        "modified": "2024-01-01T00:00:00Z",
        "published": "2024-01-01T00:00:00Z",
        "aliases": [cve],
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": fixed}],
                    }
                ],
                "versions": versions,
            }
            for ecosystem, name in packages
        ],
    }


ADVISORIES = [
    # One advisory for the npm and the PyPI component: the two affects refs
    # of one advisory, which the analysis merges into one VDR entry.
    _advisory(
        "GHSA-test-shared",
        "CVE-2024-0001",
        [("npm", "jsonstream"), ("PyPI", "zope-interface")],
        ["1.3.5", "5.0.0"],
        "9.0.0",
    ),
    # Stored under the generic purl the identity table maps the Conan
    # openssl recipe to; the recipe itself has no rows of its own.
    _advisory(
        "GHSA-test-generic-openssl", "CVE-2024-0003", [("generic", "openssl")], ["3.0.5"], "3.0.6"
    ),
    # Stored under two of the three locators the table maps zlib to.
    _advisory(
        "GHSA-test-zlib",
        "CVE-2024-0009",
        [("generic", "zlib"), ("generic", "madler/zlib")],
        ["1.2.11"],
        "1.2.12",
    ),
]


@pytest.fixture
def complete_db_env(tmp_path, monkeypatch):
    """A complete (non-shard) synthetic database connected as the main one,
    with npm, pypi and generic rows and no other type."""
    from vdb.lib import config, db as db_lib, shard_store
    from vdb.lib.osv import OSVSource

    home = tmp_path.resolve() / "vdb-home"
    home.mkdir()
    monkeypatch.setenv("VDB_HOME", str(home))
    monkeypatch.setattr(config, "DATA_DIR", str(home))
    db_file = os.path.join(str(home), "data.vdb7")
    index_file = os.path.join(str(home), "data.index.vdb7")
    db_lib.reset_connections()
    db_lib.get(db_file, index_file)
    db_lib.clear_all()
    osv = OSVSource()
    osv.db_conn, osv.index_conn = db_lib.get(db_file, index_file)
    for advisory in ADVISORIES:
        vulns = osv.convert(advisory)
        assert vulns, f"fixture setup failed: {advisory['id']} converted to nothing"
        osv.store(vulns)
    db_lib.optimize_and_close_all()
    db_lib.reset_connections()
    with open(os.path.join(str(home), "vdb.meta"), "w", encoding="utf-8") as fh:
        json.dump(
            {
                "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "cve_data_count": 0,
                "cve_index_count": 0,
                "include_metadata": False,
                "sources": ["OSVSource"],
            },
            fh,
        )
    monkeypatch.setattr(config, "VDB_BIN_FILE", db_file)
    monkeypatch.setattr(config, "VDB_BIN_INDEX", index_file)
    monkeypatch.setattr(config, "VDB_METADATA_FILE", str(home / "vdb.meta"))
    monkeypatch.setattr(config, "VDB_SHARDS_DIR", str(home / "shards"))
    db_lib.reset_connections()
    db_lib.get(db_file, index_file)
    shard_store.reset()
    yield home
    db_lib.reset_connections()
    shard_store.reset()


@pytest.fixture
def scan_result(complete_db_env):
    """The matching stage's result over the recorded BOM, with the findings
    and the entries the scan would write."""
    from analysis_lib import VdrAnalysisKV
    from analysis_lib.vdr import VDRAnalyzer

    pkg_list, _lifecycles = get_pkg_list(str(BOM_FILE))
    assert {pkg["purl"] for pkg in pkg_list} == ALL_PURLS
    options = VdrAnalysisKV(
        "bom",
        [],
        pkg_aliases={},
        purl_aliases={},
        suggest_mode=False,
        scoped_pkgs={},
        no_vuln_table=True,
        bom_file=str(BOM_FILE),
        pkg_list=pkg_list,
        logger=None,
        producer_version="7.0.0.dev0",
    )
    return VDRAnalyzer(vdr_options=options).process()


def _finding_for(result, purl):
    return next(f for f in result.findings if purl in (f.get("components") or []))


def test_each_component_carries_the_basis_of_its_match(scan_result):
    """The mixed-case npm component names its BOM spelling as matched_by and
    the folded row as the one that answered; the Conan recipes name the
    generic locators the identity table maps them to; the PyPI component,
    spelled the way the database stores it, is a direct match."""
    npm = _finding_for(scan_result, NPM_PURL)
    assert npm["matched_by"] == NPM_PURL
    assert npm["purl_prefixes"] == ["pkg:npm/jsonstream"]
    assert npm["match_via"] == ["folded"]
    pypi = _finding_for(scan_result, PYPI_PURL)
    assert pypi["matched_by"] == PYPI_PURL
    assert pypi["purl_prefixes"] == ["pkg:pypi/zope-interface"]
    assert pypi["match_via"] == ["direct"]
    openssl = _finding_for(scan_result, OPENSSL_PURL)
    assert openssl["matched_by"] == OPENSSL_PURL
    assert openssl["purl_prefixes"] == ["pkg:generic/openssl"]
    assert openssl["match_via"] == ["identity-table"]


def test_a_component_answered_under_several_locators_names_every_one(scan_result):
    """The zlib recipe is answered by both rows its advisory is stored
    under. The finding names both, sorted, and the list does not depend on
    the order the database returned its rows in."""
    zlib = _finding_for(scan_result, ZLIB_PURL)
    assert zlib["matched_by"] == ZLIB_PURL
    assert zlib["purl_prefixes"] == ["pkg:generic/madler/zlib", "pkg:generic/zlib"]
    assert zlib["match_via"] == ["identity-table"]
    # One finding for the pair, not one per row.
    assert [f["id"] for f in scan_result.findings].count(zlib["id"]) == 1


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
def test_the_prefixes_do_not_depend_on_the_row_order(order):
    """The basis map sorts and de-duplicates, so either order of the same
    rows (and a repeated row) states the same basis."""
    rows = [
        ("pkg:conan/zlib@1.2.11", "pkg:generic/zlib"),
        ("pkg:conan/zlib@1.2.11", "pkg:generic/madler/zlib"),
    ]
    basis = MatchBasisMap()
    for index in (*order, order[0]):
        matched_by, prefix = rows[index]
        basis.add("CVE-2024-0009", matched_by, matched_by, prefix)
    assert basis.get("CVE-2024-0009", "pkg:conan/zlib@1.2.11") == {
        "matched_by": "pkg:conan/zlib@1.2.11",
        "purl_prefixes": ["pkg:generic/madler/zlib", "pkg:generic/zlib"],
        "match_via": ["identity-table"],
    }
    assert basis.get("CVE-2024-0009", "pkg:conan/other@1") is None


def test_the_ways_a_row_can_answer_are_named():
    """Each way the search reaches a row is told apart: the component's own
    prefix, a fold of it, and the identity table."""
    from analysis_lib.matchbasis import via_of

    assert via_of("pkg:npm/lodash@4.17.21", "pkg:npm/lodash") == "direct"
    assert via_of("pkg:npm/Lodash@4.17.21", "pkg:npm/lodash") == "folded"
    assert via_of("pkg:pypi/Zope.Interface@5.0.0?extension=whl", "pkg:pypi/zope-interface") == (
        "folded"
    )
    assert via_of("pkg:conan/openssl@3.0.5", "pkg:generic/openssl") == "identity-table"
    # A conan recipe the table does not map is never called a table match.
    assert via_of("pkg:conan/no-such-recipe@1", "pkg:generic/no-such-recipe") == "folded"


def test_the_basis_changes_no_id_and_validates(scan_result):
    """The id stays the line-free fingerprint of the (advisory, component)
    pair, and every finding validates against the published schema with
    the basis fields present."""
    from analysis_lib.findings.fingerprint import finding_fingerprint
    from analysis_lib.findings.schemas import validate

    assert len(scan_result.findings) == 4
    for finding in scan_result.findings:
        assert finding["id"] == finding_fingerprint(
            finding["category"], finding["rule"], finding["components"]
        )
        validate("finding", finding)


def _rendered(scan_result):
    from analysis_lib.findings.vdr_write import render_entries

    return render_entries(scan_result.pkg_vulnerabilities, scan_result.findings)


def _basis_property(entry):
    from analysis_lib.findings.vdr_write import MATCHED_BY_PROPERTY

    prop = next(p for p in entry["properties"] if p.get("name") == MATCHED_BY_PROPERTY)
    return json.loads(prop["value"])


def test_the_vdr_carries_the_basis_as_a_property(scan_result):
    """Each rendered entry states the basis per affected component as its
    depscan:matched-by property, since CycloneDX gives affects entries no
    place of their own to carry it."""
    by_ref = {}
    for entry in _rendered(scan_result):
        by_ref.update(_basis_property(entry))
    assert by_ref == {
        NPM_PURL: {"purlPrefixes": ["pkg:npm/jsonstream"], "via": ["folded"]},
        PYPI_PURL: {"purlPrefixes": ["pkg:pypi/zope-interface"], "via": ["direct"]},
        OPENSSL_PURL: {"purlPrefixes": ["pkg:generic/openssl"], "via": ["identity-table"]},
        ZLIB_PURL: {
            "purlPrefixes": ["pkg:generic/madler/zlib", "pkg:generic/zlib"],
            "via": ["identity-table"],
        },
    }


def test_two_components_of_one_advisory_are_one_vdr_entry_with_two_bases(scan_result):
    """The npm and the PyPI component are hit by one advisory. The analysis
    merges them into one entry with two affects refs, and the property of
    that entry keeps each component's own basis."""
    shared = [e for e in _rendered(scan_result) if e["id"] == "CVE-2024-0001"]
    assert len(shared) == 1
    assert {a["ref"] for a in shared[0]["affects"]} == {NPM_PURL, PYPI_PURL}
    basis = _basis_property(shared[0])
    assert basis[NPM_PURL]["via"] == ["folded"]
    assert basis[PYPI_PURL]["via"] == ["direct"]


def test_the_written_vdr_entry_drops_the_transient_fields_but_keeps_the_property(scan_result):
    """The entries the scan writes have the transient match fields removed
    with the other transient fields, while the property stays."""
    from analysis_lib.findings.vdr_write import render_entries
    from analysis_lib.merge import remove_extra_metadata

    written = remove_extra_metadata(scan_result.pkg_vulnerabilities)
    for entry in written:
        for key in ("matched_by", "purl_prefix", "match_via"):
            assert key not in entry
    rendered = render_entries(written, scan_result.findings)
    zlib = next(e for e in rendered if ZLIB_PURL in {a.get("ref") for a in e.get("affects") or []})
    assert _basis_property(zlib)[ZLIB_PURL]["purlPrefixes"] == [
        "pkg:generic/madler/zlib",
        "pkg:generic/zlib",
    ]


def _why_document(scan_result, scan_dir, purl, findings=None):
    """``depscan why`` of the finding of one component, as the document
    and the text the verb prints."""
    from depscan.lib import why, why_render

    entry = next(
        e
        for e in scan_result.pkg_vulnerabilities
        if purl in {a.get("ref") for a in e.get("affects") or []}
    )
    result = SimpleNamespace(
        reports_dir=str(scan_dir),
        handle=None,
        manifest={},
        findings=findings if findings is not None else scan_result.findings,
        vulnerabilities=[],
        types=[SimpleNamespace(vulnerabilities=[entry])],
    )
    ctx = why.Context(result, None)
    ctx._placed = []
    ctx.need_store = lambda fact: False
    finding = dict(_finding_for(scan_result, purl))
    body = why.why_finding(
        ctx, {"kind": "finding", "handle": finding["id"], "matched": "id", **finding}
    )
    document = {
        "kind": "finding",
        "scan": None,
        "scanDir": str(scan_dir),
        "query": finding["id"],
        **body,
        "notAssessed": ctx.not_assessed,
    }
    text = "\n".join(
        f"# {section.title}\n" + "\n".join(section.lines)
        for section in why_render.sections(document)
    )
    return document, text


def test_why_explains_the_basis(scan_result, tmp_path):
    """``depscan why`` on a matched finding states what the database was
    asked and which rows answered, and how."""
    document, text = _why_document(scan_result, tmp_path, ZLIB_PURL)
    assert document["advisory"]["matchBasis"] == {
        "matchedBy": ZLIB_PURL,
        "purlPrefixes": ["pkg:generic/madler/zlib", "pkg:generic/zlib"],
        "via": ["identity-table"],
    }
    assert (
        "Matched as pkg:conan/zlib@1.2.11, answered by the rows at "
        "pkg:generic/madler/zlib, pkg:generic/zlib (the C/C++ recipe identity table)."
    ) in text
    assert not [n for n in document["notAssessed"] if n["fact"] == "the basis of the match"]


def test_why_says_when_the_scan_records_no_basis(scan_result, tmp_path):
    """A findings file written before the basis was recorded carries none
    of the fields; ``why`` says so rather than inventing one."""
    from analysis_lib.matchbasis import NO_BASIS_REASON

    stripped = [
        {k: v for k, v in f.items() if k not in ("matched_by", "purl_prefixes", "match_via")}
        for f in scan_result.findings
    ]
    from depscan.lib import why

    ctx = why.Context(
        SimpleNamespace(
            reports_dir=str(tmp_path),
            handle=None,
            manifest={},
            findings=stripped,
            vulnerabilities=[],
            types=[],
        ),
        None,
    )
    assert why._match_basis(ctx, stripped[0]) is None
    # Positive control: a finding that carries its basis adds no note.
    ctx.not_assessed = []
    assert why._match_basis(ctx, scan_result.findings[0]) is not None
    assert not ctx.not_assessed
    ctx.not_assessed = []
    assert why._match_basis(ctx, stripped[0]) is None
    assert any(entry["reason"] == NO_BASIS_REASON for entry in ctx.not_assessed)


def test_a_finding_without_a_basis_carries_none_of_the_fields():
    """A producer finding (nothing behind it but the producer's record)
    leaves all three fields out of the document entirely, and one built
    with a basis carries it."""
    from analysis_lib.findings.build import finding_from_entry

    vuln = {
        "id": "CVE-2024-0101",
        "bom-ref": "CVE-2024-0101/pkg:pypi/requests@2.32.1",
        "affects": [{"ref": "pkg:pypi/requests@2.32.1"}],
        "ratings": [{"severity": "high", "score": 8.1, "method": "CVSSv31"}],
    }
    finding = finding_from_entry(vuln, "pkg:pypi/requests@2.32.1", producer_version="7")
    document = finding.to_dict()
    for key in ("matched_by", "purl_prefixes", "match_via"):
        assert key not in document
    basis = {
        "matched_by": "pkg:pypi/Requests@2.32.1",
        "purl_prefixes": ["pkg:pypi/requests"],
        "match_via": ["folded"],
    }
    finding = finding_from_entry(
        vuln, "pkg:pypi/Requests@2.32.1", producer_version="7", match_basis=basis
    )
    document = finding.to_dict()
    assert document["matched_by"] == "pkg:pypi/Requests@2.32.1"
    assert document["purl_prefixes"] == ["pkg:pypi/requests"]
    assert document["match_via"] == ["folded"]


def test_a_fuzzy_match_restores_the_component_purl_and_says_so(complete_db_env):
    """The fuzzy search asks the database for an alternative term built from
    the vendor and name, and the rows name that term. The finding links to
    the component, so the rows are put back on the component's purl, and
    ``match_via`` records that the fuzzy search found them."""
    from analysis_lib.search import search_expanded

    pkg = {
        "purl": "pkg:conan/nomatch@3.0.5",
        "name": "pkg:generic/openssl",
        "version": "3.0.5",
        "vendor": "",
    }
    # Positive control: without the fuzzy search the component has no rows.
    assert not search_expanded(pkg, False, "", None, None)
    rows = search_expanded(pkg, True, "", None, None)
    assert rows
    assert {r["matched_by"] for r in rows} == {"pkg:conan/nomatch@3.0.5"}
    assert {r["match_via"] for r in rows} == {"fuzzy"}
    assert {r["purl_prefix"] for r in rows} == {"pkg:generic/openssl"}
    basis = MatchBasisMap()
    for row in rows:
        basis.add(
            row["cve_id"],
            row["matched_by"],
            row["matched_by"],
            row["purl_prefix"],
            row["match_via"],
        )
    assert basis.get("CVE-2024-0003", "pkg:conan/nomatch@3.0.5") == {
        "matched_by": "pkg:conan/nomatch@3.0.5",
        "purl_prefixes": ["pkg:generic/openssl"],
        "match_via": ["fuzzy"],
    }


# --- the saved scan: the report, the diff and the MCP server ------------------------


def _saved_scan(path, scan_result, *, with_basis=True):
    """A scan directory written from the real analysis result: the real
    entries and findings of the recorded BOM, with the basis fields on the
    findings or taken off them."""
    from analysis_lib.merge import remove_extra_metadata

    fixture = ScanFixture(path)
    fixture.project(
        Project(
            unit=None,
            project_type="js",
            token="app",
            root="app",
            components=[Dep(purl) for purl in sorted(ALL_PURLS)],
            direct=sorted(ALL_PURLS),
        )
    )
    fixture.vulns = remove_extra_metadata(scan_result.pkg_vulnerabilities)
    findings = [dict(f) for f in scan_result.findings]
    if not with_basis:
        for finding in findings:
            for key in ("matched_by", "purl_prefixes", "match_via"):
                finding.pop(key, None)
    fixture.vuln_findings = findings
    return fixture.write()


def test_the_saved_scan_validates_and_keeps_the_fields(scan_result, tmp_path):
    from analysis_lib.findings.schemas import validate

    scan_dir = _saved_scan(tmp_path / "with", scan_result)
    document = json.loads((scan_dir / "depscan.findings.json").read_text(encoding="utf-8"))
    for finding in document["findings"]:
        validate("finding", finding)
    zlib = next(f for f in document["findings"] if ZLIB_PURL in f["components"])
    assert zlib["purl_prefixes"] == ["pkg:generic/madler/zlib", "pkg:generic/zlib"]


def _render_html(scan_dir, tmp_path):
    from depscan.lib import report as report_lib

    out = tmp_path / "depscan.html"
    assert report_lib.run_report_command([str(scan_dir), "--format", "html", "-o", str(out)]) == 0
    return out.read_text(encoding="utf-8")


def test_the_html_detail_states_the_basis(scan_result, tmp_path):
    """The finding detail of the HTML report words the basis as ``why``
    does, for every locator that answered."""
    html = _render_html(_saved_scan(tmp_path / "with", scan_result), tmp_path)
    assert (
        "Matched as pkg:conan/zlib@1.2.11, answered by the rows at "
        "pkg:generic/madler/zlib, pkg:generic/zlib (the C/C++ recipe identity table)."
    ) in html
    assert (
        "Matched as pkg:npm/JSONStream@1.3.5, answered by the rows at pkg:npm/jsonstream" in html
    )
    assert "no match basis" not in html


def test_the_html_and_why_word_a_missing_basis_alike(scan_result, tmp_path):
    """A scan written before the basis was recorded gets the same sentence
    in the HTML detail as ``why`` gives, for a vulnerability finding."""
    from analysis_lib.matchbasis import NO_BASIS_REASON

    html = _render_html(_saved_scan(tmp_path / "without", scan_result, with_basis=False), tmp_path)
    sentence = NO_BASIS_REASON[0].upper() + NO_BASIS_REASON[1:] + "."
    assert html.count(sentence) == 4
    assert "Matched as" not in html


def test_a_malware_finding_without_a_basis_says_so_in_both_views(tmp_path):
    """The condition for the missing-basis sentence is the same in the HTML
    and in ``why``: both database categories, vulnerability and malware."""
    from analysis_lib import matchbasis
    from depscan.lib import html_report

    for category in ("vulnerability", "malware"):
        assert matchbasis.lacks_basis({"category": category})
        assert html_report._match_basis_text({"category": category})["missing"]
    for category in ("crypto", "secret"):
        assert not matchbasis.lacks_basis({"category": category})
        assert html_report._match_basis_text({"category": category}) == {"text": "", "missing": ""}


def test_diff_reports_no_change_when_only_the_basis_differs(scan_result, tmp_path):
    """The basis is not a compared field: a scan written without it against
    the same scan written with it has nothing new, fixed or changed."""
    from depscan import api

    old = _saved_scan(tmp_path / "old", scan_result, with_basis=False)
    new = _saved_scan(tmp_path / "new", scan_result)
    document = api.diff(str(old), str(new)).document()
    summary = document["summary"]
    assert (summary["new"], summary["fixed"], summary["changed"]) == (0, 0, 0)
    assert summary["unchanged"] == 4


def test_the_mcp_tools_return_the_basis(scan_result, tmp_path):
    """``get_finding`` and ``list_findings`` return the stored fields, and
    the replies validate against the tools' published output schemas."""
    from test.test_mcp_tools import call_document, drive

    scan_dir = _saved_scan(tmp_path / "scan" / "reports", scan_result)
    zlib = _finding_for(scan_result, ZLIB_PURL)

    async def scenario(session):
        listed = await call_document(
            session,
            "list_findings",
            {"scan_dir": str(scan_dir)},
            "depscan-mcp-list_findings-output",
        )
        one = await call_document(
            session,
            "get_finding",
            {"scan_dir": str(scan_dir), "finding_id": zlib["id"]},
            "depscan-mcp-get_finding-output",
        )
        return listed, one

    listed, one = drive(_open_session(), scenario, (scan_dir.parent,))
    by_id = {f["id"]: f for f in listed["findings"]}
    assert len(by_id) == 4
    for document in (by_id[zlib["id"]], one["finding"]):
        assert document["matched_by"] == ZLIB_PURL
        assert document["purl_prefixes"] == ["pkg:generic/madler/zlib", "pkg:generic/zlib"]
        assert document["match_via"] == ["identity-table"]


def _open_session():
    """The in-memory MCP session factory of test_mcp_tools, which is a
    fixture there and so is built here directly."""
    import contextlib

    from mcp import ClientSession
    from mcp.client._memory import InMemoryTransport

    from depscan.mcp_server import server as server_mod

    @contextlib.asynccontextmanager
    async def open_(startup_roots):
        sdk = server_mod.load_mcp_sdk()
        server = server_mod.build_server(sdk, tuple(str(r) for r in startup_roots))
        async with InMemoryTransport(server) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                yield session

    return open_
