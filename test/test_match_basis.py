"""The match basis a finding carries: the purl the vulnerability database
was asked for, and the prefix of the stored row that answered.

The synthetic database is built with vdb's own source, the way
test_db_coverage builds it, plus one advisory stored under a
``pkg:generic/openssl`` row, so the Conan recipe of the Conan reproducer
has a row to be matched through vdb's C/C++ identity table. The search
runs over a real-shaped cdxgen BOM: a PyPI component whose name only
matches after PEP 503 folding, and the Conan recipe, whose advisory is
stored under the generic row the identity table maps it to. Each finding
names the purl the BOM spells as ``matched_by`` and the stored row's
prefix as ``purl_prefix``; a VDR written from the scan carries the same
basis as its ``depscan:matched-by`` property; a finding with no basis
behind it carries neither field rather than an invented one.
"""

import json
import os
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Dict

import pytest

from analysis_lib.packages import get_pkg_list

NPM_PURL = "pkg:npm/lodash.isboolean@3.0.3"
PYPI_FOLDED_PURL = "pkg:pypi/Django_Cors.Headers@3.4.0"
CONAN_OPENSSL_PURL = "pkg:conan/openssl@3.0.5"

ADVISORIES = [
    {
        "id": "GHSA-test-npm-seam",
        "modified": "2024-01-01T00:00:00Z",
        "published": "2024-01-01T00:00:00Z",
        "aliases": ["CVE-2024-0001"],
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "lodash.isboolean"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "4.0.0"}],
                    }
                ],
                "versions": ["3.0.3"],
            }
        ],
    },
    {
        "id": "GHSA-test-pypi-seam",
        "modified": "2024-01-01T00:00:00Z",
        "published": "2024-01-01T00:00:00Z",
        "aliases": ["CVE-2024-0002"],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "django-cors-headers"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "3.0"}, {"fixed": "3.14.0"}],
                    }
                ],
            }
        ],
    },
    {
        # Stored under the generic purl the identity table maps the Conan
        # openssl recipe to; the recipe itself has no rows of its own.
        "id": "GHSA-test-generic-openssl",
        "modified": "2024-01-01T00:00:00Z",
        "published": "2024-01-01T00:00:00Z",
        "aliases": ["CVE-2024-0003"],
        "affected": [
            {
                "package": {"ecosystem": "generic", "name": "openssl"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "3.0.6"}],
                    }
                ],
                "versions": ["3.0.5"],
            }
        ],
    },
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


def _write_bom(tmp_path):
    """A real-shaped cdxgen BOM: three libraries, one of whose names only
    matches after PEP 503 folding and one of which is a Conan recipe."""
    path = tmp_path / "sbom.cdx.json"
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                "version": 1,
                "metadata": {
                    "component": {
                        "type": "application",
                        "bom-ref": "root",
                        "name": "basis-app",
                        "version": "1.0.0",
                    }
                },
                "components": [
                    {
                        "type": "library",
                        "bom-ref": NPM_PURL,
                        "name": "lodash.isboolean",
                        "version": "3.0.3",
                        "purl": NPM_PURL,
                    },
                    {
                        "type": "library",
                        "bom-ref": PYPI_FOLDED_PURL,
                        "name": "Django_Cors.Headers",
                        "version": "3.4.0",
                        "purl": PYPI_FOLDED_PURL,
                    },
                    {
                        "type": "library",
                        "bom-ref": CONAN_OPENSSL_PURL,
                        "name": "openssl",
                        "version": "3.0.5",
                        "purl": CONAN_OPENSSL_PURL,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    return str(path)


@pytest.fixture
def scan_result(complete_db_env, tmp_path):
    """The matching stage's result over the BOM, with the findings and the
    entries the scan would write."""
    from analysis_lib import VdrAnalysisKV
    from analysis_lib.vdr import VDRAnalyzer

    bom_file = _write_bom(tmp_path)
    pkg_list, _lifecycles = get_pkg_list(bom_file)
    assert {pkg["purl"] for pkg in pkg_list} == {
        NPM_PURL,
        PYPI_FOLDED_PURL,
        CONAN_OPENSSL_PURL,
    }
    options = VdrAnalysisKV(
        "bom",
        [],
        pkg_aliases={},
        purl_aliases={},
        suggest_mode=False,
        scoped_pkgs={},
        no_vuln_table=True,
        bom_file=bom_file,
        pkg_list=pkg_list,
        logger=None,
        producer_version="7.0.0.dev0",
    )
    return VDRAnalyzer(vdr_options=options).process()


def _finding_for(result, purl):
    return next(f for f in result.findings if purl in (f.get("components") or []))


def test_a_folded_name_and_a_mapped_recipe_carry_their_basis(scan_result):
    """The PyPI component asked under its folded spelling names the BOM
    purl as matched_by and the folded row as purl_prefix; the Conan recipe
    names the conan purl and the generic row the identity table maps it
    to; the directly matched npm component names its own purl twice."""
    folded = _finding_for(scan_result, PYPI_FOLDED_PURL)
    assert folded["matched_by"] == PYPI_FOLDED_PURL
    assert folded["purl_prefix"] == "pkg:pypi/django-cors-headers"
    conan = _finding_for(scan_result, CONAN_OPENSSL_PURL)
    assert conan["matched_by"] == CONAN_OPENSSL_PURL
    assert conan["purl_prefix"] == "pkg:generic/openssl"
    npm = _finding_for(scan_result, NPM_PURL)
    assert npm["matched_by"] == NPM_PURL
    assert npm["purl_prefix"] == "pkg:npm/lodash.isboolean"


def test_the_basis_changes_no_id_and_validates(scan_result):
    """The id stays the line-free fingerprint of the (advisory, component)
    pair, and the finding validates against the published schema with the
    basis fields present."""
    from analysis_lib.findings.fingerprint import finding_fingerprint
    from analysis_lib.findings.schemas import validate

    for finding in scan_result.findings:
        purl = finding["components"][0]
        assert finding["id"] == finding_fingerprint(
            finding["category"], finding["rule"], finding["components"]
        )
        validate("finding", finding)
    folded = _finding_for(scan_result, PYPI_FOLDED_PURL)
    assert folded["id"] == finding_fingerprint("vulnerability", folded["rule"], [PYPI_FOLDED_PURL])


def test_the_vdr_carries_the_basis_as_a_property(scan_result):
    """The rendered VDR entry states the basis per affected component as
    its depscan:matched-by property, since CycloneDX gives affects entries
    no place of their own to carry it."""
    from analysis_lib.findings.vdr_write import MATCHED_BY_PROPERTY, render_entries

    rendered = render_entries(scan_result.pkg_vulnerabilities, scan_result.findings)
    by_ref = {}
    for entry in rendered:
        for prop in entry.get("properties") or []:
            if prop.get("name") == MATCHED_BY_PROPERTY:
                by_ref.update(json.loads(prop["value"]))
    assert by_ref[PYPI_FOLDED_PURL] == {
        "matchedBy": PYPI_FOLDED_PURL,
        "purlPrefix": "pkg:pypi/django-cors-headers",
    }
    assert by_ref[CONAN_OPENSSL_PURL] == {
        "matchedBy": CONAN_OPENSSL_PURL,
        "purlPrefix": "pkg:generic/openssl",
    }
    assert by_ref[NPM_PURL] == {
        "matchedBy": NPM_PURL,
        "purlPrefix": "pkg:npm/lodash.isboolean",
    }


def test_the_written_vdr_entry_drops_the_transient_fields_but_keeps_the_property(scan_result):
    """The entries the scan writes have matched_by and purl_prefix removed
    with the other transient fields, while the property stays."""
    from analysis_lib.merge import remove_extra_metadata
    from analysis_lib.findings.vdr_write import MATCHED_BY_PROPERTY, render_entries

    written = remove_extra_metadata(scan_result.pkg_vulnerabilities)
    for entry in written:
        assert "matched_by" not in entry and "purl_prefix" not in entry
    rendered = render_entries(written, scan_result.findings)
    conan = next(
        e for e in rendered if CONAN_OPENSSL_PURL in {a.get("ref") for a in e.get("affects") or []}
    )
    prop = next(p for p in conan["properties"] if p.get("name") == MATCHED_BY_PROPERTY)
    assert json.loads(prop["value"])[CONAN_OPENSSL_PURL]["purlPrefix"] == "pkg:generic/openssl"


def test_why_explains_the_basis(scan_result, tmp_path):
    """``depscan why`` on a matched finding states what the database was
    asked and which row answered; a finding without a basis says the scan
    records none, rather than inventing one."""
    from depscan.lib import why

    entry = next(
        e
        for e in scan_result.pkg_vulnerabilities
        if CONAN_OPENSSL_PURL in {a.get("ref") for a in e.get("affects") or []}
    )
    result = SimpleNamespace(
        reports_dir=str(tmp_path),
        handle=None,
        manifest={},
        findings=scan_result.findings,
        vulnerabilities=[],
        types=[SimpleNamespace(vulnerabilities=[entry])],
    )
    ctx = why.Context(result, None)
    ctx._placed = []
    ctx.need_store = lambda fact: False
    conan = dict(_finding_for(scan_result, CONAN_OPENSSL_PURL))

    def full_document(body, notes):
        document: Dict[str, Any] = {
            "kind": "finding",
            "scan": None,
            "scanDir": str(tmp_path),
            "query": conan["id"],
            **body,
            "notAssessed": notes,
        }
        return document

    document = full_document(
        why.why_finding(
            ctx,
            {
                "kind": "finding",
                "handle": conan["id"],
                "matched": "id",
                **conan,
            },
        ),
        ctx.not_assessed,
    )
    basis = document["advisory"]["matchBasis"]
    assert basis == {
        "matchedBy": CONAN_OPENSSL_PURL,
        "purlPrefix": "pkg:generic/openssl",
    }
    text = why_render_text(document)
    assert "matched as pkg:conan/openssl@3.0.5" in text
    assert "answered by the row at pkg:generic/openssl" in text

    # Positive control: the same entry with the basis fields taken off
    # (a findings file written by an earlier version) says so plainly.
    # A findings file written by an earlier version carries no basis
    # fields on the scan's findings; the view reads the scan's own finding,
    # so the fields come off there.
    ctx.not_assessed = []
    ctx.result.findings = [
        {k: v for k, v in f.items() if k not in ("matched_by", "purl_prefix")}
        for f in scan_result.findings
    ]
    document = full_document(
        why.why_finding(
            ctx,
            {
                "kind": "finding",
                "handle": conan["id"],
                "matched": "id",
                **conan,
            },
        ),
        ctx.not_assessed,
    )
    assert document["advisory"]["matchBasis"] is None
    assert any("records no match basis" in entry["reason"] for entry in ctx.not_assessed)


def why_render_text(document):
    from depscan.lib import why_render

    return "\n".join(
        f"# {section.title}\n" + "\n".join(section.lines)
        for section in why_render.sections(document)
    )


def test_a_finding_without_a_basis_carries_neither_field():
    """A producer finding (nothing behind it but the producer's record)
    leaves both fields out of the document entirely."""
    from analysis_lib.findings.build import finding_from_entry

    vuln = {
        "id": "CVE-2024-0101",
        "bom-ref": "CVE-2024-0101/pkg:pypi/requests@2.32.1",
        "affects": [{"ref": "pkg:pypi/requests@2.32.1"}],
        "ratings": [{"severity": "high", "score": 8.1, "method": "CVSSv31"}],
    }
    finding = finding_from_entry(vuln, "pkg:pypi/requests@2.32.1", producer_version="7")
    document = finding.to_dict()
    assert "matched_by" not in document and "purl_prefix" not in document
    # And one with a basis carries both.
    basis = {"matched_by": "pkg:pypi/Requests@2.32.1", "purl_prefix": "pkg:pypi/requests"}
    finding = finding_from_entry(
        vuln, "pkg:pypi/Requests@2.32.1", producer_version="7", match_basis=basis
    )
    document = finding.to_dict()
    assert document["matched_by"] == "pkg:pypi/Requests@2.32.1"
    assert document["purl_prefix"] == "pkg:pypi/requests"
