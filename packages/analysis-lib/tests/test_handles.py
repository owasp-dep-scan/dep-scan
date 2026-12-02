"""Tests for the handles: the short names a scan gives to its components,
its units, its projects and itself."""

import hashlib
import json

import pytest

from analysis_lib.findings import handles
from analysis_lib.findings.handles import (
    HANDLE_DIGEST_LENGTH,
    canonical_manifest_json,
    component_handle,
    finding_component_handles,
    handle_kind,
    parse_project_handle,
    project_handle,
    recorded_or_computed_scan_handle,
    scan_handle,
)


def _prefix(text: str) -> str:
    """The documented rule, computed here from a hand-typed string: the
    first digits of the SHA-256 of the text's UTF-8 bytes."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def test_the_digest_is_at_least_twelve_hex_digits():
    assert HANDLE_DIGEST_LENGTH >= 12


@pytest.mark.parametrize(
    "purl,comparable",
    [
        # Spelled the way the BOM spells it, and already comparable.
        ("pkg:npm/lodash@4.17.21", "pkg:npm/lodash@4.17.21"),
        # Percent-encoding is decoded: a scoped npm purl spelled two ways.
        ("pkg:npm/%40babel/core@7.24.0", "pkg:npm/@babel/core@7.24.0"),
        ("pkg:npm/@babel/core@7.24.0", "pkg:npm/@babel/core@7.24.0"),
        # Qualifiers and subpath are not part of the comparable form.
        (
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar",
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        ),
        ("pkg:golang/golang.org/x/net@v0.55.0#http2", "pkg:golang/golang.org/x/net@v0.55.0"),
        # NuGet ids and versions are case-insensitive, so the form is lower case.
        ("pkg:nuget/Newtonsoft.Json@13.0.3", "pkg:nuget/newtonsoft.json@13.0.3"),
    ],
)
def test_a_component_handle_is_the_digest_of_the_comparable_purl(purl, comparable):
    assert component_handle(purl) == "cmp-" + _prefix(comparable)


def test_two_spellings_of_one_package_share_a_handle_and_two_versions_do_not():
    assert component_handle("pkg:npm/%40babel/core@7.24.0") == component_handle(
        "pkg:npm/@babel/core@7.24.0"
    )
    assert component_handle("pkg:npm/lodash@4.17.20") != component_handle("pkg:npm/lodash@4.17.21")
    assert component_handle("pkg:npm/lodash@4.17.21") != component_handle(
        "pkg:pypi/lodash@4.17.21"
    )


MANIFEST = {
    "layoutVersion": "3.1",
    "depscanVersion": "7.0.0a4",
    "startUtc": "2026-12-01T10:00:00Z",
    "endUtc": "2026-12-01T10:05:00Z",
    "inputs": [{"kind": "source", "path": "../app"}],
    "stages": [{"name": "setup", "status": "completed", "capabilities": []}],
    "options": {"profile": "ci", "timeout": 1.5},
    "files": [{"path": "boms/js/root/sbom.cdx.json", "sha256": "ab" * 32}],
    "note": "naïve café",
}


def test_the_scan_handle_hashes_the_canonical_manifest_without_its_handle():
    canonical = (
        '{"depscanVersion":"7.0.0a4","endUtc":"2026-12-01T10:05:00Z",'
        '"files":[{"path":"boms/js/root/sbom.cdx.json","sha256":"' + "ab" * 32 + '"}],'
        '"inputs":[{"kind":"source","path":"../app"}],"layoutVersion":"3.1",'
        '"note":"naïve café","options":{"profile":"ci","timeout":1.5},'
        '"stages":[{"capabilities":[],"name":"setup","status":"completed"}],'
        '"startUtc":"2026-12-01T10:00:00Z"}'
    )
    assert canonical_manifest_json(MANIFEST) == canonical
    assert scan_handle(MANIFEST) == "sc-" + _prefix(canonical)


def test_the_handle_field_never_enters_its_own_digest():
    recorded = dict(MANIFEST, handle=scan_handle(MANIFEST))
    assert scan_handle(recorded) == recorded["handle"]
    assert recorded_or_computed_scan_handle(recorded) == recorded["handle"]


def test_the_scan_handle_survives_a_copy_that_rewrites_the_file():
    """A copy to Windows changes line endings and a tool may re-indent: the
    parsed document, and so the handle, is the same."""
    original = json.dumps(MANIFEST, indent=2)
    crlf = original.replace("\n", "\r\n")
    reindented = json.dumps(dict(reversed(list(MANIFEST.items()))), indent=4)
    escaped = json.dumps(MANIFEST, ensure_ascii=True)
    assert "\\u00ef" in escaped
    handles_seen = {
        scan_handle(json.loads(text)) for text in (original, crlf, reindented, escaped)
    }
    assert len(handles_seen) == 1


def test_a_manifest_that_differs_in_any_field_has_another_handle():
    changed = dict(MANIFEST, endUtc="2026-12-01T10:05:01Z")
    assert scan_handle(changed) != scan_handle(MANIFEST)


def test_a_manifest_without_a_recorded_handle_gets_the_computed_one():
    assert recorded_or_computed_scan_handle(MANIFEST) == scan_handle(MANIFEST)
    # A value that is no handle is not trusted.
    bad = dict(MANIFEST, handle="not-a-handle")
    assert recorded_or_computed_scan_handle(bad) == scan_handle(bad)
    assert recorded_or_computed_scan_handle(None) is None


def test_the_typed_handles_round_trip_through_their_kind():
    assert handle_kind(scan_handle(MANIFEST)) == "scan"
    assert handle_kind(component_handle("pkg:npm/lodash@4.17.21")) == "component"
    assert handle_kind("dsf1:" + "a" * 64) == "finding"
    assert handle_kind("ev-0000ef82bad635ff") == "evidence"
    assert handle_kind("ev-0000ef82bad635ff-2") == "evidence"
    assert handle_kind(handles.unit_handle("cdxgen")) == "unit"
    assert handle_kind(project_handle("cdxgen", "js", "cdxgen")) == "project"
    assert handle_kind(project_handle(None, "js", "root")) == "project"
    assert handle_kind(handles.file_handle("lib/cli/index.js")) == "file"


@pytest.mark.parametrize(
    "text",
    [
        "lodash",
        "CVE-2021-23337",
        "pkg:npm/lodash@4.17.21",
        "lib/cli/index.js",
        "cmp-xyz",  # not hex
        "cmp-abc",  # shorter than the digest length
        "sc-",
        "dsf1:abc",
        "unit:",
        "project:js",
        "project:a/b/c/d",
        "file:",
        "",
    ],
)
def test_free_text_is_no_handle(text):
    assert handle_kind(text) is None


def test_a_project_handle_names_the_unit_the_type_and_the_token():
    assert project_handle("cdxgen-plugins-bin", "rust", "cdxgen-plugins-bin_thirdparty_cdxrs") == (
        "project:cdxgen-plugins-bin/rust/cdxgen-plugins-bin_thirdparty_cdxrs"
    )
    assert parse_project_handle("project:cdxgen/js/cdxgen") == ("cdxgen", "js", "cdxgen")
    # A scan without units has no first segment.
    assert parse_project_handle("project:js/root") == ("", "js", "root")
    assert parse_project_handle("project:js") is None
    assert parse_project_handle("unit:cdxgen") is None


def test_a_finding_s_component_handles_are_computed_in_component_order():
    finding = {
        "components": ["pkg:npm/lodash@4.17.20", "pkg:npm/lodash@4.17.21"],
        # A hand-edited list never wins over the components.
        "component_handles": ["cmp-000000000000", "cmp-111111111111"],
    }
    assert finding_component_handles(finding) == [
        component_handle("pkg:npm/lodash@4.17.20"),
        component_handle("pkg:npm/lodash@4.17.21"),
    ]
    assert finding_component_handles({}) == []
    assert finding_component_handles({"components": None}) == []
