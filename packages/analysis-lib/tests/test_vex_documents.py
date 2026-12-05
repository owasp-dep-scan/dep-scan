"""The standalone VEX document builders, pure, without a scan directory.

The shapes, the counts, the identity of two findings that share a
fingerprint, and the components one purl becomes.
"""

import pytest

from analysis_lib.validation import validate_cyclonedx
from analysis_lib.vex.cyclonedx import build_cyclonedx_vex
from analysis_lib.vex.openvex import build_openvex_vex, validate as validate_openvex

SERIAL = "urn:uuid:11111111-1111-4111-8111-111111111111"
DOCUMENT_ID = "urn:uuid:22222222-2222-4222-8222-222222222222"


def finding(rule="CVE-2026-1", purl="pkg:npm/lodash@4.17.20", **fields):
    doc = {
        "id": f"dsf1:{rule}-{purl}",
        "category": "vulnerability",
        "rule": rule,
        "title": f"{rule} affects {purl}",
        "severity": "high",
        "components": [purl],
        "exploitability": {
            "axes": {
                "presence": "proven",
                "reach": "proven",
                "exposure": "likely",
                "barrier": "refuted",
            },
            "grade": "high",
            "witness": "ev-flow",
            "sources": {"reach": ["atom"]},
        },
        "evidence": ["ev-flow"],
        "fix": {"fixed_versions": ["4.17.21"]},
        "properties": [{"name": "depscan:prioritized", "value": "true"}],
    }
    doc.update(fields)
    return doc


def test_cyclonedx_document_shape_and_counts():
    document, counts = build_cyclonedx_vex(
        [finding()], serial_number=SERIAL, timestamp="2026-12-03T00:00:00Z", tool_version="7.0.0"
    )
    assert document["bomFormat"] == "CycloneDX"
    assert document["specVersion"] == "1.7"
    assert document["serialNumber"] == SERIAL
    assert document["version"] == 1
    assert document["metadata"]["timestamp"] == "2026-12-03T00:00:00Z"
    tool = document["metadata"]["tools"]["components"][0]
    assert tool["name"] == "dep-scan" and tool["version"] == "7.0.0"
    entry = document["vulnerabilities"][0]
    assert entry["id"] == "CVE-2026-1"
    assert entry["affects"] == [{"ref": "pkg:npm/lodash@4.17.20"}]
    assert entry["analysis"]["state"] == "exploitable"
    assert {"name": "depscan:prioritized", "value": "true"} in entry["properties"]
    assert counts == {"affected": 1}
    assert validate_cyclonedx(document) == []


def test_cyclonedx_document_is_written_at_1_7_only():
    """dep-scan writes CycloneDX 1.7 and nothing else; the builder takes no
    version to write."""
    document, _ = build_cyclonedx_vex(
        [finding()],
        serial_number=SERIAL,
        timestamp="2026-12-03T00:00:00Z",
        tool_version="7.0.0",
    )
    assert document["specVersion"] == "1.7"
    with pytest.raises(TypeError):
        build_cyclonedx_vex(  # type: ignore[call-arg]
            [finding()],
            spec_version="1.6",
            serial_number=SERIAL,
            timestamp="2026-12-03T00:00:00Z",
        )


def test_shared_fingerprint_ids_get_distinct_bom_refs():
    findings = [
        finding(purl="pkg:npm/lodash@4.17.20"),
        finding(purl="pkg:npm/tar@6.0.0"),
    ]
    # One fingerprint, two versions: the id is the same, the bom-refs are
    # not, because CycloneDX requires them unique.
    findings[0]["id"] = findings[1]["id"] = "dsf1:shared"
    document, _ = build_cyclonedx_vex(
        findings, serial_number=SERIAL, timestamp="2026-12-03T00:00:00Z"
    )
    refs = [entry["bom-ref"] for entry in document["vulnerabilities"]]
    assert len(refs) == 2 and len(set(refs)) == 2
    assert refs[0] == "dsf1:shared"
    assert refs[1].startswith("dsf1:shared-")


def test_components_carry_name_version_and_type_from_the_purl():
    document, _ = build_cyclonedx_vex(
        [
            finding(purl="pkg:npm/%40scope/pkg@1.2.3"),
            finding("CVE-2026-2", purl="pkg:rpm/fedora36/openssl@3.0.5"),
            finding("CVE-2026-3", purl="pkg:oci/app@sha256:abc"),
        ],
        serial_number=SERIAL,
        timestamp="2026-12-03T00:00:00Z",
    )
    by_purl = {component["purl"]: component for component in document["components"]}
    assert by_purl["pkg:npm/%40scope/pkg@1.2.3"]["name"] == "@scope/pkg"
    assert by_purl["pkg:npm/%40scope/pkg@1.2.3"]["version"] == "1.2.3"
    assert by_purl["pkg:rpm/fedora36/openssl@3.0.5"]["type"] == "operating-system"
    assert by_purl["pkg:oci/app@sha256:abc"]["type"] == "container"


def test_findings_without_a_purl_are_counted_not_stated():
    document, counts = build_openvex_vex(
        [finding(), finding("CVE-2026-2", components=[])],
        timestamp="2026-12-03T00:00:00Z",
        document_id=DOCUMENT_ID,
    )
    assert len(document["statements"]) == 1
    assert counts == {"affected": 1, "without_purl": 1}


def test_openvex_document_shape_and_validation():
    document, counts = build_openvex_vex(
        [finding()],
        author="OWASP dep-scan 7.0.0",
        timestamp="2026-12-03T00:00:00Z",
        document_id=DOCUMENT_ID,
    )
    assert document["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert document["@id"] == DOCUMENT_ID
    assert document["author"] == "OWASP dep-scan 7.0.0"
    assert document["version"] == 1
    statement = document["statements"][0]
    assert statement["vulnerability"]["name"] == "CVE-2026-1"
    assert statement["status"] == "affected"
    assert statement["products"] == [{"@id": "pkg:npm/lodash@4.17.20"}]
    assert statement["action_statement"].startswith("Update 4.17.21")
    assert statement["status_notes"]
    assert statement["timestamp"] == "2026-12-03T00:00:00Z"
    assert counts == {"affected": 1}
    assert validate_openvex(document) == []


def test_a_decision_names_its_date_in_the_statement_timestamp():
    from analysis_lib.findings.decisions import TriageEntry

    decision = TriageEntry(
        index=1,
        state="not_affected",
        justification="code_not_present",
        author="alice",
        created="2026-06-01T10:00:00Z",
    )
    document, _ = build_openvex_vex(
        [
            finding(
                triage={
                    "state": "not_affected",
                    "justification": "code_not_present",
                    "author": "alice",
                    "created": "2026-06-01T10:00:00Z",
                }
            )
        ],
        timestamp="2026-12-03T00:00:00Z",
        document_id=DOCUMENT_ID,
    )
    statement = document["statements"][0]
    assert statement["status"] == "not_affected"
    assert statement["timestamp"] == "2026-06-01T10:00:00Z"
    assert "Decided by alice" in statement["status_notes"]
    assert validate_openvex(document) == []


def test_a_saved_triage_object_states_its_decision():
    document, _ = build_openvex_vex(
        [finding(triage={"state": "resolved", "author": "bob"})],
        timestamp="2026-12-03T00:00:00Z",
        document_id=DOCUMENT_ID,
    )
    statement = document["statements"][0]
    assert statement["status"] == "fixed"
    assert "Decided by bob" in statement["status_notes"]


def test_an_empty_selection_prints_an_empty_document():
    document, counts = build_openvex_vex(
        [], timestamp="2026-12-03T00:00:00Z", document_id=DOCUMENT_ID
    )
    assert document["statements"] == []
    assert counts == {}
    # The schema wants at least one statement; the empty document is the
    # one shape that may not validate, and the caller says so.
    assert validate_openvex(document)


def test_findings_that_state_the_same_thing_share_one_statement():
    # One advisory on one package that two units both declare: two
    # findings, one id, one statement with the product named once, which
    # the schema's unique statements want.
    first = finding()
    second = finding()
    second["id"] = first["id"]
    document, counts = build_openvex_vex(
        [first, second],
        timestamp="2026-12-03T00:00:00Z",
        document_id=DOCUMENT_ID,
    )
    assert counts == {"affected": 2}
    assert len(document["statements"]) == 1
    assert document["statements"][0]["products"] == [{"@id": "pkg:npm/lodash@4.17.20"}]
    assert validate_openvex(document) == []


def test_statements_of_different_statuses_stay_apart():

    other = finding(
        purl="pkg:npm/tar@6.0.0", triage={"state": "not_affected", "author": "alice"}
    )
    other["rule"] = "CVE-2026-1"
    other["id"] = "dsf1:CVE-2026-1-pkg:npm/tar@6.0.0"
    document, counts = build_openvex_vex(
        [finding(), other],
        timestamp="2026-12-03T00:00:00Z",
        document_id=DOCUMENT_ID,
    )
    assert len(document["statements"]) == 2
    assert counts == {"affected": 1, "not_affected": 1}


def test_duplicate_purls_affect_one_component_once():
    # A blint finding can name the same purl twice; the affects array and
    # the products stay unique, which the CycloneDX schema demands.
    document, _ = build_cyclonedx_vex(
        [finding(components=["pkg:npm/lodash@4.17.20", "pkg:npm/lodash@4.17.20"])],
        serial_number=SERIAL,
        timestamp="2026-12-03T00:00:00Z",
    )
    assert document["vulnerabilities"][0]["affects"] == [{"ref": "pkg:npm/lodash@4.17.20"}]
    assert len(document["components"]) == 1
    assert validate_cyclonedx(document) == []
    openvex, _ = build_openvex_vex(
        [finding(components=["pkg:npm/lodash@4.17.20", "pkg:npm/lodash@4.17.20"])],
        timestamp="2026-12-03T00:00:00Z",
        document_id=DOCUMENT_ID,
    )
    assert openvex["statements"][0]["products"] == [{"@id": "pkg:npm/lodash@4.17.20"}]


def test_two_spellings_of_one_component_share_one_bom_ref():
    # A qualified and a bare spelling of one comparable purl name one
    # component, and every affects ref resolves to that component's
    # bom-ref, so a reader that walks affects into components (Dependency-
    # Track does) loses no association.
    document, _ = build_cyclonedx_vex(
        [
            finding(purl="pkg:npm/foo@1.0.0?arch=x64"),
            finding("CVE-2026-2", purl="pkg:npm/foo@1.0.0"),
        ],
        serial_number=SERIAL,
        timestamp="2026-12-03T00:00:00Z",
    )
    refs = {component["bom-ref"] for component in document["components"]}
    assert refs == {"pkg:npm/foo@1.0.0?arch=x64"}
    for entry in document["vulnerabilities"]:
        for affect in entry["affects"]:
            assert affect["ref"] in refs
    assert validate_cyclonedx(document) == []


def test_a_decision_names_the_version_it_decided_not_the_shared_id():
    # One advisory on two versions of one package: the findings share one
    # id, so a decision that selected the 9.0.9 copy only must not reach
    # the 10.2.6 one, whatever id the map is keyed by.

    first = finding(purl="pkg:npm/minimatch@9.0.9")
    second = finding(
        purl="pkg:npm/minimatch@10.2.6",
        exploitability={
            "axes": {
                "presence": "likely",
                "reach": "not_assessed",
                "exposure": "not_assessed",
                "barrier": "not_assessed",
            },
            "grade": "low",
            "witness": None,
            "sources": {},
        },
    )
    first["id"] = second["id"] = "dsf1:shared"
    first["triage"] = {"state": "not_affected", "justification": "code_not_reachable"}
    document, counts = build_openvex_vex(
        [first, second],
        timestamp="2026-12-03T00:00:00Z",
        document_id=DOCUMENT_ID,
    )
    assert counts == {"not_affected": 1, "under_investigation": 1}
    statuses = {
        statement["products"][0]["@id"]: statement["status"]
        for statement in document["statements"]
    }
    assert statuses == {
        "pkg:npm/minimatch@9.0.9": "not_affected",
        "pkg:npm/minimatch@10.2.6": "under_investigation",
    }
    assert validate_openvex(document) == []


def test_a_monorepo_decision_by_finding_id_decides_its_copy_only():
    """Two lockfiles declare one package at two versions; the declaring
    manifest is part of the fingerprint, so the copies carry different ids
    and a decision written for one id states that copy alone."""
    first = finding(purl="pkg:npm/minimatch@9.0.9")
    first["id"] = "dsf1:first-manifest"
    second = finding(
        purl="pkg:npm/minimatch@10.2.6",
        exploitability={
            "axes": {
                "presence": "proven",
                "reach": "not_assessed",
                "exposure": "not_assessed",
                "barrier": "not_assessed",
            },
            "grade": "low",
            "witness": None,
            "sources": {},
        },
    )
    second["id"] = "dsf1:second-manifest"
    second["triage"] = {"state": "in_triage", "author": "reviewer"}
    first["triage"] = {"state": "not_affected", "justification": "code_not_reachable"}
    document, counts = build_openvex_vex(
        [first, second],
        timestamp="2026-12-03T00:00:00Z",
        document_id=DOCUMENT_ID,
    )
    assert counts == {"not_affected": 1, "under_investigation": 1}
    statuses = {
        statement["products"][0]["@id"]: statement["status"]
        for statement in document["statements"]
    }
    assert statuses == {
        "pkg:npm/minimatch@9.0.9": "not_affected",
        "pkg:npm/minimatch@10.2.6": "under_investigation",
    }
    assert validate_openvex(document) == []


# --- timestamps ----------------------------------------------------------------


def test_timestamps_are_normalised_to_rfc3339_utc():
    """The document carries RFC 3339 UTC with the Z suffix, whatever shape
    the decision's recorded date or the caller's clock came in; on master
    the values were copied verbatim and the schema never noticed."""
    from analysis_lib.vex.openvex import build_openvex_vex

    decided = finding(
        triage={
            "state": "resolved",
            "author": "bob",
            "created": "2026-06-01T12:30:00+02:00",
        }
    )
    document, _ = build_openvex_vex(
        [decided], timestamp="2026-12-03T05:00:00+05:30", document_id=DOCUMENT_ID
    )
    assert document["timestamp"] == "2026-12-02T23:30:00Z"
    assert document["statements"][0]["timestamp"] == "2026-06-01T10:30:00Z"
    assert validate_openvex(document) == []


def test_a_zoneless_or_date_only_timestamp_fails_the_schema_check():
    """The date-time format is checked whether or not jsonschema has an
    RFC 3339 parser behind it; on master neither was true."""
    from analysis_lib.vex.openvex import validate, normalise_timestamp

    bad = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": DOCUMENT_ID,
        "author": "someone",
        "timestamp": "2026-01-01",
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2026-1"},
                "status": "under_investigation",
                "timestamp": "2026-01-01T10:00:00",
                "products": [{"@id": "pkg:npm/lodash@4.17.20"}],
            }
        ],
    }
    errors = validate(bad)
    assert any("timestamp" in error for error in errors)
    assert validate_openvex({**bad, "timestamp": "2026-01-01T00:00:00Z"}) != []
    for value in ("2026-01-01", "2026-01-01T10:00:00", "not a date"):
        try:
            normalise_timestamp(value)
        except ValueError:
            pass
        else:
            raise AssertionError(f"{value!r} should not have parsed")


def test_the_barriers_evidence_is_named_in_the_detail():
    from analysis_lib.vex.status import vex_status

    doc = {
        "id": "dsf1:barrier",
        "category": "vulnerability",
        "rule": "CVE-2026-1",
        "title": "t",
        "components": ["pkg:npm/lodash@4.17.20"],
        "exploitability": {
            "axes": {
                "presence": "likely",
                "reach": "likely",
                "exposure": "likely",
                "barrier": "proven",
            },
            "grade": "low",
            "witness": None,
            "sources": {"barrier": ["dosai"]},
        },
        "evidence": ["ev-barrier-1", "ev-barrier-2"],
    }
    detail = vex_status(doc).cyclonedx["detail"]
    assert "a proven barrier stands on the path" in detail
    assert "evidence ev-barrier-1, ev-barrier-2" in detail
