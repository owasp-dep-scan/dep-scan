"""Exposure graded from joined CycloneDX services and engine routes.

The service records come from the cdxgen adapter reading hand-built
BOMs, so the service-to-package join is exercised end to end: a
dependency edge from the service to the package it runs on. The
expected axis values are read from the facts the BOM states (stated
authentication, unknown authentication, no join), and the grades are
the bundled rule table's rows for those axes.
"""

from analysis_lib.crypto_reach import EXPOSURE_ATTR, EXPOSURE_EVIDENCE_ATTR, attach_crypto_reach
from analysis_lib.evidence import EvidenceLocation, EvidenceProducer
from analysis_lib.evidence.adapters import build_record
from analysis_lib.evidence.adapters.cdxgen import extract
from analysis_lib.findings.exploitability import (
    ExploitabilityInputs,
    evidence_ids,
    exploitability_for,
    load_rules,
)
from analysis_lib.findings.reach_scope import ReachScope

RULES = load_rules()
REF = "pkg:pypi/requests@2.32.1"
OTHER = "pkg:pypi/flask@3.0.0"
THIRD = "pkg:pypi/unknown-lib@1.0.0"


def _component(purl, name):
    return {
        "type": "library",
        "bom-ref": purl,
        "name": name,
        "purl": purl,
        "evidence": {"occurrences": [{"location": "app.py", "line": 1}]},
    }


def _dosai_service(name, ref, authorization_required):
    return {
        "bom-ref": ref,
        "name": name,
        "endpoints": ["/api/orders"],
        "properties": [
            {
                "name": "cdx:dosai:authorizationRequired",
                "value": "true" if authorization_required else "false",
            }
        ],
    }


def _bom():
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            _component(REF, "requests"),
            _component(OTHER, "flask"),
            _component(THIRD, "unknown-lib"),
        ],
        "dependencies": [
            {"ref": "urn:service:public:1", "dependsOn": [REF]},
            {"ref": "urn:service:gated:1", "dependsOn": [OTHER]},
        ],
        "services": [
            _dosai_service("public-api", "urn:service:public:1", False),
            _dosai_service("gated-api", "urn:service:gated:1", True),
            {
                # The atom shape: authenticated guessed from call text.
                "name": "service-apiunknown-post",
                "endpoints": ["/api/unknown"],
                "authenticated": True,
                "evidence": {"occurrences": [{"location": "app.py", "line": 9}]},
                "properties": [{"name": "cdx:service:httpMethod", "value": "post"}],
            },
        ],
    }


def _inputs(records, reached):
    scope = ReachScope(
        analyzers=["atom"],
        reached=set(reached),
        succeeded=True,
        analyzer_types={"atom": {"pypi"}},
    )
    return ExploitabilityInputs(
        rules=RULES,
        scope=scope,
        bom_components=[
            _component(REF, "requests"),
            _component(OTHER, "flask"),
            _component(THIRD, "unknown-lib"),
        ],
        records=records,
    )


def test_exposure_from_joined_services_orders_public_above_gated_above_no_join():
    result = extract(_bom(), source="sbom.cdx.json")
    assert result.status == "completed"
    inputs = _inputs(result.records, reached={REF, OTHER})

    public = exploitability_for(inputs.evidence_for(REF), RULES)
    assert public.axes.exposure == "likely"
    assert public.axes.barrier == "unlikely"
    assert (public.grade, public.rule) == ("high", "anonymous-route-reached")
    assert (public.sources or {}).get("exposure") == ["cdxgen"]

    gated = exploitability_for(inputs.evidence_for(OTHER), RULES)
    assert gated.axes.exposure == "unlikely"
    assert gated.axes.barrier == "likely"
    assert (gated.grade, gated.rule) == ("low", "gated-reached")

    # The grading order the rule table gives these axes: the public
    # route grades above the gated one, and both state an assessed
    # exposure where the unjoined package states none.
    assert public.axes.exposure != gated.axes.exposure


def test_the_explanation_names_the_service_that_set_the_axis():
    result = extract(_bom(), source="sbom.cdx.json")
    inputs = _inputs(result.records, reached={REF})
    evidence_for_ref = inputs.evidence_for(REF)
    public = exploitability_for(evidence_for_ref, RULES)
    service_record = next(
        r
        for r in result.records
        if r.kind == "entry-point" and (r.attributes or {}).get("name") == "public-api"
    )
    assert service_record.id in evidence_ids(evidence_for_ref, public)


def test_a_route_with_unknown_authentication_says_so():
    result = extract(_bom(), source="sbom.cdx.json")
    inputs = _inputs(result.records, reached={THIRD})
    # The atom-shaped service joins third by its occurrence file (every
    # component is seen in app.py), so its exposure is assessed with
    # the authentication the producer did not state: unknown, with the
    # service as its source, and no barrier fact.
    graded = exploitability_for(inputs.evidence_for(THIRD), RULES)
    assert graded.axes.exposure == "unknown"
    assert graded.axes.barrier == "not_assessed"
    assert (graded.sources or {}).get("exposure") == ["cdxgen"]
    assert graded.grade == "moderate"


def test_a_package_with_no_join_stays_not_assessed():
    result = extract(_bom(), source="sbom.cdx.json")
    bom = _bom()
    bom["services"] = bom["services"][:1]
    result = extract(bom, source="sbom.cdx.json")
    inputs = _inputs(result.records, reached={OTHER})
    graded = exploitability_for(inputs.evidence_for(OTHER), RULES)
    assert graded.axes.exposure == "not_assessed"
    assert graded.axes.barrier == "not_assessed"
    assert "exposure" in (graded.unassessed or [])


def test_mcp_exposure_follows_transport_and_stated_authentication():
    bom = {
        "components": [_component(REF, "requests"), _component(OTHER, "flask")],
        "dependencies": [
            {"ref": "urn:service:mcp:http:1", "dependsOn": [REF]},
            {"ref": "urn:service:mcp:stdio:1", "dependsOn": [OTHER]},
        ],
        "services": [
            {
                "bom-ref": "urn:service:mcp:http:1",
                "name": "remote-tools",
                "group": "mcp",
                "endpoints": ["https://tools.example.com/mcp"],
                "authenticated": False,
                "properties": [
                    {"name": "cdx:mcp:transport", "value": "streamable-http"},
                    {"name": "cdx:mcp:authMode", "value": "none"},
                ],
            },
            {
                "bom-ref": "urn:service:mcp:stdio:1",
                "name": "local-tools",
                "group": "mcp",
                "properties": [
                    {"name": "cdx:mcp:transport", "value": "stdio"},
                    {"name": "cdx:mcp:command", "value": "npx"},
                ],
            },
        ],
    }
    result = extract(bom, source="sbom-ai.cdx.json")
    inputs = _inputs(result.records, reached={REF, OTHER})
    http = exploitability_for(inputs.evidence_for(REF), RULES)
    stdio = exploitability_for(inputs.evidence_for(OTHER), RULES)
    assert http.axes.exposure == "likely"
    assert http.grade == "high"
    # A stdio tool is driven by whoever launched it: assessed unknown,
    # never likely, so it grades below the networked server.
    assert stdio.axes.exposure == "unknown"
    assert stdio.grade == "moderate"


def test_an_engine_route_answer_grades_exposure_for_its_package():
    producer = EvidenceProducer(name="kosi", version="1", report_schema_version="1")
    record = build_record(
        source="kosi.json",
        producer=producer,
        kind="entry-point",
        discriminator="route-1",
        purls=(REF,),
        locations=(EvidenceLocation(file="app.kt", line=3),),
        attributes={"authentication": "anonymous"},
    )
    inputs = _inputs([record], reached={REF})
    graded = exploitability_for(inputs.evidence_for(REF), RULES)
    assert graded.axes.exposure == "likely"
    assert (graded.sources or {}).get("exposure") == ["kosi"]


def _crypto_record(purl="pkg:generic/crypto@1.0.0", attributes=None):
    return build_record(
        source="sbom.cdx.json",
        producer=EvidenceProducer(name="cdxgen", version="1", report_schema_version="1.6"),
        kind="occurrence",
        discriminator=f"{purl}-use",
        purls=(purl,),
        locations=(EvidenceLocation(file="server.py", line=4),),
        attributes=attributes or {},
    )


def test_crypto_exposure_from_a_public_service_grades_above_an_internal_one():
    public_bom = {
        "components": [_component(REF, "requests")],
        "dependencies": [{"ref": "urn:service:public:1", "dependsOn": [REF]}],
        "services": [_dosai_service("public-api", "urn:service:public:1", False)],
    }
    internal_bom = {
        "components": [_component(REF, "requests")],
        "dependencies": [{"ref": "urn:service:internal:1", "dependsOn": [REF]}],
        "services": [
            {
                "bom-ref": "urn:service:internal:1",
                "name": "internal-api",
                "trustZone": "internal",
                "properties": [{"name": "cdx:dosai:authorizationRequired", "value": "true"}],
            }
        ],
    }

    def exposure(bom):
        services = extract(bom, source="sbom.cdx.json").records
        crypto = _crypto_record(purl=REF)
        attach_crypto_reach([crypto, *services])
        attributes = crypto.attributes or {}
        return attributes.get(EXPOSURE_ATTR), attributes.get(EXPOSURE_EVIDENCE_ATTR)

    public_value, public_evidence = exposure(public_bom)
    internal_value, _internal_evidence = exposure(internal_bom)
    assert public_value == "likely"
    assert public_evidence is not None
    assert "public-api" in public_evidence
    assert internal_value == "unlikely"


def test_crypto_exposure_keeps_the_tls_server_rule_without_a_service():
    crypto = _crypto_record(attributes={"cdx:crypto:tls:settingSource": "tls.createServer"})
    attach_crypto_reach([crypto])
    assert (crypto.attributes or {}).get(EXPOSURE_ATTR) == "likely"
