"""Services and AI inventory components in a cdxgen BOM, as evidence.

Every BOM here is built by hand in the shape cdxgen's producers write
today: one service per path and method from the atom path, one per
document from a static OpenAPI file, placeholders from docker-compose,
the dosai service shape, an MCP config-file service, and the model,
dataset and agent-file components of the AI inventory. Expectations are
read from these shapes, not recorded from a run.
"""

from analysis_lib.evidence.adapters import STATUS_COMPLETED
from analysis_lib.evidence.adapters.cdxgen import extract
from analysis_lib.findings.schemas import validate


def _extract(bom, **kwargs):
    return extract(bom, source="sbom.cdx.json", **kwargs)


def _services(result):
    return [r for r in result.records if r.kind == "entry-point"]


def _service(result, name):
    return next(r for r in _services(result) if (r.attributes or {}).get("name") == name)


def test_every_service_shape_becomes_an_entry_point():
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [],
        "services": [
            {
                "name": "service-apiorders-post",
                "endpoints": ["/api/orders"],
                "authenticated": True,
                "properties": [{"name": "cdx:service:httpMethod", "value": "post"}],
            },
            {
                "bom-ref": "urn:service:Pay-API:2.1.0",
                "name": "Pay-API",
                "version": "2.1.0",
                "endpoints": ["https://api.pay.example.com/v2/cards"],
                "authenticated": True,
                "properties": [{"name": "internal:SrcFile", "value": "openapi.json"}],
            },
            {
                "bom-ref": "urn:service:web:latest",
                "name": "web",
                "endpoints": [],
                "properties": [
                    {"name": "internal:ServiceName", "value": "web"},
                    {"name": "internal:SrcFile", "value": "docker-compose.yml"},
                ],
            },
            {
                "bom-ref": "svc-dosai-1",
                "name": "OrdersController",
                "trustZone": "public",
                "data": [{"flow": "inbound", "classification": "confidential"}],
                "provider": {"name": "shop"},
                "properties": [
                    {"name": "cdx:dosai:authorizationRequired", "value": "false"},
                    {"name": "cdx:dosai:location", "value": "Controllers/Orders.cs:12:3"},
                ],
            },
        ],
    }
    result = _extract(bom)
    assert result.status == STATUS_COMPLETED
    assert len(_services(result)) == 4
    for record in _services(result):
        validate("depscan-evidence", record.to_dict())
        # A service record names no package in its subject, so it never
        # counts a package as reached.
        assert record.subject.purls == []

    atom = _service(result, "service-apiorders-post")
    assert atom.attributes["detector"] == "atom"
    assert atom.attributes["endpoints"] == ["/api/orders"]
    # The atom path sets authenticated from call text containing "auth";
    # that guess is kept as given and never read as stated.
    assert atom.attributes["authenticatedState"] == "unknown"
    assert atom.attributes["authenticatedGiven"] is True
    assert "authenticated" not in atom.attributes

    openapi = _service(result, "Pay-API")
    assert openapi.attributes["detector"] == "openapi-file"
    assert openapi.attributes["authenticatedState"] == "unknown"
    assert openapi.attributes["bomRef"] == "urn:service:Pay-API:2.1.0"
    assert openapi.subject.assets[0].type == "service"

    compose = _service(result, "web")
    assert compose.attributes["detector"] == "compose"
    assert compose.attributes["authenticatedState"] == "unknown"

    dosai = _service(result, "OrdersController")
    assert dosai.attributes["detector"] == "dosai"
    assert dosai.attributes["authenticated"] is False
    assert dosai.attributes["authenticatedState"] == "stated-false"
    assert dosai.attributes["trustZone"] == "public"
    assert dosai.attributes["data"] == [{"flow": "inbound", "classification": "confidential"}]
    assert dosai.locations[0].file == "Controllers/Orders.cs"
    assert dosai.locations[0].line == 12


def test_an_openapi_operation_security_requirement_is_stated():
    bom = {
        "services": [
            {
                "name": "cards",
                "endpoints": ["/cards"],
                "properties": [
                    {"name": "internal:SrcFile", "value": "openapi.json"},
                    {"name": "cdx:openapi:operationSecurity", "value": '[{"bearerAuth": []}]'},
                ],
            }
        ]
    }
    record = _service(_extract(bom), "cards")
    assert record.attributes["authenticated"] is True
    assert record.attributes["authenticatedState"] == "stated-true"


def test_an_mcp_service_carries_the_mcp_server_asset_and_transport():
    bom = {
        "services": [
            {
                "bom-ref": "urn:service:mcp:remote-tools:latest",
                "name": "remote-tools",
                "group": "mcp",
                "endpoints": ["http://tools.example.com/mcp"],
                "authenticated": False,
                "properties": [
                    {"name": "cdx:mcp:transport", "value": "streamable-http"},
                    {"name": "cdx:mcp:authMode", "value": "none"},
                    {"name": "cdx:mcp:toolCount", "value": "3"},
                    {"name": "cdx:mcp:inventorySource", "value": "config-file"},
                ],
            }
        ]
    }
    record = _service(_extract(bom), "remote-tools")
    assert record.attributes["detector"] == "mcp"
    # An entry read from a client's configuration says what the client
    # sends: the server's authentication is unknown and the entry is
    # outbound.
    assert record.attributes["authenticatedState"] == "unknown"
    assert record.attributes["direction"] == "outbound"
    assert record.attributes["transport"] == "streamable-http"
    assert record.attributes["toolCount"] == "3"
    assert record.subject.assets[0].type == "mcp-server"
    assert record.subject.assets[0].identity == "name=remote-tools"


def test_a_service_joins_to_a_package_by_dependency_edge():
    bom = {
        "components": [
            {
                "type": "library",
                "bom-ref": "pkg:pypi/flask@3.0.0",
                "name": "flask",
                "purl": "pkg:pypi/flask@3.0.0",
            }
        ],
        "dependencies": [
            {"ref": "urn:service:api:1", "dependsOn": ["pkg:pypi/flask@3.0.0"]},
        ],
        "services": [{"bom-ref": "urn:service:api:1", "name": "api", "endpoints": ["/api/pay"]}],
    }
    record = _service(_extract(bom), "api")
    assert record.attributes["join"] == "dependency-edge"
    assert record.attributes["joinedPurls"] == ["pkg:pypi/flask@3.0.0"]
    assert record.subject.purls == []


def test_a_service_joins_to_a_package_seen_in_its_file():
    bom = {
        "components": [
            {
                "type": "library",
                "bom-ref": "ref-flask",
                "name": "flask",
                "purl": "pkg:pypi/flask@3.0.0",
                "evidence": {"occurrences": [{"location": "app.py", "line": 1}]},
            },
            {
                "type": "library",
                "bom-ref": "ref-other",
                "name": "other",
                "purl": "pkg:pypi/other@1.0.0",
                "evidence": {"occurrences": [{"location": "elsewhere.py", "line": 1}]},
            },
        ],
        "services": [
            {
                "name": "service-apipay-post",
                "endpoints": ["/api/pay"],
                "evidence": {"occurrences": [{"location": "app.py", "line": 9}]},
                "properties": [{"name": "cdx:service:httpMethod", "value": "post"}],
            }
        ],
    }
    record = _service(_extract(bom), "service-apipay-post")
    assert record.attributes["join"] == "occurrence-file"
    assert record.attributes["joinedPurls"] == ["pkg:pypi/flask@3.0.0"]


def test_a_malformed_service_costs_one_counted_skip_not_the_bom():
    bom = {
        "components": [],
        "services": [
            {"name": "good", "endpoints": ["/health"]},
            {"name": "bad", "endpoints": "/not-a-list"},
            "not-an-object",
            {"endpoints": ["/nameless"]},
        ],
    }
    result = _extract(bom)
    assert result.status == STATUS_COMPLETED
    assert [r.attributes["name"] for r in _services(result)] == ["good"]
    skipped = [c.detail for c in result.caveats if c.kind == "record-skipped"]
    assert any(d.startswith("2 services entries with no name") for d in skipped)
    assert any(d.startswith("1 services entries are not JSON objects") for d in skipped)


def test_a_wrong_typed_value_inside_a_service_never_raises():
    bom = {
        "services": [
            {
                "name": "odd",
                "endpoints": ["/x", 7],
                "data": "confidential",
                "properties": [{"name": 3, "value": "v"}, "junk"],
                "evidence": {"occurrences": [{"location": {"path": 4}}, 9]},
            },
            {"name": "odd-auth", "authenticated": "yes", "endpoints": ["/y"]},
        ]
    }
    result = _extract(bom)
    assert result.status == STATUS_COMPLETED
    # The first service is malformed (a non-string endpoint, non-list
    # data); the second stands with its authentication unknown, because
    # a string is not a stated boolean.
    assert [r.attributes["name"] for r in _services(result)] == ["odd-auth"]
    odd = _service(result, "odd-auth")
    assert odd.attributes["authenticatedState"] == "unknown"


def test_a_model_component_becomes_an_occurrence_with_a_model_asset():
    bom = {
        "components": [
            {
                "type": "machine-learning-model",
                "bom-ref": "pkg:huggingface/org/model",
                "name": "model",
                "purl": "pkg:huggingface/org/model",
                "properties": [
                    {"name": "cdx:ai:provider", "value": "huggingface"},
                    {"name": "cdx:ai:runtime", "value": "transformers"},
                    {"name": "cdx:ai:source", "value": "source-code-analysis"},
                ],
                "evidence": {"occurrences": [{"location": "app.py#L10"}]},
            }
        ]
    }
    result = _extract(bom)
    occurrences = [r for r in result.records if r.kind == "occurrence"]
    assert len(occurrences) == 1
    record = occurrences[0]
    validate("depscan-evidence", record.to_dict())
    assert record.locations[0].file == "app.py"
    assert record.locations[0].line == 10
    assert record.subject.assets[0].type == "model"
    assert record.subject.assets[0].identity == "name=pkg:huggingface/org/model"
    assert record.attributes["aiProperties"]["cdx:ai:provider"] == "huggingface"


def test_a_model_without_occurrences_becomes_an_inventory_record():
    bom = {
        "components": [
            {
                "type": "machine-learning-model",
                "name": "tiny-llama-q4_k_m",
                "purl": "pkg:generic/local/tiny-llama-q4_k_m",
                "modelCard": {"modelParameters": {"task": "text-generation"}},
                "properties": [
                    {"name": "cdx:ai:runtime", "value": "llama.cpp"},
                    {"name": "cdx:gguf:formatVersion", "value": "3"},
                ],
            },
            {
                "type": "data",
                "name": "imdb",
                "purl": "pkg:huggingface/datasets/imdb",
                "properties": [{"name": "cdx:ai:kind", "value": "dataset"}],
            },
            {
                "type": "file",
                "name": "settings.json",
                "bom-ref": "file:.claude/settings.json",
                "properties": [
                    {"name": "cdx:file:kind", "value": "settings"},
                    {"name": "cdx:agent:permissionAllowsAll", "value": "true"},
                    {"name": "internal:SrcFile", "value": ".claude/settings.json"},
                ],
            },
            {"type": "library", "name": "plain", "purl": "pkg:pypi/plain@1.0.0"},
        ]
    }
    result = _extract(bom, source_root=".")
    inventory = [r for r in result.records if r.kind == "presence"]
    by_asset = {r.subject.assets[0].type: r for r in inventory if r.subject.assets}
    assert set(by_asset) == {"model", "dataset", "agent-config"}
    for record in inventory:
        validate("depscan-evidence", record.to_dict())
    model = by_asset["model"]
    assert model.attributes["modelCardPresent"] is True
    assert model.attributes["aiProperties"]["cdx:gguf:formatVersion"] == "3"
    assert by_asset["dataset"].subject.purls == ["pkg:huggingface/datasets/imdb"]
    agent = by_asset["agent-config"]
    assert agent.subject.assets[0].identity == "name=.claude/settings.json"
    assert agent.attributes["aiProperties"]["cdx:agent:permissionAllowsAll"] == "true"
    # The plain library component carries no asset and, with no
    # occurrence, no record at all: it is not inventory.
    assert not any(
        r.subject.assets for r in result.records if r.subject.purls == ["pkg:pypi/plain@1.0.0"]
    )
