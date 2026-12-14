"""Services in the shapes a merged cdxgen BOM carries.

cdxgen merges the producers of one route into one service by name and
keeps the first producer's ``authenticated`` boolean, so a reader that
trusts that boolean reads the atom path's guess, or a whole-API OpenAPI
flag, as a producer's statement. The BOMs here are built the way cdxgen
writes them: kosi and dosai outbound services, routes whose only
authentication fact is a merged boolean, anonymous OpenAPI operations,
a public and a gated route in one file, and a TLS server beside a gated
service. The expectations come from what each producer states.
"""

import pytest

from analysis_lib.crypto_reach import EXPOSURE_ATTR, attach_crypto_reach
from analysis_lib.evidence import EvidenceLocation, EvidenceProducer
from analysis_lib.evidence.adapters import build_record
from analysis_lib.evidence.adapters.cdxgen import extract
from analysis_lib.findings.exploitability import (
    ExploitabilityInputs,
    exploitability_for,
    load_rules,
)
from analysis_lib.findings.reach_scope import ReachScope
from analysis_lib.findings.service_ai_convert import findings_from_service_records

RULES = load_rules()
VULN = "pkg:pypi/vuln@1.0.0"
FLASK = "pkg:pypi/flask@3.0.0"


def _component(purl, file="app.py", line=1) -> dict:
    return {
        "type": "library",
        "bom-ref": purl,
        "name": purl.split("/")[-1].split("@")[0],
        "purl": purl,
        "evidence": {"occurrences": [{"location": file, "line": line}]},
    }


def _service(name, props, **fields):
    return {
        "name": name,
        "endpoints": ["/x"],
        "properties": [{"name": key, "value": value} for key, value in props],
        **fields,
    }


def _records(services, components=(), dependencies=()):
    bom = {
        "components": list(components),
        "services": list(services),
        "dependencies": list(dependencies),
    }
    return extract(bom, source="sbom.cdx.json").records


def _service_record(records, name):
    return next(
        r for r in records if r.kind == "entry-point" and (r.attributes or {}).get("name") == name
    )


def _grade(records, components, purl):
    scope = ReachScope(
        analyzers=["atom"],
        reached={purl},
        succeeded=True,
        analyzer_types={"atom": {"pypi"}},
    )
    inputs = ExploitabilityInputs(
        rules=RULES, scope=scope, bom_components=list(components), records=records
    )
    return exploitability_for(inputs.evidence_for(purl), RULES)


# --- direction -------------------------------------------------------------

OUTBOUND = [
    pytest.param(
        _service(
            "stripe",
            [
                ("cdx:kosi:service:baseUrl", "https://api.stripe.com"),
                ("cdx:dosai:location", "app.py:3:1"),
            ],
            authenticated=True,
        ),
        id="kosi-client-service",
    ),
    pytest.param(
        _service(
            "http-client",
            [
                ("cdx:service:direction", "outbound"),
                ("cdx:dosai:authorizationRequired", "false"),
                ("cdx:dosai:location", "app.py:3:1"),
            ],
        ),
        id="dosai-outbound",
    ),
    pytest.param(
        _service(
            "ext",
            [("cdx:golem:service:host", "example.com"), ("cdx:dosai:location", "app.py:3:1")],
        ),
        id="golem-external",
    ),
    pytest.param(
        _service(
            "partner",
            [("cdx:service:direction", "inbound"), ("cdx:dosai:location", "app.py:3:1")],
            **{"x-third-party": True},
        ),
        id="third-party-mark",
    ),
]


@pytest.mark.parametrize("service", OUTBOUND)
def test_an_outbound_service_is_no_exposure_of_any_package(service):
    components = [_component(VULN)]
    records = _records([service], components)
    record = _service_record(records, service["name"])
    assert record.attributes["direction"] == "outbound"
    graded = _grade(records, components, VULN)
    assert graded.axes.exposure == "not_assessed"
    assert graded.axes.barrier == "not_assessed"
    assert graded.grade == "moderate"


def test_a_service_states_its_direction_only_from_what_the_producer_wrote():
    inbound = _service("route", [("cdx:service:direction", "bidirectional")])
    route = _service("service-orders-get", [("cdx:kosi:endpoint:framework", "spring")])
    bare = _service("bare", [("cdx:service:httpMethod", "get")])
    records = _records([inbound, route, bare])
    assert _service_record(records, "route").attributes["direction"] == "inbound"
    assert _service_record(records, "service-orders-get").attributes["direction"] == "inbound"
    assert _service_record(records, "bare").attributes["direction"] == "unknown"


def test_an_mcp_client_configuration_is_outbound_and_states_no_authentication():
    service = _service(
        "remote-tools",
        [
            ("cdx:mcp:transport", "streamable-http"),
            ("cdx:mcp:authPosture", "none"),
            ("cdx:mcp:inventorySource", "config-file"),
            ("cdx:dosai:location", "app.py:1:1"),
        ],
        group="mcp",
    )
    components = [_component(VULN)]
    records = _records([service], components)
    record = _service_record(records, "remote-tools")
    assert record.attributes["direction"] == "outbound"
    assert record.attributes["authenticatedState"] == "unknown"
    assert _grade(records, components, VULN).axes.exposure == "not_assessed"


def test_the_service_rules_skip_outbound_services_and_word_the_direction():
    classified = {"data": [{"flow": "outbound", "classification": "pii"}]}
    outbound = _service(
        "stripe",
        [("cdx:service:direction", "outbound"), ("cdx:kosi:service:baseUrl", "http://pay.test")],
        endpoints=["http://pay.test/v1"],
        trustZone="public",
        **classified,
    )
    outbound["endpoints"] = ["http://pay.test/v1"]
    inbound = _service(
        "orders",
        [("cdx:service:direction", "inbound")],
        trustZone="public",
    )
    inbound["endpoints"] = ["http://orders.test/v1"]
    unknown = _service("legacy", [], trustZone="public")
    unknown["endpoints"] = ["http://legacy.test/v1"]
    findings = findings_from_service_records(_records([outbound, inbound, unknown]))
    titles = sorted(finding.title for finding in findings)
    assert titles == [
        "Service legacy lists a cleartext HTTP endpoint across a trust boundary",
        "Service orders serves a cleartext HTTP endpoint across a trust boundary",
    ]


def test_the_crypto_join_skips_an_outbound_service():
    service = _service(
        "stripe",
        [("cdx:service:direction", "outbound"), ("cdx:dosai:authorizationRequired", "false")],
    )
    records = _records(
        [service],
        [_component(VULN)],
        [{"ref": "x", "dependsOn": [VULN]}],
    )
    crypto = _crypto_record(VULN, line=4)
    attach_crypto_reach([crypto, *records])
    assert EXPOSURE_ATTR not in (crypto.attributes or {})


# --- authentication --------------------------------------------------------


def _state(service):
    return _service_record(_records([service]), service["name"]).attributes["authenticatedState"]


MERGED = [
    # The first producer's boolean survives the merge; no kosi or dosai
    # property states anything.
    pytest.param(
        _service(
            "service-orders-get",
            [
                ("cdx:service:httpMethod", "get"),
                ("cdx:kosi:endpoint:framework", "spring"),
                ("internal:SrcFile", "openapi.json"),
            ],
            authenticated=True,
        ),
        "unknown",
        id="kosi-merged-boolean",
    ),
    pytest.param(
        _service("d1", [("cdx:dosai:location", "a.cs:1:1")], authenticated=True),
        "unknown",
        id="dosai-merged-boolean",
    ),
    pytest.param(
        _service("d2", [("cdx:dosai:allowAnonymous", "false")]),
        "unknown",
        id="dosai-allow-anonymous-false-is-the-default",
    ),
    pytest.param(
        _service("d3", [("cdx:dosai:allowAnonymous", "true")]),
        "stated-false",
        id="dosai-allow-anonymous-true",
    ),
    pytest.param(
        _service("d4", [("cdx:dosai:authScheme", "Bearer")]),
        "stated-true",
        id="dosai-auth-scheme",
    ),
    pytest.param(
        _service("d5", [("cdx:dosai:authorizationRequired", "true")]),
        "stated-true",
        id="dosai-authorization-required",
    ),
    pytest.param(
        _service(
            "spoof",
            [("cdx:service:source", "dosai"), ("cdx:service:httpMethod", "get")],
            authenticated=True,
        ),
        "unknown",
        id="source-claim-alone",
    ),
    pytest.param(
        _service("k1", [("cdx:kosi:endpoint:authentication", "none")]),
        "stated-false",
        id="kosi-none",
    ),
    pytest.param(
        _service("k2", [("cdx:kosi:endpoint:authentication", "@PermitAll")]),
        "stated-false",
        id="kosi-permit-all",
    ),
    pytest.param(
        _service("k3", [("cdx:kosi:endpoint:authentication", "anonymous")]),
        "stated-false",
        id="kosi-anonymous",
    ),
    pytest.param(
        _service("k4", [("cdx:kosi:endpoint:authentication", "@PreAuthorize(hasRole('x'))")]),
        "stated-true",
        id="kosi-annotation",
    ),
]


@pytest.mark.parametrize(("service", "expected"), MERGED)
def test_authentication_is_what_the_detector_itself_states(service, expected):
    assert _state(service) == expected


OPENAPI = [
    ('[{"bearerAuth": []}]', "stated-true"),
    ("[]", "stated-false"),
    ("[{}]", "stated-false"),
    ('[{"bearerAuth": []}, {}]', "stated-false"),
    ("anonymous", "stated-false"),
    ("not json at all but a scheme", "stated-true"),
]


@pytest.mark.parametrize(("value", "expected"), OPENAPI)
def test_an_openapi_operation_security_value_is_parsed(value, expected):
    service = _service(
        "op",
        [("internal:SrcFile", "openapi.json"), ("cdx:openapi:operationSecurity", value)],
        authenticated=True,
    )
    assert _state(service) == expected


def test_the_operation_security_property_is_read_only_from_the_openapi_reader():
    guessed = _service(
        "atom-route",
        [
            ("cdx:service:httpMethod", "get"),
            ("cdx:openapi:operationSecurity", '[{"bearerAuth": []}]'),
        ],
    )
    whole = _service(
        "api",
        [("internal:SrcFile", "openapi.json"), ("cdx:openapi:securitySchemes", "bearerAuth")],
        authenticated=True,
    )
    other_name = _service(
        "named",
        [("internal:SrcFile", "openapi.json"), ("cdx:atom:operationSecurityGuess", "true")],
    )
    claimed = _service(
        "claimed",
        [
            ("cdx:service:source", "openapi-file"),
            ("cdx:openapi:operationSecurity", '[{"bearerAuth": []}]'),
        ],
    )
    for service in (guessed, whole, other_name, claimed):
        assert _state(service) == "unknown", service["name"]


# --- the file join ---------------------------------------------------------


def _route(name, line, gated, file="app.py"):
    return _service(
        name,
        [
            ("cdx:dosai:authorizationRequired", "true" if gated else "false"),
            ("cdx:dosai:location", f"{file}:{line}:1"),
        ],
    )


def test_services_that_disagree_in_one_file_answer_unknown_without_lines():
    components = [_component(VULN, line=None), _component(FLASK, line=None)]
    for component in components:
        component["evidence"]["occurrences"][0].pop("line")
    records = _records([_route("pub", 3, False), _route("gated", 30, True)], components)
    graded = _grade(records, components, VULN)
    assert graded.axes.exposure == "unknown"
    assert graded.grade == "moderate"
    pub = _service_record(records, "pub")
    assert pub.attributes["joinedAmbiguousPurls"] == [FLASK, VULN]
    assert "joinedPurls" not in pub.attributes
    assert any("app.py" in caveat.detail for caveat in pub.caveats)


def test_services_that_disagree_in_one_file_join_by_handler_line():
    components = [_component(VULN, line=5), _component(FLASK, line=35)]
    records = _records([_route("pub", 3, False), _route("gated", 30, True)], components)
    vuln = _grade(records, components, VULN)
    assert (vuln.axes.exposure, vuln.grade) == ("likely", "high")
    flask = _grade(records, components, FLASK)
    assert (flask.axes.exposure, flask.axes.barrier) == ("unlikely", "likely")
    assert _service_record(records, "pub").attributes["joinedPurls"] == [VULN]
    assert _service_record(records, "gated").attributes["joinedPurls"] == [FLASK]


def test_services_that_agree_in_one_file_join_every_package_seen_there():
    components = [_component(VULN, line=None), _component(FLASK, line=40)]
    records = _records([_route("a", 3, True), _route("b", 30, True)], components)
    assert _service_record(records, "a").attributes["joinedPurls"] == [FLASK, VULN]


@pytest.mark.parametrize("suffix", ["#12", "#L12"])
def test_a_legacy_line_suffix_on_a_service_location_joins_like_a_component(suffix):
    service = {
        "name": "svc",
        "endpoints": ["/x"],
        "properties": [{"name": "cdx:dosai:authorizationRequired", "value": "false"}],
        "evidence": {"occurrences": [{"location": f"src/app.py{suffix}"}]},
    }
    component = _component(VULN, file="src/app.py", line=12)
    records = _records([service], [component])
    record = _service_record(records, "svc")
    assert record.locations[0].file == "src/app.py"
    assert record.locations[0].line == 12
    assert record.attributes["joinedPurls"] == [VULN]


def test_repeated_dependency_entries_for_one_service_are_merged():
    components = [_component(VULN, file="a.py"), _component(FLASK, file="b.py")]
    service = _service("svc", [("cdx:dosai:authorizationRequired", "false")])
    service["bom-ref"] = "urn:s"
    records = _records(
        [service],
        components,
        [{"ref": "urn:s", "dependsOn": [VULN]}, {"ref": "urn:s", "dependsOn": [FLASK]}],
    )
    assert _service_record(records, "svc").attributes["joinedPurls"] == [FLASK, VULN]


# --- crypto ----------------------------------------------------------------


def _crypto_record(purl, line, attributes=None, file="server.py"):
    return build_record(
        source="sbom.cdx.json",
        producer=EvidenceProducer(name="cdxgen", version="1", report_schema_version="1.6"),
        kind="occurrence",
        discriminator=f"{purl}-{line}-{sorted((attributes or {}).items())}",
        purls=(purl,),
        locations=(EvidenceLocation(file=file, line=line),),
        attributes=attributes or {},
    )


def test_a_gated_service_does_not_lower_a_tls_server_in_the_same_file():
    service = _route("gated", 3, True, file="server.py")
    records = _records([service])
    tls = _crypto_record(
        "pkg:generic/tls@1", 10, {"cdx:crypto:tls:settingSource": "tls.createServer"}
    )
    attach_crypto_reach([tls, *records])
    assert (tls.attributes or {}).get(EXPOSURE_ATTR) == "likely"


def test_a_gated_service_in_a_file_does_not_lower_crypto_with_no_line_to_join_by():
    service = _service("gated", [("cdx:dosai:authorizationRequired", "true")])
    service["evidence"] = {"occurrences": [{"location": "server.py"}]}
    records = _records([service])
    md5 = _crypto_record("pkg:generic/md5@1", 10)
    attach_crypto_reach([md5, *records])
    assert EXPOSURE_ATTR not in (md5.attributes or {})


def test_crypto_in_the_file_of_a_public_and_a_gated_service_joins_by_line():
    services = [_route("pub", 3, False, "server.py"), _route("gated", 30, True, "server.py")]
    records = _records(services)
    in_public = _crypto_record("pkg:generic/a@1", 10)
    in_gated = _crypto_record("pkg:generic/b@1", 40)
    nowhere = _crypto_record("pkg:generic/c@1", 1)
    attach_crypto_reach([in_public, in_gated, nowhere, *records])
    assert (in_public.attributes or {}).get(EXPOSURE_ATTR) == "likely"
    assert (in_gated.attributes or {}).get(EXPOSURE_ATTR) == "unlikely"
    assert (nowhere.attributes or {}).get(EXPOSURE_ATTR) == "unknown"


@pytest.mark.parametrize("word", ["exempt", "no_auth", "anonymous", "permitall"])
def test_the_crypto_and_exposure_readers_share_the_anonymous_words(word):
    producer = EvidenceProducer(name="golem", version="1", report_schema_version="1")
    route = build_record(
        source="r.json",
        producer=producer,
        kind="entry-point",
        discriminator=word,
        purls=(VULN,),
        locations=(EvidenceLocation(file="server.py", line=2),),
        attributes={"authentication": word},
    )
    crypto = _crypto_record(VULN, 4)
    attach_crypto_reach([crypto, route])
    assert (crypto.attributes or {}).get(EXPOSURE_ATTR) == "likely"
    components = [_component(VULN)]
    assert _grade([route], components, VULN).axes.exposure == "likely"


# --- credentials and identity ----------------------------------------------


def test_credentials_are_taken_out_of_endpoints_descriptions_and_properties():
    service = _service(
        "db",
        [
            ("cdx:mcp:command", "npx -y srv --token=abc123"),
            ("cdx:mcp:env", "API_KEY=sk-123456"),
            ("cdx:service:note", "callback https://u:pw@h.example/x?api_key=zzz&a=1"),
        ],
        description="connect with password=hunter2 or Authorization: Bearer abcdef123456",
    )
    service["endpoints"] = ["https://user:pw@db.internal:5432/x?token=abc&keep=1"]
    record = _service_record(_records([service]), "db")
    text = repr(record.attributes)
    for secret in ("pw@", "token=abc", "abc123", "sk-123456", "hunter2", "abcdef123456", "zzz"):
        assert secret not in text, secret
    assert record.attributes["endpoints"] == ["https://db.internal:5432/x?token=***&keep=1"]
    assert "keep=1" in text


def test_services_that_differ_only_by_bom_ref_are_distinct_records():
    first = _service("svc", [("cdx:dosai:authorizationRequired", "true")])
    second = _service("svc", [("cdx:dosai:authorizationRequired", "true")])
    first["bom-ref"] = "urn:a"
    second["bom-ref"] = "urn:b"
    records = [r for r in _records([first, second]) if r.kind == "entry-point"]
    assert len({r.id for r in records}) == 2


def test_an_atom_entry_point_answers_unknown_exposure_without_moving_the_grade():
    producer = EvidenceProducer(name="atom", version="1", report_schema_version="1")
    route = build_record(
        source="openapi.json",
        producer=producer,
        kind="entry-point",
        discriminator="/orders",
        locations=(EvidenceLocation(file="app.py", line=3),),
        attributes={"endpoint": "/orders", "method": "get"},
    )
    components = [_component(VULN)]
    seen = _records([], components)
    with_route = _grade([route, *seen], components, VULN)
    without = _grade(seen, components, VULN)
    # atom writes no operation security, so the route states nothing: the
    # axis reads unknown and the grade is the one an unjoined package gets.
    assert with_route.axes.exposure == "unknown"
    assert without.axes.exposure == "not_assessed"
    assert with_route.grade == without.grade == "moderate"
