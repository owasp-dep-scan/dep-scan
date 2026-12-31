"""The crypto reach answers: each engine's own verdict, the atom-tools
crypto-reach joins, the atom flow join, the test-path rule and the
barrier evidence, all attached to the records the crypto stage builds.

The golem and rusi reports are recordings of the current producer releases
over the corpus fixture, cut to what the join reads; the dosai recording
keeps the entry points the verdicts resolve against. The tests assert the
mapping of the answers onto the axis values, the engine and granularity
each answer names, and the caveat a join that answers nothing carries.
"""

import json
from pathlib import Path

import pytest

from analysis_lib import crypto_reach
from analysis_lib.crypto_reach import EngineReport
from analysis_lib.evidence import Evidence, EvidenceLocation, EvidencePathNode
from analysis_lib.evidence.adapters import SourcePaths
from analysis_lib.evidence.adapters import crypto as crypto_adapter
from analysis_lib.source_files import test_or_example_path as path_kind

_DATA = Path(__file__).parent / "data" / "crypto"

#: The tree the recorded report files were spelled against, as the
#: fixtures carry it.
SOURCE_ROOT = "/workdir/crypto-polyglot"


def _load(name):
    return json.loads((_DATA / name).read_text(encoding="utf-8"))


def _producer(name, version="1.0.0"):
    from analysis_lib.evidence import EvidenceProducer

    return EvidenceProducer(name=name, version=version, report_schema_version="1")


def _subject(purls=(), assets=()):
    from analysis_lib.evidence import EvidenceAsset, EvidenceSubject

    return EvidenceSubject(
        purls=list(purls),
        assets=[EvidenceAsset(**asset) for asset in assets] or None,
    )


def _record(
    producer,
    kind,
    file=None,
    line=None,
    attributes=None,
    purls=(),
    assets=(),
    confidence=None,
):
    from analysis_lib.evidence import EvidenceLocation

    locations = [EvidenceLocation(file=file, line=line)] if file else []
    return Evidence(
        schema_version="1",
        id=f"ev-{producer}-{kind}-{file}-{line}",
        producer=_producer(producer),
        kind=kind,
        polarity="negative" if kind == "weakness" else "positive",
        subject=_subject(purls=purls, assets=assets),
        source="report",
        locations=locations,
        caveats=[],
        confidence=confidence,
        attributes=dict(attributes or {}),
    )


def _attrs_of(record):
    return record.attributes or {}


def _ids(records):
    return [
        (
            r.producer.name,
            r.locations[0].file if r.locations else None,
            r.locations[0].line if r.locations else None,
        )
        for r in records
    ]


# ---------------------------------------------------------------------------
# dosai: the engine's own verdict
# ---------------------------------------------------------------------------


def test_dosai_verdict_true_names_the_entry_points_and_the_exposure():
    record = _record(
        "dosai",
        "weakness",
        file="Hashing.cs",
        line=16,
        attributes={
            "ReachableFromEntryPoint": "True",
            "entryPointIds": "ep1,ep2",
        },
    )
    report = {
        "CryptoDataFlows": {
            "EntryPoints": [
                {
                    "Id": "ep1",
                    "Route": "/upload",
                    "HttpMethod": "POST",
                    "AuthorizationRequired": False,
                },
                {
                    "Id": "ep2",
                    "Route": "/export",
                    "HttpMethod": "GET",
                    "AuthorizationRequired": True,
                },
            ]
        }
    }
    crypto_reach.attach_crypto_reach([record], dosai_reports=[report], dosai_ran=True)
    attrs = _attrs_of(record)
    assert attrs[crypto_reach.REACH_ATTR] == "likely"
    assert attrs[crypto_reach.REACH_ENGINE_ATTR] == "dosai"
    assert attrs[crypto_reach.REACH_GRANULARITY_ATTR] == "record"
    assert "POST /upload" in attrs[crypto_reach.REACH_EVIDENCE_ATTR]
    # One entry point requires no authorization and one does: the answer
    # that says the use is not exposed needs every entry point to say so.
    assert attrs[crypto_reach.EXPOSURE_ATTR] == "unknown"


def test_dosai_anonymous_entry_points_expose_the_use():
    record = _record(
        "dosai",
        "weakness",
        file="Hashing.cs",
        line=16,
        attributes={"ReachableFromEntryPoint": "True", "entryPointIds": "ep1"},
    )
    report = {
        "CryptoDataFlows": {
            "EntryPoints": [
                {
                    "Id": "ep1",
                    "Route": "/upload",
                    "HttpMethod": "POST",
                    "AuthorizationRequired": False,
                }
            ]
        }
    }
    crypto_reach.attach_crypto_reach([record], dosai_reports=[report], dosai_ran=True)
    attrs = _attrs_of(record)
    assert attrs[crypto_reach.EXPOSURE_ATTR] == "likely"
    assert "POST /upload" in attrs[crypto_reach.EXPOSURE_EVIDENCE_ATTR]


def test_dosai_authenticated_entry_points_keep_the_use_out():
    record = _record(
        "dosai",
        "weakness",
        file="Hashing.cs",
        line=16,
        attributes={"ReachableFromEntryPoint": "True", "entryPointIds": "ep1"},
    )
    report = {
        "CryptoDataFlows": {
            "EntryPoints": [
                {
                    "Id": "ep1",
                    "Route": "/export",
                    "HttpMethod": "GET",
                    "AuthorizationRequired": True,
                }
            ]
        }
    }
    crypto_reach.attach_crypto_reach([record], dosai_reports=[report], dosai_ran=True)
    assert _attrs_of(record)[crypto_reach.EXPOSURE_ATTR] == "unlikely"


def test_dosai_verdict_false_is_the_dead_evidence():
    record = _record(
        "dosai",
        "occurrence",
        file="Gcm.cs",
        line=19,
        attributes={"ReachableFromEntryPoint": "False", "entryPointIds": ""},
    )
    crypto_reach.attach_crypto_reach([record], dosai_reports=[{}], dosai_ran=True)
    attrs = _attrs_of(record)
    assert attrs[crypto_reach.REACH_ATTR] == "unlikely"
    assert attrs[crypto_reach.PRESENCE_ATTR] == "unlikely"
    assert "dosai" in attrs[crypto_reach.PRESENCE_EVIDENCE_ATTR]
    assert attrs[crypto_reach.EXPOSURE_ATTR] == "unlikely"


def test_dosai_false_verdict_on_a_finding_in_no_method_is_not_dead_evidence():
    """dosai states a false verdict for the lambda-body finding it placed in
    no method, beside a true one for the finding of the same line it did
    place (the TlsClient.cs pair of the corpus fixture). The unplaced one
    reads unknown and writes no dead-code presence; a finding with a method
    keeps the dead reading."""
    unplaced = _record(
        "dosai",
        "weakness",
        file="TlsClient.cs",
        line=16,
        attributes={"ReachableFromEntryPoint": "False", "method": ""},
    )
    placed = _record(
        "dosai",
        "weakness",
        file="Gcm.cs",
        line=19,
        attributes={"ReachableFromEntryPoint": "False", "method": "Demo.Unused():void"},
    )
    crypto_reach.attach_crypto_reach([unplaced, placed], dosai_reports=[{}], dosai_ran=True)
    attrs = _attrs_of(unplaced)
    assert attrs[crypto_reach.REACH_ATTR] == "unknown"
    assert crypto_reach.PRESENCE_ATTR not in attrs
    assert _attrs_of(placed)[crypto_reach.REACH_ATTR] == "unlikely"
    assert _attrs_of(placed)[crypto_reach.PRESENCE_ATTR] == "unlikely"


def test_dosai_without_a_verdict_answers_unknown_once_dosai_ran():
    record = _record("dosai", "occurrence", file="Gcm.cs", line=20, attributes={})
    crypto_reach.attach_crypto_reach([record], dosai_reports=[{}], dosai_ran=True)
    attrs = _attrs_of(record)
    assert attrs[crypto_reach.REACH_ATTR] == "unknown"
    assert "verdict" in attrs[crypto_reach.REACH_REASON_ATTR]


def test_dosai_without_a_run_answers_nothing():
    """A dosai record of a scan whose dosai pass never ran carries no
    reach answer, rather than an answer dosai did not state."""
    record = _record("dosai", "occurrence", file="Gcm.cs", line=20, attributes={})
    crypto_reach.attach_crypto_reach([record], dosai_ran=False)
    assert crypto_reach.REACH_ATTR not in _attrs_of(record)


# ---------------------------------------------------------------------------
# golem: the atom-tools package join over a recorded report
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def golem_join():
    report = _load("golem-reach-go.json")
    records = crypto_adapter.extract_golem(
        report, source="slices/go/root/semantics.slices.json", source_root=SOURCE_ROOT
    ).records
    crypto_reach.attach_crypto_reach(
        records,
        engine_reports=[EngineReport("golem", str(_DATA / "golem-reach-go.json"), report)],
        scan_root=SOURCE_ROOT,
    )
    return records


def test_golem_package_join_names_the_package_and_the_grain(golem_join):
    """Every golem record of the recorded report carries the join answer
    at package grain, from the engine's own reachable-from-roots verdict."""
    for record in golem_join:
        if record.producer.name != "golem":
            continue
        attrs = _attrs_of(record)
        assert attrs[crypto_reach.REACH_ENGINE_ATTR] == "atom-tools"
        assert attrs[crypto_reach.REACH_GRANULARITY_ATTR] == "package"
        assert attrs[crypto_reach.REACH_ATTR] in ("likely", "unknown", "unlikely")


def test_golem_package_on_a_flow_that_reaches_an_endpoint_answers_likely(golem_join):
    """The seal site sits in the one package whose flows reach a named
    endpoint, so the join answers likely and names the route."""
    answers = {}
    for record in golem_join:
        file = record.locations[0].file if record.locations else ""
        if record.producer.name == "golem" and file == "internal/gcm/seal.go":
            attrs = _attrs_of(record)
            answers[(record.kind, record.locations[0].line)] = (
                attrs[crypto_reach.REACH_ATTR],
                attrs[crypto_reach.REACH_EVIDENCE_ATTR],
            )
    assert answers
    for (kind, _line), (value, evidence) in answers.items():
        assert value == "likely", (kind, evidence)
        assert "/export" in evidence
    # A likely answer at package grain still leaves the exposure unknown:
    # the endpoint names no authorization.
    exposure = [
        _attrs_of(record)[crypto_reach.EXPOSURE_ATTR]
        for record in golem_join
        if record.producer.name == "golem"
        and record.locations
        and record.locations[0].file == "internal/gcm/seal.go"
    ]
    assert set(exposure) == {"unknown"}


def test_golem_package_without_flows_answers_unknown_not_unreachable(golem_join):
    """The gitid site sits in a live package (every node reachable from
    the roots) that no flow passes through: the join answers unknown at
    package grain, never unreachable."""
    seen = [
        _attrs_of(record)[crypto_reach.REACH_ATTR]
        for record in golem_join
        if record.producer.name == "golem"
        and record.locations
        and record.locations[0].file == "internal/gitid/gitid.go"
    ]
    assert seen and set(seen) == {"unknown"}


def test_golem_weakness_finding_reads_the_join_answer(golem_join):
    """The TLS finding's own record carries the join answer, so a finding
    built from it grades without an occurrence record beside it."""
    weaknesses = [
        record
        for record in golem_join
        if record.kind == "weakness"
        and record.locations
        and record.locations[0].file == "internal/tlsconfig/tls.go"
    ]
    assert weaknesses
    attrs = _attrs_of(weaknesses[0])
    assert attrs[crypto_reach.REACH_ATTR] == "unknown"
    assert attrs[crypto_reach.REACH_ENGINE_ATTR] == "atom-tools"


# ---------------------------------------------------------------------------
# rusi: the atom-tools function join over a recorded report
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def rusi_join():
    report = _load("rusi-reach-rust.json")
    records = crypto_adapter.extract_rusi(
        report, source="analysis/rusi/rust/root/rusi.json", source_root=SOURCE_ROOT
    ).records
    crypto_reach.attach_crypto_reach(
        records,
        engine_reports=[EngineReport("rusi", str(_DATA / "rusi-reach-rust.json"), report)],
        scan_root=SOURCE_ROOT,
    )
    return records


def test_rusi_function_join_states_the_grain(rusi_join):
    """The material with an enclosing function joins at function grain; the
    libraries carry no function and join at package grain, and every
    answer names which one it is."""
    grains = {}
    for record in rusi_join:
        attrs = _attrs_of(record)
        grains.setdefault(attrs.get(crypto_reach.REACH_GRANULARITY_ATTR), 0)
        grains[attrs.get(crypto_reach.REACH_GRANULARITY_ATTR)] += 1
    assert grains.get("function") and grains.get("package")
    for record in rusi_join:
        attrs = _attrs_of(record)
        assert attrs[crypto_reach.REACH_ENGINE_ATTR] == "atom-tools"
        assert attrs[crypto_reach.REACH_ATTR] in ("likely", "unknown", "unlikely")


def test_rusi_material_in_no_endpoint_closure_answers_unknown_with_callers(rusi_join):
    """The nightly_export material sits in the call graph with a static
    caller and no endpoint closure: unknown, with the callers named."""
    answers = [
        _attrs_of(record)
        for record in rusi_join
        if record.locations
        and record.locations[0].file == "src/job.rs"
        and _attrs_of(record).get(crypto_reach.REACH_GRANULARITY_ATTR) == "function"
    ]
    assert answers
    attrs = answers[0]
    assert attrs[crypto_reach.REACH_ATTR] == "unknown"
    assert "callers" in attrs.get(crypto_reach.REACH_EVIDENCE_ATTR, "")


# ---------------------------------------------------------------------------
# the atom flow join: the languages the engines do not read
# ---------------------------------------------------------------------------


def test_atom_flow_join_answers_likely_on_the_exact_line():
    use = _record("cdxgen", "occurrence", file="ts/src/token.ts", line=7)
    flow = Evidence(
        schema_version="1",
        id="ev-flow-1",
        producer=_producer("atom"),
        kind="reached-flow",
        polarity="positive",
        subject=_subject(purls=["pkg:npm/express@4"]),
        source="reachables.slices.json",
        locations=[],
        caveats=[],
        path=[
            EvidencePathNode(file="ts/src/routes.ts", line=9),
            EvidencePathNode(file="ts/src/token.ts", line=7),
        ],
    )
    crypto_reach.attach_crypto_reach([use, flow], atom_records=[flow], atom_ran=True)
    attrs = _attrs_of(use)
    assert attrs[crypto_reach.REACH_ATTR] == "likely"
    assert attrs[crypto_reach.REACH_ENGINE_ATTR] == "atom"
    assert attrs[crypto_reach.REACH_GRANULARITY_ATTR] == "flow"
    assert attrs[crypto_reach.EXPOSURE_ATTR] == "unknown"


def test_atom_flow_join_answers_unknown_at_file_grain():
    use = _record("cdxgen", "occurrence", file="app/legacy.py", line=12)
    flow = Evidence(
        schema_version="1",
        id="ev-flow-2",
        producer=_producer("atom"),
        kind="reached-flow",
        polarity="positive",
        subject=_subject(purls=["pkg:pypi/flask@3"]),
        source="reachables.slices.json",
        locations=[],
        caveats=[],
        path=[EvidencePathNode(file="app/legacy.py", line=44)],
    )
    crypto_reach.attach_crypto_reach([use, flow], atom_records=[flow], atom_ran=True)
    attrs = _attrs_of(use)
    assert attrs[crypto_reach.REACH_ATTR] == "unknown"
    assert attrs[crypto_reach.REACH_GRANULARITY_ATTR] == "file"


def test_atom_flow_join_without_a_flow_is_not_assessed_with_a_caveat():
    """A use no flow passes through is not unreachable: the scan read no
    flow for its file, and the record says so with a caveat."""
    use = _record("cdxgen", "occurrence", file="app/legacy.py", line=12)
    flow = Evidence(
        schema_version="1",
        id="ev-flow-3",
        producer=_producer("atom"),
        kind="reached-flow",
        polarity="positive",
        subject=_subject(purls=["pkg:pypi/flask@3"]),
        source="reachables.slices.json",
        locations=[],
        caveats=[],
        path=[EvidencePathNode(file="app/cache_key.py", line=14)],
    )
    crypto_reach.attach_crypto_reach([use, flow], atom_records=[flow], atom_ran=True)
    attrs = _attrs_of(use)
    assert attrs[crypto_reach.REACH_ATTR] == "not_assessed"
    assert any(caveat.kind == "coverage-gap" for caveat in use.caveats)


def test_atom_flow_join_does_not_overwrite_an_engine_answer():
    engine_answer = _record(
        "golem",
        "weakness",
        file="internal/tlsconfig/tls.go",
        line=11,
        attributes={
            crypto_reach.REACH_ATTR: "unknown",
            crypto_reach.REACH_ENGINE_ATTR: "atom-tools",
            crypto_reach.REACH_GRANULARITY_ATTR: "package",
        },
    )
    late_flow = Evidence(
        schema_version="1",
        id="ev-flow-4",
        producer=_producer("atom"),
        kind="reached-flow",
        polarity="positive",
        subject=_subject(),
        source="reachables.slices.json",
        locations=[],
        caveats=[],
        path=[EvidencePathNode(file="internal/tlsconfig/tls.go", line=11)],
    )
    crypto_reach.attach_crypto_reach(
        [engine_answer, late_flow], atom_records=[late_flow], atom_ran=True
    )
    assert _attrs_of(engine_answer)[crypto_reach.REACH_ATTR] == "unknown"
    assert _attrs_of(engine_answer)[crypto_reach.REACH_ENGINE_ATTR] == "atom-tools"


def test_no_atom_slices_answer_not_assessed():
    use = _record("cdxgen", "occurrence", file="src/seal.js", line=14)
    crypto_reach.attach_crypto_reach([use], atom_records=[], atom_ran=False)
    attrs = _attrs_of(use)
    assert attrs[crypto_reach.REACH_ATTR] == "not_assessed"
    assert "atom slices" in attrs[crypto_reach.REACH_REASON_ATTR]


# ---------------------------------------------------------------------------
# test and example code, and the barrier evidence
# ---------------------------------------------------------------------------


def test_test_path_sets_presence_unlikely():
    for file in (
        "java/src/test/java/org/example/VaultTest.java",
        "tests/test_cache_key.py",
        "internal/legacy/legacy_test.go",
        "kotlin/src/test/kotlin/demo/CryptoTest.kt",
    ):
        record = _record("cdxgen", "occurrence", file=file, line=13)
        crypto_reach.attach_crypto_reach([record])
        attrs = _attrs_of(record)
        assert attrs[crypto_reach.PRESENCE_ATTR] == "unlikely", file
        assert "test path" in attrs[crypto_reach.PRESENCE_EVIDENCE_ATTR]


@pytest.mark.parametrize(
    "file, place",
    [
        ("app/src/main/kotlin/com/example/Main.kt", None),
        ("src/main/java/com/test/demo/Main.java", None),
        ("src/jvmMain/kotlin/com/example/Main.kt", None),
        ("src/debug/scala/org/samples/Main.scala", None),
        ("examples/app/src/main/kotlin/com/acme/Main.kt", "example path"),
        ("tests/app/src/main/java/com/acme/Main.java", "test path"),
        ("src/commonTest/kotlin/com/acme/Cases.kt", "test path"),
        ("src/integrationTest/java/com/acme/Cases.java", "test path"),
        ("src/testFixtures/java/com/acme/Cases.java", "test path"),
        ("src/latest/java/com/acme/Main.java", None),
        ("com/example/Main.java", "example path"),
        ("src/example/main.go", "example path"),
    ],
)
def test_package_directories_of_a_source_root_say_nothing(file, place):
    assert path_kind(file) == place


def test_example_path_sets_presence_unlikely():
    record = _record("cdxgen", "occurrence", file="examples/seal/main.go", line=9)
    crypto_reach.attach_crypto_reach([record])
    assert _attrs_of(record)[crypto_reach.PRESENCE_ATTR] == "unlikely"


@pytest.mark.parametrize(
    "file, presence",
    [
        ("admin/test_smtp.php", None),
        ("admin/Smtp_test.PHTML", None),
        ("tests/smtp.php", "unlikely"),
        ("admin/smtp.test.php", "unlikely"),
        ("admin/test_smtp.py", "unlikely"),
        ("pkg/smtp_test.go", "unlikely"),
    ],
)
def test_a_php_page_named_like_a_test_is_not_test_code(file, presence):
    record = _record("cdxgen", "occurrence", file=file, line=3)
    crypto_reach.attach_crypto_reach([record])
    assert _attrs_of(record).get(crypto_reach.PRESENCE_ATTR) == presence


def test_a_dead_verdict_beats_a_test_path_neither_hides():
    """The dead answer and the test path both write their own evidence;
    presence stays unlikely once either wrote it."""
    record = _record(
        "dosai",
        "occurrence",
        file="tests/test_cache_key.py",
        line=8,
        attributes={"ReachableFromEntryPoint": "False"},
    )
    crypto_reach.attach_crypto_reach([record], dosai_reports=[{}], dosai_ran=True)
    attrs = _attrs_of(record)
    assert attrs[crypto_reach.PRESENCE_ATTR] == "unlikely"


def test_observed_post_quantum_group_is_a_proven_barrier():
    record = _record(
        "cdxgen",
        "occurrence",
        file="certs/server.crt",
        line=1,
        attributes={"cdx:crypto:tls:pqOutcome": "negotiated"},
    )
    crypto_reach.attach_crypto_reach([record])
    attrs = _attrs_of(record)
    assert attrs[crypto_reach.BARRIER_ATTR] == "proven"
    assert "negotiated" in attrs[crypto_reach.BARRIER_EVIDENCE_ATTR]


def test_stated_non_security_use_is_a_proven_barrier():
    record = _record(
        "golem",
        "occurrence",
        file="app/cache_key.py",
        line=14,
        attributes={"crypto:non-security-use": "the hash spreads cache keys across buckets"},
    )
    crypto_reach.attach_crypto_reach([record])
    assert _attrs_of(record)[crypto_reach.BARRIER_ATTR] == "proven"


def test_a_classical_outcome_is_no_barrier():
    record = _record(
        "cdxgen",
        "occurrence",
        file="certs/server.crt",
        line=1,
        attributes={"cdx:crypto:tls:pqOutcome": "not-offered"},
    )
    crypto_reach.attach_crypto_reach([record])
    assert crypto_reach.BARRIER_ATTR not in _attrs_of(record)


# ---------------------------------------------------------------------------
# the golem join without its input: the caveat, never a verdict
# ---------------------------------------------------------------------------


def test_a_golem_record_without_its_report_is_not_assessed_with_a_caveat():
    """The engine's records exist but the report the join reads was left
    unread: the records answer not_assessed with a stage caveat, never
    unreachable."""
    records = crypto_adapter.extract_golem(
        _load("golem-crypto-polyglot.json"),
        source="slices/go/root/semantics.slices.json",
        source_root=SOURCE_ROOT,
    ).records
    caveats = crypto_reach.attach_crypto_reach(records, engine_reports=[])
    assert any("crypto-reach" in caveat.detail for caveat in caveats)
    for record in records:
        if record.producer.name == "golem":
            attrs = _attrs_of(record)
            assert attrs[crypto_reach.REACH_ATTR] == "not_assessed"
            assert any(caveat.kind == "coverage-gap" for caveat in record.caveats)


def test_the_scala_join_is_not_assessed_on_atom_tools_main():
    """atom-tools main joins golem, rusi, dosai and kosi; a scalasem record
    is out of its scope until the scalasem join lands, and the record says
    so rather than answering."""
    record = _record("scalasem", "occurrence", file="src/main.scala", line=5)
    crypto_reach.attach_crypto_reach([record])
    assert crypto_reach.REACH_ATTR not in _attrs_of(record)


# ---------------------------------------------------------------------------
# the join finds a record's item by its own place
# ---------------------------------------------------------------------------


def _join_document(*items):
    return {"engines": [{"engine": "rusi", "items": list(items)}]}


def _function_item(file, line, function):
    return {
        "Engine": "rusi",
        "File": f"{SOURCE_ROOT}/{file}",
        "LineNumber": line,
        "Reach": {
            "granularity": "function",
            "function": function,
            "state": "in-graph-no-endpoint-reach",
        },
    }


def test_a_function_answer_is_not_given_to_another_line_of_the_file():
    """The join item of one function answers for that function only. A use
    elsewhere in the same file, which the join has no item for, is not
    assessed and does not read the neighbouring function's answer."""
    document = _join_document(_function_item("src/job.rs", 29, "cryptopg::job::nightly"))
    index = crypto_reach._JoinIndex(document, SourcePaths([SOURCE_ROOT]))
    on_item = _record("rusi", "occurrence", file="src/job.rs", line=29)
    elsewhere = _record("rusi", "occurrence", file="src/job.rs", line=80)
    assert index.for_record(on_item) is not None
    assert index.for_record(elsewhere) is None
    crypto_reach._apply_join([elsewhere], index, "")
    attrs = _attrs_of(elsewhere)
    assert attrs[crypto_reach.REACH_ATTR] == "not_assessed"


def test_a_package_answer_still_covers_the_other_lines_of_its_file():
    package = {
        "Engine": "rusi",
        "File": f"{SOURCE_ROOT}/src/job.rs",
        "LineNumber": 8,
        "Reach": {"granularity": "package", "package": "cryptopg", "packageOnFlow": False},
    }
    index = crypto_reach._JoinIndex(_join_document(package), SourcePaths([SOURCE_ROOT]))
    other_line = _record("rusi", "occurrence", file="src/job.rs", line=80)
    assert index.for_record(other_line) is package


def test_a_rule_id_never_joins_a_record_to_an_item_at_another_place():
    """Two uses of one rule sit in two files; the item of the first is not
    the answer for the second."""
    item = _function_item("src/a.rs", 5, "cryptopg::a::f")
    item["RuleId"] = "RUSI-CRYPTO-WEAK-HASH"
    index = crypto_reach._JoinIndex(_join_document(item), SourcePaths([SOURCE_ROOT]))
    other = _record(
        "rusi",
        "weakness",
        file="src/b.rs",
        line=7,
        attributes={"ruleId": "RUSI-CRYPTO-WEAK-HASH"},
    )
    assert index.for_record(other) is None
    placeless = _record("rusi", "weakness", attributes={"ruleId": "RUSI-CRYPTO-WEAK-HASH"})
    assert index.for_record(placeless) is item


# ---------------------------------------------------------------------------
# exposure of a TLS setting
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "attributes, expected",
    [
        ({"cdx:crypto:tls:configSource": "nginx"}, "likely"),
        ({"cdx:crypto:tls:settingSource": "tls.createServer.ecdhCurve"}, "likely"),
        # A client agent dials out and accepts nothing.
        ({"cdx:crypto:tls:settingSource": "new https.Agent.ecdhCurve"}, None),
        ({"cdx:crypto:tls:configSource": "golem"}, None),
        ({}, None),
    ],
)
def test_a_server_tls_setting_is_exposed_and_a_client_setting_is_not(attributes, expected):
    record = _record("cdxgen", "occurrence", file="conf/nginx.conf", line=3, attributes=attributes)
    crypto_reach.attach_crypto_reach([record])
    assert _attrs_of(record).get(crypto_reach.EXPOSURE_ATTR) == expected


def test_a_tls_setting_keeps_the_exposure_an_engine_already_answered():
    record = _record(
        "dosai",
        "occurrence",
        file="Program.cs",
        line=4,
        attributes={
            "ReachableFromEntryPoint": "True",
            "entryPointIds": "ep1",
            "cdx:crypto:tls:configSource": "nginx",
        },
    )
    report = {
        "CryptoDataFlows": {
            "EntryPoints": [
                {"Id": "ep1", "Route": "/x", "HttpMethod": "GET", "AuthorizationRequired": True}
            ]
        }
    }
    crypto_reach.attach_crypto_reach([record], dosai_reports=[report], dosai_ran=True)
    assert _attrs_of(record)[crypto_reach.EXPOSURE_ATTR] == "unlikely"


def test_a_server_tls_setting_overrides_an_unknown_exposure():
    record = _record(
        "cdxgen",
        "occurrence",
        file="server.js",
        line=3,
        attributes={"cdx:crypto:tls:settingSource": "https.createServer.ciphers"},
    )
    crypto_reach._set_exposure(record, value="unknown")
    crypto_reach._apply_tls_exposure([record])
    assert _attrs_of(record)[crypto_reach.EXPOSURE_ATTR] == "likely"


def test_a_malformed_engine_verdict_in_a_join_item_states_a_gap_not_an_exception():
    """A join item whose engine verdict is not an object must not abort the
    scan: it reads as an answer without the dead-code evidence."""
    for bad in ("none", ["x"], 3):
        axes = crypto_reach._axes_from_join_item(
            {
                "Engine": "golem",
                "Reach": {
                    "granularity": "package",
                    "packageOnFlow": True,
                    "engineRootVerdict": bad,
                },
            }
        )
        assert axes["value"] == "unknown"
        assert "presence" not in axes


@pytest.mark.parametrize(
    "fields, reason",
    [
        ({}, ""),
        ({"diagnostics": [{"kind": "recurse"}]}, "did not analyze every module"),
        ({"diagnostics": [{"kind": "package"}]}, "errors in the code"),
        ({"runtime": {"modulesComplete": False}}, "every package of the build"),
    ],
)
def test_a_package_is_not_dead_when_golem_lacks_code_of_the_project(monkeypatch, fields, reason):
    """The code that is missing from the report may use the package. The
    other report of the scan being whole does not change that."""
    item = {
        "Engine": "golem",
        "File": f"{SOURCE_ROOT}/seal.go",
        "LineNumber": 8,
        "Reach": {
            "granularity": "package",
            "engineRootVerdict": {"nodesInPackage": 3, "reachableNodesInPackage": 0},
        },
    }
    monkeypatch.setattr(
        crypto_reach, "_crypto_reach_document", lambda reports: (_join_document(item), "")
    )
    record = _record("golem", "occurrence", file="seal.go", line=8)
    crypto_reach.attach_crypto_reach(
        [record],
        engine_reports=[
            EngineReport("golem", "a.json", {}, source="report"),
            EngineReport("golem", "b.json", fields, source="other"),
        ],
        scan_root=SOURCE_ROOT,
    )
    attrs = _attrs_of(record)
    if reason:
        assert attrs[crypto_reach.REACH_ATTR] == "not_assessed"
        assert reason in attrs[crypto_reach.REACH_REASON_ATTR]
        assert crypto_reach.PRESENCE_ATTR not in attrs
    else:
        assert attrs[crypto_reach.REACH_ATTR] == attrs[crypto_reach.PRESENCE_ATTR] == "unlikely"


def test_a_flow_to_an_endpoint_counts_when_golem_lacks_code_of_the_project():
    reach = {
        "granularity": "package",
        "engineRootVerdict": {"nodesInPackage": 3, "reachableNodesInPackage": 0},
        "flowsThroughPackageReachEndpoints": ["/export"],
    }
    axes = crypto_reach._axes_from_join_item({"Engine": "golem", "Reach": reach}, "a gap")
    assert axes["value"] == "likely"


# ---------------------------------------------------------------------------
# a scan of several projects
# ---------------------------------------------------------------------------


def _engine_report(engine, file, function, absolute):
    """The least of a report: one finding of a weak hash in ``file``."""
    return {
        "tool": {"name": engine},
        "options": {"directory": absolute},
        "crypto": {"findings": [{"file": file, "function": function}]},
    }


@pytest.fixture()
def joined_by_report(monkeypatch):
    """The join of a report is one item for each of its findings, spelled
    the way the engine spelled the file."""

    def document(reports):
        ((engine, _path, report),) = reports
        items = [
            {
                "Engine": engine,
                "File": finding["file"],
                "LineNumber": 5,
                "RuleId": "weak-crypto",
                "Reach": {
                    "granularity": "function",
                    "state": "x",
                    "function": finding["function"],
                },
            }
            for finding in report["crypto"]["findings"]
        ]
        for item in items:
            if item["Reach"]["function"] == "reached":
                item["Reach"].update(state="reachable-from-endpoint", endpoints=["GET /"])
        return {"engines": [{"engine": engine, "items": items}]}, ""

    monkeypatch.setattr(crypto_reach, "_crypto_reach_document", document)


@pytest.mark.parametrize("engine", ["rusi", "kosi", "golem"])
def test_two_projects_with_the_same_file_keep_their_own_reach(joined_by_report, engine):
    """rusi and kosi write paths relative to their project and golem writes
    absolute ones. Either way each project's use gets its own answer."""
    reports, records = [], []
    for project, function in (("a", "reached"), ("b", "unreached")):
        root = f"/tree/{project}"
        file = f"{root}/src/main.rs" if engine == "golem" else "src/main.rs"
        report = _engine_report(engine, file, function, root)
        reports.append(EngineReport(engine, f"/r/{project}.json", report, root, project))
        record = _record(engine, "weakness", file=f"{project}/src/main.rs", line=5)
        record.source = project
        records.append(record)
    crypto_reach.attach_crypto_reach(records, engine_reports=reports, scan_root="/tree")
    assert [_attrs_of(r)[crypto_reach.REACH_ATTR] for r in records] == ["likely", "unknown"]


def test_a_use_without_a_place_never_takes_the_reach_of_another_project(joined_by_report):
    """The rule alone joins a use that names no file, but only within the
    report the use comes from."""
    reports = [
        EngineReport(
            "rusi", "/r/a", _engine_report("rusi", "x.rs", "reached", "/t/a"), "/t/a", "a"
        ),
        EngineReport("rusi", "/r/b", {"crypto": {"findings": []}}, "/t/b", "b"),
    ]
    record = _record("rusi", "weakness", attributes={"ruleId": "weak-crypto"})
    record.source = "b"
    crypto_reach.attach_crypto_reach([record], engine_reports=reports, scan_root="/t")
    assert _attrs_of(record)[crypto_reach.REACH_ATTR] == "not_assessed"


def test_a_record_with_a_file_outside_the_tests_is_not_a_test_use():
    record = _record("cdxgen", "occurrence", file="tests/key.pem")
    record.locations.append(EvidenceLocation(file="src/key.pem"))
    crypto_reach.attach_crypto_reach([record])
    assert crypto_reach.PRESENCE_ATTR not in _attrs_of(record)
