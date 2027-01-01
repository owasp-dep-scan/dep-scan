"""The hardening facts of a binary as Barrier evidence.

The recorded ``binary-facts.json`` is what dep-scan's review step wrote for
a real blint run over Apple's ``/bin/ls`` (a Mach-O universal file): the
first entry carries the run's own symbol table (cut to the first twenty
names the tests read and marked incomplete), the second keeps the whole
table. The hardening facts are the run's own.
"""

import json
import os

import pytest

from analysis_lib.analyzers import default as default_registry
from analysis_lib.evidence.adapters import blint as blint_adapter
from analysis_lib.findings.exploitability import (
    ExploitabilityInputs,
    assess_finding_axes,
    assess_package,
    load_rules,
)

_HERE = os.path.dirname(os.path.abspath(__file__))
_DATA = os.path.join(_HERE, "data", "memsafe-contract")

HARDENED_BINARY = "/scan/root/ls"
PLATFORM_PURL = "pkg:npm/%40napi-rs/nice-darwin-arm64@1.1.1"


def _load(name):
    with open(os.path.join(_DATA, name), encoding="utf-8") as fp:
        return json.load(fp)


@pytest.fixture
def facts_records():
    result = blint_adapter.extract(
        None,
        source="analysis/blint/findings.json",
        facts_document=_load("binary-facts.json"),
        facts_source="analysis/blint/binary-facts.json",
        source_root="/scan/root",
    )
    assert result.status == "completed"
    return result.records


def test_the_facts_record_carries_the_hardening_and_symbol_facts(facts_records):
    assert len(facts_records) == 2
    record = facts_records[0]
    assert record.kind == "presence"
    assert record.polarity == "positive"
    assert record.producer.name == "blint"
    assert record.locations[0].file == "ls"
    hardening = record.attributes["hardening"]["securityProperties"]
    assert hardening["pie"] is True
    assert hardening["hardened_runtime"] is False
    symbols = record.attributes["symbols"]
    assert symbols["stripped"] is True
    assert symbols["complete"] is True
    assert isinstance(symbols["names"], list)


def test_a_hardened_binary_is_a_proven_barrier_and_an_unhardened_one_is_unlikely():
    from analysis_lib.evidence import Evidence, EvidenceLocation, EvidenceProducer, EvidenceSubject

    def facts_record(security):
        return Evidence(
            schema_version="1",
            id="r",
            producer=EvidenceProducer(
                name="blint", version="4.1.1", report_schema_version="unknown"
            ),
            kind="presence",
            polarity="positive",
            subject=EvidenceSubject(purls=["pkg:generic/app@1"]),
            source="facts",
            locations=[EvidenceLocation(file="app")],
            caveats=[],
            attributes={"hardening": {"securityProperties": security, "memorySafety": {}}},
        )

    hardened = facts_record({"pie": True, "nx": True, "canary": True})
    unhardened = facts_record({"pie": False, "nx": False, "canary": False})
    from analysis_lib.findings.exploitability import _blint_barrier

    assert _blint_barrier(hardened) == "proven"
    assert _blint_barrier(unhardened) == "unlikely"
    undecided = facts_record({"pie": None, "nx": None})
    assert _blint_barrier(undecided) == "unknown"


def test_the_registry_declares_the_barrier_for_blint_findings(facts_records):
    """A binary-hardening finding on the recorded binary grades with the
    barrier axis filled from the facts record of the same binary."""
    spec = default_registry().by_name("blint")
    assert spec is not None
    assert spec.axes.get("presence") == ("presence",)
    assert spec.axes.get("barrier") == ("presence",)
    finding = {
        "producer": {"name": "blint"},
        "rule": "CHECK_NX",
        "category": "binary-hardening",
        "severity": "critical",
        "components": [],
        "locations": [{"file": "ls"}],
    }
    check_record = blint_adapter.extract(
        {
            "findings": [
                {
                    "id": "CHECK_NX",
                    "title": "Missing NX",
                    "severity": "critical",
                    "filename": HARDENED_BINARY,
                    "finding_id": "abc",
                }
            ]
        },
        source="analysis/blint/findings.json",
        source_root="/scan/root",
    ).records[0]
    assessment = assess_finding_axes(
        finding, spec, load_rules(), records=[check_record, *facts_records]
    )
    assert assessment is not None
    assert assessment.axes.presence == "proven"
    assert assessment.axes.barrier == "proven"
    assert (assessment.sources or {}).get("presence") == ["blint"]
    assert (assessment.sources or {}).get("barrier") == ["blint"]


def test_a_package_with_an_attributed_binary_grades_the_binary_s_barrier(tmp_path):
    """The facts record of a binary the install path attributes to the
    platform package fills that package's barrier, and the evidence cites
    the record."""
    from analysis_lib.findings.exploitability import evidence_ids, exploitability_for
    from depscan.lib.memory_safety import install_path_index

    tree = tmp_path / "tree"
    binary = tree / "node_modules/@napi-rs/nice-darwin-arm64/nice.darwin-arm64.node"
    binary.parent.mkdir(parents=True)
    binary.write_text("stand-in\n")
    index = install_path_index([_load("node-modules-bom.json")], str(tree))
    result = blint_adapter.extract(
        None,
        source="analysis/blint/findings.json",
        facts_document=_load("npm-binary-facts.json"),
        facts_source="analysis/blint/binary-facts.json",
        source_root="/scan/root",
        install_index=index,
    )
    assert result.status == "completed"
    facts = [record for record in result.records if "hardening" in (record.attributes or {})]
    assert len(facts) == 1
    assert facts[0].subject.purls == [PLATFORM_PURL]
    inputs = ExploitabilityInputs(
        rules=load_rules(),
        bom_components=[{"name": "nice-darwin-arm64", "purl": PLATFORM_PURL}],
        records=list(facts),
    )
    evidence = inputs.evidence_for(PLATFORM_PURL)
    assert evidence.blint_barrier, "the facts record must reach the package's evidence"
    axes, sources = assess_package(evidence)
    assert axes["barrier"] == "proven"
    assert sources["barrier"] == ["blint"]
    exploitability = exploitability_for(evidence, load_rules())
    assert exploitability.axes.barrier == "proven"
    assert (exploitability.sources or {}).get("barrier") == ["blint"]
    ids = evidence_ids(evidence, exploitability)
    assert facts[0].id in ids


@pytest.mark.parametrize(
    "rule, barrier, grade",
    [
        ("CHECK_NX", "proven", "low"),
        ("CHECK_STUBBED_TLS_VERIFY", "not_assessed", "moderate"),
        ("CHECK_ANDROID_DEBUGGABLE", "not_assessed", "moderate"),
    ],
)
def test_hardening_is_no_barrier_for_changed_code_and_app_settings(
    facts_records, rule, barrier, grade
):
    check = {"id": rule, "title": rule, "severity": "high", "filename": HARDENED_BINARY}
    record = blint_adapter.extract(
        {"findings": [check]}, source="analysis/blint/findings.json", source_root="/scan/root"
    ).records[0]
    finding = {
        "producer": {"name": "blint"},
        "rule": rule,
        "category": "binary-hardening",
        "severity": "high",
        "components": [],
        "locations": [{"file": "ls"}],
    }
    assessment = assess_finding_axes(
        finding,
        default_registry().by_name("blint"),
        load_rules(),
        records=[record, *facts_records],
    )
    assert assessment is not None
    assert assessment.axes.presence == "proven"
    assert assessment.axes.barrier == barrier
    assert assessment.grade == grade
