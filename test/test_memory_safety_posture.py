"""The memory-safety posture view over real producer output.

The records come from the real documents recorded under
``test/data/blint-memsafe-v7`` and ``test/data/memsafe-reach`` (blint runs
over labelled builds, atom's findings and slices over the reach tree),
and the hardening facts from blint's real metadata through the facts
reader dep-scan already tests. The expectations are the labels in those
sources: which defects blint and atom fired on, which rules ran, what
was not assessed and why, and which hardening properties the metadata
determined present, absent or not at all.
"""

import json
import os

_HERE = os.path.dirname(os.path.abspath(__file__))
_V7 = os.path.join(_HERE, "data", "blint-memsafe-v7")
_REACH = os.path.join(_HERE, "data", "memsafe-reach")


def _blint_records(name, components=None):
    from analysis_lib.evidence.adapters import blint_memory_safety as adapter

    with open(os.path.join(_V7, name), encoding="utf-8") as fp:
        document = json.load(fp)
    result = adapter.extract(
        document,
        source=f"analysis/blint/binary/root/{name}",
        source_root="/scan/root",
        bom_components=components or [],
    )
    assert result.status == "completed"
    return result.records


def _atom_records():
    from analysis_lib.evidence.adapters import memory_safety as ms_adapter

    with open(os.path.join(_REACH, "atom-memory-safety.json"), encoding="utf-8") as fp:
        report = json.load(fp)
    result = ms_adapter.extract(
        report,
        source="analysis/memory-safety/c/root/c-root-memory-safety.json",
        source_root=_REACH,
        bom_components=[
            {
                "type": "library",
                "name": "libx",
                "purl": "pkg:generic/libx@1",
                "properties": [{"name": "cdx:vendored:path", "value": "vendor/libx"}],
            }
        ],
    )
    assert result.status == "completed"
    return result.records


def _facts_records():
    """The binary-facts records of the stripped ELF build, from its real
    metadata through dep-scan's facts reader."""
    from analysis_lib.evidence.adapters import blint as blint_adapter
    from xbom_lib.blint import _binary_facts

    with open(
        os.path.join(_V7, "binary__bin01_libc_call_sizes.stripped.so-metadata.json"),
        encoding="utf-8",
    ) as fp:
        metadata = json.load(fp)
    facts = _binary_facts(metadata)
    assert facts is not None
    result = blint_adapter.extract(
        None,
        facts_document={"binaries": [facts]},
        source="analysis/blint/binary/root/findings.json",
        facts_source="analysis/blint/binary/root/binary-facts.json",
        source_root="/scan/root",
    )
    assert result.status == "completed"
    return result.records


def _posture(records, manifest=None):
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records
    from depscan.lib import memory_safety_review

    findings = [finding.to_dict() for finding in findings_from_memory_safety_records(records)]
    return memory_safety_review.posture(records, findings, manifest), findings


def _component(document, name):
    return next(row for row in document["components"] if row["component"] == name)


def test_defects_by_producer_rule_cwe_and_confidence_with_evidence():
    """The reach tree's two atom defects group under their vendored
    component with both findings counted and the report path cited; the
    blint default run's COPY-001 defect groups under its binary's
    component, and its two API reviews appear apart as reviews."""
    records = _atom_records() + _blint_records(
        "libbad-low.dylib-memory-safety.json",
        components=[{"type": "library", "name": "libbad.dylib", "purl": "pkg:generic/libbad@1"}],
    )
    document, _findings = _posture(records)
    libx = _component(document, "pkg:generic/libx@1")
    assert libx["facts"] == [
        {
            "fact": "defect",
            "producer": "atom",
            "rule": "MS-BOUND-006",
            "cwe": [121],
            "confidence": "medium",
            "count": 2,
            "evidence": ["analysis/memory-safety/c/root/c-root-memory-safety.json"],
        }
    ]
    libbad = _component(document, "pkg:generic/libbad@1")
    by_rule = {fact["rule"]: fact for fact in libbad["facts"]}
    assert by_rule["BLINT-MS-COPY-001"]["fact"] == "defect"
    assert by_rule["BLINT-MS-COPY-001"]["cwe"] == [787]
    assert by_rule["BLINT-MS-COPY-001"]["count"] == 1
    assert by_rule["BLINT-MS-API-001"]["fact"] == "review"
    assert by_rule["BLINT-MS-API-001"]["cwe"] == [242]
    assert by_rule["BLINT-MS-API-002"]["fact"] == "review"
    assert by_rule["BLINT-MS-API-002"]["cwe"] == [676]
    # No score, no ranking: rows are in component order, facts in rule order.
    assert [row["component"] for row in document["components"]] == sorted(
        row["component"] for row in document["components"]
    )


def test_the_default_runs_below_threshold_count_is_stated():
    """At the default threshold the two API reviews are not findings, the
    defect fact counts one, and the binary row states that two findings
    fell below the threshold."""
    records = _blint_records("libbad.dylib-memory-safety.json")
    document, _findings = _posture(records)
    row = next(binary for binary in document["binaries"] if binary["binary"] == "libbad.dylib")
    assert row["coverage"]["findingsBelowMinConfidence"] == 2
    assert row["coverage"]["minConfidence"] == "medium"
    assert row["coverage"]["rulesRun"] == [
        "BLINT-MS-API-001",
        "BLINT-MS-API-002",
        "BLINT-MS-COPY-001",
        "BLINT-MS-COPY-002",
        "BLINT-MS-HEAP-002",
        "BLINT-MS-HEAP-004",
        "BLINT-MS-HEAP-005",
    ]
    assert row["coverage"]["complete"] is True
    facts = _component(document, "(application)")["facts"]
    assert [fact["rule"] for fact in facts] == ["BLINT-MS-COPY-001"]


def test_unassessed_architectures_and_budget_cuts_are_never_clean():
    """i386 and ARM32: no rule ran, every function is counted not assessed
    with blint's reason. The budget run: the rules ran, one function was
    analysed and four are counted budget-exhausted."""
    # The two corpus builds share a base name, so each is read on its own;
    # in a scan two binaries cannot share one relative path.
    for name, arch, known in (
        ("binary__bin18_detector_traps.i386.so-memory-safety.json", "i386", 16),
        ("binary__bin18_detector_traps.arm32.so-memory-safety.json", "arm32", 17),
    ):
        document, _findings = _posture(_blint_records(name))
        row = document["binaries"][0]
        assert row["architecture"] == arch
        assert row["coverage"]["rulesRun"] == []
        assert row["coverage"]["functionsAnalysed"] == 0
        assert row["coverage"]["functionsKnown"] == known
        assert row["coverage"]["notAssessedCounts"]["unknown-architecture"] >= known - 1
        assert row["coverage"]["complete"] is False
        assert document["components"] == []
    document, _findings = _posture(_blint_records("libbad-budget.dylib-memory-safety.json"))
    by_binary = {row["binary"]: row for row in document["binaries"]}
    budget = by_binary["libbad.dylib"]
    assert budget["coverage"]["functionsAnalysed"] == 1
    assert budget["coverage"]["notAssessedCounts"] == {"budget-exhausted": 4}
    assert budget["coverage"]["complete"] is False


def test_hardening_facts_omit_what_blint_omitted():
    """The stripped ELF metadata determines NX and RELRO present, PIE,
    canary and CET absent, and leaves FORTIFY and stack-clash not
    determined: those two are not assessed, never absent. The empty
    sanitizer list blint determined reads as no sanitizer."""
    records = _facts_records()
    document, _findings = _posture(records)
    assert len(document["binaries"]) == 1
    row = document["binaries"][0]
    assert row["binary"] == "lib/binary__bin01_libc_call_sizes.so"
    assert row["coverage"] is None
    hardening = row["hardening"]
    assert "nx" in hardening["present"]
    assert "relro" in hardening["present"]
    assert "pie" in hardening["absent"]
    assert "canary" in hardening["absent"]
    assert "cet_ibt" in hardening["absent"]
    assert "stripped" in hardening["present"]
    assert "fortify" in hardening["notAssessed"]
    assert "stack-clash-protection" in hardening["notAssessed"]
    assert "sanitizers" in hardening["absent"]
    assert hardening["sanitizers"] == []


def test_the_not_assessed_list_names_each_missing_fact_and_issue():
    """Without producers for them, the language mix, native extensions
    and fuzzing rows name their upstream issues; ecosystems present in
    the scan add their boundary rows, and absent ones do not."""
    records = _atom_records()
    manifest = {
        "analyzers": [
            {
                "name": "memory-safety",
                "status": "completed",
                "projectType": "c",
                "caveats": [
                    {"kind": "coverage-gap", "detail": "src/main.c: partial (syntax error)"},
                    {
                        "kind": "coverage-gap",
                        "detail": "blint memory-safety: function f was not assessed: no-cfg",
                    },
                ],
            }
        ]
    }
    document, _findings = _posture(records, manifest)
    by_fact = {row["fact"]: row for row in document["notAssessed"]}
    assert by_fact["language mix per component"]["issue"] == "cdxgen#5000"
    assert by_fact["native code inside a package"]["issue"] == "cdxgen#4999"
    assert by_fact["fuzzing evidence per component"]["issue"] == "cdxgen#5001"
    assert ".NET unsafe and native boundaries" not in by_fact
    assert "Python native boundaries" not in by_fact
    reasons = [row["reason"] for row in document["notAssessed"]]
    assert "src/main.c: partial (syntax error)" in reasons
    # The blint sentence is stated with counts on the binary row, not repeated.
    assert not any("function f was not assessed" in reason for reason in reasons)


def test_a_missing_entry_is_not_assessed_not_clean():
    """A scan whose manifest carries no memory-safety entry states the
    analysis itself as not assessed."""
    document, _findings = _posture([], None)
    assert document["components"] == []
    assert document["binaries"] == []
    facts = {row["fact"] for row in document["notAssessed"]}
    assert "memory-safety analysis" in facts
    assert "language mix per component" in facts


def test_a_zig_file_is_no_analyzer():
    """A Zig file in the scan's occurrences appears as no analyzer, with
    the file named as evidence. The record here is dep-scan's own
    occurrence shape over a stated location, the record the BOM adapter
    builds for a file the inventory listed."""
    from analysis_lib.evidence import EvidenceLocation, EvidenceProducer
    from analysis_lib.evidence.adapters import build_record

    record = build_record(
        source="sbom.cdx.json",
        producer=EvidenceProducer(name="cdxgen", version="test", report_schema_version="1"),
        kind="occurrence",
        discriminator="zig-file",
        locations=(EvidenceLocation(file="src/lib.zig"),),
    )
    document, _findings = _posture([record])
    rows = [row for row in document["notAssessed"] if row["fact"] == "Zig sources"]
    assert len(rows) == 1
    assert rows[0]["reason"] == "no analyzer reads Zig"
    assert rows[0]["evidence"] == ["src/lib.zig"]


def test_the_posture_document_validates_against_the_report_schema():
    """The exported posture document validates against the published
    report-output schema's memorySafety definition."""
    from analysis_lib.findings.schemas import validate

    records = _blint_records("libbad.dylib-memory-safety.json") + _facts_records()
    document, findings = _posture(records)
    validate(
        "depscan-report-output",
        {
            "scanDir": "/tmp/scan",
            "manifest": None,
            "findings": findings,
            "memorySafety": document,
        },
    )


def test_a_manifest_with_a_plugin_run_validates():
    """The rusi pass record the pipeline writes into the memory-safety
    entry's run block is inside the manifest schema (the registration the
    services review found missing for its own run blocks)."""
    from analysis_lib.findings.schemas import validate

    # The committed manifest of a real scan directory validates as it
    # stands; the entry below is the shape the pipeline writes today.
    with open(
        os.path.join(_HERE, "data", "scan-directory", "depscan.manifest.json"), encoding="utf-8"
    ) as fp:
        manifest = json.load(fp)
    validate("depscan-manifest", manifest)
    # The fixture predates the analyzers array; the entry the pipeline
    # writes today carries the plugin pass record in its run block.
    manifest["analyzers"] = [
        {
            "name": "memory-safety",
            "capability": "memory-safety",
            "status": "completed",
            "projectType": "rust",
            "run": {
                "pluginRuns": [
                    {
                        "producer": "rusi",
                        "command": "memory-safety",
                        "backend": "stable",
                        "minConfidence": None,
                        "directory": "rust",
                        "status": "completed",
                        "findings": "analysis/rusi/rust/root/memory-safety.json",
                    }
                ]
            },
        }
    ]
    validate("depscan-manifest", manifest)
