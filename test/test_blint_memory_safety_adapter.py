"""The per-binary memory-safety documents of blint's pipeline.

The recorded documents are real runs of blint's memory-safety pipeline
over two shared-library fixtures, written by dep-scan's own review runner
against a build of blint main (``v4.1.1-100-g01b91420``) with a test rule
registered the way blint's own tests register one: the x86_64 library's
run found its functions and wrote two findings of rule ``BLINT-MS-TOY-001``
(the two the fixture keeps), and the i386 library's run could not assess
the binary at all, the instruction models not covering it. The
``empty-registry`` document is the same x86_64 library analysed with no
rule registered, the state blint 4.1.1 ships in. The ``libsizes-budget``
document is a run of the registered rule under a per-function budget of
ten instructions: two functions were assessed and reported (the one the
fixture keeps) and nineteen were cut off, each stated. This file is about
the adapter, the finding converter and the wiring; the runner's own write
path is covered by ``test_blint_reviews.py``.
"""

import json
import os


_HERE = os.path.dirname(os.path.abspath(__file__))
_DATA = os.path.join(_HERE, "data", "blint-memsafe")

ROOT = "/scan/root"
LIBSIZES = "lib/libsizes.so"
TOY_RULE = "BLINT-MS-TOY-001"
TOY_FINGERPRINT = "5d0ab0f009d0486f38300047d259427c"


def _load(name):
    with open(os.path.join(_DATA, name), encoding="utf-8") as fp:
        return json.load(fp)


def _for_tree(name, root):
    """The document as the run wrote it under ``root``: the fixture's
    paths are spelled ``/scan/root`` and the review's are spelled from the
    tree it walked. The rewrite runs on the parsed document, so a Windows
    tree path's backslashes reach the test as values rather than as
    broken JSON escapes."""
    return _spelled(_load(name), str(root))


def _spelled(value, root):
    if isinstance(value, dict):
        return {key: _spelled(item, root) for key, item in value.items()}
    if isinstance(value, list):
        return [_spelled(item, root) for item in value]
    if isinstance(value, str):
        return value.replace(ROOT, root)
    return value


def _extract(document, **kwargs):
    from analysis_lib.evidence.adapters import blint_memory_safety as adapter

    kwargs.setdefault(
        "source", f"analysis/blint/binary/root/{LIBSIZES.rsplit('/', 1)[-1]}-memory-safety.json"
    )
    kwargs.setdefault("source_root", ROOT)
    return adapter.extract(document, **kwargs)


def test_a_finding_becomes_a_weakness_record():
    from analysis_lib.evidence.adapters import blint_memory_safety as adapter

    result = _extract(_load("libsizes.so-memory-safety.json"), producer_version="4.1.1")
    assert result.status == "completed"
    # Two weakness records and the one coverage record of the document.
    assert len(result.records) == 3
    record = result.records[0]
    assert record.kind == "weakness"
    assert record.polarity == "positive"
    assert record.producer.name == "blint"
    assert record.producer.version == "4.1.1"
    assert record.producer.report_schema_version == "1"
    assert record.locations[0].file == LIBSIZES
    assert record.locations[0].method == "consume"
    attributes = record.attributes
    assert attributes["rule"] == TOY_RULE
    assert attributes["cwe"] == 121
    assert attributes["fingerprint"] == TOY_FINGERPRINT
    assert attributes["findingId"] == "0b020085bdd41eb5a13ef3ff6b566d76"
    assert attributes["function"] == "consume"
    assert attributes["functionIdentity"] == "sym:consume"
    assert attributes["offset"] == 0x1EC0
    assert attributes["address"] == "0x1ec0"
    assert attributes["architecture"] == "x86_64"
    assert record.path[0].symbol == "sink: push rbp"


def test_the_record_becomes_a_memory_safety_finding_with_blints_fingerprint():
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

    result = _extract(_load("libsizes.so-memory-safety.json"), producer_version="4.1.1")
    findings = findings_from_memory_safety_records(result.records)
    assert len(findings) == 2
    finding = findings[0]
    assert finding.locations
    assert finding.category == "memory-safety"
    assert finding.rule == TOY_RULE
    assert finding.producer.name == "blint"
    assert finding.producer.version == "4.1.1"
    assert finding.severity == "high"
    assert finding.confidence == "high"
    assert finding.cwes == [121]
    assert finding.title == "Toy finding"
    assert finding.evidence == [f"blint/memorySafety/v1={TOY_FINGERPRINT}"]
    location = finding.locations[0]
    assert location.binary == LIBSIZES
    assert location.offset == 0x1EC0
    assert location.function == "consume"
    assert location.file is None
    assert finding.coverage.state == "assessed"


def test_the_install_path_and_the_name_match_attribute_the_binary():
    result = _extract(
        _load("libsizes.so-memory-safety.json"),
        install_index={"lib": "pkg:generic/app@1"},
    )
    assert result.records[0].subject.purls == ["pkg:generic/app@1"]
    by_name = _extract(
        _load("libsizes.so-memory-safety.json"),
        bom_components=[
            {"type": "library", "name": "libsizes.so", "purl": "pkg:generic/libsizes@1"}
        ],
    )
    assert by_name.records[0].subject.purls == ["pkg:generic/libsizes@1"]
    # A binary scan's SBOM lists the scanned binaries under its root
    # component, not among the components the package loader walks; the
    # scan hands the adapter the root and what is nested below it.
    from depscan.lib.pipeline import root_components

    bom = {
        "metadata": {
            "component": {
                "type": "application",
                "name": "tree",
                "purl": "pkg:generic/tree",
                "components": [
                    {"type": "library", "name": "libsizes.so", "purl": "pkg:generic/libsizes@2"}
                ],
            }
        }
    }
    nested = _extract(
        _load("libsizes.so-memory-safety.json"),
        extra_components=root_components([bom]),
    )
    assert [record.subject.purls for record in nested.records] == [
        ["pkg:generic/libsizes@2"],
        ["pkg:generic/libsizes@2"],
        ["pkg:generic/libsizes@2"],
    ]
    unattributed = _extract(_load("libsizes.so-memory-safety.json"))
    assert unattributed.records[0].subject.purls == []


def test_an_unmodelled_binary_states_its_gap():
    from analysis_lib.evidence.adapters import blint_memory_safety as adapter

    document = _load("libgap.so-memory-safety.json")
    result = _extract(document)
    assert result.status == "completed"
    # No weakness record, but the coverage record states the run: no rule
    # ran and no function was analysed.
    assert [record.kind for record in result.records] == ["annotation"]
    coverage = result.records[0].attributes["coverage"][0]
    assert coverage["rulesRun"] == []
    assert coverage["functionsAnalysed"] == 0
    assert coverage["functionsKnown"] == 11
    assert coverage["notAssessedCounts"]["unknown-architecture"] == 1
    gaps = adapter.coverage_gaps(document, ROOT)
    assert (
        "no memory-safety rule ran over lib/libgap.so; the binary's memory safety is not assessed"
    ) in gaps
    assert (
        "lib/libgap.so was not assessed: unknown-architecture (no instruction model for i386)"
    ) in gaps


def test_an_empty_registry_is_not_a_clean_run():
    from analysis_lib.evidence.adapters import blint_memory_safety as adapter

    document = _load(os.path.join("empty-registry", "libsizes.so-memory-safety.json"))
    result = _extract(document)
    assert result.status == "completed"
    assert [record.kind for record in result.records] == ["annotation"]
    assert result.records[0].attributes["coverage"][0]["rulesRun"] == []
    gaps = adapter.coverage_gaps(document, ROOT)
    assert gaps == [
        "no memory-safety rule ran over lib/libsizes.so; the binary's memory safety "
        "is not assessed"
    ]


def test_a_document_with_findings_and_cut_functions_states_both():
    """A run whose instruction budget cut most functions off reports the
    ones it assessed and states the rest: the per-function statements are
    capped, the count of the remainder closes the list, and each statement
    is on the result and on the finding, whose coverage never reads as the
    whole story."""
    from analysis_lib.evidence.adapters import blint_memory_safety as adapter
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

    result = _extract(_load("libsizes-budget-10-memory-safety.json"))
    assert result.status == "completed"
    # The one assessed finding and the document's coverage record.
    assert len(result.records) == 2
    gaps = [caveat.detail for caveat in result.caveats if caveat.kind == "coverage-gap"]
    assert gaps[0] == (
        "blint memory-safety: function bad_memcpy_large_const was not assessed: "
        "budget-exhausted (function work 15 exceeds the per-function limit of 10 instructions)"
    )
    assert len(gaps) == adapter._MAX_NOT_ASSESSED_STATEMENTS + 1
    assert gaps[-1] == (
        "blint memory-safety: 14 more place(s) in lib/libsizes.so were not assessed "
        "(budget-exhausted)"
    )
    assert [caveat.detail for caveat in result.records[0].caveats] == gaps
    finding = findings_from_memory_safety_records(result.records)[0]
    assert finding.coverage.state == "assessed"
    assert [reason.detail for reason in finding.coverage.reasons or []] == gaps


def test_a_document_that_cannot_be_read_is_not_assessed():
    from analysis_lib.evidence.adapters import blint_memory_safety as adapter

    not_an_object = adapter.extract([1, 2], source="analysis/blint/binary/root/x.json")
    assert not_an_object.status == "not-assessed"
    assert "not the document object" in (not_an_object.reason or "")

    # The version the document states decides nothing: the shape is read.
    for stated in ("2", None):
        document = {**_load("libsizes.so-memory-safety.json"), "format_version": stated}
        other_version = _extract(document)
        assert other_version.status == "completed"
        assert len(other_version.records) == 3

    no_binary = adapter.extract(
        {"format_version": "1", "binary": {}, "findings": []},
        source="analysis/blint/binary/root/x.json",
    )
    assert no_binary.status == "not-assessed"
    assert "names no binary path" in (no_binary.reason or "")

    outside = adapter.extract(
        {
            **_load("libsizes.so-memory-safety.json"),
            "binary": {
                **_load("libsizes.so-memory-safety.json")["binary"],
                "path": "/elsewhere/lib/libsizes.so",
            },
        },
        source="analysis/blint/binary/root/x.json",
    )
    assert outside.status == "not-assessed"
    assert "not a file under the source root" in (outside.reason or "")

    unreadable = _extract(
        {**_load("libsizes.so-memory-safety.json"), "findings": [{"rule_id": "R"}]},
        source="analysis/blint/binary/root/x.json",
    )
    assert unreadable.status == "not-assessed"
    assert "none of the 1 finding(s) could be read" in (unreadable.reason or "")

    partly = _extract(
        {
            **_load("libsizes.so-memory-safety.json"),
            "findings": [
                {"rule_id": "R"},
                _load("libsizes.so-memory-safety.json")["findings"][0],
            ],
        },
        source="analysis/blint/binary/root/x.json",
    )
    assert partly.status == "completed"
    # The one readable finding and the document's coverage record.
    assert len(partly.records) == 2
    assert partly.caveats[0].kind == "record-skipped"


def test_the_review_directorys_documents_reach_the_memory_safety_entry(tmp_path, monkeypatch):
    """The blint collector reads the review directory's memory-safety
    documents for the memory-safety stage and keeps them off the review's
    own entry: the memory-safety entry is completed, counts the findings,
    and carries the statements the documents make about what they left
    out; the review's entry says nothing of them."""
    from depscan.cli_options import build_parser
    from depscan.lib import pipeline
    from xbom_lib import blint as blint_mod

    monkeypatch.setattr(blint_mod, "blint_memory_safety_supported", lambda: True)
    src = tmp_path / "tree-root"
    src.mkdir()
    reports_dir = tmp_path / "reports"
    review = reports_dir / "analysis" / "blint" / "binary" / "root"
    review.mkdir(parents=True)
    bom_file = reports_dir / "sbom.cdx.json"
    bom_file.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [
                    {"type": "library", "name": "libsizes.so", "purl": "pkg:generic/libsizes@1"}
                ],
            }
        )
    )
    (review / "binary-facts.json").write_text(json.dumps({"binaries": []}))
    (review / "libsizes.so-memory-safety.json").write_text(
        json.dumps(_for_tree("libsizes.so-memory-safety.json", src))
    )
    (review / "libgap.so-memory-safety.json").write_text(
        json.dumps(_for_tree("libgap.so-memory-safety.json", src))
    )
    args = build_parser().parse_args([])
    args.src_dir = str(src)
    args.reports_dir = str(reports_dir)
    args.memory_safety = True
    ctx = pipeline.build_context(args)
    ctx.src_dir = str(src)
    ctx.reports_dir = str(reports_dir)
    ctx.source_root = str(src)
    ctx.depscan_options.update({**vars(args)})
    scan = pipeline.TypeScan(project_type="binary")
    scan.bom_files = [str(bom_file)]
    scan.pkg_list = [{"type": "library", "name": "libsizes.so", "purl": "pkg:generic/libsizes@1"}]
    ctx.scans.append(scan)

    blint_result = _collect(ctx, scan)
    assert blint_result.status == "completed"
    assert not [record for record in blint_result.records if record.kind == "weakness"]
    assert not blint_result.caveats
    weakness = [
        record
        for _source, result in scan.blint_memsafe_reads
        for record in result.records
        if record.kind == "weakness"
    ]
    assert len(weakness) == 2
    assert weakness[0].subject.purls == ["pkg:generic/libsizes@1"]

    pipeline.record_enrichment_analyzers(ctx, scan)
    assert pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    assert entry["findingCount"] == 2
    # Two weakness records and one coverage record per document.
    assert entry["recordCount"] == 4
    gap_details = [caveat["detail"] for caveat in entry["caveats"]]
    assert (
        "blint memory-safety: lib/libgap.so was not assessed: unknown-architecture "
        "(no instruction model for i386)"
    ) in gap_details
    assert (
        "blint memory-safety: no memory-safety rule ran over lib/libgap.so; the binary's "
        "memory safety is not assessed"
    ) in gap_details
    assert {line for line in scan.not_assessed} >= set(gap_details)
    assert not scan.analyzer_entries["blint"].get("caveats"), "the review's entry carries them"
    assert any(
        record.kind == "weakness" and record.producer.name == "blint"
        for record in ctx.evidence_records
    )
    finding_caveats = [record.caveats for record in weakness]
    assert all(caveat.kind == "coverage-gap" for caveats in finding_caveats for caveat in caveats)


def test_a_rebuild_reads_the_review_documents_with_the_project_s_bom(tmp_path):
    """``depscan store rebuild`` reads the review directory's documents
    through the same adapter the scan read them with, and resolves each
    binary against the project's BOM the way the scan did: a binary scan's
    blint SBOM lists the scanned binaries as components nested under its
    root, and the rebuild's records carry their purls. The check finding,
    the hardening facts and the memory-safety finding are all read."""
    from analysis_lib.evidence import store as evidence_store
    from depscan.lib import scan_directory
    from depscan.lib.store_rebuild import rebuild_store

    tree = tmp_path / "tree"
    (tree / "lib").mkdir(parents=True)
    (tree / "lib" / "libsizes.so").write_text("stand-in\n")
    scan = tmp_path / "out"
    review = scan / "analysis" / "blint" / "binary" / "root"
    review.mkdir(parents=True)
    binary = str(tree / "lib" / "libsizes.so")
    (review / "libsizes.so-memory-safety.json").write_text(
        json.dumps(_for_tree("libsizes.so-memory-safety.json", tree))
    )
    (review / "binary-facts.json").write_text(
        json.dumps(_for_tree("libsizes-binary-facts.json", tree))
    )
    (review / "findings.json").write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "id": "CHECK_CANARY",
                        "title": "Stack Canary",
                        "severity": "high",
                        "filename": binary,
                        "finding_id": "abc",
                    }
                ]
            }
        )
    )
    (scan / "sbom-binary.cdx.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {
                    "component": {
                        "type": "application",
                        "name": "tree",
                        "purl": "pkg:generic/tree",
                        "components": [
                            {
                                "type": "library",
                                "name": "libsizes.so",
                                "purl": "pkg:generic/libsizes.so",
                            }
                        ],
                    }
                },
                "components": [],
            }
        )
    )
    reports = ("findings.json", "binary-facts.json", "libsizes.so-memory-safety.json")
    (scan / scan_directory.MANIFEST_FILE).write_text(
        json.dumps(
            {
                "sourceRoot": "../tree",
                "files": [
                    {
                        "path": "sbom-binary.cdx.json",
                        "role": "bom",
                        "producer": "blint",
                        "projectType": "binary",
                    },
                    *(
                        {
                            "path": f"analysis/blint/binary/root/{name}",
                            "role": "raw-report",
                            "producer": "blint",
                            "projectType": "binary",
                            "projectToken": "root",
                        }
                        for name in reports
                    ),
                ],
                "analyzers": [{"name": "blint", "status": "completed", "projectType": "binary"}],
            }
        )
    )
    summary = rebuild_store(str(scan))
    conn = evidence_store.open_ro(str(scan / "evidence.db"))
    try:
        records = [
            json.loads(row["document"])
            for row in conn.execute("SELECT document FROM evidence ORDER BY id")
        ]
    finally:
        conn.close()
    # The check finding, the hardening facts, the two weakness records and
    # the document's coverage record.
    assert summary["records"] == 5, records
    assert {tuple(record["subject"]["purls"]) for record in records} == {
        ("pkg:generic/libsizes.so",)
    }, "every record of the binary names the nested component"
    weakness = [r for r in records if r.get("kind") == "weakness"]
    assert len(weakness) == 2
    assert {r["attributes"]["fingerprint"] for r in weakness} == {
        TOY_FINGERPRINT,
        "25c14b194360d95f14ac3ee919806b9d",
    }
    assert {r["locations"][0]["file"] for r in weakness} == {LIBSIZES}
    checks = [r for r in records if r.get("polarity") == "negative"]
    assert [r["attributes"]["id"] for r in checks] == ["CHECK_CANARY"]
    facts = [r for r in records if "hardening" in (r.get("attributes") or {})]
    assert len(facts) == 1
    assert facts[0]["attributes"]["symbols"]["names"]


def _binary_type_context(tmp_path, review_files, name="reports"):
    """A scan context for a binary type whose review directory holds
    ``review_files`` as ``(name, text)``; ``name`` tells two contexts of one
    test apart."""
    from depscan.cli_options import build_parser
    from depscan.lib import pipeline

    src = tmp_path / "tree-root"
    src.mkdir(exist_ok=True)
    reports_dir = tmp_path / name
    review = reports_dir / "analysis" / "blint" / "binary" / "root"
    review.mkdir(parents=True)
    for name, text in review_files:
        (review / name).write_text(text)
    args = build_parser().parse_args([])
    args.src_dir = str(src)
    args.reports_dir = str(reports_dir)
    args.memory_safety = True
    args.memory_safety_deps = True
    ctx = pipeline.build_context(args)
    ctx.src_dir = str(src)
    ctx.reports_dir = str(reports_dir)
    ctx.source_root = str(src)
    ctx.depscan_options.update({**vars(args)})
    scan = pipeline.TypeScan(project_type="binary")
    ctx.scans.append(scan)
    return ctx, scan


def _collect(ctx, scan):
    """Run the blint collector for the type and keep its result."""
    from depscan.lib import pipeline

    result = pipeline._blint_adapter_result(ctx, scan)
    assert result is not None
    scan.adapter_results["blint"] = result
    return result


_REVIEW_REPORTS = (
    (
        "findings.json",
        json.dumps(
            {
                "findings": [
                    {
                        "id": "CHECK_NX",
                        "title": "Missing NX",
                        "severity": "critical",
                        "filename": "/scan/root/app",
                        "finding_id": "abc",
                    }
                ]
            }
        ),
    ),
    ("analysis-coverage.json", json.dumps({"units": {"attempted": 1, "succeeded": 1}})),
)


def test_a_binary_target_states_a_blint_without_the_pipeline(tmp_path, monkeypatch):
    """The memory-safety check asks the review for blint's memory-safety
    pipeline. A blint release without it reviews the binaries and writes no
    memory-safety document: the review's entry stands completed with its
    findings, the memory-safety entry is not assessed with the reason, and
    atom, which reads sources, never starts for a binary target. A blint
    that carries the pipeline states nothing of the kind."""
    from depscan.lib import pipeline
    from xbom_lib import blint as blint_mod

    def no_atom_run(*args, **kwargs):
        raise AssertionError("atom ran for a binary target")

    monkeypatch.setattr(pipeline, "_memory_safety_root_run", no_atom_run)
    monkeypatch.setattr(pipeline, "_memory_safety_deps_run", no_atom_run)
    monkeypatch.setattr(blint_mod, "blint_memory_safety_supported", lambda: False)
    ctx, scan = _binary_type_context(tmp_path, _REVIEW_REPORTS)
    _collect(ctx, scan)
    pipeline.record_enrichment_analyzers(ctx, scan)
    assert pipeline.stage_memory_safety(ctx, scan)
    assert scan.analyzer_entries["blint"]["status"] == "completed"
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "not-assessed"
    assert entry["reason"] == (
        "blint memory-safety: the installed blint has no memory-safety pipeline; the "
        "binary memory-safety analysis is not assessed"
    )
    assert entry["caveats"] == [
        {
            "kind": "coverage-gap",
            "detail": entry["reason"],
        }
    ]

    monkeypatch.setattr(blint_mod, "blint_memory_safety_supported", lambda: True)
    ctx, scan = _binary_type_context(tmp_path, _REVIEW_REPORTS, name="reports-capable")
    _collect(ctx, scan)
    pipeline.record_enrichment_analyzers(ctx, scan)
    assert pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "not-assessed"
    assert "has no memory-safety pipeline" not in (entry["reason"] or "")
    assert scan.analyzer_entries["blint"]["status"] == "completed"


def test_a_refused_review_leaves_the_memory_safety_documents_their_own_entry(tmp_path):
    """A findings document the adapter cannot read refuses the review's own
    result, and the refusal stands: the memory-safety documents beside it
    were read, so the memory-safety entry is completed with their findings
    and never reads as the review's."""
    from depscan.lib import pipeline

    malformed = (
        ("findings.json", json.dumps({"findings": "not a list"})),
        _REVIEW_REPORTS[1],
    )
    ctx, scan = _binary_type_context(tmp_path, malformed)
    review = tmp_path / "reports" / "analysis" / "blint" / "binary" / "root"
    document = _for_tree("libsizes.so-memory-safety.json", ctx.source_root)
    document["binary"]["path"] = str(tmp_path / "tree-root" / "libsizes.so")
    (review / "libsizes.so-memory-safety.json").write_text(json.dumps(document))
    scan.pkg_list = [{"type": "library", "name": "libsizes.so", "purl": "pkg:generic/libsizes@1"}]
    result = pipeline._blint_adapter_result(ctx, scan)
    assert result is not None and result.status == "not-assessed"
    assert len(scan.blint_memsafe_reads) == 1
    assert scan.blint_memsafe_reads[0][1].status == "completed"
    assert result.records == []

    pipeline.record_enrichment_analyzers(ctx, scan)
    assert pipeline.stage_memory_safety(ctx, scan)
    assert scan.analyzer_entries["blint"]["status"] == "not-assessed"
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    assert entry["findingCount"] == 2
    # Two weakness records and the document's one coverage record.
    assert entry["recordCount"] == 3


def test_a_document_with_no_coverage_record_is_not_a_clean_run():
    """A document whose coverage is missing, empty or without the rules that
    ran says nothing about what was read; the empty findings list beside it
    is no clean run. The registered-rule document is the negative control."""
    from analysis_lib.evidence.adapters import blint_memory_safety as adapter

    full = _load("libsizes.so-memory-safety.json")
    assert adapter.coverage_gaps(full, ROOT) == []
    for broken in ({"coverage": []}, {"coverage": None}, {"coverage": {"rules_run": []}}):
        document = {**full, "findings": [], **broken}
        gaps = adapter.coverage_gaps(document, ROOT)
        assert len(gaps) == 1 and "carries no coverage record for libsizes.so" in gaps[0], gaps
    record = {key: value for key, value in full["coverage"][0].items() if key != "rules_run"}
    gaps = adapter.coverage_gaps({**full, "findings": [], "coverage": [record]}, ROOT)
    assert len(gaps) == 1 and "names no rules that ran" in gaps[0], gaps
    result = _extract({**full, "findings": [], "coverage": []})
    # The coverage record of the document states the empty coverage list
    # as given; the gap caveat is what keeps the run from reading clean.
    assert [record.kind for record in result.records] == ["annotation"]
    assert result.records[0].attributes["coverage"] == []
    assert any(c.kind == "coverage-gap" for c in result.caveats)


# --- the recorded documents of real runs over labelled builds ----------------
#
# Every document in ``blint-memsafe-v7`` is output a run of blint wrote
# (see its README for the commands); the labels the assertions check come
# from the fixture sources there, never from dep-scan's own output.

_V7 = os.path.join(_DATA, "..", "blint-memsafe-v7")
_V7_ROOT = "/scan/root"


def _load_v7(name):
    with open(os.path.join(_V7, name), encoding="utf-8") as fp:
        return json.load(fp)


def _extract_v7(name):
    from analysis_lib.evidence.adapters import blint_memory_safety as adapter

    return adapter.extract(
        _load_v7(name), source=f"analysis/blint/binary/root/{name}", source_root=_V7_ROOT
    )


def _v7_findings(result):
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

    return findings_from_memory_safety_records(result.records)


def _properties(finding):
    return {prop["name"]: prop["value"] for prop in finding.to_dict().get("properties") or []}


def test_the_default_run_over_the_labelled_build():
    """The default medium-threshold run over ``bad.c`` at the re-reviewed
    blint: no finding (the rule that fires on the labelled overflow ships
    off by default), the two low-confidence API reviews counted below the
    threshold, the ten default rules named as the rules that ran, and the
    coverage record carrying blint's mitigation ratios."""
    result = _extract_v7("libbad.dylib-memory-safety.json")
    assert result.status == "completed"
    weaknesses = [record for record in result.records if record.kind == "weakness"]
    assert weaknesses == []
    coverage = next(r for r in result.records if r.kind == "annotation").attributes
    assert coverage["findingsBelowMinConfidence"] == 2
    assert coverage["minConfidence"] == "medium"
    assert coverage["suppressedCount"] == 0
    entry = coverage["coverage"][0]
    assert entry["rulesRun"] == [
        "BLINT-MS-API-001",
        "BLINT-MS-API-002",
        "BLINT-MS-COPY-002",
        "BLINT-MS-HEAP-004",
        "BLINT-MS-HEAP-005",
        "BLINT-MS-IDX-003",
        "BLINT-MS-NULL-003",
        "BLINT-MS-RET-002",
        "BLINT-MS-STR-001",
        "BLINT-MS-UNINIT-002",
    ]
    assert entry["complete"] is True
    assert entry["functionsKnown"] == 4
    assert entry["functionsAnalysed"] == 4
    mitigation = entry["mitigationCoverage"]
    assert isinstance(mitigation, dict) and isinstance(mitigation.get("ratios"), dict)
    assert mitigation["ratios"]["canary"]["state"] == "no_candidates"
    # The document names only the rules that ran: the off-by-default rule
    # the labels expect is named by the posture from the registry, not here.
    assert "BLINT-MS-COPY-001" not in [rule["id"] for rule in coverage["documentRules"]]


def test_the_labelled_defect_when_its_rule_is_enabled():
    """The same build with ``--memory-safety-rules default,BLINT-MS-COPY-001``:
    the labelled COPY-001 defect with its trace, source position and
    fingerprint, the off-by-default rule marked as such in the document's
    rules block, and the two low-confidence API reviews still below the
    threshold."""
    result = _extract_v7("libbad-copy001.dylib-memory-safety.json")
    assert result.status == "completed"
    weaknesses = [record for record in result.records if record.kind == "weakness"]
    assert len(weaknesses) == 1
    record = weaknesses[0]
    attributes = record.attributes
    assert attributes["rule"] == "BLINT-MS-COPY-001"
    assert attributes["cwe"] == 787
    assert attributes["function"] == "_bad_overflow"
    assert attributes["sourceFile"] == "src/bad.c"
    assert attributes["sourceLine"] == 16
    assert attributes["sourceColumn"] == 5
    assert attributes["traceRoles"] == ["buffer-origin", "extent", "length", "sink"]
    coverage = next(r for r in result.records if r.kind == "annotation").attributes
    assert coverage["findingsBelowMinConfidence"] == 2
    entry = next(
        entry
        for entry in coverage["coverage"]
        if entry["sha256"] == attributes["sha256"] and entry["slice"] == attributes["slice"]
    )
    assert len(entry["rulesRun"]) == 11
    assert "BLINT-MS-COPY-001" in entry["rulesRun"]
    assert entry["complete"] is True
    assert entry["functionsKnown"] == 4
    assert entry["functionsAnalysed"] == 4
    enabled = {rule["id"]: rule for rule in coverage["documentRules"]}
    assert enabled["BLINT-MS-COPY-001"]["defaultEnabled"] is False
    assert enabled["BLINT-MS-COPY-001"]["precisionNote"]

    findings = _v7_findings(result)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule == "BLINT-MS-COPY-001"
    assert finding.cwes == [787]
    assert finding.locations
    assert finding.locations[0].binary == "libbad.dylib"
    assert finding.locations[0].function == "_bad_overflow"
    assert finding.evidence and finding.evidence[0].startswith("blint/memorySafety/v1=")
    properties = _properties(finding)
    assert properties["blint:trace"] == "buffer-origin > extent > length > sink"
    assert properties["blint:source"] == "src/bad.c:16:5"
    assert properties["blint:functionIdentity"] == "sym:_bad_overflow"
    assert not (finding.coverage.reasons or [])


def test_the_low_confidence_run_shows_the_api_reviews_as_reviews():
    """At low confidence the two API reviews of the same build appear as
    info-severity findings apart from the defect, and the below-threshold
    count drops to zero."""
    result = _extract_v7("libbad-low.dylib-memory-safety.json")
    weaknesses = [record for record in result.records if record.kind == "weakness"]
    assert {record.attributes["rule"] for record in weaknesses} == {
        "BLINT-MS-COPY-001",
        "BLINT-MS-API-001",
        "BLINT-MS-API-002",
    }
    reviews = [
        record for record in weaknesses if record.attributes["rule"].startswith("BLINT-MS-API-")
    ]
    assert len(reviews) == 2
    assert all(record.attributes["severity"] == "info" for record in reviews)
    coverage = next(r for r in result.records if r.kind == "annotation").attributes
    assert coverage["findingsBelowMinConfidence"] == 0


def test_a_stripped_builds_finding_has_no_name_and_no_source():
    """The stripped hidden-visibility build: blint names the function only
    by its shape identity, so the record carries no function name, and the
    finding states that a reach join for it can use the function name only
    (here not even that: the identity is a shape)."""
    result = _extract_v7("libhidden-stripped.dylib-memory-safety.json")
    weaknesses = [record for record in result.records if record.kind == "weakness"]
    assert len(weaknesses) == 1
    attributes = weaknesses[0].attributes
    assert "function" not in attributes
    assert attributes["functionIdentity"].startswith("shape:")
    assert "sourceFile" not in attributes

    findings = _v7_findings(result)
    assert len(findings) == 1
    assert findings[0].locations
    assert findings[0].locations[0].function is None
    assert findings[0].coverage.reasons
    reasons = [reason.detail for reason in findings[0].coverage.reasons]
    assert any(detail and "function name only" in detail for detail in reasons)
    properties = _properties(findings[0])
    assert properties["blint:functionIdentity"].startswith("shape:")
    assert "blint:source" not in properties


def test_a_universal_binary_keeps_each_slice_apart():
    """Both slices assessed: each finding carries its own architecture and
    slice index instead of the document's primary slice facts."""
    result = _extract_v7("libfat.dylib-memory-safety.json")
    weaknesses = [record for record in result.records if record.kind == "weakness"]
    assert len(weaknesses) == 2
    by_slice = {record.attributes["slice"]: record for record in weaknesses}
    assert by_slice[0].attributes["architecture"] == "x86_64"
    assert by_slice[1].attributes["architecture"] == "aarch64"
    annotation = [record for record in result.records if record.kind == "annotation"][0]
    assert [entry["slice"] for entry in annotation.attributes["coverage"]] == [0, 1]
    findings = _v7_findings(result)
    assert len(findings) == 2
    assert {_properties(finding).get("blint:slice") for finding in findings} == {"0", "1"}


def test_i386_is_not_assessed_and_arm32_is_assessed():
    """No default rule claims i386: its coverage record states every known
    function as not assessed for that reason, never clean. ARM32 is
    claimed by the re-reviewed rule set: the same build is assessed and
    even reports the labelled heap finding, with one function still
    accounted for as not assessed."""
    from analysis_lib.evidence.adapters import blint_memory_safety as adapter

    name = "binary__bin18_detector_traps.i386.so-memory-safety.json"
    result = _extract_v7(name)
    assert result.status == "completed"
    assert [record.kind for record in result.records] == ["annotation"]
    coverage = result.records[0].attributes["coverage"][0]
    assert coverage["architecture"] == "i386"
    assert coverage["rulesRun"] == []
    assert coverage["functionsAnalysed"] == 0
    assert coverage["functionsKnown"] == 16
    counts = coverage["notAssessedCounts"]
    assert sum(counts.values()) == coverage["functionsKnown"]
    assert counts["unknown-architecture"] >= 15
    assert coverage["complete"] is False
    gaps = adapter.coverage_gaps(_load_v7(name), _V7_ROOT)
    assert any("no memory-safety rule ran over" in gap for gap in gaps)
    assert any("no selected rule claims i386" in gap for gap in gaps)

    name = "binary__bin18_detector_traps.arm32.so-memory-safety.json"
    result = _extract_v7(name)
    assert result.status == "completed"
    coverage = next(r for r in result.records if r.kind == "annotation").attributes["coverage"][0]
    assert coverage["architecture"] == "arm32"
    assert coverage["rulesRun"]
    assert coverage["functionsKnown"] == 17
    assert coverage["functionsAnalysed"] == 16
    counts = coverage["notAssessedCounts"]
    assert sum(counts.values()) == coverage["functionsKnown"] - coverage["functionsAnalysed"]
    assert coverage["complete"] is False
    weaknesses = [record for record in result.records if record.kind == "weakness"]
    assert [record.attributes["rule"] for record in weaknesses] == ["BLINT-MS-HEAP-005"]
    gaps = adapter.coverage_gaps(_load_v7(name), _V7_ROOT)
    assert not any("no memory-safety rule ran over" in gap for gap in gaps)


def test_a_budget_cut_run_counts_what_it_did_not_assess():
    """The one-instruction budget: the default rules ran, no function was
    analysed to the end and every one is counted as budget-exhausted, with
    no findings."""
    result = _extract_v7("libbad-budget.dylib-memory-safety.json")
    assert [record.kind for record in result.records] == ["annotation"]
    coverage = result.records[0].attributes["coverage"][0]
    assert len(coverage["rulesRun"]) == 10
    assert coverage["functionsAnalysed"] == 0
    assert coverage["functionsKnown"] == 4
    assert coverage["notAssessedCounts"]["budget-exhausted"] == 4
    assert coverage["complete"] is False


def test_the_stripped_elf_findings_carry_no_source_position():
    """blint's committed stripped x86-64 build at low confidence: the
    labelled COPY-001 defect is found by function name, with no source
    position for any finding."""
    result = _extract_v7("binary__bin01_libc_call_sizes.stripped.so-memory-safety.json")
    weaknesses = [record for record in result.records if record.kind == "weakness"]
    assert weaknesses
    assert all("sourceFile" not in record.attributes for record in weaknesses)
    assert any(
        record.attributes["rule"] == "BLINT-MS-COPY-001"
        and record.attributes["function"] == "bad_memcpy_large_const"
        and record.attributes["cwe"] == 121
        for record in weaknesses
    )


def test_suppressed_findings_are_counted_never_clean():
    """The document's ``suppressed[]`` list (here on a hand-built document,
    in the shape blint writes; no recording in the fixture set holds a
    held-back finding) rides on the coverage annotation as a count with the
    entries beside it, capped, so a binary with a suppressed finding never
    reads as a clean one."""
    from analysis_lib.evidence.adapters import blint_memory_safety as adapter

    document = _load_v7("libbad.dylib-memory-safety.json")
    document["suppressed"] = [
        {
            "rule_id": "BLINT-MS-IDX-003",
            "cwe": 125,
            "address": "0x2a10",
            "function": "slice_index",
            "language": "rust",
            "reason": "a bounds-check branch dominates the access",
        },
        {
            "rule_id": "BLINT-MS-COPY-002",
            "cwe": 787,
            "address": "0x2b40",
            "function": "go_grow",
            "language": "go",
            "reason": "a bounds-check branch dominates the access",
        },
    ]
    result = adapter.extract(
        document, source="analysis/blint/binary/root/s.json", source_root="/scan/root"
    )
    assert result.status == "completed"
    coverage = next(r for r in result.records if r.kind == "annotation").attributes
    assert coverage["suppressedCount"] == 2
    assert [entry["ruleId"] for entry in coverage["suppressed"]] == [
        "BLINT-MS-IDX-003",
        "BLINT-MS-COPY-002",
    ]
    assert coverage["suppressed"][0]["language"] == "rust"
    assert coverage["suppressed"][0]["address"] == "0x2a10"
    # A wrong-shape entry is dropped from the shown list and still counted.
    document["suppressed"] = [
        {"rule_id": "BLINT-MS-IDX-003", "nonsense": True},
        *document["suppressed"],
    ]
    result = adapter.extract(
        document, source="analysis/blint/binary/root/s.json", source_root="/scan/root"
    )
    coverage = next(r for r in result.records if r.kind == "annotation").attributes
    assert coverage["suppressedCount"] == 3
    assert len(coverage["suppressed"]) == 2


def test_a_finding_in_an_unlinked_object_is_placed_by_section_and_offset():
    """Nothing in a COFF object has an address, so blint writes null and a
    section place. The finding is kept, says the place, and claims no offset
    into the file and no made-up address."""
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

    document = _load("libsizes.so-memory-safety.json")
    first = document["findings"][0]
    place = {"section": ".text", "section_index": 1, "synthetic_address": "0x2b002013"}
    first.update(address=None, section_location={**place, "section_offset": 19})
    first["function"]["start"] = None
    # The same defect at a second place of one function is a second finding.
    second = json.loads(json.dumps(first))
    second["section_location"]["section_offset"] = 35
    unplaced = {**first, "section_location": None}
    document["findings"] = [first, second, unplaced]
    document["suppressed"] = [
        {
            "rule_id": TOY_RULE,
            "address": None,
            "section_location": first["section_location"],
            "function": "go",
        }
    ]
    result = _extract(document)
    assert result.caveats and "1 of 3" in result.caveats[0].detail
    assert result.records[-1].attributes["suppressed"][0]["address"] == ".text[1]+0x13"
    findings = findings_from_memory_safety_records(result.records)
    assert len({finding.id for finding in findings}) == 2
    assert [
        prop.value
        for finding in findings
        for prop in finding.properties or []
        if prop.name == "blint:place"
    ] == [".text[1]+0x13", ".text[1]+0x23"]
    assert all(finding.locations and finding.locations[0].offset is None for finding in findings)
    assert "2b00" not in json.dumps([finding.to_dict() for finding in findings])
