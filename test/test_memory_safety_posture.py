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

import io
import json
import os

import pytest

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
    """At the default threshold the two API reviews are not findings, and
    the binary row states that two findings fell below the threshold while
    the run holds no defect: the re-reviewed default rule set fires on
    nothing in this build, which is stated per rule, not as a clean scan."""
    records = _blint_records("libbad.dylib-memory-safety.json")
    document, _findings = _posture(records)
    row = next(binary for binary in document["binaries"] if binary["binary"] == "libbad.dylib")
    assert row["coverage"]["findingsBelowMinConfidence"] == 2
    assert row["coverage"]["suppressedCount"] == 0
    assert row["coverage"]["minConfidence"] == "medium"
    assert row["coverage"]["rulesRun"] == [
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
    assert row["coverage"]["complete"] is True
    assert document["components"] == []


def test_the_enabled_rules_defect_is_a_component_fact():
    """The same build with COPY-001 enabled: the defect fact groups under
    its binary's component with the below-threshold count beside it, and
    the off-by-default rule that ran is named with its precision note."""
    records = _blint_records(
        "libbad-copy001.dylib-memory-safety.json",
        components=[{"type": "library", "name": "libbad.dylib", "purl": "pkg:generic/libbad@1"}],
    )
    document, _findings = _posture(records)
    row = next(binary for binary in document["binaries"] if binary["binary"] == "libbad.dylib")
    assert row["coverage"]["findingsBelowMinConfidence"] == 2
    assert row["coverage"]["suppressedCount"] == 0
    facts = _component(document, "pkg:generic/libbad@1")["facts"]
    by_rule = {fact["rule"]: fact for fact in facts}
    assert by_rule["BLINT-MS-COPY-001"]["fact"] == "defect"
    assert by_rule["BLINT-MS-COPY-001"]["cwe"] == [787]
    assert by_rule["BLINT-MS-COPY-001"]["count"] == 1
    off_default = row["coverage"]["rulesRunOffDefault"]
    assert [rule["id"] for rule in off_default] == ["BLINT-MS-COPY-001"]
    assert off_default[0]["precisionNote"]


def test_unassessed_architectures_and_budget_cuts_are_never_clean():
    """i386: no rule ran, every function is counted not assessed with
    blint's reason. ARM32 is claimed by the re-reviewed rule set: the same
    build is assessed, one function is still counted not assessed, and the
    labelled heap finding stands. The budget run: the rules ran, no
    function was analysed to the end and four are counted
    budget-exhausted."""
    name = "binary__bin18_detector_traps.i386.so-memory-safety.json"
    document, _findings = _posture(_blint_records(name))
    row = document["binaries"][0]
    assert row["architecture"] == "i386"
    assert row["coverage"]["rulesRun"] == []
    assert row["coverage"]["functionsAnalysed"] == 0
    assert row["coverage"]["functionsKnown"] == 16
    assert row["coverage"]["notAssessedCounts"]["unknown-architecture"] >= 15
    assert row["coverage"]["complete"] is False
    assert document["components"] == []

    name = "binary__bin18_detector_traps.arm32.so-memory-safety.json"
    document, _findings = _posture(_blint_records(name))
    row = document["binaries"][0]
    assert row["architecture"] == "arm32"
    assert row["coverage"]["rulesRun"]
    assert row["coverage"]["functionsKnown"] == 17
    assert row["coverage"]["functionsAnalysed"] == 16
    counts = row["coverage"]["notAssessedCounts"]
    assert (
        sum(counts.values())
        == row["coverage"]["functionsKnown"] - row["coverage"]["functionsAnalysed"]
    )
    assert row["coverage"]["complete"] is False

    document, _findings = _posture(_blint_records("libbad-budget.dylib-memory-safety.json"))
    by_binary = {row["binary"]: row for row in document["binaries"]}
    budget = by_binary["libbad.dylib"]
    assert budget["coverage"]["functionsAnalysed"] == 0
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
    assert "cet-ibt" in hardening["absent"]
    assert "cet-shadow-stack" in hardening["absent"]
    # stripped is descriptive, listed apart from the mitigations.
    assert "stripped" not in hardening["present"] + hardening["absent"]
    assert hardening["descriptive"]["stripped"] is True
    assert "fortify" in hardening["notAssessed"]
    assert "stack-clash-protection" in hardening["notAssessed"]
    assert "sanitizers" in hardening["absent"]
    assert hardening["sanitizers"] == []


def _manifest_fixture(name):
    with open(os.path.join(_HERE, "data", "memsafe-posture", name), encoding="utf-8") as fp:
        return json.load(fp)


def test_the_not_assessed_list_names_each_missing_fact_and_issue():
    """The cdxgen rows appear when cdxgen produced a BOM for the scan, the
    ecosystem rows only for an ecosystem the scan holds, and the
    per-function blint sentences are counted on the binary rows. The
    manifest is the one a real Python scan wrote."""
    manifest = _manifest_fixture("py-notapplicable.manifest.json")
    records = _atom_records()
    document, _findings = _posture(records, manifest)
    by_fact = {row["fact"]: row for row in document["notAssessed"]}
    assert by_fact["language mix per component"]["issue"] == "cdxgen#5000"
    assert by_fact["fuzzing evidence per component"]["issue"] == "cdxgen#5001"
    assert ".NET unsafe and native boundaries" not in by_fact
    assert "Python native boundaries" not in by_fact
    assert "native code inside a package" not in by_fact  # no pypi purl in these records


def test_upstream_rows_follow_the_scan_and_the_producer_that_ran():
    """A scan that held no BOM from cdxgen states none of the cdxgen
    rows; one with a PyPI component adds cdxgen#4999 and, when the
    reachability stage ran atom, atom#443; a NuGet component adds
    dosai#172 only when dosai is installed and the reachability stage
    ran. The manifest is a real Python scan's, with the stages the case
    needs."""
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

    base = _manifest_fixture("py-notapplicable.manifest.json")
    records = _atom_records()
    for record in records:
        record.subject.purls = ["pkg:pypi/numpy@2.0.0"]
    pypi = [f.to_dict() for f in findings_from_memory_safety_records(records)]
    document, _ = _posture(records, base)
    facts = {row["fact"] for row in document["notAssessed"]}
    assert "native code inside a package" in facts
    # The scan's reachability stage was skipped, so atom did not run.
    assert "Python native boundaries" not in facts
    ran = json.loads(json.dumps(base))
    for stage in ran["stages"]:
        if stage["name"] == "enrichment":
            stage["status"] = "completed"
    document, _ = _posture(records, ran)
    assert "Python native boundaries" in {row["fact"] for row in document["notAssessed"]}
    # No cdxgen BOM: a scan of a stored BOM states none of the cdxgen rows.
    stored = json.loads(json.dumps(base))
    stored["inputs"] = [{"type": "bom", "path": "/scan/root/bom.json"}]
    stored["analyzers"] = [a for a in stored["analyzers"] if a["name"] != "cdxgen"]
    for stage in stored["stages"]:
        stage["outputs"] = []
    document, _ = _posture(records, stored)
    facts = {row["fact"] for row in document["notAssessed"]}
    assert "language mix per component" not in facts
    assert "fuzzing evidence per component" not in facts
    assert pypi  # the findings the records convert to carry the purl too


def test_the_c_advisory_row_needs_a_native_component():
    """The vulnerability-db#332 row is for C and C++ components: a PyPI
    advisory with a memory-safety CWE states nothing, a generic or deb one
    does. The finding documents are the minimal shape the row reads (a
    hand-built vulnerability finding, as no producer writes this fact)."""
    manifest = _manifest_fixture("py-notapplicable.manifest.json")

    def advisory(purl):
        return [
            {
                "id": "dsf1:" + "0" * 64,
                "category": "vulnerability",
                "components": [purl],
                "cwes": [787],
            }
        ]

    from depscan.lib import memory_safety_review

    for purl, expected in (
        ("pkg:pypi/foo@1", False),
        ("pkg:generic/foo@1", True),
        ("pkg:deb/debian/zlib@1.2", True),
    ):
        document = memory_safety_review.posture([], advisory(purl), manifest)
        issues = {row.get("issue") for row in document["notAssessed"]}
        assert ("vulnerability-db#332" in issues) is expected, purl


def test_a_missing_entry_is_not_assessed_not_clean():
    """A scan whose manifest carries no memory-safety entry states the
    analysis itself as not assessed."""
    document, _findings = _posture([], None)
    assert document["components"] == []
    assert document["binaries"] == []
    facts = {row["fact"] for row in document["notAssessed"]}
    assert "memory-safety analysis" in facts
    # No producer ran, so no producer-specific row is stated.
    assert "language mix per component" not in facts


def test_a_not_applicable_entry_is_a_not_assessed_row():
    """The manifest of a real Python scan carries a not-applicable
    memory-safety entry; the posture states the reason as a row and the
    empty-state sentence does not read as clean."""
    from depscan.lib import memory_safety_review

    manifest = _manifest_fixture("py-notapplicable.manifest.json")
    document, _findings = _posture([], manifest)
    rows = [row for row in document["notAssessed"] if row["fact"] == "memory-safety analysis"]
    assert len(rows) == 1
    assert "no C or C++ sources" in rows[0]["reason"]
    assert rows[0]["status"] == "not-applicable"
    sentence = memory_safety_review.view(document)["emptyState"]
    assert "did not apply" in sentence and "nothing in this tree" in sentence
    assert "did not complete" not in sentence
    assert "No memory-safety findings in this scan" not in sentence


@pytest.mark.parametrize(
    "other, words",
    [
        ("failed", "did not complete"),
        ("not-assessed", "did not complete"),
        ("completed", "No memory-safety findings in this scan's evidence."),
    ],
)
def test_a_not_applicable_entry_never_hides_what_another_entry_states(other, words):
    from depscan.lib import memory_safety_review

    entries = [
        {"name": "memory-safety", "projectType": "python", "status": "not-applicable"},
        {"name": "memory-safety", "projectType": "c", "status": other},
    ]
    document, _findings = _posture([], {"analyzers": entries})
    assert words in memory_safety_review.view(document)["emptyState"]


def _parse_caveats(*details) -> dict:
    entry = {
        "name": "memory-safety",
        "projectType": "universal",
        "status": "completed",
        "caveats": [{"kind": "coverage-gap", "detail": detail} for detail in details],
    }
    return {"analyzers": [entry]}


def test_parse_statements_collapse_in_the_view_and_stay_whole_in_the_document():
    from depscan.lib import memory_safety_review, pipeline

    gaps = [
        ("src/a.cpp", "partial", "Syntax error (line 3)"),
        ("src/a.cpp", "partial", 'cannot open source file "a.h"'),
        ("src/b.c", "dropped", ""),
        ("src/c.c", "unparsed", "no text"),
    ]
    details = [c["detail"] for c in pipeline._parse_gap_caveats("", gaps)]
    details += [c["detail"] for c in pipeline._parse_gap_caveats("pkg:npm/x@1 ", gaps[2:3])]
    details.append("and 7 more file(s) the parse report lists as not fully read")
    # Neither of these is a parse statement, whatever it looks like.
    others = [
        "rusi memory-safety: partial (the pass stopped)",
        "the crate build: unparsed",
    ]
    manifest = _parse_caveats(*details, *others)
    manifest["tools"] = [{"name": "golem", "path": None, "reason": "golem was not found"}]
    findings = [{"category": "vulnerability", "components": ["pkg:golang/x@1"]}]
    manifest["analyzers"].append({"name": "cdxgen", "status": "completed"})
    document = memory_safety_review.posture([], findings, manifest)
    assert [row["reason"] for row in document["notAssessed"]][: len(details)] == details
    section = memory_safety_review.view(document)["notAssessed"]
    reasons = [row[3] for row in section["rows"]]
    assert reasons[:2] == others
    assert "golem did not run" in reasons[2]
    assert reasons[3].startswith(
        "11 files not fully read by the parser: 1 read in part, 2 left out, 1 not parsed, "
        "7 more past the cap, not named; for example src/a.cpp, src/b.c, src/c.c"
    )
    assert all(row[2].startswith("cdxgen#") for row in section["rows"][4:])
    files = dict(section["extras"][3]["files"])
    assert set(files) == {"src/a.cpp", "src/b.c", "src/c.c", "pkg:npm/x@1 src/b.c"}
    assert "Syntax error (line 3)" in files["src/a.cpp"]
    assert 'cannot open source file "a.h"' in files["src/a.cpp"]


def test_the_files_past_the_cap_are_counted_by_their_outcome(monkeypatch):
    """The page reads the sentences the pipeline writes, counts included."""
    from depscan.lib import memory_safety_review, pipeline

    monkeypatch.setattr(pipeline, "MEMORY_SAFETY_FILE_CAVEAT_CAP", 1)
    gaps = [("a.c", "partial", ""), ("b.c", "partial", ""), ("c.c", "unparsed", "")]
    details = [c["detail"] for c in pipeline._parse_gap_caveats("", gaps)]
    document = memory_safety_review.posture([], [], _parse_caveats(*details))
    section = memory_safety_review.view(document)["notAssessed"]
    assert section["rows"][0][3].startswith(
        "3 files not fully read by the parser: 2 read in part, 1 not parsed; for example a.c"
    )


def test_identical_rule_rows_name_their_binaries():
    from depscan.lib import memory_safety_review

    rule = {"id": "BLINT-MS-X-001", "precisionNote": "Ships disabled."}
    coverage = {"rulesRun": ["BLINT-MS-Y-001"], "rulesNotRun": [rule]}
    document = {
        "components": [],
        "binaries": [{"binary": f"bin/{n}", "coverage": coverage} for n in range(8)],
        "notAssessed": [],
    }
    section = memory_safety_review.view(document)["rules"]
    assert section["rows"] == [
        (
            "bin/0, bin/1, bin/2, bin/3, bin/4 and 3 more (8 binaries)",
            "BLINT-MS-X-001",
            "not run",
            "Ships disabled.",
        )
    ]
    assert section["summary"] == "1 rule not run, across 8 binaries"


def test_upstream_references_link_only_to_the_known_issues():
    from depscan.lib import memory_safety_review

    for reference, url in memory_safety_review.ISSUE_URLS.items():
        assert url.endswith(f"/{reference.replace('#', '/issues/')}")
    rows = [
        {"fact": "f", "subject": "scan", "issue": issue, "reason": "r"}
        for issue in ("dosai#172", "evil#1")
    ]
    section = memory_safety_review.view({"notAssessed": rows})["notAssessed"]
    assert [extra["url"] for extra in section["extras"]] == [
        "https://github.com/owasp-dep-scan/dosai/issues/172",
        None,
    ]


def test_blint_statements_the_binary_rows_do_not_hold_stay_in_the_list(monkeypatch):
    """The pipeline's two statements for a blint that could not assess
    (no memory-safety pipeline installed, a document that could not be
    read) have no binary row, so they must stay in the list. The strings
    are the ones the pipeline returns and records, produced here by its
    own functions."""
    from types import SimpleNamespace

    from analysis_lib.evidence.adapters import blint_memory_safety as adapter
    from depscan.lib import memory_safety_review, pipeline

    import xbom_lib.blint as blint_lib

    ctx = SimpleNamespace(bom_dir_mode=False)
    scan = SimpleNamespace(project_type="binary")
    monkeypatch.setattr(pipeline, "_blint_requested", lambda ctx, scan: True)
    monkeypatch.setattr(blint_lib, "blint_memory_safety_supported", lambda: False)
    unavailable = pipeline._blint_memsafe_unavailable(ctx, scan)
    assert unavailable
    # A malformed document (a binary path outside the source root) is the
    # hand-built input; the reason is the adapter's own.
    unreadable = adapter.extract(
        {"binary": {"path": "/elsewhere/x.so"}, "findings": []},
        source="analysis/blint/binary/root/x.so-memory-safety.json",
        source_root="/scan/root",
        bom_components=[],
    )
    assert unreadable.status != "completed"
    statement = f"blint memory-safety: {unreadable.reason}"
    manifest = _manifest_fixture("blint-two-unassessed.manifest.json")
    manifest["analyzers"] = [
        {
            "name": "memory-safety",
            "status": "completed",
            "projectType": "binary",
            "caveats": [{"kind": "coverage-gap", "detail": unavailable}],
        }
    ]
    manifest["stages"] = [
        {
            "name": "memory-safety",
            "status": "completed",
            "projectType": "binary",
            "notAssessed": [statement],
        }
    ]
    document = memory_safety_review.posture([], [], manifest)
    reasons = [row["reason"] for row in document["notAssessed"]]
    assert unavailable in reasons
    assert statement in reasons
    assert (
        "part of the scanned code was not assessed"
        in (memory_safety_review.view(document)["emptyState"])
    )


def test_a_binary_no_rule_ran_over_is_never_complete():
    """blint 4.1.1 with an empty rule registry writes a coverage record
    that says complete with every function analysed and no rule run. The
    row is not complete, the console and HTML say not assessed, and the
    not-assessed list has a row for the binary."""
    from depscan.lib import memory_safety_review

    records = _blint_records(
        os.path.join("..", "blint-memsafe", "empty-registry", "libsizes.so-memory-safety.json")
    )
    document, _findings = _posture(
        records, _manifest_fixture("blint-two-unassessed.manifest.json")
    )
    row = document["binaries"][0]
    assert row["coverage"]["rulesRun"] == []
    assert row["coverage"]["complete"] is False
    assert any(
        r["fact"] == "memory-safety rules" and r["subject"] == "lib/libsizes.so"
        for r in document["notAssessed"]
    )
    data = memory_safety_review.view(document)
    cells = data["binaries"]["rows"][0]
    assert cells[2] == "not assessed (no rule ran)"
    assert cells[3] == "not assessed (no rule ran)"
    assert cells[4] != "complete"
    assert "part of the scanned code was not assessed" in data["emptyState"]


def test_rules_run_and_not_run_appear_on_both_surfaces():
    """The rule ids that ran are in the binaries row, and the rules that
    did not run (named from the installed blint's registry, since the
    document lists only the rules that ran) appear in the rules table
    with their precision notes, in the console and the HTML alike."""
    pytest.importorskip("blint.lib.memsafe.registry")
    from rich.console import Console

    from depscan.lib import html_report, memory_safety_review

    document, _findings = _posture(_blint_records("libbad.dylib-memory-safety.json"))
    coverage = document["binaries"][0]["coverage"]
    registered = memory_safety_review._registered_rules()
    assert registered
    off = sorted(set(registered) - set(coverage["rulesRun"]))
    assert off, "the registry holds rules the default run left out"
    assert [rule["id"] for rule in coverage["rulesNotRun"]] == off
    assert coverage["rulesNotRunKnown"] is True
    # A precision note explains an off-by-default rule; a default-enabled
    # rule this run did not reach (an architecture it does not run on)
    # carries none, so the note is asserted where the registry marks the
    # rule off by default, not on every rule that did not run.
    from blint.lib.memsafe.registry import registered_rules as _registry

    registry = _registry()
    noted = [
        rule
        for rule in coverage["rulesNotRun"]
        if not registry[rule["id"]].metadata.default_enabled
    ]
    assert noted, "the registry holds off-by-default rules the run left out"
    assert all(rule["precisionNote"] for rule in noted)
    console = Console(width=300, record=True, file=io.StringIO())
    memory_safety_review.print_tables(document, console)
    text = console.export_text()
    html = html_report.render_documents(
        findings=[],
        manifest={"depscanVersion": "7.0.0"},
        out_path=os.devnull,
        memory_safety=document,
    )
    for surface in (text, html):
        assert "BLINT-MS-COPY-001" in surface
        assert off[0] in surface
        assert noted[0]["precisionNote"][:40] in surface


def test_an_unreadable_rule_registry_is_stated(monkeypatch):
    """With no registry the document cannot name the rules left out: the
    rows say so and the not-assessed list states it, never an empty list
    that reads as every rule having run."""
    from depscan.lib import memory_safety_review

    monkeypatch.setattr(memory_safety_review, "_registered_rules", lambda: None)
    document, _findings = _posture(_blint_records("libbad.dylib-memory-safety.json"))
    coverage = document["binaries"][0]["coverage"]
    assert coverage["rulesNotRun"] == []
    assert coverage["rulesNotRunKnown"] is False
    assert any(row["fact"] == "blint rules not run" for row in document["notAssessed"])


def test_findings_below_the_threshold_are_counted_once_per_document():
    """libfat's document drops four findings; its two slice rows carry
    the count once between them, so a sum over the column is four."""
    from depscan.lib import memory_safety_review

    document, _findings = _posture(_blint_records("libfat.dylib-memory-safety.json"))
    rows = [row for row in document["binaries"] if row["binary"] == "libfat.dylib"]
    assert [row["slice"] for row in rows] == [0, 1]
    counts = [row["coverage"]["findingsBelowMinConfidence"] for row in rows]
    assert counts == [4, None]
    # Both slices carry the hardening of the file, not an unassessed half.
    cells = memory_safety_review.view(document)["binaries"]["rows"]
    assert cells[0][5] == "4 below threshold (all slices)"
    assert cells[1][5] == "counted on the first slice"


def _hardening_of_file(name):
    """One recorded metadata document through dep-scan's facts reader and
    the blint adapter, as the posture's hardening block."""
    from analysis_lib.evidence.adapters import blint as blint_adapter
    from depscan.lib import memory_safety_review
    from xbom_lib.blint import _binary_facts

    with open(os.path.join(_V7, name), encoding="utf-8") as fp:
        facts = _binary_facts(json.load(fp))
    result = blint_adapter.extract(
        None,
        facts_document={"binaries": [facts]},
        source=f"analysis/blint/binary/root/{name}",
        facts_source="analysis/blint/binary/root/binary-facts.json",
        source_root="/scan/root",
    )
    record = next(
        r for r in result.records if r.kind == "presence" and "hardening" in r.attributes
    )
    return memory_safety_review._hardening_facts(record)


def test_cet_keys_relro_and_polarity_follow_blints_metadata():
    """The partial-RELRO AArch64 ELF reports relro partial (not not
    assessed), and the stripped x86-64 ELF's CET block (``ibt``, ``shstk``)
    gives one verdict per property under one name each; the property is
    never both absent and not assessed, and stripped, packed and the
    signature are descriptive."""
    partial = _hardening_of_file("plain-libc-demo.elf-metadata.json")
    assert partial["partial"] == ["relro"]
    assert "relro" not in partial["notAssessed"] + partial["absent"] + partial["present"]
    assert "fortify" in partial["absent"]
    assert partial["descriptive"] == {"is_signed": False, "packed": False, "stripped": False}
    stripped = _hardening_of_file("binary__bin01_libc_call_sizes.stripped.so-metadata.json")
    everything = stripped["present"] + stripped["partial"] + stripped["absent"]
    assert stripped["notAssessed"] == sorted(set(stripped["notAssessed"]))
    assert not set(everything) & set(stripped["notAssessed"])
    assert len(everything) == len(set(everything))
    assert {"cet-ibt", "cet-shadow-stack"} <= set(stripped["absent"])
    assert not any(name.startswith("cet_") for name in everything + stripped["notAssessed"])
    assert "is_signed" not in everything


def test_the_cet_shadow_stack_verdict_follows_the_key_blint_writes():
    """Two real x86-64 ELF builds of one source, with and without
    ``-fcf-protection=full``: the ``memory_safety.cet`` block blint writes
    (``ibt``, ``shstk``) decides the cet-shadow-stack verdict, with
    ``security_properties.cet_shadow_stack`` as the mirror it states
    beside it. The full build reads present, the plain build absent; a
    ``shadow_stack`` key blint never writes decides nothing."""
    full = _hardening_of_file("libcet-full-amd64.so-metadata.json")
    assert "cet-shadow-stack" in full["present"]
    assert "cet-ibt" in full["present"]
    none = _hardening_of_file("libcet-none-amd64.so-metadata.json")
    assert "cet-shadow-stack" in none["absent"]
    assert "cet-ibt" in none["absent"]

    # The mirror decides when the memory_safety block states no CET block
    # (a PE, whose mirror is the CET_COMPAT bit), and the key blint never
    # writes is dead: the verdict stays not assessed when only it is set.
    from types import SimpleNamespace

    from depscan.lib import memory_safety_review

    pe = memory_safety_review._hardening_facts(
        SimpleNamespace(
            attributes={
                "hardening": {
                    "securityProperties": {"nx": True, "cet_shadow_stack": True},
                    "memorySafety": {
                        "fortify": {"status": "not determined", "reason": None, "symbols": []}
                    },
                }
            }
        )
    )
    assert "cet-shadow-stack" in pe["present"]
    dead = memory_safety_review._hardening_facts(
        SimpleNamespace(
            attributes={
                "hardening": {
                    "securityProperties": {},
                    "memorySafety": {"cet": {"shadow_stack": True}},
                }
            }
        )
    )
    assert "cet-shadow-stack" in dead["notAssessed"]


def test_boundary_facts_merge_per_name_and_carry_the_producers_statements():
    """golem's real report for the Go fixture: the cgo package's counts
    stay per kind (call sites, files and signals are never summed), its
    confidence and the gap golem declared are carried, and the gap is a
    not-assessed row. A second finding for the same component merges by
    name instead of overwriting."""
    import copy

    from analysis_lib.evidence.adapters import boundaries as boundaries_adapter
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

    data = os.path.join(_HERE, "data", "memory-safety")
    with open(os.path.join(data, "go-boundary-bom.json"), encoding="utf-8") as fp:
        bom = json.load(fp)
    with open(os.path.join(data, "go-golem-report.json"), encoding="utf-8") as fp:
        report = json.load(fp)
    records = boundaries_adapter.extract(
        [bom], source="boms/go-bom.json", golem_reports=[report], source_root="/scan/root"
    ).records
    from depscan.lib import memory_safety_review

    findings = [f.to_dict() for f in findings_from_memory_safety_records(records)]
    document = memory_safety_review.posture(records, findings, None)
    nativedep = _component(document, "pkg:golang/example.com/ms-go-fixture/nativedep")
    fact = nativedep["facts"][0]
    assert fact["counts"] == {"cgoCallSites": 4, "cgoFiles": 1, "signals": 1}
    assert "count" not in fact
    assert fact["confidence"] == "textual"
    declared = [row for row in document["notAssessed"] if row["producer"] == "golem"]
    assert any(
        "cgo" in row["reason"] and row["subject"] == fact_subject(nativedep) for row in declared
    )
    # A second finding on the same component: counts are summed per name.
    extra = copy.deepcopy(next(f for f in findings if "nativedep" in str(f.get("components"))))
    extra["id"] = "dsf1:" + "1" * 64
    for prop in extra["properties"]:
        if prop["name"] == "boundary:count:signals":
            prop["value"] = "5"
        if prop["name"] == "boundary:sitesOmitted":
            prop["value"] = "3"
    extra["properties"].append({"name": "boundary:sitesOmitted", "value": "3"})
    merged = memory_safety_review.posture(records, findings + [extra], None)
    fact = _component(merged, "pkg:golang/example.com/ms-go-fixture/nativedep")["facts"][0]
    assert fact["counts"]["signals"] == 6
    assert fact["counts"]["cgoCallSites"] == 8
    assert fact["sitesOmitted"] == 3


def fact_subject(component):
    return component["component"]


def test_a_missing_or_corrupt_evidence_store_is_not_assessed(tmp_path):
    """A scan directory whose manifest says memory safety completed with
    blint binaries, but whose evidence.db is missing or garbage, has an
    explicit not-assessed row in the posture of the saved directory."""
    from depscan.lib import memory_safety_review

    manifest = _manifest_fixture("blint-two-unassessed.manifest.json")
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    document = memory_safety_review.memory_safety_facts(str(scan_dir), [], manifest)
    row = next(r for r in document["notAssessed"] if r["fact"] == "memory-safety evidence")
    assert "no evidence store" in row["reason"]
    (scan_dir / "evidence.db").write_bytes(b"this is not a sqlite database")
    document = memory_safety_review.memory_safety_facts(str(scan_dir), [], manifest)
    row = next(r for r in document["notAssessed"] if r["fact"] == "memory-safety evidence")
    assert "could not be read" in row["reason"]
    assert (
        "did not complete or its evidence could not be read"
        in (memory_safety_review.view(document)["emptyState"])
    )


def test_a_zig_file_in_the_scanned_tree_is_no_analyzer(tmp_path):
    """The manifest of a real scan of a C tree with one Zig file records
    its source root; the posture of the saved directory walks that tree
    and states the Zig file as having no analyzer, whatever its case, with
    the file named. A tree without one states nothing, a tree that is gone
    says the file kinds could not be assessed. No producer records the file
    (cdxgen's BOM has no component for it), so the producer is dep-scan."""
    from depscan.lib import memory_safety_review

    manifest = _manifest_fixture("zigc-universal.manifest.json")
    out = tmp_path / "out"
    out.mkdir()
    tree = tmp_path / "zigc"
    (tree / "src").mkdir(parents=True)
    (tree / "src" / "main.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
    (tree / "src" / "LIB.ZIG").write_text("pub fn f() void {}\n", encoding="utf-8")
    (tree / ".git").mkdir()
    (tree / ".git" / "hidden.zig").write_text("", encoding="utf-8")
    document = memory_safety_review.memory_safety_facts(str(out), [], manifest)
    rows = [row for row in document["notAssessed"] if row["fact"] == "Zig sources"]
    assert len(rows) == 1
    assert rows[0]["producer"] == "dep-scan"
    assert rows[0]["evidence"] == ["src/LIB.ZIG"]
    assert "no analyzer reads Zig" in rows[0]["reason"]
    (tree / "src" / "LIB.ZIG").unlink()
    document = memory_safety_review.memory_safety_facts(str(out), [], manifest)
    assert not [row for row in document["notAssessed"] if row["fact"] == "Zig sources"]
    import shutil

    shutil.rmtree(tree)
    document = memory_safety_review.memory_safety_facts(str(out), [], manifest)
    assert any(
        row["fact"] == "file kinds with no analyzer" and "not readable" in row["reason"]
        for row in document["notAssessed"]
    )


def test_a_boundary_producer_that_is_not_installed_is_stated():
    """A scan holding Go components whose golem was not found states the
    Go boundary inventory as not assessed; one where golem is installed
    states nothing (the inventory's presence or absence is golem's)."""
    from depscan.lib import memory_safety_review

    manifest = _manifest_fixture("py-notapplicable.manifest.json")
    finding = {
        "id": "dsf1:" + "2" * 64,
        "category": "vulnerability",
        "components": ["pkg:golang/example.com/x@1.0.0"],
        "cwes": [],
    }
    document = memory_safety_review.posture([], [finding], manifest)
    assert not [r for r in document["notAssessed"] if "Go" in r["fact"]]
    for tool in manifest["tools"]:
        if tool["name"] == "golem":
            tool["path"] = None
            tool["reason"] = "golem was not found on PATH"
    document = memory_safety_review.posture([], [finding], manifest)
    rows = [r for r in document["notAssessed"] if r["fact"] == "unsafe-boundary inventory (Go)"]
    assert len(rows) == 1 and rows[0]["producer"] == "golem"


def test_the_html_and_console_mark_truncated_rows():
    """Sixty components with one fact each exceed neither cap on the
    console, but a document over the cap states how many rows were left
    out in the caption and in the HTML page, which points at the JSON."""
    from depscan.lib import html_report, memory_safety_review

    document = {
        "components": [
            {
                "component": f"pkg:generic/c{index:03d}@1",
                "facts": [
                    {
                        "fact": "defect",
                        "producer": "atom",
                        "rule": "MS-BOUND-006",
                        "cwe": [121],
                        "confidence": "medium",
                        "count": 1,
                        "evidence": [f"e{n}.json" for n in range(5)],
                    }
                ],
            }
            for index in range(memory_safety_review.COMPONENTS_CAP + 7)
        ],
        "binaries": [],
        "notAssessed": [],
    }
    data = memory_safety_review.view(document)
    assert data["components"]["shown"] == memory_safety_review.COMPONENTS_CAP
    assert data["components"]["truncated"] == 7
    assert "and 7 more" in data["components"]["caption"]
    assert "(and 2 more)" in data["components"]["rows"][0][4]
    html = html_report.render_documents(
        findings=[],
        manifest={"depscanVersion": "7.0.0"},
        out_path=os.devnull,
        memory_safety=document,
    )
    assert "and 7 more" in html
    assert "(and 2 more)" in html
    assert "depscan report --format json" in html


def test_empty_state_never_says_clean_when_the_analysis_did_not_run():
    from depscan.lib import html_report

    html = html_report.render_documents(
        findings=[],
        manifest={"depscanVersion": "7.0.0"},
        out_path=os.devnull,
        memory_safety={"components": [], "binaries": [], "notAssessed": []},
    )
    assert "No memory-safety findings in this scan" in html
    document, _ = _posture([], _manifest_fixture("py-notapplicable.manifest.json"))
    html = html_report.render_documents(
        findings=[],
        manifest={"depscanVersion": "7.0.0"},
        out_path=os.devnull,
        memory_safety=document,
    )
    assert "No memory-safety findings in this scan" not in html
    assert "did not apply" in html
    assert "did not complete" not in html


def test_scan_time_posture_reads_the_same_entries_as_the_report(monkeypatch):
    """The level-2 posture the scan prints reads the analyzer entries of
    the scan directory, the ones the manifest will hold, so it states the
    memory-safety entry and its caveats as ``depscan report`` does."""
    from types import SimpleNamespace

    from rich.console import Console

    from depscan.lib import memory_safety_review, pipeline

    manifest = _manifest_fixture("zigc-universal.manifest.json")
    scan_dir = SimpleNamespace(analyzers=manifest["analyzers"], stages=manifest["stages"])
    # A scan whose type scans do not hold the entry (ctx.scans is empty)
    # still prints it, from the scan directory.
    ctx = SimpleNamespace(
        args=SimpleNamespace(no_vuln_table=False),
        scan_dir=scan_dir,
        scans=[],
        evidence_records=[],
        grading_rules=None,
        doctor_report=None,
        source_root=None,
        depscan_options={"memory_safety": True},
    )
    recorded = Console(width=250, record=True, file=io.StringIO())
    monkeypatch.setitem(pipeline._FINDINGS_WHEN, "memory-safety", lambda ctx: True)
    monkeypatch.setattr(pipeline, "_finding_converter_kwargs", lambda ctx: {})
    pipeline._render_memory_safety_posture(ctx, target=recorded)
    text = recorded.export_text()
    assert "carries no memory-safety analyzer entry" not in text
    assert "2 files not fully read by the parser: 2 read in part" in text
    saved = Console(width=250, record=True, file=io.StringIO())
    memory_safety_review.print_tables(memory_safety_review.posture([], [], manifest), saved)
    assert "2 files not fully read by the parser" in saved.export_text()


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


def test_every_posture_shape_validates_against_both_schemas(tmp_path):
    """The documents the new states produce (a binary no rule ran over,
    a boundary fact with its confidence and omitted sites, a Zig row with
    its evidence, a partial RELRO) validate against the report schema."""
    from analysis_lib.evidence.adapters import boundaries as boundaries_adapter
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records
    from analysis_lib.findings.schemas import validate
    from depscan.lib import memory_safety_review

    data = os.path.join(_HERE, "data", "memory-safety")
    with open(os.path.join(data, "go-boundary-bom.json"), encoding="utf-8") as fp:
        bom = json.load(fp)
    with open(os.path.join(data, "go-golem-report.json"), encoding="utf-8") as fp:
        report = json.load(fp)
    records = boundaries_adapter.extract(
        [bom], source="boms/go-bom.json", golem_reports=[report], source_root="/scan/root"
    ).records
    records += _blint_records(
        os.path.join("..", "blint-memsafe", "empty-registry", "libsizes.so-memory-safety.json")
    )
    manifest = _manifest_fixture("zigc-universal.manifest.json")
    out = tmp_path / "out"
    out.mkdir()
    (tmp_path / "zigc").mkdir()
    (tmp_path / "zigc" / "a.zig").write_text("", encoding="utf-8")
    findings = [f.to_dict() for f in findings_from_memory_safety_records(records)]
    document = memory_safety_review.posture(
        records,
        findings,
        manifest,
        source_root=str(tmp_path / "zigc"),
    )
    assert any(row.get("evidence") for row in document["notAssessed"])
    validate(
        "depscan-report-output",
        {
            "scanDir": "/tmp/scan",
            "manifest": None,
            "findings": findings,
            "memorySafety": document,
        },
    )
