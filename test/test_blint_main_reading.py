"""The reading side of blint main's memory-safety output.

The documents are real blint main runs recorded under
``test/data/blint-memsafe-v7`` (the README names each command): an
Android ELF run with a rule turned on explicitly, whose coverage record
states the default rules that did not run over it as rule-scope
``not_assessed`` entries; two AArch64 ELF builds with and without
``-fsanitize=kcfi``; two PE builds with and without the linker's
``/cetcompat``; and the i386 ELF run whose mitigation coverage is null.
Where blint main cannot produce the case on a real binary (a finding the
safe-language gate held back, a stack-clash status of ``partial``) the test
builds the smallest document by hand and its docstring says why.
"""

import json
import os
import sqlite3
from types import SimpleNamespace

_HERE = os.path.dirname(os.path.abspath(__file__))
_V7 = os.path.join(_HERE, "data", "blint-memsafe-v7")


def _document(name):
    with open(os.path.join(_V7, name), encoding="utf-8") as fp:
        return json.load(fp)


def _extract(document, name="doc"):
    from analysis_lib.evidence.adapters import blint_memory_safety as adapter

    result = adapter.extract(
        document,
        source=f"analysis/blint/binary/root/{name}",
        source_root="/scan/root",
        bom_components=[],
    )
    assert result.status == "completed"
    return result


def _hardening(name):
    from analysis_lib.evidence.adapters import blint as blint_adapter
    from depscan.lib import memory_safety_review
    from xbom_lib.blint import _binary_facts

    facts = _binary_facts(_document(name))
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


def _posture(records):
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records
    from depscan.lib import memory_safety_review

    findings = [finding.to_dict() for finding in findings_from_memory_safety_records(records)]
    manifest = {"analyzers": [{"name": "memory-safety", "status": "completed"}]}
    return memory_safety_review.posture(records, findings, manifest)


# --- the rule-scope not_assessed entries --------------------------------------------------


def test_rules_that_did_not_run_on_an_android_elf_are_named_not_a_binary_gap():
    document = _document("android-copy001.so-memory-safety.json")
    entries = document["coverage"][0]["not_assessed"]
    # The recording's own shape: rule scope, the rule id as the name.
    assert entries and {entry["scope"] for entry in entries} == {"rule"}
    assert {entry["reason"] for entry in entries} == {"platform-not-claimed"}
    assert document["coverage"][0]["complete"] is False
    assert document["coverage"][0]["rules_run"] == ["BLINT-MS-COPY-001"]

    from analysis_lib.evidence.adapters import blint_memory_safety as adapter

    gaps = adapter.coverage_gaps(document, "/scan/root")
    assert (
        "rule BLINT-MS-API-001 did not run over libcopy_overflow.so: platform-not-claimed "
        "(no measured precision on elf-android)"
    ) in gaps
    assert not any("was not assessed" in gap for gap in gaps)

    result = _extract(document, "android.json")
    coverage = next(r for r in result.records if r.kind == "annotation").attributes["coverage"][0]
    assert coverage["complete"] is True
    assert not any(coverage["notAssessedCounts"].values())
    here = {item["ruleId"]: item for item in coverage["rulesNotRunHere"]}
    assert set(here) == {entry["name"] for entry in entries}
    assert here["BLINT-MS-API-001"]["reason"] == "platform-not-claimed"
    assert here["BLINT-MS-API-001"]["detail"] == "no measured precision on elf-android"


def test_the_posture_states_the_rules_not_run_without_reading_incomplete():
    from depscan.lib import memory_safety_review

    posture = _posture(_extract(_document("android-copy001.so-memory-safety.json")).records)
    coverage = posture["binaries"][0]["coverage"]
    assert coverage["rulesRun"] == ["BLINT-MS-COPY-001"]
    assert coverage["complete"] is True
    assert coverage["notAssessedCounts"] == {}
    not_run = {rule["id"] for rule in coverage["rulesNotRun"]}
    assert "BLINT-MS-API-001" in not_run
    view = memory_safety_review.view(posture)
    assert view["binaries"]["rows"][0][4] == "complete"
    rows = [row for row in view["rules"]["rows"] if row[1] == "BLINT-MS-API-001"]
    assert rows and rows[0][2] == "not run"
    assert "platform-not-claimed (no measured precision on elf-android)" in rows[0][3]
    # The binary is not listed as one no rule ran over.
    assert not any(row["fact"] == "memory-safety rules" for row in posture["notAssessed"])


def test_a_function_scope_entry_still_marks_the_binary_incomplete():
    """The function-scope entries of an Android run with no rule selected
    stay a gap; only rule-scope entries are stated as rules not run."""
    result = _extract(_document("binary__bin18_detector_traps.i386.so-memory-safety.json"))
    coverage = next(r for r in result.records if r.kind == "annotation").attributes["coverage"][0]
    assert coverage["complete"] is False
    assert coverage["rulesNotRunHere"] == []
    assert coverage["notAssessedCounts"]["unknown-architecture"] == 16


# --- stack clash, CFI and CET --------------------------------------------------------------


def test_stack_clash_partial_reads_partial():
    """A hand-built hardening block: the ``partial`` status is in blint's
    schema enum, and none of the recorded binaries is built so that
    blint's probe check answers partial."""
    from depscan.lib import memory_safety_review

    record = SimpleNamespace(
        attributes={
            "hardening": {
                "securityProperties": {"stack_clash_protection": False},
                "memorySafety": {"stack_clash_protection": {"status": "partial"}},
            }
        }
    )
    facts = memory_safety_review._hardening_facts(record)
    assert "stack-clash-protection" in facts["partial"]
    assert "stack-clash-protection" not in facts["notAssessed"] + facts["absent"]


def test_kcfi_checks_read_as_cfi_present_on_a_real_kcfi_build():
    """``libkcfi-aarch64.so`` is built with ``-fsanitize=kcfi``: blint
    measures the trap checks (``kcfi`` status measured) and no
    ``__cfi_check`` symbol exists, so ``cfi`` alone said absent."""
    kcfi = _document("libkcfi-aarch64.so-metadata.json")["memory_safety"]
    assert kcfi["cfi"] is False
    assert kcfi["kcfi"] == {"status": "measured", "check_count": 1}
    facts = _hardening("libkcfi-aarch64.so-metadata.json")
    assert "cfi" in facts["present"]
    assert "cfi" not in facts["absent"] + facts["notAssessed"]
    assert facts["sanitizerChecks"]["trapChecks"]["kcfiChecks"] == 1


def test_a_build_without_kcfi_reads_cfi_absent():
    plain = _document("libnokcfi-aarch64.so-metadata.json")["memory_safety"]
    assert plain["kcfi"] == {"status": "measured", "check_count": 0}
    facts = _hardening("libnokcfi-aarch64.so-metadata.json")
    assert "cfi" in facts["absent"]


def test_a_real_pe_with_cet_compat_reads_the_shadow_stack_present():
    compat = _hardening("cet-compat.exe-metadata.json")
    assert "cet-shadow-stack" in compat["present"]
    plain = _hardening("cet-nocompat.exe-metadata.json")
    assert "cet-shadow-stack" in plain["absent"] + plain["notAssessed"]
    assert "cet-shadow-stack" not in plain["present"]


# --- the stored build records ---------------------------------------------------------------


def test_the_kept_build_records_are_the_ones_dep_scan_reads():
    from analysis_lib.evidence.adapters.blint import _kept_build_records
    from xbom_lib.blint import BUILD_RECORD_KEYS_KEPT, _binary_facts

    assert BUILD_RECORD_KEYS_KEPT == ("sources", "go_build_settings", "summary")
    metadata = _document("libcet-full-amd64.so-metadata.json")
    records = metadata["build_records"]
    # The recording holds the per-function and per-unit blocks blint writes.
    assert {"sources", "summary"} <= set(records)
    wide = dict(records, annobin=[{"note": "x"}], compile_units=[{"unit": "u"}], string_notes=[1])
    metadata["build_records"] = wide
    facts = _binary_facts(metadata)
    assert facts is not None
    assert set(facts["buildRecords"]) <= {"sources", "go_build_settings", "summary"}
    assert facts["buildRecords"]["summary"] == records["summary"]
    assert _kept_build_records(wide).keys() == facts["buildRecords"].keys()
    assert _kept_build_records(None) == {}


def test_build_record_and_sanitizer_check_text_on_real_recordings():
    from depscan.lib import memory_safety_review

    full = _hardening("libcet-full-amd64.so-metadata.json")
    text = memory_safety_review.hardening_text(full)
    assert "build records: " in text
    assert "stack_protector" in text and "(record)" in text
    assert "trap checks counted (0)" in text
    # The trap checks blint cannot count on a PE stay a stated reason.
    pe = memory_safety_review.hardening_text(_hardening("cet-compat.exe-metadata.json"))
    assert "trap checks not determined (the byte decoder reads ELF only" in pe
    kcfi = memory_safety_review.hardening_text(_hardening("libkcfi-aarch64.so-metadata.json"))
    assert "trap checks counted (kcfi 1)" in kcfi


def test_the_build_record_facts_are_capped_with_the_true_count():
    from depscan.lib import memory_safety_review

    records = {f"fact{index}": {"value": index, "source": "record"} for index in range(9)}
    text = memory_safety_review.build_records_text(records)
    assert text.count("(record)") == memory_safety_review._BUILD_FACTS_SHOWN
    assert text.endswith("; and 3 more")


# --- suppressed findings ---------------------------------------------------------------------


def _suppressed_document(count):
    """The libbad default run with ``suppressed`` entries added by hand.
    blint main writes ``suppressed[]`` only for a finding in code its
    safe-language gate recognises (Rust or Go), and no available binary
    produces one, so the entries follow the schema and the rest of the
    document is the recording."""
    document = _document("libbad.dylib-memory-safety.json")
    document["suppressed"] = [
        {
            "rule_id": "BLINT-MS-IDX-003",
            "cwe": 125,
            "address": f"0x{0x2A10 + index * 16:x}",
            "function": f"slice_index_{index}",
            "language": "rust",
            "reason": "a bounds-check branch dominates the access",
        }
        for index in range(count)
    ]
    return document


def test_a_suppressed_finding_never_reads_as_a_clean_empty_state():
    from depscan.lib import memory_safety_review

    posture = _posture(_extract(_suppressed_document(1)).records)
    assert posture["components"] == []
    coverage = posture["binaries"][0]["coverage"]
    assert coverage["suppressedCount"] == 1
    assert coverage["complete"] is True
    sentence = memory_safety_review.view(posture)["emptyState"]
    assert "safe-language gate held back 1 finding," in sentence
    assert "No memory-safety findings in this scan's evidence." != sentence
    # The recording without the entry still reads clean: the control.
    clean = _posture(_extract(_document("libbad.dylib-memory-safety.json")).records)
    assert (
        memory_safety_review.view(clean)["emptyState"]
        == "No memory-safety findings in this scan's evidence."
    )


def test_the_suppressed_entries_are_shown_with_the_cap_and_the_true_count():
    from analysis_lib.evidence.adapters import blint_memory_safety as adapter
    from depscan.lib import memory_safety_review

    total = adapter._MAX_SUPPRESSED_SHOWN + 3
    posture = _posture(_extract(_suppressed_document(total)).records)
    coverage = posture["binaries"][0]["coverage"]
    assert coverage["suppressedCount"] == total
    assert len(coverage["suppressed"]) == adapter._MAX_SUPPRESSED_SHOWN
    cell = memory_safety_review.view(posture)["binaries"]["rows"][0][5]
    assert f", {total} suppressed [" in cell
    assert (
        "BLINT-MS-IDX-003 in slice_index_0 at 0x2a10 (rust): "
        "a bounds-check branch dominates the access"
    ) in cell
    assert cell.count("BLINT-MS-IDX-003 in") == adapter._MAX_SUPPRESSED_SHOWN
    assert "slice_index_10" not in cell
    assert cell.endswith("; and 3 more]")


# --- depscan why ------------------------------------------------------------------------------


def _store(tmp_path, documents=(), facts_names=()):
    """An evidence store built from coverage documents and facts
    metadata, as a connection."""
    from analysis_lib.evidence import store as evidence_store
    from analysis_lib.evidence.adapters import blint as blint_adapter
    from xbom_lib.blint import _binary_facts

    records = []
    for document in documents:
        records.extend(_extract(document).records)
    for name in facts_names:
        result = blint_adapter.extract(
            None,
            facts_document={"binaries": [_binary_facts(_document(name))]},
            source="analysis/blint/binary/root/binary-facts.json",
            facts_source="analysis/blint/binary/root/binary-facts.json",
            source_root="/scan/root",
        )
        records.extend(result.records)
    db = str(tmp_path / "evidence.db")
    evidence_store.build(db, records)
    return sqlite3.connect(db)


def _file_view(tmp_path, documents, path, facts_names=()):
    """The memory-safety block of ``depscan why file:<path>`` and its
    printed lines."""
    from depscan.lib import why, why_render

    conn = _store(tmp_path, documents, facts_names)
    try:
        memsafe = why._file_memsafe_facts(conn, path)
    finally:
        conn.close()
    assert memsafe is not None
    sections = why_render._file_memsafe_sections(memsafe)
    return memsafe, [str(line) for section in sections for line in section.lines]


def test_why_states_the_suppressed_entries_and_the_rules_not_run(tmp_path):
    total = 12
    memsafe, lines = _file_view(
        tmp_path, [_suppressed_document(total)], "libbad.dylib", ("libbad.dylib-metadata.json",)
    )
    row = memsafe["coverage"][0]
    assert row["suppressedCount"] == total
    assert len(row["suppressed"]) == 10
    text = "\n".join(str(line) for line in lines)
    assert (
        f"{total} finding(s) suppressed by blint (a suppressed finding is not a clean result)"
        in text
    )
    assert "BLINT-MS-IDX-003 in slice_index_0 at 0x2a10 (rust)" in text
    assert "; and 2 more]" in text
    # A default run leaves the rules that ship off by default out; the
    # registry names them with the note blint gives each.
    names = [rule["id"] for rule in row["rulesNotRun"]]
    assert "BLINT-MS-COPY-001" in names
    first = row["rulesNotRun"][0]
    assert first["precisionNote"], "the rules with a precision note come first"
    assert "rules not run: " in text


def test_why_names_the_rule_that_did_not_run_with_its_reason(tmp_path):
    memsafe, lines = _file_view(
        tmp_path,
        [_document("android-copy001.so-memory-safety.json")],
        "libcopy_overflow.so",
    )
    text = "\n".join(str(line) for line in lines)
    assert "BLINT-MS-API-001 (platform-not-claimed)" in text
    assert "complete" in text and "not complete" not in text


def test_why_says_not_assessed_when_blint_has_facts_but_no_coverage_record(tmp_path):
    from depscan.lib import why, why_render

    conn = _store(tmp_path, (), ("libkcfi-aarch64.so-metadata.json",))
    try:
        memsafe = why._file_memsafe_facts(conn, "libkcfi-aarch64.so")
    finally:
        conn.close()
    assert memsafe is not None and "coverage" not in memsafe
    lines = [
        str(line)
        for section in why_render._file_memsafe_sections(memsafe)
        for line in section.lines
    ]
    assert any(
        "no memory-safety coverage record" in line and "not assessed" in line for line in lines
    )
    assert any(line.startswith("present: ") and "cfi" in line for line in lines)


def test_why_states_mitigations_not_determined_when_the_ratios_are_null(tmp_path):
    """The i386 recording's coverage carries ``mitigation_coverage`` with
    null ratios and blint's reason."""
    document = _document("binary__bin18_detector_traps.i386.so-memory-safety.json")
    assert document["coverage"][0]["mitigation_coverage"]["ratios"] is None
    reason = document["coverage"][0]["mitigation_coverage"]["not_determined"]
    _memsafe, lines = _file_view(
        tmp_path, [document], "lib/bin/zig/linux-i386-gnu/plain-O0/binary__bin18_detector_traps.so"
    )
    assert f"mitigations: not determined ({reason})" in lines


def test_the_blint_facts_lookup_is_ordered_and_documented(tmp_path):
    """Two coverage records at one file (one binary read from two sources)
    give the same answer whatever the row order: the greatest record id."""
    from analysis_lib.evidence import lookup

    conn = _store(
        tmp_path,
        [
            _document("libbad.dylib-memory-safety.json"),
            _document("libbad-low.dylib-memory-safety.json"),
        ],
    )
    try:
        ids = sorted(
            row[0]
            for row in conn.execute(
                "SELECT e.id FROM evidence e WHERE e.kind = 'annotation' AND e.producer = 'blint'"
            )
        )
        found = lookup.blint_facts(conn, "libbad.dylib")
    finally:
        conn.close()
    assert len(ids) == 2
    coverage = found["coverage"]
    assert coverage is not None
    assert coverage["id"] == ids[-1]
    assert set(coverage) == {"id", "attributes"}


# --- the source BOM argument ----------------------------------------------------------------


def test_src_dir_boms_is_passed_only_to_an_sbom_that_takes_it(tmp_path, monkeypatch):
    from xbom_lib import blint as xbom_blint

    def with_param(targets, use_blintdb=False, src_dir_boms=None, **kwargs):
        return None

    def without_param(targets, use_blintdb=False, deep=True):
        return None

    def with_kwargs(targets, **kwargs):
        return None

    monkeypatch.setattr(xbom_blint, "sbom", with_param)
    assert xbom_blint._sbom_accepts("src_dir_boms") is True
    monkeypatch.setattr(xbom_blint, "sbom", with_kwargs)
    assert xbom_blint._sbom_accepts("src_dir_boms") is True
    monkeypatch.setattr(xbom_blint, "sbom", without_param)
    assert xbom_blint._sbom_accepts("src_dir_boms") is False


def test_the_installed_blint_sbom_takes_src_dir_boms():
    """The positive control for the shape check: the installed blint's
    ``sbom`` is the one the generator is written against."""
    from xbom_lib import blint as xbom_blint

    assert xbom_blint._sbom_accepts("src_dir_boms") is True
