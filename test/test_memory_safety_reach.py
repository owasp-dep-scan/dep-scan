"""D6 for memory safety: advisories corroborated by findings, and findings
graded by the path that reaches them.

Every producer document here is one a real tool wrote over the fixture
tree in ``test/data/memsafe-reach`` (see its README): atom's memory-safety
findings for the vendored ``libx_parse``/``libx_unused`` defects, atom's
usages and callsites slices for the same tree, the same slices over the
blint fixture tree whose handler calls ``bad_overflow``, and blint's real
memory-safety documents from ``test/data/blint-memsafe-v7``. The labels
come from those sources: ``libx_parse`` is called from the handler,
``libx_unused`` is called by nothing, and blint's COPY-001 finding over
``bad.c`` is real while its budget run found nothing.
"""

import json
import os

_HERE = os.path.dirname(os.path.abspath(__file__))
_REACH = os.path.join(_HERE, "data", "memsafe-reach")
_BLINT_V7 = os.path.join(_HERE, "data", "blint-memsafe-v7")

_LIBX = "pkg:generic/libx@1"
_LIBBAD = "pkg:generic/libbad@1"


def _records():
    """The evidence records of the reach fixture tree: atom's findings over
    the vendored code and atom's usage/callsite slices over the tree."""
    from analysis_lib.evidence.adapters import atom as atom_adapter
    from analysis_lib.evidence.adapters import memory_safety as ms_adapter

    bom = [
        {
            "type": "library",
            "name": "libx",
            "purl": _LIBX,
            "properties": [{"name": "cdx:vendored:path", "value": "vendor/libx"}],
        }
    ]
    with open(os.path.join(_REACH, "atom-memory-safety.json"), encoding="utf-8") as fp:
        ms_report = json.load(fp)
    ms_result = ms_adapter.extract(
        ms_report, source="atom-memory-safety.json", source_root=_REACH, bom_components=bom
    )
    assert ms_result.status == "completed"
    atom_result = atom_adapter.extract(
        None,
        usages_files=[os.path.join(_REACH, "usages.slices.json")],
        callsites_files=[os.path.join(_REACH, "c-callsites.slices.json")],
        source_root=_REACH,
    )
    assert atom_result.status == "completed"
    return list(ms_result.records) + list(atom_result.records)


def _graded(records):
    """The memory-safety findings of ``records`` with their assessments."""
    from analysis_lib import analyzers as analyzers_lib
    from analysis_lib.findings.exploitability import assess_finding_axes, load_rules
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

    spec = analyzers_lib.default().by_name("memory-safety")
    rules = load_rules(None)
    graded = {}
    for finding in findings_from_memory_safety_records(records):
        document = finding.to_dict()
        function = document["locations"][0].get("function")
        assessment = assess_finding_axes(document, spec, rules, records)
        assert assessment is not None
        graded[function] = (document, assessment)
    return graded


def test_the_called_vendored_defect_ranks_above_the_unreachable_one():
    """``libx_parse`` is called from the first-party handler, which main
    calls with its argument: a chain of calls atom stated reaches it from
    the program's entry. The identical defect in ``libx_unused`` is called
    by nothing atom states. The called one grades up on its reach axis with
    the calling record as witness; the other has no stated path, which the
    atom slices cannot turn into "no path exists" (they list the calls
    that carry data), so its reach is unknown, which the table grades low
    as a path nobody observed."""
    graded = _graded(_records())
    reached_document, reached = graded["libx_parse"]
    lost_document, lost = graded["libx_unused"]
    assert reached.axes.reach == "likely"
    assert reached.grade == "moderate"
    assert reached.rule == "memory-safety-reached"
    assert reached.witness  # the usage record that calls the function
    assert reached.sources
    assert (reached.sources or {})["reach"] == ["atom"]
    assert lost.axes.reach == "unknown"
    assert lost.grade == "low"
    assert lost.rule == "not-observed"
    assert lost.witness is None
    assert (lost.sources or {})["reach"] == ["atom"]
    order = ("critical", "high", "moderate", "low", "shielded", "unassessed")
    assert order.index(reached.grade) < order.index(lost.grade)
    # Both findings carry the same producer judgement; only the path moved.
    assert reached.axes.presence == lost.axes.presence == "unknown"
    assert reached_document["rule"] == lost_document["rule"] == "MS-BOUND-006"


def _inputs(records):
    from analysis_lib.findings.exploitability import ExploitabilityInputs, load_rules

    return ExploitabilityInputs(rules=load_rules(None), records=records)


def test_an_advisory_with_the_findings_cwe_is_corroborated():
    """An advisory whose CWE is a memory-safety class, on the component
    whose binary carries a high-confidence blint finding of that CWE, has
    its Presence corroborated to proven, with the finding's producer named
    and its record cited as evidence."""
    from analysis_lib.findings.exploitability import (
        annotate_exploitability,
        memory_safety_evidence,
    )

    records = _blint_records("libbad-copy001.dylib-memory-safety.json")
    inputs = _inputs(records)
    vuln = {"id": "CVE-2026-0001", "cwes": [787], "affects": [{"ref": _LIBBAD}]}
    mapping = annotate_exploitability([dict(vuln)], inputs)
    assessment = mapping[("CVE-2026-0001", _LIBBAD)]
    assert assessment.axes.presence == "proven"
    assert assessment.sources
    assert assessment.sources["presence"] == ["vdb", "blint"]

    finding_records = [record for record in records if record.kind == "weakness"]
    assert len(finding_records) == 1
    cited = memory_safety_evidence(vuln, _LIBBAD, inputs)
    assert cited == [finding_records[0].id]


def test_affected_symbols_narrow_the_corroboration_to_the_function():
    """When the advisory names the affected function, only a finding in
    that function corroborates. The finding is in the symbol
    ``_bad_overflow`` (the Mach-O spelling of the C function), which the
    advisory's ``bad_overflow`` and the exact symbol both name; the
    advisory's own leading underscore is never dropped."""
    from analysis_lib.findings.exploitability import memory_safety_corroboration

    records = _blint_records("libbad-copy001.dylib-memory-safety.json")
    inputs = _inputs(records)
    base = {"cwes": [787], "affects": [{"ref": _LIBBAD}]}
    for symbols, count in (
        (["bad_overflow"], 1),
        (["_bad_overflow"], 1),
        (["bad_overflow()"], 1),
        (["nosuchfn"], 0),
        (["good_clean", "bad_overflow"], 1),
        (["overflow"], 0),
    ):
        vuln = {**base, "id": "CVE-2026-0002", "affected_symbols": symbols}
        ids, producers = memory_safety_corroboration(vuln, _LIBBAD, inputs)
        assert len(ids) == count, symbols
        assert producers == (["blint"] if count else [])


def test_no_memory_safety_cwe_means_no_corroboration():
    """An advisory with no memory-safety CWE is not corroborated by a
    memory-safety finding, and neither is its presence raised."""
    from analysis_lib.findings.exploitability import (
        annotate_exploitability,
        memory_safety_corroboration,
    )

    inputs = _inputs(_records())
    vuln = {"id": "CVE-2026-0005", "cwes": [79], "affects": [{"ref": _LIBX}]}
    assert memory_safety_corroboration(vuln, _LIBX, inputs) == ([], [])
    mapping = annotate_exploitability([dict(vuln)], inputs)
    assert mapping[("CVE-2026-0005", _LIBX)].axes.presence == "likely"


def _blint_records(name, **kwargs):
    """The records of one recorded blint document, its binary attributed
    to the libbad component by name match."""
    from analysis_lib.evidence.adapters import blint_memory_safety as adapter

    with open(os.path.join(_BLINT_V7, name), encoding="utf-8") as fp:
        document = json.load(fp)
    result = adapter.extract(
        document,
        source=f"analysis/blint/binary/root/{name}",
        source_root="/scan/root",
        bom_components=[{"type": "library", "name": "libbad.dylib", "purl": _LIBBAD}],
        **kwargs,
    )
    assert result.status == "completed"
    return result.records


def test_a_blint_finding_corroborates_through_the_owning_component():
    """A blint finding joins an advisory through the component that owns
    its binary (the P33 attribution) and its CWE: the COPY-001 finding
    (CWE-787) corroborates a CWE-787 advisory on libbad, and nothing
    corroborates a double-free advisory, which the pinned build did not
    fire on this source."""
    from analysis_lib.findings.exploitability import memory_safety_corroboration

    records = _blint_records("libbad-copy001.dylib-memory-safety.json")
    inputs = _inputs(records)
    vuln = {"id": "CVE-2026-0006", "cwes": [787], "affects": [{"ref": _LIBBAD}]}
    ids, producers = memory_safety_corroboration(vuln, _LIBBAD, inputs)
    assert len(ids) == 1
    assert producers == ["blint"]
    double_free = {"id": "CVE-2026-0007", "cwes": [415], "affects": [{"ref": _LIBBAD}]}
    assert memory_safety_corroboration(double_free, _LIBBAD, inputs) == ([], [])


def test_a_coverage_record_never_corroborates_an_advisory():
    """The budget run assessed one function and cut the rest off: it wrote
    a coverage record and no finding. The coverage record alone must not
    corroborate a CWE-787 advisory on the component."""
    from analysis_lib.findings.exploitability import memory_safety_corroboration

    records = _blint_records("libbad-budget.dylib-memory-safety.json")
    assert [record.kind for record in records] == ["annotation"]
    inputs = _inputs(records)
    vuln = {"id": "CVE-2026-0008", "cwes": [787], "affects": [{"ref": _LIBBAD}]}
    assert memory_safety_corroboration(vuln, _LIBBAD, inputs) == ([], [])


def test_a_blint_finding_joins_the_first_party_path_atom_states():
    """The executable's ``ov_live`` finding (``vuln.c:5``) joins the atom
    usage records of the tree it was built from: ``handler`` calls it with
    its argument and ``main`` calls ``handler``, so a chain of stated calls
    leads from the entry to it. Reach is likely, the finding grades up and
    the calling record is the witness."""
    from analysis_lib.evidence.adapters import atom as atom_adapter

    tree = os.path.join(_REACH, "exe")
    atom_result = atom_adapter.extract(
        None,
        usages_files=[os.path.join(tree, "usages.slices.json")],
        callsites_files=[os.path.join(tree, "c-callsites.slices.json")],
        source_root=tree,
    )
    assert atom_result.status == "completed"
    from analysis_lib.evidence.adapters import blint_memory_safety as adapter

    with open(os.path.join(tree, "app-memory-safety.json"), encoding="utf-8") as fp:
        document = json.load(fp)
    blint = adapter.extract(
        document,
        source="analysis/blint/binary/root/app-memory-safety.json",
        source_root="/scan/root",
        bom_components=[{"type": "library", "name": "app", "purl": "pkg:generic/app@1"}],
    )
    records = list(atom_result.records) + list(blint.records)
    graded = _graded(records)
    document, assessment = graded["_ov_live"]
    assert document["properties"]
    assert assessment.axes.reach == "likely"
    assert assessment.rule == "memory-safety-reached"
    assert assessment.witness


def test_a_call_atom_does_not_state_leaves_the_reach_unknown():
    """In the ``blintsrc`` tree ``handler`` calls ``bad_overflow()`` with no
    argument, and atom's usages list only the calls that carry data: no
    record states the call, so no path is joined and reach is unknown (the
    file is covered, the producer looked and cannot say). The absence of a
    stated call is not read as the absence of one."""
    from analysis_lib.evidence.adapters import atom as atom_adapter

    tree = os.path.join(_REACH, "blintsrc")
    atom_result = atom_adapter.extract(
        None,
        usages_files=[os.path.join(tree, "usages.slices.json")],
        callsites_files=[os.path.join(tree, "callsites.slices.json")],
        source_root=tree,
    )
    assert atom_result.status == "completed"
    records = list(atom_result.records) + _blint_records("libbad-copy001.dylib-memory-safety.json")
    document, assessment = _graded(records)["_bad_overflow"]
    assert document["properties"]
    assert assessment.axes.reach == "unknown"
    assert (assessment.sources or {})["reach"] == ["atom"]
    assert assessment.witness is None


def test_a_blint_finding_without_a_source_position_is_joined_by_function_only():
    """The stripped hidden build's finding has no function name and no
    source position: no record joins it, reach stays not assessed, and
    the finding itself states the function-only basis."""
    records = _blint_records("libhidden-stripped.dylib-memory-safety.json")
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

    findings = findings_from_memory_safety_records(records)
    assert len(findings) == 1
    document = findings[0].to_dict()
    assert document["locations"][0].get("function") is None
    reasons = [reason["detail"] for reason in document["coverage"]["reasons"]]
    assert any("function name only" in detail for detail in reasons)

    graded = _graded(records)
    assessment = graded[None][1]
    assert assessment.axes.reach == "not_assessed"


def test_affected_symbols_survive_the_merge_and_leave_with_the_transients():
    """The symbols the database's metadata search named ride the merge
    (unioned, order kept) and leave with the other transient fields, so
    the written entry never names them."""
    from analysis_lib.merge import combine_vdrs, remove_extra_metadata

    one = {"id": "CVE-2026-0009", "affected_symbols": ["parse", "copy_in"]}
    two = {"id": "CVE-2026-0009", "affected_symbols": ["copy_in", "free_it"]}
    merged = combine_vdrs(one, two)
    assert merged["affected_symbols"] == ["parse", "copy_in", "free_it"]
    assert "affected_symbols" not in remove_extra_metadata([merged])[0]
    assert "affected_symbols" not in combine_vdrs({"id": "CVE-2026-0010"}, {"id": "x"})
