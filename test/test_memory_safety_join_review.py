"""The memory-safety joins, one test per defect the review of the D6 work found.

Every producer document read here is one a real tool wrote (see
``test/data/memsafe-reach/README.md`` for the commands): blint's
memory-safety documents over a Mach-O executable and library and over two
x86-64 ELF libraries, atom's usages and callsites slices over the source
trees those binaries were built from, and the real dosai and atom reach
records of ``packages/analysis-lib/tests/data``. A few inputs are built by
hand, and each says so where it is built: the entry-point record (no
producer writes one for C source), the vdb hit and its advisory entry, a
native reached-flow (cdxgen's reachables over C report none), and the BOMs.
"""

import json
import os
from types import SimpleNamespace

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
_REACH = os.path.join(_HERE, "data", "memsafe-reach")
_BLINT_V7 = os.path.join(_HERE, "data", "blint-memsafe-v7")
_BLINT_OLD = os.path.join(_HERE, "data", "blint-memsafe")
_LIB_DATA = os.path.join(_HERE, "..", "packages", "analysis-lib", "tests", "data")

APP = "pkg:generic/app@1"
LIBVULN = "pkg:generic/libvuln@1"
LIBNODEBUG = "pkg:generic/libnodebug@1"
LIBZL = "pkg:generic/libzl@1"
LIBBAD = "pkg:generic/libbad@1"


def _load(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as fp:
        return json.load(fp)


def _blint(path, name, purl, **kwargs):
    """The records of one recorded blint document, its binary attributed to
    the BOM component ``name`` by the name match."""
    from analysis_lib.evidence.adapters import blint_memory_safety as adapter

    result = adapter.extract(
        _load(path),
        source=f"analysis/blint/binary/root/{os.path.basename(path)}",
        source_root="/scan/root",
        bom_components=kwargs.pop(
            "bom_components", [{"type": "library", "name": name, "purl": purl}]
        ),
        **kwargs,
    )
    assert result.status == "completed"
    return result.records


def _atom(tree, usages="usages.slices.json", callsites="c-callsites.slices.json"):
    """atom's usages and callsites slices of one fixture tree."""
    from analysis_lib.evidence.adapters import atom as atom_adapter

    directory = os.path.join(_REACH, tree)
    result = atom_adapter.extract(
        None,
        usages_files=[os.path.join(directory, usages)],
        callsites_files=[os.path.join(directory, callsites)],
        source_root=directory,
    )
    assert result.status == "completed"
    return list(result.records)


def _exe(document="app-memory-safety.json"):
    return _blint(os.path.join(_REACH, "exe", document), "app", APP) + _atom("exe")


def _graded(records, extra=()):
    """The memory-safety findings of ``records`` with their assessments,
    keyed by function name."""
    from analysis_lib import analyzers as analyzers_lib
    from analysis_lib.findings.exploitability import assess_finding_axes, load_rules
    from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

    spec = analyzers_lib.default().by_name("memory-safety")
    rules = load_rules(None)
    held = list(records) + list(extra)
    graded = {}
    for finding in findings_from_memory_safety_records(records):
        document = finding.to_dict()
        function = document["locations"][0].get("function")
        assessment = assess_finding_axes(document, spec, rules, held)
        assert assessment is not None
        graded[function] = (document, assessment)
    return graded


def _inputs(records, bom_components=None):
    from analysis_lib.findings.exploitability import ExploitabilityInputs, load_rules

    return ExploitabilityInputs(
        rules=load_rules(None), records=records, bom_components=bom_components
    )


def _entry_point(file, line, state="stated-false"):
    """One entry-point record at a place in a source file. Hand-built: atom
    writes OpenAPI documents only for Java, JavaScript, Python, Ruby and
    Scala sources and cdxgen's services name no place in C, so no producer
    writes an entry point for the fixture trees. The shape is the one
    cdxgen's service records have (a location and ``authenticatedState``)."""
    from analysis_lib.evidence import EvidenceLocation, EvidenceProducer
    from analysis_lib.evidence.adapters import build_record

    return build_record(
        source="analysis/cdxgen/services.json",
        producer=EvidenceProducer(name="cdxgen", version="x", report_schema_version="1"),
        kind="entry-point",
        discriminator=f"{file}:{line}",
        locations=(EvidenceLocation(file=file, line=line),),
        attributes={"authenticatedState": state},
    )


# ---------------------------------------------------------------------------
# Defect 1: a declaration is not a call
# ---------------------------------------------------------------------------


def test_a_declaration_of_the_function_is_not_a_call():
    """``app.c`` declares ``ov_declared`` and never calls it; atom writes a
    usage slice for the declaration in every file that has one. The
    finding in ``ov_declared`` is not reached by it, and the called
    ``ov_live`` (handler called from main) is, with the calling record as
    witness: the positive twin that shows the join works at all."""
    graded = _graded(_exe())
    declared_document, declared = graded["_ov_declared"]
    assert declared.axes.reach == "unknown"
    assert declared.rule != "memory-safety-reached"
    assert declared.witness is None
    _document, live = graded["_ov_live"]
    assert live.axes.reach == "likely"
    assert live.rule == "memory-safety-reached"
    assert (live.sources or {})["reach"] == ["blint", "atom"]
    # The witness is the usage record of the function that makes the call.
    records = {record.id: record for record in _exe()}
    assert records[live.witness].locations[0].method in ("handler", "main")


# ---------------------------------------------------------------------------
# Defect 2: a path from an entry point, not any caller
# ---------------------------------------------------------------------------


def test_a_call_from_code_nothing_calls_is_not_a_path_from_an_entry_point():
    """``ov_dead`` is called by ``dead_entry``, which nothing calls and no
    entry point names: a caller exists and no path from an entry point
    does. The same finding stays ungraded up even when an unrelated route
    sits in the same file."""
    route_elsewhere = _entry_point("app.c", 1)
    graded = _graded(_exe(), extra=[route_elsewhere])
    _document, dead = graded["_ov_dead"]
    assert dead.axes.reach == "unknown"
    assert dead.axes.exposure == "not_assessed"
    assert dead.grade != "high"


def test_an_entry_point_on_the_path_answers_exposure_and_one_elsewhere_does_not():
    """The ``high`` row: ``ov_live`` is reached through ``handler``, and an
    anonymous route placed at the handler's definition (app.c line 5) is on
    that path. The same route at another line of the same file, or in
    another file, is not."""
    on_path = _entry_point("app.c", 5)
    _document, assessed = _graded(_exe(), extra=[on_path])["_ov_live"]
    assert assessed.axes.reach == "likely"
    assert assessed.axes.exposure == "likely"
    assert assessed.rule == "memory-safety-exposed-reached"
    assert assessed.grade == "high"
    assert (assessed.sources or {})["exposure"] == ["cdxgen"]
    for other in (_entry_point("app.c", 1), _entry_point("vuln.c", 5), _entry_point("other.c", 5)):
        _document, plain = _graded(_exe(), extra=[other])["_ov_live"]
        assert plain.axes.exposure == "not_assessed"
        assert plain.grade == "moderate"
    # An entry point at a function nothing calls makes that function a root:
    # a route handler is reached by definition.
    handler_route = _entry_point("app.c", 8)
    _document, dead = _graded(_exe(), extra=[handler_route])["_ov_dead"]
    assert dead.axes.reach == "likely"
    assert dead.axes.exposure == "likely"


# ---------------------------------------------------------------------------
# Defect 3: a build-machine source path
# ---------------------------------------------------------------------------


def test_a_build_machine_source_path_does_not_turn_a_definition_into_a_caller():
    """The same executable built from a directory outside the scanned tree:
    blint names the sources under ``/ci/build``, which is not a path of the
    scan. The function's own definition record must not read as a caller,
    and the real path through ``handler`` still joins."""
    records = _exe("app-oot-memory-safety.json")
    blint = [r for r in records if r.producer.name == "blint" and r.kind == "weakness"]
    assert all(r.attributes["sourceFile"].startswith("/ci/build/") for r in blint)
    graded = _graded(records)
    assert graded["_ov_declared"][1].axes.reach == "unknown"
    assert graded["_ov_declared"][1].rule != "memory-safety-reached"
    assert graded["_ov_dead"][1].axes.reach == "unknown"
    assert graded["_ov_live"][1].axes.reach == "likely"
    assert graded["_main"][1].axes.reach == "likely"


# ---------------------------------------------------------------------------
# Defect 4: another producer's or language's record joins by name alone
# ---------------------------------------------------------------------------


def _foreign_reach_records():
    """Real reach records of other languages: dosai's .NET data flows (the
    method ``Program.Run`` with no native file) and atom's Python flows
    (the method ``query`` in ``depscan/api.py``)."""
    from analysis_lib.evidence.adapters import atom as atom_adapter
    from analysis_lib.evidence.adapters import dosai

    dosai_result = dosai.extract(
        _load(_LIB_DATA, "dosai", "dosai-v5.0.0-reachable-combined.json"),
        source="analysis/dosai/dotnet-dataflows.json",
        source_root="/nonexistent",
    )
    atom_result = atom_adapter.extract(
        [os.path.join(_HERE, "data", "atom4", "python-reachables.slices.json")],
        source_root="/nonexistent",
    )
    records = [r for r in dosai_result.records if r.kind == "reached-flow"] + [
        r for r in atom_result.records if r.kind == "reached-flow"
    ]
    names = {n.method for r in records for n in (r.path or [])}
    assert {"Program.Run", "query"} <= names
    return records


def test_reach_records_of_another_language_never_join_a_native_finding():
    """The ELF library has no debug information, so its findings in ``Run``
    and ``query`` name no source file: a join by function name alone. The
    real dosai flow through ``Program.Run`` and the real atom Python flow
    through ``query`` carry those names and are about other code."""
    from analysis_lib.findings.exploitability import reach_index

    binary = _blint(
        os.path.join(_REACH, "elf", "libnodebug.so-memory-safety.json"),
        "libnodebug.so",
        LIBNODEBUG,
    )
    foreign = _foreign_reach_records()
    graded = _graded(binary, extra=foreign)
    for name in ("Run", "query"):
        document, assessment = graded[name]
        assert document["locations"][0].get("file") is None
        assert assessment.axes.reach == "not_assessed"
        assert assessment.rule != "memory-safety-reached"
        assert assessment.witness is None
    # Positive control: the index did see the flows and left them out.
    index = reach_index(binary + foreign)
    assert foreign and not index.flows


def test_a_native_flow_through_the_function_joins_by_file_and_name():
    """The positive control for the flow join. Hand-built: cdxgen's
    reachables over C source report no flow, so there is no native
    reached-flow a producer wrote. The record has atom's own shape (the
    node fields the adapter writes) and sits in ``vuln.c`` at the function
    the executable's finding names, so it joins by file and name and
    proves the reach; the same flow moved to another file joins nothing."""
    from analysis_lib.evidence import EvidenceLocation, EvidencePathNode, EvidenceProducer
    from analysis_lib.evidence.adapters import build_record

    def flow(file):
        return build_record(
            source="analysis/atom/reachables.slices.json",
            producer=EvidenceProducer(name="atom", version="x", report_schema_version="1"),
            kind="reached-flow",
            discriminator=file,
            locations=(EvidenceLocation(file=file, line=2),),
            path=(
                EvidencePathNode(file=file, line=2, method="ov_live", symbol="in"),
                EvidencePathNode(file=file, line=5, method="ov_live", symbol="memcpy"),
            ),
        )

    binary = _blint(os.path.join(_REACH, "exe", "app-memory-safety.json"), "app", APP)
    _document, joined = _graded(binary, extra=[flow("vuln.c")])["_ov_live"]
    assert joined.axes.reach in ("proven", "likely")
    assert joined.witness
    _document, other = _graded(binary, extra=[flow("elsewhere/vuln2.c")])["_ov_live"]
    assert other.axes.reach == "not_assessed"


# ---------------------------------------------------------------------------
# Defect 5: no cap on the calls a function makes
# ---------------------------------------------------------------------------


def test_a_function_with_many_calls_keeps_the_one_that_reaches_the_defect():
    """``handler`` in the ``many`` tree makes 110 calls with its parameter
    before it calls ``ov_live``: past the old cap of 100 per entry the call
    was dropped and the finding read as not reached."""
    records = _atom("many") + _blint(
        os.path.join(_REACH, "exe", "app-memory-safety.json"), "app", APP
    )
    usage = [
        r
        for r in records
        if r.kind == "usage" and r.locations[0].method == "handler" and r.attributes
    ]
    assert usage and len(usage[0].attributes["invokedCalls"]) > 100
    assert "ov_live" in {call["name"] for call in usage[0].attributes["invokedCalls"]}
    _document, live = _graded(records)["_ov_live"]
    assert live.axes.reach == "likely"
    assert live.rule == "memory-safety-reached"


# ---------------------------------------------------------------------------
# Defect 6: entry and exported functions
# ---------------------------------------------------------------------------


def test_the_entry_function_and_an_exported_function_are_not_unreachable():
    """A finding in ``main`` is on the entry itself. In the library tree
    there is no ``main`` and no root: the exported ``ov_live`` has a caller
    that nothing calls, and ``ov_dead`` has none. None of them is
    ``unlikely``, which would say an analyzer found no path."""
    _document, entry = _graded(_exe())["_main"]
    assert entry.axes.reach == "likely"
    assert entry.rule == "memory-safety-reached"
    library = _blint(
        os.path.join(_REACH, "lib", "libvuln.dylib-memory-safety.json"),
        "libvuln.dylib",
        LIBVULN,
    ) + _atom("lib")
    graded = _graded(library)
    assert set(graded) == {"_ov_live", "_ov_dead", "_ov_declared"}
    for name, (_document, assessment) in graded.items():
        assert assessment.axes.reach == "unknown", name
        assert assessment.axes.reach != "unlikely"
        assert assessment.rule != "memory-safety-unreached"


# ---------------------------------------------------------------------------
# Defect 7: the CWE hierarchy
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "finding_cwe, advisory_cwe, related",
    [
        (787, 787, True),
        (787, 119, True),
        (119, 787, True),
        (121, 787, True),
        (121, 119, True),
        (122, 787, True),
        (787, 122, True),
        (120, 787, True),
        (125, 119, True),
        (126, 125, True),
        (126, 119, True),
        (761, 763, True),
        (590, 763, True),
        (416, 825, True),
        (121, 122, False),
        (125, 787, False),
        (415, 416, False),
        (476, 119, False),
        (761, 762, False),
        (787, 79, False),
    ],
)
def test_cwe_relation_follows_the_parent_table(finding_cwe, advisory_cwe, related):
    from analysis_lib.findings.memsafe_join import MEMORY_SAFETY_CWES, cwes_related

    assert cwes_related(finding_cwe, advisory_cwe) is related
    # The relation is symmetric over the table: either one the finding's.
    assert cwes_related(advisory_cwe, finding_cwe) is related
    assert 119 in MEMORY_SAFETY_CWES


def test_a_121_finding_corroborates_the_advisories_of_its_parents_only():
    """The real ELF finding is a CWE-121 (stack overflow). An advisory with
    CWE-119, CWE-787 or CWE-121 is corroborated; a CWE-122 (the heap
    sibling), a CWE-125 and a CWE-79 advisory are not."""
    from analysis_lib.findings.exploitability import memory_safety_corroboration

    records = _blint(
        os.path.join(_REACH, "elf", "libnodebug.so-memory-safety.json"),
        "libnodebug.so",
        LIBNODEBUG,
    )
    inputs = _inputs(records)
    for cwe in (121, 787, 119):
        vuln = {"id": f"CVE-{cwe}", "cwes": [cwe], "affects": [{"ref": LIBNODEBUG}]}
        ids, producers = memory_safety_corroboration(vuln, LIBNODEBUG, inputs)
        assert len(ids) == 3 and producers == ["blint"], cwe
    for cwe in (122, 125, 79):
        vuln = {"id": f"CVE-{cwe}", "cwes": [cwe], "affects": [{"ref": LIBNODEBUG}]}
        assert memory_safety_corroboration(vuln, LIBNODEBUG, inputs) == ([], []), cwe
    # A CWE-787 finding (the libbad build) corroborates the CWE-122 advisory
    # it is the parent of, and a CWE-119 one.
    bad = _inputs(
        _blint(
            os.path.join(_BLINT_V7, "libbad-copy001.dylib-memory-safety.json"),
            "libbad.dylib",
            LIBBAD,
        )
    )
    for cwe in (122, 119):
        vuln = {"id": f"CVE-{cwe}", "cwes": [cwe], "affects": [{"ref": LIBBAD}]}
        assert len(memory_safety_corroboration(vuln, LIBBAD, bad)[0]) == 1, cwe


# ---------------------------------------------------------------------------
# Defect 8: reviews and uncertain findings never corroborate
# ---------------------------------------------------------------------------


def test_an_api_review_never_corroborates_an_advisory():
    """The low-confidence run of the libbad build holds the real COPY-001
    defect and the API-001 and API-002 reviews of ``gets``. A CWE-242 or
    CWE-676 advisory on the component is not corroborated by a report that
    the binary calls the function; the CWE-787 advisory still is (the
    control that the index holds the document at all)."""
    from analysis_lib.findings.exploitability import memory_safety_corroboration

    records = _blint(
        os.path.join(_BLINT_V7, "libbad-low.dylib-memory-safety.json"), "libbad.dylib", LIBBAD
    )
    weaknesses = {r.attributes["rule"]: r for r in records if r.kind == "weakness"}
    assert set(weaknesses) == {"BLINT-MS-COPY-001", "BLINT-MS-API-001", "BLINT-MS-API-002"}
    assert weaknesses["BLINT-MS-API-001"].attributes["review"] is True
    assert "review" not in weaknesses["BLINT-MS-COPY-001"].attributes
    inputs = _inputs(records)
    for cwe in (242, 676):
        vuln = {"id": f"CVE-{cwe}", "cwes": [cwe], "affects": [{"ref": LIBBAD}]}
        assert memory_safety_corroboration(vuln, LIBBAD, inputs) == ([], []), cwe
    vuln = {"id": "CVE-787", "cwes": [787], "affects": [{"ref": LIBBAD}]}
    assert memory_safety_corroboration(vuln, LIBBAD, inputs)[1] == ["blint"]


def test_a_finding_the_producer_is_unsure_of_does_not_corroborate():
    """atom's findings over the vendored library are medium confidence: its
    own presence verdict is ``unknown``. They grade the finding low and
    never lift an advisory's Presence to proven."""
    from analysis_lib.evidence.adapters import memory_safety as ms_adapter
    from analysis_lib.findings.exploitability import (
        annotate_exploitability,
        memory_safety_corroboration,
    )

    bom = [
        {
            "type": "library",
            "name": "libx",
            "purl": "pkg:generic/libx@1",
            "properties": [{"name": "cdx:vendored:path", "value": "vendor/libx"}],
        }
    ]
    result = ms_adapter.extract(
        _load(_REACH, "atom-memory-safety.json"),
        source="atom-memory-safety.json",
        source_root=_REACH,
        bom_components=bom,
    )
    weaknesses = [r for r in result.records if r.kind == "weakness"]
    assert len(weaknesses) == 2
    assert {r.confidence for r in weaknesses} == {"medium"}
    inputs = _inputs(result.records)
    vuln = {"id": "CVE-2026-1", "cwes": [121], "affects": [{"ref": "pkg:generic/libx@1"}]}
    assert memory_safety_corroboration(vuln, "pkg:generic/libx@1", inputs) == ([], [])
    mapping = annotate_exploitability([dict(vuln)], inputs)
    assert mapping[("CVE-2026-1", "pkg:generic/libx@1")].axes.presence != "proven"


# ---------------------------------------------------------------------------
# Defect 9: one binary, one owner
# ---------------------------------------------------------------------------


def _two_versions():
    return [
        {"type": "library", "name": "libbad.dylib", "purl": "pkg:generic/libbad@1"},
        {"type": "library", "name": "libbad.dylib", "purl": "pkg:generic/libbad@2"},
    ]


def test_a_binary_two_versions_match_is_owned_by_neither():
    """A BOM holding ``libbad@1`` and ``libbad@2`` matches the one binary
    to both by name. One build belongs to at most one of them, so the
    finding corroborates an advisory on neither, and the records say why."""
    from analysis_lib.findings.exploitability import memory_safety_corroboration

    path = os.path.join(_BLINT_V7, "libbad-copy001.dylib-memory-safety.json")
    records = _blint(path, "libbad.dylib", LIBBAD, bom_components=_two_versions())
    weakness = [r for r in records if r.kind == "weakness"]
    assert len(weakness) == 1
    assert sorted(weakness[0].subject.purls) == ["pkg:generic/libbad@1", "pkg:generic/libbad@2"]
    assert weakness[0].attributes["ownerAmbiguous"] is True
    assert [c.kind for c in weakness[0].caveats] == ["attributed"]
    inputs = _inputs(records)
    for purl in ("pkg:generic/libbad@1", "pkg:generic/libbad@2"):
        vuln = {"id": "CVE-9", "cwes": [787], "affects": [{"ref": purl}]}
        assert memory_safety_corroboration(vuln, purl, inputs) == ([], [])
    # Control: one component of that name, the same document, corroborates.
    single = _inputs(_blint(path, "libbad.dylib", LIBBAD))
    vuln = {"id": "CVE-9", "cwes": [787], "affects": [{"ref": LIBBAD}]}
    assert len(memory_safety_corroboration(vuln, LIBBAD, single)[0]) == 1


def test_an_install_path_names_the_one_version_that_owns_the_binary():
    """With the install index naming the directory of ``libbad@2``, the
    binary is that package's and only its advisory is corroborated."""
    from analysis_lib.findings.exploitability import memory_safety_corroboration

    path = os.path.join(_BLINT_V7, "libbad-copy001.dylib-memory-safety.json")
    records = _blint(
        path,
        "libbad.dylib",
        LIBBAD,
        bom_components=_two_versions(),
        install_index={"libbad.dylib": "pkg:generic/libbad@2"},
    )
    inputs = _inputs(records)
    vuln = {"id": "CVE-9", "cwes": [787]}
    assert memory_safety_corroboration(vuln, "pkg:generic/libbad@1", inputs) == ([], [])
    assert len(memory_safety_corroboration(vuln, "pkg:generic/libbad@2", inputs)[0]) == 1


# ---------------------------------------------------------------------------
# Defect 10: evidence ids per advisory
# ---------------------------------------------------------------------------


def test_an_unrelated_advisory_on_the_component_does_not_cite_the_memory_safety_record():
    """Two advisories on one component: a CWE-79 one and a CWE-787 one. Only
    the second cites the blint record, whichever comes first."""
    from analysis_lib.findings.build import build_vuln_findings
    from analysis_lib.findings.exploitability import annotate_exploitability

    records = _blint(
        os.path.join(_BLINT_V7, "libbad-copy001.dylib-memory-safety.json"), "libbad.dylib", LIBBAD
    )
    weakness = next(r for r in records if r.kind == "weakness")

    def advisory(vid, cwe):
        return {
            "id": vid,
            "cwes": [cwe],
            "affects": [{"ref": LIBBAD, "versions": [{"version": "1", "status": "affected"}]}],
            "ratings": [{"severity": "high", "method": "CVSSv31", "score": 8.0}],
            "source": {"name": "NVD"},
            "properties": [],
        }

    for order in (("CVE-2026-1", 79, "CVE-2026-2", 787), ("CVE-2026-2", 787, "CVE-2026-1", 79)):
        vulns = [advisory(order[0], order[1]), advisory(order[2], order[3])]
        inputs = _inputs(records)
        graded = annotate_exploitability(vulns, inputs)
        findings = build_vuln_findings(
            vulns, graded, SimpleNamespace(exploitability_inputs=inputs, producer_version="7.0.0")
        )
        evidence = {f["id"]: f.get("evidence") or [] for f in findings}
        by_cwe = {f["cwes"][0]: f.get("evidence") or [] for f in findings}
        assert weakness.id in by_cwe[787]
        assert weakness.id not in by_cwe[79]
        assert len(evidence) == 2


# ---------------------------------------------------------------------------
# Defect 11: affected symbols
# ---------------------------------------------------------------------------


def _hit(**extra):
    """One vulnerability-db search hit. Hand-built, in the shape
    ``vdb.lib.search._attach_metadata`` returns: the index columns plus the
    metadata row, whose ``affected_symbols`` is a list split from the text
    column (functions and modules together)."""
    hit = {
        "cve_id": "CVE-2026-0100",
        "matched_by": LIBBAD,
        "type": "generic",
        "purl_prefix": "pkg:generic/libbad",
        "matching_vers": "vers:generic/<2",
        "source_data": {
            "cveMetadata": {"cveId": "CVE-2026-0100"},
            "containers": {
                "cna": {
                    "problemTypes": [
                        {"descriptions": [{"type": "CWE", "cweId": "CWE-787", "lang": "en"}]}
                    ],
                    "descriptions": [{"lang": "en", "value": "An out-of-bounds write."}],
                }
            },
        },
    }
    hit.update(extra)
    return hit


def _analyse(hit):
    from analysis_lib import Counts
    from analysis_lib.prioritize import analyze_cve_vuln

    _counts, vdict, _rows, _fp = analyze_cve_vuln(
        hit, {}, {}, {}, {}, [], [], {}, {}, {}, {}, None, Counts()
    )
    return vdict


@pytest.mark.parametrize(
    "stored, expected",
    [
        (["bad_overflow", "print-radius"], ["bad_overflow", "print-radius"]),
        ("bad_overflow\nprint-radius", ["bad_overflow", "print-radius"]),
    ],
)
def test_the_main_path_carries_the_functions_the_database_names(stored, expected):
    """``analyze_cve_vuln`` is the path scans take. It copies the hit's
    ``affected_symbols`` (a list on a search hit, newline-joined text as
    the database stores it) onto the entry, and a hit with none gains no
    key."""
    assert _analyse(_hit(affected_symbols=stored))["affected_symbols"] == expected
    assert "affected_symbols" not in _analyse(_hit())


def test_the_function_the_database_names_narrows_the_corroboration():
    """Through the real entry the main path builds: an advisory about
    ``other_function`` is not corroborated by the finding in
    ``bad_overflow``; one about ``bad_overflow`` is, whichever way the
    names were stored. An advisory that names only a module (a name that is
    no function) narrows nothing."""
    from analysis_lib.findings.exploitability import memory_safety_corroboration

    records = _blint(
        os.path.join(_BLINT_V7, "libbad-copy001.dylib-memory-safety.json"), "libbad.dylib", LIBBAD
    )
    inputs = _inputs(records)

    def corroborated(symbols):
        vdict = _analyse(_hit(affected_symbols=symbols))
        vdict["affects"][0]["ref"] = LIBBAD
        return len(memory_safety_corroboration(vdict, LIBBAD, inputs)[0])

    assert corroborated(["other_function"]) == 0
    assert corroborated(["bad_overflow"]) == 1
    assert corroborated("other_function\nbad_overflow") == 1
    assert corroborated(["print-radius"]) == 1
    assert corroborated("lib/foo.c\nprint-radius") == 1


# ---------------------------------------------------------------------------
# Defect 12: an unassessed binary scan stays not assessed
# ---------------------------------------------------------------------------


def test_a_binary_scan_in_which_no_rule_ran_is_not_assessed(tmp_path, monkeypatch):
    """The only document is the i386 library no rule models: its coverage
    names no rule that ran, and the one annotation record that states it
    must not make the stage read ``completed``."""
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
                    {"type": "library", "name": "libgap.so", "purl": "pkg:generic/libgap@1"}
                ],
            }
        )
    )
    (review / "binary-facts.json").write_text(json.dumps({"binaries": []}))
    # The path is substituted JSON-escaped, so a Windows path's backslashes
    # stay a valid document.
    document = json.dumps(_load(_BLINT_OLD, "libgap.so-memory-safety.json")).replace(
        "/scan/root", json.dumps(str(src))[1:-1]
    )
    (review / "libgap.so-memory-safety.json").write_text(document)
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
    scan.pkg_list = [{"type": "library", "name": "libgap.so", "purl": "pkg:generic/libgap@1"}]
    ctx.scans.append(scan)
    result = pipeline._blint_adapter_result(ctx, scan)
    assert result is not None
    scan.adapter_results["blint"] = result
    # Positive control: the document was read and its records carry the
    # coverage annotation that used to make the stage complete.
    assert len(scan.blint_memsafe_reads) == 1
    assert [r.kind for _s, res in scan.blint_memsafe_reads for r in res.records] == ["annotation"]

    pipeline.record_enrichment_analyzers(ctx, scan)
    assert pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "not-assessed"
    assert "no memory-safety rule ran over" in entry["reason"]
    assert scan.not_assessed


# ---------------------------------------------------------------------------
# Defect 13: a function named like a synthetic name
# ---------------------------------------------------------------------------


def test_a_function_really_named_sub_add_keeps_its_name():
    """blint's ELF finding in ``sub_add`` (a real function whose name reads
    as ``sub_`` and hex digits) names it; the synthetic name blint gives an
    unnamed function is ``sub_`` plus its own start address, which the
    stripped build's ``sub_3b8`` at ``0x3b8`` is."""
    records = _blint(
        os.path.join(_REACH, "elf", "libnodebug.so-memory-safety.json"),
        "libnodebug.so",
        LIBNODEBUG,
    )
    by_function = {r.attributes.get("function"): r for r in records if r.kind == "weakness"}
    assert {"Run", "query", "sub_add"} == set(by_function)
    assert by_function["sub_add"].locations[0].method == "sub_add"
    stripped = _blint(
        os.path.join(_BLINT_V7, "libhidden-stripped.dylib-memory-safety.json"),
        "libhidden-stripped.dylib",
        "pkg:generic/hidden@1",
    )
    weakness = next(r for r in stripped if r.kind == "weakness")
    assert "function" not in weakness.attributes


# ---------------------------------------------------------------------------
# Defect 14: callsite paths
# ---------------------------------------------------------------------------


def test_a_macro_callsites_sdk_path_is_not_kept():
    """atom writes the SDK header and line of a macro's definition into the
    callsite's ``resolvedMethod``. The record keeps no machine path: the
    attribute is left out, and the record says a file outside the root was
    left out."""
    records = _atom("blintsrc", callsites="callsites.slices.json")
    macros = [r for r in records if r.kind == "callsite" and r.attributes.get("kind") == "macro"]
    assert macros
    for record in macros:
        assert "resolvedMethod" not in record.attributes
        assert record.attributes["path"] in ("NULL", "__DARWIN_NULL")
        assert [c.kind for c in record.caveats] == ["location-outside-root"]
    assert "/Applications" not in json.dumps([r.to_dict() for r in records])
    # Control: a call keeps its resolved method.
    call = next(r for r in records if r.kind == "callsite" and r.attributes.get("kind") == "call")
    assert call.attributes["resolvedMethod"] == call.attributes["path"]


# ---------------------------------------------------------------------------
# Defect 15: one name join
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "record_name, wanted, hit",
    [
        ("parse", "parse", True),
        ("_parse", "parse", True),
        ("__helper", "_helper", True),
        ("_helper", "_helper", True),
        ("helper", "_helper", False),
        ("_helper", "helper_two", False),
        ("foo.cold", "foo", True),
        ("foo.part.0", "foo", True),
        ("foo.isra.0", "foo", True),
        ("foo.constprop.0.isra.0", "foo", True),
        ("foo.part.0.cold", "foo", True),
        ("foo.cold", "foobar", False),
        ("zlib::inflate_bad(char const*)", "inflate_bad", True),
        ("zlib::inflate_bad(char const*)", "zlib::inflate_bad", True),
        ("zlib::inflate_bad(char const*)", "other::inflate_bad", False),
        ("_ZN4zlib7inflateEv", "inflate", True),
        ("__ZN4zlib7inflateEv", "zlib::inflate", True),
        ("_ZN4zlib7inflateEv.cold", "inflate", True),
        ("_ZN4core3fmt5write17h0123456789abcdefE", "write", True),
        ("_Z5parsev", "parse", True),
        ("_ZSt4swapIiEvRT_S1_", "swap", True),
        ("_ZN4zlib7inflateEv", "deflate", False),
        ("_RNvCs1234_7mycrate5parse", "parse", False),
        ("", "parse", False),
    ],
)
def test_the_function_name_join(record_name, wanted, hit):
    """The one join every memory-safety join reads. These are spellings the
    producers write: the Mach-O underscore, GCC and LLVM clone suffixes, a
    demangled C++ signature and Itanium and legacy Rust mangled names. The
    Rust v0 name (``_R...``) is a scheme the join does not read, so it joins
    only an identical spelling."""
    from analysis_lib.findings.symbol_names import symbol_matches

    assert symbol_matches(record_name, wanted) is hit


def test_the_source_to_binary_join_and_the_advisory_join_agree():
    """P33's source-to-binary join and the corroboration join read names
    through one function: for each pair they give the same answer."""
    from analysis_lib.findings.memory_safety_convert import _symbol_hit
    from analysis_lib.findings.symbol_names import symbol_matches

    for record_name, wanted in (
        ("_zcalloc", "zcalloc"),
        ("__helper", "_helper"),
        ("helper", "_helper"),
        ("foo.cold", "foo"),
        ("_ZN4zlib7inflateEv", "inflate"),
        ("zlib::inflate_bad(char const*)", "inflate_bad"),
    ):
        assert _symbol_hit([record_name], wanted) is symbol_matches(record_name, wanted)


def test_the_real_cxx_findings_name_joins_the_advisorys_spellings():
    """blint demangles ``zlib::inflate_bad(char const*)`` in its document;
    an advisory about ``inflate_bad`` and one about the qualified name both
    corroborate, one about another namespace does not."""
    from analysis_lib.findings.exploitability import memory_safety_corroboration

    records = _blint(os.path.join(_REACH, "elf", "libzl.so-memory-safety.json"), "libzl.so", LIBZL)
    inputs = _inputs(records)
    for symbols, count in (
        (["inflate_bad"], 1),
        (["zlib::inflate_bad"], 1),
        (["other::inflate_bad"], 0),
    ):
        vuln = {"id": "CVE-5", "cwes": [121], "affected_symbols": symbols}
        assert len(memory_safety_corroboration(vuln, LIBZL, inputs)[0]) == count, symbols


# ---------------------------------------------------------------------------
# Defect 16: document facts once
# ---------------------------------------------------------------------------


def test_the_documents_facts_are_stated_once_on_its_coverage_record():
    """The rules block, the threshold, the below-threshold count and the
    coverage counts are on the document's annotation; the weakness records
    carry no copy of them, only the digest and slice that name the entry."""
    records = _blint(
        os.path.join(_BLINT_V7, "libbad-low.dylib-memory-safety.json"), "libbad.dylib", LIBBAD
    )
    annotation = [r for r in records if r.kind == "annotation"]
    weakness = [r for r in records if r.kind == "weakness"]
    assert len(annotation) == 1 and len(weakness) == 3
    facts = {"documentRules", "minConfidence", "findingsBelowMinConfidence", "coverage"}
    assert facts <= set(annotation[0].attributes)
    for record in weakness:
        assert not facts & set(record.attributes)
        assert record.attributes["sha256"]
    entry = annotation[0].attributes["coverage"][0]
    assert (entry["sha256"], entry["slice"]) == (
        weakness[0].attributes["sha256"],
        weakness[0].attributes["slice"],
    )
    # A weakness record is a small fraction of what it was: the facts were
    # most of its size.
    assert len(json.dumps(weakness[0].to_dict())) < len(json.dumps(annotation[0].to_dict()))


# ---------------------------------------------------------------------------
# The whole join, through the matching stage
# ---------------------------------------------------------------------------


def _matched(tmp_path, monkeypatch, hits, records):
    """Run the matching stage over one component with ``hits`` standing in
    for the vulnerability database's answer and ``records`` as the scan's
    memory-safety evidence. Only the database search is replaced; the
    analysis of each hit, the grading and the findings are the stage's."""
    import analysis_lib.vdr as vdr_module
    from analysis_lib.evidence.adapters import AdapterResult
    from depscan.cli_options import build_parser
    from depscan.lib import pipeline

    searched = []

    def find_vulns(*args, **kwargs):
        searched.append(args)
        return list(hits), {}, {}

    monkeypatch.setattr(vdr_module, "find_vulns", find_vulns)
    reports = tmp_path / "reports"
    reports.mkdir()
    bom = tmp_path / "sbom.cdx.json"
    bom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {"component": {"name": "app", "type": "application"}},
                "components": [
                    {
                        "type": "library",
                        "name": "libbad.dylib",
                        "version": "1",
                        "purl": LIBBAD,
                        "bom-ref": LIBBAD,
                    }
                ],
            }
        )
    )
    args = build_parser().parse_args(
        ["--reports-dir", str(reports), "--no-banner", "--bom", str(bom)]
    )
    ctx = pipeline.build_context(args)
    pipeline.stage_setup(ctx)
    scan = pipeline.TypeScan(project_type="bom")
    scan.bom_file = str(bom)
    scan.pkg_list = [{"purl": LIBBAD, "name": "libbad.dylib", "version": "1"}]
    scan.scoped_pkgs = {"required": [LIBBAD]}
    scan.adapter_results["memory-safety"] = AdapterResult(status="completed", records=records)
    pipeline.stage_matching(ctx, scan)
    assert searched, "the database search stub was never called"
    vdr = scan.vdr_result
    assert vdr is not None and getattr(vdr, "success", False)
    return {f["cwes"][0] if f.get("cwes") else None: f for f in getattr(vdr, "findings")}, scan


def test_the_matching_stage_corroborates_the_advisory_the_findings_function_names(
    tmp_path, monkeypatch
):
    """A vdb-shaped hit with ``affected_symbols`` goes through the stage:
    the entry carries the symbols, the finding in ``_bad_overflow``
    corroborates the CWE-787 advisory (Presence proven, the blint record
    cited, blint named as a source), an unrelated CWE-79 advisory on the
    same component is neither raised nor cites the record, and an advisory
    naming another function is not corroborated."""
    records = _blint(
        os.path.join(_BLINT_V7, "libbad-copy001.dylib-memory-safety.json"), "libbad.dylib", LIBBAD
    )
    weakness = next(r for r in records if r.kind == "weakness")
    xss = _hit(cve_id="CVE-2026-0200")
    xss["source_data"] = json.loads(json.dumps(xss["source_data"]).replace("CWE-787", "CWE-79"))
    hits = [xss, _hit(affected_symbols=["bad_overflow", "print-radius"])]
    findings, scan = _matched(tmp_path, monkeypatch, hits, records)
    overflow = findings[787]
    assert overflow["exploitability"]["axes"]["presence"] == "proven"
    assert "blint" in overflow["exploitability"]["sources"]["presence"]
    assert weakness.id in overflow["evidence"]
    other = findings[79]
    assert other["exploitability"]["axes"]["presence"] != "proven"
    assert weakness.id not in (other.get("evidence") or [])

    narrower = _hit(affected_symbols=["inflate", "print-radius"])
    (tmp_path / "second").mkdir()
    findings, _scan = _matched(tmp_path / "second", monkeypatch, [narrower], records)
    assert findings[787]["exploitability"]["axes"]["presence"] != "proven"
    assert weakness.id not in (findings[787].get("evidence") or [])
