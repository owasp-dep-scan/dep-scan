"""A defect in a library's source linked to the library shipped as a binary.

The atom findings are what atom 4.0.7 wrote for the C source the recorded
binary was built from (blint's own ``bin01_libc_call_sizes.c``, spelled
under the vendored path the test's BOM names, with the recording run's
atom path replaced by ``app.atom``); the memory-safety run found two
defects in functions the binary's symbol table carries. The facts records
are what the review runner wrote for the binary itself and for its
stripped build (the same source compiled without the symbol table): both
runs read the whole dynamic table, and the stripped one says so. The
truncated record is the second entry of the ``binary-facts.json`` the
hardening tests use, the run's own record that its name list is not
the whole table.

The zlib pair is a real library: the vulnerable commit of CVE-2022-37434
from the blint memory-safety corpus, compiled into an unstripped shared
library and a stripped executable. The atom finding (MS-ALLOC-009 on
``zcalloc``, at low confidence; the source yields nothing at the stage's
default medium) and the review's facts are the recorded runs' own values;
the cuts are the tree name taken out of the file spellings, the run's atom
path replaced by ``app.atom``, the facts document kept to the two binaries
the join reads (the unstripped executable and the dSYM companions left
out), the symbol names that are absolute object-file paths dropped, and
the binaries' paths spelled under the fixture's source root. The library's
symbols carry the Mach-O spelling of every C name, which is why the join
must read the leading underscore.
"""

import json
import os

import pytest

from analysis_lib.evidence.adapters import blint as blint_adapter
from analysis_lib.evidence.adapters import memory_safety as atom_adapter
from analysis_lib.findings.exploitability import assess_finding_axes, load_rules
from analysis_lib.findings.memory_safety_convert import findings_from_memory_safety_records

_HERE = os.path.dirname(os.path.abspath(__file__))
_DATA = os.path.join(_HERE, "data", "blint-memsafe")
_MSDATA = os.path.join(_HERE, "data", "memsafe-contract")

PURL = "pkg:generic/libsizes@1.2"
BINARY = "lib/libsizes.so"
FUNCTION = "bad_memcpy_large_const"
OTHER_FUNCTION = "bad_memcpy_small_const"
DIGEST = "55262403db380010a1577c3c25a6ebd28602f27953540a5cb7e27c0569ceda0f"
STRIPPED_DIGEST = "c0fc6a4db66633c80bf530a1987a8b404452563915094a49914cea14e1126069"

#: The zlib pair: a real library (the vulnerable commit of CVE-2022-37434
#: from the blint memory-safety corpus), its atom finding and the review of
#: the tree it ships in. atom reports the finding at low confidence only;
#: at the stage's default medium the source yields nothing.
ZLIB_PURL = "pkg:generic/zlib@1.2.12"
ZLIB_FUNCTION = "zcalloc"
ZLIB_BINARY = "lib/libz.so"
ZLIB_APP = "app/zinflate"
ZLIB_DIGEST = "fc4158d35903e0d52aa1941d1c32a8bf2d6abd845edbe19160124b2a1d440ba2"


def _load(name):
    with open(os.path.join(_DATA, name), encoding="utf-8") as fp:
        return json.load(fp)


def _msload(name):
    with open(os.path.join(_MSDATA, name), encoding="utf-8") as fp:
        return json.load(fp)


def _truncated_facts(**kwargs):
    """The hardening facts fixture's second entry, the run's own record
    that its name list is cut short."""
    result = blint_adapter.extract(
        None,
        source="analysis/blint/binary/root/binary-facts.json",
        facts_document=_msload("binary-facts.json"),
        facts_source="analysis/blint/binary/root/binary-facts.json",
        source_root="/scan/root",
        **kwargs,
    )
    assert result.status == "completed"
    records = [record for record in result.records if record.attributes.get("hardening")]
    return [record for record in records if record.attributes["symbols"]["complete"] is False]


@pytest.fixture
def atom_records():
    result = atom_adapter.extract(
        _load("libsizes-atom-findings.json"),
        source="analysis/atom/findings.json",
        producer_version="4.0.7",
        bom_components=[
            {
                "type": "library",
                "name": "libsizes",
                "purl": PURL,
                "properties": [{"name": "cdx:vendored:path", "value": "vendor/libsizes"}],
            }
        ],
    )
    assert result.status == "completed"
    return result.records


def _facts(name, source_root="/scan/root", **kwargs):
    result = blint_adapter.extract(
        None,
        source="analysis/blint/binary/root/binary-facts.json",
        facts_document=_load(name),
        facts_source="analysis/blint/binary/root/binary-facts.json",
        source_root=source_root,
        **kwargs,
    )
    assert result.status == "completed"
    return [record for record in result.records if record.attributes.get("hardening")]


@pytest.fixture
def zlib_atom_records():
    result = atom_adapter.extract(
        _load("zlib-atom-findings.json"),
        source="analysis/atom/findings.json",
        producer_version="4.0.7",
        bom_components=[
            {
                "type": "library",
                "name": "zlib",
                "purl": ZLIB_PURL,
                "properties": [{"name": "cdx:vendored:path", "value": "vendor/zlib"}],
            }
        ],
    )
    assert result.status == "completed"
    return result.records


def _zlib_facts(install_index):
    """The review's facts for the zlib tree, with the install index naming
    which of its directories the package installed (``lib`` the built
    library, ``app`` the stripped executable)."""
    facts = blint_adapter.extract(
        None,
        source="analysis/blint/binary/root/binary-facts.json",
        facts_document=_load("zlib-binary-facts.json"),
        facts_source="analysis/blint/binary/root/binary-facts.json",
        source_root="/scan/root",
        install_index=install_index,
    )
    assert facts.status == "completed"
    records = [record for record in facts.records if record.attributes.get("hardening")]

    def at(binary):
        return next(r for r in records if r.locations and r.locations[0].file == binary)

    return records, at


def _zlib_finding(atom_records, facts_records):
    findings = findings_from_memory_safety_records([*atom_records, *facts_records])
    assert len(findings) == 1
    return findings[0]


def _linked_finding(atom_records, facts_records, function=FUNCTION):
    findings = findings_from_memory_safety_records([*atom_records, *facts_records])
    assert len(findings) == 2
    return next(f for f in findings if (f.locations and f.locations[0].function == function))


def _has_binary_evidence(finding) -> bool:
    return any(
        str(evidence).startswith("blint/binarySymbols/v1=")
        for evidence in finding.evidence or []
    )


def _spec():
    from analysis_lib.analyzers import default as default_registry

    spec = default_registry().by_name("memory-safety")
    assert spec is not None
    return spec


def test_the_function_in_the_shipped_binary_is_the_finding_s_evidence(atom_records):
    facts = _facts("libsizes-binary-facts.json", install_index={"lib": PURL})
    assert facts[0].subject.purls == [PURL]
    finding = _linked_finding(atom_records, facts)
    assert f"blint/binarySymbols/v1={DIGEST}" in (finding.evidence or [])
    assert any(
        prop.name == "blint:binary" and prop.value == BINARY
        for prop in finding.properties or []
    )
    assert finding.coverage.state == "assessed"
    assert finding.coverage.reasons is None


def test_a_function_the_dynamic_table_still_names_links_the_stripped_build(atom_records):
    """Stripping keeps the exported names, and a function among them is
    still a link: the evidence cites the stripped build's own digest."""
    facts = _facts("libsizes-stripped-binary-facts.json", install_index={"lib": PURL})
    finding = _linked_finding(atom_records, facts)
    assert f"blint/binarySymbols/v1={STRIPPED_DIGEST}" in (finding.evidence or [])
    assert finding.coverage.reasons is None


def test_a_truncated_symbol_list_cannot_tell_and_states_so(atom_records):
    """A name list that is not the whole table cannot answer for a
    function it does not carry: the finding states that as a coverage
    reason and its evidence cites no binary."""
    truncated = _truncated_facts(
        bom_components=[{"type": "library", "name": "ls", "purl": PURL}]
    )
    assert truncated
    finding = _linked_finding(atom_records, truncated)
    assert not _has_binary_evidence(finding)
    reasons = finding.coverage.reasons or []
    details = [reason.detail or "" for reason in reasons if reason.reason == "coverage-gap"]
    assert any(
        "is stripped and its symbol list is not the whole table" in detail
        and FUNCTION in detail
        for detail in details
    )


def test_the_shipped_binary_raises_presence_beside_atom(atom_records):
    """The memory-safety spec reads presence from the weakness record and
    from the binary facts record: the linked binary raises the axis to
    what the binary's readable symbol table proves, with blint beside
    atom in the sources."""
    facts = _facts("libsizes-binary-facts.json", install_index={"lib": PURL})
    finding = _linked_finding(atom_records, facts)
    spec = _spec()
    assert spec.axes.get("presence") == ("weakness", "presence")
    assessment = assess_finding_axes(
        finding.to_dict(), spec, load_rules(), records=[*atom_records, *facts]
    )
    assert assessment is not None
    assert assessment.axes.presence == "likely"
    assert (assessment.sources or {}).get("presence") == ["atom", "blint"]


def test_a_truncated_binary_leaves_presence_with_atom(atom_records):
    truncated = _truncated_facts(
        bom_components=[{"type": "library", "name": "ls", "purl": PURL}]
    )
    finding = _linked_finding(atom_records, truncated)
    assessment = assess_finding_axes(
        finding.to_dict(), _spec(), load_rules(), records=[*atom_records, *truncated]
    )
    assert assessment is not None
    assert assessment.axes.presence == "unknown"
    assert (assessment.sources or {}).get("presence") == ["atom"]


def test_a_stripped_build_leaves_presence_with_atom(atom_records):
    """A stripped binary's record fills no presence axis, whoever else it
    links: whether the defect ships is then what atom's record says."""
    facts = _facts("libsizes-stripped-binary-facts.json", install_index={"lib": PURL})
    finding = _linked_finding(atom_records, facts)
    assert _has_binary_evidence(finding)
    assessment = assess_finding_axes(
        finding.to_dict(), _spec(), load_rules(), records=[*atom_records, *facts]
    )
    assert assessment is not None
    assert assessment.axes.presence == "unknown"
    assert (assessment.sources or {}).get("presence") == ["atom"]


def test_both_defects_link_the_binary(atom_records):
    """Every finding whose function the binary's symbol names carry links
    it; the second defect is its own finding with its own citation."""
    facts = _facts("libsizes-binary-facts.json", install_index={"lib": PURL})
    other = _linked_finding(atom_records, facts, function=OTHER_FUNCTION)
    assert _has_binary_evidence(other)
    assert other.id != _linked_finding(atom_records, facts).id


def test_a_function_the_binary_does_not_carry_raises_nothing():
    """A complete, unstripped symbol table that does not carry the finding's
    function links nothing: the finding cites no binary, states no caveat
    (the table could not tell is not what happened), and its presence is
    what atom's record gave, with atom alone in the sources. The binary
    does not raise a finding it does not ship."""
    findings = _load("libsizes-atom-findings.json")
    for finding in findings:
        finding["function"] = "a_function_the_binary_does_not_carry"
    result = atom_adapter.extract(
        findings,
        source="analysis/atom/findings.json",
        producer_version="4.0.7",
        bom_components=[
            {
                "type": "library",
                "name": "libsizes",
                "purl": PURL,
                "properties": [{"name": "cdx:vendored:path", "value": "vendor/libsizes"}],
            }
        ],
    )
    assert result.status == "completed"
    records = result.records
    facts = _facts("libsizes-binary-facts.json", install_index={"lib": PURL})
    assert facts[0].attributes["symbols"]["complete"] is True
    converted = findings_from_memory_safety_records([*records, *facts])
    assert len(converted) == 2
    for finding in converted:
        assert not _has_binary_evidence(finding)
        assert finding.coverage.reasons is None
        assert not any(prop.name == "blint:binary" for prop in finding.properties or [])
        assessment = assess_finding_axes(
            finding.to_dict(), _spec(), load_rules(), records=[*records, *facts]
        )
        assert assessment is not None
        assert assessment.axes.presence == "unknown"
        assert (assessment.sources or {}).get("presence") == ["atom"]


def test_a_finding_of_another_component_is_not_linked(atom_records):
    """The join speaks for the component the binary belongs to: a facts
    record of another component answers nothing."""
    facts = _facts("libsizes-binary-facts.json", install_index={"lib": "pkg:generic/other@1"})
    finding = _linked_finding(atom_records, facts)
    assert not _has_binary_evidence(finding)
    assert finding.coverage.reasons is None


# --- the zlib pair: a real library, source and binaries -----------------------


def test_the_zlib_library_links_through_the_mach_o_spelling(zlib_atom_records):
    """The function symbol the Mach-O format records carries a leading
    underscore (``_zcalloc`` for the function ``zcalloc`` atom names), so a
    real library built on a Mac links only when the join reads that
    spelling; the evidence cites the library blint actually read."""
    records, at = _zlib_facts({"lib": ZLIB_PURL})
    library = at(ZLIB_BINARY)
    assert library.subject.purls == [ZLIB_PURL]
    names = library.attributes["symbols"]["names"]
    assert ZLIB_FUNCTION not in names and f"_{ZLIB_FUNCTION}" in names
    finding = _zlib_finding(zlib_atom_records, records)
    assert f"blint/binarySymbols/v1={ZLIB_DIGEST}" in (finding.evidence or [])
    assert any(
        prop.name == "blint:binary" and prop.value == ZLIB_BINARY
        for prop in finding.properties or []
    )
    assert finding.coverage.reasons is None
    assessment = assess_finding_axes(
        finding.to_dict(), _spec(), load_rules(), records=[*zlib_atom_records, *records]
    )
    assert assessment is not None
    assert assessment.axes.presence == "likely"
    assert (assessment.sources or {}).get("presence") == ["atom", "blint"]


def test_the_stripped_executable_of_the_same_source_states_the_caveat(zlib_atom_records):
    """The same zlib compiled into an executable and stripped: the symbol
    is gone from what the binary still carries, so the finding states the
    binary as not assessed and its presence stays what atom's record gave."""
    records, at = _zlib_facts({"app": ZLIB_PURL})
    app = at(ZLIB_APP)
    assert app.subject.purls == [ZLIB_PURL]
    assert app.attributes["symbols"]["stripped"] is True
    names = app.attributes["symbols"]["names"]
    assert ZLIB_FUNCTION not in names and f"_{ZLIB_FUNCTION}" not in names
    finding = _zlib_finding(zlib_atom_records, records)
    assert not _has_binary_evidence(finding)
    details = [
        reason.detail or ""
        for reason in finding.coverage.reasons or []
        if reason.reason == "coverage-gap"
    ]
    assert any(
        f"the binary {ZLIB_APP} is stripped; whether the function {ZLIB_FUNCTION} "
        "is in it is not assessed" in detail
        for detail in details
    )
    assessment = assess_finding_axes(
        finding.to_dict(), _spec(), load_rules(), records=[*zlib_atom_records, *records]
    )
    assert assessment is not None
    assert assessment.axes.presence == "unknown"
    assert (assessment.sources or {}).get("presence") == ["atom"]


def test_a_component_that_ships_both_links_and_states_the_stripped_one(
    zlib_atom_records,
):
    """One component, two binaries: the unstripped library links the
    finding to the shipped code and the stripped executable beside it says
    it cannot tell, on the same finding."""
    records, at = _zlib_facts({"lib": ZLIB_PURL, "app": ZLIB_PURL})
    assert at(ZLIB_BINARY).subject.purls == [ZLIB_PURL]
    assert at(ZLIB_APP).subject.purls == [ZLIB_PURL]
    finding = _zlib_finding(zlib_atom_records, records)
    assert f"blint/binarySymbols/v1={ZLIB_DIGEST}" in (finding.evidence or [])
    assert any(
        prop.name == "blint:binary" and prop.value == ZLIB_BINARY
        for prop in finding.properties or []
    )
    details = [
        reason.detail or ""
        for reason in finding.coverage.reasons or []
        if reason.reason == "coverage-gap"
    ]
    assert any(ZLIB_APP in detail and "is stripped" in detail for detail in details)


def test_the_mach_o_underscore_is_added_never_taken_off():
    """``_zcalloc`` is the Mach-O spelling of ``zcalloc``, and ``__helper``
    that of ``_helper``. A function whose own name starts with an underscore
    is not the symbol without it: ``helper`` is another function."""
    from analysis_lib.findings.memory_safety_convert import _symbol_hit

    assert _symbol_hit(["_zcalloc"], "zcalloc")
    assert _symbol_hit(["zcalloc"], "zcalloc")
    assert _symbol_hit(["__helper"], "_helper")
    assert _symbol_hit(["_helper"], "_helper")
    assert not _symbol_hit(["helper"], "_helper")
    assert not _symbol_hit(["_helper"], "helper_two")
    assert not _symbol_hit([], "zcalloc")
