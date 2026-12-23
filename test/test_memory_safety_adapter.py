"""The atom memory-safety adapter, against atom's own published schema and
its current release output.

The recorded findings file is what atom 4.0.7 wrote for
``contrib/corpus/fixtures/ms-c-fixture`` at the default confidence, cut to
what the tests read: the per-finding ``atom`` path (an absolute path of the
recording run) was replaced with ``app.atom``, and the parse report's
``units`` section (this machine's include directories) was dropped. Every
other value is the run's own.
"""

import json
import os

import pytest

from analysis_lib.evidence.adapters import memory_safety as memory_safety_adapter

_HERE = os.path.dirname(os.path.abspath(__file__))
_C_FINDINGS = os.path.join(_HERE, "data", "memory-safety", "ms-c-findings.json")
_C_PARSE_REPORT = os.path.join(_HERE, "data", "memory-safety", "ms-c-parse-report.json")


@pytest.fixture
def real_findings():
    with open(_C_FINDINGS, encoding="utf-8") as fp:
        return json.load(fp)


@pytest.fixture
def real_parse_report():
    with open(_C_PARSE_REPORT, encoding="utf-8") as fp:
        return json.load(fp)


def _extract(real_findings, **kwargs):
    kwargs.setdefault("source", "analysis/memory-safety/c-root-memory-safety.json")
    kwargs.setdefault("producer_version", "4.0.7")
    kwargs.setdefault("source_root", "/checkout/ms-c-fixture")
    return memory_safety_adapter.extract(real_findings, **kwargs)


def test_the_recorded_release_output_validates_and_becomes_records(real_findings):
    result = _extract(real_findings)
    assert result.status == "completed"
    assert len(result.records) == 4
    rules = sorted(record.attributes["rule"] for record in result.records)
    assert rules == ["MS-ALLOC-001", "MS-ALLOC-001", "MS-ALLOC-002", "MS-BOUND-002"]


def test_records_carry_atom_s_own_values(real_findings):
    result = _extract(real_findings)
    record = next(r for r in result.records if r.attributes["rule"] == "MS-BOUND-002")
    assert record.producer.name == "atom"
    assert record.producer.version == "4.0.7"
    assert record.kind == "weakness"
    assert record.attributes["cwe"] == "CWE-787"
    assert record.attributes["severity"] == "high"
    assert record.confidence == "medium"
    assert record.attributes["function"] == "copy_request"
    assert record.subject.purls == []
    # The finding's file carries the analysed input's name in front; the
    # record keeps the path below the analysed directory.
    assert record.locations[0].file == "src/oob_write.c"
    assert record.locations[0].line == 12


def test_the_flow_is_the_record_path_in_atom_s_order(real_findings):
    result = _extract(real_findings)
    record = next(r for r in result.records if r.attributes["rule"] == "MS-ALLOC-002")
    codes = [node.symbol for node in record.path or []]
    assert codes[0] == "buf"
    assert "buf[0]" in codes
    assert codes[-1] == "int size"
    # The memory-operation step of this finding is the read itself, so the
    # api name is the rendered operation; a call's name would be its name.
    assert record.attributes["apiNames"] == ["buf[0]"]


def test_the_record_id_survives_a_moved_root(real_findings):
    first = _extract(real_findings, source_root="/checkout/ms-c-fixture")
    second = _extract(real_findings, source_root="/moved/elsewhere/ms-c-fixture")
    assert [r.id for r in first.records] == [r.id for r in second.records]


def test_atom_s_purl_is_kept_when_the_producer_named_one(real_findings):
    findings = [dict(real_findings[0], purl="pkg:generic/example/tinylib@1.0.0")]
    result = _extract(findings)
    assert result.records[0].subject.purls == ["pkg:generic/example/tinylib@1.0.0"]


def test_the_vendored_path_attributes_when_atom_named_none(real_findings):
    components = [
        {
            "purl": "pkg:generic/vendored@1.0",
            "properties": [{"name": "cdx:vendored:path", "value": "src"}],
        }
    ]
    result = _extract(real_findings, bom_components=components)
    # Every finding of this fixture sits under src, the directory the BOM
    # names as the vendored component's path.
    assert {tuple(r.subject.purls) for r in result.records} == {
        ("pkg:generic/vendored@1.0",),
    }


def test_a_per_package_run_attributes_the_caller_s_purl(real_findings):
    result = _extract(real_findings, attribution_purl="pkg:pypi/nativepkg@0.1")
    assert {tuple(r.subject.purls) for r in result.records} == {("pkg:pypi/nativepkg@0.1",)}


def test_a_document_whose_every_finding_is_unreadable_is_not_assessed(real_findings):
    broken = [dict(real_findings[0], fingerprint="not-hex")]
    result = _extract(broken)
    assert result.status == "not-assessed"
    assert "none of the 1 finding(s) could be read" in result.reason
    assert "fingerprint" in result.reason
    assert result.records == []


def test_one_bad_finding_is_dropped_and_counted_and_the_rest_are_kept(real_findings):
    findings = json.loads(json.dumps(real_findings))
    del findings[1]["line"]
    findings.append("not an object")
    result = _extract(findings)
    assert result.status == "completed"
    assert len(result.records) == len(real_findings) - 1
    skipped = [c for c in result.caveats if c.kind == "record-skipped"]
    assert len(skipped) == 1
    assert f"2 of {len(findings)}" in skipped[0].detail
    assert "finding 1" in skipped[0].detail


def test_unknown_properties_are_ignored(real_findings):
    """A newer atom that adds a field is read like the one that did not:
    the published schema's additionalProperties is no version gate."""
    findings = json.loads(json.dumps(real_findings))
    for finding in findings:
        finding["reachability"] = {"entry": "main"}
        finding["flow"][0]["newStepField"] = 1
    result = _extract(findings)
    assert result.status == "completed"
    assert len(result.records) == len(real_findings)
    assert not [c for c in result.caveats if c.kind == "record-skipped"]


def test_optional_properties_may_be_absent(real_findings):
    finding = {key: real_findings[0][key] for key in memory_safety_adapter.CORE_PROPERTIES}
    result = _extract([finding])
    assert result.status == "completed"
    assert result.records[0].attributes["rule"] == real_findings[0]["rule"]


def test_an_empty_document_is_a_complete_clean_run():
    result = memory_safety_adapter.extract([], source="x.json", producer_version="4.0.7")
    assert result.status == "completed"
    assert result.records == []
    assert not [c for c in result.caveats if c.kind == "coverage-gap"]


def test_a_document_of_the_wrong_kind_is_not_assessed():
    result = memory_safety_adapter.extract(
        {"findings": []}, source="x.json", producer_version="4.0.7"
    )
    assert result.status == "not-assessed"
    assert "JSON array" in result.reason


def test_wrong_types_nested_in_one_finding_are_named(real_findings):
    broken = json.loads(json.dumps(real_findings[:1]))
    broken[0]["flow"] = "not-a-list"
    result = _extract(broken)
    assert result.status == "not-assessed"
    assert "flow" in result.reason


def test_the_parse_report_units_are_kept_without_machine_paths():
    report = {
        "total": 0,
        "records": [],
        "units": {
            "total": 2,
            "counts": {"byFrontend": {"c": 2}},
            "records": [
                {
                    "frontend": "c",
                    "file": "src/a.c",
                    "language": "c",
                    "standard": "",
                    "macroSource": "host",
                    "macroFingerprint": "aed864279473b67e339735a5358db2ed",
                    "includeDirectories": ["/checkout/x", "/usr/include"],
                    "forcedIncludes": [],
                    "ownedHeaders": ["src/a.h"],
                },
                {"frontend": "c", "file": "/usr/include/stdio.h"},
            ],
        },
    }
    units = memory_safety_adapter.parse_units(report)
    assert units is not None
    assert units["total"] == 2
    assert units["omitted"] == 1
    assert units["records"] == [
        {
            "frontend": "c",
            "file": "src/a.c",
            "language": "c",
            "macroSource": "host",
            "macroFingerprint": "aed864279473b67e339735a5358db2ed",
            "includeDirectoryCount": 2,
            "forcedIncludeCount": 0,
            "ownedHeaderCount": 1,
        }
    ]
    assert "/checkout" not in json.dumps(units)
    assert memory_safety_adapter.parse_units({"total": 0, "records": []}) is None


def test_the_parse_report_files_become_coverage_caveats(real_findings, real_parse_report):
    result = _extract(real_findings, parse_report=real_parse_report)
    gap = next(c for c in result.records[0].caveats if c.kind == "coverage-gap")
    assert "4 file(s)" in gap.detail
    gaps = memory_safety_adapter.parse_gaps(real_parse_report)
    assert len(gaps) == 4
    assert all(outcome in ("unparsed", "dropped", "partial") for _f, outcome, _m in gaps)


def test_a_parse_report_of_the_wrong_shape_yields_no_gaps():
    assert memory_safety_adapter.parse_gaps({"nope": True}) == ()
    assert memory_safety_adapter.parse_gaps(None) == ()
    assert memory_safety_adapter.parse_gaps("text") == ()


def test_an_absolute_file_outside_the_root_stays_absolute_with_a_caveat(real_findings):
    outside = [dict(real_findings[0], file="/usr/include/stdio.h")]
    result = _extract(outside)
    record = result.records[0]
    assert record.locations[0].file == "/usr/include/stdio.h"
    assert any(c.kind == "location-outside-root" for c in record.caveats)


def test_windows_style_input_names_are_stripped_like_posix_ones(real_findings):
    findings = [dict(real_findings[0], file="ms-c-fixture\\src\\oob_write.c")]
    result = _extract(findings, source_root="C:/checkout/ms-c-fixture")
    assert result.records[0].locations[0].file == "src/oob_write.c"


def test_the_vendored_index_reads_both_property_names():
    index = memory_safety_adapter.build_vendored_index(
        [
            {
                "purl": "pkg:generic/a@1",
                "properties": [{"name": "cdx:vendored:path", "value": "vendor/a"}],
            },
            {
                "purl": "pkg:generic/b@1",
                "properties": [{"name": "cdx:cmake:sourceDir", "value": "cmake/b"}],
            },
        ],
        extra_components=[{"purl": "pkg:generic/root@1"}],
    )
    assert index == {"vendor/a": "pkg:generic/a@1", "cmake/b": "pkg:generic/b@1"}


def test_the_longest_vendored_directory_wins():
    index = memory_safety_adapter.build_vendored_index(
        [
            {
                "purl": "pkg:generic/a@1",
                "properties": [{"name": "cdx:vendored:path", "value": "vendor"}],
            },
            {
                "purl": "pkg:generic/a-sub@1",
                "properties": [{"name": "cdx:vendored:path", "value": "vendor/a"}],
            },
        ]
    )
    assert memory_safety_adapter.vendored_purl("vendor/a/x.c", index) == "pkg:generic/a-sub@1"
    assert memory_safety_adapter.vendored_purl("vendor/b/x.c", index) == "pkg:generic/a@1"


def test_a_path_is_relative_only_when_it_is_inside_the_tree(tmp_path):
    tree = tmp_path / "tree"
    (tree / "src").mkdir(parents=True)
    (tmp_path / "other").mkdir()
    try:
        os.symlink(tmp_path / "other", tree / "away", target_is_directory=True)
    except OSError:
        pytest.skip("symbolic links are not available here")
    root = str(tree)
    resolved = os.path.realpath(root)
    relative = memory_safety_adapter.relative_to_tree
    assert relative(os.path.join(resolved, "src", "a.c"), root) == "src/a.c"
    for outside in (
        os.path.join(resolved + "-old", "a.c"),
        os.path.join(resolved, "..", "other", "a.c"),
    ):
        assert relative(outside, root) == outside
    # Lexically this is <tree>/secret.h; through the link it is not. Windows
    # takes ".." off before it follows a link, so there it is that file.
    through_link = os.path.join(resolved, "away", "..", "secret.h")
    expected = "secret.h" if os.name == "nt" else through_link
    assert relative(through_link, root) == expected
    text = f"in `{resolved}`, {resolved}/src/a.h and /backup{resolved}/src/a.h"
    assert memory_safety_adapter.relative_in_text(text, root) == (
        f"in `.`, src/a.h and /backup{resolved}/src/a.h"
    )


@pytest.mark.parametrize(
    ("prefix", "text", "expected"),
    [
        ("C:/w/tree", r"at `C:\w\tree/Cargo.toml`", "at `Cargo.toml`"),
        ("C:/w/tree", r"at C:\w\tree\src\a.h", r"at src\a.h"),
        ("C:/w/tree", "at C:/w/tree/src/a.h", "at src/a.h"),
        ("C:/w/tree", r"in `C:\w\tree`", "in `.`"),
        ("//host/share/tree", r"at \\host\share\tree\a.h", "at a.h"),
        ("C:/w/tree", r"at C:\w\tree-old\a.h", r"at C:\w\tree-old\a.h"),
        ("C:/w/tree", r"at C:\w\tree\..\a.h", r"at C:\w\tree\..\a.h"),
        # Elsewhere a backslash is part of a file name.
        ("/w/tree", r"at /w\tree/a.h", r"at /w\tree/a.h"),
    ],
)
def test_a_windows_tree_is_found_with_either_separator(monkeypatch, prefix, text, expected):
    monkeypatch.setattr(memory_safety_adapter, "tree_prefixes", lambda root: (prefix,))
    assert memory_safety_adapter.relative_in_text(text, prefix) == expected


def test_parse_statements_count_each_file_once():
    gaps = (
        ("a.cpp", "partial", "31 problem nodes: Syntax error (line 298)"),
        ("a.cpp", "partial", "the c frontend read it instead"),
        ("b.cpp", "unparsed", "crashed"),
        ("b.cpp", "partial", ""),
        ("c.cpp", "dropped", ""),
        ("d.cpp", "unparsed", "crashed"),
    )
    statements = memory_safety_adapter.parse_gap_statements(gaps, 200, "pkg:npm/x@1 ")
    assert len(statements) == len(gaps)
    summary, positions = memory_safety_adapter.summarize_parse_statements(
        ["rusi did not run", *statements]
    )
    assert positions == [1, 2, 3, 4, 5, 6]
    assert summary and summary.startswith(
        "4 source files were not fully read (2 read in part, 1 left out, 1 not parsed)"
    )


def test_parse_statements_over_the_cap_keep_the_file_counts():
    gaps = tuple((f"{n}.c", "partial", "") for n in range(5)) + (("0.c", "partial", "again"),)
    statements = memory_safety_adapter.parse_gap_statements(gaps, 3)
    assert statements[-1] == (
        "and 2 more file(s) the parse report lists as not fully read: 2 read in part"
    )
    summary, positions = memory_safety_adapter.summarize_parse_statements(statements)
    assert positions == [0, 1, 2, 3]
    assert summary and summary.startswith("5 source files were not fully read (5 read in part)")
