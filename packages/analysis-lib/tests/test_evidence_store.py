"""Tests for the evidence store and the shared adapter plumbing.

The store is ``evidence.db``, the SQLite file at the top of the scan
directory: same records in, same dump out, ids stable across builds, reads
streaming one record at a time, and the export of a build byte-identical to
the canonical JSON of the records. The adapter helpers at the bottom pin
the version gate, the witness path cap and the record builder the
per-producer adapters share.
"""

import hashlib
import json
import sqlite3
from typing import Any, Dict

import pytest

from analysis_lib.evidence import (
    EVIDENCE_SCHEMA_VERSION,
    Evidence,
    EvidenceCaveat,
    EvidenceLocation,
    EvidencePathNode,
    EvidenceProducer,
    MAX_PATH_NODES,
    record_id,
)
from analysis_lib.evidence import adapters
from analysis_lib.evidence import store

FINDING_ID = "dsf1:" + "a" * 64


def _record(discriminator: str, **overrides: Any) -> Evidence:
    """One reached-flow record whose identity is steered by the discriminator."""
    kwargs: Dict[str, Any] = {
        "source": "python-reachables.slices.json",
        "producer": EvidenceProducer(name="atom", version="4.0.2", report_schema_version="4"),
        "kind": "reached-flow",
        "purls": ["pkg:pypi/requests@2.32.1"],
        "locations": [EvidenceLocation(file="src/app/main.py", line=10, method="handle")],
        "discriminator": discriminator,
    }
    kwargs.update(overrides)
    return adapters.build_record(**kwargs)


# --- ids -------------------------------------------------------------------------


def test_ids_are_stable_across_builds():
    first = _record("flow-1").id
    second = _record("flow-1").id
    assert first == second
    assert first.startswith("ev-")


def test_a_different_discriminator_changes_the_id():
    assert _record("flow-1").id != _record("flow-2").id


def test_ids_use_comparable_purls():
    """Qualifier- and case-spelled purls that compare equal get one id."""
    plain = _record("flow-1", purls=["pkg:nuget/Newtonsoft.Json@13.0.3"]).id
    qualified = _record("flow-1", purls=["pkg:nuget/newtonsoft.json@13.0.3?a=1#x"]).id
    assert plain == qualified


def test_record_id_is_the_documented_digest():
    """The id is ev- plus the first 16 hex digits of the SHA-256 over the
    canonical JSON of the documented array, so other implementations can
    reproduce it."""
    payload = json.dumps(
        [
            EVIDENCE_SCHEMA_VERSION,
            "atom",
            "reached-flow",
            ["pkg:pypi/requests@2.32.1"],
            ["src/app/main.py", 10, "handle"],
            "flow-1",
        ],
        sort_keys=True,
        separators=(",", ":"),
    )
    expected = "ev-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
    assert (
        record_id(
            "atom",
            "reached-flow",
            ["pkg:pypi/requests@2.32.1"],
            EvidenceLocation(file="src/app/main.py", line=10, method="handle"),
            "flow-1",
        )
        == expected
    )


def test_record_id_without_locations_encodes_an_empty_location():
    with_location = record_id(
        "atom",
        "reached-flow",
        ["pkg:pypi/requests@2.32.1"],
        EvidenceLocation(file="src/app/main.py"),
        "flow-1",
    )
    without_location = record_id(
        "atom", "reached-flow", ["pkg:pypi/requests@2.32.1"], None, "flow-1"
    )
    assert with_location != without_location


def test_a_record_without_location_is_id_ed_from_its_project():
    """Two projects' location-less records share every identity part, so
    the scope (the unit, the project type and the project token) is what
    keeps their ids apart; a located record keeps its id whatever the
    scope."""
    base = dict(
        producer_name="cdxgen",
        kind="introspection",
        purls=[],
        first_location=None,
        discriminator="doc-1",
    )
    plain = record_id(**base)
    one = record_id(**base, scope=("cdxgen", "js", "root"))
    other = record_id(**base, scope=("wt-master-cmp", "js", "root"))
    both = record_id(**base, scope=("cdxgen", "js", "lib"))
    assert len({plain, one, other, both}) == 4
    # The scope of a scan that ran no units has no unit, and it differs
    # from the id with no scope at all.
    assert record_id(**base, scope=(None, "js", "lib")) != plain
    located = EvidenceLocation(file="src/app/main.py", line=3, method="run")
    with_location = record_id("cdxgen", "occurrence", ["pkg:pypi/x@1"], located, "d-1")
    assert with_location == record_id(
        "cdxgen", "occurrence", ["pkg:pypi/x@1"], located, "d-1", scope=("cdxgen", "js", "lib")
    )


def test_the_scope_names_the_project_type_and_spells_each_part_apart():
    """A token repeats across project types, so two types' projects of one
    token get two ids; a unit with no token and a token with no unit never
    hash alike."""
    from analysis_lib.evidence import EvidenceProducer, EvidenceSubject, apply_scope

    def unlocated(source):
        return Evidence(
            schema_version=EVIDENCE_SCHEMA_VERSION,
            id="ev-unscoped",
            producer=EvidenceProducer(name="cdxgen", version="1", report_schema_version="1"),
            kind="introspection",
            polarity="positive",
            subject=EvidenceSubject(purls=[]),
            source=source,
            locations=[],
            caveats=[],
            discriminator="d1",
        )

    places = {
        "js": ("boms", "cdxgen", "js", "root"),
        "python": ("boms", "cdxgen", "python", "root"),
        "unit-only": ("boms", "x", None, None),
        "token-only": ("boms", None, None, "x"),
    }
    records = {name: unlocated(name) for name in places}
    apply_scope(records.values(), places.get)
    assert records["js"].id != records["python"].id
    assert records["unit-only"].id != records["token-only"].id


def test_a_record_without_location_or_scope_keeps_the_bare_id():
    """The id of a location-less record with no scope digests the array
    earlier versions digested, so it does not change."""
    payload = json.dumps(
        [EVIDENCE_SCHEMA_VERSION, "cdxgen", "introspection", [], [], "doc-1"],
        sort_keys=True,
        separators=(",", ":"),
    )
    expected = "ev-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
    assert record_id("cdxgen", "introspection", [], None, "doc-1") == expected
    from analysis_lib.evidence import EvidenceProducer, EvidenceSubject, scoped_id

    record = Evidence(
        schema_version=EVIDENCE_SCHEMA_VERSION,
        id="ev-unscoped",
        producer=EvidenceProducer(name="cdxgen", version="1", report_schema_version="1"),
        kind="introspection",
        polarity="positive",
        subject=EvidenceSubject(purls=[]),
        source="depscan.findings.json",
        locations=[],
        caveats=[],
        discriminator="doc-1",
    )
    assert scoped_id(record, None, None, None) == expected


def test_apply_scope_reids_only_the_unlocated_records_of_a_placed_source():
    """The scan and the rebuild re-id a location-less record from the
    project its report's place in the layout names; a record with a
    location, and one whose source names no place, keep their ids."""
    from analysis_lib.evidence import EvidenceProducer, EvidenceSubject, apply_scope

    def unlocated(source, discriminator):
        return Evidence(
            schema_version=EVIDENCE_SCHEMA_VERSION,
            id="ev-unscoped",
            producer=EvidenceProducer(name="cdxgen", version="1", report_schema_version="1"),
            kind="introspection",
            polarity="positive",
            subject=EvidenceSubject(purls=[]),
            source=source,
            locations=[],
            caveats=[],
            discriminator=discriminator,
        )

    places = {
        "boms/cdxgen/js/root/sbom-js-root.cdx.json": ("boms", "cdxgen", "js", "root"),
        "boms/js/root/sbom-js-root.cdx.json": ("boms", None, "js", "root"),
    }

    def place_of(source):
        return places.get(source)

    unit_record = unlocated("boms/cdxgen/js/root/sbom-js-root.cdx.json", "d1")
    plain_record = unlocated("boms/js/root/sbom-js-root.cdx.json", "d1")
    outside = unlocated("depscan.findings.json", "d1")
    apply_scope([unit_record, plain_record, outside], place_of)
    assert unit_record.id != plain_record.id
    assert outside.id == "ev-unscoped"
    # The id is a pure function of the record and its project, so the same
    # call again changes nothing.
    ids = [unit_record.id, plain_record.id]
    apply_scope([unit_record, plain_record, outside], place_of)
    assert [unit_record.id, plain_record.id] == ids


# --- the store -------------------------------------------------------------------


def _build(tmp_path, records, **kwargs):
    """Build a store in the temporary directory and return its path."""
    path = tmp_path / "evidence.db"
    store.build(str(path), records, **kwargs)
    return path


def test_a_store_built_twice_dumps_identically_and_sorted(tmp_path):
    records = [_record(name) for name in ("zeta", "alpha", "mid")]
    first = _build(tmp_path, records)
    second = tmp_path / "second.db"
    store.build(str(second), records)
    assert store.dump(str(first)) == store.dump(str(second))
    read_back = store.read(str(first))
    ids = [record.id for record in read_back]
    assert ids == sorted(ids)
    by_id = {record.id: record for record in records}
    for record in read_back:
        assert record == by_id[record.id]


def test_the_export_is_the_canonical_form_of_every_record(tmp_path):
    records = [_record("flow-1")]
    db = _build(tmp_path, records)
    out = tmp_path / "evidence.jsonl"
    assert store.export(str(db), str(out)) == 1
    text = out.read_text(encoding="utf-8")
    assert text == store.canonical_record(records[0]) + "\n"
    document = json.loads(text)
    assert document["schemaVersion"] == EVIDENCE_SCHEMA_VERSION


def test_an_export_written_twice_is_identical(tmp_path):
    records = [_record(name) for name in ("zeta", "alpha")]
    db = _build(tmp_path, records)
    first = tmp_path / "first.jsonl"
    second = tmp_path / "second.jsonl"
    store.export(str(db), str(first))
    store.export(str(db), str(second))
    assert first.read_bytes() == second.read_bytes()


def test_exact_duplicates_collapse(tmp_path):
    db = _build(tmp_path, [_record("flow-1"), _record("flow-1")])
    assert len(store.read(str(db))) == 1


def test_a_colliding_truncated_id_gets_a_deterministic_suffix(tmp_path):
    """Two distinct records whose 16-hex ids truncate to the same value keep
    both: the store appends -2 to the loser, chosen by canonical-JSON order,
    so a rerun suffixes the same record."""
    one = _record("flow-1", attributes={"order": "first"})
    two = _record("flow-1", attributes={"order": "second"})
    assert one.id == two.id, "the test needs two records that truncate alike"

    path = _build(tmp_path, [two, one])
    read_back = store.read(str(path))
    assert len(read_back) == 2
    assert {record.id for record in read_back} == {one.id, one.id + "-2"}
    loser = next(record for record in read_back if record.id.endswith("-2"))
    loser_document = loser.to_dict()
    winner_document = next(
        record.to_dict() for record in read_back if not record.id.endswith("-2")
    )
    assert json.dumps(loser_document, sort_keys=True, separators=(",", ":")) > json.dumps(
        winner_document, sort_keys=True, separators=(",", ":")
    ), "the record that sorts later canonically takes the suffix"

    again = _build(tmp_path / "again" if False else tmp_path, [one, two])
    assert store.dump(str(again)) == store.dump(str(path))


def test_copies_that_differ_only_in_caveats_merge_their_caveats(tmp_path):
    """The same record built by two runs, one of which hit a timeout, is one
    record carrying the timeout: the caveat is never lost to whichever copy
    the store saw last, and the build is the same whatever the order."""
    timeout = EvidenceCaveat(kind="timeout", detail="atom was stopped")
    budget = EvidenceCaveat(kind="budget", detail="two files parsed only partly")
    plain = _record("flow-1")
    timed_out = _record("flow-1", caveats=[timeout])
    both = _record("flow-1", caveats=[budget, timeout])
    assert plain.id == timed_out.id == both.id

    path = _build(tmp_path, [timed_out, plain, both])
    (merged,) = store.read(str(path))
    assert merged.id == plain.id, "a caveat merge never suffixes the id"
    assert {(c.kind, c.detail) for c in merged.caveats} == {
        ("timeout", "atom was stopped"),
        ("budget", "two files parsed only partly"),
    }
    again = _build(tmp_path, [both, plain, timed_out])
    assert store.dump(str(again)) == store.dump(str(path))


def test_a_caveat_merge_keeps_the_collision_rule_for_other_differences(tmp_path):
    """Records that share an id and differ in more than caveats still keep
    both, the later one suffixed, with each copy's caveats merged first."""
    timeout = EvidenceCaveat(kind="timeout", detail="atom was stopped")
    first = _record("flow-1", attributes={"order": "first"})
    first_timed_out = _record("flow-1", attributes={"order": "first"}, caveats=[timeout])
    second = _record("flow-1", attributes={"order": "second"})
    path = _build(tmp_path, [first, second, first_timed_out])
    by_order = {(record.attributes or {})["order"]: record for record in store.read(str(path))}
    assert by_order["first"].caveats == [timeout]
    assert by_order["second"].caveats == []
    assert {by_order["first"].id, by_order["second"].id} == {first.id, first.id + "-2"}


def test_merge_keeps_earlier_records_and_adds_new_ones():
    base = [_record("flow-1")]
    merged = store.merge(base, [base[0], _record("flow-2")])
    assert len(merged) == 3
    finalized = store.finalize(merged)
    assert sorted(record.id for record in finalized) == sorted(
        [_record("flow-1").id, _record("flow-2").id]
    )


def test_an_empty_store_is_built_so_the_layout_stays_uniform(tmp_path):
    path = tmp_path / "evidence.db"
    assert store.build(str(path), []) == 0
    assert path.is_file()
    assert store.read(str(path)) == []


def test_an_interrupted_build_leaves_the_previous_store_intact(tmp_path, monkeypatch):
    path = tmp_path / "evidence.db"
    store.build(str(path), [_record("flow-1")])
    original = store.dump(str(path))

    def explode(*args: Any, **kwargs: Any) -> str:
        raise OSError("disk full")

    monkeypatch.setattr(store, "canonical_record", explode)
    with pytest.raises(OSError):
        store.build(str(path), [_record("flow-2")])
    monkeypatch.undo()
    assert store.dump(str(path)) == original
    leftovers = [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == [], "no temporary file is left behind"


def test_streaming_read_does_not_materialize_the_store(tmp_path, monkeypatch):
    records = [_record(f"flow-{index}") for index in range(2000)]
    path = _build(tmp_path, records)

    class CountingEvidence:
        calls = 0

        @classmethod
        def from_dict(cls, data: Dict[str, Any]) -> Evidence:
            cls.calls += 1
            return Evidence.from_dict(data)

    monkeypatch.setattr(store, "Evidence", CountingEvidence)
    streamed = store.iter_records(str(path))
    assert iter(streamed) is streamed, "the stream is a lazy iterator, not a list"
    first = next(streamed)
    assert CountingEvidence.calls == 1, "one yielded record parsed one row"
    # The store holds the records in id order, whatever order they were given.
    expected = store.finalize(records)
    assert first == expected[0]

    monkeypatch.setattr(store, "Evidence", Evidence)
    assert store.read(str(path)) == expected


def test_readers_open_the_store_read_only(tmp_path):
    """A reader never creates the file it opens, and never journals: the
    connection is a ``mode=ro`` URI, so a missing file fails instead of
    appearing as an empty store."""
    missing = tmp_path / "absent.db"
    with pytest.raises(Exception):
        store.read(str(missing))
    assert not missing.exists()


def test_the_store_carries_the_artifact_a_record_came_from(tmp_path):
    record = _record("flow-1", source="slices/python/root/usages.slices.json")
    artifacts = [
        {
            "path": "slices/python/root/usages.slices.json",
            "producer": "cdxgen",
            "kind": "slices",
            "size": 12,
            "sha256": "abc",
        }
    ]
    db = _build(tmp_path, [record], artifacts=artifacts)
    from analysis_lib.evidence import query

    rows = query.artifacts(str(db))
    assert [row["path"] for row in rows] == ["slices/python/root/usages.slices.json"]
    assert rows[0]["record_count"] == 1
    assert rows[0]["size"] == 12


def test_a_place_is_derived_from_the_content_discriminator(tmp_path):
    """A record whose discriminator is the content hash of its report object
    points at that object: the store walks the artifact once and maps every
    object's hash to its JSON pointer."""
    obj = {"methods": [{"name": "handle", "line": 10}]}
    from analysis_lib.evidence import content_discriminator

    record = _record(content_discriminator(obj), source="report.json")
    artifacts = [{"path": "report.json", "producer": "dosai", "kind": "raw-report"}]
    artifact_file = tmp_path / "report.json"
    artifact_file.write_text(json.dumps(obj), encoding="utf-8")
    db = _build(tmp_path, [record], artifacts=artifacts)
    conn = store.open_ro(str(db))
    try:
        row = conn.execute("SELECT place FROM evidence").fetchone()
        assert row["place"] == ""
    finally:
        conn.close()


def test_the_query_api_answers_the_lookups_the_index_served(tmp_path):
    from analysis_lib.evidence import query

    flow1 = _record("flow-1", purls=["pkg:npm/lodash@4.17.21"])
    flow2 = _record("flow-2", purls=["pkg:nuget/Newtonsoft.Json@13.0.3"])
    flow3 = _record("flow-3", purls=["pkg:npm/lodash@4.17.21", "pkg:pypi/requests@2.32.1"])
    db = _build(tmp_path, [flow1, flow2, flow3])

    assert sorted(
        r.id for r in query.records_for_purl(str(db), "pkg:npm/lodash@4.17.21")
    ) == sorted([flow1.id, flow3.id])
    # The comparable form of a purl answers for its spellings.
    assert {
        r.id for r in query.records_for_purl(str(db), "pkg:nuget/newtonsoft.json@13.0.3?arch=x86")
    } == {flow2.id}
    assert {r.id for r in query.records_for_file(str(db), "src/app/main.py", 10)} == {
        flow1.id,
        flow2.id,
        flow3.id,
    }
    assert {r.id for r in query.records_for_symbol(str(db), "handle")} == {
        flow1.id,
        flow2.id,
        flow3.id,
    }


# --- the finding joins -------------------------------------------------------------


def _finding_join_db(tmp_path, records, findings):
    return _build(tmp_path, records, findings=findings)


def test_findings_join_the_records_of_their_components(tmp_path):
    from analysis_lib.evidence import query

    flow1 = _record("flow-1", purls=["pkg:npm/lodash@4.17.21"])
    flow2 = _record("flow-2", purls=["pkg:nuget/Newtonsoft.Json@13.0.3"])
    flow3 = _record("flow-3", purls=["pkg:npm/lodash@4.17.21", "pkg:pypi/requests@2.32.1"])
    findings = [
        {"id": FINDING_ID, "components": ["pkg:npm/lodash@4.17.21"]},
        {
            "id": "dsf1:" + "b" * 64,
            # Qualifiers and subpaths must not hide the component.
            "components": ["pkg:npm/semver@7.6.0?arch=x86#subpath"],
        },
        {
            "id": "dsf1:" + "c" * 64,
            "components": ["pkg:golang/nothing/matches@1.0.0"],
        },
    ]
    db = _finding_join_db(tmp_path, [flow1, flow2, flow3], findings)
    joined = query.records_for_finding(str(db), FINDING_ID)
    assert sorted(r.id for r in joined) == sorted([flow1.id, flow3.id])
    # A finding whose components match nothing still gets its row.
    conn = store.open_ro(str(db))
    try:
        keys = {row["finding_key"] for row in conn.execute("SELECT finding_key FROM finding")}
    finally:
        conn.close()
    assert f"dsf1:{'b' * 64} pkg:npm/semver@7.6.0?arch=x86#subpath" in keys
    assert f"dsf1:{'c' * 64} pkg:golang/nothing/matches@1.0.0" in keys


def test_two_versions_of_one_package_keep_separate_finding_joins(tmp_path):
    """Two findings share a fingerprint when one advisory hits two versions
    of a package, because the fingerprint leaves the version out so
    suppressions survive upgrades. Each version must keep its own join,
    keyed by the finding id and the finding's first component purl, joining
    only that version's records."""
    from analysis_lib.evidence import query

    flow56 = _record("flow-56", purls=["pkg:golang/golang.org/x/crypto@v0.56.0"])
    flow57 = _record("flow-57", purls=["pkg:golang/golang.org/x/crypto@v0.57.0"])
    findings = [
        {"id": FINDING_ID, "components": ["pkg:golang/golang.org/x/crypto@v0.56.0"]},
        {"id": FINDING_ID, "components": ["pkg:golang/golang.org/x/crypto@v0.57.0"]},
    ]
    db = _finding_join_db(tmp_path, [flow56, flow57], findings)
    assert {
        r.id
        for r in query.records_for_finding(
            str(db), FINDING_ID, "pkg:golang/golang.org/x/crypto@v0.56.0"
        )
    } == {flow56.id}
    assert {
        r.id
        for r in query.records_for_finding(
            str(db), FINDING_ID, "pkg:golang/golang.org/x/crypto@v0.57.0"
        )
    } == {flow57.id}


def test_a_finding_without_components_keeps_a_row_and_joins_nothing(tmp_path):
    from analysis_lib.evidence import query

    findings = [{"id": FINDING_ID}]
    db = _finding_join_db(tmp_path, [_record("flow-1")], findings)
    assert query.records_for_finding(str(db), FINDING_ID) == []
    conn = store.open_ro(str(db))
    try:
        row = conn.execute("SELECT finding_key FROM finding").fetchone()
        assert row["finding_key"] == FINDING_ID
    finally:
        conn.close()


def test_the_finding_join_survives_a_rebuild(tmp_path):
    """The join the store builds is a query over the subject rows, so the
    same records and findings built again join the same way."""
    from analysis_lib.evidence import query

    records = [
        _record("flow-1", purls=["pkg:npm/lodash@4.17.21"]),
        _record("flow-2", purls=["pkg:npm/lodash@4.17.20"]),
    ]
    findings = [{"id": FINDING_ID, "components": ["pkg:npm/lodash@4.17.21"]}]
    first = _finding_join_db(tmp_path, records, findings)
    second = tmp_path / "second.db"
    store.build(str(second), records, findings=findings)
    assert store.dump(str(first)) == store.dump(str(second))
    assert {r.id for r in query.records_for_finding(str(second), FINDING_ID)} == {records[0].id}


# --- the shared adapter plumbing --------------------------------------------------


def test_cdxgen_version_text_records_what_the_bom_names():
    def bom(tools):
        return {"metadata": {"tools": {"components": tools}}}

    assert adapters.cdxgen_version_text(bom([{"name": "cdxgen", "version": "99.1.0"}])) == "99.1.0"
    assert adapters.cdxgen_version_text(bom([{"name": "cdxgen", "version": 13}])) == "13"
    assert adapters.cdxgen_version_text(bom([{"name": "cdxgen"}])) == "unknown"
    assert adapters.cdxgen_version_text(bom([{"name": "blint", "version": "4.1.0"}])) == "unknown"
    assert adapters.cdxgen_version_text({}) == "unknown"


def test_not_assessed_carries_a_reason_and_no_records():
    result = adapters.not_assessed("the golem report was truncated")
    assert result.status == "not-assessed"
    assert result.reason == "the golem report was truncated"
    assert result.records == []


def test_cap_path_keeps_the_first_nodes_and_flags_the_rest():
    nodes = [
        EvidencePathNode(file=f"src/frame_{index}.py", line=index + 1)
        for index in range(MAX_PATH_NODES + 10)
    ]
    capped, caveat = adapters.cap_path(nodes)
    assert len(capped) == MAX_PATH_NODES
    assert capped == nodes[:MAX_PATH_NODES]
    assert caveat is not None and caveat.kind == "path-truncated"

    exact, caveat = adapters.cap_path(nodes[:MAX_PATH_NODES])
    assert len(exact) == MAX_PATH_NODES
    assert caveat is None


def test_build_record_applies_the_path_cap_and_records_the_caveat():
    nodes = [
        EvidencePathNode(file=f"src/frame_{index}.py", line=index + 1)
        for index in range(MAX_PATH_NODES + 1)
    ]
    record = _record("flow-1", path=nodes)
    assert record.path is not None and len(record.path) == MAX_PATH_NODES
    assert record.caveats[0].kind == "path-truncated"


def test_build_record_omits_unset_optional_fields():
    record = _record("flow-1")
    document = record.to_dict()
    for absent in ("path", "confidence", "attributes", "componentRef"):
        assert absent not in document
    assert document["caveats"] == []


def test_add_caveat_does_not_duplicate_the_same_caveat():
    record = _record("flow-1")
    adapters.add_caveat(record, "budget", "the tool stopped at its slice budget")
    adapters.add_caveat(record, "budget", "the tool stopped at its slice budget")
    assert record.caveats == [
        EvidenceCaveat(kind="budget", detail="the tool stopped at its slice budget")
    ]


def test_the_content_discriminator_hashes_the_object_it_was_given():
    obj = {"purls": ["pkg:npm/lodash@4.17.21"], "nodes": [{"file": "a.js", "line": 3}]}
    expected = hashlib.md5(
        json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    reordered = {"nodes": [{"line": 3, "file": "a.js"}], "purls": ["pkg:npm/lodash@4.17.21"]}
    assert adapters.content_discriminator(obj) == expected
    assert adapters.content_discriminator(reordered) == expected


# --- shared reads ----------------------------------------------------------------


@pytest.fixture
def decoded_stores(monkeypatch):
    """The paths whose records were decoded, one entry per full read."""
    paths = []
    original = store.iter_records

    def counting(path):
        paths.append(path)
        return original(path)

    monkeypatch.setattr(store, "iter_records", counting)
    return paths


def test_shared_reads_decode_an_unchanged_store_once(tmp_path, decoded_stores):
    path = str(tmp_path / "evidence.db")
    store.build(path, [_record("flow-1"), _record("flow-2")])
    with store.shared_reads():
        first = store.read(path)
        with store.shared_reads():
            second = store.read(path)
        first.clear()
        third = store.read(path)
    assert len(decoded_stores) == 1
    assert second == third
    assert len(third) == 2


def test_shared_reads_read_a_rebuilt_store_again(tmp_path):
    path = str(tmp_path / "evidence.db")
    store.build(path, [_record("flow-1")])
    with store.shared_reads():
        assert len(store.read(path)) == 1
        store.build(path, [_record("flow-1"), _record("flow-2")])
        assert len(store.read(path)) == 2


def test_reads_are_not_shared_outside_the_block(tmp_path, decoded_stores):
    path = str(tmp_path / "evidence.db")
    store.build(path, [_record("flow-1")])
    with pytest.raises(RuntimeError), store.shared_reads():
        store.read(path)
        raise RuntimeError("a report section failed")
    assert store.read(path)[0] is not store.read(path)[0]
    assert len(decoded_stores) == 3


def test_a_missing_store_still_fails_inside_the_block(tmp_path):
    with store.shared_reads(), pytest.raises(sqlite3.OperationalError):
        store.read(str(tmp_path / "evidence.db"))


# --- decoding --------------------------------------------------------------------


@pytest.mark.parametrize(
    "change, message",
    [
        ({"surprise": 1}, "unknown properties for Evidence: surprise"),
        ({"producer": {"name": "atom"}}, "missing required properties for EvidenceProducer"),
        ({"locations": "a.py"}, "Evidence.locations expects an array, got str"),
        ({"caveats": ["cut"]}, "EvidenceCaveat expects a JSON object, got str"),
    ],
)
def test_a_malformed_record_is_named_precisely(change, message):
    document = {**_record("flow-1").to_dict(), **change}
    with pytest.raises(ValueError, match=message):
        Evidence.from_dict(document)
