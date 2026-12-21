"""The corpus scorer's scoring behaviour on tiny hand-built inputs.

Every test builds its findings, labels and score entries by hand, so the
expected values are written, not recorded from a run. The module under test
is contrib/corpus/score.py; the join and reachability functions it shares
with contrib/reachability_eval.py are exercised through it.
"""

import json
import os
import sys
from types import SimpleNamespace

import pytest

from contrib.corpus import crypto_table
from contrib.corpus import inputs as corpus_inputs
from contrib.corpus import score as corpus_score

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

USED = ["pkg:npm/lodash@4.17.21", "pkg:npm/express@4.19.2"]
UNUSED = ["pkg:npm/chalk@5.3.0"]


def _purl(name, version="1.0.0"):
    return f"pkg:npm/{name}@{version}"


def test_reached_used_is_true_positive():
    scores = corpus_score.score_purl_set(
        {corpus_score.purl_key(p) for p in USED[:1]},
        {corpus_score.purl_key(p) for p in USED},
        {corpus_score.purl_key(p) for p in UNUSED},
    )
    assert scores["recall"] == 0.5
    assert scores["precision"] == 1.0
    assert scores["missed"] == [corpus_score.purl_key(USED[1])]
    assert scores["wrong"] == []


def test_reached_unused_is_false_positive():
    reached = {corpus_score.purl_key(USED[0]), corpus_score.purl_key(UNUSED[0])}
    scores = corpus_score.score_purl_set(
        reached,
        {corpus_score.purl_key(p) for p in USED},
        {corpus_score.purl_key(p) for p in UNUSED},
    )
    assert scores["recall"] == 0.5
    assert scores["precision"] == 0.5
    assert scores["wrong"] == [corpus_score.purl_key(UNUSED[0])]


def test_missed_used_is_false_negative():
    scores = corpus_score.score_purl_set(
        set(), {corpus_score.purl_key(p) for p in USED}, {corpus_score.purl_key(p) for p in UNUSED}
    )
    assert scores["recall"] == 0.0
    assert sorted(scores["missed"]) == sorted(corpus_score.purl_key(p) for p in USED)


def test_comparable_purl_folds_spelling():
    # The same scoped package spelled with the encoded @ and a different
    # version, as a BOM and a slice spell it.
    assert corpus_score.purl_key("pkg:npm/%40babel/core@7.0.0") == corpus_score.purl_key(
        "pkg:npm/@babel/core@6.5.0"
    )


def _finding(category, rule, purls, locations=None):
    finding = {"category": category, "rule": rule, "components": purls, "id": "dsf1:x"}
    if locations:
        finding["locations"] = locations
    return finding


def test_expected_finding_scores_recall_and_precision():
    findings = [_finding("vulnerability", "CVE-1", [_purl("lodash", "4.17.21")])]
    expected = [
        {
            "category": "vulnerability",
            "purl": "pkg:npm/lodash",
            "rules": ["CVE-1"],
        }
    ]
    scored = corpus_score.score_findings(findings, expected, [])
    assert scored["hits"] == 1
    assert scored["recall"] == 1.0
    assert scored["precision"] == 1.0
    assert scored["missed"] == []
    # A label that names a version matches that version only.
    expected[0]["purl"] = "pkg:npm/lodash@4.17.15"
    assert corpus_score.score_findings(findings, expected, [])["hits"] == 0


def test_missed_expected_finding_is_a_miss():
    expected = [
        {"category": "vulnerability", "purl": "pkg:npm/lodash", "rules": ["CVE-1"]},
        {"category": "vulnerability", "purl": "pkg:npm/express", "rules": ["CVE-2"]},
    ]
    scored = corpus_score.score_findings(
        [_finding("vulnerability", "CVE-1", [_purl("lodash")])], expected, []
    )
    assert scored["hits"] == 1
    assert scored["recall"] == 0.5
    assert [entry["purl"] for entry in scored["missed"]] == ["pkg:npm/express"]


def test_finding_on_labelled_purl_without_expected_entry_is_unexpected():
    # A rule-scoped control names left-pad for MAL rules only; an
    # unrelated supply-chain rule on the same benign package is unexpected.
    expected = [{"category": "vulnerability", "purl": "pkg:npm/lodash", "rules": ["CVE-1"]}]
    forbidden = [
        {"category": "supply-chain", "purl": "pkg:npm/left-pad@1.3.0", "rules": ["INT-005"]}
    ]
    findings = [
        _finding("vulnerability", "CVE-1", [_purl("lodash")]),
        _finding("supply-chain", "INT-026", [_purl("left-pad", "1.3.0")]),
    ]
    scored = corpus_score.score_findings(findings, expected, forbidden)
    assert scored["unexpected"] == 1
    assert scored["forbiddenFired"] == []


def test_finding_on_a_labelled_purl_whose_category_no_label_names_is_not_unexpected():
    # The vulnerability labels name lodash; a vulnerability advisory on a
    # purl the supply-chain controls name is a true advisory, not noise.
    expected = [{"category": "vulnerability", "purl": "pkg:npm/lodash", "rules": ["CVE-1"]}]
    forbidden = [
        {"category": "supply-chain", "purl": "pkg:npm/express@4.19.2", "rules": ["INT-005"]}
    ]
    findings = [
        _finding("vulnerability", "CVE-1", [_purl("lodash")]),
        _finding("vulnerability", "CVE-9", [_purl("express", "4.19.2")]),
    ]
    scored = corpus_score.score_findings(findings, expected, forbidden)
    assert scored["unexpected"] == 0
    assert scored["precision"] == 1.0


def test_finding_on_unlabelled_purl_counts_nowhere():
    expected = [{"category": "vulnerability", "purl": "pkg:npm/lodash", "rules": ["CVE-1"]}]
    findings = [_finding("vulnerability", "CVE-7", [_purl("koa")])]
    scored = corpus_score.score_findings(findings, expected, [])
    assert scored["unexpected"] == 0
    assert scored["recall"] == 0.0
    assert scored["precision"] is None


def test_negative_control_fires_with_finding_id():
    forbidden = [
        {
            "category": "malware",
            "purl": "pkg:npm/left-pad@1.3.0",
            "reason": "benign",
        }
    ]
    findings = [_finding("malware", "MAL-1", [_purl("left-pad", "1.3.0")])]
    scored = corpus_score.score_findings(findings, [], forbidden)
    assert len(scored["forbiddenFired"]) == 1
    assert scored["forbiddenFired"][0]["rule"] == "MAL-1"
    assert scored["forbiddenFired"][0]["id"] == "dsf1:x"


def test_negative_control_with_other_purl_does_not_fire():
    forbidden = [{"category": "malware", "purl": "pkg:npm/left-pad@1.3.0", "reason": "benign"}]
    findings = [_finding("malware", "MAL-1", [_purl("right-pad")])]
    scored = corpus_score.score_findings(findings, [], forbidden)
    assert scored["forbiddenFired"] == []


def _result_with_stages(stages, findings=None, reports_dir="."):
    return SimpleNamespace(
        reports_dir=reports_dir,
        findings=findings or [],
        manifest={"stages": stages},
        types=[],
        project_types=[],
    )


def test_not_assessed_stage_is_its_own_column(monkeypatch):
    # No BOM files to count: glob finds nothing, which the component count
    # tolerates.
    monkeypatch.chdir(REPO_ROOT)
    result = _result_with_stages(
        [
            {"name": "risk", "status": "not-assessed", "reason": "cdx-audit missing"},
            {"name": "matching", "status": "completed"},
        ],
        findings=[],
    )
    entry = corpus_score.score_item(
        corpus_score.ItemScan(
            {"name": "t", "kind": "fixture", "scan": {"types": ["js"], "args": []}}, result
        ),
        {"findings": {"source": "hand", "expected": [], "forbidden": []}},
    )
    supply = entry["categories"]["supply-chain"]
    assert supply["status"] == "not-assessed"
    assert supply["reason"] == "cdx-audit missing"
    assert supply["recall"] is None
    # A category whose stage completed and which no label names appears
    # nowhere: it is neither scored nor reported.
    assert "vulnerability" not in entry["categories"]


def test_unlabelled_category_is_not_reported_as_clean(monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    result = _result_with_stages([{"name": "matching", "status": "completed"}], findings=[])
    entry = corpus_score.score_item(
        corpus_score.ItemScan(
            {"name": "t", "kind": "fixture", "scan": {"types": ["js"], "args": []}}, result
        ),
        {
            "findings": {
                "source": "hand",
                "expected": [
                    {"category": "vulnerability", "purl": "pkg:npm/lodash", "rules": ["C"]}
                ],
            }
        },
    )
    # The labelled category is scored; the unlabelled licence category never
    # appears at all, because the run labelled nothing for it.
    assert entry["categories"]["vulnerability"]["status"] == "assessed"
    assert "license" not in entry["categories"]


def test_label_without_source_is_refused_by_schema():
    import jsonschema

    from contrib.corpus.schema_validation import corpus_validator

    document = {
        "item": "t",
        "findings": {"expected": [], "forbidden": []},
    }
    with pytest.raises(jsonschema.ValidationError) as excinfo:
        corpus_validator("depscan-labels.schema.json").validate(document)
    assert "source" in str(excinfo.value)


def test_manifest_and_labels_validate_against_their_schemas():
    from contrib.corpus.schema_validation import check_item_controls, corpus_validator

    here = os.path.join(REPO_ROOT, "contrib", "corpus")
    with open(os.path.join(here, "depscan.corpus.json"), encoding="utf-8") as fp:
        manifest = json.load(fp)
    corpus_validator("depscan-corpus.schema.json").validate(manifest)
    for item in manifest["items"]:
        with open(os.path.join(here, item["labels"]), encoding="utf-8") as fp:
            labels = json.load(fp)
        if item.get("kind") == "workspace":
            # A workspace item's label file is the question corpus, whose
            # shape the runner and its own schemaVersion pin, not the
            # reachability labels schema.
            assert labels.get("item") and labels.get("questions")
            continue
        corpus_validator("depscan-labels.schema.json").validate(labels)
    check_item_controls(manifest, here)


def _corpus_copy(tmp_path, item_name, labels, scan):
    """A one-item corpus directory holding the given labels, and its manifest."""
    labels_dir = tmp_path / "corpus" / "labels"
    labels_dir.mkdir(parents=True, exist_ok=True)
    with open(labels_dir / "item.json", "w", encoding="utf-8") as fp:
        json.dump(labels, fp)
    manifest = {"items": [{"name": item_name, "scan": scan, "labels": "labels/item.json"}]}
    return manifest, str(tmp_path / "corpus")


def _real_labels(name):
    path = os.path.join(REPO_ROOT, "contrib", "corpus", "labels", name)
    with open(path, encoding="utf-8") as fp:
        return json.load(fp)


POLYGLOT_SCAN = {
    "types": ["java", "python", "go", "rust", "dotnet", "js", "kotlin"],
    "args": ["--checks", "crypto", "--profile", "research", "--offline"],
}


def test_the_crypto_labels_pass_the_control_checks(tmp_path):
    from contrib.corpus.schema_validation import check_item_controls

    for name, scan in (
        ("crypto-polyglot-fixture.json", POLYGLOT_SCAN),
        ("crypto-js-fixture.json", {"types": ["js"], "args": ["--checks", "crypto"]}),
        ("crypto-clean-fixture.json", {"types": ["go"], "args": ["--checks=crypto"]}),
    ):
        manifest, directory = _corpus_copy(tmp_path, name, _real_labels(name), scan)
        check_item_controls(manifest, directory)


def test_removing_each_kind_of_crypto_control_fails_the_corpus_checks(tmp_path):
    """Each control kind has its own removal that the check refuses: the
    findings controls altogether, the control of one language, the
    inventory controls, and the labels file itself."""
    import copy

    from contrib.corpus.schema_validation import check_item_controls, corpus_validator

    base = _real_labels("crypto-polyglot-fixture.json")

    def refused(labels, scan=POLYGLOT_SCAN):
        manifest, directory = _corpus_copy(tmp_path, "crypto-polyglot-fixture", labels, scan)
        with pytest.raises(ValueError) as excinfo:
            check_item_controls(manifest, directory)
        return str(excinfo.value)

    # All findings controls.
    stripped = copy.deepcopy(base)
    del stripped["findings"]["forbidden"]
    assert "negative control" in refused(stripped)
    with pytest.raises(Exception) as schema_error:
        corpus_validator("depscan-labels.schema.json").validate(stripped)
    assert "forbidden" in str(schema_error.value)

    # The control of each language, one at a time.
    controls = base["findings"]["forbidden"]
    for language, suffixes in {
        "java": (".java",),
        "python": (".py",),
        "go": (".go",),
        "rust": (".rs",),
        "dotnet": (".cs",),
        "js": (".js",),
        "kotlin": (".kt",),
    }.items():
        trimmed = copy.deepcopy(base)
        trimmed["findings"]["forbidden"] = [
            c for c in controls if not c["file"].endswith(suffixes)
        ]
        # Dropping a language's only control leaves the other languages'
        # controls in place, and the check names the language.
        message = refused(trimmed)
        assert f"for {language}" in message, (language, message)

    # The inventory controls.
    no_inventory_controls = copy.deepcopy(base)
    del no_inventory_controls["inventory"]["forbidden"]
    assert "inventory negative control" in refused(no_inventory_controls)

    # A labels file that is missing or unreadable is a failure, not a skip.
    manifest = {
        "items": [
            {"name": "x", "scan": POLYGLOT_SCAN, "labels": "labels/absent.json"},
        ]
    }
    with pytest.raises(ValueError) as excinfo:
        check_item_controls(manifest, str(tmp_path / "corpus"))
    assert "cannot be read" in str(excinfo.value)
    (tmp_path / "corpus" / "labels" / "broken.json").write_text("{", encoding="utf-8")
    manifest["items"][0]["labels"] = "labels/broken.json"
    with pytest.raises(ValueError) as excinfo:
        check_item_controls(manifest, str(tmp_path / "corpus"))
    assert "cannot be read" in str(excinfo.value)


def test_the_check_reads_every_spelling_of_the_checks_argument():
    from contrib.corpus.schema_validation import scan_checks

    assert scan_checks(["--checks", "crypto"]) == {"crypto"}
    assert scan_checks(["--checks=crypto"]) == {"crypto"}
    assert scan_checks(["--checks", "memory-safety,reachability"]) == {
        "memory-safety",
        "reachability",
    }
    assert scan_checks(["--profile", "research"]) == set()


def test_an_item_naming_crypto_in_a_comma_list_is_bound_by_the_crypto_controls(tmp_path):
    from contrib.corpus.schema_validation import check_item_controls

    labels = {"item": "x", "findings": {"source": "hand", "expected": [], "forbidden": []}}
    manifest, directory = _corpus_copy(
        tmp_path, "x", labels, {"types": ["go"], "args": ["--checks=reachability,crypto"]}
    )
    with pytest.raises(ValueError):
        check_item_controls(manifest, directory)


def test_the_scorer_does_not_import_the_products_crypto_tables():
    path = os.path.join(REPO_ROOT, "contrib", "corpus", "score.py")
    with open(path, encoding="utf-8") as fp:
        source = fp.read()
    assert "crypto_inventory" not in source


def test_floor_drop_exits_1(tmp_path):
    # A corpus manifest whose only CI item cannot run (no pulled data), and a
    # floor recorded for it: the floor is violated and the scorer exits 1.
    here = os.path.join(REPO_ROOT, "contrib", "corpus")
    manifest = {
        "schemaVersion": 1,
        "items": [
            {
                "name": "needs-data",
                "description": "A BOM item whose data is not pulled here.",
                "source": "https://example.invalid/repo@0000000000000000000000000000000000000000",
                "sha256": "0" * 64,
                "license": "MIT",
                "storage": {"kind": "bom", "location": "ghcr.io/example/needs-data"},
                "kind": "bom",
                "scan": {"types": ["js"], "args": []},
                "testdata": {"artifact": "needs-data", "digest": "sha256:" + "0" * 64},
                "subset": "ci",
                "labels": "labels/needs-data.json",
            }
        ],
    }
    labels = {"item": "needs-data", "findings": {"source": "hand"}}
    manifest_path = tmp_path / "depscan.corpus.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    labels_dir = tmp_path / "labels"
    labels_dir.mkdir()
    (labels_dir / "needs-data.json").write_text(json.dumps(labels), encoding="utf-8")
    floors_path = tmp_path / "floors.json"
    floors_path.write_text(
        json.dumps(
            {
                "commit": "0" * 40,
                "floors": [
                    {
                        "item": "needs-data",
                        "path": "categories.vulnerability.recall",
                        "minimum": 0.9,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    output_dir = tmp_path / "out"
    argv = [
        "score.py",
        "--manifest",
        str(manifest_path),
        "--subset",
        "ci",
        "--floors",
        str(floors_path),
        "--testdata-root",
        str(tmp_path / "no-data"),
        "--output",
        str(output_dir),
    ]
    old_argv = sys.argv
    sys.argv = argv
    try:
        rc = corpus_score.main()
    finally:
        sys.argv = old_argv
    assert rc == 1
    score_doc = json.loads((output_dir / "score.json").read_text(encoding="utf-8"))
    assert score_doc["summary"]["floors"]["violations"], "the floor must be violated"
    assert score_doc["items"][0]["state"] == "not-assessed"


def test_floors_pass_when_values_hold():
    score_doc = {
        "items": [
            {
                "item": "t",
                "state": "scored",
                "categories": {"vulnerability": {"recall": 1.0}},
            }
        ]
    }
    floors = {"floors": [{"item": "t", "path": "categories.vulnerability.recall", "minimum": 0.8}]}
    assert corpus_score.check_floors(floors, score_doc) == []


def test_not_assessed_item_violates_its_floor():
    score_doc = {"items": [{"item": "t", "state": "not-assessed", "reason": "data missing"}]}
    floors = {"floors": [{"item": "t", "path": "categories.vulnerability.recall", "minimum": 0.8}]}
    violations = corpus_score.check_floors(floors, score_doc)
    assert len(violations) == 1
    assert violations[0]["value"] is None


def test_versionless_scoped_label_keeps_its_name():
    # A version-less scoped label must not collapse to the bare type: the
    # scope marker is not a version separator.
    assert corpus_score.purl_key("pkg:npm/%40babel/core") == "pkg:npm/@babel/core"
    assert corpus_score.purl_key("pkg:npm/%40angular/core") == "pkg:npm/@angular/core"
    used = corpus_score.label_keys(["pkg:npm/%40babel/core", "pkg:npm/%40angular/core"])
    scores = corpus_score.score_purl_set(
        corpus_score.keys_of(["pkg:npm/@babel/core@7.24.0"]), used, set()
    )
    assert scores["recall"] == 0.5
    assert scores["missed"] == ["pkg:npm/@angular/core"]
    assert scores["seen"] == 1


def test_versioned_label_matches_only_that_version():
    label = corpus_score.label_keys(["pkg:npm/chalk@5.6.2"])
    assert label & corpus_score.keys_of(["pkg:npm/chalk@5.6.2"])
    assert not label & corpus_score.keys_of(["pkg:npm/chalk@4.1.2"])
    # A version-less label matches any version.
    assert corpus_score.label_keys(["pkg:npm/chalk"]) & corpus_score.keys_of(
        ["pkg:npm/chalk@4.1.2"]
    )


def test_pinned_control_does_not_fire_on_the_unpinned_expectation():
    # The supply-chain fixture expects CI-001 on the branch-pinned action
    # and forbids it on the SHA-pinned twin; a true positive on @main must
    # not fire the control, and a finding on the SHA must.
    with open(
        os.path.join(REPO_ROOT, "contrib", "corpus", "labels", "supply-chain-fixture.json"),
        encoding="utf-8",
    ) as fp:
        section = json.load(fp)["findings"]
    expected = [e for e in section["expected"] if e["rules"] == ["CI-001"]]
    forbidden = [e for e in section["forbidden"] if e["rules"] == ["CI-001"]]
    # The expectation names the workflow file the finding must locate.
    location = [{"file": ".github/workflows/unpinned.yml", "line": 15}]
    on_main = _finding(
        "supply-chain", "CI-001", ["pkg:github/example-org/shared-workflows@main"], location
    )
    scored = corpus_score.score_findings([on_main], expected, forbidden)
    assert scored["hits"] == 1
    assert scored["forbiddenFired"] == []
    on_sha = _finding("supply-chain", "CI-001", [forbidden[0]["purl"]])
    scored = corpus_score.score_findings([on_sha], expected, forbidden)
    assert scored["hits"] == 0
    assert len(scored["forbiddenFired"]) == 1


# ---------------------------------------------------------------------------
# crypto labels: asset locators, per-rule and per-producer scores, inventory


def _crypto_finding(rule, files=(), assets=(), kind=None, producer="cdx-audit"):
    finding = {
        "id": f"{rule}:{','.join(files)}:{','.join(assets)}",
        "category": "crypto",
        "rule": rule,
        "components": [],
        "producer": {"name": producer, "version": "1"},
        "locations": [{"file": f} for f in files],
        "assets": [{"type": "crypto-asset", "identity": a} for a in assets],
    }
    if kind:
        finding["properties"] = [{"name": "crypto.kind", "value": kind}]
    return finding


def test_a_crypto_entry_matches_a_finding_by_asset_alone():
    entry = {
        "category": "crypto",
        "rules": ["CBC-005"],
        "assets": ["fingerprint=sha256:abcd;kind=certificate"],
    }
    finding = _crypto_finding("CBC-005", assets=["fingerprint=sha256:abcd;kind=certificate"])
    assert corpus_score.finding_matches(finding, entry)
    other = _crypto_finding("CBC-005", assets=["fingerprint=sha256:ffff;kind=certificate"])
    assert not corpus_score.finding_matches(other, entry)


def test_an_asset_entry_hits_a_finding_on_its_file_or_on_its_asset():
    # The entry names both locators; either one alone satisfies it, because
    # producers give one or the other.
    entry = {
        "category": "crypto",
        "rules": ["CBS-001"],
        "file": "app/cache_key.py",
        "assets": ["oid=1.2.840.113549.2.5"],
    }
    by_file = _crypto_finding("CBS-001", files=["app/cache_key.py"])
    by_asset = _crypto_finding("CBS-001", assets=["oid=1.2.840.113549.2.5"])
    assert corpus_score.finding_matches(by_file, entry)
    assert corpus_score.finding_matches(by_asset, entry)
    neither = _crypto_finding("CBS-001", files=["elsewhere.py"])
    assert not corpus_score.finding_matches(neither, entry)


GO_MD5 = {
    "category": "crypto",
    "file": "internal/cache/key.go",
    "rules": ["CBS-001", "GOLEM-CRYPTO-WEAK-MD5"],
}


def test_by_rule_counts_only_findings_carrying_that_rule():
    hit_by_cbs = _crypto_finding("CBS-001", files=["internal/cache/key.go"])
    scored = corpus_score.score_findings([hit_by_cbs], [GO_MD5], [])
    assert scored["hits"] == 1
    assert scored["byRule"]["cbs-001"]["hits"] == 1
    assert scored["byRule"]["cbs-001"]["recall"] == 1.0
    # The golem rule names the same entry and golem reads Go, but no finding
    # carried it, so its own row shows the miss instead of sharing the hit.
    assert scored["byRule"]["golem-crypto-weak-md5"]["hits"] == 0
    assert scored["byRule"]["golem-crypto-weak-md5"]["recall"] == 0.0
    hit_by_golem = _crypto_finding("GOLEM-CRYPTO-WEAK-MD5", files=["internal/cache/key.go"])
    scored = corpus_score.score_findings([hit_by_golem], [GO_MD5], [])
    assert scored["byRule"]["cbs-001"]["hits"] == 0
    assert scored["byRule"]["golem-crypto-weak-md5"]["hits"] == 1


def test_a_rule_counts_only_the_entries_in_languages_its_producer_reads():
    entries = [
        GO_MD5,
        {**GO_MD5, "file": "app/cache_key.py"},
    ]
    findings = [_crypto_finding("GOLEM-CRYPTO-WEAK-MD5", files=["internal/cache/key.go"])]
    scored = corpus_score.score_findings(findings, entries, [])
    # golem reads Go and not Python: its rule has one entry to find, not two.
    assert scored["byRule"]["golem-crypto-weak-md5"]["expected"] == 1
    assert scored["byRule"]["golem-crypto-weak-md5"]["recall"] == 1.0
    # cdx-audit reads every language, so CBS-001 counts both.
    assert scored["byRule"]["cbs-001"]["expected"] == 2


def test_by_producer_groups_the_rules_and_keeps_engines_apart():
    entries = [GO_MD5, {**GO_MD5, "file": "src/job.rs", "rules": ["weak-crypto", "CBS-001"]}]
    findings = [
        _crypto_finding(
            "GOLEM-CRYPTO-WEAK-MD5", files=["internal/cache/key.go"], producer="golem"
        ),
        _crypto_finding("CBS-001", files=["internal/cache/key.go"]),
        _crypto_finding("CBS-001", files=["src/job.rs"]),
    ]
    scored = corpus_score.score_findings(findings, entries, [])
    by_producer = scored["byProducer"]
    assert by_producer["golem"]["expected"] == 1 and by_producer["golem"]["hits"] == 1
    assert by_producer["rusi"]["expected"] == 1 and by_producer["rusi"]["hits"] == 0
    assert by_producer["rusi"]["recall"] == 0.0
    assert by_producer["cdx-audit"]["expected"] == 2 and by_producer["cdx-audit"]["hits"] == 2
    assert set(by_producer["golem"]["rules"]) == {"golem-crypto-weak-md5"}


def test_a_labelled_crypto_file_is_closed_world_for_rules():
    entry = {"category": "crypto", "file": "app/cache_key.py", "rules": ["CBS-001"]}
    findings = [
        _crypto_finding("CBS-001", files=["app/cache_key.py"]),
        # The file is labelled and no entry names this rule: unexpected.
        _crypto_finding("CBS-003", files=["app/cache_key.py"]),
        # A file no label names is not judged.
        _crypto_finding("CBS-003", files=["app/other.py"]),
    ]
    scored = corpus_score.score_findings(findings, [entry], [])
    assert scored["unexpected"] == 1
    assert scored["unexpectedFindings"][0]["rule"] == "CBS-003"
    assert scored["precision"] == 0.5
    # A second finding carrying the entry's own rule is accounted for, not
    # unexpected: the entry names the file and the rule.
    findings.append(_crypto_finding("CBS-001", files=["app/cache_key.py"], producer="golem"))
    assert corpus_score.score_findings(findings, [entry], [])["unexpected"] == 1


def test_other_categories_keep_the_open_reading_of_a_labelled_file():
    entry = {"category": "supply-chain", "file": "ci.yml", "rules": ["CI-001"]}
    finding = {
        "id": "a",
        "category": "supply-chain",
        "rule": "CI-009",
        "components": [],
        "locations": [{"file": "ci.yml"}],
    }
    assert corpus_score.score_findings([finding], [entry], [])["unexpected"] == 0


def test_a_finding_in_a_controlled_file_counts_once_per_rule():
    control = {"category": "crypto", "file": "src/cache.js", "reason": "non-security use"}
    findings = [_crypto_finding("CBS-001", files=["src/cache.js"])]
    scored = corpus_score.score_findings(findings, [], [control])
    assert len(scored["forbiddenFired"]) == 1
    # The finding fired the control and is also unexpected in a closed-world
    # file; its rule's row counts it once.
    assert scored["byRule"]["cbs-001"]["unexpected"] == 1


def test_an_entry_without_a_producer_rule_is_listed_apart_from_recall():
    reachable = {"category": "crypto", "file": "k/A.java", "rules": ["weak-digest"]}
    unreachable = {
        "category": "crypto",
        "file": "k/A.java",
        "rules": [],
        "misuseClass": "hardcoded-material",
    }
    findings = [_crypto_finding("weak-digest", files=["k/A.java"], producer="kosi")]
    scored = corpus_score.score_findings(findings, [reachable, unreachable], [])
    assert scored["expected"] == 1 and scored["recall"] == 1.0
    assert scored["noProducerRule"] == [unreachable]
    assert scored["unexpected"] == 0


def test_the_crypto_kind_of_a_matched_finding_is_scored():
    entries = [
        {**GO_MD5, "cryptoKind": "misuse"},
        {
            "category": "crypto",
            "file": "certs/server.crt",
            "rules": ["CBC-005"],
            "cryptoKind": "migration",
        },
    ]
    findings = [
        _crypto_finding("CBS-001", files=["internal/cache/key.go"], kind="misuse"),
        _crypto_finding("CBC-005", files=["certs/server.crt"], kind="misuse"),
    ]
    scored = corpus_score.score_findings(findings, entries, [])
    assert scored["cryptoKind"]["checked"] == 2
    assert scored["cryptoKind"]["correct"] == 1
    assert scored["cryptoKind"]["wrong"][0]["found"] == "misuse"
    assert scored["cryptoKind"]["wrong"][0]["expected"] == "migration"


def _record(producer, assets, files=(), kind="occurrence", attributes=None):
    return SimpleNamespace(
        producer=SimpleNamespace(name=producer, version="1"),
        kind=kind,
        attributes=attributes or {},
        subject=SimpleNamespace(assets=[SimpleNamespace(identity=a) for a in assets], purls=[]),
        locations=[SimpleNamespace(file=f, line=None, method=None) for f in files],
    )


def _inventory_scan(records, run_producers, findings=()):
    result = SimpleNamespace(
        reports_dir=REPO_ROOT,
        findings=list(findings),
        manifest={"analyzers": [{"name": "crypto", "run": {"producers": run_producers}}]},
        project_types=["go"],
    )
    scan = corpus_score.ItemScan(
        {"name": "t", "kind": "fixture", "scan": {"types": ["go"], "args": []}},
        result,
    )
    scan.__dict__["evidence"] = records
    return scan


SHA1_GO = {
    "language": "go",
    "asset": "oid=1.3.14.3.2.26",
    "name": "SHA-1",
    "file": "internal/gitid/gitid.go",
}
CERT = {
    "language": "universal",
    "asset": "fingerprint=sha256:abcd;kind=certificate",
    "file": "certs/server.crt",
}
NO_MD5 = {
    "language": "go",
    "asset": "oid=1.2.840.113549.2.5",
    "file": "internal/gitid/gitid.go",
    "reason": "no MD5 lives here",
}


def _labels(expected, forbidden=()):
    return {"inventory": {"source": "hand", "expected": expected, "forbidden": list(forbidden)}}


def test_inventory_scores_the_producers_that_ran_and_reports_the_rest():
    records = [
        _record("cdxgen", ["oid=1.3.14.3.2.26"], ["internal/gitid/gitid.go"]),
        _record("cdxgen", ["fingerprint=sha256:abcd;kind=certificate"], ["certs/server.crt"]),
        _record("golem", ["oid=1.3.14.3.2.26"], ["internal/gitid/gitid.go"]),
        # A weakness record is a judgement, not the inventory; it must not
        # add a second hit.
        _record("golem", ["oid=1.3.14.3.2.26"], ["internal/gitid/gitid.go"], kind="weakness"),
    ]
    run = {"cdxgen": {"status": "completed"}, "golem": {"status": "completed"}}
    scores = corpus_score.score_inventory(_inventory_scan(records, run), _labels([SHA1_GO, CERT]))
    cdxgen = scores["producers"]["cdxgen"]
    assert cdxgen["hits"] == 2 and cdxgen["expected"] == 2 and cdxgen["recall"] == 1.0
    golem = scores["producers"]["golem"]
    # golem does not read certificate files, so the universal entry is not
    # one it could have named.
    assert golem["hits"] == 1 and golem["expected"] == 1 and golem["recall"] == 1.0
    # A producer that never ran, or whose pass did not complete, is a reason
    # and never a zero.
    assert scores["producers"]["rusi"]["status"] == "not-assessed"
    assert "no rusi crypto pass" in scores["producers"]["rusi"]["reason"]
    run["kosi"] = {"status": "failed", "reason": "kosi exited 2"}
    scores = corpus_score.score_inventory(_inventory_scan(records, run), _labels([SHA1_GO]))
    assert scores["producers"]["kosi"] == {"status": "failed", "reason": "kosi exited 2"}


def test_an_unattributed_record_never_satisfies_a_file_level_label():
    records = [_record("golem", ["oid=1.3.14.3.2.26"], [])]
    run = {"golem": {"status": "completed"}}
    scores = corpus_score.score_inventory(_inventory_scan(records, run), _labels([SHA1_GO]))
    golem = scores["producers"]["golem"]
    assert golem["hits"] == 0 and golem["recall"] == 0.0
    assert golem["unlocated"] == 1
    # An entry without a file is answered by any record.
    no_file = {k: v for k, v in SHA1_GO.items() if k != "file"}
    scores = corpus_score.score_inventory(_inventory_scan(records, run), _labels([no_file]))
    assert scores["producers"]["golem"]["hits"] == 1
    assert scores["producers"]["golem"]["unlocated"] == 1


def test_a_labelled_file_is_closed_world_for_assets():
    records = [
        _record("golem", ["oid=1.3.14.3.2.26"], ["internal/gitid/gitid.go"]),
        # The label lists SHA-1 for this file; this record names another
        # algorithm in it, a misattribution no control spells out.
        _record("golem", ["oid=2.16.840.1.101.3.4.2.1"], ["internal/gitid/gitid.go"]),
        # A file no label names is not judged.
        _record("golem", ["oid=2.16.840.1.101.3.4.2.1"], ["internal/other/other.go"]),
    ]
    run = {"golem": {"status": "completed"}}
    scores = corpus_score.score_inventory(_inventory_scan(records, run), _labels([SHA1_GO]))
    golem = scores["producers"]["golem"]
    assert golem["hits"] == 1
    assert golem["unexpected"] == 1
    assert golem["unjudged"] == 1
    assert golem["precision"] == 0.5


def test_inventory_counts_one_use_once_and_ignores_records_without_an_asset():
    use = _record("cdxgen", ["oid=1.3.14.3.2.26"], ["internal/gitid/gitid.go"])
    use.locations[0].line = 15
    # cdxgen writes the tree's crypto into every project type's BOM, so the
    # same use arrives once per BOM.
    copies = [use, use, use]
    # cdxgen's plain component occurrences share the producer name but name
    # no crypto asset.
    plain = _record("cdxgen", [], ["internal/gitid/gitid.go"])
    other_line = _record("cdxgen", ["oid=1.3.14.3.2.26"], ["internal/gitid/gitid.go"])
    other_line.locations[0].line = 20
    run = {"cdxgen": {"status": "completed"}}
    scores = corpus_score.score_inventory(
        _inventory_scan([*copies, plain, other_line], run), _labels([SHA1_GO])
    )
    cdxgen = scores["producers"]["cdxgen"]
    assert cdxgen["hits"] == 1 and cdxgen["unexpected"] == 0 and cdxgen["unjudged"] == 0
    assert cdxgen["precision"] == 1.0


def test_a_right_record_in_a_language_the_producer_is_not_credited_with_is_unjudged():
    sha1_rust = {"language": "rust", "asset": "oid=1.3.14.3.2.26", "file": "src/job.rs"}
    records = [_record("golem", ["oid=1.3.14.3.2.26"], ["src/job.rs"])]
    run = {"golem": {"status": "completed"}}
    scores = corpus_score.score_inventory(_inventory_scan(records, run), _labels([sha1_rust]))
    golem = scores["producers"]["golem"]
    assert golem["unexpected"] == 0 and golem["unjudged"] == 1


def test_a_tracked_control_counts_against_precision_without_failing_the_run():
    expected = [
        {
            "category": "crypto",
            "rules": ["CBS-001"],
            "file": "src/hash.js",
            "reason": "MD5 password",
        }
    ]
    tracked = {
        "category": "crypto",
        "file": "src/cache.js",
        "reason": "MD5 as a cache key",
        "trackedBy": "https://github.com/owasp-dep-scan/dep-scan/issues/721",
    }
    quiet = dict(tracked, file="src/other.js")
    findings = [
        _crypto_finding("CBS-001", files=["src/hash.js"]),
        _crypto_finding("CBS-001", files=["src/cache.js"]),
    ]
    scored = corpus_score.score_findings(findings, expected, [tracked, quiet])
    assert scored["forbiddenFired"] == []
    assert [f["trackedBy"] for f in scored["forbiddenFiredTracked"]] == [tracked["trackedBy"]]
    assert scored["trackedControlsQuiet"] == [
        {"reason": quiet["reason"], "trackedBy": quiet["trackedBy"]}
    ]
    assert scored["precision"] == 0.5
    # An untracked control that fires still fails the run.
    untracked = {k: v for k, v in tracked.items() if k != "trackedBy"}
    scored = corpus_score.score_findings(findings, expected, [untracked])
    assert len(scored["forbiddenFired"]) == 1


def test_a_rule_no_class_names_belongs_to_the_producer_its_id_names():
    assert crypto_table.producer_of_rule("PQC-006") == "cdx-audit"
    assert crypto_table.producer_of_rule("DOSAI-CRYPTO-TLS-CERT-VALIDATION-CUSTOM") == "dosai"
    assert crypto_table.producer_of_rule("GOLEM-CRYPTO-TLS-CUSTOM-ROOTS") == "golem"
    assert crypto_table.producer_of_rule("made-up") == ""


def test_inventory_control_fires_on_a_misattributed_asset():
    records = [
        _record("golem", ["oid=1.2.840.113549.2.5"], ["internal/gitid/gitid.go"]),
        _record("golem", ["oid=1.3.14.3.2.26"], ["internal/gitid/gitid.go"]),
    ]
    run = {"golem": {"status": "completed"}}
    scores = corpus_score.score_inventory(
        _inventory_scan(records, run), _labels([SHA1_GO], [NO_MD5])
    )
    assert len(scores["forbiddenFired"]) == 1
    assert scores["forbiddenFired"][0]["producer"] == "golem"
    assert scores["producers"]["golem"]["precision"] == 0.5


def test_inventory_name_fallback_matches_a_plain_named_asset():
    entry = {
        "language": "kotlin",
        "asset": "oid=1.2.840.113549.2.5",
        "name": "MD5",
        "file": "Crypto.kt",
    }
    records = [_record("kosi", ["kind=algorithm;name=MD5"], ["Crypto.kt"])]
    run = {"kosi": {"status": "completed"}}
    scores = corpus_score.score_inventory(_inventory_scan(records, run), _labels([entry]))
    assert scores["producers"]["kosi"]["hits"] == 1
    assert scores["producers"]["kosi"]["recall"] == 1.0


def test_inventory_counts_the_parameter_set_and_function_a_record_states():
    entry = {
        "language": "js",
        "asset": "oid=2.16.840.1.101.3.4.1",
        "name": "AES",
        "file": "src/seal.js",
        "parameterSet": "256",
        "function": "encrypt",
    }
    states = _record(
        "cdxgen",
        ["oid=2.16.840.1.101.3.4.1"],
        ["src/seal.js"],
        attributes={"keySizeBits": "256", "primitive": "block-cipher"},
    )
    run = {"cdxgen": {"status": "completed"}}
    scores = corpus_score.score_inventory(_inventory_scan([states], run), _labels([entry]))
    cdxgen = scores["producers"]["cdxgen"]
    assert cdxgen["parameterSet"] == {"expected": 1, "stated": 1, "correct": 1}
    assert cdxgen["function"] == {"expected": 1, "stated": 1, "correct": 1}
    wrong = _record(
        "cdxgen",
        ["oid=2.16.840.1.101.3.4.1"],
        ["src/seal.js"],
        attributes={"keySizeBits": "128", "primitive": "hash"},
    )
    cdxgen = corpus_score.score_inventory(_inventory_scan([wrong], run), _labels([entry]))[
        "producers"
    ]["cdxgen"]
    assert cdxgen["parameterSet"] == {"expected": 1, "stated": 1, "correct": 0}
    assert cdxgen["function"] == {"expected": 1, "stated": 1, "correct": 0}
    silent = _record("cdxgen", ["oid=2.16.840.1.101.3.4.1"], ["src/seal.js"])
    cdxgen = corpus_score.score_inventory(_inventory_scan([silent], run), _labels([entry]))[
        "producers"
    ]["cdxgen"]
    assert cdxgen["parameterSet"] == {"expected": 1, "stated": 0, "correct": 0}


def test_an_engine_that_did_not_complete_is_not_assessed_in_the_findings_rows():
    entry = {**GO_MD5, "rules": ["GOLEM-CRYPTO-WEAK-MD5"]}
    scored = corpus_score.score_findings([], [entry], [])
    assert scored["byProducer"]["golem"]["recall"] == 0.0
    scan = _inventory_scan([], {"golem": {"status": "failed", "reason": "golem exited 2"}})
    corpus_score.gate_producer_rows(scored, scan)
    assert scored["byProducer"]["golem"] == {"status": "failed", "reason": "golem exited 2"}
    # No block and no finding of the producer: the pass never ran.
    scored = corpus_score.score_findings([], [entry], [])
    corpus_score.gate_producer_rows(scored, _inventory_scan([], {}))
    assert scored["byProducer"]["golem"]["status"] == "not-assessed"


def test_a_floor_on_a_producer_that_did_not_run_is_not_assessed():
    floors = {
        "floors": [
            {"item": "p", "path": "inventory.producers.golem.recall", "minimum": 0.5},
            {"item": "p", "path": "categories.crypto.byProducer.rusi.recall", "minimum": 0.5},
            {"item": "p", "path": "inventory.producers.cdxgen.recall", "minimum": 0.5},
        ]
    }
    score_doc = {
        "items": [
            {
                "item": "p",
                "state": "scored",
                "inventory": {
                    "producers": {
                        "golem": {"status": "not-assessed", "reason": "no golem pass"},
                        "cdxgen": {"status": "completed", "recall": 0.25},
                    }
                },
                "categories": {
                    "crypto": {
                        "byProducer": {"rusi": {"status": "failed", "reason": "rusi failed"}}
                    }
                },
            }
        ]
    }
    violations, not_assessed = corpus_score.floor_outcomes(floors, score_doc)
    assert [v["path"] for v in violations] == ["inventory.producers.cdxgen.recall"]
    assert {n["path"]: n["reason"] for n in not_assessed} == {
        "inventory.producers.golem.recall": "no golem pass",
        "categories.crypto.byProducer.rusi.recall": "rusi failed",
    }


# crypto reach


def _reach_record(producer, file, engine, granularity, reach, presence=None, kind="occurrence"):
    return _record(
        producer,
        [],
        [file],
        kind=kind,
        attributes={
            "crypto:reach": reach,
            "crypto:reachEngine": engine,
            "crypto:reachGranularity": granularity,
            "crypto:presence": presence,
        },
    )


def _reach_labels(entries):
    return {"findings": {"source": "hand", "expected": entries}}


def test_crypto_reach_scores_one_cell_per_engine_and_granularity():
    records = [
        _reach_record("golem", "internal/seal/seal.go", "golem", "package", "likely"),
        _reach_record("dosai", "Server/Weak.cs", "dosai", "record", "likely"),
        _reach_record(
            "rusi",
            "src/hash.rs",
            "rusi",
            "function",
            "unlikely",
            presence="unlikely",
            kind="weakness",
        ),
    ]
    labels = _reach_labels(
        [
            {"category": "crypto", "file": "internal/seal/seal.go", "reach": "handler"},
            {"category": "crypto", "file": "Server/Weak.cs", "reach": "handler"},
            {"category": "crypto", "file": "src/hash.rs", "reach": "dead"},
            {"category": "crypto", "file": "internal/gap/gap.go", "reach": "handler"},
        ]
    )
    scored = corpus_score.score_crypto_reach(_inventory_scan(records, {}), labels)
    assert scored["labels"] == 4
    golem = scored["engines"]["golem:package"]
    assert golem["expected"] == 1 and golem["hits"] == 1 and golem["recall"] == 1.0
    assert golem["reachedPredicted"] == 1
    assert golem["reachedCorrect"] == 1 and golem["precision"] == 1.0
    dosai = scored["engines"]["dosai:record"]
    assert dosai["hits"] == 1 and dosai["precision"] == 1.0
    # A weakness record carries the join's answer as well as an occurrence.
    rusi = scored["engines"]["rusi:function"]
    assert rusi["hits"] == 1 and rusi["reachedPredicted"] == 0
    # No engine answered the fourth file, and no answer is not a wrong
    # answer: it is counted apart with its file.
    assert scored["unanswered"] == ["internal/gap/gap.go"]


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
def test_two_records_of_one_file_score_the_same_whatever_their_order(order):
    """The TlsClient.cs shape: dosai answers likely on the finding and
    unlikely (dead) on a second record of the same file. The file's answer is
    the strongest reach, so the label scores the same in either order."""
    records = [
        _reach_record("dosai", "TlsClient.cs", "dosai", "record", "likely", kind="weakness"),
        _reach_record("dosai", "TlsClient.cs", "dosai", "record", "unlikely", presence="unlikely"),
    ]
    records = [records[i] for i in order]
    labels = _reach_labels(
        [
            {"category": "crypto", "file": "TlsClient.cs", "reach": "handler"},
        ]
    )
    scored = corpus_score.score_crypto_reach(_inventory_scan(records, {}), labels)
    cell = scored["engines"]["dosai:record"]
    assert cell["hits"] == 1 and cell["recall"] == 1.0
    assert cell["reachedPredicted"] == 1 and cell["reachedCorrect"] == 1
    test_labels = _reach_labels([{"category": "crypto", "file": "TlsClient.cs", "reach": "test"}])
    unshipped = corpus_score.score_crypto_reach(_inventory_scan(records, {}), test_labels)
    assert unshipped["engines"]["dosai:record"]["hits"] == 0


def test_a_reached_answer_on_a_test_label_misses_recall_and_precision():
    records = [_reach_record("golem", "internal/check/check.go", "golem", "package", "likely")]
    labels = _reach_labels(
        [{"category": "crypto", "file": "internal/check/check.go", "reach": "test"}]
    )
    scored = corpus_score.score_crypto_reach(_inventory_scan(records, {}), labels)
    golem = scored["engines"]["golem:package"]
    assert golem["expected"] == 1 and golem["hits"] == 0 and golem["recall"] == 0.0
    assert golem["reachedPredicted"] == 1
    assert golem["reachedCorrect"] == 0 and golem["precision"] == 0.0


def test_an_answer_from_a_producer_that_does_not_read_the_language_is_not_scored():
    # golem reads Go only, so its answer on a Java file is not an answer
    # the cell can carry; kosi's is, and it is the only one scored.
    records = [
        _reach_record("golem", "app/Handler.java", "golem", "package", "likely"),
        _reach_record("kosi", "app/Handler.java", "kosi", "function", "likely"),
    ]
    labels = _reach_labels(
        [{"category": "crypto", "file": "app/Handler.java", "reach": "handler"}]
    )
    scored = corpus_score.score_crypto_reach(_inventory_scan(records, {}), labels)
    assert list(scored["engines"]) == ["kosi:function"]
    assert scored["engines"]["kosi:function"]["hits"] == 1
    assert scored["unanswered"] == []
    # With no reading producer behind an answer the label is counted apart.
    scored = corpus_score.score_crypto_reach(_inventory_scan(records[:1], {}), labels)
    assert scored["engines"] == {}
    assert scored["unanswered"] == ["app/Handler.java"]


def test_a_test_label_reads_presence_and_a_dead_label_reads_reach():
    # One file answers both ways, the other only says the reach answer,
    # which is enough for a dead label but not for a test label.
    records = [
        _reach_record(
            "golem", "internal/t1/t1.go", "golem", "package", "unlikely", presence="unlikely"
        ),
        _reach_record("golem", "internal/t2/t2.go", "golem", "package", "unlikely"),
    ]
    labels = _reach_labels(
        [
            {"category": "crypto", "file": "internal/t1/t1.go", "reach": "test"},
            {"category": "crypto", "file": "internal/t1/t1.go", "reach": "dead"},
            {"category": "crypto", "file": "internal/t2/t2.go", "reach": "test"},
        ]
    )
    scored = corpus_score.score_crypto_reach(_inventory_scan(records, {}), labels)
    golem = scored["engines"]["golem:package"]
    assert golem["expected"] == 3
    assert golem["hits"] == 2 and golem["recall"] == round(2 / 3, 4)


def test_a_package_answer_covers_a_labelled_sibling_file():
    # golem reports the package on the file of its own finding; the label
    # names a sibling file of the same package, which the package answer
    # covers. A function answer stays where it was given.
    records = [
        _reach_record("golem", "internal/tls/server.go", "golem", "package", "likely"),
        _reach_record("rusi", "src/flow.rs", "rusi", "function", "likely"),
    ]
    labels = _reach_labels(
        [
            {"category": "crypto", "file": "internal/tls/tls.go", "reach": "handler"},
            {"category": "crypto", "file": "src/other.rs", "reach": "handler"},
        ]
    )
    scored = corpus_score.score_crypto_reach(_inventory_scan(records, {}), labels)
    golem = scored["engines"]["golem:package"]
    assert golem["expected"] == 1 and golem["hits"] == 1 and golem["recall"] == 1.0
    # A function answer covers only its own file, so the sibling is apart.
    assert scored["unanswered"] == ["src/other.rs"]
    assert "rusi:function" not in scored["engines"]


def test_score_item_wires_crypto_reach_from_reach_labels(monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    records = [_reach_record("golem", "internal/seal/seal.go", "golem", "package", "likely")]
    result = _result_with_stages([{"name": "matching", "status": "completed"}], findings=[])

    def _scan(labels):
        scan = corpus_score.ItemScan(
            {"name": "t", "kind": "fixture", "scan": {"types": ["go"], "args": []}}, result
        )
        scan.__dict__["evidence"] = records
        return corpus_score.score_item(scan, labels)

    entry = _scan(
        _reach_labels(
            [{"category": "crypto", "file": "internal/seal/seal.go", "reach": "handler"}]
        )
    )
    assert entry["cryptoReach"]["engines"]["golem:package"]["recall"] == 1.0
    # Labels without reach entries add no cryptoReach section.
    entry = _scan(
        {"findings": {"source": "hand", "expected": [{"category": "crypto", "file": "a.go"}]}}
    )
    assert "cryptoReach" not in entry


def _scan(stages, findings=None, types=("js",)):
    return corpus_score.ItemScan(
        {"name": "t", "kind": "fixture", "scan": {"types": list(types), "args": []}},
        _result_with_stages(stages, findings=findings, reports_dir=REPO_ROOT),
    )


def test_one_skipped_type_does_not_blank_a_category_another_type_assessed():
    scan = _scan(
        [
            {"name": "risk", "projectType": "github", "status": "skipped", "reason": "no audit"},
            {"name": "risk", "projectType": "python", "status": "completed"},
        ],
        findings=[_finding("supply-chain", "PKG-011", ["pkg:pypi/requests-git-fixture@1.0"])],
        types=("github", "python"),
    )
    labels = {
        "findings": {
            "source": "hand",
            "expected": [
                {
                    "category": "supply-chain",
                    "purl": "pkg:pypi/requests-git-fixture",
                    "rules": ["PKG-011"],
                }
            ],
        }
    }
    supply = corpus_score.score_categories(scan, labels)["supply-chain"]
    assert supply["status"] == "assessed"
    assert supply["recall"] == 1.0
    assert supply["notAssessedTypes"] == [
        {"projectType": "github", "stage": "risk", "status": "skipped", "reason": "no audit"}
    ]


def test_category_is_not_assessed_when_every_type_skipped_it():
    scan = _scan(
        [
            {"name": "risk", "projectType": "github", "status": "skipped", "reason": "a"},
            {"name": "risk", "projectType": "python", "status": "failed", "reason": "b"},
        ],
        types=("github", "python"),
    )
    supply = corpus_score.score_categories(scan, {})["supply-chain"]
    assert supply["status"] == "not-assessed"
    assert supply["reason"] == "github: a; python: b"


def test_one_failed_inventory_does_not_blank_the_item():
    stages = [
        {"name": "inventory", "projectType": "go", "status": "completed"},
        {"name": "inventory", "projectType": "binary", "status": "failed", "reason": "blint"},
    ]
    assert corpus_score.inventory_failed(_scan(stages, types=("go", "binary"))) is None
    stages[0]["status"] = "failed"
    assert corpus_score.inventory_failed(_scan(stages, types=("go", "binary")))


def test_failed_binary_review_is_not_assessed_not_a_miss():
    scan = _scan(
        [{"name": "binary-review", "status": "failed", "reason": "blint crashed"}],
        types=("binary",),
    )
    labels = {
        "findings": {
            "source": "fixture",
            "expected": [
                {
                    "category": "binary-hardening",
                    "purl": "pkg:generic/binary-unprotected",
                    "rules": ["CHECK_CANARY"],
                }
            ],
        }
    }
    entry = corpus_score.score_categories(scan, labels)["binary-hardening"]
    assert entry["status"] == "not-assessed"
    assert entry["recall"] is None


def _binary_scan_with_blint_entry(status):
    scan = _scan([], types=("binary",))
    scan.result.manifest["analyzers"] = [
        {"name": "blint", "capability": "binary", "projectType": "binary", "status": status}
    ]
    return scan


_BINARY_LABELS = {
    "findings": {
        "source": "fixture",
        "expected": [
            {
                "category": "binary-hardening",
                "purl": "pkg:generic/binary-unprotected",
                "rules": ["CHECK_CANARY"],
            }
        ],
    }
}


def test_a_failed_blint_entry_leaves_binary_hardening_not_assessed():
    entry = corpus_score.score_categories(_binary_scan_with_blint_entry("failed"), _BINARY_LABELS)[
        "binary-hardening"
    ]
    assert entry["status"] == "not-assessed"
    assert entry["recall"] is None


def test_a_completed_blint_entry_scores_binary_hardening():
    """Positive control for the test above: the same scan with a completed
    blint entry is scored, so the expected finding counts as a miss."""
    entry = corpus_score.score_categories(
        _binary_scan_with_blint_entry("completed"), _BINARY_LABELS
    )["binary-hardening"]
    assert entry["status"] != "not-assessed"
    assert entry["recall"] == 0


def test_a_memory_safety_entry_the_inventory_never_ran_is_not_assessed():
    """A C tree with no package manifest: the inventory skipped the type,
    so no memory-safety stage is recorded and the analyzer entry is
    not assessed. The category is not assessed with that reason, never a
    recall of zero."""
    scan = _scan(
        [{"name": "inventory", "projectType": "c", "status": "skipped", "reason": "empty"}],
        types=("c",),
    )
    scan.result.manifest["analyzers"] = [
        {
            "name": "memory-safety",
            "projectType": "c",
            "status": "not-assessed",
            "reason": "the inventory produced nothing to analyze",
        }
    ]
    labels_path = os.path.join(REPO_ROOT, "contrib", "corpus", "labels", "ms-c-fixture.json")
    with open(labels_path, encoding="utf-8") as fp:
        labels = json.load(fp)
    entry = corpus_score.score_categories(scan, labels)["memory-safety"]
    assert entry["status"] == "not-assessed"
    assert entry["reason"] == "c: the inventory produced nothing to analyze"
    assert entry["recall"] is None


def _located(category, rule, purls, *files) -> dict:
    finding: dict = _finding(category, rule, purls)
    finding["locations"] = [{"file": file, "line": 1} for file in files]
    return finding


def test_a_label_names_a_finding_in_the_project_source_by_file():
    with open(
        os.path.join(REPO_ROOT, "contrib", "corpus", "labels", "ms-c-fixture.json"),
        encoding="utf-8",
    ) as fp:
        section = json.load(fp)["findings"]
    findings = [
        _located("memory-safety", "MS-ALLOC-001", [], "src/double_free.c"),
        _located("memory-safety", "MS-ALLOC-001", [], "src/double_free.c"),
        _located("memory-safety", "MS-ALLOC-002", [], "src/use_after_free.c"),
        # The right rule in the wrong file is no hit.
        _located("memory-safety", "MS-BOUND-002", [], "src/use_after_free.c"),
    ]
    scored = corpus_score.score_findings(findings, section["expected"], section["forbidden"])
    assert scored["hits"] == 2
    assert [entry["file"] for entry in scored["missed"]] == ["src/oob_write.c"]
    assert scored["forbiddenFired"] == []
    # A finding in a negative-control file fires the control and is unexpected.
    findings.append(_located("memory-safety", "MS-ALLOC-008", [], "negative/freed_once.c"))
    scored = corpus_score.score_findings(findings, section["expected"], section["forbidden"])
    assert [f["rule"] for f in scored["forbiddenFired"]] == ["MS-ALLOC-008"]
    assert scored["unexpected"] == 1
    assert scored["precision"] == round(2 / 3, 4)


def test_a_boundary_label_needs_the_purl_and_the_file():
    with open(
        os.path.join(REPO_ROOT, "contrib", "corpus", "labels", "ms-go-fixture.json"),
        encoding="utf-8",
    ) as fp:
        section = json.load(fp)["findings"]
    root = "pkg:golang/example.com/ms-go-fixture"
    nativedep = "pkg:golang/example.com/ms-go-fixture/nativedep@v0.1.0"
    findings = [
        _located("memory-safety", "MS-BOUNDARY-GOLEM", [root], "main.go"),
        # The dependency's finding located in the root's file is no hit.
        _located("memory-safety", "MS-BOUNDARY-GOLEM", [nativedep], "main.go"),
    ]
    scored = corpus_score.score_findings(findings, section["expected"], section["forbidden"])
    assert scored["hits"] == 1
    findings[1]["locations"].append({"file": "nativedep/shim.go", "line": 24})
    scored = corpus_score.score_findings(findings, section["expected"], section["forbidden"])
    assert scored["recall"] == 1.0
    assert scored["forbiddenFired"] == []
    findings.append(_located("memory-safety", "MS-BOUNDARY-RUSI", ["pkg:cargo/x@1"], "x.rs"))
    scored = corpus_score.score_findings(findings, section["expected"], section["forbidden"])
    assert [f["rule"] for f in scored["forbiddenFired"]] == ["MS-BOUNDARY-RUSI"]


def test_failed_matching_leaves_malware_not_assessed():
    scan = _scan([{"name": "matching", "status": "failed", "reason": "no database"}])
    with open(
        os.path.join(REPO_ROOT, "contrib", "corpus", "labels", "malware-fixture.json"),
        encoding="utf-8",
    ) as fp:
        labels = json.load(fp)
    categories = corpus_score.score_categories(scan, labels)
    assert categories["malware"]["status"] == "not-assessed"
    assert categories["vulnerability"]["status"] == "not-assessed"


def test_malware_fixture_control_fires_on_a_malware_finding():
    with open(
        os.path.join(REPO_ROOT, "contrib", "corpus", "labels", "malware-fixture.json"),
        encoding="utf-8",
    ) as fp:
        section = json.load(fp)["findings"]
    findings = [
        _finding("malware", "MAL-2024-1000", ["pkg:npm/custom-solutions@20.8.9"]),
        _finding("malware", "MAL-2099-1", ["pkg:npm/left-pad@1.3.0"]),
    ]
    scored = corpus_score.score_findings(findings, section["expected"], section["forbidden"])
    assert scored["recall"] == 1.0
    assert [f["rule"] for f in scored["forbiddenFired"]] == ["MAL-2099-1"]


def _scan_dir_corpus(tmp_path, labels, floors=None):
    """A one-item corpus over a copy of test/data/scan-directory, scored in
    scan-dir mode: the manifest, the label file, the scans root and the
    floors file, all built here."""
    import shutil

    item = {
        "name": "scan-fixture",
        "description": "The committed scan directory of the API tests.",
        "source": "fixture:scan-fixture",
        "sha256": "0" * 64,
        "license": "Apache-2.0",
        "storage": {"kind": "fixture"},
        "kind": "fixture",
        "scan": {"types": ["bom"], "args": []},
        "labels": "labels/scan-fixture.json",
        "subset": "ci",
    }
    (tmp_path / "labels").mkdir()
    (tmp_path / "labels" / "scan-fixture.json").write_text(
        json.dumps({"item": "scan-fixture", **labels}), encoding="utf-8"
    )
    manifest = tmp_path / "depscan.corpus.json"
    manifest.write_text(json.dumps({"schemaVersion": 1, "items": [item]}), encoding="utf-8")
    shutil.copytree(
        os.path.join(REPO_ROOT, "test", "data", "scan-directory"),
        tmp_path / "scans" / "scan-fixture",
    )
    argv = ["--manifest", str(manifest), "--scan-dir", str(tmp_path / "scans")]
    argv += ["--output", str(tmp_path / "out")]
    if floors is not None:
        (tmp_path / "floors.json").write_text(json.dumps(floors), encoding="utf-8")
        argv += ["--floors", str(tmp_path / "floors.json")]
    return argv


REQUESTS_EXPECTED = {
    "category": "vulnerability",
    "purl": "pkg:pypi/requests",
    "rules": ["CVE-2024-1111"],
    "citation": "the fixture BOM declares requests 2.32.1",
}


def _validate_score(path):
    import jsonschema

    with open(
        os.path.join(REPO_ROOT, "contrib", "corpus", "depscan-score.schema.json"),
        encoding="utf-8",
    ) as fp:
        schema = json.load(fp)
    with open(path, encoding="utf-8") as fp:
        jsonschema.validate(json.load(fp), schema)


def test_written_score_validates_against_its_schema(tmp_path):
    # The item labels findings only, so it has no reachability section, and
    # the two-manifests join over a scan without the package is partial.
    labels = {
        "findings": {"source": "hand", "expected": [REQUESTS_EXPECTED]},
        "joins": {
            "two-manifests": {
                "source": "hand",
                "package": "pkg:npm/ms",
                "versions": ["1.0.0", "2.0.0"],
                "citation": "a:1",
            }
        },
    }
    argv = _scan_dir_corpus(tmp_path, labels)
    assert corpus_score.main(argv) == 0
    _validate_score(tmp_path / "out" / "score.json")
    entry = json.loads((tmp_path / "out" / "score.json").read_text(encoding="utf-8"))["items"][0]
    assert entry["state"] == "scored"
    assert entry["categories"]["vulnerability"]["recall"] == 1.0
    assert "reachability" not in entry


def test_a_numeric_drop_below_a_floor_exits_1(tmp_path):
    labels = {
        "findings": {
            "source": "hand",
            "expected": [
                REQUESTS_EXPECTED,
                {**REQUESTS_EXPECTED, "purl": "pkg:pypi/urllib3", "rules": ["CVE-1"]},
            ],
        }
    }
    floors = {
        "commit": "0" * 40,
        "floors": [
            {"item": "scan-fixture", "path": "categories.vulnerability.recall", "minimum": 1.0}
        ],
    }
    assert corpus_score.main(_scan_dir_corpus(tmp_path, labels, floors)) == 1
    _validate_score(tmp_path / "out" / "score.json")
    score = json.loads((tmp_path / "out" / "score.json").read_text(encoding="utf-8"))
    assert score["summary"]["floors"]["violations"][0]["value"] == 0.5


def test_a_fired_negative_control_exits_1(tmp_path):
    labels = {
        "findings": {
            "source": "hand",
            "forbidden": [
                {
                    "category": "vulnerability",
                    "purl": "pkg:pypi/requests@2.32.1",
                    "reason": "the control",
                }
            ],
        }
    }
    floors = {"commit": "0" * 40, "floors": []}
    assert corpus_score.main(_scan_dir_corpus(tmp_path, labels, floors)) == 1
    score = json.loads((tmp_path / "out" / "score.json").read_text(encoding="utf-8"))
    fired = score["summary"]["forbiddenFired"]
    assert fired[0]["id"].startswith("dsf1:")


def test_unexpected_findings_carry_their_id():
    forbidden = [{"category": "supply-chain", "purl": "pkg:npm/left-pad@1.3.0", "rules": ["X"]}]
    findings = [_finding("supply-chain", "INT-026", [_purl("left-pad", "1.3.0")])]
    scored = corpus_score.score_findings(findings, [], forbidden)
    assert scored["unexpectedFindings"][0]["id"] == "dsf1:x"


def test_usage_errors_exit_2(tmp_path, capsys):
    argv = _scan_dir_corpus(tmp_path, {"findings": {"source": "hand"}})
    assert corpus_score.main(argv + ["--items", "nope"]) == 2
    assert "nope" in capsys.readouterr().err
    assert corpus_score.main(argv + ["--floors", str(tmp_path / "missing.json")]) == 2
    assert "floors" in capsys.readouterr().err


def test_schema_ids_follow_the_repository_convention():
    here = os.path.join(REPO_ROOT, "contrib", "corpus")
    # The repository's form: the file name without "depscan-", then the
    # major version, as analysis_lib.findings.schemas documents.
    for name in ("corpus", "labels", "score"):
        with open(os.path.join(here, f"depscan-{name}.schema.json"), encoding="utf-8") as fp:
            assert json.load(fp)["$id"] == f"urn:owasp:depscan:schema:{name}:1"


def _labels_validator():
    from contrib.corpus.schema_validation import corpus_validator

    return corpus_validator("depscan-labels.schema.json")


def test_misspelt_join_keys_are_refused_by_schema():
    import jsonschema

    document = {
        "item": "t",
        "joins": {"route-package": {"source": "hand", "rotues": []}},
    }
    with pytest.raises(jsonschema.ValidationError):
        _labels_validator().validate(document)
    document = {"item": "t", "joins": {"route-packages": {"source": "hand"}}}
    with pytest.raises(jsonschema.ValidationError):
        _labels_validator().validate(document)


def test_hand_labels_need_citations():
    import jsonschema

    expected = {"category": "vulnerability", "purl": "pkg:npm/x", "rules": ["C"]}
    document = {"item": "t", "findings": {"source": "hand", "expected": [expected]}}
    with pytest.raises(jsonschema.ValidationError):
        _labels_validator().validate(document)
    route = {"path": "/a", "method": "GET", "packages": []}
    document = {"item": "t", "joins": {"route-package": {"source": "hand", "routes": [route]}}}
    with pytest.raises(jsonschema.ValidationError):
        _labels_validator().validate(document)
    document = {"item": "t", "joins": {"two-producers": {"source": "hand", "package": "pkg:a/b"}}}
    with pytest.raises(jsonschema.ValidationError):
        _labels_validator().validate(document)


def test_unmapped_names_count_as_recall_misses():
    used = corpus_score.label_keys(["pkg:npm/lodash", "pkg:npm/express"])
    reached = corpus_score.keys_of(["pkg:npm/lodash@4.17.21", "pkg:npm/express@4.19.2"])
    scores = corpus_score.score_purl_set(reached, used, set(), unmapped_used=2)
    assert scores["recall"] == 0.5
    assert scores["unmappedUsed"] == 2
    assert scores["precision"] == 1.0


def test_pypi_names_compare_under_pep_503():
    assert corpus_score.label_keys(["pkg:pypi/flask-sqlalchemy"]) & corpus_score.keys_of(
        ["pkg:pypi/Flask_SQLAlchemy@3.1.1"]
    )


def test_paths_default_to_the_user_cache_and_there_is_no_timeout(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    args = corpus_score.parse_args([])
    for root in (args.scans_root, args.corpus_root, args.testdata_root):
        assert root.startswith(str(tmp_path / "depscan" / "corpus"))
    # The budget was checked only after a scan finished; the option is gone.
    with pytest.raises(SystemExit):
        corpus_score.parse_args(["--timeout", "10"])


def test_fixture_copies_never_land_inside_the_checkout():
    item = {
        "name": "malware-fixture",
        "source": "fixture:malware-fixture",
        "sha256": corpus_score.fixture_digest(
            os.path.join(REPO_ROOT, "contrib", "corpus", "fixtures", "malware-fixture")
        ),
    }
    payload, reason = corpus_inputs.resolve_fixture(item, os.path.join(REPO_ROOT, "corpus-scans"))
    assert payload is None and reason is not None
    assert "inside the dep-scan checkout" in reason


FIXTURES = os.path.join(REPO_ROOT, "contrib", "corpus", "fixtures")


def test_every_committed_fixture_matches_its_manifest_digest():
    with open(
        os.path.join(REPO_ROOT, "contrib", "corpus", "depscan.corpus.json"), encoding="utf-8"
    ) as fp:
        items = [i for i in json.load(fp)["items"] if i["source"].startswith("fixture:")]
    assert items
    for item in items:
        directory = os.path.join(FIXTURES, item["source"].split(":", 1)[1])
        assert corpus_score.fixture_digest(directory) == item["sha256"], item["name"]


def test_every_fixture_is_checked_out_without_line_ending_conversion():
    import subprocess

    files = subprocess.run(
        ["git", "-C", REPO_ROOT, "ls-files", "contrib/corpus/fixtures"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    attrs = subprocess.run(
        ["git", "-C", REPO_ROOT, "check-attr", "text", "--", *files],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    assert attrs and all(line.endswith(": text: unset") for line in attrs)


def test_ignored_and_generated_files_do_not_change_a_fixture_digest(tmp_path):
    import shutil

    copy = tmp_path / "binary-hardening-fixture"
    shutil.copytree(os.path.join(FIXTURES, "binary-hardening-fixture"), copy)
    before = corpus_score.fixture_digest(str(copy))
    (copy / "binary-protected").write_bytes(b"\x7fELF")
    (copy / ".DS_Store").write_bytes(b"x")
    (copy / "node_modules").mkdir()
    (copy / "node_modules" / "x.js").write_text("x", encoding="utf-8")
    assert corpus_score.fixture_digest(str(copy)) == before
    (copy / "src" / "vulnerable.c").write_text("int main(void){return 0;}", encoding="utf-8")
    assert corpus_score.fixture_digest(str(copy)) != before


def _fixture_item(name, **extra):
    return {
        "name": name,
        "source": f"fixture:{name}",
        "sha256": corpus_score.fixture_digest(os.path.join(FIXTURES, name)),
        **extra,
    }


def test_a_failed_fixture_build_is_not_assessed_with_its_reason(tmp_path, monkeypatch):
    monkeypatch.setenv("CC", "no-such-compiler-on-path")
    item = _fixture_item("binary-hardening-fixture", build="build.sh")
    payload, reason = corpus_inputs.resolve_fixture(item, str(tmp_path))
    assert payload is None and reason is not None
    assert "build.sh" in reason
    assert ("no C compiler" in reason) or ("Linux C compiler" in reason)


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or not __import__("shutil").which("cc"),
    reason="the fixture builds ELF binaries with a Linux C compiler",
)
def test_the_binary_fixture_builds_in_the_copy_only(tmp_path):
    item = _fixture_item("binary-hardening-fixture", build="build.sh")
    payload, reason = corpus_inputs.resolve_fixture(item, str(tmp_path))
    assert reason is None and payload is not None
    for name in ("binary-protected", "binary-unprotected"):
        with open(os.path.join(payload, name), "rb") as fp:
            assert fp.read(4) == b"\x7fELF"
        assert not os.path.exists(os.path.join(FIXTURES, "binary-hardening-fixture", name))


def test_a_join_no_producer_feeds_is_a_gap_without_a_scan(tmp_path):
    item = {
        "name": "tracebom-fixture",
        "kind": "fixture",
        "notProduced": {"join": "component-runtime", "reason": "no capture names a component"},
    }
    entry = corpus_score.score_one(
        item,
        {"item": "tracebom-fixture"},
        corpus_score.parse_args(["--scans-root", str(tmp_path)]),
    )
    assert entry["state"] == "not-assessed"
    assert entry["joins"]["component-runtime"]["outcome"] == "gap"
    assert not os.listdir(tmp_path)


def test_a_scans_root_on_another_drive_is_outside_the_checkout(tmp_path, monkeypatch):
    # On Windows, commonpath raises when the scans root and the checkout sit
    # on different drives; that is outside the checkout, not a crash.
    def other_drive(paths):
        raise ValueError("Paths don't have the same drive")

    monkeypatch.setattr(corpus_inputs.os.path, "commonpath", other_drive)
    payload, reason = corpus_inputs.resolve_fixture(
        _fixture_item("malware-fixture"), str(tmp_path)
    )
    assert reason is None and payload is not None
    assert os.path.isdir(payload)


def test_a_fixture_build_without_bash_is_not_assessed(tmp_path, monkeypatch):
    real_which = corpus_inputs.shutil.which
    monkeypatch.setattr(
        corpus_inputs.shutil, "which", lambda name: None if name == "bash" else real_which(name)
    )
    item = _fixture_item("binary-hardening-fixture", build="build.sh")
    payload, reason = corpus_inputs.resolve_fixture(item, str(tmp_path))
    assert payload is None and reason is not None
    assert "bash is not on PATH" in reason


def test_a_host_without_git_leaves_repository_items_not_assessed(tmp_path, monkeypatch):
    def no_git(*args, **kwargs):
        raise FileNotFoundError(2, "No such file or directory", "git")

    monkeypatch.setattr(corpus_inputs.subprocess, "run", no_git)
    assert corpus_inputs.git(str(tmp_path), "rev-parse", "HEAD").returncode != 0
    monkeypatch.setattr(corpus_inputs.shutil, "which", lambda name: None)
    item = {"name": "x", "source": "https://example.invalid/x.git@" + "0" * 40}
    payload, reason = corpus_inputs.resolve_repository(item, str(tmp_path), fetch=True)
    assert payload is None and reason is not None
    assert "git is not on PATH" in reason


def test_an_item_that_raises_is_an_error_entry_not_a_crash(tmp_path, monkeypatch):
    argv = _scan_dir_corpus(tmp_path, {"findings": {"source": "hand", "expected": []}})

    def broken(item, labels, args):
        raise FileNotFoundError(2, "No such file or directory", "bash")

    monkeypatch.setattr(corpus_score, "score_one", broken)
    assert corpus_score.main(argv) == 0
    _validate_score(tmp_path / "out" / "score.json")
    score = json.loads((tmp_path / "out" / "score.json").read_text(encoding="utf-8"))
    assert score["items"][0]["state"] == "error"
    assert "FileNotFoundError" in score["items"][0]["reason"]
    assert score["summary"]["errors"] == 1
    assert "| scan-fixture | error |" in (tmp_path / "out" / "score.md").read_text(
        encoding="utf-8"
    )


def test_items_with_floors_check_only_the_selected_items_floors(tmp_path):
    floors = {
        "commit": "0" * 40,
        "floors": [
            {"item": "scan-fixture", "path": "categories.vulnerability.recall", "minimum": 1.0},
            {"item": "other-item", "path": "categories.malware.recall", "minimum": 1.0},
        ],
    }
    labels = {"findings": {"source": "hand", "expected": [REQUESTS_EXPECTED]}}
    argv = _scan_dir_corpus(tmp_path, labels, floors)
    assert corpus_score.main(argv + ["--items", "scan-fixture"]) == 0
    _validate_score(tmp_path / "out" / "score.json")
    summary = json.loads((tmp_path / "out" / "score.json").read_text(encoding="utf-8"))["summary"]
    assert summary["floors"]["checked"] == 1
    assert summary["floors"]["skipped"] == 1
    assert summary["floors"]["violations"] == []


def test_a_version_holding_a_slash_splits_off_the_key():
    for purl in (
        "pkg:github/actions/checkout@refs/heads/main",
        "pkg:github/actions/checkout@refs%2Fheads%2Fmain",
    ):
        assert corpus_score.split_purl(purl) == ("pkg:github/actions/checkout", "refs/heads/main")
        assert corpus_score.label_key("pkg:github/actions/checkout") in corpus_score.keys_of(
            [purl]
        )
    assert corpus_score.split_purl("pkg:github/actions/checkout@release/v1")[1] == "release/v1"
    assert corpus_score.split_purl("pkg:npm/%40babel/core@7.1.0") == (
        "pkg:npm/@babel/core",
        "7.1.0",
    )
    assert corpus_score.split_purl("pkg:npm/@babel/core") == ("pkg:npm/@babel/core", None)
    assert corpus_score.split_purl("pkg:pypi/Flask_SQLAlchemy@3.1.1") == (
        "pkg:pypi/flask-sqlalchemy",
        "3.1.1",
    )


def test_the_table_prints_a_dash_for_a_rate_nothing_was_labelled_for():
    entry = {
        "item": "t",
        "state": "scored",
        "categories": {
            "malware": {"status": "assessed", "recall": 0.0, "precision": None},
            "vulnerability": {"status": "assessed", "recall": None, "precision": None},
        },
        "joins": {},
    }
    table = corpus_score.render_markdown({"items": [entry]})
    assert "None" not in table
    assert "malware: 0.0/-; vulnerability: -/-" in table


def test_a_run_profile_applies_to_items_that_name_none(tmp_path):
    item = {"name": "x", "scan": {"types": ["js"], "args": []}}
    options, resolution = corpus_score.build_scan_options(item, tmp_path, str(tmp_path), "offline")
    assert resolution.options["scan_profile"] == "offline"
    assert options.vdb_offline is True
    named = {"name": "y", "scan": {"types": ["python"], "args": ["--profile", "ci"]}}
    _, resolution = corpus_score.build_scan_options(named, tmp_path, str(tmp_path), "offline")
    assert resolution.options["scan_profile"] == "ci"
    assert corpus_score.parse_args(["--profile", "offline"]).profile == "offline"


def test_a_crlf_checkout_of_a_fixture_keeps_its_digest(tmp_path):
    # A Windows checkout with core.autocrlf and a stale index can hold CRLF
    # copies of the LF files the digest was taken over.
    import shutil

    copy = tmp_path / "supply-chain-fixture"
    shutil.copytree(os.path.join(FIXTURES, "supply-chain-fixture"), copy)
    before = corpus_score.fixture_digest(str(copy))
    for path in copy.rglob("*"):
        if path.is_file():
            lf = path.read_bytes().replace(b"\r\n", b"\n")
            path.write_bytes(lf.replace(b"\n", b"\r\n"))
    assert corpus_score.fixture_digest(str(copy)) == before
    payload, reason = corpus_inputs.resolve_fixture(
        _fixture_item("supply-chain-fixture", sha256=before), str(tmp_path / "scans")
    )
    assert reason is None and payload is not None
    with open(os.path.join(payload, "requirements.txt"), "rb") as fp:
        assert b"\r\n" not in fp.read()


@pytest.mark.parametrize(
    "launcher",
    [r"C:\Windows\System32\bash.exe", r"C:\Users\u\AppData\Local\Microsoft\WindowsApps\bash.exe"],
)
def test_the_wsl_launcher_is_not_a_bash_for_the_fixture_build(tmp_path, monkeypatch, launcher):
    monkeypatch.setattr(corpus_inputs.shutil, "which", lambda name: launcher)
    item = _fixture_item("binary-hardening-fixture", build="build.sh")
    payload, reason = corpus_inputs.resolve_fixture(item, str(tmp_path))
    assert payload is None and reason is not None
    assert "Linux C compiler" in reason and "WSL" in reason


def test_a_failed_build_never_puts_nul_bytes_in_its_reason(tmp_path, monkeypatch):
    import subprocess

    monkeypatch.setattr(corpus_inputs.shutil, "which", lambda name: "/usr/bin/bash")
    for stderr in ("\x00".encode("utf-16-le"), "no WSL distribution\n".encode("utf-16-le")):
        monkeypatch.setattr(
            corpus_inputs.subprocess,
            "run",
            lambda *a, stderr=stderr, **k: subprocess.CompletedProcess(a, 1, b"", stderr),
        )
        item = _fixture_item("binary-hardening-fixture", build="build.sh")
        payload, reason = corpus_inputs.resolve_fixture(item, str(tmp_path))
        assert payload is None and reason is not None
        assert "\x00" not in reason
    assert reason.endswith("no WSL distribution")


def test_reach_assessed_share_counts_only_graded_categories():
    """Supply-chain findings carry no reach axis, so they never dilute an
    ecosystem's share; a vulnerability graded not_assessed counts against
    it."""

    def finding(category, purl, reach=None):
        entry = {"category": category, "components": [purl]}
        if reach:
            entry["exploitability"] = {"axes": {"reach": reach}}
        return entry

    shares = corpus_score.reach_assessed_share(
        [
            finding("vulnerability", "pkg:npm/a@1", "unknown"),
            finding("vulnerability", "pkg:npm/b@1", "not_assessed"),
            finding("malware", "pkg:npm/c@1", "likely"),
            finding("supply-chain", "pkg:npm/d@1"),
            finding("supply-chain", "pkg:cargo/e@1"),
        ]
    )
    assert shares == {"npm": {"findings": 3, "share": corpus_score.rate(2, 3)}}
