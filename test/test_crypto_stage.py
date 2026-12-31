"""What the crypto stage reads for one project type, and what it credits.

The engines and dosai are replaced by recorders in these tests, each with a
positive control that proves it was called (or, for a negative case, that
the stage reached the point where it would have called it). The reports the
stubs return are the recorded producer outputs under
``packages/analysis-lib/tests/data/crypto``.
"""

import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from xbom_lib import dosai as dosai_mod

from depscan.lib import crypto_inventory as inventory

DATA = Path(__file__).resolve().parent.parent / "packages/analysis-lib/tests/data/crypto"


def _recorded(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def _ctx(tmp_path, tree, options=None, **args):
    reports = tmp_path / "reports"
    reports.mkdir(exist_ok=True)
    return SimpleNamespace(
        reports_dir=str(reports),
        source_root=str(tree) if tree is not None else None,
        src_dir=str(tree) if tree is not None else None,
        depscan_options=options or {},
        crypto_dosai_trees={},
        args=SimpleNamespace(bom=None, bom_dir=None, search_purl=None, **args),
    )


def _scan(project_type="universal", generated=(), pkgs=()):
    return SimpleNamespace(
        project_type=project_type,
        bom_dir=None,
        bom_files=list(generated),
        generated_bom_files=list(generated),
        pkg_list=list(pkgs),
        root_results=[],
    )


def _tree(tmp_path, *names):
    tree = tmp_path / "tree"
    tree.mkdir(exist_ok=True)
    for name in names:
        path = tree / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")
    return tree


@pytest.fixture
def engines(monkeypatch):
    """Replace the engine run: ``calls`` records the engines asked for and
    ``answers`` maps an engine name to ``(report, reason)``."""
    calls = []
    answers = {}

    def fake_run(ctx, scan, tool, tree):
        calls.append(tool.name)
        report, reason = answers.get(tool.name, (None, f"{tool.name} is not installed"))
        return report, f"analysis/{tool.name}/{tool.name}.json", reason

    monkeypatch.setattr(inventory, "_run_engine", fake_run)
    return SimpleNamespace(calls=calls, answers=answers)


@pytest.fixture
def dosai_runs(monkeypatch):
    calls = []

    def fake_run(src_dir, out_dir, *, exclude=(), **kwargs):
        calls.append({"src_dir": src_dir, "exclude": list(exclude), **kwargs})
        return dosai_mod.DosaiResult(success=False, skipped=True, command_output="dosai is gone")

    monkeypatch.setattr(dosai_mod, "run_dosai_crypto", fake_run)
    return calls


def _bom(tmp_path, components, name="sbom.cdx.json"):
    path = tmp_path / name
    path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": components}))
    return str(path)


def _crypto_component(ref, location=None, properties=None):
    component = {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": "SHA-1",
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {"primitive": "hash"},
            "oid": "1.3.14.3.2.26",
        },
    }
    if location:
        component["evidence"] = {"occurrences": [{"location": location, "line": 3}]}
    if properties:
        component["properties"] = [{"name": n, "value": v} for n, v in properties.items()]
    return component


def test_a_go_tree_with_no_report_runs_golem_and_credits_go(tmp_path, engines):
    tree = _tree(tmp_path, "go.mod", "main.go")
    report = _recorded("golem-crypto-polyglot.json")
    engines.answers["golem"] = (report, "")
    combined, run, _caveats, detected = inventory.crypto_result(_ctx(tmp_path, tree), _scan(), [])
    assert engines.calls == ["golem"], "golem was the only engine the tree needs"
    assert run["golem"]["status"] == "completed"
    assert run["golem"]["languages"] == ["go"]
    assert combined is not None
    assert run["golem"]["recordCount"] == len(
        [r for r in combined.records if r.producer.name == "golem"]
    )
    assert run["golem"]["findingCount"] > 0
    assert "rusi" not in run and "kosi" not in run and "dosai" not in run
    coverage = inventory.coverage_block(run, ["universal"], detected)
    assert coverage["languages"]["go"]["status"] == "assessed"
    assert coverage["languages"]["go"]["producers"] == ["golem"]
    assert coverage["languages"]["go"]["noneFound"] is False


def test_a_missing_engine_is_not_assessed_with_its_reason(tmp_path, engines):
    tree = _tree(tmp_path, "go.mod")
    _combined, run, _caveats, detected = inventory.crypto_result(_ctx(tmp_path, tree), _scan(), [])
    assert engines.calls == ["golem"], "the stage asked for golem"
    assert run["golem"] == {"status": "not-assessed", "reason": "golem is not installed"}
    go = inventory.coverage_block(run, ["universal"], detected)["languages"]["go"]
    assert go["status"] == "not-assessed"
    assert go["reason"] == "golem: golem is not installed"


def test_each_engine_runs_only_for_the_languages_the_tree_holds(tmp_path, engines):
    tree = _tree(tmp_path, "Cargo.toml", "pom.xml")
    inventory.crypto_result(_ctx(tmp_path, tree), _scan(), [])
    assert sorted(engines.calls) == ["kosi", "rusi"]


def test_kosi_reads_java_and_kotlin(tmp_path, engines):
    tree = _tree(tmp_path, "build.gradle.kts")
    report = _recorded("kosi-crypto-polyglot.json")
    engines.answers["kosi"] = (report, "")
    _combined, run, _caveats, _detected = inventory.crypto_result(
        _ctx(tmp_path, tree), _scan(), []
    )
    assert engines.calls == ["kosi"]
    assert run["kosi"]["status"] == "completed"
    assert set(run["kosi"]["languages"]) >= {"kotlin", "java"}


def test_an_empty_kosi_answer_from_the_syntax_tier_is_not_a_clean_read(tmp_path, engines):
    tree = _tree(tmp_path, "build.gradle.kts")
    report = copy.deepcopy(_recorded("kosi-crypto-polyglot.json"))
    report["crypto"] = {key: [] for key in report["crypto"]}
    report["options"] = {"backend": "syntax"}
    engines.answers["kosi"] = (report, "")
    _combined, run, _caveats, detected = inventory.crypto_result(_ctx(tmp_path, tree), _scan(), [])
    assert engines.calls == ["kosi"], "the stub was reached"
    assert run["kosi"]["status"] == "not-assessed"
    assert "syntax tier publishes no crypto evidence" in run["kosi"]["reason"]
    kotlin = inventory.coverage_block(run, ["universal"], detected)["languages"]["kotlin"]
    assert kotlin["status"] == "not-assessed"


def test_no_dosai_pass_runs_on_a_tree_with_no_dotnet_project(tmp_path, engines, dosai_runs):
    tree = _tree(tmp_path, "go.mod")
    ctx = _ctx(tmp_path, tree)
    _combined, run, _caveats, _detected = inventory.crypto_result(ctx, _scan(), [])
    assert engines.calls == ["golem"], "the stage reached the engines"
    assert dosai_runs == []
    assert "dosai" not in run


def test_the_dosai_pass_runs_on_a_dotnet_tree_with_the_exclude_patterns(
    tmp_path, engines, dosai_runs
):
    tree = _tree(tmp_path, "App/App.csproj", "Skipped/Old.csproj")
    ctx = _ctx(tmp_path, tree, {"cdxgen_args": "--exclude 'Skipped/**'"})
    _combined, run, _caveats, _detected = inventory.crypto_result(ctx, _scan(), [])
    assert len(dosai_runs) == 1, "dosai ran once for the .NET tree"
    assert dosai_runs[0]["exclude"] == ["Skipped/**"]
    assert run["dosai"]["status"] == "skipped"
    assert "dosai is gone" in run["dosai"]["reason"]


def test_a_nuget_package_in_the_bom_selects_the_dosai_pass(tmp_path, engines, dosai_runs):
    tree = _tree(tmp_path, "README.md")
    scan = _scan(pkgs=[{"purl": "pkg:nuget/Newtonsoft.Json@13.0.1"}])
    inventory.crypto_result(_ctx(tmp_path, tree), scan, [])
    assert len(dosai_runs) == 1


def test_dosai_is_not_run_twice_when_the_bom_already_carries_its_answer(
    tmp_path, engines, dosai_runs
):
    tree = _tree(tmp_path, "App/App.csproj")
    bom = _bom(
        tmp_path,
        [_crypto_component("c1", "Hashing.cs", {"cdx:dosai:crypto:id": "dosai-1"})],
    )
    scan = _scan(generated=[bom])
    _combined, run, _caveats, _detected = inventory.crypto_result(
        _ctx(tmp_path, tree), scan, [bom]
    )
    assert dosai_runs == [], "the BOM holds dosai's answer"
    assert run["dosai"]["status"] == "completed"
    assert run["dosai"]["languages"] == ["dotnet"]
    assert run["dosai"]["recordCount"] == 1


def test_a_supplied_bom_without_crypto_components_is_not_assessed(tmp_path, engines):
    bom = _bom(tmp_path, [{"type": "library", "bom-ref": "a", "name": "a"}])
    ctx = _ctx(tmp_path, None, args_bom=None)
    ctx.args.bom = bom
    scan = _scan(project_type="bom")
    _combined, run, _caveats, detected = inventory.crypto_result(ctx, scan, [bom])
    assert run["cdxgen"]["status"] == "not-assessed"
    assert "no cryptographic-asset components" in run["cdxgen"]["reason"]
    assert engines.calls == [], "a BOM scan runs no engine on a tree it does not name"
    coverage = inventory.coverage_block(run, ["bom"], detected)
    assert not [
        language
        for language, entry in coverage["languages"].items()
        if entry["status"] == "assessed"
    ]


def test_a_bom_scan_does_not_run_an_engine_it_has_no_tree_for(tmp_path, engines):
    bom = _bom(tmp_path, [{"type": "library", "bom-ref": "a", "purl": "pkg:golang/x/y@1"}])
    ctx = _ctx(tmp_path, None)
    ctx.args.bom = bom
    _combined, run, _caveats, _detected = inventory.crypto_result(
        ctx, _scan(project_type="bom"), [bom]
    )
    assert engines.calls == []
    assert run["golem"]["status"] == "not-assessed"
    assert "no source tree" in run["golem"]["reason"]


def test_a_generated_bom_credits_cdxgen_for_its_own_language_with_none_found(tmp_path, engines):
    tree = _tree(tmp_path, "pyproject.toml")
    bom = _bom(tmp_path, [{"type": "library", "bom-ref": "a", "name": "a"}])
    scan = _scan(project_type="python", generated=[bom])
    _combined, run, _caveats, detected = inventory.crypto_result(_ctx(tmp_path, tree), scan, [bom])
    assert run["cdxgen"]["status"] == "completed"
    assert run["cdxgen"]["languages"] == ["python"]
    python = inventory.coverage_block(run, ["python"], detected)["languages"]["python"]
    assert python["status"] == "assessed"
    assert python["noneFound"] is True


def test_cdxgen_in_a_universal_scan_is_credited_for_the_languages_its_components_name(
    tmp_path, engines
):
    tree = _tree(tmp_path, "package.json", "pom.xml", "pyproject.toml")
    bom = _bom(tmp_path, [_crypto_component("c1", "src/seal.js")])
    scan = _scan(generated=[bom])
    _combined, run, _caveats, detected = inventory.crypto_result(_ctx(tmp_path, tree), scan, [bom])
    assert run["cdxgen"]["languages"] == ["js"]
    languages = inventory.coverage_block(run, ["universal"], detected)["languages"]
    assert languages["js"]["status"] == "assessed"
    assert languages["python"]["status"] == "not-assessed"
    assert languages["java"]["status"] == "not-assessed"
    assert "no crypto producer read python" in languages["python"]["reason"]


def test_the_counts_stay_per_producer(tmp_path, engines):
    tree = _tree(tmp_path, "go.mod", "Cargo.toml")
    engines.answers["golem"] = (_recorded("golem-crypto-polyglot.json"), "")
    engines.answers["rusi"] = (_recorded("rusi-crypto-polyglot.json"), "")
    combined, run, _caveats, _detected = inventory.crypto_result(_ctx(tmp_path, tree), _scan(), [])
    assert combined is not None
    by_producer = {}
    for record in combined.records:
        by_producer[record.producer.name] = by_producer.get(record.producer.name, 0) + 1
    assert run["golem"]["recordCount"] == by_producer["golem"]
    assert run["rusi"]["recordCount"] == by_producer["rusi"]
    assert "recordCount" not in run, "no summed count sits beside the producers' own"


def _golem_subdir_report(tree):
    """The recorded golem report of a Go module that lives in the ``go``
    directory of the scanned tree; ``@TREE@`` in the recording stands for
    the directory the scan ran on."""
    text = (DATA / "golem-subdir.json").read_text(encoding="utf-8")
    return json.loads(text.replace("@TREE@", Path(tree).as_posix()))


def _golem_files(combined):
    return {
        loc.file
        for record in combined.records
        if record.producer.name == "golem"
        for loc in record.locations or ()
    }


def test_the_paths_of_a_go_module_below_the_root_stay_relative_to_the_scanned_tree(
    tmp_path, engines
):
    tree = _tree(tmp_path, "go/go.mod", "go/main.go")
    engines.answers["golem"] = (_golem_subdir_report(tree), "")
    combined, run, _caveats, _detected = inventory.crypto_result(_ctx(tmp_path, tree), _scan(), [])
    assert engines.calls == ["golem"]
    assert run["golem"]["status"] == "completed"
    files = _golem_files(combined)
    # The module is the ``go`` directory, so every path the BOM spells from the
    # root starts with it; a path relative to the module would join no BOM row.
    assert {"go/main.go", "go/internal/gitid/gitid.go", "go/internal/tlsconfig/tls.go"} <= files
    assert not [name for name in files if not name.startswith("go/")]


def test_the_persisted_golem_report_of_a_subdirectory_module_reads_the_same_way(tmp_path):
    tree = _tree(tmp_path, "go/go.mod", "go/main.go")
    ctx = _ctx(tmp_path, tree)
    persisted = Path(ctx.reports_dir) / "slices" / "universal" / "root" / "semantics.slices.json"
    persisted.parent.mkdir(parents=True)
    persisted.write_text(json.dumps(_golem_subdir_report(tree)), encoding="utf-8")
    combined, run, _caveats, _detected = inventory.crypto_result(ctx, _scan(), [])
    assert run["golem"]["status"] == "completed"
    files = _golem_files(combined)
    assert "go/main.go" in files
    assert not [name for name in files if not name.startswith("go/")]


def test_each_project_of_a_scan_gets_the_answers_of_its_own_rusi_report(
    tmp_path, engines, monkeypatch
):
    """Two crates have the same files, and only the first has a call graph.
    Each gets the answers that a scan of that crate alone gives."""
    tree = _tree(tmp_path, "a/Cargo.toml", "b/Cargo.toml")
    reached = _recorded("rusi-reach-rust.json")
    silent = {**reached, "call_graph": {}, "data_flow": {}}
    reports = []
    for name, report in (("a", reached), ("b", silent)):
        relative = f"analysis/rusi/rust/{name}/rusi.json"
        path = tmp_path / relative
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(report))
        reports.append(("rusi", report, relative, str(tree / name), str(path)))

    def answers(listed):
        monkeypatch.setattr(inventory, "engine_reports", lambda _ctx, _scan: listed)
        combined, *_rest = inventory.crypto_result(_ctx(tmp_path, tree), _scan("rust"), [])
        assert combined is not None
        return {
            (at.file, at.line): (
                (record.attributes or {}).get("crypto:reach"),
                (record.attributes or {}).get("crypto:reachEvidence"),
            )
            for record in combined.records
            for at in record.locations
        }

    first, second = answers(reports[:1]), answers(reports[1:])
    use = ("src/job.rs", 29)
    assert "cryptopg::main" in str(first[f"a/{use[0]}", use[1]])
    assert "cryptopg::main" not in str(second[f"b/{use[0]}", use[1]])
    assert answers(reports) == {**first, **second}
