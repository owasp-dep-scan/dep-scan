"""The call evidence of a C or C++ tree with no package manifest.

Such a tree never reaches the inventory stage, so cdxgen writes no usage
slices and the reach join has no calls to read. The memory-safety stage then
asks atom for the usages and callsites slices of the atom file it built.
The slices, the findings and the trees are real atom output (see
``test/data/memsafe-reach/README.md``, "Trees with no package manifest");
the stub atom here only serves those recorded files to the stage, and the
last test runs the installed atom over the same trees when there is one.
"""

import json
import os
import shutil

import pytest

from depscan.lib import memory_safety as memory_safety_lib
from depscan.lib import pipeline
from test.test_memory_safety_join_review import _graded
from test.test_memory_safety_stage import (
    _context,
    _parse_report,
    _type_scan,
    _validate_entry,
)

_HERE = os.path.dirname(os.path.abspath(__file__))
_REACH = os.path.join(_HERE, "data", "memsafe-reach")
BARE = os.path.join(_REACH, "bare")
BARE_INDEX = os.path.join(_REACH, "bare-index")


def _load(directory, name):
    with open(os.path.join(directory, name), encoding="utf-8") as fp:
        return json.load(fp)


def _copy_tree(tmp_path, directory):
    """The recorded tree's sources, under the ``tree-root`` directory the
    stage tests scan."""
    target = tmp_path / "tree-root"
    for current, _dirs, files in os.walk(directory):
        for name in files:
            if name.endswith((".c", ".zig")):
                relative = os.path.relpath(os.path.join(current, name), directory)
                destination = target / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(os.path.join(current, name), destination)
    return target


def _serve(monkeypatch, directory, calls, *, usages_outcome=None):
    """Replace the atom process with one that serves the files recorded in
    ``directory``: the findings and parse report for ``memory-safety`` runs
    and the slices for ``usages`` runs. ``calls`` records every argument
    list, the positive control of each test."""

    def fake_run_atom(args, *, work_dir, timeout_ms):
        calls.append(list(args))
        if args[0] == "usages":
            if usages_outcome is not None:
                code, timed_out = usages_outcome
                return memory_safety_lib.AtomRun(returncode=code, output="", timed_out=timed_out)
            shutil.copy(os.path.join(directory, "usages.slices.json"), args[args.index("-s") + 1])
            shutil.copy(
                os.path.join(directory, "callsites.slices.json"),
                args[args.index("--also-callsites") + 1],
            )
            return memory_safety_lib.AtomRun(returncode=0, output="", timed_out=False)
        out_file = args[args.index("--slice-outfile") + 1]
        if args[args.index("--format") + 1] == "sarif":
            with open(out_file, "w", encoding="utf-8") as fp:
                json.dump({"version": "2.1.0", "runs": []}, fp)
            return memory_safety_lib.AtomRun(returncode=0, output="", timed_out=False)
        shutil.copy(os.path.join(directory, "atom-memory-safety.json"), out_file)
        with open(args[args.index("--parse-report") + 1], "w", encoding="utf-8") as fp:
            json.dump(_parse_report([]), fp)
        if "--reuse-atom" not in args:
            with open(args[args.index("-o") + 1], "w", encoding="utf-8") as fp:
                fp.write("atom file")
        return memory_safety_lib.AtomRun(returncode=0, output="", timed_out=False)

    monkeypatch.setattr(memory_safety_lib, "run_atom", fake_run_atom)


def _stage(tmp_path, monkeypatch, directory, *, project_type="universal", prepare=None, **serve):
    calls = []
    _serve(monkeypatch, directory, calls, **serve)
    ctx = _context(tmp_path, monkeypatch, deps=False)
    _copy_tree(tmp_path, directory)
    scan = _type_scan(ctx, project_type=project_type)
    if prepare is not None:
        prepare(ctx, scan)
    assert pipeline.stage_memory_safety(ctx, scan)
    return ctx, scan, calls


def _records(scan):
    held = list(scan.adapter_results["memory-safety"].records)
    atom = scan.adapter_results.get("atom")
    if atom is not None:
        held.extend(atom.records)
    return held


def _usages_calls(calls):
    return [args for args in calls if args[0] == "usages"]


def test_the_stage_reads_the_usages_of_the_atom_it_built(tmp_path, monkeypatch):
    ctx, scan, calls = _stage(tmp_path, monkeypatch, BARE)
    # Positive control: the stub ran the memory-safety run once, then the
    # usages run, over the atom file the first one built.
    usages = _usages_calls(calls)
    assert len(usages) == 1
    args = usages[0]
    first = next(a for a in calls if a[0] == "memory-safety")
    assert args[args.index("-o") + 1] == first[first.index("-o") + 1]
    assert "--reuse-atom" in args
    assert args[args.index("-l") + 1] == "c"
    assert os.path.samefile(args[-1], str(tmp_path / "tree-root"))
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["status"] == "completed"
    run = entry["run"]["atomRuns"][0]["usages"]
    assert run["status"] == "completed"
    assert run["exitCode"] == 0
    assert run["command"].startswith("atom usages -l c --reuse-atom")
    assert str(tmp_path) not in run["command"]
    assert run["usages"] == "analysis/memory-safety/universal/root/c-root-usages.slices.json"
    assert run["callsites"].endswith("c-root-callsites.slices.json")
    assert os.path.isfile(os.path.join(str(ctx.reports_dir), run["usages"]))
    assert run["usages"] in entry["targets"]
    _validate_entry(entry)
    atom = scan.adapter_results["atom"]
    assert atom.status == "completed" and atom.records


def test_the_function_main_calls_is_reached_and_the_one_nothing_calls_is_not(
    tmp_path, monkeypatch
):
    _ctx, scan, _calls = _stage(tmp_path, monkeypatch, BARE)
    records = _records(scan)
    graded = _graded(
        scan.adapter_results["memory-safety"].records, extra=scan.adapter_results["atom"].records
    )
    handler_finding, handler = graded["handler"]
    _dead_finding, dead = graded["dead_entry"]
    assert handler.axes.reach == "likely"
    assert dead.axes.reach != "likely"
    assert dead.grade != handler.grade
    # The witness is the call in main, not the definition of handler.
    witness = next(record for record in records if record.id == handler.witness)
    assert witness.locations[0].method == "main"
    assert witness.attributes["invokedCalls"][0]["name"] == "handler"
    assert handler_finding["locations"][0]["function"] == "handler"


def test_a_call_with_an_index_expression_argument_has_no_stated_edge(tmp_path, monkeypatch):
    """``handler(v[0])`` in main: atom's usages state a call only when an
    argument carries data from a parameter or a local, and an index
    expression does not, so ``main`` lists no call to ``handler`` and the
    finding is not read as reached. The recorded slices show it."""
    slices = _load(BARE_INDEX, "usages.slices.json")
    main = next(entry for entry in slices["objectSlices"] if entry["fullName"] == "main")
    stated = [
        call["callName"] for usage in main["usages"] for call in usage.get("invokedCalls") or []
    ]
    assert stated == []
    _ctx, scan, calls = _stage(tmp_path, monkeypatch, BARE_INDEX)
    assert len(_usages_calls(calls)) == 1
    graded = _graded(
        scan.adapter_results["memory-safety"].records, extra=scan.adapter_results["atom"].records
    )
    _finding, handler = graded["handler"]
    assert handler.axes.reach != "likely"
    assert handler.axes.reach != "proven"


def test_atom_runs_once_when_the_scan_holds_usage_slices(tmp_path, monkeypatch):
    from analysis_lib.evidence.adapters import atom as atom_adapter

    # Slices an earlier read already turned into the type's atom result.
    def read(ctx, scan):
        scan.adapter_results["atom"] = atom_adapter.extract(
            [], usages_files=[os.path.join(BARE, "usages.slices.json")], source_root=BARE
        )
        assert scan.adapter_results["atom"].records

    _ctx, scan, calls = _stage(tmp_path, monkeypatch, BARE, prepare=read)
    assert [a[0] for a in calls].count("memory-safety") == 2  # the run and its SARIF render
    assert _usages_calls(calls) == []
    assert "usages" not in scan.analyzer_entries["memory-safety"]["run"]["atomRuns"][0]

    # Slices cdxgen wrote under the scan directory, not yet read.
    def written(ctx, scan):
        directory = os.path.join(str(ctx.reports_dir), "slices", "universal", "root")
        os.makedirs(directory)
        shutil.copy(
            os.path.join(BARE, "usages.slices.json"),
            os.path.join(directory, "usages.slices.json"),
        )

    tmp2 = tmp_path / "second"
    tmp2.mkdir()
    _ctx, scan, calls = _stage(tmp2, monkeypatch, BARE, prepare=written)
    assert [a[0] for a in calls].count("memory-safety") == 2
    assert _usages_calls(calls) == []


@pytest.mark.parametrize(
    ("outcome", "status"),
    [((1, False), "failed"), ((124, True), "timed-out")],
)
def test_a_usages_run_that_fails_is_a_not_assessed_reach(tmp_path, monkeypatch, outcome, status):
    _ctx, scan, calls = _stage(tmp_path, monkeypatch, BARE, usages_outcome=outcome)
    assert len(_usages_calls(calls)) == 1
    entry = scan.analyzer_entries["memory-safety"]
    # The findings are still read; only their reach is left unassessed.
    assert entry["status"] == "completed"
    assert entry["findingCount"] == 2
    run = entry["run"]["atomRuns"][0]["usages"]
    assert run["status"] == status
    assert "reach of its memory-safety findings is not assessed" in run["reason"]
    assert any(
        caveat["kind"] == "coverage-gap" and "reach of its memory-safety" in caveat["detail"]
        for caveat in entry["caveats"]
    )
    assert scan.adapter_results.get("atom") is None
    assert not os.path.exists(
        os.path.join(
            str(_ctx.reports_dir),
            "analysis/memory-safety/universal/root/c-root-usages.slices.json",
        )
    )
    _validate_entry(entry)
    graded = _graded(scan.adapter_results["memory-safety"].records)
    assert graded["handler"][1].axes.reach == "not_assessed"


@pytest.mark.skipif(
    shutil.which("atom") is None,
    reason="atom is not installed on this machine; the live check needs it",
)
@pytest.mark.parametrize("directory", [BARE, BARE_INDEX], ids=["local-argument", "index-argument"])
def test_the_installed_atom_gives_the_recorded_grades(tmp_path, directory):
    ctx = _context(tmp_path, None, deps=False)
    _copy_tree(tmp_path, directory)
    scan = _type_scan(ctx, project_type="universal")
    assert pipeline.stage_memory_safety(ctx, scan)
    entry = scan.analyzer_entries["memory-safety"]
    assert entry["run"]["atomRuns"][0]["usages"]["status"] == "completed"
    graded = _graded(
        scan.adapter_results["memory-safety"].records, extra=scan.adapter_results["atom"].records
    )
    expected = "likely" if directory == BARE else "unknown"
    assert graded["handler"][1].axes.reach == expected
    if directory == BARE:
        assert graded["dead_entry"][1].axes.reach != "likely"
