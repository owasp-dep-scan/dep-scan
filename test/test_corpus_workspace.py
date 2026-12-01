"""The corpus scorer's workspace item: its floors, its score entry, the
question run's failure handling, the Markdown table, and the checks that
pin the workspace copy and the recorded scan to the units the label file
records. Every input is built here; no workspace scan runs."""

import json
import os
import subprocess
from types import SimpleNamespace

import jsonschema
import pytest

from contrib.corpus import inputs as corpus_inputs
from contrib.corpus import score as corpus_score

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CORPUS = os.path.join(REPO_ROOT, "contrib", "corpus")
ITEM = "workspace-p24c"


def _load(name):
    with open(os.path.join(CORPUS, name), encoding="utf-8") as fp:
        return json.load(fp)


def _workspace_floors():
    return [floor for floor in _load("floors.json")["floors"] if floor["item"] == ITEM]


def test_every_floor_names_its_minimum():
    for floor in _load("floors.json")["floors"]:
        assert set(floor) == {"item", "path", "minimum"}, floor


def _accuracy_stub():
    """An accuracy module whose checks return fixed reports above every
    recorded workspace floor."""
    return SimpleNamespace(
        score_boms=lambda *_a: {
            "assessed": 10,
            "notScorable": 2,
            "complete": 9,
            "spelling": 1,
            "share": 0.9,
        },
        score_precision=lambda *_a: {
            "languages": {
                eco: {"share": 0.99, "checked": 200, "good": 198, "unreadable": 0}
                for eco in ("npm", "pypi", "golang", "nuget", "cargo")
            },
            "misses": [],
        },
        score_recall=lambda *_a: {
            "unit": "cdxgen",
            "importedInSource": 4,
            "withLocatedEvidence": 4,
            "share": 1.0,
        },
    )


def _run(tmp_path, monkeypatch, payload, questions=None, failure=None):
    """main() over the real manifest's workspace item and the real floors,
    with the input resolution, the question run and the accuracy checks
    replaced."""
    monkeypatch.setattr(corpus_score, "resolve_payload", lambda _item, _args: payload)
    monkeypatch.setattr(
        corpus_score,
        "run_workspace_questions",
        lambda *_a: (questions, failure),
    )
    monkeypatch.setattr(corpus_score, "load_workspace_accuracy", _accuracy_stub)
    out = tmp_path / "out"
    code = corpus_score.main(
        [
            "--items",
            ITEM,
            "--floors",
            os.path.join(CORPUS, "floors.json"),
            "--output",
            str(out),
        ]
    )
    score_doc = json.loads((out / "score.json").read_text(encoding="utf-8"))
    jsonschema.validate(score_doc, _load("depscan-score.schema.json"))
    return code, score_doc, (out / "score.md").read_text(encoding="utf-8")


def test_an_assessed_workspace_item_is_scored_and_held_to_its_floors(tmp_path, monkeypatch):
    questions = {"total": 28, "passed": 27, "passedShare": 27 / 28, "misses": ["q16-tar-files"]}
    payload = ({"tree": str(tmp_path), "scanDir": str(tmp_path)}, None)
    code, score_doc, table = _run(tmp_path, monkeypatch, payload, questions)
    assert code == 0
    entry = score_doc["items"][0]
    assert entry["state"] == "scored" and entry["categories"] == {}
    assert entry["questions"]["passedShare"] == 27 / 28
    floors = score_doc["summary"]["floors"]
    assert floors["violations"] == [] and floors["notAssessed"] == []
    assert floors["checked"] == len(_workspace_floors())
    assert f"| {ITEM} | scored |" in table
    assert "questions 27/28 (missed q16-tar-files)" in table
    assert "BOM 9/10 complete, 2 not scorable, 1 case-only spellings" in table
    assert "recall 4/4 (1.000)" in table


def test_a_failed_question_run_drops_the_question_floor(tmp_path, monkeypatch):
    payload = ({"tree": str(tmp_path), "scanDir": str(tmp_path)}, None)
    code, score_doc, table = _run(
        tmp_path, monkeypatch, payload, None, "the question runner exited with 2: boom"
    )
    assert code == 1
    entry = score_doc["items"][0]
    assert entry["questions"]["passedShare"] is None
    assert "exited with 2" in entry["questions"]["failed"]
    violations = score_doc["summary"]["floors"]["violations"]
    assert [v["path"] for v in violations] == ["questions.passedShare"]
    assert "questions: run failed" in table


def test_a_workspace_item_not_assessed_reports_its_floors_as_not_assessed(tmp_path, monkeypatch):
    reason = "the workspace copy '/nowhere' is not on this machine"
    code, score_doc, table = _run(tmp_path, monkeypatch, (None, reason))
    assert code == 0
    floors = score_doc["summary"]["floors"]
    assert floors["violations"] == []
    assert floors["checked"] == 0
    assert len(floors["notAssessed"]) == len(_workspace_floors())
    assert {floor["reason"] for floor in floors["notAssessed"]} == {reason}
    assert f"| {ITEM} | not assessed |" in table


def test_other_items_not_assessed_still_violate_their_floors():
    score_doc = {"items": [{"item": "t", "kind": "fixture", "state": "not-assessed"}]}
    floors = {"floors": [{"item": "t", "path": "categories.x.recall", "minimum": 0.5}]}
    violations, not_assessed = corpus_score.floor_outcomes(floors, score_doc)
    assert len(violations) == 1 and not_assessed == []


# --- the question run --------------------------------------------------------


def _questions_file(tmp_path, count):
    path = tmp_path / "questions.json"
    path.write_text(
        json.dumps({"questions": [{"id": f"q{i:02d}"} for i in range(count)]}),
        encoding="utf-8",
    )
    return str(path)


def _fake_runner(monkeypatch, returncode, rows, calls):
    """Replace subprocess.run with a runner that writes a spill file into the
    scan directory it is given, and the result rows (when not None) to its
    --json file."""

    def fake(argv, **_kwargs):
        scan_dir = argv[argv.index("--scan-dir") + 1]
        calls.append(argv)
        os.makedirs(os.path.join(scan_dir, "mcp"), exist_ok=True)
        with open(os.path.join(scan_dir, "mcp", "spill.json"), "w", encoding="utf-8") as fp:
            fp.write("{}")
        if rows is not None:
            with open(argv[argv.index("--json") + 1], "w", encoding="utf-8") as fp:
                json.dump({"asked": len(rows), "results": rows}, fp)
        return subprocess.CompletedProcess(argv, returncode, "", "Traceback: boom\n")

    monkeypatch.setattr(subprocess, "run", fake)


def _recorded_scan(tmp_path):
    scan_dir = tmp_path / "recorded"
    scan_dir.mkdir()
    (scan_dir / "depscan.manifest.json").write_text("{}", encoding="utf-8")
    return scan_dir


@pytest.mark.parametrize(
    ("returncode", "rows", "why"),
    [
        (2, None, "exited with 2"),
        (1, None, "wrote no results file"),
        (0, [{"id": "q00", "passed": True}], "answered 1 questions, the label file holds 3"),
        (0, [{"id": f"q{i:02d}", "passed": i != 1} for i in range(3)], "recorded 1 misses"),
    ],
)
def test_a_failed_question_run_is_not_scored(tmp_path, monkeypatch, returncode, rows, why):
    calls = []
    _fake_runner(monkeypatch, returncode, rows, calls)
    scan_dir = _recorded_scan(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    summary, reason = corpus_score.run_workspace_questions(
        scan_dir, tmp_path / "ws", _questions_file(tmp_path, 3), str(out)
    )
    assert summary is None and reason is not None and why in reason


def test_a_question_run_reads_a_copy_and_writes_only_under_the_output(tmp_path, monkeypatch):
    calls = []
    rows = [{"id": f"q{i:02d}", "passed": i != 1} for i in range(3)]
    _fake_runner(monkeypatch, 1, rows, calls)
    scan_dir = _recorded_scan(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    summary, reason = corpus_score.run_workspace_questions(
        scan_dir, tmp_path / "ws", _questions_file(tmp_path, 3), str(out)
    )
    assert reason is None
    assert summary == {"total": 3, "passed": 2, "passedShare": 2 / 3, "misses": ["q01"]}
    argv = calls[0]
    copy = argv[argv.index("--scan-dir") + 1]
    assert copy.startswith(str(out.resolve()))
    assert argv[argv.index("--workspace") + 1] == str(tmp_path / "ws")
    assert not (scan_dir / "mcp").exists()
    assert not os.path.exists(copy)


def test_the_question_runner_confines_the_server_to_the_scan_and_the_workspace(monkeypatch):
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "workspace_questions", os.path.join(CORPUS, "workspace_questions.py")
    )
    assert spec is not None and spec.loader is not None
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    seen = {}

    async def fake_ask(command, allow_dirs, questions, scan_dir):
        seen["allow_dirs"] = allow_dirs
        return {}

    monkeypatch.setattr(runner, "_ask_all", fake_ask)
    monkeypatch.setattr(runner, "_depscan_command", lambda: ["depscan"])
    monkeypatch.setattr(
        "sys.argv",
        [
            "workspace_questions.py",
            "--scan-dir",
            "/a/scans/out",
            "--workspace",
            "/a/ws",
            "--only",
            "q16",
        ],
    )
    runner.main()
    assert [str(path) for path in seen["allow_dirs"]] == [
        os.path.realpath("/a/scans/out"),
        os.path.realpath("/a/ws"),
    ]


# --- the workspace pin -------------------------------------------------------


def _git(cwd, *args):
    subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.com",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.com",
        },
    )


def _pinned_workspace(tmp_path):
    """A one-unit workspace, its label file, its scan manifest and an item
    pinning them."""
    unit = tmp_path / "ws" / "u"
    unit.mkdir(parents=True)
    _git(unit, "init", "-q")
    (unit / "a.txt").write_text("a\n", encoding="utf-8")
    _git(unit, "add", "a.txt")
    _git(unit, "commit", "-q", "-m", "one")
    _git(unit, "remote", "add", "origin", "git@example.com:o/u.git")
    head = subprocess.run(
        ["git", "-C", str(unit), "rev-parse", "HEAD"], capture_output=True, text=True
    ).stdout.strip()
    units = [{"name": "u", "commit": head, "remote": "git@example.com:o/u.git"}]
    (tmp_path / "labels").mkdir()
    (tmp_path / "labels" / "q.json").write_text(json.dumps({"units": units}), encoding="utf-8")
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    (scan_dir / "depscan.manifest.json").write_text(
        json.dumps(
            {"repositories": {"repositories": [{**units[0], "path": "u", "dirty": False}]}}
        ),
        encoding="utf-8",
    )
    item = {
        "name": "w",
        "sha256": corpus_inputs.workspace_units_digest(units),
        "storage": {"kind": "workspace", "location": str(tmp_path / "ws")},
        "scan": {"scanDir": str(scan_dir)},
        "labels": "labels/q.json",
    }
    return item, unit, scan_dir


def test_the_recorded_units_hash_to_the_manifest_digest():
    item = next(i for i in _load("depscan.corpus.json")["items"] if i["name"] == ITEM)
    units = _load(os.path.join("labels", "workspace-questions.json"))["units"]
    assert corpus_inputs.workspace_units_digest(units) == item["sha256"]


def test_a_pinned_workspace_resolves(tmp_path):
    item, _unit, scan_dir = _pinned_workspace(tmp_path)
    payload, reason = corpus_inputs.resolve_workspace(item, str(tmp_path))
    assert reason is None and payload is not None and payload["scanDir"] == str(scan_dir)


def test_a_moved_head_makes_the_workspace_not_assessed(tmp_path):
    item, unit, _scan_dir = _pinned_workspace(tmp_path)
    (unit / "b.txt").write_text("b\n", encoding="utf-8")
    _git(unit, "add", "b.txt")
    _git(unit, "commit", "-q", "-m", "two")
    payload, reason = corpus_inputs.resolve_workspace(item, str(tmp_path))
    assert payload is None and reason is not None and "not at the recorded commit" in reason


def test_uncommitted_changes_make_the_workspace_not_assessed(tmp_path):
    item, unit, _scan_dir = _pinned_workspace(tmp_path)
    (unit / "a.txt").write_text("changed\n", encoding="utf-8")
    payload, reason = corpus_inputs.resolve_workspace(item, str(tmp_path))
    assert payload is None and reason is not None and "uncommitted changes" in reason


def test_another_digest_makes_the_workspace_not_assessed(tmp_path):
    item, _unit, _scan_dir = _pinned_workspace(tmp_path)
    item["sha256"] = "0" * 64
    payload, reason = corpus_inputs.resolve_workspace(item, str(tmp_path))
    assert payload is None and reason is not None and "not to the digest the item pins" in reason


def test_a_scan_of_other_commits_makes_the_workspace_not_assessed(tmp_path):
    item, _unit, scan_dir = _pinned_workspace(tmp_path)
    manifest = json.loads((scan_dir / "depscan.manifest.json").read_text(encoding="utf-8"))
    manifest["repositories"]["repositories"][0]["commit"] = "f" * 40
    (scan_dir / "depscan.manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    payload, reason = corpus_inputs.resolve_workspace(item, str(tmp_path))
    assert payload is None and reason is not None and "the scan ran the unit 'u'" in reason


def test_line_answers_sort_by_line_number():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "workspace_questions", os.path.join(CORPUS, "workspace_questions.py")
    )
    assert spec is not None and spec.loader is not None
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    document = {
        "records": [
            {"locations": [{"file": "a.py", "line": 31}, {"file": "a.py", "line": 5}]},
            {"locations": [{"file": "a.py", "line": 33}, {"file": "a.py", "line": 6}]},
        ]
    }
    assert runner._answer_values({"kind": "lines"}, document) == [
        "a.py:5",
        "a.py:6",
        "a.py:31",
        "a.py:33",
    ]
