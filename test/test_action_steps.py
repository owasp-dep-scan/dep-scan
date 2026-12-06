"""Run the shell of the composite action's steps (action.yml) with stand-ins
for docker, gh and depscan, and check what each step writes: the summary
file and its outputs, the pull request comment, the baseline lookup and the
arguments the scan receives.

The stand-ins live in test/action_fakes. A step runs the way the runner runs
``shell: bash`` (``bash --noprofile --norc -eo pipefail``) with the
environment the test gives it, and every variable the test sets must be one
the step declares, so a renamed input cannot pass unnoticed.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
FAKES = Path(__file__).resolve().parent / "action_fakes"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not all(shutil.which(t) for t in ("bash", "jq", "iconv")),
    reason="the action's steps run in bash with jq and iconv",
)

RUNNER_ENV = {
    "GITHUB_OUTPUT",
    "GITHUB_STEP_SUMMARY",
    "GITHUB_WORKSPACE",
    "GITHUB_RUN_ID",
    "GITHUB_RUN_ATTEMPT",
    "GITHUB_EVENT_NAME",
    "GITHUB_SERVER_URL",
    "RUNNER_TEMP",
}


def action_steps():
    document = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    return {step.get("id", step.get("name")): step for step in document["runs"]["steps"]}


class Runner:
    """One job's runner state: workspace, temp directory and fake tools."""

    def __init__(self, tmp_path: Path):
        self.tmp = tmp_path
        self.workspace = tmp_path / "work"
        self.temp = tmp_path / "runner-temp"
        self.logs = tmp_path / "logs"
        self.bin = tmp_path / "bin"
        for directory in (self.workspace, self.temp, self.logs):
            directory.mkdir()
        shutil.copytree(FAKES, self.bin)
        for tool in self.bin.iterdir():
            tool.chmod(0o755)
        self.gh_rules = []

    def run(self, step_id: str, env: dict, fake: dict | None = None):
        step = action_steps()[step_id]
        declared = set(step.get("env") or {})
        unknown = set(env) - declared
        assert not unknown, f"step {step_id} declares no {sorted(unknown)}"
        outputs = self.tmp / f"{step_id}.output"
        summary = self.tmp / f"{step_id}.summary"
        outputs.write_text("")
        summary.write_text("")
        rules = self.tmp / "gh-rules.json"
        rules.write_text(json.dumps(self.gh_rules))
        full_env = {
            "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(self.tmp),
            "GITHUB_OUTPUT": str(outputs),
            "GITHUB_STEP_SUMMARY": str(summary),
            "GITHUB_WORKSPACE": str(self.workspace),
            "GITHUB_RUN_ID": "1001",
            "GITHUB_RUN_ATTEMPT": "2",
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_JOB": "depscan",
            "GITHUB_REF_NAME": "7/merge",
            "GITHUB_WORKFLOW_REF": "o/r/.github/workflows/ci.yml@refs/pull/7/merge",
            "RUNNER_TEMP": str(self.temp),
            "FAKE_LOG_DIR": str(self.logs),
            "FAKE_GH_RESPONSES": str(rules),
            **(fake or {}),
            **env,
        }
        proc = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
            env=full_env,
            capture_output=True,
            text=True,
            check=False,
        )
        parsed = {}
        for line in outputs.read_text().splitlines():
            key, _, value = line.partition("=")
            parsed[key] = value
        return proc, parsed, summary.read_text(encoding="utf-8")

    def log(self, tool: str) -> list:
        path = self.logs / f"{tool}.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def scan_env(**overrides):
    env = {
        "DEPSCAN_IMAGE": "dep-scan-test",
        "DEPSCAN_PATH": "app",
        "DEPSCAN_TYPE": "js",
        "DEPSCAN_PROFILE": "",
        "DEPSCAN_CHECKS": "",
        "DEPSCAN_DECISIONS": "",
        "DEPSCAN_ARGS": "",
        "DEPSCAN_REPORTS_DIR": "scan-out",
        "DEPSCAN_ARTIFACT_NAME": "dep-scan-test",
        "DEPSCAN_REPORT_URL": "https://github.com/o/r/actions/runs/1001",
        "DEPSCAN_VDB_DATABASE_URL": "",
        "DEPSCAN_VDB_FLAVOR": "",
        "DEPSCAN_BASELINE_FOUND": "false",
        "DEPSCAN_BASELINE_RUN_URL": "",
        "DEPSCAN_BASELINE_NOTE": "",
        "DEPSCAN_BASELINE_DIR": "",
    }
    env.update(overrides)
    return env


@pytest.fixture
def runner(tmp_path):
    return Runner(tmp_path)


def test_scan_writes_the_summary_file_and_appends_it(runner):
    proc, out, step_summary = runner.run("scan", scan_env())
    assert proc.returncode == 0, proc.stderr
    assert out["exitcode"] == "0"
    assert out["summary-ok"] == "true"
    summary = Path(out["summary-file"]).read_text(encoding="utf-8")
    assert "### OWASP dep-scan: no findings need your attention" in summary
    # The step's own summary file gets the same text; the comment step
    # reads the summary-file output, never its own GITHUB_STEP_SUMMARY.
    assert step_summary == summary
    assert (runner.workspace / "scan-out" / "depscan.sarif").is_file()


def test_scan_reports_an_image_without_the_markdown_writer(runner):
    proc, out, step_summary = runner.run("scan", scan_env(), {"FAKE_REPORT": "old"})
    assert proc.returncode == 0, proc.stderr
    assert out["summary-ok"] == "false"
    assert "no report --format markdown" in step_summary
    assert "::error title=dep-scan summary::" in proc.stdout
    gate, _, _ = runner.run(
        "gate", {"DEPSCAN_EXIT_CODE": out["exitcode"], "DEPSCAN_SUMMARY_OK": out["summary-ok"]}
    )
    assert gate.returncode == 1


def test_scan_blames_the_scan_not_the_image_when_the_scan_failed(runner):
    proc, out, step_summary = runner.run(
        "scan", scan_env(), {"FAKE_SCAN_EXIT": "1", "FAKE_REPORT": "fail"}
    )
    assert out["exitcode"] == "1"
    assert out["summary-ok"] == "false"
    assert "the scan could not run (exit 1)" in step_summary
    assert "no report --format markdown" not in step_summary
    assert "No scan directory at the given path" in step_summary
    assert "`" not in step_summary.split("~~~text", 1)[1]
    gate, _, _ = runner.run("gate", {"DEPSCAN_EXIT_CODE": "1", "DEPSCAN_SUMMARY_OK": "false"})
    assert gate.returncode == 1


def test_scan_reports_a_container_that_never_ran(runner):
    proc, out, step_summary = runner.run("scan", scan_env(), {"FAKE_DOCKER_EXIT": "125"})
    assert out["exitcode"] == "125"
    assert "before depscan report ran" in step_summary


def test_gate_keeps_the_gate_exit_code(runner):
    gate, _, _ = runner.run("gate", {"DEPSCAN_EXIT_CODE": "3", "DEPSCAN_SUMMARY_OK": "true"})
    assert gate.returncode == 3
    gate, _, _ = runner.run("gate", {"DEPSCAN_EXIT_CODE": "0", "DEPSCAN_SUMMARY_OK": "true"})
    assert gate.returncode == 0


def comment_env(summary_file, **overrides):
    env = {
        "GH_TOKEN": "token",
        "DEPSCAN_REPO": "o/r",
        "DEPSCAN_PR": "7",
        "DEPSCAN_SUMMARY_FILE": str(summary_file),
        "DEPSCAN_ARTIFACT_NAME": "dep-scan-test",
        "DEPSCAN_RUN_URL": "https://github.com/o/r/actions/runs/1001",
    }
    env.update(overrides)
    return env


MARKER = "<!-- dep-scan report: o/r pull request 7 -->"


def write_summary(
    runner, text="### OWASP dep-scan: no findings need your attention\n\nVerdict: pass\n"
):
    path = runner.tmp / "summary.md"
    path.write_text(text, encoding="utf-8")
    return path


def test_comment_posts_the_summary_with_marker_and_run(runner):
    runner.gh_rules = [
        {"match": "api --paginate repos/o/r/issues/7/comments", "stdout": "[]"},
        {"match": "--method POST repos/o/r/issues/7/comments", "stdout": "555\n"},
    ]
    proc, out, step_summary = runner.run("comment", comment_env(write_summary(runner)))
    assert proc.returncode == 0, proc.stderr
    assert out["comment-id"] == "555"
    body = runner.log("gh")[-1]["body"]
    assert body.startswith(MARKER + "\n")
    assert "<!-- dep-scan run: 1001 attempt 2 -->" in body
    assert "### OWASP dep-scan: no findings need your attention" in body
    assert "Left the dep-scan comment" in step_summary


def test_comment_updates_only_its_own_comment(runner):
    comments = [
        {"id": 1, "user": {"login": "mallory"}, "body": MARKER + "\nspoofed"},
        {"id": 2, "user": {"login": "github-actions[bot]"}, "body": MARKER + "\nold run"},
    ]
    runner.gh_rules = [
        {"match": "api --paginate repos/o/r/issues/7/comments", "stdout": json.dumps(comments)},
        {"match": "--method PATCH repos/o/r/issues/comments/2", "stdout": "{}"},
    ]
    proc, out, _ = runner.run("comment", comment_env(write_summary(runner)))
    assert proc.returncode == 0, proc.stderr
    assert out["comment-id"] == "2"
    assert not any("comments/1" in " ".join(call["argv"]) for call in runner.log("gh"))


def test_comment_ignores_a_spoofed_marker(runner):
    comments = [{"id": 1, "user": {"login": "mallory"}, "body": MARKER + "\nspoofed"}]
    runner.gh_rules = [
        {"match": "api --paginate repos/o/r/issues/7/comments", "stdout": json.dumps(comments)},
        {"match": "--method POST repos/o/r/issues/7/comments", "stdout": "556\n"},
    ]
    proc, out, _ = runner.run("comment", comment_env(write_summary(runner)))
    assert proc.returncode == 0, proc.stderr
    assert out["comment-id"] == "556"


def test_comment_without_permission_does_not_fail_the_job(runner):
    runner.gh_rules = [
        {
            "match": "api --paginate repos/o/r/issues/7/comments",
            "stderr": "HTTP 403: Resource not accessible by integration\n",
            "exit": 1,
        }
    ]
    proc, out, step_summary = runner.run("comment", comment_env(write_summary(runner)))
    assert proc.returncode == 0
    assert "comment-id" not in out
    assert "HTTP 403" in step_summary
    assert "pull-requests: write" in step_summary


def test_comment_post_refused_does_not_fail_the_job(runner):
    runner.gh_rules = [
        {"match": "api --paginate repos/o/r/issues/7/comments", "stdout": "[]"},
        {"match": "--method POST", "stderr": "HTTP 403: Forbidden\n", "exit": 1},
    ]
    proc, _, step_summary = runner.run("comment", comment_env(write_summary(runner)))
    assert proc.returncode == 0
    assert "could not be created (HTTP 403: Forbidden)" in step_summary


def test_comment_cuts_a_summary_over_the_comment_limit(runner):
    runner.gh_rules = [
        {"match": "api --paginate repos/o/r/issues/7/comments", "stdout": "[]"},
        {"match": "--method POST", "stdout": "557\n"},
    ]
    heading = "### OWASP dep-scan: no findings need your attention\n\n"
    # Both parities of the heading's length, so the 64,000-byte cut lands
    # once on a character boundary and once inside a two-byte character.
    for pad in ("", "x"):
        summary = write_summary(runner, heading + pad + "é" * 40000 + "\n")
        proc, _, _ = runner.run("comment", comment_env(summary))
        assert proc.returncode == 0, proc.stderr
        body = runner.log("gh")[-1]["body"]
        assert len(body) <= 65536
        assert "\ufffd" not in body
        assert "cut to fit GitHub's comment size limit" in body
        assert "dep-scan-test" in body


def test_comment_cut_inside_the_details_block_closes_it(runner):
    runner.gh_rules = [
        {"match": "api --paginate repos/o/r/issues/7/comments", "stdout": "[]"},
        {"match": "--method POST", "stdout": "557\n"},
    ]
    text = (
        "### OWASP dep-scan: no findings need your attention\n\n"
        "<details>\n<summary>Scan details</summary>\n\n" + "row\n" * 20000 + "\n</details>\n"
    )
    summary = write_summary(runner, text)
    proc, _, _ = runner.run("comment", comment_env(summary))
    assert proc.returncode == 0, proc.stderr
    body = runner.log("gh")[-1]["body"]
    note = body.index("cut to fit GitHub's comment size limit")
    assert body.rindex("</details>") < note


def test_comment_skips_a_missing_summary(runner):
    proc, out, step_summary = runner.run("comment", comment_env(runner.tmp / "missing.md"))
    assert proc.returncode == 0
    assert "wrote no summary" in step_summary
    assert runner.log("gh") == []


def baseline_env(**overrides):
    env = {
        "GH_TOKEN": "token",
        "DEPSCAN_REPO": "o/r",
        "DEPSCAN_BASE_REF": "master",
        "DEPSCAN_ARTIFACT_NAME": "",
    }
    env.update(overrides)
    return env


def workflow_run(run_id, event, repo="o/r", conclusion="success"):
    return {
        "id": run_id,
        "event": event,
        "conclusion": conclusion,
        "head_repository": {"full_name": repo},
    }


def artifacts(expired=None):
    if expired is None:
        return json.dumps({"artifacts": []})
    return json.dumps({"artifacts": [{"name": "dep-scan-depscan", "expired": expired}]})


def test_baseline_takes_the_latest_same_repository_push_run_with_the_artifact(runner):
    stored = runner.tmp / "stored"
    stored.mkdir()
    (stored / "depscan.sarif").write_text("{}")
    runs = {
        "workflow_runs": [
            # A fork's pull request from a branch named master.
            workflow_run(10, "pull_request", repo="fork/r"),
            # A same-repository pull request run is no baseline either.
            workflow_run(9, "pull_request"),
            # The latest push run, whose artifact has expired.
            workflow_run(8, "push"),
            # A push run whose gate failed still stored its artifact.
            workflow_run(7, "push", conclusion="failure"),
            workflow_run(6, "push"),
        ]
    }
    runner.gh_rules = [
        {"match": "repos/o/r/actions/workflows/ci.yml/runs", "stdout": json.dumps(runs)},
        {"match": "actions/runs/8/artifacts", "stdout": artifacts(expired=True)},
        {"match": "actions/runs/7/artifacts", "stdout": artifacts(expired=False)},
        {"match": "run download 7", "copy": str(stored)},
    ]
    proc, out, _ = runner.run("baseline", baseline_env())
    assert proc.returncode == 0, proc.stderr
    assert out["found"] == "true"
    assert out["run-id"] == "7"
    assert out["run-url"] == "https://github.com/o/r/actions/runs/7"
    assert out["artifact-name"] == "dep-scan-depscan"
    assert (Path(out["dir"]) / "depscan.sarif").is_file()
    calls = [" ".join(call["argv"]) for call in runner.log("gh")]
    listing = calls[0]
    assert "branch=master" in listing and "status=completed" in listing
    assert "status=success" not in listing
    assert not any("runs/10" in call or "runs/9/" in call for call in calls)
    assert any("name=dep-scan-depscan" in call for call in calls)


def test_baseline_reports_a_listing_the_token_may_not_read(runner):
    runner.gh_rules = [
        {
            "match": "actions/workflows/ci.yml/runs",
            "stderr": "HTTP 403: Resource not accessible by integration\n",
            "exit": 1,
        }
    ]
    proc, out, _ = runner.run("baseline", baseline_env())
    assert proc.returncode == 0, proc.stderr
    assert out["found"] == "false"
    assert "HTTP 403" in out["note"] and "actions: read" in out["note"]
    assert "::warning title=dep-scan baseline::" in proc.stdout


def test_baseline_reports_no_run_with_the_artifact(runner):
    runs = {"workflow_runs": [workflow_run(5, "push")]}
    runner.gh_rules = [
        {"match": "actions/workflows/ci.yml/runs", "stdout": json.dumps(runs)},
        {"match": "actions/runs/5/artifacts", "stdout": artifacts()},
    ]
    proc, out, _ = runner.run("baseline", baseline_env(DEPSCAN_ARTIFACT_NAME="mine"))
    assert proc.returncode == 0, proc.stderr
    assert out["found"] == "false"
    assert out["artifact-name"] == "mine"
    assert "holds a `mine` artifact" in out["note"]


def test_baseline_notes_a_push_run_stores_the_baseline(runner):
    proc, out, _ = runner.run(
        "baseline",
        baseline_env(DEPSCAN_BASE_REF=""),
        {"GITHUB_EVENT_NAME": "push", "GITHUB_REF_NAME": "master"},
    )
    assert proc.returncode == 0, proc.stderr
    assert out["found"] == "false"
    assert "push run on master stores its scan directory" in out["note"]
    assert runner.log("gh") == []


def test_scan_mounts_the_baseline_outside_the_checkout(runner):
    baseline = runner.tmp / "baseline"
    baseline.mkdir()
    proc, out, _ = runner.run(
        "scan",
        scan_env(
            DEPSCAN_BASELINE_FOUND="true",
            DEPSCAN_BASELINE_RUN_URL="https://github.com/o/r/actions/runs/7",
            DEPSCAN_BASELINE_DIR=str(baseline),
        ),
    )
    assert proc.returncode == 0, proc.stderr
    docker_args = runner.log("docker")[0]
    assert f"{baseline}:/dep-scan-baseline:ro" in docker_args
    assert "DEPSCAN_BASELINE=/dep-scan-baseline" in docker_args
    assert not any(".dep-scan-baseline" in arg for arg in docker_args)
    scan_args = runner.log("depscan")[0]
    assert scan_args[scan_args.index("--baseline") + 1] == str(baseline)
    summary = Path(out["summary-file"]).read_text(encoding="utf-8")
    assert summary.endswith(
        "<sub>Compared with [the latest scan of the base branch]"
        "(https://github.com/o/r/actions/runs/7).</sub>\n"
    )


def test_scan_puts_the_baseline_note_in_the_summary_file(runner):
    proc, out, _ = runner.run(
        "scan", scan_env(DEPSCAN_BASELINE_NOTE="No baseline: none of the runs.")
    )
    assert proc.returncode == 0, proc.stderr
    summary = Path(out["summary-file"]).read_text(encoding="utf-8")
    assert summary.endswith("\n<sub>No baseline: none of the runs.</sub>\n")
    # The summary's own heading comes first, the note after it.
    assert not summary.startswith("<sub>")


def test_args_split_on_whitespace_only(runner):
    # A file the glob would match if the scan step expanded it.
    (runner.workspace / "match-me.txt").write_text("")
    args = "--fail-on category=vulnerability,reach=reached\n  --vdb-flavor\tapp-only '*.txt' \"two words\" a\\\\b"
    proc, _, _ = runner.run("scan", scan_env(DEPSCAN_ARGS=args))
    assert proc.returncode == 0, proc.stderr
    scan_args = runner.log("depscan")[0]
    extra = scan_args[scan_args.index("js") + 1 :]
    assert extra == [
        "--fail-on",
        "category=vulnerability,reach=reached",
        "--vdb-flavor",
        "app-only",
        "'*.txt'",
        '"two',
        'words"',
        "a\\\\b",
    ]


def test_args_do_not_expand_globs(runner):
    (runner.workspace / "match-me.txt").write_text("")
    proc, _, _ = runner.run("scan", scan_env(DEPSCAN_ARGS="*.txt"))
    assert proc.returncode == 0, proc.stderr
    assert runner.log("depscan")[0][-1] == "*.txt"


def test_sarif_upload_needs_a_file_and_a_writable_token():
    # The upload step's condition runs on the runner, so the test reads it:
    # without a SARIF file, or on a fork or Dependabot pull request whose
    # token cannot write security events, the upload would fail the job.
    steps = action_steps()
    upload = steps["Upload the SARIF log to code scanning"]["if"]
    assert "hashFiles(format('{0}/*.sarif', inputs.reports-dir)) != ''" in upload
    assert "github.event.pull_request.head.repo.full_name != github.repository" in upload
    assert "github.actor == 'dependabot[bot]'" in upload
    assert "inputs.upload-sarif == 'true'" in upload
    note = steps["Note the skipped SARIF upload"]["if"]
    assert "hashFiles(format('{0}/*.sarif', inputs.reports-dir)) == ''" in note


def test_scan_keeps_the_summary_of_a_failing_gate(runner):
    proc, out, step_summary = runner.run(
        "scan", scan_env(), {"FAKE_SCAN_EXIT": "3", "FAKE_REPORT": "gate"}
    )
    assert proc.returncode == 0, proc.stderr
    assert out["exitcode"] == "3"
    assert out["summary-ok"] == "true"
    assert "Gate: fail" in step_summary
    assert "no Markdown summary" not in step_summary
    gate, _, _ = runner.run("gate", {"DEPSCAN_EXIT_CODE": "3", "DEPSCAN_SUMMARY_OK": "true"})
    assert gate.returncode == 3


def test_report_gets_the_scan_decisions_and_baseline(runner):
    baseline = runner.tmp / "baseline"
    baseline.mkdir()
    proc, _, _ = runner.run(
        "scan",
        scan_env(
            DEPSCAN_DECISIONS="app/.depscan/decisions.toml",
            DEPSCAN_BASELINE_FOUND="true",
            DEPSCAN_BASELINE_RUN_URL="https://github.com/o/r/actions/runs/7",
            DEPSCAN_BASELINE_DIR=str(baseline),
        ),
    )
    assert proc.returncode == 0, proc.stderr
    report = runner.log("depscan")[1]
    assert report[0] == "report"
    assert report[report.index("--baseline") + 1] == str(baseline)
    assert report[report.index("--decisions") + 1] == str(
        runner.workspace / "app/.depscan/decisions.toml"
    )
