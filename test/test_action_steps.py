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
    assert "# OWASP dep-scan summary" in summary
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


def write_summary(runner, text="# OWASP dep-scan summary\n\nVerdict: pass\n"):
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
    assert "# OWASP dep-scan summary" in body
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
    summary = write_summary(runner, "# OWASP dep-scan summary\n\n" + "é" * 40000 + "\n")
    proc, _, _ = runner.run("comment", comment_env(summary))
    assert proc.returncode == 0, proc.stderr
    body = runner.log("gh")[-1]["body"]
    assert len(body) <= 65536
    assert "cut to fit GitHub's comment size limit" in body
    assert "dep-scan-test" in body


def test_comment_skips_a_missing_summary(runner):
    proc, out, step_summary = runner.run(
        "comment", comment_env(runner.tmp / "missing.md")
    )
    assert proc.returncode == 0
    assert "wrote no summary" in step_summary
    assert runner.log("gh") == []
