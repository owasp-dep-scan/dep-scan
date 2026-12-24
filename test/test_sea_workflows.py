"""Properties of the standalone binary and Homebrew workflows.

Each test guards a property whose loss would not show up on a pull request:
the tag-only jobs never run there. The shell steps of those jobs are also run,
with stand-ins for ``gh``, ``git`` and ``sleep``, on the systems that have the
shell tools the Linux runners give them.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from depscan.lib.doctor import capabilities

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
SEA = ["sea-linux.yml", "sea-alpine.yml", "sea-mac.yml", "sea-win.yml"]
ALL = [*SEA, "homebrew.yml"]

#: Commands that run code from the repository or its dependencies.
PROJECT_CODE = re.compile(r"\b(uv|pip|npm|pyinstaller|docker|python3?)\b|build/|contrib/|\./")


def load(name: str) -> dict:
    document = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    # YAML 1.1 reads the key "on" as true.
    document["on"] = document.pop(True)
    return document


def steps_of(job: dict) -> list[dict]:
    return job["steps"]


def scripts(job: dict) -> str:
    return "\n".join(step.get("run", "") for step in steps_of(job))


TAG_ONLY = ["attest", "await-release", "attach"]
ON_TAGS = "startsWith(github.ref, 'refs/tags/')"
NOT_ON_PULL_REQUESTS = (
    "github.repository == 'owasp-dep-scan/dep-scan' && github.event_name != 'pull_request'"
)


def sea_jobs(name: str) -> tuple[dict, dict, dict, dict]:
    """The build job and the three tag-only jobs that follow it, in order."""
    jobs = load(name)["jobs"]
    builds = [job_id for job_id in jobs if job_id not in TAG_ONLY]
    assert len(builds) == 1 and set(jobs) == {*builds, *TAG_ONLY}
    previous = builds[0]
    for job_id in TAG_ONLY:
        assert jobs[job_id]["needs"] == previous
        previous = job_id
    return jobs[builds[0]], jobs["attest"], jobs["await-release"], jobs["attach"]


def step_named(job: dict, name: str) -> dict:
    found = [step for step in steps_of(job) if step.get("name") == name]
    assert len(found) == 1, name
    return found[0]


@pytest.mark.parametrize("name", ALL)
def test_actions_are_pinned_to_commit_shas(name):
    used = [
        step["uses"]
        for job in load(name)["jobs"].values()
        for step in job["steps"]
        if "uses" in step
    ]
    assert used
    for action in used:
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", action), action


@pytest.mark.parametrize("name", ALL)
def test_workflows_grant_nothing_by_default_and_name_no_local_path(name):
    assert load(name)["permissions"] == {}
    assert "/Users/" not in (WORKFLOWS / name).read_text(encoding="utf-8")


@pytest.mark.parametrize("name", ALL)
def test_no_expression_is_expanded_from_an_input_inside_a_script(name):
    for job in load(name)["jobs"].values():
        for step in job["steps"]:
            run = step.get("run", "")
            assert "${{ inputs." not in run and "${{ secrets." not in run


@pytest.mark.parametrize("name", SEA)
def test_binaries_are_built_on_master(name):
    triggers = load(name)["on"]
    assert "master" in triggers["push"]["branches"]
    assert triggers["push"]["tags"] == ["v*"]
    assert "workflow_dispatch" in triggers
    assert ("pull_request" in triggers) == (name != "sea-mac.yml")


def test_the_self_hosted_mac_runs_no_code_of_a_pull_request():
    """The machine is kept between jobs and builds other releases too."""
    workflow = load("sea-mac.yml")
    assert not {"pull_request", "pull_request_target"} & set(workflow["on"])
    build, *others = sea_jobs("sea-mac.yml")
    assert build["runs-on"] == ["self-hosted", "appthreat-mac"]
    assert build["if"] == NOT_ON_PULL_REQUESTS
    assert build["timeout-minutes"] <= 60
    # Nothing that another job left in the home folder is used.
    [smoke] = [step for step in steps_of(build) if "smoke_test.py" in step.get("run", "")]
    for name in ("VDB_HOME", "DOCKER_CONFIG"):
        assert smoke["env"][name].startswith("${{ runner.temp }}/")
    for job in others:
        assert job["runs-on"] == "ubuntu-24.04"
    for name in SEA:
        if name != "sea-mac.yml":
            assert "appthreat-mac" not in str(load(name))


@pytest.mark.parametrize("name", SEA)
def test_the_job_that_runs_project_code_can_only_read(name):
    build, attest, wait, attach = sea_jobs(name)
    assert build["permissions"] == {"contents": "read"}
    assert attest["permissions"] == {"id-token": "write", "attestations": "write"}
    assert wait["permissions"] == {"contents": "read"}
    assert attach["permissions"] == {"contents": "write"}
    for job in (attest, wait, attach):
        assert job["if"] == ON_TAGS
        for step in steps_of(job):
            assert not step.get("uses", "").startswith("actions/checkout@")
            assert not PROJECT_CODE.search(step.get("run", "")), step["name"]


def test_the_project_code_pattern_matches_what_the_build_jobs_run():
    for name in SEA:
        assert PROJECT_CODE.search(scripts(sea_jobs(name)[0]))


@pytest.mark.parametrize("name", ALL)
def test_no_step_can_fail_quietly_or_be_switched_off(name):
    """Every condition is listed here, so a new one has to be looked at."""
    allowed = {ON_TAGS, "steps.token.outputs.enabled == 'true'"}
    for job_id, job in load(name)["jobs"].items():
        assert "continue-on-error" not in job, job_id
        expected = ON_TAGS
        if (name, job_id) == ("sea-mac.yml", "Depscan-SEA-Mac-Build"):
            expected = NOT_ON_PULL_REQUESTS
        assert job.get("if", expected) == expected, job_id
        for step in steps_of(job):
            assert "continue-on-error" not in step, step.get("name")
            condition = step.get("if")
            assert condition is None or condition in allowed, step.get("name")
            if condition:
                assert step["name"] == "Push the formula to the tap"
            assert "set +e" not in step.get("run", ""), step.get("name")


@pytest.mark.parametrize("name", SEA)
def test_assets_are_attached_only_after_both_attestations_verify(name):
    _, attest, _, attach = sea_jobs(name)

    def position(job, predicate) -> int:
        found = [index for index, step in enumerate(steps_of(job)) if predicate(step)]
        assert len(found) == 1
        return found[0]

    check = position(attest, lambda s: "sha256sum --check" in s.get("run", ""))
    provenance = position(attest, lambda s: "attest-build-provenance@" in s.get("uses", ""))
    sbom = position(attest, lambda s: s.get("uses", "").startswith("actions/attest@"))
    verify = position(attest, lambda s: "gh attestation verify" in s.get("run", ""))
    assert check < provenance < sbom < verify == len(steps_of(attest)) - 1
    assert steps_of(attest)[sbom]["with"]["sbom-path"].endswith(".cdx.json")
    step = steps_of(attest)[verify]
    assert step["env"]["SIGNER"].endswith(f"/.github/workflows/{name}")

    checked = position(attach, lambda s: "sha256sum --check" in s.get("run", ""))
    released = position(attach, lambda s: "action-gh-release@" in s.get("uses", ""))
    assert checked < released == len(steps_of(attach)) - 1


@pytest.mark.parametrize("name", SEA)
def test_a_binary_job_never_marks_a_release_latest(name):
    attach = sea_jobs(name)[3]
    release = steps_of(attach)[-1]["with"]
    assert release["make_latest"] == "false"
    assert release["prerelease"] == "${{ steps.release.outputs.prerelease }}"


#: The smoke test, as each platform runs it. Anything added to these lines, a
#: fallback or a condition, is a change of what the workflow checks.
SMOKE_RUN = {
    "sea-linux.yml": [
        'python3 build/sea-hooks/smoke_test.py --binary "dist/${{ matrix.binary_name }}" \\',
        '--cdxgen-version "${CDXGEN_SEA_VERSION}" --work-dir "${RUNNER_TEMP}/sea-smoke"',
    ],
    "sea-mac.yml": [
        'python3 build/sea-hooks/smoke_test.py --binary "dist/${{ matrix.binary_name }}" \\',
        '--cdxgen-version "${CDXGEN_SEA_VERSION}" --work-dir "${RUNNER_TEMP}/sea-smoke"',
    ],
    "sea-win.yml": [
        'python build/sea-hooks/smoke_test.py --binary "dist/$env:BINARY_NAME.exe" `',
        '--cdxgen-version "$env:CDXGEN_SEA_VERSION" --work-dir "$env:RUNNER_TEMP/sea-smoke"',
        "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }",
    ],
}


def _lines(script: str) -> list[str]:
    return [line.strip() for line in script.strip().splitlines()]


@pytest.mark.parametrize("name", sorted(SMOKE_RUN))
def test_the_smoke_test_step_runs_the_shared_script_and_nothing_else(name):
    step = step_named(sea_jobs(name)[0], "Smoke test the binary")
    assert _lines(step["run"]) == SMOKE_RUN[name]


def test_the_alpine_container_runs_the_shared_smoke_test():
    script = scripts(sea_jobs("sea-alpine.yml")[0])
    assert "alpine:3.20 sh -euc" in script
    lines = _lines(script)
    start = lines.index('python3 build/sea-hooks/smoke_test.py --binary "dist/${BINARY_NAME}" \\')
    assert lines[start + 1] == (
        '--cdxgen-version "${CDXGEN_SEA_VERSION}" --work-dir /tmp/sea-smoke'
    )
    assert lines[start - 1] == 'echo "::group::smoke test"'
    assert lines[start + 2] == 'echo "::endgroup::"'


@pytest.mark.parametrize("name", SEA)
def test_every_platform_writes_and_uploads_the_sbom(name):
    build = sea_jobs(name)[0]
    script = scripts(build)
    assert "build/sea-hooks/binary_sbom.py" in script
    assert "doctor --require" not in script
    assert "--scan-arg" not in script
    upload = [s for s in steps_of(build) if "upload-artifact@" in s.get("uses", "")]
    binary, sha256, sbom = upload[0]["with"]["path"].strip().splitlines()
    assert (sha256, sbom) == (f"{binary}.sha256", f"{binary}.cdx.json")


@pytest.mark.parametrize("name", SEA)
def test_every_platform_bundles_blint_data_and_its_disassembler(name):
    """PyInstaller collects neither on its own account: without blint's data
    the frozen binary writes no binary BOM."""
    script = scripts(sea_jobs(name)[0])
    for flag in (
        "--collect-data blint",
        "--collect-all nyxstone",
        "--hidden-import=nyxstone_cpp",
    ):
        assert flag in script, flag


def test_the_doctor_gate_names_capabilities_dep_scan_implements():
    source = (REPO_ROOT / "build" / "sea-hooks" / "smoke_test.py").read_text(encoding="utf-8")
    found = re.search(r'DOCTOR_CAPABILITIES = "([^"]+)"', source)
    assert found
    gate = found.group(1).split(",")
    assert gate == ["reachability", "license", "mcp", "services", "ai", "binary", "crypto"]
    implemented = {spec.name for spec in capabilities() if spec.implemented}
    assert set(gate) <= implemented


def test_every_platform_bundles_the_same_cdxgen():
    versions = {sea_jobs(name)[0]["env"]["CDXGEN_SEA_VERSION"] for name in SEA}
    assert len(versions) == 1


def test_windows_checks_the_exit_code_of_every_native_command():
    build = sea_jobs("sea-win.yml")[0]
    native = re.compile(r"^(\$\w+ = )?(uv|python|gh|&) ")
    checked = 0
    for step in steps_of(build):
        if step.get("shell") != "pwsh":
            continue
        script = step["run"].replace("`\n", " ")
        lines = [
            line.strip()
            for line in script.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        for index, line in enumerate(lines[:-1]):
            if native.match(line):
                checked += 1
                assert "$LASTEXITCODE" in lines[index + 1], f"{step['name']}: {line}"
    assert checked >= 6


def test_the_tap_is_updated_only_when_asked_with_a_tag():
    workflow = load("homebrew.yml")
    assert set(workflow["on"]) == {"workflow_call", "workflow_dispatch"}
    call = workflow["on"]["workflow_call"]
    assert call["inputs"]["tag"]["required"] is True
    assert call["secrets"]["HOMEBREW_TAP_TOKEN"]["required"] is False
    assert workflow["on"]["workflow_dispatch"]["inputs"]["tag"]["required"] is True

    job = workflow["jobs"]["update-tap"]
    assert job["permissions"] == {"contents": "read", "attestations": "read"}
    steps = steps_of(job)
    assert "^v[0-9]+\\.[0-9]+\\.[0-9]+$" in steps[0]["run"]
    assert steps[1]["with"]["ref"] == "refs/tags/${{ inputs.tag }}"
    script = scripts(job)
    assert script.index("gh attestation verify") < script.index("git -C tap push")
    assert "--signer-workflow" in script and "--source-ref" in script
    # The token never becomes part of a URL.
    assert "@github.com" not in script


# The shell steps, run.

needs_runner_shell = pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("jq") or not shutil.which("sha256sum"),
    reason="the steps run on Linux runners and need bash, jq and sha256sum",
)


class Shell:
    """A directory to run a step in, with stand-ins for some commands."""

    def __init__(self, path: Path):
        self.path = path
        self.log = path / "calls.log"
        self.log.write_text("", encoding="utf-8")
        (path / "bin").mkdir()
        self.stub("sleep", "exit 0")

    def stub(self, name: str, body: str) -> None:
        script = self.path / "bin" / name
        script.write_text(
            f'#!/usr/bin/env bash\necho "{name} $*" >> "{self.log}"\n{body}\n', encoding="utf-8"
        )
        script.chmod(0o755)

    def run(self, script: str, **env: str) -> subprocess.CompletedProcess:
        environment = {
            "PATH": f"{self.path / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(self.path),
            "GITHUB_OUTPUT": str(self.path / "output"),
            **env,
        }
        return subprocess.run(
            ["bash", "-e", "-c", script],
            cwd=self.path,
            env=environment,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def calls(self, prefix: str) -> list[str]:
        lines = self.log.read_text(encoding="utf-8").splitlines()
        return [line for line in lines if line.startswith(prefix)]

    def output(self) -> str:
        return (self.path / "output").read_text(encoding="utf-8")


@pytest.fixture
def shell(tmp_path):
    return Shell(tmp_path)


def _asset(directory: Path, name: str, recorded: str | None = None) -> None:
    directory.mkdir(exist_ok=True)
    (directory / name).write_bytes(name.encode())
    digest = recorded or hashlib.sha256(name.encode()).hexdigest()
    (directory / f"{name}.sha256").write_text(f"{digest}  {name}\n", encoding="utf-8")


BINARY = "depscan-linux-amd64"


@needs_runner_shell
@pytest.mark.parametrize("name", SEA)
def test_a_binary_that_does_not_match_its_sha256_is_not_attested_or_attached(name, shell):
    for job in (sea_jobs(name)[1], sea_jobs(name)[3]):
        script = step_named(job, "Check the sha256 the build recorded")["run"]
        _asset(shell.path / "dist", BINARY)
        assert shell.run(script, BINARY=BINARY).returncode == 0
        _asset(shell.path / "dist", BINARY, recorded="0" * 64)
        assert shell.run(script, BINARY=BINARY).returncode != 0
        (shell.path / "dist" / f"{BINARY}.sha256").write_text(
            f"{hashlib.sha256(b'other').hexdigest()}  other\n", encoding="utf-8"
        )
        (shell.path / "dist" / "other").write_bytes(b"other")
        assert shell.run(script, BINARY=BINARY).returncode != 0


@needs_runner_shell
@pytest.mark.parametrize("name", SEA)
@pytest.mark.parametrize(
    "gh, succeeds, calls",
    [
        ("exit 0", True, 2),
        ("exit 1", False, 6),
        ("[ -e seen ] && exit 0; touch seen; exit 1", True, 3),
        ('[[ "$*" == *cyclonedx* ]] && exit 1; exit 0', False, 7),
    ],
    ids=["verifies", "never", "second-try", "no-sbom"],
)
def test_the_verification_retries_and_then_fails(name, shell, gh, succeeds, calls):
    step = step_named(sea_jobs(name)[1], "Verify both attestations")
    shell.stub("gh", gh)
    result = shell.run(
        step["run"],
        BINARY=BINARY,
        SIGNER=f"o/r/.github/workflows/{name}",
        GITHUB_REPOSITORY="o/r",
        GITHUB_REF="refs/tags/v7.0.0",
    )
    assert (result.returncode == 0) is succeeds, result.stdout
    verifications = shell.calls("gh attestation verify")
    assert len(verifications) == calls
    for call in verifications:
        assert "--source-ref refs/tags/v7.0.0" in call
        assert f"--signer-workflow o/r/.github/workflows/{name}" in call


@needs_runner_shell
@pytest.mark.parametrize("name", SEA)
@pytest.mark.parametrize(
    "gh, succeeds",
    [("echo false", True), ("echo true", False), ("echo '{}'; exit 1", False)],
    ids=["published", "draft", "none"],
)
def test_nothing_is_attached_before_the_release_is_published(name, shell, gh, succeeds):
    step = step_named(sea_jobs(name)[2], "Wait for the published release")
    shell.stub("gh", gh)
    # 300 polls of 30 seconds in the workflow; three here.
    assert "$(seq 1 300)" in step["run"] and "sleep 30" in step["run"]
    shell.stub("seq", "echo 1 2 3")
    result = shell.run(step["run"], GITHUB_REPOSITORY="o/r", GITHUB_REF_NAME="v7.0.0")
    assert (result.returncode == 0) is succeeds
    calls = shell.calls("gh api repos/o/r/releases/tags/v7.0.0")
    assert len(calls) == (1 if succeeds else 3)


@needs_runner_shell
@pytest.mark.parametrize("name", SEA)
@pytest.mark.parametrize(
    "ref, prerelease", [("refs/tags/v7.0.0", "false"), ("refs/tags/v7.0.0rc1", "true")]
)
def test_only_a_final_tag_is_a_full_release(name, shell, ref, prerelease):
    step = step_named(sea_jobs(name)[3], "Name the release kind")
    assert shell.run(step["run"], GITHUB_REF=ref).returncode == 0
    assert shell.output() == f"prerelease={prerelease}\n"


# The Homebrew steps.

ASSETS = ["depscan-darwin-arm64", "depscan-linux-arm64", "depscan-linux-amd64"]


def tap_step(name: str) -> str:
    return step_named(load("homebrew.yml")["jobs"]["update-tap"], name)["run"]


@needs_runner_shell
@pytest.mark.parametrize(
    "tag, succeeds", [("v7.0.0", True), ("v7.0.0rc1", False), ("main", False), ("v7.0", False)]
)
def test_the_tap_step_refuses_a_tag_that_is_not_final(shell, tag, succeeds):
    assert (shell.run(tap_step("Check the tag"), TAG=tag).returncode == 0) is succeeds


@needs_runner_shell
@pytest.mark.parametrize(
    "token, repository, code, output",
    [
        ("secret", "owasp-dep-scan/dep-scan", 0, "enabled=true\n"),
        ("", "owasp-dep-scan/dep-scan", 1, ""),
        ("", "someone/dep-scan", 0, "enabled=false\n"),
    ],
    ids=["token", "upstream-without", "fork-without"],
)
def test_a_missing_tap_token_fails_upstream_only(shell, token, repository, code, output):
    (shell.path / "output").write_text("", encoding="utf-8")
    result = shell.run(
        tap_step("Check the tap token"),
        TAG="v7.0.0",
        HOMEBREW_TAP_TOKEN=token,
        GITHUB_REPOSITORY=repository,
    )
    assert result.returncode == code
    assert shell.output() == output


@needs_runner_shell
@pytest.mark.parametrize("uploading", [None, "depscan-linux-arm64.sha256"])
def test_the_tap_waits_for_uploaded_assets_and_gives_up(shell, uploading):
    assets = [
        {"name": name, "state": "starter" if name == uploading else "uploaded"}
        for binary in ASSETS
        for name in (binary, f"{binary}.sha256")
    ]
    (shell.path / "release.json").write_text(json.dumps({"assets": assets}), encoding="utf-8")
    # gh applies the -q filter to the JSON it fetched, as jq does.
    shell.stub("gh", 'jq -r "${@: -1}" release.json')
    result = shell.run(tap_step("Wait for the binaries"), TAG="v7.0.0", GITHUB_REPOSITORY="o/r")
    assert (result.returncode == 0) is (uploading is None), result.stdout
    assert len(shell.calls("gh release view")) == (1 if uploading is None else 40)


@needs_runner_shell
@pytest.mark.parametrize(
    "recorded, verify, succeeds",
    [(None, 0, True), ("0" * 64, 0, False), (None, 1, False)],
    ids=["good", "sha256", "attestation"],
)
def test_the_tap_takes_only_binaries_that_verify(shell, recorded, verify, succeeds):
    for binary in ASSETS:
        _asset(shell.path / "release", binary, recorded)
    shell.stub(
        "gh",
        f'[ "$1" = attestation ] && exit {verify}\ncp "{shell.path}/release/$7" "{shell.path}/release/$9" .',
    )
    result = shell.run(
        tap_step("Download and verify the binaries"), TAG="v7.0.0", GITHUB_REPOSITORY="o/r"
    )
    assert (result.returncode == 0) is succeeds, result.stderr
    verifications = shell.calls("gh attestation verify")
    if succeeds:
        workflows = {"depscan-darwin-arm64": "sea-mac.yml"}
        for binary, call in zip(ASSETS, verifications, strict=True):
            workflow = workflows.get(binary, "sea-linux.yml")
            assert call.startswith(f"gh attestation verify {binary} ")
            assert "--source-ref refs/tags/v7.0.0" in call
            assert call.endswith(f"--signer-workflow o/r/.github/workflows/{workflow}")
    elif verify:
        assert len(verifications) == 6
    else:
        assert not verifications


def _tap(shell: Shell, tap_version: str) -> None:
    """The rendered step's surroundings: the template, the sha256 files and a tap."""
    shutil.copytree(REPO_ROOT / "contrib" / "homebrew", shell.path / "contrib" / "homebrew")
    for binary in ASSETS:
        _asset(shell.path / "assets", binary)
    shell.stub(
        "git",
        'if [ "$1" = clone ]; then mkdir -p tap/Formula\n'
        f"  printf '  version \"{tap_version}\"\\n' > tap/Formula/dep-scan.rb; fi\n"
        'case "$*" in *"diff --cached"*) exit 1 ;; esac',
    )


@needs_runner_shell
@pytest.mark.parametrize(
    "tap_version, broken, succeeds, pushed",
    [("6.3.2", False, True, True), ("7.1.0", False, True, False), ("6.3.2", True, False, False)],
    ids=["moves", "tap-is-newer", "renderer-fails"],
)
def test_the_push_happens_only_for_a_rendered_newer_formula(
    shell, tap_version, broken, succeeds, pushed
):
    _tap(shell, tap_version)
    if broken:
        (shell.path / "assets" / f"{ASSETS[0]}.sha256").unlink()
    result = shell.run(
        tap_step("Push the formula to the tap"), TAG="v7.0.0", HOMEBREW_TAP_TOKEN="s3cret"
    )
    assert (result.returncode == 0) is succeeds, result.stderr
    assert bool(shell.calls("git -C tap push")) is pushed
    assert shell.calls("git clone")
    assert not any("s3cret" in call for call in shell.calls("git"))


@needs_runner_shell
def test_the_render_step_fails_when_the_renderer_does(shell):
    _tap(shell, "6.3.2")
    script = tap_step("Render the formula")
    assert shell.run(script, TAG="v7.0.0").returncode == 0
    (shell.path / "assets" / f"{ASSETS[0]}.sha256").unlink()
    assert shell.run(script, TAG="v7.0.0").returncode != 0
