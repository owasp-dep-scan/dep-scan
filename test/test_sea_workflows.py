"""Properties of the standalone binary and Homebrew workflows.

Each test guards a property whose loss would not show up on a pull request:
the tag-only jobs never run there.
"""

import re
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


def build_and_publish(name: str) -> tuple[dict, dict]:
    jobs = load(name)["jobs"]
    builds = [job_id for job_id in jobs if job_id != "publish"]
    assert len(builds) == 1 and "publish" in jobs
    assert jobs["publish"]["needs"] == builds[0]
    return jobs[builds[0]], jobs["publish"]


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
    assert "pull_request" in triggers


@pytest.mark.parametrize("name", SEA)
def test_the_job_that_runs_project_code_can_only_read(name):
    build, publish = build_and_publish(name)
    assert build["permissions"] == {"contents": "read"}
    assert publish["permissions"] == {
        "contents": "write",
        "id-token": "write",
        "attestations": "write",
    }
    assert publish["if"] == "startsWith(github.ref, 'refs/tags/')"
    for step in steps_of(publish):
        assert not step.get("uses", "").startswith("actions/checkout@")
        assert not PROJECT_CODE.search(step.get("run", "")), step["name"]


def test_the_project_code_pattern_matches_what_the_build_jobs_run():
    for name in SEA:
        build, _ = build_and_publish(name)
        assert PROJECT_CODE.search(scripts(build))


@pytest.mark.parametrize("name", SEA)
def test_assets_are_attached_only_after_both_attestations_verify(name):
    _, publish = build_and_publish(name)
    steps = steps_of(publish)

    def position(predicate) -> int:
        found = [index for index, step in enumerate(steps) if predicate(step)]
        assert len(found) == 1
        return found[0]

    check = position(lambda s: "sha256sum --check" in s.get("run", ""))
    provenance = position(lambda s: "attest-build-provenance@" in s.get("uses", ""))
    sbom = position(lambda s: s.get("uses", "").startswith("actions/attest@"))
    verify = position(lambda s: "gh attestation verify" in s.get("run", ""))
    attach = position(lambda s: "action-gh-release@" in s.get("uses", ""))
    assert check < provenance < sbom < verify < attach == len(steps) - 1
    assert steps[sbom]["with"]["sbom-path"].endswith(".cdx.json")

    script = steps[verify]["run"].replace("\\\n", " ")
    commands = [line for line in script.splitlines() if "gh attestation verify" in line]
    assert len(commands) == 2
    for command in commands:
        for option in ("--repo", "--source-ref", "--signer-workflow"):
            assert option in command
        assert "||" not in command
    assert sum("--predicate-type https://cyclonedx.org/bom" in c for c in commands) == 1
    assert steps[verify]["env"]["SIGNER"].endswith(f"/.github/workflows/{name}")
    assert not any(step.get("continue-on-error") for step in steps)


@pytest.mark.parametrize("name", SEA)
def test_a_binary_job_never_marks_a_release_latest(name):
    _, publish = build_and_publish(name)
    release = steps_of(publish)[-1]["with"]
    assert release["make_latest"] == "false"
    assert release["prerelease"] == "${{ steps.release.outputs.prerelease }}"
    assert "^refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+$" in scripts(publish)


@pytest.mark.parametrize("name", SEA)
def test_every_platform_runs_the_shared_smoke_test_and_sbom(name):
    """The doctor gate lives in the smoke test, so it cannot differ between platforms."""
    build, _ = build_and_publish(name)
    script = scripts(build)
    assert "build/sea-hooks/smoke_test.py" in script
    assert "build/sea-hooks/binary_sbom.py" in script
    assert "doctor --require" not in script
    assert "--scan-arg" not in script
    upload = [s for s in steps_of(build) if "upload-artifact@" in s.get("uses", "")]
    binary, sha256, sbom = upload[0]["with"]["path"].strip().splitlines()
    assert (sha256, sbom) == (f"{binary}.sha256", f"{binary}.cdx.json")


def test_the_doctor_gate_names_capabilities_dep_scan_implements():
    source = (REPO_ROOT / "build" / "sea-hooks" / "smoke_test.py").read_text(encoding="utf-8")
    found = re.search(r'DOCTOR_CAPABILITIES = "([^"]+)"', source)
    assert found
    gate = found.group(1).split(",")
    assert gate == ["reachability", "license", "mcp", "services", "ai", "binary", "crypto"]
    implemented = {spec.name for spec in capabilities() if spec.implemented}
    assert set(gate) <= implemented


def test_every_platform_bundles_the_same_cdxgen():
    versions = {build_and_publish(name)[0]["env"]["CDXGEN_SEA_VERSION"] for name in SEA}
    assert len(versions) == 1


def test_windows_checks_the_exit_code_of_every_native_command():
    build, _ = build_and_publish("sea-win.yml")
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
