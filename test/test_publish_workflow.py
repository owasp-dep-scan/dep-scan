"""The publish and image test workflows, and the script they call.

The workflows cannot run here, so these tests hold the properties that keep a
run from failing half way through a release or from publishing something
that was not checked: the order of the doctor gate, the tags and the
upload to PyPI, the permissions of the jobs that attest, and the decisions
``contrib/release/publish_release.py`` takes from registry and release data.
"""

import hashlib
import importlib.util
import io
import json
import re
import subprocess
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest
import yaml

from depscan.lib import doctor

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
SCRIPT = "contrib/release/publish_release.py"

_SPEC = importlib.util.spec_from_file_location("publish_release", ROOT / SCRIPT)
assert _SPEC and _SPEC.loader
release = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(release)


def _load(name):
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


PUBLISH = _load("pythonpublish.yml")
IMAGE_TESTS = _load("imagetests.yml")
JOBS = PUBLISH["jobs"]


def _uses(step, action):
    return step.get("uses", "").startswith(action + "@")


def _position(job, predicate):
    found = [i for i, step in enumerate(job["steps"]) if predicate(step)]
    assert found, "no such step"
    return found


def _calls(command):
    return lambda step: command in step.get("run", "")


def _attests(step):
    return _uses(step, "actions/attest-build-provenance") or _uses(step, "actions/attest-sbom")


def _all_steps():
    for workflow in (PUBLISH, IMAGE_TESTS):
        for job in workflow["jobs"].values():
            yield from job.get("steps", [])


# Workflow properties


def test_jobs_that_attest_hold_the_tokens_attesting_needs():
    attesting = {
        name for name, job in JOBS.items() if any(_attests(s) for s in job.get("steps", []))
    }
    assert attesting == {"build-images", "deploy-manifest", "publish-pypi"}
    for name in attesting:
        permissions = JOBS[name]["permissions"]
        assert permissions.get("id-token") == "write", name
        assert permissions.get("attestations") == "write", name


def test_every_job_has_exactly_the_permissions_it_uses():
    read = {"contents": "read"}
    attest = {"id-token": "write", "attestations": "write"}
    assert {name: job["permissions"] for name, job in JOBS.items()} == {
        "build": read,
        "build-images": {**read, "packages": "write", **attest},
        "deploy-manifest": {**read, "packages": "write", **attest},
        "nydus": {**read, "packages": "write"},
        "publish-pypi": {**read, **attest},
        "release-assets": {"contents": "write"},
        "verify-release": {**read, "packages": "read", "attestations": "read"},
        "promote-release": {"contents": "write"},
        "move-latest": {**read, "packages": "write"},
        "homebrew": {**read, "attestations": "read"},
    }
    assert PUBLISH["permissions"] == read
    assert IMAGE_TESTS["permissions"] == {}


def test_the_build_job_is_given_no_secret():
    """It runs build backends and installs packages from the registries."""
    assert "env" not in JOBS["build"]
    assert "secrets." not in json.dumps([PUBLISH["env"], JOBS["build"]])
    with_token = [s for s in JOBS["build"]["steps"] if "token" in json.dumps(s)]
    assert [s["env"] for s in with_token] == [{"GH_TOKEN": "${{ github.token }}"}]
    assert "check-not-latest" in with_token[0]["run"]


def test_no_step_is_skipped_or_allowed_to_fail():
    """Every condition in the two workflows, so that a new one is a decision."""
    conditions, tolerated = {}, []
    for workflow in (PUBLISH, IMAGE_TESTS):
        for job_name, job in workflow["jobs"].items():
            if "if" in job:
                conditions[job_name] = job["if"]
            assert "continue-on-error" not in job
            for step in job.get("steps", []):
                if "if" in step:
                    conditions[f"{job_name}: {step['name']}"] = step["if"]
                if step.get("continue-on-error"):
                    tolerated.append(f"{job_name}: {step['name']}")
    tag = "startsWith(github.ref, 'refs/tags/')"
    final = "needs.build.outputs.final == 'true'"
    assert conditions == {
        "build: Check the tag against the package versions": tag,
        "build: Check that the release is not the latest one yet": (
            "steps.release.outputs.final == 'true'"
        ),
        "build: Scan dep-scan itself": tag,
        "build-images: Wait before the second attempt": "steps.build.outcome == 'failure'",
        "build-images: Build and push the image by digest, second attempt": (
            "steps.build.outcome == 'failure'"
        ),
        "nydus": "github.ref == 'refs/heads/master'",
        "publish-pypi": tag,
        "publish-pypi: Publish package distributions to PyPI": (
            "github.repository == 'owasp-dep-scan/dep-scan'"
        ),
        "release-assets": tag,
        "verify-release": tag,
        "promote-release": final,
        "move-latest": final,
        "homebrew": final,
    }
    # The second attempt is not tolerated, so two failed builds stop the job.
    assert tolerated == ["build-images: Build and push the image by digest", "nydus: nydusify"]


def test_every_image_attestation_is_pushed_and_the_sbom_attested_is_the_reduced_one():
    named = [s for s in _all_steps() if "subject-name" in s.get("with", {})]
    assert len(named) == 4
    assert all(s["with"]["push-to-registry"] is True for s in named)
    images = JOBS["build-images"]["steps"]
    [sbom] = [s for s in images if _uses(s, "actions/attest-sbom")]
    assert sbom["with"]["sbom-path"] == "${{ runner.temp }}/attest.cdx.json"
    [reduce] = [s for s in images if "reduce-sbom" in s.get("run", "")]
    assert '"${RUNNER_TEMP}/attest.cdx.json"' in reduce["run"]
    [source] = [s for s in JOBS["publish-pypi"]["steps"] if _uses(s, "actions/attest-sbom")]
    assert source["with"]["sbom-path"] == "release-files/bom.json"


def test_a_digest_is_passed_to_attest_with_one_algorithm_prefix():
    digests = [
        s["with"]["subject-digest"] for s in _all_steps() if "subject-digest" in s.get("with", {})
    ]
    assert digests
    for value in digests:
        assert re.fullmatch(r"\$\{\{ steps\.[a-z]+\.outputs\.[a-z]+ \}\}", value), value


def test_the_image_is_pushed_by_digest_and_gated_before_it_is_attested():
    job = JOBS["build-images"]
    first, build = _position(job, lambda s: _uses(s, "docker/build-push-action"))
    options = job["steps"][build]["with"]
    assert job["steps"][first]["with"] == options
    assert "push-by-digest=true" in options["outputs"]
    assert options["provenance"] is False
    assert "tags" not in options and "push" not in options
    [gate] = _position(job, _calls("doctor-gate"))
    assert "@${{ steps.image.outputs.digest }}" in job["steps"][gate]["env"]["IMAGE"]
    [named] = _position(job, _calls("image-digest"))
    assert job["steps"][named]["id"] == "image"
    assert "steps.build.outcome == 'success'" in job["steps"][named]["env"]["DIGEST"]
    [pull] = _position(job, _calls("docker pull"))
    assert first < build < named < pull < gate < min(_position(job, _attests))
    assert not any("imagetools" in s.get("run", "") for s in job["steps"])


def test_tags_follow_the_gate_and_latest_follows_the_verification():
    job = JOBS["deploy-manifest"]
    assert {"build", "build-images"} <= set(job["needs"])
    [publish] = _position(job, _calls("publish-index"))
    [verify] = _position(job, _calls("verify-images"))
    assert publish < min(_position(job, _attests)) < verify
    assert '"${GITHUB_REF}"' in job["steps"][publish]["run"]
    metadata = job["steps"][_position(job, lambda s: _uses(s, "docker/metadata-action"))[0]]
    assert metadata["with"]["flavor"] == "latest=false"
    movers = [
        n for n, j in JOBS.items() if any(_calls("move-latest")(s) for s in j.get("steps", []))
    ]
    assert movers == ["move-latest"]
    assert JOBS["move-latest"]["needs"] == ["build", "verify-release"]


def test_pypi_is_published_after_the_attestations_verify():
    job = JOBS["publish-pypi"]
    assert set(job["needs"]) == {"build", "deploy-manifest"}
    [upload] = _position(job, _calls("uv publish"))
    [verify] = _position(job, _calls("verify-distributions"))
    assert max(_position(job, _attests)) < verify < upload
    assert job["steps"][upload]["if"] == "github.repository == 'owasp-dep-scan/dep-scan'"
    assert not any(
        "uv publish" in s.get("run", "")
        for n, j in JOBS.items()
        if n != "publish-pypi"
        for s in j.get("steps", [])
    )


def test_one_step_creates_the_release_and_keeps_the_notes_of_a_draft():
    [attach] = [s for s in _all_steps() if _uses(s, "softprops/action-gh-release")]
    assert attach["with"] == {
        "files": (
            "release-files/bom.json\nrelease-files/depscan-self-vex.cdx.json\n"
            "images/*/*.cdx.json\n"
        ),
        "fail_on_unmatched_files": True,
        "prerelease": "${{ needs.build.outputs.prerelease }}",
        "make_latest": "false",
    }


def test_the_fork_verifies_what_it_built_and_upstream_what_pypi_serves():
    [step] = [s for s in JOBS["verify-release"]["steps"] if "verify-release" in s.get("run", "")]
    assert step["env"]["UPSTREAM"] == "${{ github.repository == 'owasp-dep-scan/dep-scan' }}"
    lines = [line.strip() for line in step["run"].splitlines()]
    assert lines[:4] == [
        "flags=()",
        'if [ "${UPSTREAM}" = "true" ]; then',
        "flags+=(--from-pypi)",
        "fi",
    ]
    assert lines[-1].endswith('"${flags[@]}"')


def test_the_release_becomes_latest_only_after_it_is_verified():
    assert JOBS["release-assets"]["needs"] == ["build", "publish-pypi"]
    assert "release-assets" in JOBS["verify-release"]["needs"]
    assert "verify-release" in JOBS["promote-release"]["needs"]
    assert "promote-release" in JOBS["homebrew"]["needs"]
    for name in ("promote-release", "homebrew"):
        assert JOBS[name]["if"] == "needs.build.outputs.final == 'true'"
    assert JOBS["homebrew"]["secrets"] == {
        "HOMEBREW_TAP_TOKEN": "${{ secrets.HOMEBREW_TAP_TOKEN }}"
    }


def test_the_tag_is_checked_before_anything_is_built():
    job = JOBS["build"]
    [check] = _position(job, _calls("check-version"))
    [build] = _position(job, _calls("uv build --all-packages"))
    assert check < build


def test_the_pull_request_image_is_loaded_before_it_runs():
    job = IMAGE_TESTS["jobs"]["image-smoke"]
    [build] = _position(job, lambda s: _uses(s, "docker/build-push-action"))
    options = job["steps"][build]["with"]
    assert options["load"] is True
    [gate] = _position(job, _calls("doctor-gate"))
    assert build < gate
    assert job["steps"][gate]["env"]["IMAGE"] == options["tags"]


def test_both_workflows_apply_the_same_gate():
    gates = [s["run"] for s in _all_steps() if "doctor" in s.get("run", "")]
    assert len(gates) == 2
    assert set(gates) == {f'python3 {SCRIPT} doctor-gate "${{IMAGE}}"'}
    implemented = {spec.name for spec in doctor.capabilities() if spec.implemented}
    assert set(release.IMAGE_CAPABILITIES) == implemented - {"vulnerabilities"}


def test_each_matrix_leg_has_its_own_build_cache():
    for workflow, job in ((PUBLISH, "build-images"), (IMAGE_TESTS, "image-smoke")):
        steps = workflow["jobs"][job]["steps"]
        for step in [s for s in steps if _uses(s, "docker/build-push-action")]:
            for key in ("cache-from", "cache-to"):
                assert "${{ matrix." in step["with"][key]


def test_the_pull_request_workflow_covers_what_goes_into_an_image():
    paths = set(IMAGE_TESTS[True]["pull_request"]["paths"])
    assert {
        "Dockerfile",
        "Dockerfile.al9",
        ".dockerignore",
        "pyproject.toml",
        "uv.lock",
        "depscan/**",
        "packages/**",
        SCRIPT,
    } <= paths
    assert "github.event.pull_request.number" in IMAGE_TESTS["concurrency"]["group"]


def test_no_expression_is_expanded_inside_a_script_and_actions_are_pinned():
    for step in _all_steps():
        assert "${{" not in step.get("run", ""), step.get("name")
        if "uses" in step:
            assert re.fullmatch(r"[^@]+@[0-9a-f]{40}", step["uses"]), step["uses"]


def test_cdxgen_is_installed_with_retries():
    installs = [s["run"] for s in _all_steps() if "npm install" in s.get("run", "")]
    assert len(installs) == 2
    for text in installs:
        assert re.search(
            r"publish_release\.py retry -- \\\n\s+npm install -g --ignore-scripts", text
        )


def test_the_dockerfiles_check_their_downloads_and_skip_install_scripts():
    for name in ("Dockerfile", "Dockerfile.al9"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "npm install -g --ignore-scripts @cdxgen/cdxgen@13.11.0" in text
        assert text.count("EDGA_SHA256='") == 2
        assert "retry = 5" in text and "/root/.cache /root/.curlrc" in text
        assert '${EDGA_SHA256}  /tmp/edga" | sha256sum -c -' in text


# The script


@pytest.mark.parametrize(
    "tag",
    ["v7.0.0", "v7.0.0rc1", "v7.0.0-rc.1", "v7.0.0b4", "v7.1.0.post1", "v7.0.0.dev2", "v07.00.0"],
)
def test_versions_normalise_as_packaging_does(tag):
    packaging = pytest.importorskip("packaging.version")
    assert release.normalize_version(tag) == str(packaging.Version(tag))


def test_a_tag_must_match_every_package(tmp_path):
    for path in release.PROJECTS.values():
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text('[project]\nversion = "7.0.0rc1"\n', encoding="utf-8")
    release.check_version("v7.0.0rc1", tmp_path)
    for spelling in ("v7.0.0-rc1", "v7.0.0-rc.1", "v7.0.0RC1", "7.0.0rc1"):
        with pytest.raises(release.Failure, match="owasp-depscan is 7.0.0rc1"):
            release.check_version(spelling, tmp_path)
    (tmp_path / release.PROJECTS["ds-xbom-lib"]).write_text(
        '[project]\nversion = "7.0.0"\n', encoding="utf-8"
    )
    with pytest.raises(release.Failure, match="ds-xbom-lib is 7.0.0"):
        release.check_version("v7.0.0rc1", tmp_path)


def test_only_a_plain_version_tag_is_final():
    assert release.release_kind("refs/tags/v7.0.0") == {"final": "true", "prerelease": "false"}
    for ref in ("refs/tags/v7.0.0rc1", "refs/heads/master", "refs/heads/release/7.x"):
        assert release.release_kind(ref)["final"] == "false"


def test_a_patch_of_an_older_line_is_not_the_newest():
    released = ["v7.1.0", "v7.0.0", "v6.3.2", "v7.2.0rc1"]
    assert not release.is_newest("v7.0.1", released)
    assert release.is_newest("v7.1.1", released)
    assert release.is_newest("v7.1.0", released)


def test_names_follow_the_repository_owner():
    assert release.image_names("default", "Someone/dep-scan") == [
        "ghcr.io/someone/dep-scan",
        "ghcr.io/someone/depscan",
    ]
    assert release.image_names("al9", "owasp-dep-scan/dep-scan") == [
        "ghcr.io/owasp-dep-scan/depscan-al9",
        "ghcr.io/owasp-dep-scan/dep-scan-al9",
    ]


def _index(*architectures):
    """An index as ``imagetools inspect`` prints it, attestation entries too."""
    manifests = []
    for position, arch in enumerate(architectures):
        digest = "sha256:" + str(position) * 64
        os_name = "unknown" if arch == "unknown" else "linux"
        manifests.append({"digest": digest, "platform": {"architecture": arch, "os": os_name}})
    return {"digest": "sha256:" + "f" * 64, "manifests": manifests}


def test_an_index_needs_both_architectures_and_skips_attestation_entries():
    assert sorted(release.platforms(_index("amd64", "unknown", "arm64"), "x")) == [
        "amd64",
        "arm64",
    ]
    with pytest.raises(release.Failure, match="arm64"):
        release.platforms(_index("amd64", "unknown"), "x")
    with pytest.raises(release.Failure):
        release.platforms({"digest": "sha256:" + "f" * 64}, "a single manifest")


def test_doctor_report_needs_the_tools_no_capability_requires():
    tools: list[dict] = [{"name": n, "path": "/x", "reason": None} for n in ("atom", "edga")]
    good = {"tools": tools}
    release.check_doctor_report(good)
    tools[1]["reason"] = "did not answer"
    with pytest.raises(release.Failure, match="edga: did not answer"):
        release.check_doctor_report(good)


def _sbom(files=3):
    components: list[dict] = [{"type": "library", "bom-ref": "lib", "name": "a"}]
    components.append(
        {
            "type": "application",
            "bom-ref": "app",
            "components": [{"type": "file", "bom-ref": "nested"}],
        }
    )
    components += [{"type": "file", "bom-ref": f"f{i}", "name": "x" * 100} for i in range(files)]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000000",
        "metadata": {"properties": []},
        "components": components,
        "dependencies": [
            {"ref": "app", "dependsOn": ["lib", "f0", "nested"]},
            {"ref": "f0", "dependsOn": []},
        ],
    }


def test_the_attested_sbom_keeps_packages_and_drops_files(tmp_path):
    full = tmp_path / "full.json"
    document = _sbom()
    program = {"name": "internal:SrcFile", "value": "/usr/local/bin/edga"}
    document["components"].append({"type": "file", "bom-ref": "edga", "properties": [program]})
    full.write_text(json.dumps(document), encoding="utf-8")
    out = tmp_path / "attest.json"
    release.write_reduced_sbom(full, out, "image.cdx.json")
    reduced = json.loads(out.read_text(encoding="utf-8"))
    assert [c["bom-ref"] for c in reduced["components"]] == ["lib", "app", "edga"]
    assert reduced["components"][1]["components"] == []
    assert reduced["dependencies"] == [{"ref": "app", "dependsOn": ["lib"]}]
    assert reduced["serialNumber"] != _sbom()["serialNumber"]
    properties = {p["name"]: p["value"] for p in reduced["metadata"]["properties"]}
    assert properties["depscan:sbom:full-document"] == "image.cdx.json"
    assert properties["depscan:sbom:omitted"] == "4 file components outside /usr/local/bin"


def test_an_sbom_over_the_limit_or_without_components_fails(tmp_path):
    full = tmp_path / "full.json"
    full.write_text(json.dumps(_sbom()), encoding="utf-8")
    with pytest.raises(release.Failure, match="byte limit"):
        release.write_reduced_sbom(full, tmp_path / "out.json", "a", limit=100)
    empty = dict(_sbom(), components=[{"type": "file", "bom-ref": "f"}])
    full.write_text(json.dumps(empty), encoding="utf-8")
    with pytest.raises(release.Failure, match="lists no components"):
        release.write_reduced_sbom(full, tmp_path / "out.json", "a")
    assert not (tmp_path / "out.json").exists()


def test_a_source_sbom_without_atom_evidence_fails():
    library: dict = {"type": "library", "name": "a", "evidence": {"occurrences": [{}]}}
    with pytest.raises(release.Failure, match="atom did not run"):
        release.check_source_sbom({"components": [library]})
    library["evidence"]["callstack"] = {"frames": []}
    release.check_source_sbom({"components": [library]})
    with pytest.raises(release.Failure, match="atom did not run"):
        release.check_source_sbom({"components": [dict(library, evidence={})]})
    with pytest.raises(release.Failure, match="lists no components"):
        release.check_source_sbom({"components": []})


def test_the_source_sbom_is_checked_where_it_is_made():
    [step] = [s for s in JOBS["build"]["steps"] if "cdxgen -t python" in s.get("run", "")]
    assert step["run"].rstrip().endswith("publish_release.py check-source-sbom bom.json")


def _self_scan(packages):
    return {
        "components": [
            {"name": n, "version": v, "purl": f"pkg:pypi/{n}@{v}"} for n, v in packages.items()
        ]
    }


def test_the_self_scan_lists_what_ships_and_nothing_else():
    shipped = {name: "7.0.0" for name in release.PROJECTS}
    shipped.update({"appthreat-vulnerability-db": "7.0.11", "requests": "2.34.2"})
    freeze = "".join(f"{name}=={version}\n" for name, version in shipped.items())
    release.check_self_sbom(_self_scan(shipped), freeze)
    with pytest.raises(release.Failure, match="not shipped: requests==2.19.1"):
        release.check_self_sbom(_self_scan(dict(shipped, requests="2.19.1")), freeze)
    without = {k: v for k, v in shipped.items() if k != "ds-xbom-lib"}
    with pytest.raises(release.Failure, match="misses shipped packages: ds-xbom-lib"):
        release.check_self_sbom(_self_scan(without), freeze)
    with pytest.raises(release.Failure, match="misses"):
        release.check_self_sbom({"components": []}, "")


def test_the_release_waits_for_every_checksum_and_sbom():
    assets = release.expected_assets()
    for binary in release.BINARIES:
        assert {binary, f"{binary}.sha256", f"{binary}.cdx.json"} <= set(assets)
    assert "depscan-oci-image.cdx.json" in assets
    assert len(assets) == len(set(assets))
    present = [a for a in assets if a != "depscan-windows-amd64.exe.sha256"]
    assert release.missing_assets(present) == ["depscan-windows-amd64.exe.sha256"]


def test_each_binary_is_signed_by_a_workflow_that_builds_it():
    for binary, workflow in release.BINARIES.items():
        text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
        name = binary.removesuffix(".exe")
        assert re.search(rf"binary_name: {name}\b|BINARY_NAME: {name}\b", text), binary


def test_a_checksum_file_of_either_shell_is_read(tmp_path):
    binary = tmp_path / "depscan"
    binary.write_bytes(b"binary")
    digest = release.sha256_of(binary)
    checksum = tmp_path / "depscan.sha256"
    checksum.write_bytes(f"{digest.upper()}  depscan.exe".encode("ascii"))
    release.check_sha256_file(binary, checksum)
    checksum.write_text(f"{'0' * 64}  depscan\n", encoding="utf-8")
    with pytest.raises(release.Failure):
        release.check_sha256_file(binary, checksum)


@pytest.fixture(autouse=True)
def quiet():
    """Keep what the scripts print out of the CI log.

    pytest runs with ``-s``, and GitHub turns an ``::error::`` or
    ``::warning::`` line that a test provokes into an annotation on the run.
    ``capsys`` would not do: it passes on what a test leaves unread.
    """
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        yield


@pytest.fixture(autouse=True)
def waits(monkeypatch):
    """The pauses between attempts, recorded instead of slept."""
    taken = []
    monkeypatch.setattr(release.time, "sleep", taken.append)
    return taken


class Registry:
    """Stands in for docker and gh: tags resolve to what was created."""

    def __init__(self, tags=None, releases=(), latest=None):
        self.tags = dict(tags or {})
        #: (tag, draft, prerelease) of each release.
        self.releases = [(t, "false", "false") if isinstance(t, str) else t for t in releases]
        self.latest = latest
        self.commands = []

    def __call__(self, args):
        self.commands.append(args)
        if args[:4] == ["docker", "buildx", "imagetools", "inspect"]:
            if args[4] not in self.tags:
                raise release.Failure(f"exited 1: ERROR: {args[4]}: not found")
            return json.dumps(self.tags[args[4]])
        if args[:4] == ["docker", "buildx", "imagetools", "create"]:
            self.create(args)
            return ""
        if args[:3] == ["gh", "api", "--paginate"]:
            return "".join("\t".join(row) + "\n" for row in self.releases)
        if args[:4] == ["gh", "api", "--method", "PATCH"]:
            self.patch(args)
            return "{}"
        if args[:2] == ["gh", "api"] and args[2].endswith("/releases/latest"):
            if self.latest is None:
                raise release.Failure("exited 1: gh: Not Found (HTTP 404)")
            return self.latest + "\n"
        if args[:2] == ["gh", "api"]:
            self.asked = args[2].rsplit("/", 1)[1]
            return "42\n"
        if args[:3] == ["gh", "attestation", "verify"]:
            return ""
        raise AssertionError(args)

    def create(self, args):
        tags = [args[i + 1] for i, word in enumerate(args) if word == "-t"]
        sources = [word.split("@")[1] for word in args if "@" in word]
        if len(sources) == 1:
            known = [t for t in self.tags.values() if t["digest"] == sources[0]]
            value = known[0] if known else {"digest": sources[0]}
        else:
            value = {
                "digest": "sha256:" + "e" * 64,
                "manifests": [
                    {"digest": d, "platform": {"architecture": a, "os": "linux"}}
                    for a, d in zip(release.ARCHITECTURES, sources)
                ],
            }
        self.tags.update({tag: value for tag in tags})

    def patch(self, args):
        assert args[-2:] == ["-f", "make_latest=true"]
        self.latest = self.asked


DIGESTS = {"amd64": "sha256:" + "a" * 64, "arm64": "sha256:" + "b" * 64}


def test_every_tag_gets_the_images_that_passed(monkeypatch):
    registry = Registry()
    monkeypatch.setattr(release, "run", registry)
    name = "ghcr.io/o/depscan"
    digest = release.publish_index(name, ["v7.0.0", "extra"], DIGESTS, ["k=v", ""])
    assert digest == "sha256:" + "e" * 64
    for tag in ("v7.0.0", "extra"):
        assert registry.tags[f"{name}:{tag}"]["digest"] == digest
        for arch, image in DIGESTS.items():
            assert registry.tags[f"{name}:{tag}-{arch}"]["digest"] == image
    assert any("index:k=v" in command for command in registry.commands)
    assert f"{name}:latest" not in registry.tags


class Flaky(Registry):
    """A registry whose every distinct command fails the first ``times``."""

    def __init__(self, times, **kwargs):
        super().__init__(**kwargs)
        self.times = times
        self.failed = {}

    def __call__(self, args):
        key = tuple(args)
        if self.failed.get(key, 0) < self.times:
            self.failed[key] = self.failed.get(key, 0) + 1
            raise release.Failure("exited 1: ERROR: unexpected status: 503")
        return super().__call__(args)


def test_a_registry_that_recovers_does_not_stop_the_release(monkeypatch, waits):
    registry = Flaky(release.REMOTE_ATTEMPTS - 1, releases=["v7.0.0"])
    monkeypatch.setattr(release, "run", registry)
    name = "ghcr.io/o/depscan"
    assert release.find(f"{name}:v7.0.0") is None
    _released_images(registry, "v7.0.0")
    release.move_latest("o/r", "v7.0.0")
    assert registry.tags[f"{name}:latest"] == registry.tags[f"{name}:v7.0.0"]
    assert waits and set(waits) == {release.REMOTE_DELAY}


def test_a_registry_that_stays_down_stops_the_release(monkeypatch):
    registry = Flaky(release.REMOTE_ATTEMPTS)
    monkeypatch.setattr(release, "run", registry)
    with pytest.raises(release.Failure, match="503"):
        release.publish_index("ghcr.io/o/depscan", ["v7.0.0"], DIGESTS, [])
    assert set(registry.failed.values()) == {release.REMOTE_ATTEMPTS}


def test_a_wrong_image_is_not_tried_again(monkeypatch, waits):
    registry = Registry()
    monkeypatch.setattr(release, "run", registry)
    name = "ghcr.io/o/depscan"
    registry.create = lambda args: registry.tags.update(
        {f"{name}:v7.0.0-amd64": {"digest": "sha256:" + "c" * 64}}
    )
    with pytest.raises(release.Failure, match="is not the image"):
        release.publish_index(name, ["v7.0.0"], DIGESTS, [])
    assert not waits


def test_an_absent_tag_is_not_waited_for(monkeypatch, waits):
    monkeypatch.setattr(release, "run", Registry())
    assert release.find("ghcr.io/o/a:v1") is None
    assert release.latest_release("o/r") is None
    assert not waits


@pytest.mark.parametrize(("fails", "code"), [(0, 0), (4, 0), (5, 1)])
def test_a_step_command_is_tried_five_times(tmp_path, waits, fails, code):
    count = tmp_path / "count"
    program = (
        "import pathlib, sys; p = pathlib.Path(sys.argv[1]); "
        "n = int(p.read_text()) if p.exists() else 0; p.write_text(str(n + 1)); "
        "sys.exit(n < int(sys.argv[2]))"
    )
    command = ["retry", "--", sys.executable, "-c", program, str(count), str(fails)]
    assert release.main(command) == code
    assert int(count.read_text(encoding="utf-8")) == min(fails, 4) + 1
    assert len(waits) == min(fails, 4)


def test_a_build_without_a_digest_stops_the_job(monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    assert release.main(["image-digest", ""]) == 1
    assert release.main(["image-digest", DIGESTS["amd64"]]) == 0
    assert f"digest={DIGESTS['amd64']}" in capsys.readouterr().out


def test_the_tags_of_a_metadata_list_are_read_once():
    names = ["ghcr.io/o/a", "ghcr.io/o/b"]
    listed = "ghcr.io/o/a:master\nghcr.io/o/a:nightly\nghcr.io/o/b:master\nghcr.io/o/b:nightly"
    assert release.split_tags(listed, names) == ["master", "nightly"]
    with pytest.raises(release.Failure):
        release.split_tags("", names)


def test_verification_checks_the_index_and_each_platform(monkeypatch):
    registry = Registry()
    monkeypatch.setattr(release, "run", registry)
    name = "ghcr.io/o/depscan"
    release.publish_index(name, ["v7.0.0"], DIGESTS, [])
    release.verify_image(name, "v7.0.0", "o/dep-scan", "refs/tags/v7.0.0")
    checked = [c for c in registry.commands if c[:3] == ["gh", "attestation", "verify"]]
    assert sorted((c[3].split("@")[1][7], c[-1]) for c in checked) == [
        ("a", release.CYCLONEDX),
        ("a", release.PROVENANCE),
        ("b", release.CYCLONEDX),
        ("b", release.PROVENANCE),
        ("e", release.PROVENANCE),
    ]
    for command in checked:
        assert "o/dep-scan/.github/workflows/pythonpublish.yml" in command
        assert command[command.index("--source-ref") + 1] == "refs/tags/v7.0.0"


def test_a_missing_attestation_fails(monkeypatch):
    attempts = []

    def refuse(args):
        attempts.append(args)
        raise release.Failure("HTTP 404")

    monkeypatch.setattr(release, "run", refuse)
    monkeypatch.setattr(release.time, "sleep", lambda seconds: None)
    with pytest.raises(release.Failure, match="HTTP 404"):
        release.verify_attestation("file", "o/r", "pythonpublish.yml", "refs/tags/v1.0.0")
    assert len(attempts) == 5


ALL_NAMES = [
    name for variant in release.VARIANT_NAMES for name in release.image_names(variant, "o/r")
]


def _released_images(registry, tag):
    for name in ALL_NAMES:
        release.publish_index(name, [tag], DIGESTS, [])


def test_latest_moves_for_every_name_and_only_for_the_newest_final_release(monkeypatch):
    drafts = [("v9.0.0", "true", "false"), ("v8.0.0", "false", "true")]
    registry = Registry(releases=["v7.1.0", "v7.0.0", *drafts])
    monkeypatch.setattr(release, "run", registry)
    _released_images(registry, "v7.0.1")
    release.move_latest("o/r", "v7.0.1")
    assert not any(t.endswith(":latest") for t in registry.tags)
    _released_images(registry, "v7.1.1")
    release.move_latest("o/r", "v7.1.1")
    assert len(ALL_NAMES) == 4
    for name in ALL_NAMES:
        assert registry.tags[f"{name}:latest"] == registry.tags[f"{name}:v7.1.1"]


def test_latest_is_read_back(monkeypatch):
    registry = Registry()
    monkeypatch.setattr(release, "run", registry)
    _released_images(registry, "v7.0.0")
    registry.create = lambda args: None
    for name in ALL_NAMES:
        registry.tags[f"{name}:latest"] = {"digest": "sha256:" + "0" * 64}
    with pytest.raises(release.Failure, match="latest is not"):
        release.move_latest("o/r", "v7.0.0")


def test_a_promoted_release_is_read_back(monkeypatch):
    registry = Registry(releases=["v7.1.0", "v7.0.0"], latest="v7.1.0")
    monkeypatch.setattr(release, "run", registry)
    monkeypatch.setattr(release.time, "sleep", lambda seconds: None)
    release.promote_release("v7.0.1", "o/r")
    assert not any("PATCH" in c for c in registry.commands)
    release.promote_release("v7.1.1", "o/r")
    assert registry.latest == "v7.1.1"
    registry.patch = lambda args: None
    with pytest.raises(release.Failure, match="did not become the latest"):
        release.promote_release("v7.2.0", "o/r")


def test_a_release_that_is_latest_before_verification_stops_the_run(monkeypatch):
    registry = Registry(latest="v7.0.0")
    monkeypatch.setattr(release, "run", registry)
    with pytest.raises(release.Failure, match="already marked as the latest"):
        release.check_not_latest("v7.0.0", "o/r")
    release.check_not_latest("v7.0.1", "o/r")
    registry.latest = None
    release.check_not_latest("v7.0.0", "o/r")

    def broken(args):
        raise release.Failure("exited 1: gh: Server Error (HTTP 500)")

    monkeypatch.setattr(release, "run", broken)
    with pytest.raises(release.Failure, match="500"):
        release.check_not_latest("v7.0.0", "o/r")


@pytest.mark.parametrize("moved", ["v7.0.0", "v7.0.0-amd64", "v7.0.0-arm64"])
def test_the_tags_of_a_published_version_are_not_replaced(monkeypatch, moved):
    registry = Registry()
    monkeypatch.setattr(release, "run", registry)
    published = []
    monkeypatch.setattr(release, "on_pypi", lambda version: bool(published))
    name = "ghcr.io/owasp-dep-scan/depscan"
    check = (name, "v7.0.0", DIGESTS, "owasp-dep-scan/dep-scan")
    release.check_released_tags([name], *check[1:])
    release.publish_index(name, ["v7.0.0"], DIGESTS, [])
    published.append(True)
    release.check_released_tags([name], *check[1:])
    other = "sha256:" + "c" * 64
    value = {"digest": other}
    if moved == "v7.0.0":
        value = {"digest": other, "manifests": _index("amd64", "arm64")["manifests"]}
    registry.tags[f"{name}:{moved}"] = value
    with pytest.raises(release.Failure, match=f"depscan:{moved} would be"):
        release.check_released_tags([name], *check[1:])
    release.check_released_tags([name], "v7.0.0", DIGESTS, "someone/dep-scan")
    published.clear()
    release.check_released_tags([name], *check[1:])


def test_publish_index_checks_the_released_tags_before_it_tags(monkeypatch):
    registry = Registry()
    monkeypatch.setattr(release, "run", registry)
    monkeypatch.setattr(release, "on_pypi", lambda version: version == "7.0.0")
    monkeypatch.setenv("TAGS", "ghcr.io/owasp-dep-scan/depscan:v7.0.0")
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    old = {"digest": "sha256:" + "c" * 64}
    registry.tags["ghcr.io/owasp-dep-scan/depscan:v7.0.0-amd64"] = old
    args = ["publish-index", "default", "owasp-dep-scan/dep-scan", "refs/tags/v7.0.0"]
    args += ["--amd64", DIGESTS["amd64"], "--arm64", DIGESTS["arm64"]]
    assert release.main(args) == 1
    assert not any("create" in c for c in registry.commands)
    args[3] = "refs/heads/master"
    assert release.main(args) == 0


def test_an_unreachable_registry_is_not_an_absent_tag(monkeypatch):
    def refuse(args):
        raise release.Failure("exited 1: ERROR: unexpected status: 503")

    monkeypatch.setattr(release, "run", refuse)
    with pytest.raises(release.Failure, match="503"):
        release.find("ghcr.io/o/a:v1")


def test_a_failing_command_is_a_failure():
    with pytest.raises(release.Failure, match="exited 3"):
        release.run([sys.executable, "-c", "raise SystemExit(3)"])


@pytest.mark.parametrize(
    ("code", "tools", "message"),
    [
        (4, ("atom", "edga"), "exited 4"),
        (0, ("atom",), "edga: not found"),
        (0, ("atom", "edga"), None),
    ],
)
def test_the_doctor_gate_judges_the_exit_code_and_the_tools(monkeypatch, code, tools, message):
    report = {"tools": [{"name": n, "path": "/x", "reason": None} for n in tools]}
    ran = []

    def fake(command, **kwargs):
        ran.append(command)
        return subprocess.CompletedProcess(command, code, json.dumps(report), "")

    monkeypatch.setattr(release.subprocess, "run", fake)
    if message:
        with pytest.raises(release.Failure, match=message):
            release.doctor_gate("image")
    else:
        release.doctor_gate("image")
    assert ran[0][:4] == ["docker", "run", "--rm", "image"]
    assert ran[0][-1] == ",".join(release.IMAGE_CAPABILITIES)


class Published(Registry):
    """A tag with everything published: images, assets and distributions."""

    TAG = "v7.0.0"

    def __init__(self, workdir):
        super().__init__(releases=[self.TAG], latest="v6.3.2")
        self.workdir = workdir

    def verify(self):
        dist = self.workdir / "dist"
        release.verify_release(self.TAG, "o/r", dist, True, self.workdir / "verify")

    def publish(self, dist):
        for variant in release.VARIANT_NAMES:
            for name in release.image_names(variant, "o/r"):
                release.publish_index(name, [self.TAG], DIGESTS, [])
        self.commands.clear()
        dist.mkdir()
        for project in release.PROJECTS:
            stem = project.replace("-", "_") + "-7.0.0"
            for filename in (f"{stem}-py3-none-any.whl", f"{stem}.tar.gz"):
                (dist / filename).write_bytes(filename.encode())
        sbom = json.dumps({"components": [{"type": "library"}]}).encode()
        self.assets = {name: sbom for name in release.expected_assets()}
        self.assets["depscan-self-vex.cdx.json"] = json.dumps({"bomFormat": "CycloneDX"}).encode()
        for binary in release.BINARIES:
            self.assets[binary] = binary.encode()
            digest = hashlib.sha256(binary.encode()).hexdigest()
            self.assets[f"{binary}.sha256"] = f"{digest}  {binary}\n".encode()
        self.states = {name: "uploaded" for name in self.assets}
        self.failing_downloads = {}
        self.pypi = {p.name: p.read_bytes() for p in dist.iterdir()}

    def __call__(self, args):
        if args[:3] == ["gh", "release", "view"]:
            return "".join(f"{n}\t{s}\n" for n, s in self.states.items())
        if args[:3] == ["gh", "release", "download"]:
            name, directory = args[args.index("--pattern") + 1], args[args.index("--dir") + 1]
            if self.failing_downloads.get(name, 0) > 0:
                self.failing_downloads[name] -= 1
                raise release.Failure("exited 1: HTTP 502")
            (Path(directory) / name).write_bytes(self.assets[name])
            return ""
        return super().__call__(args)

    def fetch(self, url):
        if url.endswith("/json"):
            stem = url.split("/")[-3].replace("-", "_") + "-"
            names = [n for n in self.pypi if n.startswith(stem)]
            return json.dumps({"urls": [{"filename": n, "url": n} for n in names]}).encode()
        return self.pypi[url]

    def verified(self):
        found = set()
        for command in self.commands:
            if command[:3] == ["gh", "attestation", "verify"]:
                subject = command[3]
                if not subject.startswith("oci://"):
                    subject = Path(subject).name
                workflow = command[command.index("--signer-workflow") + 1].rsplit("/", 1)[1]
                assert command[command.index("--source-ref") + 1] == f"refs/tags/{self.TAG}"
                found.add((subject, command[-1].rsplit("/", 1)[1], workflow))
        return found


@pytest.fixture
def published(tmp_path, monkeypatch):
    fake = Published(tmp_path)
    monkeypatch.setattr(release, "run", fake)
    fake.publish(tmp_path / "dist")
    monkeypatch.setattr(release, "fetch", fake.fetch)
    monkeypatch.setattr(release.time, "sleep", lambda seconds: None)
    return fake


def test_verify_release_checks_every_subject(published):
    published.verify()
    expected = set()
    for variant in release.VARIANT_NAMES:
        for name in release.image_names(variant, "o/r"):
            index = published.tags[f"{name}:{published.TAG}"]["digest"]
            expected.add((f"oci://{name}@{index}", "v1", "pythonpublish.yml"))
            for digest in DIGESTS.values():
                for predicate in ("v1", "bom"):
                    expected.add((f"oci://{name}@{digest}", predicate, "pythonpublish.yml"))
    for binary, workflow in release.BINARIES.items():
        expected |= {(binary, "v1", workflow), (binary, "bom", workflow)}
    for name in published.pypi:
        expected.add((name, "v1", "pythonpublish.yml"))
        if name.endswith(".whl"):
            expected.add((name, "bom", "pythonpublish.yml"))
    assert published.verified() == expected
    assert len(published.pypi) == 8


def test_a_failed_download_is_tried_again_and_then_fails(published):
    published.failing_downloads = {"bom.json": 2}
    published.verify()
    published.failing_downloads = {"bom.json": 99}
    with pytest.raises(release.Failure, match="bom.json could not be downloaded"):
        published.verify()
    assert published.failing_downloads["bom.json"] == 94


@pytest.mark.parametrize(
    ("broken", "message"),
    [
        ("still uploading", "not all attached"),
        ("binary bytes", "does not match depscan-linux-amd64"),
        ("empty sbom", "lists no components"),
        ("vex", "not a CycloneDX"),
        ("pypi bytes", "PyPI serves another"),
        ("arch tag", "is not the arm64 image"),
    ],
)
def test_verify_release_fails_on_what_does_not_match(published, broken, message):
    if broken == "still uploading":
        published.states["depscan-linux-amd64"] = "starter"
    elif broken == "binary bytes":
        published.assets["depscan-linux-amd64"] = b"other"
    elif broken == "empty sbom":
        published.assets["depscan-oci-image-arm64.cdx.json"] = b'{"components": []}'
    elif broken == "vex":
        published.assets["depscan-self-vex.cdx.json"] = b"{}"
    elif broken == "pypi bytes":
        published.pypi["ds_xbom_lib-7.0.0.tar.gz"] = b"other"
    else:
        name = release.image_names("al9", "o/r")[1]
        published.tags[f"{name}:v7.0.0-arm64"] = {"digest": "sha256:" + "0" * 64}
    with pytest.raises(release.Failure, match=message):
        published.verify()


def test_the_build_must_hold_a_wheel_and_an_sdist_of_every_project(tmp_path):
    for project in release.PROJECTS:
        stem = project.replace("-", "_") + "-7.0.0"
        (tmp_path / f"{stem}-py3-none-any.whl").write_bytes(b"")
        (tmp_path / f"{stem}.tar.gz").write_bytes(b"")
    assert len(release.built_distributions(tmp_path)) == 2 * len(release.PROJECTS)
    (tmp_path / "ds_server_lib-7.0.0.tar.gz").unlink()
    with pytest.raises(release.Failure, match="ds-server-lib"):
        release.built_distributions(tmp_path)
