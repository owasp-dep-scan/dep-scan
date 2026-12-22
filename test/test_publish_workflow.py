"""The publish and image test workflows, and the script they call.

The workflows cannot run here, so these tests hold the properties that keep a
run from failing half way through a release or from publishing something
that was not checked: the order of the doctor gate, the tags and the
upload to PyPI, the permissions of the jobs that attest, and the decisions
``contrib/release/publish_release.py`` takes from registry and release data.
"""

import importlib.util
import json
import re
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


def test_only_the_jobs_that_need_a_write_permission_have_it():
    writes = {
        name: sorted(k for k, v in job["permissions"].items() if v == "write")
        for name, job in JOBS.items()
    }
    assert writes == {
        "build": [],
        "build-images": ["attestations", "id-token", "packages"],
        "deploy-manifest": ["attestations", "id-token", "packages"],
        "nydus": ["packages"],
        "publish-pypi": ["attestations", "id-token"],
        "release-assets": ["contents"],
        "verify-release": [],
        "promote-release": ["contents"],
        "homebrew": [],
    }
    assert PUBLISH["permissions"] == {"contents": "read"}
    assert IMAGE_TESTS["permissions"] == {}


def test_a_digest_is_passed_to_attest_with_one_algorithm_prefix():
    digests = [
        s["with"]["subject-digest"] for s in _all_steps() if "subject-digest" in s.get("with", {})
    ]
    assert digests
    for value in digests:
        assert re.fullmatch(r"\$\{\{ steps\.[a-z]+\.outputs\.[a-z]+ \}\}", value), value


def test_the_image_is_pushed_by_digest_and_gated_before_it_is_attested():
    job = JOBS["build-images"]
    [build] = _position(job, lambda s: _uses(s, "docker/build-push-action"))
    options = job["steps"][build]["with"]
    assert "push-by-digest=true" in options["outputs"]
    assert options["provenance"] is False
    assert "tags" not in options and "push" not in options
    [gate] = _position(job, _calls("doctor-gate"))
    assert "@${{ steps.build.outputs.digest }}" in job["steps"][gate]["env"]["IMAGE"]
    assert build < gate < min(_position(job, _attests))
    assert not any("imagetools" in s.get("run", "") for s in job["steps"])


def test_tags_follow_the_gate_and_latest_follows_the_verification():
    job = JOBS["deploy-manifest"]
    assert {"build", "build-images"} <= set(job["needs"])
    [publish] = _position(job, _calls("publish-index"))
    [verify] = _position(job, _calls("verify-images"))
    [latest] = _position(job, _calls("move-latest"))
    assert publish < min(_position(job, _attests)) < verify < latest
    metadata = job["steps"][_position(job, lambda s: _uses(s, "docker/metadata-action"))[0]]
    assert metadata["with"]["flavor"] == "latest=false"
    assert job["steps"][latest]["if"] == "needs.build.outputs.final == 'true'"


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


def test_the_release_becomes_latest_only_after_it_is_verified():
    attach = [s for s in _all_steps() if _uses(s, "softprops/action-gh-release")]
    assert attach
    for step in attach:
        assert step["with"]["make_latest"] == "false"
        assert "prerelease" in step["with"]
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
        [step] = [s for s in steps if _uses(s, "docker/build-push-action")]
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


def test_the_dockerfiles_check_their_downloads_and_skip_install_scripts():
    for name in ("Dockerfile", "Dockerfile.al9"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "npm install -g --ignore-scripts @cdxgen/cdxgen@13.11.0" in text
        assert text.count("EDGA_SHA256='") == 2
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
    release.check_version("v7.0.0-rc.1", tmp_path)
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


class Registry:
    """Stands in for docker and gh: tags resolve to what was created."""

    def __init__(self, tags=None, releases=()):
        self.tags = dict(tags or {})
        self.releases = list(releases)
        self.commands = []

    def __call__(self, args):
        self.commands.append(args)
        if args[:4] == ["docker", "buildx", "imagetools", "inspect"]:
            return json.dumps(self.tags[args[4]])
        if args[:4] == ["docker", "buildx", "imagetools", "create"]:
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
            return ""
        if args[:3] == ["gh", "api", "--paginate"]:
            return "\n".join(self.releases)
        if args[:2] == ["gh", "api"]:
            return "42\n"
        if args[:3] == ["gh", "attestation", "verify"]:
            return ""
        raise AssertionError(args)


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


def test_latest_moves_only_for_the_newest_final_release(monkeypatch):
    registry = Registry(releases=["v7.1.0", "v7.0.0"])
    monkeypatch.setattr(release, "run", registry)
    release.move_latest("ghcr.io/o/a", "v7.0.1", DIGESTS["amd64"], "o/r")
    assert "ghcr.io/o/a:latest" not in registry.tags
    release.move_latest("ghcr.io/o/a", "v7.1.1", DIGESTS["amd64"], "o/r")
    assert registry.tags["ghcr.io/o/a:latest"]["digest"] == DIGESTS["amd64"]
    registry.commands.clear()
    release.promote_release("v7.0.1", "o/r")
    assert not any("PATCH" in c for c in registry.commands)
    release.promote_release("v7.1.1", "o/r")
    assert registry.commands[-1] == [
        "gh", "api", "--method", "PATCH", "repos/o/r/releases/42", "-f", "make_latest=legacy",
    ]  # fmt: skip


def test_the_build_must_hold_a_wheel_and_an_sdist_of_every_project(tmp_path):
    for project in release.PROJECTS:
        stem = project.replace("-", "_") + "-7.0.0"
        (tmp_path / f"{stem}-py3-none-any.whl").write_bytes(b"")
        (tmp_path / f"{stem}.tar.gz").write_bytes(b"")
    assert len(release.built_distributions(tmp_path)) == 2 * len(release.PROJECTS)
    (tmp_path / "ds_server_lib-7.0.0.tar.gz").unlink()
    with pytest.raises(release.Failure, match="ds-server-lib"):
        release.built_distributions(tmp_path)
