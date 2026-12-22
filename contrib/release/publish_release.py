#!/usr/bin/env python3
"""The checks and registry steps of the publish workflows.

``pythonpublish.yml`` and ``imagetests.yml`` call this script for the parts
that are worth testing: the doctor gate of the images, the image names, the
tags and the index of a release, the reduced SBOM that is attested, and the
verification of everything a release tag publishes. It uses the standard
library only, so a runner needs no environment to run it.

Commands that reach the registry or GitHub run ``docker`` and ``gh``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

Result = TypeVar("Result")

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

#: The capabilities an image must be able to run. The vulnerabilities
#: capability is left out: the database is downloaded at scan time and the
#: image holds none.
IMAGE_CAPABILITIES = (
    "reachability",
    "reachability:rust",
    "reachability:go",
    "reachability:kotlin",
    "reachability:dotnet",
    "license",
    "mcp",
    "supply-chain",
    "services",
    "ai",
    "binary",
    "crypto",
    "memory-safety",
)

#: Tools no capability requires that an image must still be able to run.
IMAGE_TOOLS = ("atom", "edga")

ARCHITECTURES = ("amd64", "arm64")

#: The names each image variant is published under, below the owner. None
#: stands for the repository name itself.
VARIANT_NAMES = {
    "default": (None, "depscan"),
    "al9": ("depscan-al9", "dep-scan-al9"),
}

#: The release asset that holds the full SBOM of each image.
IMAGE_SBOM_ASSETS = {
    ("default", "amd64"): "depscan-oci-image.cdx.json",
    ("default", "arm64"): "depscan-oci-image-arm64.cdx.json",
    ("al9", "amd64"): "depscan-al9-oci-image.cdx.json",
    ("al9", "arm64"): "depscan-al9-oci-image-arm64.cdx.json",
}

#: The standalone binaries and the workflow that builds and signs each.
BINARIES = {
    "depscan-linux-amd64": "sea-linux.yml",
    "depscan-linux-arm64": "sea-linux.yml",
    "depscan-linux-amd64-musl": "sea-alpine.yml",
    "depscan-linux-arm64-musl": "sea-alpine.yml",
    "depscan-darwin-arm64": "sea-mac.yml",
    "depscan-windows-amd64.exe": "sea-win.yml",
}

#: The distributions the workflow publishes to PyPI.
PROJECTS = {
    "owasp-depscan": "pyproject.toml",
    "ds-analysis-lib": "packages/analysis-lib/pyproject.toml",
    "ds-server-lib": "packages/server-lib/pyproject.toml",
    "ds-xbom-lib": "packages/xbom-lib/pyproject.toml",
}

#: The repository whose releases go to PyPI.
UPSTREAM = "owasp-dep-scan/dep-scan"

PUBLISH_WORKFLOW = "pythonpublish.yml"
PROVENANCE = "https://slsa.dev/provenance/v1"
CYCLONEDX = "https://cyclonedx.org/bom"

#: The size limit actions/attest puts on an SBOM file.
ATTEST_LIMIT = 16 * 1024 * 1024

#: How often a registry, GitHub or download command is tried, and the seconds
#: between two attempts. Only the command is repeated: a digest, a doctor
#: report or an attestation that is wrong still stops the release.
REMOTE_ATTEMPTS = 5
REMOTE_DELAY = 20

FINAL_TAG_RE = re.compile(r"v(\d+)\.(\d+)\.(\d+)")
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")


class Failure(Exception):
    """A check did not pass."""


def run(args: list[str]) -> str:
    """The standard output of a command; a failing command is a Failure."""
    result = subprocess.run(args, capture_output=True, text=True)
    if result.returncode != 0:
        raise Failure(f"{' '.join(args)} exited {result.returncode}: {result.stderr.strip()}")
    return result.stdout


def retry(step: Callable[[], Result], attempts: int, delay: float, what: str) -> Result:
    """``step()``, tried again while it raises Failure."""
    for attempt in range(1, attempts):
        try:
            return step()
        except Failure as error:
            print(f"attempt {attempt}: {what}: {error}", flush=True)
            time.sleep(delay)
    try:
        return step()
    except Failure as error:
        raise Failure(f"{what}: {error}") from error


def remote(args: list[str]) -> str:
    """:func:`run` for a command that talks to a registry or to GitHub and
    can be repeated without harm, tried again when it fails."""
    return retry(lambda: run(args), REMOTE_ATTEMPTS, REMOTE_DELAY, "the command failed")


def run_with_retry(command: list[str]) -> None:
    """A command of a workflow step, tried again when it fails."""

    def step() -> None:
        code = subprocess.run(command).returncode
        if code != 0:
            raise Failure(f"exited {code}")

    retry(step, REMOTE_ATTEMPTS, REMOTE_DELAY, " ".join(command))


def write_outputs(values: dict[str, str]) -> None:
    """Step outputs, printed and appended to ``$GITHUB_OUTPUT`` when set."""
    lines = [f"{key}={value}" for key, value in values.items()]
    print("\n".join(lines))
    target = os.environ.get("GITHUB_OUTPUT")
    if target:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")


# Versions and names


def normalize_version(text: str) -> str:
    """The PEP 440 normal form of a release version or of a ``v`` tag."""
    match = re.fullmatch(
        r"v?(?P<release>\d+(?:\.\d+)*)"
        r"(?:[-_.]?(?P<pre>alpha|a|beta|b|preview|pre|rc|c)[-_.]?(?P<pre_n>\d*))?"
        r"(?:[-_.]?(?P<post>post|rev|r)[-_.]?(?P<post_n>\d*))?"
        r"(?:[-_.]?(?P<dev>dev)[-_.]?(?P<dev_n>\d*))?",
        text.strip().lower(),
    )
    if not match:
        raise Failure(f"{text!r} is not a release version")
    version = ".".join(str(int(part)) for part in match["release"].split("."))
    if match["pre"]:
        kind = {"alpha": "a", "beta": "b", "preview": "rc", "pre": "rc", "c": "rc"}
        version += kind.get(match["pre"], match["pre"]) + str(int(match["pre_n"] or 0))
    if match["post"]:
        version += f".post{int(match['post_n'] or 0)}"
    if match["dev"]:
        version += f".dev{int(match['dev_n'] or 0)}"
    return version


def release_kind(ref: str) -> dict[str, str]:
    """Whether a ref is a final release tag (vX.Y.Z), and what follows."""
    tag = ref.removeprefix("refs/tags/") if ref.startswith("refs/tags/") else ""
    final = bool(FINAL_TAG_RE.fullmatch(tag))
    return {
        "final": "true" if final else "false",
        "prerelease": "false" if final else "true",
    }


def check_version(tag: str, root: Path = REPO_ROOT) -> None:
    """A tag must be ``v`` and the version every package declares, as written.

    ``build/sea-hooks/verify_versions.py`` compares the same way, so a
    spelling that passes here also passes the binary builds.
    """
    import tomllib

    wrong = []
    for name, path in PROJECTS.items():
        data = tomllib.loads((root / path).read_text(encoding="utf-8"))
        version = data["project"]["version"]
        if tag != f"v{version}":
            wrong.append(f"{name} is {version}")
    if wrong:
        raise Failure(f"the tag {tag} does not match the packages: {', '.join(wrong)}")


def image_names(variant: str, repository: str) -> list[str]:
    """The registry names of an image variant, the primary one first."""
    owner, repo = repository.lower().split("/", 1)
    return [f"ghcr.io/{owner}/{name or repo}" for name in VARIANT_NAMES[variant]]


def names_outputs(variant: str, repository: str) -> dict[str, str]:
    primary, alias = image_names(variant, repository)
    return {"primary": primary, "alias": alias, "both": f"{primary},{alias}"}


# Doctor gate


def check_doctor_report(report: dict) -> None:
    """The tools of :data:`IMAGE_TOOLS` must be present and answer."""
    tools = {tool["name"]: tool for tool in report.get("tools", [])}
    bad = [
        f"{name}: {tools.get(name, {}).get('reason') or 'not found'}"
        for name in IMAGE_TOOLS
        if not tools.get(name, {}).get("path") or tools[name].get("reason")
    ]
    if bad:
        raise Failure("unusable tools in the image: " + "; ".join(bad))


def doctor_gate(image: str) -> None:
    """Run depscan doctor in the image and fail unless it has everything."""
    command = ["docker", "run", "--rm", image, "depscan", "doctor", "--format", "json"]
    command += ["--require", ",".join(IMAGE_CAPABILITIES)]
    result = subprocess.run(command, capture_output=True, text=True)
    sys.stderr.write(result.stderr)
    print(result.stdout)
    if result.returncode != 0:
        raise Failure(f"depscan doctor exited {result.returncode} in {image}")
    check_doctor_report(json.loads(result.stdout))


# SBOMs


def is_omitted_file(component: dict) -> bool:
    """A file component, unless it is a program under /usr/local/bin.

    Those are the tools installed outside a package manager, such as dosai and
    edga, which no other component stands for.
    """
    if component.get("type") != "file":
        return False
    return not any(
        entry.get("name") == "internal:SrcFile"
        and str(entry.get("value", "")).lstrip("/").startswith("usr/local/bin/")
        for entry in component.get("properties", [])
    )


def reduce_sbom(document: dict, full_sha256: str, asset: str) -> dict:
    """The SBOM without its file components, which are most of its size.

    Every package, library, framework and cryptographic asset stays with its
    evidence; only the files :func:`is_omitted_file` names and the dependency
    references to them go. The result says so and names the full document.
    """
    kept: set[str] = set()
    dropped: set[str] = set()

    def filtered(components: list) -> list:
        result = []
        for component in components:
            if is_omitted_file(component):
                dropped.add(component.get("bom-ref", ""))
                continue
            kept.add(component.get("bom-ref", ""))
            if "components" in component:
                component = dict(component, components=filtered(component["components"]))
            result.append(component)
        return result

    reduced = dict(document)
    reduced["components"] = filtered(document.get("components", []))
    gone = dropped - kept
    dependencies = []
    for entry in document.get("dependencies", []):
        if entry.get("ref") in gone:
            continue
        entry = dict(entry)
        for key in ("dependsOn", "provides"):
            if key in entry:
                entry[key] = [ref for ref in entry[key] if ref not in gone]
        dependencies.append(entry)
    if dependencies:
        reduced["dependencies"] = dependencies
    metadata = dict(reduced.get("metadata", {}))
    metadata["properties"] = list(metadata.get("properties", [])) + [
        {
            "name": "depscan:sbom:omitted",
            "value": f"{len(gone)} file components outside /usr/local/bin",
        },
        {"name": "depscan:sbom:full-document", "value": asset},
        {"name": "depscan:sbom:full-document:sha256", "value": full_sha256},
    ]
    reduced["metadata"] = metadata
    # A document with other content needs its own serial number.
    reduced["serialNumber"] = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, full_sha256)}"
    return reduced


def check_components(document: dict, label: str) -> None:
    """An image SBOM with no package in it describes nothing."""
    if not any(c.get("type") != "file" for c in document.get("components", [])):
        raise Failure(f"{label} lists no components")


def write_reduced_sbom(full: Path, out: Path, asset: str, limit: int = ATTEST_LIMIT) -> None:
    raw = full.read_bytes()
    document = json.loads(raw)
    check_components(document, str(full))
    reduced = reduce_sbom(document, hashlib.sha256(raw).hexdigest(), asset)
    check_components(reduced, str(out))
    data = json.dumps(reduced, separators=(",", ":")).encode("utf-8")
    if len(data) > limit:
        raise Failure(
            f"the SBOM to attest is {len(data)} bytes, above the {limit} byte limit "
            "of actions/attest"
        )
    out.write_bytes(data)
    print(f"{out}: {len(data)} bytes, {len(reduced['components'])} top-level components")


def check_source_sbom(document: dict) -> None:
    """The source SBOM must carry the evidence the research profile collects.

    cdxgen still writes a BOM when atom fails, only without the call stacks.
    """
    check_components(document, "the source SBOM")
    if not any(c.get("evidence", {}).get("callstack") for c in document["components"]):
        raise Failure("the source SBOM holds no call stack evidence, so atom did not run")


def normalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def check_self_sbom(document: dict, freeze: str) -> None:
    """The scan of dep-scan itself covers what it ships and nothing else.

    ``freeze`` is the ``name==version`` list of the environment that holds
    the built distributions and their locked dependencies.
    """
    shipped = {}
    for line in freeze.splitlines():
        if "==" in line:
            name, version = line.split("==", 1)
            shipped[normalize_name(name)] = version.strip()
    listed = {
        normalize_name(c["name"]): c.get("version")
        for c in document.get("components", [])
        if str(c.get("purl", "")).startswith("pkg:pypi/")
    }
    required = {normalize_name(name) for name in PROJECTS} | {"appthreat-vulnerability-db"}
    missing = sorted(required - set(listed)) + sorted(set(shipped) - set(listed) - required)
    foreign = sorted(
        f"{name}=={version}"
        for name, version in listed.items()
        if name not in shipped or shipped[name] != version
    )
    if missing:
        raise Failure(f"the self-scan BOM misses shipped packages: {', '.join(missing)}")
    if foreign:
        raise Failure(f"the self-scan BOM lists what is not shipped: {', '.join(foreign)}")


# Registry


def inspect_once(reference: str) -> dict:
    """The manifest descriptor of a reference, with the entries of an index."""
    output = run(
        ["docker", "buildx", "imagetools", "inspect", reference, "--format", "{{json .Manifest}}"]
    )
    document = json.loads(output)
    if not DIGEST_RE.fullmatch(str(document.get("digest", ""))):
        raise Failure(f"{reference} has no digest")
    return document


def inspect(reference: str) -> dict:
    """:func:`inspect_once` of a reference that must exist, tried again."""
    return retry(
        lambda: inspect_once(reference), REMOTE_ATTEMPTS, REMOTE_DELAY, "the lookup failed"
    )


def find(reference: str) -> dict | None:
    """:func:`inspect`, or None when the registry has no such reference."""

    def step() -> dict | None:
        try:
            return inspect_once(reference)
        except Failure as error:
            if str(error).endswith(f"{reference}: not found"):
                return None
            raise

    return retry(step, REMOTE_ATTEMPTS, REMOTE_DELAY, "the lookup failed")


def on_pypi(version: str) -> bool:
    """Whether any project of the workspace has this version on PyPI."""
    for project in PROJECTS:
        url = f"https://pypi.org/pypi/{project}/{version}/json"
        try:
            with urllib.request.urlopen(url, timeout=60):
                return True
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise Failure(f"{url}: {error}") from error
        except (urllib.error.URLError, TimeoutError) as error:
            raise Failure(f"{url}: {error}") from error
    return False


def check_released_tags(
    names: list[str], tag: str, digests: dict[str, str], repository: str
) -> None:
    """A version whose distributions are on PyPI keeps the images it has.

    A rebuild of a released tag gives other images. PyPI refuses its files,
    but only after the image tags have moved, so it is refused here.
    """
    if repository.lower() != UPSTREAM:
        return
    moved = []
    for name in names:
        index = find(f"{name}:{tag}")
        if index and platforms(index, f"{name}:{tag}") != digests:
            moved.append(f"{name}:{tag}")
        for arch, digest in digests.items():
            existing = find(f"{name}:{tag}-{arch}")
            if existing and existing["digest"] != digest:
                moved.append(f"{name}:{tag}-{arch}")
    if moved and retry(
        lambda: on_pypi(normalize_version(tag)),
        REMOTE_ATTEMPTS,
        REMOTE_DELAY,
        "PyPI did not answer",
    ):
        raise Failure(
            f"{tag} is on PyPI, so its images are not replaced, and {', '.join(moved)} "
            "would be. Release a new version instead."
        )


def platforms(index: dict, label: str) -> dict[str, str]:
    """The digest of each architecture of an index; both must be there."""
    found = {}
    for entry in index.get("manifests") or []:
        platform = entry.get("platform") or {}
        if platform.get("os") == "linux" and platform.get("architecture") in ARCHITECTURES:
            found[platform["architecture"]] = entry["digest"]
    missing = [arch for arch in ARCHITECTURES if arch not in found]
    if missing:
        raise Failure(f"{label} has no {', '.join(missing)} image in its index")
    return found


def split_tags(tags: str, names: list[str]) -> list[str]:
    """The tag words of a metadata-action tag list."""
    words = []
    for line in tags.split():
        name, _, tag = line.rpartition(":")
        if name in names and tag and tag not in words:
            words.append(tag)
    if not words:
        raise Failure(f"no tag to publish for {', '.join(names)}")
    return words


def publish_index(
    name: str, tags: list[str], digests: dict[str, str], annotations: list[str]
) -> str:
    """Tag the images that passed and join them in an index under each tag."""
    for tag in tags:
        for arch, digest in digests.items():
            reference = f"{name}:{tag}-{arch}"
            remote(
                ["docker", "buildx", "imagetools", "create", "--prefer-index=false"]
                + ["-t", reference, f"{name}@{digest}"]
            )
            if inspect(reference)["digest"] != digest:
                raise Failure(f"{reference} is not the image {digest} that passed")
    command = ["docker", "buildx", "imagetools", "create"]
    for line in annotations:
        if line.strip():
            command += ["--annotation", f"index:{line.strip()}"]
    for tag in tags:
        command += ["-t", f"{name}:{tag}"]
    command += [f"{name}@{digests[arch]}" for arch in ARCHITECTURES]
    remote(command)
    index = inspect(f"{name}:{tags[0]}")
    if platforms(index, f"{name}:{tags[0]}") != digests:
        raise Failure(f"{name}:{tags[0]} does not hold the images that passed")
    for tag in tags[1:]:
        if inspect(f"{name}:{tag}")["digest"] != index["digest"]:
            raise Failure(f"{name}:{tag} and {name}:{tags[0]} are different indexes")
    return index["digest"]


# Attestations


def verify_attestation(
    subject: str, repository: str, workflow: str, source_ref: str, predicate: str = PROVENANCE
) -> None:
    """``gh attestation verify``, pinned to the signing workflow and the ref."""
    command = ["gh", "attestation", "verify", subject, "--repo", repository]
    command += ["--signer-workflow", f"{repository}/.github/workflows/{workflow}"]
    command += ["--source-ref", source_ref, "--predicate-type", predicate]
    retry(lambda: run(command), 5, 20, f"{subject} has no verifiable {predicate}")
    print(f"verified {predicate} of {subject}")


def verify_image(name: str, tag: str, repository: str, source_ref: str) -> str:
    """One name of a published image: the index and each platform manifest."""
    index = inspect(f"{name}:{tag}")
    digests = platforms(index, f"{name}:{tag}")
    verify_attestation(f"oci://{name}@{index['digest']}", repository, PUBLISH_WORKFLOW, source_ref)
    for arch, digest in digests.items():
        if inspect(f"{name}:{tag}-{arch}")["digest"] != digest:
            raise Failure(f"{name}:{tag}-{arch} is not the {arch} image of {name}:{tag}")
        for predicate in (PROVENANCE, CYCLONEDX):
            verify_attestation(
                f"oci://{name}@{digest}", repository, PUBLISH_WORKFLOW, source_ref, predicate
            )
    return index["digest"]


# Releases


def version_key(tag: str) -> tuple[int, ...]:
    match = FINAL_TAG_RE.fullmatch(tag)
    if not match:
        raise Failure(f"{tag} is not a final release tag")
    return tuple(int(part) for part in match.groups())


def is_newest(tag: str, released: list[str]) -> bool:
    """Whether no final release is newer than ``tag``."""
    others = [version_key(t) for t in released if FINAL_TAG_RE.fullmatch(t)]
    return all(version_key(tag) >= other for other in others)


def final_releases(repository: str) -> list[str]:
    """The tags of the published releases that are not pre-releases."""
    query = ".[] | [.tag_name, .draft, .prerelease] | @tsv"
    output = remote(["gh", "api", "--paginate", f"repos/{repository}/releases", "-q", query])
    rows = (line.split("\t") for line in output.splitlines() if line.strip())
    return [tag for tag, draft, prerelease in rows if draft == prerelease == "false"]


def latest_release(repository: str) -> str | None:
    """The tag of the release GitHub marks as latest, or None without one."""

    def step() -> str | None:
        try:
            output = run(["gh", "api", f"repos/{repository}/releases/latest", "-q", ".tag_name"])
        except Failure as error:
            if "HTTP 404" in str(error):
                return None
            raise
        return output.strip()

    return retry(step, REMOTE_ATTEMPTS, REMOTE_DELAY, "the latest release is not known")


def check_not_latest(tag: str, repository: str) -> None:
    """A release that is latest already would be served before it is verified."""
    if latest_release(repository) == tag:
        raise Failure(
            f"the release {tag} is already marked as the latest one, so it is public before "
            "anything here has checked it. Mark the previous final release as the latest "
            "release, then rerun. If an earlier attempt of this run promoted the release, "
            "it is complete: rerun only its failed jobs."
        )


def move_latest(repository: str, tag: str) -> None:
    """Point ``latest`` of every image name at a verified final release.

    All names move in one step and only when no newer final release exists,
    and each is read back.
    """
    if not is_newest(tag, final_releases(repository)):
        print("A newer final release exists, so latest stays where it is.")
        return
    names = [name for variant in VARIANT_NAMES for name in image_names(variant, repository)]
    digests = {name: inspect(f"{name}:{tag}")["digest"] for name in names}
    for name, digest in digests.items():
        remote(
            ["docker", "buildx", "imagetools", "create", "--prefer-index=false"]
            + ["-t", f"{name}:latest", f"{name}@{digest}"]
        )
    for name, digest in digests.items():
        if inspect(f"{name}:latest")["digest"] != digest:
            raise Failure(f"{name}:latest is not {digest}")


def promote_release(tag: str, repository: str) -> None:
    """Make a verified final release the latest one of the repository."""
    if not is_newest(tag, final_releases(repository)):
        print(f"A newer final release exists, so {tag} does not become the latest release.")
        return
    release = remote(["gh", "api", f"repos/{repository}/releases/tags/{tag}", "-q", ".id"]).strip()
    remote(
        ["gh", "api", "--method", "PATCH", f"repos/{repository}/releases/{release}"]
        + ["-f", "make_latest=true"]
    )

    def read_back():
        latest = latest_release(repository)
        if latest != tag:
            raise Failure(f"the latest release is {latest}")

    retry(read_back, 5, 10, f"{tag} did not become the latest release")
    print(f"{tag} is the latest release.")


def expected_assets() -> list[str]:
    assets = ["bom.json", "depscan-self-vex.cdx.json", *IMAGE_SBOM_ASSETS.values()]
    for binary in BINARIES:
        assets += [binary, f"{binary}.sha256", f"{binary}.cdx.json"]
    return assets


def missing_assets(present: list[str]) -> list[str]:
    return [asset for asset in expected_assets() if asset not in present]


def wait_for_assets(tag: str, repository: str, attempts: int = 60) -> None:
    """The SEA workflows attach the binaries while this workflow runs.

    An asset counts once its upload has finished.
    """

    def step():
        output = run(
            ["gh", "release", "view", tag, "--repo", repository]
            + ["--json", "assets", "-q", ".assets[] | [.name, .state] | @tsv"]
        )
        rows = (line.split("\t") for line in output.splitlines() if line.strip())
        missing = missing_assets([name for name, state in rows if state == "uploaded"])
        if missing:
            raise Failure(f"still waiting for {', '.join(missing)}")

    retry(step, attempts, 60, "the release assets are not all attached")


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_sha256_file(path: Path, checksum: Path) -> None:
    words = checksum.read_text(encoding="utf-8-sig").split()
    if not words or words[0].lower() != sha256_of(path):
        raise Failure(f"{checksum.name} does not match {path.name}")


def read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as error:
        raise Failure(f"{path.name} is not a JSON document: {error}") from error


def download_asset(tag: str, repository: str, asset: str, workdir: Path) -> None:
    """One release asset, tried a few times before it counts as missing."""

    def step():
        run(
            ["gh", "release", "download", tag, "--repo", repository]
            + ["--pattern", asset, "--dir", str(workdir), "--clobber"]
        )
        if not (workdir / asset).is_file():
            raise Failure(f"the release has no asset {asset}")

    retry(step, 5, 30, f"{asset} could not be downloaded")


def verify_assets(tag: str, repository: str, workdir: Path) -> None:
    """Every release asset, downloaded and checked."""
    workdir.mkdir(parents=True, exist_ok=True)
    for asset in expected_assets():
        download_asset(tag, repository, asset, workdir)
    for asset in ("bom.json", *IMAGE_SBOM_ASSETS.values()):
        check_components(read_json(workdir / asset), asset)
    if read_json(workdir / "depscan-self-vex.cdx.json").get("bomFormat") != "CycloneDX":
        raise Failure("depscan-self-vex.cdx.json is not a CycloneDX document")
    source_ref = f"refs/tags/{tag}"
    for binary, workflow in BINARIES.items():
        path = workdir / binary
        check_sha256_file(path, workdir / f"{binary}.sha256")
        check_components(read_json(workdir / f"{binary}.cdx.json"), f"{binary}.cdx.json")
        for predicate in (PROVENANCE, CYCLONEDX):
            verify_attestation(str(path), repository, workflow, source_ref, predicate)


def built_distributions(dist: Path) -> list[Path]:
    """The wheel and the sdist of each project in the build's ``dist``."""
    files = sorted(p for p in dist.iterdir() if p.name.endswith((".whl", ".tar.gz")))
    for project in PROJECTS:
        stem = project.replace("-", "_") + "-"
        for suffix in (".whl", ".tar.gz"):
            if not any(p.name.startswith(stem) and p.name.endswith(suffix) for p in files):
                raise Failure(f"the build holds no {suffix} of {project}")
    return files


def fetch(url: str) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=60) as response:
            return response.read()
    except (urllib.error.URLError, TimeoutError) as error:
        raise Failure(f"{url}: {error}") from error


def download_from_pypi(version: str, names: list[str], workdir: Path) -> list[Path]:
    """The named files of every project, as PyPI serves them."""
    workdir.mkdir(parents=True, exist_ok=True)

    def step() -> dict[str, str]:
        urls: dict[str, str] = {}
        for project in PROJECTS:
            document = json.loads(fetch(f"https://pypi.org/pypi/{project}/{version}/json"))
            urls.update({entry["filename"]: entry["url"] for entry in document["urls"]})
        missing = [name for name in names if name not in urls]
        if missing:
            raise Failure(f"not on PyPI yet: {', '.join(missing)}")
        return urls

    urls = retry(step, 20, 60, "the distributions are not all on PyPI")
    paths = []
    for name in names:
        path = workdir / name
        path.write_bytes(fetch(urls[name]))
        paths.append(path)
    return paths


def verify_distributions(
    tag: str, repository: str, dist: Path, from_pypi: bool, workdir: Path
) -> None:
    """Each wheel and sdist, from PyPI when this repository publishes there."""
    files = built_distributions(dist)
    if from_pypi:
        published = download_from_pypi(normalize_version(tag), [p.name for p in files], workdir)
        for built, path in zip(files, published):
            if sha256_of(built) != sha256_of(path):
                raise Failure(f"PyPI serves another {path.name} than the build made")
        files = published
    source_ref = f"refs/tags/{tag}"
    for path in files:
        verify_attestation(str(path), repository, PUBLISH_WORKFLOW, source_ref)
        if path.name.endswith(".whl"):
            verify_attestation(str(path), repository, PUBLISH_WORKFLOW, source_ref, CYCLONEDX)


def verify_release(tag: str, repository: str, dist: Path, from_pypi: bool, workdir: Path) -> None:
    """Everything a release tag publishes; anything absent is a failure."""
    wait_for_assets(tag, repository)
    for variant in VARIANT_NAMES:
        for name in image_names(variant, repository):
            verify_image(name, tag, repository, f"refs/tags/{tag}")
    verify_assets(tag, repository, workdir / "assets")
    verify_distributions(tag, repository, dist, from_pypi, workdir / "pypi")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name: str, *arguments: str) -> argparse.ArgumentParser:
        sub = commands.add_parser(name)
        for argument in arguments:
            sub.add_argument(argument)
        return sub

    command("release-kind", "ref")
    command("retry").add_argument("words", nargs=argparse.REMAINDER)
    command("check-version", "tag")
    command("check-not-latest", "tag", "repository")
    command("names", "variant", "repository")
    command("doctor-gate", "image")
    command("image-digest", "digest")
    command("sbom-asset", "variant", "arch")
    command("reduce-sbom", "full", "out", "asset")
    command("check-self-sbom", "bom", "freeze")
    command("check-source-sbom", "bom")
    publish = command("publish-index", "variant", "repository", "ref")
    for arch in ARCHITECTURES:
        publish.add_argument(f"--{arch}", required=True)
    command("verify-images", "variant", "repository", "tag", "source_ref")
    command("verify-distributions", "tag", "repository", "dist", "workdir")
    command("move-latest", "repository", "tag")
    command("promote-release", "tag", "repository")
    verify = command("verify-release", "tag", "repository", "dist", "workdir")
    verify.add_argument("--from-pypi", action="store_true")
    return parser


def dispatch(args: argparse.Namespace) -> None:
    if args.command == "release-kind":
        write_outputs(release_kind(args.ref))
    elif args.command == "retry":
        words = args.words[1:] if args.words[:1] == ["--"] else args.words
        if not words:
            raise Failure("retry needs a command")
        run_with_retry(words)
    elif args.command == "check-version":
        check_version(args.tag)
    elif args.command == "check-not-latest":
        check_not_latest(args.tag, args.repository)
    elif args.command == "names":
        write_outputs(names_outputs(args.variant, args.repository))
    elif args.command == "doctor-gate":
        doctor_gate(args.image)
    elif args.command == "image-digest":
        if not DIGEST_RE.fullmatch(args.digest):
            raise Failure(f"the build reported no image digest, but {args.digest!r}")
        write_outputs({"digest": args.digest})
    elif args.command == "sbom-asset":
        write_outputs({"asset": IMAGE_SBOM_ASSETS[(args.variant, args.arch)]})
    elif args.command == "reduce-sbom":
        write_reduced_sbom(Path(args.full), Path(args.out), args.asset)
    elif args.command == "check-source-sbom":
        check_source_sbom(read_json(Path(args.bom)))
    elif args.command == "check-self-sbom":
        freeze = Path(args.freeze).read_text(encoding="utf-8")
        check_self_sbom(read_json(Path(args.bom)), freeze)
    elif args.command == "publish-index":
        names = image_names(args.variant, args.repository)
        tags = split_tags(os.environ.get("TAGS", ""), names)
        annotations = os.environ.get("ANNOTATIONS", "").splitlines()
        digests = {arch: getattr(args, arch) for arch in ARCHITECTURES}
        for arch, digest in digests.items():
            if not DIGEST_RE.fullmatch(digest):
                raise Failure(f"{digest!r} is not the digest of the {arch} image")
        if args.ref.startswith("refs/tags/"):
            check_released_tags(
                names, args.ref.removeprefix("refs/tags/"), digests, args.repository
            )
        indexes = [publish_index(name, tags, digests, annotations) for name in names]
        write_outputs({"tag": tags[0], "primary": indexes[0], "alias": indexes[1]})
    elif args.command == "verify-images":
        for name in image_names(args.variant, args.repository):
            verify_image(name, args.tag, args.repository, args.source_ref)
    elif args.command == "verify-distributions":
        dist, workdir = Path(args.dist), Path(args.workdir)
        verify_distributions(args.tag, args.repository, dist, False, workdir)
    elif args.command == "move-latest":
        move_latest(args.repository, args.tag)
    elif args.command == "promote-release":
        promote_release(args.tag, args.repository)
    elif args.command == "verify-release":
        verify_release(
            args.tag, args.repository, Path(args.dist), args.from_pypi, Path(args.workdir)
        )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        dispatch(args)
    except Failure as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
