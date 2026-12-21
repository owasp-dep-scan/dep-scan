#!/usr/bin/env python3
"""Move the CI templates to a published dep-scan container image digest.

The GitHub Action's default image, the CI snippets under ``contrib/ci/``
and the CI page of the documentation all pin the same container image by
digest, so a reader can copy any of them and get the same scan. This tool
resolves the digest a release tag published and rewrites every place that
names it, plus the notes that say which release and commit the digest was
built from, so a release does not need a hand-written pull request.

The digest is resolved from the public GHCR registry with the anonymous
pull token; pass ``--digest`` to skip the lookup (offline, or for tests).

Usage:
    python3 contrib/release/update_image_digest.py --tag v7.0.0 \
        --commit b02cc447

    # Rewrite copies of the files instead (dry runs and tests):
    python3 contrib/release/update_image_digest.py --tag v7.0.0 \
        --digest sha256:... --file /tmp/action.yml
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

#: The files that name the pinned digest, relative to the repository root.
DEFAULT_FILES = (
    "action.yml",
    "contrib/ci/azure-pipelines.yml",
    "contrib/ci/gitlab-ci.yml",
    "contrib/ci/Jenkinsfile",
    "documentation/docs/integrate/ci.mdx",
)

#: The image every template pins.
IMAGE = "ghcr.io/owasp-dep-scan/dep-scan"

DIGEST_RE = re.compile(re.escape(IMAGE) + r"@sha256:[0-9a-f]{64}")
#: ``commit ca9a396d`` inside the parentheses of a template note, and the
#: backticked spelling the CI page uses. Only the commit word is replaced,
#: so the sentence around it keeps its shape.
COMMIT_NOTE_RE = re.compile(r"commit [0-9a-f]{7,40}(?=\))")
COMMIT_BACKTICK_RE = re.compile(r"commit `[0-9a-f]{7,40}`")
#: A version word that the very next words turn into the release-image
#: note: ``the v7.0.0b3 release image``, the two-line comment form
#: ``the v7.0.0b3\\n# release image`` and the backticked page form
#: ``the `v7.0.0b3` release image``. Anything further away is left alone.
RELEASE_IMAGE_VERSION_RE = re.compile(
    r"\bv\d+\.\d+\.\d+(?:[a-z0-9.]*)\b(?=\s*`?\s*(?:[#/]+\s*)?release image)"
)
ACTION_REF_RE = re.compile(
    r"owasp-dep-scan/dep-scan@[0-9a-f]{40}(  # v\d+\.\d+\.\d+(?:[a-z0-9.]*)?)?"
)


def resolve_digest(tag: str, image: str = IMAGE) -> str:
    """The sha256 digest the tag currently resolves to, from public GHCR.

    Anonymous pulls need the registry's short-lived token for the
    repository; the digest comes from the Docker-Content-Digest header of
    a manifest HEAD, which works for the multi-arch index a release
    publishes.
    """
    scope = f"repository:{image.split('/', 1)[1]}:pull"
    token_url = "https://ghcr.io/token?" + urllib.parse.urlencode({"scope": scope})
    with urllib.request.urlopen(token_url, timeout=30) as response:
        token = json.load(response)["token"]
    request = urllib.request.Request(
        f"https://ghcr.io/v2/{image.split('/', 1)[1]}/manifests/{tag}",
        method="HEAD",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": ", ".join(
                [
                    "application/vnd.oci.image.index.v1+json",
                    "application/vnd.docker.distribution.manifest.list.v2+json",
                    "application/vnd.oci.image.manifest.v1+json",
                    "application/vnd.docker.distribution.manifest.v2+json",
                ]
            ),
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        digest = response.headers.get("Docker-Content-Digest", "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise SystemExit(f"{image}:{tag} answered with no usable digest: {digest!r}")
    return digest


def rewrite(text: str, digest: str, tag: str, commit: str | None) -> str:
    """One file's content with the digest, and the notes, moved to the tag.

    The release and commit notes move together or not at all: a run
    without ``--commit`` only swaps the digest, so the notes never name a
    release the digest was not built from.
    """
    text = DIGEST_RE.sub(f"{IMAGE}@{digest}", text)
    if commit:
        short = commit[:8]
        text = RELEASE_IMAGE_VERSION_RE.sub(tag, text)
        text = COMMIT_NOTE_RE.sub(f"commit {short}", text)
        text = COMMIT_BACKTICK_RE.sub(f"commit `{short}`", text)
        text = ACTION_REF_RE.sub(f"owasp-dep-scan/dep-scan@{commit}  # {tag}", text)
    return text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tag", required=True, help="The release tag, for example v7.0.0.")
    parser.add_argument(
        "--digest",
        help="The sha256:... digest to write. Without it the tag is resolved from GHCR.",
    )
    parser.add_argument(
        "--commit",
        help="The full commit the image was built from, for the notes the templates carry.",
    )
    parser.add_argument(
        "--file",
        action="append",
        default=None,
        help="A file to rewrite instead of the default set. Repeatable.",
    )
    args = parser.parse_args(argv)

    digest = args.digest or resolve_digest(args.tag)
    files = [REPO_ROOT / name for name in (args.file or DEFAULT_FILES)]

    changed = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        new = rewrite(text, digest, args.tag, args.commit)
        if new != text:
            path.write_text(new, encoding="utf-8")
            changed.append(path)

    if not changed:
        print(f"Every template already names {IMAGE}@{digest}.")
        return 0
    for path in changed:
        try:
            name = str(path.relative_to(REPO_ROOT))
        except ValueError:
            name = str(path)
        print(f"updated {name}")
    print(f"{IMAGE} now pinned at {digest} (release {args.tag}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
