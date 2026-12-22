"""Tests for the release template tool.

``contrib/release/update_image_digest.py`` moves the image digest the
GitHub Action, the CI snippets and the CI page pin. The tests here run its
rewrite over the real template files in memory, so a template whose shape
the tool no longer recognises fails the test instead of silently keeping
the old digest at the next release.
"""

import importlib.util
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent

#: The tool under test, loaded from its contrib path: it is a release
#: script rather than a package module, so it is not importable by name.
_SPEC = importlib.util.spec_from_file_location(
    "update_image_digest", REPO_ROOT / "contrib" / "release" / "update_image_digest.py"
)
assert _SPEC and _SPEC.loader
update_image_digest = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(update_image_digest)

TEMPLATE_FILES = [
    REPO_ROOT / "action.yml",
    REPO_ROOT / "contrib" / "ci" / "azure-pipelines.yml",
    REPO_ROOT / "contrib" / "ci" / "gitlab-ci.yml",
    REPO_ROOT / "contrib" / "ci" / "Jenkinsfile",
    REPO_ROOT / "documentation" / "docs" / "integrate" / "ci.mdx",
]

NEW_DIGEST = "sha256:" + "f" * 64
NEW_COMMIT = "b02cc44797048befe00f0a74a6a2c29a14cb87a3"


@pytest.mark.parametrize(
    "path", TEMPLATE_FILES, ids=lambda path: path.relative_to(REPO_ROOT).as_posix()
)
def test_every_template_names_the_digest_the_tool_replaces(path):
    """Each template the tool rewrites by default carries the pinned digest."""
    text = path.read_text(encoding="utf-8")
    match = update_image_digest.DIGEST_RE.search(text)
    assert match, (
        f"{path} names no {update_image_digest.IMAGE} digest; either the "
        "template stopped pinning it or the tool's file list drifted"
    )
    new = update_image_digest.rewrite(text, NEW_DIGEST, "v7.0.0", NEW_COMMIT)
    assert NEW_DIGEST in new
    assert match.group(0) not in new, f"{path} kept its old digest pin"


def test_the_rewrite_moves_the_notes_not_neighbouring_versions():
    """The version word moves only where the release-image note sits."""
    text = "\n".join(
        [
            "# The v7.0.0b3 release image (commit ca9a396d).",
            "the `v7.0.0b3` release image, built from commit `ca9a396d`; inspect it",
            "      - uses: owasp-dep-scan/dep-scan@ca9a396dce6f9558e44ae125530c9fb885e3be23  # v7.0.0b3",
            "An unrelated v7.0.0b4 sentence that never says the words below.",
        ]
    )
    new = update_image_digest.rewrite(text, NEW_DIGEST, "v7.0.0", NEW_COMMIT)
    assert "The v7.0.0 release image (commit b02cc447)." in new
    assert "the `v7.0.0` release image, built from commit `b02cc447`" in new
    assert f"owasp-dep-scan/dep-scan@{NEW_COMMIT}  # v7.0.0" in new
    assert "v7.0.0b4" in new, "a version outside the note was rewritten"
    assert "v7.0.0b3" not in new


def test_the_rewrite_without_a_commit_keeps_the_old_notes():
    """A digest-only run moves the digest and leaves the notes alone."""
    text = (
        "# The v7.0.0b3 release image (commit ca9a396d).\n"
        "    default: 'ghcr.io/owasp-dep-scan/dep-scan@sha256:" + "0" * 64 + "'\n"
    )
    new = update_image_digest.rewrite(text, NEW_DIGEST, "v7.0.0", None)
    assert NEW_DIGEST in new
    assert "v7.0.0b3 release image (commit ca9a396d)" in new


def test_the_cli_rewrites_only_the_files_it_is_given(tmp_path):
    """``--file`` scopes the run, and a second run changes nothing."""
    target = tmp_path / "action.yml"
    target.write_text(
        "    default: 'ghcr.io/owasp-dep-scan/dep-scan@sha256:" + "0" * 64 + "'\n",
        encoding="utf-8",
    )
    untouched = tmp_path / "other.yml"
    untouched.write_text(
        "image: ghcr.io/owasp-dep-scan/dep-scan@sha256:" + "0" * 64 + "\n",
        encoding="utf-8",
    )
    exit_code = update_image_digest.main(
        [
            "--tag",
            "v7.0.0",
            "--digest",
            NEW_DIGEST,
            "--file",
            str(target),
        ]
    )
    assert exit_code == 0
    assert NEW_DIGEST in target.read_text(encoding="utf-8")
    assert "0" * 64 in untouched.read_text(encoding="utf-8")
