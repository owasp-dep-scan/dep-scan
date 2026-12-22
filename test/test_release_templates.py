"""Tests for the release template tool.

``contrib/release/update_image_digest.py`` moves the image digest the
GitHub Action, the CI snippets and the CI page pin. The tests here run its
rewrite over the real template files in memory, so a template whose shape
the tool no longer recognises fails the test instead of silently keeping
the old digest at the next release. The Homebrew formula template and its
renderer are covered here too.
"""

import importlib.util
import io
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load(name: str, path: Path):
    """A release script by path: it is not part of a package."""
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


update_image_digest = _load(
    "update_image_digest", REPO_ROOT / "contrib" / "release" / "update_image_digest.py"
)
render_formula = _load("render_formula", REPO_ROOT / "contrib" / "homebrew" / "render_formula.py")

NEW_DIGEST = "sha256:" + "f" * 64
OLD_DIGEST = "sha256:" + "0" * 64
NEW_COMMIT = "b02cc44797048befe00f0a74a6a2c29a14cb87a3"

#: A version followed by the words "release image", in any of the spellings
#: the templates use. Written apart from the tool's own pattern on purpose.
NOTE_VERSION_RE = re.compile(r"(v\d+\.\d+\.\d+[a-z0-9.]*)`?\s+(?:(?:#|//)\s*)?release image")

TEMPLATE_FILES = [REPO_ROOT / name for name in update_image_digest.DEFAULT_FILES]


def _pinned(digest: str = OLD_DIGEST) -> str:
    return f"image: {update_image_digest.IMAGE}@{digest}\n"


def test_every_file_that_pins_the_image_is_rewritten_by_default():
    candidates = [REPO_ROOT / "action.yml"]
    for folder in ("contrib/ci", "documentation/docs"):
        candidates += [p for p in (REPO_ROOT / folder).rglob("*") if p.is_file()]
    pinned = {
        path.relative_to(REPO_ROOT).as_posix()
        for path in candidates
        if update_image_digest.DIGEST_RE.search(path.read_text(encoding="utf-8", errors="replace"))
    }
    assert pinned == set(update_image_digest.DEFAULT_FILES)


@pytest.mark.parametrize(
    "path", TEMPLATE_FILES, ids=lambda path: path.relative_to(REPO_ROOT).as_posix()
)
def test_every_template_moves_its_pin_and_notes(path):
    """Each template the tool rewrites by default ends up naming the new release."""
    text = path.read_text(encoding="utf-8")
    old_digests = update_image_digest.DIGEST_RE.findall(text)
    old_versions = NOTE_VERSION_RE.findall(text)
    old_commits = re.findall(r"commit `?([0-9a-f]{7,40})", text)
    assert old_digests and old_versions and old_commits, f"{path} lost a pin or its note"

    new = update_image_digest.rewrite(text, NEW_DIGEST, "v9.8.7", NEW_COMMIT)

    assert set(update_image_digest.DIGEST_RE.findall(new)) == {
        f"{update_image_digest.IMAGE}@{NEW_DIGEST}"
    }
    assert set(NOTE_VERSION_RE.findall(new)) == {"v9.8.7"}
    assert len(NOTE_VERSION_RE.findall(new)) == len(old_versions)
    assert set(re.findall(r"commit `?([0-9a-f]{7,40})", new)) == {NEW_COMMIT[:8]}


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


def test_the_cli_resolves_the_tag_when_no_digest_is_given(tmp_path, monkeypatch):
    target = tmp_path / "action.yml"
    target.write_text(_pinned(), encoding="utf-8")
    asked = []

    def resolve(tag):
        asked.append(tag)
        return NEW_DIGEST

    monkeypatch.setattr(update_image_digest, "resolve_digest", resolve)
    assert update_image_digest.main(["--tag", "v7.0.0", "--file", str(target)]) == 0
    assert asked == ["v7.0.0"]
    assert NEW_DIGEST in target.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "arguments",
    [
        ["--tag", "7.0.0", "--digest", NEW_DIGEST],
        ["--tag", "v7.0.0", "--digest", "abc"],
        ["--tag", "v7.0.0", "--digest", NEW_DIGEST, "--commit", NEW_COMMIT[:8]],
    ],
    ids=["tag", "digest", "short-commit"],
)
def test_the_cli_refuses_a_malformed_argument(tmp_path, arguments):
    target = tmp_path / "action.yml"
    target.write_text(_pinned(), encoding="utf-8")
    with pytest.raises(SystemExit) as error:
        update_image_digest.main([*arguments, "--file", str(target)])
    assert error.value.code == 2
    assert target.read_text(encoding="utf-8") == _pinned()


def test_a_missing_or_unpinned_file_leaves_every_file_as_it_was(tmp_path):
    first = tmp_path / "first.yml"
    first.write_text(_pinned(), encoding="utf-8")
    unpinned = tmp_path / "unpinned.yml"
    unpinned.write_text("image: something-else\n", encoding="utf-8")
    options = ["--tag", "v7.0.0", "--digest", NEW_DIGEST, "--file", str(first), "--file"]

    assert update_image_digest.main([*options, str(unpinned)]) == 1
    assert first.read_text(encoding="utf-8") == _pinned()

    with pytest.raises(FileNotFoundError):
        update_image_digest.main([*options, str(tmp_path / "missing.yml")])
    assert first.read_text(encoding="utf-8") == _pinned()


class _Response(io.BytesIO):
    def __init__(self, body: bytes = b"", headers: dict | None = None):
        super().__init__(body)
        self.headers = headers or {}


@pytest.mark.parametrize("digest", [NEW_DIGEST, ""], ids=["digest", "no-digest"])
def test_resolve_digest_reads_the_manifest_head(monkeypatch, digest):
    requests = []

    def urlopen(request, timeout):
        requests.append(request)
        if isinstance(request, str):
            return _Response(b'{"token": "anonymous"}')
        return _Response(headers={"Docker-Content-Digest": digest} if digest else {})

    monkeypatch.setattr(update_image_digest.urllib.request, "urlopen", urlopen)
    if digest:
        assert update_image_digest.resolve_digest("v7.0.0") == digest
    else:
        with pytest.raises(SystemExit):
            update_image_digest.resolve_digest("v7.0.0")
    head = requests[1]
    assert head.get_method() == "HEAD"
    assert head.full_url == "https://ghcr.io/v2/owasp-dep-scan/dep-scan/manifests/v7.0.0"
    assert head.get_header("Authorization") == "Bearer anonymous"


def _sha_files(directory: Path) -> dict[str, str]:
    hashes = {}
    for number, asset in enumerate(render_formula.ASSETS, start=1):
        hashes[asset] = str(number) * 64
        (directory / f"{asset}.sha256").write_text(f"{hashes[asset]}  {asset}\n", encoding="utf-8")
    return hashes


def test_the_formula_names_each_binary_with_its_own_sha256(tmp_path):
    hashes = _sha_files(tmp_path)
    output = tmp_path / "dep-scan.rb"
    arguments = ["--tag", "v7.1.2", "--assets-dir", str(tmp_path), "--output", str(output)]
    assert render_formula.main(arguments) == 0
    formula = output.read_text(encoding="utf-8")
    assert 'version "7.1.2"' in formula
    assert "depends_on arch: :arm64" in formula
    pairs = re.findall(r'url "[^"]*/(depscan-[a-z0-9-]+)"\n\s*sha256 "([0-9a-f]{64})"', formula)
    assert dict(pairs) == hashes
    assert "__" not in formula


@pytest.mark.parametrize("tag", ["v7.0.0rc1", "v7.0", "7.0.0", "master"])
def test_the_formula_is_only_rendered_for_a_final_tag(tmp_path, tag):
    _sha_files(tmp_path)
    with pytest.raises(SystemExit):
        render_formula.render(tag, tmp_path, render_formula.TEMPLATE.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "line", ["f" * 64 + "  depscan-windows-amd64.exe", "short  depscan-darwin-arm64", ""]
)
def test_a_sha256_file_must_name_its_binary(tmp_path, line):
    _sha_files(tmp_path)
    (tmp_path / "depscan-darwin-arm64.sha256").write_text(line, encoding="utf-8")
    with pytest.raises(SystemExit):
        render_formula.render(
            "v7.0.0", tmp_path, render_formula.TEMPLATE.read_text(encoding="utf-8")
        )


@pytest.mark.parametrize(
    "current, expected", [("6.3.2", 0), ("7.0.1", 0), ("7.0.2", 3), ("7.1.0", 3), ("10.0.0", 3)]
)
def test_the_tap_is_never_moved_to_an_older_version(tmp_path, current, expected):
    _sha_files(tmp_path)
    tap = tmp_path / "current.rb"
    tap.write_text(f'class DepScan < Formula\n  version "{current}"\nend\n', encoding="utf-8")
    output = tmp_path / "new.rb"
    arguments = ["--tag", "v7.0.1", "--assets-dir", str(tmp_path), "--current", str(tap)]
    assert render_formula.main([*arguments, "--output", str(output)]) == expected
    assert output.exists() == (expected == 0)
