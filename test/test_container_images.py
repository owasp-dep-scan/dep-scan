"""The container images must let cdxgen find atom-parsetools.

cdxgen looks for the package inside its own ``node_modules`` and under
``GLOBAL_NODE_MODULES_PATH``. Naming atom-parsetools on the ``npm install -g``
line that installs cdxgen puts it outside the first, so the images need the
second, and a build step that fails when the lookup finds nothing.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("name", ["Dockerfile", "Dockerfile.al9"])
def test_image_points_cdxgen_at_the_global_parsetools(name):
    text = (ROOT / name).read_text(encoding="utf-8")
    assert "npm install -g" in text and "@appthreat/atom-parsetools@" in text
    assert "GLOBAL_NODE_MODULES_PATH=/usr/local/lib/node_modules" in text
    for lookup in (
        "resolvePhpParseBin()",
        "resolvePhpAstgenBin()",
        'parsetoolsFile("scalasem.js")',
    ):
        assert lookup in text


@pytest.mark.parametrize("name", ["Dockerfile", "Dockerfile.al9"])
def test_image_has_no_second_atom_for_cdxgen_to_prefer(name):
    """cdxgen starts the atom in its own ``node_modules`` when there is one,
    and npm puts one there when the image names another version."""
    text = (ROOT / name).read_text(encoding="utf-8")
    match = re.search(r"@appthreat/atom@(\S+)", text)
    assert match is not None
    version = match.group(1)
    assert (
        "rm -rf /usr/local/lib/node_modules/@cdxgen/cdxgen/node_modules/@appthreat/atom*" in text
    )
    assert 'm.getAtomCommand() !== "atom"' in text
    assert f'["version"] == "{version}"' in text


@pytest.mark.parametrize("name", ["Dockerfile", "Dockerfile.al9"])
def test_image_keeps_nothing_the_build_wrote_to_tmp(name):
    """The build runs the tools as root. The JDK that kosi unpacks into
    ``/tmp`` would stay there unreadable for the image's user."""
    text = (ROOT / name).read_text(encoding="utf-8")
    cleanup = re.search(r"rm -rf [^\n]*/tmp/\* ", text)
    assert cleanup is not None
    assert text.index("depscan doctor") < cleanup.start() < text.index("USER owasp")
