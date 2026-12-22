"""The container images must let cdxgen find atom-parsetools.

cdxgen looks for the package inside its own ``node_modules`` and under
``GLOBAL_NODE_MODULES_PATH``. Naming atom-parsetools on the ``npm install -g``
line that installs cdxgen puts it outside the first, so the images need the
second, and a build step that fails when the lookup finds nothing.
"""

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
