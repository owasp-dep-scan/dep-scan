"""Regenerate the committed VDR fixtures with this version's writer.

Each input under ``test/data/vdr-inputs`` names a committed VDR fixture,
the findings file it agrees with, the BOM the VDR is built on and the
advisory records the matching stage hands the writer. The script renders
the records from the findings with
:func:`analysis_lib.findings.vdr_write.render_entries`, writes the document
with :func:`depscan.lib.bom.export_bom`, the two calls a scan makes, and
records the new digest in the fixture's manifest. ``test_vdr_fixtures``
checks that every committed fixture equals what this produces, so a
change to the writer shows up as a fixture to regenerate rather than a
file an older writer left.

Usage, from the repository root::

    uv run python contrib/regen_vdr_fixtures.py
"""

import copy
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parents[1]
INPUTS_DIR = REPO_ROOT / "test" / "data" / "vdr-inputs"

#: The dep-scan version the fixtures name as their tool, fixed so that a
#: version bump does not rewrite every fixture.
FIXTURE_TOOL_VERSION = "7.0.0"


def input_files() -> List[Path]:
    """The fixture inputs, in name order."""
    return sorted(INPUTS_DIR.glob("*.json"))


def render_fixture(input_path: Path) -> Dict[str, Any]:
    """The VDR document the writer produces for one fixture input."""
    from analysis_lib.findings.vdr_write import render_entries
    from depscan.lib.bom import export_bom

    spec = json.loads(input_path.read_text())
    findings = json.loads((REPO_ROOT / spec["findings"]).read_text())["findings"]
    rendered = render_entries(copy.deepcopy(spec["records"]), findings)
    with tempfile.TemporaryDirectory() as work:
        out = os.path.join(work, "fixture.vdr.json")
        export_bom(copy.deepcopy(spec["bom"]), FIXTURE_TOOL_VERSION, rendered, out)
        return json.loads(Path(out).read_text())


def fixture_path(input_path: Path) -> Path:
    """The committed fixture an input renders."""
    return REPO_ROOT / json.loads(input_path.read_text())["fixture"]


def _update_manifest(fixture: Path) -> None:
    """Record the fixture's new digest in the manifest beside it, when the
    manifest lists the file."""
    manifest_path = fixture.parent / "depscan.manifest.json"
    if not manifest_path.is_file():
        return
    raw = manifest_path.read_text()
    manifest = json.loads(raw)
    digest = hashlib.sha256(fixture.read_bytes()).hexdigest()
    changed = False
    for entry in manifest.get("files") or []:
        if isinstance(entry, dict) and entry.get("path") == fixture.name:
            if entry.get("sha256") != digest:
                entry["sha256"] = digest
                changed = True
    if changed:
        compact = "\n" not in raw.strip()
        text = (
            json.dumps(manifest, separators=(",", ":"))
            if compact
            else json.dumps(manifest, indent=2)
        )
        manifest_path.write_text(text + "\n")


def main() -> int:
    for input_path in input_files():
        fixture = fixture_path(input_path)
        document = render_fixture(input_path)
        fixture.write_text(json.dumps(document, indent=2) + "\n")
        _update_manifest(fixture)
        print(f"wrote {fixture.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
