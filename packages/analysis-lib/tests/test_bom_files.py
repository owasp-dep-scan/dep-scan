"""Which files under a directory count as input BOMs."""

import json
import os

from analysis_lib import BOM_EXCLUDE_PATTERNS, get_all_bom_files


def test_the_scans_own_cbom_is_never_an_input_bom(tmp_path):
    """A rescan into the scan directory finds depscan.cbom.json beside the
    BOMs; it matches ``*bom*.json`` and must be left out."""
    (tmp_path / "bom.json").write_text(json.dumps({"bomFormat": "CycloneDX"}))
    (tmp_path / "depscan.cbom.json").write_text(json.dumps({"bomFormat": "CycloneDX"}))
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "depscan.cbom.json").write_text(json.dumps({"bomFormat": "CycloneDX"}))
    assert "depscan.cbom.json" in BOM_EXCLUDE_PATTERNS
    names = [os.path.basename(p) for p in get_all_bom_files(str(tmp_path))]
    assert names == ["bom.json"]
