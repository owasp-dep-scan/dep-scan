"""Loading and reporting a scan whose inventory could not run.

``test/data/memsafe-posture/zigc-bare-usages.manifest.json`` and its
findings file are a real scan of a C tree with no package manifest (see the
README beside them). Its inventory stage is skipped, its memory-safety stage
completed, and no project type was matched. The two refusal cases below are
that manifest with one stage edited by hand, which is the only way to get a
failed inventory without breaking a tool; each says so where it edits.
"""

import copy
import json
import os
import shutil

import pytest

from depscan import api
from depscan.lib import report as report_lib

_DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "memsafe-posture")
_MANIFEST = os.path.join(_DATA, "zigc-bare-usages.manifest.json")
_FINDINGS = os.path.join(_DATA, "zigc-bare-usages.findings.json")


def _write(tmp_path, manifest):
    directory = tmp_path / "scan"
    directory.mkdir()
    with open(directory / "depscan.manifest.json", "w", encoding="utf-8") as fp:
        json.dump(manifest, fp)
    shutil.copy(_FINDINGS, directory / "depscan.findings.json")
    return directory


def _recorded():
    with open(_MANIFEST, encoding="utf-8") as fp:
        return json.load(fp)


def _stage(manifest, name):
    return next(stage for stage in manifest["stages"] if stage["name"] == name)


def test_the_recorded_manifest_is_the_case_under_test():
    manifest = _recorded()
    assert _stage(manifest, "inventory")["status"] == "skipped"
    assert _stage(manifest, "memory-safety")["status"] == "completed"
    assert manifest["analyzers"][0]["run"]["atomRuns"][0]["usages"]["status"] == "completed"


def test_a_scan_with_a_skipped_inventory_and_completed_memory_safety_loads(tmp_path, capsys):
    directory = _write(tmp_path, _recorded())
    result = api.load_scan(str(directory))
    assert result.types == []
    assert result.project_types == ["universal"]
    assert [finding["rule"] for finding in result.findings] == ["MS-BOUND-006"]

    code = report_lib.run_report_args(report_lib.parse_report_args([str(directory)]))
    assert code == 0
    printed = " ".join(capsys.readouterr().out.split())
    # The report says the inventory could not run, and never reads as a
    # clean vulnerability result.
    assert "1 analysis step did not run or was incomplete" in printed
    assert "the type produced no BOM or packages to scan" in printed
    assert "the scan found none" not in printed


def test_a_failed_inventory_is_still_refused(tmp_path):
    manifest = copy.deepcopy(_recorded())
    # Hand-edited: the recorded inventory stage, marked failed.
    stage = _stage(manifest, "inventory")
    stage["status"] = "failed"
    stage["reason"] = "cdxgen exited 1"
    directory = _write(tmp_path, manifest)
    with pytest.raises(api.ScanError, match="matching stage did not complete"):
        api.load_scan(str(directory))


@pytest.mark.parametrize("status", ["failed", "skipped", "not-assessed"])
def test_a_skipped_inventory_without_completed_memory_safety_is_still_refused(tmp_path, status):
    manifest = copy.deepcopy(_recorded())
    # Hand-edited: the recorded memory-safety stage, left incomplete.
    _stage(manifest, "memory-safety")["status"] = status
    directory = _write(tmp_path, manifest)
    with pytest.raises(api.ScanError, match="matching stage did not complete"):
        api.load_scan(str(directory))


def test_a_skipped_inventory_with_no_memory_safety_stage_is_still_refused(tmp_path):
    manifest = copy.deepcopy(_recorded())
    # Hand-edited: the recorded memory-safety stage removed.
    manifest["stages"] = [s for s in manifest["stages"] if s["name"] != "memory-safety"]
    directory = _write(tmp_path, manifest)
    with pytest.raises(api.ScanError, match="matching stage did not complete"):
        api.load_scan(str(directory))
