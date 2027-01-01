"""dep-scan runs kosi for Kotlin scans and keeps its raw report.

kosi itself is faked with a recorded report, so the test covers the
wiring in depscan.lib.bom: the project types that select kosi, the raw
report under analysis/kosi/, which the adapter reads, and the converted
slice file name, which this version no longer writes and clears when a
previous run left one. The name must also not be the kotlin-reachables
file atom writes for a kotlin scan.
"""

import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from analysis_lib.evidence import EvidenceCaveat
from analysis_lib.evidence.adapters import AdapterResult, not_assessed

from depscan.lib import bom as bom_mod
from depscan.lib import pipeline
from depscan.lib.config import KOSI_REACHABLES_SLICE_FILE

FIXTURE = (
    Path(__file__).resolve().parent.parent
    / "packages"
    / "analysis-lib"
    / "tests"
    / "data"
    / "kosi"
    / "kosi-resolved-report.json"
)


def _bom(path):
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "type": "library",
                        "name": "okhttp",
                        "group": "com.squareup.okhttp3",
                        "version": "4.12.0",
                        "purl": "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return str(path)


def _fake_run_kosi(calls):
    from xbom_lib.kosi import KosiResult

    def run_kosi(src_dir, out_path, *, backend, logger=None, timeout=None):
        calls.append((src_dir, out_path, backend))
        shutil.copyfile(FIXTURE, out_path)
        return KosiResult(success=True, report_path=out_path, backend=backend)

    return run_kosi


def test_kotlin_scan_runs_kosi_and_reads_its_report(tmp_path, monkeypatch):
    import xbom_lib.kosi as kosi_mod

    calls = []
    monkeypatch.setattr(kosi_mod, "run_kosi", _fake_run_kosi(calls))
    bom_file = _bom(tmp_path / "sbom-kotlin.cdx.json")
    result = bom_mod.run_kosi_reachability(
        bom_file, str(tmp_path), options={"project_type": ["kotlin"]}
    )
    assert result is not None and result.status == "completed"
    assert result.records, "the adapter turned the recorded report into records"
    assert calls and calls[0][2] == "syntax", "the default backend starts no build"
    assert os.path.isfile(tmp_path / "analysis" / "kosi" / "kosi.json")
    assert KOSI_REACHABLES_SLICE_FILE == "kosi-reachables.slices.json"
    assert not os.path.isfile(tmp_path / KOSI_REACHABLES_SLICE_FILE), (
        "the converted slice is no longer written"
    )
    assert not os.path.exists(tmp_path / "kotlin-reachables.slices.json")


def test_a_stale_converted_slice_is_cleared_when_kosi_runs(tmp_path, monkeypatch):
    import xbom_lib.kosi as kosi_mod

    calls = []
    monkeypatch.setattr(kosi_mod, "run_kosi", _fake_run_kosi(calls))
    bom_file = _bom(tmp_path / "sbom-kotlin.cdx.json")
    stale = tmp_path / KOSI_REACHABLES_SLICE_FILE
    stale.write_text("[]")
    bom_mod.run_kosi_reachability(bom_file, str(tmp_path), options={"project_type": ["kotlin"]})
    assert not stale.exists(), "a slice left by an earlier run must not survive"


def test_a_stale_converted_slice_is_cleared_even_without_a_report(tmp_path, monkeypatch):
    import xbom_lib.kosi as kosi_mod

    def failing_run_kosi(src_dir, out_path, *, backend, logger=None, timeout=None):
        from xbom_lib.kosi import KosiResult

        return KosiResult(success=False, skipped=True, report_path=out_path, backend=backend)

    monkeypatch.setattr(kosi_mod, "run_kosi", failing_run_kosi)
    bom_file = _bom(tmp_path / "sbom-kotlin.cdx.json")
    stale = tmp_path / KOSI_REACHABLES_SLICE_FILE
    stale.write_text("[]")
    result = bom_mod.run_kosi_reachability(
        bom_file, str(tmp_path), options={"project_type": ["kotlin"]}
    )
    assert result is not None and result.status == "not-assessed"
    assert result.reason
    assert not stale.exists()


def test_other_types_and_reachability_off_do_not_run_kosi(tmp_path, monkeypatch):
    import xbom_lib.kosi as kosi_mod

    calls = []
    monkeypatch.setattr(kosi_mod, "run_kosi", _fake_run_kosi(calls))
    bom_file = _bom(tmp_path / "sbom-python.cdx.json")
    assert not bom_mod.run_kosi_reachability(
        bom_file, str(tmp_path), options={"project_type": ["python"]}
    )
    assert not bom_mod.run_kosi_reachability(
        bom_file,
        str(tmp_path),
        options={"project_type": ["kotlin"], "reachability_analyzer": "off"},
    )
    assert calls == []


# cdxgen's own line, and what kosi says when cdxgen is verbose.
FAILED = (
    "CDX1909 The kosi analysis of /src failed (exit status 3 and no report), so its evidence is "
    "missing from the BOM. Check that @cdxgen/cdxgen-plugins-bin is installed.\n"
)
MEMORY = "kosi: this looks like memory exhaustion, not a defect in the analysed code.\n"
SYNTAX = EvidenceCaveat(
    kind="coverage-gap", detail="kosi diagnostic syntax-backend-no-resolution: no classpath"
)


def _scan_one_project(tmp_path, monkeypatch, output, result, lifecycle):
    """The BOM result of a scan whose cdxgen run printed ``output``, and whose
    own kosi run gave ``result``."""

    class FakeCdxgen:
        def __init__(self, src_dir, bom_file, logger=None, options=None):
            self.bom_file = bom_file

        def generate(self):
            _bom(Path(self.bom_file))
            return SimpleNamespace(success=True, returncode=0, command_output=output)

    monkeypatch.setattr(bom_mod, "_local_cdxgen_found", lambda logger=None: True)
    monkeypatch.setattr(bom_mod, "CdxgenGenerator", FakeCdxgen)
    monkeypatch.setattr(bom_mod, "_reachability_runners", lambda: {"kosi": lambda *a, **k: result})
    options = {"project_type": ["kotlin"], "bom_engine": "CdxgenGenerator"}
    if lifecycle:
        options |= {
            f"{stage}_bom_file": str(tmp_path / f"sbom-{stage}-kotlin.cdx.json")
            for stage in ("prebuild", "build", "postbuild", "container")
        }
        return bom_mod.create_lifecycle_boms(FakeCdxgen, str(tmp_path), options)
    return bom_mod.create_bom(str(tmp_path / "sbom-kotlin.cdx.json"), str(tmp_path), options)


@pytest.mark.parametrize("lifecycle", [False, True])
@pytest.mark.parametrize(
    "output, said",
    [
        (
            FAILED + MEMORY,
            "the full kosi analysis ran out of memory (exit status 3 and no report)",
        ),
        (FAILED, "the full kosi analysis failed (exit status 3 and no report)"),
    ],
)
def test_a_failed_full_analysis_is_stated_beside_the_smaller_one(
    tmp_path, monkeypatch, output, said, lifecycle
):
    result = AdapterResult(status="completed", caveats=[SYNTAX])
    scan = _scan_one_project(tmp_path, monkeypatch, output, result, lifecycle)
    kosi = scan.adapter_results["kosi"]
    assert kosi.status == "completed"
    assert kosi.caveats[0].kind == "coverage-gap"
    assert kosi.caveats[0].detail.startswith(said)
    assert kosi.caveats[0].detail in scan.not_assessed


def test_a_failed_full_analysis_is_the_reason_when_no_kosi_run_answers(tmp_path, monkeypatch):
    result = not_assessed("no kosi report was available")
    scan = _scan_one_project(tmp_path, monkeypatch, FAILED + MEMORY, result, False)
    reason = scan.adapter_results["kosi"].reason or ""
    assert reason.startswith("the full kosi analysis ran out of memory")
    assert reason.endswith("no kosi report was available")


@pytest.mark.parametrize(
    "output, caveats", [("BOM saved\n" + MEMORY, [SYNTAX]), (FAILED + MEMORY, [])]
)
def test_nothing_is_stated_without_a_loss(tmp_path, monkeypatch, output, caveats):
    """kosi did not fail, or dep-scan's own run did resolve the libraries."""
    result = AdapterResult(status="completed", caveats=caveats)
    scan = _scan_one_project(tmp_path, monkeypatch, output, result, False)
    assert scan.not_assessed == []
    assert scan.adapter_results["kosi"].caveats == caveats


def test_the_gaps_of_an_analyzer_apply_to_what_nothing_reached():
    used, unread = "pkg:maven/a/used@1", "pkg:maven/a/unread@1"
    call: Any = SimpleNamespace(
        kind="usage", polarity="positive", confidence=None, subject=SimpleNamespace(purls=[used])
    )
    kosi = AdapterResult(status="completed", reach_gaps={used: "no jar", unread: "no jar"})
    atom = AdapterResult(status="completed", records=[call])
    merged = pipeline._merge_adapter_results([("a.json", kosi), ("b.json", atom)])
    root = bom_mod.ProjectRootResult(root="/src/a", safe_name="a", label="a")
    per_root = bom_mod._merge_root_adapter_results([(root, {"kosi": merged})])
    scan = SimpleNamespace(adapter_results=per_root, reach_gaps={})
    ctx = SimpleNamespace(usage_not_assessed={})
    pipeline._mark_analyzer_gaps(ctx, scan)
    assert scan.reach_gaps == ctx.usage_not_assessed == {unread: "no jar"}
