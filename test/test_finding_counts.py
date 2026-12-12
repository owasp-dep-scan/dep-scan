"""The finding counts the manifest and the console state come from the
scan's final findings list, so they agree with depscan.findings.json."""

import io
import json
from pathlib import Path
from types import SimpleNamespace

from analysis_lib.evidence.adapters import cdx_audit as cdx_audit_adapter
from analysis_lib.evidence.adapters import crypto as crypto_adapter
from analysis_lib.evidence.adapters import AdapterResult
from analysis_lib.findings.cdx_audit_convert import findings_from_cdx_audit_records
from analysis_lib.findings.crypto_convert import findings_from_crypto_records
from rich.console import Console

from depscan.lib import pipeline

DATA = Path(__file__).resolve().parent.parent / "packages/analysis-lib/tests/data/crypto"


def _load(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def _audit_records(name):
    result = cdx_audit_adapter.extract(
        _load(name), source="analysis/cdx-audit/x/cdx-audit.json", producer_version="13.10.0"
    )
    return [r for r in result.records if r.kind == "annotation" and r.polarity == "negative"]


def _scan_with_two_crypto_producers():
    golem = crypto_adapter.extract_golem(
        _load("golem-crypto-polyglot.json"),
        source="analysis/golem/go/golem-report.json",
        producer_version="4.5.0",
    )
    golem_records = [r for r in golem.records if r.kind == "weakness"]
    # The go recording's SHA-1 annotation joins golem's SHA-1 findings; the
    # post-quantum recording's annotations stay findings of cdx-audit.
    audit_records = _audit_records("cdx-audit-go-crypto.json") + _audit_records(
        "cdx-audit-pqc-crypto.json"
    )
    scan = SimpleNamespace(
        project_type="go",
        adapter_results={"cdx-audit": AdapterResult(status="completed", records=audit_records)},
        converter_finding_ids={},
        audit_console=("Crypto audit", "13.10.0"),
        audit_caveats=[],
        analyzer_entries={},
    )
    combined = AdapterResult(status="completed", records=golem_records)
    # What the stage and the risk stage record before the final list exists:
    # a count from each converter on its own records.
    scan.analyzer_entries["crypto"] = {
        "name": "crypto",
        "findingCount": pipeline._crypto_findings_count(scan, combined),
    }
    standalone = findings_from_cdx_audit_records(audit_records, skip_crypto_packs=True)
    scan.converter_finding_ids["cdx-audit"] = {f.id for f in standalone}
    scan.analyzer_entries["cdx-audit"] = {"name": "cdx-audit", "findingCount": len(standalone)}
    final = [
        f.to_dict() for f in findings_from_crypto_records(golem_records + audit_records)
    ]
    return scan, final


def test_the_manifest_and_console_counts_are_those_of_the_final_findings(monkeypatch):
    scan, final = _scan_with_two_crypto_producers()
    producers = {f["producer"]["name"] for f in final}
    assert {"golem", "cdx-audit"} <= producers, "the scan has crypto findings from two producers"
    buffer = io.StringIO()
    monkeypatch.setattr(
        pipeline, "log_console", Console(file=buffer, force_terminal=False, width=200)
    )
    ctx = SimpleNamespace(scans=[scan])
    pipeline.sync_finding_counts(ctx, final)
    entries = scan.analyzer_entries
    assert entries["crypto"]["findingCount"] == len(
        [f for f in final if f["category"] == "crypto"]
    )
    assert entries["cdx-audit"]["findingCount"] == len(
        [f for f in final if f["producer"]["name"] == "cdx-audit"]
    )
    assert entries["cdx-audit"]["findingCount"] > 0, "positive control: the audit kept findings"
    assert f"{entries['cdx-audit']['findingCount']} finding(s) from cdx-audit 13.10.0" in (
        buffer.getvalue()
    )


def test_a_converter_count_that_disagrees_with_the_final_list_is_replaced(monkeypatch):
    scan, final = _scan_with_two_crypto_producers()
    scan.analyzer_entries["crypto"]["findingCount"] = 999
    scan.analyzer_entries["cdx-audit"]["findingCount"] = 999
    monkeypatch.setattr(pipeline, "log_console", Console(file=io.StringIO()))
    pipeline.sync_finding_counts(SimpleNamespace(scans=[scan]), final)
    assert scan.analyzer_entries["crypto"]["findingCount"] == len(final)
    assert scan.analyzer_entries["cdx-audit"]["findingCount"] != 999


def test_an_entry_that_was_never_counted_stays_uncounted(monkeypatch):
    scan, final = _scan_with_two_crypto_producers()
    del scan.analyzer_entries["crypto"]["findingCount"]
    monkeypatch.setattr(pipeline, "log_console", Console(file=io.StringIO()))
    pipeline.sync_finding_counts(SimpleNamespace(scans=[scan]), final)
    assert "findingCount" not in scan.analyzer_entries["crypto"]
