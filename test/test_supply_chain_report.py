"""The supply-chain audit's findings in the console report.

The findings come from cdx-audit through the evidence adapter and the
findings conversion; the table is built from the findings dep-scan writes,
so its count agrees with ``depscan.findings.json``. The scan test stubs
only cdx-audit itself, with the reports of real runs under
``test/data/cdx-audit/``. The HTML report reads the findings file rather
than the console; ``test_html_report.test_a_finding_lists_every_component``
renders a supply-chain finding of a real scan there.
"""

import io
import json
from pathlib import Path

from rich.console import Console

from analysis_lib.evidence.adapters.cdx_audit import extract
from analysis_lib.findings.cdx_audit_convert import findings_from_cdx_audit_records
from depscan import api
from depscan.lib import crypto_review, pipeline, supply_chain_review
from depscan.lib import report as report_lib

from test.conftest import fake_cdx_audit
from test.test_scan_directory import scan_stubs  # noqa: F401 - a fixture

DATA_DIR = Path(__file__).parent / "data"
CONTAINER_REPORT = json.loads((DATA_DIR / "cdx-audit" / "container-report.json").read_text())


def _findings(name):
    report = json.loads((DATA_DIR / "cdx-audit" / name).read_text())
    records = extract(
        report, source="a.json", producer_version="13.9.0", source_root="/src"
    ).records
    return [finding.to_dict() for finding in findings_from_cdx_audit_records(records)]


def _text(table):
    buffer = io.StringIO()
    Console(file=buffer, width=200, force_terminal=False).print(table)
    return buffer.getvalue()


def test_the_table_names_rule_severity_packages_and_message():
    rows = supply_chain_review.supply_chain_rows(
        _findings("direct-report.json") + _findings("container-report.json")
    )
    text = _text(supply_chain_review.supply_chain_table(rows))
    assert "Supply-Chain Audit Results" in text
    assert "Supply-chain findings count: 10" in text
    assert "INT-005" in text and "LOW" in text
    assert "pkg:npm/left-pad@1.3.0" in text
    assert "(svc-a/package-lock.json)" in text, "the lockfile names the monorepo copy"
    assert "is deprecated" in text
    # The crypto findings have their own table.
    assert "CBS-001" not in text
    assert "oid=1.2.840.113549.2.5" not in text


def test_the_crypto_table_names_rule_producer_kind_asset_and_message():
    rows = crypto_review.crypto_rows(
        _findings("direct-report.json") + _findings("container-report.json")
    )
    assert {row["rule"] for row in rows} == {"CBS-001"}
    text = _text(crypto_review.crypto_table(rows))
    assert "Crypto Findings" in text
    assert f"Crypto findings count: {len(rows)}" in text
    for header in (
        "Rule",
        "Producer",
        "Kind",
        "Severity",
        "Grade",
        "Asset(s) and location",
        "Message",
    ):
        assert header in text
    assert "cdx-audit" in text and "misuse" in text
    # A finding about a crypto asset names the asset's identity.
    assert "oid=1.2.840.113549.2.5" in text
    assert "oid=1.3.14.3.2.26" in text


def test_rows_are_cdx_audits_findings_only():
    blint = {"category": "binary-hardening", "rule": "CHECK_PIE", "producer": {"name": "blint"}}
    rows = supply_chain_review.supply_chain_rows(
        [blint, None, *_findings("container-report.json")]
    )
    assert {row["rule"] for row in rows} == {"RFS-001"}


def test_report_verb_keeps_rootfs_findings_out_of_the_binary_table(
    scan_stubs,  # noqa: F811
    tmp_path,
    capsys,
    monkeypatch,
):
    """A saved container scan whose findings file holds cdx-audit's RFS
    findings renders them in the supply-chain table, not in the blint
    Binary Hardening table."""
    monkeypatch.setenv("COLUMNS", "200")
    fake_cdx_audit(monkeypatch, {}, report=CONTAINER_REPORT)
    result = api.scan(
        api.scan_options(
            bom=str(_container_bom(tmp_path)),
            reports_dir=str(tmp_path / "reports"),
            no_banner=True,
            risk_audit=True,
        ),
        render=False,
    )
    assert any(f["rule"] == "RFS-001" for f in result.findings)
    capsys.readouterr()
    assert report_lib.run_report_command([str(tmp_path / "reports")]) == 0
    out = capsys.readouterr().out
    assert "Binary Hardening Results" not in out
    assert "Supply-Chain Audit Results" in out
    assert "RFS-001" in out
    crypto = [f for f in result.findings if f["category"] == "crypto"]
    assert crypto
    assert "Crypto Findings" in out
    assert f"Crypto findings count: {len(crypto)}" in out
    assert crypto[0]["rule"] in out


def _container_bom(tmp_path):
    path = tmp_path / "sbom-docker.cdx.json"
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {"component": {"name": "img", "type": "container"}},
                "components": [
                    {
                        "name": "left-pad",
                        "version": "1.3.0",
                        "purl": "pkg:npm/left-pad@1.3.0",
                        "type": "library",
                    }
                ],
            }
        )
    )
    return path


def test_a_scan_prints_the_table_unless_tables_are_off(
    scan_stubs,  # noqa: F811
    tmp_path,
    monkeypatch,
):
    """The scan's console, and so depscan.txt, carries the table with the
    count of the findings the scan wrote; --no-vuln-table leaves it out."""
    monkeypatch.setenv("COLUMNS", "200")
    fake_cdx_audit(monkeypatch, {}, report=CONTAINER_REPORT)
    saved = {}

    def save_text(path, clear=False, styles=False):
        saved[str(path)] = pipeline.console.export_text(clear=False)

    monkeypatch.setattr(pipeline.console, "save_text", save_text)
    for no_table in (False, True):
        pipeline.console.record = True
        pipeline.console.export_text(clear=True)
        reports = tmp_path / f"reports-{no_table}"
        result = api.scan(
            api.scan_options(
                bom=str(_container_bom(tmp_path)),
                reports_dir=str(reports),
                no_banner=True,
                risk_audit=True,
                no_vuln_table=no_table,
            )
        )
        text = saved[str(reports / "depscan.txt")]
        # The container report's cbom-security annotations are crypto
        # findings, which the supply-chain table does not count.
        supply = [
            f
            for f in result.findings
            if f["producer"]["name"] == "cdx-audit" and f["category"] != "crypto"
        ]
        assert supply
        crypto = [f for f in result.findings if f["category"] == "crypto"]
        assert crypto
        if no_table:
            assert "Crypto Findings" not in text
            assert "Crypto findings count" not in text
            assert "Supply-Chain Audit Results" not in text
        else:
            assert "Crypto Findings" in text
            assert f"Crypto findings count: {len(crypto)}" in text
            assert "CBS-001" in text[text.index("Crypto Findings") :]
            assert (
                "CBS-001"
                not in text[
                    text.index("Supply-Chain Audit Results") : text.index("Crypto Findings")
                ]
            )
            assert "Supply-Chain Audit Results" in text
            assert f"Supply-chain findings count: {len(supply)}" in text
            # The table shows the grade the findings file records.
            table = text[text.index("Supply-Chain Audit Results") :]
            assert "Grade" in table
            for finding in supply:
                assert finding["exploitability"]["grade"] in table


#: Finding text that Rich would read as markup, and that a report must not
#: carry as markup either.
HOSTILE_MESSAGES = [
    "evil [link=https://attacker.example]click me[/link] tail",
    "close all [/] then [bold red]RED",
    "<script>alert(1)</script> & <img src=x onerror=alert(2)>",
]


def _hostile_rows():
    rows = [
        {
            "producer": {"name": "cdx-audit"},
            "rule": f"R-{index}[/]",
            "severity": "high",
            "components": [f"pkg:npm/x{index}@1.0.0"],
            "properties": [{"name": "cdx-audit:message", "value": message}],
        }
        for index, message in enumerate(HOSTILE_MESSAGES)
    ]
    return supply_chain_review.supply_chain_rows(rows)


def test_finding_text_is_never_rich_markup():
    """A message or rule that looks like Rich markup is printed as written:
    no link is made, no style applied, and a stray closing tag neither
    raises nor swallows text."""
    console = Console(record=True, width=200, file=io.StringIO())
    console.print(supply_chain_review.supply_chain_table(_hostile_rows()))
    text = console.export_text(clear=False)
    html = console.export_html(clear=False)
    assert "[link=https://attacker.example]click me[/link]" in text
    assert "close all [/] then [bold red]RED" in text
    assert "R-0[/]" in text
    assert "attacker.example" not in html.split("<pre")[0]
    assert 'href="https://attacker.example"' not in html


def test_long_purls_and_urls_fold_instead_of_being_cut():
    """A purl or URL longer than its column is folded onto the next line,
    so the text report carries it whole."""
    url = "https://github.com/example/" + "a" * 160 + "/issues/3142"
    purl = "pkg:npm/%40scope/" + "b" * 120 + "@1.0.0"
    rows = [
        {
            "producer": {"name": "cdx-audit"},
            "rule": "INT-005",
            "severity": "low",
            "components": [purl],
            "properties": [{"name": "cdx-audit:message", "value": f"deprecated, see {url}"}],
        }
    ]
    buffer = io.StringIO()
    Console(file=buffer, width=150, force_terminal=False).print(
        supply_chain_review.supply_chain_table(rows)
    )
    text = buffer.getvalue()
    assert "…" not in text
    rows_text = [
        line.strip().strip("║").split("│")
        for line in text.splitlines()
        if line.strip().startswith("║") and "Package(s)" not in line
    ]
    packages = "".join(columns[3].strip() for columns in rows_text)
    message = "".join(columns[4].strip() for columns in rows_text)
    assert purl in packages
    assert url in message
