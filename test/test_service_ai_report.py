"""The services and AI inventory tables in the console and HTML reports.

Rows come from the cdxgen adapter's records over hand-built BOMs; the
finding counts come from hand-built findings naming the service asset,
so the tables are checked against the facts the fixtures state.
"""

import io

from rich.console import Console

from analysis_lib.evidence.adapters.cdxgen import extract
from analysis_lib.findings.schemas import validate
from depscan.lib import html_report, service_ai_review


def _records(bom):
    result = extract(bom, source="sbom.cdx.json")
    assert result.status == "completed", result.reason
    return result.records


BOM = {
    "components": [
        {
            "type": "machine-learning-model",
            "name": "model",
            "purl": "pkg:huggingface/org/model",
            "properties": [
                {"name": "cdx:ai:provider", "value": "huggingface"},
                {"name": "cdx:ai:runtime", "value": "transformers"},
            ],
        },
        {
            "type": "data",
            "name": "imdb",
            "purl": "pkg:huggingface/datasets/imdb",
        },
    ],
    "services": [
        {
            "bom-ref": "urn:service:api:1",
            "name": "public-api",
            "trustZone": "public",
            "endpoints": ["https://api.example.com/orders"],
            "properties": [{"name": "cdx:dosai:authorizationRequired", "value": "false"}],
        },
        {
            "bom-ref": "urn:service:mcp:fs:latest",
            "name": "fs",
            "group": "mcp",
            "properties": [
                {"name": "cdx:mcp:transport", "value": "stdio"},
                {"name": "cdx:mcp:command", "value": "npx"},
                {
                    "name": "cdx:mcp:packageRefs",
                    "value": "@modelcontextprotocol/server-filesystem",
                },
            ],
        },
    ],
}


def _text(table):
    buffer = io.StringIO()
    Console(file=buffer, width=200, force_terminal=False).print(table)
    return buffer.getvalue()


def test_service_rows_name_the_service_and_count_its_findings():
    records = _records(BOM)
    api = next(r for r in records if (r.attributes or {}).get("name") == "public-api")
    asset = api.subject.assets[0]
    findings = [
        {
            "id": "dsf1:" + "0" * 64,
            "category": "service",
            "rule": "service-public-classified-data",
            "title": "t",
            "severity": "high",
            "coverage": {"state": "assessed"},
            "producer": {"name": "saasbom", "version": "1"},
            "assets": [{"type": asset.type, "identity": asset.identity}],
            "evidence": [api.id],
        },
        {
            "id": "dsf1:" + "1" * 64,
            "category": "vulnerability",
            "rule": "CVE-1",
            "title": "t",
            "severity": "low",
            "coverage": {"state": "assessed"},
            "producer": {"name": "dep-scan", "version": "1"},
            "evidence": [],
        },
    ]
    rows = service_ai_review.service_rows(records, findings)
    by_name = {row["name"]: row for row in rows}
    assert by_name["public-api"]["authentication"] == "stated-unauthenticated"
    assert by_name["public-api"]["trustZone"] == "public"
    assert by_name["public-api"]["source"] == "dosai"
    assert by_name["public-api"]["findings"] == 1
    assert by_name["fs"]["source"] == "mcp"
    text = _text(service_ai_review.services_table(rows))
    assert "Services (SaaSBOM)" in text
    assert "public-api" in text
    assert "Services count: 2" in text


def test_ai_inventory_rows_group_by_kind_with_their_risk_properties():
    rows = service_ai_review.ai_inventory_rows(_records(BOM))
    assert [row["purl"] for row in rows["models"]] == ["pkg:huggingface/org/model"]
    assert "provider huggingface" in rows["models"][0]["detail"]
    assert "unpinned" in rows["models"][0]["detail"]
    assert [row["purl"] for row in rows["datasets"]] == ["pkg:huggingface/datasets/imdb"]
    assert [row["name"] for row in rows["mcpServers"]] == ["fs"]
    assert "transport stdio" in rows["mcpServers"][0]["detail"]
    text = _text(service_ai_review.ai_inventory_table(rows))
    assert "AI Inventory (AIBOM)" in text
    assert "AI inventory count: 3" in text
    assert "pkg:huggingface/org/model" in text


def test_the_html_report_renders_both_sections(tmp_path):
    records = _records(BOM)
    services = service_ai_review.service_rows(records, [])
    inventory = service_ai_review.ai_inventory_rows(records)
    out = tmp_path / "depscan.html"
    html = html_report.render_documents(
        findings=[],
        manifest={"depscanVersion": "7.0.0"},
        out_path=str(out),
        services=services,
        ai_inventory=inventory,
    )
    assert '<section id="services">' in html
    assert "public-api" in html
    assert '<section id="ai-inventory">' in html
    assert "pkg:huggingface/org/model" in html
    assert html == out.read_text(encoding="utf-8")


def test_a_finding_document_the_tables_read_validates():
    records = _records(BOM)
    for record in records:
        validate("depscan-evidence", record.to_dict())


def test_the_html_services_table_says_direction_authentication_and_findings(tmp_path):
    findings = [
        {
            "id": "dsf1:" + str(number) * 64,
            "category": "service",
            "rule": f"service-rule-{number}",
            "title": "t",
            "severity": "high",
            "coverage": {"state": "assessed"},
            "producer": {"name": "saasbom", "version": "1"},
        }
        for number in range(7)
    ]
    services = [
        {
            "name": "public-api",
            "direction": "inbound",
            "endpoints": [f"https://api.example.com/r{number}" for number in range(10)]
            + ["https://user:hunter2-secret@api.example.com/"],
            "authentication": "stated-unauthenticated",
            "trustZone": "public",
            "source": "dosai",
            "findings": 7,
            "findingIndexes": list(range(7)),
        },
        {"name": "gateway", "direction": "outbound", "authentication": "not-stated"},
    ]
    html = html_report.render_documents(
        findings=findings,
        manifest={},
        out_path=str(tmp_path / "depscan.html"),
        services=services,
    )
    section = html[html.index('<section id="services">') : html.index('<section id="ai-')]
    assert (
        "2 services: 1 serving requests, 1 called by the application, 0 with no direction stated."
        in section
    )
    assert "no authentication" in section and "not stated" in section
    assert "serves" in section and "calls out" in section
    assert "hunter2" not in html
    assert '<a href="https://api.example.com' not in section
    assert "<details" in section and "3 more" in section
    links = [f"service-rule-{number}" for number in range(7)]
    assert [rule for rule in links if rule in section] == links[:5]
    assert "and 2 more" in section


def test_service_rows_with_findings_add_the_positions_and_nothing_else():
    records = _records(BOM)
    api = next(r for r in records if (r.attributes or {}).get("name") == "public-api")
    asset = api.subject.assets[0]
    findings = [
        {"category": "vulnerability"},
        {"category": "service", "assets": [{"type": asset.type, "identity": asset.identity}]},
    ]
    plain = service_ai_review.service_rows(records, findings)
    positioned = service_ai_review.service_rows_with_findings(records, findings)
    for before, after in zip(plain, positioned):
        indexes = after.pop("findingIndexes")
        assert after == before and "findingIndexes" not in before
        assert indexes == ([1] if after["name"] == "public-api" else [])
