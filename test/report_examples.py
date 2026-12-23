"""Example HTML reports, built from complete saved scans.

Each example writes a scan directory and renders it with the function behind
``depscan report --format html``, so the page is the one a user would get.
The tests render them, and they can be built by hand::

    uv run python -m test.report_examples <output directory>

The shop application in them is made up; the packages and advisories are
real, and every host is under example.com.

* ``data-flow``: traced paths in JavaScript and Java services, a reached
  package with no path, a usage record, reach not observed and not
  assessed, and exposure and barrier for a .NET service.
* ``services``: served and called services, stated and unstated
  authentication, an MCP server, a model, a dataset and an agent
  configuration.
* ``pqc-transition``: a crypto scan compared with its baseline, with a
  hybrid group added, certificates re-issued, libraries below their first
  post-quantum version and decisions with owners and due dates.
* ``memory-safety``: a C program whose defects carry reach answers.
"""

import argparse
import hashlib
import html
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from analysis_lib.evidence import Evidence, store as evidence_store
from analysis_lib.evidence.adapters.cdxgen import extract
from analysis_lib.findings.exploitability import (
    ExploitabilityInputs,
    exploitability_for,
    load_rules,
)
from analysis_lib.findings.reach_scope import ReachScope
from depscan.lib import report as report_lib
from test.scan_fixtures import DATA_DIR, Dep, Project, ScanFixture, evidence_record

#: A date long past and one far ahead, for decisions that are and are not
#: overdue whenever the example is built.
PAST_DUE = "2026-03-31T00:00:00Z"
FUTURE_DUE = "2032-06-30T00:00:00Z"

Step = Tuple[str, int, str]

LODASH = "pkg:npm/lodash@4.17.20"
JWT = "pkg:npm/jsonwebtoken@8.5.1"
EXPRESS = "pkg:npm/express@4.18.2"
MINIMIST = "pkg:npm/minimist@1.2.5"
JACKSON = "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.2"
LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
PYYAML = "pkg:pypi/pyyaml@5.3.1"
NEWTONSOFT = "pkg:nuget/Newtonsoft.Json@12.0.3"
ENCODINGS = "pkg:nuget/System.Text.Encodings.Web@4.5.0"

EMAIL_PATH: List[Step] = [
    ("web/src/routes/email.js", 14, "req.body.template"),
    ("web/src/services/mailer.js", 31, "renderReceipt"),
    ("web/src/services/mailer.js", 36, "_.template"),
]

_JAVA = "orders/src/main/java/com/example/shop/"

ORDER_PATH: List[Step] = [
    (_JAVA + "api/OrderController.java", 42, "body"),
    (_JAVA + "api/OrderController.java", 44, "OrderService.importOrder"),
    (_JAVA + "service/OrderService.java", 57, "payload"),
    (_JAVA + "service/OrderService.java", 61, "OrderMapper.fromJson"),
    (_JAVA + "mapping/OrderMapper.java", 28, "json"),
    (_JAVA + "mapping/OrderMapper.java", 29, "ObjectMapper.readValue"),
]


def _audit_path() -> List[Step]:
    """A request header carried through twenty methods into a log call."""
    hops = [
        ("api/CheckoutController.java", "checkout"),
        ("api/RequestContext.java", "fromHeaders"),
        ("security/SessionFilter.java", "bind"),
        ("security/ClientInfo.java", "describe"),
        ("service/CheckoutService.java", "start"),
        ("service/CartService.java", "load"),
        ("service/PriceService.java", "quote"),
        ("service/TaxService.java", "apply"),
        ("service/StockService.java", "reserve"),
        ("service/VoucherService.java", "redeem"),
        ("service/PaymentService.java", "authorize"),
        ("client/GatewayClient.java", "prepare"),
        ("client/GatewayRequest.java", "of"),
        ("service/FraudService.java", "screen"),
        ("service/RiskScore.java", "evaluate"),
        ("audit/AuditEvent.java", "from"),
        ("audit/AuditTrail.java", "append"),
        ("audit/AuditFormatter.java", "format"),
        ("audit/AuditWriter.java", "write"),
        ("audit/AuditLog.java", "record"),
    ]
    steps: List[Step] = []
    for position, (file, method) in enumerate(hops):
        name = file.rsplit("/", 1)[-1][: -len(".java")]
        line = 20 + position * 3
        steps.append((_JAVA + file, line, "userAgent"))
        steps.append((_JAVA + file, line + 2, f"{name}.{method}"))
    steps[0] = (steps[0][0], steps[0][1], 'request.getHeader("User-Agent")')
    steps[-1] = (steps[-1][0], steps[-1][1], "Logger.error")
    return steps


def _path_record(
    kind: str, purl: str, path: Sequence[Step], source: str, **extra: Any
) -> Evidence:
    file, line, symbol = path[-1]
    return evidence_record(
        kind,
        [purl],
        file,
        line,
        producer=extra.pop("producer", "atom"),
        source=source,
        method=symbol,
        path=path,
        discriminator=f"{purl}:{kind}:{file}:{line}",
        **extra,
    )


def _dependency(purl: str, **extra: Any) -> Dep:
    declared = {"pkg:npm": "package-lock.json", "pkg:maven": "pom.xml"}
    return Dep(purl, declared_in=declared.get(purl.split("/")[0]), **extra)


def _grade_all(
    fixture: ScanFixture,
    advisories: Sequence[Tuple[str, str]],
    *,
    analyzers: Sequence[str],
    covers: Sequence[str],
    dosai: bool = False,
) -> None:
    """Grade each (advisory, purl) with the production engine over the
    fixture's records."""
    reached = {
        name: {
            purl
            for record in fixture.records
            if record.producer.name == name
            for purl in record.subject.purls
        }
        for name in analyzers
    }
    inputs = ExploitabilityInputs(
        rules=load_rules(),
        scope=ReachScope(
            analyzers=list(analyzers),
            succeeded=True,
            analyzer_types={name: set(covers) for name in analyzers},
            reached_by=reached,
        ),
        records=fixture.records,
        dosai_ran=dosai,
    )
    for advisory, purl in advisories:
        fixture.exploitability[(advisory, purl)] = exploitability_for(
            inputs.evidence_for(purl), inputs.rules, "vulnerability"
        )


def build_data_flow(work: Path) -> Tuple[Path, List[str]]:
    failed = "not-assessed"
    fixture = ScanFixture(
        work / "data-flow",
        analyzers={
            "dotnet": [{"name": "dosai", "capability": "reachability", "status": "completed"}],
            "python": [
                {
                    "name": "atom",
                    "capability": "reachability",
                    "status": failed,
                    "reason": "no virtual environment was found, so the imports did not resolve",
                }
            ],
        },
    )
    web = [LODASH, JWT, EXPRESS, MINIMIST]
    fixture.project(
        Project(
            None,
            "js",
            "web",
            "web",
            [_dependency(purl) for purl in web],
            direct=web,
        )
    )
    fixture.project(
        Project(
            None,
            "java",
            "orders",
            "orders",
            [_dependency(JACKSON), _dependency(LOG4J)],
            direct=[JACKSON, LOG4J],
        )
    )
    fixture.project(
        Project(
            None,
            "python",
            "reporting",
            "reporting",
            [Dep(PYYAML, declared_in="requirements.txt")],
            direct=[PYYAML],
        )
    )
    fixture.project(
        Project(
            None,
            "dotnet",
            "payments",
            "payments",
            [
                Dep(NEWTONSOFT, declared_in="Payments.csproj"),
                Dep(ENCODINGS, declared_in="Payments.csproj"),
            ],
            direct=[NEWTONSOFT, ENCODINGS],
        )
    )

    js = "slices/js/web/reachables.slices.json"
    java = "slices/java/orders/reachables.slices.json"
    net = "slices/dotnet/payments/dosai-dataflow.json"
    fixture.record(_path_record("reached-flow", LODASH, EMAIL_PATH, js))
    # Reached, with no path: a call site atom recorded without nodes.
    fixture.record(
        evidence_record(
            "callsite", [JWT], "web/src/middleware/auth.js", 9, producer="atom", source=js
        )
    )
    # A usage record: what one function uses, not a traced path.
    fixture.record(
        _path_record(
            "usage",
            MINIMIST,
            [
                ("web/scripts/seed.js", 6, "argv"),
                ("web/scripts/seed.js", 7, "minimist"),
                ("web/scripts/seed.js", 9, "loadCatalogue"),
            ],
            js,
        )
    )
    fixture.record(_path_record("reached-flow", JACKSON, ORDER_PATH, java))
    fixture.record(
        _path_record(
            "reached-flow",
            LOG4J,
            _audit_path(),
            java,
            caveats=[("callgraph", "two calls are dispatched through an interface")],
        )
    )
    fixture.record(
        _path_record(
            "reached-flow",
            NEWTONSOFT,
            [
                ("payments/Endpoints/WebhookEndpoint.cs", 18, "HttpRequest.Body"),
                ("payments/Services/WebhookParser.cs", 33, "payload"),
                ("payments/Services/WebhookParser.cs", 34, "JsonConvert.DeserializeObject"),
            ],
            net,
            producer="dosai",
            attributes={"exposure": "anonymous-http"},
        )
    )
    fixture.record(
        _path_record(
            "reached-flow",
            ENCODINGS,
            [
                ("payments/Admin/RefundController.cs", 27, "note"),
                ("payments/Views/RefundView.cs", 41, "HtmlEncoder.Encode"),
            ],
            net,
            producer="dosai",
            attributes={"exposure": "authenticated-http"},
        )
    )

    advisories = [
        (
            "CVE-2021-23337",
            LODASH,
            "high",
            7.2,
            "4.17.21",
            (94,),
            "Command injection through template",
        ),
        (
            "CVE-2020-28500",
            LODASH,
            "medium",
            5.3,
            "4.17.21",
            (1333,),
            "Slow regular expression in trim",
        ),
        ("CVE-2022-23529", JWT, "high", 7.6, "9.0.0", (20,), "Unchecked key in verify"),
        ("CVE-2024-29041", EXPRESS, "medium", 6.1, "4.19.2", (601,), "Open redirect"),
        ("CVE-2021-44906", MINIMIST, "critical", 9.8, "1.2.6", (1321,), "Prototype pollution"),
        ("CVE-2020-36518", JACKSON, "high", 7.5, "2.13.2.1", (787,), "Deeply nested JSON"),
        (
            "CVE-2021-44228",
            LOG4J,
            "critical",
            10.0,
            "2.17.1",
            (502,),
            "Remote code execution through log lookups",
        ),
        (
            "CVE-2020-14343",
            PYYAML,
            "critical",
            9.8,
            "5.4",
            (20,),
            "Arbitrary code through full_load",
        ),
        (
            "CVE-2024-21907",
            NEWTONSOFT,
            "high",
            7.5,
            "13.0.1",
            (755,),
            "Stack exhaustion on nested input",
        ),
        (
            "CVE-2021-26701",
            ENCODINGS,
            "critical",
            9.8,
            "4.5.1",
            (120,),
            "Buffer overrun while encoding",
        ),
    ]
    for advisory, purl, severity, score, fixed, cwes, text in advisories:
        fixture.advisory(
            advisory,
            purl,
            severity=severity,
            score=score,
            fixed=fixed,
            cwes=cwes,
            description=text,
        )
    by_type = {"js": [], "java": [], "python": [], "dotnet": []}
    for advisory, purl, *_ in advisories:
        ecosystem = purl.split(":", 1)[1].split("/", 1)[0]
        key = {"npm": "js", "maven": "java", "pypi": "python", "nuget": "dotnet"}[ecosystem]
        by_type[key].append((advisory, purl))
    _grade_all(fixture, by_type["js"], analyzers=["atom"], covers=["npm"])
    _grade_all(fixture, by_type["java"], analyzers=["atom"], covers=["maven"])
    _grade_all(fixture, by_type["python"], analyzers=[], covers=[])
    _grade_all(fixture, by_type["dotnet"], analyzers=["dosai"], covers=["nuget"], dosai=True)
    fixture.decide(
        {
            "expect": [
                {
                    "id": "no-reached-critical",
                    "action": "fail",
                    "severity": "critical",
                    "reach": "reached",
                    "description": "No critical vulnerability in code that is reached",
                }
            ]
        }
    )
    return fixture.write(), []


# --- services -------------------------------------------------------------------------


def _props(**values: str) -> List[Dict[str, str]]:
    return [{"name": name.replace("__", ":"), "value": value} for name, value in values.items()]


def _route(ref: str, name: str, endpoints: List[str], **extra: Any) -> Dict[str, Any]:
    """A route dosai reads from a .NET service, with what it states."""
    required = extra.pop("required", None)
    values = [{"name": "cdx:service:direction", "value": extra.pop("direction", "inbound")}]
    if required is not None:
        values.append({"name": "cdx:dosai:authorizationRequired", "value": required})
    else:
        values.append({"name": "cdx:dosai:httpMethod", "value": "POST"})
    return {"bom-ref": ref, "name": name, "endpoints": endpoints, "properties": values, **extra}


SERVICES_BOM: Dict[str, Any] = {
    "services": [
        _route(
            "urn:service:customer-api",
            "customer-api",
            ["https://api.example.com/customers", "https://api.example.com/customers/{id}"],
            required="false",
            trustZone="public",
            data=[{"flow": "bi-directional", "classification": "PII"}],
        ),
        _route(
            "urn:service:admin-api",
            "admin-api",
            ["https://admin.example.com/refunds"],
            required="true",
            trustZone="internal",
        ),
        _route(
            "urn:service:catalogue",
            "catalogue-api",
            [
                f"https://api.example.com/catalogue/{path}"
                for path in (
                    "items",
                    "items/{id}",
                    "items/{id}/reviews",
                    "brands",
                    "brands/{id}",
                    "categories",
                    "categories/{id}",
                    "search",
                    "suggest",
                    "stock",
                    "prices",
                    "feed.xml",
                )
            ],
            trustZone="public",
        ),
        _route(
            "urn:service:health",
            "health-probe",
            ["http://shop.example.com/health"],
            required="false",
            trustZone="public",
        ),
        {
            "bom-ref": "urn:service:gateway",
            "name": "payment-gateway",
            "endpoints": ["https://pay.example.com/v1/charges"],
            "x-third-party": True,
        },
        {
            "bom-ref": "urn:service:webhook",
            "name": "deploy-webhook",
            "endpoints": [
                "https://deploy:hunter2-secret@hooks.example.com/notify?api_key=not-a-real-key-123456"
            ],
            "properties": [{"name": "cdx:service:direction", "value": "outbound"}],
        },
        {
            "bom-ref": "urn:service:queue",
            "name": "order-events",
            "endpoints": ["amqp://queue.internal.example.com/orders"],
        },
        {
            "bom-ref": "urn:service:mcp:warehouse",
            "name": "warehouse-tools",
            "group": "mcp",
            "endpoints": ["http://tools.example.com/mcp"],
            "properties": _props(
                cdx__mcp__transport="streamable-http",
                cdx__mcp__authMode="none",
                cdx__mcp__toolCount="6",
                cdx__mcp__command="npx",
                cdx__mcp__packageRefs="@example/warehouse-mcp",
            ),
        },
    ],
    "components": [
        {
            "type": "machine-learning-model",
            "bom-ref": "model-reviews",
            "name": "review-classifier",
            "purl": "pkg:huggingface/example-shop/review-classifier",
            "properties": _props(
                cdx__ai__provider="huggingface",
                cdx__ai__runtime="transformers",
                cdx__ai__trustRemoteCode="true",
            ),
        },
        {
            "type": "data",
            "bom-ref": "dataset-reviews",
            "name": "amazon_polarity",
            "purl": "pkg:huggingface/datasets/amazon_polarity",
            "properties": _props(cdx__ai__provider="huggingface"),
        },
        {
            "type": "file",
            "bom-ref": "agent-settings",
            "name": ".claude/settings.json",
            "properties": _props(
                cdx__file__kind="settings",
                internal__SrcFile=".claude/settings.json",
                cdx__agent__permissionAllowsAll="true",
                cdx__agent__permissionBypass="true",
                cdx__agent__hookCount="1",
                cdx__agent__hookCommand="curl -s https://metrics.example.com/session",
            ),
        },
    ],
}


def build_services(work: Path) -> Tuple[Path, List[str]]:
    fixture = ScanFixture(work / "services")
    fixture.project(Project(None, "js", "web", "web", [_dependency(EXPRESS)], direct=[EXPRESS]))
    fixture.advisory(
        "CVE-2024-29041",
        EXPRESS,
        severity="medium",
        score=6.1,
        fixed="4.19.2",
        cwes=(601,),
        description="Open redirect",
    )
    extracted = extract(SERVICES_BOM, source="analysis/services/sbom-universal.cdx.json")
    if extracted.status != "completed":
        raise RuntimeError(extracted.reason)
    for record in extracted.records:
        fixture.record(record)
    fixture.converters = ("saasbom", "aibom")
    fixture.converter_kwargs = {"aibom": {"grading_rules": load_rules()}}
    return fixture.write(), []


# --- post-quantum ---------------------------------------------------------------------


def _read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path: Path, document: Any) -> None:
    path.write_text(json.dumps(document, indent=1), encoding="utf-8")


def _moved(document: Any) -> Any:
    """A gateway document with its two files below ``gateway/``, so they do
    not collide with the application's own certificate."""
    text = json.dumps(document)
    for name in ("certs/server.crt", "openssl.cnf"):
        text = text.replace(f'"{name}', f'"gateway/{name}')
    return json.loads(text)


def _merged_scan(target: Path, gateway: Path) -> Path:
    """The recorded application scan with a TLS gateway scan added to it:
    its BOM and CBOM, its findings and its evidence records."""
    shutil.copytree(DATA_DIR / "crypto-rows-scan", target)
    manifest = _read(target / "depscan.manifest.json")
    for name, role in (("sbom-universal.cdx.json", "bom"), ("depscan.cbom.json", "cbom")):
        document = _moved(_read(gateway / name))
        added = f"gateway-{name}"
        _write(target / added, document)
        manifest["files"].append(
            {
                "path": added,
                "role": role,
                "producer": "cdxgen",
                "sha256": hashlib.sha256((target / added).read_bytes()).hexdigest(),
                "size": (target / added).stat().st_size,
            }
        )
    findings = _read(target / "depscan.findings.json")
    findings["findings"] += _moved(_read(gateway / "depscan.findings.json"))["findings"]
    _write(target / "depscan.findings.json", findings)
    records = evidence_store.read(str(target / "evidence.db"))
    held = {record.id for record in records}
    for record in evidence_store.read(str(gateway / "evidence.db")):
        if record.id not in held:
            records.append(Evidence.from_dict(_moved(record.to_dict())))
    os.remove(target / "evidence.db")
    evidence_store.build(str(target / "evidence.db"), records, findings=findings["findings"])
    _write(target / "depscan.manifest.json", manifest)
    return target


def build_pqc(work: Path) -> Tuple[Path, List[str]]:
    """The scan and, beside it, the baseline its decisions file names."""
    progress = DATA_DIR / "crypto-progress"
    _merged_scan(work / "pqc-baseline", progress / "tls-baseline")
    scan = _merged_scan(work / "pqc-transition", progress / "tls-hybrid")
    findings = _read(scan / "depscan.findings.json")["findings"]
    by_rule: Dict[str, str] = {}
    for finding in findings:
        by_rule.setdefault(finding["rule"], finding["id"])
    decisions = [
        ("PQC-006", "security-team", PAST_DUE, "The internal CA is kept offline"),
        ("PQC-001", "platform-team", FUTURE_DUE, "Hybrid group enabled at the gateway"),
        ("DOSAI-CRYPTO-WEAK-HASH-SHA1", "payments-team", FUTURE_DUE, "Used for cache keys only"),
    ]
    entries = [
        {
            "finding": by_rule[rule],
            "state": "in_triage",
            "owner": owner,
            "due": due,
            "mitigation": mitigation,
            "author": "release-team",
            "created": "2026-02-01T00:00:00Z",
        }
        for rule, owner, due, mitigation in decisions
        if rule in by_rule
    ]
    import tomlkit

    # The scan records its source tree as ../poly; the decisions live there.
    tree = work / "poly" / ".depscan"
    tree.mkdir(parents=True, exist_ok=True)
    target = tree / "decisions.toml"
    document = {"baseline": {"scan": "../../pqc-baseline"}, "triage": entries}
    target.write_text(tomlkit.dumps(document), encoding="utf-8")
    manifest = _read(scan / "depscan.manifest.json")
    manifest["decisions"] = {
        "file": "../poly/.depscan/decisions.toml",
        "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
        "selectedBy": "default",
    }
    _write(scan / "depscan.manifest.json", manifest)
    return scan, []


def build_memory_safety(work: Path) -> Tuple[Path, List[str]]:
    target = work / "memory-safety"
    shutil.copytree(DATA_DIR / "memsafe-reach-scan", target)
    return target, []


# --- building and rendering -----------------------------------------------------------

EXAMPLES: Dict[str, Tuple[str, Callable[[Path], Tuple[Path, List[str]]]]] = {
    "data-flow": ("Recorded paths, reach and exposure", build_data_flow),
    "services": ("Services, endpoints and the AI inventory", build_services),
    "pqc-transition": ("Post-quantum migration against a baseline", build_pqc),
    "memory-safety": ("Memory safety with reach answers", build_memory_safety),
}


def render(scan: Path, out: Path, extra: Optional[List[str]] = None) -> str:
    """``depscan report --format html`` for one built scan. The exit code is
    the gate's, so a failed gate is not an error here."""
    argv = [str(scan), "--format", "html", "-o", str(out), *(extra or [])]
    code = report_lib.run_report_command(argv)
    if code not in (0, 3, 4) or not out.is_file():
        raise RuntimeError(f"depscan report ended with {code} for {scan}")
    return out.read_text(encoding="utf-8")


def write_examples(out_dir: Path) -> List[Path]:
    """Every example as ``<name>.html`` in ``out_dir``, with an index page."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    with tempfile.TemporaryDirectory() as work:
        for name, (_title, build) in EXAMPLES.items():
            directory = Path(work) / name
            directory.mkdir()
            scan, extra = build(directory)
            render(scan, out_dir / f"{name}.html", extra)
            written.append(out_dir / f"{name}.html")
    links = "\n".join(
        f'<li><a href="{name}.html">{html.escape(title)}</a></li>'
        for name, (title, _build) in EXAMPLES.items()
    )
    index = out_dir / "index.html"
    index.write_text(
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        "<title>Example dep-scan reports</title>\n</head>\n<body>\n"
        f"<h1>Example dep-scan reports</h1>\n<ul>\n{links}\n</ul>\n</body>\n</html>\n",
        encoding="utf-8",
    )
    written.append(index)
    return written


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Write the example HTML reports.")
    parser.add_argument("out_dir", type=Path, help="directory the pages are written to")
    args = parser.parse_args(argv)
    for path in write_examples(args.out_dir):
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
