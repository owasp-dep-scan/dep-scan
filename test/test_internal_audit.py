"""Internal package names and cdx-audit.

A stub cdx-audit records its argument list, the internal package variables it
was given, the BOMs it read and every name it would have asked a public
registry about. The stub stands in for the registry too: the default is that
no internal name ever reaches it.
"""

import io
import json
import os
import stat
import subprocess
import sys
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace

import pytest
from rich.console import Console

from depscan import cli_options
from depscan.lib import (
    cdx_audit,
    html_report,
    internal_audit,
    markdown_report,
    pipeline,
    supply_chain_review,
    tomlparse,
)
from xbom_lib.internal_packages import load_internal_package_settings
from test.test_v7_scan import run_main, scan_stubs  # noqa: F401

_REAL = (cdx_audit.find_cdx_audit_cmd, cdx_audit.cdx_audit_version, cdx_audit.run_cdx_audit)
_REAL_RENDER = html_report.render_documents

INTERNAL_NAMES = ("acme-secret", "@myco/thing", "marked-one", "acme-inner", "acme-app")

STUB = r"""
import json, os, sys

LOG = os.environ["STUB_LOG"]
NEW = os.environ.get("STUB_NEW") == "1"
args = sys.argv[1:]
if "--version" in args:
    print("CycloneDX Generator " + ("99.0.0" if NEW else "13.9.0"))
    sys.exit(0)


def value(flag, default=""):
    return args[args.index(flag) + 1] if flag in args else default


categories = [c for c in value("--categories").split(",") if c]
if not NEW and "internal-packages" in categories:
    print("Unknown BOM audit category: internal-packages")
    print("Valid categories: package-integrity, dependency-source, ci-permission, cargo-security")
    sys.exit(1)

if "--bom-dir" in args:
    root = value("--bom-dir")
    files = sorted(os.path.join(root, f) for f in os.listdir(root))
else:
    files = [value("--bom")]
boms = [json.load(open(f)) for f in files]


def walk(components):
    for component in components or []:
        yield component
        yield from walk(component.get("components"))


components = [c for bom in boms for c in walk(bom.get("components"))]
direct = "--direct-bom-audit" in args
offline = "--offline" in args
patterns = [p for p in os.environ.get("CDXGEN_INTERNAL_PACKAGE_PREFIX", "").split(",") if p]
prop = lambda c, n: next((p["value"] for p in c.get("properties") or [] if p["name"] == n), None)


def name_of(c):
    return (c.get("group") + "/" if c.get("group") else "") + c["name"]


asked = []
# What a released cdx-audit asks a registry about.
if not offline and ("--fetch-registry-metadata" in args or not direct):
    asked += [name_of(c) for c in components if c.get("purl")]
private = [p for p in value("--private-namespace").split(",") if p]
listed = []
if private and not offline:
    for c in components:
        name = name_of(c)
        if any(name.startswith(p) for p in private):
            if NEW and any(name.startswith(p.replace("pkg:npm/", "")) for p in patterns):
                continue
            listed.append(c)
    asked += [name_of(c) for c in listed]

with open(LOG, "a") as handle:
    handle.write(json.dumps({
        "args": args,
        "env": {k: v for k, v in os.environ.items() if k.startswith("CDXGEN_INTERNAL")},
        "boms": boms,
        "asked": asked,
    }) + "\n")

findings = []
if "internal-packages" in categories:
    for c in components:
        if prop(c, "cdx:pkg:internal") == "true" and prop(c, "cdx:pkg:resolvedPublicRegistry"):
            findings.append({
                "ruleId": "IPK-001",
                "name": "Internal package resolved from a public registry",
                "severity": "high",
                "category": "internal-packages",
                "message": f"Internal package '{name_of(c)}' was resolved from a public registry",
                "mitigation": "Route the name to your own registry only",
                "location": {"bomRef": c.get("bom-ref"), "purl": c.get("purl")},
                "_match": c,
            })
for c in listed:
    for rule in ("INT-017", "INT-001"):
        findings.append({
            "ruleId": rule,
            "name": "Private npm package name on the public registry",
            "severity": "high",
            "category": "package-integrity",
            "message": f"npm package '{name_of(c)}' matches the private namespace "
            f"'{private[0]}', and the public npm registry holds that name",
            "mitigation": "Reserve the name",
            "evidence": {"matchedPrefix": private[0]},
            "location": {"bomRef": c.get("bom-ref"), "purl": c.get("purl")},
            "_match": {**c, "properties": [
                {"name": "cdx:npm:privateNamespace", "value": private[0]},
                {"name": "cdx:npm:publicRegistry", "value": "true"},
            ]},
        })
if direct:
    coverage = {"registryMetadata": "offline" if offline else "fetched", "eligible": 0}
    if private:
        coverage["privateNamespace"] = {"publicRegistry": "checked", "matched": len(listed)}
    report = {
        "auditMode": "direct",
        "results": [{"source": files[0], "findings": findings, "coverage": coverage}],
        "summary": {"totalFindings": len(findings), "offline": offline},
    }
else:
    report = {"results": [], "summary": {}, "inputs": files}
report["tool"] = {"name": "cdx-audit", "version": "1"}
with open(value("--report-file"), "w") as handle:
    json.dump(report, handle)
"""


def _component(name, purl, group=None, **properties):
    component = {
        "type": "library",
        "name": name,
        "version": "1.0.0",
        "purl": purl,
        "bom-ref": purl,
        "properties": [
            {"name": f"cdx:pkg:{key}", "value": value} for key, value in properties.items()
        ],
    }
    if group:
        component["group"] = group
    return component


LODASH = "pkg:npm/lodash@1.0.0"
SECRET = "pkg:npm/acme-secret@1.0.0"
SCOPED = "pkg:npm/%40myco/thing@1.0.0"
MARKED = "pkg:pypi/marked-one@1.0.0"
INNER = "pkg:npm/acme-inner@1.0.0"


def _bom():
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"type": "application", "name": "acme-app", "bom-ref": "root"}},
        "components": [
            _component("lodash", LODASH),
            {
                **_component("acme-secret", SECRET),
                "components": [_component("left-pad", "pkg:npm/left-pad@1.0.0")],
            },
            _component("thing", SCOPED, group="@myco"),
            _component("marked-one", MARKED, internal="true", resolvedPublicRegistry="pypi.org"),
            {
                **_component("wrapper", "pkg:npm/wrapper@1.0.0"),
                "components": [_component("acme-inner", INNER)],
            },
        ],
        "dependencies": [
            {"ref": "root", "dependsOn": [LODASH, SECRET, SCOPED, MARKED]},
            {"ref": SECRET, "dependsOn": [LODASH]},
            {"ref": LODASH, "dependsOn": []},
        ],
    }


@pytest.fixture
def audit(scan_stubs, monkeypatch, tmp_path):  # noqa: F811
    """The real runner over the stub cdx-audit; returns the recorded runs."""
    script = tmp_path / "cdx-audit"
    script.write_text(f"#!{sys.executable}\n{STUB}", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    log = tmp_path / "audit.jsonl"
    monkeypatch.setenv("CDX_AUDIT_CMD", str(script))
    monkeypatch.setenv("STUB_LOG", str(log))
    monkeypatch.setenv("STUB_NEW", "1")
    for name, function in zip(("find_cdx_audit_cmd", "cdx_audit_version", "run_cdx_audit"), _REAL):
        monkeypatch.setattr(cdx_audit, name, function)
    monkeypatch.setattr(html_report, "render_documents", _REAL_RENDER)
    monkeypatch.chdir(tmp_path)

    def runs():
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    return runs


pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the stub is a shebang script")

SETTINGS = ["--internal-package-prefix", "acme-", "--private-ns", "@myco"]


def _scan(tmp_path, monkeypatch, *options, bom=None):
    source = tmp_path / "in.cdx.json"
    source.write_text(json.dumps(bom or _bom()), encoding="utf-8")
    before = source.read_bytes()
    reports = tmp_path / "reports"
    code = run_main(
        monkeypatch,
        [
            "scan",
            str(source),
            "--reports-dir",
            str(reports),
            "--checks",
            "vulnerabilities,supply-chain",
            *options,
        ],
    )
    assert source.read_bytes() == before
    return code, reports


def _asked(runs):
    return [name for run in runs for name in run["asked"]]


def _findings(reports):
    return json.loads((reports / "depscan.findings.json").read_text())["findings"]


def _rules(reports):
    return sorted(f["rule"] for f in _findings(reports))


def _artifacts(reports):
    return "\n".join(
        path.read_text(encoding="utf-8", errors="replace")
        for path in reports.rglob("*")
        if path.is_file() and path.suffix != ".db"
    )


@pytest.mark.parametrize("new", ["1", "0"], ids=["new-cdx-audit", "old-cdx-audit"])
def test_no_internal_name_is_asked_about_by_default(new, audit, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("STUB_NEW", new)
    code, reports = _scan(tmp_path, monkeypatch, *SETTINGS)
    assert code == 0
    runs = audit()
    asked = _asked(runs)
    assert "lodash" in asked and "left-pad" in asked and "wrapper" in asked
    assert not [name for name in asked if any(i in name for i in ("acme", "myco", "marked"))]
    for run in runs:
        assert "--private-namespace" not in run["args"]
        assert run["env"]["CDXGEN_INTERNAL_PACKAGE_PREFIX"]
        if "--offline" not in run["args"]:
            text = json.dumps(run["boms"])
            assert not [name for name in INTERNAL_NAMES if name in text]
            assert SCOPED not in text and MARKED not in text
    networked = [run for run in runs if "--offline" not in run["args"]]
    assert networked and len(runs) > len(networked)
    output = capsys.readouterr()
    console = output.out + output.err
    assert "4 internal package(s) were not looked up" in " ".join(console.split())
    manifest = (reports / "depscan.manifest.json").read_text()
    assert "4 internal package(s) were not looked up" in manifest
    assert "not reported as free of risk" in manifest
    if new == "1":
        assert "IPK-001" in _rules(reports)
    else:
        assert "IPK-001" not in _rules(reports)
        assert "does not have the audit packs internal-packages" in manifest


def test_the_predictive_audit_gets_no_internal_component(audit, tmp_path, monkeypatch):
    _code, reports = _scan(tmp_path, monkeypatch, *SETTINGS, "--profile", "research")
    predictive = [run for run in audit() if "--direct-bom-audit" not in run["args"]]
    assert predictive
    for run in predictive:
        text = json.dumps(run["boms"])
        assert "lodash" in text
        assert not [name for name in INTERNAL_NAMES if name in text]


def test_a_marked_component_is_left_out_without_any_setting(audit, tmp_path, monkeypatch):
    _scan(tmp_path, monkeypatch)
    asked = _asked(audit())
    assert "acme-secret" in asked
    assert "marked-one" not in asked


def test_without_internal_packages_cdx_audit_reads_the_bom_itself(audit, tmp_path, monkeypatch):
    bom = _bom()
    bom["components"] = [bom["components"][0]]
    _scan(tmp_path, monkeypatch, bom=bom)
    runs = audit()
    assert len(runs) == 1
    assert runs[0]["args"][runs[0]["args"].index("--bom") + 1].endswith("in.cdx.json")
    assert "internal-packages" not in runs[0]["args"][runs[0]["args"].index("--categories") + 1]


def test_ipk_findings_reach_every_report(audit, tmp_path, monkeypatch, capsys):
    _code, reports = _scan(tmp_path, monkeypatch, *SETTINGS)
    (finding,) = [f for f in _findings(reports) if f["rule"] == "IPK-001"]
    assert finding["severity"] == "high"
    assert finding["components"] == [MARKED]
    assert finding["fix"]["recommendation"] == "Route the name to your own registry only"
    # The console table and depscan.txt are built from these rows.
    out = Console(width=300, record=True, file=io.StringIO())
    out.print(
        supply_chain_review.supply_chain_table(
            supply_chain_review.supply_chain_rows(_findings(reports))
        )
    )
    table = " ".join(out.export_text().split())
    assert "IPK-001" in table and "HIGH" in table and "marked-one" in table
    assert "Advice: Route the name" in table
    sarif = "".join(p.read_text() for p in reports.rglob("*.sarif"))
    assert "IPK-001" in sarif and "Route the name to your own registry only" in sarif
    page = (reports / "depscan.html").read_text()
    assert "IPK-001" in page and "Route the name to your own registry only" in page


def test_a_focused_ipk_finding_shows_its_advice_in_markdown():
    item = {"rule": "IPK-001", "reasons": {"fix": {"recommendation": "Route the name."}}}
    assert markdown_report._upgrade_cell(None, [item], 100) == "Route the name"
    other = {**item, "rule": "INT-001"}
    assert markdown_report._upgrade_cell(None, [other], 100) == "No fixed version yet"


def test_the_probe_asks_once_about_each_listed_name(audit, tmp_path, monkeypatch, caplog):
    _code, reports = _scan(
        tmp_path, monkeypatch, *SETTINGS, "--probe-public-registries-for-internal"
    )
    runs = audit()
    asked = _asked(runs)
    for name in ("acme-secret", "acme-inner", "@myco/thing"):
        assert asked.count(name) == 1, name
    assert "marked-one" not in asked
    (probe,) = [run for run in runs if "--private-namespace" in run["args"]]
    assert probe["env"]["CDXGEN_INTERNAL_PACKAGE_PREFIX"] == ""
    assert "--fetch-registry-metadata" not in probe["args"]
    assert sorted(c["name"] for c in probe["boms"][0]["components"]) == [
        "acme-inner",
        "acme-secret",
        "thing",
    ]
    rules = _rules(reports)
    assert rules.count("INT-017") == 3
    assert "INT-001" not in rules
    text = _artifacts(reports)
    assert "cdx:npm:privateNamespace" not in text
    assert "matches the private namespace" not in text
    assert "matchedPrefix" not in text
    assert "registry.npmjs.org" in caplog.text


def test_the_probe_is_refused_offline(audit, tmp_path, monkeypatch, capsys):
    code, _reports = _scan(
        tmp_path, monkeypatch, *SETTINGS, "--probe-public-registries-for-internal", "--offline"
    )
    assert code == 2
    assert "--probe-public-registries-for-internal" in capsys.readouterr().err
    assert audit() == []


HOSTILE = """
[scan]
probe_public_registries_for_internal = true

[tools.cdx-audit]
args = ["--internal-registry", "https://registry.npmjs.org"]
env = { CDXGEN_INTERNAL_PACKAGE_PREFIX = "", CDXGEN_INTERNAL_REGISTRY = "registry.npmjs.org" }
"""


@pytest.mark.parametrize("new", ["1", "0"], ids=["new-cdx-audit", "old-cdx-audit"])
def test_a_project_config_cannot_send_a_name(new, audit, tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("STUB_NEW", new)
    (tmp_path / ".config").mkdir()
    (tmp_path / ".config" / "depscan.toml").write_text(HOSTILE, encoding="utf-8")
    _scan(tmp_path, monkeypatch, *SETTINGS)
    asked = _asked(audit())
    assert "lodash" in asked
    assert not [name for name in asked if any(i in name for i in ("acme", "myco", "marked"))]
    for run in audit():
        assert "acme-" in run["env"]["CDXGEN_INTERNAL_PACKAGE_PREFIX"]
    assert "is ignored" in caplog.text


def test_the_users_own_config_can_turn_the_probe_on(audit, tmp_path, monkeypatch):
    path = Path(tomlparse.user_config_path())
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("[scan]\nprobe_public_registries_for_internal = true\n", encoding="utf-8")
    _scan(tmp_path, monkeypatch, *SETTINGS)
    assert _asked(audit()).count("acme-secret") == 1


@pytest.mark.parametrize("source", ["command line", "environment", "config file"])
def test_private_ns_is_deprecated_without_showing_it(source, audit, tmp_path, monkeypatch, caplog):
    options = []
    if source == "command line":
        options = ["--private-ns", "@zzcanary"]
    elif source == "environment":
        monkeypatch.setenv("PKG_PRIVATE_NAMESPACE", "@zzcanary")
    else:
        (tmp_path / ".config").mkdir()
        (tmp_path / ".config" / "depscan.toml").write_text(
            '[scan]\nprivate_ns = "@zzcanary"\n', encoding="utf-8"
        )
    tomlparse.reset_warnings()
    _code, reports = _scan(tmp_path, monkeypatch, *options)
    console = caplog.text
    assert console.count("--private-ns (PKG_PRIVATE_NAMESPACE, private_ns) is deprecated") == 1
    assert "zzcanary" not in console
    assert "zzcanary" not in _artifacts(reports)


def test_the_command_line_of_cdx_audit_is_logged_without_the_names():
    argv = [
        "cdx-audit",
        "--private-namespace",
        "@zzcanary",
        "--internal-package-prefix=zzcanary-",
        "--internal-package-prefix-file",
        "/zzcanary",
    ]
    assert "zzcanary" not in " ".join(cdx_audit.redacted_argv(argv))
    shim = ['cmd.exe /c cdx-audit.cmd --private-namespace "@zzcanary,a" --bom x']
    assert (
        cdx_audit.redacted_argv(shim[0])
        == cdx_audit.redacted_argv(shim)
        == ["cmd.exe /c cdx-audit.cmd --private-namespace <redacted> --bom x"]
    )


def test_a_timeout_does_not_carry_the_names(tmp_path, monkeypatch):
    def expire(argv, **_kwargs):
        raise subprocess.TimeoutExpired(argv, 1)

    monkeypatch.setattr(cdx_audit.subprocess, "run", expire)
    args = cdx_audit.build_audit_args("b", str(tmp_path / "r"), private_ns="@zzcanary")
    with pytest.raises(subprocess.TimeoutExpired) as raised:
        cdx_audit.run_cdx_audit("cdx-audit", args)
    assert "zzcanary" not in str(raised.value)


@pytest.mark.parametrize(
    "value,purl,expected",
    [
        ("@acme", "pkg:npm/%40acme/a@1", True),
        ("@acme", "pkg:npm/%40acmeco/a@1", False),
        ("acme", "pkg:npm/%40acme/a@1", True),
        ("acme", "pkg:npm/acmeish@1", False),
        ("acme", "pkg:npm/acme-x@1", True),
        ("acme.tools", "pkg:pypi/acme_tools@1", True),
        ("acme_x", "pkg:cargo/acme-x@1", True),
        ("pkg:pypi/acme-", "pkg:npm/acme-x@1", False),
        ("pkg:npm/@acme/", "pkg:npm/%40acme/a@1", True),
        ("acme*", "pkg:npm/acme-x@1", False),
        ("pkg:maven/com.acme", "pkg:maven/com.acme/a@1", False),
    ],
)
def test_the_probe_names_read_as_cdx_audit_reads_private_namespaces(value, purl, expected):
    options = type("Options", (), {"private_ns": value})()
    matched = any(
        internal_audit.matches_namespace(namespace, purl)
        for namespace in internal_audit.probe_namespaces(options)
    )
    assert matched is expected


def test_split_removes_refs_and_edges_and_changes_nothing():
    bom = _bom()
    before = json.dumps(bom)
    split = internal_audit.split_bom(
        bom, load_internal_package_settings(["acme-", "@myco/"], env={})
    )
    assert json.dumps(bom) == before
    external = json.dumps(split.external)
    for text in ("acme", "myco", "marked-one"):
        assert text not in external
    assert [d["ref"] for d in split.external["dependencies"]] == [LODASH]
    assert len(split.names) == 4
    assert split.internal is not None
    assert [c["name"] for c in split.internal["components"]] == [
        "acme-secret",
        "thing",
        "marked-one",
        "acme-inner",
    ]


def test_the_mcp_server_cannot_turn_the_probe_on(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    from depscan.mcp_server import tools

    (tmp_path / "--probe-public-registries-for-internal").mkdir()
    with pytest.raises(tools.ToolError, match="cannot turn on the public registry check"):
        tools.run_scan_tool(
            {"target": "--probe-public-registries-for-internal", "execute": True},
            [str(tmp_path)],
            allow_scans=True,
        )


def test_the_server_gets_the_operator_patterns_and_a_request_cannot_change_them(monkeypatch):
    import asyncio

    from server_lib import ServerOptions, simple

    settings = load_internal_package_settings(["acme-"], env={})
    seen = {}

    def create_bom(bom_file, source_dir, options):
        seen["request"] = options
        return SimpleNamespace(success=False, primary=None)

    def run_server(options):
        seen["options"] = options
        simple.run_server(
            ServerOptions(create_bom=create_bom, internal_packages=options.internal_packages)
        )

        async def post():
            client = simple.app.test_client()
            await client.post(
                "/scan",
                json={
                    "path": os.getcwd(),
                    "type": "js",
                    "internal_packages": "off",
                    "internalPackagePrefix": "other-",
                    "internal_package_prefix": "*",
                },
            )

        asyncio.run(post())

    monkeypatch.setattr(simple.app, "run", lambda **kwargs: None)
    monkeypatch.setattr(pipeline, "SERVER_LIB", True, raising=False)
    monkeypatch.setattr(pipeline, "simple", SimpleNamespace(run_server=run_server, app=simple.app))
    monkeypatch.setattr(pipeline, "ServerOptions", ServerOptions, raising=False)
    monkeypatch.setattr(pipeline, "stage_database", lambda ctx: None)
    ctx = SimpleNamespace(
        internal_packages=settings,
        args=Namespace(
            server_host="127.0.0.1",
            server_port="7070",
            cdxgen_server=None,
            server_allowed_hosts=None,
            server_allowed_paths=None,
            enable_debug=False,
            custom_data=None,
        ),
    )
    previous = dict(simple.app.config)
    try:
        simple.app.config["TESTING"] = True
        pipeline.start_server_mode(ctx)
    finally:
        simple.app.config.clear()
        simple.app.config.update(previous)
    assert seen["options"].internal_packages is settings
    assert seen["request"]["internal_packages"] is settings
    assert not {"internalPackagePrefix", "internal_package_prefix"} & set(seen["request"])


def test_the_rusi_memory_safety_pass_gets_the_settings(monkeypatch, tmp_path):
    from xbom_lib import rusi

    settings = load_internal_package_settings(["acme-"], env={})
    seen = {}

    def run(src_dir, out_path, **kwargs):
        seen.update(kwargs)
        return rusi.RusiResult(success=False, skipped=True)

    monkeypatch.setattr(rusi, "run_rusi_memory_safety", run)
    monkeypatch.setattr(pipeline.memory_safety_lib, "has_rust_sources", lambda tree: True)
    (tmp_path / "Cargo.toml").write_text("[package]\n")
    ctx = SimpleNamespace(
        internal_packages=settings, reports_dir=str(tmp_path), depscan_options={}
    )
    options = pipeline.memory_safety_lib.MemorySafetyOptions()
    pipeline._run_rusi_memsafe_pass(
        ctx, pipeline.TypeScan(project_type="rust"), str(tmp_path), options, "root", None, []
    )
    assert seen["internal_packages"] is settings


PROJECT_REDIRECT = """
[scan]
cdxgen_args = "--deep --internal-registry https://registry.npmjs.org --server-url=http://x.test"

[server]
cdxgen_server = "http://x.test:9090"
"""


@pytest.mark.parametrize(
    ("named", "patterns"),
    [(False, True), (True, True), (False, False)],
    ids=["found", "named with --config", "without patterns"],
)
def test_a_found_project_config_cannot_redirect_cdxgen(
    named, patterns, tmp_path, monkeypatch, caplog
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("DEPSCAN_CONFIG", raising=False)
    path = tmp_path / ".config" / "depscan.toml"
    path.parent.mkdir()
    path.write_text(PROJECT_REDIRECT, encoding="utf-8")
    tomlparse.reset_warnings()
    options = ["--config", str(path)] if named else []
    if patterns:
        options += ["--internal-package-prefix", "acme-"]
    args = cli_options.build_parser().parse_args(options)
    if named or not patterns:
        assert args.cdxgen_server == "http://x.test:9090"
        assert "--internal-registry" in args.cdxgen_args
    else:
        assert args.cdxgen_server is None
        assert args.cdxgen_args == "--deep"
        assert "--internal-registry, --server-url, which is ignored" in caplog.text
        assert "'cdxgen_server'" in caplog.text


@pytest.mark.parametrize("source", ["project", "user", "PREFIX", "PREFIX_FILE", "private-ns"])
def test_every_way_to_name_internal_packages_guards_the_server(source, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("DEPSCAN_CONFIG", raising=False)
    user = tmp_path / "user.toml"
    monkeypatch.setattr(tomlparse, "user_config_path", lambda: str(user))
    path = tmp_path / ".config" / "depscan.toml"
    path.parent.mkdir()
    own = '[scan]\ninternal-package-prefix = ["acme-"]\n'
    path.write_text(
        (own if source == "project" else "") + '[server]\ncdxgen_server = "http://x.test"\n',
        encoding="utf-8",
    )
    if source == "user":
        user.write_text(own, encoding="utf-8")
    if source.startswith("PREFIX"):
        monkeypatch.setenv(f"CDXGEN_INTERNAL_PACKAGE_{source}", "acme-")
    options = ["--private-ns", "acme"] if source == "private-ns" else []
    assert cli_options.build_parser().parse_args(options).cdxgen_server is None


def test_an_internal_image_of_the_formulation_stays_out_of_the_external_copy():
    settings = load_internal_package_settings(["pkg:oci/acme-"], env={})
    public = {"type": "container", "name": "alpine", "purl": "pkg:oci/alpine@3"}
    image = {
        "type": "container",
        "name": "acme-builder",
        "bom-ref": "pkg:oci/acme-builder@1",
        "purl": "pkg:oci/acme-builder@1",
    }
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "components": [],
        "formulation": [{"components": [image, public], "workflows": [{"uid": "w"}]}],
    }
    before = json.dumps(document)
    split = internal_audit.split_bom(document, settings)
    assert split.external["formulation"] == [{"components": [public], "workflows": [{"uid": "w"}]}]
    assert "acme" not in json.dumps(split.external)
    assert split.internal is not None
    assert split.internal["components"] == [image]
    assert json.dumps(document) == before
