"""Tests for the row model of the `depscan crypto` view over a real scan.

``test/data/crypto-rows-scan`` is the scan directory `depscan scan --profile
research --checks crypto` wrote for ``contrib/corpus/fixtures/crypto-polyglot-fixture``
with cdxgen, golem, rusi and dosai from their main branches (see the README
beside it for the cuts). A row is one use of one asset at one location in
one project; findings, decisions and reach join on that identity.
"""

import json
import os
import re
import shutil

import pytest

from depscan.lib import crypto_view
from test.test_crypto_view import assert_crypto_rows_in_page

DATA = os.path.join(os.path.dirname(__file__), "data", "crypto-rows-scan")


@pytest.fixture
def recorded_scan(tmp_path):
    """A writable copy of the recorded crypto scan directory."""
    target = tmp_path / "scan"
    shutil.copytree(DATA, target)
    return target


def _edit_manifest(scan, edit):
    path = scan / "depscan.manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    edit(manifest)
    path.write_text(json.dumps(manifest), encoding="utf-8")


def _loaded(scan):
    from depscan import api

    result = api.load_scan(str(scan))
    return result, crypto_view.view_for_result(result)


# --- the manifest of a real crypto scan ---------------------------------------


def test_the_manifest_of_a_real_crypto_scan_validates(recorded_scan):
    from analysis_lib.findings.schemas import validate

    manifest = json.loads((recorded_scan / "depscan.manifest.json").read_text(encoding="utf-8"))
    validate("depscan-manifest", manifest)
    entry = next(item for item in manifest["analyzers"] if item["name"] == "crypto")
    assert entry["cbom"] == "depscan.cbom.json"
    assert entry["run"]["coverage"]["languages"]["go"]["status"] == "assessed"
    assert any(item["role"] == "cbom" for item in manifest["files"])


def test_list_crypto_answers_on_a_real_crypto_scan(recorded_scan):
    from depscan.mcp_server import tools

    page, items, _dir = tools.list_crypto_tool(
        {"scan_dir": str(recorded_scan)}, [str(recorded_scan.parent)]
    )
    assert page["total"] > 0 and items
    assert page["coverage"]["go"]["status"] == "assessed"
    findings, _, _ = tools.list_findings_tool(
        {"scan_dir": str(recorded_scan)}, [str(recorded_scan.parent)]
    )
    assert findings


# --- one row per use ----------------------------------------------------------


def _rows(view, name=None):
    return [row for row in view["assets"] if name is None or row["name"] == name]


def _place(row):
    location = row["locations"][0] if row["locations"] else {}
    return (location.get("file", ""), location.get("line"))


def test_a_row_is_one_use_at_one_place(recorded_scan):
    _result, view = _loaded(recorded_scan)
    keys = [(row["project"], row["identity"], *_place(row)) for row in view["assets"]]
    assert len(keys) == len(set(keys)), "one row per (project, asset, file, line)"
    assert all(len(row["locations"]) <= 1 for row in view["assets"])
    # The SHA-1 call of Hashing.cs:16 is read by dosai and by cdxgen (which
    # imported dosai's record): one row, not one per producer or per file.
    sha1 = [row for row in _rows(view, "SHA-1") if _place(row) == ("Hashing.cs", 16)]
    assert len(sha1) == 1
    assert {"dosai", "cdxgen"} <= set(sha1[0]["producers"])
    # The inventory count, the export and the short form count the same uses.
    inventory = next(action for action in view["actions"] if action["id"] == "inventory")
    assert inventory["count"] == len(view["assets"])
    exported = [row for row in crypto_view.export_rows(view) if row["rowType"] == "asset"]
    assert len(exported) == len(view["assets"])


def test_every_use_of_one_algorithm_says_what_the_algorithm_is(recorded_scan):
    _result, view = _loaded(recorded_scan)
    sha1_uses = [row for row in view["assets"] if row["identity"] == "oid=1.3.14.3.2.26"]
    assert len(sha1_uses) >= 5
    # golem names its SHA-1 use by OID and states no class; cdxgen's component
    # of the same identity does. Every use carries the shared name and class.
    assert {row["name"] for row in sha1_uses} == {"SHA-1"}
    assert {row.get("pqcClass") for row in sha1_uses} == {"hash-sha1"}
    assert {row.get("cnsaStatus") for row in sha1_uses} == {"outside-cnsa"}
    golem = [row for row in sha1_uses if "golem" in row["producers"]]
    assert golem and all(row["name"] == "SHA-1" for row in golem)


def test_reach_is_answered_per_location(recorded_scan):
    _result, view = _loaded(recorded_scan)
    gcm = {_place(row): row.get("reach") for row in _rows(view, "AES-GCM")}
    assert gcm[("Gcm.cs", 16)] == "likely"
    assert gcm[("Gcm.cs", 19)] == "unlikely"
    exported = {
        row["location"]: row["reach"]
        for row in crypto_view.export_rows(view)
        if row["algorithm"] == "AES-GCM" and row["location"].startswith("Gcm.cs")
    }
    assert exported == {
        "Gcm.cs:16": "likely",
        "Gcm.cs:19": "unlikely",
        "Gcm.cs:20": "likely",
    }


def test_a_finding_belongs_to_the_use_it_is_located_at(recorded_scan):
    from depscan import api

    result = api.load_scan(str(recorded_scan))
    findings = result.findings
    by_file = {}
    for finding in findings:
        if finding.get("category") == "crypto" and finding["rule"] == "GOLEM-CRYPTO-WEAK-SHA1":
            by_file[finding["locations"][0]["file"]] = finding
    assert set(by_file) == {"internal/gitid/gitid.go", "internal/legacy/legacy.go"}
    by_file["internal/gitid/gitid.go"]["triage"] = {
        "state": "in_triage",
        "owner": "go-team",
        "mitigation": "isolate the legacy object id",
        "due": "2027-03-01T00:00:00Z",
    }
    view = crypto_view.view_for_result(result)
    sha1 = {_place(row): row for row in _rows(view, "SHA-1")}
    gitid = sha1[("internal/gitid/gitid.go", 15)]
    assert gitid["owner"] == "go-team" and gitid["due"] == "2027-03-01T00:00:00Z"
    assert gitid["decision"]["state"] == "in_triage"
    assert [finding["rule"] for finding in gitid["findings"]] == ["GOLEM-CRYPTO-WEAK-SHA1"]
    for place in (("Hashing.cs", 16), ("ts/src/token.ts", 7), ("internal/legacy/legacy.go", 11)):
        other = sha1[place]
        assert "owner" not in other and "due" not in other and "decision" not in other, place
        assert all(f["id"] != gitid["findings"][0]["id"] for f in other["findings"])
    exported = {
        row["location"].split(" ")[0]: row
        for row in crypto_view.export_rows(view)
        if row["algorithm"] == "SHA-1"
    }
    assert exported["internal/gitid/gitid.go:15"]["owner"] == "go-team"
    assert exported["Hashing.cs:16"]["owner"] == ""
    assert exported["Hashing.cs:16"]["decision"] == ""


def test_a_finding_at_a_place_no_record_reached_still_gets_its_use(recorded_scan):
    _result, view = _loaded(recorded_scan)
    tls = {_place(row): row for row in _rows(view, "tls")}
    skip_verify = tls[("internal/tlsconfig/tls.go", 11)]
    assert [f["rule"] for f in skip_verify["findings"]] == [
        "GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY"
    ]
    assert not tls[("internal/tlsconfig/server.go", 8)]["findings"]


def test_exposure_is_the_strongest_answer_of_the_findings_of_the_use():
    findings = [
        {
            "category": "crypto",
            "id": f"f{index}",
            "rule": "R",
            "assets": [{"type": "crypto-asset", "identity": "oid=1.3.14.3.2.26"}],
            "locations": [{"file": "a.c", "line": 3}],
            "exploitability": {"axes": {"exposure": {"value": value}}},
        }
        for index, value in enumerate(("not_assessed", "proven", "unlikely"))
    ]
    from analysis_lib.evidence import EvidenceAsset, EvidenceLocation, EvidenceProducer
    from analysis_lib.evidence.adapters import build_record

    record = build_record(
        source="r.json",
        producer=EvidenceProducer(name="golem", version="1", report_schema_version="unknown"),
        kind="occurrence",
        discriminator="d",
        assets=(EvidenceAsset(type="crypto-asset", identity="oid=1.3.14.3.2.26"),),
        locations=(EvidenceLocation(file="a.c", line=3),),
        attributes={"algorithm": "SHA-1"},
    )
    view = crypto_view.view([record], findings, None)
    assert view["assets"][0]["exposure"] == "proven"


# --- a monorepo and hostile documents -------------------------------------------


def _project_copy(document, name, prefix):
    """The recorded CBOM as another project's: its root renamed and every
    location moved below ``prefix``, with the same bom-refs."""
    copy = json.loads(json.dumps(document))
    copy["metadata"]["component"]["name"] = name
    for component in copy["components"]:
        for occurrence in (component.get("evidence") or {}).get("occurrences") or []:
            occurrence["location"] = f"{prefix}/{occurrence['location']}"
        for prop in component.get("properties") or []:
            if prop["name"] == "cdx:crypto:sourceLocation":
                prop["value"] = f"{prefix}/{prop['value']}"
    return copy


def test_two_projects_with_the_same_bom_refs_keep_their_own_uses():
    with open(os.path.join(DATA, "depscan.cbom.json"), encoding="utf-8") as handle:
        recorded = json.load(handle)
    one = crypto_view.view([], [], None, documents=[recorded])
    docs = [_project_copy(recorded, "svc-a", "svc-a"), _project_copy(recorded, "svc-b", "svc-b")]
    view = crypto_view.view([], [], None, documents=docs)
    assert len(view["assets"]) == 2 * len(one["assets"])
    sha1 = [row for row in view["assets"] if row["name"] == "SHA-1"]
    assert {row["project"] for row in sha1} == {"svc-a", "svc-b"}
    assert {_place(row)[0].split("/")[0] for row in sha1} == {"svc-a", "svc-b"}
    # The lifecycle BOMs of one project repeat its components: no new uses.
    again = crypto_view.view([], [], None, documents=[recorded, recorded])
    assert len(again["assets"]) == len(one["assets"])


@pytest.mark.parametrize(
    "damage",
    [
        lambda component: component.update(cryptoProperties="oops"),
        lambda component: component.update(evidence=[1]),
        lambda component: component.update(evidence={"occurrences": "x"}),
        lambda component: component.update(properties=5),
        lambda component: component.update(components=7),
        lambda component: component["cryptoProperties"].update(protocolProperties="tls"),
    ],
)
def test_a_damaged_component_does_not_crash_the_view(damage):
    with open(os.path.join(DATA, "depscan.cbom.json"), encoding="utf-8") as handle:
        document = json.load(handle)
    crypto = [c for c in document["components"] if c["type"] == "cryptographic-asset"]
    damage(crypto[0])
    view = crypto_view.view([], [], None, documents=[document])
    assert view["assets"]


# --- the document validates ------------------------------------------------------


def test_the_view_of_a_real_scan_validates_against_its_schema(recorded_scan):
    from analysis_lib.findings.schemas import validate

    _result, view = _loaded(recorded_scan)
    validate("depscan-crypto", json.loads(json.dumps(view)))
    assert all(isinstance(row.get("kind", ""), str) for row in view["assets"])
    assert {row["kind"] for row in view["assets"] if row["identity"].startswith("oid=")} == {
        "algorithm"
    }


# --- facts a finding takes ---------------------------------------------------------


def test_a_finding_takes_facts_of_its_own_use_and_identity_only(recorded_scan):
    from analysis_lib.findings.crypto_convert import findings_from_crypto_records
    from depscan.lib.memory_safety_review import load_records

    records, problem = load_records(str(recorded_scan))
    assert problem is None and records
    findings = {}
    for finding in findings_from_crypto_records(records):
        props = {prop.name: prop.value for prop in finding.properties or []}
        place = finding.locations[0] if finding.locations else None
        findings[(finding.rule, place.file if place else "")] = props
    cs = findings[("DOSAI-CRYPTO-WEAK-HASH-SHA1", "Hashing.cs")]
    ts = findings[("CBS-001", "ts/src/token.ts")]
    gitid = findings[("GOLEM-CRYPTO-WEAK-SHA1", "internal/gitid/gitid.go")]
    # The C# and TypeScript uses never carry the Go function of the golem use.
    for props in (cs, ts):
        assert not any("gitid" in value for value in props.values()), props
    assert "crypto:function" not in gitid
    # The identity facts reach every finding of the identity.
    for props in (cs, ts, gitid):
        assert props["crypto:primitive"] == "hash"
        assert props["crypto:pqc-class"] == "hash-sha1"


def test_the_function_selector_matches_the_primitive_of_every_hash_finding(recorded_scan):
    from analysis_lib.findings.decisions import finding_matches_selectors, parse_fail_on
    from analysis_lib.findings.crypto_convert import findings_from_crypto_records
    from depscan.lib.memory_safety_review import load_records

    records, _problem = load_records(str(recorded_scan))
    findings = [
        finding.to_dict()
        for finding in findings_from_crypto_records(records)
        if finding.rule in ("GOLEM-CRYPTO-WEAK-SHA1", "DOSAI-CRYPTO-WEAK-HASH-SHA1", "CBS-001")
    ]
    selectors = parse_fail_on("crypto_function=hash").selectors
    matched = [f for f in findings if finding_matches_selectors(f, selectors)]
    assert len(findings) == 5 and len(matched) == 5


# --- the same CBOM through cdxgen's own migration view ------------------------------

READINESS = os.path.join(os.path.dirname(__file__), "data", "crypto-pq-readiness")

_CDXGEN_GROUPS_SCRIPT = """
import fs from "node:fs";
import { pathToFileURL } from "node:url";
const [module, cbom] = process.argv.slice(-2);
const { pqcMigrationGroups } = await import(pathToFileURL(module).href);
const groups = pqcMigrationGroups(JSON.parse(fs.readFileSync(cbom, "utf8")));
console.log(JSON.stringify(groups.map((g) => ({ id: g.id, names: g.items.map((i) => i.name) }))));
"""


def _cdxgen_groups(cbom_path):
    """The names under each action of the installed cdxgen's pqcMigrationGroups."""
    import subprocess

    node = shutil.which("node")
    cdxgen = shutil.which("cdxgen")
    if not node or not cdxgen:
        pytest.skip("node or cdxgen is not installed; its migration view cannot be run")
    module = os.path.join(
        os.path.dirname(os.path.dirname(os.path.realpath(cdxgen))),
        "lib",
        "inventory",
        "pqcView.js",
    )
    if not os.path.isfile(module):
        pytest.skip(f"the installed cdxgen carries no migration view at {module}")
    done = subprocess.run(
        [node, "--input-type=module", "-e", _CDXGEN_GROUPS_SCRIPT, module, cbom_path],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    return {group["id"]: set(group["names"]) for group in json.loads(done.stdout)}


def _view_names(view):
    return {
        action["id"]: {row["name"] for row in action["items"]}
        | {row["name"] for row in action["dependencies"]}
        for action in view["actions"]
    }


_CBOMS = [
    pytest.param(os.path.join(DATA, "depscan.cbom.json"), id="polyglot"),
    pytest.param(os.path.join(READINESS, "bouncycastle", "bouncycastle.cbom.json"), id="bc"),
    pytest.param(os.path.join(READINESS, "go-1.24", "go-1.24.cbom.json"), id="go-1.24"),
    pytest.param(
        os.path.join(READINESS, "go-toolchain", "go-toolchain.cbom.json"), id="go-toolchain"
    ),
    pytest.param(
        os.path.join(READINESS, "openssh-defaults", "openssh-defaults.cbom.json"),
        id="openssh-defaults",
    ),
    pytest.param(os.path.join(READINESS, "openssh", "openssh.cbom.json"), id="openssh"),
    pytest.param(
        os.path.join(READINESS, "go-1.22", "go-1.22.cbom.json"),
        id="go-1.22",
    ),
    pytest.param(
        os.path.join(READINESS, "openssh-image", "openssh-image.cbom.json"), id="openssh-8.9"
    ),
    pytest.param(
        os.path.join(READINESS, "openssl-image", "openssl-image.cbom.json"), id="openssl-3.0"
    ),
    pytest.param(
        os.path.join(READINESS, "bouncycastle-jdk15on", "bouncycastle-jdk15on.cbom.json"),
        id="bc-jdk15on",
    ),
    pytest.param(
        os.path.join(READINESS, "go-ssh", "go-ssh.cbom.json"),
        id="go-ssh",
    ),
    pytest.param(os.path.join(READINESS, "keys-js", "keys-js.cbom.json"), id="keys-js"),
    pytest.param(os.path.join(READINESS, "keys-files", "keys-files.cbom.json"), id="keys-files"),
    pytest.param(
        os.path.join(READINESS, "pq-certificate", "pq-certificate.cbom.json"), id="pq-certificate"
    ),
    pytest.param(
        os.path.join(READINESS, "mtc-reported", "mtc-reported.cbom.json"), id="mtc-reported"
    ),
]


@pytest.mark.parametrize("cbom", _CBOMS)
def test_the_view_places_the_same_assets_as_cdxgens_migration_view(cbom):
    expected = _cdxgen_groups(cbom)
    with open(cbom, encoding="utf-8") as handle:
        document = json.load(handle)
    got = _view_names(crypto_view.view([], [], None, documents=[document]))
    assert {action: names for action, names in got.items()} == expected


def test_two_keys_of_one_algorithm_are_two_inventory_rows_as_in_cdxgen():
    """The two ML-DSA-44 public keys of the Merkle tree CBOM (cdxgen#5088)
    share an algorithm OID and differ by fingerprint; each is its own row."""
    cbom = os.path.join(READINESS, "mtc-reported", "mtc-reported.cbom.json")
    expected = _cdxgen_groups(cbom)["inventory"]
    with open(cbom, encoding="utf-8") as handle:
        document = json.load(handle)
    view = crypto_view.view([], [], None, documents=[document])
    inventory = next(action for action in view["actions"] if action["id"] == "inventory")
    keys = [row for row in inventory["items"] if row.get("kind") == "material"]
    assert len(keys) == 2
    assert len({row["identity"] for row in keys}) == 2
    assert {row["name"] for row in inventory["items"]} == expected
    assert len(inventory["items"]) == 7


def test_the_full_scan_keeps_every_asset_cdxgen_places_under_each_action(recorded_scan):
    expected = _cdxgen_groups(os.path.join(DATA, "depscan.cbom.json"))
    _result, view = _loaded(recorded_scan)
    got = _view_names(view)
    for action, names in expected.items():
        assert names <= got[action], (action, names - got[action])


_CBOM_CSV_SCRIPT = """
import fs from "node:fs";
import { pathToFileURL } from "node:url";
const [module, cbom] = process.argv.slice(-2);
const { cbomCsv } = await import(pathToFileURL(module).href);
process.stdout.write(cbomCsv(JSON.parse(fs.readFileSync(cbom, "utf8"))));
"""

_SHARED_COLUMNS = ("component", "version", "algorithm", "oid", "function", "keySize", "exposure")


@pytest.mark.parametrize(
    "cbom",
    [
        os.path.join(DATA, "depscan.cbom.json"),
        os.path.join(READINESS, "openssh", "openssh.cbom.json"),
        os.path.join(READINESS, "go-1.24", "go-1.24.cbom.json"),
    ],
    ids=["polyglot", "openssh", "go-1.24"],
)
def test_the_export_columns_mean_what_cdxgens_inventory_columns_mean(cbom):
    import csv
    import io
    import subprocess

    node = shutil.which("node")
    cdxgen = shutil.which("cdxgen")
    if not node or not cdxgen:
        pytest.skip("node or cdxgen is not installed; cbomCsv cannot be run")
    module = os.path.join(
        os.path.dirname(os.path.dirname(os.path.realpath(cdxgen))),
        "lib",
        "inventory",
        "pqcView.js",
    )
    if not os.path.isfile(module):
        pytest.skip(f"the installed cdxgen carries no inventory export at {module}")
    done = subprocess.run(
        [node, "--input-type=module", "-e", _CBOM_CSV_SCRIPT, module, cbom],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    theirs = list(csv.DictReader(io.StringIO(done.stdout)))
    with open(cbom, encoding="utf-8") as handle:
        document = json.load(handle)
    view = crypto_view.view([], [], None, documents=[document])
    ours = [row for row in crypto_view.export_rows(view) if row["rowType"] == "asset"]
    assert len(ours) == len(theirs) > 0

    def shared(row):
        return tuple(row[column] for column in _SHARED_COLUMNS)

    assert sorted(shared(row) for row in ours) == sorted(shared(row) for row in theirs)
    # dep-scan states a location where cdxgen names a component with none
    # (sourceLocation), never a different file.
    for row in theirs:
        matching = [
            ours_row["location"]
            for ours_row in ours
            if shared(ours_row) == shared(row) and ours_row["location"].startswith(row["location"])
        ]
        assert matching, row


def test_a_dependency_export_row_keeps_one_spelling_of_not_assessed(recorded_scan):
    _result, view = _loaded(recorded_scan)
    rows = crypto_view.export_rows(view)
    assert {row["reach"] for row in rows} <= {
        "proven",
        "likely",
        "unknown",
        "unlikely",
        "refuted",
        "not_assessed",
    }
    assert "exposureAxis" in crypto_view.EXPORT_COLUMNS
    cert = [row for row in rows if row["location"] == "certs/server.crt"]
    assert cert and all(row["exposure"] == "" for row in cert)


def test_each_project_keeps_its_own_agility_summary_and_its_own_name():
    with open(os.path.join(DATA, "depscan.cbom.json"), encoding="utf-8") as handle:
        recorded = json.load(handle)
    single = crypto_view.view([], [], None, documents=[recorded])
    assert single["project"] == "crypto-polyglot-js"
    assert single["projectAgility"]["usesTotal"] == "6"
    two = _project_copy(recorded, "svc-b", "svc-b")
    for prop in two["metadata"]["component"]["properties"]:
        if prop["name"] == "cdx:crypto:agility:usesTotal":
            prop["value"] = "11"
    view = crypto_view.view([], [], None, documents=[recorded, two])
    assert view["project"] == "crypto-polyglot-js, svc-b"
    by_project = view["projectAgility"]["byProject"]
    assert by_project["crypto-polyglot-js"]["usesTotal"] == "6"
    assert by_project["svc-b"]["usesTotal"] == "11"
    assert {row["project"] for row in view["assets"]} == {"crypto-polyglot-js", "svc-b"}
    from analysis_lib.findings.schemas import validate

    validate("depscan-crypto", json.loads(json.dumps(view)))


# --- every surface says the same --------------------------------------------------


def test_console_text_report_html_and_mcp_state_the_same_view(
    recorded_scan, monkeypatch, tmp_path
):
    import io
    from html import unescape
    from types import SimpleNamespace

    from analysis_lib.findings.schemas import validate
    from depscan import api
    from depscan.lib import html_report, pipeline
    from depscan.lib import report as report_lib
    from depscan.lib.memory_safety_review import load_records
    from depscan.mcp_server import tools as mcp_tools
    from rich.console import Console

    result = api.load_scan(str(recorded_scan))
    manifest = result.manifest or {}
    document = crypto_view.view_for_result(result)
    sections = crypto_view.short_rows(document, cap=1000)
    lines = [line for section in sections for line in section["rows"]]
    inventory = next(section for section in sections if section["id"] == "inventory")
    assert inventory["count"] == len(document["assets"]) == len(inventory["rows"])
    assert any("SHA-1 at Hashing.cs:16" in line for line in lines)

    # The console short form.
    console = Console(width=300, record=True, file=io.StringIO())
    crypto_view.print_short_form(document, console, cap=1000)
    console_text = console.export_text()
    for line in lines:
        assert line in console_text

    # depscan.txt at scan time: the pipeline renders the short form from
    # the live records, the live findings and the BOM documents of the scan.
    records, _problem = load_records(str(recorded_scan))
    ctx = SimpleNamespace(
        args=SimpleNamespace(no_vuln_table=False),
        scan_dir=SimpleNamespace(analyzers=manifest["analyzers"], stages=[]),
        scans=[
            SimpleNamespace(
                bom_files=[
                    str(recorded_scan / "sbom-universal.cdx.json"),
                    str(recorded_scan / "depscan.cbom.json"),
                ]
            )
        ],
        evidence_records=records,
        grading_rules=None,
        depscan_options=manifest["options"],
    )
    monkeypatch.setitem(pipeline._FINDINGS_WHEN, "crypto", lambda _ctx: True)
    monkeypatch.setattr(pipeline, "_finding_converter_kwargs", lambda _ctx: {})
    recorded = Console(width=300, record=True, file=io.StringIO())
    pipeline._render_crypto(ctx, target=recorded)
    live = recorded.export_text()
    for section in sections:
        if section["count"]:
            assert f"{section['title']}: {section['count']} item(s)" in live

    # report --level 2 over the saved directory.
    saved = Console(width=300, record=True, file=io.StringIO())
    monkeypatch.setattr(report_lib, "console", saved)
    report_lib._render_crypto_view(result)
    report_text = saved.export_text()
    for section in sections:
        if section["count"]:
            assert f"{section['title']}: {section['count']} item(s)" in report_text

    # The HTML section.
    html = html_report.render_documents(
        findings=[],
        manifest={"depscanVersion": "7.0.0"},
        out_path=str(tmp_path / "report.html"),
        crypto=document,
    )
    decoded = unescape(html)
    for action in document["actions"]:
        if action["count"]:
            assert re.search(
                re.escape(action["title"])
                + r"</a></th><td>[^<]*</td><td>"
                + f"{action['count']}</td>",
                decoded,
            )
    assert_crypto_rows_in_page(html, document)
    for row in document["notAssessed"][:50]:
        assert row["reason"] in decoded

    # MCP: pages that concatenate to the same rows, with the same counts,
    # and every page validates.
    seen = {"assets": [], "dependencies": [], "findings": [], "notAssessed": []}
    cursor = None
    pages = 0
    while True:
        args = {"scan_dir": str(recorded_scan), "limit": 7}
        if cursor:
            args["cursor"] = cursor
        page, items, _dir = mcp_tools.list_crypto_tool(args, [str(recorded_scan.parent)])
        assert items
        for name in seen:
            seen[name].extend(page[name])
        pages += 1
        cursor = page.get("nextCursor")
        if not cursor:
            break
    assert pages > 1
    assert seen["assets"] == document["assets"]
    assert seen["dependencies"] == document["dependencies"]
    assert seen["notAssessed"] == document["notAssessed"]
    assert page["total"] == len(document["assets"])
    assert {a["id"]: a["count"] for a in page["actions"]} == {
        a["id"]: a["count"] for a in document["actions"]
    }
    validate("depscan-crypto", json.loads(json.dumps(document)))


def test_the_json_surfaces_validate_on_a_real_scan(recorded_scan, monkeypatch, capfd):
    import sys

    from analysis_lib.findings.schemas import validate
    from depscan import api, cli
    from depscan.lib import report as report_lib

    monkeypatch.setattr(sys, "argv", ["depscan", "crypto", str(recorded_scan), "--format", "json"])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    assert excinfo.value.code == 0
    validate("depscan-crypto", json.loads(capfd.readouterr().out))
    monkeypatch.setattr(
        sys,
        "argv",
        ["depscan", "crypto", str(recorded_scan), "--action", "ca", "--format", "json"],
    )
    with pytest.raises(SystemExit):
        cli.main()
    narrowed = json.loads(capfd.readouterr().out)
    validate("depscan-crypto", narrowed)
    assert [action["id"] for action in narrowed["actions"]] == ["ca"]

    result = api.load_scan(str(recorded_scan))
    captured = {}
    monkeypatch.setattr(
        report_lib, "print_json_document", lambda document, stream=None: captured.update(document)
    )
    report_lib._run_json_report(result)
    validate("depscan-report-output", json.loads(json.dumps(captured)))


def test_every_cut_list_says_how_many_rows_it_left_out(recorded_scan):
    import io

    from depscan import api
    from rich.console import Console

    document = crypto_view.view_for_result(api.load_scan(str(recorded_scan)))
    total = len(document["assets"])
    assert total > 3

    console = Console(width=300, record=True, file=io.StringIO())
    crypto_view.print_short_form(document, console, cap=2)
    text = console.export_text()
    assert f"1. Inventory: {total} item(s)" in text
    assert f"(and {total - 2} more;" in text

    table = Console(width=300, record=True, file=io.StringIO())
    crypto_view.print_tables(document, table, limit=2)
    assert f"{total - 2} more of {total}" in table.export_text()

    section = crypto_view.html_view(document)["actions"][0]
    assert section["title"].endswith("Inventory")
    assert section["total"] == total
    assert section["shown"] + section["truncated"] == total


def test_a_decision_past_its_due_date_trips_the_overdue_gate_on_a_real_scan():
    from analysis_lib.findings.decisions import (
        apply_triage,
        decisions_from_document,
        evaluate_gate,
        parse_fail_on,
    )

    with open(os.path.join(DATA, "depscan.findings.json"), encoding="utf-8") as handle:
        findings = json.load(handle)["findings"]
    sha1 = {
        finding["locations"][0]["file"]: finding
        for finding in findings
        if finding.get("category") == "crypto" and finding["rule"] == "GOLEM-CRYPTO-WEAK-SHA1"
    }
    late, on_time = sha1["internal/gitid/gitid.go"], sha1["internal/legacy/legacy.go"]
    other = next(f for f in findings if f.get("category") == "crypto" and f not in sha1.values())
    entries = decisions_from_document(
        {
            "triage": [
                {
                    "finding": late["id"],
                    "state": "in_triage",
                    "author": "alice",
                    "owner": "go-team",
                    "due": "2020-01-01T00:00:00Z",
                },
                {
                    "finding": on_time["id"],
                    "state": "in_triage",
                    "author": "alice",
                    "due": "2099-01-01T00:00:00Z",
                },
                # A decision that suppresses the finding takes it out of the gate,
                # whatever its due date says.
                {
                    "finding": other["id"],
                    "state": "false_positive",
                    "author": "alice",
                    "due": "2020-01-01T00:00:00Z",
                },
            ]
        }
    ).triage
    apply_triage(findings, entries)

    def gate(expression):
        evaluation = evaluate_gate(
            findings,
            [],
            decisions_from_document({}),
            cli_expects=[parse_fail_on(expression)],
        )
        return evaluation.exit_code, evaluation.results[0].findings

    code, selected = gate("overdue=true,category=crypto")
    assert selected == [late["id"]]
    assert code != 0
    # The same expression passes once the late decision is gone.
    late.pop("triage")
    code, selected = gate("overdue=true,category=crypto")
    assert selected == [] and code == 0


def test_the_vdr_holds_no_crypto_finding_and_would_keep_a_decision_on_one():
    import copy

    from analysis_lib.findings.decisions import (
        annotate_vdr_analysis,
        apply_triage,
        decisions_from_document,
    )

    with open(os.path.join(DATA, "depscan.findings.json"), encoding="utf-8") as handle:
        findings = json.load(handle)["findings"]
    with open(os.path.join(DATA, "depscan-universal.vdr.json"), encoding="utf-8") as handle:
        vdr = json.load(handle)
    crypto = [finding for finding in findings if finding.get("category") == "crypto"]
    assert crypto
    # The recorded file predates the crypto entries: its writer listed
    # advisories only, and this fixture is read as it was recorded (the
    # sync that appends the entries is tested in test_crypto_cbom.py).
    listed = {entry["id"] for entry in vdr["vulnerabilities"]}
    assert not listed & {finding["rule"] for finding in crypto}

    # If an entry for a crypto finding ever did reach the writer, a decision on
    # it keeps its owner, mitigation and due date as VDR properties.
    finding = next(f for f in crypto if f["rule"] == "GOLEM-CRYPTO-WEAK-SHA1")
    entry = copy.deepcopy(vdr["vulnerabilities"][0])
    entry["id"] = finding["rule"]
    entry["affects"] = [{"ref": finding["components"][0]}]
    entries = decisions_from_document(
        {
            "triage": [
                {
                    "finding": finding["id"],
                    "state": "in_triage",
                    "author": "alice",
                    "owner": "go-team",
                    "mitigation": "isolate the legacy object id",
                    "due": "2027-03-01T00:00:00Z",
                }
            ]
        }
    ).triage
    application = apply_triage(findings, entries)
    assert annotate_vdr_analysis([entry], application) == 1
    props = {prop["name"]: prop["value"] for prop in entry["properties"]}
    assert props["depscan:triage:owner"] == "go-team"
    assert props["depscan:triage:mitigation"] == "isolate the legacy object id"
    assert props["depscan:triage:due"] == "2027-03-01T00:00:00Z"
    component = json.loads(props[f"depscan:triage:component:{finding['components'][0]}"])
    assert component["owner"] == "go-team" and component["due"] == "2027-03-01T00:00:00Z"
    # Where owner and due do reach for a crypto finding: the view row and the export.
    with open(os.path.join(DATA, "depscan.cbom.json"), encoding="utf-8") as handle:
        cbom = json.load(handle)
    view = crypto_view.view([], findings, None, documents=[cbom])
    owners = {row["owner"] for row in view["assets"] if row.get("owner")}
    assert owners == {"go-team"}
    assert {row["due"] for row in crypto_view.export_rows(view) if row["owner"]} == {
        "2027-03-01T00:00:00Z"
    }


SUBDIR = os.path.join(os.path.dirname(__file__), "data", "crypto-subdir-scan")


def test_record_paths_relative_to_a_project_directory_join_the_root_relative_bom_paths(tmp_path):
    from depscan import api
    from depscan.lib.memory_safety_review import load_records

    scan = tmp_path / "scan"
    shutil.copytree(SUBDIR, scan)
    # Positive control: the recorded producers really did write module-relative paths.
    records, _problem = load_records(str(scan))
    record_files = {
        loc.file
        for record in records
        if record.producer.name == "golem"
        for loc in record.locations or ()
    }
    assert {"main.go", "internal/gitid/gitid.go", "internal/gcm/seal.go"} <= record_files

    view = crypto_view.view_for_result(api.load_scan(str(scan)))
    places = [
        (row["name"], loc["file"], loc.get("line"))
        for row in view["assets"]
        for loc in row["locations"]
    ]
    # The BOM names these files from the root, and every record of them joins that spelling.
    assert ("SHA-1", "go/internal/gitid/gitid.go", 15) in places
    assert ("AES", "go/internal/gcm/seal.go", 17) in places
    assert ("csprng", "go/internal/gcm/seal.go", 26) in places
    assert not [
        place
        for place in places
        if place[1] in ("internal/gitid/gitid.go", "internal/gcm/seal.go")
    ]
    sha1 = [row for row in view["assets"] if row["name"] == "SHA-1"]
    assert sorted(row["locations"][0]["file"] for row in sha1) == [
        "go/internal/gitid/gitid.go",
        "go/internal/legacy/legacy.go",
    ]
    gitid = next(row for row in sha1 if row["locations"][0]["file"].endswith("gitid.go"))
    assert set(gitid["producers"]) == {"golem", "cdxgen"}
    # The finding, located by the module-relative path, belongs to that use.
    assert [finding["rule"] for finding in gitid["findings"]] == ["GOLEM-CRYPTO-WEAK-SHA1"]
    # golem names the TLS use at server.go:9 by protocol name and cdxgen does not:
    # one place, one row, with both producers.
    server = [
        row
        for row in view["assets"]
        if row["name"] == "TLS" and row["locations"][0]["file"].endswith("server.go")
    ]
    assert sorted(
        (row["locations"][0]["line"], tuple(sorted(row["producers"]))) for row in server
    ) == [
        (8, ("cdxgen", "golem")),
        (9, ("cdxgen", "golem")),
    ]
    # A file no BOM component names keeps the spelling its producer gave it.
    assert ("TLS", "internal/tlsconfig/tls.go", 11) in places


def test_a_go_tls_stack_is_listed_once_under_the_tls_action(tmp_path):
    from depscan import api

    scan = tmp_path / "scan"
    shutil.copytree(SUBDIR, scan)
    view = crypto_view.view_for_result(api.load_scan(str(scan)))
    tls = next(action for action in view["actions"] if action["id"] == "tls")
    # The module's own classical default is the one entry; the TLS assets of its
    # source files sit in the inventory and are not listed again beneath it.
    assert [row["name"] for row in tls["dependencies"]] == ["example.com/cryptopg"]
    assert tls["items"] == [] and tls["count"] == 1
    assert tls["dependencies"][0]["readiness"]["tlsDefault"]["value"] == "classical"
    assert any(row["name"] == "TLS" for row in view["assets"])
