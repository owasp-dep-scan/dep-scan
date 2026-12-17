"""Tests for the migration plan of ``depscan crypto --plan``.

The plan is built from the view document over the recorded scan
``test/data/crypto-rows-scan`` (a real ``depscan scan --profile research
--checks crypto`` of the polyglot fixture) and over the recorded cdxgen
CBOMs under ``test/data/crypto-pq-readiness/``, so the steps are read
from real producer output, never from hand-built rows alone. The one
hand-built document isolates the conflict case no recording carries.
"""

import json
import os
import shutil

import pytest

from depscan import api
from depscan.lib import crypto_plan, crypto_view
from analysis_lib.findings import schemas

DATA = os.path.join(os.path.dirname(__file__), "data", "crypto-rows-scan")
READY = os.path.join(os.path.dirname(__file__), "data", "crypto-pq-readiness")


@pytest.fixture
def recorded_scan(tmp_path):
    target = tmp_path / "scan"
    shutil.copytree(DATA, target)
    return target


@pytest.fixture
def view_document():
    result = api.load_scan(DATA)
    return crypto_view.view_for_result(result)


def _ready_view(name):
    with open(os.path.join(READY, name, f"{name}.cbom.json"), encoding="utf-8") as handle:
        document = json.load(handle)
    return crypto_view.view([], [], None, documents=[document])


def _by_kind(plan, kind):
    return [step for step in plan["steps"] if step["kind"] == kind]


def test_the_plan_of_the_recorded_scan_validates_and_ranks(view_document):
    plan = crypto_plan.build_plan(view_document)
    schemas.validate("depscan-crypto-plan", plan)
    kinds = [step["kind"] for step in plan["steps"]]
    order = [k for k in crypto_plan.KINDS if k in kinds]
    assert list(dict.fromkeys(kinds)) == order, "the steps rank by kind in the guidance's order"
    for kind in order:
        closes = [step["closes"] for step in plan["steps"] if step["kind"] == kind]
        assert closes == sorted(closes, reverse=True), kind


def test_every_migration_finding_sits_under_exactly_one_step(view_document):
    plan = crypto_plan.build_plan(view_document)
    migration = [
        finding
        for finding in view_document.get("findings") or []
        if finding.get("kind") == "migration"
    ]
    assert migration, "the recorded scan carries migration findings"
    resolved = [finding_id for step in plan["steps"] for finding_id in step["resolves"]]
    assert len(resolved) == len(set(resolved)), "a finding resolved by two steps"
    for finding in migration:
        assert finding["id"] in resolved, f"{finding['rule']} is under no step"
    cert_step = next(step for step in plan["steps"] if step["resolves"] == [migration[0]["id"]])
    assert cert_step["kind"] == "re-issue"
    # The step names the actions its assets sit under, in cdxgen's ids
    # from crypto_actions.
    assert "ca" in cert_step["assets"][0]["actions"]
    assert "resign" in cert_step["assets"][0]["actions"]
    action_ids = ("inventory", "tls", "ca", "resign", "update", "triage")
    for step in plan["steps"]:
        for asset in step["assets"]:
            assert all(action in action_ids for action in asset.get("actions") or [])


def test_every_step_names_the_cdxgen_fact_it_rests_on(view_document):
    plan = crypto_plan.build_plan(view_document)
    for step in plan["steps"]:
        if step["kind"] == "isolate":
            assert "depscan.toml" in step["source"] or "decision" in step["source"]
            continue
        assert step["fact"], step["id"]
        assert "cdxgen" in step["source"], step["id"]
        assert step["command"], step["id"]


def test_the_go_directive_step_carries_the_toolchain_caveat():
    plan = crypto_plan.build_plan(_ready_view("go-1.22"))
    runtime = _by_kind(plan, "upgrade-runtime")
    assert len(runtime) == 1
    step = runtime[0]
    assert "go" in step["title"].lower() and "directive" in step["title"].lower()
    assert "go.mod" in step["command"]
    assert "cdxgen#5083" in step["caveat"]
    # The library step names the standard library under its own name.
    library = _by_kind(plan, "upgrade-library")
    assert library and library[0]["command"] == "move to stdlib 1.24 or later"


def test_an_image_on_openssl_3_0_gets_one_base_image_step():
    plan = crypto_plan.build_plan(_ready_view("openssl-image"))
    runtime = _by_kind(plan, "upgrade-runtime")
    assert len(runtime) == 1, "one base image is one step"
    step = runtime[0]
    assert "openssl-image" in step["title"]
    assert "3.5.0" in step["command"]
    names = {asset["name"] for asset in step["assets"]}
    assert {"openssl", "libssl3", "nginx", "python3.10"} <= names, (
        "the step covers every package that takes the system default"
    )


def test_the_superseded_bouncycastle_artifact_is_not_assessed():
    plan = crypto_plan.build_plan(_ready_view("bouncycastle-jdk15on"))
    assert not _by_kind(plan, "upgrade-library"), "no step can name a followable target"
    entry = plan["notAssessed"][0]
    assert entry["subject"] == "bcprov-jdk15on"
    assert "cdxgen#5083" in entry["reason"]


def test_the_openssh_image_states_the_missing_hybrid_version():
    plan = crypto_plan.build_plan(_ready_view("openssh-image"))
    subjects = {entry["subject"] for entry in plan["notAssessed"]}
    assert {"openssh", "openssh-server"} <= subjects
    for entry in plan["notAssessed"]:
        if entry["subject"] in ("openssh", "openssh-server"):
            assert "cdxgen#5083" in entry["reason"]
    # The use with a replacement still takes its step.
    assert _by_kind(plan, "change-code")


def test_the_keys_fixture_steps_cover_the_uses_and_the_key():
    plan = crypto_plan.build_plan(_ready_view("keys-js"))
    kinds = [step["kind"] for step in plan["steps"]]
    assert "change-code" in kinds and "re-issue" in kinds
    code = _by_kind(plan, "change-code")
    assert any("generateKeyPairSync" in step["command"] for step in code), (
        "the replacement API the toolchain names rides in the command"
    )


def test_a_setting_and_a_library_upgrade_depend_on_each_other():
    # Hand-built to isolate the conflict: no recorded fixture pairs a
    # configured classical TLS endpoint with a providing library below its
    # first post-quantum version. The shapes are the view's own.
    view = {
        "policy": "nist-ir-8547",
        "project": "conflict-fixture",
        "assets": [
            {
                "type": "crypto-asset",
                "identity": "kind=protocol;name=tls",
                "name": "tls.conf",
                "kind": "protocol",
                "protocol": "tls",
                "actions": ["inventory", "tls"],
                "locations": [{"file": "tls.conf", "line": 3}],
                "configuredHybridPq": "false",
                "configuredGroups": "x25519,secp256r1",
                "findings": [],
                "readiness": {
                    "library": {
                        "readyFrom": "1.79",
                        "hasPqApi": False,
                        "component": "pkg:maven/bc/bcprov@1.70",
                    },
                },
            }
        ],
        "dependencies": [
            {
                "name": "bcprov",
                "component": "pkg:maven/bc/bcprov@1.70",
                "pqReadyFrom": "1.79",
                "libraryHasPqApi": "false",
                "actions": ["update"],
                "readiness": {},
                "findings": [],
            }
        ],
        "findings": [],
        "notAssessed": [],
        "coverage": {},
    }
    plan = crypto_plan.build_plan(view)
    schemas.validate("depscan-crypto-plan", plan)
    assert _by_kind(plan, "change-setting") and _by_kind(plan, "upgrade-library")
    assert len(plan["conflicts"]) == 1
    conflict = plan["conflicts"][0]
    assert len(conflict["steps"]) == 2
    ids = {step["id"] for step in plan["steps"]}
    assert set(conflict["steps"]) <= ids
    assert conflict["peerReadyFrom"] == "1.79"
    assert "cannot negotiate" in conflict["reason"]


def test_a_conflict_without_a_partner_step_is_flagged_alone():
    view = {
        "policy": "nist-ir-8547",
        "project": "conflict-fixture",
        "assets": [
            {
                "type": "crypto-asset",
                "identity": "kind=protocol;name=tls",
                "name": "tls.conf",
                "kind": "protocol",
                "protocol": "tls",
                "actions": ["inventory", "tls"],
                "locations": [{"file": "tls.conf", "line": 3}],
                "configuredHybridPq": "false",
                "configuredGroups": "x25519",
                "findings": [],
                "readiness": {
                    "library": {
                        "readyFrom": "3.5.0",
                        "hasPqApi": False,
                        "component": "pkg:generic/openssl@3.0",
                    },
                },
            }
        ],
        "dependencies": [],
        "findings": [],
        "notAssessed": [],
        "coverage": {},
    }
    plan = crypto_plan.build_plan(view)
    assert len(plan["conflicts"]) == 1
    conflict = plan["conflicts"][0]
    assert len(conflict["steps"]) == 1
    assert "no step in this plan upgrades it" in conflict["reason"]


def test_a_use_without_a_toolchain_fact_states_it(view_document):
    # The recorded scan holds no row the facts cannot step for; a triage
    # row without a replacement does, and the plan says so. Hand-built to
    # isolate the state.
    view = {
        "policy": "nist-ir-8547",
        "project": "triage-fixture",
        "assets": [
            {
                "type": "crypto-asset",
                "identity": "oid=1.2.3",
                "name": "FFDH-2048",
                "kind": "algorithm",
                "actions": ["inventory", "triage"],
                "locations": [{"file": "a.go", "line": 1}],
                "pqcClass": "quantum-vulnerable-key-establishment",
                "findings": [],
                "readiness": {},
            }
        ],
        "dependencies": [],
        "findings": [],
        "notAssessed": [],
        "coverage": {},
    }
    plan = crypto_plan.build_plan(view)
    assert plan["steps"] == []
    assert plan["notAssessed"][0]["subject"] == "FFDH-2048"
    assert "no replacement" in plan["notAssessed"][0]["reason"]
    assert plan["notAssessed"][0]["action"] == "triage"


def test_the_plan_of_a_scan_without_crypto_states_why(recorded_scan):
    # The copy loses every crypto output: the BOM documents, the evidence
    # store, the findings file, and the manifest's crypto analyzer entry,
    # which is what the view's not-assessed rows read.
    for name in os.listdir(str(recorded_scan)):
        if name.endswith(".cdx.json") or name in (
            "depscan.cbom.json",
            "evidence.db",
            "depscan.findings.json",
        ):
            os.unlink(os.path.join(str(recorded_scan), name))
    manifest_path = os.path.join(str(recorded_scan), "depscan.manifest.json")
    with open(manifest_path, encoding="utf-8") as handle:
        manifest = json.load(handle)
    manifest["files"] = [
        entry
        for entry in manifest.get("files") or []
        if isinstance(entry, dict) and entry.get("role") not in ("bom", "cbom")
    ]
    manifest["analyzers"] = [
        entry
        for entry in manifest.get("analyzers") or []
        if not (isinstance(entry, dict) and entry.get("name") == "crypto")
    ]
    with open(manifest_path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle)
    result = api.load_scan(str(recorded_scan))
    document = crypto_view.view_for_result(result)
    plan = crypto_plan.build_plan(document)
    assert plan["steps"] == []
    assert plan["notAssessed"] and "did not run" in plan["notAssessed"][0]["reason"]
    schemas.validate("depscan-crypto-plan", plan)


def _verb_parser():
    import argparse

    from depscan.commands.crypto import register

    parser = argparse.ArgumentParser(prog="depscan")
    subparsers = parser.add_subparsers(dest="command")
    register(subparsers)
    return parser


def test_the_verb_renders_the_plan_three_ways(recorded_scan, tmp_path):
    parser = _verb_parser()
    from depscan.commands import crypto as crypto_verb

    json_out = tmp_path / "plan.json"
    args = parser.parse_args(
        ["crypto", str(recorded_scan), "--plan", "--format", "json", "--out", str(json_out)]
    )
    assert crypto_verb.run(args) == 0
    plan = json.loads(json_out.read_text(encoding="utf-8"))
    schemas.validate("depscan-crypto-plan", plan)
    assert plan["steps"]
    md_out = tmp_path / "plan.md"
    args = parser.parse_args(
        ["crypto", str(recorded_scan), "--plan", "--format", "markdown", "--out", str(md_out)]
    )
    assert crypto_verb.run(args) == 0
    markdown = md_out.read_text(encoding="utf-8")
    assert "# Crypto migration plan" in markdown
    assert "## Re-issue a key or certificate" in markdown
    assert "dep-scan does not apply any of this" in markdown
    text_out = tmp_path / "plan.txt"
    args = parser.parse_args(["crypto", str(recorded_scan), "--plan", "--out", str(text_out)])
    assert crypto_verb.run(args) == 0
    text = text_out.read_text(encoding="utf-8")
    assert "re-issue" in text


def test_the_verb_refuses_markdown_without_plan_and_plan_with_export(recorded_scan):
    from depscan.commands import crypto as crypto_verb

    parser = _verb_parser()
    args = parser.parse_args(["crypto", str(recorded_scan), "--format", "markdown"])
    assert crypto_verb.run(args) == 2
    args = parser.parse_args(["crypto", str(recorded_scan), "--plan", "--export", "csv"])
    assert crypto_verb.run(args) == 2
