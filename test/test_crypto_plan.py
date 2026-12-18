"""Tests for the migration plan of ``depscan crypto --plan``.

The plan is built from the view document over the recorded scans
``test/data/crypto-rows-scan`` and ``test/data/crypto-progress`` (real
``depscan scan --checks crypto`` output) and over the recorded cdxgen
CBOMs under ``test/data/crypto-pq-readiness/`` (see its README), so every
step is read from real producer output. A few tests change one field of a
real row (a mitigation, a reach, a second location) to isolate a rule that
no recording exercises; each says so.
"""

import copy
import json
import os
import re
import shutil

import pytest
from analysis_lib.findings import schemas

from depscan import api
from depscan.lib import crypto_plan, crypto_view

HERE = os.path.dirname(__file__)
DATA = os.path.join(HERE, "data", "crypto-rows-scan")
READY = os.path.join(HERE, "data", "crypto-pq-readiness")
PROGRESS = os.path.join(HERE, "data", "crypto-progress")


@pytest.fixture
def recorded_scan(tmp_path):
    target = tmp_path / "scan"
    shutil.copytree(DATA, target)
    return target


@pytest.fixture
def view_document():
    result = api.load_scan(DATA)
    return crypto_view.view_for_result(result)


def _ready_view(name, **kwargs):
    with open(os.path.join(READY, name, f"{name}.cbom.json"), encoding="utf-8") as handle:
        document = json.load(handle)
    return crypto_view.view([], [], None, documents=[document], **kwargs)


def _progress_view(name, **kwargs):
    return crypto_view.view_for_result(api.load_scan(os.path.join(PROGRESS, name)), **kwargs)


def _plan(name):
    plan = crypto_plan.build_plan(_ready_view(name))
    schemas.validate("depscan-crypto-plan", plan)
    return plan


def _by_kind(plan, kind):
    return [step for step in plan["steps"] if step["kind"] == kind]


def _names(step):
    return {asset["name"] for asset in step["assets"]}


def _step(plan, step_id):
    return next(step for step in plan["steps"] if step["id"] == step_id)


# --- the recorded scans ------------------------------------------------------------


def test_the_plan_of_the_recorded_scan_validates_and_ranks(view_document):
    plan = crypto_plan.build_plan(view_document)
    schemas.validate("depscan-crypto-plan", plan)
    assert plan["outcome"] == "steps"
    kinds = [step["kind"] for step in plan["steps"]]
    order = [k for k in crypto_plan.KINDS if k in kinds]
    assert list(dict.fromkeys(kinds)) == order, "the steps rank by kind in the guidance's order"
    ids = [step["id"] for step in plan["steps"]]
    assert ids == [f"step-{n:03d}" for n in range(1, len(ids) + 1)]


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
    assert cert_step["closes"] == 1
    # The step names the actions its assets sit under, in cdxgen's ids.
    certificate = next(a for a in cert_step["assets"] if a["kind"] == "certificate")
    assert "ca" in certificate["actions"] and "resign" in certificate["actions"]
    action_ids = ("inventory", "tls", "ca", "resign", "update", "triage")
    for step in plan["steps"]:
        for asset in step["assets"]:
            assert all(action in action_ids for action in asset.get("actions") or [])


_FACT = re.compile(r"^[A-Za-z][\w.\[\]]*(:[\w.\[\]]+)*=\S")


def test_every_step_names_the_cdxgen_property_it_rests_on():
    names = ["go-1.22", "go-ssh", "go-work", "go-godebug", "openssh-image", "openssl-image"]
    names += ["bouncycastle-jdk15on", "keys-files", "keys-js", "tls-config-image"]
    plans = [_plan(name) for name in names]
    plans.append(crypto_plan.build_plan(_progress_view("tls-baseline")))
    plans.append(crypto_plan.build_plan(crypto_view.view_for_result(api.load_scan(DATA))))
    seen = 0
    for plan in plans:
        for step in plan["steps"]:
            seen += 1
            assert _FACT.match(step["fact"]), (step["id"], step["fact"])
            assert step["fact"].startswith("cdx:"), (step["id"], step["fact"])
            assert "cdx:crypto" in step["source"], (step["id"], step["source"])
            assert step["command"], step["id"]
    assert seen >= 20, "the plans hold steps of every kind the facts name"


def test_no_plan_cites_the_cdxgen_defects_that_are_fixed():
    for name in os.listdir(READY):
        if os.path.isfile(os.path.join(READY, name)):
            continue
        plan = _plan(name)
        assert "5083" not in json.dumps(plan), name


# --- Go -------------------------------------------------------------------------------


def test_the_go_directive_step_is_one_step_for_one_edit():
    plan = _plan("go-1.22")
    assert len(plan["steps"]) == 1, "the TLS row, the module and the standard library are one edit"
    step = plan["steps"][0]
    assert step["kind"] == "upgrade-runtime"
    assert step["title"] == "Raise the go directive in go.mod to 1.24.0 or later"
    assert step["command"] == 'raise the "go" directive in go.mod to 1.24.0 or later'
    assert step["fact"] == "cdx:crypto:tls:defaultOverride=go-directive:go1.22"
    assert {"TLS", "example.com/x", "stdlib"} <= _names(step)
    assert "caveat" not in step, "cdxgen derives the standard library facts from the directive"


def test_a_go_work_line_is_raised_in_go_work_not_in_the_module():
    plan = _plan("go-work")
    assert len(plan["steps"]) == 1
    step = plan["steps"][0]
    assert step["kind"] == "upgrade-runtime"
    assert step["command"] == 'raise the "go" directive in go.work to 1.24.0 or later'
    assert step["fact"] == "cdx:crypto:tls:defaultOverride=go-work-directive:go1.22"
    assert {"example.com/work", "stdlib"} <= _names(step)
    assert "upgrade example.com" not in json.dumps(plan)


def test_a_godebug_setting_is_removed_not_upgraded_past():
    plan = _plan("go-godebug")
    assert not _by_kind(plan, "upgrade-runtime"), "the module is already at 1.24"
    assert not _by_kind(plan, "upgrade-library")
    settings = _by_kind(plan, "change-setting")
    assert len(settings) == 1
    step = settings[0]
    assert step["command"] == "remove the godebug setting tlsmlkem=0 at go.mod:5"
    assert step["fact"] == "cdx:crypto:tls:defaultOverride=godebug:tlsmlkem=0"
    assert {"TLS", "example.com/gd"} <= _names(step)


def test_a_toolchain_directive_leaves_only_the_go_line_to_raise():
    plan = _plan("go-toolchain")
    assert len(plan["steps"]) == 1, "the standard library follows the toolchain line and is ready"
    assert plan["steps"][0]["command"] == 'raise the "go" directive in go.mod to 1.24.0 or later'
    assert "1.27.5" in plan["steps"][0]["detail"], "the resolved toolchain is named"


def test_a_go_module_without_an_override_property_takes_one_step():
    plan = _plan("go-ssh")
    runtime = _by_kind(plan, "upgrade-runtime")
    assert len(runtime) == 1, "the TLS row, the module and the standard library are one step"
    assert runtime[0]["command"] == 'raise the "go" directive in go.mod to 1.24.0 or later'
    assert not _by_kind(plan, "upgrade-library")


def test_a_go_module_already_hybrid_has_nothing_to_do():
    plan = _plan("go-1.24")
    assert plan["steps"] == []
    assert plan["outcome"] == "nothing-to-do"
    assert plan["inventory"]["assets"] + plan["inventory"]["dependencies"] > 0


# --- images and hosts -----------------------------------------------------------------


def test_an_image_on_openssl_3_0_gets_one_base_image_step():
    plan = _plan("openssl-image")
    assert len(plan["steps"]) == 1, "one base image is one step"
    step = plan["steps"][0]
    assert step["kind"] == "upgrade-runtime"
    assert step["command"] == (
        "move the base image openssl-fixture:3.0 to one that ships openssl 3.5.0 or later"
    )
    assert step["fact"] == "cdx:crypto:tls:hybridPqFrom=3.5.0"
    assert "@>=" not in json.dumps(step["command"]), "the data-file selector is not a library name"
    assert {"openssl", "libssl3", "nginx", "python3.10"} <= _names(step), (
        "the step covers every package that takes the system default"
    )


def test_the_base_image_comes_from_the_image_fact_not_from_the_step_text():
    view = _ready_view("openssl-image")
    for row in view["dependencies"]:
        row["step"] = "something else entirely"
    plan = crypto_plan.build_plan(view)
    assert [step["kind"] for step in plan["steps"]] == ["upgrade-runtime"]
    assert "openssl-fixture:3.0" in plan["steps"][0]["command"]


def test_a_directory_scan_names_the_library_to_upgrade_once():
    plan = _plan("openssl-rootfs")
    assert len(plan["steps"]) == 1, "four packages inherit one OpenSSL"
    step = plan["steps"][0]
    assert step["kind"] == "upgrade-library"
    assert step["command"] == "upgrade openssl to 3.5.0 or later"
    assert {"openssl", "libssl3", "nginx", "python3.10"} <= _names(step)
    assert "rootfs" not in step["title"], "the directory name is not an image"


def test_packages_that_inherit_the_default_never_get_their_own_upgrade():
    # The same image with its image reference taken away (a change of
    # one field of the real rows): the step names the supplying library,
    # never "upgrade nginx to 3.5.0".
    view = _ready_view("openssl-image")
    for row in view["dependencies"]:
        row.pop("image", None)
        row["step"] = None
    plan = crypto_plan.build_plan(view)
    assert [step["command"] for step in plan["steps"]] == ["upgrade openssl to 3.5.0 or later"]


def test_the_openssh_image_gets_the_base_image_step_cdxgen_composes():
    plan = _plan("openssh-image")
    runtime = _by_kind(plan, "upgrade-runtime")
    assert len(runtime) == 1
    step = runtime[0]
    assert step["fact"] == "cdx:crypto:ssh:hybridPqFrom=9.0"
    assert step["command"] == (
        "move the base image sshd-fixture:8.9 to one that ships openssh-server 9.0 or "
        "later (https://www.openssh.com/txt/release-9.0)"
    )
    assert "openssh@>=9.0,<9.9" in step["source"], "the table row cdxgen cites is named"
    assert "openssh-server" in _names(step)
    subjects = {entry["subject"] for entry in plan["notAssessed"]}
    assert "openssh-server" not in subjects, "the version is stated now, not missing"


def test_an_rpm_openssh_says_the_system_crypto_policy_may_override_the_default():
    # cdxgen writes cdx:crypto:ssh:cryptoPolicyMayOverride on Red Hat family
    # OpenSSH packages; no recording carries an RPM image, so the real
    # row of the Ubuntu image is given the fact the view reads from it.
    view = _ready_view("openssh-image")
    row = next(r for r in view["dependencies"] if r["name"] == "openssh-server")
    row["readiness"]["sshDefault"]["cryptoPolicyMayOverride"] = True
    plan = crypto_plan.build_plan(view)
    step = _by_kind(plan, "upgrade-runtime")[0]
    assert "system crypto policy may replace the upstream default" in step["caveat"]


def test_a_host_openssh_is_a_library_upgrade():
    view = _ready_view("openssh-image")
    for row in view["dependencies"]:
        row.pop("image", None)
    plan = crypto_plan.build_plan(view)
    library = _by_kind(plan, "upgrade-library")
    assert [step["command"] for step in library] == [
        "move to openssh-server 9.0 or later (https://www.openssh.com/txt/release-9.0)"
    ]
    assert not _by_kind(plan, "upgrade-runtime")


# --- libraries ------------------------------------------------------------------------


def test_the_discontinued_bouncycastle_artifact_names_its_successor_purl():
    plan = _plan("bouncycastle-jdk15on")
    assert len(plan["steps"]) == 1
    step = plan["steps"][0]
    assert step["kind"] == "upgrade-library"
    assert step["fact"] == (
        "cdx:crypto:pqc:librarySuccessorPurl=pkg:maven/org.bouncycastle/bcprov-jdk18on@1.79?type=jar"
    )
    assert step["command"] == (
        "replace bcprov-jdk15on with org.bouncycastle:bcprov-jdk18on 1.79 or later"
    )
    assert not [e for e in plan["notAssessed"] if e["subject"] == "bcprov-jdk15on"]


def test_a_jdk15on_artifact_without_a_successor_fact_is_not_guessed_at():
    # Remove the successor purl from the real row: the plan then states the
    # plain move and does not treat the artifact name's suffix as a fact.
    view = _ready_view("bouncycastle-jdk15on")
    row = view["dependencies"][0]
    del row["readiness"]["library"]["successor"]
    plan = crypto_plan.build_plan(view)
    assert plan["steps"][0]["command"] == "move to bcprov-jdk15on 1.79 or later"
    assert plan["steps"][0]["fact"] == "cdx:crypto:pqc:libraryReadyFrom=1.79"
    assert "installed 1.70" in plan["steps"][0]["detail"]


def test_the_installed_version_is_not_part_of_the_fact():
    plan = _plan("bouncycastle")
    step = plan["steps"][0]
    assert step["fact"] == "cdx:crypto:pqc:libraryReadyFrom=1.79"
    assert "installed 1.78.1" in step["detail"]


# --- settings -------------------------------------------------------------------------


def test_a_tls_setting_names_the_directive_the_file_and_the_value():
    plan = crypto_plan.build_plan(_progress_view("tls-baseline"))
    settings = _by_kind(plan, "change-setting")
    assert len(settings) == 1
    step = settings[0]
    assert step["command"].startswith(
        "in openssl.cnf:10 set Groups so that X25519MLKEM768 is first"
    )
    assert step["fact"] == "cdx:crypto:tls:configuredGroups=x25519,secp256r1"
    assert "openssl-cnf" in step["source"]
    # The ECDH use at openssl.cnf:12 is this same line's setting, not code.
    assert {"openssl.cnf", "ECDH"} <= _names(step)
    assert step["closes"] == 2
    assert not [s for s in _by_kind(plan, "change-code") if "openssl.cnf" in s["command"]]


def test_the_cnsa_profile_changes_the_setting_the_plan_asks_for():
    default = crypto_plan.build_plan(_progress_view("tls-baseline"))
    cnsa = crypto_plan.build_plan(_progress_view("tls-baseline", policy="cnsa-2.0"))
    assert cnsa["policy"] == "cnsa-2.0"
    assert "X25519MLKEM768" in _by_kind(default, "change-setting")[0]["command"]
    assert "MLKEM1024" in _by_kind(cnsa, "change-setting")[0]["command"]
    assert "MLKEM1024" not in json.dumps(default)
    assert (
        "ML-KEM alone is suggested only under the CNSA 2.0 profile"
        in (_by_kind(default, "change-setting")[0]["detail"])
    )


def test_a_hybrid_setting_with_a_classical_fallback_gets_no_code_step():
    plan = crypto_plan.build_plan(_progress_view("tls-hybrid"))
    assert not _by_kind(plan, "change-code")
    assert not _by_kind(plan, "change-setting")
    subjects = {entry["subject"]: entry["reason"] for entry in plan["notAssessed"]}
    assert "already offers a hybrid group" in subjects["ECDH"]
    # The finding on that use is named once, in the row of the use, and no second
    # row counts it again.
    assert re.search(r"no step closes PQC-001 dsf1:\S+, so it stays open", subjects["ECDH"])
    assert "migration findings" not in subjects


def test_an_ssh_setting_is_a_kex_list_edit_not_an_algorithm_replacement():
    for name in ("openssh", "go-ssh", "openssh-image"):
        plan = _plan(name)
        settings = _by_kind(plan, "change-setting")
        assert len(settings) == 1, name
        step = settings[0]
        assert "KexAlgorithms" in step["command"], name
        assert "ML-KEM" not in step["command"], "sshd takes no algorithm name like ML-KEM-768"
        assert step["fact"] == (
            "cdx:crypto:ssh:kexAlgorithms=curve25519-sha256,diffie-hellman-group14-sha256"
        )
        assert {"FFDH-2048", "x25519"} <= _names(step), "both uses are covered and named"
        assert not _by_kind(plan, "change-code"), name


def test_an_ssh_default_cdxgen_cannot_state_is_not_assessed_with_its_reason():
    plan = _plan("openssh-defaults")
    entries = [entry for entry in plan["notAssessed"] if entry["subject"] == "sshd_config"]
    assert entries and "not assessed" in entries[0]["reason"]
    assert "KexAlgorithms" in entries[0]["reason"] or "OpenSSH" in entries[0]["reason"]
    assert plan["steps"] == []


# --- conflicts ------------------------------------------------------------------------


def test_a_setting_that_needs_the_library_upgrade_is_flagged_with_the_right_steps():
    plan = _plan("tls-config-image")
    assert len(plan["conflicts"]) == 2
    image = _by_kind(plan, "upgrade-runtime")
    assert len(image) == 1
    for conflict in plan["conflicts"]:
        setting_id, upgrade_id = conflict["steps"]
        setting = _step(plan, setting_id)
        assert setting["kind"] == "change-setting"
        assert _step(plan, upgrade_id) is image[0]
        assert conflict["asset"] == setting["assets"][0]["name"]
        assert conflict["peerReadyFrom"] == "3.5.0"
        assert "depend on each other" in conflict["reason"]
        assert setting_id in conflict["reason"] and upgrade_id in conflict["reason"]
    assets = {conflict["asset"] for conflict in plan["conflicts"]}
    assert assets == {"openssl.cnf", "nginx.conf"}
    nginx = next(c for c in plan["conflicts"] if c["asset"] == "nginx.conf")
    assert "nginx" in nginx["reason"] and "libssl3" not in nginx["reason"]


def test_conflicts_are_computed_after_the_steps_are_numbered():
    # Give the second setting step a finding so that the sort moves it: the
    # ids a conflict names must be the final ones.
    view = _ready_view("tls-config-image")
    finding = {"id": "dsf1:probe", "rule": "CBS-007", "kind": "migration"}
    nginx = next(r for r in view["assets"] if r["name"] == "nginx.conf")
    nginx["findings"] = [finding]
    view["findings"] = [finding]
    plan = crypto_plan.build_plan(view)
    schemas.validate("depscan-crypto-plan", plan)
    first_setting = _by_kind(plan, "change-setting")[0]
    assert first_setting["assets"][0]["name"] == "nginx.conf", (
        "the step that closes one goes first"
    )
    for conflict in plan["conflicts"]:
        setting = _step(plan, conflict["steps"][0])
        assert setting["assets"][0]["name"] == conflict["asset"]


def test_a_setting_without_a_stack_default_to_wait_for_has_no_conflict():
    assert crypto_plan.build_plan(_progress_view("tls-baseline"))["conflicts"] == []
    assert _plan("openssl-image")["conflicts"] == []


# --- certificates and keys ------------------------------------------------------------


def test_a_post_quantum_certificate_takes_no_reissue_step():
    plan = _plan("pq-certificate")
    assert plan["steps"] == []
    assert plan["outcome"] == "nothing-to-do"
    assert plan["inventory"]["assets"] == 3


def test_one_certificate_is_one_step_with_its_chain_facts():
    plan = crypto_plan.build_plan(_progress_view("tls-baseline"))
    reissue = _by_kind(plan, "re-issue")
    assert len(reissue) == 1, "the certificate, its key and its algorithms are one step"
    step = reissue[0]
    assert step["title"] == "Re-issue the certificate progress-fixture.invalid (certs/server.crt)"
    assert step["fact"] == "cdx:crypto:signatureAlgorithm=SHA256-RSA"
    assert "root certificate" in step["detail"] and "a CA" in step["detail"]
    assert "valid until 2030-03-31" in step["detail"]
    assert step["command"].startswith("re-issue certs/server.crt")
    assert "every certificate it signs" in step["command"]
    assert _names(step) >= {"progress-fixture.invalid", "RSA-2048", "SHA256-RSA"}
    for other in plan["steps"]:
        if other is not step:
            assert "certs/server.crt" not in json.dumps(other["assets"]), (
                "no other step covers the same certificate file"
            )


def test_key_files_are_re_issued_one_step_per_file_and_never_replaced_as_code():
    plan = _plan("keys-files")
    assert not _by_kind(plan, "change-code")
    files = sorted(step["title"] for step in _by_kind(plan, "re-issue"))
    # server.key and server.pub are one key pair, so one step; ec.key is its own.
    assert files == [
        "Replace the key in ec.key",
        "Replace the key pair in server.key and server.pub",
    ]
    pair = next(step for step in _by_kind(plan, "re-issue") if "server.pub" in step["title"])
    # A key has no signer: it is generated again and its certificates are re-issued.
    assert "signer" not in pair["command"]
    assert "re-issue every certificate that carries it" in pair["command"]
    assert pair["command"].startswith("generate a new key pair in place of the one in")
    # The public key and the algorithm share a name, and the step lists it once per row kind.
    listed = [(asset["name"], asset["kind"]) for asset in pair["assets"]]
    assert len(listed) == len(set(listed))
    assert sorted(name for name, _kind in listed) == ["RSA-2048", "server.key"]


def test_a_key_a_program_generates_follows_the_code_step_of_its_line():
    plan = _plan("keys-js")
    assert not _by_kind(plan, "re-issue")
    rsa = next(s for s in _by_kind(plan, "change-code") if "RSA-2048" in s["title"])
    assert {"private-key@app.js:6:34", "public-key@app.js:6:34"} <= _names(rsa)
    sha = next(s for s in _by_kind(plan, "change-code") if "SHA256-RSA" in s["title"])
    assert not any(name.startswith("private-key") for name in _names(sha))


# --- code and grouping ----------------------------------------------------------------


def test_the_code_step_states_the_api_runtime_and_every_place():
    plan = _plan("keys-js")
    sha = next(s for s in _by_kind(plan, "change-code") if "SHA256-RSA" in s["title"])
    assert sha["command"] == (
        "replace SHA256-RSA with ML-DSA-65 using generateKeyPairSync('ml-dsa-65') "
        "(from node@24.6.0); uses at app.js:7"
    )
    # A second place of the same use (one field of a real row changed) is
    # in the one step and in its command, not dropped.
    view = _ready_view("keys-js")
    row = next(r for r in view["assets"] if r["name"] == "SHA256-RSA")
    other = copy.deepcopy(row)
    other["locations"] = [{"file": "app.js", "line": 40}]
    other["identity"] = row["identity"] + ";probe=1"
    view["assets"].append(other)
    plan = crypto_plan.build_plan(view)
    sha = next(s for s in _by_kind(plan, "change-code") if "SHA256-RSA" in s["title"])
    assert sha["command"].endswith("uses at app.js:7, app.js:40")
    assert len([s for s in _by_kind(plan, "change-code") if "SHA256-RSA" in s["title"]]) == 1


def test_the_step_deadline_is_the_earliest_of_its_rows():
    view = _ready_view("keys-js")
    row = next(r for r in view["assets"] if r["name"] == "SHA256-RSA")
    other = copy.deepcopy(row)
    other["deadline"] = "2030"
    other["locations"] = [{"file": "app.js", "line": 40}]
    other["identity"] = row["identity"] + ";probe=1"
    view["assets"].append(other)
    plan = crypto_plan.build_plan(view)
    sha = next(s for s in _by_kind(plan, "change-code") if "SHA256-RSA" in s["title"])
    assert row["deadline"] == "2035" and sha["deadline"] == "2030"
    view["assets"].reverse()
    plan = crypto_plan.build_plan(view)
    sha = next(s for s in _by_kind(plan, "change-code") if "SHA256-RSA" in s["title"])
    assert sha["deadline"] == "2030", "the order of the rows does not decide the deadline"


def test_a_mitigation_does_not_turn_the_step_into_isolate():
    # One field of a real row changed: a decision's mitigation (hardware
    # refresh) recorded on a use that still has a replacement.
    view = _ready_view("keys-js")
    row = next(r for r in view["assets"] if r["name"] == "RSA-2048" and r["kind"] == "algorithm")
    row["mitigation"] = "hardware refresh in Q3"
    plan = crypto_plan.build_plan(view)
    assert not _by_kind(plan, "isolate")
    code = next(s for s in _by_kind(plan, "change-code") if "RSA-2048" in s["title"])
    assert "ML-KEM-768" in code["command"]
    assert "mitigation recorded: hardware refresh in Q3" in code["detail"]


def test_what_the_project_marks_not_upgradable_is_isolated():
    view = _ready_view("keys-js")
    row = next(r for r in view["assets"] if r["name"] == "RSA-2048" and r["kind"] == "algorithm")
    row["nonUpgradable"] = "vendor firmware"
    plan = crypto_plan.build_plan(view)
    isolate = _by_kind(plan, "isolate")
    assert len(isolate) == 1
    assert "vendor firmware" in isolate[0]["command"]
    assert "depscan.toml" in isolate[0]["source"]
    assert isolate[0]["fact"] == "[crypto].non_upgradable=vendor firmware"
    assert not [s for s in _by_kind(plan, "change-code") if "RSA-2048" in s["title"]]


def test_a_use_without_a_toolchain_fact_states_it():
    # Hand-built to isolate the state: no recording carries a triage use
    # that cdxgen gives no replacement for.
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
    schemas.validate("depscan-crypto-plan", plan)
    assert plan["steps"] == []
    assert plan["outcome"] == "nothing-to-do"
    assert plan["notAssessed"][0]["subject"] == "FFDH-2048"
    assert "no replacement" in plan["notAssessed"][0]["reason"]
    assert plan["notAssessed"][0]["action"] == "triage"


# --- ranking --------------------------------------------------------------------------


def _code_titles(plan):
    return [step["title"].split(" with ")[0] for step in _by_kind(plan, "change-code")]


def test_ranking_inside_a_kind_follows_function_and_not_the_alphabet():
    # keys-js: "RSA-2048" sorts before "SHA256-RSA", but the signature use
    # has a function and the key use has none, so it ranks first.
    plan = _plan("keys-js")
    assert _code_titles(plan) == ["Replace SHA256-RSA", "Replace RSA-2048"]
    assert _code_titles(plan) != sorted(_code_titles(plan))


def test_the_data_lifetime_moves_key_establishment_ahead_of_signatures():
    def titles(lifetime):
        view = _ready_view("keys-js", project_context={"data_lifetime_years": lifetime})
        for row in view["assets"]:
            if row["name"] == "RSA-2048":
                row["function"] = "key-agree"
        return _code_titles(crypto_plan.build_plan(view))

    assert titles(30) == ["Replace RSA-2048", "Replace SHA256-RSA"], (
        "long-lived data is harvested now, so key establishment goes first"
    )
    assert titles(1) == ["Replace SHA256-RSA", "Replace RSA-2048"], (
        "data that need not stay secret that long lets the signatures go first"
    )


def test_exposure_and_reach_move_a_step_up_inside_its_kind():
    view = _ready_view("keys-js")
    for row in view["assets"]:
        row["function"] = "signature"
    sha = next(r for r in view["assets"] if r["name"] == "SHA256-RSA")
    assert _code_titles(crypto_plan.build_plan(view))[0] == "Replace RSA-2048", "the alphabet"
    sha["exposure"] = "proven"
    assert _code_titles(crypto_plan.build_plan(view))[0] == "Replace SHA256-RSA", "exposure"
    del sha["exposure"]
    sha["reach"] = "proven"
    assert _code_titles(crypto_plan.build_plan(view))[0] == "Replace SHA256-RSA", "reach"


def test_a_step_that_closes_more_findings_comes_first_inside_its_kind():
    view = _ready_view("keys-js")
    rsa = next(r for r in view["assets"] if r["name"] == "RSA-2048" and r["kind"] == "algorithm")
    finding = {"id": "dsf1:one", "rule": "PQC-001", "kind": "migration"}
    rsa["findings"] = [finding]
    view["findings"] = [finding]
    assert _code_titles(crypto_plan.build_plan(view))[0] == "Replace RSA-2048"


# --- empty and partial states ---------------------------------------------------------


def test_a_plan_with_nothing_to_do_says_so_in_every_rendering():
    from rich.console import Console

    plan = _plan("go-1.24")
    buffer = io_buffer()
    crypto_plan.print_plan(plan, Console(file=buffer, width=120, color_system=None))
    text = buffer.getvalue()
    assert "no step is needed" in text
    assert "Kind Step" not in text, "no header row of an empty table"
    markdown = crypto_plan.plan_markdown(plan)
    assert "no step is needed" in markdown
    assert "No step could be composed" not in markdown


def io_buffer():
    import io

    return io.StringIO()


def test_the_plan_carries_the_views_not_assessed_rows(view_document):
    plan = crypto_plan.build_plan(view_document)
    subjects = {entry["subject"] for entry in plan["notAssessed"]}
    assert {"java", "kotlin", "python"} <= subjects, "three languages no producer read"
    assert all(entry["reason"] for entry in plan["notAssessed"])
    assert plan["outcome"] == "steps"


def test_the_plan_states_how_many_assets_the_policy_kept_in_the_inventory():
    view = _progress_view("tls-baseline", policy="cnsa-2.0")
    expected = view["policySelection"]["keptInInventoryOnly"]
    plan = crypto_plan.build_plan(view)
    assert plan["inventory"]["keptInInventoryOnly"] == expected
    # Set aside by the policy (one field of a real view changed): the
    # count rides on the plan and on both readable renderings.
    view["policySelection"]["keptInInventoryOnly"] = 3
    plan = crypto_plan.build_plan(view)
    assert plan["inventory"]["keptInInventoryOnly"] == 3
    assert "3 asset(s) the policy did not select" in crypto_plan.plan_markdown(plan)


def test_the_effort_is_read_where_cdxgen_wrote_it_and_cited_where_it_did_not():
    with_agility = _plan("keys-js")
    assert any(step.get("effort") for step in with_agility["steps"])
    assert not [e for e in with_agility["notAssessed"] if e["subject"] == "effort"]
    without = crypto_plan.build_plan(_progress_view("tls-baseline"))
    effort = [e for e in without["notAssessed"] if e["subject"] == "effort"]
    assert effort and effort[0]["issue"] == "cdxgen#4968"


def test_a_migration_finding_on_two_rows_is_counted_once():
    # One finding attached to two rows (a change to the real rows): it is
    # stepped once and the unstepped count never goes negative.
    view = crypto_view.view_for_result(api.load_scan(DATA))
    finding = next(f for f in view["findings"] if f["kind"] == "migration")
    extra = next(r for r in view["assets"] if r["name"] == "SHA256-RSA")
    extra["findings"] = [dict(finding)]
    plan = crypto_plan.build_plan(view)
    assert not [e for e in plan["notAssessed"] if e["subject"] == "migration findings"]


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
    assert plan["outcome"] == "not-assessed"
    assert plan["notAssessed"] and "did not run" in plan["notAssessed"][0]["reason"]
    schemas.validate("depscan-crypto-plan", plan)


# --- Markdown -------------------------------------------------------------------------


def test_scanned_text_cannot_open_a_heading_or_close_a_code_span_in_markdown():
    view = _ready_view("keys-js")
    hostile = "a`b\n## Injected heading\n[x](http://evil.invalid) <b>.js"
    for row in view["assets"]:
        if row["name"] == "RSA-2048" and row["kind"] == "algorithm":
            row["locations"] = [{"file": hostile, "line": 1}]
            row["name"] = "RSA-2048 *bold* _it_"
    plan = crypto_plan.build_plan(view)
    markdown = crypto_plan.plan_markdown(plan)
    lines = markdown.splitlines()
    assert not [line for line in lines if line.startswith("## Injected")]
    assert [line for line in lines if line.startswith("## ")], "the kind headings stay"
    command = next(line for line in lines if "Command:" in line and "RSA-2048" in line)
    # The code span is fenced longer than the backtick it holds, on one line.
    assert "``" in command and "Injected" in command
    # Outside a code span nothing the scan supplied is live Markdown or HTML.
    outside = "\n".join(re.sub(r"(`+).+?\1", "", line) for line in lines)
    assert "[x](http" not in outside and "<b>" not in outside
    assert "*bold*" not in outside and "\\*bold\\*" in outside


def test_markdown_separates_the_kinds_with_blank_lines():
    markdown = crypto_plan.plan_markdown(_plan("go-ssh"))
    lines = markdown.splitlines()
    for index, line in enumerate(lines):
        if line.startswith("## ") and index:
            assert lines[index - 1] == "", f"no blank line before {line!r}"


def test_markdown_names_the_steps_their_assets_and_findings():
    markdown = crypto_plan.plan_markdown(crypto_plan.build_plan(_progress_view("tls-baseline")))
    assert "step-001" in markdown
    assert "Covers: openssl.cnf at openssl.cnf:10; ECDH at openssl.cnf:12" in markdown.replace(
        "\\", ""
    )
    assert "Resolves: dsf1:" in markdown.replace("\\", "")


def test_the_console_table_shows_the_fact_and_the_caveat():
    from rich.console import Console

    view = _ready_view("openssh-image")
    row = next(r for r in view["dependencies"] if r["name"] == "openssh-server")
    row["readiness"]["sshDefault"]["cryptoPolicyMayOverride"] = True
    plan = crypto_plan.build_plan(view)
    buffer = io_buffer()
    crypto_plan.print_plan(plan, Console(file=buffer, width=200, color_system=None))
    text = buffer.getvalue()
    assert "cdx:crypto:ssh:hybridPqFrom=9.0" in text
    assert "step-001" in text
    assert "system crypto policy may replace" in text


# --- the verb and the API -------------------------------------------------------------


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
    assert plan["scanDir"].endswith("/scan"), "a saved plan says which scan it describes"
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
    assert "re-issue" in text and "step-001" in text
    # The three renderings name the same steps.
    for step in plan["steps"]:
        assert step["id"] in markdown.replace("\\", "") and step["id"] in text


def test_the_verb_refuses_the_flags_a_plan_cannot_honour(recorded_scan, tmp_path, capsys):
    from depscan.commands import crypto as crypto_verb

    parser = _verb_parser()
    other = tmp_path / "other"
    shutil.copytree(DATA, other)
    refused = [
        ["crypto", str(recorded_scan), "--format", "markdown"],
        ["crypto", str(recorded_scan), "--plan", "--export", "csv"],
        ["crypto", str(recorded_scan), "--plan", "--action", "tls"],
        ["crypto", str(recorded_scan), "--plan", "--since", str(other)],
        ["crypto", str(recorded_scan), str(other), "--plan"],
        ["crypto", str(recorded_scan), str(other), "--plan", "--format", "json"],
        ["crypto", str(tmp_path), "--plan"],
    ]
    for argv in refused:
        capsys.readouterr()
        assert crypto_verb.run(parser.parse_args(argv)) == 2, argv
        output = capsys.readouterr()
        text = output.err + output.out
        assert "--" in text and "plan" in text, (argv, text)


def test_the_verb_follows_the_policy_for_a_plan(tmp_path, capsys):
    from depscan.commands import crypto as crypto_verb

    parser = _verb_parser()
    scan = os.path.join(PROGRESS, "tls-baseline")
    outputs = {}
    for policy in ("nist-ir-8547", "cnsa-2.0"):
        out = tmp_path / f"{policy}.json"
        args = parser.parse_args(
            ["crypto", scan, "--plan", "--format", "json", "--policy", policy, "--out", str(out)]
        )
        assert crypto_verb.run(args) == 0
        outputs[policy] = json.loads(out.read_text(encoding="utf-8"))
        schemas.validate("depscan-crypto-plan", outputs[policy])
        assert outputs[policy]["policy"] == policy
    assert outputs["nist-ir-8547"] != outputs["cnsa-2.0"]


def test_the_api_builds_the_plan_of_a_saved_scan():
    result = api.load_scan(os.path.join(PROGRESS, "tls-baseline"))
    plan = api.crypto_plan(result)
    schemas.validate("depscan-crypto-plan", plan)
    assert plan["scanDir"].replace("\\", "/").endswith("crypto-progress/tls-baseline")
    assert plan["steps"] and plan["policy"] == "nist-ir-8547"
    assert api.crypto_plan(result, policy="cnsa-2.0")["policy"] == "cnsa-2.0"


def test_a_signature_on_a_configuration_line_is_not_absorbed_into_the_key_exchange_setting():
    # The signature use is the real ECDH row of tls-baseline relabelled: no
    # recorded scan has a signature on a configuration line.
    view = _progress_view("tls-baseline")
    ecdh = next(row for row in view["assets"] if row["name"] == "ECDH")
    signature = copy.deepcopy(ecdh)
    signature.update(
        name="RSA-PSS",
        identity="oid=1.2.840.113549.1.1.10",
        function="signature",
        pqcClass="quantum-vulnerable-signature",
        replacement="ML-DSA-65",
        findings=[],
        actions=["inventory", "resign"],
    )
    view["assets"].append(signature)
    plan = crypto_plan.build_plan(view)
    setting = next(step for step in plan["steps"] if step["kind"] == "change-setting")
    assert "RSA-PSS" not in {asset["name"] for asset in setting["assets"]}
    assert any(
        entry["subject"] == "RSA-PSS" and "not in code" in entry["reason"]
        for entry in plan["notAssessed"]
    )
    # The key exchange on the same line is still covered by the setting.
    assert "ECDH" in {asset["name"] for asset in setting["assets"]}


def test_cnsa_2_0_names_one_ml_kem_parameter_set_in_code_and_setting_steps():
    view = _progress_view("ecdh-added", policy="cnsa-2.0")
    plan = crypto_plan.build_plan(view)
    code = next(step for step in plan["steps"] if step["kind"] == "change-code")
    assert code["title"].startswith("Replace x25519 with ML-KEM-1024")
    assert (
        "ML-KEM-768" in code["command"]
        and "cdxgen's replacement fact names ML-KEM-768" in (code["command"])
    )
    assert "NIST IR 8547" in code["detail"]
    nist = crypto_plan.build_plan(_progress_view("ecdh-added"))
    nist_code = next(step for step in nist["steps"] if step["kind"] == "change-code")
    assert nist_code["title"].startswith("Replace x25519 with ML-KEM-768")
    assert "1024" not in nist_code["command"]
    schemas.validate("depscan-crypto-plan", plan)
    # The TLS setting of the same profile asks for the same parameter set.
    tls = crypto_plan.build_plan(_progress_view("tls-baseline", policy="cnsa-2.0"))
    setting = next(step for step in tls["steps"] if step["kind"] == "change-setting")
    assert "MLKEM1024" in setting["title"]


def test_the_console_prints_the_whole_command_at_the_default_width():
    import re as _re

    from rich.console import Console

    plan = crypto_plan.build_plan(_progress_view("tls-baseline"))
    buffer = io_buffer()
    # 80 columns is what the console gets when its output is not a terminal.
    crypto_plan.print_plan(plan, Console(file=buffer, width=80, color_system=None))
    text = " ".join(buffer.getvalue().split())
    assert "…" not in text, "no cell is cut with an ellipsis"
    for step in plan["steps"]:
        assert " ".join(step["command"].split()) in text, step["id"]
        assert " ".join(step["fact"].split()) in text, step["id"]
    assert _re.search(r"set Groups so that X25519MLKEM768 is first", text)


def test_a_go_directive_step_without_a_named_file_says_go_mod_is_assumed():
    # The go-ssh module carries no default override, so cdxgen names no directive
    # file for it and the step assumes go.mod, and says so.
    step = next(
        step
        for step in _plan("go-ssh")["steps"]
        if step["title"] == "Raise the go directive in go.mod to 1.24.0 or later"
    )
    assert "go.mod is assumed" in step["detail"] and "go.work" in step["detail"]
    # Where cdxgen names the file (an override), nothing is assumed.
    named = next(
        step for step in _plan("go-work")["steps"] if "go directive" in step["title"].lower()
    )
    assert "assumed" not in named["detail"]
