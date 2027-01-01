"""Where the crypto view places each asset, checked against cdxgen's own
migration view over the same real CBOMs.

The CBOMs under ``test/data/crypto-pq-readiness/`` are cdxgen output (the
README lists the commands). ``pqcMigrationGroups`` of the installed
cdxgen runs over each of them, and the items dep-scan puts under every
action are compared with it, so a disagreement is a failing test and not
a judgement call. A case where cdxgen itself is wrong is an expected
failure that names the cdxgen file and line.
"""

import json
import os
import shutil
import subprocess

import pytest

from depscan.lib import crypto_view

DATA = os.path.join(os.path.dirname(__file__), "data", "crypto-pq-readiness")

_GROUPS_SCRIPT = """
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
const [root, file] = process.argv.slice(1);
const { pqcMigrationGroups } = await import(
  pathToFileURL(root + "/lib/inventory/pqcView.js").href
);
const bom = JSON.parse(readFileSync(file, "utf8"));
const out = {};
for (const group of pqcMigrationGroups(bom)) {
  out[group.id] = group.items.map((item) => ({ name: item.name, step: item.step }));
}
process.stdout.write(JSON.stringify(out));
"""


def _path(*parts):
    return os.path.join(DATA, *parts)


def _document(*parts):
    with open(_path(*parts), encoding="utf-8") as handle:
        return json.load(handle)


def _cdxgen_groups(*parts):
    """cdxgen's migration groups of one recorded CBOM: action id to the
    sorted (name, step) of its items. Skips when cdxgen or node is absent."""
    cdxgen = shutil.which("cdxgen")
    node = shutil.which("node")
    if not cdxgen or not node:
        pytest.skip("cdxgen and node are needed to run cdxgen's migration view")
    root = os.path.dirname(os.path.dirname(os.path.realpath(cdxgen)))
    if not os.path.isfile(os.path.join(root, "lib", "inventory", "pqcView.js")):
        pytest.skip("the installed cdxgen carries no migration view")
    done = subprocess.run(
        [node, "--input-type=module", "-e", _GROUPS_SCRIPT, root, _path(*parts)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if done.returncode != 0:
        pytest.skip(f"cdxgen's migration view did not run: {done.stderr[-300:]}")
    return {
        action: sorted((item["name"], item["step"]) for item in items)
        for action, items in json.loads(done.stdout).items()
    }


def _view(*parts):
    return crypto_view.view([], [], None, documents=[_document(*parts)])


def _our_items(view, action):
    """The names dep-scan lists under an action, assets and dependencies."""
    entry = next(item for item in view["actions"] if item["id"] == action)
    return sorted(
        {row["name"] for row in entry["items"]} | {row["name"] for row in entry["dependencies"]}
    )


def _names(groups, action):
    return sorted({name for name, _step in groups.get(action, [])})


PLACED = ("tls", "ca", "resign", "update", "triage")

#: The recordings whose placement dep-scan must equal cdxgen's.
SAME_AS_CDXGEN = [
    (("bouncycastle", "bouncycastle.cbom.json"), PLACED),
    (("go-1.24", "go-1.24.cbom.json"), PLACED),
    (("go-toolchain", "go-toolchain.cbom.json"), PLACED),
    (("openssh-defaults", "openssh-defaults.cbom.json"), PLACED),
    (("openssh", "openssh.cbom.json"), PLACED),
    (("openssh-image", "openssh-image.cbom.json"), PLACED),
    (("openssl-image", "openssl-image.cbom.json"), PLACED),
    (("keys-files", "keys-files.cbom.json"), PLACED),
    (("keys-js", "keys-js.cbom.json"), PLACED),
    (("go-1.22", "go-1.22.cbom.json"), PLACED),
    (("go-ssh", "go-ssh.cbom.json"), PLACED),
]


@pytest.mark.parametrize(("parts", "actions"), SAME_AS_CDXGEN, ids=lambda v: str(v)[:40])
def test_placement_equals_cdxgens_migration_view(parts, actions):
    groups = _cdxgen_groups(*parts)
    view = _view(*parts)
    for action in actions:
        assert _our_items(view, action) == _names(groups, action), action


def test_the_real_key_recordings_exercise_the_resign_rule():
    """Positive control: the comparison above is not vacuous, because the
    recorded key material really sits under resign in both views."""
    groups = _cdxgen_groups("keys-js", "keys-js.cbom.json")
    assert _names(groups, "resign") == [
        "SHA256-RSA",
        "private-key@app.js:6:34",
        "public-key@app.js:6:34",
    ]
    view = _view("keys-js", "keys-js.cbom.json")
    assert "secret-key@app.js:3:12" not in _our_items(view, "resign")
    assert "secret-key@app.js:9:13" not in _our_items(view, "resign")
    assert "private-key@app.js:6:34" in _our_items(view, "resign")


def test_a_secret_key_a_password_and_a_token_are_never_re_signed():
    """A material that is not a key pair never goes under resign, whatever
    class its algorithm has: cdxgen restricts the action to public and
    private keys. The document is the recorded JavaScript CBOM with the
    material type of its keys rewritten, the one field this checks."""
    document = _document("keys-js", "keys-js.cbom.json")
    for component in document["components"]:
        crypto = component.get("cryptoProperties") or {}
        material = crypto.get("relatedCryptoMaterialProperties")
        if isinstance(material, dict) and material.get("type") == "private-key":
            material["type"] = "secret-key"
            component["bom-ref"] = component["bom-ref"].replace("private-key", "secret-key")
    view = crypto_view.view([], [], None, documents=[document])
    resign = _our_items(view, "resign")
    assert "private-key@app.js:6:34" not in resign
    assert "public-key@app.js:6:34" in resign


def test_ssh_and_other_protocols_never_take_a_tls_stacks_defaults():
    """A mixed tree: the Go module states the classical TLS default and
    the sshd_config beside it is an SSH asset. cdxgen no longer links the
    module as provider of the configuration or of the algorithms read from
    it, and dep-scan takes no TLS default across protocols either."""
    document = _document("go-ssh", "go-ssh.cbom.json")
    provided = {ref for dep in document["dependencies"] for ref in dep.get("provides", [])}
    assert provided == {"crypto/protocol/TLS@tls"}
    view = _view("go-ssh", "go-ssh.cbom.json")
    ssh = next(row for row in view["assets"] if row["name"] == "sshd_config")
    assert ssh["protocol"] == "ssh"
    assert "tls" not in ssh["actions"]
    assert ssh["readiness"]["tlsDefault"].get("notApplicable")
    assert ssh.get("step") in (None, "")
    # The module is the project root, not the library implementing the
    # asset: no component is taken from that edge.
    assert not ssh.get("component")
    for name in ("x25519", "FFDH-2048"):
        row = next(item for item in view["assets"] if item["name"] == name)
        assert not row.get("component")
    tls = next(action for action in view["actions"] if action["id"] == "tls")
    assert [item["name"] for item in tls["items"]] == []
    assert [row["name"] for row in tls["dependencies"]] == ["example.com/x"]


def test_the_update_step_names_the_package():
    view = _view("bouncycastle", "bouncycastle.cbom.json")
    row = view["dependencies"][0]
    assert row["step"] == "move to bcprov-jdk18on 1.79 or later"
    groups = _cdxgen_groups("bouncycastle", "bouncycastle.cbom.json")
    assert dict(groups["update"])["bcprov-jdk18on"] == row["step"]


def test_the_go_stdlib_step_names_the_package_and_the_directive():
    view = _view("go-1.22", "go-1.22.cbom.json")
    stdlib = next(row for row in view["dependencies"] if row["name"] == "stdlib")
    cdxgen_step = dict(_cdxgen_groups("go-1.22", "go-1.22.cbom.json")["update"])["stdlib"]
    assert cdxgen_step == "move to stdlib 1.24 or later"
    # dep-scan adds where the version came from; the step starts as cdxgen's.
    assert stdlib["step"] == (
        "move to stdlib 1.24 or later (the go directive in go.mod sets the standard library version)"
    )
    assert stdlib["readiness"]["library"]["versionSource"] == "go-directive"
    assert stdlib["readiness"]["library"]["onPqVersion"] is False
    assert stdlib["readiness"]["library"]["onPqVersionSource"] == "ecosystem version order"


def test_the_go_stdlib_readiness_does_not_follow_the_scanners_go():
    """The recording was made on a machine whose Go is 1.27, far past the
    1.24 the standard library needs. The BOM states the module's own go
    directive, so the stdlib is not ready, and no step or readiness fact
    says the scanner's toolchain made it so."""
    document = _document("go-1.22", "go-1.22.cbom.json")
    module = document["metadata"]["component"]
    scanner = {p["name"]: p["value"] for p in module["properties"]}["cdx:go:resolvedToolchain"]
    assert scanner.startswith("1.27")
    view = crypto_view.view([], [], None, documents=[document])
    stdlib = next(row for row in view["dependencies"] if row["name"] == "stdlib")
    assert stdlib["libraryHasPqApi"] == "false"
    assert scanner not in stdlib["step"]
    assert "toolchain is" not in stdlib["step"]


def test_a_toolchain_directive_makes_the_go_stdlib_ready():
    view = _view("go-toolchain", "go-toolchain.cbom.json")
    stdlib = next(row for row in view["dependencies"] if row["name"] == "stdlib")
    library = stdlib["readiness"]["library"]
    assert library["versionSource"] == "toolchain-directive"
    assert library["onPqVersion"] is True
    assert stdlib["libraryHasPqApi"] == "true"
    assert "update" not in stdlib["actions"]
    assert not stdlib.get("step")
    groups = _cdxgen_groups("go-toolchain", "go-toolchain.cbom.json")
    assert "stdlib" not in _names(groups, "update")


def test_the_update_step_names_the_successor_package():
    view = _view("bouncycastle-jdk15on", "bouncycastle-jdk15on.cbom.json")
    groups = _cdxgen_groups("bouncycastle-jdk15on", "bouncycastle-jdk15on.cbom.json")
    cdxgen_step = dict(groups["update"])["bcprov-jdk15on"]
    assert cdxgen_step == "move to bcprov-jdk18on 1.79 or later"
    row = view["dependencies"][0]
    assert row["step"] == cdxgen_step
    assert row["readiness"]["library"]["successor"] == (
        "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.79?type=jar"
    )


def test_the_successor_step_belongs_to_the_fact_not_to_the_package_name():
    """Negative control: the same recording without the successor fact
    keeps the package's own name, so the step above is read from the BOM."""
    document = _document("bouncycastle-jdk15on", "bouncycastle-jdk15on.cbom.json")
    for component in document["components"]:
        component["properties"] = [
            prop
            for prop in component.get("properties", [])
            if prop["name"] != "cdx:crypto:pqc:librarySuccessorPurl"
        ]
    view = crypto_view.view([], [], None, documents=[document])
    assert view["dependencies"][0]["step"] == "move to bcprov-jdk15on 1.79 or later"


def test_cdxgen_lists_the_go_module_with_a_classical_tls_default_under_tls():
    groups = _cdxgen_groups("go-1.22", "go-1.22.cbom.json")
    assert "example.com/x" in _names(groups, "tls")


def test_dep_scan_lists_the_go_module_under_tls_because_the_bom_states_the_default():
    view = _view("go-1.22", "go-1.22.cbom.json")
    assert _our_items(view, "tls") == ["example.com/x"]


@pytest.mark.parametrize(
    "parts",
    [
        ("openssh", "openssh.cbom.json"),
        ("go-ssh", "go-ssh.cbom.json"),
        ("keys-js", "keys-js.cbom.json"),
        ("keys-files", "keys-files.cbom.json"),
    ],
    ids=lambda v: v[0],
)
def test_the_action_a_finding_carries_is_the_action_the_view_shows(parts):
    """``pqc_action`` in a gate reads the finding's property, so it must
    name the action the view puts the same asset under."""
    from analysis_lib.evidence.adapters import crypto as adapter
    from analysis_lib.findings import crypto_convert

    document = _document(*parts)
    result = adapter.extract_bom(document, source="test")
    records = [record for record in result.records if record.subject.assets]
    assert records
    view = crypto_view.view(records, [], None, documents=[document])
    compared = 0
    for record in records:
        asset = record.subject.assets[0]
        rows = [
            row
            for row in view["assets"]
            if (row["type"], row["identity"]) == (asset.type, asset.identity)
        ]
        action = crypto_convert._asset_action(record.attributes, list(record.subject.assets))
        for row in rows:
            assert (action or "inventory") == row["pqcAction"], (asset.identity, row["actions"])
            compared += 1
    assert compared >= len(records)


# --- a container image on OpenSSL 3.0 ----------------------------------------------

_IMAGE_STEP = "move the base image openssl-fixture:3.0 to one that ships openssl 3.5.0 or later"


def test_an_image_on_openssl_3_0_lists_its_stacks_as_classical_with_the_base_image_step():
    view = _view("openssl-image", "openssl-image.cbom.json")
    assert _our_items(view, "tls") == ["libssl3", "nginx", "openssl", "python3.10"]
    tls = next(item for item in view["actions"] if item["id"] == "tls")
    assert tls["count"] == 4
    for row in tls["dependencies"]:
        default = row["readiness"]["tlsDefault"]
        assert default["value"] == "classical"
        assert default["hybridPqFrom"] == "3.5.0"
        assert row["step"] == _IMAGE_STEP, row["name"]
    # nginx and Python name no TLS library of their own: they inherit the
    # system OpenSSL's default, and the row says so.
    inherited = {
        row["name"]: row["readiness"]["tlsDefault"].get("inherited") for row in tls["dependencies"]
    }
    assert inherited["nginx"] == inherited["python3.10"] == "openssl"
    # Nothing in the image is placed twice or under another action.
    assert all(
        not item["count"] for item in view["actions"] if item["id"] in ("ca", "resign", "update")
    )


def test_the_ssh_upgrade_step_is_cdxgens_step_with_its_cited_source():
    groups = _cdxgen_groups("openssh-image", "openssh-image.cbom.json")
    cdxgen_step = dict(groups["update"])["openssh-server"]
    assert cdxgen_step == (
        "move the base image sshd-fixture:8.9 to one that ships openssh-server 9.0 or later "
        "(https://www.openssh.com/txt/release-9.0)"
    )
    view = _view("openssh-image", "openssh-image.cbom.json")
    row = next(row for row in view["dependencies"] if row["name"] == "openssh-server")
    assert row["step"] == cdxgen_step


def test_the_ssh_step_is_for_a_classical_default_only():
    """Negative control: with the hybrid-from fact removed the package has
    no move to name, and the row leaves the update action."""
    document = _document("openssh-image", "openssh-image.cbom.json")
    for component in document["components"]:
        component["properties"] = [
            prop
            for prop in component.get("properties", [])
            if not prop["name"].startswith("cdx:crypto:ssh:hybridPq")
        ]
    view = crypto_view.view([], [], None, documents=[document])
    row = next(row for row in view["dependencies"] if row["name"] == "openssh-server")
    assert "update" not in row["actions"]
    assert not row.get("step")


def test_the_base_image_step_belongs_to_an_image_not_to_a_project():
    """Negative control: the same libraries in a BOM whose root is not a
    container get the plain upgrade step, since there is no base image to
    move."""
    document = _document("openssl-image", "openssl-image.cbom.json")
    document["metadata"]["component"]["type"] = "application"
    view = crypto_view.view([], [], None, documents=[document])
    steps = {row["name"]: row["step"] for row in view["dependencies"]}
    assert steps["libssl3"] == "upgrade to 3.5.0 or later"
    assert all("base image" not in step for step in steps.values())


def test_cdxgens_step_for_the_image_names_the_library_and_the_base_image():
    groups = _cdxgen_groups("openssl-image", "openssl-image.cbom.json")
    assert {step for _name, step in groups["tls"]} == {_IMAGE_STEP}


def test_the_base_image_is_named_after_the_subject_without_a_recorded_reference():
    """Negative control: a container BOM without ``oci:image:RepoTag``
    names the base image after its subject, as cdxgen's view does."""
    document = _document("openssl-image", "openssl-image.cbom.json")
    document["metadata"]["properties"] = [
        prop for prop in document["metadata"]["properties"] if prop["name"] != "oci:image:RepoTag"
    ]
    view = crypto_view.view([], [], None, documents=[document])
    steps = {row["step"] for row in view["dependencies"] if row.get("step")}
    subject = document["metadata"]["component"]["name"]
    assert steps == {f"move the base image {subject} to one that ships openssl 3.5.0 or later"}


def test_classes_of_the_nist_transitions_catalog_stay_in_the_migration():
    from analysis_lib.findings.crypto_actions import action_for_rule, actions_for_asset
    from depscan.lib import crypto_view

    for klass in ("key-transport-not-approved", "legacy-hash-construction"):
        assert crypto_view._policy_selects({"pqcClass": klass}, crypto_view.DEFAULT_POLICY)
        assert klass in crypto_view.CLASS_WORDS
    facts = {"cdx:crypto:pqc:class": "key-transport-not-approved"}
    assert "triage" in actions_for_asset({"kind": "algorithm", **facts})
    assert "resign" in actions_for_asset({"kind": "private-key", **facts})
    assert {action_for_rule(f"PQC-0{number}") for number in (13, 14, 15)} == {"update"}
