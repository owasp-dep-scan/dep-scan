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

#: The recordings whose placement dep-scan must equal cdxgen's, and the
#: actions where cdxgen is known to be wrong (see the xfail tests below).
SAME_AS_CDXGEN = [
    (("bouncycastle", "bouncycastle.cbom.json"), PLACED),
    (("go-1.24", "go-1.24.cbom.json"), PLACED),
    (("openssh", "openssh.cbom.json"), PLACED),
    (("openssh-image", "openssh-image.cbom.json"), PLACED),
    (("openssl-image", "openssl-image.cbom.json"), PLACED),
    (("keys-files", "keys-files.cbom.json"), PLACED),
    (("keys-js", "keys-js.cbom.json"), PLACED),
    (("go-1.22", "go-1.22.cbom.json"), ("ca", "resign", "update", "triage")),
    (("go-ssh", "go-ssh.cbom.json"), ("ca", "resign", "update", "triage")),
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
    cdxgen links the module as provider of every crypto asset nothing else
    provides, including the root sshd_config."""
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
    assert stdlib["step"].startswith("move to stdlib 1.24 or later")
    assert "go directive" in stdlib["step"]
    assert "1.27.4" in stdlib["step"]
    assert stdlib["readiness"]["library"]["onPqVersion"] is False
    assert stdlib["readiness"]["library"]["onPqVersionSource"] == "ecosystem version order"


@pytest.mark.xfail(
    strict=True,
    reason=(
        "cdxgen lib/inventory/pqLibraryVersions.js:206-212 (pqLibraryUpgradeTarget) moves "
        "bcprov-jdk15on to bcprov-jdk18on, but the BOM carries no property naming that "
        "target, so the step dep-scan reads from the BOM keeps the package's own name"
    ),
)
def test_the_update_step_names_the_successor_package():
    view = _view("bouncycastle-jdk15on", "bouncycastle-jdk15on.cbom.json")
    groups = _cdxgen_groups("bouncycastle-jdk15on", "bouncycastle-jdk15on.cbom.json")
    cdxgen_step = dict(groups["update"])["bcprov-jdk15on"]
    assert cdxgen_step == "move to bcprov-jdk18on 1.79 or later"
    assert view["dependencies"][0]["step"] == cdxgen_step


@pytest.mark.xfail(
    strict=True,
    reason=(
        "cdxgen lib/inventory/pqcView.js:233 and 291-295 read the classical TLS default only "
        "from components, never from metadata.component, where cdxgen writes a Go main "
        "module's default, so its tls action is empty for a Go 1.22 project"
    ),
)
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

_IMAGE_STEP = "move the base image openssl-image to one that ships openssl 3.5.0 or later"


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


@pytest.mark.xfail(
    strict=True,
    reason=(
        "cdxgen lib/inventory/pqcView.js:65-66 composes the tls step as 'upgrade to <version> "
        "or later' from cdx:crypto:tls:hybridPqFrom alone: it does not name the library the "
        "version belongs to (nginx and python3.10 read 'upgrade to 3.5.0') or the base image "
        "that has to move"
    ),
)
def test_cdxgens_step_for_the_image_names_the_library_and_the_base_image():
    groups = _cdxgen_groups("openssl-image", "openssl-image.cbom.json")
    assert {step for _name, step in groups["tls"]} == {_IMAGE_STEP}
