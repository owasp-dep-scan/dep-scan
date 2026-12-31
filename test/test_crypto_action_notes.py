"""The note under each migration action (why an item sits there).

cdxgen's ``pqcMigrationGroups`` gives every item a note: a certificate to
re-issue, a validity to renew, a certificate to re-key, a signature
algorithm the algorithm tables cannot classify, and so on. dep-scan rows
carry the same text in ``actionNotes`` and the parity tests here run
cdxgen's view over the recorded CBOMs and compare note for note, so a
note that drifts fails.
"""

import json
import os
import re
import shutil
import subprocess
from collections import Counter

import pytest
from analysis_lib.findings import crypto_actions
from analysis_lib.findings.crypto_actions import action_notes_for_asset

from depscan.lib import crypto_view, html_report
from test.test_crypto_rows import _CBOMS, READINESS

_NOTES_SCRIPT = """
import fs from "node:fs";
import { pathToFileURL } from "node:url";
const [module, cbom] = process.argv.slice(-2);
const { pqcMigrationGroups } = await import(pathToFileURL(module).href);
const groups = pqcMigrationGroups(JSON.parse(fs.readFileSync(cbom, "utf8")));
console.log(JSON.stringify(groups.map((g) => ({
  id: g.id,
  items: g.items.map((i) => ({ name: i.name, note: i.note })),
}))));
"""


def _cdxgen_notes(cbom_path):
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
        [node, "--input-type=module", "-e", _NOTES_SCRIPT, module, cbom_path],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    return {
        group["id"]: {(item["name"], item["note"]) for item in group["items"]}
        for group in json.loads(done.stdout)
    }


def _cdxgen_has_the_old_dates():
    """Whether the installed cdxgen predates the NIST page on algorithm
    transitions, and so renews every certificate before 2030."""
    root = os.path.dirname(os.path.dirname(os.path.realpath(shutil.which("cdxgen") or "")))
    with open(os.path.join(root, "lib", "inventory", "pqcView.js"), encoding="utf-8") as handle:
        return "transitionValidityCutoff" not in handle.read()


def _without_renewals(pairs):
    renewals = ("validity to renew", crypto_actions.NOTE_RESIGN_DISALLOWED)
    return {(name, note) for name, note in pairs if not note.startswith(renewals)}


def _view_notes(view):
    notes = {}
    for action in view["actions"]:
        pairs = set()
        for row in list(action["items"]) + list(action["dependencies"]):
            note = (row.get("actionNotes") or {}).get(action["id"])
            if note is not None:
                pairs.add((row["name"], note))
        notes[action["id"]] = pairs
    return notes


@pytest.mark.parametrize("cbom", _CBOMS)
def test_the_notes_are_cdxgens_on_every_recorded_cbom(cbom):
    expected = _cdxgen_notes(cbom)
    has_old_dates = _cdxgen_has_the_old_dates()
    with open(cbom, encoding="utf-8") as handle:
        document = json.load(handle)
    got = _view_notes(crypto_view.view([], [], None, documents=[document]))
    for action, pairs in expected.items():
        if action == "resign" and has_old_dates:
            pairs, ours = _without_renewals(pairs), _without_renewals(got[action])
            assert ours == pairs, action
            continue
        assert got[action] == pairs, action


def test_the_recorded_cboms_reach_the_notes_cdxgen_writes():
    """The recorded CBOMs together reach several note texts, so the parity
    above cannot pass by comparing empty groups."""
    seen = Counter()
    for param in _CBOMS:
        path = param.values[0]
        for action, pairs in _cdxgen_notes(path).items():
            for _name, note in pairs:
                seen[(action, note.partition(":")[0].partition(" before")[0])] += 1
    for expected in (
        ("unassessed", crypto_actions.NOTE_UNASSESSED_NO_OID),
        ("unassessed", crypto_actions.NOTE_UNASSESSED_UNKNOWN),
        ("ca", crypto_actions.NOTE_CA_REISSUE),
        ("resign", "validity to renew"),
        ("resign", crypto_actions.NOTE_RESIGN_KEY),
        ("resign", crypto_actions.NOTE_RESIGN_SIGNATURE),
        ("tls", crypto_actions.NOTE_TLS_DEFAULT),
        ("triage", crypto_actions.NOTE_TRIAGE),
        ("update", crypto_actions.NOTE_SSH_DEFAULT),
        ("update", crypto_actions.library_update_note("1.24")),
    ):
        assert expected in seen, expected


def test_a_certificate_gets_the_note_of_the_case_that_placed_it():
    rsa, ml_dsa = "1.2.840.113549.1.1.11", "2.16.840.1.101.3.4.3.18"
    base = {"kind": "certificate", "notValidAfter": "2040-01-01T00:00:00Z"}
    classical = action_notes_for_asset({**base, "cdx:crypto:signatureAlgorithmOid": rsa})
    assert classical["ca"] == "certificate to re-issue under a PQ/composite signer"
    assert classical["resign"] == "validity to renew: the NIST status changes on 2029-01-01"
    rekey = action_notes_for_asset(
        {
            **base,
            "cdx:crypto:signatureAlgorithmOid": ml_dsa,
            "cdx:crypto:publicKeyAlgorithmOid": "1.2.840.113549.1.1.1",
        }
    )
    assert rekey["ca"] == "certificate to re-key with a post-quantum key"
    unsigned = action_notes_for_asset(
        {**base, "cdx:crypto:signatureAlgorithmOid": "1.3.6.1.5.5.7.6.36"}
    )
    assert unsigned["unassessed"] == "certificate that states it carries no signature"
    none = action_notes_for_asset(base)
    assert none["unassessed"] == "the BOM names no signature algorithm for this certificate"


def test_the_notes_are_in_the_json_and_the_short_lines_of_a_recorded_cbom(tmp_path):
    path = os.path.join(READINESS, "mtc-reported", "mtc-reported.cbom.json")
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    view = crypto_view.view([], [], None, documents=[document])
    certificate = next(row for row in view["assets"] if row["name"] == "mtc-ca")
    assert certificate["actionNotes"]["unassessed"].startswith("the BOM names no signature")
    sections = {section["id"]: section for section in crypto_view.short_rows(view)}
    assert any(
        "signature algorithm the algorithm tables cannot classify" in line
        for line in sections["unassessed"]["rows"]
    )
    page = html_report.render_documents(
        findings=[], manifest={}, out_path=str(tmp_path / "depscan.html"), crypto=view
    )
    assert any(
        "mtc-ca" in row and "the BOM names no signature algorithm" in row
        for row in re.findall(r"<tr>.*?</tr>", page, re.S)
    )
