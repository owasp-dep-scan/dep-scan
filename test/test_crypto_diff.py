"""Tests for progress across scans: the crypto section of ``depscan
diff``, ``depscan crypto --since``, the roll-up over several scans, and
the CI gate recipe.

``test/data/crypto-progress/`` holds four real scan directories of two
tiny trees (see the README beside them): a Go module that gains an X25519
key exchange, and an OpenSSL configuration that gains the ML-KEM hybrid
group and a re-issued certificate. The Go pair in
``test/data/crypto-pq-readiness/`` (``go-1.22`` and ``go-1.24``) shows a
runtime default turning hybrid. Every expected value was read from those
recordings by hand, never captured from this code's own output.
"""

import json
import os
import shutil
import subprocess
import sys

import pytest

from analysis_lib.findings import schemas
from depscan import api
from depscan.lib import crypto_diff, crypto_view

PROGRESS = os.path.join(os.path.dirname(__file__), "data", "crypto-progress")
READY = os.path.join(os.path.dirname(__file__), "data", "crypto-pq-readiness")


def _view(scan):
    return crypto_view.view_for_result(api.load_scan(scan))


def _copy(scan, target):
    shutil.copytree(scan, target)
    return target


def test_the_go_pair_shows_the_new_quantum_vulnerable_use():
    section = crypto_diff.section_for(
        _view(os.path.join(PROGRESS, "baseline")),
        _view(os.path.join(PROGRESS, "ecdh-added")),
        [],
    )
    assert section["assessed"] == {"old": True, "new": True}
    assert section["movements"]["quantum-vulnerable-added"] == 1
    added = section["added"]["uses"]
    kex = [use for use in added if use["pqcClass"] == "quantum-vulnerable-key-establishment"]
    assert len(kex) == 1
    assert kex[0]["name"] == "x25519"
    assert kex[0]["file"] == "main.go" and kex[0]["line"] == 10
    assert "triage" in kex[0]["actions"]
    # The use is matched by identity and place, never a bom-ref: the
    # identity names the OID, the place the file and line.
    assert kex[0]["identity"].startswith("oid=")


def test_the_tls_pair_shows_the_hybrid_group_and_the_re_issued_certificate():
    section = crypto_diff.section_for(
        _view(os.path.join(PROGRESS, "tls-baseline")),
        _view(os.path.join(PROGRESS, "tls-hybrid")),
        [],
    )
    movements = section["movements"]
    assert movements["hybrid-group-added"] == 1
    assert movements["classical-kex-removed"] == 1
    assert movements["re-issued"] == 1
    config = next(use for use in section["changed"]["uses"] if use.get("name") == "openssl.cnf")
    facts = {change["fact"]: change for change in config["changes"]}
    assert facts["configuredGroups"]["before"] == "x25519,secp256r1"
    assert facts["configuredGroups"]["after"].startswith("X25519MLKEM768")
    assert facts["configuredHybridPq"] == {
        "fact": "configuredHybridPq",
        "before": "false",
        "after": "true",
    }
    reissued = section["reIssued"]["uses"][0]
    assert reissued["file"] == "certs/server.crt"
    assert reissued["before"]["identity"] != reissued["after"]["identity"]
    assert "fingerprint=" in reissued["before"]["identity"]


def test_a_runtime_default_turning_hybrid_is_a_movement():
    with open(os.path.join(READY, "go-1.22", "go-1.22.cbom.json"), encoding="utf-8") as handle:
        old = crypto_view.view([], [], None, documents=[json.load(handle)])
    with open(os.path.join(READY, "go-1.24", "go-1.24.cbom.json"), encoding="utf-8") as handle:
        new = crypto_view.view([], [], None, documents=[json.load(handle)])
    section = crypto_diff.section_for(old, new, [])
    assert section["movements"]["hybrid-group-added"] == 1
    assert section["movements"]["library-ready"] == 1
    changed = {use["identity"]: use for use in section["changed"]["uses"]}
    module = changed["pkg:golang/example.com/x"]
    assert module["movements"] == ["hybrid-group-added"]
    assert module["changes"][0]["fact"] == "tlsDefault"
    assert module["changes"][0]["before"] == "classical"
    assert module["changes"][0]["after"] == "hybrid-pq"


def test_the_diff_document_carries_the_section_and_validates():
    diff = api.diff(os.path.join(PROGRESS, "baseline"), os.path.join(PROGRESS, "ecdh-added"))
    document = diff.document(limit=10)
    schemas.validate("depscan-diff", document)
    crypto = document["crypto"]
    assert crypto["movements"]["quantum-vulnerable-added"] == 1
    assert crypto["added"]["count"] == crypto["added"]["returned"] == 4
    # The limit caps the lists, and the count beside them is the full one.
    tight = diff.document(limit=1)
    assert tight["crypto"]["added"]["returned"] == 1
    assert tight["crypto"]["added"]["count"] == 4


def test_the_diff_renders_the_section_in_text_and_markdown():
    diff = api.diff(os.path.join(PROGRESS, "tls-baseline"), os.path.join(PROGRESS, "tls-hybrid"))
    document = diff.document(limit=10)
    from depscan.lib import scan_diff_render

    text = scan_diff_render.render_text(document)
    assert "Crypto inventory" in text
    assert "hybrid group added" in text
    assert "key or certificate re-issued" in text
    markdown = scan_diff_render.render_markdown(document)
    assert "Crypto: reIssued" in markdown or "Crypto: re-issued" in markdown


def test_a_findings_file_side_is_stated_not_clean(tmp_path):
    with open(
        os.path.join(PROGRESS, "baseline", "depscan.findings.json"), encoding="utf-8"
    ) as handle:
        findings = json.load(handle)
    findings_file = tmp_path / "depscan.findings.json"
    findings_file.write_text(json.dumps(findings), encoding="utf-8")
    diff = api.diff(str(findings_file), os.path.join(PROGRESS, "ecdh-added"))
    document = diff.document(limit=10)
    crypto = document["crypto"]
    assert crypto["assessed"] == {"old": False, "new": True}
    assert crypto["matched"] is None
    assert crypto["added"]["count"] == 0
    assert any(
        row["side"] == "old" and "findings file" in row["reason"] for row in crypto["notAssessed"]
    )
    schemas.validate("depscan-diff", document)


def test_a_scan_whose_crypto_never_ran_is_stated(tmp_path):
    bare = _copy(os.path.join(PROGRESS, "baseline"), tmp_path / "bare")
    for name in os.listdir(str(bare)):
        if name.endswith(".cdx.json") or name in ("depscan.cbom.json", "evidence.db"):
            os.unlink(os.path.join(str(bare), name))
    manifest_path = os.path.join(str(bare), "depscan.manifest.json")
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
    # The findings file stays: a diff input is read from it first, and a
    # scan whose crypto never ran holds no crypto findings in it either.
    diff = api.diff(str(bare), os.path.join(PROGRESS, "ecdh-added"))
    crypto = diff.document(limit=10)["crypto"]
    assert crypto["assessed"]["old"] is False
    assert any("did not run" in row["reason"] for row in crypto["notAssessed"])


# --- depscan crypto --since ----------------------------------------------------------


def test_since_shows_what_each_action_gained():
    from depscan.lib import crypto_diff

    current = _view(os.path.join(PROGRESS, "ecdh-added"))
    baseline = _view(os.path.join(PROGRESS, "baseline"))
    section = crypto_diff.section_for(baseline, current, [])
    actions = {
        action_id: {"added": 0, "removed": 0}
        for action_id in ("inventory", "tls", "ca", "resign", "update", "triage")
    }
    for use in section["added"]["uses"]:
        for action in use.get("actions") or ["inventory"]:
            if action in actions:
                actions[action]["added"] += 1
    assert actions["triage"]["added"] == 1
    assert actions["inventory"]["added"] == 4


def test_the_verb_applies_since_and_validates(tmp_path):
    import argparse

    from depscan.commands import crypto as crypto_verb
    from depscan.commands.crypto import register

    parser = argparse.ArgumentParser(prog="depscan")
    subparsers = parser.add_subparsers(dest="command")
    register(subparsers)
    args = parser.parse_args(
        [
            "crypto",
            os.path.join(PROGRESS, "ecdh-added"),
            "--since",
            os.path.join(PROGRESS, "baseline"),
            "--format",
            "json",
        ]
    )
    import contextlib
    import io

    with contextlib.redirect_stdout(io.StringIO()) as out:
        code = crypto_verb.run(args)
    assert code == 0
    document = json.loads(out.getvalue())
    schemas.validate("depscan-crypto", document)
    since = document["since"]
    assert since["available"] is True
    assert since["baseline"].endswith("baseline")
    assert since["actions"]["triage"]["added"] == 1
    assert since["movements"]["quantum-vulnerable-added"] == 1


def test_a_baseline_that_cannot_be_read_is_an_error(tmp_path):
    import argparse

    from depscan.commands import crypto as crypto_verb
    from depscan.commands.crypto import register

    parser = argparse.ArgumentParser(prog="depscan")
    subparsers = parser.add_subparsers(dest="command")
    register(subparsers)
    missing = tmp_path / "missing"
    args = parser.parse_args(
        ["crypto", os.path.join(PROGRESS, "ecdh-added"), "--since", str(missing)]
    )
    assert crypto_verb.run(args) == 1


# --- the roll-up ---------------------------------------------------------------------


@pytest.fixture
def three_projects(tmp_path):
    """Three scans of the same recording with their own owners, the way a
    portfolio's projects carry their ``[crypto]`` tables."""
    scans = []
    for index, owner in enumerate(("team-a", "team-b", "team-c"), start=1):
        target = _copy(os.path.join(PROGRESS, "baseline"), tmp_path / f"proj-{index}")
        manifest_path = os.path.join(str(target), "depscan.manifest.json")
        with open(manifest_path, encoding="utf-8") as handle:
            manifest = json.load(handle)
        manifest.setdefault("options", {})["crypto"] = {"owner": owner}
        with open(manifest_path, "w", encoding="utf-8") as handle:
            json.dump(manifest, handle)
        scans.append(str(target))
    return scans


def test_the_rollup_counts_per_project_and_owner(three_projects):
    from depscan.lib import crypto_rollup

    entries = [{"scanDir": scan_dir, "view": _view(scan_dir)} for scan_dir in three_projects]
    document = crypto_rollup.rollup(entries)
    document["policy"] = "nist-ir-8547"
    schemas.validate("depscan-crypto-rollup", document)
    assert len(document["projects"]) == 3
    counts = [project["actions"]["inventory"] for project in document["projects"]]
    assert len(set(counts)) == 1 and counts[0] > 0
    # The owners table is per project and owner; the same owner on three
    # projects is three rows with their own counts, never one summed row.
    owners = document["owners"]
    assert len(owners) == 3
    expected_owner = {"1": "team-a", "2": "team-b", "3": "team-c"}
    for row, scan_dir in zip(owners, three_projects):
        assert row["owner"] == expected_owner[scan_dir.rsplit("-", 1)[-1]]
        assert row["project"] == "example.com/progress"
        assert row["items"] > 0
    assert len({row["items"] for row in owners}) == 1
    assert "never summed" in document["note"]


def test_the_rollup_states_a_scan_without_crypto(tmp_path):
    from depscan.lib import crypto_rollup

    bare = _copy(os.path.join(PROGRESS, "baseline"), tmp_path / "bare")
    for name in os.listdir(str(bare)):
        if name.endswith(".cdx.json") or name in ("depscan.cbom.json", "evidence.db"):
            os.unlink(os.path.join(str(bare), name))
    manifest_path = os.path.join(str(bare), "depscan.manifest.json")
    with open(manifest_path, encoding="utf-8") as handle:
        manifest = json.load(handle)
    manifest["files"] = [
        entry
        for entry in manifest.get("files") or []
        if isinstance(entry, dict) and entry.get("role") not in ("bom", "cbom")
    ]
    with open(manifest_path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle)
    entries = [
        {"scanDir": str(bare), "view": _view(str(bare))},
        {
            "scanDir": os.path.join(PROGRESS, "ecdh-added"),
            "view": _view(os.path.join(PROGRESS, "ecdh-added")),
        },
    ]
    document = crypto_rollup.rollup(entries)
    document["policy"] = "nist-ir-8547"
    schemas.validate("depscan-crypto-rollup", document)
    assert document["projects"][0]["actions"]["inventory"] == 0
    assert document["projects"][0]["notAssessed"] or document["projects"][0]["emptyState"]
    assert document["projects"][1]["actions"]["inventory"] > 0


def test_the_verb_rolls_up_a_workspace_directory(tmp_path):
    import argparse
    import contextlib
    import io

    from depscan.commands import crypto as crypto_verb
    from depscan.commands.crypto import register

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    shutil.copytree(os.path.join(PROGRESS, "baseline"), workspace / "svc-a")
    shutil.copytree(os.path.join(PROGRESS, "tls-baseline"), workspace / "svc-b")
    parser = argparse.ArgumentParser(prog="depscan")
    subparsers = parser.add_subparsers(dest="command")
    register(subparsers)
    args = parser.parse_args(["crypto", str(workspace), "--format", "json"])
    with contextlib.redirect_stdout(io.StringIO()) as out:
        code = crypto_verb.run(args)
    assert code == 0
    document = json.loads(out.getvalue())
    schemas.validate("depscan-crypto-rollup", document)
    assert len(document["projects"]) == 2
    names = {project["project"] for project in document["projects"]}
    assert "example.com/progress" in names


# --- the CI gate recipe ---------------------------------------------------------------


_GATE_RECIPE = r"""
import json, sys
doc = json.load(open(sys.argv[1]))
crypto = doc.get("crypto") or {}
movements = crypto.get("movements") or {}
added_kex = [
    use for use in crypto.get("added", {}).get("uses", [])
    if (use.get("pqcClass") or "") == "quantum-vulnerable-key-establishment"
]
removed_hybrid = movements.get("hybrid-group-removed", 0)
if added_kex or removed_hybrid:
    for use in added_kex:
        print("new quantum-vulnerable key establishment:", use.get("name"), "at", use.get("file"))
    if removed_hybrid:
        print("hybrid group removed:", removed_hybrid)
    sys.exit(1)
print("crypto gate passed")
"""


def _run_recipe(old_scan, new_scan, workdir):
    """The documentation's recipe, run as its commands run in CI: a diff
    of the two scans, then the gate script over its JSON document."""
    from depscan.lib import scan_diff_render  # noqa: F401 - the import the recipe's first line needs is the CLI

    diff = api.diff(old_scan, new_scan)
    document = diff.document(limit=50)
    diff_file = workdir / "diff.json"
    diff_file.write_text(json.dumps(document), encoding="utf-8")
    completed = subprocess.run(
        [sys.executable, "-c", _GATE_RECIPE, str(diff_file)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    return completed


def test_the_gate_fails_on_a_new_quantum_vulnerable_key_exchange(tmp_path):
    completed = _run_recipe(
        os.path.join(PROGRESS, "baseline"),
        os.path.join(PROGRESS, "ecdh-added"),
        tmp_path,
    )
    assert completed.returncode == 1, completed.stdout + completed.stderr
    assert "x25519" in completed.stdout
    assert "main.go" in completed.stdout


def test_the_gate_passes_on_a_hybrid_group_addition(tmp_path):
    completed = _run_recipe(
        os.path.join(PROGRESS, "tls-baseline"),
        os.path.join(PROGRESS, "tls-hybrid"),
        tmp_path,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "crypto gate passed" in completed.stdout


def test_the_gate_fails_on_a_removed_hybrid_group(tmp_path):
    completed = _run_recipe(
        os.path.join(PROGRESS, "tls-hybrid"),
        os.path.join(PROGRESS, "tls-baseline"),
        tmp_path,
    )
    assert completed.returncode == 1, completed.stdout + completed.stderr
    assert "hybrid group removed" in completed.stdout
