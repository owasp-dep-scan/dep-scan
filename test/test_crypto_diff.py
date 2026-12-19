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

import csv
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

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
    # The certificate and the RSA-2048 public key it carries were both
    # re-issued; neither reads as a new quantum-vulnerable use.
    assert movements["re-issued"] == 2
    assert "quantum-vulnerable-added" not in movements
    assert "quantum-vulnerable-removed" not in movements
    assert section["added"]["count"] == 0 and section["removed"]["count"] == 0
    config = next(use for use in section["changed"]["uses"] if use.get("name") == "openssl.cnf")
    facts = {change["fact"]: change for change in config["changes"]}
    assert facts["configuredGroups"]["before"] == "x25519,secp256r1"
    assert facts["configuredGroups"]["after"].startswith("X25519MLKEM768")
    assert facts["configuredHybridPq"] == {
        "fact": "configuredHybridPq",
        "before": "false",
        "after": "true",
    }
    assert {use["after"]["kind"] for use in section["reIssued"]["uses"]} == {
        "certificate",
        "public-key",
    }
    for reissued in section["reIssued"]["uses"]:
        assert reissued["file"] == "certs/server.crt"
        assert reissued["before"]["identity"] != reissued["after"]["identity"]
        assert "fingerprint=" in reissued["before"]["identity"]


KEX = "quantum-vulnerable-key-establishment"


def _row(identity, file, line, project="p", kind="algorithm", symbol=None, **facts):
    """One migration-view row in the shape ``crypto_view`` builds."""
    location = {"file": file, "line": line}
    if symbol:
        location["symbol"] = symbol
    row = {
        "identity": identity,
        "name": identity,
        "kind": kind,
        "project": project,
        "locations": [location],
        "actions": ["inventory"],
        "pqcClass": None,
    }
    row.update(facts)
    return row


def _synthetic(*rows, deps=()):
    return {"assets": list(rows), "dependencies": list(deps)}


def test_a_use_whose_line_moved_is_the_same_use():
    old = _synthetic(_row("oid=1.3.101.110", "main.go", 10, symbol="ecdh.X25519", pqcClass=KEX))
    new = _synthetic(_row("oid=1.3.101.110", "main.go", 14, symbol="ecdh.X25519", pqcClass=KEX))
    section = crypto_diff.compare_views(old, new)
    assert section["matched"] == 1
    assert section["added"]["count"] == 0 and section["removed"]["count"] == 0
    assert "quantum-vulnerable-added" not in section["movements"]


def test_a_second_call_of_the_same_use_counts_once():
    old = _synthetic(_row("oid=h", "main.go", 9, symbol="sha256.Sum256"))
    new = _synthetic(
        _row("oid=h", "main.go", 9, symbol="sha256.Sum256"),
        _row("oid=h", "main.go", 40, symbol="sha256.Sum256"),
    )
    section = crypto_diff.compare_views(old, new)
    assert section["matched"] == 1
    assert [use["line"] for use in section["added"]["uses"]] == [40]
    # The same use in another file is another use.
    other = _synthetic(_row("oid=h", "util.go", 9, symbol="sha256.Sum256"))
    moved = crypto_diff.compare_views(old, other)
    assert moved["matched"] == 0
    assert moved["added"]["count"] == 1 and moved["removed"]["count"] == 1


def test_only_a_use_with_a_change_is_listed_as_changed():
    old = _synthetic(_row("a", "f", 1), _row("b", "f", 2, pqcClass="x"))
    new = _synthetic(_row("a", "f", 1), _row("b", "f", 2, pqcClass="y"))
    section = crypto_diff.compare_views(old, new)
    assert section["matched"] == 2
    assert [use["identity"] for use in section["changed"]["uses"]] == ["b"]
    assert crypto_diff.compare_views(old, old)["changed"]["count"] == 0


def test_a_diff_of_a_real_scan_against_itself_changes_nothing():
    for name in ("tls-baseline", "ecdh-added"):
        view = _view(os.path.join(PROGRESS, name))
        section = crypto_diff.compare_views(view, view)
        assert section["changed"]["count"] == 0
        assert section["added"]["count"] == 0 and section["removed"]["count"] == 0
        assert section["matched"] == len(view["assets"])


def test_the_real_tls_pair_lists_only_the_configuration_as_changed():
    section = crypto_diff.section_for(
        _view(os.path.join(PROGRESS, "tls-baseline")),
        _view(os.path.join(PROGRESS, "tls-hybrid")),
        [],
    )
    assert [use["name"] for use in section["changed"]["uses"]] == ["openssl.cnf"]
    assert all(use["changes"] for use in section["changed"]["uses"])


def test_the_same_use_in_two_projects_is_two_uses():
    old = _synthetic(_row("oid=1", "main.go", 10, project="a"))
    new = _synthetic(
        _row("oid=1", "main.go", 10, project="a"),
        _row("oid=1", "main.go", 10, project="b", pqcClass=KEX),
    )
    section = crypto_diff.compare_views(old, new)
    assert section["added"]["count"] == 1
    assert section["added"]["uses"][0]["project"] == "b"
    assert section["movements"]["quantum-vulnerable-added"] == 1


def test_a_library_that_turns_hybrid_in_one_project_is_stated_for_that_project():
    def dep(component, default, project):
        return {
            "component": component,
            "name": "x",
            "tlsDefault": default,
            "project": project,
            "actions": [],
        }

    old = _synthetic(
        deps=[dep("pkg:golang/x@1", "classical", "a"), dep("pkg:golang/x@1", "hybrid-pq", "b")]
    )
    new = _synthetic(
        deps=[dep("pkg:golang/x@2", "hybrid-pq", "a"), dep("pkg:golang/x@2", "hybrid-pq", "b")]
    )
    section = crypto_diff.compare_views(old, new)
    assert section["movements"]["hybrid-group-added"] == 1
    assert [use["project"] for use in section["changed"]["uses"]] == ["a"]


def _certificate(fingerprint, file="bundle.pem", line=None):
    return _row(
        f"fingerprint={fingerprint};kind=certificate",
        file,
        line,
        kind="certificate",
    )


def test_a_re_issued_key_pairs_like_a_certificate():
    def key(fingerprint):
        return _row(f"fingerprint={fingerprint};kind=public-key", "k.pem", None, kind="public-key")

    section = crypto_diff.compare_views(_synthetic(key("a")), _synthetic(key("b")))
    assert section["reIssued"]["count"] == 1
    assert section["added"]["count"] == 0 and section["removed"]["count"] == 0
    assert section["movements"]["re-issued"] == 1


def test_a_bundle_pairs_its_replaced_certificates_in_order():
    old = _synthetic(
        _certificate("A", line=1), _certificate("B", line=20), _certificate("C", line=40)
    )
    new = _synthetic(
        _certificate("A", line=1), _certificate("X", line=20), _certificate("Y", line=40)
    )
    section = crypto_diff.compare_views(old, new)
    pairs = [
        (use["before"]["identity"][12:13], use["after"]["identity"][12:13])
        for use in section["reIssued"]["uses"]
    ]
    assert pairs == [("B", "X"), ("C", "Y")]
    assert section["matched"] == 1


def test_a_certificate_in_another_file_is_not_re_issued():
    old = _synthetic(_certificate("A", file="one.pem"))
    new = _synthetic(_certificate("B", file="two.pem"))
    section = crypto_diff.compare_views(old, new)
    assert section["reIssued"]["count"] == 0
    assert section["added"]["count"] == 1 and section["removed"]["count"] == 1


def _protocol(groups, hybrid, line=10):
    return _row(
        "kind=protocol",
        "openssl.cnf",
        line,
        kind="protocol",
        configuredGroups=groups,
        configuredHybridPq=hybrid,
    )


@pytest.mark.parametrize(
    "new",
    [
        pytest.param(_synthetic(_protocol(None, None)), id="groups-line-deleted"),
        pytest.param(_synthetic(), id="protocol-row-gone"),
        pytest.param(_synthetic(_protocol("x25519", "false", line=12)), id="removed-and-moved"),
    ],
)
def test_a_removed_hybrid_group_is_named_however_it_went(new):
    old = _synthetic(_protocol("X25519MLKEM768,x25519", "true"))
    section = crypto_diff.compare_views(old, new)
    assert section["movements"]["hybrid-group-removed"] == 1


def test_a_hybrid_group_on_a_new_protocol_row_is_named_added():
    new = _synthetic(_protocol("X25519MLKEM768,x25519", "true"))
    section = crypto_diff.compare_views(_synthetic(), new)
    assert section["movements"]["hybrid-group-added"] == 1


def _section(old, new):
    return crypto_diff.section_for(
        _view(os.path.join(PROGRESS, old)), _view(os.path.join(PROGRESS, new)), []
    )


def test_real_scans_with_the_lines_shifted_match_use_for_use():
    # tls-moved is tls-baseline with four comment lines on top: every
    # recorded line moved and nothing else did.
    section = _section("tls-baseline", "tls-moved")
    assert section["matched"] == 8
    assert section["added"]["count"] == 0 and section["removed"]["count"] == 0
    assert section["changed"]["count"] == 0
    lines = {
        use["line"]
        for use in _view(os.path.join(PROGRESS, "tls-moved"))["assets"][0]["locations"]
        if use.get("line")
    }
    assert lines == {16}


@pytest.mark.parametrize(
    "new",
    ["tls-baseline", "tls-nogroups", "tls-nocnf", "tls-moved"],
)
def test_real_scans_name_a_removed_hybrid_group_however_it_went(new):
    # tls-baseline: the group is replaced by the classical pair; tls-nogroups:
    # the Groups line is deleted; tls-nocnf: the whole configuration file is
    # gone; tls-moved: the classical pair again, with every line shifted.
    section = _section("tls-hybrid", new)
    assert section["movements"]["hybrid-group-removed"] == 1


def test_a_hybrid_group_added_on_shifted_lines_is_named():
    section = _section("tls-baseline", "tls-hybrid-moved")
    assert section["movements"]["hybrid-group-added"] == 1
    assert section["added"]["count"] == 0


def test_a_deleted_configuration_file_lists_its_uses_as_removed():
    section = _section("tls-hybrid", "tls-nocnf")
    assert section["removed"]["count"] == 4
    assert {use["file"] for use in section["removed"]["uses"]} == {"openssl.cnf"}


def _without_crypto_files(scan, target):
    """A copy of a recorded scan whose crypto records are gone but whose
    manifest still says the crypto analysis assessed the language."""
    copy = _copy(scan, target)
    for name in os.listdir(str(copy)):
        if name.endswith(".cdx.json") or name in ("depscan.cbom.json", "evidence.db"):
            os.unlink(os.path.join(str(copy), name))
    manifest_path = os.path.join(str(copy), "depscan.manifest.json")
    with open(manifest_path, encoding="utf-8") as handle:
        manifest = json.load(handle)
    manifest["files"] = [
        entry
        for entry in manifest.get("files") or []
        if isinstance(entry, dict) and entry.get("role") not in ("bom", "cbom")
    ]
    with open(manifest_path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle)
    return str(copy)


def _assessed_empty(scan, target):
    """A copy of a recorded scan that assessed Go and recorded no
    cryptographic asset. The tools never write this case for a tree of
    their own: cdxgen records nothing for a Go module that uses no crypto,
    and golem then reports no crypto section, so the language reads as not
    assessed (a recorded run over such a tree showed it). The manifest of
    the copy is therefore edited to say what an assessed language with no
    asset would say: zero counts and ``noneFound``."""
    copy = _without_crypto_files(scan, target)
    manifest_path = os.path.join(copy, "depscan.manifest.json")
    with open(manifest_path, encoding="utf-8") as handle:
        manifest = json.load(handle)
    for entry in manifest["analyzers"]:
        if entry.get("name") != "crypto":
            continue
        for block in entry["run"]["coverage"]["languages"].values():
            block["noneFound"] = True
            block["counts"] = {producer: 0 for producer in block["counts"]}
        for producer in entry["run"]["producers"].values():
            producer["recordCount"] = 0
            producer["languageCounts"] = {language: 0 for language in producer["languageCounts"]}
    with open(manifest_path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle)
    return copy


def test_a_scan_whose_records_name_assets_but_whose_boms_are_gone_is_not_assessed(tmp_path):
    gone = _without_crypto_files(os.path.join(PROGRESS, "baseline"), tmp_path / "gone")
    view = _view(gone)
    # The view's own statement agrees with its coverage block: the records
    # counted assets, so it cannot call the inventory an assessed empty one.
    assert view["coverage"]["go"]["noneFound"] is False
    assert "not assessed" in view["emptyState"]
    assert "assessed empty inventory" not in view["emptyState"]
    assert "no cryptographic assets were found" not in view["emptyState"]
    for old, new in (
        (os.path.join(PROGRESS, "baseline"), gone),
        (gone, os.path.join(PROGRESS, "ecdh-added")),
    ):
        crypto = api.diff(old, new).document(limit=10)["crypto"]
        side = "new" if new == gone else "old"
        assert crypto["assessed"][side] is False
        assert any(row["side"] == side for row in crypto["notAssessed"])
        assert crypto["added"]["count"] == crypto["removed"]["count"] == 0
        # Reading the gone side as empty would have called these new.
        assert "quantum-vulnerable-added" not in crypto["movements"]
        since = _since_document(new, old)["since"]
        assert since["available"] is False
        assert since["assessed"] == {
            "baseline": crypto["assessed"]["old"],
            "current": crypto["assessed"]["new"],
        }
        assert since["added"]["count"] == 0
        assert "not assessed" in since["reason"]


def test_a_scan_that_assessed_and_found_no_crypto_is_an_empty_inventory(tmp_path):
    emptied = _assessed_empty(os.path.join(PROGRESS, "baseline"), tmp_path / "emptied")
    # The view of the copy states the empty inventory in those words.
    assert "assessed empty inventory" in _view(emptied)["emptyState"]
    crypto = api.diff(os.path.join(PROGRESS, "baseline"), emptied).document(limit=10)["crypto"]
    assert crypto["assessed"] == {"old": True, "new": True}
    assert crypto["notAssessed"] == []
    assert crypto["matched"] == 0
    # The use and the two readiness rows (the module and the standard
    # library) the baseline carried are all removed.
    assert crypto["removed"]["count"] == 3
    assert {use["name"] for use in crypto["removed"]["uses"]} == {
        "SHA-256",
        "example.com/progress",
        "stdlib",
    }


def test_the_removal_of_every_hybrid_group_shows_against_an_empty_inventory(tmp_path):
    # Hybrid configured in the old scan, an assessed empty inventory in the
    # new one: the removal is named, not hidden behind a not-assessed row.
    old = _view(os.path.join(PROGRESS, "tls-hybrid"))
    empty_new = crypto_view.view(
        [],
        [],
        {
            "analyzers": [
                {
                    "name": "crypto",
                    "status": "completed",
                    "run": {"coverage": {"languages": {"go": {"status": "assessed"}}}},
                }
            ]
        },
    )
    assert "assessed empty inventory" in empty_new["emptyState"]
    section = crypto_diff.section_for(old, crypto_diff.side_view(empty_new, "new")[0], [])
    assert section["assessed"]["new"] is True
    assert section["movements"]["hybrid-group-removed"] == 1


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
    # The recorded tree gained an X25519 exchange and its shared secret
    # (a secret and a shared-secret record at the same call); the SHA-256
    # use moved from line 9 to line 23 and is the same use.
    assert crypto["matched"] == 1
    assert crypto["added"]["count"] == crypto["added"]["returned"] == 3
    assert crypto["removed"]["count"] == 0
    assert "SHA-256" not in {use["name"] for use in crypto["added"]["uses"]}
    # The limit caps the lists, and the count beside them is the full one.
    tight = diff.document(limit=1)
    assert tight["crypto"]["added"]["returned"] == 1
    assert tight["crypto"]["added"]["count"] == 3


def test_the_diff_renders_the_section_in_text_and_markdown():
    diff = api.diff(os.path.join(PROGRESS, "tls-baseline"), os.path.join(PROGRESS, "tls-hybrid"))
    document = diff.document(limit=10)
    from depscan.lib import scan_diff_render

    text = scan_diff_render.render_text(document)
    assert "Crypto inventory" in text
    assert "hybrid group added" in text
    assert "key or certificate re-issued" in text
    markdown = scan_diff_render.render_markdown(document)
    assert "Crypto: reIssued (2)" in markdown
    schemas.validate("depscan-diff", document)


def test_every_movement_the_readiness_rows_state_has_a_label():
    from depscan.lib import scan_diff_render
    from depscan.lib.why_render import text_of

    with open(os.path.join(READY, "go-1.22", "go-1.22.cbom.json"), encoding="utf-8") as handle:
        old = crypto_view.view([], [], None, documents=[json.load(handle)])
    with open(os.path.join(READY, "go-1.24", "go-1.24.cbom.json"), encoding="utf-8") as handle:
        new = crypto_view.view([], [], None, documents=[json.load(handle)])
    section = crypto_diff.section_for(old, new, [])
    assert "library-ready" in section["movements"]
    for name in section["movements"]:
        assert name in scan_diff_render.MOVEMENT_LABELS, name
    assert "library-regressed" in scan_diff_render.MOVEMENT_LABELS
    text = text_of("crypto", scan_diff_render._crypto_sections(section))
    assert "library reached its first post-quantum version" in text


def test_a_removed_use_with_a_hybrid_group_prints_its_movement():
    from depscan.lib import scan_diff_render

    diff = api.diff(_progress("tls-hybrid"), _progress("tls-nocnf"))
    text = scan_diff_render.render_text(diff.document(limit=10))
    assert "hybrid group removed" in text
    assert "openssl.cnf" in text


def test_a_pair_read_with_and_without_an_evidence_store_states_the_gap(tmp_path):
    bare = _copy(_progress("tls-hybrid"), tmp_path / "no-store")
    os.unlink(os.path.join(str(bare), "evidence.db"))
    # The same tree read from the BOM documents alone yields different
    # rows, which is what the section has to say instead of comparing in silence.
    assert len(_view(str(bare))["assets"]) != len(_view(_progress("tls-hybrid"))["assets"])
    crypto = api.diff(_progress("tls-baseline"), str(bare)).document(limit=10)["crypto"]
    assert crypto["assessed"] == {"old": True, "new": True}
    assert [row["side"] for row in crypto["notAssessed"]] == ["both"]
    assert "evidence store" in crypto["notAssessed"][0]["reason"]
    same = api.diff(_progress("tls-baseline"), _progress("tls-hybrid")).document(limit=10)
    assert same["crypto"]["notAssessed"] == []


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
    assert actions["inventory"]["added"] == 3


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


def _since_document(current, baseline):
    """The view the ``depscan crypto --since`` verb writes as JSON."""
    import argparse
    import contextlib
    import io

    from depscan.commands import crypto as crypto_verb
    from depscan.commands.crypto import register

    parser = argparse.ArgumentParser(prog="depscan")
    subparsers = parser.add_subparsers(dest="command")
    register(subparsers)
    args = parser.parse_args(["crypto", current, "--since", baseline, "--format", "json"])
    with contextlib.redirect_stdout(io.StringIO()) as out:
        assert crypto_verb.run(args) == 0
    return json.loads(out.getvalue())


def _printed(printer, document):
    import io

    from rich.console import Console

    buffer = io.StringIO()
    printer(document, Console(file=buffer, width=400, color_system=None))
    return " ".join(buffer.getvalue().split())


def test_since_states_the_comparison_on_every_surface():
    document = _since_document(
        os.path.join(PROGRESS, "ecdh-added"), os.path.join(PROGRESS, "baseline")
    )
    schemas.validate("depscan-crypto", document)
    line = crypto_view.since_line(document)
    assert line is not None
    assert "not available" not in line and "not assessed" not in line
    assert line.endswith(
        "3 added, 0 removed, 0 changed, 0 re-issued, 1 unchanged or moved; "
        "per action: inventory +3 -0, triage +1 -0; movements: new quantum-vulnerable use 1"
    ), line
    assert os.path.join(PROGRESS, "baseline") in line
    # The console short form, the tables, the HTML and MCP form and the
    # CSV column all carry the same statement.
    assert line in _printed(crypto_view.print_short_form, document)
    assert line in _printed(crypto_view.print_tables, document)
    assert crypto_view.html_view(document)["since"] == line
    rows = list(csv.DictReader(io.StringIO(crypto_view.export_csv(document))))
    assert rows and {row["since"] for row in rows} == {line}


def test_since_with_a_baseline_that_never_ran_crypto_is_not_assessed(tmp_path):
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
    document = _since_document(os.path.join(PROGRESS, "ecdh-added"), str(bare))
    schemas.validate("depscan-crypto", document)
    since = document["since"]
    assert since["available"] is False
    assert since["assessed"] == {"baseline": False, "current": True}
    assert since["matched"] is None
    assert since["added"]["count"] == 0
    assert "did not run" in since["reason"]
    assert any(row["side"] == "baseline" for row in since["notAssessed"])
    assert "quantum-vulnerable-added" not in since["movements"]
    line = crypto_view.since_line(document)
    assert line is not None and "not assessed" in line


def test_since_against_an_assessed_empty_baseline_shows_what_the_scan_gained(tmp_path):
    emptied = _assessed_empty(os.path.join(PROGRESS, "baseline"), tmp_path / "emptied")
    document = _since_document(os.path.join(PROGRESS, "ecdh-added"), emptied)
    since = document["since"]
    assert since["available"] is True
    assert since["matched"] == 0
    assert since["added"]["count"] == 6
    assert since["movements"]["quantum-vulnerable-added"] == 1


def test_since_removals_show_when_the_scan_lost_all_its_crypto(tmp_path):
    emptied = _assessed_empty(os.path.join(PROGRESS, "baseline"), tmp_path / "emptied")
    document = _since_document(emptied, os.path.join(PROGRESS, "baseline"))
    since = document["since"]
    assert since["available"] is True
    assert since["removed"]["count"] == 3
    assert since["actions"]["inventory"]["removed"] == 1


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


def _crypto_args(*argv):
    import argparse

    from depscan.commands.crypto import register

    parser = argparse.ArgumentParser(prog="depscan")
    subparsers = parser.add_subparsers(dest="command")
    register(subparsers)
    return parser.parse_args(["crypto", *argv])


def _crypto_output(*argv):
    import contextlib
    import io

    from depscan.commands import crypto as crypto_verb

    with contextlib.redirect_stdout(io.StringIO()) as out:
        code = crypto_verb.run(_crypto_args(*argv))
    return code, out.getvalue()


def test_several_scan_directories_refuse_plan_and_action_instead_of_ignoring_them():
    scans = [os.path.join(PROGRESS, "tls-baseline"), os.path.join(PROGRESS, "tls-hybrid")]
    for flags in (["--plan"], ["--action", "tls"]):
        code, out = _crypto_output(*scans, *flags, "--format", "json")
        assert code == 2, flags
        assert "projects" not in json.loads(out)
    # The roll-up itself still answers when nothing narrows it.
    code, out = _crypto_output(*scans, "--format", "json")
    assert code == 0 and len(json.loads(out)["projects"]) == 2


def test_a_workspace_with_one_scan_rolls_up_like_a_workspace_with_two(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    shutil.copytree(os.path.join(PROGRESS, "tls-hybrid"), workspace / "svc-a")
    code, out = _crypto_output(str(workspace), "--format", "json")
    assert code == 0
    document = json.loads(out)
    schemas.validate("depscan-crypto-rollup", document)
    assert len(document["projects"]) == 1
    assert document["projects"][0]["scanDir"].endswith("svc-a")
    # A directory that is itself a scan is still the single-scan view.
    code, out = _crypto_output(str(workspace / "svc-a"), "--format", "json")
    assert code == 0 and "assets" in json.loads(out)
    # And a workspace of one refuses what a roll-up refuses.
    code, _ = _crypto_output(str(workspace), "--since", str(workspace / "svc-a"))
    assert code == 2
    # The refusal names what was given, not "1 scan directories were given".
    for flags, wanted in (
        (["--plan"], "the plan is built from one scan"),
        (["--since", str(workspace / "svc-a")], "--since and --export read one scan directory"),
        (["--action", "tls"], "--action reads one scan directory"),
    ):
        code, out = _crypto_output(str(workspace), *flags, "--format", "json")
        assert code == 2
        message = json.dumps(json.loads(out))
        assert wanted in message, flags
        assert "is a workspace directory that holds 1 scan directory" in message, flags
        assert "scan directories were given" not in message, flags
    two = [os.path.join(PROGRESS, "tls-baseline"), os.path.join(PROGRESS, "tls-hybrid")]
    code, out = _crypto_output(*two, "--plan", "--format", "json")
    assert code == 2 and "2 scan directories were given" in out


def test_the_console_rollup_honours_limit_and_says_what_it_left_out(tmp_path):
    scans = [
        os.path.join(PROGRESS, "tls-baseline"),
        os.path.join(PROGRESS, "tls-hybrid"),
        os.path.join(PROGRESS, "baseline"),
    ]
    cut = tmp_path / "cut.txt"
    code, _ = _crypto_output(*scans, "--limit", "1", "--out", str(cut))
    assert code == 0
    text = cut.read_text(encoding="utf-8")
    assert "2 more project(s) not shown (--limit 1)" in text
    whole = tmp_path / "whole.txt"
    code, _ = _crypto_output(*scans, "--out", str(whole))
    assert code == 0 and "not shown" not in whole.read_text(encoding="utf-8")
    # The JSON document is never cut.
    code, out = _crypto_output(*scans, "--limit", "1", "--format", "json")
    assert code == 0 and len(json.loads(out)["projects"]) == 3


def _decided(tmp_path, scan, name, decisions):
    """A copy of a recorded scan and a decisions file written by
    ``depscan triage set`` for the findings the recording holds."""
    target = _copy(scan, tmp_path / name)
    decisions_file = tmp_path / f"{name}-decisions.toml"
    for finding, extra in decisions:
        completed = subprocess.run(
            [
                sys.executable,
                "-c",
                "from depscan.cli import main; main()",
                "triage",
                "set",
                finding,
                "--state",
                "in_triage",
                "--author",
                "alice",
                "--decisions",
                str(decisions_file),
                *extra,
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert completed.returncode == 0, completed.stdout + completed.stderr
    return str(target), str(decisions_file)


_KEX_FINDING = "dsf1:5535d64550d0d2de984847016e36512bb56f71ad0e339ed1f5dc1223b79ed7f2"
_CA_FINDING = "dsf1:3d3c1244bfffad7b5a9ceb9fec4f72e9165ecfc3a4328c8675e76a6ebe6c99f5"


def test_the_rollup_names_the_overdue_item_and_the_owners_decisions_carry(tmp_path, monkeypatch):
    from depscan.lib import crypto_rollup

    scan, decisions = _decided(
        tmp_path,
        os.path.join(PROGRESS, "tls-hybrid"),
        "decided",
        [
            (_KEX_FINDING, ["--owner", "netops", "--due", "2020-01-01T00:00:00Z"]),
            (_CA_FINDING, ["--owner", "pki", "--due", "2999-01-01T00:00:00Z"]),
        ],
    )
    # Without the decisions the same scan has no open item: the control
    # that the next assertions read the decisions and nothing else.
    undecided = crypto_rollup.rollup([{"scanDir": scan, "view": _view(scan)}])
    assert undecided["projects"][0]["oldestOpen"] is None
    # The recording holds both findings the decisions name; the view
    # carries each decision's owner and due date onto the rows.
    monkeypatch.setenv("DEPSCAN_DECISIONS", decisions)
    code, out = _crypto_output(scan, os.path.join(PROGRESS, "ecdh-added"), "--format", "json")
    assert code == 0
    document = json.loads(out)
    schemas.validate("depscan-crypto-rollup", document)
    decided = document["projects"][0]
    # The decision due in 2999 is open too, but the overdue one leads.
    assert decided["oldestOpen"]["due"] == "2020-01-01T00:00:00Z"
    assert decided["oldestOpen"]["overdue"] is True
    assert decided["oldestOpen"]["owner"] == "netops"
    assert decided["owners"] == {"netops": 1, "pki": 1}
    assert document["projects"][1]["oldestOpen"] is None
    assert {(row["owner"], row["items"]) for row in document["owners"]} == {
        ("netops", 1),
        ("pki", 1),
    }


def test_the_rollup_names_the_earliest_open_item_when_none_is_overdue(tmp_path, monkeypatch):
    scan, decisions = _decided(
        tmp_path,
        os.path.join(PROGRESS, "tls-hybrid"),
        "open",
        [
            (_KEX_FINDING, ["--owner", "netops", "--due", "2999-06-01T00:00:00Z"]),
            (_CA_FINDING, ["--owner", "pki", "--due", "2998-01-01T00:00:00Z"]),
        ],
    )
    monkeypatch.setenv("DEPSCAN_DECISIONS", decisions)
    code, out = _crypto_output(scan, os.path.join(PROGRESS, "ecdh-added"), "--format", "json")
    assert code == 0
    oldest = json.loads(out)["projects"][0]["oldestOpen"]
    assert oldest["due"] == "2998-01-01T00:00:00Z"
    assert oldest["overdue"] is False
    assert oldest["owner"] == "pki"


# --- the CI gate recipe ---------------------------------------------------------------

DOCS = os.path.join(
    os.path.dirname(__file__), "..", "documentation", "docs", "targets", "crypto.mdx"
)


def _recipe_blocks():
    """The recipe's shell lines and the gate script, extracted from the
    documentation page that publishes them, so the page and the test cannot
    drift: the first ``bash`` block and the first ``python`` block under
    the gate's heading."""
    with open(DOCS, encoding="utf-8") as handle:
        text = handle.read()
    section = text[text.index("### A gate for the crypto inventory") :]
    section = section[: section.index("\n## ")]
    blocks = {}
    for language in ("bash", "python"):
        start = section.index("```" + language + "\n") + len(language) + 4
        blocks[language] = section[start : section.index("\n```", start) + 1]
    return blocks["bash"], blocks["python"]


needs_bash = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None,
    reason="the documented recipe is a bash script run on Linux and macOS runners",
)


class RecipeRun(NamedTuple):
    returncode: int
    stdout: str
    stderr: str
    reports: Path


def _run_recipe(tmp_path, old_scan, new_scan, shell_flags=()):
    """Run the documentation's recipe as written, through the CLI: the
    scan line is the one command replaced (by placing the recorded scan
    where the scan would write it), and everything after it runs
    unchanged with ``depscan`` and ``python3`` on the path."""
    recipe, gate = _recipe_blocks()
    lines = recipe.splitlines()
    assert lines[0].startswith("depscan scan ./my-service --profile research --checks crypto -o")
    assert not any(line.startswith("depscan scan") for line in lines[1:])
    work = tmp_path / "ci"
    reports = work / "reports"
    (work / "scripts").mkdir(parents=True)
    (work / "scripts" / "crypto-gate.py").write_text(gate, encoding="utf-8")
    reports.mkdir()
    if old_scan:
        shutil.copytree(old_scan, reports / "baseline")
    shutil.copytree(new_scan, reports / "new")
    shim = tmp_path / "bin"
    shim.mkdir()
    for name, body in (
        ("depscan", f'exec "{sys.executable}" -c "from depscan.cli import main; main()" "$@"'),
        ("python3", f'exec "{sys.executable}" "$@"'),
    ):
        path = shim / name
        path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
        path.chmod(0o755)
    script = "\n".join(lines[1:]) + "\n"
    env = dict(os.environ, REPORTS=str(reports), PATH=f"{shim}{os.pathsep}{os.environ['PATH']}")
    completed = subprocess.run(
        ["bash", *shell_flags, "-c", script],
        cwd=str(work),
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    return RecipeRun(completed.returncode, completed.stdout, completed.stderr, reports)


def _progress(name):
    return os.path.join(PROGRESS, name)


@needs_bash
@pytest.mark.parametrize("shell_flags", [(), ("-e",)])
def test_the_recipe_fails_on_a_new_quantum_vulnerable_key_exchange(tmp_path, shell_flags):
    completed = _run_recipe(tmp_path, _progress("baseline"), _progress("ecdh-added"), shell_flags)
    assert completed.returncode == 1, completed.stdout + completed.stderr
    assert "x25519" in completed.stdout and "main.go" in completed.stdout
    # The baseline is kept for the next run: the failed scan never replaced it.
    assert (completed.reports / "new").is_dir()
    with open(_progress("baseline") + "/depscan.cbom.json", encoding="utf-8") as handle:
        recorded = handle.read()
    assert (completed.reports / "baseline" / "depscan.cbom.json").read_text() == recorded


@needs_bash
def test_the_recipe_passes_on_a_hybrid_group_addition_and_keeps_the_new_baseline(tmp_path):
    completed = _run_recipe(tmp_path, _progress("tls-baseline"), _progress("tls-hybrid"))
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "crypto gate passed" in completed.stdout
    assert not (completed.reports / "new").exists()
    assert "X25519MLKEM768" in (completed.reports / "baseline" / "depscan.cbom.json").read_text()


@needs_bash
def test_the_recipe_passes_when_only_the_lines_moved(tmp_path):
    completed = _run_recipe(tmp_path, _progress("tls-baseline"), _progress("tls-moved"))
    assert completed.returncode == 0, completed.stdout + completed.stderr


@needs_bash
@pytest.mark.parametrize(
    "new_scan",
    ["tls-baseline", "tls-nogroups", "tls-nocnf", "tls-moved"],
)
def test_the_recipe_fails_on_a_removed_hybrid_group_however_it_went(tmp_path, new_scan):
    completed = _run_recipe(tmp_path, _progress("tls-hybrid"), _progress(new_scan))
    assert completed.returncode == 1, completed.stdout + completed.stderr
    assert "hybrid group removed" in completed.stdout
    assert (completed.reports / "new").is_dir()


@needs_bash
def test_the_recipe_refuses_to_pass_when_the_new_scan_has_no_crypto_inventory(tmp_path):
    bare = _copy(_progress("tls-hybrid"), tmp_path / "bare")
    for name in os.listdir(str(bare)):
        if name.endswith(".cdx.json") or name in ("depscan.cbom.json", "evidence.db"):
            os.unlink(os.path.join(str(bare), name))
    completed = _run_recipe(tmp_path, _progress("tls-hybrid"), str(bare))
    assert completed.returncode == 1, completed.stdout + completed.stderr
    assert "the crypto inventories could not be compared" in completed.stdout
    assert "no language is recorded as assessed" in completed.stdout
    assert "crypto gate passed" not in completed.stdout


@needs_bash
def test_the_recipe_fails_when_the_diff_cannot_run(tmp_path):
    completed = _run_recipe(tmp_path, None, _progress("tls-hybrid"))
    assert completed.returncode == 1, completed.stdout + completed.stderr
    assert "crypto gate passed" not in completed.stdout
    assert (completed.reports / "new").is_dir()


def _gate(tmp_path, diff_document):
    _, gate = _recipe_blocks()
    script = tmp_path / "crypto-gate.py"
    script.write_text(gate, encoding="utf-8")
    diff_file = tmp_path / "diff.json"
    diff_file.write_text(json.dumps(diff_document), encoding="utf-8")
    return subprocess.run(
        [sys.executable, str(script), str(diff_file)],
        capture_output=True,
        text=True,
        timeout=60,
    )


def _crypto_section(**overrides):
    empty = {"count": 0, "returned": 0, "uses": []}
    section = {
        "assessed": {"old": True, "new": True},
        "notAssessed": [],
        "added": empty,
        "removed": empty,
        "changed": empty,
        "reIssued": empty,
        "movements": {},
    }
    section.update(overrides)
    return {"crypto": section}


def test_the_gate_script_passes_a_clean_assessed_diff_and_fails_a_list_cut_short(tmp_path):
    assert _gate(tmp_path, _crypto_section()).returncode == 0
    # 61 uses were added, 50 are listed and the key exchange is the 61st:
    # the script must not read the listing as the whole diff.
    uses = [{"name": f"h{n}", "pqcClass": None, "file": "f.go"} for n in range(50)]
    cut = _crypto_section(added={"count": 61, "returned": 50, "uses": uses})
    completed = _gate(tmp_path, cut)
    assert completed.returncode == 1
    assert "cut short (50 of 61)" in completed.stdout


def test_the_gate_script_fails_on_a_document_without_a_crypto_section(tmp_path):
    assert _gate(tmp_path, {}).returncode == 1
    assert _gate(tmp_path, {"crypto": {"assessed": {"old": True, "new": False}}}).returncode == 1


def test_the_recipe_asks_for_every_use_so_no_list_is_cut_short():
    recipe, _ = _recipe_blocks()
    assert "--limit 0" in recipe


# --- the documents validate for every recorded pair ------------------------------------


def _progress_scans():
    return sorted(
        name for name in os.listdir(PROGRESS) if os.path.isdir(os.path.join(PROGRESS, name))
    )


def test_the_recorded_progress_scans_are_the_nine_the_pair_check_covers():
    assert len(_progress_scans()) == 9


def test_every_ordered_pair_of_recorded_scans_validates_as_a_diff_and_as_since():
    """The diff document and the ``--since`` view are checked against their
    schemas for each ordered pair of recorded scans, so the schema and the
    shape the code emits cannot drift apart again (a re-issued key or
    certificate has no identity of its own, for one)."""
    names = _progress_scans()
    reissued_seen = 0
    for old in names:
        for new in names:
            if old == new:
                continue
            old_dir, new_dir = os.path.join(PROGRESS, old), os.path.join(PROGRESS, new)
            document = api.diff(old_dir, new_dir).document(limit=None)
            try:
                schemas.validate("depscan-diff", document)
            except ValueError as exc:
                raise AssertionError(f"diff {old} -> {new}: {exc}") from exc
            reissued_seen += document["crypto"]["reIssued"]["count"]
            since = _since_document(new_dir, old_dir)
            try:
                schemas.validate("depscan-crypto", since)
            except ValueError as exc:
                raise AssertionError(f"since {old} -> {new}: {exc}") from exc
            assert since["since"]["reIssued"]["count"] == document["crypto"]["reIssued"]["count"]
    # Positive control: the tls pair re-issues a certificate and its public
    # key, so the re-issued rows were validated and not skipped.
    assert reissued_seen >= 2


# --- the two entry points agree --------------------------------------------------------


def _agreement_cases(tmp_path):
    no_store = _copy(_progress("tls-hybrid"), tmp_path / "no-store")
    os.unlink(os.path.join(str(no_store), "evidence.db"))
    gone = _without_crypto_files(_progress("baseline"), tmp_path / "gone")
    empty = _assessed_empty(_progress("baseline"), tmp_path / "empty")
    return [
        (_progress("tls-baseline"), _progress("tls-hybrid")),
        (_progress("tls-baseline"), str(no_store)),
        (str(no_store), _progress("tls-baseline")),
        (_progress("baseline"), gone),
        (gone, _progress("ecdh-added")),
        (_progress("baseline"), empty),
        (empty, _progress("ecdh-added")),
    ]


def test_since_and_diff_agree_on_what_each_side_was(tmp_path):
    for old, new in _agreement_cases(tmp_path):
        crypto = api.diff(old, new).document(limit=None)["crypto"]
        since = _since_document(new, old)["since"]
        label = f"{os.path.basename(old)} -> {os.path.basename(new)}"
        assert since["assessed"] == {
            "baseline": crypto["assessed"]["old"],
            "current": crypto["assessed"]["new"],
        }, label
        assert since["available"] is (crypto["assessed"]["old"] and crypto["assessed"]["new"])
        assert len(since["notAssessed"]) == len(crypto["notAssessed"]), label
        assert [row["side"] == "both" for row in since["notAssessed"]] == [
            row["side"] == "both" for row in crypto["notAssessed"]
        ], label
        for name in ("added", "removed", "changed", "reIssued"):
            assert since[name]["count"] == crypto[name]["count"], f"{label}: {name}"
        assert since["movements"] == crypto["movements"], label
        assert since["matched"] == crypto["matched"], label


def test_since_states_a_pair_read_with_and_without_an_evidence_store(tmp_path):
    no_store = _copy(_progress("tls-hybrid"), tmp_path / "no-store")
    os.unlink(os.path.join(str(no_store), "evidence.db"))
    document = _since_document(str(no_store), _progress("tls-baseline"))
    schemas.validate("depscan-crypto", document)
    since = document["since"]
    assert [row["side"] for row in since["notAssessed"]] == ["both"]
    assert "evidence store" in since["notAssessed"][0]["reason"]
    # Both sides were read, so the comparison was made; the line carries the caveat.
    assert since["available"] is True
    line = crypto_view.since_line(document)
    assert line is not None and "read in different ways" in line
    clean = _since_document(_progress("tls-hybrid"), _progress("tls-baseline"))["since"]
    assert clean["notAssessed"] == []


# --- a post-quantum key or certificate replaced by a classical one ------------------------


def test_a_post_quantum_certificate_replaced_by_an_rsa_one_is_a_regression_not_a_re_issue():
    # tls-pqcert holds an ML-DSA-65 certificate at certs/server.crt, which
    # the tls-baseline tree replaces with an RSA-2048 one at the same path.
    crypto = api.diff(_progress("tls-pqcert"), _progress("tls-baseline")).document(limit=None)[
        "crypto"
    ]
    assert crypto["reIssued"]["count"] == 0
    assert crypto["movements"]["post-quantum-regressed"] == 2
    assert crypto["movements"]["quantum-vulnerable-added"] >= 1
    regressed = {
        use["kind"]
        for use in crypto["added"]["uses"]
        if "post-quantum-regressed" in (use.get("movements") or [])
    }
    assert regressed == {"certificate", "public-key"}
    assert {use["name"] for use in crypto["removed"]["uses"]} >= {"ML-DSA-65"}
    # The other way round the classical certificate is re-issued as a post-quantum one.
    forward = api.diff(_progress("tls-baseline"), _progress("tls-pqcert")).document(limit=None)
    assert forward["crypto"]["reIssued"]["count"] == 2
    assert "post-quantum-regressed" not in forward["crypto"]["movements"]


def test_since_names_the_regression_too():
    document = _since_document(_progress("tls-baseline"), _progress("tls-pqcert"))
    assert document["since"]["movements"].get("post-quantum-regressed") == 2
    assert document["since"]["reIssued"]["count"] == 0
    schemas.validate("depscan-crypto", document)


@needs_bash
def test_the_recipe_fails_on_a_post_quantum_certificate_replaced_by_a_classical_one(tmp_path):
    completed = _run_recipe(tmp_path, _progress("tls-pqcert"), _progress("tls-baseline"))
    assert completed.returncode == 1, completed.stdout + completed.stderr
    assert "post-quantum key or certificate replaced by a quantum-vulnerable one" in (
        completed.stdout
    )
    assert "crypto gate passed" not in completed.stdout
    # The baseline stays the old scan: a scan that failed the gate never replaces it.
    assert (completed.reports / "new").is_dir()


@needs_bash
def test_the_recipe_passes_on_a_classical_certificate_replaced_by_a_post_quantum_one(tmp_path):
    completed = _run_recipe(tmp_path, _progress("tls-baseline"), _progress("tls-pqcert"))
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "crypto gate passed" in completed.stdout


def test_a_matched_use_whose_class_turned_quantum_vulnerable_is_a_regression():
    # Hand-built: a class that moves on a use with one identity needs two
    # versions of the producer's class table, which no recorded scan holds.
    old = _synthetic(
        _row("oid=9", "keys/a.pem", None, kind="public-key", pqcClass="below-minimum-strength"),
        _row("oid=8", "keys/b.pem", None, kind="public-key", pqcClass="quantum-resistant"),
    )
    new = _synthetic(
        _row(
            "oid=9", "keys/a.pem", None, kind="public-key", pqcClass="quantum-vulnerable-signature"
        ),
        _row(
            "oid=8", "keys/b.pem", None, kind="public-key", pqcClass="quantum-vulnerable-signature"
        ),
    )
    section = crypto_diff.compare_views(old, new)
    by_identity = {use["identity"]: use for use in section["changed"]["uses"]}
    # Below-minimum-strength was already a class to migrate away from.
    assert "post-quantum-regressed" not in by_identity["oid=9"]["movements"]
    assert "post-quantum-regressed" in by_identity["oid=8"]["movements"]
    assert section["movements"]["post-quantum-regressed"] == 1


def test_the_since_line_does_not_count_a_changed_use_as_unchanged():
    document = _since_document(_progress("tls-hybrid"), _progress("tls-baseline"))
    since = document["since"]
    # Six uses matched and one of them (the protocol row) changed.
    assert since["matched"] == 6
    assert [use["name"] for use in since["changed"]["uses"]] == ["openssl.cnf"]
    line = crypto_view.since_line(document)
    assert line is not None and "1 changed" in line and ", 5 unchanged or moved" in line, line


def test_every_recorded_progress_manifest_names_the_files_as_kept():
    import hashlib

    directories = [os.path.join(PROGRESS, name) for name in _progress_scans()]
    directories.append(os.path.join(os.path.dirname(__file__), "data", "crypto-vdr-scan"))
    for directory in directories:
        name = os.path.basename(directory)
        with open(os.path.join(directory, "depscan.manifest.json"), encoding="utf-8") as handle:
            manifest = json.load(handle)
        assert manifest["files"], name
        for entry in manifest["files"]:
            path = os.path.join(directory, entry["path"])
            assert os.path.isfile(path), f"{name}: {entry['path']} is named but absent"
            with open(path, "rb") as handle:
                data = handle.read()
            assert hashlib.sha256(data).hexdigest() == entry["sha256"], (name, entry["path"])
            assert len(data) == entry["size"], (name, entry["path"])


def _dependency(component, **facts):
    row = {"component": component, "name": component, "project": "p", "actions": ["update"]}
    row.update(facts)
    return row


def test_two_versions_of_one_library_in_a_project_are_two_readiness_rows():
    # Hand-built: a scan that holds one library at two versions in one
    # project needs two lockfile entries the recorded scans do not have.
    old = _synthetic(
        deps=[
            _dependency("pkg:maven/org/lib@1.0", libraryHasPqApi="false"),
            _dependency("pkg:maven/org/lib@2.0", libraryHasPqApi="false"),
        ]
    )
    new = _synthetic(
        deps=[
            _dependency("pkg:maven/org/lib@1.0", libraryHasPqApi="false"),
            _dependency("pkg:maven/org/lib@2.0", libraryHasPqApi="true"),
        ]
    )
    section = crypto_diff.compare_views(old, new)
    assert section["movements"].get("library-ready") == 1
    assert section["added"]["count"] == section["removed"]["count"] == 0
    # One of them is dropped: a removed row, not a silently overwritten one.
    shrunk = crypto_diff.compare_views(old, _synthetic(deps=[old["dependencies"][0]]))
    assert shrunk["removed"]["count"] == 1
    # And a second version appearing is an added row.
    grown = crypto_diff.compare_views(_synthetic(deps=[old["dependencies"][0]]), old)
    assert grown["added"]["count"] == 1


# --- the guides: their commands run as written ---------------------------------------

GUIDE_STANDINS = {
    # The scan of a fixture takes every producer the check needs; the
    # recorded scan of the same fixture is what this run reads instead, the
    # one replacement the runner makes (the gate recipe's scan line is
    # replaced the same way).
    "pq-migration.mdx": os.path.join(os.path.dirname(__file__), "data", "crypto-rows-scan"),
    "memory-safety.mdx": os.path.join(os.path.dirname(__file__), "data", "memsafe-reach-scan"),
}

GUIDES_DIR = os.path.join(os.path.dirname(__file__), "..", "documentation", "docs", "guides")


def _guide_blocks(name):
    """A guide page's fenced blocks, in order: each bash block paired with
    the ```text block of sample output that follows it, when there is one."""
    text = open(os.path.join(GUIDES_DIR, name), encoding="utf-8").read()
    fenced = re.findall(r"```(bash|text)\n(.*?)```", text, re.S)
    pairs = []
    for language, body in fenced:
        if language == "bash":
            pairs.append([body, None])
        elif pairs and pairs[-1][1] is None:
            pairs[-1][1] = body
    return pairs


#: A redirection target or an output option's operand that cannot name a
#: place inside the repository: a variable of the block, an absolute path
#: or the null device.
_SAFE_TARGET = re.compile(r"^[\"']?(?:\$|/|&)")


def _writes_inside_the_repository(block):
    """The operands of a block's redirections and output options that are
    neither a variable nor an absolute path. The heredoc bodies of a block
    are program text, not commands, so they are skipped."""
    refused = []
    heredoc_end = None
    for line in block.splitlines():
        if heredoc_end:
            if line.strip() == heredoc_end:
                heredoc_end = None
            continue
        opener = re.search(r"<<-?\s*['\"]?(\w+)['\"]?", line)
        targets = re.findall(r"(?:^|\s)\d?>>?\s*(\S+)", line)
        targets += re.findall(r"(?:^|\s)(?:-o|--out|--output)(?:\s+|=)(\S+)", line)
        refused += [target for target in targets if not _SAFE_TARGET.match(target)]
        if opener:
            heredoc_end = opener.group(1)
    return refused


def _repository_state(root):
    """What a block could have changed in the repository: the porcelain
    status (tracked changes and untracked files) and the digest of the diff
    of tracked files."""
    status = subprocess.run(
        ["git", "status", "--porcelain=v1", "--untracked-files=all"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    diff = subprocess.run(["git", "diff"], cwd=root, capture_output=True, check=True).stdout
    return status, hashlib.sha256(diff).hexdigest()


def _bash_for_guides():
    """The bash the guide blocks run in. On Windows it is the bash of Git for
    Windows, found beside git, and never the WSL launcher that
    ``C:\\Windows\\System32\\bash.exe`` is."""
    if sys.platform != "win32":
        return shutil.which("bash")
    git = shutil.which("git") or ""
    if not git:
        return None
    git_root = Path(git).parent.parent
    for candidate in (
        git_root / "bin" / "bash.exe",
        git_root / "usr" / "bin" / "bash.exe",
    ):
        if candidate.exists():
            return str(candidate)
    return None


def _run_guide_block(tmp_path, block, standin):
    """Run one block of a guide as written, with `bash -e`, from the
    repository root: a command that fails fails the block, and the block's
    output is what the page's quoted sample must match line for line. The
    scan line, when the block carries one, is replaced by a shell line that
    places the recorded stand-in scan where the scan would write, so the
    reading commands after it run on real producer output. The shell does
    the placement and expands the block's own variables, so a path that only
    makes sense expanded never turns into a literal directory name.

    No block may write inside the repository: an operand that is a relative
    literal is refused before anything runs (and a scan's ``-o`` must be a
    variable or an absolute path), ``WORK`` is a directory of the test, and
    the repository's status and diff are compared before and after."""
    refused = _writes_inside_the_repository(block)
    assert not refused, (
        f"a guide block must write under a variable of its block or an absolute path, "
        f"not {refused}: a relative literal would write inside the repository"
    )
    lines = []
    for line in block.splitlines():
        if line.startswith("depscan scan "):
            out = re.search(r'-o\s+("[^"]*"|\'[^\']*\'|\S+)', line)
            assert out, line
            operand = out.group(1)
            lines.append(
                f"echo 'the recorded scan of the same fixture stands in for: {line.strip()}'"
            )
            lines.append(
                f'mkdir -p "$(dirname {operand})" && rm -rf {operand} && cp -R "{Path(standin).as_posix()}" {operand}'
            )
        else:
            lines.append(line)
    # `depscan` and `python3` are shell functions that start this
    # environment's interpreter, so the block runs on any bash (Git for
    # Windows included) without script shims whose path syntax differs.
    python = Path(sys.executable).as_posix()
    preamble = (
        f'depscan() {{ "{python}" -c "from depscan.cli import main; main()" "$@"; }}\n'
        f'python3() {{ "{python}" "$@"; }}\n'
    )
    script = preamble + "\n".join(lines) + "\n"
    work = tmp_path / "guide-work"
    work.mkdir(exist_ok=True)
    root = os.getcwd()
    env = dict(os.environ, DEPSCAN_REPO=Path(root).as_posix(), WORK=work.as_posix())
    bash = _bash_for_guides()
    assert bash is not None, "no bash to run the guide blocks in"
    before = _repository_state(root)
    completed = subprocess.run(
        [bash, "-e", "-c", script],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert _repository_state(root) == before, "a guide block changed the repository"
    return completed


_STAND_IN_NOTE = "the recorded scan of the same fixture stands in for: "


def _sample_matches(quoted, printed):
    """Whether a page's quoted sample is the block's whole output, line for
    line and in order (blank lines and the runner's own note aside)."""
    wanted = [line.rstrip() for line in quoted.splitlines() if line.strip()]
    got = [
        line.rstrip()
        for line in printed.splitlines()
        if line.strip() and not line.startswith(_STAND_IN_NOTE)
    ]
    return wanted == got


needs_guide_bash = pytest.mark.skipif(
    _bash_for_guides() is None,
    reason="the guide blocks are bash scripts; Windows runs them with the bash of Git for Windows",
)


@needs_guide_bash
@pytest.mark.parametrize("name", sorted(GUIDE_STANDINS))
def test_every_command_of_a_guide_runs_and_says_what_the_page_quotes(tmp_path, name):
    pairs = _guide_blocks(name)
    assert pairs, f"{name} carries no command"
    for index, (block, quoted) in enumerate(pairs):
        completed = _run_guide_block(tmp_path, block, GUIDE_STANDINS[name])
        assert completed.returncode == 0, (
            f"{name} block {index} failed:\n{completed.stdout[-800:]}\n{completed.stderr[-800:]}"
        )
        if not quoted:
            continue
        assert _sample_matches(quoted, completed.stdout), (
            f"{name} block {index} prints something other than the page quotes (whole lines, in order, "
            f"nothing left out):\n--- quoted\n{quoted}\n--- printed\n{completed.stdout}"
        )


# --- the runner holds the guides to what they claim ----------------------------------


def test_the_sample_must_be_the_whole_output_line_for_line():
    printed = "tls: 0 item(s)\nca: 1 item(s)\n32\n"
    assert _sample_matches("tls: 0 item(s)\nca: 1 item(s)\n32\n", printed)
    # A substring of a line, a changed count, a swapped order and a line
    # left out are each refused.
    assert not _sample_matches("tls: 0 item(s)\nca: 1 item(s)\n2\n", printed)
    assert not _sample_matches("ca: 1 item(s)\ntls: 0 item(s)\n32\n", printed)
    assert not _sample_matches("tls: 0 item(s)\n32\n", printed)
    assert not _sample_matches("tls: 0 item(s)\nca: 1 item(s)\n32\nextra\n", printed)
    # The runner's own note about the stand-in scan is not part of the output.
    assert _sample_matches("32\n", _STAND_IN_NOTE + "depscan scan x\n32\n")


def test_a_block_that_writes_inside_the_repository_is_refused():
    assert _writes_inside_the_repository("depscan report s --format json > out.json\n") == [
        "out.json"
    ]
    assert _writes_inside_the_repository("depscan crypto s --export csv -o inventory.csv\n") == [
        "inventory.csv"
    ]
    assert _writes_inside_the_repository("depscan scan t -o scans/out\n") == ["scans/out"]
    ok = (
        'WORK="${WORK:-/tmp/depscan-guides}"\n'
        'depscan crypto s --format json > "$WORK/view.json"\n'
        'depscan crypto s --export csv -o "$WORK/inventory.csv"\n'
        "depscan why x s --format text 2>/dev/null | head -3\n"
        "python3 - \"$WORK/view.json\" <<'PY'\n"
        "import sys\n"
        "print(1 > 0 and open(sys.argv[1]).read() > '')\n"
        "PY\n"
    )
    assert _writes_inside_the_repository(ok) == []


@needs_guide_bash
def test_a_block_that_changes_the_repository_fails_even_when_the_text_hides_it(tmp_path):
    stray = Path(os.getcwd()) / "guide-runner-stray-file.txt"
    block = "python3 -c \"open('guide-runner-stray-file.txt', 'w').write('x')\"\n"
    try:
        with pytest.raises(AssertionError, match="changed the repository"):
            _run_guide_block(tmp_path, block, GUIDE_STANDINS["pq-migration.mdx"])
        assert stray.exists(), "the block did not run, so the check proved nothing"
    finally:
        stray.unlink(missing_ok=True)
    with pytest.raises(AssertionError, match="absolute path"):
        _run_guide_block(
            tmp_path, "echo x > guide-runner-stray-file.txt\n", GUIDE_STANDINS["pq-migration.mdx"]
        )
    assert not stray.exists()
