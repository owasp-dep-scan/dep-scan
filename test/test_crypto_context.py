"""Project context on the crypto view: non-upgradable entries, owners and
decisions on dependency rows, the ranking the context moves, and the
overdue marker. The documents are cdxgen's recorded CBOMs; rows built by
hand appear only for the ranking function, which takes plain rows."""

import datetime
import json
import os

import pytest

from depscan.lib import crypto_settings, crypto_view

DATA = os.path.join(os.path.dirname(__file__), "data", "crypto-pq-readiness")

BC_PURL = "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1?type=jar"


def _document(*parts):
    with open(os.path.join(DATA, *parts), encoding="utf-8") as handle:
        return json.load(handle)


def _bc_view(context=None, findings=()):
    return crypto_view.view(
        [],
        list(findings),
        None,
        documents=[_document("bouncycastle", "bouncycastle.cbom.json")],
        project_context=context,
    )


def _bc_row(view):
    return next(row for row in view["dependencies"] if row["name"] == "bcprov-jdk18on")


@pytest.mark.parametrize(
    "listed",
    [
        BC_PURL,
        "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1",
        "pkg:maven/org.bouncycastle/bcprov-jdk18on",
        "pkg:maven/org.bouncycastle/bcprov-jdk18on?type=jar",
    ],
)
def test_a_non_upgradable_purl_marks_the_dependency_whatever_its_spelling(listed):
    view = _bc_view({"non_upgradable": [{"purl": listed, "reason": "vendor-locked jar"}]})
    row = _bc_row(view)
    assert row["nonUpgradable"] == "vendor-locked jar"
    assert "triage" in row["actions"]
    assert "update" in row["actions"]  # still below its first post-quantum version
    triage = next(action for action in view["actions"] if action["id"] == "triage")
    assert [dep["name"] for dep in triage["dependencies"]] == ["bcprov-jdk18on"]


@pytest.mark.parametrize(
    "listed",
    [
        "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.0",
        "pkg:maven/org.bouncycastle/bcprov-jdk15on",
        "pkg:maven/other/bcprov-jdk18on",
    ],
)
def test_another_version_or_package_is_not_marked(listed):
    view = _bc_view({"non_upgradable": [{"purl": listed, "reason": "no"}]})
    assert "nonUpgradable" not in _bc_row(view)
    assert "triage" not in _bc_row(view)["actions"]


def test_the_purl_rule_handles_scoped_npm_names():
    assert crypto_settings.purl_listed("pkg:npm/%40scope/lib@1.2.3", "pkg:npm/%40scope/lib")
    assert not crypto_settings.purl_listed("pkg:npm/%40scope/lib@1.2.3", "pkg:npm/%40scope/other")
    assert not crypto_settings.purl_listed("pkg:npm/%40scope/lib@1.2.3", "pkg:npm/%40scope/lib@2")


def test_the_purl_rule_does_not_mind_capitals_in_a_go_module():
    found = "pkg:golang/github.com/protonmail/go-crypto@v1.4.1"
    assert crypto_settings.purl_listed(found, "pkg:golang/github.com/ProtonMail/go-crypto")
    assert crypto_settings.purl_listed(found, "pkg:golang/github.com/ProtonMail/go-crypto@v1.4.1")


@pytest.mark.parametrize("image", ["openssh-image", "sshd-fixture:8.9"])
def test_an_image_entry_marks_the_components_of_that_image(image):
    # The entry may name the image by the container subject's name or by the
    # reference the scan recorded (oci:image:RepoTag).
    view = crypto_view.view(
        [],
        [],
        None,
        documents=[_document("openssh-image", "openssh-image.cbom.json")],
        project_context={"non_upgradable": [{"image": image, "reason": "base image is frozen"}]},
    )
    rows = [row for row in view["dependencies"] if "openssh-server" in row["component"]]
    assert rows and all(row["nonUpgradable"] == "base image is frozen" for row in rows)


def test_an_entry_for_another_image_marks_nothing():
    view = crypto_view.view(
        [],
        [],
        None,
        documents=[_document("openssh-image", "openssh-image.cbom.json")],
        project_context={
            "non_upgradable": [{"image": "sshd-fixture:9.9", "reason": "base image is frozen"}]
        },
    )
    rows = [row for row in view["dependencies"] if "openssh-server" in row["component"]]
    assert rows and not any("nonUpgradable" in row for row in rows)


def test_dependency_rows_carry_the_context_and_a_decision_on_their_package():
    finding = {
        "id": "dsf1:" + "b" * 64,
        "category": "crypto",
        "rule": "PQC-009",
        "title": "Library below its first post-quantum version",
        "severity": "low",
        "components": ["pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1"],
        "assets": [],
        "properties": [{"name": "crypto.kind", "value": "migration"}],
        "triage": {
            "state": "in_triage",
            "owner": "crypto-team",
            "mitigation": "pinned behind a facade",
            "due": "2020-01-01T00:00:00Z",
        },
    }
    view = _bc_view({"owner": "platform", "impact": "high", "data_lifetime_years": 20}, [finding])
    row = _bc_row(view)
    assert row["owner"] == "crypto-team"
    assert row["mitigation"] == "pinned behind a facade"
    assert row["impact"] == "high"
    assert row["dataLifetimeYears"] == 20
    assert row["overdue"] is True
    exported = crypto_view.export_rows(view)
    export = next(item for item in exported if item["rowType"] == "dependency")
    assert export["owner"] == "crypto-team"
    assert export["overdue"] == "yes"
    assert export["decision"] == "in_triage"
    line = crypto_view._item_line(row, with_decision=True)
    assert "owner crypto-team" in line and "(overdue)" in line
    # Without a decision the project owner stands.
    assert _bc_row(_bc_view({"owner": "platform"}))["owner"] == "platform"


def test_a_future_due_date_is_not_overdue():
    from analysis_lib.findings.decisions import due_has_passed

    assert not due_has_passed("2999-01-01T00:00:00Z")
    assert not due_has_passed("not a date")
    assert due_has_passed("2020-01-01T00:00:00Z")


def _row(**fields):
    return {"name": "x", "findings": [], **fields}


def test_the_data_lifetime_is_held_against_the_deadline_of_the_row(monkeypatch):
    monkeypatch.setattr(crypto_view, "_today", lambda: datetime.date(2026, 6, 1))
    kex = _row(function="key-agree", deadline="2035")
    sign = _row(function="sign", deadline="2035")
    # 2035 is nine years out: a lifetime of nine years reaches it, eight does not.
    long_lived = {"data_lifetime_years": 9}
    short_lived = {"data_lifetime_years": 8}
    assert crypto_view._rank_key(kex, long_lived) < crypto_view._rank_key(sign, long_lived)
    assert crypto_view._rank_key(sign, short_lived) < crypto_view._rank_key(kex, short_lived)
    # A row with no deadline is held against the ten year default.
    bare_kex, bare_sign = _row(function="key-agree"), _row(function="sign")
    assert crypto_view._rank_key(bare_kex, {"data_lifetime_years": 10}) < crypto_view._rank_key(
        bare_sign, {"data_lifetime_years": 10}
    )
    assert crypto_view._rank_key(bare_sign, {"data_lifetime_years": 9}) < crypto_view._rank_key(
        bare_kex, {"data_lifetime_years": 9}
    )


def test_impact_and_internet_facing_move_an_unproven_exposure():
    unknown = _row()
    likely = _row(exposure="likely")
    proven = _row(exposure="proven")
    plain = crypto_view._rank_key
    assert plain(proven, None) < plain(likely, None) < plain(unknown, None)
    # High impact treats an unknown exposure as likely.
    assert plain(unknown, {"impact": "high"}) == plain(likely, {"impact": "high"})
    assert plain(unknown, {"impact": "low"}) == plain(unknown, None)
    # Not internet-facing does not promote an exposure that is only likely.
    assert plain(likely, {"internet_facing": False}) == plain(unknown, {"internet_facing": False})
    assert plain(proven, {"internet_facing": False}) < plain(likely, {"internet_facing": False})
    assert plain(unknown, {"internet_facing": True}) == plain(likely, {"internet_facing": True})


def _cli(monkeypatch, argv):
    import sys

    from depscan import cli

    monkeypatch.setattr(sys, "argv", ["depscan", *argv])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    return excinfo.value.code


def _saved_scan(tmp_path):
    import shutil

    target = tmp_path / "scan"
    shutil.copytree(os.path.join(os.path.dirname(__file__), "data", "scan-directory"), target)
    shutil.copy(os.path.join(DATA, "openssh", "openssh.cbom.json"), target / "depscan.cbom.json")
    return target


def test_a_refused_decisions_file_is_not_assessed_and_not_silent(monkeypatch, capfd, tmp_path):
    """A decisions file the verb cannot use reads as not assessed with the
    reason, on the console and in the JSON, instead of as no decisions."""
    scan = _saved_scan(tmp_path)
    decisions = tmp_path / "decisions.toml"
    decisions.write_text(
        '[[triage]]\nfinding = "dsf1:' + "a" * 64 + '"\nstate = "in_triage"\nowner = 5\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("DEPSCAN_DECISIONS", str(decisions))
    assert _cli(monkeypatch, ["crypto", str(scan), "--format", "json"]) == 0
    captured = capfd.readouterr()
    document = json.loads(captured.out)
    reasons = [row["reason"] for row in document["notAssessed"] if row["fact"] == "decisions"]
    assert reasons and "could not be applied" in reasons[0]
    assert "decisions" in captured.err or "decisions" in captured.out

    # Positive control: with no decisions file there is no such row.
    monkeypatch.delenv("DEPSCAN_DECISIONS")
    assert _cli(monkeypatch, ["crypto", str(scan), "--format", "json"]) == 0
    clean = json.loads(capfd.readouterr().out)
    assert not [row for row in clean["notAssessed"] if row["fact"] == "decisions"]


def test_an_observed_client_key_exchange_and_a_conflict_are_read():
    """cdxgen writes the observed exchange of a traced client connection on
    a service and flags a configuration that disagrees with the stack's
    default. The recording runs cdxgen's own applyEffectiveKeyExchange (see
    the README), because a traced run needs a live process."""
    view = crypto_view.view(
        [], [], None, documents=[_document("go-observed", "go-observed.cbom.json")]
    )
    service = next(row for row in view["dependencies"] if row.get("kind") == "service")
    kex = service["readiness"]["effectiveKex"]
    assert kex["value"] == "classical" and kex["source"] == "observed"
    assert service["actions"] == []  # cdxgen's migration view lists no service
    assert "observed" in (crypto_view._fact_summary(service["readiness"], "effectiveKex") or "")
    tls = next(row for row in view["assets"] if row["name"] == "TLS")
    assert tls["readiness"]["effectiveKex"]["conflict"] is True
    summary = crypto_view._fact_summary(tls["readiness"], "effectiveKex") or ""
    assert summary.startswith("hybrid-pq (configured)") and "disagree" in summary


def _openssh_with(name, prop, value):
    document = _document("openssh-image", "openssh-image.cbom.json")
    for component in document["components"]:
        if component["name"] == name:
            for entry in component["properties"]:
                if entry["name"] == prop:
                    entry["value"] = value
                    break
            else:
                raise AssertionError(f"{name} has no {prop}")
    return document


def _triage_names(view):
    triage = next(action for action in view["actions"] if action["id"] == "triage")
    return sorted(row["name"] for row in triage["items"])


def test_the_policy_selects_assets_by_its_own_fact():
    """The recorded OpenSSH image CBOM with x25519 stated as inside CNSA 2.0.
    Under the IR 8547 policy both quantum-vulnerable key exchanges are
    migration rows; under the CNSA 2.0 policy only the one outside CNSA is,
    and the other stays an inventory row with the count stated."""
    document = _openssh_with("x25519", "cdx:crypto:cnsa:status", "cnsa-2.0")
    nist = crypto_view.view([], [], None, documents=[document], policy="nist-ir-8547")
    assert _triage_names(nist) == ["FFDH-2048", "x25519"]
    assert nist["policySelection"] == {
        "policy": "nist-ir-8547",
        "keptInInventoryOnly": 0,
    }
    cnsa = crypto_view.view([], [], None, documents=[document], policy="cnsa-2.0")
    assert _triage_names(cnsa) == ["FFDH-2048"]
    assert cnsa["policySelection"] == {"policy": "cnsa-2.0", "keptInInventoryOnly": 1}
    assert {row["name"] for row in cnsa["assets"]} >= {"x25519", "FFDH-2048"}
    assert "1 asset(s)" in (crypto_view.policy_line(cnsa) or "")
