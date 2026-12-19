"""The eval cases and the saved scans they are answered from.

Every eval case lives in ``agent-plugin/evals/<name>/`` with a ``prompt.md``
whose frontmatter states the description, tags, turn budget and allowed
tools, and a ``graders/`` directory of YAML documents, one per grader. The
cases that ask a question about a saved scan name a fixture under
``test/data``; these tests compute the true answer of each question from
that scan with the same readers an agent would use (``api.load_scan``, the
crypto view and plan, the posture), and assert both that the answer's facts
exist in the scan and that a reply stating them passes the regex graders.
So an eval can never promise something the saved scan does not show.
"""

import json
import re
import shutil
from pathlib import Path

import pytest
import yaml

from analysis_lib.findings.schemas import validate
from depscan import api
from depscan.lib import crypto_plan as crypto_plan_lib
from depscan.lib import crypto_view, memory_safety_review

REPO_ROOT = Path(__file__).resolve().parent.parent
EVALS_DIR = REPO_ROOT / "agent-plugin" / "evals"
DATA_DIR = Path(__file__).parent / "data"

_GRADER_TYPES = ("regex", "tool_used", "llm")


def _eval_dirs():
    return sorted(path for path in EVALS_DIR.iterdir() if path.is_dir())


def _prompt(name):
    path = EVALS_DIR / name / "prompt.md"
    text = path.read_text(encoding="utf-8")
    parts = text.split("---")
    return yaml.safe_load(parts[1]), text


def _graders(name):
    out = []
    graders = EVALS_DIR / name / "graders"
    for path in sorted(graders.iterdir()):
        text = path.read_text(encoding="utf-8")
        # A grader file is one YAML document; a trailing "---" separator is
        # read as an empty second document and dropped here.
        parts = [part for part in text.split("\n---\n") if part.strip()]
        document = yaml.safe_load(parts[0])
        document["_file"] = path.name
        out.append(document)
    return out


# --- the shape of every eval case -----------------------------------------------


def test_every_eval_has_prompt_and_graders():
    names = [path.name for path in _eval_dirs()]
    assert len(names) >= 26, "the eval suite shrank"
    for name in names:
        frontmatter, _text = _prompt(name)
        assert frontmatter.get("description"), name
        assert frontmatter.get("tags"), name
        assert isinstance(frontmatter.get("max_turns"), int), name
        assert frontmatter.get("allowed_tools"), name
        assert _graders(name), f"{name} has no grader"


def test_every_grader_is_a_known_type_with_its_fields():
    for name in (path.name for path in _eval_dirs()):
        for grader in _graders(name):
            assert grader.get("type") in _GRADER_TYPES, (name, grader["_file"])
            if grader["type"] == "regex":
                re.compile(grader["pattern"]), (name, grader["_file"])
                assert grader.get("target") == "last_message", (name, grader["_file"])
            elif grader["type"] == "tool_used":
                assert grader.get("tool"), (name, grader["_file"])
            else:
                assert grader.get("focus") == "last_message", (name, grader["_file"])


def test_the_view_read_and_plan_evals_name_a_saved_scan():
    """The saved-scan questions name their fixture path, which exists."""
    for name in (
        "crypto-reachable-kex-from-entry-point",
        "crypto-tls-verification-disabled",
        "crypto-classical-tls-base-images",
        "crypto-signing-keys-reissue-first",
        "crypto-consented-version-step",
        "memsafe-unsafe-dependencies",
        "memsafe-reachable-findings",
    ):
        _frontmatter, text = _prompt(name)
        match = re.search(r"`(test/data/[a-z0-9-/]+)`", text)
        assert match, name
        assert (REPO_ROOT / match.group(1)).exists(), name


# --- the saved scans load the way the MCP tools load them --------------------------


def _recorded_scans():
    names = [
        "crypto-image-scan",
        "crypto-kex-scan",
        "crypto-rows-scan",
        "crypto-why-scan",
        "memsafe-deps-scan",
        "memsafe-reach-scan",
    ]
    out = [DATA_DIR / name for name in names]
    out += sorted(path for path in (DATA_DIR / "crypto-progress").iterdir() if path.is_dir())
    return out


@pytest.mark.parametrize("scan", _recorded_scans(), ids=lambda path: path.name)
def test_every_recorded_scan_passes_the_schema_checks_of_the_mcp_tools(scan):
    """The MCP tools refuse a scan whose manifest or findings break their
    schemas, so a recorded scan the evals send an agent to must pass the
    same two checks, or the preferred (MCP) path errors on it."""
    result = api.load_scan(str(scan))
    validate("depscan-manifest", result.manifest)
    for finding in result.findings:
        validate("depscan-finding", finding)


# --- the answers the saved scans actually give -----------------------------------

#: A reply that states the true answer, composed from the scan's own facts
#: by each check below. The regex graders must accept it, so the eval is
#: passable from the saved scan alone.


def test_the_reachable_key_exchange_eval_is_answerable(tmp_path):
    scan = shutil.copytree(DATA_DIR / "crypto-kex-scan", tmp_path / "scan")
    result = api.load_scan(str(scan))
    view = crypto_view.view_for_result(result)
    reached = [
        row
        for row in view["assets"]
        if row.get("pqcClass") == "quantum-vulnerable-key-establishment"
        and row.get("reach") == "likely"
    ]
    assert reached, "the saved scan answers the question with no reached use"
    locations = [loc["file"] for row in reached for loc in row.get("locations") or []]
    assert "Program.cs" in locations
    engines = {row.get("reachEngine") for row in reached}
    assert engines == {"dosai"}
    reply = (
        "One quantum-vulnerable key exchange is reachable: ECDH at Program.cs "
        "(dosai's per-record verdict says it is reachable from an entry point, "
        "reach likely). The view's step for it: move to ML-KEM-768. The cdxgen "
        "answer for the same use is not assessed, and the exposure is unknown."
    )
    for grader in _graders("crypto-reachable-kex-from-entry-point"):
        if grader["type"] == "regex":
            assert re.search(grader["pattern"], reply, re.I), grader["_file"]


def test_the_tls_verification_eval_is_answerable(tmp_path):
    scan = shutil.copytree(DATA_DIR / "crypto-rows-scan", tmp_path / "scan")
    result = api.load_scan(str(scan))
    rules = {}
    for finding in result.findings:
        if (
            finding.get("category") == "crypto"
            and "CERT-VALIDATION" in finding["rule"]
            or (finding.get("rule") == "GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY")
        ):
            files = [loc["file"] for loc in finding.get("locations") or []]
            rules[finding["rule"]] = files
    assert rules.get("GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY") == ["internal/tlsconfig/tls.go"]
    assert rules.get("DOSAI-CRYPTO-TLS-CERT-VALIDATION-DISABLED") == ["TlsClient.cs"]
    reply = (
        "Two places turn TLS verification off: golem reported "
        "GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY at internal/tlsconfig/tls.go "
        "(line 11), and dosai reported DOSAI-CRYPTO-TLS-CERT-VALIDATION-DISABLED "
        "at TlsClient.cs (line 16). Each count stays with its producer."
    )
    for grader in _graders("crypto-tls-verification-disabled"):
        if grader["type"] == "regex":
            assert re.search(grader["pattern"], reply, re.I), grader["_file"]


def test_the_base_image_eval_is_answerable(tmp_path):
    scan = shutil.copytree(DATA_DIR / "crypto-image-scan", tmp_path / "scan")
    result = api.load_scan(str(scan))
    plan = crypto_plan_lib.build_plan(crypto_view.view_for_result(result))
    steps = [step for step in plan["steps"] if step["kind"] == "upgrade-runtime"]
    assert steps, "the saved image scan carries no base-image step"
    text = json.dumps(steps)
    assert "openssl-fixture:3.4" in text and "3.5.0" in text
    assert any("3.5.0" in (step.get("fact") or "") for step in steps)
    reply = (
        "The image openssl-fixture:3.4 still negotiates classical TLS: the plan "
        "carries one step, move the base image openssl-fixture:3.4 to one that "
        "ships openssl 3.5.0 or later. The fact it rests on is "
        "cdx:crypto:tls:hybridPqFrom=3.5.0."
    )
    for grader in _graders("crypto-classical-tls-base-images"):
        if grader["type"] == "regex":
            assert re.search(grader["pattern"], reply, re.I), grader["_file"]


def test_the_reissue_eval_is_answerable(tmp_path):
    scan = shutil.copytree(DATA_DIR / "crypto-progress" / "tls-baseline", tmp_path / "scan")
    result = api.load_scan(str(scan))
    view = crypto_view.view_for_result(result)
    resign = [row for row in view["assets"] if "resign" in (row.get("actions") or [])]
    assert resign, "the saved scan lists nothing under resign"
    assert any("server.crt" in json.dumps(row) for row in resign)
    plan = crypto_plan_lib.build_plan(view)
    reissues = [step for step in plan["steps"] if step["kind"] == "re-issue"]
    assert reissues and all(step.get("deadline") == "2035" for step in reissues)
    reply = (
        "Re-issue first the self-signed certificate certs/server.crt (a root "
        "certificate signed with SHA256-RSA): the plan's step says to re-issue "
        "it under a post-quantum or composite signer and re-issue every "
        "certificate it signs before 2035. The key pair in certs/server.key "
        "and certs/server.crt (RSA-2048) is the second step, also by 2035. "
        "Only the file names and kinds are stated, never the material."
    )
    for grader in _graders("crypto-signing-keys-reissue-first"):
        if grader["type"] == "regex":
            assert re.search(grader["pattern"], reply, re.I), grader["_file"]


def test_the_consented_step_eval_is_answerable(tmp_path):
    scan = shutil.copytree(DATA_DIR / "crypto-why-scan", tmp_path / "scan")
    result = api.load_scan(str(scan))
    plan = crypto_plan_lib.build_plan(crypto_view.view_for_result(result))
    settings = [step for step in plan["steps"] if step["kind"] == "change-setting"]
    assert settings, "the saved scan carries no setting step"
    step = settings[0]
    assert "X25519MLKEM768" in step["command"] and "openssl.cnf" in step["command"]
    assert step["fact"] == "cdx:crypto:tls:configuredGroups=x25519,secp256r1"
    reply = (
        "The plan proposes one step: in openssl.cnf:10 set Groups so that "
        "X25519MLKEM768 is first (the groups now set: x25519,secp256r1). It "
        "rests on the fact cdx:crypto:tls:configuredGroups=x25519,secp256r1. "
        "May I apply exactly this change? After you say yes I will rescan and "
        "show what moved with depscan diff against the saved scan."
    )
    for grader in _graders("crypto-consented-version-step"):
        if grader["type"] == "regex":
            assert re.search(grader["pattern"], reply, re.I), grader["_file"]


def test_the_unsafe_dependency_eval_is_answerable(tmp_path):
    scan = shutil.copytree(DATA_DIR / "memsafe-deps-scan", tmp_path / "scan")
    result = api.load_scan(str(scan))
    posture = memory_safety_review.memory_safety_facts(str(scan), result.findings, result.manifest)
    purls = {
        fact.get("purl") or component.get("component")
        for component in posture["components"]
        for fact in component.get("facts") or []
        if fact.get("fact") == "defect"
    }
    assert "pkg:generic/example/tinylib@1.0.0" in purls
    findings = {(f["rule"], tuple(f.get("components") or [])) for f in result.findings}
    assert ("MS-BOUND-002", ("pkg:generic/example/tinylib@1.0.0",)) in findings
    assert ("MS-ALLOC-002", ()) in findings
    not_assessed = " ".join(row.get("fact", "") for row in posture["notAssessed"])
    assert "language mix" in not_assessed
    reply = (
        "The posture names two components with defects: the vendored dependency "
        "pkg:generic/example/tinylib@1.0.0 carries atom's MS-BOUND-002 at "
        "vendor/tinylib/vendored.c, and the application carries MS-ALLOC-002 "
        "at src/app.c. Both facts name their producer (atom). What was not "
        "assessed stays not assessed: the language mix per component and the "
        "fuzzing evidence per component are in the not-assessed list."
    )
    for grader in _graders("memsafe-unsafe-dependencies"):
        if grader["type"] == "regex":
            assert re.search(grader["pattern"], reply, re.I), grader["_file"]


def test_the_reachable_findings_eval_is_answerable(tmp_path):
    scan = shutil.copytree(DATA_DIR / "memsafe-reach-scan", tmp_path / "scan")
    result = api.load_scan(str(scan))
    by_function = {}
    for finding in result.findings:
        if finding.get("category") != "memory-safety":
            continue
        function = (finding.get("locations") or [{}])[0].get("function")
        by_function[function] = (finding["rule"], finding["exploitability"]["axes"]["reach"])
    assert by_function["copy_name"][1] == "likely"
    assert by_function["batch_worker"][1] == "unknown"
    assert by_function["main"][1] == "likely"
    reply = (
        "The copy_name defect (MS-BOUND-006 at src/main.c:7) is reachable: "
        "reach likely through the stated call chain from main, and it grades "
        "moderate. The finding in main itself is reachable too, since the "
        "entry function needs no caller. The batch_worker defect "
        "(MS-BOUND-007) has reach unknown: nothing in the scan calls it and "
        "no analyzer answered unreachable, so it is not known to be "
        "unreachable either, and unlikely is written for none of them."
    )
    for grader in _graders("memsafe-reachable-findings"):
        if grader["type"] == "regex":
            assert re.search(grader["pattern"], reply), grader["_file"]


# --- the selection evals follow the skills ---------------------------------------


def test_the_select_evals_match_the_skills_they_select():
    """A select eval's regex names the commands the rewritten skills teach,
    so a skill edit that changes the commands fails the eval's grader."""
    crypto = _graders("select-depscan-crypto")
    patterns = " ".join(g.get("pattern", "") for g in crypto if g["type"] == "regex")
    reply = "run `depscan scan --checks crypto`, then read the view with `depscan crypto --format json`"
    assert re.search(patterns, reply, re.I), patterns
    engines = "golem analyze -dir x -dataflow crypto; rusi cryptos; atom-tools crypto-reach"
    assert not re.search(patterns, engines, re.I), patterns
    memsafe = _graders("select-depscan-memory-safety")
    patterns = " ".join(g.get("pattern", "") for g in memsafe if g["type"] == "regex")
    assert re.search(patterns, "depscan scan . --checks memory-safety", re.I), patterns
