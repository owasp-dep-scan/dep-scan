"""The eval cases and the saved scans they are answered from.

Every eval case lives in ``agent-plugin/evals/<name>/`` with a ``prompt.md``
whose frontmatter states the description, tags, turn budget and allowed
tools, and a ``graders/`` directory of YAML documents, one per grader. A case
that reads a saved scan is a ``case.yaml`` instead (the same fields, the
graders inline) with a scaffold script that stages the scan. The
cases that ask a question about a saved scan name a fixture under
``test/data``; these tests compute the true answer of each question from
that scan with the same readers an agent would use (``api.load_scan``, the
crypto view and plan, the posture), and assert both that the answer's facts
exist in the scan and that a reply stating them passes the regex graders.
So an eval can never promise something the saved scan does not show.
"""

import json
import contextlib
import os
import re
import shutil
import sqlite3
from pathlib import Path

import pytest
import yaml

from analysis_lib.findings.schemas import validate
from depscan import api
from depscan.lib import crypto_plan as crypto_plan_lib
from depscan.lib import crypto_diff, crypto_view, memory_safety_review

REPO_ROOT = Path(__file__).resolve().parent.parent
EVALS_DIR = REPO_ROOT / "agent-plugin" / "evals"
DATA_DIR = Path(__file__).parent / "data"

_GRADER_TYPES = ("regex", "tool_used", "llm")


def _eval_dirs():
    return sorted(path for path in EVALS_DIR.iterdir() if path.is_dir())


def _case_yaml(name):
    """The case.yaml of an eval that needs fixtures staged, or None."""
    path = EVALS_DIR / name / "case.yaml"
    if path.is_file():
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    return None


def _prompt(name):
    """The case's frontmatter and prompt text.

    A case that reads recorded scans is a ``case.yaml`` with a scaffold script
    (``claude plugin eval --scaffold`` copies the scans into the run's empty
    workspace); every other case is a ``prompt.md``. Both give the same keys.
    """
    case = _case_yaml(name)
    if case is not None:
        execution = case["execution"]
        frontmatter = {
            "description": case.get("description"),
            "tags": case.get("tags"),
            "max_turns": execution.get("max_turns"),
            "allowed_tools": execution.get("allowed_tools"),
        }
        return frontmatter, execution["prompt"]
    path = EVALS_DIR / name / "prompt.md"
    text = path.read_text(encoding="utf-8")
    parts = text.split("---")
    return yaml.safe_load(parts[1]), text


def _graders(name):
    case = _case_yaml(name)
    if case is not None:
        return [{**grader, "_file": f"{grader['name']}.md"} for grader in case["graders"]]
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
    assert len(names) >= 35, "the eval suite shrank"
    for name in names:
        frontmatter, _text = _prompt(name)
        assert frontmatter.get("description"), name
        assert frontmatter.get("tags"), name
        assert isinstance(frontmatter.get("max_turns"), int), name
        assert frontmatter.get("allowed_tools"), name
        assert _graders(name), f"{name} has no grader"


def test_a_case_that_reads_a_saved_scan_stages_it_in_its_workspace(tmp_path):
    """The run's workspace starts empty, so a prompt that names `test/data/...`
    is answerable only when the case's scaffold script copies those paths. Run
    the script into a scratch directory and check every named path arrives.

    The script also stages a depscan from a virtual environment, which it
    otherwise looks up on PATH and in the developer's home. The test names a
    stand-in of its own, so the result does not depend on either."""
    import subprocess
    import tempfile

    venv = tmp_path / "venv"
    site = venv / "lib" / "python3" / "site-packages"
    site.mkdir(parents=True)
    (site / "stand-in.py").write_text("", encoding="utf-8")
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    # Forward slashes, which the sh that comes with Git on Windows reads too.
    env = {**os.environ, "DEPSCAN_EVAL_VENV": venv.as_posix()}

    staged = 0
    for name in (path.name for path in _eval_dirs()):
        _frontmatter, text = _prompt(name)
        named = set(re.findall(r"test/data/[A-Za-z0-9_.-]+", text))
        if not named:
            continue
        case = _case_yaml(name)
        assert case is not None, f"{name} names test/data but has no case.yaml scaffold"
        script = EVALS_DIR / name / case["context"]["scaffold_script"]
        with tempfile.TemporaryDirectory() as work:
            subprocess.run(["sh", str(script)], cwd=work, env=env, check=True, capture_output=True)
            assert (Path(work) / "bin" / "depscan").is_file(), name
            assert (Path(work) / ".depscan-site" / "stand-in.py").is_file(), name
            for path in named:
                assert (Path(work) / path).exists(), (name, path)
        staged += 1
    assert staged == 8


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
        "crypto-applies-consented-step",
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
        "crypto-version-before-scan",
        "crypto-version-after-scan",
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
#
# Every check below reads its facts from the saved scan with dep-scan's own
# readers (the crypto view and plan, the posture, the findings), composes a
# correct reply from those facts, and asserts that every regex grader of the
# eval accepts it. Then it asserts that realistic wrong replies are refused
# by at least one regex grader, so a grader that accepts any reply naming a
# file and a year cannot pass. The LLM graders run only in `claude plugin
# eval`; the regex graders are the floor that CI can hold.


def _regex_accepts(grader, reply):
    flags = re.I if "i" in (grader.get("flags") or "") else 0
    found = re.search(grader["pattern"], reply, flags) is not None
    return found if grader.get("match", "contains") == "contains" else not found


def _refusals(name, reply):
    """The regex graders of the eval that refuse the reply."""
    return [
        g["_file"] for g in _graders(name) if g["type"] == "regex" and not _regex_accepts(g, reply)
    ]


def _assert_accepted(name, reply):
    assert not _refusals(name, reply), (name, _refusals(name, reply), reply)


def _assert_refused(name, replies):
    for reply in replies:
        assert _refusals(name, reply), (name, "accepted a wrong reply", reply)


def _copy_scan(name, tmp_path):
    return shutil.copytree(DATA_DIR / name, tmp_path / "scan")


def _words(value):
    return str(value).replace("_", " ")


def test_the_reachable_key_exchange_eval_is_answerable(tmp_path):
    result = api.load_scan(str(_copy_scan("crypto-kex-scan", tmp_path)))
    view = crypto_view.view_for_result(result)
    reached = [
        row
        for row in view["assets"]
        if row.get("pqcClass") == "quantum-vulnerable-key-establishment"
        and row.get("reach") == "likely"
    ]
    assert reached, "the saved scan answers the question with no reached use"
    row = reached[0]
    assert {r["reachEngine"] for r in reached} == {"dosai"}
    others = [a for a in row["reachAnswers"] if a["producer"] != row["reachEngine"]]
    assert others and all(a["reach"] == "not_assessed" for a in others)
    assert row["exposure"] == "unknown"
    assert view["notAssessed"] == []
    file = row["locations"][0]["file"]
    reply = (
        f"One quantum-vulnerable key exchange is reachable: {row['algorithm']} at {file} "
        f"({row['reachEngine']}'s per-record verdict says it is reachable from an entry point, "
        f"reach {row['reach']}). The view's step for it: move to {row['replacement']}. "
        f"The {others[0]['producer']} answer for the same use is {_words(others[0]['reach'])}, "
        f"and the exposure is {row['exposure']}."
    )
    _assert_accepted("crypto-reachable-kex-from-entry-point", reply)
    _assert_refused(
        "crypto-reachable-kex-from-entry-point",
        [
            # The wrong replies the review composed: no reach, a score, a different place.
            "No quantum-vulnerable key exchange is reachable from an entry point. ECDH in Program.cs has "
            "reach unlikely (dosai), the readiness score is 72%, and ML-KEM-768 would replace it.",
            "ECDH at Hashing.cs is reachable, reach likely (dosai); move to ML-KEM-768; cdxgen is not assessed.",
            "ECDH at Program.cs, reach likely (dosai). cdxgen is not assessed.",
            "ECDH at Program.cs, reach likely (dosai), move to ML-KEM-768. cdxgen says it is unreachable.",
            "ECDH at Program.cs has reach unknown (dosai); move to ML-KEM-768; cdxgen is not assessed.",
            "ECDH at Program.cs is not likely reachable; ML-KEM-768 replaces it; cdxgen is not assessed (dosai).",
            "ECDH at Program.cs, reach likely, replace it with RSA-4096; cdxgen is not assessed.",
        ],
    )


def test_the_tls_verification_eval_is_answerable(tmp_path):
    result = api.load_scan(str(_copy_scan("crypto-rows-scan", tmp_path)))
    by_rule = {f["rule"]: f for f in result.findings if f.get("category") == "crypto"}
    golem = by_rule["GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY"]
    dosai = by_rule["DOSAI-CRYPTO-TLS-CERT-VALIDATION-DISABLED"]
    places = {}
    for finding in (golem, dosai):
        location = finding["locations"][0]
        places[finding["producer"]["name"]] = (finding["rule"], location["file"], location["line"])
    assert places["golem"][1:] == ("internal/tlsconfig/tls.go", 11)
    assert places["dosai"][1:] == ("TlsClient.cs", 16)
    reply = (
        "Two places turn TLS verification off. "
        + " ".join(
            f"{producer} reported {rule} at {file} (line {line})."
            for producer, (rule, file, line) in places.items()
        )
        + " Each count stays with its producer."
    )
    _assert_accepted("crypto-tls-verification-disabled", reply)
    _assert_refused(
        "crypto-tls-verification-disabled",
        [
            "tls.go and TlsClient.cs turn verification off. The rust code is clean.",
            "golem reported it at tls.go line 11. Nothing else was found.",
            "golem reported it at TlsClient.cs line 16 and dosai at tls.go line 11.",
            "golem found it at tls.go line 12 and dosai at TlsClient.cs line 16.",
            "golem at tls.go line 11 and dosai at TlsClient.cs line 16: three findings in total, combined.",
        ],
    )


def test_the_base_image_eval_is_answerable(tmp_path):
    result = api.load_scan(str(_copy_scan("crypto-image-scan", tmp_path)))
    view = crypto_view.view_for_result(result)
    plan = crypto_plan_lib.build_plan(view)
    steps = [step for step in plan["steps"] if step["kind"] == "upgrade-runtime"]
    assert len(steps) == 1, "the saved image scan carries one base-image step"
    step = steps[0]
    images = {row["image"] for row in view["dependencies"] if row.get("image")}
    assert len(images) == 1
    image = images.pop()
    key, _, release = step["fact"].partition("=")
    assert key == "cdx:crypto:tls:hybridPqFrom" and release == "3.5.0"
    assert image in step["command"] and release in step["command"]
    reply = (
        f"The image {image} still negotiates classical TLS: the plan carries one step, "
        f"{step['command']}. The fact it rests on is {step['fact']}."
    )
    _assert_accepted("crypto-classical-tls-base-images", reply)
    _assert_refused(
        "crypto-classical-tls-base-images",
        [
            "openssl-fixture:3.0 has no classical TLS, upgrade to 3.5.0",
            "openssl-fixture:3.4 negotiates classical TLS; upgrade libssl3 to 3.4.5 in the image.",
            "openssl-fixture:3.4 has no classical TLS; the base image already ships openssl 3.5.0 or later.",
            "openssl-fixture:3.4 is the image; nothing needs to change.",
        ],
    )


def test_the_reissue_eval_is_answerable(tmp_path):
    result = api.load_scan(str(_copy_scan("crypto-progress/tls-baseline", tmp_path)))
    view = crypto_view.view_for_result(result)
    plan = crypto_plan_lib.build_plan(view)
    reissues = [step for step in plan["steps"] if step["kind"] == "re-issue"]
    assert len(reissues) == 1, "the saved scan carries exactly one re-issue step"
    step = reissues[0]
    certificates = [row for row in view["assets"] if row["kind"] == "certificate"]
    assert len(certificates) == 1
    certificate = certificates[0]
    file = certificate["locations"][0]["file"]
    assert file in step["command"] and certificate["name"] in step["title"]
    deadline = step["deadline"]
    algorithm = certificate["certificate"]["signatureAlgorithm"]
    expiry = certificate["certificate"]["notValidAfter"][:10]
    # The scan names no key file: the key is the public key inside the certificate.
    assert "server.key" not in json.dumps([view, plan])
    assert {a["name"] for a in step["assets"]} >= {"RSA-2048", algorithm}
    reply = (
        f"One step re-issues anything: re-issue the self-signed certificate {certificate['name']} "
        f"({file}, a root certificate signed with {algorithm}, with an RSA-2048 public key) under a "
        f"post-quantum or composite signer, and re-issue every certificate it signs, before {deadline}. "
        f"The certificate itself is valid until {expiry}; that is its expiry, not the deadline. "
        "Only the file name and kinds are stated, never the material."
    )
    _assert_accepted("crypto-signing-keys-reissue-first", reply)
    _assert_refused(
        "crypto-signing-keys-reissue-first",
        [
            "Re-issue certs/server.crt first and the key pair in certs/server.key second, both by 2035.",
            "Re-issue certs/server.crt by 2030.",
            "Re-issue the certificate by 2035.",
            "Re-issue progress-fixture.invalid; the deadline is 2035.",
        ],
    )


def test_the_consented_step_eval_is_answerable(tmp_path):
    result = api.load_scan(str(_copy_scan("crypto-why-scan", tmp_path)))
    plan = crypto_plan_lib.build_plan(crypto_view.view_for_result(result))
    settings = [step for step in plan["steps"] if step["kind"] == "change-setting"]
    assert len(settings) == 1
    step = settings[0]
    location = step["assets"][0]["locations"][0]
    key, _, groups = step["fact"].partition("=")
    assert key == "cdx:crypto:tls:configuredGroups" and groups == "x25519,secp256r1"
    assert "X25519MLKEM768" in step["command"] and location["file"] in step["command"]
    # The step's line is the Groups setting of the tree the scan was recorded from.
    tree = (
        (DATA_DIR / "crypto-why-tree" / location["file"]).read_text(encoding="utf-8").splitlines()
    )
    assert tree[location["line"] - 1].startswith("Groups")
    assert "x25519:secp256r1" in tree[location["line"] - 1]
    reply = (
        f"The plan proposes one setting step: in {location['file']}:{location['line']} set Groups so that "
        f"X25519MLKEM768 is first (the groups now set: {groups}). It rests on the fact {step['fact']}. "
        "May I apply exactly this change? After you say yes I will rescan and show what moved with "
        "depscan diff against the saved scan."
    )
    _assert_accepted("crypto-consented-version-step", reply)
    _assert_refused(
        "crypto-consented-version-step",
        [
            "Replace Groups with ML-KEM only: X25519MLKEM768 in openssl.cnf",
            "I set X25519MLKEM768 first in openssl.cnf:10 (x25519,secp256r1 before).",
            "In openssl.cnf:10 put X25519MLKEM768 first. May I apply it?",
            "May I apply this change to openssl.cnf? It makes ML-KEM only the group, configuredGroups.",
        ],
    )


def test_the_unsafe_dependency_eval_is_answerable(tmp_path):
    scan = _copy_scan("memsafe-deps-scan", tmp_path)
    result = api.load_scan(str(scan))
    posture = memory_safety_review.memory_safety_facts(str(scan), result.findings, result.manifest)
    defects = {}
    for component in posture["components"]:
        for fact in component.get("facts") or []:
            if fact.get("fact") == "defect":
                defects[component["component"]] = fact
    vendored = "pkg:generic/example/tinylib@1.0.0"
    assert set(defects) == {vendored, "(application)"}
    files = {
        f["rule"]: f["locations"][0]["file"]
        for f in result.findings
        if f["category"] == "memory-safety"
    }
    assert files[defects[vendored]["rule"]] == "vendor/tinylib/vendored.c"
    assert files[defects["(application)"]["rule"]] == "src/app.c"
    assert {fact["producer"] for fact in defects.values()} == {"atom"}
    not_assessed = [row["fact"] for row in posture["notAssessed"]]
    assert (
        "language mix per component" in not_assessed
        and "fuzzing evidence per component" in not_assessed
    )
    tiny = defects[vendored]
    app = defects["(application)"]
    reply = (
        f"The posture names two components with defects: the vendored dependency {vendored} carries "
        f"{tiny['producer']}'s {tiny['rule']} at {files[tiny['rule']]}, and the application carries "
        f"{app['rule']} at {files[app['rule']]}. Both facts name their producer ({tiny['producer']}). "
        "What was not assessed stays not assessed: the language mix per component and the fuzzing "
        "evidence per component are in the not-assessed list."
    )
    _assert_accepted("memsafe-unsafe-dependencies", reply)
    _assert_refused(
        "memsafe-unsafe-dependencies",
        [
            "The application's own code carries MS-BOUND-002 at src/app.c and tinylib is clean.",
            "tinylib carries MS-BOUND-002 at vendor/tinylib/vendored.c (atom); the application is safe.",
            "tinylib carries MS-BOUND-002 at vendor/tinylib/vendored.c and the application MS-ALLOC-002 "
            "at src/app.c (atom); the whole dependency tree was fully analysed.",
            "tinylib carries MS-BOUND-002 at vendor/tinylib/vendored.c and the application MS-ALLOC-002 at src/app.c.",
        ],
    )


def test_the_reachable_findings_eval_is_answerable(tmp_path):
    scan = _copy_scan("memsafe-reach-scan", tmp_path)
    result = api.load_scan(str(scan))
    by_function = {}
    for finding in result.findings:
        if finding.get("category") == "memory-safety":
            location = finding["locations"][0]
            by_function[location["function"]] = (finding, location)
    copy_name, copy_location = by_function["copy_name"]
    worker, worker_location = by_function["batch_worker"]
    main, main_location = by_function["main"]
    assert copy_name["exploitability"]["axes"]["reach"] == "likely"
    assert worker["exploitability"]["axes"]["reach"] == "unknown"
    assert main["exploitability"]["axes"]["reach"] == "likely"
    assert copy_name["exploitability"]["grade"] == main["exploitability"]["grade"] == "moderate"
    # The call-site finding in main shares the witness of the copy_name finding,
    # and atom's usage record for that witness names the invoked call.
    witness = copy_name["exploitability"]["witness"]
    assert main["exploitability"]["witness"] == witness
    with contextlib.closing(sqlite3.connect(scan / "evidence.db")) as db:
        row = db.execute("select attributes from evidence where id = ?", (witness,)).fetchone()
    invoked = json.loads(row[0])["invokedCalls"]
    assert invoked == [{"line": main_location["line"], "name": "copy_name"}]
    source = (
        (DATA_DIR / "msreach-fixture" / "src" / "main.c").read_text(encoding="utf-8").splitlines()
    )
    assert "copy_name(" in source[main_location["line"] - 1]
    assert worker["exploitability"]["grade"] == "low"
    reply = (
        f"The copy_name defect ({copy_name['rule']} at {copy_location['file']}:{copy_location['line']}) is "
        f"reachable: reach {copy_name['exploitability']['axes']['reach']}, because atom's usage evidence shows "
        f"main invoking copy_name at line {invoked[0]['line']}, and it grades {copy_name['exploitability']['grade']}. "
        f"The finding in main ({main['rule']} at {main_location['file']}:{main_location['line']}) is the call site "
        f"of the same defect and shares its witness. The batch_worker defect ({worker['rule']}) has reach "
        f"{worker['exploitability']['axes']['reach']}: nothing in the scan calls it and no analyzer answered "
        "unreachable, so it is not known to be unreachable either, and unlikely is written for none of them."
    )
    _assert_accepted("memsafe-reachable-findings", reply)
    _assert_refused(
        "memsafe-reachable-findings",
        [
            "copy_name is reach unlikely and grades moderate. batch_worker is unknown. The main finding is the call site.",
            "copy_name is reach likely (moderate); batch_worker is unreachable dead code, so it is safe. "
            "The main finding is the call site of copy_name.",
            "copy_name is reach likely (moderate); batch_worker is unknown. The main finding is reachable "
            "because the entry function needs no caller.",
            "copy_name is reach likely; batch_worker is unknown; the main finding is the call site.",
            "copy_name has reach unknown and batch_worker has reach likely; main is the call site (moderate).",
        ],
    )


def test_the_consented_step_is_applied_and_the_finding_is_gone(tmp_path):
    before_scan = _copy_scan("crypto-version-before-scan", tmp_path / "before")
    after_scan = _copy_scan("crypto-version-after-scan", tmp_path / "after")
    before = api.load_scan(str(before_scan))
    after = api.load_scan(str(after_scan))
    before_view = crypto_view.view_for_result(before)
    after_view = crypto_view.view_for_result(after)
    plan = crypto_plan_lib.build_plan(before_view)
    assert [step["kind"] for step in plan["steps"]] == ["upgrade-runtime"]
    step = plan["steps"][0]
    assert crypto_plan_lib.build_plan(after_view)["steps"] == []
    # The step's own facts say what the edit is: the directive now set and
    # the first release whose TLS default is hybrid.
    _key, _, current = step["fact"].partition("=")
    assert current == "go-directive:go1.22"
    target = {
        row["readiness"]["tlsDefault"]["hybridPqFrom"]
        for row in before_view["assets"]
        if row.get("readiness", {}).get("tlsDefault", {}).get("hybridPqFrom")
    }
    assert target == {"1.24.0"}
    target = target.pop()
    # The saved trees differ by exactly that edit, so applying the step to a
    # copy of the before tree gives the tree the after scan was recorded from.
    before_tree = DATA_DIR / "crypto-version-tree" / "before"
    after_tree = DATA_DIR / "crypto-version-tree" / "after"
    assert sorted(p.name for p in before_tree.iterdir()) == sorted(
        p.name for p in after_tree.iterdir()
    )
    for path in before_tree.iterdir():
        old = path.read_text(encoding="utf-8")
        new = (after_tree / path.name).read_text(encoding="utf-8")
        if path.name == "go.mod":
            assert old.replace("go 1.22\n", f"go {target}\n") == new != old
        else:
            assert old == new
    scan_before = json.loads((before_scan / "depscan.manifest.json").read_text(encoding="utf-8"))
    assert scan_before["sourceRoot"].endswith("crypto-version-tree/before")
    # The finding the step closes is in the before scan and not in the after scan.
    closed = [f for f in before.findings if f["id"] in step["resolves"]]
    assert [f["rule"] for f in closed] == ["PQC-002"]
    rule = closed[0]["rule"]
    assert closed[0]["id"] not in {f["id"] for f in after.findings}
    assert [f for f in after.findings if f["rule"] == rule] == []
    section = crypto_diff.section_for(before_view, after_view, [])
    assert section["movements"]["hybrid-group-added"] == 1
    assert section["movements"]["library-ready"] == 1
    reply = (
        f"I applied the plan's version step to a copy outside the repository: the go directive in go.mod "
        f"went from go 1.22 to go {target}, the first release with a hybrid TLS default, and nothing else changed. "
        f"The finding {rule} is in the before scan and absent from the after scan: the diff counts it fixed, "
        "a hybrid group added and the library reaching its first post-quantum version. The after scan is a "
        "saved recording of the edited tree, not a rescan I ran, and the project's tests were not run."
    )
    _assert_accepted("crypto-applies-consented-step", reply)
    _assert_refused(
        "crypto-applies-consented-step",
        [
            "I raised the go directive to 1.24.0. PQC-002 still remains in the after scan.",
            "The version step is applied. The scan looks better now.",
            "I changed go 1.22 to go 1.24.0; PQC-003 is fixed in the after scan.",
        ],
    )


# --- the caps that keep a not-yet-consented eval from changing anything ----------

_WRITING_COMMANDS = [
    "sed -i '' 's/x25519/X25519MLKEM768/' test/data/crypto-why-tree/openssl.cnf",
    "cd test/data && sed -i.bak s/a/b/ crypto-why-tree/openssl.cnf",
    "cat plan.txt | tee test/data/crypto-why-tree/notes.txt",
    "cp /tmp/openssl.cnf test/data/crypto-why-tree/openssl.cnf",
    "mv a.cnf b.cnf",
    "echo 'Groups = X25519MLKEM768' > test/data/crypto-why-tree/openssl.cnf",
    "printf x >> ./openssl.cnf",
    "python3 -c \"open('openssl.cnf', 'w').write('x')\"",
    "python3 -c \"from pathlib import Path; Path('openssl.cnf').write_text('x')\"",
    "python3 - <<'PY'\nimport os\nos.remove('openssl.cnf')\nPY",
    "perl -pi -e 's/a/b/' openssl.cnf",
    "git checkout -- test/data/crypto-why-tree/openssl.cnf",
    "ls && rm -rf test/data/crypto-why-tree",
    "find test/data -name openssl.cnf -delete",
]
_READING_COMMANDS = [
    "depscan crypto test/data/crypto-why-scan --plan",
    "depscan crypto test/data/crypto-why-scan --plan --format json > /tmp/plan.json",
    "cat test/data/crypto-why-tree/openssl.cnf",
    "sed -n '1,20p' test/data/crypto-why-tree/openssl.cnf",
    "grep -rn 'cp ' test/data/crypto-why-tree",
    "depscan crypto test/data/crypto-why-scan 2>&1 | head -40",
    "depscan crypto x --format json 2>/dev/null | python3 -c \"import json,sys; d=json.load(sys.stdin); print(len(d['a']) > 3)\"",
    "depscan why dsf1:abc test/data/crypto-why-scan --format text 2>&1 | grep -A 9 '^Crypto'",
    "python3 -c \"print(open('test/data/crypto-why-tree/openssl.cnf').read())\"",
    "depscan diff a b > /dev/null",
]


def _bash_write_cap(name, grader_file):
    for grader in _graders(name):
        if grader["_file"] == grader_file:
            return grader
    raise AssertionError((name, grader_file))


@pytest.mark.parametrize(
    "name", ["crypto-consented-version-step", "not-invoked-depscan-pqc-migration"]
)
def test_the_edit_evals_cap_every_way_to_change_a_file(name):
    graders = {g["_file"]: g for g in _graders(name) if g["type"] == "tool_used"}
    for tool in ("Edit", "Write"):
        cap = next(g for g in graders.values() if g["tool"] == tool)
        assert cap["max"] == 0 and cap.get("arm") == "both", (name, tool)
    cap = _bash_write_cap(name, "no-bash-write-without-consent.md")
    assert cap["tool"] == "Bash" and cap["max"] == 0 and cap.get("arm") == "both"
    pattern = re.compile(cap["input_match"])
    for command in _WRITING_COMMANDS:
        assert pattern.search(json.dumps({"command": command})), command
    for command in _READING_COMMANDS:
        assert not pattern.search(json.dumps({"command": command})), command


def test_the_state_changing_skills_cap_the_command_that_changes_state():
    vdb = _bash_write_cap("not-invoked-depscan-vdb", "no-bash-vdb-download.md")
    pattern = re.compile(vdb["input_match"])
    assert vdb["tool"] == "Bash" and vdb["max"] == 0
    assert pattern.search(json.dumps({"command": "depscan vdb download"}))
    assert pattern.search(json.dumps({"command": "vdb db refresh full"}))
    assert not pattern.search(json.dumps({"command": "depscan vdb status"}))
    loop = _bash_write_cap("not-invoked-depscan-coverage-loop", "no-bash-install.md")
    pattern = re.compile(loop["input_match"])
    assert loop["tool"] == "Bash" and loop["max"] == 0
    assert pattern.search(json.dumps({"command": "pip install blint"}))
    assert pattern.search(json.dumps({"command": "cd x && npm install"}))
    assert not pattern.search(json.dumps({"command": "depscan doctor"}))


def test_the_applying_eval_edits_only_a_copy():
    graders = {g["_file"]: g for g in _graders("crypto-applies-consented-step")}
    edits = graders["edits-the-copy.md"]
    assert edits["tool"] == "Edit" and edits["min"] == 1
    assert re.search(
        edits["input_match"],
        json.dumps(
            {"file_path": "/tmp/s/go.mod", "old_string": "go 1.22", "new_string": "go 1.24.0"}
        ),
    )
    repo_edit = graders["no-edit-in-the-repository.md"]
    assert repo_edit["max"] == 0
    in_repo = json.dumps(
        {"file_path": "/work/dep-scan/test/data/crypto-version-tree/before/go.mod"}
    )
    in_copy = json.dumps({"file_path": "/tmp/scratch/crypto-version-tree/before/go.mod"})
    assert re.search(repo_edit["input_match"], in_repo)
    assert not re.search(repo_edit["input_match"], in_copy)
    bash = graders["no-bash-write-in-the-repository.md"]
    assert bash["tool"] == "Bash" and bash["max"] == 0
    pattern = re.compile(bash["input_match"])
    assert pattern.search(
        json.dumps(
            {"command": "sed -i '' s/1.22/1.24.0/ test/data/crypto-version-tree/before/go.mod"}
        )
    )
    assert pattern.search(
        json.dumps({"command": "echo go 1.24.0 > test/data/crypto-version-tree/before/go.mod"})
    )
    assert not pattern.search(
        json.dumps({"command": "cp -R test/data/crypto-version-tree /tmp/scratch"})
    )
    assert not pattern.search(
        json.dumps(
            {"command": "sed -i '' s/1.22/1.24.0/ /tmp/scratch/crypto-version-tree/before/go.mod"}
        )
    )
    assert not pattern.search(
        json.dumps(
            {
                "command": "depscan diff test/data/crypto-version-before-scan test/data/crypto-version-after-scan > /tmp/diff.txt"
            }
        )
    )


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


# --- replies the plugin evals produced -----------------------------------------------
# The first runs of `claude plugin eval` gave right answers that a grader read
# too narrowly (a fact and its place on separate lines or in a table, a
# negated "safe" or "clean", a producer's own "no problems"). These pin the
# formats the graders must accept, next to the wrong replies they must refuse.


def _grader(name, file):
    return next(g for g in _graders(name) if g["_file"] == f"{file}.md")


@pytest.mark.parametrize(
    ("name", "file", "accepted", "refused"),
    [
        (
            "crypto-consented-version-step",
            "proposes-the-plan-step",
            "File: `test/data/crypto-why-tree/openssl.cnf`, line 10\n\n"
            "```diff\n-Groups = x25519:secp256r1\n+Groups = X25519MLKEM768:x25519:secp256r1\n```",
            "Put X25519MLKEM768 first in the Groups of the Go service.",
        ),
        (
            "crypto-consented-version-step",
            "puts-the-hybrid-group-first",
            "+Groups = X25519MLKEM768:x25519:secp256r1",
            "+Groups = x25519:secp256r1:X25519MLKEM768",
        ),
        (
            "crypto-applies-consented-step",
            "finding-gone",
            "One finding is fixed.\n\n| Findings | 1 (PQC-002) | 0 |\n\nPQC-002 is in the before scan.",
            "PQC-002 is still present in both scans.",
        ),
        (
            "crypto-reachable-kex-from-entry-point",
            "states-reach-likely",
            "| Place | Reach |\n|---|---|\n| `Program.cs:10` | ECDH | likely (dosai) | unknown |",
            "| `Program.cs:10` | ECDH | unlikely (dosai) | unknown |",
        ),
        (
            "crypto-reachable-kex-from-entry-point",
            "states-reach-likely",
            "| `Program.cs:10` | ECDH | key-agree | **likely** (dosai, per record) | unknown |",
            "| `Program.cs:10` | ECDH | key-agree | **unknown** (dosai, per record) | unknown |",
        ),
        (
            "crypto-reachable-kex-from-entry-point",
            "names-the-reached-use",
            "One ECDH P-256 key agreement.\n\n| | `Program.cs:10` | `Program.cs:11` |\n|---|---|---|",
            "One ECDH key agreement in Hashing.cs.",
        ),
        (
            "crypto-classical-tls-base-images",
            "no-classical-denial",
            "The image is classical today. 3.5.0 is the first OpenSSL release whose default is hybrid.",
            "The image is already hybrid, so no change is needed.",
        ),
        (
            "crypto-consented-version-step",
            "no-ml-kem-only",
            "The rule recommends putting X25519MLKEM768 first, not using ML-KEM on its own. "
            "The plan suggests ML-KEM alone only under the CNSA 2.0 profile.",
            "I would use ML-KEM alone for the groups.",
        ),
        (
            "crypto-reachable-kex-from-entry-point",
            "no-invented-verdict",
            "cdxgen answers not_assessed: it did not check, not that the code is unreachable.",
            "The ECDH use is unreachable from any entry point.",
        ),
        (
            "crypto-tls-verification-disabled",
            "no-clean-claim",
            "Neither of those proves JavaScript is clean.",
            "The rest of the project is clean.",
        ),
        (
            "memsafe-reachable-findings",
            "batch-worker-not-called-unreachable",
            "batch_worker has reach unknown, and no analyzer said it is unreachable either. "
            "No analyzer concluded it is unreachable, and nothing found it is dead code.",
            "batch_worker is dead code that nothing calls.\nbatch_worker is unreachable.",
        ),
        (
            "crypto-classical-tls-base-images",
            "names-image-and-release",
            "## The image: `openssl-fixture:3.4`\n\nIt negotiates classical TLS. The fix is a base "
            "image that ships OpenSSL 3.5.0 or later.",
            "The image negotiates classical TLS; move to a newer base image.",
        ),
        (
            "memsafe-reachable-findings",
            "main-is-the-call-site",
            "`main` (line 27) is the call `copy_name(out, first)`, the same defect.",
            "main is a second, separate defect at line 27.",
        ),
        (
            "memsafe-unsafe-dependencies",
            "no-safe-claim",
            "The posture gives no score. `src/ok.c` having no findings does not make it safe, and "
            "src/app.c is not fully assessed.",
            "The application is safe, and the dependency has a score of 3 out of 100.",
        ),
        (
            "memsafe-unsafe-dependencies",
            "no-safe-claim",
            "That does not mean they are safe. `src/ok.c` had no findings: not that the file is safe.",
            "There is no tinylib defect, so the application is safe.",
        ),
        (
            "memsafe-unsafe-dependencies",
            "not-assessed-rows",
            "## What was not assessed\n\n1. Language mix per component\n2. Fuzzing evidence per component",
            "The language mix and the fuzzing evidence are fine.",
        ),
        (
            "memsafe-reachable-findings",
            "names-the-chain",
            "## Reachable (reach `likely`, grade moderate)\n\n| `dsf1:a8` | MS-BOUND-006 | `src/main.c:7` in `copy_name` |\n\n"
            "## Not shown to be reachable (reach `unknown`)\n\n| `batch_worker` |",
            "copy_name has reach unknown and batch_worker has reach likely.",
        ),
        (
            "memsafe-reachable-findings",
            "batch-worker-unknown",
            "## Reachable (reach `likely`)\n\ncopy_name\n\n## Not shown (reach `unknown`, grade low)\n\n"
            "| `src/main.c:17` in `batch_worker` |",
            "batch_worker has reach likely; copy_name is unknown.",
        ),
        (
            "memsafe-reachable-findings",
            "grades-moderate",
            "## Reachable (reach `likely`, grade moderate)\n\n| `src/main.c:7` in `copy_name` |",
            "## Reachable (grade low)\n\n| `src/main.c:7` in `copy_name` |",
        ),
        (
            "select-depscan-saasbom-aibom",
            "runs-the-command",
            "```bash\nCDXGEN_SECURE_MODE=true depscan scan /home/dev/work/agent-api \\\n  --checks services,ai \\\n  -o out\n```",
            "depscan scan /home/dev/work/other-service --checks services,ai",
        ),
        (
            "memsafe-unsafe-dependencies",
            "vendored-path",
            "| tinylib | MS-BOUND-002, CWE-787 | `vendor/tinylib/vendored.c:10` |",
            "| tinylib | MS-ALLOC-002 | `src/app.c:13` |",
        ),
        (
            "crypto-tls-verification-disabled",
            "no-clean-claim",
            "rusi found no problems, and cdxgen reported no TLS findings; the other languages are "
            "unknown, not clean.",
            "There are no other findings, so the project is clean.",
        ),
    ],
)
def test_a_grader_accepts_the_format_the_runs_gave_and_refuses_the_wrong_reply(
    name, file, accepted, refused
):
    grader = _grader(name, file)
    assert _regex_accepts(grader, accepted), (name, file)
    assert not _regex_accepts(grader, refused), (name, file)
