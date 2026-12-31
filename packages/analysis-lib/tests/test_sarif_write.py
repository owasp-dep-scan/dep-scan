"""The SARIF 2.1.0 log built from findings.

The shapes code scanning reads, the fingerprints that stay stable, the
suppressions a triage decision makes, and the limits of an upload, all
validated offline against the vendored schema.
"""

import gzip
import json
from hashlib import sha256
from pathlib import Path
from typing import Any, Dict, List, Optional

from jsonschema import Draft202012Validator

from analysis_lib.findings.sarif_write import (
    FINGERPRINT_KEY,
    MAX_RUNS_PER_FILE,
    SRCROOT,
    build_log,
    build_runs,
    log_from_findings,
    serialise,
    split_files,
)

_SCHEMA = Path(__file__).resolve().parents[3] / "contrib/schemas/sarif-2.1.0.schema.json"


def finding(
    rule: str = "CVE-2026-1",
    category: str = "vulnerability",
    *,
    components: Optional[List[str]] = None,
    severity: str = "high",
    grade: str = "high",
    triage: Optional[Dict[str, Any]] = None,
    witness: Optional[str] = None,
    exploitability: Optional[Dict[str, Any]] = None,
    **fields: Any,
) -> Dict[str, Any]:
    """One finding document, the shape the findings file and the VDR
    builder publish."""
    axes = {
        "presence": "likely",
        "reach": "proven" if witness else "not_assessed",
        "exposure": "likely",
        "barrier": "refuted",
    }
    doc: Dict[str, Any] = {
        "id": f"dsf1:{rule}-{(components or ['pkg:npm/lodash@4.17.20'])[0]}",
        "category": category,
        "rule": rule,
        "title": f"{rule} affects {(components or ['pkg:npm/lodash@4.17.20'])[0]}",
        "severity": severity,
        "components": components or ["pkg:npm/lodash@4.17.20"],
        "exploitability": exploitability
        or {"axes": axes, "grade": grade, "witness": witness, "sources": {}},
        "fix": {"fixed_versions": ["4.17.21"]},
        "cwes": [400],
    }
    if triage:
        doc["triage"] = triage
    doc.update(fields)
    return doc


def validate_log(document: Dict[str, Any]) -> List[str]:
    validator = Draft202012Validator(json.loads(_SCHEMA.read_text()))
    errors = sorted(validator.iter_errors(document), key=lambda error: list(error.path))
    return [f"{'/'.join(str(p) for p in e.path)}: {e.message}" for e in errors]


def one_log(findings, **kwargs) -> Dict[str, Any]:
    documents = log_from_findings(findings, **kwargs)
    assert len(documents) == 1
    return documents[0]


# --- the shapes ----------------------------------------------------------------


def test_log_is_sarif_2_1_0_and_validates_against_the_vendored_schema():
    document = one_log([finding()], driver_version="7.0.0")
    assert document["version"] == "2.1.0"
    assert document["$schema"].endswith("sarif-2.1.0.json")
    assert validate_log(document) == []


def test_every_category_reports_into_one_driver_run():
    findings = [
        finding("CVE-2026-1"),
        finding("CVE-2026-2"),
        finding("CVE-2026-1", components=["pkg:npm/tar@6.0.0"]),
        finding("INT-001", category="supply-chain", severity="high"),
        finding("BH-1", category="binary-hardening", severity="medium"),
        finding("MAL-1", category="malware", severity="critical"),
    ]
    runs = build_runs(findings)
    assert len(runs) == 1
    run = runs[0]
    assert run["tool"]["driver"]["name"] == "dep-scan"
    rule_ids = sorted(rule["id"] for rule in run["tool"]["driver"]["rules"])
    assert rule_ids == ["BH-1", "CVE-2026-1", "CVE-2026-2", "INT-001", "MAL-1"]
    assert len(run["results"]) == 6
    categories = {result["properties"]["category"] for result in run["results"]}
    assert categories == {"vulnerability", "supply-chain", "binary-hardening", "malware"}


def test_rules_carry_descriptions_tags_level_and_help():
    advisory = {
        "id": "CVE-2026-1",
        "description": "Prototype pollution in lodash.",
        "advisories": [{"url": "https://nvd.example/CVE-2026-1"}],
        "ratings": [{"severity": "high", "score": 7.4, "method": "CVSSv31"}],
    }
    run = build_runs([finding()], advisory_entries={"CVE-2026-1": advisory})[0]
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["shortDescription"]["text"] == "CVE-2026-1 affects pkg:npm/lodash@4.17.20"
    assert rule["fullDescription"]["text"] == "Prototype pollution in lodash."
    assert rule["helpUri"] == "https://nvd.example/CVE-2026-1"
    # Every CWE tag is in the form code scanning renders as CWE links.
    assert rule["properties"]["tags"] == ["vulnerability", "external/cwe/cwe-400"]
    assert rule["properties"]["security-severity"] == "7.4"
    assert rule["defaultConfiguration"]["level"] == "error"
    assert rule["help"]["text"] == (
        "CVE-2026-1 affects pkg:npm/lodash@4.17.20. Update to 4.17.21 to resolve the finding."
    )
    assert "[What this rule means]" in rule["help"]["markdown"]


def test_a_rule_defaults_to_the_most_severe_of_its_findings():
    findings = [
        finding("CVE-2026-1", severity="medium"),
        finding("CVE-2026-1", components=["pkg:npm/tar@6.0.0"], severity="critical"),
    ]
    rule = build_runs(findings)[0]["tool"]["driver"]["rules"][0]
    assert rule["defaultConfiguration"]["level"] == "error"


def test_results_carry_fingerprints_properties_and_locations():
    document = one_log(
        [finding()],
        declaring={"pkg:npm/lodash@4.17.20": ["package-lock.json"]},
    )
    run = document["runs"][0]
    assert SRCROOT in run["originalUriBaseIds"]
    result = run["results"][0]
    assert result["ruleId"] == "CVE-2026-1"
    assert result["level"] == "error"
    assert result["partialFingerprints"][FINGERPRINT_KEY].startswith("dsf1:")
    assert result["properties"]["grade"] == "high"
    assert result["properties"]["axes"]["presence"] == "likely"
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"].startswith("package-lock.json")
    assert location["artifactLocation"]["uriBaseId"] == SRCROOT


def test_code_flows_come_from_the_witness_path():
    witness = [{"file": "app.js", "line": 3, "name": "handler"}, {"file": "lib.js", "line": 8}]
    document = one_log([finding(witness="ev-flow")], witness_paths={"ev-flow": witness})
    flows = document["runs"][0]["results"][0]["codeFlows"]
    assert flows, "a witness path renders a code flow"
    states = flows[0]["threadFlows"][0]["locations"]
    # A threadFlowLocation wraps the location; a numeric id is not a
    # thread flow id.
    assert [loc["location"]["physicalLocation"]["artifactLocation"]["uri"] for loc in states] == [
        "app.js",
        "lib.js",
    ]
    assert "handler" in states[0]["location"]["message"]["text"]
    assert all("id" not in flow for flow in flows[0]["threadFlows"])
    # The whole document, code flows included, validates offline.
    assert validate_log(document) == []


def test_a_module_frame_without_a_file_is_a_message_location():
    # A physicalLocation needs an artifact, which a module frame without a
    # file names none of; the frame is a message on the location.
    witness = [{"line": 5, "name": ":program"}]
    document = one_log([finding(witness="ev-flow")], witness_paths={"ev-flow": witness})
    assert validate_log(document) == []
    state = document["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"][0]
    assert "line 5" in state["location"]["message"]["text"]
    assert ":program" in state["location"]["message"]["text"]
    assert "physicalLocation" not in state["location"]


def test_a_location_walks_declaring_manifest_then_root_manifest_then_message():
    """The chain a finding with no source location walks: the declaring
    manifest, the scanned root's own manifest, and only then a
    result-level message with no physical location, which the upload
    accepts but code scanning cannot display. The scan directory's
    manifest is never a location; on master it was the last fallback."""
    doc_finding = finding("INT-001", category="supply-chain", components=["pkg:npm/semver@7.6.0"])
    document = one_log(
        [doc_finding], declaring={"pkg:npm/semver@7.6.0": ["libs/semver/package-lock.json"]}
    )
    location = document["runs"][0]["results"][0]["locations"][0]
    assert (
        location["physicalLocation"]["artifactLocation"]["uri"] == "libs/semver/package-lock.json"
    )
    assert "declares the affected package" in location["message"]["text"]

    document = one_log([doc_finding], root_manifests=["package.json"])
    location = document["runs"][0]["results"][0]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "package.json"
    assert "scanned root's own manifest" in location["message"]["text"]

    document = one_log([doc_finding])
    result = document["runs"][0]["results"][0]
    assert result["locations"] == []
    assert validate_log(document) == []


def test_an_absolute_outside_root_or_climbing_path_never_becomes_a_location():
    """A path under the scanned root is made relative, whatever shape it
    arrived in; anything else absolute, or a path that climbs with ..,
    falls through the location chain instead of pointing outside."""
    outside = finding(locations=[{"file": "/var/data/elsewhere/app.js", "line": 3}])
    document = one_log([outside], root="/home/dev/project")
    assert document["runs"][0]["results"][0]["locations"] == []

    absolute_inside = finding(locations=[{"file": "/home/dev/project/src/app.js", "line": 3}])
    document = one_log([absolute_inside], root="/home/dev/project")
    location = document["runs"][0]["results"][0]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "src/app.js"

    windows = finding(locations=[{"file": "C:\\dev\\project\\src\\app.js", "line": 3}])
    document = one_log([windows], root="C:/dev/project")
    location = document["runs"][0]["results"][0]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "src/app.js"

    climbing = finding(locations=[{"file": "../secrets/app.js", "line": 3}])
    document = one_log([climbing], root="/home/dev/project")
    assert document["runs"][0]["results"][0]["locations"] == []


# --- the fingerprints and the suppressions -------------------------------------


def test_fingerprints_are_stable_across_runs_and_orders():
    findings = [finding("CVE-2026-1"), finding("CVE-2026-2")]
    first = one_log(list(findings))["runs"][0]["results"]
    second = one_log(list(reversed(findings)))["runs"][0]["results"]
    ids_first = {r["ruleId"]: r["partialFingerprints"][FINGERPRINT_KEY] for r in first}
    ids_second = {r["ruleId"]: r["partialFingerprints"][FINGERPRINT_KEY] for r in second}
    assert ids_first == ids_second


def test_serialised_output_is_stable_for_one_input():
    findings = [finding("CVE-2026-1"), finding("CVE-2026-2")]
    assert serialise(build_log(build_runs(findings))) == serialise(
        build_log(build_runs(list(findings)))
    )


def test_a_suppressed_finding_carries_a_suppression():
    doc_finding = finding(
        triage={
            "state": "false_positive",
            "justification": "code_not_present",
            "detail": "not shipped; Decided by alice on 2026-06-01T10:00:00Z",
            "author": "alice",
        }
    )
    document = one_log([doc_finding])
    suppression = document["runs"][0]["results"][0]["suppressions"][0]
    assert suppression["kind"] == "external"
    assert suppression["status"] == "accepted"
    assert "Decided by alice" in suppression["justification"]
    assert suppression["properties"]["state"] == "false_positive"
    assert suppression["properties"]["author"] == "alice"


def test_an_undecided_finding_has_no_suppression():
    document = one_log([finding()])
    assert "suppressions" not in document["runs"][0]["results"][0]


# --- the limits ----------------------------------------------------------------


def test_runs_split_into_files_at_the_documented_cap():
    runs = build_log(build_runs([finding()]))["runs"] * (MAX_RUNS_PER_FILE + 1)
    files = split_files(runs)
    assert len(files) == 2
    assert [len(group) for group in files] == [MAX_RUNS_PER_FILE, 1]
    documents = [build_log(group) for group in files]
    assert all(validate_log(document) == [] for document in documents)
    assert sum(len(d["runs"]) for d in documents) == len(runs)


def test_thread_flow_locations_are_capped():
    witness = [{"file": "app.js", "line": n} for n in range(1, 61)]
    findings = [
        finding(
            witness="ev-flow", exploitability={"axes": {}, "grade": "high", "witness": "ev-flow"}
        )
    ]
    document = one_log(findings, witness_paths={"ev-flow": witness * 40})
    flow = document["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]
    assert len(flow["locations"]) <= 1_000


def test_a_file_stays_under_the_gzip_upload_cap_for_a_fixture():
    # The synthetic scan of a real-sized fixture serialises far below the
    # documented 10 MB gzip cap; the assertion keeps the property visible.
    findings = [finding(f"CVE-2026-{n}") for n in range(200)]
    document = one_log(findings)
    assert len(gzip.compress(serialise(document).encode())) < 10 * 1024 * 1024


def test_files_pack_by_gzipped_size_not_only_by_count(monkeypatch):
    # A tiny cap stands in for the documented one: three runs that each
    # fit twice but not three times pack two and one.
    from analysis_lib.findings import sarif_write

    run = build_runs([finding()])[0]
    one = len(gzip.compress(serialise(build_log([run])).encode()))
    monkeypatch.setattr(sarif_write, "MAX_UPLOAD_BYTES", one * 2)
    files = split_files([dict(run), dict(run), dict(run)])
    assert [len(group) for group in files] == [2, 1]


def test_a_run_over_the_gzip_cap_is_halved_into_runs_that_fit(monkeypatch):
    # The count caps cannot see bytes: a run of few results with long text
    # can still cross the size cap. The writer halves it until each file
    # fits; one result alone over the cap is kept whole, because SARIF has
    # no smaller unit to split. Digests stand in for prose, because they do
    # not compress the way repeated padding does.
    from analysis_lib.findings import sarif_write

    cap = 2_000
    monkeypatch.setattr(sarif_write, "MAX_UPLOAD_BYTES", cap)
    titles = [
        "see " + "".join(sha256(f"{n}-{i}".encode()).hexdigest() for i in range(24))
        for n in range(8)
    ]
    findings = [finding(f"CVE-2026-{n}", title=title) for n, title in enumerate(titles)]
    documents = log_from_findings(findings)
    assert len(documents) > 1
    for document in documents:
        size = len(gzip.compress(serialise(document).encode()))
        results = sum(len(run["results"]) for run in document["runs"])
        assert size <= cap or results == 1
        assert validate_log(document) == []
    assert sum(len(run["results"]) for d in documents for run in d["runs"]) == 8


def test_a_non_numeric_line_does_not_take_the_write_down():
    # A hand-saved finding can carry a line the schema would refuse; the
    # location keeps its artifact and drops the region instead of failing
    # the whole write.
    findings = [finding(locations=[{"file": "app.js", "line": "12-or-so"}])]
    document = one_log(findings)
    location = document["runs"][0]["results"][0]["locations"][0]
    assert "region" not in location["physicalLocation"]
    assert validate_log(document) == []


def test_an_expired_decision_suppresses_nothing():
    """An expired triage decision is not a decision: the result carries no
    suppression, on master it did."""
    from datetime import datetime, timezone

    from analysis_lib.findings.decisions import is_expired

    expired = {
        "state": "not_affected",
        "justification": "code_not_present",
        "author": "alice",
        "expires": "2026-01-01T00:00:00Z",
    }
    assert is_expired(expired["expires"], datetime(2026, 6, 1, tzinfo=timezone.utc))
    document = one_log([finding(triage=expired)])
    assert "suppressions" not in document["runs"][0]["results"][0]

    live = dict(expired, expires="2099-01-01T00:00:00Z")
    document = one_log([finding(triage=live)])
    assert document["runs"][0]["results"][0]["suppressions"][0]["kind"] == "external"


# --- run identity, categories and workspace scopes -----------------------------


def _run_ids(documents) -> List[str]:
    return [run["automationDetails"]["id"] for d in documents for run in d["runs"]]


def test_every_run_carries_a_distinct_tool_and_category(monkeypatch):
    """The identity GitHub reads: each run names itself dep-scan/<scope>/,
    and no two runs of the log share the tool and the category parsed the
    way the SARIF support page parses it (everything before the last
    slash). A scope over the per-run caps splits into every one of its
    fixed buckets, each with its own id."""
    from analysis_lib.findings import sarif_write
    from analysis_lib.findings.sarif_write import automation_id, category_of

    findings = [finding(f"CVE-2026-{n}") for n in range(3)]
    document = one_log(findings)
    assert _run_ids([document]) == ["dep-scan/root/"]
    # Force the split through a tiny per-run cap.
    monkeypatch.setattr(sarif_write, "MAX_RESULTS_PER_RUN", 2)
    runs = sarif_write.build_runs(findings)
    assert len(runs) == sarif_write.SCOPE_BUCKETS
    keys = {(r["tool"]["driver"]["name"], category_of(r["automationDetails"]["id"])) for r in runs}
    assert len(keys) == len(runs), "no two runs share a tool and category"
    ids = [r["automationDetails"]["id"] for r in runs]
    assert ids[0] == automation_id("", "bucket-01") == "dep-scan/root/bucket-01/"
    assert sum(len(r["results"]) for r in runs) == 3


def test_a_finding_keeps_its_category_whatever_else_the_scan_found(monkeypatch):
    """The category of a finding depends on where it lives and on its
    fingerprint, never on how many other findings the scan has: alone or
    among many it lands in the same run, and when its scope is split it
    lands in the same bucket however the others change. On the earlier
    writer the part number in the id moved with the count."""
    from analysis_lib.findings import sarif_write

    target = finding("CVE-2026-7")

    def run_of(findings) -> str:
        for run in sarif_write.build_runs(findings):
            for result in run["results"]:
                if result["partialFingerprints"][FINGERPRINT_KEY] == target["id"]:
                    return run["automationDetails"]["id"]
        raise AssertionError("the target finding is in no run")

    assert run_of([target]) == run_of([finding(f"CVE-2026-{n}") for n in range(40)] + [target])
    monkeypatch.setattr(sarif_write, "MAX_RESULTS_PER_RUN", 8)
    few = run_of([finding(f"CVE-2026-{n}") for n in range(10)])
    many = run_of([finding(f"CVE-2026-{n}") for n in range(30)])
    assert few == many and "/bucket-" in few


def test_a_size_split_gives_every_run_in_every_file_its_own_id(monkeypatch):
    """The last-resort halving of a bucket still over the size cap names
    each part; on the earlier writer the halves kept the id of the run they
    came from, so two runs of one upload shared a category."""
    from analysis_lib.findings import sarif_write

    monkeypatch.setattr(sarif_write, "MAX_UPLOAD_BYTES", 2_000)
    monkeypatch.setattr(sarif_write, "SCOPE_BUCKETS", 1)
    titles = [
        "see " + "".join(sha256(f"{n}-{i}".encode()).hexdigest() for i in range(6))
        for n in range(12)
    ]
    findings = [finding(f"CVE-2026-{n}", title=title) for n, title in enumerate(titles)]
    documents = log_from_findings(findings)
    ids = _run_ids(documents)
    assert len(ids) > 1, "the tiny cap forces the halving this test checks"
    assert len(set(ids)) == len(ids)
    assert all(run_id.startswith("dep-scan/root/bucket-01/part-") for run_id in ids)
    assert sum(len(run["results"]) for d in documents for run in d["runs"]) == 12


def test_an_empty_scan_still_writes_its_scope_run():
    """A scan with no findings uploads an empty run under the same
    category, so the alerts of the previous scan close."""
    assert _run_ids(log_from_findings([])) == ["dep-scan/root/"]
    assert _run_ids(
        log_from_findings([], root="/work/repo/services/web", repository_root="/work/repo")
    ) == ["dep-scan/services/web/"]


def test_workspace_units_get_their_own_runs():
    """One run per unit, named for it, with no category shared, beside the
    run of the scanned root itself; the union of the runs' results is the
    finding set with no duplicates."""
    findings = [
        finding("CVE-2026-1"),
        finding("CVE-2026-2", components=["pkg:npm/tar@6.0.0"]),
    ]
    scopes = {"CVE-2026-1": "web", "CVE-2026-2": "api"}
    runs = build_runs(
        findings, scope_of=lambda f: scopes[str(f.get("rule"))], known_scopes=["web", "api", "cli"]
    )
    ids = [run["automationDetails"]["id"] for run in runs]
    assert ids == ["dep-scan/root/", "dep-scan/api/", "dep-scan/cli/", "dep-scan/web/"]
    stated = [result["ruleId"] for run in runs for result in run["results"]]
    assert sorted(stated) == ["CVE-2026-1", "CVE-2026-2"]
    for run in runs:
        assert SRCROOT in run["originalUriBaseIds"]


# --- locations relative to the repository --------------------------------------


def test_locations_and_scope_are_relative_to_the_repository_top():
    """Code scanning resolves a location against the repository root, so a
    scan of a subdirectory points at its files by their path from the top,
    and its scope is that path; the root of the repository is the scope
    root, never "./" or the basename."""
    doc_finding = finding(
        locations=[{"file": "src/./app.js", "line": 3}],
        components=["pkg:npm/lodash@4.17.20"],
    )
    documents = log_from_findings(
        [doc_finding, finding("CVE-2026-2")],
        root="/work/repo/test/data/ci-fixture",
        repository_root="/work/repo",
        declaring={"pkg:npm/lodash@4.17.20": ["package-lock.json"]},
    )
    run = documents[0]["runs"][0]
    assert run["automationDetails"]["id"] == "dep-scan/test/data/ci-fixture/"
    uris = [
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for result in run["results"]
    ]
    assert uris == ["test/data/ci-fixture/src/app.js", "test/data/ci-fixture/package-lock.json"]

    absolute = finding(locations=[{"file": "/work/repo/lib/x.js", "line": 1}])
    run = log_from_findings(
        [absolute], root="/work/repo/test/data/ci-fixture", repository_root="/work/repo"
    )[0]["runs"][0]
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "lib/x.js"
    )

    run = log_from_findings([finding()], root="/work/repo", repository_root="/work/repo")[0][
        "runs"
    ][0]
    assert run["automationDetails"]["id"] == "dep-scan/root/"


def test_uri_reads_the_awkward_path_shapes():
    from analysis_lib.findings.sarif_write import SourceTree, _uri

    # A drive-relative path depends on a working directory nobody recorded.
    assert _uri("C:foo.js", "C:/dev/project") is None
    assert _uri("src/./a.js") == "src/a.js"
    assert _uri("./src//a.js") == "src/a.js"
    # The root itself is a directory, not a file to point at.
    assert _uri("/home/dev/project", "/home/dev/project") is None
    assert _uri(".", "/home/dev/project") is None
    # A Windows drive letter, and the rest of a Windows path, compare
    # without regard to case.
    assert _uri("c:\\Dev\\Project\\src\\a.js", "C:/dev/project") == "src/a.js"
    assert _uri("//Server/Share/proj/a.js", "\\\\server\\share\\proj") == "a.js"
    # A POSIX path stays case-sensitive.
    assert _uri("/Home/dev/project/a.js", "/home/dev/project") is None
    tree = SourceTree(root="D:/repo/app", top="d:/repo")
    assert _uri("D:\\repo\\app\\pom.xml", tree) == "app/pom.xml"
    assert _uri("pom.xml", tree) == "app/pom.xml"


# --- rule text -----------------------------------------------------------------


def test_short_and_full_descriptions_differ_and_help_names_every_fix():
    """The short description is the title and the full one the
    description; with no advisory prose the full description still says
    something the short one does not. A rule whose findings are fixed in
    different versions does not borrow the first finding's version."""
    findings = [
        finding("CVE-2026-1"),
        finding("CVE-2026-1", components=["pkg:npm/tar@6.0.0"], fix={"fixed_versions": ["6.1.0"]}),
    ]
    rule = build_runs(findings)[0]["tool"]["driver"]["rules"][0]
    assert rule["shortDescription"]["text"] != rule["fullDescription"]["text"]
    assert "4.17.21" in rule["help"]["text"] and "6.1.0" in rule["help"]["text"]
    assert "varies" in rule["help"]["text"]

    advisory = {"id": "CVE-2026-1", "description": "CVE-2026-1 affects pkg:npm/lodash@4.17.20."}
    rule = build_runs([finding()], advisory_entries={"CVE-2026-1": advisory})[0]["tool"]["driver"][
        "rules"
    ][0]
    assert rule["shortDescription"]["text"] != rule["fullDescription"]["text"]


def test_a_finding_without_an_id_is_skipped_and_counted():
    """A finding without an id has nothing baselines and decisions can
    key on, so the log skips it and counts the skip; on master it wrote
    the fingerprint 'None'."""
    skipped: List[str] = []
    no_id = finding("CVE-2026-3")
    no_id["id"] = ""
    document = one_log([finding("CVE-2026-1"), no_id], skipped=skipped)
    fingerprints = [
        result["partialFingerprints"][FINGERPRINT_KEY]
        for run in document["runs"]
        for result in run["results"]
    ]
    assert fingerprints == [finding("CVE-2026-1")["id"]]
    assert len(skipped) == 1


def test_messages_never_say_none_and_never_double_a_period():
    titleless = finding("CVE-2026-1")
    del titleless["title"]
    document = one_log([titleless])
    message = document["runs"][0]["results"][0]["message"]["text"]
    assert "None" not in message
    assert message.startswith("CVE-2026-1. ")

    dotted = finding("CVE-2026-1", title="Prototype pollution in lodash.")
    document = one_log([dotted])
    message = document["runs"][0]["results"][0]["message"]["text"]
    assert "lodash.. " not in message and "lodash." in message


def test_android_and_tampering_rules_name_their_own_next_step():
    """A rebuild with another compiler option fixes none of these."""
    for rule, words in (
        ("CHECK_ANDROID_DEBUGGABLE", "android:debuggable"),
        ("CHECK_ANDROID_CLEARTEXT_TRAFFIC", "cleartext traffic"),
        ("CHECK_ANDROID_USER_CA_TRUSTED", "debug-overrides"),
        ("CHECK_ANDROID_PIN_SET", "backup key"),
        ("CHECK_STUBBED_TLS_VERIFY", "official build"),
        ("CHECK_STUBBED_FUNCTIONS", "publisher"),
    ):
        finding = {
            "id": "dsf1:" + "a" * 64,
            "category": "binary-hardening",
            "rule": rule,
            "title": "t",
            "severity": "high",
            "locations": [{"binary": "app.apk"}],
        }
        (run,) = build_runs([finding])
        (entry,) = run["tool"]["driver"]["rules"]
        assert words in entry["help"]["text"]
        assert "hardening option" not in json.dumps(run)
