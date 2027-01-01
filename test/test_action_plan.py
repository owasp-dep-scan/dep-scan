"""The action plan of the HTML report: the order of the steps, what each
says, the status word, and what the page renders from it.

The plan is built from small hand-made documents, so each case states its
own input. The page tests render the same documents through
``html_report.render_documents``.
"""

import shutil
from pathlib import Path

import pytest

from analysis_lib.notices import REPLACE_ADVICE
from depscan.lib import action_plan, html_report
from test.test_html_report import audit, render_saved_scan, validate_with_vnu


def fid(letter: str) -> str:
    return "dsf1:" + letter * 64


def finding(letter, purl, **extra):
    return {
        "id": fid(letter),
        "category": "vulnerability",
        "rule": f"CVE-2026-{letter}",
        "title": f"Title {letter}",
        "severity": "high",
        "components": [purl],
        **extra,
    }


def item(letter, purl, cluster="", position=1, target="", **reasons):
    fix = {"targetVersion": target} if target else {}
    return {
        "position": position,
        "id": fid(letter),
        "rule": f"CVE-2026-{letter}",
        "title": f"Title {letter}",
        "severity": "high",
        "components": [purl],
        "clusterId": cluster,
        "reasons": {"fix": fix, **reasons},
        "next": [{"kind": "why", "command": "depscan why x /home/someone/scan"}],
    }


def cluster(cid, package, letters, targets, **extra):
    return {
        "id": cid,
        "package": package,
        "resolves": [fid(letter) for letter in letters],
        "resolvesCount": len(letters),
        "targets": targets,
        "inFocus": True,
        **extra,
    }


def focus_doc(items=(), clusters=(), **verdict):
    return {
        "verdict": {"focusCount": len(items), "candidates": len(items), **verdict},
        "items": list(items),
        "clusters": list(clusters),
    }


LODASH = "pkg:npm/lodash@4.17.20"
LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
LODASH_TARGET = {
    "fromVersions": ["4.17.20"],
    "targetVersion": "4.17.21",
    "upgradeCommand": "npm install lodash@4.17.21",
}


def plan(findings=(), **kwargs):
    return action_plan.build_action_plan(findings=list(findings), **kwargs)


def titles(result):
    return [step["title"] for step in result["steps"]]


def render(tmp_path: Path, findings, focus=None, expectations=None, manifest=None) -> str:
    return html_report.render_documents(
        findings=findings,
        focus=focus,
        expectations=expectations,
        manifest=manifest,
        out_path=str(tmp_path / "depscan.html"),
    )


def actions_of(html: str) -> str:
    return html[html.index('<section id="actions">') : html.index('<section id="summary">')]


def test_steps_follow_the_focus_order_one_per_package():
    findings = [finding("a", LODASH), finding("b", LOG4J), finding("c", LODASH)]
    focus = focus_doc(
        [
            item("c", LODASH, "cl-l", position=3, target="4.17.21"),
            item("b", LOG4J, "cl-j", position=1, target="2.17.1"),
            item("a", LODASH, "cl-l", position=2, target="4.17.21"),
        ],
        [
            cluster("cl-l", "pkg:npm/lodash", "ac", [LODASH_TARGET]),
            cluster(
                "cl-j",
                "pkg:maven/org.apache.logging.log4j/log4j-core",
                "b",
                [{"fromVersions": ["2.14.1"], "targetVersion": "2.17.1"}],
            ),
        ],
    )
    result = plan(findings, focus=focus)
    assert titles(result) == [
        "Upgrade log4j-core from 2.14.1 to 2.17.1",
        "Upgrade lodash from 4.17.20 to 4.17.21",
    ]
    lodash = result["steps"][1]
    assert [f["dom_id"] for f in lodash["findings"]] == ["finding-0", "finding-2"]
    assert lodash["resolves"] == 2
    assert lodash["changes"][0]["command"] == "npm install lodash@4.17.21"


def test_a_cluster_with_several_targets_lists_each_line_that_applies():
    old, new = "pkg:npm/semver@5.7.1", "pkg:npm/semver@7.5.0"
    targets = [
        {"fromVersions": ["5.7.1"], "targetVersion": "5.7.2"},
        {"fromVersions": ["7.5.0"], "targetVersion": "7.5.2", "targetCheck": "verified"},
        {"fromVersions": ["6.3.0"], "targetVersion": "6.3.1"},
    ]
    focus = focus_doc(
        [
            item("a", old, "cl", position=1, target="5.7.2"),
            item("b", new, "cl", position=2, target="7.5.2"),
        ],
        [cluster("cl", "pkg:npm/semver", "ab", targets, targetCheck="unverified")],
    )
    (step,) = plan([], focus=focus)["steps"]
    assert step["title"] == "Upgrade semver"
    assert [(c["from"], c["to"], c["check"]) for c in step["changes"]] == [
        ("5.7.1", "5.7.2", "unverified"),
        ("7.5.0", "7.5.2", "verified"),
    ]


WARNING = "4.17.21 is itself affected by CVE-NEW. The next major version, 5.0.0, has no known advisories."


@pytest.mark.parametrize("dependency", ["direct", "transitive"])
def test_a_target_warning_is_said_once_in_the_step(tmp_path, dependency):
    target = {
        **LODASH_TARGET,
        "otherAdvisoriesAtTarget": ["CVE-NEW", "CVE-OLD"],
        "newAdvisoriesAtTarget": ["CVE-NEW"],
        "targetWarning": WARNING,
    }
    advice = f"Upgrade npm/lodash to 4.17.21 to resolve 1 finding. {WARNING}"
    focus = focus_doc(
        [item("a", LODASH, "cl", target="4.17.21")],
        [
            cluster(
                "cl",
                "pkg:npm/lodash",
                "a",
                [target],
                recommendation=advice,
                dependencyType=dependency,
            )
        ],
    )
    (step,) = plan([], focus=focus)["steps"]
    assert step["changes"][0]["others"] == ["CVE-OLD"]
    html = render(tmp_path, [finding("a", LODASH)], focus=focus)
    assert actions_of(html).count(WARNING) == 1
    table = html[html.index('<section id="clusters">') :]
    assert table.count(WARNING) == 1


def test_a_warning_shows_on_an_upgrade_for_later_and_is_escaped(tmp_path):
    target = {**LODASH_TARGET, "targetWarning": "<script>alert(1)</script> affects it"}
    focus = focus_doc([], [cluster("cl", "pkg:npm/lodash", "a", [target], inFocus=False)])
    html = render(tmp_path, [finding("a", LODASH)], focus=focus)
    assert "&lt;script&gt;alert(1)&lt;/script&gt; affects it" in actions_of(html)
    assert "<script>alert(1)" not in html


def test_transitive_major_and_unverified_are_said():
    purl = "pkg:maven/org.yaml/snakeyaml@1.30"
    focus = focus_doc(
        [item("a", purl, "cl", target="2.0")],
        [
            cluster(
                "cl",
                "pkg:maven/org.yaml/snakeyaml",
                "a",
                [{"fromVersions": ["1.30"], "targetVersion": "2.0"}],
                crossesMajor="yes",
                dependencyType="transitive",
                directParents=[{"purl": "pkg:maven/org.example/starter@2.6.5"}],
                directParentsTotal=1,
                targetCheck="unverified",
                targetCheckNote="vulnerability database missing",
            )
        ],
    )
    (step,) = plan([], focus=focus)["steps"]
    assert step["major"] is True
    assert step["transitive"]["parents"] == ["org.example/starter 2.6.5"]
    (change,) = step["changes"]
    assert change["check_words"] == "Target not verified against the database"
    assert change["check_note"] == "vulnerability database missing"


@pytest.mark.parametrize(
    "extra,title,note",
    [
        ({}, "Review lodash", action_plan.NO_FIX_SENTENCE),
        ({"recommendation": "Pin the fork."}, "Fix lodash", "Pin the fork."),
        ({"fixedVersions": ["5.0.0"]}, "Upgrade lodash to 5.0.0", None),
        (
            {"fixedVersions": ["4.0.0", "5.0.0"]},
            "Upgrade lodash to a fixed version",
            "Fixed versions: 4.0.0, 5.0.0",
        ),
        ({"recommendation": REPLACE_ADVICE}, "Replace lodash", REPLACE_ADVICE),
    ],
)
def test_a_finding_without_a_cluster(extra, title, note):
    entry = item("a", LODASH)
    entry["category"] = "vulnerability"
    entry["reasons"]["fix"] = extra
    (step,) = plan([], focus=focus_doc([entry]))["steps"]
    assert step["title"] == title
    assert step["notes"] == ([note] if note else [])
    assert step["changes"] == []


def test_a_cluster_with_no_fix_and_a_non_vulnerability():
    empty = cluster(
        "cl", "pkg:npm/lodash", "", [], unresolved=[{"id": fid("a"), "reason": "no fixed version"}]
    )
    entry = item("a", LODASH, "cl")
    entry["category"] = "vulnerability"
    other = item("b", "pkg:npm/left-pad@1.0.0", position=2)
    other["category"] = "license"
    first, second = plan([], focus=focus_doc([entry, other], [empty]))["steps"]
    assert first["title"] == "Review lodash"
    assert first["resolves"] == 0
    assert second["title"] == "Review: Title b"


def test_a_finding_the_upgrade_does_not_fix_is_named():
    focus = focus_doc(
        [
            item("a", LODASH, "cl", target="4.17.21"),
            item("b", LODASH, "cl", position=2),
        ],
        [
            cluster(
                "cl",
                "pkg:npm/lodash",
                "a",
                [LODASH_TARGET],
                unresolved=[{"id": fid("b"), "reason": "no fixed version"}],
                unresolvedCount=1,
            )
        ],
    )
    (step,) = plan([], focus=focus)["steps"]
    assert step["notes"] == ["Not fixed by this upgrade: CVE-2026-b (no fixed version)"]
    assert step["unresolved_count"] == 1


def test_malware_is_removed():
    purl = "pkg:npm/evil@1.0.0"
    entry = item("a", purl, "cl", target="2.0.0", focusRule="malicious-package")
    focus = focus_doc([entry], [cluster("cl", "pkg:npm/evil", "a", [{"targetVersion": "2.0.0"}])])
    (step,) = plan([], focus=focus)["steps"]
    assert step["title"] == "Remove evil"
    assert step["changes"] == []


def gate(*ids, status="fail"):
    return {
        "results": [
            {
                "id": "rule",
                "status": status,
                "description": "Nothing may ship",
                "findings": list(ids),
            }
        ]
    }


FAILED = {"status": "fail", "exitCode": 3}


def test_gate_failures_outside_focus_follow_the_focus_steps():
    other = "pkg:npm/json5@2.2.1"
    findings = [
        finding("a", LODASH),
        finding("b", other, fix={"fixed_versions": ["2.2.2"]}),
        finding("c", other, fix={"fixed_versions": ["2.2.2"]}),
    ]
    focus = focus_doc([item("a", LODASH)])
    result = plan(
        findings, focus=focus, expectations=gate(fid("a"), fid("b"), fid("c")), gate=FAILED
    )
    assert titles(result) == ["Review lodash", "Upgrade json5 to 2.2.2"]
    first, second = result["steps"]
    assert first["chips"][0]["text"] == "fails the policy gate"
    assert second["gate_only"] is True
    assert [f["id"] for f in second["findings"]] == [fid("b"), fid("c")]
    assert result["failed_entries"][0]["description"] == "Nothing may ship"
    # A warning entry adds no step.
    warned = plan(findings, focus=focus, expectations=gate(fid("b"), status="warn"))
    assert titles(warned) == ["Review lodash"]


def test_a_gate_failure_an_upgrade_resolves_uses_the_upgrade():
    findings = [finding("a", LODASH)]
    focus = focus_doc([], [cluster("cl", "pkg:npm/lodash", "a", [LODASH_TARGET], inFocus=False)])
    result = plan(findings, focus=focus, expectations=gate(fid("a")), gate=FAILED)
    assert titles(result) == ["Upgrade lodash from 4.17.20 to 4.17.21"]
    assert result["later"] == [], "the upgrade is a step, not also a later one"


def test_gate_failures_a_cluster_does_not_name_join_its_step():
    """A cluster lists only its first few finding ids. The others are known
    by the recommendation the scan wrote into them or by the target among
    their fixed versions, so one package never gets two steps."""
    sentence = "Upgrade npm/lodash from 4.17.20 to 4.17.21 to resolve 4 findings."
    scoped = "pkg:npm/%40acme/lodash@4.17.20"
    findings = [
        finding("a", LODASH),
        finding("b", LODASH, fix={"recommendation": sentence}),
        finding("c", LODASH, fix={"fixed_versions": ["4.17.21"]}),
        finding("d", LODASH, fix={"fixed_versions": ["5.0.0"]}),
        finding("e", scoped, fix={"fixed_versions": ["4.17.21"]}),
    ]
    focus = focus_doc(
        [], [cluster("cl", "pkg:npm/lodash", "a", [LODASH_TARGET], recommendation=sentence)]
    )
    result = plan(
        findings, focus=focus, expectations=gate(*[fid(x) for x in "abcde"]), gate=FAILED
    )
    assert titles(result) == [
        "Upgrade lodash from 4.17.20 to 4.17.21",
        "Upgrade lodash to 5.0.0",
        "Upgrade @acme/lodash to 4.17.21",
    ]
    assert [f["id"] for f in result["steps"][0]["findings"]] == [fid("a"), fid("b"), fid("c")]


def test_gate_steps_are_capped_and_focus_steps_are_not():
    letters = "abcdefghijklmnop"
    findings = [finding(x, f"pkg:npm/pkg-{x}@1.0.0") for x in letters]
    items = [item(x, f"pkg:npm/pkg-{x}@1.0.0", position=n) for n, x in enumerate("abc", 1)]
    result = plan(
        findings,
        focus=focus_doc(items),
        expectations=gate(*[fid(x) for x in letters]),
        gate=FAILED,
    )
    assert len(result["steps"]) == 3 + action_plan.MAX_GATE_STEPS
    assert result["gate_more"] == 3


def test_upgrades_outside_focus_and_housekeeping():
    later = cluster("cl", "pkg:npm/lodash", "a", [LODASH_TARGET], inFocus=False)
    result = plan(
        [],
        focus=focus_doc([], [later], candidates=4),
        expectations={"triage": {"expired": [{}], "proposals": [{}, {}]}},
    )
    assert result["later"][0]["package"] == "lodash"
    assert result["later"][0]["command"] == "npm install lodash@4.17.21"
    assert result["more_candidates"] == 4
    assert (result["expired"], result["proposals"]) == (1, 2)


@pytest.mark.parametrize(
    "present,exit_code,focus_count,gaps,key",
    [
        (False, 3, 2, 1, "unavailable"),
        (True, 3, 2, 1, "failed"),
        (True, 0, 2, 1, "action"),
        (True, 0, 0, 1, "incomplete"),
        (True, None, 0, 0, "clear"),
    ],
)
def test_status_word_cases(present, exit_code, focus_count, gaps, key):
    status = action_plan.status_word(
        present=present, exit_code=exit_code, focus_count=focus_count, gaps=gaps
    )
    assert status["key"] == key


@pytest.mark.parametrize(
    "kwargs",
    [
        {"focus": focus_doc(notAssessedStagesTotal=1)},
        {"focus": focus_doc(notAssessedStages=[{"stage": "enrichment"}])},
        {"focus": focus_doc(notAssessedFindings=1)},
        {"focus": focus_doc(notAssessedComponents=1)},
        {
            "focus": focus_doc(),
            "manifest": {
                "database": {"coverage": {"uncoveredTypes": [{"components": ["pkg:x/y@1"]}]}}
            },
        },
        {"focus": focus_doc(), "expectations": {"summary": {"notEvaluated": 1}}},
        {"focus": focus_doc(), "findings": ["not an object"]},
    ],
)
def test_nothing_reads_as_fine_when_something_was_not_assessed(kwargs):
    result = plan(kwargs.pop("findings", []), **kwargs)
    assert result["status"]["key"] == "incomplete"
    assert result["gaps"]["total"]


WRONG = [None, 7, "text", True, [], [None, 3, "x"], {}, {"a": []}, [[{}]]]


@pytest.mark.parametrize("wrong", WRONG)
def test_wrong_types_are_tolerated(wrong):
    plan([wrong], focus=wrong, expectations=wrong, manifest=wrong, gate=wrong)
    keys = ("id", "rule", "title", "severity", "components", "clusterId", "reasons", "position")
    broken_item = {key: wrong for key in keys}
    cluster_keys = (
        "package",
        "resolves",
        "resolvesCount",
        "targets",
        "unresolved",
        "dependencyType",
        "directParents",
        "crossesMajor",
        "inFocus",
    )
    broken_cluster = {"id": "cl", **{key: wrong for key in cluster_keys}}
    target_keys = (
        "fromVersions",
        "targetVersion",
        "upgradeCommand",
        "targetCheck",
        "otherAdvisoriesAtTarget",
        "newAdvisoriesAtTarget",
        "targetWarning",
        "alternative",
        "dependencyType",
        "crossesMajor",
    )
    targeted = {"id": "cl2", "targets": [wrong, {key: wrong for key in target_keys}]}
    focus = {
        "verdict": {key: wrong for key in ("focusCount", "candidates", "notAssessedStages")},
        "items": [
            broken_item,
            {"clusterId": "cl", "reasons": {"fix": wrong, "intelligence": wrong}},
            {"clusterId": "cl2"},
        ],
        "clusters": [broken_cluster, targeted, wrong],
    }
    broken_finding = {
        "id": fid("a"),
        **{
            key: wrong
            for key in ("components", "fix", "properties", "references", "exploitability")
        },
    }
    expectations = {
        "results": [{"status": "fail", "findings": [fid("a")], "id": wrong}, wrong],
        "triage": wrong,
        "summary": wrong,
    }
    plan([broken_finding], focus=focus, expectations=expectations, manifest={"database": wrong})


@pytest.mark.parametrize("command", ["a\nrm -rf /", "a\rb", "a\x1b[2J", "a\u2028b"])
def test_a_command_with_a_control_character_gets_no_copy(tmp_path, command):
    assert not action_plan.is_copyable(command)
    target = dict(LODASH_TARGET, upgradeCommand=command)
    focus = focus_doc(
        [item("a", LODASH, "cl", target="4.17.21")],
        [cluster("cl", "pkg:npm/lodash", "a", [target])],
    )
    (step,) = plan([], focus=focus)["steps"]
    assert step["changes"][0]["copyable"] is False
    html = render(tmp_path, [], focus=focus)
    assert '<code class="cmd">' in html
    assert '<code class="cmd" data-copy>' not in html


def test_an_id_that_is_not_one_word_gets_no_why_command():
    assert action_plan.why_command(fid("a")) == f"depscan why {fid('a')}"
    assert action_plan.why_command("x; rm -rf /") == ""
    assert action_plan.why_command("-") == ""


def test_the_page_shows_the_plan(tmp_path):
    semver = "pkg:npm/semver@7.5.0"
    focus = focus_doc(
        [
            item("a", LODASH, "cl-l", target="4.17.21", intelligence=["known-exploits"]),
            item("b", semver, "cl-s", position=2, target="7.5.2", reach="proven"),
        ],
        [
            cluster("cl-l", "pkg:npm/lodash", "a", [LODASH_TARGET]),
            cluster(
                "cl-s",
                "pkg:npm/semver",
                "b",
                [{"targetVersion": "7.5.2", "upgradeCommand": "npm install semver@7.5.2"}],
            ),
        ],
    )
    findings = [finding("a", LODASH), finding("b", semver)]
    html = render(tmp_path, findings, focus=focus)
    actions = actions_of(html)
    assert "Upgrade lodash from 4.17.20 to 4.17.21" in actions
    assert "public exploit" in actions and "reachable" in actions
    assert '<code class="cmd" data-copy>npm install lodash@4.17.21</code>' in actions
    assert 'href="#finding-0"' in actions
    assert "/home/someone" not in html
    page = audit(html)
    assert len(page.scripts) == 1 and len(page.styles) == 1
    validate_with_vnu(tmp_path / "depscan.html")


def test_the_page_states_a_missing_focus_document_and_the_gate_steps(tmp_path):
    findings = [finding("a", LODASH, fix={"fixed_versions": ["4.17.21"]})]
    expectations = {
        "summary": {"expect": 1, "fail": 1},
        "results": [{"id": "r", "status": "fail", "findings": [fid("a")]}],
    }
    html = render(tmp_path, findings, expectations=expectations)
    assert "Verdict not available" in html
    assert "Upgrade lodash to 4.17.21" in actions_of(html)
    validate_with_vnu(tmp_path / "depscan.html")


def test_the_scan_directory_path_is_never_on_the_page(tmp_path):
    """The focus document's own commands name the scan directory in full;
    the page shows ``depscan why`` without it."""
    scan_dir = tmp_path / "a-scan-directory"
    shutil.copytree(Path(__file__).parent / "data" / "report-html", scan_dir)
    # Fail the gate so the plan holds steps built from this directory.
    decisions = Path(__file__).parent / "data" / "ci-fixture" / ".depscan" / "decisions.toml"
    html = render_saved_scan(
        tmp_path,
        "--decisions",
        str(decisions),
        "--fail-on",
        "category=vulnerability",
        scan_dir=scan_dir,
        code=3,
    )
    assert "depscan why dsf1:" in html
    # The policy section's own gate warnings may name files in full; the
    # plan and the finding details never do.
    assert str(scan_dir) not in actions_of(html)
    findings_section = html[html.index('<section id="findings">') :]
    assert str(scan_dir) not in findings_section[: findings_section.index('<section id="policy">')]


def test_a_step_names_where_a_traced_path_starts(tmp_path):
    findings = [finding("a", LODASH)]
    focus = focus_doc(
        [item("a", LODASH, "cl", target="4.17.21")],
        [cluster("cl", "pkg:npm/lodash", "a", [LODASH_TARGET])],
    )

    def reached(reached_from):
        return plan(findings, focus=focus, reached_from=reached_from)["steps"][0]["reached"]

    assert reached({"finding-0": "src/app.js:3"}) == {
        "place": "src/app.js:3",
        "dom_id": "finding-0",
    }
    for nothing in (None, {}, {"finding-0": ""}, {"finding-1": "src/app.js:3"}):
        assert reached(nothing) is None


def _defect(letter, **location):
    return {
        "id": fid(letter),
        "category": "memory-safety",
        "rule": f"MS-{letter}",
        "title": f"Title {letter}",
        "severity": "high",
        "components": [],
        "locations": [location],
    }


def _defect_focus(*letters):
    return focus_doc(
        items=[
            {
                "position": position,
                "id": fid(letter),
                "rule": f"MS-{letter}",
                "title": f"Title {letter}",
                "severity": "high",
                "category": "memory-safety",
                "components": [],
            }
            for position, letter in enumerate(letters, start=1)
        ]
    )


def test_a_defect_step_and_its_finding_row_name_the_place(tmp_path):
    findings = [
        _defect("a", file="src/a.c", line=7, function="ns.copy:void(char*)"),
        _defect("b", binary="app", offset=64, function="crate::read"),
        _defect("c", file="<img src=x>", line=1, function="<script>"),
    ]
    focus = _defect_focus("a", "b", "c")
    steps = action_plan.build_action_plan(findings=findings, focus=focus)["steps"]
    assert [step["place"] for step in steps] == [
        {"where": "src/a.c:7", "function": "ns.copy"},
        {"where": "app offset 64", "function": "crate::read"},
        {"where": "<img src=x>:1", "function": "<script>"},
    ]
    html_report.render_documents(
        out_path=str(tmp_path / "page.html"), findings=findings, focus=focus
    )
    page = (tmp_path / "page.html").read_text(encoding="utf-8")
    assert "At <code>src/a.c:7</code> in <code>ns.copy</code>" in page
    assert '<span class="f-pkg"><code>src/a.c:7</code> <span class="muted">ns.copy</span>' in page
    assert "&lt;img src=x&gt;:1" in page
    assert "<img src=x>" not in page and "<script>:" not in page
    assert 'data-copy="<' not in page


def _skipped_inventory():
    return {
        "stages": [
            {
                "name": "inventory",
                "status": "skipped",
                "projectType": "universal",
                "notAssessed": ["the post-build lifecycle BOM was not generated"],
            }
        ],
        "analyzers": [
            {
                "name": "vdb",
                "capability": "vulnerabilities",
                "projectType": "universal",
                "status": "not-assessed",
                "reason": "the inventory produced nothing to analyze",
            }
        ],
    }


def test_without_a_focus_document_the_manifest_s_gaps_are_counted(tmp_path):
    plan = action_plan.build_action_plan(findings=[], manifest=_skipped_inventory())
    assert plan["gaps"]["total"] == 2
    assert plan["gaps"]["known"] is True
    html_report.render_documents(
        out_path=str(tmp_path / "page.html"), findings=[], manifest=_skipped_inventory()
    )
    page = (tmp_path / "page.html").read_text(encoding="utf-8")
    assert '<span class="tile-value">2</span><span class="tile-label">coverage gaps' in page
    assert "the post-build lifecycle BOM was not generated" in page


@pytest.mark.parametrize(
    "manifest", [None, {"stages": [{"name": "setup", "status": "completed"}]}]
)
def test_without_a_focus_document_zero_gaps_is_never_claimed(tmp_path, manifest):
    html_report.render_documents(
        out_path=str(tmp_path / "page.html"), findings=[], manifest=manifest
    )
    page = (tmp_path / "page.html").read_text(encoding="utf-8")
    assert '<span class="tile-value">n/a</span><span class="tile-label">coverage gaps' in page


@pytest.mark.parametrize(
    "purl",
    [
        "pkg:npm/@acme/web",
        "pkg:npm/%40acme/web",
        "pkg:npm/@acme/web@1.0.0",
        "pkg:npm/%40acme/web@1.0.0?arch=x#sub",
        "pkg:npm/%40Acme%2Fweb@1.0.0",
    ],
)
def test_the_scope_of_a_package_is_no_version(purl):
    assert action_plan._package_base(purl) == "pkg:npm/@acme/web"


def test_gate_findings_of_a_scoped_package_share_the_step_of_its_cluster():
    """The focus document names only the first findings a cluster resolves."""
    component = "pkg:npm/%40acme/web@1.0.0"
    text = "Upgrade npm/@acme/web from 1.0.0 to 1.0.5 to resolve 5 findings."
    findings = [finding(letter, component, fix={"recommendation": text}) for letter in "abcde"]
    target = {"fromVersions": ["1.0.0"], "targetVersion": "1.0.5", "recommendation": text}
    remedy = {
        "id": "cl-1",
        "package": "pkg:npm/@acme/web",
        "targets": [target],
        "resolves": [fid("a")],
        "recommendation": text,
    }
    result = plan(
        findings,
        focus=focus_doc(clusters=[remedy]),
        expectations={
            "results": [{"status": "fail", "findings": [f["id"] for f in findings]}],
        },
    )
    (step,) = result["steps"]
    assert step["kind"] == "upgrade" and "to 1.0.5" in step["title"]
    assert text not in str(step["notes"])
