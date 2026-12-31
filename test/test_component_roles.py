"""How the reports show a finding on the scanned project itself, on what an
npm package bundles, and a fix that exists for another platform only."""

import json
import logging
import re
from types import SimpleNamespace

import pytest
from analysis_lib.findings import clusters as clusters_module
from analysis_lib.findings.schemas import validate
from analysis_lib.purls import comparable_purl

from depscan import api
from depscan.lib import action_plan, pipeline
from depscan.lib import focus as focus_lib
from depscan.lib import report as report_lib
from test.scan_fixtures import Dep, Project, ScanFixture

ROOT = "pkg:npm/tool@1.2.0"
PLUGINS = "pkg:npm/%40acme/plugins@2.5.1"
STDLIB = "pkg:golang/stdlib@1.25.11"
CRYPTO = "pkg:golang/golang.org/x/crypto@v0.39.0"
GUAVA = "pkg:maven/com.google.guava/guava@33.6.0-jre"
ACTION = (
    "Update npm/@acme/plugins 2.5.1 to a release built with fixed components: 4 findings are in "
    "what it bundles, golang/stdlib 1.25.11 (fixed in 1.26.0) and golang/golang.org/x/crypto "
    "v0.39.0 (fixed in v0.45.0)."
)
PROJECT = (
    "This is the scanned project itself and not a dependency, so there is no command to run: "
    "use the newer release, or bring its fixes into your copy of the source"
)
OTHER_BUILD = "The database names a fix only in 33.7.2-android, which is not the jre build in use."


def _save(tmp_path, monkeypatch, *advisories, intel=True):
    """A saved scan. Each advisory is (rule, purl, fix, extra finding fields)."""
    fixture = ScanFixture(tmp_path / "scan")
    purls = list(dict.fromkeys(purl for _rule, purl, _fix, _extra in advisories))
    fixture.project(
        Project(
            unit=None,
            project_type="js",
            token="web",
            root=".",
            components=[Dep(purl) for purl in purls],
            direct=purls,
        )
    )
    for rule, purl, fix, _extra in advisories:
        fixture.advisory(rule, purl, severity="critical", fixed=fix)
    path = fixture.write()
    findings_file = path / "depscan.findings.json"
    doc = json.loads(findings_file.read_text(encoding="utf-8"))
    extras = {(rule, purl): extra for rule, purl, _fix, extra in advisories}
    for finding in doc["findings"]:
        finding.update(extras[(finding["rule"], finding["components"][0])])
        if intel:
            finding["properties"] = [
                *(finding.get("properties") or []),
                {"name": "depscan:intel:kev", "value": "true"},
            ]
    findings_file.write_text(json.dumps(doc), encoding="utf-8")
    monkeypatch.setattr(clusters_module, "database_status", lambda: "ready")
    monkeypatch.setattr(clusters_module, "_default_db_lookup", lambda _eco, _purl: [])
    return path


@pytest.fixture
def bundled(tmp_path, monkeypatch):
    shipped = {"bundled_in": [PLUGINS]}
    return _save(
        tmp_path,
        monkeypatch,
        *((f"CVE-2026-100{n}", STDLIB, "1.26.0", shipped) for n in range(3)),
        ("CVE-2026-2000", CRYPTO, "0.45.0", shipped),
    )


@pytest.fixture
def project(tmp_path, monkeypatch):
    return _save(
        tmp_path, monkeypatch, ("CVE-2026-3000", ROOT, "1.3.0", {"scanned_project": True})
    )


def _report(path, capsys, *args):
    capsys.readouterr()
    assert report_lib.run_report_command([str(path), *args]) == 0
    return " ".join(capsys.readouterr().out.replace("\u200d", "").split())


def _focus(path):
    doc = api.focus(api.load_scan(str(path)), use_cache=False)
    validate("depscan-focus", doc)
    return doc


def _steps(path):
    findings = json.loads((path / "depscan.findings.json").read_text(encoding="utf-8"))
    return action_plan.build_action_plan(findings=findings["findings"], focus=_focus(path))[
        "steps"
    ]


def test_bundled_findings_are_one_cluster_with_one_action(bundled):
    doc = _focus(bundled)
    (cluster,) = doc["clusters"]
    assert cluster["adviceNote"].startswith(ACTION)
    assert cluster["bundlesTotal"] == 2 and cluster["upgradeCommand"] is None
    assert {item["clusterId"] for item in doc["items"]} == {cluster["id"]}
    assert "go get" not in json.dumps(doc)


def test_bundled_findings_are_one_step_in_every_report(bundled, capsys):
    text = _report(bundled, capsys, "--level", "1")
    assert text.count(ACTION) == 1
    assert "in @acme/plugins 2.5.1" in text and "go get" not in text
    markdown = _report(bundled, capsys, "--format", "markdown")
    rows = re.findall(r"\| (\S+ \S+) \| `CVE", markdown)
    assert rows == ["@acme/plugins 2.5.1"] and ACTION in markdown
    (step,) = _steps(bundled)
    assert step["title"] == "Update @acme/plugins, which bundles vulnerable components"


def test_the_project_s_own_finding_has_no_install_command(project, capsys):
    (cluster,) = _focus(project)["clusters"]
    assert cluster["targets"][0]["scannedProject"] is True
    text = _report(project, capsys, "--level", "1")
    markdown = _report(project, capsys, "--format", "markdown")
    for shown in (text, markdown):
        assert PROJECT in shown and "npm install" not in shown
    (step,) = _steps(project)
    assert step["title"] == "Move the scanned project, tool 1.2.0, to 1.3.0"


def test_a_fix_for_another_platform_is_named_and_not_suggested(tmp_path, monkeypatch, capsys):
    path = _save(tmp_path, monkeypatch, ("CVE-2026-4000", GUAVA, "33.7.2-android", {}))
    (cluster,) = _focus(path)["clusters"]
    assert cluster["targets"] == []
    for args in (("--level", "1"), ("--format", "markdown")):
        shown = _report(path, capsys, *args)
        assert OTHER_BUILD in shown and "pgrade to 33.7.2-android" not in shown


TAR = "pkg:npm/tar@7.5.24"


@pytest.fixture
def reached(tmp_path, monkeypatch):
    """Eight findings of high severity that one upgrade resolves, one that
    another upgrade does and one on a bundled component nobody reached."""
    axes = {"presence": "proven", "exposure": "not_assessed", "barrier": "not_assessed"}

    def high(reach):
        exploitability = {"grade": "moderate", "rule": "reached", "axes": {**axes, "reach": reach}}
        return {"severity": "high", "exploitability": exploitability, "properties": []}

    path = _save(
        tmp_path,
        monkeypatch,
        *((f"CVE-2026-500{n}", TAR, "8.2.2", high("likely")) for n in range(8)),
        ("CVE-2026-6000", "pkg:npm/other@1.0.0", "1.1.0", high("likely")),
        ("CVE-2026-7000", STDLIB, "1.26.0", {**high("not_assessed"), "bundled_in": [PLUGINS]}),
        intel=False,
    )
    return path


def test_one_upgrade_is_one_focus_item_that_says_how_many_it_stands_for(reached, capsys):
    doc = _focus(reached)
    assert [item["reasons"]["focusRule"] for item in doc["items"]] == ["high-reached-fixable"] * 2
    tar = next(item for item in doc["items"] if item["components"] == [TAR])
    assert tar["standsFor"]["count"] == 7
    assert tar["standsFor"]["bySeverity"] == {"high": 7}
    assert len(tar["standsFor"]["sample"]) == 5
    assert doc["verdict"]["candidates"] == 9
    assert doc["verdict"]["excludedByReason"] == {"same-upgrade": 7, "no-matching-rule": 1}
    assert {c["package"] for c in doc["clusters"] if c["inFocus"]} == {
        "pkg:npm/tar",
        "pkg:npm/other",
    }
    text = _report(reached, capsys, "--level", "1")
    assert (
        "9 of 10 findings need your attention; 2 are listed, and 7 more need the same upgrades."
        in text
    )
    assert "and 7 more findings (7 high): one upgrade for all 8" in text
    assert "that match the focus rules" not in text
    markdown = _report(reached, capsys, "--format", "markdown")
    assert "9 findings need your attention" in markdown
    assert "and 7 more findings (7 high)" in markdown
    steps = _steps(reached)
    assert sorted(f["stands_for"] for s in steps for f in s["findings"]) == [
        "",
        "7 more findings (7 high)",
    ]


def test_why_and_query_agree_on_a_shared_place(reached, capsys):
    tar = next(item for item in _focus(reached)["items"] if item["components"] == [TAR])
    result = api.load_scan(str(reached))
    behind = next(f for f in result.findings if f["id"] == tar["standsFor"]["sample"][0])
    leader = next(f for f in result.findings if f["id"] == tar["id"])
    assert focus_lib.finding_focus_place(result, leader)["standsFor"] == 7
    place = focus_lib.finding_focus_place(result, behind)
    assert (place["reason"], place["representedBy"]) == ("same-upgrade", tar["id"])


def _roles(tmp_path, manifest):
    bom = tmp_path / "sbom-js.cdx.json"
    bom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {"component": {"type": "application", "purl": ROOT}},
                "components": [{"type": "library", "purl": "pkg:npm/a@1.0.0"}],
            }
        ),
        encoding="utf-8",
    )
    source = tmp_path / "src"
    source.mkdir()
    if manifest is not None:
        (source / "package.json").write_text(manifest, encoding="utf-8")
    ctx = SimpleNamespace(src_dir=str(source), args=SimpleNamespace(bom=None))
    scan = SimpleNamespace(bom_dir=None, bom_file=str(bom), bom_files=[])
    return pipeline._component_roles(ctx, scan)


@pytest.mark.parametrize(
    "manifest,matched",
    [
        ('{"name": "tool", "private": true}', False),
        ('{"name": "tool"}', True),
        ('{"name": "other", "private": true}', True),
        ("not json", True),
        ("[]", True),
        (None, True),
    ],
)
def test_a_private_npm_project_is_not_matched(tmp_path, manifest, matched):
    assert _roles(tmp_path, manifest).is_project(ROOT) is matched


def test_the_project_is_graded_without_being_a_component_twice(tmp_path):
    roles = _roles(tmp_path, None)
    scan = SimpleNamespace(component_roles=roles, pkg_list=[{"purl": "pkg:npm/a@1.0.0"}])
    assert [root["purl"] for root in pipeline._unlisted_projects(scan)] == [ROOT]
    scan.pkg_list.append({"purl": comparable_purl(ROOT)})
    assert pipeline._unlisted_projects(scan) == []


def test_a_root_that_is_left_out_is_named_in_the_log(tmp_path, caplog, monkeypatch):
    monkeypatch.setattr(logging.getLogger("depscan"), "propagate", True)
    monkeypatch.setitem(globals(), "ROOT", "pkg:npm/tool@0.0.0")
    with caplog.at_level(logging.INFO, logger="depscan"):
        assert _roles(tmp_path, None).projects == {}
    assert "pkg:npm/tool@0.0.0 is not matched against advisories: its version 0.0.0" in caplog.text


def test_a_project_without_components_is_named_in_the_log(tmp_path, caplog, monkeypatch):
    monkeypatch.setattr(logging.getLogger("depscan"), "propagate", True)
    root = {"type": "application", "purl": ROOT}
    bom = tmp_path / "sbom-js.cdx.json"
    bom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {"component": root},
                "components": [],
            }
        ),
        encoding="utf-8",
    )
    with caplog.at_level(logging.INFO, logger="depscan"):
        args = SimpleNamespace(bom=None, fail_on_error=False)
        ctx = SimpleNamespace(purl_pkg_list=[], args=args, src_dir=str(tmp_path / "none"))
        scan = SimpleNamespace(
            bom_dir=None,
            bom_file=str(bom),
            bom_files=[],
            project_type="js",
            project_roots=None,
            inventory_failure=None,
        )
        assert pipeline._load_packages(ctx, scan) is False
    assert "is not matched against advisories: the BOM lists no components" in caplog.text
