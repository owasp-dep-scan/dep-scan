"""Tests for findings on components nobody installs as a dependency (the
scanned project itself, and what an npm package bundles) and for packages
published once per platform."""

import io
import json
import logging
from typing import Any, Dict

import pytest
from analysis_lib import VdrAnalysisKV
from analysis_lib import vdr as vdr_module
from analysis_lib.component_roles import (
    ComponentRoles,
    bundled_in,
    finding_roles,
    project_component,
    read_component_roles,
)
from analysis_lib.findings import clusters as clusters_module
from analysis_lib.findings.decisions import alias_map_from_vulns
from analysis_lib.findings.clusters import apply_cluster_recommendations, build_remedy_clusters
from analysis_lib.findings.schemas import validate
from analysis_lib.output import find_next_steps, generate_console_output
from analysis_lib.platform_builds import platform_build, same_build, split_fixes, usable_fix
from analysis_lib.purls import comparable_purl
from analysis_lib.suggestions import get_suggested_version_map, make_version_suggestions
from analysis_lib.vex.status import _action_statement

ROOT = "pkg:npm/%40acme/tool@1.2.0"
PLUGINS = "pkg:npm/%40acme/plugins@2.5.1"
STDLIB = "pkg:golang/stdlib@1.25.11"
CRYPTO = "pkg:golang/golang.org/x/crypto@v0.39.0"
GUAVA = "pkg:maven/com.google.guava/guava@33.6.0-jre?type=jar"


def _part(purl, *shipping, **extra):
    properties = [{"name": "cdx:npm:bundledIn", "value": value} for value in shipping]
    return {"type": "library", "bom-ref": purl, "purl": purl, "properties": properties, **extra}


def _bom(tmp_path, *components, root=None, dependencies=(), name="bom.json"):
    path = tmp_path / name
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {"component": root} if root else {},
                "components": list(components),
                "dependencies": [{"ref": r, "dependsOn": list(on)} for r, on in dependencies],
            }
        ),
        encoding="utf-8",
    )
    return str(path)


def _finding(rule, purl, *fixes, **extra) -> Dict[str, Any]:
    doc: Dict[str, Any] = {
        "id": "dsf1:" + rule.encode().hex().ljust(64, "0")[:64],
        "category": "vulnerability",
        "rule": rule,
        "components": [purl],
        **extra,
    }
    if fixes:
        doc["fix"] = {"fixed_versions": list(fixes)}
    return doc


def _no_rows(_eco, _purl):
    return []


# --- The scanned project ---


def test_the_root_component_is_the_scanned_project(tmp_path):
    roles = read_component_roles([_bom(tmp_path, root={"type": "application", "purl": ROOT})])
    assert roles.is_project("pkg:npm/@acme/tool@1.2.0")
    assert not roles.is_project("pkg:npm/@acme/tool@1.3.0")


@pytest.mark.parametrize(
    "root,reason",
    [
        ({"purl": "pkg:npm/tool"}, "no version"),
        ({"purl": "pkg:npm/tool@latest"}, "placeholder"),
        ({"purl": "pkg:npm/tool@0.0.0"}, "placeholder"),
        ({"purl": "pkg:npm/tool@0.0.0-development"}, "placeholder"),
        ({"purl": "pkg:npm/tool@0+local"}, "placeholder"),
        ({"purl": "pkg:generic/tool@1.0.0"}, "package URL, generic, is no"),
        ({"purl": "pkg:github/acme/tool@1.0.0"}, "package URL, github, is no"),
        ({"purl": "pkg:oci/tool@1.0.0"}, "package URL, oci, is no"),
        ({"purl": "pkg:npm/tool@1.0.0", "type": "container"}, "type container"),
        ({"purl": "no purl"}, "cannot be read"),
        ({"purl": ["pkg:npm/tool@1.0.0"]}, "cannot be read"),
        ({"name": "tool", "version": "1.0.0"}, "no package URL"),
        ("tool", ""),
        (None, ""),
    ],
)
def test_a_root_that_names_no_published_version_is_not_matched(tmp_path, root, reason):
    if isinstance(root, dict):
        root = {"type": "application", **root}
    found, why = project_component({"metadata": {"component": root}})
    assert found is None
    assert reason in why and bool(why) == bool(reason)
    left_out = read_component_roles([_bom(tmp_path, root=root)]).left_out
    assert list(left_out.values()) == ([why] if why else [])


@pytest.mark.parametrize("version", ["0.21.1", "0.0.1", "v0.10.0", "0.1.0-rc.1", "1.0.0"])
def test_a_project_below_version_one_is_matched(version):
    root = {"type": "application", "purl": f"pkg:npm/tool@{version}"}
    assert project_component({"metadata": {"component": root}}) == (root, "")


def test_the_members_of_a_workspace_are_not_the_scanned_project(tmp_path):
    root = {
        "type": "application",
        "purl": ROOT,
        "components": [{"type": "application", "purl": "pkg:npm/example@1.0.0"}],
    }
    roles = read_component_roles([_bom(tmp_path, root=root)])
    assert list(roles.projects) == [comparable_purl(ROOT)]


def _row(rule, purl, vers, fix=""):
    empty = dict.fromkeys(("references", "metrics", "descriptions", "problemTypes", "affected"))
    return {
        "cve_id": rule,
        "matched_by": purl,
        "matching_vers": vers,
        "purl_prefix": purl.rsplit("@", 1)[0],
        "source_data": {"containers": {"cna": empty}},
        "fix_version": fix,
        "type": purl.split(":")[1].split("/")[0],
    }


def _scan(monkeypatch, roles, packages, *rows, logger=None):
    """Run the analyzer with a database that answers each looked up package
    with its rows. Returns the result and the packages looked up."""
    looked_up = []

    def find(_type, pkg_list, *_args, **_kwargs):
        looked_up.extend(pkg["purl"] for pkg in pkg_list)
        return (
            [row for pkg in pkg_list for row in rows if row["matched_by"] == pkg["purl"]],
            {},
            {},
        )

    monkeypatch.setattr(vdr_module, "find_vulns", find)
    monkeypatch.setattr(clusters_module, "database_status", lambda: "ready")
    monkeypatch.setattr(clusters_module, "_default_db_lookup", _no_rows)
    monkeypatch.setattr(vdr_module, "output_priority_suggestions", lambda *_a, **_k: None)
    options = VdrAnalysisKV(
        "js",
        [],
        {},
        {},
        True,
        {"required": [], "optional": []},
        False,
        logger=logger,
        pkg_list=[{"purl": purl} for purl in packages],
        direct_purls={},
        reached_purls={},
        reached_services={},
        endpoint_reached_purls={},
        component_roles=roles,
    )
    return vdr_module.VDRAnalyzer(options).process(), looked_up


def _roles(root=ROOT, **bundled):
    return ComponentRoles({comparable_purl(root): {"type": "application", "purl": root}}, bundled)


def test_the_scanned_project_is_looked_up_and_its_finding_says_so(monkeypatch):
    result, looked_up = _scan(
        monkeypatch,
        _roles(),
        ["pkg:npm/a@1.0.0"],
        _row("GHSA-ROOT", ROOT, "vers:npm/<1.3.0", "1.3.0"),
        _row("GHSA-A", "pkg:npm/a@1.0.0", "vers:npm/<2.0.0", "2.0.0"),
    )
    assert looked_up == ["pkg:npm/a@1.0.0", ROOT]
    by_rule = {f["rule"]: f for f in result.findings or []}
    assert by_rule["GHSA-ROOT"]["scanned_project"] is True
    assert by_rule["GHSA-ROOT"]["title"] == f"GHSA-ROOT affects the scanned project itself, {ROOT}"
    assert "scanned_project" not in by_rule["GHSA-A"]
    (vdr,) = [v for v in result.pkg_vulnerabilities or [] if v["id"] == "GHSA-ROOT"]
    assert vdr["recommendation"].endswith(
        "npm/@acme/tool 1.2.0 is the scanned project itself and not a dependency, so the fix is "
        "a newer release of it."
    )


def test_a_project_listed_as_a_component_too_is_looked_up_once(monkeypatch):
    listed = "pkg:npm/@acme/tool@1.2.0"
    result, looked_up = _scan(
        monkeypatch, _roles(), [listed], _row("GHSA-ROOT", listed, "vers:npm/<1.3.0", "1.3.0")
    )
    assert looked_up == [listed]
    assert [f["scanned_project"] for f in result.findings or []] == [True]


@pytest.mark.parametrize(
    "vers,listed,reported",
    [
        ("vers:npm/*", False, False),
        ("vers:npm/>=0", False, False),
        ("vers:npm/1.2.0", False, True),
        ("vers:npm/*", True, True),
    ],
)
def test_malware_in_every_version_is_an_impostor_of_the_project(
    monkeypatch, caplog, vers, listed, reported
):
    packages = ["pkg:npm/a@1.0.0", *([ROOT] if listed else [])]
    with caplog.at_level(logging.WARNING):
        result, _ = _scan(
            monkeypatch,
            _roles(),
            packages,
            _row("MAL-2026-1", ROOT, vers),
            logger=logging.getLogger("roles"),
        )
    assert [f["rule"] for f in result.findings or []] == (["MAL-2026-1"] if reported else [])
    assert ("Do not install a package of that name" in caplog.text) is not reported


def test_the_advice_for_the_project_is_a_newer_release_and_no_command():
    findings = [_finding("GHSA-ROOT", ROOT, "1.3.0", scanned_project=True)]
    clusters = build_remedy_clusters(findings, db_lookup=_no_rows)
    (target,) = clusters[0]["targets"]
    assert target["targetVersion"] == "1.3.0" and target["scannedProject"] is True
    assert not target["upgradeCommand"]
    apply_cluster_recommendations(findings, clusters)
    text = findings[0]["fix"]["recommendation"]
    assert text.startswith(
        "Move the scanned project itself, npm/@acme/tool 1.2.0, to its newer release 1.3.0"
    )
    assert _action_statement(findings[0]) == text


def test_the_project_and_a_dependency_of_its_name_get_their_own_advice():
    findings = [
        _finding("GHSA-ROOT", ROOT, "1.3.0", scanned_project=True),
        _finding("GHSA-OLD", "pkg:npm/%40acme/tool@1.0.0", "1.3.0"),
    ]
    (cluster,) = build_remedy_clusters(findings, db_lookup=_no_rows)
    by_version = {t["fromVersions"][0]: t for t in cluster["targets"]}
    assert by_version["1.2.0"]["scannedProject"] and not by_version["1.2.0"]["upgradeCommand"]
    assert "npm install" in by_version["1.0.0"]["upgradeCommand"]


# --- What an npm package bundles ---


def test_the_bundled_components_are_read_from_their_property(tmp_path):
    other = "pkg:npm/other@1.0.0"
    path = _bom(
        tmp_path,
        _part(PLUGINS),
        _part(STDLIB, PLUGINS, other, PLUGINS),
        _part(CRYPTO, PLUGINS),
        _part("pkg:cargo/a@1.0.0", "pkg:golang/x@1.0.0", "pkg:npm/without-version", 5),
        dependencies=[(ROOT, [PLUGINS]), (PLUGINS, [STDLIB, CRYPTO]), (STDLIB, [CRYPTO])],
    )
    roles = read_component_roles([path])
    assert roles.bundled_in(STDLIB) == [PLUGINS, other]
    assert roles.bundled_in(CRYPTO) == [PLUGINS]
    assert roles.bundled_in("pkg:cargo/a@1.0.0") == []
    assert roles.bundled_in(PLUGINS) == []


def test_a_component_the_project_installs_too_is_not_bundled(tmp_path):
    jar = "pkg:maven/org.acme/jar@1.0.0"
    path = _bom(
        tmp_path,
        _part(jar, PLUGINS),
        _part(STDLIB, PLUGINS),
        _part(CRYPTO, PLUGINS),
        dependencies=[(PLUGINS, [jar, STDLIB, CRYPTO]), (ROOT, [jar, PLUGINS])],
    )
    other = _bom(tmp_path, _part(CRYPTO), name="go.json")
    roles = read_component_roles([path, other])
    assert set(roles.bundled) == {comparable_purl(STDLIB)}


def test_what_an_installed_component_depends_on_is_installed_too(tmp_path):
    net, text = "pkg:golang/golang.org/x/net@v0.40.0", "pkg:golang/golang.org/x/text@v0.25.0"
    path = _bom(
        tmp_path,
        *(_part(purl, PLUGINS) for purl in (text, CRYPTO, net, STDLIB)),
        # The order is the least helpful one: each parent comes after its child.
        dependencies=[
            (CRYPTO, [text]),
            (net, [CRYPTO]),
            (PLUGINS, [net, CRYPTO, text, STDLIB]),
            (ROOT, [net, PLUGINS]),
        ],
    )
    assert set(read_component_roles([path]).bundled) == {comparable_purl(STDLIB)}


@pytest.mark.parametrize("edges", [[], [(PLUGINS, [STDLIB])], [(ROOT, []), (PLUGINS, [STDLIB])]])
def test_without_the_project_s_dependencies_nothing_counts_as_bundled(tmp_path, edges):
    path = _bom(tmp_path, _part(PLUGINS), _part(STDLIB, PLUGINS), dependencies=edges)
    assert read_component_roles([path]).bundled == {}


def test_two_spellings_of_the_npm_package_are_one(tmp_path):
    path = _bom(
        tmp_path,
        _part(STDLIB, f"{PLUGINS}?vcs_url=x", PLUGINS, "pkg:npm/@acme/plugins@2.5.1"),
        dependencies=[(ROOT, [PLUGINS])],
    )
    assert len(read_component_roles([path, path]).bundled_in(STDLIB)) == 1


def _bundle(count=3, fix="1.26.0"):
    return [
        _finding(f"CVE-{n}", STDLIB, *([fix] if fix else []), bundled_in=[PLUGINS])
        for n in range(count)
    ]


def test_everything_a_package_bundles_is_one_action():
    findings = [*_bundle(100), _finding("CVE-C", CRYPTO, "0.45.0", bundled_in=[PLUGINS])]
    (cluster,) = build_remedy_clusters(findings, db_lookup=_no_rows)
    assert cluster["package"] == "pkg:npm/@acme/plugins"
    assert cluster["targets"] == [] and cluster["resolves"] == []
    assert not cluster.get("upgradeCommand")
    assert cluster["unresolvedCount"] == 101
    assert cluster["bundles"] == [
        {"purl": STDLIB, "findingsCount": 100, "fixedVersion": "1.26.0"},
        {"purl": CRYPTO, "findingsCount": 1, "fixedVersion": "v0.45.0"},
    ]
    assert cluster["adviceNote"] == (
        "Update npm/@acme/plugins 2.5.1 to a release built with fixed components: 101 findings "
        "are in what it bundles, golang/stdlib 1.25.11 (fixed in 1.26.0) and "
        "golang/golang.org/x/crypto v0.39.0 (fixed in v0.45.0). The database does not say which "
        "release has them, so check the release notes of the package."
    )


def test_a_bundled_finding_keeps_its_fixed_version_and_names_the_package():
    findings = _bundle(1)
    apply_cluster_recommendations(findings, build_remedy_clusters(findings, db_lookup=_no_rows))
    fix = findings[0]["fix"]
    assert fix["fixed_versions"] == ["1.26.0"]
    assert fix["recommendation"] == (
        "golang/stdlib 1.25.11 is bundled in npm/@acme/plugins 2.5.1, so it cannot be upgraded "
        "alone. Update that package to a release with golang/stdlib 1.26.0 or later to resolve "
        "CVE-0. The database does not say which release that is."
    )
    assert _action_statement(findings[0]) == fix["recommendation"]


def test_a_bundled_component_without_a_fix_says_so():
    vdrs = make_version_suggestions(
        [{"id": "CVE-0", "matched_by": STDLIB, "purl_prefix": "pkg:golang/stdlib"}],
        "js",
        _no_rows,
        roles=ComponentRoles({}, {comparable_purl(STDLIB): [PLUGINS]}),
    )
    assert vdrs[0]["recommendation"] == (
        "golang/stdlib 1.25.11 is bundled in npm/@acme/plugins 2.5.1, so it cannot be upgraded "
        "alone. The database names no fixed version for CVE-0."
    )


def test_the_package_s_own_upgrade_does_not_claim_to_fix_what_it_bundles():
    findings = [*_bundle(2), _finding("GHSA-OWN", PLUGINS, "3.0.0")]
    (cluster,) = build_remedy_clusters(findings, db_lookup=_no_rows)
    assert cluster["resolves"] == [findings[2]["id"]]
    assert cluster["unresolvedCount"] == 2
    assert cluster["adviceNote"].endswith(
        "The database does not say whether 3.0.0 has them fixed, so check the release notes of "
        "the package."
    )


def test_an_advisory_of_the_package_itself_settles_the_bundled_one():
    findings = [*_bundle(2), _finding("CVE-0", PLUGINS, "3.0.0")]
    (cluster,) = build_remedy_clusters(findings, db_lookup=_no_rows)
    assert findings[0]["id"] in cluster["resolves"]
    assert cluster["unresolvedCount"] == 1


def _errata(rule, *ids):
    return {"id": rule, "references": [{"id": i} for i in ids]}


@pytest.mark.parametrize(
    "shared,settled",
    [("RHSA-2026:1", 0), ("CVE-2026-9", 1), ("GO-2026-9", 1), ("RUSTSEC-2026-9", 1)],
)
def test_only_an_id_of_one_vulnerability_settles_a_bundled_finding(shared, settled):
    findings = [*_bundle(1), _finding("GHSA-OWN", PLUGINS, "3.0.0")]
    vulns = [_errata("CVE-0", shared), _errata("GHSA-OWN", shared)]
    (cluster,) = build_remedy_clusters(
        findings, db_lookup=_no_rows, vulns=vulns, alias_map=alias_map_from_vulns(vulns)
    )
    assert cluster["resolvesCount"] == 1 + settled
    assert cluster["unresolvedCount"] == 1 - settled


def test_two_versions_that_ship_one_component_count_its_findings_once():
    older = PLUGINS.replace("2.5.1", "2.4.0")
    findings = [{**f, "bundled_in": [PLUGINS, older]} for f in _bundle(3)]
    (cluster,) = build_remedy_clusters(findings, db_lookup=_no_rows)
    assert cluster["unresolvedCount"] == 3
    assert cluster["bundles"][0]["findingsCount"] == 3
    assert all("2.5.1 and 2.4.0" in u["reason"] for u in cluster["unresolved"])
    # An upgrade that settles the finding for one version only leaves it open.
    own = _finding("CVE-0", PLUGINS, "3.0.0")
    (cluster,) = build_remedy_clusters([*findings, own], db_lookup=_no_rows)
    assert (cluster["resolvesCount"], cluster["unresolvedCount"]) == (1, 3)
    both = {**own, "components": [PLUGINS, older]}
    (cluster,) = build_remedy_clusters([*findings, both], db_lookup=_no_rows)
    assert findings[0]["id"] in cluster["resolves"]
    assert cluster["unresolvedCount"] == 2


def test_a_component_with_the_same_name_outside_the_package_keeps_its_upgrade():
    findings = [*_bundle(1), _finding("CVE-9", "pkg:golang/stdlib@1.24.0", "1.26.0")]
    clusters = build_remedy_clusters(findings, db_lookup=_no_rows)
    assert {c["package"] for c in clusters} == {"pkg:golang/stdlib", "pkg:npm/@acme/plugins"}


@pytest.mark.parametrize("wrong", [5, "x", {"a": 1}, [5], ["pkg:npm/a"], ["pkg:pypi/a@1"], None])
def test_a_wrong_value_in_a_saved_finding_counts_as_absent(wrong):
    finding = {**_bundle(1)[0], "bundled_in": wrong, "scanned_project": wrong}
    assert bundled_in(finding) == []
    roles = finding_roles([finding, "x"])
    assert not roles.projects and not roles.bundled
    (cluster,) = build_remedy_clusters([finding], db_lookup=_no_rows)
    assert cluster["package"] == "pkg:golang/stdlib"


def _table(entries, roles):
    from rich.console import Console

    for entry in entries:
        entry.setdefault("ratings", [{"severity": "high", "score": 7.5}])
        entry.setdefault("insights", [])
    options = VdrAnalysisKV("js", [], {}, {}, True, {}, False)
    rows, table = generate_console_output(
        entries, {}, {e["bom-ref"] for e in entries}, options, None, None, roles
    )
    console = Console(width=220, record=True, file=io.StringIO())
    console.print(table)
    return [row for group in rows.values() for row in group], console.export_text()


def _entry(rule, purl, fix):
    return {
        "id": rule,
        "bom-ref": f"{rule}/{purl}",
        "matched_by": purl,
        "purl_prefix": purl.split("@")[0],
        "fixed_location": fix,
        "affects": [{"ref": purl, "versions": [{"version": fix, "status": "unaffected"}]}],
    }


def test_the_console_step_fits_the_kind_of_component():
    roles = _roles(**{comparable_purl(STDLIB): [PLUGINS]})
    rows, _ = _table(
        [
            _entry("CVE-0", STDLIB, "1.26.0"),
            _entry("GHSA-ROOT", ROOT, "1.3.0"),
            _entry("GHSA-A", "pkg:npm/a@1.0.0", "2.0.0"),
        ],
        roles,
    )
    steps = {row["id"]: row["role_step"] for row in rows}
    assert steps == {
        "CVE-0": "Bundled in npm/@acme/plugins 2.5.1. Update that package to a release that ships "
        "version 1.26.0 or later, if there is one.",
        "GHSA-ROOT": "This is the scanned project itself. Move to a newer release of it.",
        "GHSA-A": "",
    }
    shown = find_next_steps(
        "pkg:golang/stdlib",
        ["CVE-0"],
        [],
        "1.26.0",
        {},
        {},
        {},
        {},
        {},
        {},
        {},
        {},
        role_step=steps["CVE-0"],
    )["next_step_str"]
    assert shown.startswith("Bundled in npm/@acme/plugins 2.5.1.")


# --- Packages published once per platform ---


@pytest.mark.parametrize(
    "purl,version,build",
    [
        ("pkg:maven/com.google.guava/guava", "33.6.0-jre", "jre"),
        ("pkg:maven/com.google.guava/guava", "33.7.2-android", "android"),
        ("pkg:maven/com.microsoft.sqlserver/mssql-jdbc", "12.10.2.jre11", "jre11"),
        ("pkg:maven/com.microsoft.sqlserver/mssql-jdbc", "12.9.0.jre8-preview", "jre8"),
        ("pkg:maven/org.postgresql/postgresql", "42.2.27.jre7", "jre7"),
        ("pkg:maven/com.thoughtworks.xstream/xstream", "1.4.11-java7", "java7"),
        ("pkg:maven/org.acme/a", "1.0.0-javadoc", ""),
        ("pkg:maven/org.acme/a", "1.0.0-androidx", ""),
        ("pkg:npm/a", "1.0.0-android", ""),
        ("pkg:maven/org.acme/a", None, ""),
    ],
)
def test_the_platform_build_of_a_version(purl, version, build):
    assert platform_build(purl, version) == build


def test_only_the_build_in_use_is_a_fix_for_it():
    assert same_build(GUAVA, "33.7.2-jre")
    assert not same_build(GUAVA, "33.7.2-android")
    assert not same_build(GUAVA, "33.7.2")
    assert same_build("pkg:maven/com.google.guava/guava@20.0", "33.7.2-android")


@pytest.mark.parametrize(
    "purl,fixes,target",
    [
        (GUAVA, ["33.7.2-android", "33.7.3-jre"], "33.7.3-jre"),
        (GUAVA.replace("-jre", "-android"), ["33.7.2-android", "33.7.3-jre"], "33.7.2-android"),
        (
            "pkg:maven/com.microsoft.sqlserver/mssql-jdbc@12.8.1.jre11",
            ["12.10.2.jre8", "12.10.3.jre11"],
            "12.10.3.jre11",
        ),
        (
            "pkg:maven/org.postgresql/postgresql@42.2.20.jre7",
            ["42.2.27", "42.2.28.jre7"],
            "42.2.28.jre7",
        ),
    ],
)
def test_the_target_stays_with_the_build_in_use(purl, fixes, target):
    findings = [_finding("CVE-1", purl, *fixes)]
    (cluster,) = build_remedy_clusters(findings, db_lookup=_no_rows)
    assert [t["targetVersion"] for t in cluster["targets"]] == [target]
    base = purl.split("@")[0]
    suggested = get_suggested_version_map(
        [{"matched_by": purl, "purl_prefix": base, "fixed_location": fix} for fix in fixes]
    )
    assert set(suggested.values()) == {target}


@pytest.mark.parametrize(
    "purl,fix,needs",
    [
        ("pkg:maven/org.postgresql/postgresql@42.2.5.jre7", "42.7.12", "need a newer Java"),
        ("pkg:maven/com.thoughtworks.xstream/xstream@1.4.11-java7", "1.4.21", "need a newer Java"),
        ("pkg:maven/org.acme/a@1.0.0-android", "1.1.0", "need Java instead of Android"),
    ],
)
def test_a_fix_in_the_main_build_is_the_target_and_says_what_it_needs(purl, fix, needs):
    findings = [_finding("CVE-1", purl, fix)]
    (cluster,) = build_remedy_clusters(findings, db_lookup=_no_rows)
    (target,) = cluster["targets"]
    build = platform_build(purl, purl.split("@")[1])
    note = f"{fix} is not a {build} build like the version in use, so it may {needs}."
    assert target["targetVersion"] == fix and cluster["resolvesCount"] == 1
    assert note in target["targetWarning"]
    apply_cluster_recommendations(findings, [cluster])
    assert note in findings[0]["fix"]["recommendation"]
    (vdr,) = make_version_suggestions(
        [
            {
                "id": "CVE-1",
                "matched_by": purl,
                "purl_prefix": purl.split("@")[0],
                "fixed_location": fix,
            }
        ],
        "java",
        _no_rows,
    )
    assert vdr["recommendation"].count(note) == 1


@pytest.mark.parametrize(
    "package", ["com.google.guava/guava", "com.microsoft.sqlserver/mssql-jdbc"]
)
def test_a_package_that_always_names_its_build_has_no_main_build(package):
    purl = f"pkg:maven/{package}@12.0.0.jre8"
    (cluster,) = build_remedy_clusters([_finding("CVE-1", purl, "13.0.0")], db_lookup=_no_rows)
    assert cluster["targets"] == []


def test_the_note_on_another_build_is_one_sentence_for_each_version_in_use():
    findings = [
        _finding(f"CVE-{n}", GUAVA, fix)
        for n, fix in enumerate(["33.7.0-android", "33.10.0-android", "33.9.0-android"])
    ]
    (cluster,) = build_remedy_clusters(findings, db_lookup=_no_rows)
    assert cluster["adviceNote"].count("The database names a fix only in") == 1
    assert "only in 33.10.0-android" in cluster["adviceNote"]
    older = GUAVA.replace("33.6.0", "31.0")
    findings += [_finding("CVE-9", older, "32.0.0-android")]
    (cluster,) = build_remedy_clusters(findings, db_lookup=_no_rows)
    note = cluster["adviceNote"]
    assert note.count("The database names a fix only in") == 2
    assert "For 31.0-jre: The database names a fix only in 32.0.0-android" in note
    assert "For 33.6.0-jre: The database names a fix only in 33.10.0-android" in note


NOTE = (
    "The database names a fix only in 33.7.2-android, which is not the jre build in use. Look "
    "for a jre build of that version or a later one."
)


def test_a_fix_for_another_build_only_is_said_and_is_no_target():
    findings = [_finding("CVE-1", GUAVA, "33.7.2-android")]
    (cluster,) = build_remedy_clusters(findings, db_lookup=_no_rows)
    assert cluster["targets"] == [] and cluster["resolves"] == []
    assert NOTE in cluster["adviceNote"]
    apply_cluster_recommendations(findings, [cluster])
    assert NOTE in findings[0]["fix"]["recommendation"]
    assert NOTE in _action_statement(findings[0])
    rows, text = _table([_entry("CVE-1", GUAVA, "33.7.2-android")], None)
    assert rows[0]["fixed_location"] == "" and "android" not in text


def test_a_bundled_component_with_a_fix_for_another_build_only():
    findings = [_finding("CVE-1", GUAVA, "33.7.2-android", bundled_in=[PLUGINS])]
    clusters = build_remedy_clusters(findings, db_lookup=_no_rows)
    assert clusters[0]["bundles"][0]["fixedVersion"] is None
    apply_cluster_recommendations(findings, clusters)
    assert findings[0]["fix"]["recommendation"].endswith(f"cannot be upgraded alone. {NOTE}")


def test_the_new_finding_fields_are_in_the_schema(monkeypatch):
    result, _ = _scan(
        monkeypatch,
        _roles(**{comparable_purl(STDLIB): [PLUGINS]}),
        [STDLIB],
        _row("CVE-0", STDLIB, "vers:golang/<1.26.0", "1.26.0"),
        _row("GHSA-ROOT", ROOT, "vers:npm/<1.3.0", "1.3.0"),
    )
    by_rule = {f["rule"]: f for f in result.findings or []}
    assert by_rule["CVE-0"]["bundled_in"] == [PLUGINS]
    assert by_rule["CVE-0"]["title"] == f"CVE-0 affects {STDLIB}, bundled in {PLUGINS}"
    for finding in by_rule.values():
        validate("depscan-finding", finding)


@pytest.mark.parametrize(
    "fix,target", [("33.8.0-jre", "33.8.0-jre"), ("33.8.0-android", "33.7.3-jre")]
)
def test_a_target_moves_past_its_own_advisory_within_the_build_only(fix, target):
    row = {"cve_id": "CVE-2", "fix_version": fix, "vers": f"vers:maven/>=33.7.0|<{fix}"}

    def lookup(_eco, purl):
        return [row] if "33.7.3-jre" in purl else []

    findings = [_finding("CVE-1", GUAVA, "33.7.3-jre")]
    (cluster,) = build_remedy_clusters(findings, db_lookup=lookup)
    assert [t["targetVersion"] for t in cluster["targets"]] == [target]


# --- what a post-build BOM says about bundled components ------------------------------

PROGRAM = "node_modules/@acme/plugins/plugins/scanner-darwin-arm64"


def _post_build(tmp_path, *components, dependencies=()):
    path = _bom(tmp_path, *components, dependencies=dependencies, name="post.json")
    with open(path, encoding="utf-8") as handle:
        doc = json.load(handle)
    doc["metadata"]["lifecycles"] = [{"phase": "post-build"}]
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(doc, handle)
    return path


def _installed_bom(tmp_path):
    """A project that installs PLUGINS, which ships STDLIB and CRYPTO."""
    found = {"evidence": {"occurrences": [{"location": PROGRAM}]}}
    return _bom(
        tmp_path,
        _part(PLUGINS),
        _part(STDLIB, PLUGINS, **found),
        _part(CRYPTO, PLUGINS, **found),
        root={"purl": ROOT, "type": "application"},
        dependencies=[(ROOT, [PLUGINS]), (PLUGINS, [STDLIB, CRYPTO])],
    )


@pytest.mark.parametrize(
    "dependencies, bundled",
    [
        # The program is the one the npm package ships.
        ([("pkg:generic/scanner-darwin-arm64", [CRYPTO])], True),
        # What contains it is bundled as well.
        ([("pkg:generic/scanner-darwin-arm64", [STDLIB]), (STDLIB, [CRYPTO])], True),
        # The BOM does not say what contains it.
        ([], True),
        # The project's own program contains a copy too.
        ([("pkg:generic/server", [CRYPTO])], False),
        (
            [("pkg:generic/scanner-darwin-arm64", [CRYPTO]), ("pkg:generic/server", [CRYPTO])],
            False,
        ),
    ],
)
def test_a_post_build_copy_is_the_bundled_one_unless_another_program_has_it(
    tmp_path, dependencies, bundled
):
    post = _post_build(tmp_path, _part(CRYPTO), _part(STDLIB), dependencies=dependencies)
    for documents in ([_installed_bom(tmp_path), post], [post, _installed_bom(tmp_path)]):
        roles = read_component_roles(documents)
        assert roles.bundled_in(CRYPTO) == ([PLUGINS] if bundled else [])


# --- commit hashes --------------------------------------------------------------------

COMMIT = "5965ea5dd6960f36d8b7f74f8eac67a8eb8f2b45"
OPENSSL = "pkg:generic/openssl@3.6.1"


def test_a_commit_hash_is_no_version_to_upgrade_to():
    assert not usable_fix(OPENSSL, COMMIT)
    assert split_fixes(OPENSSL, [COMMIT, "3.6.3"]) == (["3.6.3"], [])
    # A package pinned to a commit is fixed by another commit.
    pinned = "pkg:github/actions/checkout@" + "ab12" * 10
    assert split_fixes(pinned, [COMMIT]) == ([COMMIT], [])


def test_the_advice_names_the_release_and_not_the_commit():
    findings = [
        _finding("CVE-2026-1", OPENSSL, "3.6.3"),
        _finding("OSV-2026-2", OPENSSL, COMMIT),
    ]
    (cluster,) = build_remedy_clusters(findings)
    assert [target["targetVersion"] for target in cluster["targets"]] == ["3.6.3"]
    apply_cluster_recommendations(findings, [cluster])
    assert COMMIT not in json.dumps([f["fix"].get("recommendation") for f in findings])
