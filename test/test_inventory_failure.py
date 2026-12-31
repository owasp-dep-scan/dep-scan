"""A failed inventory never reads as a clean result.

cdxgen can fail for every source BOM of a project and leave dep-scan with a
post-build BOM that lists cryptographic assets only, or with a document it
wrote and did not accept. The console line, the focus verdict, the Markdown
report, the SARIF log and a report on the saved scan all say so.
"""

import json
from types import SimpleNamespace

import jsonschema
import pytest

from depscan import api
from depscan.lib import bom as bom_lib
from depscan.lib import html_report, markdown_report, pipeline, sarif
from depscan.lib.focus import build_focus
from depscan.lib.report import _no_vulnerabilities_line
from depscan.lib.verdict_words import no_vulnerabilities_line
from analysis_lib.search import is_searchable

LIBRARY = {
    "name": "time",
    "version": "0.1.45",
    "purl": "pkg:cargo/time@0.1.45",
    "bom-ref": "pkg:cargo/time@0.1.45",
    "type": "library",
}
CRYPTO = {"name": "MD5", "type": "cryptographic-asset", "bom-ref": "crypto/algorithm/md5"}
REASON = "cdxgen exited with status 1 for the build and pre-build BOMs"


def _document(components):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"name": "app", "type": "application"}},
        "components": components,
    }


def _lifecycle(tmp_path, monkeypatch, failing, writes=(), blint=True):
    """One lifecycle run whose ``failing`` stages exit with status 1; those
    in ``writes`` leave a document all the same."""
    monkeypatch.delenv("DEPSCAN_SOURCE_IMAGE", raising=False)

    class Cdxgen:
        def __init__(self, src_dir, bom_file, logger=None, options=None):
            self.bom_file = bom_file
            self.stage = (options or {})["lifecycles"][0]

        def generate(self):
            failed = self.stage in failing
            if not failed or self.stage in writes:
                with open(self.bom_file, "w") as handle:
                    json.dump(_document([LIBRARY]), handle)
            return SimpleNamespace(success=True, returncode=int(failed), command_output="")

    def create_blint_bom(bom_file, *_args, **_kwargs):
        if blint:
            with open(bom_file, "w") as handle:
                json.dump(_document([CRYPTO]), handle)
        return blint

    monkeypatch.setattr(bom_lib, "create_blint_bom", create_blint_bom)
    options = {
        f"{stage}_bom_file": str(tmp_path / f"sbom-{stage}-rust.cdx.json")
        for stage in ("prebuild", "build", "postbuild", "container")
    }
    return bom_lib.create_lifecycle_boms(
        Cdxgen, str(tmp_path), {**options, "reachability_analyzer": "off"}
    )


def test_a_lifecycle_run_without_a_source_bom_is_a_failed_inventory(tmp_path, monkeypatch):
    result = _lifecycle(tmp_path, monkeypatch, {"build", "pre-build"})
    assert result.success
    assert result.inventory_failure == REASON
    assert result.failure_reason is None


def test_a_run_that_produced_nothing_gives_the_reason(tmp_path, monkeypatch):
    result = _lifecycle(tmp_path, monkeypatch, {"build", "pre-build"}, blint=False)
    assert not result.success
    assert (result.failure_reason or "").startswith(REASON)


def test_one_usable_source_bom_is_an_inventory(tmp_path, monkeypatch):
    assert _lifecycle(tmp_path, monkeypatch, {"build"}).inventory_failure is None


def test_a_rejected_document_is_not_reported_as_unwritten(tmp_path, monkeypatch):
    # An earlier scan left a pre-build BOM, which this run does not write.
    (tmp_path / "sbom-prebuild-rust.cdx.json").write_text("{}")
    result = _lifecycle(tmp_path, monkeypatch, {"build", "pre-build"}, writes={"build"})
    build, prebuild = [r for r in result.not_assessed if "cdxgen exited with status 1" in r]
    assert "no document was written" not in build
    assert "the document it wrote (sbom-build-rust.cdx.json) may be invalid" in build
    assert "no document was written" in prebuild


def test_failed_projects_are_a_partly_failed_inventory():
    def project(label, success, outside=False):
        return bom_lib.ProjectRootResult(
            root=label, safe_name=label, label=label, success=success, outside=outside
        )

    good, bad = project("a", True), project("b", False)
    assert bom_lib._failed_projects([good, project("rest", False, outside=True)]) is None
    assert bom_lib._failed_projects([good, bad]) == "1 of 2 projects produced no BOM (b)"


@pytest.mark.parametrize(
    "component, order, expected",
    [
        (LIBRARY, None, True),
        (LIBRARY, "cpe", False),
        (CRYPTO, None, False),
        ({"cpe": "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*"}, None, True),
        ({"cpe": "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*"}, "purl", False),
        ({"bom-ref": "pkg:golang/stdlib@1.22.0"}, "purl", True),
    ],
)
def test_a_searchable_component_has_an_identifier_the_order_uses(component, order, expected):
    assert is_searchable(component, order) is expected


@pytest.mark.parametrize(
    "kwargs, expected",
    [
        ({"searchable": 3}, "No vulnerabilities found for project type 'rust'."),
        (
            {"searchable": 0, "failure": REASON},
            "The components of project type 'rust' could not be checked for vulnerabilities: "
            f"{REASON}.",
        ),
        (
            {"searchable": 5, "unchecked": 2, "failure": REASON},
            "The components of project type 'rust' could not all be checked for "
            f"vulnerabilities: {REASON}. None was found in the 3 components that could be "
            "checked.",
        ),
        (
            {"searchable": 0},
            "No components to check for vulnerabilities for project type 'rust': the BOM lists "
            "none with an identifier the database is searched by (a package URL or a CPE).",
        ),
    ],
)
def test_the_result_line(kwargs, expected):
    assert no_vulnerabilities_line("rust", **kwargs) == expected


@pytest.mark.parametrize(
    "components, failure, expected",
    [
        ([CRYPTO], REASON, "could not be checked for vulnerabilities: cdxgen exited"),
        ([LIBRARY, CRYPTO], REASON, "None was found in the 1 component that could be checked"),
        ([CRYPTO], None, "No components to check for vulnerabilities"),
        ([LIBRARY], None, "No vulnerabilities found for project type 'rust'."),
    ],
)
def test_the_scan_prints_what_it_could_check(capfd, tmp_path, components, failure, expected):
    ctx = SimpleNamespace(
        depscan_options={},
        reports_dir=str(tmp_path),
        database_coverage=None,
        args=SimpleNamespace(report_level=1),
        record_console=None,
    )
    scan = pipeline.TypeScan(project_type="rust")
    scan.bom_dir = "reports"
    scan.pkg_list = components
    scan.inventory_failure = failure
    scan.vdr_result = SimpleNamespace(
        success=False, pkg_vulnerabilities=None, prioritized_pkg_vuln_trees=None
    )
    pipeline.stage_analysis_vdr(ctx, scan)
    out = " ".join(capfd.readouterr().out.split())
    assert expected in out
    assert ("No vulnerabilities found" in out) is (components == [LIBRARY])


def _manifest(**fields):
    return {"stages": [{"name": "inventory", "projectType": "rust", **fields}]}


FAILED = _manifest(status="completed", inventoryFailure=REASON, searchableComponents=0)


def test_a_saved_scan_reports_the_failure_again():
    assert "could not be checked" in _no_vulnerabilities_line("rust", FAILED)
    assert _no_vulnerabilities_line("js", FAILED) == (
        "No vulnerabilities found for project type 'js'."
    )
    unchecked = {
        "database": {"coverage": {"notAssessedComponents": [{"purl": "p", "reason": "r"}]}}
    }
    assert "among the components the database checked" in _no_vulnerabilities_line("js", unchecked)


def test_the_verdict_and_markdown_do_not_read_clean():
    focus = build_focus([], manifest=FAILED)
    verdict = focus["verdict"]
    assert verdict["incompleteInventories"] == ["rust"]
    assert "the scan found none" not in verdict["sentence"]
    assert "The inventory of project type rust failed" in verdict["sentence"]
    markdown = markdown_report.render_markdown_report(focus)
    assert "The inventory of rust failed" in markdown
    assert "The scan found no findings." not in markdown
    page = html_report._verdict_view(focus)
    assert "The inventory of project type rust failed" in page["coverage_sentence"]
    clean = build_focus([], manifest=_manifest(status="completed", searchableComponents=0))
    assert "incompleteInventories" not in clean["verdict"]
    assert "the scan found none" in clean["verdict"]["sentence"]


def test_the_sarif_run_names_the_failure(tmp_path):
    sarif.write_scan_sarif(str(tmp_path), [], [], warnings=sarif.inventory_warnings(FAILED))
    document = json.loads((tmp_path / "depscan.sarif").read_text())
    [invocation] = document["runs"][0]["invocations"]
    [notification] = invocation["toolExecutionNotifications"]
    assert REASON in notification["message"]["text"]
    with open("contrib/schemas/sarif-2.1.0.schema.json", encoding="utf-8") as handle:
        jsonschema.Draft7Validator(json.load(handle)).validate(document)
    sarif.write_scan_sarif(str(tmp_path), [], [])
    assert "invocations" not in json.loads((tmp_path / "depscan.sarif").read_text())["runs"][0]


def test_the_manifest_records_the_failure(monkeypatch, tmp_path):
    monkeypatch.setattr(pipeline, "stage_database", lambda ctx: None)
    monkeypatch.setattr(pipeline, "_write_evidence_store", lambda *a, **k: None)
    reports = tmp_path / "reports"
    reports.mkdir()
    postbuild = reports / "sbom-postbuild-universal.cdx.json"

    def generate(ctx, scan):
        postbuild.write_text(json.dumps(_document([CRYPTO])))
        return bom_lib.BomResult(
            success=True, bom_files=[str(postbuild)], inventory_failure=REASON
        )

    monkeypatch.setattr(pipeline, "_generate_boms", generate)
    source = tmp_path / "app"
    source.mkdir()
    result = api.scan(
        api.scan_options(
            src_dir_image=str(source),
            reports_dir=str(reports),
            no_banner=True,
            vuln_analyzer="LifecycleAnalyzer",
        ),
        render=False,
    )
    assert result.manifest is not None
    [inventory] = [s for s in result.manifest["stages"] if s["name"] == "inventory"]
    assert inventory["status"] == "completed"
    assert inventory["inventoryFailure"] == REASON
    assert inventory["searchableComponents"] == 0
