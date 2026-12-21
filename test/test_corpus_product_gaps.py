"""dep-scan defects the corpus scorer measured, pinned as tests.

A defect that is still open is pinned as a strict xfail test: it fails
today, and the day the defect is fixed it passes and the strict marker
fails the run, so the marker and the corpus floor are updated in the same
change.
"""

from types import SimpleNamespace

import pytest

from analysis_lib.findings.build import finding_category
from depscan.lib import pipeline


def test_github_actions_scans_request_the_ci_permission_pack():
    """A GitHub Actions BOM is audited with the ci-permission pack beside the
    package packs, so the workflow rules (an unpinned action in a
    write-permission workflow, an untrusted checkout, a script injection)
    run on it."""
    ctx = SimpleNamespace(
        project_types=["github"],
        perform_risk_audit=True,
        depscan_options={},
        ai_history_run=False,
        src_dir="",
    )
    scan = SimpleNamespace(project_type="github")
    bom = pipeline._AuditBom(path="sbom-github.cdx.json", purl_types={"github"})
    categories = pipeline._audit_categories(ctx, scan, bom)
    assert "ci-permission" in categories
    assert "package-integrity" in categories, "the stub reaches the supply-chain packs"
    quiet = SimpleNamespace(**{**vars(ctx), "perform_risk_audit": False})
    assert "ci-permission" not in pipeline._audit_categories(quiet, scan, bom), (
        "without the supply-chain check no workflow pack is requested"
    )


def test_malicious_package_advisories_are_malware_findings():
    # A malware advisory has its own category apart from the vulnerabilities,
    # and the malware-fixture labels and floor rely on it.
    assert finding_category({"id": "MAL-2024-1000"}) == "malware"
    assert finding_category({"id": "CVE-2021-44228"}) == "vulnerability"
