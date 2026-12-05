"""The one-code-path rule for what a vulnerability finding is.

The findings builder is the only place that turns a VDR entry into a
finding. Every other reader of the entries (the focus rules, the decisions
annotation, the writers) reads the findings the analysis built, so the ids,
components and counts the VDR, the SARIF log and the gate work from are
always the findings file's. The check is a source-tree walk, so a new
caller fails here before it can disagree with the findings file.
"""

from pathlib import Path

SRC_DIRS = (
    Path(__file__).parent.parent / "src",
    Path(__file__).parents[3] / "depscan",
)


def test_only_the_findings_builder_converts_entries_into_findings():
    """No module outside ``analysis_lib.findings.build`` imports or calls
    the entry-to-finding conversion."""
    offenders = []
    for root in SRC_DIRS:
        for path in root.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            if path.name == "build.py" and path.parent.name == "findings":
                continue
            if "finding_from_entry" in text or "findings_from_entries(" in text:
                offenders.append(str(path))
    assert offenders == [], (
        "only analysis_lib/findings/build.py may turn VDR entries into "
        f"findings; found: {offenders}"
    )
