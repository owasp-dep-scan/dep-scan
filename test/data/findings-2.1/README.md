# A findings file written before the analyzer categories were graded

`depscan.findings.json` is a findings document of version 2.1, written by
the dep-scan code of commit 2894c993 (the master branch before the finding
schema moved to finding:4). It holds the twelve findings that code builds
from three committed recordings: the blint review recording in
`packages/analysis-lib/tests/data/blint` (one binary-hardening finding and
two info-severity ABI floor facts) and the cdx-audit direct and predictive
reports in `test/data/cdx-audit`. None of them carries an exploitability
block, because that code graded only vulnerability findings.

The diff tests read it as the old side of a comparison with the same
recordings built by the current code, which grades the analyzer findings,
and check that the upgrade alone reports no finding as changed.

The file was produced by running `scan_directory.build_findings` from
commit 2894c993 over the records the blint and cdx-audit adapters of the
same commit made from those recordings, and is unedited.
