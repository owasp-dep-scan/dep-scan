# memsafe-reach-scan: a scan whose defects carry reach answers from atom's call evidence

One scan directory `depscan scan <tree> --checks memory-safety --offline
--no-banner -o <dir>` wrote, with atom 2f72d70583 (4.0.8) and dep-scan from
this branch. The scanned tree is `../msreach-fixture`: one C source whose
`main` calls `copy_name` with a local initialised from `argv` (atom states
the call edge), and a `batch_worker` nothing calls.

The scan is the fixture for the question "which memory-safety findings are
reachable from an entry point": the `copy_name` defect (MS-BOUND-006 at
`src/main.c:7`) reads reach `likely` through the stated `main` to
`copy_name` chain and grades moderate; the `batch_worker` defect
(MS-BOUND-007 at `src/main.c:17`) reads reach `unknown`, because nothing
calls it and no analyzer answered unreachable; the finding in `main` itself
(MS-BOUND-006 at `src/main.c:27`) reads `likely` too: it is the call site of
`copy_name` in `main`, the same defect with the same witness, not a second
one. `unlikely` is written for none of them.

Kept as written: `depscan.manifest.json`, `depscan.findings.json`,
`sbom-universal.cdx.json` and `evidence.db` (vacuumed). Cut to what the
readers use: the analysis reports, the slices, SARIF, HTML and text reports
are not kept, and the manifest's file list and stage outputs name only
files that are present. The recording machine's paths are replaced: the
scanned tree is named `msreach-fixture`, and the manifest's `inputs` and
`sourceRoot` name that directory beside this one. The tool list in the
manifest and the evidence store names commands without the recording
machine's checkout. The manifest's digests are computed over the files as kept.
