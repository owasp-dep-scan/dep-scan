# memsafe-deps-scan: a scan whose defects attribute to a vendored dependency

One scan directory `depscan scan <bom> -t bom --checks memory-safety
--offline --no-banner -o <dir>` wrote, with atom 2f72d70583 (4.0.8) and
dep-scan from this branch. The scanned BOM is `../msv-fixture/bom.json`,
which `contrib/corpus/fixtures/ms-vendored-fixture` ships, and the scan ran
with `DEPSCAN_SOURCE_DIR_IMAGE` naming a copy of that fixture's tree, so the
memory-safety stage had a tree to analyse.

The scan is the fixture for the question "which dependencies carry
memory-unsafe code and which of it was analysed": the posture's component
table holds `pkg:generic/example/tinylib@1.0.0` with one defect fact (atom's
MS-BOUND-002 in `vendor/tinylib/vendored.c`, attributed through the BOM's
`cdx:vendored:path`), the application with one defect fact (MS-ALLOC-002 in
`src/app.c`), and the not-assessed rows name what no producer wrote (the
language mix per component, the fuzzing evidence).

Kept as written: `depscan.manifest.json`, `depscan.findings.json` and
`evidence.db` (vacuumed). This scan stored no BOM document of its own (the
input BOM is the fixture beside it). Cut to what the readers use: the
analysis reports, SARIF, HTML and text reports are not kept, and the
manifest's file list and stage outputs name only files that are present.
The recording machine's paths are replaced: the manifest's `inputs` spell the
input BOM as `../msv-fixture/bom.json`, the file beside this directory. The manifest's
digests are computed over the files as kept.
