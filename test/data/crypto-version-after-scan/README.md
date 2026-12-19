# crypto-version-after-scan: the scan of the after tree of a version step

One scan directory that `depscan scan <tree> --profile research --checks
crypto --offline --no-banner -o <dir>` wrote for `../crypto-version-tree/after`,
with cdxgen master (13.11.0), golem and cdx-audit from the plugin heads the
harness keeps, and dep-scan from this branch. See
`../crypto-version-tree/README.md` for what the two trees are.

The findings document is empty and the plan has no step. `depscan diff
../crypto-version-before-scan .` reports PQC-002 fixed, a hybrid group added
and the library reaching its first post-quantum version.

Kept as written: `depscan.manifest.json`, `depscan.findings.json`,
`depscan.cbom.json`, `sbom-universal.cdx.json` and `evidence.db` (vacuumed).
Cut to what the readers use: the analysis reports, the VDR, SARIF, HTML and
text reports are not kept, and the manifest's file list and stage outputs
name only files that are present. Nothing inside the kept documents was
edited: only machine paths were replaced (the recording machine's home
directory by `~`, the virtual environment's `bin` directory by the bare
command name, the scratch tree by its name beside this directory, and the
JDK toolchain path by a placeholder), and the manifest digests and sizes
were recomputed over the files as kept.
