# crypto-version-before-scan: the scan of the before tree of a version step

One scan directory that `depscan scan <tree> --profile research --checks
crypto --offline --no-banner -o <dir>` wrote for `../crypto-version-tree/before`,
with cdxgen master (13.11.0), golem and cdx-audit from the plugin heads the
harness keeps, and dep-scan from this branch. See
`../crypto-version-tree/README.md` for what the two trees are.

The findings document holds one finding, PQC-002 (a TLS stack whose default
is classical while a release with a hybrid default exists), and the plan
holds one `upgrade-runtime` step that resolves it: raise the go directive in
go.mod to 1.24.0 or later, on the fact
`cdx:crypto:tls:defaultOverride=go-directive:go1.22`.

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
