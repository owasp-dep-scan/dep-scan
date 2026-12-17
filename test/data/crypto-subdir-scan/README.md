# Recorded crypto scan of a Go module in a subdirectory

The scan directory `depscan scan <tree> --profile research --checks crypto`
wrote for a tree whose only project is the `go/` directory (the Go sources
of `contrib/corpus/fixtures/crypto-polyglot-fixture` copied to `<tree>/go/`),
with cdxgen 13.10.1, golem and cdx-audit from their main branches, before the
crypto stage spelled golem's paths from the scanned root. The golem records
and findings therefore carry paths relative to the module (`main.go`,
`internal/gitid/gitid.go`) while the BOM spells the same files from the root
(`go/main.go`, `go/internal/gitid/gitid.go`).

Kept as written: `depscan.manifest.json`, `depscan.cbom.json`,
`depscan.findings.json` and `evidence.db`. Cut to what the readers use:
`sbom-universal.cdx.json` keeps `metadata.component`, the cryptographic assets,
the components carrying a `cdx:crypto:` property and the dependency rows
between them; `depscan-universal.vdr.json` keeps its metadata and no
vulnerabilities. The manifest still names the raw reports the recording wrote;
the readers do not open them.
