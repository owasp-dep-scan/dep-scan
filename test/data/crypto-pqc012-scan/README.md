# crypto-pqc012-scan: one recorded PQC-012 finding

The scan directory that `depscan scan crypto-pqc012-tree --profile research
--checks crypto --offline --no-banner -o <fresh directory>` wrote for
`../crypto-pqc012-tree`. The recording ran from a scratch directory that held
a copy of the tree, with the Go 1.26.12 toolchain (the one `go install
golang.org/dl` and `GOTOOLCHAIN` cache under `~/go/pkg/mod/golang.org/`) first
on the PATH and `GOTOOLCHAIN=local` in the environment:

    PATH=<go1.26.12>/bin:<cdxgen checkout>:$PATH GOTOOLCHAIN=local \
      depscan scan crypto-pqc012-tree --profile research --checks crypto \
        --offline --no-banner -o out

The tools were cdxgen 13.11.0 and cdx-audit with it (cdxgen commit
6bbe35e7 on its default branch), the other tools at the heads the harness
keeps, and dep-scan from the commit that adds this directory.

cdxgen wrote `cdx:go:godebug` = `tlsauth=pq` and `cdx:go:resolvedToolchain` =
`1.26.12` on the metadata component, which are the two properties the rule
reads, and cdx-audit reported PQC-012 on that component. The finding is the
scan's only crypto finding. The view places it under the `update` action.

An earlier note said PQC-012 could not be triggered because Go 1.26 rejects a
`go.mod` that names `tlsauth`. That is not what `go list` does: Go 1.26.12
loads the module, `go env GOVERSION` reports `go1.26.12`, and the program
builds. The rule needs no other toolchain than a 1.26 release on the PATH.

Kept as written: `depscan.manifest.json`, `depscan.findings.json`,
`depscan.cbom.json`, `sbom-universal.cdx.json` and `evidence.db` (vacuumed).
The analysis reports, the focus file and the HTML, SARIF, VDR and text reports
are cut, and the manifest's file list, stage outputs and analyzer targets name
only the files that are kept (the digests are computed over the files as
kept). The recording machine's paths are replaced: the scanned tree is named
`crypto-pqc012-tree`, home-directory paths are spelled with `~`, the virtual
environment's `bin` directory and the blint package directory are the bare
command name, and the JDK path in the SBOM is spelled with `~`. The directory
supports the readers of a saved scan (`api.load_scan`, `depscan why`,
`depscan crypto`) and not the commands that re-open the dropped reports.
