# crypto-pqc012-tree: a Go module that states tlsauth=pq

A one-file Go module whose `go.mod` carries `go 1.26` and a `godebug
tlsauth=pq` line, and a `main.go` that builds a `crypto/tls` configuration.
It exists so that cdxgen's `cbom-pqc` rule PQC-012 has a real input. The rule
fires when the main module's godebug block states `tlsauth=pq` and cdxgen
records the resolved toolchain (`cdx:go:resolvedToolchain`) on the Go 1.26
line, a line that has no ML-DSA to honour the setting.

The tree is scanned with the Go 1.26.12 toolchain first on the PATH and
`GOTOOLCHAIN=local`, so that `go list` runs under 1.26.12. The scan is
`../crypto-pqc012-scan`, and its README has the command.
