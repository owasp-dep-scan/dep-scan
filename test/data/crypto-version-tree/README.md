# crypto-version-tree: a Go service before and after its version step

Two trees of the same Go module (`example.com/versionstep`), each with a
`go.mod` and a `main.go` that dials with the default TLS configuration
(`tls.Config{MinVersion: tls.VersionTLS12}`).

- `before/` declares `go 1.22`. Go turns its hybrid post-quantum TLS group
  off for modules whose directive is older than 1.24, so cdxgen states the
  stack's default as classical and the plan carries one step: raise the go
  directive to 1.24.0 or later.
- `after/` is `before/` with that one step applied: `go.mod` declares
  `go 1.24.0` and nothing else differs.

`../crypto-version-before-scan` and `../crypto-version-after-scan` are the
scans of the two trees (the commands are in the READMEs there). The
applying eval and its test read the pair: the step is applied to a copy of
`before/`, and the finding it closes is shown absent from the scan of
`after/`.
