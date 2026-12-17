# Progress fixtures: real scans a diff and a `--since` compare

Four scan directories `depscan scan <tree> --profile research --checks
crypto --offline --no-banner -o <dir>` wrote, with cdxgen, golem and
cdx-audit from their main branches and dep-scan from this branch. The
trees are tiny and carry no build:

- `baseline/` and `ecdh-added/`: a Go module (`module
  example.com/progress`, directive `go 1.22`) whose `main.go` hashes with
  SHA-256; `ecdh-added` adds an X25519 key exchange through
  `crypto/ecdh`. The diff of the two carries one new
  quantum-vulnerable-key-establishment use, which the CI gate recipe
  fails on.
- `tls-baseline/` and `tls-hybrid/`: an `openssl.cnf` whose
  `system_default` section sets `Groups = x25519:secp256r1` and a
  self-signed RSA certificate for `progress-fixture.invalid`.
  `tls-hybrid` adds `X25519MLKEM768` to the `Groups` list and carries a
  re-issued certificate (a new key, 1500 days). The diff of the two
  carries a hybrid group added, a classical key exchange removed, and a
  certificate re-issued.

Kept as written: `depscan.manifest.json`, `depscan.findings.json`,
`depscan.cbom.json`, `depscan-universal.vdr.json`,
`sbom-universal.cdx.json` and `evidence.db` (vacuumed). Cut to what the
readers use; the manifest still names the analysis reports, SARIF and
HTML files the recording wrote and the readers do not open them. The
recording machine's absolute paths (the scanned tree under
`/tmp/p37-progress`, the venv binaries, the JDK toolchain) are replaced
with relative or placeholder spellings, since the readers compare
parsed values and never those strings.
