# Progress fixtures: real scans a diff and a `--since` compare

Nine scan directories `depscan scan <tree> --profile research --checks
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
- `tls-nogroups/`: the `tls-hybrid` tree with the `Groups` line deleted.
- `tls-nocnf/`: the `tls-hybrid` tree with `openssl.cnf` deleted, so only
  the certificate is left.
- `tls-moved/`: the `tls-baseline` tree with four comment lines added on
  top of `openssl.cnf`, so every recorded line moved and nothing else did.
- `tls-hybrid-moved/`: the same four comment lines on top of the
  `tls-hybrid` configuration.
- `tls-pqcert/`: the same `openssl.cnf` as `tls-baseline` (rewritten
  from the recorded facts: `Groups = x25519:secp256r1`, TLS 1.2 only,
  `ECDHE-RSA-AES128-GCM-SHA256`) beside the self-signed ML-DSA-65
  certificate of `test/data/crypto-pq-readiness/pq-certificate`
  (`pq-fixture.crt`, copied to `certs/server.crt`). cdxgen states no
  class for the ML-DSA certificate, its public key or its algorithm. The
  diff from `tls-pqcert` to `tls-baseline` is a post-quantum certificate
  replaced by an RSA one at the same path, which the CI gate recipe
  fails on; the other way round it is a certificate re-issued.

Kept as written: `depscan.manifest.json`, `depscan.findings.json`,
`depscan.cbom.json`, `sbom-universal.cdx.json` and `evidence.db`
(vacuumed). Cut to what the readers use: the other files of the scan
directory (the analysis reports, the VDR, SARIF, HTML and text reports)
are not kept, and the manifest's file list, stage outputs and analyzer
targets name only files that are present. The directories therefore
support the readers of the saved scan (`depscan diff`, `depscan crypto`,
`api.load_scan`) and `depscan validate` over the CBOM; they do not
support commands that re-open the dropped reports, such as `store
rebuild`. The recording machine's absolute paths (the scanned tree, the
venv binaries, the JDK toolchain) are replaced with relative or
placeholder spellings, since the readers compare parsed values and never
those strings. The manifest digests and sizes of `sbom-universal.cdx.json`
(whose JDK paths are replaced) and of `evidence.db` (vacuumed) were
recomputed over the files as kept, so a tool that checks the manifest's
digests accepts every directory here.

Recording: `depscan scan <tree> --profile research --checks crypto
--offline --no-banner -o <dir>` from the repository root, with cdxgen
from its master branch on `PATH`, golem and cdx-audit from the plugin
checkout that the harness keeps (`source
~/.local/share/depscan-tools/plugins-env.sh`) and dep-scan from this
branch. The first four directories were recorded on 17 December 2026
with cdxgen 13.10.x and `tls-nogroups`, `tls-nocnf`, `tls-moved` and
`tls-hybrid-moved` on 18 December 2026 with cdxgen 13.11.0, from the
`openssl.cnf` and `certs/server.crt` of the first four trees with the
edits named above. `tls-pqcert` was recorded on 18 December 2026 with
cdxgen 13.11.0 the same way, and cut to the same files.
