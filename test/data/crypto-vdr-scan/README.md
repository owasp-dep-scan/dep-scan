# Recorded crypto scan with a VDR

The scan directory `depscan scan <tree> --profile research --checks crypto
--offline -o <dir>` wrote for a three-file project: a Go module whose
`main.go` generates an X25519 and a P-256 ECDH key and imports `crypto/tls`,
an `openssl.cnf` that sets TLS groups, and a self-signed RSA-2048
certificate valid past 2030. The tools were cdxgen, golem and cdx-audit from
their main branches (cdx-audit 13.11.0). The scan found three crypto
findings: PQC-001 (the X25519 key exchange), PQC-002 (the TLS stack's
classical default, which names a package and no asset) and PQC-006 (the
certificate). `--offline` kept the run from needing a vulnerability database,
so the VDR holds the crypto entries only.

Kept as written: `depscan.cbom.json`, `depscan.findings.json` and
`evidence.db`. `depscan.manifest.json` has the recording machine's input and
tool paths replaced by placeholders, and the digests of the two files cut
below recomputed. `sbom-universal.cdx.json` and `depscan-universal.vdr.json`
keep `metadata.component`, the cryptographic assets, the components carrying
a `cdx:crypto:` property and the dependency rows between them. The manifest
still names the raw reports, slices and HTML files the recording wrote; the
readers do not open them.
