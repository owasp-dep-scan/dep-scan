The tree the crypto-why-rules-scan fixture was recorded from. It is small
and holds one thing for each producer whose crypto rules `depscan why`
explains:

- `main.go` (Go, for golem): an MD5 cache key, a TLS dial with
  `InsecureSkipVerify` and an AES key written into the source. The key is
  the placeholder string `0123456789abcdef`.
- `src/lib.rs` and `Cargo.toml` (Rust, for rusi): a SHA-1 digest taken with
  `Sha1::digest`, the call shape rusi reports.
- `kotlin/src/main/kotlin/demo/Crypto.kt` and the two Gradle files (Kotlin,
  for kosi): an AES cipher in ECB mode and an MD5 digest.
- `Hashing.cs` and `CryptoFixture.csproj` (C#, for dosai): a SHA-1 password
  hash.
- `openssl.cnf`: a `Groups` list that offers no hybrid group.
- `certs/ca.crt` and `certs/expired.crt`: two public RSA certificates, a
  root CA valid until 2040 and a certificate that expired in 2021. They were
  made with `openssl req -x509` (the second with `-not_before 20200101000000Z
  -not_after 20210101000000Z`); the keys were deleted at once and are not
  kept.

The Go module states `go 1.22`. The recording ran with the Go 1.26.5
toolchain first on the PATH and `GOTOOLCHAIN=local`, so that cdxgen records
`cdx:go:resolvedToolchain` as 1.26.5 and the audit rule PQC-011 applies.
The scan command is

    depscan scan <path to this tree> --profile research \
      --checks crypto,memory-safety --offline --no-banner -o <fresh directory>

`memory-safety` is in the list because dep-scan then asks kosi for its
resolved tier, the one that reports crypto weaknesses; the tree has no
memory-safety finding.
