# crypto-why-rules-scan: one recorded finding for each crypto rule family

The scan directory `depscan scan crypto-why-rules-tree --profile research
--checks crypto,memory-safety --offline --no-banner -o <dir>` wrote, with the
heads of the default branches of the tools: cdxgen 13.11.0 (a388a52bfc) and
cdx-audit with it, golem and rusi from cdxgen-plugins-bin main 9022ce4d,
kosi from the same build, dosai 5.1.0 (148d68f673) and dep-scan from this
branch. The tree is `../crypto-why-rules-tree` and its README names the
Go toolchain the recording used.

It holds thirteen crypto rule ids from all five producers: the audit packs'
cbom-security (CBS-007), cbom-compliance (CBC-001) and cbom-pqc (PQC-001,
PQC-002, PQC-006, PQC-011) rules, golem's `GOLEM-CRYPTO-WEAK-MD5`,
`-TLS-INSECURE-SKIP-VERIFY` and `-LITERAL-MATERIAL`, rusi's `weak-crypto`,
kosi's `ecb-mode` and `weak-digest`, and dosai's
`DOSAI-CRYPTO-WEAK-HASH-SHA1`. Two findings are merges: dosai's SHA-1
finding with the audit rule CBS-001 (an engine rule and an audit rule) and
PQC-006 with CBC-005 (two audit rules, one of which lists no standards).

PQC-012 (a module configured with `tlsauth=pq` on a Go 1.26 toolchain) is not
in the scan. The rule needs cdxgen to record the resolved toolchain, which it
does only when `go list` loads the module, and every Go 1.26 release up to
1.26.12 refuses a `go.mod` that names `tlsauth` ("unknown godebug"), so no
source tree can trigger it with a real toolchain.

Kept as written: `depscan.manifest.json`, `depscan.findings.json`,
`depscan.cbom.json`, `sbom-universal.cdx.json` and `evidence.db` (vacuumed).
The analysis reports, the focus file and the HTML, SARIF and text reports
are cut, and the manifest's file list, stage outputs and analyzer targets
name only the files that are kept (the digests are computed over the files
as kept). The recording machine's paths are replaced: the scanned tree is
named `crypto-why-rules-tree`, the Go toolchain path is spelled with `~`, and
the JDK path in the SBOM is a placeholder. The directory supports the
readers of a saved scan (`api.load_scan`, `depscan why`, `depscan crypto`)
and not the commands that re-open the dropped reports.
