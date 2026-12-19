# crypto-why-scan: a recorded scan whose crypto findings carry the rule mitigations and citations

One scan directory `depscan scan <tree> --profile research --checks crypto
--offline --no-banner -o <dir>` wrote, with cdxgen master a388a52bfc
(13.11.0), golem from cdxgen-plugins-bin main 9022ce4d and dep-scan from this
branch. The scanned tree is `../crypto-why-tree` (a Go module that hashes a
cache key with MD5 and dials with `InsecureSkipVerify`, an `openssl.cnf` whose
`Groups` list offers no hybrid group) plus a self-signed RSA certificate for
`why-fixture.invalid`, generated for the recording with

    openssl req -x509 -newkey rsa:2048 -keyout certs/server.key \
      -out certs/server.crt -days 1500 -nodes -subj "/CN=why-fixture.invalid"

and not kept, since no committed fixture carries a private key. The tree's
three kept files are committed, so the recording can be repeated; the
certificate directory is created first when it is.

The findings are the point of the fixture: every crypto rule id of the scan
(`GOLEM-CRYPTO-WEAK-MD5`, `GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY`, `CBS-007`,
`PQC-001`, `PQC-002`, `PQC-006`) carries the producer's own explanation
facts, which `depscan why` reads: `crypto:mitigation`, `crypto:standards` and
`cdx-audit:description` from the audit pack rules, and `crypto:pqc-replacement`,
`crypto:pqc-source` and `crypto:pqc-transition` from cdxgen's identity facts.
The golem MD5 finding merged the audit rule CBS-001, so it also carries that
rule's own values as `crypto:rule:CBS-001:*` properties. The `depscan why`
tests read this directory and assert each explanation names its source or
says the producer states none.

Kept as written: `depscan.manifest.json`, `depscan.findings.json`,
`depscan.cbom.json`, `sbom-universal.cdx.json` and `evidence.db` (vacuumed).
Cut to what the readers use: the analysis reports, the VDR, SARIF, HTML and
text reports are not kept, and the manifest's file list and stage outputs
name only files that are present. The directories therefore support the
readers of the saved scan (`api.load_scan`, `depscan crypto`, `depscan why`,
`depscan crypto --plan`) and `depscan validate` over the CBOM; they do not
support commands that re-open the dropped reports, such as `store rebuild`.
The recording machine's paths are replaced: the scanned tree is named
`crypto-why-tree`, the manifest's `sourceRoot` and `inputs` spell it
relatively, and the JDK toolchain path is a placeholder. The manifest's
digests are computed over the files as kept.
