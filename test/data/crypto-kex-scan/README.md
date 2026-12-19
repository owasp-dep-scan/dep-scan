# crypto-kex-scan: a scan whose key exchange carries a dosai reach verdict

One scan directory `depscan scan <tree> -t dotnet --profile research
--checks crypto --offline --no-banner -o <dir>` wrote, with cdxgen master
a388a52bfc (13.11.0), dosai main 148d68f673 and dep-scan from this branch.
The scanned tree is `../kex-fixture`: a .NET program whose public
`AgreeSessionKey` method runs an ECDH P-256 key agreement
(`ECDiffieHellman.Create`, `DeriveKeyMaterial`), called from `Main`.

The scan is the fixture for the question "which quantum-vulnerable key
exchanges are reachable from an entry point": the view's ECDH rows at
`Program.cs:10` and `Program.cs:11` carry `quantum-vulnerable-key-establishment`
with `reach: likely`, `reachEngine: dosai` at record granularity (dosai's
own per-record `ReachableFromEntryPoint` verdict), `exposure: unknown` (dosai
states no authorization requirement for the entry point), and the step "move
to ML-KEM-768". The cdxgen/atom answer for the same use is `not_assessed`,
which the row states beside the dosai answer.

Kept as written: `depscan.manifest.json`, `depscan.findings.json`,
`depscan.cbom.json`, `sbom-dotnet.cdx.json` and `evidence.db` (vacuumed).
Cut to what the readers use: the analysis reports, the VDR, SARIF, HTML and
text reports are not kept, and the manifest's file list and stage outputs
name only files that are present. The recording machine's paths are
replaced: the scanned tree is named `kex-fixture`, the manifest's `inputs`
and `sourceRoot` name that directory beside this one, the tool list names
commands without the recording machine's checkout, and the JDK toolchain
path is a placeholder. The manifest's
digests are computed over the files as kept.
