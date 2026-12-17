# Recorded crypto scan

The scan directory `depscan scan contrib/corpus/fixtures/crypto-polyglot-fixture
--profile research --checks crypto -o <dir>` wrote, with cdxgen 13.10.1, golem,
rusi, dosai and cdx-audit from their main branches. kosi produced no crypto
section in the recording, so Java, Kotlin and Python read as not assessed in
its manifest.

Kept as written: `depscan.manifest.json`, `depscan.cbom.json`,
`depscan.findings.json` and `evidence.db` (vacuumed). Cut to what the readers
use: `sbom-universal.cdx.json` keeps `metadata.component`, the cryptographic
assets, the components carrying a `cdx:crypto:` property, and the dependency
rows between them; `depscan-universal.vdr.json` keeps its metadata and
vulnerability list without components. The manifest still names the raw
reports, slices and HTML files the recording wrote; the readers do not open
them.
