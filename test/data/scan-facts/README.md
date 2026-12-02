# BOM fixture for the scan facts reader

`sbom-js-caxa.cdx.json` is cut from the BOM that cdxgen 13.9.0 wrote for the
root project of the `caxa` repository (project type `js`) in a scan of a
workspace of five repositories. The original has 57 components and 52
dependency entries. The cut keeps what `depscan.lib.scan_facts` reads:

- `metadata.lifecycles` and `metadata.component` with its `bom-ref`, without
  the tool, author and licence blocks;
- six components, each with `type`, `group`, `name`, `version`, `scope`,
  `purl` and `bom-ref` as cdxgen wrote them, and only the properties
  `internal:SrcFile` and `cdx:evidence:occurrences:declaration`:
  `archiver` (a direct dependency that records the file it was found in and
  no declaration), `readdir-glob` and `minimatch` (a dependency path of
  three), `@types/archiver` (scope `excluded`), `prettier` (scope
  `optional`), and the `ed25519` cryptographic asset, which cdxgen lists as a
  component that no dependency path reaches;
- the dependency entries of those components and of the root, with every
  `dependsOn` entry outside the six dropped.

The values are cdxgen's own, so the fixture keeps its quirks, such as the
empty `group` of an ungrouped package. It holds no path outside the project,
no host name and no user name.
