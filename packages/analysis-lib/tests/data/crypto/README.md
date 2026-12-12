# Recorded crypto reports

Real reports of the current producer releases, run over the corpus's
crypto-polyglot fixture on macOS arm64 on 2026-12-12 and cut to what the
tests in `test_crypto_adapter.py` and `test_crypto_convert.py` read. Each
file keeps the producer's own shapes and values; only whole sections and
fields the adapters never read were removed.

`golem-crypto-polyglot.json`, `rusi-crypto-polyglot.json` and
`kosi-crypto-polyglot.json` keep the tool and runtime blocks (the versions
and the working directories the record paths relativize against) and the
`crypto` section. golem's rootModules, modules, packages, files, imports,
declarations and securitySignals are dropped; rusi's modules through stats;
kosi's apiEndpoints, callGraph, dataFlow and the rest.

`dosai-crypto-polyglot.json` keeps the `Metadata`, `Assets`, `Operations`,
`Materials`, `Protocols` and `Findings` sections of `dosai crypto`. The
`CryptoDataFlows` slices (about 4,900 lines), `Statistics` and `Diagnostics`
are dropped; no adapter reads them.

`cdxgen-go-crypto-bom.json` is the BOM of `cdxgen -t go --include-crypto`
over a copy of the fixture holding only `go.mod` and `internal/`, with the
golem plugin of cdxgen-plugins-bin `main`. Its three crypto
components carry golem's attribution properties (`cdx:golem:crypto:symbol`,
`sourceLocation`, `strength`, `usageScope`). The serial number, the
timestamp, `annotations` and `citations` are removed.

`cdx-audit-go-crypto.json` is `cdx-audit --direct-bom-audit --categories
cbom-security,cbom-compliance,cbom-pqc --offline` over that BOM: one CBS-001
on SHA-1, with no file because the component carries no occurrence evidence.
`cdx-audit-pqc-crypto.json` is the same audit over the BOM of the whole
fixture, cut to its two certificate findings (PQC-006 of the `cbom-pqc`
pack and CBC-005); it is the one recording of a PQC finding. In both, the
rule descriptions, standards and attack mappings are dropped, the matched
component is cut to its identity and `SrcFile` properties, and the local
path of the BOM is replaced by `bom.json`.

`cdx-audit-crypto-polyglot.json` is the polyglot scan's real js audit with
its non-crypto findings removed; its three crypto findings (CBS-001 twice,
CBC-005 once) are the ones the packs fired.

Commands: `golem analyze -dir . -format json` from the fixture root; `rusi
cryptos --dir` over the Rust subtree; `kosi analyze --dir . --backend
resolved` over the Gradle subtree; `dosai crypto --path` over the .NET
subtree; `cdxgen -t go --include-crypto -o bom.json .` and `cdx-audit --bom
bom.json --direct-bom-audit --offline --report json`.
