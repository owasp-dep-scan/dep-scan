# Recorded crypto reports

Real reports of the current producer releases, run over the corpus's
crypto-polyglot fixture on macOS arm64 on 2026-12-12, trimmed to the
sections the crypto adapter reads (the tool and runtime blocks stay, so
the versions and the working directories the record paths relativize
against survive the trim). The untrimmed sections the adapters never
read are dropped: golem's rootModules, modules, packages, files, imports,
declarations and securitySignals; rusi's modules through stats; kosi's
apiEndpoints, callGraph, dataFlow and the rest. dosai's report is the
crypto pass's own output and is kept as it stands. The cdx-audit report
is the polyglot scan's real js audit with its non-crypto findings
removed; its three crypto findings (CBS-001 twice, CBC-005 once) are the
ones the packs fired.

Run the commands the fixtures record with: golem analyze -dir . -format
json from the fixture root; rusi cryptos --dir over the Rust subtree;
kosi analyze --dir . --backend resolved over the Gradle subtree; dosai
crypto --path over the .NET subtree; cdxgen -t js --include-crypto and
the audit over the produced CBOM.
