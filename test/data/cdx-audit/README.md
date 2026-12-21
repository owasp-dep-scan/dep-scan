# cdx-audit test data

`ci-workflows-bom.cdx.json` is cdxgen output cut by hand. It was produced by
cdxgen master 13.11.0 (97658f3b) with

    cdxgen -t github -o bom.json --no-banner contrib/corpus/fixtures/supply-chain-fixture

which writes four components for the fixture's two workflows. The file keeps
the two components of `unpinned.yml` (`pkg:github/actions/checkout@v4` and
`pkg:github/example-org/shared-workflows@main`) exactly as cdxgen wrote them,
`type`, `bom-ref`, `name`, `version`, `purl` and every property included, and
drops the rest: the two components of `pinned.yml`, the serial number, the
dependency graph, the annotations and citations, and the tool metadata. The
`metadata.component` names the scanned directory only. The test that reads
it needs the CI-001 finding of the unpinned workflow and the control that
does not fire on the pinned one, which it takes from the fixture's own
workflows.
