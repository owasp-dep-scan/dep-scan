msv-fixture/

The stored BOM the memsafe-deps-scan fixture was scanned with. It is the BOM
`contrib/corpus/fixtures/ms-vendored-fixture` ships (the tree beside it in
that directory): it names `vendor/tinylib` with `cdx:vendored:path`, so atom
and dep-scan attribute the vendored defect to
`pkg:generic/example/tinylib@1.0.0` while the application defect carries no
component. The scan ran with `DEPSCAN_SOURCE_DIR_IMAGE` naming a copy of
that fixture tree, so the memory-safety stage had a tree to analyse.

    depscan scan <this bom> -t bom --checks memory-safety --offline --no-banner \
      -o <path to a fresh scan directory>   # with DEPSCAN_SOURCE_DIR_IMAGE=<tree>
