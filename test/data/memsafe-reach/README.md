# Atom slices and findings for the memory-safety reach join

Real atom output over the two files beside this README: `src/main.c` is
the caller (`main` calls `handler`, `handler` calls the vendored
`libx_parse`), `vendor/libx/libx.c` holds the labelled defects:
`libx_parse` copies 64 bytes into a 16 byte buffer and `libx_unused`
does the same but nothing calls it. Both are MS-BOUND-006 (CWE-121) at
medium confidence in `atom-memory-safety.json`.

- `atom-memory-safety.json`: the findings file `atom memory-safety`
  wrote through a dep-scan scan of the tree. The `atom` path field is
  spelled `c-root.atom` and the `ctree/` prefix the scan's working
  directory left on `file` values is removed; findings, flows and
  fingerprints are atom's.
- `c-callsites.slices.json` and `usages.slices.json`: the slices
  `cdxgen evinse -l c` wrote over the same tree (cdxgen master, atom
  4.0.7). Unchanged.

Commands (from the tree root):

    cdxgen -t c -o bom.json .
    evinse -i bom.json -o bom.evinse.json -l c .
    depscan scan <tree> --target-kind source -t c --checks memory-safety,reachability

`blintsrc/` is the same pair of slices over a second tree: the labelled
`bad.c` of the `blint-memsafe-v7` fixtures beside a `main.c` whose
`handler` calls `bad_overflow` and whose `main` calls `handler`. The
blint finding for `bad_overflow` carries its source position in `bad.c`;
the join to a path from `handler` is what the grading tests read here.
