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
  main). `src/main.c` passes `argv[0]` on to `handler`: atom's usages
  list a call only when an argument carries data from a parameter or a
  local, so a call with a literal or no argument would leave `main`
  without a stated edge to `handler`. `libx.c` and the findings file are
  unchanged by that edit.

Commands (from the tree root):

    cdxgen -t c -o bom.json .
    evinse -i bom.json -o bom.evinse.json -l c .
    depscan scan <tree> --target-kind source -t c --checks memory-safety,reachability

## What atom's slices state

`usages.slices.json` lists, for each function in each file, the calls
(`invokedCalls`) whose arguments carry data from a parameter or a local,
and also one entry for every declaration of a function in a file that
includes it (the `extern` prototype in `src/main.c` is the entry
`libx_parse` with no calls). `c-callsites.slices.json` lists the resolved
library calls. Neither states a call written with no argument or with a
literal, so a function no stated call reaches is not known to be
unreachable. The join reads only stated calls and says "unknown" for the
rest.

## Further trees

Each tree below holds the sources, atom's slices over them and, where
there is a binary, blint's memory-safety document over a build of them.
The slices come from, in the tree's directory:

    cdxgen -t c -o bom.json .
    evinse -i bom.json -o bom.evinse.json -l c .

and the files are `usages.slices.json` and `c-callsites.slices.json` (the
`callsites.slices.json` of `blintsrc/` is the same file under the name it
was first committed with). The blint documents come from
`blint -i <binary> --memory-safety --memory-safety-rules default,BLINT-MS-COPY-001 -o out`
at blint main (`f97a726234`, the rule re-review, with the nyxstone
disassembler installed): every finding in them comes from
`BLINT-MS-COPY-001`, which ships off by default there, so the rule is
turned on explicitly and the default-on rules run beside it. The machine's
build directory is spelled `/scan/root` in them as in
`../blint-memsafe-v7`. The build that names `/ci/build` is the second one
below.

- `blintsrc/`: `bad.c` of `../blint-memsafe-v7` and a `main.c` whose
  `handler` calls `bad_overflow()` with no argument. The slices were
  recorded by the commands above over a directory holding the two files.
  `handler` has no stated call, which the tests use as the case where
  the slices say nothing of a call that exists.
- `exe/`: `app.c` and `vuln.c`. `main` calls `handler(first)`, `handler`
  calls `ov_live(in)`, `dead_entry` calls `ov_dead(in)` and nothing calls
  `dead_entry`, and `ov_declared` is declared in `app.c` and never called.
  Each `ov_*` function and `main` copies 27 bytes into a 16 byte buffer.
  `app-memory-safety.json` is blint over the executable built with

      cc -O0 -g -fno-stack-protector -U_FORTIFY_SOURCE -o app app.c vuln.c

  and `app-oot-memory-safety.json` the same executable built from a copy
  of the sources in another directory (`cc ... -o app app.c vuln.c` run
  there, blint run on the build in place), so that its debug information
  names `/ci/build`, a directory that is not part of the scanned tree;
  the document names the binary at `/scan/root/app`, where the scanned
  tree's copy sits.
- `lib/`: `api.c` and `vuln.c`, built as a shared library with
  `cc -O0 -g -fno-stack-protector -U_FORTIFY_SOURCE -shared -fPIC -o
  libvuln.dylib api.c vuln.c`. `api_parse` calls `ov_live`; there is no
  `main`.
- `many/`: `handler.c`, `app.c`, `consume.c` and `vuln.c` (the same
  `vuln.c`). `handler` calls `consume(in)` 110 times and then
  `ov_live(in)`. Its usage entry lists 111 calls, the last of which is the
  one that reaches the defect. It has no binary of its own: the tests join
  it to the `exe` document, whose `ov_live` finding sits in the same
  `vuln.c` line.
- `elf/`: `run.c` (functions `Run`, `query` and `sub_add`) built for
  x86-64 Linux without debug information, so blint's findings name no
  source file, and `zl.cpp` (`zlib::inflate_bad`) built with debug
  information. Both with zig 0.17:

      zig cc -target x86_64-linux-gnu -fno-sanitize=all -O0 -fno-stack-protector \
        -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -w -shared -fPIC -std=gnu11 -g0 \
        -o libnodebug.so run.c
      zig c++ -target x86_64-linux-gnu -fno-sanitize=all -O0 -fno-stack-protector \
        -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -w -shared -fPIC -g -o libzl.so zl.cpp

  blint demangles the C++ symbol in its document
  (`zlib::inflate_bad(char const*)`). `sub_add` is a real function whose
  name reads as blint's synthetic `sub_` plus hex digits.

The `blintsrc/` command above is the one the first version of this README
left out. No tree here has a reached-flow record: cdxgen's reachables
slice over C source with no tagged sink is empty (`[]`), so the tests that
need a native reached-flow, and the ones that need an entry point in C
source, build that one record by hand and say so.

## Trees with no package manifest

A C tree with no package manifest never reaches the inventory stage, so
cdxgen writes no slices for it. `depscan scan <tree> --checks memory-safety
--offline` then runs `atom usages --reuse-atom` over the atom file the
memory-safety run built (the `usages` object of the manifest's atom run
names the command), and these files are what that scan wrote under
`analysis/memory-safety/universal/root/`, with atom 4.0.7:

- `bare/`: `src/main.c` has `main` calling `handler(first)` through a local
  (`const char *first = argv[0]`) and a `dead_entry` that nothing calls;
  both copy a string into a `char[8]`. `atom-memory-safety.json` is
  `c-root-memory-safety.json`, `usages.slices.json` is
  `c-root-usages.slices.json` and `callsites.slices.json` is
  `c-root-callsites.slices.json`.
- `bare-index/`: the same `handler` and a `main` that calls
  `handler(v[0])`, plus `vendor/libx/libx.c` and `src/lib.zig`. atom's
  usages list no call from `main` to `handler` here, because an index
  expression argument carries no data from a parameter or a local that
  atom states a call for: the `main` entry holds only its own definition
  and the parameters `c` and `v`, each with an empty `invokedCalls`. The
  tests use it as the case where the slices say nothing of a call that
  exists.

In both, the `tree-root/` prefix on `file` values is what the scan's
working directory name left (the tests scan a directory of that name), the
`atom` path field is spelled `c-root.atom`, and the SDK header path in the
`string.h` slice is spelled `/usr/include`; findings, flows, fingerprints
and slices are atom's.
