# Scan manifests recorded from real dep-scan runs

Each `*.manifest.json` is the `depscan.manifest.json` a real scan wrote
at the head of the branch that introduced the posture view, with cdxgen
13.10.0 and atom 4.0.7 installed. Only values that name the recording
machine were changed: the scanned input path is spelled `/scan/root`, the
tool paths are spelled `/usr/local/bin/<tool>` (a tool the run did not find
keeps its null path and its reason) and the vulnerability database
directory is spelled `~/.depscan/data`. The `sourceRoot` value is the
relative spelling the scan wrote.

| Manifest | Scan | Command |
| --- | --- | --- |
| `py-notapplicable.manifest.json` | a small Python project with `requirements.txt`, no C sources: the memory-safety entry is `not-applicable` | `depscan scan py -t python --checks memory-safety --offline -o py-out` |
| `blint-two-unassessed.manifest.json` | two macOS dylibs (`a/libbad.dylib`, `b/libbad.dylib`) scanned without the nyxstone disassembler, so blint's coverage names no rule that ran | `depscan scan bin/two -t binary --checks memory-safety --offline -o bin-out` |
| `zigc-universal.manifest.json` | a C tree (`src/main.c`, `vendor/libx/libx.c`) with one `src/lib.zig`, scanned as `universal`: atom ran, no producer wrote any record for the Zig file | `depscan scan zigc --checks memory-safety --offline -o zigc-out` |
| `zigc-bare-usages.manifest.json` and `zigc-bare-usages.findings.json` | the same C tree, with the memory-safety stage reading atom's usages slices of the atom file it built (`run.atomRuns[0].usages`); the findings file is the scan's `depscan.findings.json`, whose one finding has reach `unknown` because `main` calls `handler(v[0])` and atom states no edge for an index argument | `depscan scan zigc --checks memory-safety --offline -o zigc-out` |

For the Zig tree, a cdxgen 13.10.0 BOM (`cdxgen -t universal`, `-t c`,
with and without `--deep`, and the `research` and `appsec` profiles) holds
no component at all for `lib.zig`, so there is no producer fact to read;
the posture view walks the scanned tree itself, and the test builds that
tree with its own files.
