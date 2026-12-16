# blint memory-safety documents recorded from real runs

Every `*.json` here is output blint at the commit dep-scan pins actually
wrote, over the builds named below. Nothing was hand-built. The only
changes from the written files are documented under "Spelling and cuts".

| Document | Binary it describes | Run |
| --- | --- | --- |
| `libbad.dylib-memory-safety.json` | `src/bad.c` built for arm64 Mach-O | default rules, default medium threshold |
| `libbad-low.dylib-memory-safety.json` | the same build | `--min-confidence low`, so the two low-confidence API reviews appear |
| `libbad-budget.dylib-memory-safety.json` | the same build | `--memory-safety-max-function-instructions 1` |
| `libbad.dylib-metadata.json` | the same build | the same default run's metadata beside it |
| `libhidden-stripped.dylib-memory-safety.json` | `src/hidden.c`, hidden visibility, stripped with llvm-strip | default run; the finding's function has no name (`shape:` identity) and `source` is null |
| `libfat.dylib-memory-safety.json` | `src/bad.c` built for x86_64 and arm64, joined with `lipo` | default run; one finding per slice |
| `binary__bin01_libc_call_sizes.stripped.so-memory-safety.json` and its metadata | blint's committed stripped x86_64 ELF build of `src/bin01_libc_call_sizes.c` | `--min-confidence low`; findings carry no source position |
| `plain-libc-demo.elf-metadata.json` | blint's committed `tests/data/plain-libc-demo.elf` (AArch64, partial RELRO) | the metadata `blint.lib.binary.parse` returns for it, which is what the facts reader keeps |
| `binary__bin18_detector_traps.i386.so-memory-safety.json` | blint's committed i386 ELF build of `src/bin18_detector_traps.c` | default run; no rule claims i386 |
| `binary__bin18_detector_traps.arm32.so-memory-safety.json` | blint's committed ARM32 ELF build of the same source | default run; no rule claims ARM32 |

`src/bad.c` labels its defects in the code: `bad_overflow` writes 27 bytes
into a 16 byte frame buffer (CWE-787, `BLINT-MS-COPY-001`), `bad_gets`
calls `gets` (the API-001/API-002 reviews at low confidence, counted in
`findings_below_min_confidence` at the default threshold),
`bad_double_free` is the same shape blint's corpus labels CWE-415 (the
pinned build does not fire on it here; the label comes from the source,
not from the run), and `good_clean` is the negative control. The two
blint corpus sources carry blint's own `@expect` labels.

## Commands

The builds (Apple clang on the recording machine):

    cc -O0 -g -fno-stack-protector -U_FORTIFY_SOURCE -shared -fPIC -o libbad.dylib src/bad.c
    cc -O0 -g -fno-stack-protector -U_FORTIFY_SOURCE -fvisibility=hidden -shared -fPIC -o libhidden.dylib src/hidden.c
    llvm-strip libhidden-stripped.dylib
    cc -arch x86_64 ... -o libbad-x86.dylib src/bad.c
    lipo -create -output libfat.dylib libbad.dylib libbad-x86.dylib

The runs (blint at the pinned commit, in an environment with the
nyxstone disassembler installed; dep-scan does not ship it):

    blint -i libbad.dylib --memory-safety -o outmed
    blint -i libbad.dylib --memory-safety --min-confidence low -o outlow
    blint -i libbad.dylib --memory-safety --memory-safety-max-function-instructions 1 -o outbudget
    blint -i libhidden-stripped.dylib --memory-safety -o outhidden
    blint -i libfat.dylib --memory-safety -o outfat
    blint -i <blint corpus>/stripped/zig/linux-x86_64-gnu/plain-O0/binary__bin01_libc_call_sizes.so --memory-safety --min-confidence low -o outstripelf
    blint -i <blint corpus>/bin/zig/linux-i386-gnu/plain-O0/binary__bin18_detector_traps.so --memory-safety -o outi386
    blint -i <blint corpus>/bin/zig/linux-armhf-gnu/plain-O0/binary__bin18_detector_traps.so --memory-safety -o outarm

## Spelling and cuts

- The recording tree's absolute path is spelled `/scan/root` in every
  committed document (the spelling the `blint-memsafe` fixtures use), so
  no machine path is committed. Hashes, addresses and traces are the
  producer's.
- The i386, ARM32 and stripped ELF documents named the blint corpus
  checkout; their binary paths are spelled `/scan/root/lib/<base name>`.
- The three metadata documents are cut to the blocks dep-scan reads
  (`security_properties`, `security_properties_gaps`, `memory_safety`,
  the file hash, the architecture and the first five symbol names).
  Nothing else was removed.
