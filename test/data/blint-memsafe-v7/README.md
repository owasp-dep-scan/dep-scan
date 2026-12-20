# blint memory-safety documents recorded from real runs

Every `*.json` here is output blint main actually wrote (`f97a726234`, the
merge of the rule re-review, with the nyxstone disassembler installed).
Nothing was hand-built; the synthetic documents (a held-back finding, a
stack-clash status of `partial`) live in tests, not here, because blint
main produces neither on any binary available. The only changes from the
written files are documented under "Spelling and cuts".

At this blint, several rules ship off by default (COPY-001, COPY-003,
COPY-004, COPY-005, HEAP-002, NULL-002, RET-001, STACK-003; each states
why in its `precision_note`), and the default set claims x86-64, AArch64
and ARM32 alike. A default run over an ordinary binary is therefore
mostly coverage: a document here whose findings come from
`BLINT-MS-COPY-001` was recorded with that rule turned on explicitly
(`--memory-safety-rules default,BLINT-MS-COPY-001`), which the table says
per document.

| Document | Binary it describes | Run |
| --- | --- | --- |
| `libbad.dylib-memory-safety.json` | `src/bad.c` built for arm64 Mach-O | default rules, default medium threshold: no finding, ten rules ran, two API reviews below threshold |
| `libbad.dylib-metadata.json` | the same build | the same default run's metadata beside it |
| `libbad-copy001.dylib-memory-safety.json` | the same build | `--memory-safety-rules default,BLINT-MS-COPY-001`: the labelled overflow finding (CWE-787) stands, and the rules block marks COPY-001 off by default |
| `libbad-low.dylib-memory-safety.json` | the same build | `--memory-safety-rules default,BLINT-MS-COPY-001 --min-confidence low`: the defect and the two low-confidence API reviews |
| `libbad-budget.dylib-memory-safety.json` | the same build | default rules, `--memory-safety-max-function-instructions 1` |
| `libhidden-stripped.dylib-memory-safety.json` | `src/hidden.c`, hidden visibility, stripped with `strip` | `--memory-safety-rules default,BLINT-MS-COPY-001`; the finding's function has no name (`shape:` identity) and `source` is null |
| `libfat.dylib-memory-safety.json` | `src/bad.c` built for x86_64 and arm64, joined with `lipo` | `--memory-safety-rules default,BLINT-MS-COPY-001`; one finding per slice |
| `libfat-default.dylib-memory-safety.json` | the same build | default rules: no finding, two slice coverage records, the below-threshold count on the first slice |
| `binary__bin01_libc_call_sizes.stripped.so-memory-safety.json` | blint's committed stripped x86_64 ELF build of `src/bin01_libc_call_sizes.c` | `--memory-safety-rules default,BLINT-MS-COPY-001 --min-confidence low`; findings carry no source position |
| `binary__bin18_detector_traps.i386.so-memory-safety.json` | blint's committed i386 ELF build of `src/bin18_detector_traps.c` | default run; no rule claims i386 |
| `binary__bin18_detector_traps.arm32.so-memory-safety.json` | blint's committed ARM32 ELF build of the same source | default run; the default rules claim ARM32 and report the labelled HEAP-005 finding |
| `plain-libc-demo.elf-metadata.json` | blint's committed `tests/data/plain-libc-demo.elf` (AArch64, partial RELRO) | the metadata `blint.lib.binary.parse` returns for it, which is what the facts reader keeps |
| `cat-amd64-memory-safety.json`, `cat-arm64-memory-safety.json`, `cat-armhf-memory-safety.json` | GNU coreutils `cat` from the `debian:stable` image, amd64, arm64 and armhf | default run, one per architecture; an ordinary binary: coverage and below-threshold counts, no findings |
| `liblzma-amd64.so-memory-safety.json` | xz's liblzma from the same image (a larger library) | default run |
| `cet-full.exe-memory-safety.json`, `cet-none.exe-memory-safety.json` | `src/cetmain.c` built with x86_64 mingw-w64 gcc, `-fcf-protection=full` and `=none` | default run; the PE CET_COMPAT bit is unset in both (mingw needs the linker's `/CETCOMPIT`), which blint states as a declared gap rather than an answer |
| `libcet-full-amd64.so-memory-safety.json` and `libcet-none-amd64.so-memory-safety.json`, with their metadata documents | `src/libbad.c` built for x86_64 Linux with gcc, `-fcf-protection=full` and `=none` (Ubuntu's toolchain, whose crt files carry the CET properties through the link) | default run; the ELF GNU property note gives `memory_safety.cet` `{ibt, shstk}` true on the full build and false on the other |
| `android-copy001.so-memory-safety.json` | blint's committed `tests/data/memory-safety/android/libcopy_overflow.so` (AArch64 Android ELF, NDK clang) | `--memory-safety-rules default,BLINT-MS-COPY-001`; the one selected rule runs and the ten default rules that do not claim `elf-android` are stated as rule-scope `not_assessed` entries (`platform-not-claimed`, the rule id as `name`), the coverage `complete` is false |
| `libkcfi-aarch64.so-metadata.json`, `libnokcfi-aarch64.so-metadata.json` | `src/kcfi.c` built for aarch64 Linux with Homebrew clang, with and without `-fsanitize=kcfi` | the metadata blint writes: `memory_safety.kcfi` measured with one trap check on the first, none on the second, `cfi` false on both |
| `cet-compat.exe-metadata.json`, `cet-nocompat.exe-metadata.json` | `src/cetmain.c` built for x86_64 Windows (mingw-w64 headers, Homebrew clang with lld), with and without the linker's `/cetcompat` | the metadata blint writes: `cet_shadow_stack` true on the first, false on the second |

`src/bad.c` labels its defects in the code: `bad_overflow` writes 27 bytes
into a 16 byte frame buffer (CWE-787, `BLINT-MS-COPY-001`), `bad_gets`
calls `gets` (the API-001/API-002 reviews at low confidence, counted in
`findings_below_min_confidence` at the default threshold), and
`good_clean` is the negative control. The blint corpus sources carry
blint's own `@expect` labels.

## Commands

The builds (Apple clang on the recording machine, run in the recording
tree):

    cc -O0 -g -fno-stack-protector -U_FORTIFY_SOURCE -shared -fPIC -o libbad.dylib src/bad.c
    cc -O0 -g -fno-stack-protector -U_FORTIFY_SOURCE -fvisibility=hidden -shared -fPIC -o libhidden.dylib src/hidden.c
    cp libhidden.dylib libhidden-stripped.dylib && strip -x libhidden-stripped.dylib
    cc -O0 -g -fno-stack-protector -U_FORTIFY_SOURCE -arch x86_64 -shared -fPIC -o libbad-x86.dylib src/bad.c
    lipo -create -output libfat.dylib libbad.dylib libbad-x86.dylib

`libbad.dylib` and the four documents recorded from it (the default,
COPY-001, low-confidence and budget runs) and its metadata were recorded
again from a build whose object file sits in the recording tree and whose
link step strips that tree from the debug map, so no machine path reaches
the symbol table:

    cc -O0 -g -fno-stack-protector -U_FORTIFY_SOURCE -fPIC -c -o src/bad.o src/bad.c
    cc -shared -o libbad.dylib src/bad.o -Wl,-oso_prefix,$PWD/
    dsymutil libbad.dylib

The other builds of the new documents (Homebrew clang 23, `--target`
and `-fuse-ld=lld`):

    clang --target=aarch64-linux-gnu -fuse-ld=lld -O1 -fsanitize=kcfi -fPIC -nostdlib -shared -o libkcfi-aarch64.so src/kcfi.c
    clang --target=aarch64-linux-gnu -fuse-ld=lld -O1 -fPIC -nostdlib -shared -o libnokcfi-aarch64.so src/kcfi.c
    clang --target=x86_64-w64-mingw32 --sysroot=<mingw-w64 x86_64 toolchain> -fuse-ld=lld -fcf-protection=full -O1 -Wl,/cetcompat -o cet-compat.exe src/cetmain.c
    clang --target=x86_64-w64-mingw32 --sysroot=<mingw-w64 x86_64 toolchain> -fuse-ld=lld -fcf-protection=full -O1 -o cet-nocompat.exe src/cetmain.c

The Apple linker writes a `.dSYM` bundle beside each build; blint reads
the source positions from it.

The runs (blint main `f97a726234`, in an environment with the nyxstone
disassembler installed; dep-scan does not ship it):

    blint -i libbad.dylib --memory-safety -o outmed
    blint -i libbad.dylib --memory-safety --memory-safety-rules default,BLINT-MS-COPY-001 -o outcopy001
    blint -i libbad.dylib --memory-safety --memory-safety-rules default,BLINT-MS-COPY-001 --min-confidence low -o outlow
    blint -i libbad.dylib --memory-safety --memory-safety-max-function-instructions 1 -o outbudget
    blint -i libhidden-stripped.dylib --memory-safety --memory-safety-rules default,BLINT-MS-COPY-001 -o outhidden
    blint -i libfat.dylib --memory-safety --memory-safety-rules default,BLINT-MS-COPY-001 -o outfat
    blint -i libfat.dylib --memory-safety -o outfatdef
    blint -i <blint corpus>/stripped/zig/linux-x86_64-gnu/plain-O0/binary__bin01_libc_call_sizes.so --memory-safety --memory-safety-rules default,BLINT-MS-COPY-001 --min-confidence low -o outstripelf
    blint -i <blint corpus>/bin/zig/linux-i386-gnu/plain-O0/binary__bin18_detector_traps.so --memory-safety -o outi386
    blint -i <blint corpus>/bin/zig/linux-armhf-gnu/plain-O0/binary__bin18_detector_traps.so --memory-safety -o outarm
    blint -i libcopy_overflow.so --memory-safety --memory-safety-rules default,BLINT-MS-COPY-001 -o outdroid
    blint -i libkcfi-aarch64.so --memory-safety -o outkcfi   # and libnokcfi-aarch64.so
    blint -i cet-compat.exe --memory-safety -o outcet   # and cet-nocompat.exe
    blint -i cat-amd64 --memory-safety -o outcat-amd64   # and the arm64, armhf, liblzma, PE and ELF CET builds the same way

The coreutils and liblzma binaries come from `debian:stable` containers
of each architecture (`docker create --platform` and `docker cp`), the PE
builds from Homebrew's mingw-w64, and the ELF CET pair from
`ubuntu:noble`'s gcc inside its container (Debian's GCC 15 links the CET
properties out; Ubuntu's glibc carries them through).

## Spelling and cuts

- The recording tree's absolute path is spelled `/scan/root` in every
  committed document (the spelling the `blint-memsafe` fixtures use), so
  no machine path is committed. Hashes, addresses, traces, mitigation
  ratios and coverage counts are the producer's.
- The i386, ARM32 and stripped ELF documents named the blint corpus
  checkout; their binary paths are spelled
  `/scan/root/lib/<the corpus path after `tests/data/memory-safety`>`,
  and the CET pair and the Debian binaries sit at
  `/scan/root/<file name>`. Source positions name where the recording
  built them (`/scan/root/src/bad.c`); the corpus builds carry the corpus
  tree's own `/corpus` spelling, which the recording did not touch.
- The metadata documents are cut to the blocks dep-scan reads
  (`security_properties`, `security_properties_gaps`, `memory_safety`
  with its `sanitizer_checks`, `build_records`, the file hash, the
  architecture and the first five symbol names). Nothing else was
  removed.
