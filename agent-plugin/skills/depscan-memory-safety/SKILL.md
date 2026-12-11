---
name: depscan-memory-safety
description: 'Finds memory-safety defects in C and C++ with dep-scan''s memory-safety check, which runs atom and its bundled chen engine under the 37-rule family set, with confidence levels, compile-command support and reachability ranking; and inventories the unsafe boundaries Go, Rust and Kotlin code carries (golem unsafe and cgo, rusi unsafe-code, kosi native interop). Use when asked to find memory-safety defects, review native code, audit unsafe boundaries, or check whether a memory-safety defect is reachable.'
---

# Memory-safety analysis

Use this skill for native code. dep-scan's memory-safety check runs atom
over the C and C++ sources of the tree and turns each defect into a
`memory-safety` finding; chen is atom's bundled AST engine, not a separate
binary to find (`atom --version` prints both versions). Without atom on
the PATH, naming the check exits 4 with the reason.

The rules in [reference/safety.md](../../reference/safety.md) apply, and
[reference/tools.md](../../reference/tools.md) says where atom is found.
The check never runs the project's build system and never reads the
project's own `atom.json`. atom's `--fetch-deps`, the build tools and a
CMake configure step would run project tooling and need the user's
consent.

## The dep-scan check

```bash
depscan scan /absolute/path/to/project -t c --checks memory-safety \
  --no-banner -o /absolute/path/to/ms-reports
```

Use `-t cpp` for C++. The findings are in `depscan.findings.json` with
the category `memory-safety`, atom's rule id, severity and confidence, the
flow as the evidence path, and the purl of a vendored component when the
file sits under a vendored path the BOM names. The `memory-safety` entry
of `analyzers` in `depscan.manifest.json` says whether the check
completed and lists every file atom could not parse as not assessed.
`--memory-safety-min-confidence` changes the floor from `medium`, and
`--memory-safety-deps` adds the installed dependencies that carry C or C++
sources. To gate a build, `--fail-on "category=memory-safety"`.

Running atom directly, below, is for what the check does not do: ranking
the defects by reach, or a project the user wants analysed with options
dep-scan does not pass.

## Which atom

The memory-safety and callsites commands are in `@appthreat/atom` 4.0.2
and newer. `atom --help` lists the commands in its usage line; an atom
without `memory-safety` there is too old, and the analysis stays not
assessed until the user chooses to upgrade it.

## The C and C++ analysis

```bash
mkdir -p /absolute/path/to/ms-reports
# With a compilation database the project already has
atom memory-safety -l c --compile-commands /absolute/path/to/project/compile_commands.json \
  --min-confidence medium --no-build-tools \
  --parse-report /absolute/path/to/ms-reports/parse-report.json \
  -o /absolute/path/to/ms-reports/ms-app.atom \
  --slice-outfile /absolute/path/to/ms-reports/findings.json \
  /absolute/path/to/project

# Without one (most projects have none): the macro census defines the
# build-option macros that hide #if code first
atom memory-safety -l c --auto-defines \
  --min-confidence medium --no-build-tools \
  --parse-report /absolute/path/to/ms-reports/parse-report.json \
  -o /absolute/path/to/ms-reports/ms-app.atom \
  --slice-outfile /absolute/path/to/ms-reports/findings.json \
  /absolute/path/to/project
```

Use `-l cpp` for C++. Results are much better with a
`compile_commands.json`, and `--auto-defines` changes what is analysed, so
say which of the two forms you ran. `--format sarif` writes SARIF
2.1.0 instead of JSON; `--memory-api-config <file>` declares the project's
in-house allocation wrappers; `--min-confidence` takes low, medium or high
(medium is the reviewed default; low is noisy).

The findings are a JSON list. Each carries a `rule` (`MS-BOUND-002`,
`MS-ALLOC-004` and others across the bounds, allocation-state, integer and
conversion, null, escape, format-string, initialisation, invalidation,
TOCTOU, division, shift, pointer and overlap families), a `cwe`, a
`severity`, a `confidence`, `file` and `line`, and a `flow`: the sequence
from the length argument or allocation to the memory operation. The
confidence is chen's, not yours to raise; quote it.

The `--parse-report` file lists every file the frontends left out or only
partly read; every file on it is not assessed for that file's defects,
and the summary says so.

## Rank by reach

```bash
atom reachables -l c --reuse-atom --no-build-tools --sink-tag memory-safety \
  -o /absolute/path/to/ms-reports/ms-app.atom \
  --slice-outfile /absolute/path/to/ms-reports/reachables.json \
  /absolute/path/to/project
```

The memory-safety tags exist only in the atom the memory-safety command
wrote, so `-o` must name that same file with `--reuse-atom`; a fresh atom
has no memory-safety tags and returns nothing. The reachables pass routes
from atom's default source tags to the memory-safety sinks, so the defects
an entry point reaches rank first. A library or fixture with no
recognised entry points returns an empty list: that is `not_assessed`,
not "unreachable".

## Unsafe boundaries elsewhere

Memory-safe languages still cross into unsafe code. The same check lists
those crossings for Go, Rust and Kotlin from the reports golem, rusi and
kosi write during the scan's BOM step: one informational finding per
component, `MS-BOUNDARY-GOLEM`, `MS-BOUNDARY-RUSI` or `MS-BOUNDARY-KOSI`,
with the kinds, the signal count and the sites.

```bash
depscan scan /absolute/path/to/go-project -t go --checks memory-safety \
  --profile research --no-banner -o /absolute/path/to/ms-reports
depscan scan /absolute/path/to/rust-project -t rust \
  --checks memory-safety,reachability --reachability-analyzer SemanticReachability \
  --profile research --no-banner -o /absolute/path/to/ms-reports
```

golem runs inside cdxgen's research BOM run; rusi and kosi run with
semantic reachability, so Rust and Kotlin projects need the reachability
check beside memory-safety. Only the categories that cross into unsafe
code count: golem's `unsafe`, `native-interop`, `native-symbol` and its
cgo pointer-check categories, rusi's `unsafe-code` and `native-interop`,
and kosi's `native-interop` and `unsafe-interop`. golem's cgo call sites
are on the finding as `boundary:callSite` properties with each argument's
shape, owner and pinned state. When the BOM has Go, Rust or Maven
components and the producer's report never ran, the analyzer entry says
so as a coverage gap: report that as not assessed, never as no
boundaries.

golem runs with cgo off unless the user opts in with `CGO_ENABLED = "1"`
in the `[tools.golem]` table of `depscan.toml`, which runs the host C
compiler with flags the project chooses and needs the user's consent. With
cgo off, the `cgo-unpinned-reachable` category is listed in
`boundary:notAssessed` on every finding with cgo evidence. blint's Android
analysis joins DEX to the native libraries it loads (see
`depscan-mobile-app`). Treat a boundary as a place a memory-safety defect
can live, not as a defect.

## What this proves and what it does not

A finding proves chen's rule fired at a confidence on a parsed file. It
does not prove exploitability; the flow and the reach pass are evidence
towards that, and a finding located in a toolchain header belongs to
neither the app nor a component, so it is kept but left out of the
application's counts. Vendored directories cdxgen marked
(`cdx:vendored:path`) attribute to the vendored component's purl;
everything else is the application's.

## After the findings

- Prove the reach of one defect: `depscan-reachability-proof`
- Check the binary's hardening: `depscan-binary`
