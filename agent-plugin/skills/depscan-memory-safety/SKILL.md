---
name: depscan-memory-safety
description: 'Reads the memory-safety posture and findings a dep-scan scan reports: the defects per component with their producers and reach, the unsafe boundaries Go, Rust and Kotlin code carries, the per-binary blint coverage and hardening, and the explicit not-assessed list; and runs the memory-safety check over a C or C++ tree when no scan exists yet. Use when asked to find memory-safety defects, review native code, explain which dependencies carry memory-unsafe code, check whether a memory-safety defect is reachable, or audit unsafe boundaries.'
---

# Memory safety with dep-scan

Use this skill for native code. Read what dep-scan reports first: the
posture view and the findings of the `memory-safety` category carry the
defects, the unsafe boundaries and the coverage statements, with the
producer of every fact. Run the check over a tree only when no scan exists
yet. The rules in [reference/safety.md](../../reference/safety.md) apply,
and this skill adds one rule of its own: a component whose row is not
assessed is never called safe, and the not-assessed list is part of every
answer.

## Read the posture view

When the plugin's MCP server is available:

```text
use_scan (once), then list_memory_safety
```

and without the server:

```bash
depscan report /absolute/path/to/scan-dir --format json
```

whose `memorySafety` object is the same document. The posture states:

- per component, the defect, review and unsafe-boundary facts with their
  producers (atom's C and C++ defects, the rusi, golem and kosi
  memory-safety rules, blint's binary findings), each with the confidence
  and the evidence report paths behind it;
- the unsafe boundaries per kind as the producer counted them (call sites,
  files and signals are different things; no total is given, and the
  counts of different producers are never added together);
- per binary, blint's coverage: the rule ids that ran, the functions
  analysed of the functions known, the not-assessed reasons and counts,
  the findings below the confidence floor, and the hardening facts
  (pie, relro, nx, canary, cet and the rest) beside the descriptive
  properties (stripped, packed, signature);
- the explicit not-assessed list: a language no producer reads (a Zig
  file, for example, is stated as having no analyzer), a binary no rule
  ran over, a plugin pass that was skipped or timed out, a boundary
  inventory whose producer did not run for a language the scan holds, a
  missing evidence store.

Explain defects and unsafe boundaries per component from these rows, with
the producer named. There is no score and no ranking of components, and
you must not compute one. An empty component table never reads as clean:
say when the analysis did not complete or part of the code was not
assessed.

## Read the findings and their reach

```bash
depscan why <finding-id> /absolute/path/to/scan-dir
depscan report /absolute/path/to/scan-dir --level 2
```

A memory-safety finding carries atom's, the plugin's or blint's rule id,
the CWE, the severity and the confidence that producer gave it, its flow
as the evidence path, and a reach answer graded by whether a path from an
entry point reaches it. A function no stated call reaches is not known to
be unreachable: the finding reads `unknown` with the analyzers that looked
named, and `unlikely` needs positive evidence (a complete call graph and a
known root set). Do not read reach into a function's name or role: a finding
inside `main` or an exported function is reached only when the scan states
it, and a finding at the call site of another finding's defect (the call
`main` makes to a function with an overrun) is the same defect with the same
witness, not a second one. Quote the producer's confidence; it is not yours
to raise.

## Run the check when no scan exists

```bash
depscan scan /absolute/path/to/project -t c --checks memory-safety \
  --no-banner -o /absolute/path/to/fresh-reports
```

Use `-t cpp` for C++. The findings are in `depscan.findings.json` with the
category `memory-safety`, and the `memory-safety` entry of `analyzers` in
`depscan.manifest.json` says whether the check completed and lists every
file atom could not parse as not assessed. `--memory-safety-min-confidence`
changes the floor from `medium`, and `--memory-safety-deps` adds the
installed dependencies that carry C or C++ sources (at most 25 packages,
sharing one time budget; a package the budget missed is a named cut, never
a clean result). To gate a build, `--fail-on "category=memory-safety"`.

The check never runs the project's build system and never reads the
project's own `atom.json`; atom's `--fetch-deps`, the build tools and a
CMake configure step would run project tooling and need the user's
consent. Without atom on the PATH, naming the check exits 4 with the
reason. When the user wants options dep-scan does not pass, or asks
for a run of atom itself, ask first and say what would run; do not start
atom yourself. An atom without `memory-safety` in its usage line (`atom
--help`) is too old, and the analysis stays not assessed until the user
chooses to upgrade it.

The unsafe boundaries of Go, Rust and Kotlin are read from the reports
golem, rusi and kosi write during the scan's BOM step: golem runs inside
the research BOM run, and rusi and kosi run with the reachability check
beside memory-safety
(`--checks memory-safety,reachability --reachability-analyzer
SemanticReachability`). When the BOM has Go, Rust or Maven components and
the producer's report never ran, the analyzer entry says so as a coverage
gap: report that as not assessed, never as no boundaries. golem runs with
cgo off unless the user opts in with `CGO_ENABLED = "1"` in the
`[tools.golem]` table of `depscan.toml`, which runs the host C compiler
with flags the project chooses and needs the user's consent; with cgo off,
the `cgo-unpinned-reachable` category is stated as not assessed on every
finding with cgo evidence.

## What this proves and what it does not

A finding proves a producer's rule fired at a confidence on a parsed file.
It does not prove exploitability; the flow and the reach answer are
evidence towards that, and a finding located in a toolchain header belongs
to neither the app nor a component. Vendored directories cdxgen marked
(`cdx:vendored:path`) attribute to the vendored component's purl;
everything else is the application's. Binary hardening facts temper a
finding only of the binary the converter linked it to, and missing
hardening never grades a finding up.

## After the posture

- Prove the reach of one defect: `depscan-reachability-proof`
- Check the binary's hardening: `depscan-binary`
