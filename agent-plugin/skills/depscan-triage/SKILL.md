---
name: depscan-triage
description: Explains the findings of an existing dep-scan scan directory, ranks what to fix first, and answers questions about severity, reachability state and coverage. When asked to record a triage decision, it proposes one into the decisions file for a person to approve; it never approves its own proposal. Use when asked to explain, triage, summarise or prioritise dep-scan findings, to answer "which of these CVEs matter", to read a dep-scan manifest, or to record a triage decision. Load it before discussing scan results with the user.
---

# Explain and rank dep-scan findings

Use this skill to make sense of a scan that already exists. To produce a
scan use `depscan-scan` or `depscan-container-image`.

You read a scan directory and report what to fix first. You can propose a
triage decision, and a person approves it; you never approve your own
proposal, and a decision you made up without the review step is fiction.
The rules in [reference/safety.md](../../reference/safety.md) apply, in
particular never claiming `not_affected` or "not reachable" beyond what the
evidence says, and reporting "not assessed" as unknown rather than clean.

## Plugin settings

| Setting | Value | When not set |
| --- | --- | --- |
| Vulnerability database directory | `${user_config.vdb_home}` | dep-scan's own default |

## Reading a scan directory

```bash
depscan report /absolute/path/to/scan-dir --format json
```

The document carries `scanDir`, `manifest` and `findings`, and
`expectations` when decisions apply: the report re-evaluates the decisions
file, the VEX documents and the `--fail-on` expressions the scan recorded,
with the files resolved against the scan directory, and its `warnings` say
when a recorded file cannot be found, changed since the scan, or was
replaced by a file the environment or configuration names. When a recorded
file is gone, `expectations` and the exit code are the gate result the scan
saved; when that is gone too, the report exits 1 because the recorded gate
cannot be evaluated. Exit codes: 0 read, 1 could not run, 2 usage error, 3 a fail-action expectation matched, 4 a
`[[require]]` entry found its capability not assessed; 3 and 4 are the
user's gate, not a failure of the report. Every path in a findings summary
you give the user comes from the document, never from memory of a previous
scan.

With the explanation of the analysis:

```bash
depscan report /absolute/path/to/scan-dir --format json --explain
```

The explanation is rendered for the whole scan in this version; read it as
the scan's context around each finding, not as a per-finding text. It is
built from the slices and OpenAPI files in the scan directory, so a scan
that ran without reachability (`--profile quick`, a skipped or failed
reachability stage) has nothing to explain and no explanation appears;
report the explanation as not assessed, not as an all-clear.

## Asking about one thing

When the user names one finding, package, file, project or unit, ask for it
instead of reading the whole document and searching it:

```bash
depscan why <subject> /absolute/path/to/scan-dir --format json
```

The subject is a `dsf1:` finding id, an advisory id or an alias of one, a
purl, a package name, a handle (`cmp-`, `unit:`, `project:`, `file:`, `ev-`,
`sc-`) or a path. A subject that fits more than one thing prints the
candidates and exits 2: pass the handle of the one the user meant, never the
first. One advisory on two versions of a package is two findings with one id, so
the candidates carry the component handle that chooses each, and
`--component <handle>` explains the one you chose. For a finding the answer gives the grade and the rule that set it,
each axis with its sources and the records it rests on, the advisory, the
triage decision, the baseline and gate result, the fix, where the component
lives, and a `Not assessed` list with the reason for each fact the scan
could not establish. Quote that list as unknown, never as clean. To count
what the gate's selectors match, use
`depscan query /absolute/path/to/scan-dir --where "grade=high,reach=reached" --format json`
and state the count it prints. A query also lists the findings a decision
suppresses, with their triage state, and the gate leaves those out, so say
how many of the count are suppressed before calling it the gate's count.

## The MCP server

When Claude Code offers the plugin's MCP tools, start from `use_scan` and `get_focus` instead of paging through `list_findings` and ranking findings by hand.

1. Call `use_scan` once with the scan directory so later calls leave `scan_dir` out.
2. Call `get_focus` (optional `limit` 5 to 12, `level` 0 or 1, `unit`, `project`). It returns the verdict counts and sentence, the ordered focus set with rule ids and intelligence signals, grouped exclusion counts, remedy clusters with target versions and upgrade commands (a target with a `replacement` object is a version of that other package, the new name of a renamed one, so never join it with the cluster's own package; a target with `scannedProject` is a newer release of the scanned project, which has no command; `adviceNote` is the action for what an npm package bundles, and never upgrade the components in `bundles` one by one), `grounding` (returned ids and whether the cap cut candidates) and `next` follow-ups.
3. Follow `next`: call `why` on the top focus item or on any subject from `resolve` (`dsf1:`, `cmp-`, `unit:`, `project:`, `file:`, `ev-`). A finding id shared by two versions of a package needs `component`, the `cmp-` handle of the one you mean.
4. Use `scan_summary` (which carries the verdict), `coverage`, `list_findings`, `get_finding`, `explain_finding`, `list_components`, `list_projects`, `get_evidence`, `get_slices`, `diff_scans`, `get_decisions` and `propose_triage` (requires `--allow-propose`) as needed. Read `grounding` before counting, and never restate facts or rankings the tools already returned.

The server reads only its working directory and the roots the client announces; fall back to `depscan report <scan-dir> --level 1 --format json` and `depscan why` when a directory sits outside those roots. Never pass `--allow-scans`, and ask before installing `owasp-depscan[mcp]`.

## How to propose a triage decision

When the user asks you to record a decision about a finding:

1. Name the finding by its `dsf1:` id from `list_findings` or `get_finding`,
   and say in one sentence what the evidence shows.
2. Write the proposal with `propose_triage`, with `scan_dir` naming the
   scan, `proposed_by` naming you and your session, the state the evidence
   supports, and the detail carrying the reasoning and the evidence ids. A
   `not_affected` proposal names its justification. The tool takes no file
   path: it writes into the decisions file `depscan report` would read for
   that scan, found relative to the scan directory, and never changes a
   decision a person made; it adds the proposal beside it. The server refuses the call without the `--allow-propose` grant,
   and you never ask the user to add the grant for a single proposal
   without saying what it widens.
3. Tell the user the proposal waits for them, with the `handle` the result
   carries: `depscan triage review --approve <handle> --approver <their
   name>` approves it, and `depscan triage review --reject <handle>
   --approver <their name>` removes it; `depscan triage review` alone lists
   the pending proposals. Until a person approves it the proposal changes
   no gate, no report and no exit code. When the finding already has a
   person's decision, approving the proposal replaces that decision, and
   the review output names the one it replaced; say so before the user
   approves.
4. Never write an author or an approver name other than through the
   review step, and never claim a decision is recorded when the tool was
   refused or the write failed.

## How to triage

1. Start from `get_focus` (or `depscan report <scan-dir> --level 1 --format json` and its `focus` block) rather than manually ranking `list_findings`. Report the verdict sentence, the focus items in order, the remedy clusters and the not-assessed gaps directly from the tool output. An item with `standsFor` speaks for that many more findings that the same upgrade resolves; report them as one action.
2. Call `why` on a focus item or component handle (`cmp-`) when the user asks why a finding has its grade, which rule or intelligence signal placed it in focus, or whether a dependency is direct or transitive.
3. For a workspace scan, filter `get_focus` by `unit` or `project` instead of reading every finding across all units.
4. Check every count against `grounding.counts` or `depscan query --focus in|candidate|excluded`. Never mark a finding `not_affected` on your own authority and never quote a secret from findings or BOMs.

## What this proves and what it does not

The report proves what the scan recorded as of its date. It does not prove
a finding is exploitable in the user's deployment, and a clean category is
only as good as the stages behind it. When the user wants a scan rerun
after fixes, compare the old and new directories with `depscan diff <old>
<new>` or the MCP `diff_scans` tool, after a fresh `depscan scan` into a new
reports directory. The diff pairs findings by their `dsf1` id, gives a
reason for each one that disappeared, names first any difference in
database, analyzers or units that could explain a change alone, and always
exits 0, so the gate stays with the decisions file.

## After triage

- Fix the environment a stage's failure names: suggest `/depscan:depscan-coverage-loop`
- Produce a CSAF VEX document from the scan: `depscan-vex-compliance`
