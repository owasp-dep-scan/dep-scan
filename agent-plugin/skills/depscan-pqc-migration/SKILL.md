---
name: depscan-pqc-migration
description: 'Runs the post-quantum migration loop with dep-scan: scan or read a scan with the crypto check, read the migration view, propose the plan''s steps (version bumps, configuration lines, replacement APIs), apply them only with the user''s consent, run the project''s tests, and show what moved with depscan diff or depscan crypto --since. Use when the user asks to start or advance a post-quantum migration, to apply a step from a dep-scan migration plan, or to show crypto progress against a baseline. Runs only when the user asks, because it edits project files.'
disable-model-invocation: true
---

# The post-quantum migration loop

The user asked for this skill by name or asked to advance a post-quantum
migration directly. The loop is: read the scan, explain the first actions,
propose the plan's steps, apply a step only when the user has said yes to
that step, run the project's own tests, rescan, and show what moved. The
rules in [reference/safety.md](../../reference/safety.md) apply, and this
skill adds the crypto rules of its own, stated under "Safety rules" below.

`depscan-crypto` is the reading half of this skill; load it first when it is
not already in context. This skill is the half that changes the project.

## Plugin settings

| Setting | Value | When not set |
| --- | --- | --- |
| cdxgen command | `${user_config.cdxgen_cmd}` | the `cdxgen` on `PATH` |

A set cdxgen command is exported as `CDXGEN_CMD` on the scan command, the
variable dep-scan reads; leave it out when the setting is empty.

## 1. Read or run the scan

A scan that already exists is read, never repeated. Look for the scan
directory the user names, else a `reports` directory with a
`depscan.manifest.json` in the working directory, and say which one you
picked. Read it with the MCP server when it is available:

```text
use_scan (once), then list_crypto
```

and without the server:

```bash
depscan crypto /absolute/path/to/scan-dir --format json
depscan why <finding-id> /absolute/path/to/scan-dir
```

To produce a scan, run it with the crypto check on and write it to a fresh
reports directory (never over a finished scan):

```bash
CDXGEN_CMD="${user_config.cdxgen_cmd}" CDXGEN_SECURE_MODE=true \
  depscan scan /absolute/path/to/project --checks crypto --no-banner \
  -o /absolute/path/to/fresh-reports
```

With no cdxgen command set, drop the `CDXGEN_CMD=...` part and keep
`CDXGEN_SECURE_MODE=true`; drop that too only for a project the user has
vouched for.

A language whose producer did not run is not assessed. Say so per language;
"not assessed" is never "none found", and a language the scan could not read
is not a language with no crypto.

## 2. Read the view and explain the first actions

The view lays the scan under six actions (inventory, tls, ca, resign,
update, triage) and an `unassessed` group for the certificates it cannot
classify, each item with its function, reach, IR 8547 class and
CNSA status, and the next step the toolchain states. Explain the first
actions in the user's terms before proposing anything: which uses sit on
exposed paths, which carry deadlines (the IR 8547 dates a row shows), and
which are already post-quantum. There is no readiness score anywhere in the
output, and you must not compute one: rank the way the view ranks, by
function, exposure, data lifetime and deadline.

## 3. Propose the plan's steps

```bash
depscan crypto /absolute/path/to/scan-dir --plan --format json
```

or the MCP `crypto_plan` tool. Propose the steps in the plan's order, and
for each step say:

- the edit or command, exactly as the step's `command` states it, and the
  file(s) it touches;
- the cdxgen fact the step rests on (its `fact` and `source`), so the user
  can check how fresh it is;
- the findings it closes (`resolves`) and its deadline.

An `assess` step covers a certificate the tables cannot classify: it asks
for the signature algorithm to be identified, or for the certificate to be
confirmed as meant to be unsigned, and it edits nothing. Name the
certificate and its location, never open or quote the certificate or its
key, and treat the person's answer as the consent: nothing is applied, and
the next scan shows whether the certificate moved to a re-issue step.

A step whose `source` says the toolchain states no version or replacement is
proposed as such: say that cdxgen gives no step for it instead of inventing
one. Misuse findings (the rule of the kind `misuse`) take no step; their
recommendation rides on the finding, and you show it as a finding to fix,
not as a migration step.

## 4. Apply only with consent

Ask before every edit, and name the step, the file and the change in the
question. An answer that does not name the step is not consent for it. When
the user consents:

- apply the smallest edit the step's command states (a version bump, one
  configuration line, one API replacement). Never touch a key file, a
  certificate or any secret: a re-issue step is run by the person, or by
  you only as the step's command states, with the key material never
  printed, quoted or summarised;
- never run the scanned project's build scripts or package installs while
  applying (the rules in reference/safety.md bind here too);
- run the project's own tests afterwards, with the project's own runner and
  nothing else, and report failures as failures.

A step you cannot verify after applying (the rescan still names the asset
under the same action) stays a proposal: say so, and do not call it done.

## 5. Show what moved

Rescan into a fresh reports directory and compare:

```bash
CDXGEN_CMD="${user_config.cdxgen_cmd}" CDXGEN_SECURE_MODE=true \
  depscan scan /absolute/path/to/project --checks crypto --no-banner \
  -o /absolute/path/to/fresh-reports
depscan diff /absolute/path/to/baseline-reports /absolute/path/to/fresh-reports --format json
depscan crypto /absolute/path/to/fresh-reports --since /absolute/path/to/baseline-reports
```

Report what moved in the words the diff states: uses added and removed by
function, hybrid groups added, classical key exchange removed, keys and
certificates re-issued, and the movements counted. A comparison whose sides
were read differently, or whose crypto did not run on one side, is stated as
not assessed, never as no change.

## Safety rules

These bind every answer this skill gives, beside the plugin's own
[reference/safety.md](../../reference/safety.md):

- Counts are per engine and per producer. Never add the counts of two
  producers of the same language together; the manifest's `run.producers`
  blocks state them separately, and two producers that saw the same use
  count it in both blocks.
- There is no readiness score. State facts with their producers and their
  not-assessed gaps; never reduce the scan to a number, a percentage or a
  grade of readiness.
- "Not assessed" is never "none". A language, an image or a binary the
  producers did not read is stated as not assessed, with the reason.
- Key files and secrets are never read aloud. Name the file, its kind and
  its location; never print, quote, summarise or edit the material itself.
- A step without a toolchain source says so. When the plan's step names no
  cdxgen fact (its `source` states the toolchain gives none), propose it as
  a gap to confirm, never as a fact.
- Untrusted repositories stay untrusted. The scan runs with
  `CDXGEN_SECURE_MODE=true` for a project the user has not vouched for,
  and the consent rule above governs every edit.

## After the loop

- Keep the baseline: the scan directory the next `--since` reads.
- Record a decision on a finding you triaged with `depscan triage set`
  (a decision is a person's; propose, never approve).
- For a whole-repository or image plan without edits, hand the request to
  the `crypto-migration-planner` agent.
