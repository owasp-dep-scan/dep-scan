---
name: depscan-crypto
description: 'Reads the cryptography a dep-scan scan reports: the crypto inventory, the weak-crypto and TLS findings, the migration view with its actions, the readiness facts, and the migration plan, from a saved scan directory or a fresh scan with --checks crypto. Use when asked what cryptography a project uses, whether weak algorithms or disabled TLS verification were found, whether a quantum-vulnerable key exchange is reachable, what still negotiates classical TLS, or which keys and certificates must be re-issued.'
---

# The cryptography dep-scan reports

Use this skill to answer "what crypto does this project use, and which of
it is weak, reachable or has to move for the post-quantum transition" from
what dep-scan reports. dep-scan runs the producers (cdxgen's crypto pass,
golem, rusi, kosi, dosai and its cdx-audit packs) during the scan and keeps
their results in the scan directory, so you read the scan instead of running
any producer by hand. The rules in
[reference/safety.md](../../reference/safety.md) apply, in particular that
raw key material and secrets are never quoted. That includes the digests and
numbers that identify a key or certificate (fingerprints, public-key hashes,
serial numbers), even shortened: name a certificate by its subject and its
file, and a key by its algorithm and size.

For a scan the user has not produced yet, run dep-scan with the crypto
check:

```bash
CDXGEN_SECURE_MODE=true depscan scan /absolute/path/to/project --checks crypto --no-banner \
  -o /absolute/path/to/fresh-reports
```

`CDXGEN_SECURE_MODE=true` keeps cdxgen from running package managers or
builds in a project the user has not vouched for. A configured cdxgen
command (`${user_config.cdxgen_cmd}`, when set) goes in front as
`CDXGEN_CMD=...`, the variable dep-scan reads.

cdxgen is needed for the crypto check; the language producers are optional,
and a language whose producer is missing is reported as not assessed. When
applying a migration step, use `depscan-pqc-migration` (it edits files and
therefore runs only when the user asks).

## What the scan keeps

The manifest's `crypto` analyzer entry records, per producer under
`run.producers`, its status, version and its own record and finding counts,
and under `run.coverage.languages` every language as assessed or not
assessed with the reason. Counts of different producers are never added
together: two producers that report the same use count in both blocks, and
you report them per producer. `depscan.cbom.json` is the inventory as
CycloneDX 1.7, `depscan.findings.json` the findings of the `crypto`
category, and the evidence store holds the per-use records with their reach
answers.

## The migration view

```bash
depscan crypto /absolute/path/to/scan-dir --format json
depscan crypto /absolute/path/to/scan-dir --action tls
```

or the MCP `list_crypto` tool (one action or the whole, one page at a time).
The view lays the scan under six actions in cdxgen's ids and titles,
`inventory`, `tls`, `ca`, `resign`, `update`, `triage`, and a seventh
group, `unassessed`, for the certificates whose signature algorithm no
table classifies or that state no signature. One row per use
shows its function, its places, its reach and exposure, its IR 8547 class
and CNSA status, its readiness facts (the first post-quantum library
version, the TLS default at the installed version, the SSH default, how the
algorithm is chosen), and the next step the toolchain states. Rank and
report the way the view ranks; there is no readiness score, and you must
not compute one.

A language that was not assessed is stated as such in the view's
not-assessed rows. Never read it as "no crypto": today that is Swift, the
C and C++ flows, and PHP and Ruby flows, until their producers report them,
plus any producer that was missing, failed or hit its budget in this scan.

## The findings, explained

```bash
depscan why <finding-id> /absolute/path/to/scan-dir
```

Every crypto finding carries a `crypto.kind` property: `misuse` (weak or
insecure today: MD5 or SHA-1 in a security role, ECB, a reused nonce, a
hard-coded key, disabled certificate validation, an old TLS version) or
`migration` (correct today, moving for the post-quantum transition). The
rule ids are the producers' own: the audit pack's `CBS-*`, `CBC-*` and
`PQC-*`, golem's `GOLEM-CRYPTO-*`, rusi's and kosi's and dosai's crypto
rules. `depscan why` explains each finding from the producer's own data:
what the algorithm is used for here, why it matters, what replaces it, and
which document the class or the rule comes from (a rule whose producer
cites none says so). Two producers that name the same algorithm at the same
place are one finding whose properties say who else reported it.

## Where TLS verification is disabled and which material must move

The findings name the disabled verification (`GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY`,
`DOSAI-CRYPTO-TLS-CERT-VALIDATION-DISABLED` and the pack rules beside them)
with their places. Certificates and keys sit under the `ca` and `resign`
actions with their deadlines; the plan's re-issue steps name what each
signs and when it must be replaced.

## The plan and the progress

```bash
depscan crypto /absolute/path/to/scan-dir --plan --format json
depscan crypto /absolute/path/to/scan-dir --since /absolute/path/to/baseline
depscan crypto /absolute/path/to/scan-dir-1 /absolute/path/to/scan-dir-2
```

`--plan` turns the view into ordered steps in seven kinds, each naming the
cdxgen fact it rests on and the findings it closes (an `assess` step for a
certificate the tables cannot classify asks for its signature algorithm to be
identified, and applies nothing); dep-scan never edits
files, and applying a step is `depscan-pqc-migration`'s job with the user's
consent. `--since` shows how each action moved against a baseline, and
several scan directories roll up per project and owner.

## What this proves and what it does not

The scan proves which algorithms, protocols, keys and certificates the
producers reported for the languages they read, at the granularity each
states (dosai per record, rusi and kosi per function, golem per package,
the audit packs per asset), and the view proves which of them carry
deadlines under the policy the user chose. It does not prove key strength
in operation, certificate validity at run time, or configuration outside
the analysed files. Name rule ids, producers and places in the answer, and
state what was not assessed.

## After the view

- Apply a step from the plan: `depscan-pqc-migration`
- Plan a whole repository or image without edits: the `crypto-migration-planner` agent
- Prove the reach of one finding: `depscan-reachability-proof`
