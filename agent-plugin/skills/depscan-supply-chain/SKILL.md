---
name: depscan-supply-chain
description: 'Audits how software is built and delivered rather than which CVEs it carries: dep-scan''s supply-chain check runs cdxgen''s cdx-audit (the package-integrity and dependency-source rule packs, cargo-security for Cargo crates, container-risk, rootfs-hardening and cbom-security added for container images, the dependency-confusion check through --probe-public-registries-for-internal, and the predictive upstream audit under the research profile when --checks names supply-chain), malicious-package matching from the vulnerability database, and cdx-audit run directly for the ci-permission, mcp-server and ai-* packs and AI and MCP inventory through cdxgen''s ai-bom skill. Use when asked about install scripts, CI workflow risk, dependency confusion, AI or MCP supply chain, or whether a package is known malicious.'
---

# Audit the supply chain

Use this skill when the question is about how the software is built and
delivered rather than which advisories match. dep-scan's supply-chain check
runs cdxgen's `cdx-audit` over the scan's BOM: the direct audit always, and
the predictive upstream audit under the `research` profile when `--checks`
names `supply-chain`. The findings carry cdxgen's rule ids, severities and
the components they name; the rules in
[reference/safety.md](../../reference/safety.md) apply, and the predictive
mode's upstream clones need the user's consent in the conversation before
`--profile research --checks vulnerabilities,reachability,license,supply-chain`
is used. No profile runs the supply-chain check unless `--checks` names it.

## Plugin settings

| Setting | Value | When not set |
| --- | --- | --- |
| Vulnerability database directory | `${user_config.vdb_home}` | dep-scan's own default |
| Vulnerability database flavor | `${user_config.vdb_flavor}` | the dep-scan default |
| cdxgen command | `${user_config.cdxgen_cmd}` | the `cdxgen` on `PATH` |

## Step 1: dep-scan's supply-chain check

```bash
CDXGEN_SECURE_MODE=true depscan scan /absolute/path/to/project --checks supply-chain --format json -o /absolute/path/to/reports
```

`CDXGEN_SECURE_MODE=true` stays on every scan of a local project the user
has not vouched for (the same rule as the scan skill), and a tree whose
container files or fixture corpora are not product content carries their
`--cdxgen-args --exclude` trees, or the inventory spends its budget reading
them.

The check needs cdxgen 13.9.0 or newer (`depscan doctor` reports it as the
`cdx-audit` tool). The direct audit first looks the BOM's npm, PyPI and
Cargo components up in their registries, one request per package, because
its rules for deprecated or yanked packages, missing versions and package
age read what only a registry states; say so before running it on a network
the user regards as restricted. The predictive audit under `research`
resolves and clones the upstream repositories of the required
dependencies under a target cap of 25 and a 30-minute budget, which is the
consent step above. Under the `offline` profile the audit runs with
`--offline` and makes no network request at all.

Whatever the audit could not assess is stated and never folded into a clean
result: a target the predictive audit skipped or failed, an exhausted target
cap, a spent budget, a registry lookup that did not run, and each component
no registry answered for. Each is a coverage reason on the findings of that
audit and a not-assessed reason on the manifest's `risk` stage. An offline
scan always carries the reason that the registry rules assessed none of the
scan's packages: read the `notAssessed` list before calling a scan clean.

The packs dep-scan runs are `package-integrity`, `dependency-source` and
`ci-permission`, plus `cargo-security` when the BOM carries Cargo crates; a
container image adds `container-risk`, `rootfs-hardening` and
`cbom-security` to them. When the scan selected `--checks ai` and its AI
inventory pass ran, the AI and MCP packs (`ai-governance`, `ai-security`,
`ai-performance`, `ai-agent`, `mcp-server`) run on the inventory BOM and
the supply-chain packs do not;
Step 2 still runs cdx-audit directly for a question a saved BOM answers
without a scan.

The audit's findings are `supply-chain` findings in `depscan.findings.json`
(a `cbom-security` rule becomes a `crypto` finding, a `rootfs-hardening`
rule a `binary-hardening` finding), with cdxgen's rule id as the rule and
cdx-audit's severity; select on `.producer.name == "cdx-audit"` to read all
of them. The scan prints them as the Supply-Chain Audit Results table. The
raw report stays in the scan directory as `cdx-audit-<type>.json` under
`analysis/cdx-audit/<type>/<token>/`, one per BOM in a BOM directory scan. When the scan carries no BOM to audit, the
manifest's risk stage says so as not-assessed, which is not clean; a
`skipped` stage means the check was not requested. Under `--checks all` on a machine whose cdx-audit is missing or too old,
the manifest carries a not-assessed `check-supply-chain` entry instead of
a risk stage that ran: report it as not assessed, not as clean. Malicious packages
(`MAL-` advisories) match through the vulnerability database in the matching
stage; `depscan vdb info --format json` shows the flavor and whether it
carries them.

Dependency confusion: pass `--internal-package-prefix` with the private
namespace or name prefixes the organisation registers (`--private-ns` is
deprecated). The audit sends those names to no public registry and states how
many packages it did not look up; do not report them as free of risk.
`--probe-public-registries-for-internal` asks npm, PyPI and crates.io about
them, and a name a public registry holds is reported by INT-017 to INT-019.
That sends the names off the machine, so run it only when the user has asked
for it, on the command line: the `run_scan` tool refuses the option. Under the
`offline` profile it is refused too. IPK-001 to IPK-004 findings, from a
cdx-audit that has them, come from the BOM alone.

## Step 2: narrower questions straight on a BOM

For a question a saved BOM can answer without a full scan, run cdx-audit the
way dep-scan does:

```bash
CDXGEN_SECURE_MODE=true cdxgen --no-install-deps \
  -o /absolute/path/to/bom.json /absolute/path/to/project
cdx-audit --bom /absolute/path/to/bom.json --direct-bom-audit \
  --report json -o /absolute/path/to/audit.json
```

Always pass `--direct-bom-audit`: without it, cdx-audit runs its predictive
mode, which clones the upstream repositories of the BOM's packages and needs
the user's consent in the conversation, with the clone count stated first.
Exit code 3 means a target reached `--fail-severity` (default `high`); it is
a result, not a failure to retry. `--offline` plans the queue and reports
every target as skipped when the user asked for no network.

The categories that matter, by question: install scripts and integrity
(`package-integrity`), where a dependency comes from (`dependency-source`),
CI workflow permissions and untrusted input (`ci-permission`),
build reproducibility (`build-fidelity`), MCP server configurations
(`mcp-server`), agent and model inventory (`ai-agent`, `ai-governance`,
`ai-oversight`, `ai-provenance`), language evidence (`golem-security`,
`go-security`, `cargo-security`, `php-security`, `scala-security`),
cryptography (`cbom-security`), and browser or editor extensions
(`vscode-extension`, `chrome-extension`).

## Step 3: AI and MCP inventory

For the model, server and skill inventory itself, dep-scan's own
`depscan-saasbom-aibom` skill covers the scan-side inventory; cdxgen's
`ai-bom` skill covers a direct cdxgen inventory. The two project types the
direct inventory starts from:

```bash
CDXGEN_SECURE_MODE=true cdxgen -t mcp --no-install-deps \
  -o /absolute/path/to/mcp-bom.json /absolute/path/to/project
CDXGEN_SECURE_MODE=true cdxgen -t ai-skill --no-install-deps \
  -o /absolute/path/to/skills-bom.json /absolute/path/to/project
```

Then `cdx-audit --bom <file> --direct-bom-audit --categories
mcp-server,ai-agent --report json` audits what they found.

## Provenance and trusted publishing

Where the registry records npm provenance or PyPI attestations, cdxgen's
evidence properties carry them; report per ecosystem how many components had
provenance, had none, or could not be checked. A missing attestation is a
finding about the supply chain's transparency, not proof of tampering.

## What this proves and what it does not

The audit proves what the rules matched in the BOM the scan read, and in
predictive mode what the upstream repositories showed at the time of the
run. It does not prove the pipeline is safe: a category that had no findings
on an ecosystem cdx-audit does not cover is not assessed, and predictive
results are a hypothesis about upstream, not a statement about the artifact
you were given. Name rule ids, and say which categories ran and which
targets the coverage caveats name.

## After the audit

- Refresh the database the malware match used: ask the user to run
  `/depscan:depscan-vdb`
- Produce a disclosure from the findings: `depscan-vex-compliance`
