---
name: depscan-saasbom-aibom
description: 'Reads a project''s services and AI inventory with dep-scan: CycloneDX services kept as evidence and joined to their packages, exposure graded from stated authentication (never from a substring guess), a separate AI inventory pass for models, datasets, MCP servers and agent configuration, the AI and MCP audit packs, and AI data-flow findings from atom reachables. Use when asked what a project serves or exposes, whether a route is authenticated, what models or MCP servers it carries, whether an MCP server runs pinned or authenticated, or whether untrusted input reaches a prompt.'
---

# Services and AI inventory

Use this skill when the question is about what the project serves, calls
or carries for AI, rather than which CVEs its packages carry. dep-scan
keeps every CycloneDX service in the scan's BOMs as evidence, joins each
service to the packages it runs on, and grades the exposure axis from
that join. For AI it runs a separate cdxgen pass when the tree carries
markers and keeps the models, datasets, MCP servers and agent
configurations as inventory records. The rules in
[reference/safety.md](../../reference/safety.md) apply throughout.

## Plugin settings

| Setting | Value | When not set |
| --- | --- | --- |
| Vulnerability database directory | `${user_config.vdb_home}` | dep-scan's own default |
| Vulnerability database flavor | `${user_config.vdb_flavor}` | dep-scan's default |
| cdxgen command | `${user_config.cdxgen_cmd}` | the `cdxgen` on `PATH` |

## Step 1: the services and ai checks

```bash
CDXGEN_SECURE_MODE=true depscan scan /absolute/path/to/project --checks services,ai --format json -o /absolute/path/to/reports
```

`CDXGEN_SECURE_MODE=true` stays on every scan of a local project the user
has not vouched for (the same rule as the scan skill). The `research`
profile and `--checks all` include both checks. Neither check needs the
database to answer its inventory questions; say which producers ran from
the manifest's `saasbom` and `aibom` analyzer entries.

## Step 2: read the tables and the entries

The console and HTML reports carry a services table (name, endpoints,
authentication, trust zone, source detector, finding count) and an AI
inventory table (models, datasets, MCP servers, agent configurations).
On a saved scan, the MCP tools read the same records:
`list_services` and `list_ai_components`, one page at a time.

Read the manifest entries before calling anything clean:

- the `saasbom` entry counts the services read and how many joined to a
  package; a BOM profile without evidence (such as `generic`) writes no
  OpenAPI-derived services, so those services are not assessed.
- the `aibom` entry lists the markers that ran the AI pass (or the reason
  it did not: no markers, or `--exclude-type ai`), the inventory counts,
  and any audit rule cdxgen failed to evaluate. The ai-performance rules
  `AIP-001` and `AIP-002` fail to evaluate in cdxgen today; when the
  entry names them, report them as not assessed, never as passed.

## Authentication: stated, or not stated

Only a producer that states authentication from the framework or
configuration it read counts: dosai, kosi, golem, rusi, scalasem, an MCP
configuration, or an OpenAPI `security` requirement on the operation.
The atom path in cdxgen sets `authenticated` when call text contains
"auth"; dep-scan keeps that value as given and reads the route's
authentication as unknown. A whole-API flag from a static OpenAPI file
reads the same way. Report a route as unauthenticated only when a
trusted producer stated it; otherwise say the authentication is not
stated.

## AI caveats to state

- A Hugging Face model (or a generic model purl) has no advisory source:
  the manifest's database coverage block names it under
  `noAdvisorySourceTypes`. It was inventoried, not matched, and is not
  assessed as clean.
- AI data-flow findings (`ai-flow-prompt-injection`,
  `ai-flow-mcp-input-to-sink`, `ai-flow-output-to-sink`) come from atom
  reachables. chen writes the AI and MCP tags for Python and Java today;
  JavaScript, TypeScript, PHP and Ruby flows are not assessed, and no
  producer writes the `ai-output` source tag yet, so model output into a
  sink is not assessed either. Say so instead of reporting clean flows.
- An unpinned model revision, an unpinned `npx` MCP launch, a network
  MCP server without stated authentication, and an agent configuration
  that allows every shell command are findings of the `ai` category;
  name the rule id and the asset or flow it sits on.

## What this proves and what it does not

The service join proves a package runs behind the joined service by a
dependency edge or a shared occurrence file; the file join names every
package the service's file uses, so read it as the weaker of the two.
Exposure from a service is only as strong as the authentication that
producer stated. The inventory proves what cdxgen's collectors found in
the tree; a model the collectors cannot see (a hub download behind a
variable, a dataset loaded by name) is absent, not assessed-clean.
