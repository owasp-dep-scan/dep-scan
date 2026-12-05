# cdxgen build introspection

Overall: manifest (45/100) — the SBOM is missing transitive dependencies for npm; 1 remediation(s) proposed.

## Ecosystems

| ecosystem | tier | score | components | edges | confidence |
| --- | --- | --- | --- | --- | --- |
| npm | manifest | 45 | 1 | 0 | high |

## What to fix

Ranked by expected score gain.

### 1. node_modules is absent and no install was attempted

- Remediation: `js.no-node-modules` (source: ledger) — ecosystem: `npm`, confidence: high
- Why: transitive dependency evidence was lost (1 event).
- Cause: node_modules is absent and no npm install was attempted, so installed-package evidence will be unavailable.
- Score: 45 → 85 (tier `lockfile`); expected overall gain: +40.00
- Also resolves: `BF-JS-001`
- Confirm `BF-JS-001` no longer fires and the tier reaches `lockfile`.
- Docs: https://cyclonedx.github.io/cdxgen/#/PROJECT_TYPES

POSIX:

```sh
npm install
```

Windows:

```bat
npm install
```

- Re-run the cdxgen invocation from the Reproduce section to confirm the fix.

## Evidence

### npm

Rule findings:

- **BF-JS-001** (medium): 1 pkg:npm components carry no integrity hash, so the lockfile was not used

## Reproduce

```sh
cdxgen -t npm --no-install-deps -o /tmp/p28-smoke-scan/sbom-npm.cdx.json ~/work/owasp/dep-scan-p28/test/data/ci-fixture
```

- cdxgen version: `13.10.0`; runtime: Node.js 26.13.1
- Inputs fingerprint: `sha256:679b2e0fc0f09181293da7a85d31eefb2ef007325f2ce1acbc862510bbe0b34a`
