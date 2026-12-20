#!/usr/bin/env bash
# Lesson 10: the crypto check and the post-quantum migration.
#
# Runs the crypto check over a copy of the polyglot crypto fixture committed
# in this repository, reads the coverage block and the CBOM, lays the scan
# out under the six migration actions, writes the migration plan, moves one
# readiness fact by raising a go directive, and runs the two gates: a
# decisions-file expectation on crypto misuse findings, and the diff recipe
# of the crypto page over two recorded scans, which fails on a new
# quantum-vulnerable key establishment.
#
# Needs: dep-scan, cdxgen on PATH (the check asks cdxgen for the crypto
# assets), the Go toolchain for the progress and gate scans, and a
# vulnerability database, because the vulnerabilities check always runs.
# The language producers (golem, rusi, kosi, dosai) come with cdxgen's
# plugin packages or sit on the PATH; a language whose producer cannot run
# is reported as not assessed with the reason.
set -euo pipefail

WORK="${WORK:-/tmp/depscan-lesson-10}"
REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
SRC="$WORK/crypto-polyglot-fixture"
CLEAN="$WORK/crypto-clean-fixture"
mkdir -p "$WORK/scans"

### Copy the fixtures
# Fresh copies on every run: the progress section below edits its tree, and
# a cached copy would carry the previous run's edit.
rm -rf "$SRC" "$CLEAN"
cp -R "$REPO/contrib/corpus/fixtures/crypto-polyglot-fixture" "$SRC"
cp -R "$REPO/contrib/corpus/fixtures/crypto-clean-fixture" "$CLEAN"
echo "project: crypto-polyglot-fixture"

### Run the check
depscan scan "$SRC" --bom-profile research --checks crypto \
  --vdb-flavor full --no-banner -o "$WORK/scans/polyglot"

### What was assessed, per language and producer
python3 - "$WORK/scans/polyglot" <<'PY'
import json, sys
d = sys.argv[1]
manifest = json.load(open(f"{d}/depscan.manifest.json"))
entry = [a for a in manifest["analyzers"] if a["name"] == "crypto"][0]
print("crypto analyzer:", entry["status"])
coverage = entry["run"]["coverage"]["languages"]
for lang in sorted(coverage):
    c = coverage[lang]
    if c["status"] == "assessed":
        print(f"{lang}: assessed by {', '.join(c['producers'])}")
    else:
        print(f"{lang}: not assessed ({c['reason']})")
findings = json.load(open(f"{d}/depscan.findings.json"))["findings"]
crypto = [x for x in findings if x["category"] == "crypto"]
kinds = {}
for x in crypto:
    kind = next((p["value"] for p in x.get("properties", []) if p["name"] == "crypto.kind"), "?")
    kinds[kind] = kinds.get(kind, 0) + 1
print("crypto findings:", len(crypto),
      "kinds:", ", ".join(f"{k}: {v}" for k, v in sorted(kinds.items())))
PY

### The CBOM the scan wrote
python3 - "$WORK/scans/polyglot" <<'PY'
import json, sys
d = sys.argv[1]
cbom = json.load(open(f"{d}/depscan.cbom.json"))
print("cbom spec:", cbom["specVersion"])
redacted = [c["bom-ref"] for c in cbom.get("components", [])
            if (c.get("bom-ref") or "").startswith("<redacted material>")]
print("redacted bom-refs:", len(redacted))
PY

### The six migration actions
depscan crypto "$WORK/scans/polyglot" --action ca || true
depscan crypto "$WORK/scans/polyglot" --format json -o "$WORK/scans/polyglot-view.json"
python3 - "$WORK/scans/polyglot-view.json" <<'PY'
import json, sys
v = json.load(open(sys.argv[1]))
for a in v["actions"]:
    print(f"action: {a['id']} | items: {a.get('count', 0)} | "
          f"dependency rows: {len(a.get('dependencies') or [])}")
ca = next(a for a in v["actions"] if a["id"] == "ca")
item = ca["items"][0]
print("ca item:", item["name"], "at", item["locations"][0]["file"],
      "|", (item.get("actionNotes") or {}).get("ca"))
PY

### The migration plan
depscan crypto "$WORK/scans/polyglot" --plan --format json -o "$WORK/scans/polyglot-plan.json"
python3 - "$WORK/scans/polyglot-plan.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
print("plan outcome:", p["outcome"], "policy:", p["policy"])
for s in p.get("steps", []):
    print("step:", s["kind"], "|", s["title"])
print("misuse findings, no step:", p["misuseFindings"]["count"])
PY

### Progress: raise the go directive the readiness row names
depscan scan "$CLEAN" -t go --bom-profile research --checks crypto \
  --vdb-flavor full --no-banner -o "$WORK/scans/clean-before"
depscan crypto "$WORK/scans/clean-before" --format json -o "$WORK/scans/clean-before-view.json"
python3 - "$WORK/scans/clean-before-view.json" <<'PY'
import json, sys
v = json.load(open(sys.argv[1]))
tls = next(a for a in v["actions"] if a["id"] == "tls")
row = tls["dependencies"][0]
fact = row["readiness"]["tlsDefault"]
print(f"before: tlsDefault {fact['value']} (override {fact['override']})")
PY
sed -i.bak 's/^go 1.22$/go 1.24/' "$CLEAN/go.mod" && rm -f "$CLEAN/go.mod.bak"
depscan scan "$CLEAN" -t go --bom-profile research --checks crypto \
  --vdb-flavor full --no-banner -o "$WORK/scans/clean-after"
depscan crypto "$WORK/scans/clean-after" --since "$WORK/scans/clean-before" \
  --format json -o "$WORK/scans/clean-since.json"
python3 - "$WORK/scans/clean-since.json" <<'PY'
import json, sys
since = json.load(open(sys.argv[1]))["since"]
print("since available:", since["available"], "matched:", since["matched"])
for use in since["changed"]["uses"]:
    for ch in use.get("changes", []):
        print(f"changed: {use['name']} {ch['fact']}: {ch['before']} -> {ch['after']}")
print("movements:", json.dumps(since["movements"]))
PY

### The decisions gate: fail on crypto misuse findings
cat > "$WORK/decisions.toml" <<'TOML'
[[expect]]
id = "no-crypto-misuse"
description = "No crypto misuse finding stands in the tree"
category = "crypto"
crypto_kind = "misuse"
action = "fail"

[[require]]
capability = "crypto"
TOML
if depscan scan "$SRC" --bom-profile research --checks crypto \
  --vdb-flavor full --no-banner --decisions "$WORK/decisions.toml" \
  -o "$WORK/scans/gated"; then
  echo "Gate exit code: 0"
else
  echo "Gate exit code: $?"
fi

### The diff gate: fail on a new quantum-vulnerable key establishment
PROGRESS="$REPO/test/data/crypto-progress"
depscan diff "$PROGRESS/baseline" "$PROGRESS/ecdh-added" --format json --limit 0 \
  > "$WORK/diff.json"
if python3 - "$WORK/diff.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
crypto = doc.get("crypto") or {}
problems = []
assessed = crypto.get("assessed") or {}
if not (assessed.get("old") and assessed.get("new")) or crypto.get("notAssessed"):
    problems.append("the crypto inventories could not be compared")
for name in ("added", "removed", "changed", "reIssued"):
    listing = crypto.get(name) or {}
    if listing.get("count") != listing.get("returned"):
        problems.append(f"the {name} list is cut short ({listing.get('returned')} of {listing.get('count')})")
added_kex = [u for u in (crypto.get("added") or {}).get("uses", [])
             if (u.get("pqcClass") or "") == "quantum-vulnerable-key-establishment"]
for u in added_kex:
    problems.append(f"new quantum-vulnerable key establishment: {u.get('name')} at {u.get('file')}")
if (crypto.get("movements") or {}).get("hybrid-group-removed", 0):
    problems.append("hybrid group removed")
if (crypto.get("movements") or {}).get("post-quantum-regressed", 0):
    problems.append("post-quantum key or certificate replaced by a quantum-vulnerable one")
if problems:
    print("\n".join(problems))
    sys.exit(1)
print("crypto gate passed")
PY
then
  echo "diff gate exit code: 0"
else
  echo "diff gate exit code: $?"
fi
