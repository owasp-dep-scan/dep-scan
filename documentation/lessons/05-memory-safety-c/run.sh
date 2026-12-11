#!/usr/bin/env bash
# Lesson 05: C and C++ memory safety.
#
# Runs dep-scan's memory-safety check over a copy of the small C fixture
# committed in this repository, then reads the findings file and the
# manifest: the labelled defects, their confidence, the negative controls
# that stay clean, and the analyzer entry that says what was assessed.
#
# Needs: dep-scan, atom on PATH (npm install -g @appthreat/atom), and an
# app-only vulnerability database, because the vulnerabilities check always
# runs beside the one named.
set -euo pipefail

WORK="${WORK:-/tmp/depscan-lesson-05}"
REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
SRC="$WORK/ms-c-fixture"
mkdir -p "$WORK"

### Copy the project
# The scan never writes into the tree, but a copy keeps the checkout clean
# whatever happens.
if [ ! -d "$SRC" ]; then
  cp -R "$REPO/contrib/corpus/fixtures/ms-c-fixture" "$SRC"
fi
echo "project: ms-c-fixture"

### Run the check
depscan scan "$SRC" -t c --checks memory-safety --vdb-flavor app-only \
  --no-banner -o "$WORK/scans/memory-safety"
echo "scan exit code: $?"

### Read the findings and the analyzer entry
python3 - "$WORK/scans/memory-safety" <<'PY'
import json, sys
d = sys.argv[1]
manifest = json.load(open(f"{d}/depscan.manifest.json"))
for entry in manifest["analyzers"]:
    if entry["name"] == "memory-safety":
        print("memory-safety analyzer:", entry["status"])
findings = json.load(open(f"{d}/depscan.findings.json"))["findings"]
ms = [x for x in findings if x["category"] == "memory-safety"]
for x in sorted(ms, key=lambda x: (x["locations"][0]["file"], x["locations"][0].get("line") or 0)):
    loc = x["locations"][0]
    print(f"{x['rule']} {loc['file']}:{loc.get('line')} severity {x['severity']}, confidence {x.get('confidence')}")
print("findings in negative/:", sum(1 for x in ms if x["locations"][0]["file"].startswith("negative/")))
PY
