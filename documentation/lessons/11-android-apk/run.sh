#!/usr/bin/env bash
# Lesson 11: an Android app with the binary check.
#
# Scans the UnCrackable Level 2 APK from the OWASP mas-crackmes repository
# at a pinned commit. blint parses the DEX bytecode, the manifest and the
# native libraries; the scan matches the recovered components against the
# database and reviews the app's hardening, and the coverage line states
# what the database could not check, which for an app's own native library
# is the honest answer.
#
# Needs: dep-scan with the blint package (pip install "owasp-depscan[ext]"),
# cdxgen installed, git, and an app-only vulnerability database.
set -euo pipefail

WORK="${WORK:-/tmp/depscan-lesson-11}"
SCANS="$WORK/scans"
mkdir -p "$SCANS"

### Pin the app
if [ ! -d "$WORK/mas-crackmes/.git" ]; then
  git clone --quiet https://github.com/OWASP/mas-crackmes.git "$WORK/mas-crackmes"
fi
git -C "$WORK/mas-crackmes" checkout --quiet d27a4857b79289cdd88fda423f519f8cd4c42db1
APK="$WORK/mas-crackmes/Android/Level2/app/release/UnCrackable-Level2.apk"
echo "pinned: OWASP/mas-crackmes at d27a4857"

### Scan the APK with the binary check
depscan scan "$APK" --checks binary --vdb-flavor app-only --no-banner \
  -o "$SCANS/level2"

### Read what the scan recovered, what it found, and what it could not check
python3 - "$SCANS/level2" <<'PY'
import json
import sys

d = sys.argv[1]
bom = json.load(open(f"{d}/sbom-apk.cdx.json"))
kinds = {}
for component in bom.get("components", []):
    kinds[component.get("type", "?")] = kinds.get(component.get("type", "?"), 0) + 1
print("component kinds:", ", ".join(f"{k}: {v}" for k, v in sorted(kinds.items())))
natives = [
    c
    for c in bom["components"]
    if c.get("type") == "library" and "abi=" in (c.get("purl") or "")
]
print("native library:", natives[0]["name"], "with ABIs", natives[0]["purl"].split("abi=")[1])
findings = json.load(open(f"{d}/depscan.findings.json"))
for finding in findings["findings"]:
    print(f"finding: {finding['rule']} ({finding['severity']}) on {finding['components'][0].split('?')[0]}")
manifest = json.load(open(f"{d}/depscan.manifest.json"))
gaps = manifest.get("database", {}).get("coverage", {}).get("notAssessedComponents", [])
for gap in gaps:
    print(f"not checked: {gap.get('purl', '').split('?')[0]} ({gap.get('reason')})")

# The page quotes these two lists as complete, so any other result fails here.
found = sorted(
    (finding["rule"], finding["components"][0].split("?")[0])
    for finding in findings["findings"]
)
unchecked = sorted(gap.get("purl", "").split("?")[0].split("@")[0] for gap in gaps)
expected_found = [
    ("CHECK_ANDROID_BTI_PAC", "pkg:android/libfoo.so"),
    ("CHECK_ANDROID_RELRO_16K", "pkg:android/libfoo.so"),
]
expected_unchecked = ["pkg:android/classes", "pkg:android/libfoo.so"]
if found != expected_found:
    sys.exit(f"unexpected findings: {found}")
if unchecked != expected_unchecked:
    sys.exit(f"unexpected unchecked components: {unchecked}")
PY

### Ask why the app's own code was not checked
depscan why pkg:android/classes "$SCANS/level2" | sed -n '/^Not assessed$/,$p'
